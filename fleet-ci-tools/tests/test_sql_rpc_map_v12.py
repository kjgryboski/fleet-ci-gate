"""PostgreSQL migration replay and SQL metadata used by Maps 2.7."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


SQL = Path(__file__).resolve().parents[1] / "bin/sql-rpc-map"


class Replay(unittest.TestCase):
    def dump(self, *migrations):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "api/schema"
            folder.mkdir(parents=True)
            for i, sql in enumerate(migrations):
                (folder / f"{i:03}.sql").write_text(sql, encoding="utf-8")
            result = subprocess.run(
                [SQL, "dump", "--root", root, "--json", "--no-cache"],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(result.stdout)
            self.assertEqual(data["version"], 13)
            self.assertFalse(data["incomplete"])
            self.assertEqual(data["table_count"], len(data["tables"]))
            return data

    def test_named_and_inline_arrays_format_and_rewrite(self):
        data = self.dump("""
            CREATE TABLE a (facility_id uuid NOT NULL);
            CREATE TABLE "Other" (tenant_id uuid);
            DO $$ DECLARE t text; tenant_tables text[] := ARRAY['a', 'Other'];
            BEGIN
              FOREACH t IN ARRAY tenant_tables LOOP
                EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
                EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', t);
                EXECUTE format('CREATE POLICY "Users see own %1$s" ON public.%1$I USING (true)', t);
              END LOOP;
            END $$;
            DO $rewrite$ DECLARE v_table text;
            BEGIN
              FOREACH v_table IN ARRAY ARRAY['a', 'Other'] LOOP
                EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', 'Users see own ' || v_table, v_table);
                EXECUTE format(
                  'CREATE POLICY %I ON public.%I FOR ALL TO authenticated '
                  || 'USING (id = (SELECT auth.uid())) WITH CHECK (name LIKE %L || ''%%'')',
                  'Allowed ' || v_table, v_table, 'it''s');
              END LOOP;
            END $rewrite$;
        """)
        self.assertEqual(set(data["tables"]), {"public.a", "public.Other"})
        for t in data["tables"].values():
            self.assertTrue(t["rls_enabled"] and t["rls_forced"])
            self.assertFalse(t["rls_uncertain"] or t["rls_forced_uncertain"])
            policy, = t["policies"]
            self.assertEqual(policy["name"], "Allowed " + t["name"])
            self.assertEqual(policy["using"], "id = (SELECT auth.uid())")
            self.assertEqual(policy["with_check"], "name LIKE 'it''s' || '%'")
            self.assertTrue(policy["permissive"])
            self.assertFalse(policy["conditional"])
            self.assertEqual(policy["roles"], "authenticated")

    def test_regclass_and_information_schema_are_evaluated_in_order(self):
        tables = self.dump("""
            CREATE TABLE a (id int);
            DO $$ BEGIN
              FOR t IN SELECT unnest(ARRAY['a', 'b']::text[]) LOOP
                IF to_regclass(format('public.%I', t)) IS NOT NULL THEN
                  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
                END IF;
              END LOOP;
              IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'a') THEN
                ALTER TABLE a FORCE ROW LEVEL SECURITY;
              ELSE
                ALTER TABLE a DISABLE ROW LEVEL SECURITY;
              END IF;
              IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = 'missing') THEN
                ALTER TABLE missing ENABLE ROW LEVEL SECURITY;
              END IF;
              IF to_regclass('public.b') IS NULL THEN
                CREATE TABLE b (id int);
              END IF;
              IF to_regclass('public.b') IS NOT NULL THEN
                EXECUTE 'ALTER TABLE public.b FORCE ROW LEVEL SECURITY';
              END IF;
            END $$;
        """)["tables"]
        self.assertEqual(set(tables), {"public.a", "public.b"})
        self.assertTrue(tables["public.a"]["rls_enabled"])
        self.assertFalse(tables["public.b"]["rls_enabled"])
        for t in tables.values():
            self.assertTrue(t["rls_forced"])
            self.assertFalse(t["rls_uncertain"] or t["rls_forced_uncertain"])

    def test_bounded_and_conditional_execution(self):
        items = ",".join(["'a'"] * 257)
        tables = self.dump(f"""
            CREATE TABLE a (id int);
            CREATE TABLE b (id int);
            DO $$ BEGIN
              FOREACH t IN ARRAY ARRAY[{items}] LOOP
                EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
              END LOOP;
              FOREACH t IN ARRAY ARRAY['a', get_table()] LOOP
                EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
              END LOOP;
              IF false THEN
                EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', 'a');
              END IF;
              IF runtime_flag THEN
                FOREACH t IN ARRAY ARRAY['b'] LOOP
                  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
                END LOOP;
              END IF;
            END $$;
        """)["tables"]
        self.assertEqual(set(tables), {"public.a", "public.b"})
        self.assertFalse(tables["public.a"]["rls_enabled"] or tables["public.a"]["rls_uncertain"])
        self.assertFalse(tables["public.b"]["rls_enabled"])
        self.assertTrue(tables["public.b"]["rls_uncertain"])

    def test_temporary_dropped_and_referenced_only_tables(self):
        tables = self.dump("""
            CREATE TEMP TABLE t (id int);
            ALTER TABLE t ADD COLUMN a int;
            CREATE TEMPORARY TABLE x AS SELECT 1;
            DROP TABLE x;
            CREATE TABLE pg_temp.y (id int);
            ALTER TABLE pg_temp.y ENABLE ROW LEVEL SECURITY;
            CREATE TABLE keep (id int);
            CREATE TEMP TABLE keep (id int);
            DROP TABLE IF EXISTS keep, pg_temp.y;
            CREATE TABLE a (id int);
            CREATE TABLE other."B,C" (id int);
            DROP TABLE IF EXISTS a, other."B,C" CASCADE;
            DROP POLICY IF EXISTS p ON missing;
        """)["tables"]
        self.assertEqual(set(tables), {"public.keep", "public.missing"})
        self.assertTrue(tables["public.keep"]["defined"])
        self.assertFalse(tables["public.missing"]["defined"])
        self.assertIsNone(tables["public.missing"]["rls_enabled"])

    def test_table_primary_key_implies_not_null(self):
        tables = self.dump("""
            CREATE TABLE t_table_pk (facility_id uuid, id uuid, PRIMARY KEY (facility_id, id));
            CREATE TABLE named_pk (id uuid, tenant_id uuid, workspace_id uuid UNIQUE,
                                   CONSTRAINT named_key PRIMARY KEY (id, "tenant_id"));
        """)["tables"]
        self.assertEqual(tables["public.t_table_pk"]["tenant_not_null_cols"], ["facility_id"])
        self.assertEqual(tables["public.named_pk"]["tenant_not_null_cols"], ["tenant_id"])

    def test_table_privileges_and_tenant_column_changes(self):
        tables = self.dump("""
            CREATE TABLE a (facility_id uuid NOT NULL, tenant_id uuid, workspace_id text DEFAULT 'NOT NULL');
            CREATE TABLE b (id int);
            GRANT SELECT, UPDATE ON a, public.b TO anon, authenticated;
            REVOKE SELECT ON TABLE a FROM authenticated;
            REVOKE ALL PRIVILEGES ON TABLE a, b FROM PUBLIC, anon;
            REVOKE ALL ON b FROM authenticated;
            GRANT ALL ON TABLE b TO komplex_super_owner;
            ALTER TABLE a ALTER COLUMN facility_id DROP NOT NULL, ALTER tenant_id SET NOT NULL;
            ALTER TABLE b ADD COLUMN facility_id uuid NOT NULL;
            ALTER TABLE b ALTER COLUMN facility_id TYPE text;
        """)["tables"]
        a, b = tables["public.a"], tables["public.b"]
        self.assertEqual(a["tenant_not_null_cols"], ["tenant_id"])
        self.assertEqual(b["tenant_not_null_cols"], ["facility_id"])
        self.assertTrue(a["revoked_public"] and b["revoked_public"])
        self.assertEqual(a["granted_roles"], ["authenticated"])
        self.assertEqual(b["granted_roles"], ["komplex_super_owner"])

    def test_alter_policy_preserves_untouched_parts(self):
        policies = self.dump("""
            CREATE TABLE t (id int);
            CREATE POLICY p ON t AS RESTRICTIVE FOR UPDATE TO anon
              USING ((id IN (SELECT f(')')))) WITH CHECK (false);
            ALTER POLICY p ON t TO authenticated, anon WITH CHECK (1 = 1);
            ALTER POLICY p ON t RENAME TO edit;
            CREATE POLICY q ON t FOR SELECT USING (true);
        """)["tables"]["public.t"]["policies"]
        p, q = sorted(policies, key=lambda x: x["name"])
        self.assertEqual((p["name"], p["command"], p["roles"]), ("edit", "UPDATE", "authenticated, anon"))
        self.assertFalse(p["permissive"])
        self.assertEqual(p["using"], "(id IN (SELECT f(')')))")
        self.assertEqual(p["with_check"], "1 = 1")
        self.assertTrue(q["permissive"])
        self.assertIsNone(q["with_check"])

    def test_overload_aliases_replace_drop_and_search_path(self):
        funcs = self.dump("""
            CREATE FUNCTION f(v extensions.vector, a float, n int, c char) RETURNS void
              LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $$ SELECT $$;
            CREATE FUNCTION f(v double) RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;
            REVOKE ALL ON FUNCTION f(extensions.vector, double precision, integer, character) FROM PUBLIC;
            GRANT EXECUTE ON FUNCTION f(extensions.vector, double, integer, char) TO authenticated, anon;
        """, """
            CREATE OR REPLACE FUNCTION f(v extensions.vector, a float8, n int, c char) RETURNS void
              LANGUAGE sql SECURITY DEFINER SET search_path TO '' AS $$ SELECT $$;
            REVOKE EXECUTE ON FUNCTION f(extensions.vector, float, int, char) FROM anon;
            REVOKE ALL ON FUNCTION f(double) FROM PUBLIC;
            DROP FUNCTION f(double);
            CREATE FUNCTION f(v float) RETURNS int LANGUAGE sql AS $$ SELECT 2 $$;
        """)["functions"]
        a = funcs["public.f(extensions.vector, double precision, integer, character)"]
        b = funcs["public.f(double precision)"]
        self.assertEqual(a["search_path"], "")
        self.assertIsNone(b["search_path"])
        self.assertTrue(a["revoked_public"])
        self.assertFalse(a["anon_execute"])
        self.assertEqual(a["granted_roles"], ["authenticated"])
        self.assertFalse(b["revoked_public"])
        self.assertTrue(b["anon_execute"])

    def test_empty_path_is_visible_and_excludes_unqualified_lineage(self):
        sql = """
            CREATE TABLE items (id int);
            CREATE FUNCTION helper() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;
            CREATE FUNCTION plain_fn() RETURNS int LANGUAGE sql AS $$ SELECT helper() FROM items $$;
            CREATE FUNCTION strict_fn() RETURNS int LANGUAGE sql SET search_path=''
                AS $$ SELECT helper() FROM items $$;
            CREATE FUNCTION qualified_fn() RETURNS int LANGUAGE sql SET search_path=''
                AS $$ SELECT public.helper() FROM public.items $$;
        """
        funcs = self.dump(sql)["functions"]
        for name in ("plain_fn", "qualified_fn"):
            fn = funcs[f"public.{name}()"]
            self.assertEqual(fn["referenced_tables"], ["public.items"])
            self.assertEqual(fn["referenced_rpcs"], ["public.helper()"])
        strict = funcs["public.strict_fn()"]
        self.assertEqual(strict["search_path"], "")
        self.assertFalse(strict.get("referenced_tables") or strict.get("referenced_rpcs"))
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "api/schema"
            folder.mkdir(parents=True)
            (folder / "01.sql").write_text(sql, encoding="utf-8")
            for name in ("plain_fn", "strict_fn"):
                out = subprocess.check_output([SQL, "rpc", name, "--root", tmp, "--no-cache"], text=True, timeout=15)
                self.assertEqual("search_path=''" in out, name == "strict_fn")

    def test_defaults_are_prospective_and_schema_specific(self):
        funcs = self.dump("""
            CREATE FUNCTION old() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN END $$;
            ALTER DEFAULT PRIVILEGES FOR ROLE owner IN SCHEMA public REVOKE EXECUTE ON ROUTINES FROM PUBLIC;
            CREATE OR REPLACE FUNCTION old() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN END $$;
            CREATE FUNCTION fresh() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN END $$;
            CREATE FUNCTION private.f() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;
            ALTER DEFAULT PRIVILEGES REVOKE ALL ON FUNCTIONS FROM PUBLIC;
            CREATE FUNCTION private.g() RETURNS int LANGUAGE sql AS $$ SELECT 2 $$;
            GRANT EXECUTE ON FUNCTION private.g() TO anon;
            ALTER FUNCTION fresh() SET search_path = '';
        """)["functions"]
        self.assertTrue(funcs["public.old()"]["returns_trigger"])
        self.assertFalse(funcs["public.old()"]["revoked_public"])
        self.assertTrue(funcs["public.fresh()"]["returns_trigger"])
        self.assertTrue(funcs["public.fresh()"]["revoked_public"])
        self.assertEqual(funcs["public.fresh()"]["search_path"], "")
        self.assertFalse(funcs["private.f()"]["revoked_public"])
        self.assertTrue(funcs["private.g()"]["revoked_public"])
        self.assertTrue(funcs["private.g()"]["anon_execute"])



class ReplayControls(unittest.TestCase):
    """Pair the replay result with the actual policy decision in the standalone CLI."""
    def check(self, sql, expected=()):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "api/schema"
            folder.mkdir(parents=True)
            (root / "api/go.mod").write_text("module fixture\n", encoding="utf-8")
            (folder / "01.sql").write_text(sql, encoding="utf-8")
            reports = []
            for tool, cmd in ((SQL, "dump"), (SQL.with_name("fleet-repo-map"), "invariants")):
                result = subprocess.run([tool, cmd, "--root", root, "--json", "--no-cache"],
                                        text=True, capture_output=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)
                data = json.loads(result.stdout)
                self.assertFalse(data["incomplete"])
                reports.append(data)
            dump, report = reports
            self.assertEqual(report["errors"], len(expected))
            self.assertEqual([(r["rule"], r["target"]) for r in report["findings"]], list(expected))
            return dump["tables"]

    def test_M2_static_loop_omits_one_tenant_table(self):
        sql = """
            CREATE TABLE a (facility_id uuid NOT NULL);
            CREATE TABLE b (workspace_id uuid NOT NULL);
            DO $rls$ DECLARE names text[] := ARRAY['a','b'];
            BEGIN
                FOREACH v IN ARRAY names LOOP
                    EXECUTE format('ALTER TABLE %1$I ENABLE ROW LEVEL SECURITY', v);
                    EXECUTE format('ALTER TABLE %1$I FORCE ROW LEVEL SECURITY', v);
                END LOOP;
            END $rls$;
        """
        self.assertTrue(all(t["rls_forced"] and t["rls_enabled"] for t in self.check(sql).values()))
        broken = self.check(sql.replace(",'b'", ""), [("rls_disabled_exposed_table", "public.b")])
        self.assertTrue(broken["public.a"]["rls_enabled"])
        self.assertFalse(broken["public.b"]["rls_enabled"])

    def test_N1_guarded_loop_and_absent_table(self):
        tables = self.check("""
            CREATE TABLE a (tenant_id uuid NOT NULL);
            CREATE TABLE b (workspace_id uuid NOT NULL);
            DO $$ BEGIN
              FOR t IN SELECT unnest(ARRAY['a','absent','b']) LOOP
                IF to_regclass(format('public.%I', t)) IS NOT NULL THEN
                  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
                  EXECUTE format('CREATE POLICY %I ON %I ' || 'USING (current_user = %L)', 'own ' || t, t, 'bob');
                END IF;
              END LOOP;
            END $$;
        """)
        self.assertEqual(set(tables), {"public.a", "public.b"})
        for t in tables.values():
            self.assertTrue(t["rls_enabled"])
            self.assertFalse(t["rls_uncertain"])
            self.assertEqual(t["policies"][0]["using"], "current_user = 'bob'")

    def test_N3_global_tables_and_super_owner_only(self):
        tables = self.check("""
            CREATE TABLE global_jobs (workspace_id uuid);
            CREATE TABLE accounts (id uuid, facility_id uuid DEFAULT NULL);
            CREATE TABLE owner_only (facility_id uuid NOT NULL);
            REVOKE ALL ON TABLE owner_only FROM PUBLIC, komplex_app;
            GRANT SELECT, UPDATE ON owner_only TO komplex_super_owner;
        """)
        self.assertEqual(len(tables), 3)
        self.assertTrue(tables["public.owner_only"]["revoked_public"])
        self.assertEqual(tables["public.owner_only"]["granted_roles"], ["komplex_super_owner"])
        self.assertFalse(any(row["rls_enabled"] for row in tables.values()))
