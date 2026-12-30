"""Contracts for Maps 2.7 invariant reports and review recommendations."""
import gzip
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


MAP = Path(__file__).resolve().parents[1] / "bin/fleet-repo-map"
MIG = "supabase/migrations/001.sql"


class Fixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.root = self.work / "vaultdash"
        self.root.mkdir()
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("GIT_", "FLEET_REPO_MAP_", "SQL_RPC_MAP_", "ROUTE_AUTH_MAP_"))}
        self.env.update(XDG_RUNTIME_DIR=temp.name, FLEET_REPO_MAP_STATE_DIR=str(self.work / "state"))

    def write(self, path, content, root=None):
        target = (root or self.root) / path
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_text(content, encoding="utf-8")
        return target

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.org", *args],
            cwd=self.root, env=dict(self.env, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1"),
            text=True,
        ).strip()

    def cli(self, *args, rc=0, stdin=None, root=None, env=None):
        result = subprocess.run([MAP, *args, "--root", root or self.root], env=env or self.env,
                                capture_output=True, text=True, input=stdin, timeout=30)
        self.assertEqual(result.returncode, rc, result.stderr or result.stdout[:1500])
        if rc == 2:
            self.assertEqual(result.stdout, "")
        return result

    def report(self, *args, cmd="invariants", cache=False, **kwargs):
        data = json.loads(self.cli(cmd, "--json", *([] if cache else ["--no-cache"]), *args, **kwargs).stdout)
        self.assertFalse(data.get("incomplete"), data.get("errors"))
        return data

    def diff(self, *paths, extra=(), **kwargs):
        return self.report("--files", ",".join(paths), *extra, cmd="diff-impact", **kwargs)


class InvariantCommands(Fixture):
    def test_observe_strict_filters_and_exact_exceptions(self):
        self.write(MIG, """
            CREATE TABLE a (id int);
            CREATE TABLE b (id int);
            CREATE POLICY p ON a FOR UPDATE TO anon USING (true);
        """)
        observed = self.report()
        self.assertEqual((observed["errors"], observed["warnings"]), (3, 0))
        self.assertEqual(self.report("--strict-exit", rc=1), observed)
        self.assertEqual(self.report("--only", "permissive_rls_write")["errors"], 1)
        self.assertEqual(self.report("--exclude", "permissive_rls_write")["errors"], 2)
        row = {"rule": "rls_disabled_exposed_table", "target": "public.a", "reason": "read-only dataset"}
        self.write(".fleet-invariants.json", json.dumps({"allowlist": [row]}))
        scoped = self.report("--only", row["rule"])
        self.assertEqual([r["target"] for r in scoped["findings"]], ["public.b"])
        self.assertEqual(scoped["suppressed"][0]["reason"], row["reason"])
        self.assertEqual(self.report("--only", "route_unclassified_auth", "--strict-exit")["errors"], 0)
        overrides = self.write("other.json", "[]")
        self.assertEqual(self.report("--allowlist", overrides)["errors"], 3)
        for bad in ({"target": "public.*"}, {"target": "public.?"}, {"reason": " "}, {"rule": "unknown"}):
            self.write("other.json", json.dumps([{**row, **bad}]))
            self.cli("invariants", "--allowlist", overrides, rc=2)
        self.cli("invariants", "--only", "bogus", rc=2)

    def test_scoped_impact_from_git_and_nul_delimited_paths(self):
        self.git("init", "-q")
        self.write(MIG, "CREATE TABLE old_table (id int);")
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        base = self.git("rev-parse", "HEAD")
        self.write("src/lib/auth.ts", "export function login() {}")
        self.git("add", ".")
        self.git("commit", "-qm", "auth")
        self.write(MIG, "CREATE TABLE old_table (id int); CREATE TABLE z (id int);")
        scoped = self.report("--base", base, "--no-worktree-status")
        self.assertEqual(scoped["review_tier"], "protected_light")
        self.assertEqual(scoped["errors"], 0)
        self.assertEqual(self.report("--base", base)["review_tier"], "protected_two_family")
        listed = self.report("--files-from", "-", stdin=MIG + "\0")
        self.assertEqual(listed["errors"], 2)
        self.assertEqual(listed["review_reasons"], ["invariant_error", "migration_change"])
        self.assertEqual(self.report("--files-from", "-", stdin="")["review_tier"], "standard")
        self.assertEqual(self.cli("invariants", "--base", "no-such-ref", rc=3).stdout, "")

    def test_review_policy_and_binary_mode(self):
        for repo in ("vaultdash", "bookclub", "propvault", "komplex", "komplex-v2", "another"):
            self.write("package.json", json.dumps({"name": repo}))
            result = self.diff("src/auth/login.ts", "src/wallets.ts", "src/trading/engine.ts")
            full = repo in ("komplex", "komplex-v2", "another")
            self.assertEqual(result["protected_labels"], ["auth", "money", "trading"])
            self.assertEqual(result["review_tier"], "protected_two_family" if full else "protected_light")
            self.assertEqual(result["requires_two_family"], full)
            self.assertEqual(result["min_non_author_families"], 2 if full else 1)
            self.assertIn("SA-L235" if full else "SA-L251", result["standing_policy_refs"])
        self.write("package.json", '{"name":"vaultdash"}')
        self.assertEqual(self.diff("src/service_role.ts", extra=("--binary-tier",))["review_tier"],
                         "protected_two_family")
        self.assertEqual(self.diff("src/service_role.ts")["protected_labels"], ["auth"])
        for trigger in ("db/x.sql", ".github/workflows/ci.yml", "scripts/release.sh", "src/killSwitch.ts",
                        "src/ship-off.ts", "src/secrets-contract.ts", "src/trading-safety.ts", "cross-repo/api.ts"):
            with self.subTest(trigger=trigger):
                result = self.diff("src/auth.ts", trigger)
                self.assertEqual(result["review_tier"], "protected_two_family")
                self.assertIn("SA-L270", result["standing_policy_refs"])
        for neutral in ("docs/auth.md", "src/author.ts", "src/display.ts", "tests/billing.py", "x/trading.test.ts"):
            self.assertEqual(self.diff(neutral)["review_tier"], "standard")

    def test_metadata_and_review_survive_sqlite(self):
        self.git("init", "-q")
        self.write(MIG, """
            CREATE FUNCTION f() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $$ SELECT $$;
        """)
        acl = "supabase/migrations/002.sql"
        self.write(acl, "REVOKE ALL ON FUNCTION f() FROM PUBLIC;")
        self.git("add", ".")
        self.git("commit", "-qm", "functions")
        cold = self.diff(acl)
        self.assertIn("security_definer_rpc", cold["review_reasons"])
        self.assertEqual(cold["invariant_errors"], 0)
        self.diff(acl, cache=True)
        warm = self.diff(acl, cache=True)
        self.assertTrue(warm["cache_hit"])
        self.assertEqual(warm, {**cold, "cache_hit": True})

    def test_new_inputs_refuse_cleanroom(self):
        for token in ("ledgercheck", "lcui", "fliff-kalshi-tracker"):
            for option in ("--provider-root", "--topology", "--allowlist", "--files", "--files-from", "--base"):
                with self.subTest(token=token, option=option):
                    result = self.cli("invariants", option, token, rc=2)
                    self.assertIn("refused", result.stderr)
            self.cli("invariants", "--root=" + token, rc=2)
            self.cli("invariants", "--files-from", "-", stdin=token + "/x.ts\0", rc=2)
            self.cli("invariants", env=dict(self.env, TSGO_LSP_ROOT=token), rc=2)
            link = self.work / ("alias-" + str(len(token)))
            link.symlink_to(self.work / token)
            self.cli("invariants", "--provider-root", link, rc=2)
        self.git("init", "-q")
        self.git("remote", "add", "origin", "https://example.org/lcui.git")
        self.assertIn("refused", self.cli("invariants", rc=2).stderr)
