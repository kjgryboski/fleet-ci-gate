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

    def test_wrapped_write_tautologies(self):
        self.write(MIG, """
            CREATE TABLE items (id int);
            CREATE POLICY nested ON items FOR UPDATE USING (((true)));
            CREATE POLICY casted ON items FOR UPDATE USING ('true'::boolean);
            CREATE POLICY negated ON items FOR UPDATE USING (NOT (false));
            CREATE POLICY scoped ON items FOR UPDATE USING ((true) AND (id > 0));
        """)
        rows = self.report("--only", "permissive_rls_write")["findings"]
        self.assertCountEqual([row["policy"] for row in rows], ["nested", "casted", "negated"])

    def test_sql_caller_preserves_unguarded_methods(self):
        self.write(MIG, """
            CREATE TABLE public.items (id int);
            CREATE FUNCTION public.list_items() RETURNS SETOF public.items
                LANGUAGE sql AS $$ SELECT * FROM public.items; $$;
        """)
        self.write("app/api/profile/route.ts", """
            export async function GET() { await db.auth.getUser(); return db.rpc('list_items'); }
            export async function DELETE() { return remove(); }
        """)
        row, = self.report("--files", MIG, "--only", "route_unguarded_method")["findings"]
        self.assertEqual(row["methods"], ["DELETE"])
        items = self.report(cmd="graph")["nodes"]["sql_tables"]["public.items"]
        self.assertEqual(items["rpc_route_callers"][0]["unguarded_methods"], ["DELETE"])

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


class ContractCommands(Fixture):
    def provider(self):
        root = self.work / "vault-core"
        self.write("package.json", json.dumps({
            "name": "@kj/vault-core", "exports": {
                ".": "./src/index.ts",
                "./markdown": {"import": {"types": "./dist/markdown.d.ts", "default": "./dist/markdown.js"}},
                "./web-push/node": "./dist/web-push-node.js",
            },
        }), root)
        self.write("src/index.ts", """
            export * from './child.js';
            export { other as alias } from './other';
            export type { Flag } from './flags';
            export default 10;
        """, root)
        self.write("src/child.ts", "export const use = 0; export default 5; export * from './inner';", root)
        self.write("src/flags.ts", "export type Flag = boolean;", root)
        self.write("src/other.ts", "export const other = 1, hidden = 2;", root)
        self.write("src/inner.ts", "export const inside = 1;", root)
        self.write("src/web-push-node.ts", "export const push = 2;", root)
        self.write("src/markdown.ts", "\n".join(f"export const m{i} = 1;" for i in range(520)), root)
        self.write("src/unused.ts", "\n".join(f"export const n{i} = 1;" for i in range(520)), root)
        return root

    def cache_graph(self, graph):
        cache = self.work / "state/ci-cache"
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        sha = graph.get("git_head", "a" * 40)
        file = cache / f"{graph['repo']}-{sha[:12]}.json.gz"
        file.write_bytes(gzip.compress(json.dumps({**graph, "git_head": sha}).encode()))
        file.chmod(0o600)

    def test_e2e_client_error_requires_two_families(self):
        self.write("api/openapi/openapi.yaml", "paths:\n  /v1/checkout:\n    get: {}\n")
        path = "e2e/checkout.spec.ts"
        self.write(path, "fetch('/v1/does-not-exist');")
        result = self.report("--files", path)
        self.assertEqual(result["errors"], 1)
        self.assertEqual(result["findings"][0]["rule"], "openapi_client_route_drift")
        self.assertEqual(result["review_tier"], "protected_two_family")
        self.assertIn("invariant_error", result["review_reasons"])
        self.assertIn("SA-L270", result["standing_policy_refs"])
        self.write(path, "fetch('/v1/checkout');")
        self.assertEqual(self.diff(path)["review_tier"], "standard")

    def test_test_file_import_error_requires_two_families(self):
        path = "src/foo.test.ts"
        self.write(path, "import { missing } from '@kj/vault-core';")
        result = self.report("--files", path, "--provider-root", self.provider())
        self.assertEqual(result["errors"], 1)
        self.assertEqual(result["findings"][0]["rule"], "vault_core_symbol_drift")
        self.assertEqual(result["review_tier"], "protected_two_family")
        self.assertIn("invariant_error", result["review_reasons"])
        self.assertIn("SA-L270", result["standing_policy_refs"])

    def test_protected_paths_inside_docs_and_tests(self):
        for path, reason, content in (
            ("docs/openapi.yaml", "cross_repo_contract", "paths: {}\n"),
            (".github/actions/test/action.yml", "workflow_change", "name: test\n"),
            ("docs/change.SQL", "migration_change", "SELECT 1;"),
        ):
            with self.subTest(path=path):
                self.write(path, content)
                result = self.diff(path)
                self.assertEqual(result["review_tier"], "protected_two_family")
                self.assertIn(reason, result["review_reasons"])

    def test_skipped_declarations_do_not_consume_ts_limit(self):
        for ext in ("ts", "mts", "cts"):
            self.write("a.d." + ext, "declare const value: number;")
        self.write("types.d.mts", "export type { Flag } from '@kj/vault-core';")
        self.write("src/client.ts", "export const client = 1;")
        env = dict(self.env, FLEET_REPO_MAP_TS_MAX_FILES="2")
        files = self.report(cmd="graph", env=env)["nodes"]["files"]
        self.assertEqual(set(files), {"src/client.ts", "types.d.mts"})

    def test_direct_and_offline_provider_with_imports_and_reexports(self):
        provider = self.provider()
        graph = self.report(cmd="graph", root=provider)
        self.assertEqual(graph["package_exports"]["."], ["Flag", "alias", "default", "use"])
        self.assertEqual(graph["package_exports"]["./web-push/node"], ["push"])
        self.assertEqual(len(graph["package_exports"]["./markdown"]), 520)
        self.assertEqual(len(graph["nodes"]["files"]["src/unused.ts"]["exports"]), 512)
        self.write("src/code.ts", """
            import named, { type Flag, alias as a, use } from '@kj/vault-core';
            export { m519 as last } from '@kj/vault-core/markdown';
            import * as ns from '@kj/vault-core/web-push/node';
            import { x } from '@other/pkg';
            import { none } from '@kjgryboski/vault-core';
            export type { Flag as OK } from '@kj/vault-core';
        """)
        self.write("src/nothing.ts", "import { x } from 'third-party';")
        consumer = self.report(cmd="graph")
        self.assertNotIn("package_exports", consumer)
        self.assertNotIn("external_pkg_symbols", consumer["nodes"]["files"]["src/nothing.ts"])
        self.assertEqual(consumer["nodes"]["files"]["src/code.ts"]["external_pkg_symbols"], {
            "@kj/vault-core": ["Flag", "alias", "default", "use"],
            "@kj/vault-core/markdown": ["m519"],
            "@kj/vault-core/web-push/node": ["*"],
        })
        self.assertEqual(self.report()["contract_checks"]["vault_core"]["unchecked"], 6)
        direct = self.report("--provider-root", provider)
        self.cache_graph(graph)
        offline = self.report()
        for result in (offline, direct):
            self.assertEqual(result["errors"], 0)
            self.assertEqual(result["contract_checks"]["vault_core"]["checked"], 6)
        self.assertEqual(offline["contract_checks"]["vault_core"]["source"], "ci-cache")
        self.write("src/code.ts", """
            import { m520 as missing } from '@kj/vault-core/markdown';
            export * from '@kj/vault-core/removed';
        """)
        result = self.report("--strict-exit", rc=1)
        self.assertEqual({f["reason"] for f in result["findings"]}, {"symbol_not_exported", "subpath_not_exported"})
        self.assertEqual(self.diff("src/code.ts")["review_tier"], "protected_two_family")

    def test_type_contracts_in_declarations_and_module_variants(self):
        provider = self.provider()
        self.write("src/types.d.mts", "export {type Flag as FlagType} from '@kj/vault-core';")
        self.write("src/types.d.cts", "export type T = import('@kj/vault-core').Flag;")
        self.write("src/types.d.ts", "export type T = typeof import('@kj/vault-core/web-push/node');")
        self.write("src/main.mts", "import { m519 } from '@kj/vault-core/markdown';")
        self.write("src/main.cts", "export { push } from '@kj/vault-core/web-push/node';")
        files = self.report(cmd="graph")["nodes"]["files"]
        for ext in ("ts", "mts", "cts"):
            node = files["src/types.d." + ext]
            self.assertFalse(node.get("imports"))
            self.assertEqual(list(node["external_pkg_symbols"].values()), [["*" if ext == "ts" else "Flag"]])
        report = self.report("--provider-root", provider, "--strict-exit")
        self.assertEqual(report["contract_checks"]["vault_core"]["checked"], 5)

    def test_resolvable_dynamic_bindings_and_wrapper_request_methods(self):
        provider = self.provider()
        self.write("openapi.yaml", "paths:\n  /v1/items:\n    patch: {}\n")
        self.write("src/client.ts", """
            const {m519: late} = await import("@kj/vault-core/markdown");
            const {push} = require("@kj/vault-core/web-push/node");
            requestJson(auth, "/v1/items", {method: "PATCH"});
            requestJson(auth, "/v1/items");
        """)
        graph = self.report(cmd="graph")
        self.assertEqual(graph["nodes"]["files"]["src/client.ts"]["external_pkg_symbols"], {
            "@kj/vault-core/markdown": ["m519"], "@kj/vault-core/web-push/node": ["push"],
        })
        self.assertEqual([c["method"] for c in graph["client_route_calls"]], ["PATCH", None])
        self.assertEqual(self.report("--strict-exit", "--provider-root", provider)["errors"], 0)
        self.write("src/client.ts", """
            const {typo: late} = await import("@kj/vault-core/markdown");
            requestJson(auth, "/v1/items", {method: "PUT"});
        """)
        rows = self.report("--strict-exit", "--provider-root", provider, rc=1)["findings"]
        self.assertEqual({r["reason"] for r in rows}, {"symbol_not_exported", "method_not_in_openapi"})

    def test_offline_provider_alias_and_cleanroom_validation(self):
        provider = self.provider()
        self.cache_graph({**self.report(cmd="graph", root=provider), "repo": "shared"})
        topo = self.write("topology.json", '{"providers":{"@kj/vault-core":"shared"}}')
        self.write("client.ts", "import { m519 } from '@kj/vault-core/markdown';")
        self.assertEqual(self.report("--topology", topo)["contract_checks"]["vault_core"]["checked"], 1)
        for token in ("ledgercheck", "lcui", "fliff-kalshi-tracker"):
            self.write("topology.json", json.dumps({"providers": {"@kj/vault-core": token}}))
            for cmd in ("invariants", "diff-impact"):
                result = self.cli(cmd, "--topology", topo, "--files", "README.md", rc=2)
                self.assertIn("refused", result.stderr)
        subprocess.run(["git", "init", "-q", provider], check=True, env=self.env)
        subprocess.run(["git", "-C", provider, "remote", "add", "origin", "https://example.org/lcui.git"],
                       check=True, env=self.env)
        self.assertIn("refused", self.cli("invariants", "--provider-root", provider, rc=2).stderr)

    def test_impact_is_exact_by_subpath_and_reexport_source(self):
        provider = self.provider()
        self.write("src/cl.ts", """
            import { use, alias, Flag } from '@kj/vault-core';
            import { m13 } from '@kj/vault-core/markdown';
        """)
        self.cache_graph(self.report(cmd="graph"))
        for path, name, sub in [
            ("src/child.ts", "use", "."), ("src/other.ts", "alias", "."),
            ("src/flags.ts", "Flag", "."), ("src/markdown.ts", "m13", "./markdown"),
        ]:
            result = self.diff(path, root=provider)
            self.assertEqual(result["review_tier"], "protected_two_family")
            self.assertIn("cross_repo_contract", result["review_reasons"])
            self.assertEqual(result["impacted_package_consumers"], [
                {"repo": "vaultdash", "file": "src/cl.ts", "subpath": sub, "symbol": name},
            ])
        self.assertEqual(self.diff("src/unused.ts", root=provider)["review_tier"], "standard")

    def test_call_methods_same_file_helpers_and_query_suffixes(self):
        self.write("api/openapi/openapi.yaml", """
openapi: 3.0.0
paths:
  /v1/facilities/{id}/orders:
    get: {}
    post: {}
  /v1/facilities/{id}/orders/{orderID}:
    patch:
      responses: {}
  /healthz:
    get: {}
""")
        self.write("src/client.ts", """function base(id: string, sub: string) {
  return `/v1/facilities/${enc(id)}${sub}`;
}
client.GET(base(f, "/orders"));
fetch(base(f, `/orders/${id}`), {method: 'patch'});
client.POST("/v1/facilities/{facilityID}/orders");
fetch("/healthz?probe=true");
fetch("/v2/external");
fetch("/v10/external");
fetch("/healthz-archive");
const prose = '/v1/not-a-call';
""" + "\n".join("client.GET(`/v1/facilities/${enc(f)}/orders/@VAR`);".replace("/@VAR", "${" + word + "}")
                       for word in ("qs", "query", "queryString", "search", "suffix", "params")))
        self.write("src/never.test.ts", "client.POST('/v1/no');")
        graph = self.report(cmd="graph")
        rows = graph["client_route_calls"]
        self.assertEqual(len(rows), 10, rows)
        self.assertEqual(rows[0], {"method": "GET", "path": "/v1/facilities/*/orders", "file": "src/client.ts", "line": 4})
        self.assertEqual(rows[1]["method"], "PATCH")
        self.assertTrue(all(r["path"] == "/v1/facilities/*/orders" for r in rows[4:]))
        self.assertEqual(self.report()["errors"], 0)
        self.write("src/bad.ts", """
            fetch("/v1/facilities/123/orders", {method:"PUT"});
            client.GET("/v1/facilities/123/nope");
        """)
        result = self.report("--files", "src/bad.ts")
        self.assertEqual(result["contract_checks"]["openapi"]["calls"], 2)
        self.assertEqual({r["reason"] for r in result["findings"]}, {"path_not_in_openapi", "method_not_in_openapi"})
        self.assertEqual(self.report("--files", "src/client.ts")["errors"], 0)
        self.assertEqual(self.report("--files", "api/openapi/openapi.yaml")["errors"], 2)

    def test_standalone_contract_fallback_and_review(self):
        import shutil
        import sys
        bindir = self.work / "python"
        bindir.mkdir()
        (bindir / "python3").symlink_to(sys.executable)
        (bindir / "git").symlink_to(shutil.which("git"))
        env = dict(self.env, PATH=str(bindir))
        provider = self.provider()
        spec = "api/openapi/openapi.yaml"
        self.write(spec, "paths:\n  /v1/items/{id}/parts:\n    get: {}\n")
        self.write("src/auth.ts", """
            import { m519 as late } from '@kj/vault-core/markdown';
            export type { Flag as Access } from '@kj/vault-core';
            const itemPath = (id: string, sub: string) => `/v1/items/${enc(id)}${sub}`;
            api.GET(itemPath(id, "/parts"));
            fetch(`/v1/items/${id}/parts${qs}`, {method: 'GET'});
        """)
        graph = self.report(cmd="graph", env=env)
        self.assertEqual(graph["stats"]["ts_parser"], "regex-fallback")
        self.assertEqual([row["path"] for row in graph["client_route_calls"]], ["/v1/items/*/parts"] * 2)
        data = self.report("--provider-root", provider, "--strict-exit", env=env)
        self.assertEqual(data["contract_checks"]["vault_core"]["checked"], 2)
        for path in (spec, "src/auth.ts"):
            change = self.diff(path, env=env)
            self.assertEqual(change["review_tier"], "protected_two_family")
            self.assertIn("cross_repo_contract", change["review_reasons"])

    def test_bound_paths_method_options_and_request_clients(self):
        self.write("openapi.json", json.dumps({"paths": {
            "/v1/items/{id}/one": {"get": {}}, "/v1/items/{id}/two": {"get": {}},
            "/v1/items/{id}": {"delete": {}}, "/readyz": {"get": {}}, "/healthz": {"get": {}},
        }}))
        self.write("src/client.ts", """
            const base = `/v1/items/${id}`;
            const method = "DELETE";
            fetch(base, {method});
            fetch(new URL(ok ? '/readyz' : '/healthz', origin));
            fetch(`${base}/one`);
        """)
        self.write("e2e/client.spec.mjs", """
            for (const suffix of ["one", "two"]) {
                const url = `${API_URL}/v1/items/${id}/${suffix}`;
                await request.get(url);
            }
            function send(path) { return request.post('/v1/items/' + id + path); }
            await page.route('/v1/fixture', () => {});
        """)
        rows = self.report(cmd="graph")["client_route_calls"]
        self.assertEqual(len(rows), 6, rows)
        self.assertEqual(sorted(row["method"] for row in rows), ["DELETE"] + ["GET"] * 5)
        self.assertEqual(self.report("--strict-exit")["errors"], 0)

    def test_openapi_and_consumer_incremental_edits(self):
        self.git("init", "-q")
        self.write("openapi.json", '{"paths":{"/v1/jobs":{"get":{}}}}')
        self.write("src/client.ts", "import { use } from '@kj/vault-core'; fetch('/v1/jobs');")
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        self.cache_graph(self.report(cmd="graph"))
        self.write("src/client.ts", "import { other } from '@kj/vault-core'; fetch('/v1/jobs',{method:'POST'});")
        for _ in range(2):
            data = self.report("--live", cmd="graph", cache=True)
            self.assertTrue(data["incremental_overlay"])
            self.assertEqual(data["client_route_calls"][0]["method"], "POST")
            self.assertEqual(data["nodes"]["files"]["src/client.ts"]["external_pkg_symbols"], {"@kj/vault-core": ["other"]})
        self.assertEqual(self.report("--live", cache=True)["errors"], 1)



class Mutants(Fixture):
    """Every mutation has a clean baseline and exactly one expected error."""

    def mutate(self, rel, before, after, rule, target, *args):
        self.write(rel, before)
        self.assertEqual(self.report("--strict-exit", *args)["findings"], [])
        self.write(rel, after)
        result = self.report("--strict-exit", *args, rc=1)
        self.assertEqual(result["errors"], 1)
        row, = result["findings"]
        self.assertEqual((row["severity"], row["rule"], row["target"]), ("error", rule, target))
        self.assertEqual(row["file"], rel)
        return row

    def test_M1_disabled_public_table(self):
        self.write("package.json", '{"name":"bookclub","dependencies":{"next":"16"}}')
        self.write("app/api/items/route.ts", "export const GET = () => db.auth.getUser();")
        sql = """CREATE TABLE items (id uuid);
                 REVOKE ALL ON TABLE items FROM PUBLIC;
                 GRANT SELECT ON TABLE items TO authenticated;
                 ALTER TABLE items ENABLE ROW LEVEL SECURITY;"""
        self.mutate(MIG, sql, sql.replace("ENABLE", "DISABLE"), "rls_disabled_exposed_table", "public.items")

    def test_M3_alter_write_check_to_tautology(self):
        sql = """CREATE TABLE items (owner uuid);
                 ALTER TABLE items ENABLE ROW LEVEL SECURITY;
                 CREATE POLICY edits ON items FOR UPDATE TO authenticated
                     USING (owner = auth.uid()) WITH CHECK (owner = auth.uid());"""
        self.mutate(MIG, sql, sql + "ALTER POLICY edits ON items WITH CHECK ((1 = 1));",
                    "permissive_rls_write", "public.items.edits")

    def test_M4_reset_empty_search_path(self):
        sql = """CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $$ SELECT 1 $$;
                 REVOKE EXECUTE ON FUNCTION f() FROM PUBLIC;"""
        self.mutate(MIG, sql, sql + "ALTER FUNCTION f() RESET search_path;",
                    "secdef_missing_search_path", "public.f()")

    def test_M5_restore_public_execute_after_replace(self):
        sql = """CREATE FUNCTION f(x float) RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $$ SELECT 1 $$;
                 REVOKE ALL ON FUNCTION f(double precision) FROM PUBLIC;
                 CREATE OR REPLACE FUNCTION f(x double precision) RETURNS int LANGUAGE sql
                     SECURITY DEFINER SET search_path = '' AS $$ SELECT 2 $$;"""
        self.mutate(MIG, sql, sql + "GRANT EXECUTE ON FUNCTION f(float8) TO PUBLIC;",
                    "secdef_public_execute", "public.f(double precision)")

    def test_M6_remove_delete_method_guard(self):
        code = """export async function GET() { return db.auth.getUser(); }
                  export async function DELETE() { await db.auth.getClaims(); return remove(); }"""
        rel = "app/api/profile/route.ts"
        row = self.mutate(rel, code, code.replace("await db.auth.getClaims();", ""),
                          "route_unguarded_method", "/api/profile")
        self.assertEqual(row["methods"], ["DELETE"])
        self.assertEqual(self.diff(rel)["review_tier"], "protected_two_family")

    def provider(self):
        root = self.work / "vault-core"
        self.write("package.json", '{"name":"@kj/vault-core","exports":{"./parse":"./src/p.ts"}}', root)
        self.write("src/p.ts", "export const parse = String;", root)
        return root

    def test_M7_missing_reexported_symbol(self):
        code = "export {parse as read} from '@kj/vault-core/parse';"
        row = self.mutate("src/lib.ts", code, code.replace("parse as", "parseOld as"), "vault_core_symbol_drift",
                          "src/lib.ts:@kj/vault-core/parse#parseOld", "--provider-root", self.provider())
        self.assertEqual(row["reason"], "symbol_not_exported")

    def test_M8_missing_package_subpath(self):
        code = "import { parse } from '@kj/vault-core/parse';"
        row = self.mutate("src/lib.ts", code, code.replace("/parse", "/old"), "vault_core_symbol_drift",
                          "src/lib.ts:@kj/vault-core/old#parse", "--provider-root", self.provider())
        self.assertEqual(row["reason"], "subpath_not_exported")

    def test_M9_client_path_typo(self):
        self.write("api/openapi/openapi.yaml", "paths:\n  /v1/items/{id}:\n    get: {}\n")
        code = "client.GET(`/v1/items/${id}${qs}`);"
        row = self.mutate("src/client.ts", code, code.replace("items", "itmes"), "openapi_client_route_drift",
                          "GET /v1/itmes/{param}")
        self.assertEqual(row["reason"], "path_not_in_openapi")

    def test_M10_fetch_method_drift(self):
        self.write("api/openapi/openapi.yaml", "paths:\n  /v1/items:\n    post: {}\n")
        code = 'fetch("/v1/items", {method:"POST"});'
        row = self.mutate("src/client.ts", code, code.replace("POST", "PUT"), "openapi_client_route_drift",
                          "PUT /v1/items")
        self.assertEqual(row["reason"], "method_not_in_openapi")
        self.assertEqual(row["declared_methods"], ["POST"])


class NegativeControls(Fixture):
    def clean(self, *args, warnings=0):
        data = self.report("--strict-exit", *args)
        self.assertEqual(data["errors"], 0, data["findings"])
        self.assertEqual(data["warnings"], warnings)
        self.assertFalse(data["suppressed"])
        return data

    def test_N2_temporary_dropped_phantom_uncertain_and_other_dialects(self):
        self.write(MIG, """
            CREATE TEMP TABLE t (id int);
            CREATE TEMPORARY TABLE tmp AS SELECT 1;
            CREATE TABLE pg_temp.a (id int);
            CREATE TABLE a (id int);
            CREATE TABLE b (id int);
            DROP TABLE IF EXISTS a, b RESTRICT;
            DROP POLICY IF EXISTS retired ON public.unknown;
            CREATE TABLE maybe (id int);
            DO $$ BEGIN IF app_flag THEN ALTER TABLE maybe ENABLE ROW LEVEL SECURITY; END IF; END $$;
            CREATE TABLE private.hidden (id int);
            CREATE TABLE restricted (id int);
            REVOKE ALL ON restricted FROM PUBLIC;
            GRANT SELECT ON restricted TO service_role;
        """)
        self.write("apps/ui/drizzle/001.sql", "CREATE TABLE history (id int);")
        self.write("apps/stats/package.json", '{"dependencies":{"duckdb":"1"}}')
        self.write("apps/stats/data.sql", "CREATE TABLE events (id int);")
        tables = self.report(cmd="graph")["nodes"]["sql_tables"]
        self.assertEqual(set(tables), {"public.maybe", "public.unknown", "private.hidden", "public.restricted",
                                       "duckdb.events", "sqlite.history"})
        self.assertTrue(tables["public.maybe"]["rls_uncertain"])
        self.clean()

    def test_N4_catalog_reads_restrictive_writes_and_internal_roles(self):
        self.write(MIG, """
            CREATE TABLE items (id int);
            ALTER TABLE items ENABLE ROW LEVEL SECURITY;
            CREATE POLICY reads ON items FOR SELECT USING (true);
            CREATE POLICY restrictive ON items AS RESTRICTIVE FOR ALL TO anon USING (true) WITH CHECK (true);
            CREATE POLICY internal ON items FOR INSERT TO service_role, vaultdash_permission_mutator WITH CHECK (true);
            CREATE POLICY owner ON items FOR UPDATE TO postgres, komplex_super_owner USING (1=1);
            CREATE POLICY guarded ON items FOR ALL TO authenticated USING (true AND id > 0);
            CREATE POLICY removed ON items USING (true);
            DROP POLICY removed ON items;
        """)
        self.assertEqual(len(self.report(cmd="graph")["nodes"]["sql_tables"]["public.items"]["policies"]), 5)
        self.clean()

    def test_N5_secdef_trigger_private_dropped_invoker_and_defaults(self):
        self.write(MIG, """
            CREATE FUNCTION tr() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path='' AS $$ BEGIN END $$;
            CREATE FUNCTION et() RETURNS event_trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path='' AS $$ BEGIN END $$;
            CREATE FUNCTION private.f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path='' AS $$ SELECT 1 $$;
            CREATE FUNCTION public.g() RETURNS int LANGUAGE sql SECURITY INVOKER AS $$ SELECT 1 $$;
            CREATE FUNCTION public.h() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;
            DROP FUNCTION public.h();
            ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
            CREATE FUNCTION public.new() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path='' AS $$ SELECT 2 $$;
        """)
        self.assertEqual(len(self.report(cmd="graph")["nodes"]["sql_rpcs"]), 5)
        self.clean()

    def test_N6_explicit_public_and_unclassified_warn_only(self):
        self.write("package.json", '{"name":"vaultdash","dependencies":{"next":"16"}}')
        self.write("app/api/public/route.ts", "// route-auth: public\nexport function GET() {return 0}")
        self.write("app/api/todo/route.ts", "export function GET() {return 1}")
        row, = self.clean(warnings=1)["findings"]
        self.assertEqual((row["severity"], row["rule"], row["target"]), ("warn", "route_unclassified_auth", "/api/todo"))

    def test_N7_late_export_alias_namespace_and_unrelated_packages(self):
        provider = self.work / "vault-core"
        self.write("package.json", '{"name":"@kj/vault-core","exports":{"./markdown":"./dist/markdown.js"}}', provider)
        self.write("src/markdown.ts", "\n".join([f"export const s{i} = 1;" for i in range(512)] +
                                               ["export * from './other';", "export const parse = 1;"]), provider)
        self.write("src/other.ts", "export type Options = {};", provider)
        self.write("src/client.ts", """
            import { parse as fromMarkdown, type Options } from '@kj/vault-core/markdown';
            export * from '@kj/vault-core/markdown';
            import { unrelated } from '@vendor/other';
        """)
        data = self.clean("--provider-root", provider)
        self.assertEqual(data["contract_checks"]["vault_core"]["checked"], 3)

    def test_N8_query_helpers_and_prefix_boundaries(self):
        self.write("api/openapi/openapi.yaml", "paths:\n  /v1/stores/{id}/items:\n    get: {}\n")
        self.write("src/client.ts", """
            const store = (id, path) => `/v1/stores/${enc(id)}${path}`;
            client.GET(store(id, "/items"));
            fetch(`/v1/stores/${id}/items${queryString}`);
            client.GET("/v1/stores/{storeID}/items?limit=1");
            fetch("/v11/omitted");
            fetch("/v1beta/omitted");
            // fetch("/v1/comment");
        """)
        data = self.clean()
        self.assertEqual(data["contract_checks"]["openapi"]["calls"], 3)
