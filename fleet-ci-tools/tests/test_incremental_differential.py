"""Round 2 golden comparisons on synthetic checkouts, seed 20261229.

Each eligible case makes one genuine --no-cache graph, one CI overlay and one
immutable SQLite index. Reuse the two materialized graphs for the eight queries
so the oracle does not launch eight identical TypeScript and SQL cold scans.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
from unittest import mock

from test_maps_v250 import RepoCase, ROUTES, maps

SEED = 20261229
ROUTE = "src/app/api/items/route.ts"
OTHER_ROUTE = "src/app/api/other/route.ts"
SERVICE = "src/services/inner.ts"
MIGRATION = "supabase/migrations/001.sql"
PROVENANCE = {"hydrated_from_ci", "hydrated_sha", "hydrated_base_sha", "incremental_overlay", "incremental_dirty_count"}
COMMANDS = ("slice", "blast-radius", "tests-for", "pack", "health", "risk-rank", "diff-impact", "env-audit")


def normalize_graph(graph):
    """Remove only the five CI transport fields. Keep all stats, facts and edge order."""
    return {key: value for key, value in graph.items() if key not in PROVENANCE}


def fixture():
    files = {
        ".gitignore": ".env*\n.vercel/\n..gitignore.*.replaced\nignored/\nsrc/ignored/\n",
        "package.json": '{"name":"demo","dependencies":{"next":"16","vitest":"4"}}',
        "tsconfig.json": '{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"]}}}',
        "go.mod": "module example.org/demo\n",
        "vercel.json": '{"crons":[{"path":"/api/items","schedule":"0 7 * * *"}]}',
        "CLAUDE.md": "Read the local contract.\n",
        "src/lib/AGENTS.md": "Helpers.\n",
        f"src/lib/financial/{maps.CLEANROOM_TOKENS[0]}-consumer/pin.json": "{}",
        "src/lib/x.ts": "export const x = 9 + 1;\n",
        "src/lib/y.ts": "import { x } from './x';\nexport const y = x + 2;\nvoid process.env.API_REGION;\n",
        "src/lib/unresolved.ts": "import { late } from './late';\nexport const v = late();\n",
        "src/lib/a.ts": "export type A = string;\n",
        "src/lib/b.ts": "import type { A } from './a';\nexport type B = A;\n",
        "src/consumer.js": "import { y } from './lib/y';\nexport function render(){return y;}\n",
        "src/client.tsx": "export const refresh = () => fetch('/api/items');\n",
        "src/actions.ts": "'use server';\nexport async function sync(){requireAdmin(); return db.rpc('read_items');}\n",
        ROUTE: "import { lookup } from '../../../services/outer';\n"
               "export async function GET(){requireAdmin(); return lookup();}\n",
        OTHER_ROUTE: "export { view as GET } from '../../../../lib/access';\n",
        "lib/access.ts": "export async function view(){return db.from('items').select('*');}\n",
        "src/services/outer.ts": "import { list } from './inner';\nexport function lookup(){return list();}\n",
        SERVICE: "export function list(){return db.from('items').select('*');}\n",
        "pkg/a.go": "package pkg\nfunc Start() int {return 1}\n",
        "pkg/b.go": "package pkg\nfunc hidden() int {return 2}\n",
        "pkg/pkg_test.go": "package pkg\nfunc TestWork(){Start(); hidden(); changed()}\n",
        "tools/__init__.py": "",
        "tools/base.py": "def increment(value):\n    return value + 1\n",
        "tools/view.py": "from tools.base import increment\nresult = increment(1)\n",
        "tests/test_view.py": "from tools.view import result\nassert result\n",
        "tests/x.test.ts": "import { x } from '../src/lib/x';\nconsole.log(x);\n",
        "tests/route.test.ts": "fetch('/api/items');\n",
        MIGRATION: (
            "create table public.items(id int);\ncreate table public.tags(id int);\n"
            "create function public.read_items() returns int language sql as "
            "$$ select count(*)::int from public.items; $$;\n"
        ),
    }
    for i in range(25):
        files[f"src/batch/v{i}.ts"] = f"export const v{i} = {i};\n"
    return files


FIXTURE = fixture()
# Each case has its own worktree, refs, cache files and writable artifact.
# Only reuse the pristine serialized base when Git and the parser both match.
_BASES: dict[tuple[str, str], str] = {}


class GoldenRepo(RepoCase):
    parser = "regex-fallback"

    def setUp(self):
        super().setUp()
        if self.parser == "regex-fallback":
            # Exercise the real no-Node branch without replacing any parser or query.
            tools = self.home / "path"
            tools.mkdir()
            (tools / "git").symlink_to(shutil.which("git"))
            (tools / "python3").symlink_to(sys.executable)
            os.environ["PATH"] = str(tools)
        for name, content in FIXTURE.items():
            self.write(name, content)
        stamp = "2026-12-29T12:00:00+0000"
        with mock.patch.dict(os.environ, GIT_AUTHOR_DATE=stamp, GIT_COMMITTER_DATE=stamp):
            self.sha = self.commit()
        key = self.sha, self.parser
        if key not in _BASES:
            graph = self.graph("--no-cache")
            self.assertFalse(graph["incomplete"], graph["errors"])
            self.assertEqual(graph["stats"]["ts_parser"], self.parser)
            self.assertEqual(graph["stats"]["api_routes"], 2)
            self.assertIn("public.items", graph["nodes"]["sql_tables"])
            _BASES[key] = json.dumps(graph)
        self.base = json.loads(_BASES[key])
        self.assertIsNotNone(maps._ci_cache_save("demo", self.sha, self.base))

    def command(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(maps.main([*args, "--root", str(self.root), "--json"]), 0)
        return json.loads(out.getvalue())

    def graph(self, flag):
        return self.command("graph", flag)

    def stage(self, name, text):
        self.write(name, text)
        self.git("add", "--", name)

    def assert_same(self, left, right, path="graph"):
        """Fail at the first divergent key, with a small, reproducible diff."""
        if type(left) is not type(right):
            self.fail(f"{path}: {type(left)} != {type(right)}")
        if isinstance(left, dict):
            self.assertSetEqual(set(left), set(right), path)
            for k in left:
                self.assert_same(left[k], right[k], path + "." + k)
        elif isinstance(left, list):
            self.assertEqual(len(left), len(right), path)
            for i, (a, b) in enumerate(zip(left, right)):
                self.assert_same(a, b, f"{path}[{i}]")
        else:
            self.assertEqual(left, right, path)

    def oracle(self, changed, target, sql):
        # A fresh process cannot borrow builders compiled while seeding the CI graph.
        incremental = self.cli("graph", "--live")
        self.assertTrue(incremental.get("incremental_overlay"), incremental.get("errors"))
        self.assertTrue(incremental["hydrated_from_ci"])
        self.assertEqual(incremental["hydrated_base_sha"], self.sha)
        self.assertEqual(incremental["hydrated_sha"], self.sha)
        self.assertEqual(incremental["incremental_dirty_count"], len(changed))
        cold = self.graph("--no-cache")
        self.assertFalse(cold["incomplete"], cold["errors"])
        self.assertEqual(cold["stats"]["ts_parser"], self.parser)
        self.assertFalse(PROVENANCE.intersection(cold))
        self.assert_same(normalize_graph(incremental), normalize_graph(cold))
        # Replay the compact JSON delta without re-parsing a single source.
        with mock.patch.object(maps, "_extract_code_graph", side_effect=AssertionError("unexpected reparse")):
            self.assert_same(self.graph("--live"), incremental, "replay")

        state = maps._collect_git_state(self.root, maps.check_cleanroom(self.root))
        fp = maps._compute_live_fingerprint(self.root, "graph", "full", "", state)
        self.assertIsNotNone(fp)
        path = maps._save_sqlite_index(incremental, fp, self.root)
        self.assertIsNotNone(path)
        self.assertEqual(path.name, f"graph-idx-live-{fp[:24]}.sqlite")
        diff = sorted(changed) or [ROUTE]
        for cmd in COMMANDS:
            with self.subTest(query=cmd):
                args = argparse.Namespace(json=True, strict_exit=True, hops=2, top=200, budget=4000,
                                          markdown=False, step_summary=None, cmd=False,
                                          env_plan={"demo": {"API_REGION", "RETIRED_KEY"}},
                                          target=sql if cmd == "blast-radius" else target,
                                          targets=[target, sql, "/api/other"])
                paths = diff if cmd == "diff-impact" else None

                def run(graph):
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        if graph is None:
                            # A miss returns None. A silent JSON fallback cannot pass this oracle.
                            rc = maps._run_indexed_query(cmd, args, self.root, state, fp, paths)
                        else:
                            rc = maps._run_graph_query(cmd, args, self.root, graph, False, paths)
                    self.assertEqual(rc, 0)
                    answer = json.loads(out.getvalue())
                    # Transport metadata is tested independently. Compare every payload field.
                    self.assertIs(answer.pop("cache_hit"), graph is None)
                    return answer

                expected = run(cold)
                self.assert_same(run(incremental), expected, cmd + ".memory")
                self.assert_same(run(None), expected, cmd + ".sqlite")


class EligibleEdits:
    """Common mutations under both parsers plus targeted parser cases."""

    def edit(self, rel, contents, sql="items"):
        self.write(rel, contents)
        self.oracle({rel}, rel, sql)

    def test_ts_body(self):
        self.edit("src/lib/x.ts", "export const x = 344 - 3;\n")

    def test_ts_environment_key_only(self):
        path = "src/lib/y.ts"
        self.edit(path, FIXTURE[path].replace("API_REGION", "NEW_REGION"))

    def test_js_body(self):
        self.edit("src/consumer.js", "import { y } from './lib/y';\nexport function render(){return y + 1;}\n")

    def test_go_private_function_and_same_package_test(self):
        self.edit("pkg/b.go", "package pkg\nfunc changed() int {return 8}\n")

    def test_py_body_and_import(self):
        self.edit("tools/base.py", "from tools.view import result\ndef increment(value):\n    return value + result\n")

    def test_change_runtime_import(self):
        self.edit("src/consumer.js", "import { x } from './lib/x';\nexport function render(){return x;}\n")

    def test_type_only_cycle(self):
        self.edit("src/lib/a.ts", "import type { B } from './b';\nexport type A = { child: B };\n")

    def test_runtime_cycle(self):
        self.edit("src/lib/x.ts", "import { y } from './y';\nexport const x = y + 1;\n")

    def test_export_surface(self):
        self.edit("src/lib/x.ts", "".join(f"export const x{i} = {i};\n" for i in range(12)))

    def test_staged_add_resolves_pending_import(self):
        path = "src/lib/late.ts"
        self.stage(path, "export function late(){return 1;}\n")
        self.oracle({path}, "src/lib/unresolved.ts", "public.items")

    def test_delete_with_importers_and_tests(self):
        path = "src/lib/x.ts"
        (self.root / path).unlink()
        self.oracle({path}, "src/lib/y.ts", "tags")

    def test_git_mv(self):
        old, new = "src/lib/y.ts", "src/lib/moved.ts"
        self.git("mv", old, new)
        self.oracle({old, new}, new, "read_items")

    def test_ui_fetch_and_route_tests(self):
        client, test = "src/client.tsx", "tests/route.test.ts"
        self.write(client, "export const refresh = () => fetch('/api/other');\n")
        self.write(test, "fetch('/api/other');\n")
        self.oracle({client, test}, "/api/other", "items")

    def test_existing_route_methods_and_rpc(self):
        self.edit(ROUTE, "export async function POST(){return db.rpc('read_items');}\n", "public.read_items()")

    def test_service_sql_cone(self):
        self.edit(SERVICE, "export function list(){return db.from('tags').select('*');}\n", "tags")

    def batch(self, size):
        rng = random.Random(SEED)
        paths = rng.sample(sorted(p for p in FIXTURE if p.startswith("src/batch/")), size - 4)
        for i, path in enumerate(paths):
            source = f"export const {Path(path).stem} = {rng.randrange(100, 10000)};\n"
            if i % 3 == 0:
                source = "import { y } from '../lib/y';\n" + source
            self.write(path, source)
        edits = {
            "tools/view.py": "from tools.base import increment\ndef view(): return increment(32)\n",
            "pkg/b.go": "package pkg\nfunc changed() int {return 90}\n",
            "src/client.tsx": "export function view(){return fetch('/api/other')}\n",
            SERVICE: "export function list(){return db.rpc('read_items');}\n",
        }
        for path, body in edits.items():
            self.write(path, body)
        self.git("add", "--", *paths[::2])
        self.oracle(set(edits).union(paths), ROUTE, "read_items")

    def test_compound_five(self):
        self.batch(5)

    def test_compound_twenty_five(self):
        self.batch(25)


class ASTEdits(EligibleEdits, GoldenRepo):
    parser = "typescript-ast"

    def test_delegated_helper(self):
        self.edit("lib/access.ts", "export async function view(){requireAdmin(); return db.from('tags');}\n", "tags")

    def test_feature_branch_merge_base_plus_dirty(self):
        self.git("update-ref", "refs/remotes/origin/main", self.sha)
        self.git("switch", "-qc", "feature")
        self.write("src/lib/x.ts", "export const x = 42;\n")
        self.write("src/lib/late.ts", "export function late(){return 3;}\n")
        self.commit()
        self.write("tools/base.py", "def increment(value):\n    return value + 10\n")
        self.oracle({"src/lib/x.ts", "src/lib/late.ts", "tools/base.py"}, "src/lib/x.ts", "public.items")


class RegexEdits(EligibleEdits, GoldenRepo):
    def test_untracked_notes_and_ignored_local_clutter(self):
        self.write("notes/scratch.md", "local")
        for rel in (".env.local", ".vercel/project.json", "..gitignore.temporary.replaced"):
            self.write(rel, "local")
        self.oracle(set(), "src/lib/x.ts", "items")


class Fallbacks(GoldenRepo):
    """Fifteen invalidation, recovery and refusal scenarios with independent inputs."""

    def assert_cold(self):
        live = self.graph("--live")
        self.assertFalse(PROVENANCE.intersection(live), sorted(live))
        self.assert_same(live, self.graph("--no-cache"))

    def test_dependency_and_governance_basenames(self):
        names = (
            "package.json pnpm-lock.yaml pnpm-workspace.yaml package-lock.json yarn.lock go.mod go.sum "
            "Cargo.toml Cargo.lock vercel.json designs.json CLAUDE.md AGENTS.md ARCHITECTURE.md "
            "CONSTITUTION.md openapi.yaml openapi.yml openapi.json swagger.yaml swagger.json"
        )
        for name in names.split():
            self.assertTrue(maps._invalidates_graph("nested/" + name), name)
        self.write("src/lib/AGENTS.md", "Changed scope")
        self.assert_cold()

    def test_manifests_docs_migration_roots_and_workflows(self):
        paths = (
            ".codex/context-manifest.json", ".doc-hygiene.json", "docs/INDEX.md", "docs/repo-map.md",
            "docs/generated/REPO-MAP.md", "REPO-MAP.md", "src/lib/api-route-manifest.generated.ts",
            "src/lib/runtime-migration-catalog.generated.ts", "api/openapi/openapi.yaml", "api/SCHEMA_SNAPSHOT.sql",
            "supabase/migrations/note", "packages/migrate/change", "db/migrations/data", "api/schema/info",
            ".github/workflows/ci.yml",
        )
        for path in paths:
            self.assertTrue(maps._invalidates_graph(path), path)
        self.stage(".github/workflows/ci.yml", "name: check\n")
        self.assert_cold()

    def test_tsconfig_generated_types_and_sql(self):
        for path in ("tsconfig.json", "web/ui/tsconfig.shared.json", "lib/a.d.ts", "api/types/database.ts",
                     "src/types/openapi.gen.ts", "src/lib/a.generated.ts", "other/schema.sql"):
            self.assertTrue(maps._invalidates_graph(path), path)
        self.write(MIGRATION, FIXTURE[MIGRATION] + "create table public.extra(id int);\n")
        self.assert_cold()

    def test_dirty_reparse_and_sql_cone_limits(self):
        # A single deletion would require 51 importers. A service edit has
        # the same fan-out even though the parser batch has only one entry.
        paths = [f"src/fanout/f{i}.ts" for i in range(51)]
        for rel in paths:
            self.write(rel, "import { list } from '../services/inner';\nexport const q = () => list();\n")
        base = self.seed()
        self.assertGreater(len(base["nodes"]["files"][SERVICE]["imported_by"]), 50)
        self.write(SERVICE, "export function list(){return db.from('tags');}")
        self.assert_cold()
        (self.root / SERVICE).unlink()
        self.assert_cold()
        self.write(SERVICE, FIXTURE[SERVICE])
        for rel in paths:
            self.write(rel, "export const answer = 42;")
        self.assert_cold()

    def test_discovery_untracked_and_ignored(self):
        added = self.write("src/local.ts", "export const value = true;")
        self.assert_cold()
        added.unlink()
        self.write("src/ignored/local.ts", "'use server';\nexport async function added(){}")
        self.assertTrue(maps._has_gitignored_discovery_files(self.root))
        self.assert_cold()

    def test_module_shadow(self):
        self.stage("src/lib/x/index.ts", "export const x = 22;")
        self.assert_cold()

    def test_next_route_add_delete_and_url_mismatch(self):
        path = "src/app/api/new/route.ts"
        self.stage(path, "export function GET(){}")
        self.assert_cold()
        (self.root / path).unlink()
        self.git("add", "-A")
        (self.root / ROUTE).unlink()
        self.assert_cold()
        self.write(ROUTE, "export async function POST(){return 1}")
        for row in self.base["nodes"]["routes"]:
            if row["file"] == ROUTE:
                row["route"] = "/api/old"
        self.assertIsNotNone(maps._ci_cache_save("demo", self.sha, self.base))
        self.assert_cold()

    def test_server_action_membership_and_directives(self):
        plain, action = "src/lib/x.ts", "src/actions.ts"
        self.write(plain, "'use server';\nexport async function x(){}")
        self.assert_cold()
        self.write(plain, FIXTURE[plain])
        self.write(action, "export async function sync(){}")
        self.assert_cold()
        (self.root / action).unlink()
        self.assert_cold()
        self.write(action, FIXTURE[action])
        self.stage("src/new-action.ts", "'use server';\nexport async function y(){}")
        self.assert_cold()

    def test_go_representative_and_route_handlers(self):
        first = "pkg/a.go"
        (self.root / first).unlink()
        self.assert_cold()
        self.write(first, FIXTURE[first])
        self.stage("pkg/aa0.go", "package pkg\nfunc handleReport(){}")
        self.assert_cold()
        (self.root / "pkg/aa0.go").unlink()
        self.git("add", "-A")
        self.stage("pkg/0.go", "package pkg\nfunc First(){}")
        self.assert_cold()
        self.assertTrue(maps._invalidates_graph("api/httpapi/claims.go"))
        self.assertTrue(maps._invalidates_graph("api/openapi/paths.yaml"))

    def test_turso_drizzle_schema_change(self):
        schema = "src/db/catalog-schema.ts"
        self.write(schema, 'export const notes = sqliteTable("notes", { id: text("id") });\n')
        base = self.seed()
        self.assertEqual(base["nodes"]["sql_tables"]["sqlite.notes"]["file"], schema)
        self.write(schema, 'export const tags = sqliteTable("tags", { id: text("id") });\n')
        self.assert_cold()

    def test_type_change_and_unmerged_index(self):
        path = "src/lib/x.ts"
        changed = self.root / path
        changed.unlink()
        changed.symlink_to("y.ts")
        self.assertIsNone(maps._tracked_delta(maps._collect_git_state(self.root), self.sha))
        self.assert_cold()
        changed.unlink()
        self.write(path, FIXTURE[path])
        # Install the three conflict stages directly in the disposable fixture.
        entries = [f"0 {'0' * 40}\t{path}"]
        for stage, rel in enumerate((path, "src/lib/y.ts", "src/lib/a.ts"), 1):
            oid = self.git("rev-parse", f"HEAD:{rel}")
            entries.append(f"100644 {oid} {stage}\t{path}")
        subprocess.run(["git", "-C", str(self.root), "update-index", "--index-info"],
                       input="\n".join(entries) + "\n", text=True, check=True)
        state = maps._collect_git_state(self.root)
        self.assertIn(("UU", path, None), state.changes)
        self.assertIsNone(maps._tracked_delta(state, self.sha))
        self.assert_cold()

    def test_incomplete_truncated_partial_parser_and_caps(self):
        self.write("src/lib/y.ts", "export const y = 11;")
        state = maps._collect_git_state(self.root)
        fp = maps._compute_live_fingerprint(self.root, "graph", "full", "", state)
        for field, value in (("truncated_files", 1), ("skipped_large_files", 1),
                             ("ts_parser", "typescript-ast"), ("ts_parser", "partial-regex-fallback")):
            with self.subTest(field=field, value=value):
                graph = {**self.base, "stats": {**self.base["stats"], field: value}}
                self.assertIsNotNone(maps._ci_cache_save("demo", self.sha, graph))
                self.assertIsNone(maps._try_hydrated_graph(self.root, fp, state))
        maps._ci_cache_save("demo", self.sha, {**self.base, "incomplete": True})
        self.assertIsNone(maps._try_hydrated_graph(self.root, fp, state))
        maps._ci_cache_save("demo", self.sha, self.base)
        with mock.patch.dict(os.environ, FLEET_REPO_MAP_TS_MAX_FILES="2"):
            self.assertIsNone(maps._try_hydrated_graph(self.root, fp, state))

    def test_corrupt_sqlite_falls_back_to_json(self):
        original = self.command("slice", "/api/items")
        path, = (self.home / "cache/fleet-repo-map").glob("graph-idx-ci-*.sqlite")
        path.write_bytes(b"truncated")
        diagnostic = io.StringIO()
        with contextlib.redirect_stderr(diagnostic):
            self.assertEqual(self.command("slice", "/api/items"), original)
        self.assertEqual(diagnostic.getvalue(), "")
        self.assertTrue(path.read_bytes().startswith(b"SQLite format 3\0"))

        # No cached patch may be replayed against a replaced or evicted CI base.
        self.write("src/lib/x.ts", "export const x = 320;")
        graph = self.graph("--live")
        self.assertTrue(graph["incremental_overlay"])
        fp = maps._compute_live_fingerprint(self.root, "graph", "full", "")
        altered = {**self.base, "design_catalog": {"total_designs": 2}}
        ci = maps._ci_cache_save("demo", self.sha, altered)
        self.assertIsNone(maps._live_cache_load(self.root, "graph", "full", "", fp))
        ci.rename(self.home / "evicted.gz")
        self.assert_cold()

    def test_no_cache_bypasses_all_indexes(self):
        warm = self.command("health")
        self.assertTrue(warm.pop("cache_hit"))
        directory = self.home / "cache/fleet-repo-map"
        before = {p.name: p.stat().st_mtime_ns for p in directory.iterdir()}
        self.assertTrue(any(p.endswith(".sqlite") for p in before))
        with mock.patch.object(maps.sqlite3, "connect", side_effect=AssertionError("SQLite opened")), \
             mock.patch.object(maps, "_live_cache_load", side_effect=AssertionError("live read")), \
             mock.patch.object(maps, "_ci_cache_load", side_effect=AssertionError("CI read")):
            cold = self.command("health", "--no-cache")
        self.assertFalse(cold.pop("cache_hit"))
        self.assert_same(warm, cold)
        self.assertEqual(before, {p.name: p.stat().st_mtime_ns for p in directory.iterdir()})

    def test_symlink_refusal_even_with_warm_caches(self):
        self.assertTrue(self.command("health")["cache_hit"])
        link = self.root / "src/refuse"
        for token in maps.CLEANROOM_TOKENS:
            with self.subTest(token=token):
                link.symlink_to(self.home / token)
                try:
                    self.cli("health", rc=2)
                    self.cli("graph", "--no-cache", rc=2)
                    self.cli("analyze-files", "--files-from", "-", tool=ROUTES, stdin=b"src/refuse/route.ts\0", rc=2)
                finally:
                    link.unlink()

        # The bounded entry point must still inspect environment paths and all
        # Git remotes, even when every requested file is a safe tracked route.
        def verify_guards():
            self.cli("analyze-files", "--files-from", "-", tool=ROUTES, stdin=os.fsencode(ROUTE) + b"\0", rc=2)
            for args in (("health",), ("risk-rank",), ("slice", ROUTE), ("blast-radius", "items"),
                         ("tests-for", ROUTE), ("pack", ROUTE), ("brief", ROUTE), ("diff-impact", "--files", ROUTE)):
                self.cli(*args, rc=2)

        with mock.patch.dict(os.environ, TSGO_LSP_ROOT=str(self.home / maps.CLEANROOM_TOKENS[1])):
            verify_guards()
        self.git("config", "remote.secondary.url", f"https://example.invalid/{maps.CLEANROOM_TOKENS[2]}.git")
        verify_guards()
