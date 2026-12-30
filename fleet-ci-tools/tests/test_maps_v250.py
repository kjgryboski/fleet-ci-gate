"""Cache, incremental and surgical route contracts for Maps 2.5."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

BIN = Path(__file__).resolve().parents[1] / "bin"
TOOL = BIN / "fleet-repo-map"
ROUTES = BIN / "route-auth-map"


def load_tool():
    loader = importlib.machinery.SourceFileLoader("maps_v250", str(TOOL))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


maps = load_tool()


class RepoCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.root = self.home / "demo"
        self.root.mkdir()
        env = mock.patch.dict(os.environ, {
            "FLEET_REPO_MAP_CACHE_DIR": str(self.home / "cache"),
            "FLEET_REPO_MAP_STATE_DIR": str(self.home / "state"),
            "XDG_RUNTIME_DIR": str(self.home / "xdg"),
        })
        env.start()
        self.addCleanup(env.stop)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.com")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], text=True).strip()

    def write(self, path, text=""):
        dest = self.root / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
        return dest

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def seed(self):
        self.sha = self.commit()
        graph, hit = maps.build_repo_graph(self.root, no_cache=True)
        self.assertFalse(hit)
        self.assertFalse(graph["incomplete"], graph["errors"])
        self.assertIsNotNone(maps._ci_cache_save(graph["repo"], self.sha, graph))
        return graph

    def cli(self, *args, tool=TOOL, stdin=None, rc=0):
        result = subprocess.run([str(tool), *args, "--root", str(self.root), "--json"], input=stdin,
                                capture_output=True, timeout=20)
        self.assertEqual(result.returncode, rc, result.stderr)
        if rc == 2:
            self.assertEqual(result.stdout, b"")
            self.assertIn(b"refused", result.stderr)
            return None
        return json.loads(result.stdout)


class CacheDiscoveryTests(RepoCase):
    def test_tracked_non_link_and_ignored_local_clutter_allow_hydration(self):
        path = f"src/lib/financial/{maps.CLEANROOM_TOKENS[0]}-consumer/pin.json"
        self.write(path, "{}")
        self.write("src/util.ts", "export const value = 1;")
        clutter = [".env.local", ".vercel/project.json", ".supabase/project", "supabase/.temp/cli",
                   "supabase/apply-manifests/generated/a.json", "..gitignore.demo.replaced", "tmp/a", "logs/a",
                   "trace.log", "tsconfig.tsbuildinfo", ".playwright-mcp/console", ".claude/settings.json"]
        self.write(".gitignore", "\n".join(clutter) + "\n")
        self.seed()
        for rel in clutter:
            self.write(rel)
        self.assertFalse(maps._has_gitignored_discovery_files(self.root))
        graph = self.cli("graph", "--live")
        self.assertTrue(graph["hydrated_from_ci"])
        self.assertNotIn(path, graph["nodes"]["files"])
        self.assertTrue(self.cli("slice", "src/util.ts")["cache_hit"])
        self.assertTrue(self.cli("graph", "--live")["hydrated_from_ci"])

    def test_discovery_boundaries(self):
        for path in (*maps.DIRECT_DISCOVERY_EXACT, *maps.SQL_MIGRATION_ROOT_PREFIXES,
                     ".github/", ".github/workflows/ci.yml", "supabase/", "db/", "api/", "packages/",
                     "src/", ".codex/", "src/note", "apps/a/", "apps/a/src/lib/action.ts", "web/a/vercel.json",
                     "lib/helper.ts", "app/api/", f"misc/{maps.CLEANROOM_TOKENS[1]}/config"):
            self.assertTrue(maps._discovery_path(path), path)
        for path in ("src/__tests__/ignored.ts", "lib/__mocks__/", "apps/x/e2e-fixtures/route.ts",
                     "web/x/docs/guide.md", "apps/y/dist/app/file.ts", "web/x/node_modules/",
                     "docs/README.md", "supabase/apply-manifests/", "supabase/.temp/config", "tmp/t.log"):
            self.assertFalse(maps._discovery_path(path), path)

    def test_one_status_and_index_per_invocation(self):
        self.write("m.py", "def a(): pass")
        self.seed()
        self.write("m.py", "def b(): pass")
        log = self.home / "log"
        native = shutil.which("git")
        shim = self.home / "git"
        shim.write_text(f'#!/bin/sh\necho "$*" >> "{log}"\nexec "{native}" "$@"\n')
        shim.chmod(0o755)
        with mock.patch.dict(os.environ, {"PATH": f"{self.home}:{os.environ['PATH']}"}):
            self.cli("diff-impact", "--base", "HEAD")
        calls = log.read_text()
        self.assertEqual(calls.count(" status "), 1, calls)
        self.assertIn("-c core.trustctime=true status --porcelain=v1 -z -uall", calls)
        self.assertEqual(calls.count(" ls-files "), 1, calls)


class AnalyzeFilesTests(RepoCase):
    def test_helpers_actions_and_delegated_routes_match_audit_without_walk(self):
        route = "src/app/api/status/route.ts"
        action = "src/actions.ts"
        self.write("lib/access.ts", "export async function show() { requireAdmin(); return db.from('flight'); }")
        self.write("src/app/api/source/route.ts", "export { show as GET } from '../../../../lib/access';")
        self.write(route, "export { GET } from '../source/route';")
        self.write(action, "'use server'; export async function job() { return db.rpc('fly'); }")
        self.write("src/app/api/unrelated/route.ts", "export async function GET() {}")
        audit = self.cli("audit", "--no-cache", tool=ROUTES)
        names = {route, action, "src/app/api/source/route.ts"}
        expected = [row for row in audit["items"] if row["file"] in names]
        self.assertEqual(len(expected), 3)
        self.assertIn("flight", next(r["tables"] for r in expected if "source" in r["file"]))
        # An unrelated symlink would refuse a full audit. The bounded analyzer never visits it.
        (self.root / "src/unrelated").symlink_to(self.home / maps.CLEANROOM_TOKENS[0])
        res = self.cli("analyze-files", "--files-from", "-", tool=ROUTES,
                       stdin=b"".join(os.fsencode(n) + b"\0" for n in names))
        self.assertFalse(res["incomplete"], res)
        self.assertEqual(res["items"], expected)
        delegated = self.cli("analyze-files", "--files-from", "-", tool=ROUTES, stdin=os.fsencode(route) + b"\0")
        self.assertEqual(delegated["items"], [r for r in expected if r["file"] == route])

    def test_refuses_unsafe_inputs_before_output(self):
        self.write("src/app/api/ok/route.ts", "export function GET() {}")
        (self.root / "src/other").symlink_to(self.home / maps.CLEANROOM_TOKENS[0])
        for raw in (b"/tmp/test.ts\0", b"src/../tmp.ts\0", b"src/other/file.ts\0", b"unterminated",
                    os.fsencode(maps.CLEANROOM_TOKENS[1]) + b".ts\0",
                    b"".join(f"src/{i}.ts\0".encode() for i in range(51))):
            with self.subTest(raw=raw):
                self.cli("analyze-files", "--files-from", "-", tool=ROUTES,
                         stdin=b"src/app/api/ok/route.ts\0" + raw, rc=2)


class OverlayTests(RepoCase):
    def assert_patch(self, count=1):
        live = self.cli("graph", "--live")
        self.assertTrue(live.get("incremental_overlay"), live.get("errors"))
        self.assertEqual(live["incremental_dirty_count"], count)
        self.assertEqual(live["hydrated_base_sha"], self.sha)
        for key in ("hydrated_base_sha", "incremental_dirty_count", "incremental_overlay", "hydrated_from_ci", "hydrated_sha"):
            live.pop(key)
        self.assertEqual(live, self.cli("graph", "--no-cache"))

    def test_body_skips_graph_algorithms_and_uses_one_batch(self):
        self.write("lib/module.ts", "export function value() {return 1}")
        self.write("src/app.ts", "import {value} from '../lib/module'; value();")
        self.seed()
        self.write("lib/module.ts", "export function value() {return 3}")
        with mock.patch.object(maps, "_compute_hubs_and_cycles", side_effect=AssertionError("unexpected ranking")), \
             mock.patch.object(maps, "_extract_code_graph", wraps=maps._extract_code_graph) as extract, \
             mock.patch.object(maps, "_walk_repo_files", side_effect=AssertionError("unexpected walk")):
            graph, hit = maps.build_repo_graph(self.root, use_live_cache=True)
        self.assertTrue(graph["incremental_overlay"])
        self.assertFalse(hit)
        extract.assert_called_once()
        self.assertEqual(extract.call_args.kwargs["only"], {"lib/module.ts"})
        self.assert_patch()

    def test_ast_literal_reuse_rejects_other_token_changes(self):
        path = "src/value.ts"
        self.write(path, "export const foo = (n: number) => n + 1; export const ok = true;")
        base = self.seed()
        sig = base["analysis"]["ts_literals"][path]
        self.assertTrue(maps._same_ts_projection("export const foo = (n: number) => n + 312; export const ok = false;", sig))
        for src in ("export const bar = (n: number) => n + 1; export const ok = true;",
                    "export const foo = (n: number) => n + 1.5; export const ok = true;",
                    "export const foo = (n: number) => n + 1; export const ok = true; fetch('/api/launch');"):
            self.assertFalse(maps._same_ts_projection(src, sig))
        self.write(path, "export const foo = (n: number) => n + 312; export const ok = false;")
        self.assert_patch()

    def test_merge_base_rename_deleted_importer_and_type_cycle(self):
        self.write("src/a.ts", "export type A=number;")
        self.write("src/b.ts", "import type { A } from './a'; export type B=A;")
        self.write("src/c.ts", "export const c = 1;")
        self.write("tests/d.test.ts", "import { c } from '../src/c';")
        self.seed()
        self.git("switch", "-qc", "feature")
        self.git("mv", "src/c.ts", "src/new.ts")
        self.commit()
        self.write("src/a.ts", "import type { B } from './b'; export type A=B;")
        self.assert_patch(3)

    def test_one_hop_route_helper_and_service_sql_cone(self):
        self.write("package.json", '{"dependencies":{"next":"16"}}')
        self.write("supabase/migrations/001.sql", "create table public.users(id int);\ncreate table public.products(id int);\n")
        self.write("src/app/api/path/route.ts", "export { run as GET } from '../../../../lib/helper';")
        self.write("lib/helper.ts", "export function run() { return db.from('users'); }")
        self.write("src/app/api/service/route.ts", "import { run } from '../../../service'; export function GET(){return run()}")
        self.write("src/service.ts", "export function run() { return db.from('products'); }")
        self.write("tests/path.test.ts", "fetch('/api/path');")
        self.write("src/ui.tsx", "fetch('/api/service');")
        self.seed()
        self.write("lib/helper.ts", "export function run() { requireAdmin(); return db.from('products'); }")
        self.write("src/service.ts", "export function run() { return db.from('users'); }")
        self.write("tests/path.test.ts", "fetch('/api/service');")
        self.write("src/ui.tsx", "fetch('/api/path');")
        self.assert_patch(4)

    def test_go_package_private_symbol_links(self):
        self.write("go.mod", "module demo\n")
        self.write("pkg/a.go", "package pkg\nfunc Other() {}")
        self.write("pkg/b.go", "package pkg\nfunc before() {}")
        self.write("pkg/other_test.go", "package pkg\nfunc TestAccess() {after()}")
        self.seed()
        self.write("pkg/b.go", "package pkg\nfunc after() {}")
        self.assert_patch()

    def test_hydration_rejects_parser_caps_and_discovery_changes(self):
        self.write("src/tool.ts", "export function square(x: number){return x*x}")
        graph = self.seed()
        self.write("src/tool.ts", "export function square(x: number){return x**2}")
        for field, value in (("ts_parser", "partial-regex-fallback"), ("truncated_files", 1),
                             ("skipped_large_files", 1)):
            with self.subTest(field=field):
                invalid = {**graph, "stats": {**graph["stats"], field: value}}
                maps._ci_cache_save("demo", self.sha, invalid)
                self.assertIsNone(maps._try_hydrated_graph(self.root, "test"))
        maps._ci_cache_save("demo", self.sha, graph)
        self.write("src/actions.ts", "'use server'; export async function change() {}")
        self.assertIsNone(maps._try_hydrated_graph(self.root, "test"))
