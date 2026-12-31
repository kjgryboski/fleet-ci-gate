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
import sys
import unittest
from unittest import mock

BIN = Path(__file__).resolve().parents[1] / "bin"
TOOL = BIN / "fleet-repo-map"
ROUTES = BIN / "route-auth-map"


def load_tool():
    loader = importlib.machinery.SourceFileLoader("maps_v250", str(TOOL))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    with mock.patch.object(sys, "dont_write_bytecode", True):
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
                     "docs/README.md", "supabase/apply-manifests/", "supabase/.temp/config", "tmp/t.log",
                     "tmp/route.ts", "logs/route.ts", "apps/x/logs/route.ts", "web/x/tmp/route.ts",
                     "src/.vercel/state", "src/.supabase/state", "src/.playwright-mcp/state", "src/.claude/state"):
            self.assertFalse(maps._discovery_path(path), path)

    def _assert_local_routes(self, *, ignored):
        self.write("package.json", '{"dependencies":{"next":"16"}}')
        if ignored:
            # Exercise both the collapsed directory and individual file forms of !!.
            self.write(".gitignore", "/src/app/api/logs/\n/src/app/api/tmp/route.ts\n")
        self.seed()
        self.assertTrue(self.cli("graph", "--live")["hydrated_from_ci"])
        for name in ("logs", "tmp"):
            with self.subTest(name=name):
                rel = f"src/app/api/{name}/route.ts"
                self.assertTrue(maps._discovery_path(rel))
                self.assertTrue(maps._discovery_path(f"src/app/api/{name}/"))
                route = self.write(rel, "export function GET() { return 1; }")
                state = maps._collect_git_state(self.root)
                self.assertEqual(maps._has_gitignored_discovery_files(self.root), ignored)
                self.assertEqual(maps._has_gitignored_discovery_files(self.root, state), ignored)
                if not ignored:
                    self.assertIn(("??", rel, None), state.changes)
                self.assertFalse(maps._ci_eligible(self.root, state))
                live = self.cli("graph", "--live")
                self.assertEqual(live, self.cli("graph", "--no-cache"))
                self.assertIn(rel, {r["file"] for r in live["nodes"]["routes"]})
                route.rename(self.home / f"{name}.ts")

    def test_untracked_source_logs_and_tmp_routes(self):
        self._assert_local_routes(ignored=False)

    def test_gitignored_source_logs_and_tmp_routes(self):
        self._assert_local_routes(ignored=True)

    def test_unborn_head_never_uses_the_origin_commit(self):
        self.write("m.py", "def run(): pass")
        self.seed()
        self.git("update-ref", "refs/remotes/origin/main", self.sha)
        info = maps._check_git_cleanroom(self.root)
        self.assertEqual(info.head_sha, self.sha)
        self.assertTrue(info.origin_main)
        self.git("switch", "-q", "--orphan", "blank")
        for info in (maps._check_git_cleanroom(self.root), maps._collect_git_state(self.root).info,
                     maps._parse_git_info(self.root, f".git\n{self.root}\n.git/info/sparse-checkout\n{self.sha}\n")):
            self.assertIsNone(info.head_sha)
        live = self.cli("graph", "--live")
        self.assertNotIn("git_head", live)
        self.assertNotIn("hydrated_from_ci", live)
        self.assertNotIn("m.py", live["nodes"]["files"])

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

    def test_overlapped_route_scan_keeps_the_same_fingerprint_and_link_guard(self):
        self.write("src/app/api/demo/route.ts", "export function GET() {}")
        # The route scan must notice the link independently of Git's changed paths.
        self.write(".gitignore", "/src/other\n")
        self.commit()
        for link in (False, True):
            if link:
                (self.root / "src/other").symlink_to(self.home / maps.CLEANROOM_TOKENS[0])
            info = maps._check_git_cleanroom(self.root)
            state = maps._collect_git_state(self.root, info, scan_routes=True)
            self.assertFalse(state.changes)
            self.assertEqual(state.route_digest is None, link)
            with mock.patch("threading.Thread.start", side_effect=RuntimeError("unavailable")):
                serial = maps._collect_git_state(self.root, info, scan_routes=True)
            self.assertEqual(serial.route_digest, state.route_digest)
            self.assertEqual(serial.ls_files, state.ls_files)
            first = maps._compute_live_fingerprint(self.root, "graph", "full", "", state)
            self.assertEqual(first, maps._compute_live_fingerprint(self.root, "graph", "full", ""))
            self.assertEqual(first is None, link)
        self.cli("health", rc=2)


class StandaloneTests(RepoCase):
    def install(self):
        directory = self.home / "bin"
        directory.mkdir()
        tool = directory / TOOL.name
        shutil.copy2(TOOL, tool)
        self.assertEqual(tool.read_bytes().splitlines()[0], b"#!/usr/bin/env python3")
        return tool

    def test_refusal_leaves_writable_install_and_checkout_untouched(self):
        tool = self.install()
        env = os.environ.copy()
        for name in ("PYTHONDONTWRITEBYTECODE", "PYTHONPYCACHEPREFIX", "PYTHONPATH"):
            env.pop(name, None)
        env["HOME"] = str(self.home)
        before = set(self.home.rglob("*"))
        refused = self.home / f"{maps.CLEANROOM_TOKENS[0]}-test"
        for invocation in ([str(tool)], [sys.executable, str(tool)]):
            proc = subprocess.run([*invocation, "--root", str(refused), "health", "--json"],
                                  cwd=self.root, capture_output=True, env=env, timeout=10)
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertEqual(proc.stdout, b"")
            self.assertIn(b"refused", proc.stderr)
            self.assertEqual(set(self.home.rglob("*")), before)

    def test_pythonpath_and_dont_write_bytecode_are_honored(self):
        tool = self.install()
        site = self.home / "site"
        site.mkdir()
        (site / "sitecustomize.py").write_text(
            'import sys\nprint("site loaded", sys.dont_write_bytecode, file=sys.stderr)\n'
        )
        env = dict(os.environ, PYTHONPATH=str(site), PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run([str(tool), "--version"], cwd=self.root, capture_output=True, env=env, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(b"site loaded True", proc.stderr)
        self.assertIn(maps.VERSION.encode(), proc.stdout)
        self.assertFalse(list(self.home.rglob("__pycache__")))
        self.assertFalse(list(self.home.rglob("*.pyc")))

    def test_read_only_install_supports_cold_and_warm_queries(self):
        tool = self.install()
        tool.chmod(0o555)
        tool.parent.chmod(0o555)
        self.addCleanup(tool.parent.chmod, 0o755)
        self.write("m.py", "def run(): pass")
        self.commit()
        with mock.patch.dict(os.environ, PYTHONDONTWRITEBYTECODE=""):
            cold = self.cli("health", "--no-cache", tool=tool)
            self.assertEqual(self.cli("health", tool=tool), cold)
            warm = self.cli("health", tool=tool)
        self.assertTrue(warm.pop("cache_hit"))
        self.assertFalse(cold.pop("cache_hit"))
        self.assertEqual(warm, cold)
        self.assertEqual(list(tool.parent.iterdir()), [tool])

    def test_pep562_loads_cold_symbols_once(self):
        module = load_tool()
        self.assertNotIn("_compute_hubs_and_cycles", vars(module))
        self.assertNotIn("_extract_code_graph", vars(module))
        first = module._compute_hubs_and_cycles
        self.assertEqual(first.__code__.co_filename, "<fleet-repo-map:_30_code_graph>")
        self.assertIs(module._extract_code_graph.__globals__, vars(module))
        self.assertTrue(callable(module.build_repo_graph))
        module._ensure_cold_modules()
        self.assertIs(module._compute_hubs_and_cycles, first)
        with self.assertRaises(AttributeError):
            getattr(module, "_no_such_function")

    def test_installed_executable_and_plain_python_have_identical_results(self):
        tool = self.home / "fleet-repo-map"
        shutil.copy2(TOOL, tool)
        self.write("m.py", "def run(): pass")
        self.commit()
        args = ["graph", "--root", str(self.root), "--json", "--no-cache"]
        plain = subprocess.check_output([sys.executable, str(tool), *args], cwd=self.root)
        self.assertEqual(subprocess.check_output([str(tool), *args], cwd=self.root), plain)
        self.assertFalse((tool.parent / "__pycache__").exists())
        self.assertIn(maps.TOOL_VERSION, subprocess.check_output([str(tool), "--version"], text=True))
        self.assertEqual(subprocess.check_output([str(tool), *args], cwd=self.root), plain)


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

    def test_label_becoming_a_leading_directive_adds_server_action(self):
        path = "src/app/actions.ts"
        label = 'export const LABEL = "use server";'
        self.write(path, label)
        base = self.seed()
        self.assertNotIn(path, base["analysis"]["use_server"])
        self.assertFalse(base["nodes"]["routes"])
        self.write(path, '"use server";\n' + label)
        live = self.cli("graph", "--live")
        self.assertEqual(live, self.cli("graph", "--no-cache"))
        self.assertIn(path, live["analysis"]["use_server"])
        self.assertIn((path, "server-action"), {(r["file"], r["kind"]) for r in live["nodes"]["routes"]})

    def test_stale_directive_fact_without_indexed_route_forces_cold_build(self):
        path = "src/app/actions.ts"
        self.write(path, 'export const LABEL = "use server";')
        self.write("src/app/api/other/route.ts", "export function GET() {}")
        base = self.seed()
        # Earlier CI artifacts classified an ordinary string as a directive.
        base["analysis"]["use_server"] = [path]
        maps._ci_cache_save("demo", self.sha, base)
        self.write(path, "/* lead */\n 'use server';\nexport async function post() {}")
        live = self.cli("graph", "--live")
        self.assertEqual(live, self.cli("graph", "--no-cache"))
        self.assertIn(path, {r["file"] for r in live["nodes"]["routes"] if r["kind"] == "server-action"})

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

    def test_ast_projection_reuse_rejects_other_token_changes(self):
        path = "src/value.ts"
        self.write(path, "export const foo = (n: number) => n + 1; export const ok = true;")
        edge = "src/edge.ts"
        source = ("export const scale = (k: number) => 7 * k;\n"
                  "export const client = (id: number) => fetch('/api/' + id);\n"
                  "export const nested = (k: number) => k + 2 + 3;\n")
        self.write(edge, source)
        base = self.seed()
        sig = base["analysis"]["ts_projection"][path]
        self.assertTrue(maps._same_ts_projection("export const foo = (n: number) => n + 312; export const ok = false;", sig))
        for src in ("export const bar = (n: number) => n + 1; export const ok = true;",
                    "export const foo = (n: number) => n + 1.5; export const ok = true;",
                    "export const foo = (n: number) => n + 1; export const ok = true; fetch('/api/launch');"):
            self.assertFalse(maps._same_ts_projection(src, sig))
        updated = "export const foo = (n: number) => n - 312; export const ok = false;"
        self.assertTrue(maps._same_ts_projection(updated, sig))
        self.assertFalse(maps._same_ts_projection(updated.replace("n -", "n *"), sig))
        self.assertFalse(maps._same_ts_projection(updated.replace("n -", "call(n) -"), sig))
        sig = base["analysis"]["ts_projection"][edge]
        for op in ("/", "%"):
            self.assertTrue(maps._same_ts_projection(source.replace("7 *", "12 " + op), sig))
        for before, after in (("7 *", "7 +"), ("+ id", "- id"), ("k + 2", "k - 2"), ("+ 3", "- 3")):
            self.assertFalse(maps._same_ts_projection(source.replace(before, after), sig))
        self.write(path, updated)
        self.write(edge, source.replace("7 *", "12 %"))
        self.assert_patch(2)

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


class SQLiteIndexTests(RepoCase):
    def setUp(self):
        super().setUp()
        self.directory = self.home / "cache/fleet-repo-map"
        self.route = "src/app/api/pay/route.ts"
        plan = self.home / "plan.json"
        plan.write_text('{"repos":{"demo":["REGION"]}}')
        self.audit_args = ("env-audit", "--plan", str(plan))
        self.write("package.json", '{"dependencies":{"next":"16"}}')
        self.write("supabase/migrations/001.sql",
                   "create table public.invoices(id int);\n"
                   "create function public.pay(i int) returns int language sql as $$ select i; $$;\n"
                   "create function public.pay(i bigint) returns bigint language sql as $$ select i; $$;\n")
        self.write(self.route, "export function POST(){ requireAdmin(); return db.rpc('pay'); }")
        self.write("src/use.ts", "export function run() {return fetch('/api/pay')}")
        self.write("tests/use.test.ts", "import {run} from '../src/use'; run();")
        self.write("tests/pay.test.ts", "fetch('/api/pay');")
        self.graph = self.seed()

    def run_indexed(self, *args):
        import contextlib
        import io
        output = io.StringIO()
        with contextlib.redirect_stdout(output), mock.patch.object(
                maps, "build_repo_graph", side_effect=AssertionError("unexpected full graph load")):
            self.assertEqual(maps.main([*args, "--root", str(self.root), "--json"]), 0)
        result = json.loads(output.getvalue())
        self.assertTrue(result.pop("cache_hit"))
        return result

    def index(self):
        self.assertTrue(self.cli("health")["cache_hit"])
        fp = maps._compute_live_fingerprint(self.root, "graph", "full", "")
        name = f"graph-idx-ci-demo-{self.sha[:12]}-{fp[:12]}.sqlite"
        path = self.directory / name
        self.assertTrue(path.is_file(), list(self.directory.iterdir()))
        return path

    def test_clean_worktrees_keep_separate_reusable_sidecars(self):
        first = self.index()
        other = self.home / "second" / "demo"
        self.git("worktree", "add", "-q", "--detach", str(other), self.sha)
        with mock.patch.object(self, "root", other):
            second = self.index()
            self.assertNotEqual(first, second)
            self.assertEqual(self.run_indexed("health")["repo"], "demo")
        self.assertEqual(self.run_indexed("health")["repo"], "demo")
        self.assertTrue(second.exists())
        for name in (first.name, second.name, f"graph-idx-ci-demo-{self.sha[:12]}.sqlite"):
            self.assertRegex(name, maps.SQLITE_CACHE_FILE_RE)

    def test_index_accepts_coarse_mtime_and_checks_full_ci_sha(self):
        import sqlite3
        path = self.index()
        seconds = int(path.stat().st_mtime)
        os.utime(path, (seconds, seconds))
        self.assertEqual(self.run_indexed("health")["repo"], "demo")
        db = sqlite3.connect(path)
        try:
            meta = dict(db.execute("SELECT key,value FROM meta"))
            self.assertEqual(meta["ci_sha"], self.sha)
            self.assertEqual(meta["tool_version"], maps.VERSION)
            self.assertEqual(meta["schema_version"], str(maps.SQLITE_IDX_SCHEMA_VERSION))
            self.assertEqual(meta["fingerprint"], maps._compute_live_fingerprint(self.root, "graph", "full", ""))
            other = self.sha[:-1] + ("0" if self.sha[-1] != "0" else "1")
            db.execute("UPDATE meta SET value=? WHERE key='ci_sha'", (other,))
            db.commit()
        finally:
            db.close()
        before = path.stat()
        self.assertEqual(self.cli("health")["repo"], "demo")
        self.assertFalse(os.path.samestat(before, path.stat()))
        self.assertEqual(self.run_indexed("health")["repo"], "demo")

    def test_index_rejects_multiple_links_before_opening_sqlite(self):
        path = self.index()
        other = self.home / "linked.sqlite"
        os.link(path, other)
        before = other.read_bytes()
        with mock.patch.object(maps.sqlite3, "connect", side_effect=AssertionError("opened linked index")):
            state = maps._collect_git_state(self.root)
            fp = maps._compute_live_fingerprint(self.root, "graph", "full", "", state)
            self.assertIsNone(maps._run_indexed_query("health", None, self.root, state, fp, None))
        self.assertEqual(self.cli("health")["repo"], "demo")
        self.assertTrue(path.samefile(other))
        self.assertEqual(other.read_bytes(), before)

    def test_warm_commands_do_not_load_graph_builders(self):
        import contextlib
        import io
        self.index()
        for args in (("health",), ("risk-rank",), ("slice", "/api/pay"), ("blast-radius", "pay"),
                     ("diff-impact", "--files", "src/use.ts"), ("tests-for", "src/use.ts"),
                     ("pack", "src/use.ts"), ("brief", "src/use.ts"), self.audit_args):
            with self.subTest(args=args), contextlib.redirect_stdout(io.StringIO()) as out:
                module = load_tool()
                with mock.patch.object(module, "_ensure_cold_modules", side_effect=AssertionError("cold compile on hit")):
                    self.assertEqual(module.main([*args, "--root", str(self.root), "--json"]), 0)
                self.assertTrue(json.loads(out.getvalue())["cache_hit"])
                for cold in ("_extract_code_graph", "_ci_cache_load", "_apply_incremental_overlay", "_populate_index"):
                    self.assertNotIn(cold, vars(module))

    def test_all_queries_use_private_index_without_deserializing_graph(self):
        import sqlite3
        path = self.index()
        self.assertEqual(self.directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        db = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
        try:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertEqual(tables, {"meta", "env_vars", "files", "file_edges", "routes", "route_handlers",
                                      "sql_tables", "sql_rpcs", "sql_file_objects", "route_sql_refs"})
            self.assertTrue(db.execute("SELECT 1 FROM file_edges LIMIT 1").fetchone())
        finally:
            db.close()
        for args in (("health",), ("risk-rank", "--top", "1"), ("slice", "use.ts", "--hops", "2"),
                     ("slice", "/api/pay"), ("blast-radius", "pay"), ("blast-radius", "public.pay(int)"),
                     ("tests-for", "src/use.ts"), ("diff-impact", "--files", "supabase/migrations/001.sql"),
                     ("pack", "src/use.ts"), ("brief", "src/use.ts"), self.audit_args):
            with self.subTest(args=args):
                expected = self.cli(*args, "--no-cache")
                expected.pop("cache_hit")
                if args[0] == "brief":
                    expected["hydrated_from_ci"] = True
                self.assertEqual(self.run_indexed(*args), expected)

    def test_overlay_and_live_keys_change_and_no_cache_never_opens_index(self):
        self.assertFalse(self.cli("health", "--no-cache")["cache_hit"])
        self.assertFalse(self.directory.exists())
        self.index()
        self.write("src/use.ts", "export function run(){return fetch('/api/other')}")
        self.assertTrue(self.cli("graph", "--live")["incremental_overlay"])
        result = self.cli("slice", "/api/pay")
        self.assertEqual(result["ui_callers"], [])
        fp = maps._compute_live_fingerprint(self.root, "graph", "full", "")
        path = self.directory / f"graph-idx-live-{fp[:24]}.sqlite"
        self.assertTrue(path.is_file())
        self.assertEqual(self.run_indexed("slice", "/api/pay")["ui_callers"], [])
        self.assertTrue(self.cli("graph", "--live")["incremental_overlay"])
        self.assertEqual(self.run_indexed("slice", "/api/pay")["ui_callers"], [])
        with mock.patch.object(maps.sqlite3, "connect", side_effect=AssertionError("SQLite under --no-cache")):
            import contextlib
            import io
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(maps.main(["health", "--root", str(self.root), "--json", "--no-cache"]), 0)
        self.write("src/use.ts", "export const view = 123;")
        self.write("src/app/api/new/route.ts", "export function GET() {}")
        self.assertFalse(self.cli("health")["cache_hit"])
        self.assertEqual(len(list(self.directory.glob("graph-idx-live-*.sqlite"))), 2)

    def test_corrupt_mismatched_and_unsafe_indexes_fall_through(self):
        import sqlite3
        path = self.index()
        path.write_bytes(b"invalid SQLite")
        self.assertTrue(self.cli("health")["cache_hit"])
        self.assertEqual(self.run_indexed("health")["repo"], "demo")
        times = path.stat()
        db = sqlite3.connect(path)
        try:
            db.execute("UPDATE meta SET value='other' WHERE key='fingerprint'")
            db.commit()
        finally:
            db.close()
        os.utime(path, ns=(times.st_atime_ns, times.st_mtime_ns))
        self.assertEqual(self.cli("health")["repo"], "demo")
        self.assertEqual(self.run_indexed("health")["repo"], "demo")
        path.chmod(0o644)
        with mock.patch.object(maps.sqlite3, "connect", side_effect=AssertionError("unsafe mode")):
            import contextlib
            import io
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(maps.main(["health", "--root", str(self.root), "--json"]), 0)
        original = path.rename(self.home / "outside.sqlite")
        path.symlink_to(original)
        before = original.read_bytes()
        self.assertEqual(self.cli("health")["repo"], "demo")
        self.assertTrue(path.is_symlink())
        self.assertEqual(before, original.read_bytes())

    def test_atomic_replacement_and_scoped_eviction(self):
        path = self.index()
        unrelated = self.directory / "other.sqlite"
        unrelated.write_bytes(b"keep")
        stale = self.directory / f"graph-idx-live-{'c' * 24}.sqlite"
        stale.write_bytes(b"old")
        os.utime(stale, (1, 1))
        old_identity = path.stat().st_ino
        fp = maps._compute_live_fingerprint(self.root, "graph", "full", "")
        with mock.patch.object(maps, "SQLITE_CACHE_MAX_FILES", 1):
            live = maps._save_sqlite_index(self.graph, fp, self.root)
        self.assertTrue(live.is_file())
        self.assertFalse(stale.exists())
        self.assertFalse(path.exists())
        self.assertEqual(unrelated.read_bytes(), b"keep")
        self.assertNotEqual(old_identity, live.stat().st_ino)
        before = live.read_bytes()
        with mock.patch.object(maps, "_populate_index", side_effect=OSError("disk full")):
            self.assertIsNone(maps._save_sqlite_index(self.graph, fp, self.root))
        self.assertEqual(before, live.read_bytes())
        self.assertFalse(list(self.directory.glob("*.tmp")))

    def test_sqlite_budget_is_shared_across_distinct_directories(self):
        first, second = self.directory, self.home / "secondary"
        second.mkdir(mode=0o700)
        other = second / f"graph-idx-live-{'a' * 24}.sqlite"
        other.write_bytes(b"previous index")
        unrelated = second / ".unrelated.tmp"
        unrelated.write_bytes(b"keep")
        os.utime(unrelated, (1, 1))
        fp = maps._compute_live_fingerprint(self.root, "graph", "full", "")
        with mock.patch.object(maps, "_candidate_cache_dirs", return_value=[first, first, second]), \
             mock.patch.object(maps, "SQLITE_CACHE_MAX_FILES", 1):
            live = maps._save_sqlite_index(self.graph, fp, self.root)
        self.assertTrue(live.is_file())
        self.assertFalse(other.exists())
        self.assertEqual(unrelated.read_bytes(), b"keep")

    def test_memory_index_matches_qualified_overloaded_and_ambiguous_resolution(self):
        tables = {"audit.users": {}, "other.users": {}, "public.tags": {}, "audit.tags": {}, "public.users": {"dropped": True}}
        rpcs = {"audit.fn(int)": {}, "other.fn(int)": {}, "public.add(int)": {}, "public.add(text)": {},
                "unused.fn()": {"dropped": True}}
        index = maps._build_sql_ref_index(tables, rpcs)
        for name in ("tags", "users", "public.users", "audit.users", "missing"):
            self.assertEqual(maps._resolve_sql_table_ref(name, tables, index), maps._resolve_sql_table_ref(name, tables))
        for name in ("fn", "fn(int)", "add", "public.add", "add(text)", "audit.fn", "other.fn(int)", "missing"):
            self.assertEqual(maps._resolve_sql_rpc_ref(name, rpcs, index), maps._resolve_sql_rpc_ref(name, rpcs))
