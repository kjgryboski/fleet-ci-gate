#!/usr/bin/env python3
"""Unit tests for fleet-repo-map."""
from __future__ import annotations

import gzip
import importlib.machinery
import importlib.util
import json
import time
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL_PATH = Path(__file__).resolve().parent.parent / "bin" / "fleet-repo-map"


class TestFleetRepoMap(unittest.TestCase):
    def _run(self, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(TOOL_PATH), *args],
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=20,
        )

    def test_standalone_executable_matches_modules(self):
        builder = TOOL_PATH.parents[1] / "scripts" / "build_fleet_repo_map.py"
        subprocess.run([sys.executable, str(builder), "--check"], check=True)

    def test_version(self):
        r = self._run("--version")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), "fleet-repo-map 2.4.1")

    def test_cleanroom_exit_2(self):
        for tok in ("ledgercheck", "lcui", "fliff-kalshi-tracker"):
            with tempfile.TemporaryDirectory() as td:
                bad = Path(td) / tok
                bad.mkdir()
                r = self._run("--root", str(bad), "--stdout", "--no-cache")
                self.assertEqual(r.returncode, 2, f"{tok}: {r.stderr}")

    def test_supabase_and_determinism_and_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-supa"
            (root / "src/app/api/admin/items").mkdir(parents=True)
            (root / "supabase/migrations").mkdir(parents=True)
            (root / ".github/workflows").mkdir(parents=True)
            (root / ".codex").mkdir(parents=True)
            (root / "docs").mkdir(parents=True)
            root.mkdir(parents=True, exist_ok=True)
            (root / "package.json").write_text(json.dumps({"name": "demo-supa", "dependencies": {"next": "16.0.0"}}), encoding="utf-8")
            (root / "src/app/api/admin/items/route.ts").write_text(
                "import { defineApiRoute } from '@/lib/api-route';\n"
                "export const POST = defineApiRoute({ auth: 'admin', rateBudget: 'adm' }, async () => null);\n",
                encoding="utf-8",
            )
            (root / "supabase/migrations/001_init.sql").write_text("CREATE TABLE items (id int);\n", encoding="utf-8")
            (root / ".github/workflows/ci.yml").write_text(
                "name: CI\non:\n  push:\n  pull_request:\njobs:\n  t:\n    runs-on: propvault-trusted-linux # actions-budget: comment stripped\n",
                encoding="utf-8",
            )
            (root / "docs/real.md").write_text("# Real\n", encoding="utf-8")
            (root / "docs/INDEX.md").write_text("[Real](real.md)\n", encoding="utf-8")
            (root / ".codex/context-manifest.json").write_text(
                json.dumps({
                    "always": [{"path": "docs/real.md", "required": True}],
                    "routes": [{"name": "r1", "documents": [{"path": "docs/missing.md", "required": True}]}],
                }),
                encoding="utf-8",
            )

            r1 = self._run("--root", str(root), "--stdout", "--no-cache")
            r2 = self._run("--root", str(root), "--stdout", "--no-cache")
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r1.stdout, r2.stdout, "Output must be byte-for-byte deterministic")
            self.assertIn("`nextjs-supabase`", r1.stdout)
            self.assertIn("`propvault-trusted-linux`", r1.stdout)
            self.assertNotIn("actions-budget", r1.stdout)
            self.assertIn("MISSING required: `docs/missing.md`", r1.stdout)

            # Write and run --check -> must fail due to missing required manifest doc
            rw = self._run("--root", str(root), "--write", "--no-cache")
            self.assertEqual(rw.returncode, 0, rw.stderr)
            rc_bad = self._run("--root", str(root), "--check", "--no-cache")
            self.assertEqual(rc_bad.returncode, 1)
            self.assertIn("docs/missing.md", rc_bad.stderr)

            # Fix manifest -> --check must pass
            (root / ".codex/context-manifest.json").write_text(
                json.dumps({"always": [{"path": "docs/real.md", "required": True}], "routes": []}),
                encoding="utf-8",
            )
            self._run("--root", str(root), "--write", "--no-cache")
            rc_ok = self._run("--root", str(root), "--check", "--no-cache")
            self.assertEqual(rc_ok.returncode, 0, rc_ok.stderr)

    def test_nextjs_turso_adapter(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-turso"
            (root / "src/lib").mkdir(parents=True)
            (root / "src/db").mkdir(parents=True)
            (root / "src/app/api/brain").mkdir(parents=True)
            (root / "package.json").write_text(json.dumps({"name": "demo-turso", "dependencies": {"next": "16.0.0", "drizzle-orm": "0.40.0"}}), encoding="utf-8")
            (root / "src/db/schema.ts").write_text("export const t = 1;\n", encoding="utf-8")
            (root / "src/app/api/brain/route.ts").write_text("export async function GET() {}\n", encoding="utf-8")
            (root / "src/lib/api-route-manifest.generated.ts").write_text("export const R = ['/api/brain', '/api/search'];\n", encoding="utf-8")
            (root / "src/lib/runtime-migration-catalog.generated.ts").write_text("export const M = ['001_init', '002_fts'];\n", encoding="utf-8")
            # Ensure legacy supabase/migrations/ does not misclassify Turso/Drizzle repos as nextjs-supabase
            (root / "supabase/migrations").mkdir(parents=True)
            (root / "supabase/migrations/001_legacy.sql").write_text("CREATE TABLE old (id int);\n", encoding="utf-8")
            r = self._run("--root", str(root), "--stdout", "--no-cache")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("`nextjs-turso`", r.stdout)
            self.assertNotIn("`nextjs-supabase`", r.stdout)
            self.assertIn("**Manifest routes:** `2`", r.stdout)
            self.assertIn("**Migrations:** `2`", r.stdout)

    def test_workspace_stack_and_api_prefix_parity_with_a_root_manifest(self):
        for adapter, package in (("supabase", "web/monitor"), ("turso", "packages/web")):
            with self.subTest(adapter=adapter), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                (root / "package.json").write_text('{"name":"root","private":true}')
                for i in range(9):
                    p = root / f"apps/other{i}"
                    p.mkdir(parents=True)
                    (p / "package.json").write_text("{}")
                sub = root / package
                sub.mkdir(parents=True)
                deps = {"next": "15.0.0"}
                if adapter == "turso":
                    deps["drizzle-orm"] = "0.40.0"
                else:
                    (root / "supabase/migrations").mkdir(parents=True)
                    (root / "supabase/migrations/001.sql").write_text("CREATE TABLE items (id int);")
                (sub / "package.json").write_text(json.dumps({"dependencies": deps}))
                (root / "docs").mkdir()
                (root / "docs/package.json").write_text('{"dependencies":{"drizzle-orm":"1"}}')
                for path in ("web/monitor/app/api/(internal)/status", "web/shop/src/app/api/cart",
                             "apps/site/app/api/status/live", "apps/admin/src/app/api/accounts",
                             "src/app/api/local", "app/api"):
                    route = root / path / "route.ts"
                    route.parent.mkdir(parents=True)
                    route.write_text("export function GET() { return Response.json({}); }\n")
                (root / "web/monitor/app/api/not-a-route.ts").write_text("export const x = 1;")
                expected = {"/api": 1, "/api/accounts": 1, "/api/cart": 1, "/api/local": 1, "/api/status": 2}
                for mode in ("structural", "full"):
                    p = self._run("--root", str(root), "--json", "--mode", mode, "--no-cache")
                    self.assertEqual(p.returncode, 0, p.stderr)
                    snap = json.loads(p.stdout)
                    self.assertIn("nextjs-" + adapter, snap["stacks"])
                    section = snap[adapter]
                    if mode == "structural":
                        self.assertEqual(section["route_prefixes"], sorted(expected))
                    else:
                        self.assertEqual(section["api_route_files"], sum(expected.values()))
                        self.assertEqual(dict(section["top_route_prefixes"]), expected)
                        if adapter == "supabase":
                            self.assertEqual(section["route_auth_map"]["api_route_count"], 6)

    def test_go_openapi_postgres_adapter(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-go"
            (root / "api/cmd/server").mkdir(parents=True)
            (root / "api/internal/httpapi").mkdir(parents=True)
            (root / "api/openapi").mkdir(parents=True)
            (root / "apps/web").mkdir(parents=True)
            (root / "api/go.mod").write_text("module example.com/api\n", encoding="utf-8")
            (root / "api/cmd/server/main.go").write_text("package main\n", encoding="utf-8")
            (root / "api/internal/httpapi/router.go").write_text("package httpapi\n", encoding="utf-8")
            (root / "api/openapi/openapi.yaml").write_text(
                "openapi: 3.1.0\npaths:\n  /v1/health:\n    get:\n      summary: ok\n  /v1/items:\n    get:\n      summary: list\n    post:\n      summary: create\n",
                encoding="utf-8",
            )
            (root / "api/SCHEMA_SNAPSHOT.sql").write_text(
                "CREATE TABLE items (id uuid);\nALTER TABLE items ENABLE ROW LEVEL SECURITY;\nALTER TABLE items FORCE ROW LEVEL SECURITY;\n"
                "CREATE FUNCTION fn_a() RETURNS void AS $$ BEGIN END; $$ LANGUAGE plpgsql;\n"
                "CREATE TRIGGER tr_a AFTER INSERT ON items FOR EACH ROW EXECUTE FUNCTION fn_a();\n",
                encoding="utf-8",
            )
            (root / "apps/web/index.ts").write_text("export {};\n", encoding="utf-8")
            (root / "railway.api.toml").write_text("[build]\n", encoding="utf-8")
            r = self._run("--root", str(root), "--stdout", "--no-cache")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("`2` paths · `3` operations", r.stdout)
            self.assertIn("`1` tables · `1` ENABLE RLS · `1` FORCE RLS · `1` triggers · `1` functions", r.stdout)
            self.assertIn("`railway.api.toml`", r.stdout)

    def test_rust_python_swift_design_library_adapters(self):
        with tempfile.TemporaryDirectory() as td:
            # Rust
            rr = Path(td) / "demo-rs"
            rr.mkdir()
            (rr / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/a", "crates/b"]\n[[bin]]\nname = "cli"\n', encoding="utf-8")
            out_rs = self._run("--root", str(rr), "--stdout", "--no-cache")
            self.assertIn("`rust`", out_rs.stdout)
            self.assertIn("`crates/a`", out_rs.stdout)
            # Design Library
            dl = Path(td) / "demo-dl"
            (dl / "pieces/p1").mkdir(parents=True)
            (dl / "pieces/p1/piece.json").write_text("{}", encoding="utf-8")
            (dl / "tools").mkdir(parents=True)
            (dl / "designs.json").write_text(json.dumps([{"id": "1"}, {"id": "2"}]), encoding="utf-8")
            (dl / "tools/build.mjs").write_text("// build\n", encoding="utf-8")
            out_dl = self._run("--root", str(dl), "--stdout", "--no-cache")
            self.assertIn("`design-library`", out_dl.stdout)
            self.assertIn("`designs.json` entries:** `2`", out_dl.stdout)
            # Swift + Python
            sw = Path(td) / "demo-sw"
            (sw / "App.xcodeproj").mkdir(parents=True)
            (sw / "Sources").mkdir(parents=True)
            (sw / "App.xcodeproj/project.pbxproj").write_text("// pbx\n", encoding="utf-8")
            (sw / "Sources/Main.swift").write_text("import SwiftUI\n", encoding="utf-8")
            (sw / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
            (sw / "app.py").write_text("print(1)\n", encoding="utf-8")
            out_sw = self._run("--root", str(sw), "--stdout", "--no-cache")
            self.assertIn("`swift`", out_sw.stdout)
            self.assertIn("`python`", out_sw.stdout)

    def test_fenced_mode_preserves_prose_and_refuses_single_marker(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "fenced"
            (root / "docs").mkdir(parents=True)
            doc = root / "docs/repo-map.md"
            doc.write_text(
                "---\ntitle: Hand Written\n---\n\n# Intro\nKeep this prose.\n\n"
                "<!-- fleet-repo-map:start -->\nOLD\n<!-- fleet-repo-map:end -->\n\n## Footer\nKeep footer.\n",
                encoding="utf-8",
            )
            rw = self._run("--root", str(root), "--target", "docs/repo-map.md", "--write", "--no-cache")
            self.assertEqual(rw.returncode, 0, rw.stderr)
            txt = doc.read_text(encoding="utf-8")
            self.assertIn("Keep this prose.", txt)
            self.assertIn("Keep footer.", txt)
            self.assertNotIn("\nOLD\n", txt)
            self.assertIn("Automated Repository Map", txt)

            # Duplicate start marker -> exit 2
            doc.write_text("<!-- fleet-repo-map:start -->\nA\n<!-- fleet-repo-map:start -->\nB\n<!-- fleet-repo-map:end -->\n", encoding="utf-8")
            dup = self._run("--root", str(root), "--target", "docs/repo-map.md", "--write", "--no-cache")
            self.assertEqual(dup.returncode, 2)

            # Malformed single marker -> exit 2
            doc.write_text("<!-- fleet-repo-map:start -->\nno end marker\n", encoding="utf-8")
            bad = self._run("--root", str(root), "--target", "docs/repo-map.md", "--write", "--no-cache")
            self.assertEqual(bad.returncode, 2)

    def test_target_traversal_and_symlink_parent_refused(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "safe"
            outside = Path(td) / "outside"
            root.mkdir()
            outside.mkdir()
            for bad_tgt in ("/etc/passwd", "../README.md", "../../escape.md", "./", "docs/../x.md"):
                r = self._run("--root", str(root), "--target", bad_tgt, "--write", "--no-cache")
                self.assertEqual(r.returncode, 2, f"expected exit 2 for {bad_tgt!r}, got {r.returncode}")

            (root / "docs").symlink_to(outside)
            r_sym = self._run("--root", str(root), "--target", "docs/generated/REPO-MAP.md", "--write", "--no-cache")
            self.assertEqual(r_sym.returncode, 2, r_sym.stderr)
            self.assertFalse((outside / "generated").exists())

    def test_json_check_and_write_modes_execute(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "jmode"
            (root / "docs").mkdir(parents=True)
            (root / "docs/a.md").write_text("# A\n", encoding="utf-8")
            (root / "docs/INDEX.md").write_text('[A](a.md "Title")\n[Bad](missing.md "Missing")\n```\n[Fake](ignored.md)\n```\n', encoding="utf-8")
            rw = self._run("--root", str(root), "--write", "--json", "--no-cache")
            self.assertEqual(rw.returncode, 0, rw.stderr)
            self.assertTrue(json.loads(rw.stdout)["ok"])
            self.assertTrue((root / "docs/generated/REPO-MAP.md").is_file())

            rc = self._run("--root", str(root), "--check", "--json", "--no-cache")
            self.assertEqual(rc.returncode, 1)
            payload = json.loads(rc.stdout)
            self.assertFalse(payload["ok"])
            self.assertFalse(payload["stale"])  # First write must already match immediate --check!
            self.assertEqual(payload["index_missing"], ["missing.md"])

    def test_manifest_rejects_directory_and_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "mcheck"
            (root / ".codex").mkdir(parents=True)
            (root / "docs/sub").mkdir(parents=True)
            (root / ".codex/context-manifest.json").write_text(
                json.dumps({
                    "always": [
                        {"path": "docs/sub", "required": True},
                        {"path": "../escape.md", "required": True},
                        {"path": "/etc/passwd", "required": True},
                    ],
                    "routes": [],
                }),
                encoding="utf-8",
            )
            self._run("--root", str(root), "--write", "--no-cache")
            rc = self._run("--root", str(root), "--check", "--json", "--no-cache")
            self.assertEqual(rc.returncode, 1)
            missing = json.loads(rc.stdout)["manifest_missing_required"]
            self.assertEqual(sorted(missing), ["../escape.md", "/etc/passwd", "docs/sub"])

    def test_sibling_cleanroom_exit_2_propagated(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "wrap"
            outside = Path(td) / "ledgercheck-target"
            outside.mkdir()
            (root / "src/app/api/ping").mkdir(parents=True)
            (root / "supabase/migrations").mkdir(parents=True)
            (root / "package.json").write_text(json.dumps({"name": "wrap", "dependencies": {"next": "16"}}), encoding="utf-8")
            (root / "supabase/migrations/001.sql").write_text("CREATE TABLE t (id int);\n", encoding="utf-8")
            (root / "src/app/api/ping/route.ts").write_text("export async function GET() {}\n", encoding="utf-8")
            (root / "src/app/api/link").symlink_to(outside)
            r = self._run("--root", str(root), "--stdout", "--no-cache")
            self.assertEqual(r.returncode, 2, r.stderr)

    def test_no_cache_writes_zero_files_and_uses_no_cache_sql_rpc_map(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "nc"
            (root / "src/app/api/ping").mkdir(parents=True)
            (root / "supabase/migrations").mkdir(parents=True)
            (root / "package.json").write_text(json.dumps({"name": "nc", "dependencies": {"next": "16"}}), encoding="utf-8")
            (root / "supabase/migrations/001.sql").write_text("CREATE TABLE t (id int);\n", encoding="utf-8")
            (root / "src/app/api/ping/route.ts").write_text("export async function GET() {}\n", encoding="utf-8")
            xdg = Path(td) / "xdg"
            env = os.environ.copy()
            env["XDG_RUNTIME_DIR"] = str(xdg)
            r = subprocess.run([sys.executable, str(TOOL_PATH), "--root", str(root), "--stdout", "--no-cache"], env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse((xdg / "route-auth-map").exists())
            self.assertFalse((xdg / "sql-rpc-map").exists())
            srm_sibling = TOOL_PATH.parent / "sql-rpc-map"
            if srm_sibling.is_file():
                self.assertIn("SQL schema:", r.stdout)
                self.assertIn("`1` tables", r.stdout)

    def test_sql_rpc_map_strict_containment_rejects_external_symlink(self):
        srm_sibling = TOOL_PATH.parent / "sql-rpc-map"
        if not srm_sibling.is_file():
            self.skipTest("sql-rpc-map sibling not present")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            outside = Path(td) / "outside-migs"
            outside.mkdir()
            (outside / "001_outside.sql").write_text("CREATE TABLE leaked_secret_tbl (id int);\n", encoding="utf-8")
            (root / "supabase").mkdir(parents=True)
            (root / "supabase/migrations").symlink_to(outside)
            env = os.environ.copy()
            env["SQL_RPC_MAP_STRICT_CONTAINMENT"] = "1"
            r = subprocess.run(
                [sys.executable, str(srm_sibling), "status", "--root", str(root), "--json", "--no-cache"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            payload = json.loads(r.stdout)
            self.assertTrue(payload["incomplete"])
            self.assertEqual(payload["table_count"], 0)

    def test_nested_git_subdir_checks_remote_cleanroom(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "clean-outer"
            sub = repo / "apps" / "web"
            sub.mkdir(parents=True)
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", "https://example.com/fliff-kalshi-tracker.git"], check=True)
            r = self._run("--root", str(sub), "--stdout", "--no-cache")
            self.assertEqual(r.returncode, 2, r.stderr)



    def test_sql_strict_containment_end_to_end_through_fleet_repo_map(self):
        srm_sibling = TOOL_PATH.parent / "sql-rpc-map"
        if not srm_sibling.is_file():
            self.skipTest("sql-rpc-map sibling not present")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            outside = Path(td) / "outside-migs"
            outside.mkdir()
            (outside / "002_ext.sql").write_text("CREATE TABLE leaked_ext_tbl (id int);\n", encoding="utf-8")
            (outside / "003_sub.sql").write_text("CREATE TABLE leaked_sub_tbl (id int);\n", encoding="utf-8")
            root.mkdir(parents=True, exist_ok=True)
            (root / "package.json").write_text(
                json.dumps({"name": "mixed-sql", "dependencies": {"next": "16.0.0", "@supabase/supabase-js": "2.0.0"}}),
                encoding="utf-8",
            )
            (root / "src/app/api/health").mkdir(parents=True)
            (root / "src/app/api/health/route.ts").write_text("export async function GET() { return new Response(String(1)); }\n", encoding="utf-8")
            (root / "supabase/migrations").mkdir(parents=True)
            (root / "supabase/migrations/001_ok.sql").write_text(
                "CREATE TABLE public.valid_tbl (id int primary key);\n"
                "CREATE FUNCTION public.valid_rpc() RETURNS int LANGUAGE sql AS $$ SELECT 1; $$;\n",
                encoding="utf-8",
            )
            (root / "supabase/migrations/002_ext.sql").symlink_to(outside / "002_ext.sql")
            (root / "packages/migrate").mkdir(parents=True)
            (root / "packages/migrate/linked_dir").symlink_to(outside)

            rj = self._run("--root", str(root), "--target", "REPO-MAP.md", "--json", "--no-cache")
            self.assertEqual(rj.returncode, 0, rj.stderr)
            snap = json.loads(rj.stdout)
            sm = snap["supabase"]["sql_rpc_map"]
            self.assertTrue(sm["incomplete"])
            self.assertEqual(sm["table_count"], 1)
            self.assertEqual(sm["function_count"], 1)
            rw = self._run("--root", str(root), "--target", "REPO-MAP.md", "--write", "--no-cache")
            self.assertEqual(rw.returncode, 0, rw.stderr)
            md = (root / "REPO-MAP.md").read_text(encoding="utf-8")
            self.assertIn("(incomplete)", md)
            self.assertNotIn("leaked_ext_tbl", md)
            self.assertNotIn("leaked_sub_tbl", md)

    def test_sql_rpc_map_standalone_no_followlinks_and_git_env_strip(self):
        srm_sibling = TOOL_PATH.parent / "sql-rpc-map"
        if not srm_sibling.is_file():
            self.skipTest("sql-rpc-map sibling not present")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            outside = Path(td) / "outside-sub"
            outside.mkdir()
            (outside / "001_outside.sql").write_text("CREATE TABLE external_linked_tbl (id int);\n", encoding="utf-8")
            (root / "packages/migrate").mkdir(parents=True)
            (root / "packages/migrate/001_local.sql").write_text("CREATE TABLE local_tbl (id int);\n", encoding="utf-8")
            (root / "packages/migrate/linked").symlink_to(outside)
            env = os.environ.copy()
            env.pop("SQL_RPC_MAP_STRICT_CONTAINMENT", None)
            env["GIT_CONFIG_COUNT"] = "1"
            env["GIT_CONFIG_KEY_0"] = "core.pager"
            env["GIT_CONFIG_VALUE_0"] = "false"
            env["GIT_CONFIG_PARAMETERS"] = "'core.autocrlf=false'"
            r = subprocess.run(
                [sys.executable, str(srm_sibling), "status", "--root", str(root), "--json", "--no-cache"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            payload = json.loads(r.stdout)
            self.assertEqual(payload["table_count"], 1)
            # v2.1: strict symlink containment is default-ON standalone (records symlinked subdir & marks incomplete)
            self.assertTrue(payload["incomplete"])
            # Explicit legacy opt-out still skips symlinked subdir without following links
            env_legacy = dict(env)
            env_legacy["SQL_RPC_MAP_STRICT_CONTAINMENT"] = "0"
            r_leg = subprocess.run(
                [sys.executable, str(srm_sibling), "status", "--root", str(root), "--json", "--no-cache"],
                env=env_legacy,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r_leg.returncode, 0, r_leg.stderr)
            p_leg = json.loads(r_leg.stdout)
            self.assertEqual(p_leg["table_count"], 1)
            self.assertFalse(p_leg["incomplete"])

    def test_sparse_checkout_structural_counts_and_label(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "sparse-design"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            (repo / "designs.json").write_text(json.dumps([{"id": "d1"}, {"id": "d2"}]), encoding="utf-8")
            (repo / "pieces/p1").mkdir(parents=True)
            (repo / "pieces/p1/piece.json").write_text('{"id":"p1"}', encoding="utf-8")
            (repo / "pieces/p2").mkdir(parents=True)
            (repo / "pieces/p2/piece.json").write_text('{"id":"p2"}', encoding="utf-8")
            (repo / "symlinked.txt").symlink_to("designs.json")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
            subprocess.run(["git", "-C", str(repo), "sparse-checkout", "set", "--no-cone", "/designs.json"], check=True)
            subprocess.run(["git", "-C", str(repo), "checkout", "-q"], check=True)
            self.assertFalse((repo / "pieces/p1/piece.json").exists())

            rj = self._run("--root", str(repo), "--target", "REPO-MAP.md", "--json", "--no-cache")
            self.assertEqual(rj.returncode, 0, rj.stderr)
            snap = json.loads(rj.stdout)
            self.assertIn("design-library", snap["stacks"])
            self.assertEqual(snap["extra"]["piece_dirs"], 2)
            self.assertEqual(snap["total_files"], 3)
            self.assertEqual(snap["sparse"]["materialized_files"], 1)
            self.assertEqual(snap["sparse"]["tracked_files"], 3)
            rw = self._run("--root", str(repo), "--target", "REPO-MAP.md", "--write", "--no-cache")
            self.assertEqual(rw.returncode, 0, rw.stderr)
            md = (repo / "REPO-MAP.md").read_text(encoding="utf-8")
            self.assertIn("sparse (", md)


    def test_b3_markdown_index_indented_code_inline_code_and_ref_links(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "docs").mkdir()
            (root / "docs/real.md").write_text("# Real\n", encoding="utf-8")
            (root / "docs/guide(v2).md").write_text("# Balanced\n", encoding="utf-8")
            (root / "docs/C#.md").write_text("# CSharp\n", encoding="utf-8")
            (root / "docs/INDEX.md").write_text(
                "# Index\n"
                "    [IndentedAfterHeading](code-indented.md)\n\n"
                "\t[TabAfterHeading](code-tab.md)\n\n"
                "- [Real](real.md \"Real doc\")\n"
                "    - [TightNested](missing-tight.md)\n\n"
                "- Guides\n\n"
                "    - [LooseBullet](missing-loose.md)\n\n"
                "1. First\n\n"
                "    1. [LooseOrdered](missing-ordered.md)\n\n"
                "- Inline code `[Fake](fake.md)` ignored.\n"
                "- Code label [`README`](missing-label.md) checked.\n"
                "- Balanced [v2](guide(v2).md?download#intro)\n"
                "- Absent balanced [MissingBal](missing(v2).md?dl#s)\n"
                "- Encoded [Language](C%23.md#intro)\n"
                "- External [Spec](HTTPS://example.org/spec) [Contact](MAILTO:ops@example.org) [Mirror](ftp://example.org/m) [CDN](//cdn.example.org/d)\n"
                "- Multi-line ref [Guide][intro]\n"
                "- Colon shortcut See [Guide2]: setup instructions\n\n"
                "```inline``` and [AfterTripleTick](missing-after.md)\n\n"
                "[intro]:\n"
                "  missing-multiline.md\n\n"
                "[Guide2]: missing-colon.md\n",
                encoding="utf-8",
            )
            rw = self._run("--root", str(root), "--target", "docs/generated/REPO-MAP.md", "--write", "--no-cache")
            self.assertEqual(rw.returncode, 0, rw.stderr)
            rc = self._run("--root", str(root), "--target", "docs/generated/REPO-MAP.md", "--check", "--json", "--no-cache")
            self.assertEqual(rc.returncode, 1, rc.stdout)
            chk = json.loads(rc.stdout)
            self.assertFalse(chk["stale"])
            missing = set(chk["index_missing"])
            for ok_path in ("real.md", "guide(v2).md", "fake.md", "code-indented.md", "code-tab.md"):
                self.assertNotIn(ok_path, missing, f"{ok_path} should not be missing: {missing}")
            expected_missing = {
                "missing-tight.md",
                "missing-loose.md",
                "missing-ordered.md",
                "missing-label.md",
                "missing-multiline.md",
                "missing-colon.md",
                "missing-after.md",
                "missing(v2).md",
            }
            self.assertEqual(missing, expected_missing)

    def test_n5_sparse_checkout_catches_working_tree_deletion(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "sparse-del"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.c"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
            (repo / ".codex").mkdir()
            (repo / "docs").mkdir()
            (repo / "docs/sparse-doc.md").write_text("# Sparse\n", encoding="utf-8")
            (repo / "docs/deleted-doc.md").write_text("# Deleted\n", encoding="utf-8")
            (repo / ".codex/context-manifest.json").write_text(
                json.dumps({
                    "always": [
                        {"path": "docs/sparse-doc.md", "required": True},
                        {"path": "docs/deleted-doc.md", "required": True},
                    ]
                }),
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "sparse-checkout", "set", "--no-cone", "/.codex/context-manifest.json", "/docs/deleted-doc.md"],
                check=True,
            )
            subprocess.run(["git", "-C", str(repo), "checkout", "-q"], check=True)
            # Delete a materialized (H) required doc from working tree
            (repo / "docs/deleted-doc.md").unlink()

            r = self._run("--root", str(repo), "--json", "--no-cache")
            self.assertEqual(r.returncode, 0, r.stderr)
            cm = json.loads(r.stdout)["context_manifest"]
            self.assertNotIn("docs/sparse-doc.md", cm["missing_required"])
            self.assertIn("docs/deleted-doc.md", cm["missing_required"])


    def test_sql_compute_fingerprint_o_nofollow_rejects_symlink(self):
        srm_sibling = TOOL_PATH.parent / "sql-rpc-map"
        if not srm_sibling.is_file():
            self.skipTest("sql-rpc-map sibling not present")
        import importlib.util
        from importlib.machinery import SourceFileLoader
        loader = SourceFileLoader("srm_fp_mod", str(srm_sibling))
        spec = importlib.util.spec_from_loader("srm_fp_mod", loader)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        sys.modules["srm_fp_mod"] = mod
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            real = Path(td) / "outside.sql"
            real.write_text("CREATE TABLE t (id int);\n", encoding="utf-8")
            sym = root / "001_sym.sql"
            sym.symlink_to(real)
            ok_sql = root / "000_ok.sql"
            ok_sql.write_text("CREATE TABLE ok_tbl (id int);\n", encoding="utf-8")
            _, errs = mod.compute_fingerprint(root, [("000_ok.sql", ok_sql), ("001_sym.sql", sym)])
            self.assertEqual(len(errs), 1)
            self.assertEqual(errs[0]["file"], "001_sym.sql")
            self.assertTrue(
                any(k in errs[0]["error"].lower() for k in ("symbolic", "eloop", "symlink")),
                f"unexpected error: {errs[0]['error']!r}",
            )

    def test_non_cleanroom_repo_with_cleanroom_named_tracked_file_skips_cleanly(self):
        # 1. Git repo with benign regular file containing a clean-room token in its path
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "benign-app"
            repo.mkdir()
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            (repo / "README.md").write_text("# Benign App\n", encoding="utf-8")
            (repo / "src" / "ledgercheck-consumer").mkdir(parents=True)
            (repo / "src" / "ledgercheck-consumer" / "pin.json").write_text('{"ok": true}\n', encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

            r = self._run("--root", str(repo), "--json", "--no-cache")
            self.assertEqual(r.returncode, 0, r.stderr)
            data = json.loads(r.stdout)
            self.assertNotIn("src", data["top_dirs"])
            self.assertEqual(data["top_dirs"].get("."), 1)
            self.assertNotIn("ledgercheck", r.stdout.lower())

            # Replacing tracked file with a symlink pointing to a clean-room target MUST still exit 2
            ext_cr = Path(td) / "ledgercheck" / "secret.json"
            ext_cr.parent.mkdir(parents=True)
            ext_cr.write_text("{}", encoding="utf-8")
            victim = repo / "src" / "ledgercheck-consumer" / "pin.json"
            victim.unlink()
            victim.symlink_to(ext_cr)
            r_sym = self._run("--root", str(repo), "--json", "--no-cache")
            self.assertEqual(r_sym.returncode, 2, r_sym.stderr)
            victim.unlink()

            # Clean-room --target MUST still exit 2 (with symlink already removed)
            r_tgt = self._run("--root", str(repo), "--target", "docs/ledgercheck.md", "--no-cache")
            self.assertEqual(r_tgt.returncode, 2, r_tgt.stderr)

            # Clean-room git remote MUST still exit 2
            subprocess.run(
                ["git", "-C", str(repo), "remote", "add", "origin", "https://github.com/org/fliff-kalshi-tracker.git"],
                check=True,
            )
            r_rem = self._run("--root", str(repo), "--json", "--no-cache")
            self.assertEqual(r_rem.returncode, 2, r_rem.stderr)

        # 2. Non-git directory with benign clean-room-named file & dir skips cleanly
        with tempfile.TemporaryDirectory() as td:
            nongit = Path(td) / "plain-dir"
            nongit.mkdir()
            (nongit / "README.md").write_text("# Plain\n", encoding="utf-8")
            (nongit / "src" / "ledgercheck-consumer").mkdir(parents=True)
            (nongit / "src" / "ledgercheck-consumer" / "pin.json").write_text('{"ok": true}\n', encoding="utf-8")
            (nongit / "fliff-kalshi-tracker").mkdir()
            (nongit / "fliff-kalshi-tracker" / "notes.md").write_text("# Notes\n", encoding="utf-8")

            r = self._run("--root", str(nongit), "--json", "--no-cache")
            self.assertEqual(r.returncode, 0, r.stderr)
            data = json.loads(r.stdout)
            self.assertEqual(data["top_dirs"].get("."), 1)
            self.assertNotIn("src", data["top_dirs"])
            self.assertNotIn("fliff-kalshi-tracker", data["top_dirs"])
            self.assertNotIn("ledgercheck", r.stdout.lower())

            # Symlink to clean-room path inside non-git dir MUST still exit 2
            ext_cr = Path(td) / "lcui" / "x.txt"
            ext_cr.parent.mkdir(parents=True)
            ext_cr.write_text("x", encoding="utf-8")
            (nongit / "badlink").symlink_to(ext_cr)
            r_sym = self._run("--root", str(nongit), "--json", "--no-cache")
            self.assertEqual(r_sym.returncode, 2, r_sym.stderr)

        # 3. Clean-room root directory MUST still exit 2
        with tempfile.TemporaryDirectory() as td:
            cr_root = Path(td) / "ledgercheck"
            cr_root.mkdir()
            (cr_root / "README.md").write_text("# No\n", encoding="utf-8")
            r_root = self._run("--root", str(cr_root), "--json", "--no-cache")
            self.assertEqual(r_root.returncode, 2, r_root.stderr)

    def test_supabase_skips_cleanroom_named_routes_actions_and_migrations(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "next-supa-app"
            repo.mkdir()
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            (repo / "package.json").write_text(
                json.dumps({"name": "next-supa-app", "dependencies": {"next": "15.0.0", "@supabase/supabase-js": "2.0.0"}}),
                encoding="utf-8",
            )
            (repo / "src/app/api/health").mkdir(parents=True)
            (repo / "src/app/api/health/route.ts").write_text(
                "export async function GET() { return Response.json({ ok: true }); }\n",
                encoding="utf-8",
            )
            (repo / "src/app/api/ledgercheck-sync").mkdir(parents=True)
            (repo / "src/app/api/ledgercheck-sync/route.ts").write_text(
                "export async function POST() { return Response.json({ secret: true }); }\n",
                encoding="utf-8",
            )
            (repo / "src/lib/ledgercheck-consumer").mkdir(parents=True)
            (repo / "src/lib/ledgercheck-consumer/actions.ts").write_text(
                "'use server';\nexport async function doSync() { return { ok: true }; }\n",
                encoding="utf-8",
            )
            (repo / "supabase/migrations").mkdir(parents=True)
            (repo / "supabase/migrations/20260101_init.sql").write_text(
                "CREATE TABLE public.items (id int primary key);\n",
                encoding="utf-8",
            )
            (repo / "supabase/migrations/20260102_ledgercheck_consumer.sql").write_text(
                "CREATE TABLE public.secret_tbl (id int primary key);\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

            r = self._run("--root", str(repo), "--json", "--no-cache")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn("ledgercheck", r.stdout.lower())
            data = json.loads(r.stdout)
            ns = data["supabase"]
            self.assertEqual(ns["api_route_files"], 1)
            self.assertEqual(ns["migration_count"], 1)
            ram = ns["route_auth_map"]
            self.assertEqual(ram["api_route_count"], 1)
            self.assertEqual(ram["server_action_count"], 0)
            srm = ns["sql_rpc_map"]
            self.assertEqual(srm["migration_count"], 1)
            self.assertEqual(srm["table_count"], 1)

            # Symlinked route pointing to external clean-room target MUST exit 2
            ext_cr = Path(td) / "ledgercheck" / "evil.ts"
            ext_cr.parent.mkdir(parents=True)
            ext_cr.write_text("export async function GET() {}\n", encoding="utf-8")
            bad_route = repo / "src/app/api/health/route.ts"
            orig_route = bad_route.read_text(encoding="utf-8")
            bad_route.unlink()
            bad_route.symlink_to(ext_cr)
            r_sym_route = self._run("--root", str(repo), "--json", "--no-cache")
            self.assertEqual(r_sym_route.returncode, 2, r_sym_route.stderr)
            bad_route.unlink()
            bad_route.write_text(orig_route, encoding="utf-8")

            # Symlinked migration pointing to external clean-room target MUST exit 2
            ext_sql = Path(td) / "ledgercheck" / "evil.sql"
            ext_sql.write_text("CREATE TABLE public.bad (id int);\n", encoding="utf-8")
            bad_mig = repo / "supabase/migrations/20260101_init.sql"
            orig_mig = bad_mig.read_text(encoding="utf-8")
            bad_mig.unlink()
            bad_mig.symlink_to(ext_sql)
            r_sym_mig = self._run("--root", str(repo), "--json", "--no-cache")
            self.assertEqual(r_sym_mig.returncode, 2, r_sym_mig.stderr)
            bad_mig.unlink()
            bad_mig.write_text(orig_mig, encoding="utf-8")


class TestFleetRepoMapExitCodes(unittest.TestCase):
    def _run(self, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, str(TOOL_PATH), *args],
            env=env,
            capture_output=True,
            text=True,
        )

    def test_version_exit_code(self) -> None:
        r = self._run("--version")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("2.4.1", r.stdout)

    def test_git_ls_files_error_exits_3(self) -> None:
        import shutil, stat
        real_git = shutil.which("git")
        assert real_git
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "badgit"
            repo.mkdir()
            subprocess.run([real_git, "-C", str(repo), "init", "-q"], check=True)
            subprocess.run([real_git, "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
            subprocess.run([real_git, "-C", str(repo), "config", "user.name", "Test"], check=True)
            (repo / "README.md").write_text("# Valid repo with failing ls-files\n", encoding="utf-8")
            subprocess.run([real_git, "-C", str(repo), "add", "README.md"], check=True)
            subprocess.run([real_git, "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
            shim_dir = Path(td) / "bin"
            shim_dir.mkdir()
            shim = shim_dir / "git"
            shim.write_text(
                f"#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = \"ls-files\" ]; then\n    echo \"fatal: simulated ls-files error\" >&2\n    exit 128\n  fi\ndone\nexec {real_git} \"$@\"\n",
                encoding="utf-8",
            )
            shim.chmod(shim.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            env_extra = {"PATH": f"{shim_dir}:{os.environ.get('PATH', '')}"}
            r = self._run("--root", str(repo), "--check", "--no-cache", env_extra=env_extra)
            self.assertEqual(r.returncode, 3, f"expected exit 3, got {r.returncode}: stderr={r.stderr}")
            self.assertIn("git ls-files", r.stderr)



    def test_v2_structural_mode_invariant_to_ordinary_file_churn(self):
        """Phase 0: --mode structural MUST stay byte-identical when ordinary files are added/removed."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "package.json").write_text('{"dependencies":{"next":"16.0.0","@supabase/supabase-js":"2.0.0"}}\n')
            (root / "src/app/api/items").mkdir(parents=True)
            (root / "src/app/api/items/route.ts").write_text("export async function GET() { return Response.json({}); }\n")
            (root / "src/lib").mkdir(parents=True)
            (root / "src/lib/a.ts").write_text("export const a = 1;\n")
            (root / "supabase/migrations").mkdir(parents=True)
            (root / "supabase/migrations/001_init.sql").write_text("CREATE TABLE public.items (id int);\n")
            (root / "docs/generated").mkdir(parents=True)

            rw = self._run("--root", str(root), "--mode", "structural", "--write", "--no-cache")
            self.assertEqual(rw.returncode, 0, rw.stderr)
            before = (root / "docs/generated/REPO-MAP.md").read_text()
            self.assertIn("**Mode:** `structural`", before)
            self.assertNotIn("Files (non-ignored)", before)
            self.assertIn("`/api/items`", before)
            self.assertIn("`src/`", before)

            # Add 2 ordinary helper + test files and another route under same `/api/items` prefix
            (root / "src/lib/b.ts").write_text("export const b = 2;\n")
            (root / "src/lib/b.test.ts").write_text("import { b } from './b';\n")
            (root / "src/app/api/items/detail").mkdir(parents=True)
            (root / "src/app/api/items/detail/route.ts").write_text("export async function GET() { return Response.json({}); }\n")

            rc = self._run("--root", str(root), "--mode", "structural", "--check", "--no-cache")
            self.assertEqual(rc.returncode, 0, f"ordinary file churn should NOT drift structural mode: {rc.stderr}")

            # Adding a NEW top-level directory MUST trigger structural drift (rc=1)
            (root / "workers").mkdir()
            (root / "workers/run.ts").write_text("export const w = 1;\n")
            rc2 = self._run("--root", str(root), "--mode", "structural", "--check", "--no-cache")
            self.assertEqual(rc2.returncode, 1)

    def test_v2_live_cache_hit_and_dirty_invalidation_and_no_cache(self):
        """Phase 1: --live caches by HEAD+dirty state, invalidates on edit, and --no-cache writes zero files."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            xdg = Path(td) / "xdg"
            root.mkdir()
            xdg.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
            (root / "README.md").write_text("# hi\n")
            (root / "src").mkdir()
            (root / "src/a.ts").write_text("export const x = 1;\n")
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)

            env = dict(os.environ, XDG_RUNTIME_DIR=str(xdg))
            r_nc = subprocess.run([str(TOOL_PATH), "graph", "--root", str(root), "--no-cache"], capture_output=True, text=True, env=env)
            self.assertEqual(r_nc.returncode, 0, r_nc.stderr)
            self.assertFalse((xdg / "fleet-repo-map").exists(), "--no-cache must write zero cache files")

            r1 = subprocess.run([str(TOOL_PATH), "slice", "src/a.ts", "--root", str(root), "--live", "--json"], capture_output=True, text=True, env=env)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            d1 = json.loads(r1.stdout)
            self.assertFalse(d1["cache_hit"])

            r2 = subprocess.run([str(TOOL_PATH), "slice", "src/a.ts", "--root", str(root), "--live", "--json"], capture_output=True, text=True, env=env)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            d2 = json.loads(r2.stdout)
            self.assertTrue(d2["cache_hit"])

            # Mutate file -> fingerprint MUST change -> cache miss & fresh result
            (root / "src/a.ts").write_text("export const x = 1;\nexport const y = 2;\n")
            r3 = subprocess.run([str(TOOL_PATH), "slice", "src/a.ts", "--root", str(root), "--live", "--json"], capture_output=True, text=True, env=env)
            self.assertEqual(r3.returncode, 0, r3.stderr)
            d3 = json.loads(r3.stdout)
            self.assertFalse(d3["cache_hit"])

    def test_v2_pagerank_hubs_cycles_graph_slice_and_blast_radius(self):
        """Phase 2: PageRank hubs, Tarjan cycle detection, unified repo-graph.json, slice, blast-radius, clean-room."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo"
            root.mkdir()
            (root / "package.json").write_text('{"dependencies":{"next":"16.0.0","@supabase/supabase-js":"2.0.0"}}\n')
            (root / "tsconfig.json").write_text(
                '{\n  // JSONC comment\n  "compilerOptions": {\n    "paths": { "@/*": ["./src/*"] },\n  },\n  /* block comment */\n  "include": ["**/*.ts", "**/*.tsx"],\n}\n'
            )
            (root / "src/lib").mkdir(parents=True)
            (root / "src/app/api/orders").mkdir(parents=True)
            (root / "src/app/api/orders/route.test.ts").write_text(
                "import { GET } from './route';\nconst url = '/api/orders';\n"
            )
            # Core hub imported by 3 modules
            (root / "src/lib/auth.ts").write_text("export function requireAdmin() { return true; }\nexport type Role = 'admin';\n")
            (root / "src/lib/a.ts").write_text("import { requireAdmin } from '@/lib/auth';\nimport { b } from './b';\nexport const a = () => [requireAdmin, b];\n")
            (root / "src/lib/b.ts").write_text("import { requireAdmin } from '@/lib/auth';\nimport { a } from './a';\nexport const b = () => [requireAdmin, a];\n")
            (root / "src/app/api/orders/route.ts").write_text(
                "import { requireAdmin } from '@/lib/auth';\n"
                "import { createAdminClientTyped } from '@/lib/supabase';\n"
                "export async function GET() {\n"
                "  await requireAdmin();\n"
                "  const db = createAdminClientTyped();\n"
                "  await db.rpc('get_orders');\n"
                "  return Response.json(await db.from('orders').select());\n"
                "}\n"
            )
            (root / "supabase/migrations").mkdir(parents=True)
            (root / "supabase/migrations/20261201_orders.sql").write_text(
                "CREATE TABLE public.orders (id uuid primary key);\n"
                "ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;\n"
                "ALTER TABLE public.orders FORCE ROW LEVEL SECURITY;\n"
                "CREATE POLICY orders_sel ON public.orders FOR SELECT TO authenticated USING (true);\n"
                "CREATE OR REPLACE FUNCTION public.get_orders() RETURNS void LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;\n"
            )
            (root / ".codex").mkdir()
            (root / "docs").mkdir()
            (root / "docs/orders.md").write_text("# Orders\n")
            (root / ".codex/context-manifest.json").write_text(
                json.dumps({"routes": [{"name": "orders", "paths": ["src/app/api/orders/**"], "documents": [{"path": "docs/orders.md", "required": True}]}]})
            )

            # Unified graph JSON
            out_g = Path(td) / "out-graph.json"
            rg = self._run("graph", "--root", str(root), "--no-cache", "--output", str(out_g), "--json")
            self.assertEqual(rg.returncode, 0, rg.stderr)
            g = json.loads(out_g.read_text())
            self.assertEqual(g["schema_version"], 1)
            self.assertEqual(g["hubs"][0]["file"], "src/lib/auth.ts")
            self.assertGreaterEqual(g["hubs"][0]["in_degree"], 3)
            self.assertEqual(g["stats"]["cycles"], 1)
            self.assertEqual(g["cycles"][0], ["src/lib/a.ts", "src/lib/b.ts"])

            # Slice on API route
            rs = self._run("slice", "/api/orders", "--root", str(root), "--no-cache", "--hops", "2", "--json")
            self.assertEqual(rs.returncode, 0, rs.stderr)
            sl = json.loads(rs.stdout)
            self.assertTrue(sl["ok"])
            self.assertIn("src/app/api/orders/route.ts", sl["matched_files"])
            self.assertIn("src/lib/auth.ts", sl["callees_1hop"])
            self.assertIn("src/app/api/orders/route.test.ts", sl["tests"])
            self.assertIn("docs/orders.md", sl["governing_docs"])
            self.assertIn("public.get_orders()", sl["rpcs"])
            self.assertNotIn("note", sl["rpcs"]["public.get_orders()"], f"RPC join missed migration index: {sl['rpcs']['public.get_orders()']}")
            self.assertEqual(sl["rpcs"]["public.get_orders()"]["security"], "DEFINER")
            self.assertEqual(sl["rpcs"]["public.get_orders()"]["file"], "supabase/migrations/20261201_orders.sql")
            self.assertIn("public.orders", sl["tables"])
            self.assertTrue(sl["tables"]["public.orders"]["force_rls"])

            # Verify graph RPC route_callers populated via signature-agnostic join
            rpc_rec = g["nodes"]["sql_rpcs"]["public.get_orders()"]
            self.assertEqual(rpc_rec["security"], "DEFINER")
            self.assertEqual(len(rpc_rec["route_callers"]), 1)
            self.assertEqual(rpc_rec["route_callers"][0]["route"], "/api/orders")

            # Blast-radius on SQL table `orders`
            rb = self._run("blast-radius", "orders", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(rb.returncode, 0, rb.stderr)
            br = json.loads(rb.stdout)
            self.assertTrue(br["ok"])
            self.assertIn("public.orders", br["tables"])
            self.assertTrue(br["tables"]["public.orders"]["rls_enabled"])
            self.assertTrue(br["tables"]["public.orders"]["force_rls"])
            self.assertIn("supabase/migrations/20261201_orders.sql", br["migrations"])
            self.assertEqual(len(br["rls_policies"]), 1)
            self.assertIn("/api/orders", br["service_role_routes"])
            self.assertIn("src/app/api/orders/route.test.ts", br["tests"])
            self.assertIn("docs/orders.md", br["governing_docs"])

            # Blast-radius on RPC `get_orders` MUST find RPC metadata, migration, and /api/orders
            rbr = self._run("blast-radius", "get_orders", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(rbr.returncode, 0, rbr.stderr)
            br_rpc = json.loads(rbr.stdout)
            self.assertTrue(br_rpc["ok"])
            self.assertIn("public.get_orders()", br_rpc["rpcs"])
            self.assertEqual(br_rpc["rpcs"]["public.get_orders()"]["security"], "DEFINER")
            self.assertIn("supabase/migrations/20261201_orders.sql", br_rpc["migrations"])
            self.assertIn("/api/orders", br_rpc["service_role_routes"])

            # Full-mode markdown includes PageRank hub table & cycle note
            rf = self._run("--root", str(root), "--mode", "full", "--no-cache", "--stdout")
            self.assertEqual(rf.returncode, 0, rf.stderr)
            self.assertIn("### Core Module Hubs (PageRank)", rf.stdout)
            self.assertIn("`src/lib/auth.ts`", rf.stdout)
            self.assertIn("Import cycles:", rf.stdout)

            # Clean-room exit 2 on all new subcommands
            for sub in ("graph", "slice", "blast-radius"):
                args_c = [sub] + (["foo"] if sub != "graph" else []) + ["--root", "/tmp/ledgercheck", "--no-cache"]
                rcr = self._run(*args_c)
                self.assertEqual(rcr.returncode, 2, f"{sub} failed clean-room exit 2: {rcr.stderr}")


    def test_workspace_delegation_invalidates_live_graph_on_ignored_lib_edit(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "workspace"
            cache = Path(td) / "cache"
            cache.mkdir(mode=0o700)
            route = root / "web/portal/app/api/monitor/route.ts"
            handler = root / "web/portal/lib/monitor.ts"
            route.parent.mkdir(parents=True)
            handler.parent.mkdir()
            route.write_text('import { monitor } from "../../../lib/monitor";\nexport const GET = monitor;\n')
            handler.write_text("export function monitor(req: Request) { return verifyCronSecret(req); }\n")
            (root / ".gitignore").write_text("web/portal/lib/\n")
            subprocess.run(["git", "init", "-q", "-b", "fixture", str(root)], check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.org",
                            "commit", "-qm", "fixture"], cwd=root, check=True)

            def read_route():
                p = self._run("slice", route.relative_to(root).as_posix(), "--root", str(root),
                              "--live", "--json", env_extra={"XDG_RUNTIME_DIR": str(cache)})
                self.assertEqual(p.returncode, 0, p.stderr)
                data = json.loads(p.stdout)
                return data["routes"][0]["auth_class"], data["cache_hit"]

            self.assertEqual(read_route(), ("cron-or-token", False))
            self.assertEqual(read_route(), ("cron-or-token", True))
            handler.write_text("export function monitor() { return Response.json({}); }\n")
            self.assertEqual(read_route(), ("public-or-unclassified", False))

    def test_v2_r2_untracked_dir_invalidation_and_turso_structural_gt10_prefixes(self):
        """Astra P1-4 & P1-5 regressions: untracked dir edits invalidate live cache; Turso structural ignores frequency."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "tursoapp"
            xdg = Path(td) / "xdg"
            root.mkdir()
            xdg.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
            (root / "package.json").write_text('{"dependencies":{"next":"16.0.0","@libsql/client":"0.14.0"}}\n')
            for i in range(12):
                d = root / f"src/app/api/p{i:02d}"
                d.mkdir(parents=True)
                (d / "route.ts").write_text("export async function GET() { return Response.json({}); }\n")
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)

            # Write structural map
            rw = self._run("--root", str(root), "--mode", "structural", "--write", "--no-cache")
            self.assertEqual(rw.returncode, 0, rw.stderr)
            # Add 5 routes under prefix p11 (was #12 alphabetically/frequency) -> structural map MUST NOT drift!
            for j in range(5):
                sub = root / f"src/app/api/p11/s{j}"
                sub.mkdir(parents=True)
                (sub / "route.ts").write_text("export async function GET() { return Response.json({}); }\n")
            subprocess.run(["git", "add", "src/app/api/p11"], cwd=root, check=True)
            rc = self._run("--root", str(root), "--mode", "structural", "--check", "--no-cache")
            self.assertEqual(rc.returncode, 0, f"Turso structural drifted on existing prefix frequency change: {rc.stderr}")

            # Untracked directory in-place file edit MUST invalidate --live graph cache!
            udir = root / "src/app/api/untracked-dir"
            udir.mkdir(parents=True)
            ufile = udir / "route.ts"
            ufile.write_text("export async function GET() { return Response.json({}); }\n")
            env = dict(os.environ, XDG_RUNTIME_DIR=str(xdg))
            r1 = subprocess.run([str(TOOL_PATH), "graph", "--root", str(root), "--live"], capture_output=True, text=True, env=env)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            # Edit file inside untracked dir (same directory mtime, file content & size change)
            ufile.write_text("export async function GET() { await requireAdmin(); return Response.json({ ok: true }); }\n")
            r2 = subprocess.run([str(TOOL_PATH), "slice", "src/app/api/untracked-dir/route.ts", "--root", str(root), "--live", "--json"], capture_output=True, text=True, env=env)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            sl = json.loads(r2.stdout)
            self.assertFalse(sl["cache_hit"], "in-place edit inside untracked dir MUST invalidate live cache")
            self.assertEqual(sl["routes"][0]["auth_class"], "session-rbac")


    def test_v2_r3_exact_overload_migration_roots_catalogs_and_gt24_dirs(self):
        """Astra Round-2 P1-2, P1-3, P1-4 + non-blocking sensitivity regressions."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "r3app"
            root.mkdir()
            (root / "package.json").write_text('{"dependencies":{"next":"16.0.0"}}\n')
            # Custom non-default tsconfig alias `@custom/*` + `**/*.ts` to prove JSONC parser works beyond fallback
            (root / "tsconfig.json").write_text(
                '{\n  // JSONC line comment\n  "compilerOptions": { "paths": { "@custom/*": ["./custom/*"] }, },\n  /* block comment */\n  "include": ["**/*.ts"]\n}\n'
            )
            (root / "custom").mkdir()
            (root / "custom/helper.ts").write_text("export const h = 1;\n")
            # Pure server-action Next.js app (NO /api/ routes!) + db/migrations/ root (NO supabase/migrations/!)
            (root / "src/lib/actions").mkdir(parents=True)
            (root / "src/lib/actions/orders.ts").write_text(
                '"use server";\n'
                'import { h } from "@custom/helper";\n'
                'export async function runAct() {\n'
                '  await requireAdmin();\n'
                '  const db = createAdminClientTyped();\n'
                '  await db.rpc("get_orders");\n'
                '  return h;\n'
                '}\n'
            )
            (root / "db/migrations").mkdir(parents=True)
            (root / "db/migrations/001_init.SQL").write_text(
                "CREATE OR REPLACE FUNCTION public.get_orders(p_id uuid) RETURNS void LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;\n"
                "CREATE OR REPLACE FUNCTION public.get_orders(p_code text) RETURNS void LANGUAGE sql SECURITY INVOKER AS $$ SELECT 1; $$;\n"
                "DROP FUNCTION public.get_orders(uuid);\n"
            )
            # Also verify 26 top-level directories all contribute to structural drift (no [:24] truncation!)
            for i in range(25):
                d = root / f"d{i:02d}"
                d.mkdir()
                (d / "x.txt").write_text("x\n")

            rg = self._run("graph", "--root", str(root), "--no-cache")
            self.assertEqual(rg.returncode, 0, rg.stderr)
            g = json.loads(rg.stdout)
            self.assertFalse(g["incomplete"])
            # P1-3: server action + db/migrations discovered even without /api/ or supabase/
            self.assertEqual(g["stats"]["server_actions"], 1)
            self.assertEqual(g["stats"]["sql_migrations"], 1)
            self.assertEqual(g["stats"]["sql_rpcs"], 1)
            # Custom non-default @custom/helper import resolved!
            self.assertIn("custom/helper.ts", g["nodes"]["files"]["src/lib/actions/orders.ts"].get("imports", []))

            # P1-2: dropped signature `public.get_orders(uuid)` MUST NOT return active `text` overload!
            rb_drop = self._run("blast-radius", "public.get_orders(uuid)", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(rb_drop.returncode, 0, rb_drop.stderr)
            bd = json.loads(rb_drop.stdout)
            self.assertEqual(bd["rpcs"], {}, f"dropped overload matched wrong active overload: {bd}")
            self.assertFalse(bd["ok"], f"dropped overload must not claim ok=True via bare-name route fallback: {bd}")

            # Active exact signature MUST match!
            rb_act = self._run("blast-radius", "public.get_orders(text)", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(rb_act.returncode, 0, rb_act.stderr)
            ba = json.loads(rb_act.stdout)
            self.assertIn("public.get_orders(text)", ba["rpcs"])

            # P1-4b: Structural map with 25 dirs -> adding 26th alphabetically-later dir `zzz_workers/` MUST drift!
            rw = self._run("--root", str(root), "--mode", "structural", "--write", "--no-cache")
            self.assertEqual(rw.returncode, 0, rw.stderr)
            (root / "zzz_workers").mkdir()
            (root / "zzz_workers/run.ts").write_text("export const w = 1;\n")
            rc = self._run("--root", str(root), "--mode", "structural", "--check", "--no-cache")
            self.assertEqual(rc.returncode, 1, "26th top-level directory MUST trigger structural drift")

            # P1-4a: Supabase catalog parity includes permission-matrix.md & financial-sql-entry-catalog.json
            (root / "package.json").write_text('{"dependencies":{"next":"16.0.0","@supabase/supabase-js":"2.0.0"}}\n')
            (root / "src/app/api/ping").mkdir(parents=True, exist_ok=True)
            (root / "src/app/api/ping/route.ts").write_text("export async function GET() { return Response.json({}); }\n")
            (root / "supabase/migrations").mkdir(parents=True, exist_ok=True)
            (root / "supabase/migrations/001.sql").write_text("SELECT 1;\n")
            (root / "docs/generated").mkdir(parents=True, exist_ok=True)
            (root / "docs/generated/permission-matrix.md").write_text("# perms\n")
            (root / "docs/generated/financial-sql-entry-catalog.json").write_text("{}\n")
            rs_md = self._run("--root", str(root), "--mode", "structural", "--no-cache", "--stdout")
            self.assertEqual(rs_md.returncode, 0, rs_md.stderr)
            self.assertIn("docs/generated/permission-matrix.md", rs_md.stdout)
            self.assertIn("docs/generated/financial-sql-entry-catalog.json", rs_md.stdout)


    def test_v2_r4_untracked_migration_direct_rpc_slice_and_nested_root_cache(self):
        """Fresh Astra #4, #5, #6: untracked first migration, direct RPC slice, and nested-root live cache invalidation."""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "mono"
            xdg = Path(td) / "xdg"
            repo.mkdir()
            xdg.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            # Tracked file in nested subdir `apps/web`
            sub = repo / "apps/web"
            (sub / "src").mkdir(parents=True)
            (sub / "src/a.ts").write_text("export const a = 1;\n")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

            # #4: First migration is UNTRACKED at db/migrations/001_init.SQL
            (sub / "db/migrations").mkdir(parents=True)
            (sub / "db/migrations/001_init.SQL").write_text(
                "CREATE OR REPLACE FUNCTION public.calc_fee(p_code text) RETURNS void LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;\n"
            )
            env = dict(os.environ, XDG_RUNTIME_DIR=str(xdg))
            rg = subprocess.run([str(TOOL_PATH), "graph", "--root", str(sub), "--live"], capture_output=True, text=True, env=env)
            self.assertEqual(rg.returncode, 0, rg.stderr)
            g = json.loads(rg.stdout)
            self.assertEqual(g["stats"]["sql_migrations"], 1, f"untracked first migration missed: {g['stats']}")
            self.assertIn("public.calc_fee(text)", g["nodes"]["sql_rpcs"])

            # #5: Direct RPC target in `slice` (both exact signature and bare name!)
            rs1 = subprocess.run([str(TOOL_PATH), "slice", "public.calc_fee(text)", "--root", str(sub), "--live", "--json"], capture_output=True, text=True, env=env)
            self.assertEqual(rs1.returncode, 0, rs1.stderr)
            d1 = json.loads(rs1.stdout)
            self.assertTrue(d1["ok"], f"direct RPC signature slice failed: {d1}")
            self.assertIn("public.calc_fee(text)", d1["rpcs"])
            self.assertEqual(d1["rpcs"]["public.calc_fee(text)"]["security"], "DEFINER")

            rs2 = subprocess.run([str(TOOL_PATH), "slice", "calc_fee", "--root", str(sub), "--live", "--json"], capture_output=True, text=True, env=env)
            self.assertEqual(rs2.returncode, 0, rs2.stderr)
            d2 = json.loads(rs2.stdout)
            self.assertTrue(d2["ok"], f"direct bare RPC slice failed: {d2}")
            self.assertIn("public.calc_fee(text)", d2["rpcs"])

            # #6: Repeated edits to an already-dirty file in nested repo root `apps/web` MUST invalidate live cache!
            (sub / "src/a.ts").write_text("export const a = 2;\n")
            rc1 = subprocess.run([str(TOOL_PATH), "slice", "src/a.ts", "--root", str(sub), "--live", "--json"], capture_output=True, text=True, env=env)
            self.assertEqual(rc1.returncode, 0, rc1.stderr)
            self.assertFalse(json.loads(rc1.stdout)["cache_hit"])
            # Second edit while already dirty (same git status code ` M`, different content/size/mtime!)
            (sub / "src/a.ts").write_text("export const a = 2;\nexport const extraSym = 3;\n")
            rc2 = subprocess.run([str(TOOL_PATH), "slice", "src/a.ts", "--root", str(sub), "--live", "--json"], capture_output=True, text=True, env=env)
            self.assertEqual(rc2.returncode, 0, rc2.stderr)
            self.assertFalse(json.loads(rc2.stdout)["cache_hit"], "nested repo root second dirty edit reused stale cache!")


    def test_r6_inaccessible_and_dangling_migration_parents_and_git_toplevel_untracked(self) -> None:
        # 1) Dangling parent symlink `db -> /nonexistent` must delegate to sql-rpc-map and set incomplete=True
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo-dangle"
            root.mkdir()
            (root / "package.json").write_text('{"name":"dangle"}')
            os.symlink("/nonexistent-target-for-test", root / "db")
            r = self._run("graph", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            g = json.loads(r.stdout)
            self.assertTrue(g["incomplete"], f"expected incomplete=True for dangling db symlink: {g.get('errors')}")

        # 2) Non-searchable parent dir `db/` (chmod 000) must delegate to sql-rpc-map and set incomplete=True
        if os.geteuid() != 0:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td) / "repo-eacces"
                root.mkdir()
                (root / "package.json").write_text('{"name":"eacces"}')
                (root / "db" / "migrations").mkdir(parents=True)
                (root / "db" / "migrations" / "001_init.sql").write_text("CREATE TABLE public.items(id int);\n")
                os.chmod(root / "db", 0o000)
                try:
                    r = self._run("graph", "--root", str(root), "--no-cache", "--json")
                    self.assertEqual(r.returncode, 0, r.stderr)
                    g = json.loads(r.stdout)
                    self.assertTrue(g["incomplete"], f"expected incomplete=True for chmod 000 db/: {g.get('errors')}")
                finally:
                    os.chmod(root / "db", 0o755)

        # 3) Git-toplevel repo (.git at analyzed root) with untracked db/migrations/001.sql
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo-git-top"
            root.mkdir()
            (root / "package.json").write_text('{"name":"git-top"}')
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
            subprocess.run(["git", "add", "package.json"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)
            (root / "db" / "migrations").mkdir(parents=True)
            (root / "db" / "migrations" / "001_init.sql").write_text("CREATE TABLE public.widgets(id int);\n")
            r = self._run("graph", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            g = json.loads(r.stdout)
            self.assertIn("public.widgets", g["nodes"]["sql_tables"])

    def test_r6_schema_qualified_table_queries_do_not_cross_schemas(self) -> None:
        # Case A: only archive.orders exists -> public.orders must miss
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo-schema-single"
            root.mkdir()
            (root / "package.json").write_text('{"name":"schema-app","dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}')
            (root / "supabase" / "migrations").mkdir(parents=True)
            (root / "supabase" / "migrations" / "001.sql").write_text(
                "CREATE SCHEMA archive;\n"
                "CREATE TABLE archive.orders(id uuid primary key);\n"
                "DO $$ BEGIN\n"
                "  IF true THEN\n"
                "    ALTER TABLE archive.orders ENABLE ROW LEVEL SECURITY;\n"
                "    ALTER TABLE archive.orders FORCE ROW LEVEL SECURITY;\n"
                "  END IF;\n"
                "END $$;\n"
            )
            (root / "src" / "app" / "api" / "orders").mkdir(parents=True)
            (root / "src" / "app" / "api" / "orders" / "route.ts").write_text(
                "import { createClient } from '@/lib/supabase';\n"
                "export async function GET() { const sb = createClient(); return sb.from('orders').select('*'); }\n"
            )

            rs_miss = self._run("slice", "public.orders", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(rs_miss.returncode, 0, rs_miss.stderr)
            self.assertFalse(json.loads(rs_miss.stdout)["ok"])

            rb_miss = self._run("blast-radius", "public.orders", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(rb_miss.returncode, 0, rb_miss.stderr)
            db_miss = json.loads(rb_miss.stdout)
            self.assertFalse(db_miss["ok"])
            self.assertEqual(db_miss["tables"], {})
            self.assertEqual(db_miss["api_routes"], [])

            rb_hit = self._run("blast-radius", "archive.orders", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(rb_hit.returncode, 0, rb_hit.stderr)
            db_hit = json.loads(rb_hit.stdout)
            self.assertTrue(db_hit["ok"])
            self.assertTrue(db_hit["tables"]["archive.orders"]["rls_uncertain"])
            self.assertTrue(db_hit["tables"]["archive.orders"]["rls_forced_uncertain"])

        # Case B: BOTH public.orders AND archive.orders active simultaneously -> zero cross-schema leakage!
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo-two-schemas"
            root.mkdir()
            (root / "package.json").write_text('{"name":"two-schemas","dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}')
            (root / "supabase" / "migrations").mkdir(parents=True)
            (root / "supabase" / "migrations" / "001.sql").write_text(
                "CREATE SCHEMA archive;\n"
                "CREATE TABLE public.orders(id uuid primary key);\n"
                "CREATE TABLE archive.orders(id uuid primary key);\n"
                "ALTER TABLE archive.orders ENABLE ROW LEVEL SECURITY;\n"
            )
            (root / "src" / "app" / "api" / "archive-orders").mkdir(parents=True)
            (root / "src" / "app" / "api" / "archive-orders" / "route.ts").write_text(
                "import { createClient } from '@/lib/supabase';\n"
                "export async function GET() { const sb = createClient(); return sb.schema('archive').from('orders').select('*'); }\n"
            )
            (root / "src" / "app" / "api" / "public-orders").mkdir(parents=True)
            (root / "src" / "app" / "api" / "public-orders" / "route.ts").write_text(
                "import { createClient } from '@/lib/supabase';\n"
                "export async function GET() { const sb = createClient(); return sb.from('orders').select('*'); }\n"
            )

            # slice archive.orders must contain ONLY archive.orders (rls=True) and ONLY /api/archive-orders!
            rs_arch = self._run("slice", "archive.orders", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(rs_arch.returncode, 0, rs_arch.stderr)
            ds_arch = json.loads(rs_arch.stdout)
            self.assertTrue(ds_arch["ok"])
            self.assertEqual(list(ds_arch["tables"].keys()), ["archive.orders"])
            self.assertTrue(ds_arch["tables"]["archive.orders"]["rls_enabled"])
            self.assertEqual([r["route"] for r in ds_arch["routes"]], ["/api/archive-orders"])

            # blast-radius public.orders must include ONLY /api/public-orders (NEVER /api/archive-orders)!
            rb_pub = self._run("blast-radius", "public.orders", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(rb_pub.returncode, 0, rb_pub.stderr)
            db_pub = json.loads(rb_pub.stdout)
            self.assertTrue(db_pub["ok"])
            self.assertEqual(list(db_pub["tables"].keys()), ["public.orders"])
            self.assertFalse(db_pub["tables"]["public.orders"]["rls_enabled"])
            self.assertEqual([r["route"] for r in db_pub["api_routes"]], ["/api/public-orders"])

            # blast-radius archive.orders must include ONLY /api/archive-orders (NEVER /api/public-orders)!
            rb_arch = self._run("blast-radius", "archive.orders", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(rb_arch.returncode, 0, rb_arch.stderr)
            db_arch = json.loads(rb_arch.stdout)
            self.assertTrue(db_arch["ok"])
            self.assertEqual(list(db_arch["tables"].keys()), ["archive.orders"])
            self.assertEqual([r["route"] for r in db_arch["api_routes"]], ["/api/archive-orders"])

    def test_r6_sparse_checkout_expansion_invalidates_live_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            origin = Path(td) / "origin"
            origin.mkdir()
            (origin / "README.md").write_text("# Sparse Test\n")
            (origin / "db" / "migrations").mkdir(parents=True)
            (origin / "db" / "migrations" / "001_init.sql").write_text("CREATE TABLE public.sparse_tbl(id int);\n")
            subprocess.run(["git", "init", "-q"], cwd=origin, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=origin, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=origin, check=True)
            subprocess.run(["git", "add", "."], cwd=origin, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=origin, check=True)

            sparse = Path(td) / "sparse"
            subprocess.run(["git", "clone", "-q", "--no-checkout", str(origin), str(sparse)], check=True)
            subprocess.run(["git", "sparse-checkout", "init", "--cone"], cwd=sparse, check=True)
            subprocess.run(["git", "sparse-checkout", "set", "--skip-checks"], cwd=sparse, check=True)
            subprocess.run(["git", "checkout", "-q"], cwd=sparse, check=True)
            self.assertFalse((sparse / "db" / "migrations").exists())

            env = dict(os.environ)
            env["XDG_RUNTIME_DIR"] = str(Path(td) / "rt")
            Path(env["XDG_RUNTIME_DIR"]).mkdir(mode=0o700)

            # First slice populates live cache; second slice proves warm cache_hit=True
            s1 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "public.sparse_tbl", "--root", str(sparse), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s1.returncode, 0, s1.stderr)
            d1 = json.loads(s1.stdout)
            self.assertFalse(d1["cache_hit"])
            self.assertFalse(d1["ok"])

            s1_warm = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "public.sparse_tbl", "--root", str(sparse), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s1_warm.returncode, 0, s1_warm.stderr)
            self.assertTrue(json.loads(s1_warm.stdout)["cache_hit"], "unchanged sparse checkout should hit live cache")

            # Expand sparse checkout without changing HEAD or porcelain status!
            subprocess.run(["git", "sparse-checkout", "add", "db/migrations"], cwd=sparse, check=True)
            self.assertTrue((sparse / "db" / "migrations" / "001_init.sql").exists())

            s2 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "public.sparse_tbl", "--root", str(sparse), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s2.returncode, 0, s2.stderr)
            d2 = json.loads(s2.stdout)
            self.assertFalse(d2["cache_hit"], "expanding sparse-checkout must invalidate live cache")
            self.assertTrue(d2["ok"])
            self.assertIn("public.sparse_tbl", d2["tables"])


    def test_r8_ambiguous_non_public_tables_and_rpcs_stay_separated_across_all_stages(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo-ambig"
            root.mkdir()
            (root / "package.json").write_text('{"name":"ambig-app","dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}')
            (root / "supabase" / "migrations").mkdir(parents=True)
            (root / "supabase" / "migrations" / "001.sql").write_text(
                "CREATE SCHEMA archive;\n"
                "CREATE SCHEMA sales;\n"
                "CREATE TABLE archive.orders(id uuid primary key);\n"
                "CREATE TABLE sales.orders(id uuid primary key);\n"
                "CREATE FUNCTION archive.calc_total() RETURNS int LANGUAGE sql AS $$ SELECT 1; $$;\n"
                "CREATE FUNCTION sales.calc_total() RETURNS int LANGUAGE sql AS $$ SELECT 2; $$;\n"
            )
            (root / "src" / "app" / "api" / "ambig").mkdir(parents=True)
            (root / "src" / "app" / "api" / "ambig" / "route.ts").write_text(
                "import { createClient } from '@/lib/supabase';\n"
                "export async function GET() {\n"
                "  const sb = createClient();\n"
                "  await sb.from('orders').select('*');\n"
                "  await sb.rpc('calc_total');\n"
                "  return Response.json({});\n"
                "}\n"
            )

            # 1) Graph: definitive route_callers MUST be empty; ambiguous_route_callers carries the candidate!
            rg = self._run("graph", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(rg.returncode, 0, rg.stderr)
            g = json.loads(rg.stdout)
            for tk in ("archive.orders", "sales.orders"):
                self.assertEqual(g["nodes"]["sql_tables"][tk]["route_callers"], [])
                self.assertEqual([c["route"] for c in g["nodes"]["sql_tables"][tk]["ambiguous_route_callers"]], ["/api/ambig"])
            for rk in ("archive.calc_total()", "sales.calc_total()"):
                self.assertEqual(g["nodes"]["sql_rpcs"][rk]["route_callers"], [])
                self.assertEqual([c["route"] for c in g["nodes"]["sql_rpcs"][rk]["ambiguous_route_callers"]], ["/api/ambig"])

            # 2) Route slice: reports ambiguous=True with both candidates for both table & RPC!
            rs = self._run("slice", "/api/ambig", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(rs.returncode, 0, rs.stderr)
            sl = json.loads(rs.stdout)
            self.assertTrue(sl["tables"]["orders"]["ambiguous"])
            self.assertEqual(sl["tables"]["orders"]["candidates"], ["archive.orders", "sales.orders"])
            self.assertTrue(sl["rpcs"]["calc_total"]["ambiguous"])
            self.assertEqual(sl["rpcs"]["calc_total"]["candidates"], ["archive.calc_total()", "sales.calc_total()"])

            # 3) Blast-radius on archive.orders / sales.orders / archive.calc_total / sales.calc_total:
            #    definitive api_routes MUST be empty; ambiguous_routes carries /api/ambig separately!
            for q in ("archive.orders", "sales.orders", "archive.calc_total", "sales.calc_total"):
                rb = self._run("blast-radius", q, "--root", str(root), "--no-cache", "--json")
                self.assertEqual(rb.returncode, 0, rb.stderr)
                br = json.loads(rb.stdout)
                self.assertTrue(br["ok"], q)
                self.assertEqual(br["api_routes"], [], f"{q} must not attach ambiguous caller as definitive")
                self.assertEqual([r["route"] for r in br["ambiguous_routes"]], ["/api/ambig"], q)


    def test_r9_paired_handler_schema_aliases_downstream_and_warm_cache_dangling_and_ignored_sql(self) -> None:
        # 1) End-to-end paired GET/POST handler alias isolation in graph & blast-radius
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo-paired-alias"
            root.mkdir()
            (root / "package.json").write_text('{"name":"paired-alias","dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}')
            (root / "supabase" / "migrations").mkdir(parents=True)
            (root / "supabase" / "migrations" / "001.sql").write_text(
                "CREATE SCHEMA archive;\n"
                "CREATE TABLE public.orders(id uuid primary key);\n"
                "CREATE TABLE archive.orders(id uuid primary key);\n"
                "CREATE FUNCTION public.calc() RETURNS int LANGUAGE sql AS $$ SELECT 1; $$;\n"
                "CREATE FUNCTION archive.calc() RETURNS int LANGUAGE sql AS $$ SELECT 2; $$;\n"
            )
            (root / "src" / "app" / "api" / "paired").mkdir(parents=True)
            (root / "src" / "app" / "api" / "paired" / "route.ts").write_text(
                "import { createClient } from '@/lib/supabase';\n"
                "export async function GET() {\n"
                "  const sb = createClient();\n"
                "  const db = sb.schema('archive');\n"
                "  return Response.json(await db.from('orders').select());\n"
                "}\n"
                "export async function POST() {\n"
                "  const sb = createClient();\n"
                "  const db = sb.schema('public');\n"
                "  return Response.json(await db.rpc('calc'));\n"
                "}\n"
            )
            rg = self._run("graph", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(rg.returncode, 0, rg.stderr)
            g = json.loads(rg.stdout)
            self.assertEqual([c["route"] for c in g["nodes"]["sql_tables"]["archive.orders"]["route_callers"]], ["/api/paired"])
            self.assertEqual(g["nodes"]["sql_tables"]["public.orders"]["route_callers"], [])
            self.assertEqual([c["route"] for c in g["nodes"]["sql_rpcs"]["public.calc()"]["route_callers"]], ["/api/paired"])
            self.assertEqual(g["nodes"]["sql_rpcs"]["archive.calc()"]["route_callers"], [])

            # Single-line exported arrow handler attaches ONLY to archive.orders (never public.orders)!
            (root / "src" / "app" / "api" / "arrow").mkdir(parents=True)
            (root / "src" / "app" / "api" / "arrow" / "route.ts").write_text(
                "import { createClient } from '@/lib/supabase';\n"
                "export const GET = async () => { const db = createClient().schema('archive'); return Response.json(await db.from('orders').select()); };\n"
            )
            rg2 = self._run("graph", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(rg2.returncode, 0, rg2.stderr)
            g2 = json.loads(rg2.stdout)
            self.assertEqual(sorted(c["route"] for c in g2["nodes"]["sql_tables"]["archive.orders"]["route_callers"]), ["/api/arrow", "/api/paired"])
            self.assertEqual(g2["nodes"]["sql_tables"]["public.orders"]["route_callers"], [])

        # 2) Warm live cache invalidation for:
        #    (a) gitignored SQL addition & in-place edit,
        #    (b) gitignored non-SQL clean-room symlink `notes.txt` -> exit 2,
        #    (c) gitignored `/db` dangling symlink with strictly empty `git status --porcelain`!
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo-warm-dangle"
            root.mkdir()
            (root / "package.json").write_text('{"name":"warm-dangle"}')
            (root / ".gitignore").write_text("/db\nsupabase/migrations/*.local.sql\nsupabase/migrations/notes.txt\n")
            (root / "supabase" / "migrations").mkdir(parents=True)
            (root / "supabase" / "migrations" / "001_base.sql").write_text("CREATE TABLE public.base_t(id int);\n")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)

            env = dict(os.environ)
            env["XDG_RUNTIME_DIR"] = str(Path(td) / "rt")
            Path(env["XDG_RUNTIME_DIR"]).mkdir(mode=0o700)

            # Cold -> warm hit on base_t
            s1 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "public.base_t", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s1.returncode, 0, s1.stderr)
            self.assertFalse(json.loads(s1.stdout)["cache_hit"])
            s2 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "public.base_t", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s2.returncode, 0, s2.stderr)
            d2 = json.loads(s2.stdout)
            self.assertTrue(d2["cache_hit"])
            self.assertFalse(d2["incomplete"])

            # (a) Add gitignored SQL migration -> miss + discover; warm hit; in-place edit -> miss + discover!
            ign_sql = root / "supabase" / "migrations" / "002_extra.local.sql"
            ign_sql.write_text("CREATE TABLE public.ignored_t(id int);\n")
            s3 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "public.ignored_t", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s3.returncode, 0, s3.stderr)
            d3 = json.loads(s3.stdout)
            self.assertFalse(d3["cache_hit"])
            self.assertIn("public.ignored_t", d3["tables"])

            s3_warm = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "public.ignored_t", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s3_warm.returncode, 0, s3_warm.stderr)
            self.assertTrue(json.loads(s3_warm.stdout)["cache_hit"])

            ign_sql.write_text("CREATE TABLE public.ignored_t(id int);\nCREATE TABLE public.edited_t(id int);\n")
            s3_edit = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "public.edited_t", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s3_edit.returncode, 0, s3_edit.stderr)
            d3_edit = json.loads(s3_edit.stdout)
            self.assertFalse(d3_edit["cache_hit"])
            self.assertIn("public.edited_t", d3_edit["tables"])

            # (b) Ignored non-SQL clean-room symlink `notes.txt` under warm cache MUST refuse with exit 2!
            notes_lnk = root / "supabase" / "migrations" / "notes.txt"
            os.symlink("/tmp/ledgercheck-secret.txt", notes_lnk)
            porc_notes = subprocess.check_output(["git", "status", "--porcelain"], cwd=root, text=True)
            self.assertEqual(porc_notes.strip(), "", "notes.txt symlink must be gitignored")
            s_cr = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "public.base_t", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s_cr.returncode, 2, f"ignored non-SQL clean-room symlink must exit 2 under warm cache: rc={s_cr.returncode} out={s_cr.stdout} err={s_cr.stderr}")
            notes_lnk.unlink()

            # (c) Ignored non-code route-discovery clean-room symlink `src/app/api/ok/readme.md` -> exit 2!
            (root / "src" / "app" / "api" / "ok").mkdir(parents=True, exist_ok=True)
            (root / "src" / "app" / "api" / "ok" / "route.ts").write_text("export async function GET() { return Response.json({ ok: true }); }\n")
            (root / ".gitignore").write_text("/db\nsupabase/migrations/*.local.sql\nsupabase/migrations/notes.txt\nsrc/app/api/ok/readme.md\n")
            subprocess.run(["git", "add", ".gitignore", "src/app/api/ok/route.ts"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "add api route"], cwd=root, check=True)
            sr1 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "/api/ok", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(sr1.returncode, 0, sr1.stderr)
            sr2 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "/api/ok", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(sr2.returncode, 0, sr2.stderr)
            self.assertTrue(json.loads(sr2.stdout)["cache_hit"])

            rm_lnk = root / "src" / "app" / "api" / "ok" / "readme.md"
            os.symlink("/tmp/ledgercheck-route-secret.md", rm_lnk)
            porc_rm = subprocess.check_output(["git", "status", "--porcelain"], cwd=root, text=True)
            self.assertEqual(porc_rm.strip(), "", "readme.md symlink must be gitignored")
            sr_cr = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "/api/ok", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(sr_cr.returncode, 2, f"ignored route-dir clean-room symlink must exit 2 under warm cache: rc={sr_cr.returncode} err={sr_cr.stderr}")
            rm_lnk.unlink()

            # (d) Warm SQL file losing read access (chmod 000) MUST invalidate warm cache & report incomplete=True!
            if os.geteuid() != 0:
                base_sql = root / "supabase" / "migrations" / "001_base.sql"
                os.chmod(base_sql, 0o000)
                try:
                    s_unr = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "public.base_t", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
                    self.assertEqual(s_unr.returncode, 0, s_unr.stderr)
                    d_unr = json.loads(s_unr.stdout)
                    self.assertFalse(d_unr["cache_hit"])
                    self.assertTrue(d_unr["incomplete"], f"unreadable SQL file must report incomplete=True: {d_unr}")
                finally:
                    os.chmod(base_sql, 0o644)

            # (e) Re-warm (chmod 0644 changed ctime_ns under non-root), verify warm hit, then introduce gitignored `/db` dangling symlink!
            sw0 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "public.base_t", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(sw0.returncode, 0, sw0.stderr)
            if os.geteuid() != 0:
                self.assertFalse(json.loads(sw0.stdout)["cache_hit"], "chmod restore changes ctime_ns and must miss cache")
            sw = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "public.base_t", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(sw.returncode, 0, sw.stderr)
            self.assertTrue(json.loads(sw.stdout)["cache_hit"])
            os.symlink("/nonexistent-dangling-db", root / "db")
            porc_db = subprocess.check_output(["git", "status", "--porcelain"], cwd=root, text=True)
            self.assertEqual(porc_db.strip(), "", "/db symlink must be gitignored")
            s4 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "public.base_t", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s4.returncode, 0, s4.stderr)
            d4 = json.loads(s4.stdout)
            self.assertFalse(d4["cache_hit"])
            self.assertTrue(d4["incomplete"], f"dangling gitignored /db symlink must report incomplete=True: {d4}")


    def test_r10_warm_cache_tracked_cleanroom_symlink_and_live_check_ignored_doc_removal(self) -> None:
        # P1-1a: Cache-eligible tracked `config/ledgercheck-consumer/pin.json` (confirmed warm hit!) replaced by clean-room symlink -> exit 2!
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo-tracked-cr"
            root.mkdir()
            (root / "package.json").write_text('{"name":"tracked-cr"}')
            pin = root / "config" / "ledgercheck-consumer" / "pin.json"
            pin.parent.mkdir(parents=True)
            pin.write_text('{"ok":true}\n')
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)

            env = dict(os.environ)
            env["XDG_RUNTIME_DIR"] = str(Path(td) / "rt")
            Path(env["XDG_RUNTIME_DIR"]).mkdir(mode=0o700)

            # Cold -> confirmed warm cache_hit=True on graph AND st_ino-verified warm reuse on snapshot-*.json.gz!
            cdir = Path(env["XDG_RUNTIME_DIR"]) / "fleet-repo-map"
            g0 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "package.json", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(g0.returncode, 0, g0.stderr)
            self.assertFalse(json.loads(g0.stdout)["cache_hit"])
            g1 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "package.json", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(g1.returncode, 0, g1.stderr)
            self.assertTrue(json.loads(g1.stdout)["cache_hit"], "config/ledgercheck-consumer must be cache-eligible when regular file")
            s0 = subprocess.run([sys.executable, str(TOOL_PATH), "--root", str(root), "--live", "--stdout"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s0.returncode, 0, s0.stderr)
            snaps = list(cdir.glob("snapshot-*.json.gz"))
            self.assertEqual(len(snaps), 1)
            ino_before = snaps[0].stat().st_ino
            s1 = subprocess.run([sys.executable, str(TOOL_PATH), "--root", str(root), "--live", "--stdout"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s1.returncode, 0, s1.stderr)
            self.assertEqual(snaps[0].stat().st_ino, ino_before, "unchanged snapshot must reuse cache without atomic rewrite")

            # Replace tracked regular file with symlink pointing to clean-room path -> MUST refuse with exit 2!
            pin.unlink()
            os.symlink("/tmp/ledgercheck-secret.json", pin)

            g2 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "package.json", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(g2.returncode, 2, f"warm graph must refuse tracked cleanroom symlink replacement: rc={g2.returncode} err={g2.stderr}")
            s2 = subprocess.run([sys.executable, str(TOOL_PATH), "--root", str(root), "--live", "--stdout"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s2.returncode, 2, f"warm snapshot must refuse tracked cleanroom symlink replacement: rc={s2.returncode} err={s2.stderr}")

        # P1-1b: Ignored `tsconfig.json -> /tmp/ledgercheck-tsconfig.json` under confirmed warm graph & snapshot -> exit 2!
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo-ignored-ts"
            root.mkdir()
            (root / "package.json").write_text('{"name":"ign-ts"}')
            (root / ".gitignore").write_text("tsconfig.json\n")
            (root / "src").mkdir()
            (root / "src" / "a.ts").write_text("export const a = 1;\n")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)

            env = dict(os.environ)
            env["XDG_RUNTIME_DIR"] = str(Path(td) / "rt-ts")
            Path(env["XDG_RUNTIME_DIR"]).mkdir(mode=0o700)
            cdir = Path(env["XDG_RUNTIME_DIR"]) / "fleet-repo-map"

            g0 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "src/a.ts", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(g0.returncode, 0, g0.stderr)
            g1 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "src/a.ts", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(g1.returncode, 0, g1.stderr)
            self.assertTrue(json.loads(g1.stdout)["cache_hit"])
            s0 = subprocess.run([sys.executable, str(TOOL_PATH), "--root", str(root), "--mode", "full", "--live", "--stdout"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s0.returncode, 0, s0.stderr)
            snaps = list(cdir.glob("snapshot-*.json.gz"))
            self.assertEqual(len(snaps), 1)
            ino_before = snaps[0].stat().st_ino
            s1 = subprocess.run([sys.executable, str(TOOL_PATH), "--root", str(root), "--mode", "full", "--live", "--stdout"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s1.returncode, 0, s1.stderr)
            self.assertEqual(snaps[0].stat().st_ino, ino_before)

            os.symlink("/tmp/ledgercheck-tsconfig.json", root / "tsconfig.json")
            self.assertEqual(subprocess.check_output(["git", "status", "--porcelain"], cwd=root, text=True).strip(), "")

            g2 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "src/a.ts", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(g2.returncode, 2, f"warm graph must refuse ignored tsconfig.json cleanroom symlink: rc={g2.returncode} err={g2.stderr}")
            s2 = subprocess.run([sys.executable, str(TOOL_PATH), "--root", str(root), "--mode", "full", "--live", "--stdout"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s2.returncode, 2, f"warm full snapshot must refuse ignored tsconfig.json cleanroom symlink: rc={s2.returncode} err={s2.stderr}")

        # P1-1c: Nested monorepo root (`apps/web`) ignored symlink under confirmed warm graph & snapshot -> exit 2!
        with tempfile.TemporaryDirectory() as td:
            mono = Path(td) / "mono-nested"
            sub = mono / "apps" / "web"
            sub.mkdir(parents=True)
            (mono / ".gitignore").write_text("apps/web/ignored-secret.txt\n")
            (sub / "package.json").write_text('{"name":"nested-web"}')
            (sub / "src").mkdir()
            (sub / "src" / "a.ts").write_text("export const a = 1;\n")
            subprocess.run(["git", "init", "-q"], cwd=mono, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=mono, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=mono, check=True)
            subprocess.run(["git", "add", "."], cwd=mono, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=mono, check=True)

            env = dict(os.environ)
            env["XDG_RUNTIME_DIR"] = str(Path(td) / "rt-mono")
            Path(env["XDG_RUNTIME_DIR"]).mkdir(mode=0o700)
            cdir = Path(env["XDG_RUNTIME_DIR"]) / "fleet-repo-map"

            g0 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "src/a.ts", "--root", str(sub), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(g0.returncode, 0, g0.stderr)
            g1 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "src/a.ts", "--root", str(sub), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(g1.returncode, 0, g1.stderr)
            self.assertTrue(json.loads(g1.stdout)["cache_hit"])
            s0 = subprocess.run([sys.executable, str(TOOL_PATH), "--root", str(sub), "--mode", "full", "--live", "--stdout"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s0.returncode, 0, s0.stderr)
            snaps = list(cdir.glob("snapshot-*.json.gz"))
            self.assertEqual(len(snaps), 1)
            ino_before = snaps[0].stat().st_ino
            s1 = subprocess.run([sys.executable, str(TOOL_PATH), "--root", str(sub), "--mode", "full", "--live", "--stdout"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s1.returncode, 0, s1.stderr)
            self.assertEqual(snaps[0].stat().st_ino, ino_before)

            os.symlink("/tmp/ledgercheck-nested.txt", sub / "ignored-secret.txt")
            self.assertEqual(subprocess.check_output(["git", "status", "--porcelain"], cwd=mono, text=True).strip(), "")

            g2 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "src/a.ts", "--root", str(sub), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(g2.returncode, 2, f"warm nested-root graph must refuse ignored cleanroom symlink: rc={g2.returncode} err={g2.stderr}")
            s2 = subprocess.run([sys.executable, str(TOOL_PATH), "--root", str(sub), "--mode", "full", "--live", "--stdout"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s2.returncode, 2, f"warm nested-root snapshot must refuse ignored cleanroom symlink: rc={s2.returncode} err={s2.stderr}")

        # P1-1d: Committed Git symlink (`config/settings.json -> settings.local.json`) whose ignored local
        # target is replaced by a clean-room symlink MUST refuse with exit 2 on both graph & snapshot!
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo-committed-sym"
            root.mkdir()
            (root / "package.json").write_text('{"name":"committed-sym"}')
            (root / ".gitignore").write_text("config/settings.local.json\n")
            (root / "config").mkdir()
            local_tgt = root / "config" / "settings.local.json"
            local_tgt.write_text('{"ok":true}\n')
            os.symlink("settings.local.json", root / "config" / "settings.json")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
            subprocess.run(["git", "add", "package.json", ".gitignore", "config/settings.json"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)

            env = dict(os.environ)
            env["XDG_RUNTIME_DIR"] = str(Path(td) / "rt-sym")
            Path(env["XDG_RUNTIME_DIR"]).mkdir(mode=0o700)

            # Live runs succeed cleanly (cache safely disabled for repos with committed symlinks)
            g1 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "package.json", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(g1.returncode, 0, g1.stderr)
            s1 = subprocess.run([sys.executable, str(TOOL_PATH), "--root", str(root), "--mode", "full", "--live", "--stdout"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s1.returncode, 0, s1.stderr)

            # Mutate ONLY the ignored local target into a clean-room symlink (porcelain stays empty!)
            local_tgt.unlink()
            os.symlink("/tmp/ledgercheck-settings.json", local_tgt)
            self.assertEqual(subprocess.check_output(["git", "status", "--porcelain"], cwd=root, text=True).strip(), "")

            g2 = subprocess.run([sys.executable, str(TOOL_PATH), "slice", "package.json", "--root", str(root), "--live", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(g2.returncode, 2, f"committed symlink pointing to cleanroom ignored target must exit 2 (graph): rc={g2.returncode} err={g2.stderr}")
            s2 = subprocess.run([sys.executable, str(TOOL_PATH), "--root", str(root), "--mode", "full", "--live", "--stdout"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(s2.returncode, 2, f"committed symlink pointing to cleanroom ignored target must exit 2 (snapshot): rc={s2.returncode} err={s2.stderr}")

        # P1-2: `--live --check` MUST fail (exit 1) when a gitignored required manifest document is removed!
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo-live-check-doc"
            root.mkdir()
            (root / "package.json").write_text('{"name":"live-check-doc"}')
            (root / ".gitignore").write_text("docs/ignored-guide.md\n")
            (root / ".codex").mkdir()
            (root / ".codex" / "context-manifest.json").write_text(
                json.dumps({
                    "routes": [
                        {
                            "paths": ["**"],
                            "documents": [{"path": "docs/ignored-guide.md", "required": True}],
                        }
                    ]
                }) + "\n"
            )
            (root / "docs").mkdir()
            (root / "docs" / "INDEX.md").write_text("# Docs\n- [Guide](./ignored-guide.md)\n")
            ign_doc = root / "docs" / "ignored-guide.md"
            ign_doc.write_text("# Ignored Guide\n")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)

            # Write committed REPO-MAP.md so --check passes initially
            w = subprocess.run([sys.executable, str(TOOL_PATH), "--root", str(root), "--mode", "structural", "--write", "--no-cache"], capture_output=True, text=True, check=False)
            self.assertEqual(w.returncode, 0, w.stderr)
            subprocess.run(["git", "add", "docs/generated/REPO-MAP.md"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "add map"], cwd=root, check=True)

            env = dict(os.environ)
            env["XDG_RUNTIME_DIR"] = str(Path(td) / "rt2")
            Path(env["XDG_RUNTIME_DIR"]).mkdir(mode=0o700)

            # Populate warm snapshot cache and confirm --live --check passes twice
            c1 = subprocess.run([sys.executable, str(TOOL_PATH), "--root", str(root), "--mode", "structural", "--live", "--check", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(c1.returncode, 0, c1.stdout + c1.stderr)
            c2 = subprocess.run([sys.executable, str(TOOL_PATH), "--root", str(root), "--mode", "structural", "--live", "--check", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(c2.returncode, 0, c2.stdout + c2.stderr)

            # Remove the gitignored required doc (git porcelain stays completely empty!)
            ign_doc.unlink()
            porc = subprocess.check_output(["git", "status", "--porcelain"], cwd=root, text=True)
            self.assertEqual(porc.strip(), "")

            c3 = subprocess.run([sys.executable, str(TOOL_PATH), "--root", str(root), "--mode", "structural", "--live", "--check", "--json"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(c3.returncode, 1, f"--live --check must fail when gitignored required doc is removed: out={c3.stdout} err={c3.stderr}")
            d3 = json.loads(c3.stdout)
            self.assertFalse(d3["ok"])
            self.assertIn("docs/ignored-guide.md", d3["manifest_missing_required"])
            self.assertIn("./ignored-guide.md", d3["index_missing"])

    def test_v21_sql_rpc_map_standalone_api_schema_and_symlink_refusal(self) -> None:
        sql_tool = TOOL_PATH.parent / "sql-rpc-map"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "pg18-repo"
            ext_sql = Path(td) / "outside_secret.sql"
            ext_sql.write_text("CREATE TABLE public.leaked_outside (id int);\n", encoding="utf-8")
            (root / "api" / "schema").mkdir(parents=True)
            (root / "api" / "schema" / "01_tenancy_rls.sql").write_text(
                "CREATE TABLE public.accounts (id uuid PRIMARY KEY, tenant_id uuid NOT NULL);\n"
                "ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;\n"
                "CREATE POLICY accounts_iso ON public.accounts USING (tenant_id = current_setting('app.tenant_id')::uuid);\n",
                encoding="utf-8",
            )
            (root / "api" / "schema" / "02_escape.sql").symlink_to(ext_sql)

            # Standalone sql-rpc-map MUST reject symlinked api/schema migration by default (without setting env!)
            env = {k: v for k, v in os.environ.items() if k != "SQL_RPC_MAP_STRICT_CONTAINMENT"}
            r = subprocess.run(
                [sys.executable, str(sql_tool), "dump", "--root", str(root), "--json", "--no-cache"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            payload = json.loads(r.stdout)
            self.assertTrue(payload["ok"])
            self.assertTrue(payload["incomplete"], "symlinked migration must mark standalone dump incomplete")
            self.assertIn("public.accounts", payload["tables"])
            self.assertNotIn("public.leaked_outside", payload["tables"], "external symlinked SQL must never be indexed")
            self.assertIn("accounts_iso", json.dumps(payload["tables"]["public.accounts"]))



class FleetRepoMapV21HardeningTests(unittest.TestCase):
    def _run(self, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(TOOL_PATH), *args],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def _init_git(self, root: Path) -> None:
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "init"], check=True)

    def test_v21_truncation_marks_incomplete_prioritizes_prod_and_separates_large_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "bigapp"
            (root / "src/lib").mkdir(parents=True)
            (root / "test").mkdir(parents=True)
            (root / "package.json").write_text('{"name":"bigapp"}', encoding="utf-8")
            (root / "src/lib/a.ts").write_text("export const a = 1;\n", encoding="utf-8")
            (root / "src/lib/b.ts").write_text("import { a } from './a'; export const b = a + 1;\n", encoding="utf-8")
            (root / "test/a.test.ts").write_text("import { b } from '../src/lib/b'; console.log(b);\n", encoding="utf-8")
            (root / "src/lib/huge.ts").write_text("export const x = '" + ("0" * (2100 * 1024)) + "';\n", encoding="utf-8")
            self._init_git(root)

            env = dict(os.environ)
            env["FLEET_REPO_MAP_TS_MAX_FILES"] = "3"
            out = root / "g.json"
            r = self._run("graph", "--root", str(root), "--no-cache", "--output", str(out), "--json", env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            res = json.loads(r.stdout)
            self.assertTrue(res["incomplete"], f"truncation must set incomplete=True: {res}")
            self.assertEqual(res["stats"]["truncated_files"], 1)
            self.assertEqual(res["stats"]["skipped_large_files"], 1)
            self.assertIn(res["stats"]["ts_parser"], ("typescript-ast", "regex-fallback"))
            g = json.loads(out.read_text(encoding="utf-8"))
            self.assertIn("a", g["nodes"]["files"]["src/lib/a.ts"]["exports"])
            self.assertIn("src/lib/a.ts", g["nodes"]["files"]["src/lib/b.ts"]["imports"])

    def test_v21_monorepo_tsconfig_workspace_pkg_go_mod_and_api_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "mono"
            (root / "apps/console/src/lib").mkdir(parents=True)
            (root / "packages/api-client/src").mkdir(parents=True)
            (root / "services/worker/internal/jobs").mkdir(parents=True)
            (root / "api/schema").mkdir(parents=True)
            (root / "package.json").write_text('{"name":"mono"}', encoding="utf-8")
            (root / "apps/console/tsconfig.json").write_text('{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}', encoding="utf-8")
            (root / "packages/api-client/package.json").write_text('{"name":"@mono/api-client","main":"src/index.ts"}', encoding="utf-8")
            (root / "packages/api-client/src/index.ts").write_text("export const clientVersion = '1';\n", encoding="utf-8")
            (root / "apps/console/src/lib/util.ts").write_text("export function fmt() { return 'ok'; }\n", encoding="utf-8")
            (root / "apps/console/src/page.tsx").write_text(
                "import { fmt } from '@/lib/util';\nimport { clientVersion } from '@mono/api-client';\nexport default function Page() { return fmt() + clientVersion; }\n",
                encoding="utf-8",
            )
            (root / "services/worker/go.mod").write_text("module github.com/example/worker\n\ngo 1.24\n", encoding="utf-8")
            (root / "services/worker/internal/jobs/run.go").write_text("package jobs\nfunc Run() {}\n", encoding="utf-8")
            (root / "services/worker/main.go").write_text('package main\nimport "github.com/example/worker/internal/jobs"\nfunc main() { jobs.Run() }\n', encoding="utf-8")
            (root / "api/schema/01_ledger.sql").write_text(
                "CREATE TABLE public.ledger_entries (id uuid primary key);\nALTER TABLE public.ledger_entries ENABLE ROW LEVEL SECURITY;\n",
                encoding="utf-8",
            )
            self._init_git(root)

            r = self._run("--root", str(root), "slice", "apps/console/src/page.tsx", "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            sl = json.loads(r.stdout)
            self.assertTrue(sl["ok"])
            self.assertIn("apps/console/src/lib/util.ts", sl["callees_1hop"])
            self.assertIn("packages/api-client/src/index.ts", sl["callees_1hop"])

            r_go = self._run("--root", str(root), "slice", "services/worker/main.go", "--no-cache", "--json")
            self.assertEqual(r_go.returncode, 0, r_go.stderr)
            self.assertIn("services/worker/internal/jobs/run.go", json.loads(r_go.stdout)["callees_1hop"])

            r_sql = self._run("--root", str(root), "blast-radius", "ledger_entries", "--no-cache", "--json")
            self.assertEqual(r_sql.returncode, 0, r_sql.stderr)
            br = json.loads(r_sql.stdout)
            self.assertTrue(br["ok"])
            self.assertIn("public.ledger_entries", br["tables"])
            self.assertTrue(br["tables"]["public.ledger_entries"]["rls_enabled"])

    def test_v21_turso_drizzle_tables_and_dynamic_route_test_linkage_and_strict_exit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "tursoapp"
            (root / "src/db/migrations").mkdir(parents=True)
            (root / "src/app/api/claims/[id]").mkdir(parents=True)
            (root / "e2e").mkdir(parents=True)
            (root / "package.json").write_text('{"name":"tursoapp","dependencies":{"next":"16.0.0","drizzle-orm":"0.40.0","@libsql/client":"0.14.0"}}', encoding="utf-8")
            (root / "src/db/schema.ts").write_text(
                'import { sqliteTable, text } from "drizzle-orm/sqlite-core";\n'
                'export const claims = sqliteTable("claims", { id: text("id").primaryKey() });\n',
                encoding="utf-8",
            )
            (root / "src/db/migrations/0001_claims.sql").write_text(
                "CREATE TABLE IF NOT EXISTS claims (id TEXT PRIMARY KEY);\n",
                encoding="utf-8",
            )
            (root / "src/app/api/claims/[id]/route.ts").write_text(
                'import { claims } from "@/db/schema";\n'
                'export async function GET() { return Response.json({ table: claims }); }\n',
                encoding="utf-8",
            )
            (root / "e2e/claims.spec.ts").write_text(
                'export async function run(id: string) { await fetch(`/api/claims/${id}`); }\n',
                encoding="utf-8",
            )
            self._init_git(root)

            rb = self._run("blast-radius", "claims", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(rb.returncode, 0, rb.stderr)
            br = json.loads(rb.stdout)
            self.assertTrue(br["ok"])
            self.assertIn("sqlite.claims", br["tables"])
            self.assertEqual([r["route"] for r in br["api_routes"]], ["/api/claims/[id]"])
            self.assertIn("e2e/claims.spec.ts", br["tests"])

            rmiss = self._run("blast-radius", "nonexistent_table_xyz", "--root", str(root), "--no-cache", "--strict-exit")
            self.assertEqual(rmiss.returncode, 1)
            rhit = self._run("blast-radius", "claims", "--root", str(root), "--no-cache", "--strict-exit")
            self.assertEqual(rhit.returncode, 0)

    def test_v21_gzipped_live_cache_corrupt_deflate_and_isolated_cross_dir_eviction(self) -> None:
        import gzip
        import hashlib
        import importlib.machinery
        import importlib.util
        import time

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "cacheapp"
            xdg = Path(td) / "xdg"
            xdg.mkdir(mode=0o700)
            (root / "src").mkdir(parents=True)
            (root / "package.json").write_text('{"name":"cacheapp"}', encoding="utf-8")
            (root / "src/index.ts").write_text("export const v = 1;\n", encoding="utf-8")
            self._init_git(root)

            env = dict(os.environ)
            env["XDG_RUNTIME_DIR"] = str(xdg)
            env["FLEET_REPO_MAP_CACHE_MAX_FILES"] = "64"
            env["FLEET_REPO_MAP_CACHE_MAX_BYTES"] = str(64 * 1024 * 1024)
            r1 = self._run("slice", "src/index.ts", "--root", str(root), "--live", "--json", env=env)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertFalse(json.loads(r1.stdout)["cache_hit"])
            gz_files = list((xdg / "fleet-repo-map").glob("*.json.gz"))
            self.assertEqual(len(gz_files), 1)
            r2 = self._run("slice", "src/index.ts", "--root", str(root), "--live", "--json", env=env)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertTrue(json.loads(r2.stdout)["cache_hit"])

            # Corrupt deflate payload inside valid gzip header -> must NOT crash with zlib.error; must regenerate!
            orig_bytes = gz_files[0].read_bytes()
            corrupt = bytearray(orig_bytes)
            for idx in range(10, min(len(corrupt) - 8, 22)):
                corrupt[idx] ^= 0xFF
            gz_files[0].write_bytes(bytes(corrupt))
            r3 = self._run("slice", "src/index.ts", "--root", str(root), "--live", "--json", env=env)
            self.assertEqual(r3.returncode, 0, r3.stderr)
            self.assertFalse(json.loads(r3.stdout)["cache_hit"], "corrupt deflate gzip must fall back to cache miss")
            r4 = self._run("slice", "src/index.ts", "--root", str(root), "--live", "--json", env=env)
            self.assertEqual(r4.returncode, 0, r4.stderr)
            self.assertTrue(json.loads(r4.stdout)["cache_hit"], "regenerated cache should hit again")

            # Changing FLEET_REPO_MAP_TS_MAX_FILES invalidates cache in both directions & clamps negative caps!
            env_cap = dict(env)
            env_cap["FLEET_REPO_MAP_TS_MAX_FILES"] = "-5"
            r5 = self._run("slice", "src/index.ts", "--root", str(root), "--live", "--json", env=env_cap)
            self.assertEqual(r5.returncode, 0, r5.stderr)
            self.assertFalse(json.loads(r5.stdout)["cache_hit"], "different TS_MAX_FILES must invalidate cache")

            # Isolated two-dir combined eviction test (zero writes to real /tmp)
            loader = importlib.machinery.SourceFileLoader("frm_iso_test", str(TOOL_PATH))
            spec = importlib.util.spec_from_loader(loader.name, loader)
            assert spec is not None
            mod = importlib.util.module_from_spec(spec)
            loader.exec_module(mod)
            d_primary = Path(td) / "iso-primary"
            d_sibling = Path(td) / "iso-sibling"
            d_primary.mkdir(mode=0o700)
            d_sibling.mkdir(mode=0o700)
            legacy = d_sibling / "legacy-old.json"
            # 1850 bytes fits INSIDE 2000B on its own, but exceeds 2000B when combined with primary (~200B)!
            legacy.write_bytes(b"{" + b" " * 1848 + b"}")
            stale_tmp = d_sibling / ".old.123.tmp"
            stale_tmp.write_bytes(b"tmp")
            old_ts = time.time() - 900
            os.utime(legacy, (old_ts, old_ts))
            os.utime(stale_tmp, (old_ts, old_ts))
            mod.LIVE_CACHE_MAX_FILES = 8
            mod.LIVE_CACHE_MAX_BYTES = 4000
            mod._candidate_cache_dirs = lambda: [d_primary, d_sibling]
            mod._live_cache_save(root.resolve(), "graph", "full", "", "fp-iso-keep", {"ok": True, "pad": "a" * 300})
            self.assertTrue(legacy.exists(), "sibling fitting combined 4000B budget should be retained")
            self.assertFalse(stale_tmp.exists(), "stale .tmp in sibling dir must be reaped")

            mod.LIVE_CACHE_MAX_BYTES = 2000
            incomp = "".join(hashlib.sha256(f"blk-{i}".encode()).hexdigest() for i in range(16))
            mod._live_cache_save(root.resolve(), "graph", "full", "", "fp-iso-evict", {"ok": True, "pad": incomp})
            p_files = list(d_primary.glob("*.json.gz"))
            self.assertEqual(len(p_files), 1)
            self.assertLess(p_files[0].stat().st_size, 2000)
            self.assertEqual(list(d_sibling.glob("*.json*")), [], "combined budget (primary + 1850B > 2000B) must evict sibling")

            # Raw decompressed size guard refuses oversized payloads without touching original file inode/bytes
            orig_ino = p_files[0].stat().st_ino
            orig_raw = p_files[0].read_bytes()
            mod.LIVE_CACHE_MAX_DECOMPRESSED = 64
            mod._live_cache_save(root.resolve(), "graph", "full", "big", "fp-big", {"blob": "x" * 200})
            p_after = list(d_primary.glob("*.json.gz"))
            self.assertEqual(len(p_after), 1)
            self.assertEqual(p_after[0].stat().st_ino, orig_ino)
            self.assertEqual(p_after[0].read_bytes(), orig_raw)

    def test_v21_sql_rpc_map_isolated_combined_cross_dir_budget(self) -> None:
        import importlib.machinery
        import importlib.util
        import time

        srm_path = TOOL_PATH.parent / "sql-rpc-map"
        loader = importlib.machinery.SourceFileLoader("srm_iso_test", str(srm_path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        assert spec is not None
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as td:
            d_primary = Path(td) / "sql-primary"
            d_sibling = Path(td) / "sql-sibling"
            d_primary.mkdir(mode=0o700)
            d_sibling.mkdir(mode=0o700)
            sib_old = d_sibling / "old.json"
            # 1850B fits individually inside 2000B, but combined with ~300B primary exceeds 2000B!
            sib_old.write_bytes(b"{" + b" " * 1848 + b"}")
            sib_tmp = d_sibling / ".sqlrpc.999.deadbeef.tmp"
            sib_tmp.write_bytes(b"tmp")
            old_ts = time.time() - 900
            os.utime(sib_old, (old_ts, old_ts))
            os.utime(sib_tmp, (old_ts, old_ts))

            root = Path(td) / "repo1"
            root.mkdir()
            mod.candidate_cache_dirs = lambda: [d_primary, d_sibling]
            orig_mf = os.environ.get("SQL_RPC_MAP_CACHE_MAX_FILES")
            orig_mb = os.environ.get("SQL_RPC_MAP_CACHE_MAX_BYTES")
            try:
                os.environ["SQL_RPC_MAP_CACHE_MAX_FILES"] = "8"
                os.environ["SQL_RPC_MAP_CACHE_MAX_BYTES"] = "4000"
                saved_keep = mod.save_cache(root, {"cache_version": mod.CACHE_VERSION, "ok": True, "pad": "x" * 250})
                self.assertIsNotNone(saved_keep)
                self.assertTrue(sib_old.exists(), "1850B sibling must survive under 4000B combined budget")
                self.assertFalse(sib_tmp.exists(), "stale .sqlrpc.*.tmp must be reaped")

                os.environ["SQL_RPC_MAP_CACHE_MAX_BYTES"] = "2000"
                saved = mod.save_cache(root, {"cache_version": mod.CACHE_VERSION, "ok": True, "pad": "y" * 250})
                self.assertIsNotNone(saved)
            finally:
                if orig_mf is None:
                    os.environ.pop("SQL_RPC_MAP_CACHE_MAX_FILES", None)
                else:
                    os.environ["SQL_RPC_MAP_CACHE_MAX_FILES"] = orig_mf
                if orig_mb is None:
                    os.environ.pop("SQL_RPC_MAP_CACHE_MAX_BYTES", None)
                else:
                    os.environ["SQL_RPC_MAP_CACHE_MAX_BYTES"] = orig_mb

            self.assertEqual(len(list(d_primary.glob("*.json"))), 1)
            self.assertEqual(list(d_sibling.glob("*.json")), [], "combined budget must sweep isolated sibling dir")
            self.assertFalse(sib_tmp.exists(), "stale .sqlrpc.*.tmp must be reaped")

    def test_v21_review_regressions_turso_flags_discovery_truncation_home_guard_and_route_matching(self) -> None:
        import importlib.machinery
        import importlib.util
        from unittest import mock

        loader = importlib.machinery.SourceFileLoader("frm_reg_test", str(TOOL_PATH))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        assert spec is not None
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)

        # 1. Path.home() raising RuntimeError must not crash _resolve_ts_runtime_trusted()
        with mock.patch.object(Path, "home", side_effect=RuntimeError("no HOME")):
            res = mod._resolve_ts_runtime_trusted(None)
            self.assertTrue(res is None or isinstance(res, tuple))

        # 2. Dynamic route matching precision
        self.assertFalse(mod._route_matches_test_ref("/api/claims/[id]", "/api/claims"))
        self.assertFalse(mod._route_matches_test_ref("/api/claims/[id]/notes", "/api/claims"))
        self.assertFalse(mod._route_matches_test_ref("/api/claims/[...slug]", "/api/claims"))
        self.assertTrue(mod._route_matches_test_ref("/api/claims/[[...slug]]", "/api/claims"))
        self.assertTrue(mod._route_matches_test_ref("/api/claims/[id]", "/api/claims/123"))
        self.assertTrue(mod._route_matches_test_ref("/api/claims/[id]", "/api/claims/*"))
        self.assertFalse(mod._route_matches_test_ref("/api/health", "/api/billing-v2-*"))
        self.assertTrue(mod._route_matches_test_ref("/api/billing-v2-check", "/api/billing-v2-*"))

        # 3. Turso mixed-method has_unguarded_method preserved in blast-radius + sqlite table in slice + discovery truncation
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "turso-reg"
            (root / "src/db/migrations").mkdir(parents=True)
            (root / "src/app/api/claims/[id]").mkdir(parents=True)
            (root / "apps/a").mkdir(parents=True)
            (root / "apps/b").mkdir(parents=True)
            (root / "package.json").write_text('{"name":"turso-reg","dependencies":{"next":"16.0.0","@libsql/client":"0.14.0"}}', encoding="utf-8")
            (root / "apps/a/tsconfig.json").write_text('{"compilerOptions":{"paths":{"@/*":["./*"]}}}', encoding="utf-8")
            (root / "apps/b/tsconfig.json").write_text('{"compilerOptions":{"paths":{"@/*":["./*"]}}}', encoding="utf-8")
            (root / "apps/a/x.ts").write_text("export const x = 1;\n", encoding="utf-8")
            (root / "src/db/schema.ts").write_text(
                'import { sqliteTable, text } from "drizzle-orm/sqlite-core";\n'
                'export const claims = sqliteTable("claims", { id: text("id").primaryKey() });\n',
                encoding="utf-8",
            )
            (root / "src/db/migrations/0001_a.sql").write_text("CREATE TABLE claims (id TEXT PRIMARY KEY);\n", encoding="utf-8")
            (root / "src/db/migrations/0002_b.sql").write_text("CREATE TABLE notes (id TEXT PRIMARY KEY);\n", encoding="utf-8")
            (root / "src/app/api/claims/[id]/route.ts").write_text(
                'import { claims } from "@/db/schema.js";\n'
                'export async function GET(req: Request) { await requireUser(req); return Response.json({ claims }); }\n'
                'export async function DELETE() { return Response.json({ ok: true }); }\n',
                encoding="utf-8",
            )
            self._init_git(root)

            # Mixed-method route: GET guarded, DELETE unguarded -> blast-radius MUST preserve has_unguarded_method=True
            r_br = self._run("blast-radius", "claims", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r_br.returncode, 0, r_br.stderr)
            br = json.loads(r_br.stdout)
            self.assertEqual(len(br["api_routes"]), 1)
            self.assertTrue(br["api_routes"][0]["has_unguarded_method"], "Turso blast-radius must preserve has_unguarded_method")

            # Slice on Turso route file MUST surface sqlite.claims in tables!
            r_sl = self._run("slice", "src/app/api/claims/[id]/route.ts", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r_sl.returncode, 0, r_sl.stderr)
            sl = json.loads(r_sl.stdout)
            self.assertIn("sqlite.claims", sl["tables"])

            # Direct slice on SQLite migration file MUST succeed under --strict-exit!
            r_mig = self._run("slice", "src/db/migrations/0001_a.sql", "--root", str(root), "--no-cache", "--strict-exit", "--json")
            self.assertEqual(r_mig.returncode, 0, r_mig.stderr)
            self.assertEqual(json.loads(r_mig.stdout)["matched_files"], ["src/db/migrations/0001_a.sql"])

            # Nested tsconfig `extends: "../../tsconfig.json"` inherits root aliases!
            (root / "tsconfig.json").write_text('{"compilerOptions":{"paths":{"@shared/*":["./shared/*"]}}}', encoding="utf-8")
            (root / "shared").mkdir(exist_ok=True)
            (root / "shared/util.ts").write_text("export const u = 42;\n", encoding="utf-8")
            (root / "apps/a/tsconfig.json").write_text('{"extends":"../../tsconfig.json"}', encoding="utf-8")
            (root / "apps/a/x.ts").write_text('import { u } from "@shared/util";\nexport const x = u;\n', encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "extends"], check=True)
            r_ext = self._run("slice", "apps/a/x.ts", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r_ext.returncode, 0, r_ext.stderr)
            self.assertIn("shared/util.ts", json.loads(r_ext.stdout)["callees_1hop"])

            # Discovery ceiling truncation MUST set incomplete=True + diagnostic errors!
            env_trunc = dict(os.environ)
            env_trunc["FLEET_REPO_MAP_TSCONFIG_MAX_FILES"] = "1"
            env_trunc["FLEET_REPO_MAP_TURSO_MIG_MAX_FILES"] = "1"
            r_gr = self._run("graph", "--root", str(root), "--no-cache", "--json", env=env_trunc)
            self.assertEqual(r_gr.returncode, 0, r_gr.stderr)
            gr = json.loads(r_gr.stdout)
            self.assertTrue(gr["incomplete"])
            self.assertGreaterEqual(gr["stats"]["truncated_files"], 3)
            joined_err = " | ".join(gr["errors"])
            self.assertIn("tsconfig discovery truncated", joined_err)
            self.assertIn("turso migration discovery truncated", joined_err)


    def test_v21_r3_tsconfig_extends_warm_cache_ts59_semantics_and_dedup_large_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "mono-r3"
            xdg = Path(td) / "xdg"
            xdg.mkdir(mode=0o700)
            (root / "apps/a").mkdir(parents=True)
            (root / "shared").mkdir(parents=True)
            (root / "rootonly").mkdir(parents=True)
            (root / ".svelte-kit").mkdir(parents=True)
            (root / "src/db").mkdir(parents=True)
            (root / ".gitignore").write_text(".svelte-kit/\n", encoding="utf-8")
            (root / "package.json").write_text('{"name":"mono-r3","dependencies":{"next":"16.0.0","@libsql/client":"0.14.0"}}', encoding="utf-8")
            # Root defines baseUrl "." and @root/*; child overrides paths with @shared/* ONLY (TS 5.9.3 replaces @root/* and resolves @shared/* via inherited root baseUrl ".")
            (root / "tsconfig.json").write_text(
                '{"extends":"./.svelte-kit/tsconfig.json","compilerOptions":{"baseUrl":".","paths":{"@root/*":["./rootonly/*"]}}}',
                encoding="utf-8",
            )
            (root / ".svelte-kit/tsconfig.json").write_text(
                '{"compilerOptions":{"paths":{"@gen/*":["./shared/*"]}}}',
                encoding="utf-8",
            )
            (root / "apps/a/tsconfig.json").write_text(
                '{"extends":"../../tsconfig.json","compilerOptions":{"paths":{"@shared/*":["./shared/*"]}}}',
                encoding="utf-8",
            )
            (root / "shared/util.ts").write_text("export const u = 1;\n", encoding="utf-8")
            (root / "rootonly/r.ts").write_text("export const r = 2;\n", encoding="utf-8")
            (root / "apps/a/page.ts").write_text(
                'import { u } from "@shared/util";\nimport { r } from "@root/r";\nexport const p = u + r;\n',
                encoding="utf-8",
            )
            # Single oversized schema (>512 KiB) must be counted ONCE in skipped_large_files (union, not 2)
            (root / "src/db/schema.ts").write_text(
                'export const x = "' + ("a" * (2100 * 1024)) + '";\n',
                encoding="utf-8",
            )
            self._init_git(root)

            env = dict(os.environ)
            env["XDG_RUNTIME_DIR"] = str(xdg)
            env["FLEET_REPO_MAP_CACHE_MAX_FILES"] = "64"
            env["FLEET_REPO_MAP_CACHE_MAX_BYTES"] = str(64 * 1024 * 1024)

            # 1. TS 5.9.3 semantics + deduplicated skipped_large_files == 1
            r_g = self._run("graph", "--root", str(root), "--no-cache", "--json", env=env)
            self.assertEqual(r_g.returncode, 0, r_g.stderr)
            g = json.loads(r_g.stdout)
            self.assertTrue(g["incomplete"])
            self.assertEqual(g["stats"]["skipped_large_files"], 1, "oversized src/db/schema.ts must not be double-counted")
            page_imports = g["nodes"]["files"]["apps/a/page.ts"].get("imports", [])
            self.assertIn("shared/util.ts", page_imports, "child paths must resolve relative to inherited root baseUrl")
            self.assertNotIn("rootonly/r.ts", page_imports, "child paths must whole-object replace parent paths")

            # 2. Shrink schema so graph is cache-eligible, warm cache, and verify ignored .svelte-kit/tsconfig.json
            #    symlink produces identical cold vs warm behavior (ignored extends never read!)
            (root / "src/db/schema.ts").write_text("export const x = 1;\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "small schema"], check=True)
            r_c1 = self._run("slice", "apps/a/page.ts", "--root", str(root), "--live", "--json", env=env)
            self.assertEqual(r_c1.returncode, 0, r_c1.stderr)
            self.assertFalse(json.loads(r_c1.stdout)["cache_hit"])
            r_c2 = self._run("slice", "apps/a/page.ts", "--root", str(root), "--live", "--json", env=env)
            self.assertEqual(r_c2.returncode, 0, r_c2.stderr)
            self.assertTrue(json.loads(r_c2.stdout)["cache_hit"])

            # Mutating tracked tsconfig.json invalidates warm cache immediately!
            (root / "tsconfig.json").write_text('{"compilerOptions":{"baseUrl":".","paths":{}}}', encoding="utf-8")
            r_c3 = self._run("slice", "apps/a/page.ts", "--root", str(root), "--live", "--json", env=env)
            self.assertEqual(r_c3.returncode, 0, r_c3.stderr)
            self.assertFalse(json.loads(r_c3.stdout)["cache_hit"], "tracked extended tsconfig edit must invalidate warm cache")



    def test_v22_type_only_cycles_transitive_sql_governing_docs_and_schema_hubs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-v22"
            cdir = Path(td) / "cache-v22"
            root.mkdir()
            (root / "package.json").write_text('{"dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}', encoding="utf-8")
            (root / "tsconfig.json").write_text('{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"]}}}', encoding="utf-8")
            (root / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (root / ".codex").mkdir()
            (root / ".codex/context-manifest.json").write_text(
                json.dumps({
                    "always": [{"path": "AGENTS.md"}],
                    "routes": [{"name": "default", "paths": ["**/*"], "documents": []}],
                }),
                encoding="utf-8",
            )
            # Nested module CLAUDE.md
            (root / "src/lib/billing").mkdir(parents=True)
            (root / "src/lib/billing/CLAUDE.md").write_text("# Billing rules\n", encoding="utf-8")
            # Generated schema types file should be excluded from top hubs
            (root / "src/lib/supabase").mkdir(parents=True)
            (root / "src/lib/supabase/database.types.ts").write_text("export type Database = { public: {} };\n", encoding="utf-8")
            # Type-only mutual import (NOT a runtime cycle!)
            (root / "src/lib/a.ts").write_text(
                'import type { BType } from "./b";\nimport type { Database } from "./supabase/database.types";\nexport interface AType { b?: BType; d?: Database; }\nexport const aVal = 1;\n',
                encoding="utf-8",
            )
            (root / "src/lib/b.ts").write_text(
                'import type { AType } from "./a";\nimport { aVal } from "./a";\nexport interface BType { a?: AType; }\nexport const bVal = aVal + 1;\n',
                encoding="utf-8",
            )
            # Real runtime mutual cycle
            (root / "src/lib/rt1.ts").write_text('import { rt2 } from "./rt2";\nexport const rt1 = () => rt2();\n', encoding="utf-8")
            (root / "src/lib/rt2.ts").write_text('import { rt1 } from "./rt1";\nexport const rt2 = () => rt1();\n', encoding="utf-8")
            # Service module touching Supabase table + RPC + importing @kj/vault-core
            (root / "src/lib/billing/service.ts").write_text(
                'import { encrypt } from "@kj/vault-core/crypto";\n'
                'export async function loadInvoices(sb: any) {\n'
                '  // .from("commented_fake_table")\n'
                '  const { data } = await sb.from("invoices").select("*");\n'
                '  await sb.rpc("reconcile_invoices");\n'
                '  return encrypt(data);\n'
                '}\n',
                encoding="utf-8",
            )
            # API route importing service (1-hop transitive SQL caller!)
            (root / "src/app/api/invoices").mkdir(parents=True)
            (root / "src/app/api/invoices/route.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'import { loadInvoices } from "@/lib/billing/service";\n'
                'export async function GET() { await requireAdmin(); return Response.json(await loadInvoices(sb)); }\n',
                encoding="utf-8",
            )
            # Test importing service
            (root / "src/lib/billing/service.test.ts").write_text(
                'import { loadInvoices } from "./service";\nexport const t = loadInvoices;\n',
                encoding="utf-8",
            )
            # SQL migration defining invoices + reconcile_invoices
            (root / "supabase/migrations").mkdir(parents=True)
            (root / "supabase/migrations/001_init.sql").write_text(
                'CREATE TABLE public.invoices (id uuid primary key);\n'
                'ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;\n'
                'CREATE FUNCTION public.reconcile_invoices() RETURNS void LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;\n',
                encoding="utf-8",
            )
            env = {**os.environ, "FLEET_REPO_MAP_CACHE_DIR": str(cdir)}
            r = self._run("graph", "--root", str(root), "--no-cache", "--json", env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            g = json.loads(r.stdout)
            self.assertFalse(g["incomplete"], g.get("errors"))
            # 1. Runtime cycle detected, type-only cycle separated!
            self.assertEqual(g["stats"]["cycles"], 1)
            self.assertEqual(g["cycles"], [["src/lib/rt1.ts", "src/lib/rt2.ts"]])
            self.assertEqual(g["stats"]["type_cycles"], 1)
            # 2. Schema types excluded from hubs
            hub_files = [h["file"] for h in g["hubs"]]
            self.assertNotIn("src/lib/supabase/database.types.ts", hub_files)
            self.assertIn("src/lib/supabase/database.types.ts", g["schema_type_files"])
            # 3. governing_docs includes BOTH nested CLAUDE.md and manifest "always" AGENTS.md!
            svc_nd = g["nodes"]["files"]["src/lib/billing/service.ts"]
            self.assertIn("src/lib/billing/CLAUDE.md", svc_nd["governing_docs"])
            self.assertIn("AGENTS.md", svc_nd["governing_docs"])
            self.assertIn("@kj/vault-core/crypto", svc_nd.get("external_pkg_imports", []))
            # 4. Transitive SQL callers linked from service -> route!
            inv_tbl = g["nodes"]["sql_tables"]["public.invoices"]
            self.assertIn("src/lib/billing/service.ts", inv_tbl["service_files"])
            self.assertEqual(len(inv_tbl["transitive_route_callers"]), 1)
            self.assertEqual(inv_tbl["transitive_route_callers"][0]["route"], "/api/invoices")
            self.assertEqual(inv_tbl["transitive_route_callers"][0]["hops"], 1)
            rec_rpc = next(v for k, v in g["nodes"]["sql_rpcs"].items() if k.startswith("public.reconcile_invoices"))
            self.assertEqual(len(rec_rpc["transitive_route_callers"]), 1)
            # 5. Blast-radius surfaces transitive route + service_files + tests
            r_br = self._run("blast-radius", "invoices", "--root", str(root), "--no-cache", "--json", env=env)
            self.assertEqual(r_br.returncode, 0, r_br.stderr)
            br = json.loads(r_br.stdout)
            self.assertTrue(br["ok"])
            self.assertIn("src/lib/billing/service.ts", br["service_files"])
            self.assertEqual([x["route"] for x in br["api_routes"]], ["/api/invoices"])
            self.assertIn("src/lib/billing/service.test.ts", br["tests"])
            # 6. diff-impact & brief work end-to-end with risk flags + hz_test_command
            r_di = self._run("diff-impact", "--files", "src/lib/billing/service.ts", "--root", str(root), "--no-cache", "--json", env=env)
            self.assertEqual(r_di.returncode, 0, r_di.stderr)
            di = json.loads(r_di.stdout)
            self.assertEqual([x["route"] for x in di["impacted_routes"]], ["/api/invoices"])
            self.assertIn("public.invoices", di["impacted_tables"])
            self.assertIn("security_definer_rpc", di["risk_flags"])
            self.assertIn("src/lib/billing/service.test.ts", di["affected_tests"])
            self.assertIn("hz --time 2m 'npx vitest run", di["hz_test_command"])
            r_bf = self._run("brief", "src/lib/billing/service.ts", "--root", str(root), "--no-cache", "--max-tokens", "600", env=env)
            self.assertEqual(r_bf.returncode, 0, r_bf.stderr)
            self.assertIn("# Brief: `demo-v22`", r_bf.stdout)
            self.assertIn("/api/invoices", r_bf.stdout)
            # 7. Isolated FLEET_REPO_MAP_CACHE_DIR created only inside cdir (git-backed repo)
            subprocess.run(["git", "init", "-q", "-b", "main", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "t@e.com"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "T"], check=True)
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "init"], check=True)
            r_live = self._run("slice", "src/lib/billing/service.ts", "--root", str(root), "--live", "--json", env=env)
            self.assertEqual(r_live.returncode, 0, r_live.stderr)
            self.assertTrue(cdir.is_dir() and any(cdir.iterdir()))

    def test_v22_go_openapi_routes_sql_and_same_package_tests(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-go"
            (root / "api/openapi").mkdir(parents=True)
            (root / "api/schema").mkdir(parents=True)
            (root / "api/internal/httpapi").mkdir(parents=True)
            (root / "api/internal/marketing").mkdir(parents=True)
            (root / "api/go.mod").write_text("module github.com/kjgryboski/demo-go/api\ngo 1.24\n", encoding="utf-8")
            (root / "api/openapi/openapi.yaml").write_text(
                "openapi: 3.1.0\npaths:\n"
                "  /v1/facilities/{facilityID}/sponsors:\n"
                "    get:\n"
                "      operationId: listSponsors\n"
                "  /v1/public/health:\n"
                "    get:\n"
                "      operationId: publicHealth\n"
                "      security: []\n",
                encoding="utf-8",
            )
            (root / "api/schema/01_init.sql").write_text(
                "CREATE TABLE public.sponsors (id uuid primary key);\n"
                "CREATE FUNCTION public.count_sponsors() RETURNS int LANGUAGE sql AS $$ SELECT 1; $$;\n",
                encoding="utf-8",
            )
            (root / "api/internal/marketing/sponsors.go").write_text(
                'package marketing\n'
                'func ListSponsors() string { return "SELECT id, count_sponsors() FROM sponsors" }\n',
                encoding="utf-8",
            )
            (root / "api/internal/marketing/sponsors_test.go").write_text(
                'package marketing\n'
                'func TestListSponsors() { _ = ListSponsors() }\n',
                encoding="utf-8",
            )
            (root / "api/internal/httpapi/router.go").write_text(
                'package httpapi\n'
                'import (\n'
                '  "github.com/kjgryboski/demo-go/api/internal/marketing"\n'
                ')\n'
                'func NewRouter() {\n'
                '  r := chi.NewRouter()\n'
                '  r.Route("/v1", func(v1 chi.Router) {\n'
                '    v1.With(rl).Get("/public/health", s.handlePublicHealth)\n'
                '    v1.Route("/facilities/{facilityID}", func(fr chi.Router) {\n'
                '      fr.Get("/sponsors", s.handleListSponsors)\n'
                '    })\n'
                '  })\n'
                '}\n'
                'func (s *Server) handleListSponsors() { _ = marketing.ListSponsors() }\n'
                'func (s *Server) handlePublicHealth() {}\n',
                encoding="utf-8",
            )
            r = self._run("graph", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            g = json.loads(r.stdout)
            self.assertEqual(g["stats"]["api_routes"], 2)
            by_r = {x["route"]: x for x in g["nodes"]["routes"]}
            self.assertEqual(by_r["/v1/facilities/{facilityID}/sponsors"]["auth_class"], "session-rbac")
            self.assertEqual(by_r["/v1/facilities/{facilityID}/sponsors"]["file"], "api/internal/httpapi/router.go")
            self.assertEqual(by_r["/v1/public/health"]["auth_class"], "public-explicit")
            # Same-package Go test linked!
            self.assertIn(
                "api/internal/marketing/sponsors_test.go",
                g["nodes"]["files"]["api/internal/marketing/sponsors.go"].get("tested_by", []),
            )
            # Go SQL table + RPC linked transitively up to Go HTTP route!
            sp_tbl = g["nodes"]["sql_tables"]["public.sponsors"]
            self.assertIn("api/internal/marketing/sponsors.go", sp_tbl["service_files"])
            self.assertEqual(sp_tbl["transitive_route_callers"][0]["route"], "/v1/facilities/{facilityID}/sponsors")

    def test_v22_hydrated_cache_incremental_patch_fleet_graph_and_overlay(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            cache_dir = Path(td) / "livecache"
            env = {**os.environ, "FLEET_REPO_MAP_STATE_DIR": str(state_dir), "FLEET_REPO_MAP_CACHE_DIR": str(cache_dir)}

            # Build two mini git repos: vault-core & app-consumer
            vc = Path(td) / "vault-core"
            vc.mkdir()
            subprocess.run(["git", "init", "-q", "-b", "main", str(vc)], check=True)
            subprocess.run(["git", "-C", str(vc), "config", "user.email", "t@e.com"], check=True)
            subprocess.run(["git", "-C", str(vc), "config", "user.name", "T"], check=True)
            (vc / "package.json").write_text('{"name":"@kj/vault-core"}', encoding="utf-8")
            (vc / "src").mkdir()
            (vc / "src/crypto.ts").write_text("export function seal(v: string) { return v; }\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(vc), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(vc), "commit", "-q", "-m", "init"], check=True)
            vc_sha = subprocess.check_output(["git", "-C", str(vc), "rev-parse", "HEAD"], text=True).strip()

            app = Path(td) / "app-consumer"
            app.mkdir()
            subprocess.run(["git", "init", "-q", "-b", "main", str(app)], check=True)
            subprocess.run(["git", "-C", str(app), "config", "user.email", "t@e.com"], check=True)
            subprocess.run(["git", "-C", str(app), "config", "user.name", "T"], check=True)
            (app / "package.json").write_text('{"dependencies":{"@kj/vault-core":"1.0.0"}}', encoding="utf-8")
            (app / "src").mkdir()
            (app / "src/helper.ts").write_text("export const h = 1;\n", encoding="utf-8")
            (app / "src/use-crypto.ts").write_text('import { seal } from "@kj/vault-core/crypto";\nexport const run = () => seal("x");\n', encoding="utf-8")
            (app / "supabase/migrations").mkdir(parents=True)
            (app / "supabase/migrations/001.sql").write_text(
                "CREATE TABLE public.tax_1099_filings (id uuid);\n"
                "CREATE TABLE public.unused_junk (id uuid);\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(app), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(app), "commit", "-q", "-m", "init"], check=True)
            app_sha = subprocess.check_output(["git", "-C", str(app), "rev-parse", "HEAD"], text=True).strip()

            # Build and save both into hydrated CI cache
            ci_cache = state_dir / "ci-cache"
            ci_cache.mkdir(parents=True, mode=0o700)
            for repo_p, rname, rsha in ((vc, "vault-core", vc_sha), (app, "app-consumer", app_sha)):
                rg = self._run("graph", "--root", str(repo_p), "--no-cache", "--json", env=env)
                self.assertEqual(rg.returncode, 0, rg.stderr)
                gz_p = ci_cache / f"{rname}-{rsha[:12]}.json.gz"
                gz_p.write_bytes(gzip.compress(rg.stdout.encode("utf-8")))
                os.chmod(gz_p, 0o600)

            # 1. Clean live read hits hydrated CI cache immediately!
            r_sl = self._run("slice", "src/use-crypto.ts", "--root", str(app), "--live", "--json", env=env)
            self.assertEqual(r_sl.returncode, 0, r_sl.stderr)
            self.assertTrue(json.loads(r_sl.stdout)["cache_hit"])

            # 2. Dirty TS file cleanly falls through hydrated cache to exact full rebuild (100% cold equivalence),
            #    then second read hits live LRU cache!
            (app / "src/use-crypto.ts").write_text(
                'import { seal } from "@kj/vault-core/crypto";\nimport { h } from "./helper";\nexport const run = () => seal(String(h));\n',
                encoding="utf-8",
            )
            r_sl2 = self._run("slice", "src/use-crypto.ts", "--root", str(app), "--live", "--json", env=env)
            self.assertEqual(r_sl2.returncode, 0, r_sl2.stderr)
            sl2 = json.loads(r_sl2.stdout)
            self.assertFalse(sl2["cache_hit"], "dirty tree must rebuild cleanly for exact cold equivalence")
            self.assertIn("src/helper.ts", sl2["callees_1hop"])
            r_sl3 = self._run("slice", "src/use-crypto.ts", "--root", str(app), "--live", "--json", env=env)
            self.assertEqual(r_sl3.returncode, 0, r_sl3.stderr)
            self.assertTrue(json.loads(r_sl3.stdout)["cache_hit"])

            # 3. fleet-graph + fleet-impact resolve cross-repo @kj/vault-core seam!
            r_fg = self._run("fleet-graph", "--json", env=env)
            self.assertEqual(r_fg.returncode, 0, r_fg.stderr)
            fg = json.loads(r_fg.stdout)
            self.assertEqual(fg["repo_count"], 2)
            self.assertIn("@kj/vault-core", fg["contracts"]["shared_packages"])
            r_fi = self._run("fleet-impact", "vault-core:src/crypto.ts", "--json", env=env)
            self.assertEqual(r_fi.returncode, 0, r_fi.stderr)
            fi = json.loads(r_fi.stdout)
            self.assertTrue(fi["ok"])
            self.assertEqual(fi["cross_repo_consumer_files"], 1)
            self.assertIn("app-consumer", fi["cross_repo_consumers"])

            # 4. Offline runtime overlay: short stats_reset window refuses dead_candidates; >=30d flags unused_junk & safelists tax_1099_filings!
            tel_short = Path(td) / "tel-short.json"
            tel_short.write_text(
                json.dumps({
                    "stats_reset": "2026-12-20T00:00:00Z",
                    "collected_at": "2026-12-29T00:00:00Z",
                    "tables": [{"name": "unused_junk", "seq_scan": 0, "idx_scan": 0}],
                }),
                encoding="utf-8",
            )
            r_ov1 = self._run("overlay", "--telemetry", str(tel_short), "--root", str(app), "--no-cache", "--json", env=env)
            self.assertEqual(r_ov1.returncode, 0, r_ov1.stderr)
            ov1 = json.loads(r_ov1.stdout)
            self.assertFalse(ov1["window_sufficient"])
            self.assertEqual(ov1["dead_table_candidates"], [])

            tel_ok = Path(td) / "tel-ok.json"
            tel_ok.write_text(
                json.dumps({
                    "stats_reset": "2026-10-01T00:00:00Z",
                    "collected_at": "2026-12-29T00:00:00Z",
                    "tables": [
                        {"name": "unused_junk", "seq_scan": 0, "idx_scan": 0},
                        {"name": "tax_1099_filings", "seq_scan": 0, "idx_scan": 0},
                    ],
                }),
                encoding="utf-8",
            )
            r_ov2 = self._run("overlay", "--telemetry", str(tel_ok), "--root", str(app), "--no-cache", "--json", env=env)
            self.assertEqual(r_ov2.returncode, 0, r_ov2.stderr)
            ov2 = json.loads(r_ov2.stdout)
            self.assertTrue(ov2["window_sufficient"])
            self.assertEqual(ov2["dead_table_candidates"], ["public.unused_junk"])
            self.assertEqual(ov2["safelisted_zero_hit_tables"], ["public.tax_1099_filings"])

            # 5. Clean-room refusal on new subcommands!
            r_cr1 = self._run("fleet-impact", "ledgercheck:src/a.ts", env=env)
            self.assertEqual(r_cr1.returncode, 2)
            r_cr2 = self._run("hydrate", "--repo", "kjgryboski/lcui", env=env)
            self.assertEqual(r_cr2.returncode, 2)
            r_cr3 = self._run("diff-impact", "--files", "fliff-kalshi-tracker/a.ts", "--root", str(app), "--no-cache", env=env)
            self.assertEqual(r_cr3.returncode, 2)

    def test_v22_p2_ignored_extends_transition_and_dedup_truncated_tsconfig(self):
        """Astra R4 P2-1 & P2-4 regression: ignored base tsconfig transitioning to tracked invalidates warm cache cleanly."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-p2"
            cdir = Path(td) / "cache-p2"
            root.mkdir()
            subprocess.run(["git", "init", "-q", "-b", "main", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "t@e.com"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "T"], check=True)
            (root / ".gitignore").write_text(".gen/\n", encoding="utf-8")
            (root / ".gen").mkdir()
            (root / ".gen/base.json").write_text('{"compilerOptions":{"baseUrl":".","paths":{"@g/*":["../src/*"]}}}', encoding="utf-8")
            (root / "tsconfig.json").write_text('{"extends":"./.gen/base.json"}', encoding="utf-8")
            (root / "src").mkdir()
            (root / "src/u.ts").write_text("export const u = 1;\n", encoding="utf-8")
            (root / "src/app.ts").write_text('import { u } from "@g/u";\nexport const x = u;\n', encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "init"], check=True)
            env = {**os.environ, "FLEET_REPO_MAP_CACHE_DIR": str(cdir)}

            # While .gen/base.json is gitignored, @g/u is NOT resolved
            r1 = self._run("slice", "src/app.ts", "--root", str(root), "--live", "--json", env=env)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(json.loads(r1.stdout)["callees_1hop"], [])

            # Now un-ignore and track .gen/base.json -> warm cache MUST invalidate and resolve @g/u!
            (root / ".gitignore").write_text("", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", ".gitignore", ".gen/base.json"], check=True)
            r2 = self._run("slice", "src/app.ts", "--root", str(root), "--live", "--json", env=env)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            d2 = json.loads(r2.stdout)
            self.assertFalse(d2["cache_hit"])
            self.assertIn("src/u.ts", d2["callees_1hop"])



    def test_v22_r2_security_hydration_cache_overlay_topology_and_go_regressions(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            cache_dir = Path(td) / "livecache"
            cache_dir.mkdir(mode=0o700)
            # Astra P1-1: unrelated JSON file in FLEET_REPO_MAP_CACHE_DIR must NEVER be deleted by eviction!
            unrelated = cache_dir / "custom-notes.json"
            unrelated.write_text('{"keep":true}', encoding="utf-8")
            os.utime(unrelated, (1, 1))  # ancient mtime (>TTL)
            env = {**os.environ, "FLEET_REPO_MAP_STATE_DIR": str(state_dir), "FLEET_REPO_MAP_CACHE_DIR": str(cache_dir)}

            root = Path(td) / "demo-r2"
            root.mkdir()
            subprocess.run(["git", "init", "-q", "-b", "main", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "t@e.com"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "T"], check=True)
            (root / ".gitignore").write_text("ignored-link\n", encoding="utf-8")
            (root / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (root / ".codex").mkdir()
            (root / ".codex/context-manifest.json").write_text(
                json.dumps({"always": [{"path": "AGENTS.md"}], "routes": []}),
                encoding="utf-8",
            )
            (root / "package.json").write_text('{"dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}', encoding="utf-8")
            (root / "middleware.ts").write_text("export function middleware() {}\n", encoding="utf-8")
            (root / "src/lib").mkdir(parents=True)
            (root / "src/lib/svc.ts").write_text(
                'export type SvcRec = { id: string };\nexport async function q(sb: any) { return sb.schema("archive").from("orders").select("*"); }\n',
                encoding="utf-8",
            )
            (root / "src/app/api/typeonly").mkdir(parents=True)
            (root / "src/app/api/typeonly/route.ts").write_text(
                'import type { SvcRec } from "@/lib/svc";\nimport { requireAdmin } from "@/lib/auth";\nexport async function GET(): Promise<Response> { await requireAdmin(); const x: SvcRec = { id: "1" }; return Response.json(x); }\n',
                encoding="utf-8",
            )
            (root / "supabase/migrations").mkdir(parents=True)
            (root / "supabase/migrations/001.sql").write_text(
                "CREATE SCHEMA archive;\nCREATE TABLE archive.orders (id uuid);\nCREATE FUNCTION public.ping() RETURNS int LANGUAGE sql AS $$ SELECT 1; $$;\n",
                encoding="utf-8",
            )
            (root / ".github/workflows").mkdir(parents=True)
            (root / ".github/workflows/ci.yml").write_text("name: CI\non: push\njobs:\n  t:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo ok\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "init"], check=True)
            sha = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()

            rg = self._run("graph", "--root", str(root), "--no-cache", "--json", env=env)
            self.assertEqual(rg.returncode, 0, rg.stderr)
            g = json.loads(rg.stdout)
            # Astra P1-5: embedded git_head
            self.assertEqual(g.get("git_head"), sha)
            # Opus P2-2 / Astra P2-8: root-level middleware.ts receives manifest "always" governing_docs
            self.assertIn("AGENTS.md", g["nodes"]["files"]["middleware.ts"].get("governing_docs", []))
            # Astra P2-4 & P2-5: schema-qualified archive.orders detected, and type-only route import does NOT create transitive SQL caller!
            self.assertIn("src/lib/svc.ts", g["nodes"]["sql_tables"]["archive.orders"].get("service_files", []))
            self.assertEqual(g["nodes"]["sql_tables"]["archive.orders"].get("transitive_route_callers", []), [])

            # Astra P2-1: diff-impact preserves leading dot on `.github/workflows/ci.yml`
            r_di = self._run("diff-impact", "--files", ".github/workflows/ci.yml", "--root", str(root), "--no-cache", "--json", env=env)
            self.assertEqual(r_di.returncode, 0, r_di.stderr)
            self.assertIn("workflow_change", json.loads(r_di.stdout)["risk_flags"])

            # Save hydrated graph + an older-than-2h sibling graph in ci-cache (Opus P1-5: 14-day TTL!)
            ci_cache = state_dir / "ci-cache"
            ci_cache.mkdir(parents=True, mode=0o700)
            gz_p = ci_cache / f"demo-r2-{sha[:12]}.json.gz"
            gz_p.write_bytes(gzip.compress(rg.stdout.encode("utf-8")))
            os.chmod(gz_p, 0o600)
            other_gz = ci_cache / "other-repo-aaaaaaaaaaaa.json.gz"
            other_gz.write_bytes(gzip.compress(rg.stdout.encode("utf-8")))
            os.chmod(other_gz, 0o600)
            three_hours_ago = time.time() - 3 * 3600
            os.utime(other_gz, (three_hours_ago, three_hours_ago))

            # Trigger live cache save -> unrelated custom-notes.json MUST survive!
            r_live = self._run("slice", "middleware.ts", "--root", str(root), "--live", "--json", env=env)
            self.assertEqual(r_live.returncode, 0, r_live.stderr)
            self.assertTrue(unrelated.exists(), "eviction must never delete unrelated JSON files")
            self.assertTrue(other_gz.exists(), "ci-cache must retain >2h entries under 14-day CI_CACHE_TTL_S")

            # Opus P0-1 / Astra P1-2: ACTUAL gitignored clean-room symlink MUST STILL exit 2 even when hydrated cache exists!
            (root / "src/app/api/typeonly/ignored-link").symlink_to("/tmp/ledgercheck/secret")
            r_cr_sym = self._run("slice", "middleware.ts", "--root", str(root), "--live", "--json", env=env)
            self.assertEqual(r_cr_sym.returncode, 2, "gitignored clean-room symlink must not be bypassed by hydrated cache")
            (root / "src/app/api/typeonly/ignored-link").unlink()

            # Opus P0-2: fleet-graph --output must refuse symlink target & clean-room raw path!
            victim = Path(td) / "victim.json"
            victim.write_text("KEEP", encoding="utf-8")
            sym_out = Path(td) / "sym-out.json"
            sym_out.symlink_to(victim)
            r_fg_sym = self._run("fleet-graph", "--output", str(sym_out), env=env)
            self.assertEqual(r_fg_sym.returncode, 2)
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP")

            # Astra P1-7: fleet-graph reads `scan.pins` from generated fleet-topology.json schema!
            topo_p = Path(td) / "fleet-topology.json"
            topo_p.write_text(json.dumps({"scan": {"pins": {"fleet_ci_gate_tools": {"sha256:abc": ["demo/ci.yml"]}}}}), encoding="utf-8")
            r_fg_t = self._run("fleet-graph", "--topology", str(topo_p), "--json", env=env)
            self.assertEqual(r_fg_t.returncode, 0, r_fg_t.stderr)
            self.assertIn("fleet_ci_gate_tools", json.loads(r_fg_t.stdout)["contracts"]["topology_pins"])

            # Opus P1-7 / Astra P1-8: overlay requires collected_at, checks unrounded 30d, never flags omitted sections as dead!
            tel_no_coll = Path(td) / "tel-nocoll.json"
            tel_no_coll.write_text(json.dumps({"stats_reset": "2020-01-01T00:00:00Z", "tables": [{"name": "archive.orders", "seq_scan": 0}]}), encoding="utf-8")
            r_ov_nc = self._run("overlay", "--telemetry", str(tel_no_coll), "--root", str(root), "--no-cache", "--json", env=env)
            self.assertEqual(r_ov_nc.returncode, 0, r_ov_nc.stderr)
            self.assertFalse(json.loads(r_ov_nc.stdout)["window_sufficient"])

            tel_tbl_only = Path(td) / "tel-tbl-only.json"
            tel_tbl_only.write_text(json.dumps({
                "stats_reset": "2026-10-01T00:00:00Z",
                "collected_at": "2026-12-29T00:00:00Z",
                "tables": [{"name": "archive.orders", "seq_scan": 0}],
            }), encoding="utf-8")
            r_ov_to = self._run("overlay", "--telemetry", str(tel_tbl_only), "--root", str(root), "--no-cache", "--json", env=env)
            self.assertEqual(r_ov_to.returncode, 0, r_ov_to.stderr)
            ov_to = json.loads(r_ov_to.stdout)
            self.assertTrue(ov_to["window_sufficient"])
            self.assertEqual(ov_to["dead_rpc_candidates"], [], "omitted rpcs section must not flag RPCs as dead")
            self.assertEqual(ov_to["zero_hit_routes"], [], "omitted routes section must not flag routes as dead")
            self.assertEqual(ov_to["counts"]["unobserved_rpcs"], 1)

            # Opus P1-3: overlay --telemetry cleanroom refused BEFORE graph build (exit 2)
            r_ov_cr = self._run("overlay", "--telemetry", "/tmp/ledgercheck-tel.json", "--root", str(root), "--no-cache", env=env)
            self.assertEqual(r_ov_cr.returncode, 2)

            # Opus P2-1 + Astra P2-6/P2-7: Go Chi shadowed `r` variable + per-handler SQL isolation
            goroot = Path(td) / "demo-go-shadow"
            (goroot / "api/internal/httpapi").mkdir(parents=True)
            (goroot / "api/internal/marketing").mkdir(parents=True)
            (goroot / "api/schema").mkdir(parents=True)
            (goroot / "api/go.mod").write_text("module example.com/demo/api\ngo 1.24\n", encoding="utf-8")
            (goroot / "api/schema/01.sql").write_text("CREATE TABLE public.sponsors (id uuid);\n", encoding="utf-8")
            (goroot / "api/internal/marketing/s.go").write_text('package marketing\nfunc List() string { return "SELECT * FROM sponsors" }\n', encoding="utf-8")
            (goroot / "api/internal/httpapi/router.go").write_text(
                'package httpapi\nimport "example.com/demo/api/internal/marketing"\n'
                'func NewRouter() {\n  r := chi.NewRouter()\n  r.Route("/v1", func(r chi.Router) {\n'
                '    r.Get("/public/health", s.handleHealth)\n    r.Get("/sponsors", s.handleSponsors)\n  })\n}\n'
                'func (s *Server) handleHealth() {}\nfunc (s *Server) handleSponsors() { _ = marketing.List() }\n',
                encoding="utf-8",
            )
            r_go = self._run("graph", "--root", str(goroot), "--no-cache", "--json", env=env)
            self.assertEqual(r_go.returncode, 0, r_go.stderr)
            gg = json.loads(r_go.stdout)
            go_routes = {x["route"] for x in gg["nodes"]["routes"]}
            self.assertIn("/v1/sponsors", go_routes)
            self.assertNotIn("/v1/v1/sponsors", go_routes)
            sp_callers = [x["route"] for x in gg["nodes"]["sql_tables"]["public.sponsors"].get("transitive_route_callers", [])]
            self.assertEqual(sp_callers, ["/v1/sponsors"], "unrelated handleHealth must not inherit sponsors table")



    def test_v22_r3_prefix_prune_relative_cache_equivalence_and_overlay_guards(self):
        with tempfile.TemporaryDirectory() as td:
            # 1. Opus P1-1 / Astra P1-1: saving grandma-tv MUST NOT delete grandma-tv-ios,
            #    and saving via _ci_cache_save retains >2h entries under 14-day CI_CACHE_TTL_S!
            state_dir = Path(td) / "state-r3"
            ci_cache = state_dir / "ci-cache"
            ci_cache.mkdir(parents=True, mode=0o700)
            import importlib.machinery, importlib.util
            loader = importlib.machinery.SourceFileLoader("frm_mod_r3", str(TOOL_PATH))
            spec = importlib.util.spec_from_loader("frm_mod_r3", loader)
            mod = importlib.util.module_from_spec(spec)
            loader.exec_module(mod)
            old_env_state = os.environ.get("FLEET_REPO_MAP_STATE_DIR")
            os.environ["FLEET_REPO_MAP_STATE_DIR"] = str(state_dir)
            try:
                sha_ios = "a" * 40
                sha_tv1 = "b" * 40
                sha_tv2 = "c" * 40
                base_g = lambda rn, sh: {
                    "schema_version": mod.GRAPH_SCHEMA_VERSION,
                    "tool_version": mod.VERSION,
                    "repo": rn,
                    "git_head": sh,
                    "incomplete": False,
                    "nodes": {"files": {}, "routes": [], "sql_rpcs": {}, "sql_tables": {}, "workflows": []},
                    "stats": {},
                    "hubs": [],
                    "cycles": [],
                }
                p_ios = mod._ci_cache_save("grandma-tv-ios", sha_ios, base_g("grandma-tv-ios", sha_ios))
                self.assertIsNotNone(p_ios)
                # Age grandma-tv-ios by 3h (>2h LIVE_CACHE_TTL_S, <14d CI_CACHE_TTL_S)
                os.utime(p_ios, (time.time() - 3 * 3600, time.time() - 3 * 3600))
                p_tv1 = mod._ci_cache_save("grandma-tv", sha_tv1, base_g("grandma-tv", sha_tv1))
                p_tv2 = mod._ci_cache_save("grandma-tv", sha_tv2, base_g("grandma-tv", sha_tv2))
                self.assertTrue(p_ios.exists(), "grandma-tv save MUST NOT delete grandma-tv-ios or evict >2h entry")
                self.assertFalse(p_tv1.exists(), "older SHA of same repo grandma-tv should be pruned")
                self.assertTrue(p_tv2.exists())

                # 2. Astra P1-3: missing embedded git_head rejected by BOTH _ci_cache_load and _load_all_hydrated_graphs!
                bad_g = base_g("no-head", "d" * 40)
                bad_g.pop("git_head")
                bad_p = ci_cache / f"no-head-{'d'*12}.json.gz"
                bad_p.write_bytes(gzip.compress(json.dumps(bad_g).encode("utf-8")))
                os.chmod(bad_p, 0o600)
                self.assertIsNone(mod._ci_cache_load("no-head", "d" * 40))
                self.assertNotIn("no-head", mod._load_all_hydrated_graphs())
            finally:
                if old_env_state is None:
                    os.environ.pop("FLEET_REPO_MAP_STATE_DIR", None)
                else:
                    os.environ["FLEET_REPO_MAP_STATE_DIR"] = old_env_state

            # 3. Opus P1-2: Relative FLEET_REPO_MAP_CACHE_DIR anchors to CWD without mutating ./fleet-repo-map!
            root = Path(td) / "demo-rel"
            root.mkdir()
            subprocess.run(["git", "init", "-q", "-b", "main", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "t@e.com"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "T"], check=True)
            (root / "src").mkdir()
            (root / "src/a.ts").write_text("export const a = 1;\n", encoding="utf-8")
            (root / "src/b.ts").write_text('import { a } from "./a";\nexport const b = a;\n', encoding="utf-8")
            (root / "supabase/migrations").mkdir(parents=True)
            (root / "supabase/migrations/001.sql").write_text(
                "CREATE TABLE public.t1 (id uuid);\n"
                "CREATE FUNCTION public.dup_fn(x uuid) RETURNS int LANGUAGE sql AS $$ SELECT 1; $$;\n"
                "CREATE FUNCTION public.dup_fn(x text) RETURNS int LANGUAGE sql AS $$ SELECT 2; $$;\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "init"], check=True)
            rsha = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()

            cwd_dir = Path(td) / "run-cwd"
            cwd_dir.mkdir()
            rel_env = {**os.environ, "FLEET_REPO_MAP_CACHE_DIR": "mycache", "FLEET_REPO_MAP_STATE_DIR": str(state_dir)}
            r_rel = subprocess.run(
                [sys.executable, str(TOOL_PATH), "slice", "src/a.ts", "--root", str(root), "--live", "--json"],
                cwd=str(cwd_dir),
                env=rel_env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r_rel.returncode, 0, r_rel.stderr)
            self.assertTrue((cwd_dir / "mycache" / "fleet-repo-map").is_dir())
            self.assertFalse((cwd_dir / "fleet-repo-map").exists(), "relative cache dir must never drop first segment")

            # 4. Astra P1-2: Custom cap env override (TS_MAX_FILES=1) MUST bypass hydrated complete graph!
            rg_full = self._run("graph", "--root", str(root), "--no-cache", "--json", env=rel_env)
            self.assertEqual(rg_full.returncode, 0, rg_full.stderr)
            gz_rel = ci_cache / f"demo-rel-{rsha[:12]}.json.gz"
            gz_rel.write_bytes(gzip.compress(rg_full.stdout.encode("utf-8")))
            os.chmod(gz_rel, 0o600)
            cap_env = {**rel_env, "FLEET_REPO_MAP_TS_MAX_FILES": "1", "FLEET_REPO_MAP_CACHE_DIR": str(Path(td) / "cap-cache")}
            r_cap = self._run("slice", "src/a.ts", "--root", str(root), "--live", "--json", env=cap_env)
            self.assertEqual(r_cap.returncode, 0, r_cap.stderr)
            self.assertTrue(json.loads(r_cap.stdout)["incomplete"], "TS_MAX_FILES=1 must not serve hydrated complete graph")

            # 5. Astra P1-5: overlay rejects 29.99d window, ignores missing-counter rows, and avoids conflating overloaded RPCs!
            tel_edge = Path(td) / "tel-edge.json"
            tel_edge.write_text(
                json.dumps({
                    "stats_reset": "2026-11-29T00:05:00Z",
                    "collected_at": "2026-12-29T00:00:00Z",  # 29.9965 days (<30d!)
                    "tables": [{"name": "public.t1", "seq_scan": 0}],
                }),
                encoding="utf-8",
            )
            r_ov_29 = self._run("overlay", "--telemetry", str(tel_edge), "--root", str(root), "--no-cache", "--json", env=rel_env)
            self.assertEqual(r_ov_29.returncode, 0, r_ov_29.stderr)
            self.assertFalse(json.loads(r_ov_29.stdout)["window_sufficient"], "29.9965d must not round up to 30d")

            tel_missing_cnt = Path(td) / "tel-missing-cnt.json"
            tel_missing_cnt.write_text(
                json.dumps({
                    "stats_reset": "2026-10-01T00:00:00Z",
                    "collected_at": "2026-12-29T00:00:00Z",
                    "tables": [{"name": "public.t1"}],  # no counter -> unobserved!
                    "rpcs": [{"name": "public.dup_fn", "calls": 0}],  # signature-less on overloaded RPC -> unobserved!
                }),
                encoding="utf-8",
            )
            r_ov_mc = self._run("overlay", "--telemetry", str(tel_missing_cnt), "--root", str(root), "--no-cache", "--json", env=rel_env)
            self.assertEqual(r_ov_mc.returncode, 0, r_ov_mc.stderr)
            ov_mc = json.loads(r_ov_mc.stdout)
            self.assertEqual(ov_mc["dead_table_candidates"], [])
            self.assertEqual(ov_mc["dead_rpc_candidates"], [])
            self.assertEqual(ov_mc["counts"]["unobserved_tables"], 1)
            self.assertEqual(ov_mc["counts"]["unobserved_rpcs"], 2)



    def test_v22_r4_invariants_manifest_ignored_sparse_and_ambiguous_bare_tables(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state-r4"
            cache_dir = Path(td) / "cache-r4"
            env = {**os.environ, "FLEET_REPO_MAP_STATE_DIR": str(state_dir), "FLEET_REPO_MAP_CACHE_DIR": str(cache_dir)}

            root = Path(td) / "demo-r4"
            root.mkdir()
            subprocess.run(["git", "init", "-q", "-b", "main", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "t@e.com"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "T"], check=True)
            (root / ".gitignore").write_text(".codex/\n", encoding="utf-8")
            (root / "LOCAL_GUIDE.md").write_text("# Local\n", encoding="utf-8")
            (root / "src").mkdir()
            (root / "src/a.ts").write_text("export const a = 1;\n", encoding="utf-8")
            (root / "supabase/migrations").mkdir(parents=True)
            (root / "supabase/migrations/001.sql").write_text(
                "CREATE SCHEMA archive;\nCREATE SCHEMA sales;\n"
                "CREATE TABLE archive.orders (id uuid);\nCREATE TABLE sales.orders (id uuid);\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "init"], check=True)
            sha = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()

            # Save complete CI graph into ci-cache
            ci_cache = state_dir / "ci-cache"
            ci_cache.mkdir(parents=True, mode=0o700)
            rg = self._run("graph", "--root", str(root), "--no-cache", "--json", env=env)
            self.assertEqual(rg.returncode, 0, rg.stderr)
            gz = ci_cache / f"demo-r4-{sha[:12]}.json.gz"
            gz.write_bytes(gzip.compress(rg.stdout.encode("utf-8")))
            os.chmod(gz, 0o600)

            # 1. Invariant 1a: gitignored .codex/context-manifest.json (with 100% clean git status!) MUST bypass hydrated cache!
            (root / ".codex").mkdir()
            (root / ".codex/context-manifest.json").write_text(
                json.dumps({"always": [{"path": "LOCAL_GUIDE.md"}], "routes": []}),
                encoding="utf-8",
            )
            r_sl = self._run("slice", "src/a.ts", "--root", str(root), "--live", "--json", env=env)
            self.assertEqual(r_sl.returncode, 0, r_sl.stderr)
            d_sl = json.loads(r_sl.stdout)
            self.assertFalse(d_sl["cache_hit"], "gitignored .codex/context-manifest.json must bypass hydrated CI graph")
            self.assertIn("LOCAL_GUIDE.md", d_sl["governing_docs"])

            # 2. Invariant 1b: sparse checkout with matching CI artifact MUST bypass hydrated cache!
            (root / ".codex/context-manifest.json").unlink()
            (root / ".codex").rmdir()
            subprocess.run(["git", "-C", str(root), "config", "core.sparseCheckout", "true"], check=True)
            r_sp = self._run("slice", "src/a.ts", "--root", str(root), "--live", "--json", env={**env, "FLEET_REPO_MAP_CACHE_DIR": str(Path(td) / "cache-sp")})
            self.assertEqual(r_sp.returncode, 0, r_sp.stderr)
            self.assertFalse(json.loads(r_sp.stdout)["cache_hit"], "sparse checkout must bypass hydrated full CI graph")

            # 3. Invariant 3: ambiguous bare table `orders` across archive.orders + sales.orders stays unobserved!
            tel = Path(td) / "tel-ambig.json"
            tel.write_text(
                json.dumps({
                    "stats_reset": "2026-10-01T00:00:00Z",
                    "collected_at": "2026-12-29T00:00:00Z",
                    "tables": [{"name": "orders", "hits": 0}],
                }),
                encoding="utf-8",
            )
            r_ov = self._run("overlay", "--telemetry", str(tel), "--root", str(root), "--no-cache", "--json", env=env)
            self.assertEqual(r_ov.returncode, 0, r_ov.stderr)
            ov = json.loads(r_ov.stdout)
            self.assertEqual(ov["dead_table_candidates"], [], "ambiguous bare table must never generate dead verdicts")
            self.assertEqual(ov["counts"]["unobserved_tables"], 2)



    def test_v22_r5_git_cwd_cleanroom_multiline_type_fallback_partial_parser_and_go_2hop(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state-r5"
            cache_dir = Path(td) / "cache-r5"
            env = {**os.environ, "FLEET_REPO_MAP_STATE_DIR": str(state_dir), "FLEET_REPO_MAP_CACHE_DIR": str(cache_dir)}

            # 1. Astra P1 #2: generically named CWD whose git remote is cleanroom MUST exit 2 on fleet-graph/fleet-impact/hydrate!
            cr_dir = Path(td) / "neutral-dir"
            cr_dir.mkdir()
            subprocess.run(["git", "init", "-q", "-b", "main", str(cr_dir)], check=True)
            subprocess.run(["git", "-C", str(cr_dir), "remote", "add", "origin", "https://github.com/kjgryboski/ledgercheck.git"], check=True)
            for sub_args in (["fleet-graph", "--json"], ["fleet-impact", "vault-core:src/a.ts"], ["hydrate", "--repo", "kjgryboski/vault-core"]):
                rc_cr = subprocess.run(
                    [sys.executable, str(TOOL_PATH), *sub_args],
                    cwd=str(cr_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(rc_cr.returncode, 2, f"{sub_args} failed to refuse cleanroom git CWD: {rc_cr.stderr}")

            # 2. Astra P1 #3: Multiline `import type { ... }` + `import { type X }` under regex fallback NEVER create runtime cycles or SQL callers!
            fb_root = Path(td) / "demo-fb"
            (fb_root / "src/lib").mkdir(parents=True)
            (fb_root / "src/app/api/t").mkdir(parents=True)
            (fb_root / "supabase/migrations").mkdir(parents=True)
            (fb_root / "package.json").write_text('{"dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}', encoding="utf-8")
            (fb_root / "supabase/migrations/001.sql").write_text("CREATE TABLE public.invoices (id uuid);\n", encoding="utf-8")
            (fb_root / "src/lib/svc.ts").write_text(
                'import type {\n  RouteRes,\n} from "../app/api/t/route";\n'
                'export interface Inv { id: string }\n'
                'export async function load(sb: any) { return sb.from("invoices").select("*"); }\n',
                encoding="utf-8",
            )
            (fb_root / "src/app/api/t/route.ts").write_text(
                'import { type Inv } from "../../../lib/svc";\n'
                'export type RouteRes = { inv?: Inv };\n'
                'export async function GET() { await requireAdmin(); return Response.json({}); }\n',
                encoding="utf-8",
            )
            # Force regex fallback via nonexistent FLEET_CI_TOOLS_NODE_MODULES + empty PATH override? Simpler: hide node via empty PATH isn't safe for python;
            # call _extract_code_graph / force fallback via FLEET_CI_TOOLS_NODE_MODULES pointing to empty temp dir?
            # Verify directly via module call with _resolve_ts_runtime_trusted patched to None!
            import importlib.machinery, importlib.util
            loader = importlib.machinery.SourceFileLoader("frm_mod_r5", str(TOOL_PATH))
            spec = importlib.util.spec_from_loader("frm_mod_r5", loader)
            mod = importlib.util.module_from_spec(spec)
            loader.exec_module(mod)
            orig_rt = mod._resolve_ts_runtime_trusted
            mod._resolve_ts_runtime_trusted = lambda _r=None: None
            try:
                g_fb, _ = mod.build_repo_graph(fb_root.resolve(), no_cache=True, use_live_cache=False)
                self.assertEqual(g_fb["stats"]["ts_parser"], "regex-fallback")
                self.assertEqual(g_fb["stats"]["cycles"], 0, f"multiline import type leaked runtime cycle: {g_fb['cycles']}")
                self.assertEqual(g_fb["nodes"]["files"]["src/lib/svc.ts"].get("type_imports", []), ["src/app/api/t/route.ts"])
                self.assertEqual(g_fb["nodes"]["files"]["src/app/api/t/route.ts"].get("type_imports", []), ["src/lib/svc.ts"])
                self.assertEqual(g_fb["nodes"]["sql_tables"]["public.invoices"].get("transitive_route_callers", []), [])
            finally:
                mod._resolve_ts_runtime_trusted = orig_rt

            # 3. Astra P1 #4: partial-regex-fallback hydrated CI graph MUST be rejected!
            p_root = Path(td) / "demo-partial"
            p_root.mkdir()
            subprocess.run(["git", "init", "-q", "-b", "main", str(p_root)], check=True)
            subprocess.run(["git", "-C", str(p_root), "config", "user.email", "t@e.com"], check=True)
            subprocess.run(["git", "-C", str(p_root), "config", "user.name", "T"], check=True)
            (p_root / "src").mkdir()
            (p_root / "src/a.ts").write_text("export const a = 1;\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(p_root), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(p_root), "commit", "-q", "-m", "init"], check=True)
            psha = subprocess.check_output(["git", "-C", str(p_root), "rev-parse", "HEAD"], text=True).strip()
            ci_cache = state_dir / "ci-cache"
            ci_cache.mkdir(parents=True, mode=0o700, exist_ok=True)
            rg_p = self._run("graph", "--root", str(p_root), "--no-cache", "--json", env=env)
            g_part = json.loads(rg_p.stdout)
            g_part["stats"]["ts_parser"] = "partial-regex-fallback"
            gz_part = ci_cache / f"demo-partial-{psha[:12]}.json.gz"
            gz_part.write_bytes(gzip.compress(json.dumps(g_part).encode("utf-8")))
            os.chmod(gz_part, 0o600)
            r_part = self._run("slice", "src/a.ts", "--root", str(p_root), "--live", "--json", env=env)
            self.assertEqual(r_part.returncode, 0, r_part.stderr)
            self.assertFalse(json.loads(r_part.stdout)["cache_hit"], "partial-regex-fallback CI graph must be rejected")

            # 4. Astra P1 #5: 2-hop Go chain httpapi -> marketing -> storage -> sponsors preserves route caller while keeping handleHealth isolated!
            go2 = Path(td) / "demo-go-2hop"
            (go2 / "api/internal/httpapi").mkdir(parents=True)
            (go2 / "api/internal/marketing").mkdir(parents=True)
            (go2 / "api/internal/storage").mkdir(parents=True)
            (go2 / "api/schema").mkdir(parents=True)
            (go2 / "api/go.mod").write_text("module example.com/go2/api\ngo 1.24\n", encoding="utf-8")
            (go2 / "api/schema/01.sql").write_text("CREATE TABLE public.sponsors (id uuid);\n", encoding="utf-8")
            (go2 / "api/internal/storage/repo.go").write_text('package storage\nfunc Load() string { return "SELECT * FROM sponsors" }\n', encoding="utf-8")
            (go2 / "api/internal/marketing/svc.go").write_text('package marketing\nimport "example.com/go2/api/internal/storage"\nfunc List() string { return storage.Load() }\n', encoding="utf-8")
            (go2 / "api/internal/httpapi/router.go").write_text(
                'package httpapi\nimport "example.com/go2/api/internal/marketing"\n'
                'func NewRouter() {\n  r := chi.NewRouter()\n  r.Route("/v1", func(r chi.Router) {\n'
                '    r.Get("/public/health", s.handleHealth)\n    r.Get("/report", s.handleReport)\n  })\n}\n'
                'func (s *Server) handleHealth() {}\nfunc (s *Server) handleReport() { _ = marketing.List() }\n',
                encoding="utf-8",
            )
            r_go2 = self._run("graph", "--root", str(go2), "--no-cache", "--json", env=env)
            self.assertEqual(r_go2.returncode, 0, r_go2.stderr)
            gg2 = json.loads(r_go2.stdout)
            callers2 = [x["route"] for x in gg2["nodes"]["sql_tables"]["public.sponsors"].get("transitive_route_callers", [])]
            self.assertEqual(callers2, ["/v1/report"], f"2-hop Go route lost or polluted: {callers2}")



    def test_v22_r6_ts_fallback_comments_semicolon_free_go_converging_and_qualified_schema(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state-r6"
            cache_dir = Path(td) / "cache-r6"
            env = {**os.environ, "FLEET_REPO_MAP_STATE_DIR": str(state_dir), "FLEET_REPO_MAP_CACHE_DIR": str(cache_dir)}

            import importlib.machinery, importlib.util
            loader = importlib.machinery.SourceFileLoader("frm_mod_r6", str(TOOL_PATH))
            spec = importlib.util.spec_from_loader("frm_mod_r6", loader)
            mod = importlib.util.module_from_spec(spec)
            loader.exec_module(mod)

            # 1. Opus P1 + Astra P1 #2: regex-fallback with inline comments in `import { type X, // DTO }`
            #    AND semicolon-free `export type ... = ...` followed by runtime `export { loadOrders } from "./svc"`!
            fb = Path(td) / "demo-r6-fb"
            (fb / "src/lib").mkdir(parents=True)
            (fb / "src/app/api/orders").mkdir(parents=True)
            (fb / "src/app/api/dto-only").mkdir(parents=True)
            (fb / "supabase/migrations").mkdir(parents=True)
            (fb / "package.json").write_text('{"dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}', encoding="utf-8")
            (fb / "supabase/migrations/001.sql").write_text("CREATE TABLE public.orders (id uuid);\n", encoding="utf-8")
            (fb / "src/lib/svc.ts").write_text(
                'export interface Invoice { id: string }\n'
                'export async function loadOrders(sb: any) { return sb.from("orders").select("*"); }\n',
                encoding="utf-8",
            )
            (fb / "src/lib/index.ts").write_text(
                'export type OrderSummary = {\n  id: string\n}\n'
                'export { loadOrders } from "./svc"\n',
                encoding="utf-8",
            )
            (fb / "src/app/api/orders/route.ts").write_text(
                'import { loadOrders } from "../../../lib/index";\n'
                'export async function GET(sb: any) { await requireAdmin(); return Response.json(await loadOrders(sb)); }\n',
                encoding="utf-8",
            )
            (fb / "src/app/api/dto-only/route.ts").write_text(
                'import {\n  type Invoice, // DTO\n} from "../../../lib/svc";\n'
                'export async function GET(): Promise<Response> { await requireAdmin(); return Response.json({}); }\n',
                encoding="utf-8",
            )
            orig_rt = mod._resolve_ts_runtime_trusted
            mod._resolve_ts_runtime_trusted = lambda _r=None: None
            try:
                g_fb, _ = mod.build_repo_graph(fb.resolve(), no_cache=True, use_live_cache=False)
                self.assertEqual(g_fb["stats"]["ts_parser"], "regex-fallback")
                # Assert individual type_imports AND runtime imports!
                self.assertEqual(g_fb["nodes"]["files"]["src/lib/index.ts"].get("type_imports", []), [])
                self.assertIn("src/lib/svc.ts", g_fb["nodes"]["files"]["src/lib/index.ts"]["imports"])
                dto_node = g_fb["nodes"]["files"]["src/app/api/dto-only/route.ts"]
                self.assertEqual(dto_node.get("type_imports", []), ["src/lib/svc.ts"])
                self.assertEqual(set(dto_node.get("imports", [])) - set(dto_node.get("type_imports", [])), set())
                callers_ord = [x["route"] for x in g_fb["nodes"]["sql_tables"]["public.orders"].get("transitive_route_callers", [])]
                self.assertEqual(callers_ord, ["/api/orders"], f"expected only /api/orders, got {callers_ord}")
            finally:
                mod._resolve_ts_runtime_trusted = orig_rt

            # 2. Astra P1 #3 + P1 #4 + NB #2: Go converging paths (/list 1-hop + /report 2-hop + /billing 2-hop + /health 0),
            #    explicit schema isolation (`archive.orders` + `archive.calc_total()` vs `public.*`), AND depth-0 isolation!
            go_conv = Path(td) / "demo-go-conv"
            (go_conv / "api/internal/httpapi").mkdir(parents=True)
            (go_conv / "api/internal/marketing").mkdir(parents=True)
            (go_conv / "api/internal/billing").mkdir(parents=True)
            (go_conv / "api/internal/storage").mkdir(parents=True)
            (go_conv / "api/schema").mkdir(parents=True)
            (go_conv / "api/go.mod").write_text("module example.com/goconv/api\ngo 1.24\n", encoding="utf-8")
            (go_conv / "api/schema/01.sql").write_text(
                "CREATE TABLE public.orders (id uuid);\n"
                "CREATE SCHEMA archive;\n"
                "CREATE TABLE archive.orders (id uuid);\n"
                "CREATE TABLE public.audit_log (id uuid);\n"
                "CREATE FUNCTION public.calc_total() RETURNS int LANGUAGE sql AS $$ SELECT 1; $$;\n"
                "CREATE FUNCTION archive.calc_total() RETURNS int LANGUAGE sql AS $$ SELECT 2; $$;\n",
                encoding="utf-8",
            )
            (go_conv / "api/internal/storage/repo.go").write_text(
                'package storage\n'
                'func Load() string { return "SELECT archive.calc_total() FROM archive.orders" }\n',
                encoding="utf-8",
            )
            (go_conv / "api/internal/marketing/svc.go").write_text(
                'package marketing\nimport "example.com/goconv/api/internal/storage"\nfunc List() string { return storage.Load() }\n',
                encoding="utf-8",
            )
            (go_conv / "api/internal/billing/svc.go").write_text(
                'package billing\nimport "example.com/goconv/api/internal/storage"\nfunc Run() string { return storage.Load() }\n',
                encoding="utf-8",
            )
            (go_conv / "api/internal/httpapi/router.go").write_text(
                'package httpapi\n'
                'import (\n'
                '  "example.com/goconv/api/internal/storage"\n'
                '  "example.com/goconv/api/internal/marketing"\n'
                '  "example.com/goconv/api/internal/billing"\n'
                ')\n'
                'func NewRouter() {\n  r := chi.NewRouter()\n  r.Route("/v1", func(r chi.Router) {\n'
                '    r.Get("/health", s.handleHealth)\n'
                '    r.Get("/list", s.handleList)\n'
                '    r.Get("/report", s.handleReport)\n'
                '    r.Get("/billing", s.handleBilling)\n'
                '    r.Get("/audit", s.handleAudit)\n'
                '  })\n}\n'
                'func (s *Server) handleHealth() {}\n'
                'func (s *Server) handleList() { _ = storage.Load() }\n'
                'func (s *Server) handleReport() { _ = marketing.List() }\n'
                'func (s *Server) handleBilling() { _ = billing.Run() }\n'
                'func (s *Server) handleAudit() { _ = "SELECT * FROM audit_log" }\n',
                encoding="utf-8",
            )
            r_gc = self._run("graph", "--root", str(go_conv), "--no-cache", "--json", env=env)
            self.assertEqual(r_gc.returncode, 0, r_gc.stderr)
            gg = json.loads(r_gc.stdout)
            # Converging paths + schema isolation on archive.orders (public.orders MUST have 0 callers!)
            arch_callers = {x["route"]: x["hops"] for x in gg["nodes"]["sql_tables"]["archive.orders"].get("transitive_route_callers", [])}
            self.assertEqual(arch_callers, {"/v1/list": 1, "/v1/report": 2, "/v1/billing": 2}, f"converging Go callers broken: {arch_callers}")
            self.assertEqual(gg["nodes"]["sql_tables"]["public.orders"].get("transitive_route_callers", []), [])
            # Qualified schema isolation on archive.calc_total() vs public.calc_total()
            arch_rpc_k = [k for k in gg["nodes"]["sql_rpcs"] if k.startswith("archive.calc_total")][0]
            pub_rpc_k = [k for k in gg["nodes"]["sql_rpcs"] if k.startswith("public.calc_total")][0]
            arch_rpc_callers = sorted(x["route"] for x in gg["nodes"]["sql_rpcs"][arch_rpc_k].get("transitive_route_callers", []))
            self.assertEqual(arch_rpc_callers, ["/v1/billing", "/v1/list", "/v1/report"])
            self.assertEqual(gg["nodes"]["sql_rpcs"][pub_rpc_k].get("transitive_route_callers", []), [])
            # Depth-0 direct Go SQL handler isolation: /v1/audit gets public.audit_log, /v1/health does NOT!
            audit_callers = [x["route"] for x in gg["nodes"]["sql_tables"]["public.audit_log"].get("transitive_route_callers", [])]
            self.assertEqual(audit_callers, ["/v1/audit"], f"depth-0 direct Go SQL leaked to sibling handlers: {audit_callers}")
            # NB #2: slice /v1/health does NOT leak file-wide public.audit_log!
            r_sl_h = self._run("slice", "/v1/health", "--root", str(go_conv), "--no-cache", "--json", env=env)
            self.assertEqual(r_sl_h.returncode, 0, r_sl_h.stderr)
            self.assertEqual(json.loads(r_sl_h.stdout)["tables"], {})

            # 3. Astra R6 P1 #3 (single-line Go import alias `import mkt "..."`) + P1 #4 (direct Go SQL qualified schema isolation)!
            go_r7 = Path(td) / "demo-go-r7"
            (go_r7 / "api/internal/httpapi").mkdir(parents=True)
            (go_r7 / "api/internal/marketing").mkdir(parents=True)
            (go_r7 / "api/internal/storage").mkdir(parents=True)
            (go_r7 / "api/schema").mkdir(parents=True)
            (go_r7 / "api/go.mod").write_text("module example.com/gor7/api\ngo 1.24\n", encoding="utf-8")
            (go_r7 / "api/schema/01.sql").write_text(
                "CREATE TABLE public.orders (id uuid);\n"
                "CREATE SCHEMA archive;\n"
                "CREATE TABLE archive.orders (id uuid);\n"
                "CREATE TABLE public.sponsors (id uuid);\n"
                "CREATE FUNCTION public.calc_total() RETURNS int LANGUAGE sql AS $$ SELECT 1; $$;\n"
                "CREATE FUNCTION archive.calc_total() RETURNS int LANGUAGE sql AS $$ SELECT 2; $$;\n",
                encoding="utf-8",
            )
            (go_r7 / "api/internal/storage/repo.go").write_text(
                'package storage\nfunc Load() string { return "SELECT * FROM sponsors" }\n',
                encoding="utf-8",
            )
            (go_r7 / "api/internal/marketing/svc.go").write_text(
                'package marketing\nimport "example.com/gor7/api/internal/storage"\nfunc List() string { return storage.Load() }\n',
                encoding="utf-8",
            )
            (go_r7 / "api/internal/httpapi/router.go").write_text(
                'package httpapi\n'
                'import mkt "example.com/gor7/api/internal/marketing"\n'
                'func NewRouter() {\n  r := chi.NewRouter()\n  r.Route("/v1", func(r chi.Router) {\n'
                '    r.Get("/report", s.handleReport)\n'
                '    r.Get("/current", s.handleCurrent)\n'
                '    r.Get("/archive", s.handleArchive)\n'
                '  })\n}\n'
                'func (s *Server) handleReport() { _ = mkt.List() }\n'
                'func (s *Server) handleCurrent() { _ = "SELECT public.calc_total() FROM public.orders" }\n'
                'func (s *Server) handleArchive() { _ = "SELECT archive.calc_total() FROM archive.orders" }\n',
                encoding="utf-8",
            )
            r_g7 = self._run("graph", "--root", str(go_r7), "--no-cache", "--json", env=env)
            self.assertEqual(r_g7.returncode, 0, r_g7.stderr)
            gg7 = json.loads(r_g7.stdout)
            self.assertEqual(
                [x["route"] for x in gg7["nodes"]["sql_tables"]["public.sponsors"].get("transitive_route_callers", [])],
                ["/v1/report"],
                "standalone Go import alias `import mkt` lost /v1/report",
            )
            self.assertEqual(
                [x["route"] for x in gg7["nodes"]["sql_tables"]["public.orders"].get("transitive_route_callers", [])],
                ["/v1/current"],
            )
            self.assertEqual(
                [x["route"] for x in gg7["nodes"]["sql_tables"]["archive.orders"].get("transitive_route_callers", [])],
                ["/v1/archive"],
            )
            pub_rk7 = [k for k in gg7["nodes"]["sql_rpcs"] if k.startswith("public.calc_total")][0]
            arch_rk7 = [k for k in gg7["nodes"]["sql_rpcs"] if k.startswith("archive.calc_total")][0]
            self.assertEqual(
                [x["route"] for x in gg7["nodes"]["sql_rpcs"][pub_rk7].get("transitive_route_callers", [])],
                ["/v1/current"],
            )
            self.assertEqual(
                [x["route"] for x in gg7["nodes"]["sql_rpcs"][arch_rk7].get("transitive_route_callers", [])],
                ["/v1/archive"],
            )



    def test_v22_r8_service_schema_alias_delegated_isolation_go_selector_boundary_and_brace_body(self):
        """Astra R7 P1 #2, #3, #4 + NB #1 end-to-end regressions."""
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state-r8"
            cache_dir = Path(td) / "cache-r8"
            env = {**os.environ, "FLEET_REPO_MAP_STATE_DIR": str(state_dir), "FLEET_REPO_MAP_CACHE_DIR": str(cache_dir)}

            # 1. P1 #2 + NB #1: TS schema-alias `const db = sb.schema("archive"); db.from("orders")` NEVER pollutes public.orders,
            #    and delegated sibling `unusedSecret` touching `private_notes` NEVER pollutes `/api/isolated-meta`!
            ts_r8 = Path(td) / "demo-ts-r8"
            (ts_r8 / "supabase/migrations").mkdir(parents=True)
            (ts_r8 / "src/app/api/schema-order").mkdir(parents=True)
            (ts_r8 / "src/app/api/isolated-meta").mkdir(parents=True)
            (ts_r8 / "src/lib").mkdir(parents=True)
            (ts_r8 / "package.json").write_text('{"dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}', encoding="utf-8")
            (ts_r8 / "supabase/migrations/001.sql").write_text(
                "CREATE TABLE public.orders (id uuid);\n"
                "CREATE SCHEMA archive;\n"
                "CREATE TABLE archive.orders (id uuid);\n"
                "ALTER TABLE archive.orders ENABLE ROW LEVEL SECURITY;\n"
                "CREATE TABLE public.public_posts (id uuid);\n"
                "CREATE TABLE public.private_notes (id uuid);\n",
                encoding="utf-8",
            )
            (ts_r8 / "src/app/api/schema-order/handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'const db = sb.schema("archive");\n'
                'function loadOrders() { return db.from("orders").select("*"); }\n'
                'export async function GET() { await requireAdmin(); return Response.json(await loadOrders()); }\n',
                encoding="utf-8",
            )
            (ts_r8 / "src/app/api/schema-order/route.ts").write_text('export { GET } from "./handlers";\n', encoding="utf-8")
            (ts_r8 / "src/app/api/isolated-meta/handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'import { createAdminSupabase, createClient } from "@/lib/supabase";\n'
                'export async function unusedSecret() { return createAdminSupabase().from("private_notes").select("*"); }\n'
                'export async function GET() { await requireAdmin(); return (await createClient()).from("public_posts").select("*"); }\n',
                encoding="utf-8",
            )
            (ts_r8 / "src/app/api/isolated-meta/route.ts").write_text('export { GET } from "./handlers";\n', encoding="utf-8")
            r_ts = self._run("graph", "--root", str(ts_r8), "--no-cache", "--json", env=env)
            self.assertEqual(r_ts.returncode, 0, r_ts.stderr)
            gts = json.loads(r_ts.stdout)
            self.assertEqual(gts["nodes"]["sql_tables"]["public.orders"].get("route_callers", []), [])
            self.assertEqual(gts["nodes"]["sql_tables"]["public.orders"].get("transitive_route_callers", []), [])
            arch_all = [x["route"] for x in gts["nodes"]["sql_tables"]["archive.orders"].get("route_callers", [])]
            self.assertEqual(arch_all, ["/api/schema-order"])
            self.assertEqual(gts["nodes"]["sql_tables"]["public.private_notes"].get("route_callers", []), [])
            self.assertEqual(gts["nodes"]["sql_tables"]["public.private_notes"].get("transitive_route_callers", []), [])

            # 2. P1 #3 (single-letter Go alias `import m` vs `r.Form.Get`) + P1 #4 (package-level `const archiveByID` between handlers)!
            go_r8 = Path(td) / "demo-go-r8"
            (go_r8 / "api/internal/httpapi").mkdir(parents=True)
            (go_r8 / "api/internal/marketing").mkdir(parents=True)
            (go_r8 / "api/internal/storage").mkdir(parents=True)
            (go_r8 / "api/schema").mkdir(parents=True)
            (go_r8 / "api/go.mod").write_text("module example.com/gor8/api\ngo 1.24\n", encoding="utf-8")
            (go_r8 / "api/schema/01.sql").write_text(
                "CREATE TABLE public.orders (id uuid);\n"
                "CREATE SCHEMA archive;\n"
                "CREATE TABLE archive.orders (id uuid);\n"
                "CREATE TABLE public.sponsors (id uuid);\n"
                "CREATE FUNCTION public.calc_total() RETURNS int LANGUAGE sql AS $$ SELECT 1; $$;\n"
                "CREATE FUNCTION archive.calc_total() RETURNS int LANGUAGE sql AS $$ SELECT 2; $$;\n",
                encoding="utf-8",
            )
            (go_r8 / "api/internal/storage/repo.go").write_text(
                'package storage\nfunc Load() string { return "SELECT * FROM sponsors" }\n',
                encoding="utf-8",
            )
            (go_r8 / "api/internal/marketing/svc.go").write_text(
                'package marketing\nimport "example.com/gor8/api/internal/storage"\nfunc List() string { return storage.Load() }\n',
                encoding="utf-8",
            )
            (go_r8 / "api/internal/httpapi/router.go").write_text(
                'package httpapi\n'
                'import m "example.com/gor8/api/internal/marketing"\n'
                'func NewRouter() {\n  r := chi.NewRouter()\n  r.Route("/v1", func(r chi.Router) {\n'
                '    r.Get("/report", s.handleReport)\n'
                '    r.Get("/current", s.handleCurrent)\n'
                '    r.Get("/archive", s.handleArchive)\n'
                '  })\n}\n'
                'func (s *Server) handleReport() { _ = m.List() }\n'
                'func (s *Server) handleCurrent(r *http.Request) {\n'
                '  _ = r.Form.Get("id")\n'
                '  _ = "SELECT public.calc_total() FROM public.orders"\n'
                '}\n'
                'const archiveByID = "SELECT archive.calc_total() FROM archive.orders WHERE id=$1"\n'
                'func (s *Server) handleArchive() { _ = archiveByID }\n',
                encoding="utf-8",
            )
            r_g8 = self._run("graph", "--root", str(go_r8), "--no-cache", "--json", env=env)
            self.assertEqual(r_g8.returncode, 0, r_g8.stderr)
            gg8 = json.loads(r_g8.stdout)
            # P1 #3: `r.Form.Get` MUST NOT match single-letter alias `m.`!
            self.assertEqual(
                [x["route"] for x in gg8["nodes"]["sql_tables"]["public.sponsors"].get("transitive_route_callers", [])],
                ["/v1/report"],
            )
            # P1 #4: `const archiveByID` between handleCurrent and handleArchive MUST attribute ONLY to /v1/archive!
            self.assertEqual(
                [x["route"] for x in gg8["nodes"]["sql_tables"]["public.orders"].get("transitive_route_callers", [])],
                ["/v1/current"],
            )
            self.assertEqual(
                [x["route"] for x in gg8["nodes"]["sql_tables"]["archive.orders"].get("transitive_route_callers", [])],
                ["/v1/archive"],
            )
            pub_rk8 = [k for k in gg8["nodes"]["sql_rpcs"] if k.startswith("public.calc_total")][0]
            arch_rk8 = [k for k in gg8["nodes"]["sql_rpcs"] if k.startswith("archive.calc_total")][0]
            self.assertEqual(
                [x["route"] for x in gg8["nodes"]["sql_rpcs"][pub_rk8].get("transitive_route_callers", [])],
                ["/v1/current"],
            )
            self.assertEqual(
                [x["route"] for x in gg8["nodes"]["sql_rpcs"][arch_rk8].get("transitive_route_callers", [])],
                ["/v1/archive"],
            )



    def test_v22_r9_cwd_cleanroom_oneliner_schema_2hop_delegation_staged_snapshot_and_symbol_impact(self):
        """Astra #2 P1 #1, #3, #4, #5, #6 + P2 #3 regressions."""
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state-r9"
            cache_dir = Path(td) / "cache-r9"
            env = {**os.environ, "FLEET_REPO_MAP_STATE_DIR": str(state_dir), "FLEET_REPO_MAP_CACHE_DIR": str(cache_dir)}

            # 1. P1 #3 (one-liner arrow `const db = sb.schema("archive")`) + P1 #4 (2-hop delegated sibling isolation!)
            ts_r9 = Path(td) / "demo-ts-r9"
            (ts_r9 / "supabase/migrations").mkdir(parents=True)
            (ts_r9 / "src/lib").mkdir(parents=True)
            (ts_r9 / "src/app/api/oneliner").mkdir(parents=True)
            (ts_r9 / "src/app/api/deleg2hop").mkdir(parents=True)
            (ts_r9 / "package.json").write_text('{"dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}', encoding="utf-8")
            (ts_r9 / "supabase/migrations/001.sql").write_text(
                "CREATE TABLE public.orders (id uuid);\n"
                "CREATE SCHEMA archive;\n"
                "CREATE TABLE archive.orders (id uuid);\n"
                "CREATE TABLE public.public_posts (id uuid);\n"
                "CREATE TABLE public.private_notes (id uuid);\n",
                encoding="utf-8",
            )
            (ts_r9 / "src/lib/oneliner-svc.ts").write_text(
                'export const load = (sb: any) => { const db = sb.schema("archive"); return db.from("orders").select("*"); };\n',
                encoding="utf-8",
            )
            (ts_r9 / "src/app/api/oneliner/route.ts").write_text(
                'import { load } from "../../../lib/oneliner-svc";\n'
                'export async function GET(sb: any) { await requireAdmin(); return Response.json(await load(sb)); }\n',
                encoding="utf-8",
            )
            (ts_r9 / "src/lib/private-repo.ts").write_text(
                'export async function loadPrivate(sb: any) { return sb.from("private_notes").select("*"); }\n',
                encoding="utf-8",
            )
            (ts_r9 / "src/lib/public-repo.ts").write_text(
                'export async function loadPublic(sb: any) { return sb.from("public_posts").select("*"); }\n',
                encoding="utf-8",
            )
            (ts_r9 / "src/app/api/deleg2hop/handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'import { loadPrivate } from "../../../lib/private-repo";\n'
                'import { loadPublic } from "../../../lib/public-repo";\n'
                'export async function unusedSecret(sb: any) { return loadPrivate(sb); }\n'
                'export async function GET(sb: any) { await requireAdmin(); return Response.json(await loadPublic(sb)); }\n',
                encoding="utf-8",
            )
            (ts_r9 / "src/app/api/deleg2hop/route.ts").write_text('export { GET } from "./handlers";\n', encoding="utf-8")

            r_ts = self._run("graph", "--root", str(ts_r9), "--no-cache", "--json", env=env)
            self.assertEqual(r_ts.returncode, 0, r_ts.stderr)
            gts = json.loads(r_ts.stdout)
            # P1 #3: one-liner arrow attributes archive.orders ONLY, NOT public.orders!
            self.assertEqual(gts["nodes"]["sql_tables"]["public.orders"].get("transitive_route_callers", []), [])
            self.assertEqual([x["route"] for x in gts["nodes"]["sql_tables"]["archive.orders"].get("transitive_route_callers", [])], ["/api/oneliner"])
            # P1 #4: 2-hop delegated sibling preserves loadPublic -> public_posts, blocks unusedSecret -> loadPrivate -> private_notes!
            self.assertEqual([x["route"] for x in gts["nodes"]["sql_tables"]["public.public_posts"].get("transitive_route_callers", [])], ["/api/deleg2hop"])
            self.assertEqual(gts["nodes"]["sql_tables"]["public.private_notes"].get("transitive_route_callers", []), [])

            # 2. P1 #1: Neutral CWD with cleanroom remote MUST exit 2 even when external safe --root is passed!
            cr_cwd = Path(td) / "neutral-cwd"
            cr_cwd.mkdir()
            subprocess.run(["git", "init", "-q", "-b", "main", str(cr_cwd)], check=True)
            subprocess.run(["git", "-C", str(cr_cwd), "remote", "add", "origin", "https://github.com/kjgryboski/ledgercheck.git"], check=True)
            rc_cr = subprocess.run(
                [sys.executable, str(TOOL_PATH), "graph", "--root", str(ts_r9), "--no-cache", "--json"],
                cwd=str(cr_cwd),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(rc_cr.returncode, 2, f"fleet-repo-map failed to refuse cleanroom git CWD with external --root: {rc_cr.stderr}")

            # 3. P1 #5: `diff-impact --staged` inspects exact staged Git index snapshot even if working tree reverted!
            st_repo = Path(td) / "demo-staged"
            (st_repo / "src/app/api/pay").mkdir(parents=True)
            (st_repo / "package.json").write_text('{"dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}', encoding="utf-8")
            (st_repo / "src/app/api/pay/route.ts").write_text(
                'export async function POST() { await requireAdmin(); return Response.json({ ok: true }); }\n',
                encoding="utf-8",
            )
            subprocess.run(["git", "init", "-q", "-b", "main", str(st_repo)], check=True)
            subprocess.run(["git", "-C", str(st_repo), "config", "user.email", "t@e.com"], check=True)
            subprocess.run(["git", "-C", str(st_repo), "config", "user.name", "T"], check=True)
            subprocess.run(["git", "-C", str(st_repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(st_repo), "commit", "-q", "-m", "init"], check=True)
            # Stage a service-role change, then REVERT it in the working tree (unstaged)!
            (st_repo / "src/app/api/pay/route.ts").write_text(
                'import { createAdminSupabase } from "@/lib/supabase";\n'
                'export async function POST() { await requireAdmin(); const db = createAdminSupabase(); return Response.json({ ok: !!db }); }\n',
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(st_repo), "add", "src/app/api/pay/route.ts"], check=True)
            (st_repo / "src/app/api/pay/route.ts").write_text(
                'export async function POST() { await requireAdmin(); return Response.json({ ok: true }); }\n',
                encoding="utf-8",
            )
            r_di = self._run("diff-impact", "--staged", "--root", str(st_repo), "--json", env=env)
            self.assertEqual(r_di.returncode, 0, r_di.stderr)
            di_d = json.loads(r_di.stdout)
            self.assertIn("service_role_route", di_d["risk_flags"], f"--staged missed staged service-role risk: {di_d}")

            # 4. P1 #6: `fleet-impact vault-core:seal` resolves symbol `seal` via provider exports to `@kj/vault-core/crypto` consumers!
            ci_cache = state_dir / "ci-cache"
            ci_cache.mkdir(parents=True, mode=0o700, exist_ok=True)
            sha_vc = "a" * 40
            sha_vd = "b" * 40
            g_vc = {
                "schema_version": 1, "tool_version": "2.3.0", "repo": "vault-core", "git_head": sha_vc,
                "incomplete": False, "stacks": ["typescript"], "stats": {"indexed_code_files": 1},
                "nodes": {
                    "files": {"src/crypto.ts": {"kind": "lib", "lang": "ts", "exports": ["seal", "open"]}},
                    "routes": [], "sql_rpcs": {}, "sql_tables": {}, "workflows": [], "context_manifest_routes": [],
                },
            }
            g_vd = {
                "schema_version": 1, "tool_version": "2.3.0", "repo": "vaultdash", "git_head": sha_vd,
                "incomplete": False, "stacks": ["nextjs"], "stats": {"indexed_code_files": 1},
                "nodes": {
                    "files": {"src/lib/enc.ts": {"kind": "lib", "lang": "ts", "external_pkg_imports": ["@kj/vault-core/crypto"]}},
                    "routes": [], "sql_rpcs": {}, "sql_tables": {}, "workflows": [], "context_manifest_routes": [],
                },
            }
            for fn, obj in [(f"vault-core-{sha_vc[:12]}.json.gz", g_vc), (f"vaultdash-{sha_vd[:12]}.json.gz", g_vd)]:
                p = ci_cache / fn
                p.write_bytes(gzip.compress(json.dumps(obj).encode("utf-8")))
                os.chmod(p, 0o600)
            r_fi = self._run("fleet-impact", "vault-core:seal", "--json", env=env)
            self.assertEqual(r_fi.returncode, 0, r_fi.stderr)
            fi_d = json.loads(r_fi.stdout)
            self.assertEqual(fi_d["matched_provider_files"], ["src/crypto.ts"])
            self.assertIn("vaultdash", fi_d["cross_repo_consumers"], f"vault-core:seal missed @kj/vault-core/crypto consumer: {fi_d}")
            self.assertEqual(fi_d["cross_repo_consumer_files"], 1)

            # 5. P2 #3: Sparse CI artifact rejected by `_validate_ci_graph_obj`!
            sha_sp = "c" * 40
            g_sp = {
                "schema_version": 1, "tool_version": "2.3.0", "repo": "bookclub", "git_head": sha_sp,
                "incomplete": False, "sparse": {"sparse_checkout": True}, "stacks": ["nextjs"],
                "stats": {"indexed_code_files": 1},
                "nodes": {"files": {}, "routes": [], "sql_rpcs": {}, "sql_tables": {}, "workflows": [], "context_manifest_routes": []},
            }
            p_sp = ci_cache / f"bookclub-{sha_sp[:12]}.json.gz"
            p_sp.write_bytes(gzip.compress(json.dumps(g_sp).encode("utf-8")))
            os.chmod(p_sp, 0o600)
            r_fg = self._run("fleet-graph", "--json", env=env)
            self.assertEqual(r_fg.returncode, 0, r_fg.stderr)
            self.assertNotIn("bookclub", json.loads(r_fg.stdout)["repos"])



    def test_v22_r10_semicolon_free_stmt_schema_converging_delegated_sparse_staged_and_dir_index_symbol(self):
        """Astra #2 R10 P1 #2, #3, #4 + P2 #3 regressions."""
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state-r10"
            cache_dir = Path(td) / "cache-r10"
            env = {**os.environ, "FLEET_REPO_MAP_STATE_DIR": str(state_dir), "FLEET_REPO_MAP_CACHE_DIR": str(cache_dir)}

            # 1. P1 #2 (semicolon-free `const db = createClient()\nawait admin.schema("archive").rpc(...)`)
            #    + P1 #3 (converging delegated sibling where BOTH private-repo.ts and public-repo.ts read public_posts!)
            ts_r10 = Path(td) / "demo-ts-r10"
            (ts_r10 / "supabase/migrations").mkdir(parents=True)
            (ts_r10 / "src/lib").mkdir(parents=True)
            (ts_r10 / "src/app/api/stmt-bound").mkdir(parents=True)
            (ts_r10 / "src/app/api/deleg-conv").mkdir(parents=True)
            (ts_r10 / "package.json").write_text('{"dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}', encoding="utf-8")
            (ts_r10 / "supabase/migrations/001.sql").write_text(
                "CREATE TABLE public.orders (id uuid);\n"
                "CREATE SCHEMA archive;\n"
                "CREATE TABLE archive.orders (id uuid);\n"
                "CREATE FUNCTION archive.log_read() RETURNS void LANGUAGE sql AS $$ SELECT; $$;\n"
                "CREATE TABLE public.public_posts (id uuid);\n"
                "CREATE TABLE public.private_notes (id uuid);\n",
                encoding="utf-8",
            )
            (ts_r10 / "src/lib/stmt-svc.ts").write_text(
                'export async function load(createClient: any, admin: any) {\n'
                '  const db = createClient()\n'
                '  await admin.schema("archive").rpc("log_read")\n'
                '  return db.from("orders")\n'
                '}\n',
                encoding="utf-8",
            )
            (ts_r10 / "src/app/api/stmt-bound/route.ts").write_text(
                'import { load } from "../../../lib/stmt-svc";\n'
                'export async function GET(c: any, a: any) { await requireAdmin(); return Response.json(await load(c, a)); }\n',
                encoding="utf-8",
            )
            # Alphabetically earlier `a-private-repo.ts` reads BOTH private_notes and public_posts!
            (ts_r10 / "src/lib/a-private-repo.ts").write_text(
                'export async function loadPrivate(sb: any) { await sb.from("public_posts").select("*"); return sb.from("private_notes").select("*"); }\n',
                encoding="utf-8",
            )
            (ts_r10 / "src/lib/z-public-repo.ts").write_text(
                'export async function loadPublic(sb: any) { return sb.from("public_posts").select("*"); }\n',
                encoding="utf-8",
            )
            (ts_r10 / "src/app/api/deleg-conv/handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'import { loadPrivate } from "../../../lib/a-private-repo";\n'
                'import { loadPublic } from "../../../lib/z-public-repo";\n'
                'export async function unusedSecret(sb: any) { return loadPrivate(sb); }\n'
                'export async function GET(sb: any) { await requireAdmin(); return Response.json(await loadPublic(sb)); }\n',
                encoding="utf-8",
            )
            (ts_r10 / "src/app/api/deleg-conv/route.ts").write_text('export { GET } from "./handlers";\n', encoding="utf-8")
            # Astra #2 R11 P1 #3: Route re-exporting deleg-conv/route (`export { GET } from "../deleg-conv/route"`)!
            (ts_r10 / "src/app/api/alias").mkdir(parents=True)
            (ts_r10 / "src/app/api/alias/route.ts").write_text('export { GET } from "../deleg-conv/route";\n', encoding="utf-8")
            # Astra #2 R11 P1 #2: Multiline schema initializer `const db =\n  createClient().schema("archive")`!
            (ts_r10 / "src/lib/multiline-sch.ts").write_text(
                'export async function loadArch(createClient: any) {\n'
                '  const db =\n'
                '    createClient().schema("archive")\n'
                '  return db.from("orders")\n'
                '}\n',
                encoding="utf-8",
            )
            (ts_r10 / "src/app/api/multiline-sch").mkdir(parents=True)
            (ts_r10 / "src/app/api/multiline-sch/route.ts").write_text(
                'import { loadArch } from "../../../lib/multiline-sch";\n'
                'export async function GET(c: any) { await requireAdmin(); return Response.json(await loadArch(c)); }\n',
                encoding="utf-8",
            )

            r_ts = self._run("graph", "--root", str(ts_r10), "--no-cache", "--json", env=env)
            self.assertEqual(r_ts.returncode, 0, r_ts.stderr)
            gts = json.loads(r_ts.stdout)
            # R10 P1 #2 + R11 P1 #2: stmt-bound -> public.orders ONLY; multiline-sch -> archive.orders ONLY!
            self.assertEqual([x["route"] for x in gts["nodes"]["sql_tables"]["public.orders"].get("transitive_route_callers", [])], ["/api/stmt-bound"])
            self.assertEqual([x["route"] for x in gts["nodes"]["sql_tables"]["archive.orders"].get("transitive_route_callers", [])], ["/api/multiline-sch"])
            # R10 P1 #3 + R11 P1 #3: public_posts gets BOTH /api/deleg-conv AND /api/alias; private_notes gets NEITHER!
            self.assertEqual(
                sorted(x["route"] for x in gts["nodes"]["sql_tables"]["public.public_posts"].get("transitive_route_callers", [])),
                ["/api/alias", "/api/deleg-conv"],
            )
            self.assertEqual(gts["nodes"]["sql_tables"]["public.private_notes"].get("transitive_route_callers", []), [])

            # 2. P1 #4: Sparse checkout `--staged` MUST still materialize skip-worktree indexed service-role routes!
            sp_repo = Path(td) / "demo-sparse-staged"
            (sp_repo / "src/lib").mkdir(parents=True)
            (sp_repo / "src/app/api/secret").mkdir(parents=True)
            (sp_repo / "package.json").write_text('{"dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}', encoding="utf-8")
            (sp_repo / "src/lib/helper.ts").write_text("export const x = 1;\n", encoding="utf-8")
            (sp_repo / "src/app/api/secret/route.ts").write_text(
                'import { x } from "../../../lib/helper";\n'
                'import { createAdminSupabase } from "@/lib/supabase";\n'
                'export async function POST() { await requireAdmin(); return Response.json({ x, db: !!createAdminSupabase() }); }\n',
                encoding="utf-8",
            )
            subprocess.run(["git", "init", "-q", "-b", "main", str(sp_repo)], check=True)
            subprocess.run(["git", "-C", str(sp_repo), "config", "user.email", "t@e.com"], check=True)
            subprocess.run(["git", "-C", str(sp_repo), "config", "user.name", "T"], check=True)
            subprocess.run(["git", "-C", str(sp_repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(sp_repo), "commit", "-q", "-m", "init"], check=True)
            # Enable sparse-checkout cone excluding src/app/api/secret (marks it skip-worktree!)
            subprocess.run(["git", "-C", str(sp_repo), "sparse-checkout", "set", "--cone", "src/lib"], check=True)
            self.assertFalse((sp_repo / "src/app/api/secret/route.ts").exists())
            (sp_repo / "src/lib/helper.ts").write_text("export const x = 2;\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(sp_repo), "add", "src/lib/helper.ts"], check=True)
            r_sp_di = self._run("diff-impact", "--staged", "--root", str(sp_repo), "--json", env=env)
            self.assertEqual(r_sp_di.returncode, 0, r_sp_di.stderr)
            sp_d = json.loads(r_sp_di.stdout)
            self.assertIn("service_role_route", sp_d["risk_flags"], f"sparse --staged omitted skip-worktree route: {sp_d}")
            # R11 P2: Sparse graph overlay refuses dead_candidate verdicts!
            tel_p = Path(td) / "tel-sparse.json"
            tel_p.write_text(json.dumps({
                "window_start": "2026-10-01T00:00:00Z",
                "window_end": "2026-12-01T00:00:00Z",
                "collected_at": "2026-12-01T00:00:00Z",
                "stats_reset": "2026-09-01T00:00:00Z",
                "table_scans": {"public.unused_tbl": {"seq_scan": 0, "idx_scan": 0}},
            }), encoding="utf-8")
            r_ov_sp = self._run("overlay", "--root", str(sp_repo), "--telemetry", str(tel_p), "--no-cache", "--json", env=env)
            self.assertEqual(r_ov_sp.returncode, 0, r_ov_sp.stderr)
            ov_sp = json.loads(r_ov_sp.stdout)
            self.assertFalse(ov_sp["window_sufficient"], f"sparse overlay should suppress dead candidates: {ov_sp}")
            self.assertIn("sparse", (ov_sp.get("warning") or "").lower())

            # 3. P2 #3: Directory entrypoint `src/crypto/index.ts` exporting `seal` matches `@kj/vault-core/crypto`!
            ci_cache = state_dir / "ci-cache"
            ci_cache.mkdir(parents=True, mode=0o700, exist_ok=True)
            sha_vc = "d" * 40
            sha_vd = "e" * 40
            g_vc = {
                "schema_version": 1, "tool_version": "2.3.0", "repo": "vault-core", "git_head": sha_vc,
                "incomplete": False, "stacks": ["typescript"], "stats": {"indexed_code_files": 1},
                "nodes": {
                    "files": {"src/crypto/index.ts": {"kind": "lib", "lang": "ts", "exports": ["seal"]}},
                    "routes": [], "sql_rpcs": {}, "sql_tables": {}, "workflows": [], "context_manifest_routes": [],
                },
            }
            g_vd = {
                "schema_version": 1, "tool_version": "2.3.0", "repo": "vaultdash", "git_head": sha_vd,
                "incomplete": False, "stacks": ["nextjs"], "stats": {"indexed_code_files": 1},
                "nodes": {
                    "files": {"src/lib/enc.ts": {"kind": "lib", "lang": "ts", "external_pkg_imports": ["@kj/vault-core/crypto"]}},
                    "routes": [], "sql_rpcs": {}, "sql_tables": {}, "workflows": [], "context_manifest_routes": [],
                },
            }
            for fn, obj in [(f"vault-core-{sha_vc[:12]}.json.gz", g_vc), (f"vaultdash-{sha_vd[:12]}.json.gz", g_vd)]:
                p = ci_cache / fn
                p.write_bytes(gzip.compress(json.dumps(obj).encode("utf-8")))
                os.chmod(p, 0o600)
            r_fi = self._run("fleet-impact", "vault-core:seal", "--json", env=env)
            self.assertEqual(r_fi.returncode, 0, r_fi.stderr)
            fi_d = json.loads(r_fi.stdout)
            self.assertIn("vaultdash", fi_d["cross_repo_consumers"], f"dir index export missed consumer: {fi_d}")



    def test_v22_hydrate_matches_run_scoped_repo_graph_artifact_prefix(self):
        import importlib.machinery, importlib.util, io, zipfile
        from unittest import mock
        loader = importlib.machinery.SourceFileLoader("frm_hyd_pref", str(TOOL_PATH))
        spec = importlib.util.spec_from_loader("frm_hyd_pref", loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        sha = "f" * 40
        g_obj = {
            "schema_version": 1, "tool_version": mod.VERSION, "repo": "ops-steward", "git_head": sha,
            "incomplete": False, "stacks": ["python"], "stats": {"indexed_code_files": 1},
            "nodes": {"files": {}, "routes": [], "sql_rpcs": {}, "sql_tables": {}, "workflows": [], "context_manifest_routes": []},
        }
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("repo-graph.json", json.dumps(g_obj))
        zip_bytes = buf.getvalue()
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"FLEET_REPO_MAP_STATE_DIR": str(Path(td) / "st")}):
                def fake_run(cmd, **kw):
                    joined = " ".join(str(x) for x in cmd)
                    if "artifacts?name=repo-graph" in joined:
                        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"artifacts": []}), stderr="")
                    if "artifacts?per_page=100" in joined:
                        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"artifacts": [
                            {"id": 999, "name": "repo-graph-123456", "expired": False, "size_in_bytes": len(zip_bytes), "workflow_run": {"head_sha": sha}}
                        ]}), stderr="")
                    if "/actions/artifacts/999/zip" in joined:
                        return subprocess.CompletedProcess(cmd, 0, stdout=zip_bytes, stderr=b"")
                    raise AssertionError(f"unexpected cmd: {cmd}")
                with mock.patch.object(mod.shutil, "which", return_value="/usr/bin/gh"), mock.patch.object(mod.subprocess, "run", side_effect=fake_run):
                    res = mod._hydrate_ci_graph(None, repo_slug="kjgryboski/ops-steward", allow_latest=True)
                    self.assertTrue(res["ok"], res)
                    self.assertEqual(res["repo"], "ops-steward")
                    self.assertEqual(res["sha"], sha)



class MapsV23PrecisionLineageAndHealthTests(unittest.TestCase):
    def _run_cli(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(TOOL_PATH), *args],
            capture_output=True,
            text=True,
            timeout=60,
        )

    def _init_git(self, root: Path) -> None:
        subprocess.run(["git", "init", "-q", "-b", "main", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)

    def _commit_all(self, root: Path, msg: str = "init") -> None:
        subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", msg], check=True)

    def test_v23_symbol_level_barrel_precision_and_star_reexport(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-barrel"
            (root / "supabase/migrations").mkdir(parents=True)
            (root / "src/lib/sub").mkdir(parents=True)
            (root / "src/app/api/a").mkdir(parents=True)
            (root / "src/app/api/b").mkdir(parents=True)
            (root / "src/app/api/ns").mkdir(parents=True)
            (root / "package.json").write_text('{"name":"demo-barrel","dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}')
            (root / "supabase/migrations/20260101000001_init.sql").write_text(
                "CREATE TABLE public.tbl_alpha (id uuid primary key);\n"
                "CREATE TABLE public.tbl_beta (id uuid primary key);\n"
            )
            (root / "src/lib/sub/queries.ts").write_text(
                'export function queryAlpha(sb: any) { return sb.from("tbl_alpha").select("*"); }\n'
                'export function queryBeta(sb: any) { return sb.from("tbl_beta").select("*"); }\n'
            )
            (root / "src/lib/barrel.ts").write_text('export * from "./sub/queries";\n')
            (root / "src/app/api/a/route.ts").write_text(
                'import { queryAlpha } from "../../../lib/barrel";\n'
                'import { getAuthContext } from "../../../lib/auth";\n'
                'export async function GET() { await getAuthContext(); return queryAlpha({}); }\n'
            )
            (root / "src/app/api/b/route.ts").write_text(
                'import { queryBeta } from "../../../lib/barrel";\n'
                'import { getAuthContext } from "../../../lib/auth";\n'
                'export async function GET() { await getAuthContext(); return queryBeta({}); }\n'
            )
            (root / "src/app/api/ns/route.ts").write_text(
                'import * as allQ from "../../../lib/barrel";\n'
                'import { getAuthContext } from "../../../lib/auth";\n'
                'export async function GET() { await getAuthContext(); return allQ.queryAlpha({}); }\n'
            )
            (root / "src/lib/auth.ts").write_text("export async function getAuthContext() { return {}; }\n")
            self._init_git(root)
            self._commit_all(root)
            r = self._run_cli(["graph", "--root", str(root), "--no-cache"])
            self.assertEqual(r.returncode, 0, r.stderr)
            g = json.loads(r.stdout)
            if g["stats"]["ts_parser"] != "typescript-ast":
                self.skipTest("typescript-ast not installed in test env")
            alpha_routes = {c["route"] for c in g["nodes"]["sql_tables"]["public.tbl_alpha"].get("transitive_route_callers", [])}
            beta_routes = {c["route"] for c in g["nodes"]["sql_tables"]["public.tbl_beta"].get("transitive_route_callers", [])}
            self.assertIn("/api/a", alpha_routes)
            self.assertNotIn("/api/b", alpha_routes)
            self.assertIn("/api/ns", alpha_routes)
            self.assertIn("/api/b", beta_routes)
            self.assertNotIn("/api/a", beta_routes)
            self.assertIn("/api/ns", beta_routes)

    def test_v23_drizzle_schema_def_exclusion_and_db_bootstrap_barrier(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-turso"
            (root / "src/db").mkdir(parents=True)
            (root / "src/app/api/only-foo").mkdir(parents=True)
            (root / "package.json").write_text('{"name":"demo-turso","dependencies":{"next":"15.0.0","drizzle-orm":"0.40.0","@libsql/client":"0.14.0"}}')
            (root / "src/db/schema.ts").write_text(
                'import { sqliteTable, text } from "drizzle-orm/sqlite-core";\n'
                'export const fooItems = sqliteTable("foo_items", { id: text("id") });\n'
                'export const barItems = sqliteTable("bar_items", { id: text("id") });\n'
            )
            (root / "src/db/index.ts").write_text(
                'import { drizzle } from "drizzle-orm/libsql";\n'
                'import * as schema from "./schema";\n'
                'export const db = drizzle({} as any, { schema });\n'
            )
            (root / "src/app/api/only-foo/route.ts").write_text(
                'import { db } from "../../../db/index";\n'
                'import { fooItems } from "../../../db/schema";\n'
                'export async function GET() { return db.select().from(fooItems); }\n'
            )
            self._init_git(root)
            self._commit_all(root)
            r = self._run_cli(["graph", "--root", str(root), "--no-cache"])
            self.assertEqual(r.returncode, 0, r.stderr)
            g = json.loads(r.stdout)
            bar_t = g["nodes"]["sql_tables"]["sqlite.bar_items"]
            self.assertEqual(bar_t.get("service_files", []), [])
            self.assertEqual(bar_t.get("route_callers", []), [])
            self.assertEqual(bar_t.get("transitive_route_callers", []), [])
            foo_t = g["nodes"]["sql_tables"]["sqlite.foo_items"]
            self.assertEqual([c["route"] for c in foo_t.get("route_callers", [])], ["/api/only-foo"])

    def test_v23_sql_to_sql_lineage_rpc_view_fk_trigger_blast_radius(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-sqllineage"
            (root / "supabase/migrations").mkdir(parents=True)
            (root / "src/app/api/submit").mkdir(parents=True)
            (root / "src/lib").mkdir(parents=True)
            (root / "package.json").write_text('{"name":"demo-sqllineage","dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}')
            (root / "supabase/migrations/20260101000001_schema.sql").write_text(
                "CREATE SCHEMA private;\n"
                "CREATE TABLE private.secret_ledger (id uuid primary key);\n"
                "CREATE TABLE public.parent_items (id uuid primary key);\n"
                "CREATE TABLE public.child_items (id uuid primary key, parent_id uuid REFERENCES public.parent_items(id));\n"
                "CREATE VIEW public.active_ledger AS SELECT id FROM private.secret_ledger;\n"
                "CREATE OR REPLACE FUNCTION private.write_ledger() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$\n"
                "BEGIN\n"
                "  WITH tmp AS (SELECT 1) INSERT INTO private.secret_ledger (id) VALUES (gen_random_uuid());\n"
                "  RETURN NEW;\n"
                "END;\n"
                "$$;\n"
                "CREATE OR REPLACE FUNCTION public.submit_entry() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$\n"
                "BEGIN\n"
                "  PERFORM private.write_ledger();\n"
                "END;\n"
                "$$;\n"
                "CREATE TRIGGER trg_parent_audit AFTER INSERT ON public.parent_items FOR EACH ROW EXECUTE FUNCTION private.write_ledger();\n"
            )
            (root / "src/app/api/submit/route.ts").write_text(
                'import { getAuthContext } from "../../../lib/auth";\n'
                'export async function POST() {\n'
                '  const { supabase } = await getAuthContext();\n'
                '  return supabase.rpc("submit_entry");\n'
                '}\n'
            )
            (root / "src/lib/auth.ts").write_text("export async function getAuthContext() { return { supabase: {} as any }; }\n")
            self._init_git(root)
            self._commit_all(root)

            r_br = self._run_cli(["blast-radius", "private.secret_ledger", "--root", str(root), "--no-cache", "--json"])
            self.assertEqual(r_br.returncode, 0, r_br.stderr)
            br = json.loads(r_br.stdout)
            self.assertTrue(br["ok"])
            self.assertEqual([x["route"] for x in br["via_rpc_api_routes"]], ["/api/submit"])
            self.assertIn("private.write_ledger()", br["tables"]["private.secret_ledger"]["referenced_by_rpcs"])
            self.assertIn("public.active_ledger", br["tables"]["private.secret_ledger"]["referenced_by_views"])

            # A changed route is found before the same caller is reached via SQL.
            # Deduplication must keep the hop even when both paths are present.
            args = ["diff-impact", "--root", str(root), "--files",
                    "src/app/api/submit/route.ts,supabase/migrations/20260101000001_schema.sql", "--no-cache"]
            diff = self._run_cli(args + ["--json"])
            self.assertEqual(diff.returncode, 0, diff.stderr)
            impact = json.loads(diff.stdout)
            route, = impact["impacted_routes"]
            self.assertEqual(route["via_rpc"], "public.submit_entry()")
            self.assertEqual(impact["via_rpc_api_routes"], br["via_rpc_api_routes"])
            summary = Path(td) / "summary.md"
            md = self._run_cli(args + ["--markdown", "--step-summary", str(summary)])
            self.assertEqual(md.returncode, 0, md.stderr)
            self.assertEqual(md.stdout, summary.read_text())
            self.assertRegex(md.stdout, r"`/api/submit`.*via_rpc.*`public\.submit_entry\(\)`")

            r_p = self._run_cli(["blast-radius", "public.parent_items", "--root", str(root), "--no-cache", "--json"])
            self.assertEqual(r_p.returncode, 0, r_p.stderr)
            brp = json.loads(r_p.stdout)
            self.assertIn("public.child_items", brp["tables"]["public.parent_items"]["referenced_by_fks"])
            self.assertIn("private.secret_ledger", brp["tables"]["public.parent_items"]["trigger_touches_tables"])

    def test_diff_impact_multiple_rpc_hops_are_stable_and_actions_remain_separate(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "workspace"
            (root / "supabase/migrations").mkdir(parents=True)
            (root / "src/app/api/catalog").mkdir(parents=True)
            (root / "package.json").write_text('{"dependencies":{"next":"15.0.0"}}')
            migration = "supabase/migrations/001_catalog.sql"
            (root / migration).write_text(
                "CREATE TABLE public.prices (id int);\n"
                "CREATE TABLE public.items (id int);\n"
                "CREATE FUNCTION public.pricing() RETURNS SETOF int LANGUAGE SQL AS $$ SELECT id FROM public.prices; $$;\n"
                "CREATE FUNCTION public.catalog() RETURNS SETOF int LANGUAGE SQL AS $$ SELECT id FROM public.items; $$;\n"
            )
            (root / "src/app/api/catalog/route.ts").write_text(
                'export async function GET() { await db.rpc("pricing"); return db.rpc("catalog"); }\n'
            )
            (root / "src/app/actions.ts").write_text(
                '"use server";\nexport async function lookup() { return db.rpc("catalog"); }\n'
            )
            self._init_git(root)
            self._commit_all(root)
            summary = Path(td) / "summary.md"
            p = self._run_cli(["diff-impact", "--root", str(root), "--files", migration,
                               "--no-cache", "--json", "--step-summary", str(summary)])
            self.assertEqual(p.returncode, 0, p.stderr)
            result = json.loads(p.stdout)
            route, = result["impacted_routes"]
            action, = result["impacted_actions"]
            hops = ["public.catalog()", "public.pricing()"]
            self.assertEqual(route["via_rpcs"], hops)
            self.assertEqual(action["via_rpc"], hops[0])
            self.assertEqual([r["via_rpc"] for r in result["via_rpc_api_routes"]], hops)
            self.assertRegex(summary.read_text(), r"`/api/catalog`.*via_rpc `public\.catalog\(\)`, `public\.pricing\(\)`")
            self.assertIn("`src/app/actions.ts` · via_rpc `public.catalog()`", summary.read_text())

    def test_v23_swift_sqlite_const_design_catalog_health_and_step_summary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-swift-design"
            (root / "App").mkdir(parents=True)
            (root / "pieces/a-card").mkdir(parents=True)
            (root / "App/Main.swift").write_text("import SwiftUI\nstruct RootApp { let m = AppModel() }\n")
            (root / "App/Model.swift").write_text("import Foundation\nfinal class AppModel {}\n")
            (root / "designs.json").write_text(json.dumps([
                {"id": "a-card", "name": "A Card", "kind": "chart", "where": [{"app": "VaultDash"}]}
            ]))
            (root / "pieces/a-card/piece.json").write_text('{"id":"a-card"}')
            self._init_git(root)
            self._commit_all(root)

            r_g = self._run_cli(["graph", "--root", str(root), "--no-cache"])
            self.assertEqual(r_g.returncode, 0, r_g.stderr)
            g = json.loads(r_g.stdout)
            self.assertIn("App/Model.swift", g["nodes"]["files"]["App/Main.swift"]["imports"])
            self.assertEqual(g["design_catalog"]["total_designs"], 1)
            self.assertEqual(g["design_catalog"]["by_app"]["VaultDash"], 1)

            r_h = self._run_cli(["health", "--root", str(root), "--no-cache", "--json"])
            self.assertEqual(r_h.returncode, 0, r_h.stderr)
            h = json.loads(r_h.stdout)
            self.assertTrue(h["ok"])
            self.assertIn("auth", h)
            self.assertIn("tests", h)
            self.assertIn("cycles", h)
            self.assertIn("sql", h)

            sum_file = Path(td) / "summary.md"
            r_di = self._run_cli([
                "diff-impact", "--root", str(root), "--files", "App/Main.swift",
                "--no-cache", "--markdown", "--step-summary", str(sum_file),
            ])
            self.assertEqual(r_di.returncode, 0, r_di.stderr)
            self.assertIn("### Repo Map Diff Impact", r_di.stdout)
            self.assertIn("### Repo Map Diff Impact", sum_file.read_text(encoding="utf-8"))

            sym_sum = Path(td) / "sym-summary.md"
            sym_sum.symlink_to(sum_file)
            r_sym = self._run_cli([
                "diff-impact", "--root", str(root), "--files", "App/Main.swift",
                "--no-cache", "--step-summary", str(sym_sum),
            ])
            self.assertEqual(r_sym.returncode, 2, r_sym.stderr)


    def test_v23_r1_review_regressions_all_blocking_fixes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-r2"
            (root / "supabase/migrations").mkdir(parents=True)
            (root / "src/lib").mkdir(parents=True)
            (root / "src/lib/http").mkdir(parents=True)
            (root / "src/lib/cron").mkdir(parents=True)
            (root / "src/__fixtures__").mkdir(parents=True)
            (root / "src/app/api/orders-pub").mkdir(parents=True)
            (root / "src/app/api/orders-arch").mkdir(parents=True)
            (root / "src/app/api/webhook-dar").mkdir(parents=True)
            (root / "src/app/api/dual-path").mkdir(parents=True)
            (root / "src/app/api/fwd-rpc").mkdir(parents=True)
            (root / "src/app/api/sqlite-route").mkdir(parents=True)
            (root / "src/db").mkdir(parents=True)
            (root / "web/subapp/app/api/ping").mkdir(parents=True)
            (root / "package.json").write_text(
                '{"name":"demo-r2","dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0","drizzle-orm":"0.40.0"}}'
            )

            # Quoted FK identifiers (Astra B9) + statement-scoped CTE (Astra B8) + non-trigger helper RPC + forward chain (Astra B7)
            (root / "supabase/migrations/20260101000001_schema.sql").write_text(
                'CREATE SCHEMA archive;\n'
                'CREATE SCHEMA private;\n'
                'CREATE TABLE "public"."orders" (id uuid primary key);\n'
                'CREATE TABLE "archive"."orders" (id uuid primary key);\n'
                'CREATE TABLE "public"."order_lines" (id uuid primary key, oid uuid REFERENCES "public"."orders"("id"));\n'
                'CREATE TABLE public.cron_queue (id uuid primary key);\n'
                'CREATE TABLE public.vault_sessions (id uuid primary key);\n'
                'CREATE TABLE private.audit_entries (id uuid primary key);\n'
                'CREATE TABLE public.cte_target (id uuid primary key);\n'
                'CREATE OR REPLACE FUNCTION private.helper_audit() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$\n'
                'BEGIN\n'
                '  WITH cte_target AS (SELECT 1) SELECT * FROM cte_target;\n'
                '  UPDATE cte_target SET id = id;\n'
                '  INSERT INTO private.audit_entries (id) VALUES (gen_random_uuid());\n'
                'END;\n'
                '$$;\n'
                'CREATE OR REPLACE FUNCTION public.entry_rpc() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$\n'
                'BEGIN\n'
                '  PERFORM private.helper_audit();\n'
                'END;\n'
                '$$;\n'
            )
            # Qualified schema isolation (Astra B3): two exports in same file querying public.orders vs archive.orders
            (root / "src/lib/orders-queries.ts").write_text(
                'export function readPublicOrders(sb: any) { return sb.schema("public").from("orders").select("*"); }\n'
                'export function readArchiveOrders(sb: any) { const adb = sb.schema("archive"); return adb.from("orders").select("*"); }\n'
            )
            # Fixture files MUST be excluded from production service_files (Astra B6)
            (root / "src/lib/orders.fixture.ts").write_text(
                'export function fakeOrders(sb: any) { return sb.from("orders").select("*"); }\n'
            )
            (root / "src/__fixtures__/orders.ts").write_text(
                'export function fakeOrders2(sb: any) { return sb.from("orders").select("*"); }\n'
            )
            # Production file ending in `tests` (`contests.ts`) MUST NOT be classified as a test (Opus B3)
            (root / "src/lib/contests.ts").write_text(
                'export function runContest() { return 42; }\n'
            )
            (root / "src/lib/auth.ts").write_text("export async function getAuthContext() { return { supabase: {} as any }; }\n")
            (root / "src/lib/cron/task-runner.ts").write_text(
                'export async function runScopedQueueTask(sb: any) { return sb.from("cron_queue").select("*"); }\n'
            )
            (root / "src/lib/vault-auth.ts").write_text(
                'export async function getVaultAuth(sb: any) { return sb.from("vault_sessions").select("*"); }\n'
            )
            (root / "src/lib/sessions-service.ts").write_text(
                'export async function readVaultSessionsDirectly(sb: any) { return sb.from("vault_sessions").select("*"); }\n'
            )
            (root / "src/lib/http/define-api-route.ts").write_text(
                'import { runScopedQueueTask } from "../cron/task-runner";\n'
                'import { getVaultAuth } from "../vault-auth";\n'
                'export function defineApiRoute(opts: any, handler: any) {\n'
                '  return async (req: any) => {\n'
                '    if (opts.queueTask) await runScopedQueueTask({});\n'
                '    if (opts.vaultAuth) await getVaultAuth({});\n'
                '    return handler(req);\n'
                '  };\n'
                '}\n'
            )
            # Routes testing qualified schema isolation
            (root / "src/app/api/orders-pub/route.ts").write_text(
                'import { readPublicOrders } from "../../../lib/orders-queries";\n'
                'import { getAuthContext } from "../../../lib/auth";\n'
                'export async function GET() { await getAuthContext(); return readPublicOrders({}); }\n'
            )
            (root / "src/app/api/orders-arch/route.ts").write_text(
                'import { readArchiveOrders } from "../../../lib/orders-queries";\n'
                'import { getAuthContext } from "../../../lib/auth";\n'
                'export async function GET() { await getAuthContext(); return readArchiveOrders({}); }\n'
            )
            # Webhook defineApiRoute without queueTask MUST NOT inherit cron_queue (Astra B2)
            (root / "src/app/api/webhook-dar/route.ts").write_text(
                'import { defineApiRoute } from "../../../lib/http/define-api-route";\n'
                'export const POST = defineApiRoute({ auth: "webhook" }, async () => Response.json({}));\n'
            )
            # Dual-path route: defineApiRoute (no vaultAuth) + direct sessions-service MUST KEEP vault_sessions (Opus B4)
            (root / "src/app/api/dual-path/route.ts").write_text(
                'import { defineApiRoute } from "../../../lib/http/define-api-route";\n'
                'import { readVaultSessionsDirectly } from "../../../lib/sessions-service";\n'
                'export const GET = defineApiRoute({ auth: "user" }, async () => readVaultSessionsDirectly({}));\n'
            )
            # Forward RPC chain test (Astra B7)
            (root / "src/app/api/fwd-rpc/route.ts").write_text(
                'import { getAuthContext } from "../../../lib/auth";\n'
                'export async function POST() { const { supabase } = await getAuthContext(); return supabase.rpc("entry_rpc"); }\n'
            )
            # Drizzle import alias + direct route tbl() & const *_TABLE (Astra B10)
            (root / "src/db/schema.ts").write_text(
                'import { sqliteTable, text } from "drizzle-orm/sqlite-core";\n'
                'export const aliasTable = sqliteTable("alias_table", { id: text("id") });\n'
                'export const routeTbl = sqliteTable("route_tbl", { id: text("id") });\n'
                'export const constTbl = sqliteTable("const_tbl", { id: text("id") });\n'
            )
            (root / "src/lib/alias-svc.ts").write_text(
                'import { aliasTable as aliasedItems } from "../db/schema";\n'
                'export function listAliased(db: any) { return db.select().from(aliasedItems); }\n'
            )
            (root / "src/app/api/sqlite-route/route.ts").write_text(
                'import { getAuthContext } from "../../../lib/auth";\n'
                'const MY_CONST_TABLE = "const_tbl";\n'
                'export async function GET(db: any, tbl: any) {\n'
                '  await getAuthContext();\n'
                '  db.prepare(`SELECT * FROM ${tbl("route_tbl")}`);\n'
                '  return db.prepare(`SELECT * FROM ${MY_CONST_TABLE}`);\n'
                '}\n'
            )
            (root / "web/subapp/app/api/ping/route.ts").write_text(
                'export async function GET() { return Response.json({ ok: true }); }\n'
            )
            self._init_git(root)
            self._commit_all(root)

            r = self._run_cli(["graph", "--root", str(root), "--no-cache"])
            self.assertEqual(r.returncode, 0, r.stderr)
            g = json.loads(r.stdout)
            if g["stats"]["ts_parser"] != "typescript-ast":
                self.skipTest("typescript-ast required")

            # Opus B3: contests.ts is NOT a test
            self.assertNotEqual(g["nodes"]["files"]["src/lib/contests.ts"]["kind"], "test")
            # Astra B6: fixtures excluded from service_files
            pub_svcs = set(g["nodes"]["sql_tables"]["public.orders"].get("service_files", []))
            self.assertNotIn("src/lib/orders.fixture.ts", pub_svcs)
            self.assertNotIn("src/__fixtures__/orders.ts", pub_svcs)
            # Astra B3: qualified schema isolation
            pub_rts = {c["route"] for c in g["nodes"]["sql_tables"]["public.orders"].get("transitive_route_callers", [])}
            arch_rts = {c["route"] for c in g["nodes"]["sql_tables"]["archive.orders"].get("transitive_route_callers", [])}
            self.assertIn("/api/orders-pub", pub_rts)
            self.assertNotIn("/api/orders-arch", pub_rts)
            self.assertIn("/api/orders-arch", arch_rts)
            self.assertNotIn("/api/orders-pub", arch_rts)
            # Astra B2: webhook defineApiRoute without queueTask excluded from cron_queue
            cq_rts = {c["route"] for c in g["nodes"]["sql_tables"]["public.cron_queue"].get("transitive_route_callers", [])}
            self.assertNotIn("/api/webhook-dar", cq_rts)
            # Opus B4: dual-path route MUST keep vault_sessions via sessions-service (no visited_states poisoning!)
            vs_rts = {c["route"] for c in g["nodes"]["sql_tables"]["public.vault_sessions"].get("transitive_route_callers", [])}
            self.assertIn("/api/dual-path", vs_rts)
            # Astra B8: statement-scoped CTE preserves second-statement `UPDATE cte_target`
            self.assertIn("private.helper_audit()", g["nodes"]["sql_tables"]["public.cte_target"].get("referenced_by_rpcs", []))
            # Astra B9: quoted FK `REFERENCES "public"."orders"("id")` captured
            self.assertIn("public.orders", g["nodes"]["sql_tables"]["public.order_lines"].get("foreign_keys", []))
            # Astra B10: Drizzle import alias in service + direct route tbl() & const *_TABLE
            self.assertIn("src/lib/alias-svc.ts", g["nodes"]["sql_tables"]["sqlite.alias_table"].get("service_files", []))
            self.assertEqual([c["route"] for c in g["nodes"]["sql_tables"]["sqlite.route_tbl"].get("route_callers", [])], ["/api/sqlite-route"])
            self.assertEqual([c["route"] for c in g["nodes"]["sql_tables"]["sqlite.const_tbl"].get("route_callers", [])], ["/api/sqlite-route"])
            # Astra B7: diff-impact expands forward RPC chain from route-only change
            r_di = self._run_cli(["diff-impact", "--root", str(root), "--files", "src/app/api/fwd-rpc/route.ts", "--no-cache", "--json"])
            self.assertEqual(r_di.returncode, 0, r_di.stderr)
            di = json.loads(r_di.stdout)
            self.assertIn("private.helper_audit()", di["impacted_rpcs"])
            self.assertIn("private.audit_entries", di["impacted_tables"])
            # Astra B1: warm live cache invalidated when clean-room symlink appears under web/subapp!
            with tempfile.TemporaryDirectory() as cdir:
                env_live = {**os.environ, "XDG_RUNTIME_DIR": cdir}
                r_warm = subprocess.run([sys.executable, str(TOOL_PATH), "graph", "--root", str(root), "--live"], env=env_live, capture_output=True, text=True, timeout=60)
                self.assertEqual(r_warm.returncode, 0, r_warm.stderr)
                (root / "web/subapp/app/api/bad-link").symlink_to("/nonexistent/ledgercheck/secret")
                r_cr = subprocess.run([sys.executable, str(TOOL_PATH), "graph", "--root", str(root), "--live"], env=env_live, capture_output=True, text=True, timeout=60)
                self.assertEqual(r_cr.returncode, 2, f"warm cache failed to refuse new cleanroom symlink under web/: {r_cr.stderr}")

            # Opus B5: reusable-repo-map-check.yml fails closed on rc>1 and rc==2 from diff-impact
            wf_txt = (TOOL_PATH.resolve().parent.parent.parent / ".github/workflows/reusable-repo-map-check.yml").read_text(encoding="utf-8")
            self.assertIn('[ "$check_rc" -gt 1 ]', wf_txt)
            self.assertIn('[ "$di_rc" -eq 2 ]', wf_txt)

    def test_v231_forensic_bugfixes_nested_stack_uncapped_cycles_overlay_lineage_and_23x_compat(self):
        """V2.3.1 regressions: nested workspace package.json stack detection, uncapped health cycle counts,
        V2.3 SQL-to-SQL static callers in runtime overlay, 2.3.x CI-graph hydration compat, and 1 file pluralization."""
        import importlib.machinery, importlib.util
        frm_path = Path(__file__).resolve().parents[1] / "bin" / "fleet-repo-map"
        loader = importlib.machinery.SourceFileLoader("frm_v231_mod", str(frm_path))
        spec = importlib.util.spec_from_loader("frm_v231_mod", loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        with tempfile.TemporaryDirectory(prefix="frm-v231-") as td:
            root = Path(td)
            (root / "fork").mkdir(parents=True)
            (root / "fork" / "package.json").write_text(json.dumps({"name": "fork-ws", "dependencies": {"react": "19.0.0"}}), encoding="utf-8")
            (root / "ios" / "App.xcodeproj").mkdir(parents=True)
            (root / "ios" / "App.xcodeproj" / "project.pbxproj").write_text("// !$*UTF8*$!", encoding="utf-8")
            stacks = mod._detect_stacks(root.resolve(), ["fork/package.json", "ios/App.xcodeproj/project.pbxproj"])
            self.assertIn("node", stacks)
            self.assertIn("swift", stacks)

        # 2. Uncapped cycle counts in _compute_repo_health
        fake_graph = {
            "repo": "demo",
            "tool_version": "2.3.1",
            "incomplete": False,
            "stats": {"ts_parser": "typescript-ast", "cycles": 27, "type_cycles": 46},
            "hubs": [],
            "cycles": [["a.ts", "b.ts"]] * 20,
            "type_cycles": [["t1.ts", "t2.ts"]] * 20,
            "nodes": {"files": {}, "routes": [], "sql_tables": {}, "sql_rpcs": {}},
        }
        health = mod._compute_repo_health(fake_graph)
        self.assertEqual(health["cycles"]["runtime_count"], 27)
        self.assertEqual(health["cycles"]["type_only_count"], 46)
        self.assertEqual(len(health["cycles"]["runtime_cycles"]), 20)

        # 3. _compute_runtime_overlay respects V2.3 SQL-to-SQL static callers (never false-dead)
        ov_graph = {
            "repo": "demo",
            "incomplete": False,
            "nodes": {
                "routes": [],
                "sql_tables": {
                    "private.account_closures": {
                        "schema": "private",
                        "name": "account_closures",
                        "route_callers": [],
                        "transitive_route_callers": [],
                        "service_files": [],
                        "rpc_route_callers": [{"route": "/api/close"}],
                        "referenced_by_rpcs": ["public.close_account()"],
                        "triggers": [{"name": "trg_sync_closure", "function": "private.sync_closure_fn()"}],
                    },
                    "public.truly_unused": {
                        "schema": "public",
                        "name": "truly_unused",
                        "route_callers": [],
                        "transitive_route_callers": [],
                        "service_files": [],
                    },
                },
                "sql_rpcs": {
                    "public.helper_rpc()": {
                        "schema": "public",
                        "name": "helper_rpc",
                        "route_callers": [],
                        "transitive_route_callers": [],
                        "service_files": [],
                        "called_by_rpcs": ["public.close_account()"],
                    },
                    "private.sync_closure_fn()": {
                        "schema": "private",
                        "name": "sync_closure_fn",
                        "route_callers": [],
                        "transitive_route_callers": [],
                        "service_files": [],
                    },
                    "public.truly_dead_rpc()": {
                        "schema": "public",
                        "name": "truly_dead_rpc",
                        "route_callers": [],
                        "transitive_route_callers": [],
                        "service_files": [],
                    },
                },
            },
        }
        tel = {
            "stats_reset": "2026-10-01T00:00:00Z",
            "collected_at": "2026-12-29T00:00:00Z",
            "tables": [
                {"name": "private.account_closures", "seq_scan": 0, "idx_scan": 0},
                {"name": "public.truly_unused", "seq_scan": 0, "idx_scan": 0},
            ],
            "rpcs": [
                {"name": "public.helper_rpc()", "calls": 0},
                {"name": "private.sync_closure_fn()", "calls": 0},
                {"name": "public.truly_dead_rpc()", "calls": 0},
            ],
        }
        with tempfile.TemporaryDirectory(prefix="frm-v231-ov-") as ov_td:
            tel_p = Path(ov_td) / "tel.json"
            tel_p.write_text(json.dumps(tel), encoding="utf-8")
            ov = mod._compute_runtime_overlay(ov_graph, tel_p, min_window_days=30)
        self.assertTrue(ov["ok"])
        self.assertIn("private.account_closures", ov["static_only_zero_hit_tables"])
        self.assertNotIn("private.account_closures", ov["dead_table_candidates"])
        self.assertIn("public.truly_unused", ov["dead_table_candidates"])
        self.assertEqual(ov["counts"]["static_only_zero_hit_rpcs"], 2)
        self.assertNotIn("public.helper_rpc()", ov["dead_rpc_candidates"])
        self.assertNotIn("private.sync_closure_fn()", ov["dead_rpc_candidates"])
        self.assertIn("public.truly_dead_rpc()", ov["dead_rpc_candidates"])

        # 4. 2.4.x strict CI graph compatibility + 2.3.x cross-repo prev-minor bridge (2.2.0 rejected)
        sha40 = "a" * 40
        base_obj = {
            "schema_version": mod.GRAPH_SCHEMA_VERSION,
            "tool_version": "2.4.0",
            "incomplete": False,
            "repo": "demo",
            "git_head": sha40,
            "nodes": {},
        }
        self.assertEqual(mod._validate_ci_graph_obj(base_obj, "demo"), sha40)
        self.assertEqual(mod._validate_ci_graph_obj({**base_obj, "tool_version": "2.4.1"}, "demo"), sha40)
        self.assertIsNone(mod._validate_ci_graph_obj({**base_obj, "tool_version": "2.3.2"}, "demo"))
        self.assertEqual(
            mod._validate_ci_graph_obj({**base_obj, "tool_version": "2.3.2"}, "demo", allow_prev_minor=True),
            sha40,
        )
        self.assertIsNone(mod._validate_ci_graph_obj({**base_obj, "tool_version": "2.2.0"}, "demo", allow_prev_minor=True))
        self.assertIsNone(mod._validate_ci_graph_obj({**base_obj, "tool_version": "2.4.bad"}, "demo"))
        self.assertIsNone(mod._validate_ci_graph_obj({**base_obj, "tool_version": " 2.4.0 "}, "demo"))

        # 5. Isolated view-only table in overlay + 1 file / 2 files pluralization in _build_fleet_graph
        view_graph = {
            "repo": "demo",
            "incomplete": False,
            "nodes": {
                "routes": [],
                "sql_tables": {
                    "public.view_only_tbl": {
                        "schema": "public",
                        "name": "view_only_tbl",
                        "route_callers": [],
                        "transitive_route_callers": [],
                        "service_files": [],
                        "referenced_by_views": ["public.v_report"],
                    },
                },
                "sql_rpcs": {},
            },
        }
        with tempfile.TemporaryDirectory(prefix="frm-v231-vw-") as vw_td:
            vw_tel = Path(vw_td) / "tel.json"
            vw_tel.write_text(json.dumps({
                "stats_reset": "2026-10-01T00:00:00Z",
                "collected_at": "2026-12-29T00:00:00Z",
                "tables": [{"name": "public.view_only_tbl", "seq_scan": 0}],
            }), encoding="utf-8")
            vw_ov = mod._compute_runtime_overlay(view_graph, vw_tel, min_window_days=30)
            self.assertIn("public.view_only_tbl", vw_ov["static_only_zero_hit_tables"])
            self.assertNotIn("public.view_only_tbl", vw_ov["dead_table_candidates"])

        # Pluralization: 1 file vs 2 files in _build_fleet_graph markdown
        hydrated_pair = {}
        for rname, flist in [("app-one", ["src/a.ts"]), ("app-two", ["src/a.ts", "src/b.ts"])]:
            hydrated_pair[rname] = (
                sha40,
                {
                    "schema_version": mod.GRAPH_SCHEMA_VERSION,
                    "tool_version": mod.VERSION,
                    "incomplete": False,
                    "repo": rname,
                    "git_head": sha40,
                    "stacks": ["node"],
                    "stats": {"indexed_code_files": len(flist), "api_routes": 0, "sql_tables": 0, "sql_rpcs": 0, "cycles": 0},
                    "nodes": {
                        "files": {fp: {"external_pkg_imports": ["@kj/vault-core/x"], "imported_by": [], "tested_by": []} for fp in flist},
                        "routes": [],
                        "sql_tables": {},
                        "sql_rpcs": {},
                    },
                },
            )
        _fg, fg_md = mod._build_fleet_graph(hydrated_graphs=hydrated_pair)
        self.assertIn("`app-one` (1 file)", fg_md)
        self.assertIn("`app-two` (2 files)", fg_md)




class MapsV24TopHalfAndSubcommandsTests(unittest.TestCase):
    def _run_cli(self, args: list[str], env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("GIT_", "TSGO_LSP_", "ROUTE_AUTH_MAP_", "SQL_RPC_MAP_", "FLEET_REPO_MAP_"))
            and k != "FLYWHEEL_BEAD"
        }
        if env_extra:
            env.update(env_extra)
        return subprocess.run([sys.executable, str(TOOL_PATH), *args], env=env, capture_output=True, text=True, timeout=60)

    def _init_git(self, root: Path) -> None:
        genv = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        genv["GIT_CONFIG_GLOBAL"] = "/dev/null"
        genv["GIT_CONFIG_NOSYSTEM"] = "1"
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=root, env=genv, check=True)
        subprocess.run(["git", "add", "."], cwd=root, env=genv, check=True)
        subprocess.run(
            ["git", "-c", "user.name=Test", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false", "commit", "-qm", "init"],
            cwd=root, env=genv, check=True,
        )

    def test_v24_top_half_ui_cron_lineage_tests_for_pack_risk_rank_and_large_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-v24"
            (root / "src/app/api/billing/[id]").mkdir(parents=True)
            (root / "src/app/api/cron/sync").mkdir(parents=True)
            (root / "src/app/api/unrelated").mkdir(parents=True)
            (root / "src/components").mkdir(parents=True)
            (root / "src/lib").mkdir(parents=True)
            (root / "src/__tests__").mkdir(parents=True)
            (root / "supabase/migrations").mkdir(parents=True)
            (root / ".github/workflows").mkdir(parents=True)
            (root / "package.json").write_text('{"dependencies":{"next":"15","@supabase/supabase-js":"2"}}')
            (root / "supabase/migrations/001_billing.sql").write_text(
                "CREATE TABLE public.billing_invoices (id uuid primary key, amount int);\n"
                "CREATE FUNCTION public.charge_invoice() RETURNS void LANGUAGE sql SECURITY DEFINER AS $$ UPDATE public.billing_invoices SET amount = 0; $$;\n"
            )
            (root / "src/app/api/billing/[id]/route.ts").write_text(
                'import { createAdminClient } from "@/lib/supabase";\n'
                'export async function POST(req: Request) {\n'
                '  const sb = createAdminClient();\n'
                '  return sb.rpc("charge_invoice");\n'
                '}\n'
            )
            (root / "src/app/api/cron/sync/route.ts").write_text(
                'export async function GET(req: Request) { return verifyCronSecret(req); }\n'
            )
            (root / "src/app/api/unrelated/route.ts").write_text(
                'export async function GET(req: Request) { return requireUser(req); }\n'
            )
            # UI component calling dynamic /api/billing/${id} plus a bare /api/${x} wildcard that must NOT carpet-bomb /api/unrelated!
            (root / "src/components/BillingCard.tsx").write_text(
                'export async function pay(id: string, dyn: string) {\n'
                '  await fetch(`/api/billing/${id}`, { method: "POST" });\n'
                '  await fetch(`/api/${dyn}`);\n'
                '}\n'
            )
            # Generated route manifest must NOT appear as a UI caller!
            (root / "src/lib/api-route-manifest.generated.ts").write_text(
                'export const ROUTES = ["/api/billing/[id]", "/api/unrelated"];\n'
            )
            # Large source file >512KB (<2MiB) MUST be indexed, NOT skipped!
            big_pad = "// " + ("x" * 100 + "\n") * 6000
            (root / "src/lib/supabase.ts").write_text(
                big_pad + "export function createAdminClient() { return { rpc: () => null }; }\n"
            )
            (root / "src/__tests__/billing.test.ts").write_text(
                'import { POST } from "../app/api/billing/[id]/route";\n'
                'test("billing", () => { expect(POST).toBeDefined(); });\n'
            )
            (root / "vercel.json").write_text(
                json.dumps({"crons": [{"path": "/api/cron/sync", "schedule": "*/5 * * * *"}]})
            )
            (root / ".github/workflows/nightly.yml").write_text(
                "name: Nightly\non:\n  schedule:\n    - cron: '0 2 * * *'\njobs:\n  ping:\n    runs-on: ubuntu-latest\n    steps:\n      - run: curl https://example.com/api/cron/sync\n"
            )
            self._init_git(root)

            # 1. Graph: large file indexed (0 skipped), top-half stitched cleanly without carpet-bombing or generated-manifest noise
            g_res = self._run_cli(["graph", "--root", str(root), "--no-cache", "--json"])
            self.assertEqual(g_res.returncode, 0, g_res.stderr)
            g = json.loads(g_res.stdout)
            self.assertFalse(g["incomplete"], g["errors"])
            self.assertEqual(g["stats"]["skipped_large_files"], 0)
            self.assertIn("src/lib/supabase.ts", g["nodes"]["files"])
            self.assertEqual(g["stats"]["ui_linked_routes"], 1)
            self.assertEqual(g["stats"]["cron_linked_routes"], 1)
            by_rt = {r["route"]: r for r in g["nodes"]["routes"]}
            self.assertEqual(by_rt["/api/billing/[id]"]["ui_callers"], ["src/components/BillingCard.tsx"])
            self.assertNotIn("ui_callers", by_rt["/api/unrelated"])
            cron_srcs = {c["source"] for c in by_rt["/api/cron/sync"]["cron_callers"]}
            self.assertEqual(cron_srcs, {"vercel.json", ".github/workflows/nightly.yml"})
            self.assertEqual(g["nodes"]["files"]["src/components/BillingCard.tsx"]["calls_routes"], ["/api/billing/[id]"])

            # 2. Blast-radius & diff-impact propagate UI + Cron callers end-to-end
            br_res = self._run_cli(["blast-radius", "public.billing_invoices", "--root", str(root), "--no-cache", "--json"])
            self.assertEqual(br_res.returncode, 0, br_res.stderr)
            br = json.loads(br_res.stdout)
            self.assertEqual(br["ui_callers"], ["src/components/BillingCard.tsx"])

            di_res = self._run_cli([
                "diff-impact", "--root", str(root), "--files", "supabase/migrations/001_billing.sql", "--no-cache", "--markdown",
            ])
            self.assertEqual(di_res.returncode, 0, di_res.stderr)
            self.assertIn("src/components/BillingCard.tsx", di_res.stdout)

            # 3. Health reports top_half coverage
            h_res = self._run_cli(["health", "--root", str(root), "--no-cache", "--json"])
            self.assertEqual(h_res.returncode, 0, h_res.stderr)
            h = json.loads(h_res.stdout)
            self.assertEqual(h["top_half"]["ui_linked_routes"], 1)
            self.assertEqual(h["top_half"]["cron_linked_routes"], 1)
            self.assertEqual(h["top_half"]["linked_routes"], 2)

            # 4. tests-for JSON + --cmd
            tf_res = self._run_cli(["tests-for", "public.billing_invoices", "--root", str(root), "--no-cache", "--json"])
            self.assertEqual(tf_res.returncode, 0, tf_res.stderr)
            tf = json.loads(tf_res.stdout)
            self.assertIn("src/__tests__/billing.test.ts", tf["affected_tests"])
            self.assertIn("vitest", tf["by_runner"])
            self.assertIn("hz --time 2m", tf["hz_command"])

            tf_cmd = self._run_cli(["tests-for", "public.billing_invoices", "--root", str(root), "--no-cache", "--cmd"])
            self.assertEqual(tf_cmd.returncode, 0, tf_cmd.stderr)
            self.assertTrue(tf_cmd.stdout.strip().startswith("hz --time 2m "))

            # 5. pack JSON + Markdown with protected_labels & budget truncation
            pk_res = self._run_cli([
                "pack", "src/app/api/billing/[id]/route.ts", "--root", str(root), "--no-cache", "--budget", "600", "--json",
            ])
            self.assertEqual(pk_res.returncode, 0, pk_res.stderr)
            pk = json.loads(pk_res.stdout)
            self.assertIn("money", pk["protected_labels"])
            self.assertIn("auth", pk["protected_labels"])
            self.assertIn("service_role", pk["protected_labels"])
            self.assertIn("rls_disabled", pk["protected_labels"])
            self.assertIn("security_definer", pk["protected_labels"])
            self.assertEqual(pk["ui_callers"], ["src/components/BillingCard.tsx"])

            pk_md = self._run_cli(["pack", "src/app/api/billing/[id]/route.ts", "--root", str(root), "--no-cache"])
            self.assertEqual(pk_md.returncode, 0, pk_md.stderr)
            self.assertIn("# Context Pack:", pk_md.stdout)
            self.assertIn("src/components/BillingCard.tsx", pk_md.stdout)

            # 6. risk-rank scores the service_role + money + RLS-off + security_definer billing route at #1
            rr_res = self._run_cli(["risk-rank", "--root", str(root), "--no-cache", "--top", "5", "--json"])
            self.assertEqual(rr_res.returncode, 0, rr_res.stderr)
            rr = json.loads(rr_res.stdout)
            self.assertGreaterEqual(len(rr["top"]), 1)
            self.assertEqual(rr["top"][0]["file"], "src/app/api/billing/[id]/route.ts")
            self.assertIn("service_role", rr["top"][0]["reasons"])

            # 7. Clean-room exit 2 refusal on all 3 new subcommands (tests-for, pack, risk-rank)
            cr_root = Path(td) / "ledgercheck"
            cr_root.mkdir()
            for sub in ("tests-for", "pack", "risk-rank"):
                p_cr = self._run_cli([sub, "--root", str(cr_root), "--json"])
                self.assertEqual(p_cr.returncode, 2, f"{sub} failed clean-room exit 2: {p_cr.stderr}")
                self.assertEqual(p_cr.stdout, "")
                self.assertIn("refused", p_cr.stderr.lower())

    def test_v24_expanded_fleet_contract_graph_and_swift_client_refs(self) -> None:
        import importlib.machinery
        import importlib.util
        spec = importlib.util.spec_from_loader("frm_v24_mod", importlib.machinery.SourceFileLoader("frm_v24_mod", str(TOOL_PATH)))
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as td:
            topo_p = Path(td) / "topology.json"
            topo_p.write_text(json.dumps({
                "scan": {
                    "pins": {
                        "fleet_ci_gate_tools": {"sha256:aaa": ["vaultdash:.github/workflows/ci.yml", "bookclub:.github/workflows/ci.yml"]},
                        "context_governance": {"476a1142": ["kj-brain:.github/workflows/context-budget.yml"]},
                    }
                }
            }), encoding="utf-8")
            fake_loaded = {
                "komplex-v2": ("111111111111", {
                    "tool_version": "2.4.0",
                    "stacks": ["go", "openapi-postgres"],
                    "stats": {"indexed_code_files": 100, "api_routes": 20, "ui_linked_routes": 5, "cron_linked_routes": 1, "skipped_large_files": 0, "sql_tables": 10, "sql_rpcs": 4, "cycles": 0},
                    "hubs": [],
                    "nodes": {"files": {}, "workflows": []},
                }),
                "design-library": ("222222222222", {
                    "tool_version": "2.4.0",
                    "stacks": ["design-library"],
                    "stats": {"indexed_code_files": 12, "api_routes": 0, "ui_linked_routes": 0, "cron_linked_routes": 0, "skipped_large_files": 0, "sql_tables": 0, "sql_rpcs": 0, "cycles": 0},
                    "hubs": [],
                    "design_catalog": {"source": "designs.json", "total_designs": 307, "pieces_dirs": 310, "by_app": {"vaultdash": 42}},
                    "nodes": {"files": {}, "workflows": []},
                }),
            }
            fg, md = mod._build_fleet_graph(topology_path=topo_p, hydrated_graphs=fake_loaded)
            self.assertTrue(fg["ok"])
            self.assertEqual(fg["contracts"]["ci_gate_consumers"]["fleet_ci_gate_tools"], ["bookclub", "vaultdash"])
            self.assertIn("design-library", fg["contracts"]["design_catalogs"])
            self.assertIn("## CI Gate & Governance Pin Consumers", md)
            self.assertIn("## OpenAPI Providers & Client Surfaces", md)
            self.assertIn("## Design Library Catalogs", md)
            self.assertIn("5u/1c", md)

            # Swift client API ref extraction & strict wildcard matching
            self.assertTrue(mod._route_matches_client_ref("/v1/facilities/{facilityID}/courts", "/v1/facilities/*/courts"))
            self.assertFalse(mod._route_matches_client_ref("/api/unrelated", "/api/*"))
            self.assertTrue(mod._route_matches_client_ref("/api/[slug]", "/api/*"))

    def test_v24_r1_review_regressions_hydration_cap_vercel_fp_pack_sqlite_and_lineage(self) -> None:
        import importlib.machinery
        import importlib.util
        spec = importlib.util.spec_from_loader("frm_v24_r2_mod", importlib.machinery.SourceFileLoader("frm_v24_r2_mod", str(TOOL_PATH)))
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        # B1: FLEET_REPO_MAP_MAX_FILE_BYTES must be in HYDRATION_CAP_ENV_KEYS
        self.assertIn("FLEET_REPO_MAP_MAX_FILE_BYTES", mod.HYDRATION_CAP_ENV_KEYS)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-r2"
            xdg = Path(td) / "xdg"
            xdg.mkdir(mode=0o700)
            (root / "web/portal/app/api/billing/[id]").mkdir(parents=True)
            (root / "web/portal/app/api/billing/checkout").mkdir(parents=True)
            (root / "web/portal/app/api/orders/[id]/lines").mkdir(parents=True)
            (root / "web/portal/app/api/orders").mkdir(parents=True, exist_ok=True)
            (root / "web/portal/components").mkdir(parents=True)
            (root / "web/portal/lib/api/billing").mkdir(parents=True)
            (root / "ios").mkdir(parents=True)
            (root / "src/db").mkdir(parents=True)
            (root / ".github/workflows").mkdir(parents=True)
            (root / "package.json").write_text('{"dependencies":{"next":"15","@libsql/client":"0.14","drizzle-orm":"0.40"}}')
            (root / "src/db/schema.ts").write_text(
                'import { sqliteTable, text } from "drizzle-orm/sqlite-core";\n'
                'export const stripeCustomers = sqliteTable("stripe_customers", { id: text("id") });\n'
            )
            (root / "web/portal/lib/api/billing/helper.ts").write_text("export const h = 1;\n")
            (root / "web/portal/app/api/billing/[id]/route.ts").write_text(
                'export async function GET(req: Request) { return requireUser(req); }\n'
            )
            (root / "web/portal/app/api/billing/checkout/route.ts").write_text(
                'import { stripeCustomers } from "../../../../../src/db/schema";\n'
                'export async function POST(req: Request) { return db.select().from(stripeCustomers); }\n'
            )
            (root / "web/portal/app/api/orders/route.ts").write_text(
                'export async function GET(req: Request) { return requireUser(req); }\n'
            )
            (root / "web/portal/app/api/orders/[id]/lines/route.ts").write_text(
                'export async function GET(req: Request) { return requireUser(req); }\n'
            )
            # UI component: imports from .../api/billing/helper (MUST NOT create fake /api/billing/[id] caller!),
            # calls static /api/billing/checkout (MUST NOT be hijacked by /api/billing/[id]!),
            # and concatenates "/api/orders/" + id + "/lines" (MUST match /api/orders/[id]/lines ONLY, NOT /api/orders!).
            (root / "web/portal/components/Checkout.tsx").write_text(
                'import { h } from "../lib/api/billing/helper";\n'
                'export async function run(id: string) {\n'
                '  await fetch("/api/billing/checkout");\n'
                '  await fetch("/api/orders/" + id + "/lines");\n'
                '  return h;\n'
                '}\n'
            )
            # Swift file with NO struct/class/enum declarations and an https:// URL literal
            (root / "ios/client.swift").write_text(
                'let url = "https://api.example.com/api/billing/checkout"\n'
            )
            (root / "web/portal/vercel.json").write_text(
                json.dumps({"crons": [{"path": "/api/billing/checkout", "schedule": "0 * * * *"}]})
            )
            (root / ".github/workflows/cron.yml").write_text(
                "name: Cron\non:\n  schedule:\n    - cron: '*/10 * * * *'\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: curl https://x.test/api/orders\n"
            )
            self._init_git(root)

            env = {"XDG_RUNTIME_DIR": str(xdg)}
            g_res = self._run_cli(["graph", "--root", str(root), "--live", "--json"], env_extra=env)
            self.assertEqual(g_res.returncode, 0, g_res.stderr)
            g = json.loads(g_res.stdout)
            by_rt = {r["route"]: r for r in g["nodes"]["routes"]}

            # B4: Static sibling checkout NOT hijacked by /api/billing/[id]; import specifier NOT a caller!
            self.assertNotIn("ui_callers", by_rt["/api/billing/[id]"])
            self.assertNotIn("cron_callers", by_rt["/api/billing/[id]"])
            self.assertEqual(by_rt["/api/billing/checkout"]["ui_callers"], ["ios/client.swift", "web/portal/components/Checkout.tsx"])
            self.assertEqual(len(by_rt["/api/billing/checkout"]["cron_callers"]), 1)
            # B4: + chain "/api/orders/" + id + "/lines" matches ONLY /api/orders/[id]/lines, NOT parent /api/orders!
            self.assertEqual(by_rt["/api/orders/[id]/lines"]["ui_callers"], ["web/portal/components/Checkout.tsx"])
            self.assertNotIn("ui_callers", by_rt["/api/orders"])

            # B3: Pack starting from UI component pulls forward lineage (Checkout.tsx -> /api/billing/checkout -> sqlite stripe_customers),
            # matches money label on SQL table, and NEVER falsely labels SQLite table as rls_disabled!
            pk_res = self._run_cli(["pack", "web/portal/components/Checkout.tsx", "--root", str(root), "--no-cache", "--json"], env_extra=env)
            self.assertEqual(pk_res.returncode, 0, pk_res.stderr)
            pk = json.loads(pk_res.stdout)
            self.assertIn("money", pk["protected_labels"])
            self.assertNotIn("rls_disabled", pk["protected_labels"])
            self.assertTrue(any(r["route"] == "/api/billing/checkout" for r in pk["routes"]))
            self.assertTrue(any("stripe_customers" in tk for tk in pk["tables"]), pk["tables"])

            # Plural & PascalCase protected labels (Opus N1 / Astra P2)
            self.assertIn("money", mod._classify_protected_labels(["src/app/api/payments/route.ts"], [], {}, {}))
            self.assertIn("money", mod._classify_protected_labels(["src/components/BillingCard.tsx"], [], {}, {}))
            self.assertIn("auth", mod._classify_protected_labels(["public.sessions"], [], {}, {}))
            self.assertNotIn("auth", mod._classify_protected_labels(["src/lib/author.ts"], [], {}, {}))

            # Preserved-mtime same-size dirty Swift edit must invalidate warm live cache via ctime_ns/ino!
            sw_p = root / "ios/client.swift"
            sw_p.write_text('let url = "https://api.example.com/api/billing/checkout"\n', encoding="utf-8")
            st0 = os.stat(sw_p)
            self._run_cli(["graph", "--root", str(root), "--live", "--json"], env_extra=env)
            # Same byte length ("checkout" -> "invoices"), restore exact mtime -> ctime changes on write!
            sw_p.write_text('let url = "https://api.example.com/api/billing/invoices"\n', encoding="utf-8")
            os.utime(sw_p, ns=(st0.st_atime_ns, st0.st_mtime_ns))
            g_sw_warm = json.loads(self._run_cli(["graph", "--root", str(root), "--live", "--json"], env_extra=env).stdout)
            by_rt_sw = {r["route"]: r for r in g_sw_warm["nodes"]["routes"]}
            self.assertIn("ios/client.swift", by_rt_sw["/api/billing/[id]"].get("ui_callers", []))
            self.assertNotIn("ios/client.swift", by_rt_sw["/api/billing/checkout"].get("ui_callers", []))

            # B2: Workspace vercel.json chmod 000 invalidates warm live cache (exact cold-vs-warm parity!)
            vpath = root / "web/portal/vercel.json"
            if os.name == "posix" and os.geteuid() != 0:
                os.chmod(vpath, 0o000)
                try:
                    g_warm = json.loads(self._run_cli(["graph", "--root", str(root), "--live", "--json"], env_extra=env).stdout)
                    g_cold = json.loads(self._run_cli(["graph", "--root", str(root), "--no-cache", "--json"], env_extra=env).stdout)
                    self.assertEqual(
                        {r["route"]: r.get("cron_callers") for r in g_warm["nodes"]["routes"]},
                        {r["route"]: r.get("cron_callers") for r in g_cold["nodes"]["routes"]},
                    )
                finally:
                    os.chmod(vpath, 0o644)

            # B1: Custom FLEET_REPO_MAP_MAX_FILE_BYTES bypasses default CI hydration
            state_dir = Path(td) / "state"
            ci_dir = state_dir / "ci-cache"
            ci_dir.mkdir(parents=True, mode=0o700)
            head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
            g_ci = dict(g)
            g_ci["git_head"] = head_sha
            (ci_dir / f"{g['repo']}-{head_sha[:12]}.json.gz").write_bytes(gzip.compress(json.dumps(g_ci).encode()))
            os.chmod(ci_dir / f"{g['repo']}-{head_sha[:12]}.json.gz", 0o600)
            env_cap = {"XDG_RUNTIME_DIR": str(xdg), "FLEET_REPO_MAP_STATE_DIR": str(state_dir), "FLEET_REPO_MAP_MAX_FILE_BYTES": "65536"}
            g_cap = json.loads(self._run_cli(["graph", "--root", str(root), "--live", "--json"], env_extra=env_cap).stdout)
            self.assertFalse(g_cap.get("hydrated_from_ci", False))


class MapsV241Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        loader = importlib.machinery.SourceFileLoader("frm_v241", str(TOOL_PATH))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        cls.mod = importlib.util.module_from_spec(spec)
        loader.exec_module(cls.mod)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "repo"
        self.root.mkdir()
        self.env = {
            k: v for k, v in os.environ.items()
            if not k.startswith(("GIT_", "TSGO_LSP_", "ROUTE_AUTH_MAP_", "SQL_RPC_MAP_", "FLEET_REPO_MAP_"))
            and k != "FLYWHEEL_BEAD"
        }
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", XDG_RUNTIME_DIR=str(self.tmp))

    def _write(self, rel, contents=""):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents, encoding="utf-8")
        return path

    def _git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, env=self.env, text=True).strip()

    def _commit(self):
        self._git("add", ".")
        self._git("-c", "user.name=Test", "-c", "user.email=t@example.org", "commit", "-qm", "fixture")
        return self._git("rev-parse", "HEAD")

    def _cli(self, *args, stdin=None, rc=0):
        p = subprocess.run(
            [sys.executable, str(TOOL_PATH), *args, "--root", str(self.root)],
            cwd=self.tmp, env=self.env, input=stdin, capture_output=True, timeout=20,
        )
        self.assertEqual(p.returncode, rc, (args, p.stderr, p.stdout[:200]))
        if rc:
            self.assertEqual(p.stdout, b"")
            self.assertNotIn(b"Traceback", p.stderr)
            if rc == 2:
                self.assertIn(b"refused", p.stderr.lower())
        return p.stdout.decode()

    def test_files_from_nul_lines_stdin_and_empty_diff(self):
        paths = self.tmp / "changed paths"
        for delim, source in ((b"\0", str(paths)), (b"\r\n", "-"), (b"\n", "changed paths"), (b"\0", "-")):
            names = ["src/a b,test.test.ts", "lib/test_missing.py"]
            if delim == b"\0":
                names.append("dir/file\nname.test.js")
            raw = delim.join(os.fsencode("././" + name) for name in names) + delim
            paths.write_bytes(raw)
            for cmd in ("diff-impact", "tests-for", "pack"):
                with self.subTest(cmd=cmd, source=source, delim=delim):
                    out = json.loads(self._cli(
                        cmd, "--files-from", source, "--no-worktree-status", "--no-cache", "--json",
                        stdin=raw if source == "-" else None,
                    ))
                    self.assertEqual(out["affected_tests"], sorted(names))
                    if cmd != "tests-for":
                        diff = out.get("diff_impact", out)
                        self.assertEqual([f["file"] for f in diff["changed_files"]], names)
        # An empty git diff is a valid list with zero records, never a request to run git.
        empty = self._cli("--files-from", "-", "diff-impact", "--json", stdin=b"")
        self.assertEqual(json.loads(empty)["changed_count"], 0)
        single = self._cli("diff-impact", "--files-from=-", "--json", stdin=b"./deleted.ts")
        self.assertEqual(json.loads(single)["changed_files"][0]["file"], "deleted.ts")

    def test_files_from_rejects_bad_records_and_cleanroom_before_output(self):
        for raw in (b"\n", b"\x00", b"a\0\0b\0", b"a\n\n", b".", b"./", b"../escape", b"a/../b",
                    b"./C:/bad", b"a\\..\\b", b"/abs", b"//network/path", b"a//b"):
            with self.subTest(raw=raw):
                self._cli("diff-impact", "--files-from", "-", "--json", stdin=raw, rc=2)
        paths = self.tmp / "input.z"
        for token in self.mod.CLEANROOM_TOKENS:
            raw = f"ok.ts\0dir/{token.upper()}-x.ts\0".encode()
            paths.write_bytes(raw)
            for cmd in ("diff-impact", "tests-for", "pack"):
                self._cli(cmd, "--files-from", str(paths), "--no-worktree-status", "--json", rc=2)
                self._cli(cmd, "--files-from", "-", "--json", stdin=raw.replace(b"\0", b"\n"), rc=2)
                self._cli(cmd, "--files-from", str(self.tmp / f"list-{token}"), "--json", rc=2)

    def test_nul_paths_preserve_edge_spaces_without_relaxing_other_validation(self):
        names = [" leading.test.ts", "trailing.txt ", " both ", " "]
        self._write(names[0], "import test from 'node:test';\n")
        raw = b"".join(os.fsencode("./" + name) + b"\0" for name in names)
        for cmd in ("diff-impact", "tests-for", "pack"):
            result = json.loads(self._cli(cmd, "--files-from", "-", "--no-cache", "--json", stdin=raw))
            self.assertEqual(result["affected_tests"], names[:1])
            hz = result.get("hz_command") or result["hz_test_command"]
            self.assertEqual(shlex.split(shlex.split(hz)[-1]), ["node", "--test", names[0]])
            if cmd == "tests-for":
                self.assertEqual(result["targets"], names)
            else:
                diff = result.get("diff_impact", result)
                self.assertEqual([entry["file"] for entry in diff["changed_files"]], names)
                self.assertEqual(diff["changed_count"], len(names))
        self.assertIsNone(self.mod._validate_rel_spec(" leading"))
        self.assertIsNone(self.mod._validate_rel_spec("a\0b", allow_edge_whitespace=True))
        self._cli("diff-impact", "--files-from", "-", stdin=b"leading.txt \n", rc=2)
        for bad in (b"", b"/abs", b"./D:/bad", b"C:\\bad", b" a/../b", b"empty//part ", b"./", b"a/"):
            with self.subTest(bad=bad):
                self._cli("diff-impact", "--files-from", "-", stdin=b"ok\0" + bad + b"\0", rc=2)

    def test_files_from_size_limit_applies_to_file_and_stdin(self):
        from unittest.mock import patch
        paths = self.tmp / "list.z"
        limit = 16 * 1024 * 1024
        self.assertEqual(self.mod.FILES_FROM_MAX_BYTES, limit)
        oversized = b"x" * (limit + 1)
        paths.write_bytes(oversized)
        self._cli("diff-impact", "--files-from", str(paths), "--json", rc=2)
        self._cli("diff-impact", "--files-from", "-", "--json", stdin=oversized, rc=2)
        paths.write_bytes(b"item.ts\0")
        with patch.object(self.mod, "FILES_FROM_MAX_BYTES", 8):
            self.assertEqual(self.mod._read_changed_files(self.root, str(paths)), ["item.ts"])

    def test_file_list_cleanroom_precedence_and_per_entry_symlinks(self):
        token = next(iter(self.mod.CLEANROOM_TOKENS))
        missing = self.tmp / "missing"
        self.root = missing
        for cmd in ("diff-impact", "tests-for", "pack"):
            self._cli(cmd, "--files-from", str(self.tmp / token / "list"), "--json", rc=2)
        self._cli("diff-impact", "--files-from", "-", stdin=b"ok.ts", rc=1)
        self.root = self.tmp / "repo"
        self._git("init", "-q", "-b", "main")
        self._write("ok.ts")
        self._commit()
        # Untracked links are invisible to the index walk, so each explicit entry must be checked.
        (self.root / "alias").symlink_to(f"absent/{token}", target_is_directory=True)
        (self.root / " link ").symlink_to(f"absent/{token}/file")
        for cmd in ("diff-impact", "tests-for", "pack"):
            self._cli(cmd, "--files", "ok.ts, ./alias/item.ts", "--no-worktree-status", "--json", rc=2)
            self._cli(cmd, "--files-from", "-", "--no-worktree-status", "--json", stdin=b"ok.ts\0 link \0", rc=2)
        self._cli("diff-impact", "--files", "ok.ts,../escape", "--json", rc=2)

    def test_files_from_refuses_symlinks_nonregular_and_unreadable_inputs(self):
        token = next(iter(self.mod.CLEANROOM_TOKENS))
        (self.tmp / "list").write_bytes(b"src/file.ts\0")
        (self.tmp / "link").symlink_to("list")
        (self.tmp / "bad-link").symlink_to(f"absent/{token}/list")
        (self.tmp / "loop").symlink_to("loop")
        (self.tmp / "dir-link").symlink_to(self.tmp, target_is_directory=True)
        os.mkfifo(self.tmp / "fifo")
        for name in ("link", "bad-link", "loop", "dir-link/list", "missing", "fifo", "repo", "repo/../list"):
            with self.subTest(name=name):
                self._cli("tests-for", "--files-from", name, "--cmd", rc=2)
        if os.geteuid() != 0:
            (self.tmp / "list").chmod(0)
            self._cli("pack", "--files-from", "list", "--json", rc=2)
        (self.root / "test_symlink.py").symlink_to(f"absent/{token}")
        self._cli("diff-impact", "--files-from", "-", "--json", stdin=b"test_symlink.py", rc=2)

    def _history(self):
        self._git("init", "-q", "-b", "main")
        old = self._write("before.txt", "common line\n" * 50)
        base = self._commit()
        self._git("branch", "base", base)
        new = old.rename(self.root / "after.txt")
        with new.open("a") as f:
            f.write("added\n")
        self._commit()
        return base

    def test_blobless_rename_and_shallow_diff_use_only_available_objects(self):
        base = self._history()
        self._git("config", "uploadpack.allowFilter", "true")
        origin = self.root.as_uri()
        blobless = self.tmp / "blobless"
        shallow = self.tmp / "shallow"
        self._git("clone", "-q", "--filter=blob:none", "--no-checkout", origin, str(blobless))
        self._git("clone", "-q", "--depth=1", "--no-single-branch", origin, str(shallow))
        self.root = blobless
        # Disable access to the promisor even though it is just a local fixture.
        self._git("remote", "set-url", "origin", (self.tmp / "offline").as_uri())
        missing = self._git("rev-list", "--objects", "--all", "--missing=print")
        self.assertIn("?", missing)
        for checkout in (blobless, shallow):
            self.root = checkout
            out = self._cli("diff-impact", "--base", base, "--no-worktree-status", "--no-cache", "--json")
            self.assertEqual([x["file"] for x in json.loads(out)["changed_files"]], ["after.txt", "before.txt"])
            if self.root == blobless:
                self.assertEqual(self._git("rev-list", "--objects", "--all", "--missing=print"), missing)
            else:
                self.assertEqual(self._git("rev-parse", "--is-shallow-repository"), "true")

    def test_diff_fallback_diagnostics_and_failures(self):
        from unittest.mock import patch
        (self.root / ".git").mkdir()
        for diagnostic in (b"fatal: no merge base", b"fatal: Invalid symmetric difference expression base...HEAD",
                           b"fatal: shallow history"):
            with self.subTest(diagnostic=diagnostic):
                failed = subprocess.CompletedProcess([], 128, b"partial\0", diagnostic)
                succeeded = subprocess.CompletedProcess([], 0, b"ok.ts\0", b"")
                with patch.object(self.mod.subprocess, "run", side_effect=[failed, succeeded]) as run:
                    result = self.mod._git_changed_files(self.root, "base", include_worktree_status=False)
                self.assertEqual(result, (["ok.ts"], None))
                self.assertEqual([c.args[0][-5:] for c in run.call_args_list], [
                    ["diff", "--no-renames", "--name-only", "-z", rev]
                    for rev in ("base...HEAD", "base..HEAD")
                ])
        with patch.object(self.mod.subprocess, "run", return_value=subprocess.CompletedProcess(
            [], 128, b"", b"fatal: missing object"
        )) as run:
            changed, err = self.mod._git_changed_files(self.root, "base")
        self.assertEqual(run.call_count, 1)
        self.assertEqual(changed, [])
        self.assertIn("missing object", err)

    def test_git_paths_refuse_cleanroom_including_worktree_rename_source(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from unittest.mock import patch
        (self.root / ".git").mkdir()
        forbidden = next(iter(self.mod.CLEANROOM_TOKENS)).upper().encode() + b"/entry.ts\0"
        for outputs in ([forbidden], [b"", b"?? " + forbidden], [b"", b"R  ok.ts\0" + forbidden]):
            stdout, stderr = StringIO(), StringIO()
            results = [subprocess.CompletedProcess([], 0, raw, b"") for raw in outputs]
            with patch.object(self.mod.subprocess, "run", side_effect=results), redirect_stderr(stderr), redirect_stdout(stdout):
                with self.assertRaises(SystemExit) as exc:
                    self.mod._git_changed_files(self.root)
            self.assertEqual(exc.exception.code, 2)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("refused", stderr.getvalue())

    def test_patch_compatible_hydration_and_no_status_bypass(self):
        self._git("init", "-q", "-b", "main")
        self._write("test_one.py")
        head = self._commit()
        state = self.tmp / "state"
        ci = state / "ci-cache"
        ci.mkdir(parents=True, mode=0o700)
        self.env["FLEET_REPO_MAP_STATE_DIR"] = str(state)
        graph = json.loads(self._cli("graph", "--no-cache"))
        self.assertEqual(graph["tool_version"], "2.4.1")
        graph["tool_version"] = "2.4.0"
        cached = ci / f"repo-{head[:12]}.json.gz"
        cached.write_bytes(gzip.compress(json.dumps(graph).encode()))
        cached.chmod(0o600)
        live = json.loads(self._cli("graph", "--live"))
        self.assertTrue(live["hydrated_from_ci"])
        self.assertEqual(live["tool_version"], "2.4.0")
        fresh = json.loads(self._cli("tests-for", "--files-from", "-", "--no-worktree-status", "--json",
                                     stdin=b"test_one.py\0"))
        self.assertFalse(fresh["cache_hit"])
        self.assertEqual(fresh["tool_version"], "2.4.1")

    def test_no_worktree_status_covers_diff_and_graph_cache_and_preserves_exit_3(self):
        base = self._history()
        self._write("untracked.py")
        native = shutil.which("git")
        log_path = self.tmp / "git.log"
        shim = self.tmp / "git"
        shim.write_text(
            '#!/bin/sh\nprintf "%s\\n" "$*" >> "$LOG_PATH"\n'
            'if [ "$FAIL_BOTH" = yes ]; then\n'
            '  case "$*" in *" diff "*) echo "fatal: no merge base" >&2; exit 128;; esac\n'
            'fi\n'
            f'exec {shlex.quote(native)} "$@"\n'
        )
        shim.chmod(0o755)
        self.env.update(PATH=f"{self.tmp}:{self.env['PATH']}", LOG_PATH=str(log_path))
        for cmd in ("diff-impact", "tests-for", "pack"):
            extra = ["--diff"] if cmd == "pack" else []
            for source in (["--base", base, *extra], ["--files-from", "-"], ["--files", "after.txt"]):
                self._cli(cmd, *source, "--no-worktree-status", "--json", stdin=b"after.txt\n")
        self.assertNotIn(" status ", log_path.read_text())
        default = json.loads(self._cli("diff-impact", "--base", base, "--no-cache", "--json"))
        self.assertIn("untracked.py", [x["file"] for x in default["changed_files"]])
        self.assertIn(" status --porcelain=v1 -z -uall", log_path.read_text())
        self.env["FAIL_BOTH"] = "yes"
        for cmd in ("diff-impact", "tests-for", "pack"):
            extra = ["--diff"] if cmd == "pack" else []
            self._cli(cmd, *extra, "--base", base, "--no-worktree-status", "--json", rc=3)
        self.assertEqual(log_path.read_text().count(f" {base}..HEAD\n"), 3)

    def test_large_diff_caps_only_public_preview_and_pack_uses_last_route(self):
        routes = [
            {"file": f"routes/{i:03}.ts", "route": f"/api/r{i}", "kind": "api-route"}
            for i in range(87)
        ]
        routes[-1].update(route="/api/payments", via_rpc="public.last()")
        tests = [f"tests/{i:03}.test.ts" for i in range(len(routes))]
        files = {r["file"]: {"tested_by": [t]} for r, t in zip(routes, tests)}
        files["shared.ts"] = {"imported_by": list(files)}
        graph = {
            "repo": "large", "stacks": ["nextjs"],
            "nodes": {"files": files, "routes": routes, "sql_tables": {}, "sql_rpcs": {}},
        }
        changed = ["shared.ts"]
        preview = self.mod._query_diff_impact(graph, changed)
        self.assertEqual(preview["affected_test_count"], len(tests))
        self.assertEqual(preview["affected_tests"], tests[:60])
        self.assertEqual(len(preview["impacted_routes"]), 80)
        self.assertIs(preview["affected_tests_truncated"], True)
        self.assertIs(preview["impacted_routes_truncated"], True)
        small = self.mod._query_diff_impact(graph, changed, max_routes=2, max_tests=0)
        self.assertEqual(len(small["impacted_routes"]), 2)
        self.assertEqual(small["affected_tests"], [])
        exact = self.mod._query_diff_impact(graph, changed, max_routes=len(routes), max_tests=len(tests))
        self.assertIs(exact["affected_tests_truncated"], False)
        self.assertIs(exact["impacted_routes_truncated"], False)
        selected = self.mod._query_tests_for(graph, diff_files=changed)
        pack, md = self.mod._build_pack(graph, [], diff_files=changed, budget_tokens=200)
        self.assertEqual(selected["affected_tests"], tests)
        for result in (selected, pack):
            self.assertEqual(result["affected_test_count"], len(tests))
            self.assertEqual(result["by_runner"]["vitest"], tests)
            self.assertEqual(result["hz_command"], preview["hz_test_command"])
        self.assertEqual(pack["diff_impact"], exact)
        self.assertEqual(pack["diff_impact"]["via_rpc_api_routes"][-1]["via_rpc"], "public.last()")
        self.assertIn("money", pack["protected_labels"])
        self.assertIn("**Routes:** `87`", md)
        self.assertLessEqual(len(md), 800)

    def test_pack_keeps_actions_beyond_the_diff_preview(self):
        actions = [
            {"file": f"actions/{i:02}.ts", "route": f"action-{i}", "kind": "server-action"}
            for i in range(45)
        ]
        actions[-1].update(route="/payments", via_rpc="public.final()")
        graph = {
            "repo": "actions",
            "nodes": {"files": {}, "routes": actions, "sql_tables": {}, "sql_rpcs": {}},
        }
        changed = [a["file"] for a in actions]
        self.assertEqual(len(self.mod._query_diff_impact(graph, changed)["impacted_actions"]), 40)
        pack, _ = self.mod._build_pack(graph, [], diff_files=changed)
        included = pack["diff_impact"]["impacted_actions"]
        self.assertEqual(len(included), len(actions))
        self.assertEqual(included[-1]["via_rpc"], "public.final()")
        self.assertIn("money", pack["protected_labels"])

    def test_workspace_runner_precedence_and_passive_package_boundaries(self):
        self._write("package.json", '{"scripts":{"test":"pnpm run ci"},"devDependencies":{"vitest":"3"}}')
        self._write("web/tool/package.json", '{"scripts":{"test":"pnpm run build:raw && node scripts/run-tests.mjs"}}')
        self._write("web/tool/tests/package.json", '{"type":"module"}')
        self._write("web/tool/node/package.json", '{"scripts":{"test":"node --test"}}')
        self._write("web/tool/local/package.json", '{"scripts":{"test":"  "}}')
        self._write("web/tool/local/vitest.config.mts")
        self._write("web/tool/browser/package.json", '{}')
        self._write("web/tool/browser/playwright.config.ts")
        self._write("packages/lib/package.json", '{"name":"@app/shared"}')
        self._write("packages/lib/src/package.json", '{"scripts":{"test":" "}}')
        files = {
            "web/tool/tests/sample.test.mjs": "import {test} from 'node:test';",
            "web/tool/e2e/login.spec.ts": "import {test} from '@playwright/test';",
            "web/tool/node/screen.e2e.ts": "// import 'node:test';",
            "web/tool/node/sample.test.ts": "",
            "web/tool/local/lib.test.ts": "",
            "web/tool/browser/e2e/check.spec.ts": "",
            "packages/lib/src/item.test.js": "import {it} from 'vitest';",
            "src/main.test.mjs": "import {it} from 'vitest';",
        }
        for rel, text in files.items():
            self._write(rel, text)
        grouped, hz = self.mod._group_tests_by_runner(list(files), ["node"], self.root)
        self.assertEqual(grouped["npm_test"], ["web/tool/tests/sample.test.mjs"])
        self.assertEqual(grouped["node_test"], ["web/tool/node/sample.test.ts"])
        self.assertEqual(grouped["playwright"], [
            "web/tool/browser/e2e/check.spec.ts", "web/tool/e2e/login.spec.ts", "web/tool/node/screen.e2e.ts",
        ])
        shell = shlex.split(hz)[-1]
        self.assertIn("(cd web/tool && npm test)", shell)
        self.assertIn("(cd web/tool/local && npx vitest run lib.test.ts)", shell)
        self.assertIn("npx vitest run packages/lib/src/item.test.js src/main.test.mjs", shell)
        self.assertNotIn("cd packages/lib", shell)
        self.assertNotIn("playwright", shell)
        _, e2e = self.mod._group_tests_by_runner(grouped["playwright"], [], self.root)
        self.assertIn("(cd web/tool/browser && npx playwright test e2e/check.spec.ts)", shlex.split(e2e)[-1])

    def test_node_imports_across_js_and_ts_extensions_override_vitest_and_e2e(self):
        self._write("apps/console/package.json", '{"scripts":{"test":"vitest run"}}')
        imports = {
            "a.test.js": "import test from 'node:test'",
            "b.test.mjs": 'import { it } from "node:test"',
            "c.test.cjs": "const { test } = require('node:test')",
            "apps/console/a.test.ts": 'import { test } from "node:test"',
            "apps/console/b.test.tsx": "import 'node:test'",
            "e2e/c.test.mts": "const { test } = await import('node:test')",
            "d.e2e.test.cts": 'const test = require("node:test")',
        }
        for rel, text in imports.items():
            self._write(rel, text + "\n" + " " * 9000)
        self._write("late.test.ts", " " * 8192 + 'import "node:test";')
        self._write("ordinary.test.js", "/* require('node:test') */ import { it } from 'vitest';")
        tests = [*imports, "late.test.ts", "ordinary.test.js"]
        result = json.loads(self._cli("tests-for", "--files", ",".join(tests), "--no-cache", "--json"))
        self.assertEqual(result["by_runner"], {
            "node_test": sorted(imports), "vitest": ["late.test.ts", "ordinary.test.js"],
        })
        self.assertIn("(cd apps/console && node --test a.test.ts b.test.tsx)", shlex.split(result["hz_command"])[-1])

    def test_command_caps_are_per_runner_across_workspaces_and_json_is_complete(self):
        self._write("a/package.json", '{"scripts":{"test":"vitest run"}}')
        self._write("b/package.json", '{"scripts":{"test":"vitest run"}}')
        self._write("js/package.json", '{"scripts":{"test":"node --test"}}')
        self._write("api/go.mod", "module example.org/api\n")
        self._write("worker/go.mod", "module example.org/worker\n")
        groups = {
            "vitest": [f"a/spec{i:03}.test.ts" for i in range(8)] + [f"b/spec{i:03}.test.ts" for i in range(853)],
            "node_test": [f"js/test{i:02}.test.cjs" for i in range(20)],
            "go_test": sorted([f"api/pkg{i}/unit_test.go" for i in range(6)] + ["api/pkg0/other_test.go"]
                              + [f"worker/pkg{i}/unit_test.go" for i in range(8)]),
            "unittest": [f"tests/test_{i:02}.py" for i in range(20)],
            "playwright": [f"e2e/page{i:02}.spec.ts" for i in range(12)],
            "swift_test": ["ClientTests.swift"],
        }
        tests = [test for paths in groups.values() for test in paths]
        graph = {
            "repo": "hub", "stacks": ["nextjs"],
            "nodes": {"files": {"hub.ts": {"tested_by": tests}}, "routes": [], "sql_tables": {}, "sql_rpcs": {}},
        }
        selected = self.mod._query_tests_for(graph, diff_files=["hub.ts"], root_res=self.root)
        pack, md = self.mod._build_pack(graph, [], diff_files=["hub.ts"], root_res=self.root)
        for result in (selected, pack):
            self.assertEqual(result["by_runner"], groups)
            self.assertEqual(result["affected_test_count"], len(tests))
        self.assertEqual(selected["hz_command"], pack["hz_command"])
        shell = shlex.split(pack["hz_command"])[-1]
        self.assertEqual(shell.count(".test.ts"), 16)
        self.assertEqual(shell.count(".test.cjs"), 16)
        self.assertEqual(shell.count(".py"), 16)
        self.assertEqual(shell.count("./pkg"), 10)
        self.assertNotIn("playwright", shell)
        self.assertNotIn("swift test", shell)
        self.assertIn("## Affected Tests", md)
        self.assertNotIn("truncated to pack token budget", md)
        _, hz = self.mod._group_tests_by_runner(groups["playwright"] + groups["swift_test"], [])
        self.assertEqual(shlex.split(hz)[-1], "npx playwright test " + " ".join(groups["playwright"][:8]))
        self.assertEqual(self.mod._group_tests_by_runner(groups["swift_test"], []),
                         ({"swift_test": groups["swift_test"]}, None))

    def test_unittest_discover_protects_leading_hyphens(self):
        paths = ["-suite/test_file.py", "test-tools/-pattern.py"]
        _, hz = self.mod._group_tests_by_runner(paths, [])
        commands = [shlex.split(c) for c in shlex.split(hz)[-1].split(" && ")]
        prefix = ["python3", "-m", "unittest", "discover", "-s"]
        self.assertEqual(commands, [
            [*prefix, "./-suite", "-p=test_file.py"],
            [*prefix, "test-tools", "-p=-pattern.py"],
        ])
        self._write(paths[0], "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): pass\n")
        run = subprocess.run(commands[0], cwd=self.root, capture_output=True, text=True, check=True)
        self.assertIn("Ran 1 test", run.stderr)

    def test_mixed_runners_use_nearest_module_and_one_quoted_command_across_queries(self):
        self._git("init", "-q", "-b", "main")
        self._write("package.json", '{"dependencies":{"next":"15"},"scripts":{"test":"vitest run"}}')
        self._write("api/go.mod", "module example.org/api\n")
        self._write("api/ext/go.mod", "module example.org/ext\n")
        self._write("other mod/go.mod", "module example.org/other\n")
        self._write("web/ai-capacity/package.json", '{"scripts":{"test":"node scripts/run-tests.mjs"}}')
        self._write("web/ai-capacity/widget/package.json", '{"scripts":{"test":"node --test"}}')
        self._write("apps/tools/package.json", '{"scripts":{"test":"vitest run"}}')
        base = self._commit()
        self._write("src/user's widget.test.ts", "import { test } from 'vitest';\n")
        self._write("src/main.test.js", "import { test } from 'vitest';\n")
        self._write("scripts/recovery.test.mjs", "import test from 'node:test';\n" + " " * 10000)
        self._write("scripts/tools.test.cjs", "const test = require('node:test');\n")
        self._write("scripts/verify.test.js", 'import { test } from "node:test";\n')
        self._write("api/internal/foo/util_test.go", "package foo\n")
        self._write("api/internal/foo/util2_test.go", "package foo\n")
        self._write("api/ext/bar/pkg_test.go", "package bar\n")
        self._write("other mod/root_test.go", "package other\n")
        self._write("web/ai-capacity/custom.test.js")
        self._write("web/ai-capacity/widget/tests/check.test.mjs")
        self._write("apps/tools/src/sub.test.ts")
        self._write("unit/test_feature.py")
        self._commit()
        args = ["--base", base, "--no-cache"]
        diff = json.loads(self._cli("diff-impact", *args, "--json"))
        brief = json.loads(self._cli("brief", "--diff", *args, "--json"))
        pack = json.loads(self._cli("pack", "--diff", *args, "--json"))
        tf = json.loads(self._cli("tests-for", *args, "--json"))
        hz = self._cli("tests-for", *args, "--cmd").strip()
        for command in (diff["hz_test_command"], brief["diff_impact"]["hz_test_command"],
                        pack["hz_command"], tf["hz_command"]):
            self.assertEqual(command, hz)
        groups = tf["by_runner"]
        self.assertEqual(groups, pack["by_runner"])
        self.assertEqual(groups["vitest"], ["apps/tools/src/sub.test.ts", "src/main.test.js", "src/user's widget.test.ts"])
        self.assertEqual(groups["node_test"], [
            "scripts/recovery.test.mjs", "scripts/tools.test.cjs", "scripts/verify.test.js",
            "web/ai-capacity/widget/tests/check.test.mjs",
        ])
        self.assertEqual(groups["npm_test"], ["web/ai-capacity/custom.test.js"])
        self.assertEqual(len(groups["go_test"]), 4)
        argv = shlex.split(hz)
        self.assertEqual(argv[:3], ["hz", "--time", "2m"])
        self.assertEqual(len(argv), 4)
        shell = argv[3]
        subprocess.run(["bash", "-n", "-c", shell], check=True)
        self.assertIn(shlex.join(["npx", "vitest", "run", "src/main.test.js", "src/user's widget.test.ts"]), shell)
        self.assertIn("node --test scripts/recovery.test.mjs scripts/tools.test.cjs scripts/verify.test.js", shell)
        self.assertIn("(cd api && go test ./internal/foo)", shell)
        self.assertIn("(cd api/ext && go test ./bar)", shell)
        self.assertIn("(cd 'other mod' && go test .)", shell)
        self.assertNotIn("go test ./api", shell)
        self.assertIn("(cd web/ai-capacity && npm test)", shell)
        self.assertIn("(cd web/ai-capacity/widget && node --test tests/check.test.mjs)", shell)
        self.assertIn("(cd apps/tools && npx vitest run src/sub.test.ts)", shell)
        self.assertIn("python3 -m unittest unit/test_feature.py", shell)

    def test_node_detection_is_bounded_and_staged_runner_uses_the_index(self):
        from unittest.mock import patch
        self._git("init", "-q", "-b", "main")
        self._write("package.json", '{"dependencies":{"next":"15"}}')
        self._commit()
        rel = "large.test.mjs"
        test = self._write(rel, "import 'node:test';\n" + " " * 9000)
        self._git("add", rel)
        test.write_text(" " * 8192 + "import 'node:test';")
        with patch.object(self.mod.os, "read", wraps=os.read) as read:
            groups, _ = self.mod._group_tests_by_runner([rel], ["nextjs"], self.root)
        self.assertEqual(groups, {"vitest": [rel]})
        self.assertLessEqual(sum(c.args[1] for c in read.call_args_list), 8192)
        staged = self._cli("tests-for", "--staged", "--cmd")
        self.assertEqual(shlex.split(staged)[-1], f"node --test {rel}")

    def test_snapshot_pruning_in_walk_index_graph_and_standalone_stack_detection(self):
        archived = [
            "readiness-20261028/site/repo/next.config.mjs", "readiness-123456/next.config.js",
            "evidence/READINESS-1234567-final/src/app/api/old/route.ts", "delivery-12/next.config.ts",
            "web/Delivery-7_old/package.json", "internal/delivery-123-signed/test_cache.py",
            "web/Delivery-7_old/app/api/copied/route.ts", "src/app/api/readiness-20261028/route.ts",
            "site-84b69d16/site/repo/next.config.mjs", "snap/site-7d090cad/cache.ts",
            "site-abcdef0-final/package.json", "web/SITE-0123456789AF_copy/app/api/old/route.ts",
        ]
        kept = [
            "src/app/api/release-readiness/route.ts", "src/app/api/readiness/route.ts",
            "src/app/api/delivery/route.ts", "readiness-12345/short.py", "readiness-123456789/long.py",
            "readiness-123456x/normal.ts", "delivery-stats/index.ts", "delivery-12b/main.ts",
            "release-readiness-20261028/app.ts", "docs/delivery-12",
            "site-123456/short.ts", "site-abcdef0123456/long.ts", "site-abcdefg/main.ts",
            "website-84b69d16/index.ts", "docs/site-84b69d16", "site/ordinary.ts",
        ]
        for rel in archived + kept:
            self._write(rel, '{"dependencies":{"next":"15"}}' if rel.endswith("package.json") else "")
        self.assertEqual(self.mod._detect_stacks(self.root, archived + kept), ["generic"])
        for use_git in (False, True):
            if use_git:
                self._git("init", "-q", "-b", "main")
                self._commit()
            tracked, materialized, counts, used_git, _, _ = self.mod._walk_repo_files(self.root)
            self.assertEqual(used_git, use_git)
            self.assertEqual(tracked, sorted(kept))
            self.assertEqual(materialized, tracked)
            self.assertEqual(sum(counts.values()), len(kept))
            graph = json.loads(self._cli("graph", "--no-cache", "--json"))
            self.assertEqual(graph["stacks"], ["generic"])
            self.assertEqual(graph["stats"]["tracked_files"], len(kept))
            self.assertFalse(set(archived).intersection(graph["nodes"]["files"]))
            self.assertEqual({r["route"] for r in graph["nodes"]["routes"]}, {
                "/api/release-readiness", "/api/readiness", "/api/delivery",
            })
        self._write("next.config.js")
        self.assertEqual(self.mod._detect_stacks(self.root, archived + ["next.config.js"]), ["nextjs"])

    def test_reusable_workflow_host_diff_and_exit_policy(self):
        from textwrap import dedent

        def block(text, *keys):
            # Follow the workflow's indented blocks, including the literal Bash script.
            for key in keys:
                lines = text.splitlines()
                start = lines.index(key) + 1
                end = next((i for i in range(start, len(lines)) if lines[i].strip()
                            and not lines[i].startswith("  ")), len(lines))
                text = dedent("\n".join(lines[start:end]))
            return text

        workflow = TOOL_PATH.parents[2] / ".github/workflows/reusable-repo-map-check.yml"
        source = workflow.read_text(encoding="utf-8")
        mode = block(source, "on:", "workflow_call:", "inputs:", "enforce_mode:")
        self.assertIn("default: 'observe'", mode.splitlines())
        steps = block(source, "jobs:", "repo-map-pr-check:", "steps:")
        name, = [line for line in steps.splitlines() if line.startswith("- name:") and "diff-impact" in line]
        step = block(steps, name)
        self.assertIn("shell: bash", step.splitlines())
        script = block(step, "run: |")
        subprocess.run(["bash", "-n", "-c", script], check=True)
        self.assertIn('git diff --no-renames --name-only -z "$MERGE_BASE" HEAD -- > "$changed_files"', script)
        self.assertIn('git diff --no-renames --name-only -z "$BASE_REF..HEAD" -- > "$changed_files"', script)
        self.assertIn('"$GITHUB_WORKSPACE:/workspace:ro"', script)
        self.assertIn("diff-impact --files-from /out/changed-files.z --no-worktree-status --no-cache", script)
        self.assertNotIn("diff-impact --base", script)
        base = self._history()
        self._write("name\nwith space.txt")
        self._commit()
        # Diverge the base so the merge-base and tip-to-tip lists differ.
        self._git("switch", "-q", "base")
        self._write("only-on-base.txt")
        tip = self._commit()
        self._git("switch", "-q", "main")
        shallow = self.tmp / "shallow"
        self._git("clone", "-q", "--depth=1", "--no-single-branch", self.root.as_uri(), str(shallow))
        # Ambiguous path names must never be interpreted as revisions or pathspecs.
        self._write("HEAD")
        (shallow / f"{tip}..HEAD").touch()
        docker = self.tmp / "docker"
        docker.write_text(
            '#!/bin/bash\ncase "$*" in\n'
            '  *" diff-impact "*) echo "impact" > "$RUNNER_TEMP/fleet-pr-impact/diff-impact.md"; exit "$DI_RC";;\n'
            '  *) exit "$CHECK_RC";;\nesac\n'
        )
        docker.chmod(0o755)
        summary = self.tmp / "summary"
        changes = self.tmp / "fleet-pr-impact/changed-files.z"

        def run(cwd, sha=tip, check=0, impact=0, mode="observe", rc=0):
            summary.write_text("")
            env = dict(
                self.env, BASE_SHA=sha, CHECK_RC=str(check), DI_RC=str(impact), ENFORCE_MODE=mode,
                TOOLS_IMAGE="fixture", MAP_MODE="structural", MAP_TARGET="docs/map.md",
                PATH=f"{self.tmp}:{self.env['PATH']}", RUNNER_TEMP=str(self.tmp),
                GITHUB_STEP_SUMMARY=str(summary), GITHUB_WORKSPACE=str(cwd),
            )
            p = subprocess.run(["bash", "-c", script], cwd=cwd, env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(p.returncode, rc, (p.stdout, p.stderr))
            return p.stdout

        run(self.root)
        expected = b"after.txt\0before.txt\0name\nwith space.txt\0"
        self.assertEqual(changes.read_bytes(), expected)
        self.assertEqual(summary.read_text(), "impact\n")
        run(shallow)
        self.assertEqual(changes.read_bytes(), expected + b"only-on-base.txt\0")
        for bad in (base[:39], "A" * 40, base + ";", "HEAD"):
            run(self.root, sha=bad, rc=2)
        run(self.root, check=2, rc=2)
        run(self.root, check=3, rc=3)
        run(self.root, impact=2, rc=2)
        self.assertIn("::warning::", run(self.root, impact=3))
        self.assertEqual(summary.read_text(), "")
        self.assertIn("::warning::", run(self.root, sha="0" * 40))
        self.assertEqual(summary.read_text(), "")
        self.assertIn("::warning::", run(self.root, check=1))
        run(self.root, check=1, mode="enforce", rc=1)
        self.assertEqual(summary.read_text(), "impact\n")
        shim = self.tmp / "git"
        shim.write_text('#!/bin/sh\nif [ "$1" = merge-base ]; then exit 2; fi\nexit 0\n')
        shim.chmod(0o755)
        run(self.root, rc=2)
        self.assertEqual(summary.read_text(), "")


if __name__ == "__main__":
    unittest.main()
