#!/usr/bin/env python3
"""Unit tests for fleet-repo-map."""
from __future__ import annotations

import json
import os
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

    def test_version(self):
        r = self._run("--version")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), "fleet-repo-map 2.1.0")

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

    def test_version_is_1_0_1(self) -> None:
        r = self._run("--version")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("2.1.0", r.stdout)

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
            (root / "src/lib/huge.ts").write_text("export const x = '" + ("0" * (520 * 1024)) + "';\n", encoding="utf-8")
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
                'export const x = "' + ("a" * (530 * 1024)) + '";\n',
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


if __name__ == "__main__":
    unittest.main()
