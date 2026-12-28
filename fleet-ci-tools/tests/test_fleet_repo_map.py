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
        self.assertEqual(r.stdout.strip(), "fleet-repo-map 1.0.1")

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
            self.assertFalse(payload["incomplete"])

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
        self.assertIn("1.0.1", r.stdout)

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

if __name__ == "__main__":
    unittest.main()
