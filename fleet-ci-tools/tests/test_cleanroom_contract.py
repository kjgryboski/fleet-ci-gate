"""Shared clean-room contract acceptance tests across all 3 standalone analyzers."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

BIN_DIR = Path(__file__).resolve().parent.parent / "bin"
FRM = BIN_DIR / "fleet-repo-map"
RAM = BIN_DIR / "route-auth-map"
SRM = BIN_DIR / "sql-rpc-map"


def _run(tool: Path, args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    for k in list(env):
        if k.startswith(("GIT_", "TSGO_LSP_")) or k == "FLYWHEEL_BEAD":
            env.pop(k, None)
    env.pop("ROUTE_AUTH_MAP_NO_CACHE", None)
    env.pop("SQL_RPC_MAP_NO_CACHE", None)
    if extra_env:
        env.update(extra_env)
    return subprocess.run([str(tool), *args], env=env, capture_output=True, text=True, timeout=30)


def _init_git(repo: Path) -> None:
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)


class TestCleanroomContract(unittest.TestCase):
    def test_committed_git_symlink_to_cleanroom_refused(self):
        with tempfile.TemporaryDirectory() as td:
            ext_cr = Path(td) / "ledgercheck" / "secret.txt"
            ext_cr.parent.mkdir(parents=True)
            ext_cr.write_text("secret\n", encoding="utf-8")

            repo = Path(td) / "generic-repo"
            repo.mkdir()
            _init_git(repo)
            (repo / "README.md").write_text("# Generic\n", encoding="utf-8")
            (repo / "link_to_secret").symlink_to(ext_cr)
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

            r = _run(FRM, ["--root", str(repo), "--json", "--no-cache"])
            self.assertEqual(r.returncode, 2, r.stderr)

    def test_non_origin_upstream_remote_refused_by_all_three(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "multi-remote"
            repo.mkdir()
            _init_git(repo)
            (repo / "README.md").write_text("# Ok\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "remote", "add", "origin", "https://github.com/org/benign.git"],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(repo), "remote", "add", "upstream", "https://github.com/org/fliff-kalshi-tracker.git"],
                check=True,
            )
            self.assertEqual(_run(FRM, ["--root", str(repo), "--json", "--no-cache"]).returncode, 2)
            self.assertEqual(_run(RAM, ["audit", "--root", str(repo), "--json", "--no-cache"]).returncode, 2)
            self.assertEqual(_run(SRM, ["status", "--root", str(repo), "--json", "--no-cache"]).returncode, 2)

    def test_env_var_prefixes_refused_by_all_three(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "env-repo"
            repo.mkdir()
            (repo / "README.md").write_text("# Ok\n", encoding="utf-8")
            for k, v in (
                ("GIT_CONFIG_GLOBAL", "/tmp/ledgercheck/gitconfig"),
                ("TSGO_LSP_CUSTOM", "/tmp/lcui/custom"),
            ):
                self.assertEqual(
                    _run(FRM, ["--root", str(repo), "--json", "--no-cache"], {k: v}).returncode,
                    2,
                    f"FRM missed {k}",
                )
                self.assertEqual(
                    _run(RAM, ["audit", "--root", str(repo), "--json", "--no-cache"], {k: v}).returncode,
                    2,
                    f"RAM missed {k}",
                )
                self.assertEqual(
                    _run(SRM, ["status", "--root", str(repo), "--json", "--no-cache"], {k: v}).returncode,
                    2,
                    f"SRM missed {k}",
                )

    def test_symlinks_behind_discovery_filters_refused(self):
        with tempfile.TemporaryDirectory() as td:
            ext_cr_dir = Path(td) / "ledgercheck"
            ext_cr_dir.mkdir()
            ext_cr_file = ext_cr_dir / "x.txt"
            ext_cr_file.write_text("x\n", encoding="utf-8")

            # route-auth-map: symlinked *.test.ts, symlinked node_modules, symlinked readme.md
            r_repo = Path(td) / "ram-filt"
            (r_repo / "src/app/api/ok").mkdir(parents=True)
            (r_repo / "src/app/api/ok/route.ts").write_text(
                "export async function GET() { return Response.json({ ok: true }); }\n",
                encoding="utf-8",
            )
            # Benign non-cleanroom symlinked .md and node_modules must keep incomplete=False
            benign_dir = Path(td) / "benign-nm"
            benign_dir.mkdir()
            benign_md = Path(td) / "benign.md"
            benign_md.write_text("hi\n", encoding="utf-8")
            (r_repo / "src/app/node_modules").symlink_to(benign_dir)
            (r_repo / "src/app/api/ok/readme.md").symlink_to(benign_md)
            r_ok = _run(RAM, ["audit", "--root", str(r_repo), "--json", "--no-cache"])
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertFalse(json.loads(r_ok.stdout)["incomplete"])
            (r_repo / "src/app/node_modules").unlink()
            (r_repo / "src/app/api/ok/readme.md").unlink()

            for rel, tgt in (
                ("src/app/api/ok/foo.test.ts", ext_cr_file),
                ("src/app/node_modules", ext_cr_dir),
                ("src/app/api/ok/readme.md", ext_cr_file),
            ):
                p = r_repo / rel
                p.symlink_to(tgt)
                self.assertEqual(
                    _run(RAM, ["audit", "--root", str(r_repo), "--json", "--no-cache"]).returncode,
                    2,
                    f"RAM missed {rel}",
                )
                p.unlink()

            # sql-rpc-map: symlinked *.down.sql, symlinked packages/migrate/seed/01.sql, symlinked notes.txt
            s_repo = Path(td) / "srm-filt"
            (s_repo / "supabase/migrations").mkdir(parents=True)
            (s_repo / "supabase/migrations/20260101_init.sql").write_text(
                "CREATE TABLE public.items (id int);\n", encoding="utf-8"
            )
            (s_repo / "packages/migrate/seed").mkdir(parents=True)
            for rel, tgt in (
                ("supabase/migrations/20260101_x.down.sql", ext_cr_file),
                ("packages/migrate/seed/01.sql", ext_cr_file),
                ("supabase/migrations/notes.txt", ext_cr_file),
            ):
                p = s_repo / rel
                p.symlink_to(tgt)
                self.assertEqual(
                    _run(SRM, ["status", "--root", str(s_repo), "--json", "--no-cache"]).returncode,
                    2,
                    f"SRM missed {rel}",
                )
                p.unlink()

            # fleet-repo-map non-git: symlinked node_modules -> clean-room
            f_repo = Path(td) / "frm-nongit"
            f_repo.mkdir()
            (f_repo / "README.md").write_text("# Ok\n", encoding="utf-8")
            (f_repo / "node_modules").symlink_to(ext_cr_dir)
            self.assertEqual(_run(FRM, ["--root", str(f_repo), "--json", "--no-cache"]).returncode, 2)

    def test_route_auth_map_delegation_filters_excluded_target(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "deleg-app"
            (repo / "src/app/api/pub").mkdir(parents=True)
            (repo / "src/app/api/pub/route.ts").write_text(
                """
export { GET } from '../ledgercheck-sync/route';
export async function POST(req: Request) {
  await requireUser(req);
  return Response.json({ ok: true });
}
""",
                encoding="utf-8",
            )
            (repo / "src/app/api/ledgercheck-sync").mkdir(parents=True)
            (repo / "src/app/api/ledgercheck-sync/route.ts").write_text(
                "export async function GET(req: Request) { await requireAdmin(req); return Response.json({}); }\n",
                encoding="utf-8",
            )
            r = _run(RAM, ["audit", "--root", str(repo), "--json", "--no-cache"])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn("ledgercheck", r.stdout.lower())
            items = json.loads(r.stdout)["items"]
            self.assertEqual(len(items), 1)
            it = items[0]
            self.assertNotIn("delegates_to", it)
            self.assertNotIn("delegated_from", it)
            self.assertEqual(it["method_auth"]["GET"]["auth_class"], "public-or-unclassified")
            self.assertTrue(it["has_unguarded_method"])

    def test_sql_rpc_map_caller_search_excludes_cleanroom_paths(self):
        if not shutil.which("rg"):
            self.skipTest("ripgrep (rg) not installed on PATH")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "sql-callers"
            (repo / "supabase/migrations").mkdir(parents=True)
            (repo / "supabase/migrations/20260101_init.sql").write_text(
                """
CREATE TABLE public.items (id int primary key);
CREATE FUNCTION public.do_work() RETURNS void LANGUAGE sql AS $$ SELECT 1; $$;
""",
                encoding="utf-8",
            )
            (repo / "src/lib").mkdir(parents=True)
            (repo / "src/lib/ok.ts").write_text(
                """
export async function run(sb: any) {
  await sb.rpc('do_work');
  return sb.from('items').select('*');
}
""",
                encoding="utf-8",
            )
            (repo / "src/lib/ledgercheck-consumer").mkdir(parents=True)
            (repo / "src/lib/ledgercheck-consumer/actions.ts").write_text(
                """
export async function bad(sb: any) {
  await sb.rpc('do_work');
  return sb.from('items').select('*');
}
""",
                encoding="utf-8",
            )
            r_rpc = _run(SRM, ["rpc", "do_work", "--root", str(repo), "--json", "--no-cache"])
            self.assertEqual(r_rpc.returncode, 0, r_rpc.stderr)
            self.assertNotIn("ledgercheck", r_rpc.stdout.lower())
            rpc_callers = [c["file"] for c in json.loads(r_rpc.stdout)["ts_callers"]]
            self.assertEqual(rpc_callers, ["src/lib/ok.ts"])

            r_tbl = _run(SRM, ["table", "items", "--root", str(repo), "--json", "--no-cache"])
            self.assertEqual(r_tbl.returncode, 0, r_tbl.stderr)
            self.assertNotIn("ledgercheck", r_tbl.stdout.lower())
            tbl_callers = [c["file"] for c in json.loads(r_tbl.stdout)["ts_callers"]]
            self.assertEqual(tbl_callers, ["src/lib/ok.ts"])


    def test_route_auth_map_v3_invalidates_stale_v2_delegation_cache(self):
        with tempfile.TemporaryDirectory() as td:
            xdg = Path(td) / "xdg"
            xdg.mkdir()
            repo = Path(td) / "deleg-cache-app"
            (repo / "src/app/api/pub").mkdir(parents=True)
            (repo / "src/app/api/pub/route.ts").write_text(
                """
export { GET } from '../ledgercheck-sync/route';
export async function POST(req: Request) {
  await requireUser(req);
  return Response.json({ ok: true });
}
""",
                encoding="utf-8",
            )
            env_xdg = {"XDG_RUNTIME_DIR": str(xdg)}
            # First run builds the current cache so we can locate its exact key.
            r1 = _run(RAM, ["audit", "--root", str(repo), "--json"], env_xdg)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            cfiles = list((xdg / "route-auth-map").glob("*.json"))
            self.assertEqual(len(cfiles), 1)
            payload = json.loads(cfiles[0].read_text(encoding="utf-8"))
            self.assertEqual(payload["version"], 9)
            # Overwrite with stale v2 payload containing excluded delegation target
            payload["version"] = 2
            payload["entries"][0]["delegates_to"] = ["src/app/api/ledgercheck-sync/route"]
            payload["entries"][0]["delegated_from"] = ["src/app/api/ledgercheck-sync/route:GET"]
            cfiles[0].write_text(json.dumps(payload), encoding="utf-8")

            # The default run must reject v2 and rebuild the current cache.
            r2 = _run(RAM, ["audit", "--root", str(repo), "--json"], env_xdg)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertNotIn("ledgercheck", r2.stdout.lower())
            rebuilt = json.loads(cfiles[0].read_text(encoding="utf-8"))
            self.assertEqual(rebuilt["version"], 9)
            self.assertFalse(json.loads(r2.stdout)["cache_hit"])

            # Pre-workspace (v6), pre-reexport-fix (v7) and pre-AST (v8) caches must be invalidated too.
            for stale_ver in (6, 7, 8):
                rebuilt["version"] = stale_ver
                cfiles[0].write_text(json.dumps(rebuilt), encoding="utf-8")
                r3 = _run(RAM, ["audit", "--root", str(repo), "--json"], env_xdg)
                self.assertEqual(r3.returncode, 0, r3.stderr)
                self.assertFalse(json.loads(r3.stdout)["cache_hit"])
                self.assertEqual(json.loads(cfiles[0].read_text(encoding="utf-8"))["version"], 9)

    def test_sql_rpc_map_benign_excluded_dir_symlink_keeps_complete_under_strict(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "mig-excl-sym"
            (repo / "packages/migrate").mkdir(parents=True)
            (repo / "packages/migrate/001_init.sql").write_text(
                "CREATE TABLE public.items (id int);\n", encoding="utf-8"
            )
            benign = Path(td) / "benign-rollback"
            benign.mkdir()
            rb = repo / "packages/migrate/rollback"
            rb.symlink_to(benign)

            r_ok = _run(
                SRM,
                ["status", "--root", str(repo), "--json", "--no-cache"],
                {"SQL_RPC_MAP_STRICT_CONTAINMENT": "1"},
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertFalse(json.loads(r_ok.stdout)["incomplete"])

            r_frm = _run(FRM, ["--root", str(repo), "--json", "--no-cache"])
            self.assertEqual(r_frm.returncode, 0, r_frm.stderr)

            # Replacing target with clean-room dir MUST exit 2
            ext_cr = Path(td) / "ledgercheck" / "rb"
            ext_cr.mkdir(parents=True)
            rb.unlink()
            rb.symlink_to(ext_cr)
            r_bad = _run(
                SRM,
                ["status", "--root", str(repo), "--json", "--no-cache"],
                {"SQL_RPC_MAP_STRICT_CONTAINMENT": "1"},
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stderr)

    def test_sql_rpc_map_standalone_dangling_migration_root_symlink_refused(self):
        with tempfile.TemporaryDirectory() as td:
            # 1. Dangling supabase/migrations symlink -> clean-room path
            repo1 = Path(td) / "dang1"
            (repo1 / "supabase").mkdir(parents=True)
            (repo1 / "supabase/migrations").symlink_to("/nonexistent/ledgercheck/migrations")
            r1 = _run(SRM, ["status", "--root", str(repo1), "--json", "--no-cache"])
            self.assertEqual(r1.returncode, 2, r1.stderr)

            # 2. Dangling parent supabase symlink -> clean-room path
            repo2 = Path(td) / "dang2"
            repo2.mkdir()
            (repo2 / "supabase").symlink_to("/nonexistent/lcui/sub")
            r2 = _run(SRM, ["status", "--root", str(repo2), "--json", "--no-cache"])
            self.assertEqual(r2.returncode, 2, r2.stderr)

    def test_sql_rpc_map_nested_benign_parent_and_cleanroom_child_symlink_refused(self):
        with tempfile.TemporaryDirectory() as td:
            supa_real = Path(td) / "supa_real"
            supa_real.mkdir()
            (supa_real / "functions").symlink_to("/nonexistent/ledgercheck/fn")

            repo = Path(td) / "nested-sym"
            (repo / "db/migrations").mkdir(parents=True)
            (repo / "db/migrations/001_init.sql").write_text(
                "CREATE TABLE public.items (id int);\n"
                "CREATE FUNCTION public.do_work() RETURNS void LANGUAGE sql AS $$ SELECT 1; $$;\n",
                encoding="utf-8",
            )
            (repo / "supabase").symlink_to(supa_real)

            # 1. With benign supabase -> supa_real and dangling functions -> clean-room:
            #    BOTH rpc and table MUST exit 2 (never break after first benign symlink).
            r_rpc = _run(SRM, ["rpc", "do_work", "--root", str(repo), "--json", "--no-cache"])
            self.assertEqual(r_rpc.returncode, 2, r_rpc.stderr)
            r_tbl = _run(SRM, ["table", "items", "--root", str(repo), "--json", "--no-cache"])
            self.assertEqual(r_tbl.returncode, 2, r_tbl.stderr)

            # 2. Same for supabase/migrations -> clean-room behind benign supabase parent:
            #    BOTH standalone AND strict status MUST exit 2.
            (supa_real / "functions").unlink()
            (supa_real / "migrations").symlink_to("/nonexistent/lcui/migrations")
            r_st = _run(SRM, ["status", "--root", str(repo), "--json", "--no-cache"])
            self.assertEqual(r_st.returncode, 2, r_st.stderr)
            r_st_strict = _run(
                SRM,
                ["status", "--root", str(repo), "--json", "--no-cache"],
                {"SQL_RPC_MAP_STRICT_CONTAINMENT": "1"},
            )
            self.assertEqual(r_st_strict.returncode, 2, r_st_strict.stderr)


    def test_v23_health_subcommand_refuses_cleanroom(self) -> None:
        r_lc = _run(FRM, ["health", "--root", "/tmp/ledgercheck", "--no-cache"])
        self.assertEqual(r_lc.returncode, 2, r_lc.stderr)
        r_fk = _run(FRM, ["health", "--root", "/tmp/fliff-kalshi-tracker", "--no-cache"])
        self.assertEqual(r_fk.returncode, 2, r_fk.stderr)

if __name__ == "__main__":
    unittest.main()
