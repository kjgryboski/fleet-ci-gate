"""End-to-end checks that exercise the packaged mapping commands together."""
from __future__ import annotations

import gzip
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


BIN = Path(__file__).resolve().parents[1] / "bin"


class MapCliTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.base = Path(td.name)
        self.root = self.base / "workspace"
        self.root.mkdir()
        self.env = dict(os.environ, XDG_RUNTIME_DIR=td.name, FLEET_REPO_MAP_STATE_DIR=str(self.base / "state"))

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)

    def commit(self):
        self.git("init", "-q", "-b", "fixture")
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=test@example.org", "commit", "-qm", "fixture")

    def cli(self, tool, *args):
        return subprocess.run([BIN / tool, *args], env=self.env, cwd=self.root, capture_output=True, timeout=30)

    def read_json(self, tool, *args):
        p = self.cli(tool, *args, "--json")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stderr, b"")
        obj = json.loads(p.stdout)
        self.assertFalse(obj.get("incomplete"), obj.get("errors") or obj.get("read_errors"))
        return obj

    def test_golden_maps_and_queries_are_byte_stable(self):
        files = {
            "README.md": "# Workspace\n",
            "package.json": '{"name":"@example/workspace","dependencies":{"next":"15","@supabase/supabase-js":"2"}}\n',
            "app/api/feed/route.ts": 'export function GET() { requireUser(); return db.rpc("read_feed"); }\n',
            "supabase/migrations/001.sql": (
                "CREATE TABLE public.items(id int);\n"
                "CREATE FUNCTION public.read_feed() RETURNS SETOF int LANGUAGE sql AS $$ SELECT id FROM public.items; $$;\n"
            ),
        }
        for rel, text in files.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        self.commit()
        tool = "fleet-repo-map"
        graph = self.read_json(tool, "graph", "--no-cache")
        parser = graph["stats"]["ts_parser"]
        self.assertIn(parser, ("typescript-ast", "regex-fallback"))
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.root, text=True).strip()
        self.assertEqual(graph["git_head"], head)
        cache = self.base / "state/ci-cache"
        cache.mkdir(mode=0o700, parents=True)
        artifact = cache / f"workspace-{head[:12]}.json.gz"
        artifact.write_bytes(gzip.compress(json.dumps(graph).encode()))
        artifact.chmod(0o600)

        structural = ("--mode", "structural", "--no-cache")
        self.assertTrue(self.read_json(tool, *structural, "--write")["ok"])
        cases = {
            "REPO-MAP.md": (*structural, "--stdout"),
            "diff-impact.md": ("diff-impact", "--files", "supabase/migrations/001.sql", "--no-cache", "--markdown"),
            "health.json": ("health", "--no-cache", "--json"),
            "fleet-graph.json": ("fleet-graph", "--json"),
        }
        for name, args in cases.items():
            expected = (Path(__file__).parent / "golden" / name).read_text(encoding="utf-8")
            expected = expected.replace("<head>", head[:12]).replace("<parser>", parser)
            for seed in ("0", "11"):
                with self.subTest(output=name, seed=seed):
                    self.env["PYTHONHASHSEED"] = seed
                    result = self.cli(tool, *args)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, b"")
                    self.assertEqual(result.stdout.decode("utf-8"), expected)
        first = self.cli(tool, *structural, "--check", "--json")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertTrue(json.loads(first.stdout)["ok"])
        second = self.cli(tool, *structural, "--check", "--json")
        self.assertEqual((second.returncode, second.stdout, second.stderr), (0, first.stdout, b""))

    def test_sql_commands_reject_missing_and_non_directory_roots(self):
        (self.root / "README.md").write_text("# Workspace\n")
        for cmd in ("dump", "status", "rebuild", "find", "rpc", "table"):
            args = ("items",) if cmd in ("find", "rpc", "table") else ()
            for path in ("missing", "README.md"):
                with self.subTest(cmd=cmd, path=path):
                    p = self.cli("sql-rpc-map", cmd, *args, "--root", path, "--json")
                    self.assertEqual(p.returncode, 1, p.stderr)
                    self.assertEqual(p.stdout, b"")
                    self.assertIn(b"--root", p.stderr)
                    self.assertIn(path.encode(), p.stderr)

    def test_invalid_arguments_suggest_flags_and_keep_exit_two(self):
        for tool, command in (("fleet-repo-map", "graph"), ("route-auth-map", "audit"), ("sql-rpc-map", "dump")):
            for mistake, hint in (((".",), b"--root PATH"), (("--rooot", "."), b"--root"), (("--jsno",), b"--json")):
                with self.subTest(tool=tool, mistake=mistake):
                    p = self.cli(tool, command, *mistake)
                    self.assertEqual(p.returncode, 2)
                    self.assertEqual(p.stdout, b"")
                    self.assertIn(hint, p.stderr.splitlines()[-1])
        p = self.cli("fleet-repo-map", "verify", "--json")
        self.assertEqual((p.returncode, p.stdout), (2, b""))
        self.assertIn(b"--check", p.stderr.splitlines()[-1])

    def test_gate_distinguishes_drift_unsafe_target_and_git_failure(self):
        (self.root / "README.md").write_text("demo\n")
        self.commit()
        args = ("--check", "--mode", "structural", "--no-cache", "--json")
        drift = self.cli("fleet-repo-map", *args)
        self.assertEqual((drift.returncode, drift.stderr), (1, b""))
        self.assertTrue(json.loads(drift.stdout)["missing_target"])
        unsafe = self.cli("fleet-repo-map", *args, "--target", "../outside.md")
        self.assertEqual((unsafe.returncode, unsafe.stdout), (2, b""))
        self.assertIn(b"target", unsafe.stderr)
        # A truncated index keeps repository discovery working but makes real ls-files fail.
        (self.root / ".git/index").write_bytes(b"truncated")
        failed = self.cli("fleet-repo-map", *args)
        self.assertEqual((failed.returncode, failed.stdout), (3, b""))
        self.assertIn(b"git ls-files", failed.stderr)

    def test_capabilities_list_real_commands_without_building_a_graph(self):
        tool = "fleet-repo-map"
        (self.root / "README.md").write_text("demo\n")
        self.commit()
        (self.root / ".git/index").write_bytes(b"truncated")
        cap = self.read_json(tool, "capabilities")
        self.assertEqual(cap, self.read_json(tool, "--root", ".", "capabilities"))
        self.assertEqual(cap["version"], self.cli(tool, "--version").stdout.decode().split()[-1])
        self.assertEqual(set(cap["commands"]), {
            "graph", "slice", "blast-radius", "diff-impact", "brief", "health", "hydrate",
            "fleet-graph", "fleet-impact", "overlay", "capabilities",
        })
        self.assertEqual(cap["map_actions"], ["--stdout", "--write", "--check"])
        self.assertEqual(set(cap["exit_codes"]), {"0", "1", "2", "3"})
        self.assertIn("--target", cap["exit_codes"]["2"])
        self.assertEqual(cap["clean_room"], {"exit_code": 2, "stdout": "empty", "stderr_contains": "refused"})
        help_text = b" ".join(self.cli(tool, "--help").stdout.split())
        self.assertIn(b"capabilities --json", help_text)
        self.assertIn(b"diff-impact", help_text)
        self.assertFalse((self.base / "state").exists())

    def test_method_guards_are_stable_across_hash_seeds_and_helper_depths(self):
        route = self.root / "app/api/report/route.ts"
        route.parent.mkdir(parents=True)
        route.write_text(
            "function primary(r) { return requireUser(r); }\n"
            "function secondary(r) { return requireOwner(r); }\n"
            "function third(r) { return requireAdmin(r); }\n"
            "function combined(r) { secondary(r); third(r); return primary(r); }\n"
            "export function GET(r) { third(r); primary(r); return secondary(r); }\n"
            "export function POST(r) { return combined(r); }\n"
        )
        self.commit()
        for seed in ("20", "21", "22", "23"):
            with self.subTest(seed=seed):
                self.env["PYTHONHASHSEED"] = seed
                row = self.read_json("route-auth-map", "audit", "--no-cache")["items"][0]
                for method in ("GET", "POST"):
                    self.assertEqual(row["method_auth"][method]["auth_guards"],
                                     ["requireUser", "requireOwner", "requireAdmin"])

    @unittest.skipUnless(os.name == "posix", "POSIX byte paths")
    def test_non_utf8_paths_round_trip_through_caches_and_dirty_diff(self):
        self.root = self.base / os.fsdecode(b"app-\xff")
        route = os.fsdecode(b"src/app/api/items-\xfe/route.ts")
        mig = os.fsdecode(b"supabase/migrations/001_items-\xfd.sql")
        for path in (route, mig):
            (self.root / path).parent.mkdir(parents=True)
        (self.root / route).write_bytes(b'// \xff\nexport function GET() { return db.from("items"); }\n')
        (self.root / mig).write_text("CREATE TABLE public.items(id int);")
        self.commit()

        for hit in (False, True):
            audit = self.read_json("route-auth-map", "audit")
            dump = self.read_json("sql-rpc-map", "dump")
            self.assertEqual(audit["cache_hit"], hit)
            self.assertEqual(dump["cache_hit"], hit)
            self.assertEqual(audit["items"][0]["file"], route)
            self.assertEqual(dump["tables"]["public.items"]["file"], mig)
        graph = self.read_json("fleet-repo-map", "graph", "--live")
        self.assertEqual(graph, self.read_json("fleet-repo-map", "graph", "--no-cache"))
        self.assertIn(route, graph["nodes"]["files"])
        (self.root / route).write_text("export function GET() { return null; }\n")
        summary = self.base / "summary.md"
        impact = self.read_json("fleet-repo-map", "diff-impact", "--base", "HEAD", "--live",
                                "--step-summary", summary)
        self.assertEqual([entry["file"] for entry in impact["changed_files"]], [route])
        self.assertEqual(impact["impacted_routes"][0]["file"], route)
        self.assertIn(r"items-\udcfe", summary.read_text(encoding="utf-8"))
        for option in ("--write", "--check"):
            self.assertTrue(self.read_json("fleet-repo-map", "--mode", "structural", option)["ok"])
        doc = self.root / "docs/generated/REPO-MAP.md"
        self.assertIn(r"app-\udcff", doc.read_text(encoding="utf-8"))
