"""End-to-end checks that exercise the packaged mapping commands together."""
from __future__ import annotations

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
