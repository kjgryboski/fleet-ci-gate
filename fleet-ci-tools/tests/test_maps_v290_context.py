"""Optional four-plane inputs, verified consumer tests and duration-aware commands."""
from __future__ import annotations

import json
import os
import shlex
import subprocess
from unittest import mock

from test_maps_v250 import RepoCase, TOOL, maps


class ContextTests(RepoCase):
    path = "src/app/api/export/rules/route.ts"
    caller = "src/app/api/cron/sync-firm-rules/route.ts"
    route = "/api/export/rules"

    def setUp(self):
        super().setUp()
        self.state = self.home / "state"
        self.state.mkdir()
        self.write(self.path, "export function GET() { return Response.json([]) }")
        self.write("lib/run.ts", "export const run = true")
        self.commit()
        self.edge = {"caller_repo": "vaultdash", "caller_file": self.caller, "kind": "http",
                     "receiver_repo": "demo", "receiver_file": self.path, "route": self.route, "verified": True}
        self.fleet = {"contracts": {"http_contracts": [
            self.edge, dict(self.edge, verified=False, caller_repo="ignore"),
            dict(self.edge, caller_repo="demo", caller_file="lib/run.ts", receiver_repo="other"),
        ]}}
        self.graph_path = self.state / "fleet-graph.json"
        self.graph_path.write_text(json.dumps(self.fleet))

    def telemetry(self, *rows):
        path = self.state / "telemetry/demo-snapshots.jsonl"
        path.parent.mkdir(exist_ok=True)
        path.write_text("\n".join(json.dumps(row) for row in rows))
        return path

    def snapshot(self, hits, **options):
        return {"repo": "demo", "http_window_days": 1, "routes": [{"route": self.route, "hits": hits}], **options}

    def test_pack_diff_both_directions_and_mobile(self):
        self.fleet["contracts"]["mobile_contracts"] = [dict(self.edge, caller_repo="ios", caller_file="Sync.swift")]
        self.graph_path.write_text(json.dumps(self.fleet))
        expected = [{"repo": "ios", "file": "Sync.swift", "kind": "mobile", "target": self.route},
                    {"repo": "vaultdash", "file": self.caller, "kind": "http", "target": self.route}]
        pack = self.cli("pack", self.path, "--no-fsfs")
        self.assertEqual(pack["xrepo_callers"], expected)
        self.assertEqual(pack["budget_tokens"], 1500)
        self.assertEqual(pack["routes"][0]["traffic_band"], "unobserved")
        self.assertIsNone(pack["routes"][0]["prod_hits"])
        other = self.home / "other.json"
        self.graph_path.rename(other)
        self.assertFalse(self.cli("pack", self.path)["xrepo_callers"])
        for command in (("pack", "--files", self.path), ("diff-impact", "--files", self.path)):
            self.assertEqual(self.cli(*command, "--fleet-graph", str(other))["xrepo_callers"], expected)
        self.assertEqual(self.cli("pack", "lib/run.ts", "--fleet-graph", str(other))["xrepo_providers"],
                         [{"repo": "other", "file": self.path, "kind": "http", "target": self.route}])

    def test_telemetry_overlay_fresh_on_warm_index(self):
        prior = self.cli("risk-rank")
        self.assertEqual(prior["top"][0]["routes"][0]["traffic_band"], "unobserved")
        for hits, band in ((500, "hot"), (2, "warm"), (0, "cold")):
            self.telemetry(self.snapshot(hits), self.snapshot(1000, environment="staging"),
                           self.snapshot(1000, repo="other"), self.snapshot(True))
            pack = self.cli("pack", self.path)
            self.assertTrue(pack["cache_hit"])
            route = pack["routes"][0]
            self.assertEqual((route["prod_hits"], route["prod_window_days"], route["traffic_band"]), (hits, 1, band))
            rank = self.cli("risk-rank")
            self.assertTrue(rank["cache_hit"])
            self.assertEqual(rank["top"][0]["routes"][0]["traffic_band"], band)
            self.assertEqual("hot_untested" in rank["top"][0]["reasons"], band == "hot")
            self.assertEqual(rank["top"][0]["score"], prior["top"][0]["score"] + (20 if band == "hot" else 0))
            cold = self.cli("risk-rank", "--no-cache")
            self.assertEqual(rank["top"], cold["top"])
        absent = self.cli("risk-rank", "--telemetry-dir", str(self.home / "empty"))
        self.assertEqual(prior["top"], absent["top"])

    def test_heat_is_route_specific_and_counted_once(self):
        routes = [{"route": route, "file": self.path, "tested_by": []} for route in ("/a", "/b")]
        graph = {"repo": "demo", "nodes": {"files": {self.path: {"tested_by": ["other.test.ts"]}}, "routes": routes}}
        heat = {url: {"prod_hits": 100, "prod_window_days": 1, "traffic_band": "hot"} for url in ("/a", "/b")}
        self.assertEqual(maps._compute_risk_rank(graph, traffic=heat)["top"][0]["score"], 20)
        for route in routes:
            route["tested_by"] = ["api.test.ts"]
        self.assertFalse(maps._compute_risk_rank(graph, traffic=heat)["top"])

    def test_telemetry_windows_and_markdown(self):
        def bucket(a, b, count, stamp):
            return self.snapshot(count, http_bucket_start=f"2026-05-{a:02}T00:00:00Z",
                                 http_bucket_end=f"2026-05-{b:02}T00:00:00Z",
                                 collected_at=f"2026-05-{stamp:02}T00:00:00Z")

        path = self.telemetry(bucket(1, 3, 1000, 6), bucket(1, 3, 20, 4),
                              bucket(2, 4, 500, 8), bucket(3, 4, 20, 7), self.snapshot(999))
        heat = maps._route_traffic("demo", str(path.parent))
        self.assertEqual(heat[self.route], {"prod_hits": 1020, "prod_window_days": 3, "traffic_band": "hot"})
        md = subprocess.check_output([TOOL, "pack", self.path, "--root", self.root], text=True)
        self.assertIn("hot (1020 hits/3d)", md)
        self.assertIn("vaultdash:" + self.caller, md)
        self.assertLessEqual(len(md), 6000)

    def test_fsfs_top_three_paths_only_skip_and_timeout(self):
        paths = [f"docs/adr/decision-{i}.md" for i in range(4)]
        for path in paths + ["docs/other.md"]:
            self.write(path)
        index = self.home / "index"
        index.mkdir()
        rows = [{"path": p, "snippet": "private excerpt"} for p in
                ["../runbooks/out.md", "docs/other.md", paths[2], paths[2], str(self.root / paths[1]), *paths]]
        with mock.patch.dict(os.environ, {"CI": "", "GITHUB_ACTIONS": "", "FSFS_INDEX_DIR": str(index)}):
            with mock.patch.object(maps.shutil, "which", return_value="/usr/bin/fsfs"), \
                    mock.patch.object(maps.subprocess, "run", return_value=mock.Mock(
                        returncode=0, stdout=json.dumps({"hits": rows}).encode())) as run:
                self.assertEqual(maps._fsfs_docs(self.root, ["export rules"]), [paths[2], paths[1], paths[0]])
                self.assertEqual(run.call_args.kwargs["timeout"], 1.5)
                self.assertIn("--offline", run.call_args.args[0])
                run.side_effect = subprocess.TimeoutExpired("fsfs", 1.5)
                self.assertEqual(maps._fsfs_docs(self.root, ["rules"]), [])
                with mock.patch.dict(os.environ, {"CI": "1"}):
                    self.assertEqual(maps._fsfs_docs(self.root, ["rules"]), [])
                self.assertEqual(run.call_count, 2)
            exe = self.home / "fsfs"
            exe.write_text("#!/bin/sh\nprintf '%s' " + shlex.quote(json.dumps(rows)))
            exe.chmod(0o755)
            os.environ["PATH"] = str(self.home) + os.pathsep + os.environ["PATH"]
            pack = self.cli("pack", self.path)
            self.assertEqual(pack["fsfs_docs"], [paths[2], paths[1], paths[0]])
            self.assertNotIn("private excerpt", str(pack))
            self.assertFalse(self.cli("pack", self.path, "--no-fsfs")["fsfs_docs"])

    def test_fsfs_live_envelope_repo_discovery_and_query_boundary(self):
        path = "docs/adr/README.md"
        self.write(path)
        index = self.state / "fsfs-indexes/demo"
        index.mkdir(parents=True)
        (index / "marker").touch()
        (self.root / ".fsfs/index").mkdir(parents=True)
        hit = {"rank": 1, "path": path, "line": 7, "score": 0.016, "snippet": "private excerpt",
               "lexical_rank": 1, "in_both_sources": False}
        response = {"v": 1, "ts": "2026-12-30", "ok": True, "hits": [],
                    "data": {"query": "export rules", "hits": [hit]}}
        exe = self.home / "fsfs"
        exe.write_text("""#!/bin/sh
set -eu
test "$FSFS_CHECK_UPDATES" = 0
test "$FRANKENSEARCH_OFFLINE" = 1
while [ "$1" != "--index-dir" ]; do shift; done
test -f "$2/marker"
test "$3" = "--"
test "$4" = "--export rules"
printf '%s' """ + shlex.quote(json.dumps(response)))
        exe.chmod(0o755)
        with mock.patch.dict(os.environ, {"CI": "", "GITHUB_ACTIONS": "", "FSFS_INDEX_DIR": "",
                                         "PATH": str(self.home) + os.pathsep + os.environ["PATH"],
                                         "XDG_STATE_HOME": str(self.state)}):
            pack = json.loads(subprocess.check_output(
                [TOOL, "pack", "--root", self.root, "--json", "--", "--export", "rules"]))
            self.assertEqual(pack["fsfs_docs"], [path])
            self.assertIn(path, pack["governing_docs"])
            self.assertNotIn("private excerpt", json.dumps(pack))
            os.environ["FSFS_INDEX_DIR"] = str(self.root / ".fsfs/index")
            self.assertEqual(maps._fsfs_docs(self.root, ["--export", "rules"], "demo"), [])

    def test_fsfs_response_compatibility_and_incomplete_output(self):
        path = "docs/runbooks/job.md"
        self.write(path)
        rows = [{"path": path}]
        with mock.patch.dict(os.environ, {"CI": "", "GITHUB_ACTIONS": "", "FSFS_INDEX_DIR": str(self.state)}), \
                mock.patch.object(maps.shutil, "which", return_value="/usr/bin/fsfs"), \
                mock.patch.object(maps.subprocess, "run") as run:
            def docs():
                return maps._fsfs_docs(self.root, ["--query"], "demo")

            for response in (rows, {"hits": rows}, {"results": [{"file": path}]},
                             {"ok": True, "data": {"results": [{"doc_path": path}]}}):
                run.return_value = mock.Mock(returncode=0, stdout=json.dumps(response).encode())
                self.assertEqual(docs(), [path])
                self.assertEqual(run.call_args.args[0][-2:], ["--", "--query"])
            run.return_value = mock.Mock(returncode=0, stdout=json.dumps({"ok": False, "data": {"hits": rows}}).encode())
            self.assertEqual(docs(), [])
            complete = json.dumps({"v": 1, "ok": True, "data": {"hits": rows}}).encode()
            for raw in (None, complete[:-1], json.dumps(rows).encode()):
                run.side_effect = subprocess.TimeoutExpired("fsfs", 1.5, output=raw)
                self.assertEqual(docs(), [])
            run.side_effect = subprocess.TimeoutExpired("fsfs", 1.5, output=complete)
            self.assertEqual(docs(), [path])

    def test_fsfs_index_and_response_boundaries(self):
        index = self.state / "fsfs-indexes/demo"
        index.mkdir(parents=True)
        alias = self.home / "alias"
        alias.symlink_to(self.state, target_is_directory=True)
        with mock.patch.dict(os.environ, {"CI": "", "GITHUB_ACTIONS": "", "XDG_STATE_HOME": str(self.state),
                                         "XDG_DATA_HOME": str(self.home), "FSFS_INDEX_DIR": ""}), \
                mock.patch.object(maps.shutil, "which", return_value="/usr/bin/fsfs"), \
                mock.patch.object(maps.subprocess, "run") as run:
            for repo in (".", "..", "../demo", "nested/demo", "nested\\demo", "/demo"):
                self.assertEqual(maps._fsfs_docs(self.root, ["rules"], repo), [])
            with mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(alias)}):
                self.assertEqual(maps._fsfs_docs(self.root, ["rules"], "demo"), [])
            with mock.patch.dict(os.environ, {"FSFS_INDEX_DIR": str(alias)}):
                self.assertEqual(maps._fsfs_docs(self.root, ["rules"], "demo"), [])
            run.assert_not_called()
            for token in maps.CLEANROOM_TOKENS:
                with self.assertRaises(SystemExit) as error:
                    maps._fsfs_docs(self.root, ["rules"], token.upper())
                self.assertEqual(error.exception.code, 2)
                with mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(self.home / token)}), \
                        self.assertRaises(SystemExit) as error:
                    maps._fsfs_docs(self.root, ["rules"], "demo")
                self.assertEqual(error.exception.code, 2)
                run.return_value = mock.Mock(returncode=0, stdout=json.dumps(
                    {"v": 1, "ok": True, "data": {"hits": [{"path": f"docs/adr/{token}.md"}]}}).encode())
                with self.assertRaises(SystemExit) as error:
                    maps._fsfs_docs(self.root, ["rules"], "demo")
                self.assertEqual(error.exception.code, 2)

    def test_supabase_and_legacy_caller_tests(self):
        sha = "a" * 40
        remote = {"repo": "vaultdash", "git_head": sha, "schema_version": 1, "tool_version": maps.VERSION,
                  "incomplete": False, "nodes": {"files": {self.caller: {"tested_by": ["sync.test.ts"]}}}}
        self.assertIsNotNone(maps._ci_cache_save("vaultdash", sha, remote))
        self.fleet["contracts"]["xrepo_supabase"] = [
            dict(self.edge, table="public.firms", receiver_file="schema.sql",
                 receiver_files=["other.sql"], caller_tests=["db.test.ts"])]
        self.graph_path.write_text(json.dumps(self.fleet))
        for path, expected in ((self.path, "sync.test.ts"), ("other.sql", "db.test.ts"), ("firms", "db.test.ts")):
            result = self.cli("tests-for", path, "--cross-repo", "--max-slot-s", "5")
            peer, = result["cross_repo_tests"]
            self.assertEqual((peer["repo"], peer["files"]), ("vaultdash", [expected]))
            self.assertIn(expected, peer["sharded_cmds"][0])
        self.assertNotIn("cross_repo_tests", self.cli("tests-for", self.path))
        cmd = subprocess.check_output([TOOL, "tests-for", self.path, "--cross-repo", "--cmd", "--root", self.root],
                                      text=True)
        self.assertIn("(cd ../vaultdash && hz --time 2m ", cmd)

    def test_consumer_tests_use_physical_checkout_for_embedded_app(self):
        sha = "b" * 40
        app = "flywheel-control-ios"
        caller = app + "/Client.swift"
        case = app + "/Tests/ClientTests.swift"
        checkout = "flywheel-facility"
        remote = {"repo": checkout, "git_head": sha, "schema_version": 1, "tool_version": maps.VERSION,
                  "incomplete": False, "nodes": {"files": {caller: {"tested_by": [case]}}}}
        self.assertIsNotNone(maps._ci_cache_save(checkout, sha, remote))
        edge = dict(self.edge, kind="mobile", caller_repo=app, caller_checkout=checkout, caller_file=caller)
        fixture = {"contracts": {"mobile_contracts": [
            edge, dict(edge, caller_tests=["tests/sync.test.ts"]),
            dict(edge, caller_checkout="../invalid", caller_tests=["invalid.test.ts"]),
        ]}}
        self.graph_path.write_text(json.dumps(fixture))
        args = ["tests-for", self.path, "--cross-repo", "--max-slot-s", "5"]
        consumer, = self.cli(*args)["cross_repo_tests"]
        self.assertEqual(consumer["repo"], checkout)
        self.assertEqual(consumer["files"], [case, "tests/sync.test.ts"])
        cmd = subprocess.check_output([TOOL, *args, "--cmd", "--root", self.root], text=True)
        self.assertIn("(cd ../flywheel-facility && hz --time 2m ", cmd)
        self.assertNotIn("../flywheel-control-ios", cmd)
        # When the host checkout is the provider, the command runs in place.
        edge.update(caller_checkout="demo", caller_tests=["tests/internal.test.ts"])
        self.graph_path.write_text(json.dumps({"contracts": {"mobile_contracts": [edge]}}))
        cmd = subprocess.check_output([TOOL, *args, "--cmd", "--root", self.root], text=True)
        self.assertIn("tests/internal.test.ts", cmd)
        self.assertNotIn("cd ../", cmd)

    def test_shared_exports_match_only_their_subpath(self):
        self.write("package.json", json.dumps({"name": "@kj/vault-core", "exports": {
            ".": "./src/index.ts", "./util": "./src/util.ts"}}))
        self.write("src/index.ts", "export const main = 1;")
        self.write("src/util.ts", "export const util = 1;")
        self.commit()
        package = {"provider_repo": "vault-core", "consumers": {"vaultdash": [
            {"file": "src/x.ts", "spec": "@kj/vault-core/util", "tested_by": ["ux.test.ts"]},
            {"file": "src/y.ts", "spec": "@kj/vault-core", "tested_by": ["main.test.ts"]},
        ]}}
        self.graph_path.write_text(json.dumps({"contracts": {"shared_packages": {"@kj/vault-core": package}}}))
        result = self.cli("tests-for", "--files", "src/util.ts", "--cross-repo")
        self.assertEqual(result["cross_repo_tests"][0]["files"], ["ux.test.ts"])
        self.assertEqual(self.cli("pack", "src/index.ts")["xrepo_callers"][0]["file"], "src/y.ts")
        self.assertFalse(self.cli("tests-for", self.path, "--cross-repo")["cross_repo_tests"])

    def test_context_cleanroom_inputs(self):
        for tok in maps.CLEANROOM_TOKENS:
            self.graph_path.write_text(json.dumps({"contracts": {}, "nested": [{"name": tok.upper()}]}))
            self.cli("pack", self.path, rc=2)
            self.graph_path.write_text(json.dumps(self.fleet))
            self.telemetry(self.snapshot(1, extra=[tok]))
            self.cli("risk-rank", rc=2)
            self.cli("tests-for", self.path, "--timings", tok, "--max-slot-s", "6", rc=2)
            self.cli("diff-impact", "--files", self.path, "--fleet-graph", tok, rc=2)


class DurationTests(RepoCase):
    def test_duration_files_default_overrides_and_cmd(self):
        paths = [f"src/x{i}.test.ts" for i in range(4)]
        for path in paths:
            self.write(path, "import { shared } from './common'; console.log(shared)")
        self.write("src/common.ts", "export const shared = 1")
        self.commit()
        options = ["tests-for", "src/common.ts", "--max-slot-s", "6"]
        self.assertEqual(len(self.cli(*options)["sharded_cmds"]), 2)
        timings = self.home / "state/test-timings/demo.json"
        timings.parent.mkdir(parents=True, exist_ok=True)
        timings.write_text(json.dumps(dict(zip(paths, [6, 4, 2, 8]))))
        result = self.cli(*options)
        self.assertEqual([s["estimated_s"] for s in result["shards"]], [8, 6, 6])
        self.assertTrue(result["shards"][0]["over_budget"])
        self.assertEqual(result["shards"][2]["files"], paths[1:3])
        commands = subprocess.check_output([TOOL, *options, "--cmd", "--root", self.root], text=True)
        self.assertEqual(commands.splitlines(), result["sharded_cmds"])
        explicit = self.write("timings.json", json.dumps({"files": {p: 1 for p in paths}}))
        self.assertEqual(len(self.cli(*options, "--timings", str(explicit))["shards"]), 1)

    def test_quoted_uncapped_commands_and_indivisible_packages(self):
        paths = [f"tests/x {i}.test.ts" for i in range(20)] + ["e2e/test.ts", "go/a_test.go", "go/b_test.go"]
        result = {"repo": "demo", "affected_tests": paths}
        maps._shard_tests(result, self.root, 120, None)
        command, = result["sharded_cmds"]
        self.assertEqual(shlex.split(command)[-1].count(".test.ts"), 20)
        self.assertIn("playwright test", command)
        self.assertIn("go test ./go", command)
        maps._shard_tests(result, self.root, 3, None)
        self.assertIn(["go/a_test.go", "go/b_test.go"], [s["files"] for s in result["shards"]])
