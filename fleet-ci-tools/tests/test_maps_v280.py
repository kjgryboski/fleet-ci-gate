"""Round 5 runtime windows, origin-bound calls and verified fleet contracts."""
from __future__ import annotations

import contextlib
import io
import json
import sqlite3
import subprocess
from unittest import mock

from test_maps_v250 import RepoCase, TOOL, maps


class RuntimeWindows(RepoCase):
    start = "2026-01-01T00:00:00Z"
    end = "2026-03-02T00:00:00Z"  # exactly sixty days
    graph = {"repo": "demo", "nodes": {
        "sql_tables": {"public.widgets": {}},
        "sql_rpcs": {"public.summarize()": {}},
        "routes": [{"route": "/api/widgets"}, {"route": "/api/no-data"}],
    }}
    counters = {"tables": [{"name": "widgets", "seq_scan": 0}],
                "rpcs": [{"name": "public.summarize()", "calls": 0}],
                "routes": [{"route": "/api/widgets", "requests": 0}]}
    snapshot = {"window_mode": "snapshot_diff", "window_start": start, "collected_at": end,
                "stats_reset_stable": True, "stats_reset": None, "snapshot_count": 2}

    def overlay(self, data, **flags):
        path = self.write("telemetry.json", json.dumps(data))
        result = maps._compute_runtime_overlay({**self.graph, **flags}, path, min_window_days=60)
        self.assertTrue(result["ok"], result)
        return result

    def test_snapshot_never_reset_and_implicit_mode(self):
        for window in (self.snapshot, {"window_start": self.start, "collected_at": self.end,
                                      "stats_reset_stable": True, "stats_reset": self.start}):
            result = self.overlay({**self.counters, **window})
            self.assertTrue(result["window_sufficient"] and result["route_window_sufficient"])
            self.assertEqual(result["window_days"], 60)
            self.assertEqual(result["window_mode"], "snapshot_diff")
            self.assertEqual(result["window_start"], self.start)
            self.assertEqual(result["stats_reset"], window["stats_reset"])
            self.assertIs(result["stats_reset_stable"], True)
            self.assertIsNone(result["warning"])
            self.assertEqual(result["dead_table_candidates"], ["public.widgets"])
            self.assertEqual(result["dead_rpc_candidates"], ["public.summarize()"])
            self.assertEqual(result["zero_hit_routes"], ["/api/widgets"])
            self.assertEqual(result["counts"]["unobserved_routes"], 1)

    def test_invalid_snapshot_fails_closed_before_rounding(self):
        for key, values in {
            "stats_reset_stable": (False, None, 1),
            "snapshot_count": (None, False, 1, -1, 2.5, "2"),
            "window_start": (None, "invalid", self.end, "2027-01-01T00:00:00Z"),
            "collected_at": ("invalid", "2026-03-01T23:59:59.999999Z"),
            "stats_reset": ("invalid", "2026-01-01T00:00:01Z"),
        }.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    result = self.overlay({**self.counters, **self.snapshot, key: value})
                    self.assertFalse(result["window_sufficient"] or result["route_window_sufficient"])
                    self.assertTrue(result["warning"])
                    self.assertFalse(result["dead_table_candidates"] or result["dead_rpc_candidates"]
                                     or result["zero_hit_routes"])
                    if key == "stats_reset" and value != "invalid":
                        self.assertIn("stats_reset occurred after window_start", result["warning"])

    def test_database_and_http_windows_are_independent(self):
        data = {**self.snapshot, **self.counters}
        for bad in (True, -1, 59.99, "60", None, float("inf"), float("nan")):
            with self.subTest(bad=bad):
                result = self.overlay({**data, "http_window_days": bad})
                self.assertTrue(result["window_sufficient"])
                self.assertTrue(result["dead_table_candidates"])
                self.assertFalse(result["route_window_sufficient"] or result["zero_hit_routes"])
        data.update(http_window_days=60.5)
        result = self.overlay({**data, "stats_reset_stable": False})
        self.assertFalse(result["window_sufficient"] or result["dead_table_candidates"])
        self.assertEqual(result["zero_hit_routes"], ["/api/widgets"])
        for flags in ({"sparse": {"tracked_files": 4}}, {"incomplete": True}):
            result = self.overlay(data, **flags)
            self.assertFalse(result["window_sufficient"] or result["route_window_sufficient"])

    def test_overlapping_buckets_block_only_http_verdicts(self):
        data = {**self.snapshot, **self.counters, "http_overlap_conflict": True}
        for window in ({}, {"http_window_days": 90}):
            result = self.overlay({**data, **window})
            self.assertTrue(result["window_sufficient"])
            self.assertFalse(result["route_window_sufficient"] or result["zero_hit_routes"])
            self.assertIn("http_overlap_conflict: overlapping HTTP buckets cannot be summed safely",
                          result["warning"])

    def test_http_only_cli_and_unobserved_database(self):
        data = {"window_mode": "http_only", "routes": self.counters["routes"]}
        for days in (60, 30):
            result = self.overlay({**data, "http_window_days": days})
            self.assertFalse(result["window_sufficient"])
            self.assertEqual(result["http_window_days"], days)
            self.assertEqual(result["route_window_sufficient"], days == 60)
            self.assertEqual(result["zero_hit_routes"], ["/api/widgets"] if days == 60 else [])
            self.assertEqual(result["counts"]["unobserved_tables"], 1)
            self.assertEqual(result["counts"]["unobserved_rpcs"], 1)
            self.assertNotIn("stats_reset", result["warning"] or "")
        path = self.write("http.json", json.dumps({**data, "http_window_days": 60}))
        self.write("app/api/widgets/route.ts", "export function GET() { return 1; }")
        self.commit()
        cli = self.cli("overlay", "--telemetry", str(path), "--min-window-days", "60", "--no-cache")
        self.assertTrue(cli["route_window_sufficient"])
        self.assertIsNone(cli["stats_reset"])
        self.assertEqual(cli["zero_hit_routes"], ["/api/widgets"])

    def test_legacy_reset_clock_and_safelisting(self):
        data = {**self.counters, "collected_at": self.end, "stats_reset": self.start}
        result = self.overlay(data)
        self.assertTrue(result["window_sufficient"] and result["route_window_sufficient"])
        self.assertIsNone(result["window_start"])
        self.assertIsNone(result["http_window_days"])
        result = self.overlay({**data, "stats_reset": None})
        self.assertFalse(result["window_sufficient"] or result["route_window_sufficient"])
        path = self.write("safe.json", json.dumps({**data, "http_window_days": 60}))
        result = maps._compute_runtime_overlay(self.graph, path, extra_safelist=["widgets"])
        self.assertFalse(result["zero_hit_routes"] or result["dead_table_candidates"])


PROP = "https://propvault.co"
FACILITY = "https://flywheel-vm-metal.tail51371a.ts.net/facility-api"
GRANDMA = "https://macbook-pro-3.tail51371a.ts.net/gtv/"
FACTORY = """import {createClient} from '@supabase/supabase-js';
export function createPV() {
  const url = process.env.PROPVAULT_SUPABASE_URL;
  return createClient(url, key);
}
"""
READER = """import {createPV as connect} from "./client";
const pv = connect();
pv.from("firms");
supabase.from("local");
pv.from("account_tiers"); pv.from("firms");
"""


class OriginBoundCalls(RepoCase):
    def graph(self):
        graph, hit = maps.build_repo_graph(self.root, no_cache=True)
        self.assertFalse(hit)
        self.assertFalse(graph["incomplete"], graph["errors"])
        return graph

    def test_polyglot_anchored_calls_and_complete_endpoint_fallback(self):
        self.write("sync.ts", """
            const DEFAULT_EXPORT_URL = 'https://propvault.co/api/export/rules?key=private';
            let endpoint: URL;
            try { endpoint = new URL(process.env.PROPVAULT_EXPORT_URL || DEFAULT_EXPORT_URL); }
            catch { throw Error("bad URL"); }
            fetch(endpoint.toString(), {method: 'GET'});
            fetch('/api/health');
        """)
        self.write("app.tsx", 'axios.post(`${process.env.KJ_BRAIN_URL}/api/jobs/${jobId}`, data);')
        self.write("daemon.js", """
            const base = process.env.KOMPLEX_API_URL || 'http://localhost:4030';
            fetch(`${base}/api/agent/snapshot`, {method: "POST"});
        """)
        self.write("service.mjs", 'fetch(new URL("/api/check", process.env.VAULTDASH_EXPORT_ORIGIN));')
        self.write("monitor.py", """
import os, requests
base = os.getenv("FACILITY_URL")
requests.get(f"{base}/facility-api/api/missions/{mission}/decision?source=hidden")
requests.post("https://macbook-pro-3.tail51371a.ts.net/gtv/api/session")
def unrelated(base):
    requests.get(f"{base}/api/health")
""")
        self.write("connector.ps1", 'Invoke-RestMethod -Method Post -Uri "$env:OPS_STEWARD_URL/api/connector/events"')
        self.write("main.go", """package main
func check() {
    base := os.Getenv("PROPVAULT_EXPORT_URL")
    http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/rules", nil)
}
""")
        self.commit()
        calls = self.graph()["nodes"]["external_http_calls"]
        self.assertCountEqual([(c["file"], c["target_service"], c["path"], c.get("method")) for c in calls], [
            ("sync.ts", "propvault", "/api/export/rules", "GET"),
            ("app.tsx", "kj-brain", "/api/jobs/[param]", "POST"),
            ("daemon.js", "komplex", "/api/agent/snapshot", "POST"),
            ("service.mjs", "vaultdash", "/api/check", "GET"),
            ("monitor.py", "flywheel-facility", "/api/missions/[param]/decision", "GET"),
            ("monitor.py", "grandma-tv", "/api/session", "POST"),
            ("connector.ps1", "ops-steward", "/api/connector/events", "POST"),
            ("main.go", "propvault", "/api/rules", "GET"),
        ])
        self.assertTrue(all(c["kind"] == "http" for c in calls))
        self.assertNotRegex(json.dumps(calls), r"https?://|private|hidden|localhost")

    def test_localhost_fallback_with_path_keeps_fleet_env_anchor(self):
        self.write("daemon.ts", """
            const base = process.env.KOMPLEX_API_URL || "http://localhost:4030/v1";
            fetch(base + "/api/agent/snapshot");
        """)
        self.commit()
        graph = self.graph()
        self.assertEqual(graph["stats"]["ts_parser"], "typescript-ast")
        self.assertEqual(graph["nodes"]["external_http_calls"], [
            call("komplex", "/api/agent/snapshot", "daemon.ts", method="GET"),
        ])

    def test_python_literal_cannot_forge_env_marker(self):
        self.write("source.py", r'''
requests.get("\x00env:PROPVAULT_EXPORT_URL/api/forged")
requests.get(f"\x00env:PROPVAULT_EXPORT_URL/api/forged/{name}")
requests.get(os.environ["PROPVAULT_EXPORT_URL"] + "/api/real")
''')
        self.commit()
        self.assertEqual(self.graph()["nodes"]["external_http_calls"], [
            call("propvault", "/api/real", "source.py", method="GET"),
        ])

    def test_swift_reassignment_binds_each_call_to_its_current_origin(self):
        self.write("Switch.swift", f"""
            func sync() {{
                var base = URL(string: "{GRANDMA}")!
                let session = base.appendingPathComponent("api/session")
                base = FlywheelConfig.workerOrigin
                let worker = base.appendingPathComponent("api/worker")
                base = URL(string: "{FACILITY}")!
                let snapshot = URL(string: "api/snapshot", relativeTo: base)
            }}
        """)
        self.commit()
        self.assertCountEqual(self.graph()["nodes"]["external_http_calls"], [
            call("grandma-tv", "/api/session", "Switch.swift", "mobile"),
            call("flywheel-facility", "/api/snapshot", "Switch.swift", "mobile"),
        ])

    def test_same_file_has_unanchored_and_third_party_urls(self):
        self.write("client.ts", """
            const known = 'https://propvault.co';
            const key = process.env.PROPVAULT_KEY;
            const OTHER = process.env.NOT_PROPVAULT_URL;
            fetch('/api/health'); fetch(OTHER + '/api/health');
            fetch('https://finnhub.io/api/v1/quote');
            fetch('http://localhost:11434/api/generate');
            fetch('https://api.anthropic.com/v1/messages');
            fetch('https://propvault.co.invalid/api/health');
            fetch('https://propvault.co@invalid.example/api/health');
            fetch('https://stranger.example/?url=https://propvault.co/api/health');
            fetch('https://flywheel-vm-metal.tail51371a.ts.net:8443/facility-api/api/health');
            fetch('https://macbook-pro-3.tail51371a.ts.net/gtv-other/api/health');
            fetch('https://propvault.co/../api/health');
            // fetch('https://propvault.co/api/health');
            const example = "fetch('https://propvault.co/api/health')";
            function other(known) { return fetch(known + '/api/health'); }
            fetch(known + '/api/rules');
        """)
        self.commit()
        calls = self.graph()["nodes"]["external_http_calls"]
        self.assertEqual([(c["target_service"], c["path"]) for c in calls], [("propvault", "/api/rules")])

    def test_source_boundaries_and_bounded_deterministic_projection(self):
        call = 'fetch("https://propvault.co/api/hidden");'
        for rel in ("test", "tests", "__tests__", "src/test", "src/e2e", "fixtures", "src/fixtures",
                    "docs", "docs/archive", "archives", "delivery-13", "readiness-20261010", "site-123abcd"):
            self.write(rel + "/case.js", call)
        for rel in ("a.test.ts", "b.spec.js", "c.test.client.ts", "test_example.py", "d_test.go", "e.d.ts"):
            self.write(rel, call)
        self.write("large.js", call + "//" + "é" * (128 * 1024))
        self.write("main.js", "\n".join(f'fetch("{PROP}/api/visible/{n:03}");' for n in range(201, -1, -1))
                   + f'\nfetch("{PROP}/api/visible/001");')
        self.commit()
        calls = self.graph()["nodes"]["external_http_calls"]
        self.assertEqual(len(calls), 200)
        self.assertEqual([c["path"] for c in calls], [f"/api/visible/{n:03}" for n in range(200)])

    def test_swift_mount_and_connector_local_links(self):
        swift = "flywheel-control-ios/FacilitySecurity.swift"
        script = "scripts/ai-capacity-web-connector.ps1"
        self.write("Config.swift", f"""
            struct FacilityConfig {{ static let defaultOrigin = URL(string: "{FACILITY}")! }}
            struct FlywheelConfig {{
                static let workerOrigin = URL(string: "https://kj-flywheel-sms-relay.kj-1d4.workers.dev")!
                static let voiceOrigin = URL(string: "https://flywheel-vm-metal.tail51371a.ts.net:8443")!
            }}
        """)
        self.write(swift, """
            struct FacilityAPI {
                let base = FacilityConfig.defaultOrigin
                func read() {
                    let request = base.appendingPathComponent("api").appendingPathComponent("snapshot")
                }
            }
            struct Worker {
                let base = FlywheelConfig.workerOrigin
                let wrong = base.appendingPathComponent("api/health")
                let nope = FlywheelConfig.voiceOrigin.appendingPathComponent("api/status")
            }
        """)
        self.write("Session.swift", f'let base = URL(string: "{GRANDMA}")!\n'
                   'let request = base.appendingPathComponent("api/session")')
        self.write(script, 'Send-Event -Path "/api/connector/events"')
        self.write("facility/src/http/server.ts", """
            app.get('/api/snapshot', snapshot);
            app.get('/api/health', health);
            app.get('/api/status', status);
            app.post('/api/connector/events', receive);
        """)
        self.commit()
        nodes = self.graph()["nodes"]
        self.assertCountEqual(nodes["external_http_calls"], [
            {"kind": "mobile", "target_service": "flywheel-facility", "file": swift, "path": "/api/snapshot"},
            {"kind": "mobile", "target_service": "grandma-tv", "file": "Session.swift", "path": "/api/session"},
        ])
        by_route = {r["route"]: r.get("ui_callers", []) for r in nodes["routes"]}
        for file, path in ((swift, "/api/snapshot"), (script, "/api/connector/events")):
            self.assertEqual(nodes["files"][file]["calls_routes"], [path])
            self.assertEqual(by_route[path], [file])
        self.assertFalse(by_route["/api/health"] or by_route["/api/status"])

    def test_scoped_supabase_client_and_direct_importers(self):
        self.write("client.ts", FACTORY)
        self.write("reader.ts", READER + """
            function local(pv) { pv.from('not_remote'); }
            function shadow() { const pv = supabase; pv.from('also_local'); }
        """)
        self.write("local.ts", 'const pv = createClient(process.env.SUPABASE_URL, key); pv.from("ignore");')
        self.write("same.ts", """
            const pv = createClient(process.env.PROPVAULT_SUPABASE_URL, key);
            pv.from("rule_changes"); supabase.from("private"); pv.from(nonliteral);
        """)
        self.write("tests/reader.ts", READER.replace("./client", "../client"))
        self.commit()
        calls = self.graph()["nodes"]["external_http_calls"]
        self.assertEqual(calls, [
            {"kind": "xrepo-supabase", "file": "reader.ts", "target_service": "propvault",
             "tables": ["account_tiers", "firms"]},
            {"kind": "xrepo-supabase", "file": "same.ts", "target_service": "propvault",
             "tables": ["rule_changes"]},
        ])

    def test_same_name_in_sibling_methods_is_not_an_origin(self):
        self.write("Client.swift", f"""
            struct FacilityConfig {{ static let defaultOrigin = URL(string: "{FACILITY}")! }}
            struct Client {{
                func worker(origin: URL = FlywheelConfig.workerOrigin) {{
                    let url = origin.appendingPathComponent("api/worker")
                }}
                func voice(origin: URL = FlywheelConfig.voiceOrigin) {{
                    let url = origin.appendingPathComponent("api/voice")
                }}
                func choose(origin: URL) {{
                    let url = origin.appendingPathComponent("api/unknown")
                }}
                func use(origin: URL = FacilityConfig.defaultOrigin) {{
                    let url = origin.appendingPathComponent("api/metrics")
                }}
            }}
        """)
        self.write("agent.go", """
            package agent
            func read() {
                base := os.Getenv("KJ_BRAIN_URL")
                http.Get(fmt.Sprintf("%s/api/users/%d", base, id))
            }
            func unrelated(base string) { http.Get(base + "/api/other") }
        """)
        self.write("client.js", """
            const origin = "https://propvault.co";
            function external() { fetch(origin + "/api/rules"); }
            function local(origin) { fetch(origin + "/api/local"); }
        """)
        self.commit()
        with mock.patch.object(maps, "_resolve_ts_runtime_trusted", return_value=None):
            calls = self.graph()["nodes"]["external_http_calls"]
        self.assertCountEqual([(c["target_service"], c["path"]) for c in calls], [
            ("propvault", "/api/rules"), ("flywheel-facility", "/api/metrics"),
            ("kj-brain", "/api/users/[param]"),
        ])

    def test_client_reassignment_and_namespace_import(self):
        self.write("client.ts", FACTORY)
        self.write("reader.ts", """
            import * as remote from "./client";
            let db = remote.createPV();
            db.from("firms");
            db = supabase;
            db.from("unrelated");
        """)
        self.commit()
        self.assertEqual(self.graph()["nodes"]["external_http_calls"], [
            {"file": "reader.ts", "kind": "xrepo-supabase", "target_service": "propvault",
             "tables": ["firms"]},
        ])

    def test_without_typescript_simple_explicit_bindings_only(self):
        self.write("client.js", 'export const pv = createClient(process.env.PROPVAULT_SUPABASE_URL, key);')
        self.write("factory.ts", FACTORY)
        self.write("reader.js", """
            import {pv as remote} from "./client";
            import {createPV} from "./factory";
            remote.from("firms"); supabase.from("local");
            const db = createPV();
            db.from("tiers"); db = supabase; db.from("unrelated");
            function local(remote) { remote.from("private"); }
            const example = 'remote.from("example")';
            fetch(new URL("/api/export/rules", "https://propvault.co"));
            fetch("/api/health");
        """)
        self.commit()
        with mock.patch.object(maps, "_resolve_ts_runtime_trusted", return_value=None):
            graph = self.graph()
        self.assertEqual(graph["stats"]["ts_parser"], "regex-fallback")
        self.assertEqual(graph["nodes"]["external_http_calls"], [
            {"kind": "http", "target_service": "propvault", "file": "reader.js", "path": "/api/export/rules"},
            {"kind": "xrepo-supabase", "target_service": "propvault", "file": "reader.js", "tables": ["firms", "tiers"]},
        ])

    def test_path_only_dispatch_needs_method_evidence_from_the_called_handler(self):
        self.write("src/server.js", """
            function createApp() {
            function handleSession(req, res, url) {
                if (req.method === 'DELETE') return remove(res);
                if (req.method !== 'POST') return json(res, 405);
                return create(res);
            }
            function unknown(req) { return fallback(req); }
            function dispatch(req, res, url) {
                if (url.pathname === '/api/session') return handleSession(req, res, url);
                if (url.pathname === '/api/no-handler') return unknown(req);
                if (url.pathname === '/api/unrelated') return handleSession(other, res, url);
            }
            }
        """)
        self.commit()
        routes = self.graph()["nodes"]["routes"]
        self.assertEqual([(r["route"], r["methods"]) for r in routes], [("/api/session", ["DELETE", "POST"])])


class CallCacheParity(RepoCase):
    def assert_parity(self, *, incremental=True):
        live = self.cli("graph", "--live")
        cold = self.cli("graph", "--no-cache")
        self.assertEqual(bool(live.get("incremental_overlay")), incremental)
        for key in ("nodes", "analysis", "stats"):
            self.assertEqual(live[key], cold[key])
        self.assertEqual(self.cli("graph", "--live")["nodes"], cold["nodes"])
        fp = "7" * 64
        key = maps._index_key(live, fp)
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            maps._populate_index(db, key, fp, live, "stamp")
            indexed = maps._indexed_graph(db, key, fp, "slice", self.sha, "stamp")
            self.assertEqual(indexed["nodes"]["external_http_calls"], cold["nodes"]["external_http_calls"])
        return cold["nodes"]["external_http_calls"]

    def check_ps1_transition(self, before, after):
        source = 'Invoke-RestMethod "$env:OPS_STEWARD_URL/api/events"'
        for name in before | after:
            self.write(name, source if name in before else 'Write-Host "idle"')
        base = self.seed()
        self.assertEqual(set(base["nodes"]["files"]), before)
        for name in before | after:
            self.write(name, source if name in after else 'Write-Host "idle"')
        self.assert_parity()
        live = self.cli("graph", "--live")
        indexed = set(live["nodes"]["files"])
        unindexed = set(live["analysis"]["unindexed"])
        self.assertEqual(indexed, after)
        self.assertEqual(unindexed, before - after)
        self.assertEqual(len(indexed | unindexed), live["stats"]["tracked_files"])

    def test_modified_powershell_becomes_indexed(self):
        self.check_ps1_transition(set(), {"scripts/sync.ps1"})

    def test_modified_powershell_becomes_unindexed(self):
        self.check_ps1_transition({"scripts/sync.ps1"}, set())

    def test_modified_powershell_swaps_membership_without_changing_count(self):
        self.check_ps1_transition({"scripts/sync.ps1"}, {"scripts/other.ps1"})

    def test_dirty_factory_reprojects_existing_importers(self):
        self.write("client.ts", FACTORY)
        self.write("reader.ts", READER)
        self.write("stay.py", 'requests.get("https://propvault.co/api/stay")')
        self.assertEqual(len(self.seed()["nodes"]["external_http_calls"]), 2)
        self.write("client.ts", FACTORY.replace("PROPVAULT_", "KJ_BRAIN_"))
        calls = self.assert_parity()
        self.assertEqual([(c["file"], c["target_service"]) for c in calls],
                         [("reader.ts", "kj-brain"), ("stay.py", "propvault")])
        self.write("client.ts", FACTORY.replace("PROPVAULT_", ""))
        self.assertEqual([c["file"] for c in self.assert_parity()], ["stay.py"])
        (self.root / "client.ts").unlink()
        self.assertEqual([c["file"] for c in self.assert_parity()], ["stay.py"])

    def test_dirty_rename_delete_and_new_links_have_no_stale_calls(self):
        self.write("a.ts", 'fetch("https://propvault.co/api/old")')
        self.write("stale.py", 'requests.get("https://propvault.co/api/stale")')
        self.write("stay.js", 'fetch("https://propvault.co/api/stay")')
        self.seed()
        self.git("mv", "a.ts", "b.ts")
        self.write("b.ts", 'fetch(process.env.FACILITY_URL + "/api/new")')
        (self.root / "stale.py").unlink()
        self.write("events.ps1", 'Invoke-RestMethod "$env:OPS_STEWARD_URL/api/events"')
        self.git("add", "events.ps1")
        calls = self.assert_parity()
        self.assertEqual([(c["file"], c["path"]) for c in calls],
                         [("b.ts", "/api/new"), ("events.ps1", "/api/events"), ("stay.js", "/api/stay")])

    def test_capped_base_rebuilds_to_promote_hidden_call(self):
        self.write("first.py", 'requests.get("https://propvault.co/api/first")')
        self.write("rest.py", "\n".join(f'requests.get("{PROP}/api/v/{n:03}")' for n in range(200)))
        self.assertEqual(len(self.seed()["nodes"]["external_http_calls"]), 200)
        self.write("first.py", "pass")
        calls = self.assert_parity(incremental=False)
        self.assertEqual(len(calls), 200)
        self.assertEqual(calls[-1]["path"], "/api/v/199")


def route(path, file="server.ts", *methods):
    return {"kind": "http-route", "route": path, "file": file, "methods": list(methods)}


def call(target, path, file="call.ts", kind="http", **extra):
    return {"kind": kind, "target_service": target, "file": file, "path": path, **extra}


class HydratedCase(RepoCase):
    sha = "b" * 40

    def save(self, name, *, nodes=None, **fields):
        graph = {"repo": name, "git_head": self.sha, "schema_version": 1, "tool_version": maps.VERSION,
                 "incomplete": False, "nodes": nodes or {}, **fields}
        path = maps._ci_cache_save(name, self.sha, graph)
        self.assertIsNotNone(path)
        return path

    def admin(self, *args, refused=False):
        result = subprocess.run([TOOL, *args, "--json"], cwd=self.root, capture_output=True, timeout=20)
        if refused:
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn(b"refused", result.stderr)
            self.assertEqual(result.stdout, b"")
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)


class FleetContracts(HydratedCase):
    def test_schema_one_rollout_is_fleet_only(self):
        self.assertEqual((maps.TOOL_VERSION, maps.LIVE_CACHE_VERSION, maps.GRAPH_SCHEMA_VERSION), ("2.9.0", 11, 1))
        for minor in range(2, 11):
            self.save(f"series-{minor}", tool_version=f"2.{minor}.7")
        for i, fields in enumerate((
            {"schema_version": 2}, {"schema_version": True}, {"tool_version": "3.3.0"},
            {"tool_version": "2.8.bad"}, {"tool_version": " 2.8.0"}, {"tool_version": "2.7"},
            {"incomplete": True}, {"sparse": {"tracked_files": 1}},
        )):
            self.save(f"invalid-{i}", **fields)
        self.assertEqual(set(self.admin("fleet-graph")["repos"]), {f"series-{n}" for n in range(3, 10)})
        for minor in range(2, 11):
            with self.subTest(minor=minor):
                self.assertEqual(maps._ci_cache_load(f"series-{minor}", self.sha) is not None, minor == 9)
        self.assertEqual(set(maps._load_all_hydrated_graphs(only_repo="series-3")), {"series-3"})

    def test_fleet_graph_and_impact_in_both_directions(self):
        self.save("vaultdash", nodes={
            "files": {"src/sync.ts": {"exports": ["syncRules"]}},
            "external_http_calls": [
                call("propvault", "/api/export/rules", "src/sync.ts", method="GET"),
                {"kind": "xrepo-supabase", "target_service": "propvault", "file": "src/db.ts", "tables": ["firms"]},
            ],
        })
        self.save("propvault", tool_version="2.3.1", nodes={
            "routes": [route("/api/export/rules", "api/rules.ts", "GET"), route("/webhook/stripe")],
            "sql_tables": {"public.firms": {"file": "schema.sql", "sql_files": ["schema.sql", "more.sql"]}},
        })
        self.save("grandma-tv-ios", nodes={"external_http_calls": [
            call("grandma-tv", "/gtv/api/session", "Session.swift", "mobile"),
        ]})
        self.save("grandma-tv", nodes={"routes": [route("/api/session")]})
        self.save("flywheel-control-ios", nodes={"external_http_calls": [
            call("flywheel-facility", "/api/missions/[param]", "Security.swift", "mobile"),
        ]})
        self.save("flywheel-facility", nodes={
            "routes": [{**route("/facility-api/api/missions/{id}"), "handler_files": ["handlers.ts"]}],
            "external_http_calls": [call("flywheel-facility", "/api/missions/42", "Embedded.swift", "mobile")],
        })
        self.save("komplex-agent-daemon", nodes={"external_http_calls": [call("komplex", "/api/agent/snapshot")]})
        for name in ("komplex", "komplex-v2"):
            self.save(name, nodes={"routes": [route("/api/agent/snapshot")]})
        md = self.home / "FLEET-CONTRACT-GRAPH.md"
        contracts = self.admin("fleet-graph", "--markdown-out", md)["contracts"]
        for key, count in (("http_contracts", 1), ("mobile_contracts", 2), ("xrepo_supabase", 1)):
            self.assertEqual(len(contracts[key]), count)
            self.assertTrue(all(e["verified"] is True for e in contracts[key]))
        self.assertEqual(contracts["xrepo_supabase"][0]["table"], "public.firms")
        self.assertEqual(contracts["external_webhooks"][0]["provider"], "stripe")
        diagnostic, = contracts["unverified_or_external_http"]
        self.assertEqual((diagnostic["receiver_repo"], diagnostic["reason"], diagnostic["verified"]),
                         ("komplex", "external_target", False))
        for title in ("HTTP Contracts", "Mobile Contracts", "Cross-Repo Supabase", "External Webhooks",
                      "Unverified or External Calls"):
            self.assertIn("## " + title, md.read_text())

        for query, side, peer, key in (
            ("propvault:/api/export/rules", "consumers", "vaultdash", "http_contracts"),
            ("vaultdash:syncRules", "providers", "propvault", "http_contracts"),
            ("propvault:more.sql", "consumers", "vaultdash", "xrepo_supabase"),
            ("propvault:firms", "consumers", "vaultdash", "xrepo_supabase"),
            ("vaultdash:src/db.ts", "providers", "propvault", "xrepo_supabase"),
            ("grandma-tv-ios:Session.swift", "providers", "grandma-tv", "mobile_contracts"),
            ("grandma-tv:server.ts", "consumers", "grandma-tv-ios", "mobile_contracts"),
            ("flywheel-facility:handlers.ts", "consumers", "flywheel-control-ios", "mobile_contracts"),
            ("flywheel-control-ios:/api/missions/:id", "providers", "flywheel-facility", "mobile_contracts"),
        ):
            with self.subTest(query=query):
                result = self.admin("fleet-impact", query)
                self.assertEqual(set(result["cross_repo_" + side]), {peer})
                self.assertEqual(len(result["contracts"][key]), 1)
        for query in ("komplex-agent-daemon:call.ts", "komplex:server.ts", "komplex-v2:server.ts"):
            result = self.admin("fleet-impact", query)
            self.assertFalse(result["cross_repo_consumers"] or result["cross_repo_providers"])
            self.assertFalse(any(result["contracts"].values()))

    def test_method_ambiguity_static_precedence_and_inactive_tables(self):
        self.save("caller", nodes={"external_http_calls": [
            call("propvault", "/api/items/static", method="GET"),
            call("propvault", "/api/items/42", method="GET"),
            call("propvault", "/api/items/static", method="POST"),
            call("propvault", "/api/missing"),
            call("propvault", "/api/dupe"),
            call("grandma-tv", "/api/session"),
            call("unlisted", "/api/other"),
            {"kind": "xrepo-supabase", "target_service": "propvault", "file": "db.ts",
             "tables": ["absent", "hidden", "removed", "ambiguous", "sqlite.local"]},
        ]})
        self.save("propvault", nodes={
            "routes": [route("/api/items/[key]", "dynamic.ts"), route("/api/items/static", "fixed.ts", "GET"),
                       route("/api/dupe", "first.ts"), route("/api/dupe", "second.ts"),
                       {**route("/api/missing"), "kind": "mcp-tool"}],
            "sql_tables": {"public.hidden": {"defined": False}, "public.removed": {"dropped": True},
                           "a.ambiguous": {}, "b.ambiguous": {}, "sqlite.local": {"dialect": "sqlite"}},
        })
        contracts = self.admin("fleet-graph")["contracts"]
        self.assertCountEqual([r["receiver_file"] for r in contracts["http_contracts"]], ["fixed.ts", "dynamic.ts"])
        self.assertFalse(contracts["xrepo_supabase"])
        self.assertCountEqual([r["reason"] for r in contracts["unverified_or_external_http"]], [
            "method_mismatch", "route_unmatched", "ambiguous_route", "receiver_missing", "unknown_service",
            "table_unmatched", "table_unmatched", "table_unmatched", "ambiguous_table", "table_unmatched",
        ])
        self.assertFalse(self.admin("fleet-impact", "propvault:removed")["cross_repo_consumers"])

    def test_inbound_webhook_provider_boundaries(self):
        names = "stripe clerk resend twilio github sentry plaid usdc stream".split()
        self.save("receiver", nodes={"routes": [
            *[route("/api/webhooks/" + name) for name in names],
            route("/webhook/stripeish"), route("/events/twilio"), route("/api/webhooks/streaming"),
        ]})
        result = self.admin("fleet-graph")
        self.assertCountEqual([row["provider"] for row in result["contracts"]["external_webhooks"]], names)
        impact = self.admin("fleet-impact", "receiver:/api/webhooks/twilio")
        self.assertEqual([r["provider"] for r in impact["contracts"]["external_webhooks"]], ["twilio"])
        self.assertFalse(impact["cross_repo_consumers"])


class CleanRoomBoundaries(HydratedCase):
    def test_connector_route_refuses_cleanroom_before_output(self):
        for token in maps.CLEANROOM_TOKENS:
            with self.subTest(token=token):
                self.write("scripts/ai-capacity-web-connector.ps1",
                           f'Send-Event -Path "/api/connector/{token}"')
                self.commit()
                self.cli("graph", "--no-cache", rc=2)

    def test_every_command_refuses_all_tokens_before_help_or_output(self):
        for token in maps.CLEANROOM_TOKENS:
            for cmd in ("", *maps.SUBCOMMANDS):
                with self.subTest(cmd=cmd or "map", token=token):
                    args = [cmd] if cmd else []
                    self.admin(*args, "--help", "--root", str(self.home / ("prefix-" + token.upper())), refused=True)
            self.admin("--version", "--target", token, refused=True)
            self.admin("fleet-impact", "repo:/api/" + token.upper(), refused=True)
            self.admin("fleet-graph", "--markdown-out", str(self.home / token), refused=True)

    def test_explicit_paths_and_decoded_external_json(self):
        for token in maps.CLEANROOM_TOKENS:
            bad = self.home / token
            bad.mkdir()
            link = self.home / ("alias-" + str(len(token)))
            link.symlink_to(bad, target_is_directory=True)
            self.admin("fleet-graph", "--output", link / "out.json", refused=True)
            self.assertFalse((bad / "out.json").exists())
            telemetry = self.write("in.json", json.dumps({"routes": [{"route": "/api/" + token.upper()}]}))
            self.cli("overlay", "--telemetry", str(telemetry), "--no-cache", rc=2)
            key = r"\u%04x" % ord(token[0]) + token[1:]
            topology = self.write("inventory.json", '{"nested":[{"' + key + '":true}]}')
            self.admin("fleet-graph", "--topology", topology, refused=True)

    def test_excluded_explicit_url_fails_before_query_stripping(self):
        self.write("request.ts")
        self.commit()
        for token in maps.CLEANROOM_TOKENS:
            self.write("request.ts", f'fetch("{PROP}/api/report?target={token.upper()}")')
            self.cli("graph", "--no-cache", rc=2)

    def test_passive_pruned_import_cannot_leak_into_overlay_or_symbol_facts(self):
        token = maps.CLEANROOM_TOKENS[0]
        self.write("src/adapter.ts", f"""
            import {{ build }} from "./{token}-consumer/api";
            export function {token}Adapter() {{ return build(); }}
            export const visible = 1;
        """)
        self.write("src/use.ts", f'import {{{token}Adapter}} from "./adapter"; export const read = {token}Adapter;')
        graph = self.seed()
        self.assertIn("visible", graph["nodes"]["files"]["src/adapter.ts"]["exports"])
        self.assertNotIn(token, json.dumps(graph).lower())
        self.assertIn("demo", self.admin("fleet-graph")["repos"])

    def test_registry_keys_hosts_and_prefixes_are_checked(self):
        for token in maps.CLEANROOM_TOKENS:
            for entry in ({token: {}}, {"ok": {"hosts": ("url." + token,)}},
                          {"ok": {"env_prefixes": [token.upper()]}}, {"ok": {"mount_prefix": "/" + token}}):
                with mock.patch.dict(maps.FLEET_SERVICE_REGISTRY, entry), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as raised:
                        maps._build_fleet_graph(hydrated_graphs={})
                    self.assertEqual(raised.exception.code, 2)

    def test_hydrated_strings_checked_even_past_cap_or_on_diagnostic_edges(self):
        for token in maps.CLEANROOM_TOKENS:
            for bad in (
                call(token, "/api/health"),
                call("komplex", "/api/" + token),
                call("propvault", "/api/export/rules", "src/" + token + "/a.ts"),
                {"kind": "xrepo-supabase", "target_service": "propvault", "file": "a.ts", "tables": [token]},
                {token: "unused"},
            ):
                with self.subTest(bad=bad):
                    self.save("source", nodes={"external_http_calls": [{}] * 200 + [bad]})
                    self.admin("fleet-graph", refused=True)
                    self.admin("fleet-impact", "source:a.ts", refused=True)
            self.save("source", nodes={"routes": [route("/webhooks/" + token)]})
            self.admin("fleet-graph", refused=True)
        path = self.save("source")
        path.rename(path.with_name(maps.CLEANROOM_TOKENS[1] + "-" + self.sha[:12] + ".json.gz"))
        self.admin("fleet-graph", refused=True)

    def test_legacy_pre_280_hydrated_passive_export_symbol_pruned_while_contracts_refused(self):
        token = maps.CLEANROOM_TOKENS[0]
        # Legacy 2.4.1 hydrated graph (predating V2.8.0 passive export pruning) with an internal export symbol
        self.save(
            "vaultdash",
            tool_version="2.4.1",
            nodes={
                "files": {
                    "src/lib/recon.ts": {
                        "exports": ["ReconSchema", f"{token.upper()}_EXPORT_SCHEMA_VERSION"],
                        "external_pkg_imports": [],
                        "imported_by": [],
                        "tested_by": [],
                    }
                },
                "routes": [],
                "external_http_calls": [],
                "sql_tables": {},
                "sql_rpcs": {},
                "workflows": [],
            },
        )
        out = self.root / "fg-legacy.json"
        md = self.root / "fg-legacy.md"
        self.admin("fleet-graph", "--output", out, "--markdown-out", md)
        self.assertNotIn(token, out.read_text(encoding="utf-8").lower())
        self.assertNotIn(token, md.read_text(encoding="utf-8").lower())
        # Legacy 2.4.1 graph with a clean-room token in routes or external_http_calls MUST still refuse (exit 2)
        self.save("vaultdash", tool_version="2.4.1", nodes={"routes": [route("/webhooks/" + token)]})
        self.admin("fleet-graph", refused=True)

    def test_sqlite_rejects_excluded_nested_strings(self):
        self.write("a.py", 'requests.get("https://propvault.co/api/ok")')
        graph = self.seed()
        fp = "a" * 64
        key = maps._index_key(graph, fp)
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            maps._populate_index(db, key, fp, graph, "stamp")
            value = json.dumps([{"tables": list(maps.CLEANROOM_TOKENS)}])
            db.execute("UPDATE meta SET value=? WHERE key='external_http_calls_json'", (value,))
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                maps._indexed_graph(db, key, fp, "slice", self.sha, "stamp")
            self.assertEqual(raised.exception.code, 2)
