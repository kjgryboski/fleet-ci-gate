"""Names-only environment references, validation and audit across graph sources."""
from __future__ import annotations

import contextlib
import json
import sqlite3
import subprocess

from test_maps_v250 import RepoCase, TOOL, maps


class EnvironmentNames(RepoCase):
    def test_references_by_language_are_static_sorted_and_value_free(self):
        self.write("src/client.ts", r"""
            const a = process.env.PUBLIC_API ?? "default-sentinel";
            const b = process.env["JS_BRACKET"] || process.env.PUBLIC_API;
            process.env.WRITE_ONLY = "assignment-sentinel";
            const c = process.env[dynamic] || process.env['DYN_' + suffix];
            const d = process.env.AB || process.env.MixedCase || process.env._PRIVATE;
            const e = process.env['DASH-KEY'] || process.env["X.Y"] || process.env.ABC$bad;
            const f = "process.env.QUOTED";
            // process.env.COMMENTED_OUT
            /* process.env.IN_BLOCK */
            const g = `prefix-${process.env.INTERPOLATED}-process.env.IGNORED`;
        """)
        self.write("src/module.mjs", "void process.env [ 'PUBLIC_API' ]; void process.env.P2_0;")
        self.write("src/ops.go", r'''
            package ops
            import "os"
            func read() string { return os.Getenv("GO_HOME") + os.Getenv(`GO_RAW`) }
            // os.Getenv("COMMENTED")
            var fake = `os.Getenv("EXAMPLE")`
        ''')
        self.write("tools/compare.py", '''
import os
a = os.environ.get("PY_GET", "default-sentinel")
b = os.environ["PY_ITEM"] or os.getenv("PUBLIC_API")
os.environ["WRITE_ONLY"] = "assignment-sentinel"
c = os.environ.get(f"PY_{b}")
d = other.environ.get("OTHER")
e = "os.getenv('QUOTE')"
''')
        self.write("src/worker.rs", '''
            fn load() { std::env::var("RUST_KEY"); env::var("SECOND_KEY"); }
            // std::env::var("NOPE")
            let s = r#"std::env::var("EXAMPLE")"#;
        ''')
        self.write("App.swift", '''
            let token = ProcessInfo.processInfo.environment["MOBILE_KEY"] ?? "default-sentinel"
            let secondary = getenv("ALT_MOBILE")
            // getenv("REMOVED")
        ''')
        self.write("tools/config.ps1", r'''
            $a = $env:PS_NAME
            Write-Host "using $ENV:PUBLIC_API" # $env:SKIP
            Write-Host '$env:LITERAL'
            $env:WRITE_ONLY = "assignment-sentinel"
            <# $env:HIDDEN #>
        ''')
        self.write("notes.md", "process.env.DOCS_ONLY")
        self.write(".env.example", "SAMPLE_NAME=fixture-sentinel")
        self.commit()
        graph = self.cli("graph", "--no-cache")
        names = graph["nodes"]["env_vars"]
        self.assertEqual(names, {
            "PUBLIC_API": ["src/client.ts", "src/module.mjs", "tools/compare.py", "tools/config.ps1"],
            "JS_BRACKET": ["src/client.ts"], "INTERPOLATED": ["src/client.ts"], "P2_0": ["src/module.mjs"],
            "GO_HOME": ["src/ops.go"], "GO_RAW": ["src/ops.go"],
            "PY_GET": ["tools/compare.py"], "PY_ITEM": ["tools/compare.py"],
            "RUST_KEY": ["src/worker.rs"], "SECOND_KEY": ["src/worker.rs"],
            "MOBILE_KEY": ["App.swift"], "ALT_MOBILE": ["App.swift"], "PS_NAME": ["tools/config.ps1"],
        })
        self.assertEqual(list(names), sorted(names))
        self.assertNotIn("sentinel", json.dumps(graph))

    def test_cleanroom_identifiers_never_enter_graph(self):
        self.write("config.js", "\n".join(
            f'void process.env["{token.upper()}_KEY"];' for token in maps.CLEANROOM_TOKENS))
        self.write("config.py", 'name = os.getenv("VALID_NAME")\nitem = os.getenv("LCUI_REGION")\n')
        self.commit()
        graph = self.cli("graph", "--no-cache")
        self.assertEqual(graph["nodes"]["env_vars"], {"VALID_NAME": ["config.py"]})
        self.assertIsNone(maps._match_cleanroom(json.dumps(graph)))

    def test_incremental_callers_remove_rename_add_and_replay(self):
        self.write("a.ts", "void process.env['OLD_NAME']; void process.env.SHARED;")
        self.write("b.py", 'a = os.getenv("SHARED")\n')
        self.write("c.py", 'a = os.getenv("SHARED")\n')
        self.write("d.py", 'a = os.getenv("SHARED")\n')
        self.write("job.ps1", "Write-Host 'idle'")
        self.seed()
        self.write("a.ts", "void process.env['NEW_NAME']; void process.env.SHARED;")
        self.git("mv", "b.py", "other.py")
        self.git("rm", "-q", "c.py")
        self.write("job.ps1", "$x = $env:NEW_NAME")
        self.write("also.js", "void process.env.SHARED")
        self.git("add", "also.js")
        patched = self.cli("graph", "--live")
        self.assertTrue(patched["incremental_overlay"])
        self.assertEqual(patched["nodes"]["env_vars"], {
            "NEW_NAME": ["a.ts", "job.ps1"], "SHARED": ["a.ts", "also.js", "d.py", "other.py"]})
        cold = self.cli("graph", "--no-cache")
        for key in ("nodes", "analysis", "stats"):
            self.assertEqual(patched[key], cold[key])
        self.assertEqual(patched, self.cli("graph", "--live"))


class EnvironmentAudit(RepoCase):
    def setUp(self):
        super().setUp()
        self.write("env.py", 'a = os.getenv("IN_BOTH")\nb = os.environ["CODE_ONLY"]\n')
        self.graph = self.seed()
        self.plan = self.home / "names.json"

    def audit(self, plan, *flags):
        self.plan.write_text(json.dumps(plan))
        return self.cli("env-audit", "--plan", self.plan, *flags)

    def test_names_only_hydrated_and_warm_query_with_changed_plan(self):
        self.assertTrue(self.cli("graph", "--live")["hydrated_from_ci"])
        plan = {"repos": {"demo": ["ZOMBIE", "IN_BOTH", "ZOMBIE"], "other": ["CODE_ONLY"]}}
        report = self.audit(plan)
        self.assertTrue(report["cache_hit"])
        self.assertEqual(report["missing_from_plan"], ["CODE_ONLY"])
        self.assertEqual(report["unreferenced_in_code"], ["ZOMBIE"])
        self.assertEqual((report["planned_count"], report["referenced_count"]), (2, 2))
        self.assertTrue(report["repo_in_plan"])
        fresh = self.audit(plan, "--no-cache")
        self.assertEqual(fresh, {**report, "cache_hit": False})
        changed = self.audit({"repos": {"DEMO": ["CODE_ONLY", "IN_BOTH"]}})
        self.assertTrue(changed["cache_hit"])
        self.assertEqual(changed["missing_from_plan"], [])
        self.assertEqual(changed["unreferenced_in_code"], [])
        other = self.audit({"repos": {"other": ["CODE_ONLY"]}})
        self.assertFalse(other["repo_in_plan"])
        self.assertEqual(other["missing_from_plan"], ["CODE_ONLY", "IN_BOTH"])
        text = subprocess.check_output([TOOL, "--root", self.root, "env-audit", "--plan", self.plan], text=True)
        self.assertIn("missing_from_plan (2)", text)
        self.assertIn("CODE_ONLY", text)

    def test_sync_plan_v2_scopes_active_syncs_and_references(self):
        report = self.audit({
            "values_included": False,
            "projects": {
                "shared": {"project_slug": "shared", "syncs": [
                    {"repo": "owner/demo", "expected_keys": ["IN_BOTH", "ONE_MORE"]},
                    {"repo": "owner/elsewhere", "expected_keys": ["CODE_ONLY"]}]},
                "demo": {"syncs": [
                    {"project": "demo", "expected_keys": ["IN_BOTH"]}, {"secret_count": 4}],
                    "dropped_syncs": [{"expected_keys": ["DELETED"]}]},
            },
            "secret_references": [
                {"project": "demo", "key": "ADDITIONAL", "reference": "not-a-name"},
                {"project": "unrelated", "key": "OTHER"}],
        })
        self.assertEqual(report["missing_from_plan"], ["CODE_ONLY"])
        self.assertEqual(report["unreferenced_in_code"], ["ADDITIONAL", "ONE_MORE"])
        self.assertNotIn("not-a-name", json.dumps(report))

    def invalid(self, path):
        result = subprocess.run([TOOL, "env-audit", "--plan", path, "--root", self.root, "--json"],
                                capture_output=True, timeout=10)
        self.assertEqual((result.returncode, result.stdout), (1, b""))
        self.assertIn(b"names-only", result.stderr)
        self.assertNotIn(b"sentinel", result.stderr)

    def test_value_bearing_and_malformed_plans_never_echo_input(self):
        for bad in (
            {"values_included": True, "repos": {"demo": ["IN_BOTH"]}},
            {"repos": {"demo": ["KEY=sentinel"]}},
            {"repos": {"demo": {"KEY": "sentinel"}}},
            {"repos": {"demo": ["KEY"]}, "metadata": [{"secretValue": "sentinel"}]},
            {"projects": {"demo": {"syncs": [{"expected_keys": [{"value": "sentinel"}]}]}}},
            {"projects": {}, "secret_references": [{"project": "demo", "key": "mixedCase"}]},
            {"repos": {"demo": ["AB"]}}, {"projects": []}, {"other": "sentinel"}, [],
        ):
            self.plan.write_text(json.dumps(bad))
            self.invalid(self.plan)
        for bad in ('{"repos":{},"repos":{}}', '{"sentinel":', 'not JSON sentinel'):
            self.plan.write_text(bad)
            self.invalid(self.plan)
        self.plan.write_text('{"repos":{}}')
        alias = self.home / "alias.json"
        alias.symlink_to(self.plan)
        self.invalid(alias)

    def test_cleanroom_decoded_nested_data_and_links_refuse_before_output(self):
        for token in maps.CLEANROOM_TOKENS:
            for data in ({"repos": {"demo": [], token: []}}, {"metadata": [{"extra": token.upper()}]},
                         {"projects": {"demo": {"dropped_syncs": [{"repo": token}]}}}):
                self.plan.write_text(json.dumps(data))
                self.cli("env-audit", "--plan", self.plan, rc=2)
            self.cli("env-audit", "--plan", self.home / token, rc=2)
        self.plan.write_text(r'{"repos":{},"meta":"\u006ccui","meta":"ok"}')
        self.cli("env-audit", "--plan", self.plan, rc=2)
        self.plan.unlink()
        self.plan.symlink_to(self.home / maps.CLEANROOM_TOKENS[0])
        self.cli("env-audit", "--plan", self.plan, rc=2)

    def test_invalid_ci_and_sidecar_rows_never_reach_report(self):
        for bad in ({"INVALID=name": ["a.py"]}, {"VALID": ["../a.py"]}, {"VALID": "sentinel"}):
            obj = {**self.graph, "nodes": {**self.graph["nodes"], "env_vars": bad}}
            self.assertIsNone(maps._validate_ci_graph_obj(obj, "demo"))
        for bad in ({"LCUI_KEY": ["a.py"]}, {"VALID": ["ledgercheck/consumer.py"]}):
            with self.assertRaises(SystemExit) as refusal:
                maps._validate_ci_graph_obj({**self.graph, "nodes": {"env_vars": bad}}, "demo")
            self.assertEqual(refusal.exception.code, 2)
        fp = "1" * 64
        key = maps._index_key(self.graph, fp)
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            maps._populate_index(db, key, fp, self.graph, "stamp")
            db.execute("INSERT INTO env_vars VALUES (?,?)", ("LCUI_KEY", '["a.py"]'))
            with self.assertRaises(SystemExit) as refusal:
                maps._indexed_graph(db, key, fp, "env-audit", self.sha, "stamp")
            self.assertEqual(refusal.exception.code, 2)
