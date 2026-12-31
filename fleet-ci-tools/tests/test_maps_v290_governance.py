"""Diff-scoped governance, PR presentation and repository health limits."""
from __future__ import annotations

import json
import os
import subprocess
import textwrap

from test_maps_v250 import RepoCase, TOOL, maps

MIG = "supabase/migrations/001_items.sql"
ROUTE = "app/api/widgets/route.ts"
HOOK = "app/api/webhooks/stripe/route.ts"


class ProviderGovernance(RepoCase):
    def setUp(self):
        super().setUp()
        self.write(MIG, "CREATE TABLE items (id int); ALTER TABLE items ENABLE ROW LEVEL SECURITY;")
        self.write(ROUTE, "export function GET() { return Response.json({}); }")
        self.base = self.commit()
        edge = {"caller_repo": "client", "caller_file": "sync.ts", "receiver_repo": "demo",
                "verified": True, "receiver_file": ROUTE, "route": "/api/widgets", "method": "GET"}
        self.fleet = self.home / "contracts.json"
        self.fleet.write_text(json.dumps({"contracts": {
            "http_contracts": [edge, dict(edge, verified=False, route="/api/unverified"),
                               dict(edge, receiver_repo="other", route="/elsewhere")],
            "mobile_contracts": [dict(edge, caller_repo="mobile", caller_file="Sync.swift")],
            "xrepo_supabase": [{"caller_repo": "client", "caller_file": "db.ts", "receiver_repo": "demo",
                                "receiver_file": MIG, "table": "public.items", "verified": True}],
        }}))

    def report(self, *extra, rc=0):
        return self.cli("invariants", "--fleet-graph", str(self.fleet), "--only", "xrepo_contract_breakage",
                        "--strict-exit", *extra, rc=rc)

    def test_modified_and_removed_contracts_escalate_without_legacy_debt(self):
        self.assertEqual(self.report()["findings"], [])
        self.write(ROUTE, "export function GET() { return Response.json({version:2}); }")
        self.commit()
        res = self.report("--base", self.base, rc=1)
        self.assertEqual((res["review_tier"], res["review_tier_code"]), ("protected_two_family", "TIER_3"))
        self.assertIn("cross_repo_contract", res["review_reasons"])
        row, = res["findings"]
        self.assertEqual((row["target"], row["consumers"], row["reason"]), ("/api/widgets", ["client", "mobile"], "modified"))
        (self.root / ROUTE).unlink()
        self.assertEqual(self.report("--base", self.base, rc=1)["findings"][0]["reason"], "missing")
        self.assertEqual(self.report(rc=1)["errors"], 1)
        unrelated = self.commit()
        self.write("docs/guide.md", "docs")
        self.commit()
        self.assertEqual(self.report("--base", unrelated)["review_tier_code"], "TIER_0")
        self.assertEqual(self.report("--files", "src/util.ts")["review_tier_code"], "TIER_1")

    def test_table_modified_and_removed_but_not_just_read(self):
        self.write("src/items.ts", "db.from('items').select('id');")
        self.assertFalse(self.report("--base", self.base)["findings"])
        sql = "supabase/migrations/002_patch.sql"
        self.write(sql, "ALTER TABLE items ADD COLUMN state text;")
        self.commit()
        row, = self.report("--base", self.base, rc=1)["findings"]
        self.assertEqual((row["target"], row["reason"]), ("public.items", "modified"))
        self.write(sql, "ALTER TABLE items RENAME TO inventory;")
        row, = self.report("--base", self.base, rc=1)["findings"]
        self.assertEqual((row["reason"], row["file"]), ("missing", sql))
        (self.root / MIG).unlink()
        (self.root / sql).unlink()
        self.assertEqual(self.report("--base", self.base, rc=1)["findings"][0]["reason"], "missing")

    def test_markdown_and_indexed_diffs(self):
        args = ["diff-impact", "--files", ROUTE, "--fleet-graph", str(self.fleet)]
        self.cli(*args)
        warm = self.cli(*args)
        self.assertTrue(warm["cache_hit"])
        self.assertEqual(warm["invariants"]["by_rule"]["xrepo_contract_breakage"], 1)
        self.assertEqual(warm["review_tier_code"], "TIER_3")
        self.assertEqual(warm["invariants"], self.cli(*args, "--no-cache")["invariants"])
        md = subprocess.check_output([TOOL, *args, "--root", self.root, "--markdown"], text=True)
        for expected in ("review_tier", "TIER_3", "2-family review REQUIRED", "cross_repo_contract",
                         "Invariants", "xrepo_contract_breakage", "STANDING-AUTHORIZATIONS-ACTIVE.md", "SA-L270"):
            self.assertIn(expected, md)


class StaticChecks(RepoCase):
    def test_allowlist_rejects_duplicates_and_checks_displaced_strings(self):
        self.write("src/example.py", "pass\n")
        self.commit()
        path = self.write(".fleet-invariants.json", "[]")
        for invalid in (
            '{"allowlist":[],"allowlist":[]}',
            r'{"allowlist":[],"\u0061llowlist":[]}',
            '[{"rule":"route_unclassified_auth","target":"/a","target":"/b","reason":"public"}]',
        ):
            path.write_text(invalid)
            result = subprocess.run([TOOL, "invariants", "--root", self.root, "--json"], capture_output=True)
            self.assertEqual((result.returncode, result.stdout), (2, b""))
            self.assertIn(b"invalid invariant allowlist JSON", result.stderr)
        for hidden in (r'{"allowlist":["\u006cedgercheck"],"allowlist":[]}',
                       r'{"allowlist":[{"reason":"\u006ccui","reason":"public"}]}',
                       r'{"x":{"\u0066liff-kalshi-tracker":0},"x":{},"allowlist":[]}'):
            path.write_text(hidden)
            self.cli("invariants", rc=2)
            self.cli("diff-impact", "--files", "src/example.py", "--allowlist", path, rc=2)

    def test_column_replay_literal_chains_and_diff(self):
        self.write(MIG, """CREATE TABLE items (id int, legacy text, removed text);
            ALTER TABLE items ENABLE ROW LEVEL SECURITY;
            ALTER TABLE items RENAME COLUMN legacy TO current_name;
            ALTER TABLE items ADD COLUMN state text;
            ALTER TABLE items DROP COLUMN removed;
        """)
        base = self.commit()
        self.write("src/items.ts", """
            const response = db.from('items')
              .select("id, state, missing, current_name, rel(x,y), alias:xx, x->k, func(), *")
              .eq('removed', 'something');
            db.from('items').insert({state: {nested: 1}, 'legacy': fn(1, 2), ...vars, [dynamic]: 1});
            db.from('items').eq('removed', 2);
        """)
        self.commit()
        graph = self.cli("graph", "--no-cache")
        table = graph["nodes"]["sql_tables"]["public.items"]
        self.assertEqual(table["columns"], ["current_name", "id", "state"])
        self.assertTrue(table["columns_complete"])
        args = ["invariants", "--only", "sql_column_drift", "--strict-exit"]
        all_rows = self.cli(*args)["findings"]
        self.assertEqual({(r["column"], r["severity"]) for r in all_rows},
                         {(name, "warn") for name in ("removed", "legacy", "missing")})
        diff = self.cli(*args, "--base", base, rc=1)
        self.assertEqual(diff["errors"], 3)
        self.assertTrue(all(r["file"] == "src/items.ts" and r["line"] for r in diff["findings"]))
        self.assertFalse(self.cli(*args, "--files", "docs/changes.md")["findings"])
        for _ in range(2):
            summary = self.cli("diff-impact", "--base", base)
            self.assertEqual(summary["invariants"]["by_rule"]["sql_column_drift"], 3)

    def test_incomplete_and_nonliteral_controls(self):
        self.write(MIG, """
            CREATE TABLE items (id int);
            CREATE TABLE copied (LIKE items INCLUDING ALL, local_column text);
            CREATE TABLE child (local_column text) INHERITS (items);
            ALTER TABLE phantom ENABLE ROW LEVEL SECURITY;
            CREATE TABLE empty ();
        """)
        self.write("src/util.js", """
            db.from('items').select('*, alias:no, json->k, f(a, b), rel(missing, nested(thing))');
            db.from('items').select(cols).eq(name, arg).insert(dynamic);
            db.from('items').select('no' + col).eq('no' + id, arg);
            db.from('items').insert({id: {no: 1}, [field]: val, ...more});
            db.from('copied').select('unknown');
            db.from('child').select('unknown');
            db.from('phantom').eq('unknown', x);
            db.from('empty').insert({unknown: 1});
            storage.from('items').select('ignore');
            db.schema('tenant').from('items').select('other');
            // db.from('items').select('comment')
            const example = "db.from('items').select('inside')";
        """)
        self.write("src/util.test.ts", "db.from('items').select('unknown')")
        self.commit()
        self.assertEqual(self.cli("invariants", "--only", "sql_column_drift")["findings"], [])
        self.assertFalse(self.cli("graph", "--no-cache")["nodes"]["sql_tables"]["public.copied"]["columns_complete"])

    def test_webhook_route_and_direct_helper(self):
        self.write("src/verify.ts", "export function validate(payload) { return webhook.verify(payload); }")
        self.write(HOOK, """
            import { validate } from '../../../../src/verify';
            export async function POST(r) { return validate(await r.text()); }
        """)
        self.write("app/api/webhooks/other/route.ts", "export function POST() {}")
        self.write("app/api/stripe/status/route.ts", "export function GET() {}")
        base = self.commit()
        args = ["invariants", "--only", "webhook_signature_missing", "--strict-exit"]
        self.assertFalse(self.cli(*args)["findings"])
        self.write("src/verify.ts", """
            // constructEvent(payload)
            export function validate(payload) { const fake = "some.verify()"; return payload; }
        """)
        row, = self.cli(*args, "--base", base, rc=1)["findings"]
        self.assertEqual((row["provider"], row["file"], row["target"]), ("stripe", HOOK, "/api/webhooks/stripe"))
        self.assertEqual(self.cli(*args, "--files", "src/other.ts")["errors"], 0)

    def test_provider_variants_and_signature_primitives(self):
        for name in ("stripe", "clerk", "resend", "stream", "twilio", "usdc", "plaid"):
            self.write(f"app/api/{name}/webhook/route.ts", "export function POST(r) { return r }")
        self.commit()
        result = self.cli("invariants", "--only", "webhook_signature_missing")
        self.assertEqual(result["errors"], 7)
        for call in ("stripe.webhooks.constructEvent(body)", "new Webhook(s)", "hook.verify(s)", "validateRequest(r)",
                     "createHmac(a,b)", "timingSafeEqual(a,b)", "headers.get('x-signature')",
                     "headers['stripe-signature']", "headers.get('x-twilio-signature')", "svix.verify()"):
            with self.subTest(call=call):
                self.assertTrue(maps._signature_evidence(call))


class RatchetAndWorkflow(RepoCase):
    def test_ratchet_boundaries_and_warm_input(self):
        self.write("src/a.ts", 'import "./b";')
        self.write("src/b.ts", 'import "./a";')
        self.write(ROUTE, "export function GET() { return Response.json([]) }")
        self.write(MIG, "CREATE TABLE items(id int);")
        locked = {"min_auth_pct": 100, "max_untested_routes": 0, "max_runtime_cycles": 0, "max_invariant_errors": 0}
        path = self.write(".fleet-map-ratchet.json", json.dumps(locked))
        self.commit()
        for _ in range(2):
            health = self.cli("health", "--ratchet", rc=1)
            self.assertFalse(health["ok"])
            self.assertEqual({v["metric"] for v in health["ratchet"]["violations"]}, set(locked))
        self.assertTrue(health["cache_hit"])
        path.write_text(json.dumps(health["ratchet"]["actual"]))
        self.assertTrue(self.cli("health", "--ratchet")["ratchet"]["ok"])
        path.write_text(json.dumps({"max_runtime_cycles": 0}))
        text = subprocess.run([TOOL, "health", "--ratchet", "--root", self.root], capture_output=True, text=True)
        self.assertEqual(text.returncode, 1)
        self.assertIn("max_runtime_cycles limit 0, actual 1 (+1)", text.stdout)
        path.write_text(json.dumps({"max_runtime_cycles": "lcui"}))
        self.cli("health", "--ratchet", rc=2)

    def test_observe_default_enforcement_and_exit_propagation(self):
        workflow = TOOL.parents[2] / ".github/workflows/reusable-repo-map-check.yml"
        source = workflow.read_text()
        self.assertIn("default: 'observe'", source.split("invariants_mode:", 1)[1].split("tools_image:", 1)[0])
        script = textwrap.dedent(source.rsplit("run: |", 1)[1])
        self.write("docs/example.md")
        base = self.commit()
        self.write("docs/example.md", "change")
        self.commit()
        docker = self.home / "docker"
        docker.write_text("""#!/bin/bash
case "$*" in
  *" diff-impact "*) echo summary > "$RUNNER_TEMP/fleet-pr-impact/diff-impact.md";;
  *" invariants --files-from /out/changed-files.z --no-worktree-status --no-cache --strict-exit"*) exit "$INV_RC";;
esac
""")
        docker.chmod(0o755)
        summary = self.home / "summary"
        for mode, code in (("observe", 1), ("enforce", 0), ("enforce", 1), ("enforce", 2), ("enforce", 3)):
            summary.write_text("")
            env = dict(os.environ, BASE_SHA=base, INVARIANTS_MODE=mode, INV_RC=str(code), ENFORCE_MODE="observe",
                       TOOLS_IMAGE="fixture", MAP_MODE="structural", MAP_TARGET="docs/map.md",
                       PATH=f"{self.home}:{os.environ['PATH']}", RUNNER_TEMP=str(self.home),
                       GITHUB_STEP_SUMMARY=str(summary), GITHUB_WORKSPACE=str(self.root))
            proc = subprocess.run(["bash", "-c", script], cwd=self.root, env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0 if mode == "observe" else code, proc.stderr)
            self.assertEqual(summary.read_text(), "summary\n")

    def test_ratchet_mode_observe_warning_and_enforce_diagnostic_ordering(self):
        workflow = TOOL.parents[2] / ".github/workflows/reusable-repo-map-check.yml"
        source = workflow.read_text()
        self.assertIn("default: 'observe'", source.split("ratchet_mode:", 1)[1].split("tools_image:", 1)[0])
        val_script = textwrap.dedent(source.split("run: |", 1)[1].split("- uses:", 1)[0])
        bad_env = dict(
            os.environ,
            TOOLS_IMAGE="ghcr.io/kjgryboski/fleet-ci-gate-tools@sha256:" + ("0" * 64),
            MAP_MODE="structural",
            ENFORCE_MODE="observe",
            INVARIANTS_MODE="observe",
            RATCHET_MODE="bogus",
            MAP_TARGET="docs/map.md",
        )
        bad_proc = subprocess.run(["bash", "-c", val_script], env=bad_env, capture_output=True, text=True)
        self.assertEqual(bad_proc.returncode, 2)
        self.assertIn("ratchet_mode must be observe or enforce", bad_proc.stderr)

        script = textwrap.dedent(source.rsplit("run: |", 1)[1])
        self.write("docs/example.md")
        base = self.commit()
        self.write("docs/example.md", "change")
        self.write(".fleet-map-ratchet.json", json.dumps({"max_runtime_cycles": 0}))
        self.commit()
        docker = self.home / "docker"
        docker.write_text('''#!/bin/bash
case "$*" in
  *" --check "*) exit "${CHECK_RC:-0}";;
  *" diff-impact "*) printf '| Invariants | 2 errors · `route_unguarded_method` (2) |\n' > "$RUNNER_TEMP/fleet-pr-impact/diff-impact.md";;
  *" invariants --files-from "*) exit "${INV_RC:-0}";;
  *" health --ratchet --no-cache "*) echo "Health ratchet failed" > "$RUNNER_TEMP/fleet-pr-impact/health-ratchet.txt"; exit "${RAT_RC:-0}";;
esac
''')
        docker.chmod(0o755)
        summary = self.home / "summary"
        for mode, code, expected in (
            ("observe", 0, 0),
            ("observe", 1, 0),
            ("observe", 2, 2),
            ("observe", 3, 0),
            ("enforce", 0, 0),
            ("enforce", 1, 1),
            ("enforce", 2, 2),
            ("enforce", 3, 3),
        ):
            summary.write_text("")
            env = dict(
                os.environ,
                BASE_SHA=base,
                CHECK_RC="0",
                INVARIANTS_MODE="observe",
                RATCHET_MODE=mode,
                RAT_RC=str(code),
                ENFORCE_MODE="observe",
                TOOLS_IMAGE="fixture",
                MAP_MODE="structural",
                MAP_TARGET="docs/map.md",
                PATH=f"{self.home}:{os.environ['PATH']}",
                RUNNER_TEMP=str(self.home),
                GITHUB_STEP_SUMMARY=str(summary),
                GITHUB_WORKSPACE=str(self.root),
            )
            proc = subprocess.run(["bash", "-c", script], cwd=self.root, env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, expected, (mode, code, proc.stdout, proc.stderr))
            self.assertIn("Diff-scoped invariants reported error finding(s) in observe mode", proc.stdout)
            self.assertIn("~~~~text", summary.read_text())
            self.assertIn("Health ratchet failed", summary.read_text())

        # Enforced invariants failure must NOT mask Health Ratchet summary or map drift diagnostic.
        summary.write_text("")
        env = dict(
            os.environ,
            BASE_SHA=base,
            CHECK_RC="1",
            INV_RC="1",
            RAT_RC="1",
            INVARIANTS_MODE="enforce",
            RATCHET_MODE="enforce",
            ENFORCE_MODE="enforce",
            TOOLS_IMAGE="fixture",
            MAP_MODE="structural",
            MAP_TARGET="docs/map.md",
            PATH=f"{self.home}:{os.environ['PATH']}",
            RUNNER_TEMP=str(self.home),
            GITHUB_STEP_SUMMARY=str(summary),
            GITHUB_WORKSPACE=str(self.root),
        )
        proc = subprocess.run(["bash", "-c", script], cwd=self.root, env=env, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Health ratchet failed", summary.read_text())
        self.assertIn("Automated repo map drift detected", proc.stderr)

        # Broken symlink at .fleet-map-ratchet.json must STILL invoke health --ratchet so rc=2 fails closed.
        (self.root / ".fleet-map-ratchet.json").unlink()
        (self.root / ".fleet-map-ratchet.json").symlink_to("/nonexistent/lcui")
        env.update(CHECK_RC="0", INV_RC="0", RAT_RC="2", INVARIANTS_MODE="observe", RATCHET_MODE="observe", ENFORCE_MODE="observe")
        proc = subprocess.run(["bash", "-c", script], cwd=self.root, env=env, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
