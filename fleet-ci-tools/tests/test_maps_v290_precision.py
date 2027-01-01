"""Precision, repository scope, safe sidecars, and passive path boundaries."""
from __future__ import annotations

import json
import os
import subprocess
import time
from unittest import mock

from test_maps_v250 import RepoCase, TOOL, ROUTES, maps


class ScopeTests(RepoCase):
    def test_harness_and_snapshot_pruning(self):
        paths = ("scripts/e2e-push-sink.mjs", "scripts/e2e-web.mjs", "scripts/e2e/persona-run.mjs",
                 "scripts/e2e/tools/server.ts", "tools/test-stub-api.mjs", "tools/sink-server.mjs")
        for path in paths:
            self.write(path, 'app.post("/internal", handler)')
        self.write("fixes-20261229/server.ts", 'app.post("/old", handler)')
        self.write("apps/fixes-20261229/src/app/api/old/route.ts", "export function POST() {}")
        self.write("fixes-1212/server.ts", 'app.get("/live", requireAuth, handler)')
        self.commit()
        graph = self.cli("graph", "--no-cache")
        self.assertEqual([r["route"] for r in graph["nodes"]["routes"]], ["/live"])
        self.assertNotIn("fixes-20261229", json.dumps(graph))
        self.assertEqual({graph["nodes"]["files"][p]["kind"] for p in paths}, {"test"})
        self.assertEqual(self.cli("health")["auth"]["pct"], 100)
        self.assertFalse(self.cli("invariants")["findings"])
        self.assertFalse(self.cli("audit", tool=ROUTES)["items"])

    def test_scope_cycles_and_config_edits(self):
        for prefix in ("src", "fork", "other", "forklift"):
            self.write(f"{prefix}/a.ts", 'import "./b";')
            self.write(f"{prefix}/b.ts", 'import "./a";')
        self.write("fork/server.ts", 'app.post("/fork", handler)')
        self.write("apps/vendor/src/app/api/vendor/route.ts", "export function GET() {}")
        self.write("src/server.ts", 'app.get("/ours", requireAuth, handler)')
        config = self.write(".fleet-map.json", json.dumps({
            "exclude_prefixes": ["other", "apps/vendor/"], "deprioritize_prefixes": ["fork/"]}))
        graph = self.seed()
        self.assertEqual(graph["cycles"], [["forklift/a.ts", "forklift/b.ts"], ["src/a.ts", "src/b.ts"]])
        self.assertFalse(any(p.startswith(("other/", "apps/vendor/")) for p in graph["nodes"]["files"]))
        rank = self.cli("risk-rank")["top"]
        self.assertEqual(rank[-1]["file"], "fork/server.ts")
        self.assertTrue(rank[-1]["deprioritized"])
        self.assertTrue(self.cli("slice", "fork/a.ts")["ok"])
        self.assertFalse(self.cli("audit", tool=ROUTES)["items"])
        self.write("src/a.ts", 'export const edited = 1;')
        self.write("other/new.ts", 'export const hidden = 1;')
        self.git("add", "other/new.ts")
        patched = self.cli("graph", "--live")
        self.assertTrue(patched["incremental_overlay"])
        self.assertEqual(patched["incremental_dirty_count"], 1)
        self.assertEqual(patched["cycles"], self.cli("graph", "--no-cache")["cycles"])
        config.write_text(json.dumps({"exclude_prefixes": ["fork/"]}))
        fresh = self.cli("graph", "--live")
        self.assertFalse(fresh.get("incremental_overlay"))
        self.assertNotIn("fork/a.ts", fresh["nodes"]["files"])
        self.assertIn("other/a.ts", fresh["nodes"]["files"])

    def test_scope_rejects_unsafe_prefixes_and_hidden_tokens(self):
        config = self.write(".fleet-map.json", json.dumps({"exclude_prefixes": ["../other"]}))
        self.commit()
        bad = subprocess.run([TOOL, "graph", "--root", self.root], capture_output=True)
        self.assertEqual((bad.returncode, bad.stdout), (2, b""))
        config.write_text(json.dumps({"other": {"key": ["LCUI"]}}))
        self.cli("graph", "--live", rc=2)
        self.cli("audit", tool=ROUTES, rc=2)


class PassivePaths(RepoCase):
    def test_dirty_committed_staged_and_renamed_tracked_docs(self):
        self.write("src/core.ts", "export const ok = true;")
        paths = [f"src/lib/financial/{tok}-consumer/GAP-MATRIX.md" for tok in maps.CLEANROOM_TOKENS]
        for p in paths:
            self.write(p, "initial")
        self.seed()
        for p in paths:
            self.write(p, "changed")
        self.write("src/core.ts", "export const ok = false;")
        dirty = self.cli("graph", "--live")
        self.assertTrue(dirty["incremental_overlay"])
        self.assertEqual(dirty["incremental_dirty_count"], 1)
        self.assertEqual(dirty["nodes"], self.cli("graph", "--no-cache")["nodes"])
        for args in [("--base", self.sha), ("--staged",), ("--base", self.sha, "--no-worktree-status")]:
            if "--staged" in args:
                self.git("add", "-A")
            if "--no-worktree-status" in args:
                self.commit()
            report = self.cli("diff-impact", *args)
            self.assertEqual([r["file"] for r in report["changed_files"]], ["src/core.ts"])
            for tok in maps.CLEANROOM_TOKENS:
                self.assertNotIn(tok, json.dumps(report))
        self.git("mv", paths[0], "guide.md")
        change = self.cli("diff-impact", "--base", "HEAD")
        self.assertIn("guide.md", [r["file"] for r in change["changed_files"]])
        self.commit()
        self.git("mv", "guide.md", paths[0])
        change = self.cli("diff-impact", "--base", "HEAD")
        self.assertEqual([r["file"] for r in change["changed_files"]], ["guide.md"])
        for path in paths:
            self.cli("diff-impact", "--files", path, rc=2)
            self.cli("diff-impact", "--files-from", "-", stdin=os.fsencode(path), rc=2)
            self.cli("pack", path, rc=2)

    def test_real_roots_branches_remotes_cwd_symlinks_and_untracked_still_refuse(self):
        doc = self.write("docs/ledgercheck-consumer/README.md")
        self.seed()
        doc.unlink()
        doc.symlink_to(self.home / "ledgercheck-private")
        self.cli("diff-impact", "--base", "HEAD", rc=2)
        self.cli("graph", "--live", rc=2)
        doc.unlink()
        self.write("LCUI/untracked.txt")
        self.cli("diff-impact", "--base", "HEAD", rc=2)
        for token in maps.CLEANROOM_TOKENS:
            cr = self.home / token
            cr.mkdir()
            for cwd, root in ((self.root, cr), (cr, self.root)):
                run = subprocess.run([TOOL, "health", "--root", root], cwd=cwd, capture_output=True)
                self.assertEqual((run.returncode, run.stdout), (2, b""))
            self.git("branch", "-m", token.upper())
            self.cli("health", rc=2)
            self.git("branch", "-m", "main")
            self.git("remote", "add", "fixture", f"https://example.org/{token}.git")
            self.cli("health", rc=2)
            self.git("remote", "remove", "fixture")


class SQLiteBudget(RepoCase):
    def setUp(self):
        super().setUp()
        self.directory = self.home / "cache/fleet-repo-map"
        self.directory.mkdir(mode=0o700, parents=True)

    def sidecar(self, digit, size, age):
        path = self.directory / f"graph-idx-live-{digit * 24}.sqlite"
        with path.open("wb") as stream:
            stream.truncate(size)
        path.chmod(0o600)
        stamp = time.time() - age
        os.utime(path, (stamp, stamp))
        return path

    def test_byte_cap_owned_files_and_sidecars(self):
        self.assertEqual((maps.SQLITE_CACHE_MAX_FILES, maps.SQLITE_CACHE_MAX_BYTES), (4, 60 * 1024 * 1024))
        paths = [self.sidecar(str(n), 20 * 1024 * 1024, n + 1) for n in range(5)]
        extras = [self.directory / (paths[i].name + suffix) for i, suffix in ((1, "-wal"), (4, "-shm"))]
        for f in extras:
            f.write_bytes(b"old")
        original = self.home / "outside"
        original.write_text("untouched")
        sym = self.directory / ("graph-idx-live-" + "a"*24 + ".sqlite-wal")
        sym.symlink_to(original)
        hard = self.directory / ("graph-idx-live-" + "b"*24 + ".sqlite")
        os.link(original, hard)
        unrelated = self.directory / "unrelated.sqlite"
        unrelated.write_text("keep")
        maps._sweep_sqlite_indexes([self.directory])
        self.assertEqual([p for p in paths if p.exists()], paths[:3])
        self.assertFalse(any(p.exists() for p in extras))
        self.assertTrue(sym.is_symlink() and hard.exists())
        self.assertEqual(original.read_text(), "untouched")
        self.assertEqual(unrelated.read_text(), "keep")

    def test_hit_updates_mtime_and_environment_limits(self):
        self.write("example.py", "def ok(): return True")
        self.commit()
        self.cli("health")
        index, = self.directory.glob("*.sqlite")
        old = time.time() - 300
        os.utime(index, (old, old))
        others = [self.sidecar(str(n), 50, 10 + n) for n in range(5)]
        with mock.patch.dict(os.environ, {"FLEET_REPO_MAP_SQLITE_MAX_FILES": "2", "FLEET_REPO_MAP_SQLITE_MAX_MB": "1"}):
            self.assertTrue(self.cli("health")["cache_hit"])
        self.assertGreater(index.stat().st_mtime, old)
        self.assertEqual([p for p in others if p.exists()], others[:1])


class AuthPrecision(RepoCase):
    def test_logout_verb_and_explicit_public_markers(self):
        self.write("src/lib/cookie.ts", 'export function secure(){return process.env.NODE_ENV === "production"}')
        self.write("src/pages/api/review/auth.ts", """
          import {secure} from '../../../lib/cookie';
          export default function handler(req,res) {
            if(req.method === 'DELETE') {
              res.setHeader("Set-Cookie", buildClearSessionCookie(secure()));
              return res.end();
            }
            if(req.method === 'POST') { requireAuth(req); return post(); }
          }
        """)
        self.write("src/app/api/auth/logout/route.ts", """
            export function POST() { return auth.signOut(); }
            export function DELETE() { return res.clearCookie('session'); }
            export function PATCH() { return res.clearCookie('session'); }
        """)
        self.write("src/app/api/auth/delete/route.ts",
                   "export function DELETE() { clearCookie(); return db.from('items').delete(); }")
        self.write("src/app/api/free/route.ts", """
            // @public-route
            export function GET() { return createAdminClient().from("catalog").select("id"); }
            export function POST() { return log("// @public-route") }
        """)
        self.write("src/app/api/guard/route.ts", """
            export function POST(req) { hostCheck(req); return ok(); }
            export function GET(req) { if (!requireLocalhost(req)) return deny(); return ok(); }
        """)
        self.commit()
        rows = {r["route"]: r for r in self.cli("audit", "--no-cache", tool=ROUTES)["items"]}
        auth = rows["/api/review/auth"]
        self.assertEqual(auth["method_auth"]["DELETE"]["auth_class"], "public-explicit")
        self.assertEqual(auth["method_auth"]["POST"]["auth_class"], "session-rbac")
        self.assertFalse(auth["has_unguarded_method"])
        self.assertEqual(rows["/api/auth/logout"]["unguarded_methods"], ["PATCH"])
        self.assertEqual(rows["/api/auth/delete"]["auth_class"], "public-or-unclassified")
        self.assertEqual(rows["/api/free"]["method_auth"]["GET"]["auth_class"], "public-explicit")
        self.assertEqual(rows["/api/free"]["unguarded_methods"], ["POST"])
        self.assertEqual(rows["/api/guard"]["auth_class"], "session-rbac")
        self.assertFalse(rows["/api/guard"]["has_unguarded_method"])

    def test_express_middleware_prefix_and_delegation(self):
        self.write("src/mission.ts", """
          export function claimMission(req) { requireLocalhost(req); return claim(); }
          export function list(req) { return get(); }
        """)
        self.write("src/server.ts", """
          import {claimMission as claim, list} from './mission';
          app.get('/private/early', data);
          app.use('/private', authenticateRequest);
          app.get('/private/data', data);
          app.post('/privatex', data);
          router.post('/private/data', data);
          router.post('/claim', claim);
          router.get('/claim', list);
          router.get('/auth', async req => { await hostCheck(req); return go(); });
          // @public-route
          app.get('/public', data);
          function dispatch(req, path) {
            if (req.method === 'POST' && path === '/submit') return claim(req);
            if (req.method === 'GET' && path === '/list') return list(req);
            if (!requireLocalhost(req)) return reject();
            if (req.method === 'GET' && path === '/later') return list(req);
          }
        """)
        self.seed()
        rows = {r["route"]: r for r in self.cli("graph", "--live")["nodes"]["routes"]}
        self.assertEqual(rows["/private/data"]["unguarded_methods"], ["POST"])
        self.assertEqual(rows["/claim"]["unguarded_methods"], ["GET"])
        self.assertEqual(rows["/public"]["auth_class"], "public-explicit")
        for path in ("/submit", "/later", "/auth"):
            self.assertEqual(rows[path]["auth_class"], "session-rbac", path)
        for path in ("/private/early", "/privatex", "/list"):
            self.assertEqual(rows[path]["auth_class"], "public-or-unclassified", path)
        self.write("src/mission.ts", "export function claimMission() {} export function list() {}")
        changed = self.cli("graph", "--live")
        self.assertEqual(changed["nodes"]["routes"], self.cli("graph", "--no-cache")["nodes"]["routes"])
        self.assertEqual(next(r for r in changed["nodes"]["routes"] if r["route"] == "/submit")["auth_class"],
                         "public-or-unclassified")

    def test_embedded_swift_and_service_registry(self):
        swift = "flywheel-control-ios/App/Client.swift"
        self.write(swift, """
            let base = URL(string: "https://flywheel-vm-metal.tail51371a.ts.net/facility-api")!
            let req = base.appendingPathComponent("api/snapshot")
        """)
        self.write("facility/src/server.ts", 'app.get("/api/snapshot", requireAuth, handle);')
        self.write("src/clients.ts", """
            fetch(process.env.BOOKCLUB_URL + "/api/reading");
            fetch(process.env.KOMPLEX_V2_ORIGIN + "/api/agent");
        """)
        self.git("remote", "add", "origin", "https://example.org/flywheel-facility.git")
        graph = self.seed()
        calls = graph["nodes"]["external_http_calls"]
        self.assertEqual({c["target_service"] for c in calls}, {"flywheel-facility", "bookclub", "komplex-v2"})
        loaded = {"flywheel-facility": (self.sha, graph)}
        for name, url in (("bookclub", "/api/reading"), ("komplex-v2", "/api/agent")):
            loaded[name] = (self.sha, {"nodes": {"routes": [{"route": url, "file": "src/server.ts"}]}})
        contracts = maps._stitch_service_calls(loaded)
        self.assertEqual(len(contracts["http_contracts"]), 2)
        mobile, = contracts["mobile_contracts"]
        self.assertTrue(mobile["verified"] and mobile["intra_monorepo"])
        self.assertEqual((mobile["caller_repo"], mobile["receiver_repo"], mobile["caller_file"]),
                         ("flywheel-control-ios", "flywheel-facility", swift))

    def test_v291_unified_total_cache_cap_and_live_companion_pinning(self):
        import time as _time
        from pathlib import Path as _Path
        cache_dir = _Path(self.home) / "v291-cap-cache"
        cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(cache_dir, 0o700)
        f_old_sql = cache_dir / "graph-idx-live-000000000000000000000001.sqlite"
        f_mid_json = cache_dir / "graph-000000000000000000000002.json.gz"
        f_new_sql = cache_dir / "graph-idx-live-000000000000000000000003.sqlite"
        f_wal = cache_dir / "graph-idx-live-000000000000000000000003.sqlite-wal"
        f_old_sql.write_bytes(b"A" * 4000)
        f_mid_json.write_bytes(b"B" * 4000)
        f_new_sql.write_bytes(b"C" * 4000)
        f_wal.write_bytes(b"W" * 500)
        now = _time.time()
        os.utime(f_old_sql, (now - 300, now - 300))
        os.utime(f_mid_json, (now - 200, now - 200))
        os.utime(f_new_sql, (now - 10, now - 10))
        # Pin BOTH f_new_sql and older companion f_old_sql (even if older than f_mid_json!)
        kept_files, kept_bytes = maps._enforce_total_cache_cap(
            [cache_dir], keep_stats=(os.stat(f_new_sql), os.stat(f_old_sql)), max_bytes=9000
        )
        self.assertEqual(kept_files, 2)
        self.assertEqual(kept_bytes, 8000)
        self.assertTrue(f_old_sql.exists())
        self.assertTrue(f_new_sql.exists())
        self.assertFalse(f_mid_json.exists())
        self.assertFalse(f_wal.exists())

    def test_v291_documented_read_wrapper_and_const_map_delete_boundaries(self):
        self.write("tsconfig.json", json.dumps({"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["src/*"]}}}))
        self.write("src/lib/product-api-read.ts", """
            export function withProductApiRead(opts: { access: 'public-or-pro'; bucket: string }, fn: () => Promise<Response>) {
              return async () => fn();
            }
            export function withCacheRead(opts: { access: 'public'; bucket: string }, fn: () => Promise<Response>) {
              return async () => fn();
            }
            export function withRateLimitUnavailable(fn: any) { return fn; }
            export function createAdminSupabase() { return { from: () => ({ select: () => [] }) }; }
        """)
        self.write("src/app/api/v2/quant/compare/route.ts", """
            import { withProductApiRead, withRateLimitUnavailable } from '@/lib/product-api-read';
            export const GET = withRateLimitUnavailable(withProductApiRead(
              { access: 'public-or-pro', bucket: 'quant:compare:read' },
              async () => Response.json({ ok: true }),
            ));
            export const POST = withRateLimitUnavailable(withProductApiRead(
              { access: 'public-or-pro', bucket: 'quant:compare:write' },
              async () => Response.json({ ok: true }),
            ));
        """)
        # Negative controls: arbitrary with*Read helper & depth-0 service-role client inside withProductApiRead MUST NOT be public-explicit.
        self.write("src/app/api/v2/private-cache/route.ts", """
            import { withCacheRead } from '@/lib/product-api-read';
            export const GET = withCacheRead({ access: 'public', bucket: 'cache' }, async () => Response.json({ secret: 1 }));
        """)
        self.write("src/app/api/v2/admin-leak/route.ts", """
            import { withProductApiRead, createAdminSupabase } from '@/lib/product-api-read';
            export const GET = withProductApiRead(
              { access: 'public', bucket: 'leak' },
              async () => { createAdminSupabase(); return Response.json({ ok: true }); },
            );
        """)
        self.write("src/lib/rate-limit.ts", """
            export function rateLimit() {
              const hits = new Map<string, number>();
              return (ip: string) => { hits.delete(ip); return { allowed: true }; };
            }
        """)
        self.write("src/lib/review-auth.ts", """
            import { timingSafeEqual, createHash } from 'node:crypto';
            export function buildClearSessionCookie() { return 's=; Max-Age=0'; }
            export function verifyReviewPassphrase(v: string) {
              return timingSafeEqual(createHash('sha256').update(v).digest(), createHash('sha256').update(process.env.REVIEW_ADMIN_SECRET || '').digest());
            }
            export function isReviewAuthenticated(req: any) { return verifyReviewPassphrase(req.headers?.cookie || ''); }
        """)
        self.write("src/pages/api/review/auth.ts", """
            import { rateLimit } from '@/lib/rate-limit';
            import { buildClearSessionCookie, isReviewAuthenticated, verifyReviewPassphrase } from '@/lib/review-auth';
            const check = rateLimit();
            export default function handler(req: any, res: any) {
              check('127.0.0.1');
              if (req.method === 'GET') return res.json({ ok: isReviewAuthenticated(req) });
              if (req.method === 'DELETE') {
                res.setHeader('Set-Cookie', buildClearSessionCookie());
                return res.json({ authenticated: false });
              }
              if (req.method === 'POST') {
                if (!verifyReviewPassphrase(req.body?.secret || '')) return res.status(401).end();
                res.setHeader('Set-Cookie', 's=1');
                return res.json({ authenticated: true });
              }
            }
        """)
        # Negative control: reassigned `let store = new Map(); store = db; store.delete(...)` MUST still mark db & block cookie-clear!
        self.write("src/pages/api/review/reassigned.ts", """
            import { buildClearSessionCookie } from '@/lib/review-auth';
            export default function handler(req: any, res: any, db: any) {
              if (req.method === 'DELETE') {
                let store: any = new Map();
                store = db;
                store.delete('row');
                res.setHeader('Set-Cookie', buildClearSessionCookie());
                return res.json({ authenticated: false });
              }
            }
        """)
        self.seed()
        graph = self.cli("graph", "--no-cache")
        rows = {r["route"]: r for r in graph["nodes"]["routes"]}
        cmp_r = rows["/api/v2/quant/compare"]
        self.assertEqual(cmp_r["method_auth"]["GET"]["auth_class"], "public-explicit")
        self.assertIn("public:documented-read", cmp_r["method_auth"]["GET"]["auth_guards"])
        self.assertEqual(cmp_r["method_auth"]["POST"]["auth_class"], "public-or-unclassified")
        self.assertEqual(cmp_r["unguarded_methods"], ["POST"])
        self.assertEqual(rows["/api/v2/private-cache"]["auth_class"], "public-or-unclassified")
        self.assertEqual(rows["/api/v2/admin-leak"]["auth_class"], "public-or-unclassified")
        auth_r = rows["/api/review/auth"]
        self.assertEqual(auth_r["method_auth"]["DELETE"]["auth_class"], "public-explicit")
        self.assertEqual(auth_r["unguarded_methods"], [])
        self.assertEqual(rows["/api/review/reassigned"]["auth_class"], "public-or-unclassified")
    def test_v292_runnable_test_filter_excludes_fixtures_and_expands_to_specs(self):
        self.write("package.json", '{"name":"demo","scripts":{"test":"vitest run"}}')
        self.write("src/app/api/health/route.ts", "export async function GET() { return Response.json({ ok: true }); }\n")
        self.write(
            "src/app/api/__tests__/rls/rights-matrix-access-fixture.ts",
            'import { GET } from "../../health/route";\nexport const runHealth = () => GET();\n',
        )
        self.write(
            "src/app/api/__tests__/rls/rights-matrix-access.test.ts",
            'import { runHealth } from "./rights-matrix-access-fixture";\nimport { it } from "vitest";\nit("works", () => { runHealth(); });\n',
        )
        self.write(
            "e2e/helpers/smoke-helper.ts",
            'import { GET } from "../../src/app/api/health/route";\nexport const probe = GET;\n',
        )
        self.write(
            "e2e/health.spec.ts",
            'import { probe } from "./helpers/smoke-helper";\nexport const run = probe;\n',
        )
        self.write(
            "src/test/health-auth.test.ts",
            'import { GET } from "../app/api/health/route";\nimport { it } from "vitest";\nit("ok", () => GET());\n',
        )
        self.write("src/openapi/spec.ts", 'import { runHealth } from "../app/api/__tests__/rls/rights-matrix-access-fixture";\nexport const doc = runHealth;\n')
        self.write(
            "config/static-rule-fixtures/test/bad.ts",
            'import { GET } from "../../../src/app/api/health/route";\nexport const bad = GET;\n',
        )
        self.write("packages/core/benchmarks/health.test.ts", 'import { GET } from "../../../src/app/api/health/route";\nexport const b = GET;\n')
        self.write("scripts/__tests__/boundary.test.mjs", 'import { it } from "vitest";\nimport { GET } from "../../src/app/api/health/route";\nit("ok", () => GET());\n')
        self.write("scripts/__tests__/node-check.test.mjs", 'import test from "node:test";\nimport { GET } from "../../src/app/api/health/route";\ntest("ok", () => GET());\n')
        self.seed()

        for cmd_name, out in (
            ("tests-for", self.cli("tests-for", "src/app/api/health/route.ts", "--no-cache")),
            ("pack", self.cli("pack", "src/app/api/health/route.ts", "--no-cache")),
            ("pack-mixed", self.cli("pack", "src/app/api/health/route.ts", "--files", "src/app/api/health/route.ts", "--no-cache")),
            ("diff-impact", self.cli("diff-impact", "--files", "src/app/api/health/route.ts", "--no-cache")),
        ):
            tests = out["affected_tests"]
            cmd_key = "hz_test_command" if cmd_name == "diff-impact" else "hz_command"
            hz_cmd = out[cmd_key]
            for good in (
                "src/app/api/__tests__/rls/rights-matrix-access.test.ts",
                "e2e/health.spec.ts",
                "src/test/health-auth.test.ts",
                "scripts/__tests__/boundary.test.mjs",
                "scripts/__tests__/node-check.test.mjs",
            ):
                self.assertIn(good, tests, f"{cmd_name} missing {good}")
            for bad in (
                "src/app/api/__tests__/rls/rights-matrix-access-fixture.ts",
                "e2e/helpers/smoke-helper.ts",
                "src/openapi/spec.ts",
                "config/static-rule-fixtures/test/bad.ts",
                "packages/core/benchmarks/health.test.ts",
            ):
                self.assertNotIn(bad, tests, f"{cmd_name} leaked {bad}")
                self.assertNotIn(bad, hz_cmd or "", f"{cmd_name} {cmd_key} leaked {bad}")
            self.assertEqual(out["affected_test_count"], len(tests), cmd_name)
            self.assertIn("npx vitest run", hz_cmd, cmd_name)
            self.assertIn("node --test scripts/__tests__/node-check.test.mjs", hz_cmd, cmd_name)

        # Verify default Markdown output of pack (both target-only and mixed) excludes fixtures & matches count
        for extra in ([], ["--files", "src/app/api/health/route.ts"]):
            md = subprocess.check_output(
                [TOOL, "pack", "src/app/api/health/route.ts", *extra, "--no-cache", "--root", str(self.root)],
                text=True,
            )
            self.assertIn("## Affected Tests (5)", md)
            self.assertIn("rights-matrix-access.test.ts", md)
            self.assertNotIn("rights-matrix-access-fixture.ts", md)
            self.assertNotIn("smoke-helper.ts", md)

        # Verify predicate precision across Python, TS, Rust, and multi-dot real-local files
        self.assertTrue(maps._is_runnable_test_file("tests/test_helpers.py"))
        self.assertTrue(maps._is_runnable_test_file("tests/test_fixtures.py"))
        self.assertTrue(maps._is_runnable_test_file("src/test/auth.test.ts"))
        self.assertTrue(maps._is_runnable_test_file("src/tests/billing.test.ts"))
        self.assertTrue(maps._is_runnable_test_file("e2e/test.ts"))
        self.assertFalse(maps._is_runnable_test_file("src/openapi/spec.ts"))
        self.assertFalse(maps._is_runnable_test_file("e2e/foo.real-local.spec.ts"))
        self.assertFalse(maps._is_runnable_test_file("tests/common.rs"))
        self.assertFalse(maps._is_runnable_test_file("tests/helpers.py"))
        self.assertFalse(maps._is_runnable_test_file("packages/core/benchmarks/a.test.ts"))

        # Editing the fixture itself still maps to the real spec, not the fixture
        tf_fix = self.cli("tests-for", "src/app/api/__tests__/rls/rights-matrix-access-fixture.ts", "--no-cache")
        self.assertEqual(tf_fix["affected_tests"], ["src/app/api/__tests__/rls/rights-matrix-access.test.ts"])

    def test_v292_inline_rust_tests_and_legacy_consumer_expansion(self):
        # 1. Extractor-confirmed inline Rust #[cfg(test)] route test must survive tests-for, pack, diff-impact, and cargo test
        self.write("Cargo.toml", '[package]\nname = "demo"\nversion = "0.1.0"\n')
        self.write("src/app/api/health/route.ts", "export async function GET() { return Response.json({ ok: true }); }\n")
        self.write(
            "src/lib.rs",
            'pub fn ping() -> bool { true }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn checks_health() { let _ = "/api/health"; }\n}\n',
        )
        self.seed()
        tf = self.cli("tests-for", "src/app/api/health/route.ts", "--no-cache")
        self.assertEqual(tf["affected_tests"], ["src/lib.rs"])
        self.assertIn("cargo test", tf["hz_command"])
        pk = self.cli("pack", "src/app/api/health/route.ts", "--no-cache")
        self.assertEqual(pk["affected_tests"], ["src/lib.rs"])
        self.assertIn("cargo test", pk["hz_command"])
        di = self.cli("diff-impact", "--files", "src/app/api/health/route.ts", "--no-cache")
        self.assertEqual(di["untested_changed_files"], [])
        self.assertIn("cargo test", di["hz_test_command"])

        # 2. Legacy fleet-graph.json with helper-only caller_tests must expand through consumer CI graph (standalone DEFER safe)
        consumer_graph = {
            "schema_version": 1, "tool_version": maps.VERSION, "repo": "vaultdash",
            "git_head": "b" * 40, "incomplete": False, "stacks": ["nextjs"],
            "stats": {"indexed_code_files": 3, "cycles": 0},
            "nodes": {
                "files": {
                    "src/lib/sync.ts": {"tested_by": ["src/test/sync-fixture.ts"], "imported_by": []},
                    "src/test/sync-fixture.ts": {"tested_by": ["src/test/sync.test.ts"], "imported_by": []},
                    "src/test/sync.test.ts": {"tested_by": [], "imported_by": []},
                },
                "routes": [], "sql_tables": {}, "sql_rpcs": {},
            },
        }
        self.assertIsNotNone(maps._ci_cache_save("vaultdash", "b" * 40, consumer_graph))
        maps._load_section("_69_context")
        legacy_fleet = {
            "contracts": {
                "http_contracts": [{
                    "verified": True,
                    "caller_repo": "vaultdash", "caller_file": "src/lib/sync.ts",
                    "receiver_repo": "propvault", "receiver_file": "src/app/api/export/rules/route.ts",
                    "route": "/api/export/rules", "kind": "http",
                    "caller_tests": ["src/test/sync-fixture.ts"],
                }],
            },
        }
        prov_graph = {"repo": "propvault"}
        rows = maps._consumer_tests(
            prov_graph, legacy_fleet, {"src/app/api/export/rules/route.ts"},
            [{"route": "/api/export/rules", "file": "src/app/api/export/rules/route.ts"}], {},
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["files"], ["src/test/sync.test.ts"])
        self.assertIn("npx vitest run src/test/sync.test.ts", rows[0]["hz_command"])

    def test_v292_swift_same_module_refs_and_legacy_cache_invalidation(self):
        self.write("App/ViewA.swift", "import SwiftUI\nstruct ViewA { let b: ViewB? = nil }\n")
        self.write("App/ViewB.swift", "import SwiftUI\nstruct ViewB { let a: ViewA? = nil }\n")
        self.seed()
        g = self.cli("graph", "--no-cache")
        self.assertIn("App/ViewB.swift", g["nodes"]["files"]["App/ViewA.swift"]["imports"])
        self.assertIn("App/ViewA.swift", g["nodes"]["files"]["App/ViewB.swift"]["imports"])
        self.assertEqual(g["cycles"], [])
        self.assertEqual(g["stats"]["cycles"], 0)
        self.assertEqual(len(g["type_cycles"]), 1)

        # Overwrite real CI cache entry with a legacy pre-V2.9.2 Swift artifact (imports without type_imports)
        legacy = json.loads(json.dumps(g))
        for fn in ("App/ViewA.swift", "App/ViewB.swift"):
            legacy["nodes"]["files"][fn].pop("type_imports", None)
        legacy["cycles"] = [["App/ViewA.swift", "App/ViewB.swift"]]
        legacy["stats"]["cycles"] = 1
        head = g["git_head"]
        self.assertIsNotNone(maps._ci_cache_save(g["repo"], head, legacy))
        # Fleet inventory must also normalize legacy Swift-only cycles to 0
        maps._load_section("_70_fleet")
        fg, _ = maps._build_fleet_graph(hydrated_graphs={g["repo"]: (head[:12], legacy)})
        self.assertEqual(fg["repos"][g["repo"]]["cycles"], 0)
        # Hydrated local path must reject the legacy Swift artifact and rebuild cleanly (not hydrated_from_ci)
        rebuilt = self.cli("graph", "--live")
        self.assertFalse(rebuilt.get("hydrated_from_ci"))
        self.assertEqual(rebuilt["cycles"], [])
        self.assertEqual(rebuilt["stats"]["cycles"], 0)

    def test_v293_hydrate_sorts_by_created_at_prefers_main_and_refreshes_reruns(self):
        import io, tempfile, zipfile
        from datetime import datetime, timezone
        from pathlib import Path

        def iso_utc(ts: float) -> str:
            return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        def make_zip(repo, sha, marker_val):
            g_obj = {
                "schema_version": 1, "tool_version": maps.VERSION, "repo": repo, "git_head": sha,
                "incomplete": False, "stacks": ["nextjs"], "stats": {"indexed_code_files": marker_val},
                "nodes": {"files": {}, "routes": [], "sql_rpcs": {}, "sql_tables": {}, "workflows": [], "context_manifest_routes": []},
            }
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("repo-graph.json", json.dumps(g_obj))
            return buf.getvalue()

        now = int(time.time())
        t_old = now - 600
        t_new = now - 500
        t_pr = now - 400
        t_fork = now - 350
        t_rerun = t_new + 3

        sha_old = "a" * 40
        sha_new = "b" * 40
        sha_pr = "c" * 40
        sha_fork = "d" * 40
        zip_old = make_zip("propvault", sha_old, 1)
        zip_new = make_zip("propvault", sha_new, 2)
        zip_rerun = make_zip("propvault", sha_new, 3)
        zip_pr = make_zip("propvault", sha_pr, 9)
        zip_fork = make_zip("propvault", sha_fork, 8)

        with tempfile.TemporaryDirectory() as td:
            st_dir = str(Path(td) / "st")
            with mock.patch.dict(os.environ, {"FLEET_REPO_MAP_STATE_DIR": st_dir}):
                # Case 1: Non-monotonic IDs (older main has higher ID) + newer PR branch + newer fork:main PR -> must pick base main!
                arts_list = [
                    {"id": 900, "name": "repo-graph", "expired": False, "created_at": iso_utc(t_old),
                     "workflow_run": {"head_sha": sha_old, "head_branch": "main", "repository_id": 10, "head_repository_id": 10}},
                    {"id": 850, "name": "repo-graph", "expired": False, "created_at": iso_utc(t_new),
                     "workflow_run": {"head_sha": sha_new, "head_branch": "main", "repository_id": 10, "head_repository_id": 10}},
                    {"id": 950, "name": "repo-graph", "expired": False, "created_at": iso_utc(t_pr),
                     "workflow_run": {"head_sha": sha_pr, "head_branch": "feat/pr-branch", "repository_id": 10, "head_repository_id": 10}},
                    {"id": 960, "name": "repo-graph", "expired": False, "created_at": iso_utc(t_fork),
                     "workflow_run": {"head_sha": sha_fork, "head_branch": "main", "repository_id": 10, "head_repository_id": 999}},
                    {"id": 970, "name": "repo-graph", "expired": False, "created_at": "not-a-timestamp",
                     "workflow_run": "malformed-not-a-dict"},
                ]
                zips = {900: zip_old, 850: zip_new, 950: zip_pr, 960: zip_fork, 851: zip_rerun}
                dl_calls = []

                def fake_run(cmd, **kw):
                    joined = " ".join(str(x) for x in cmd)
                    if "artifacts?name=repo-graph" in joined:
                        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"artifacts": arts_list}), stderr="")
                    for aid, zb in zips.items():
                        if f"/actions/artifacts/{aid}/zip" in joined:
                            dl_calls.append(aid)
                            return subprocess.CompletedProcess(cmd, 0, stdout=zb, stderr=b"")
                    raise AssertionError(f"unexpected cmd: {cmd}")

                with mock.patch.object(maps.shutil, "which", return_value="/usr/bin/gh"), \
                     mock.patch.object(maps.subprocess, "run", side_effect=fake_run):
                    r1 = maps._hydrate_ci_graph(None, repo_slug="kjgryboski/propvault", allow_latest=True)
                    self.assertTrue(r1["ok"], r1)
                    self.assertEqual(r1["sha"], sha_new)
                    self.assertEqual(r1["artifact_id"], 850)
                    self.assertEqual(dl_calls, [850])

                    # Case 2: Unchanged artifact created_at <= cache mtime -> instant cache hit, zero downloads
                    r2 = maps._hydrate_ci_graph(None, repo_slug="kjgryboski/propvault", allow_latest=True)
                    self.assertTrue(r2["ok"], r2)
                    self.assertTrue(r2["cached"])
                    self.assertEqual(dl_calls, [850])

                    # Case 3: Newer rerun on same sha_new created after cache file mtime (still well within TTL) -> refreshes cache!
                    cache_p = Path(r1["path"])
                    os.utime(cache_p, (t_new, t_new))
                    arts_list.append(
                        {"id": 851, "name": "repo-graph", "expired": False, "created_at": iso_utc(t_rerun),
                         "workflow_run": {"head_sha": sha_new, "head_branch": "main", "repository_id": 10, "head_repository_id": 10}}
                    )
                    r3 = maps._hydrate_ci_graph(None, repo_slug="kjgryboski/propvault", allow_latest=True)
                    self.assertTrue(r3["ok"], r3)
                    self.assertFalse(r3.get("cached"))
                    self.assertEqual(r3["artifact_id"], 851)
                    self.assertEqual(dl_calls, [850, 851])
                    loaded = maps._ci_cache_load("propvault", sha_new)
                    self.assertEqual(loaded["stats"]["indexed_code_files"], 3)

                    # Case 4: Explicit sha selects newest rerun artifact for that sha
                    r4 = maps._hydrate_ci_graph(None, repo_slug="kjgryboski/propvault", sha=sha_new, force=True)
                    self.assertTrue(r4["ok"], r4)
                    self.assertEqual(r4["artifact_id"], 851)

                    # Case 5: Repo with no main/master branch falls back cleanly to newest created_at
                    arts_dev = [
                        {"id": 900, "name": "repo-graph", "expired": False, "created_at": iso_utc(t_old),
                         "workflow_run": {"head_sha": sha_old, "head_branch": "develop"}},
                        {"id": 850, "name": "repo-graph", "expired": False, "created_at": iso_utc(t_new),
                         "workflow_run": {"head_sha": sha_new, "head_branch": "develop"}},
                    ]
                    def fake_dev(cmd, **kw):
                        joined = " ".join(str(x) for x in cmd)
                        if "artifacts?name=repo-graph" in joined:
                            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"artifacts": arts_dev}), stderr="")
                        return fake_run(cmd, **kw)
                    with mock.patch.object(maps.subprocess, "run", side_effect=fake_dev):
                        r5 = maps._hydrate_ci_graph(None, repo_slug="kjgryboski/propvault", allow_latest=True, force=True)
                        self.assertTrue(r5["ok"], r5)
                        self.assertEqual(r5["artifact_id"], 850)

            # Case 6: Symlinked ci-cache -> clean-room dir MUST refuse with exit 2 BEFORE any zip download!
            cr_target = Path(td) / "ledgercheck-cache"
            cr_target.mkdir(mode=0o700)
            benign_state = Path(td) / "benign-state"
            benign_state.mkdir(mode=0o700)
            os.symlink(str(cr_target), str(benign_state / "ci-cache"))
            dl_calls_sym = []

            def fake_run_sym(cmd, **kw):
                joined = " ".join(str(x) for x in cmd)
                if "artifacts?name=repo-graph" in joined:
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"artifacts": [
                        {"id": 851, "name": "repo-graph", "expired": False, "created_at": iso_utc(t_rerun),
                         "workflow_run": {"head_sha": sha_new, "head_branch": "main"}},
                    ]}), stderr="")
                dl_calls_sym.append(joined)
                raise AssertionError(f"must refuse before downloading zip: {cmd}")

            with mock.patch.dict(os.environ, {"FLEET_REPO_MAP_STATE_DIR": str(benign_state)}), \
                 mock.patch.object(maps.shutil, "which", return_value="/usr/bin/gh"), \
                 mock.patch.object(maps.subprocess, "run", side_effect=fake_run_sym):
                with self.assertRaises(SystemExit) as cm:
                    maps._hydrate_ci_graph(None, repo_slug="kjgryboski/propvault", allow_latest=True)
                self.assertEqual(cm.exception.code, 2)
                self.assertEqual(dl_calls_sym, [])

    def test_v294_react_cache_wrapper_and_python_module_auth_helper(self) -> None:
        """v2.9.4: React cache() (named/aliased/default/namespace, excluding member props/shadowing) and polarity-safe Python compare_digest helpers."""
        import subprocess, sys, tempfile
        from pathlib import Path
        TOOLS_DIR = TOOL.parent
        with tempfile.TemporaryDirectory(prefix="v294_auth_") as td:
            root = Path(td)
            (root / "package.json").write_text('{"name":"v294-app","dependencies":{"next":"16.0.0","react":"19.0.0"}}\n', encoding="utf-8")
            (root / "src" / "lib").mkdir(parents=True)
            (root / "src" / "lib" / "other-cache.ts").write_text(
                'export function cache<T>(fn: T): T { return fn; }\n', encoding="utf-8",
            )
            (root / "src" / "app" / "v3").mkdir(parents=True)
            (root / "src" / "app" / "v3" / "gate.ts").write_text(
                'import { cache } from "react";\n'
                'import { cache as memo } from "react";\n'
                'import React from "react";\n'
                'import * as ReactNS from "react";\n'
                'import { cache as otherCache } from "../../lib/other-cache";\n'
                'async function ask(supabase: any) { return await supabase.auth.getUser(); }\n'
                'const answerNamed = cache(ask);\n'
                'const answerAliased = memo(ask);\n'
                'const answerDefault = React.cache(ask);\n'
                'const answerNamespace = ReactNS.cache(ask);\n'
                'const badProp = (cache as any).foo(ask);\n'
                'const badOther = otherCache(ask);\n'
                'function runShadowed(s: any) { const cache = <T>(fn: T): T => fn; return cache(ask)(s); }\n'
                'const badShadow = runShadowed;\n'
                'export async function checkNamed(s: any) { return answerNamed(s); }\n'
                'export async function checkAliased(s: any) { return answerAliased(s); }\n'
                'export async function checkDefault(s: any) { return answerDefault(s); }\n'
                'export async function checkNamespace(s: any) { return answerNamespace(s); }\n'
                'export async function checkBadProp(s: any) { return badProp(s); }\n'
                'export async function checkBadOther(s: any) { return badOther(s); }\n'
                'export async function checkBadShadow(s: any) { return badShadow(s); }\n',
                encoding="utf-8",
            )
            for fname, fn_call in [
                ("named-action.ts", "checkNamed"),
                ("aliased-action.ts", "checkAliased"),
                ("default-action.ts", "checkDefault"),
                ("ns-action.ts", "checkNamespace"),
                ("bad-prop-action.ts", "checkBadProp"),
                ("bad-other-action.ts", "checkBadOther"),
                ("bad-shadow-action.ts", "checkBadShadow"),
            ]:
                (root / "src" / "app" / "v3" / fname).write_text(
                    f'"use server";\nimport {{ {fn_call} }} from "./gate";\n'
                    f'export async function run(s: any) {{ const r = await {fn_call}(s); if (!r) return {{ ok: false }}; return {{ ok: true }}; }}\n',
                    encoding="utf-8",
                )
            (root / "solver").mkdir()
            (root / "solver" / "server.py").write_text(
                "import hmac\n"
                "import secrets\n"
                "from http.server import BaseHTTPRequestHandler\n\n"
                "def _is_authorized_hmac(header: str, expected: str) -> bool:\n"
                "    if not expected or not header:\n"
                "        return False\n"
                "    return hmac.compare_digest(header, expected)\n\n"
                "def _is_authorized_secrets(header: str, expected: str) -> bool:\n"
                "    if not secrets.compare_digest(header, expected):\n"
                "        return False\n"
                "    return True\n\n"
                "def _is_unauthorized(header: str, expected: str) -> bool:\n"
                "    return not hmac.compare_digest(header, expected)\n\n"
                "def _log_only(header: str, expected: str) -> bool:\n"
                "    if hmac.compare_digest(header, expected):\n"
                "        print('ok')\n"
                "    return True\n\n"
                "def _fail_open(header: str, expected: str) -> bool:\n"
                "    if not expected:\n"
                "        return True\n"
                "    return hmac.compare_digest(header, expected)\n\n"
                "def _or_bypass(header: str, expected: str) -> bool:\n"
                "    return not expected or hmac.compare_digest(header, expected)\n\n"
                "def _nested_unused(header: str, expected: str) -> bool:\n"
                "    def _inner(a: str, b: str) -> bool:\n"
                "        return hmac.compare_digest(a, b)\n"
                "    return True\n\n"
                "async def _async_helper(header: str, expected: str) -> bool:\n"
                "    return hmac.compare_digest(header, expected)\n\n"
                "def _redefined(header: str, expected: str) -> bool:\n"
                "    return hmac.compare_digest(header, expected)\n\n"
                "def _redefined(header: str, expected: str) -> bool:\n"
                "    return True\n\n"
                "def _match_bypass(header: str, expected: str) -> bool:\n"
                "    match header:\n"
                "        case 'admin':\n"
                "            return True\n"
                "    return hmac.compare_digest(header, expected)\n\n"
                "class Handler(BaseHTTPRequestHandler):\n"
                "    def do_GET(self):\n"
                "        if self.path == '/authz-hmac':\n"
                "            if not _is_authorized_hmac('a', 'b'):\n"
                "                return\n"
                "            return\n"
                "        if self.path == '/authz-secrets':\n"
                "            if not _is_authorized_secrets('a', 'b'):\n"
                "                return\n"
                "            return\n"
                "        if self.path == '/bad-inverted':\n"
                "            if not _is_unauthorized('a', 'b'):\n"
                "                return\n"
                "            return\n"
                "        if self.path == '/bad-log':\n"
                "            if not _log_only('a', 'b'):\n"
                "                return\n"
                "            return\n"
                "        if self.path == '/bad-fail-open':\n"
                "            if not _fail_open('a', 'b'):\n"
                "                return\n"
                "            return\n"
                "        if self.path == '/bad-or-bypass':\n"
                "            if not _or_bypass('a', 'b'):\n"
                "                return\n"
                "            return\n"
                "        if self.path == '/bad-nested':\n"
                "            if not _nested_unused('a', 'b'):\n"
                "                return\n"
                "            return\n"
                "        if self.path == '/bad-async':\n"
                "            if not _async_helper('a', 'b'):\n"
                "                return\n"
                "            return\n"
                "        if self.path == '/bad-redef':\n"
                "            if not _redefined('a', 'b'):\n"
                "                return\n"
                "            return\n"
                "        if self.path == '/bad-match':\n"
                "            if not _match_bypass('a', 'b'):\n"
                "                return\n"
                "            return\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            ram_out = subprocess.run(
                [sys.executable, str(TOOLS_DIR / "route-auth-map"), "audit", "--root", str(root), "--json"],
                capture_output=True, text=True, check=True,
            )
            ram_data = json.loads(ram_out.stdout)
            by_file = {r["file"]: r for r in ram_data["items"]}
            for good in ("named-action.ts", "aliased-action.ts", "default-action.ts", "ns-action.ts"):
                r = by_file[f"src/app/v3/{good}"]
                self.assertEqual(r["auth_class"], "session-rbac", f"{good}: {r}")
                self.assertIn("auth.getUser", r["auth_guards"])
            for bad in ("bad-prop-action.ts", "bad-other-action.ts", "bad-shadow-action.ts"):
                r = by_file[f"src/app/v3/{bad}"]
                self.assertEqual(r["auth_class"], "public-or-unclassified", f"{bad}: {r}")

            # Verify v2.9.4 fingerprint salts bumped in both binaries
            self.assertIn("react-cache-v294", (TOOLS_DIR / "route-auth-map").read_text(encoding="utf-8"))
            self.assertIn("py_auth_helpers_v294", (TOOLS_DIR / "fleet-repo-map").read_text(encoding="utf-8"))

            g_out = subprocess.run(
                [sys.executable, str(TOOLS_DIR / "fleet-repo-map"), "graph", "--root", str(root), "--json"],
                capture_output=True, text=True, check=True,
            )
            graph = json.loads(g_out.stdout)
            py_routes = {r["route"]: r for r in graph["nodes"]["routes"] if r.get("file") == "solver/server.py"}
            self.assertEqual(py_routes["/authz-hmac"]["auth_class"], "cron-or-token")
            self.assertEqual(py_routes["/authz-secrets"]["auth_class"], "cron-or-token")
            for bad_path in ("/bad-inverted", "/bad-log", "/bad-fail-open", "/bad-or-bypass", "/bad-nested", "/bad-async", "/bad-redef", "/bad-match"):
                self.assertEqual(py_routes[bad_path]["auth_class"], "public-or-unclassified", f"{bad_path}: {py_routes[bad_path]}")
