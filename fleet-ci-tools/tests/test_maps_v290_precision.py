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
