#!/usr/bin/env python3
"""Unit tests for route-auth-map v2."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

TOOL_PATH = Path(__file__).resolve().parent.parent / "bin" / "route-auth-map"


def load_module():
    loader = importlib.machinery.SourceFileLoader("route_auth_map_v2", str(TOOL_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = mod
    loader.exec_module(mod)
    return mod


RAM = load_module()


class TestRouteAuthMapV2(unittest.TestCase):
    def _run(self, *args: str, env_extra: dict[str, str] | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, str(TOOL_PATH), *args],
            env=env,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=15,
        )

    def test_bookclub_define_api_route_and_generics(self):
        src_admin = """
import { defineApiRoute } from '@/lib/api-route';
import { createAdminSupabase } from '@/lib/supabase/server';
export const POST = defineApiRoute<MyBody>(
  { auth: 'admin', rateBudget: 'admin-ab' },
  async (req) => {
    const db = createAdminSupabase();
    return db.rpc('assign_ab_variant', {});
  }
);
"""
        rec = RAM.analyze_file("src/app/api/admin/ab/route.ts", src_admin, is_api_route=True)
        assert rec is not None
        self.assertEqual(rec["auth_class"], "session-rbac")
        self.assertIn("defineApiRoute:auth=admin", rec["auth_guards"])
        self.assertTrue(rec["rate_limited"])
        self.assertTrue(rec["uses_service_role"])
        self.assertEqual(rec["rpcs"], ["assign_ab_variant"])

        src_public = """
import { defineApiRoute } from '@/lib/api-route';
export const GET = defineApiRoute({ auth: 'public', rateBudget: 'pub' }, async () => null);
"""
        rec_pub = RAM.analyze_file("src/app/api/public/info/route.ts", src_public, is_api_route=True)
        assert rec_pub is not None
        self.assertEqual(rec_pub["auth_class"], "public-explicit")
        self.assertIn("defineApiRoute:public", rec_pub["auth_guards"])

    def test_bookclub_define_api_route_nested_generic_with_arrow(self):
        src = """
import { defineApiRoute } from '@/lib/api-route';
export const POST = defineApiRoute<Record<string, (x: number) => void>>(
  { auth: 'staff', rateBudget: 'staff-op' },
  async () => null
);
"""
        rec = RAM.analyze_file("src/app/api/staff/op/route.ts", src, is_api_route=True)
        assert rec is not None
        self.assertEqual(rec["auth_class"], "session-rbac")
        self.assertIn("defineApiRoute:auth=staff", rec["auth_guards"])

    def test_propvault_admin_wrappers(self):
        src = """
import { withAdminMutation } from '@/lib/admin-route';
import { getAdminSessionIdentity } from '@/lib/admin-auth';
export const PATCH = withAdminMutation(async (req) => {
  const admin = await getAdminSessionIdentity(req);
  return admin;
});
"""
        rec = RAM.analyze_file("src/app/api/admin/flags/[id]/route.ts", src, is_api_route=True)
        assert rec is not None
        self.assertEqual(rec["auth_class"], "session-rbac")
        self.assertIn("withAdminMutation", rec["auth_guards"])
        self.assertIn("getAdminSessionIdentity", rec["auth_guards"])

    def test_vaultdash_cron_and_admin_client_typed(self):
        src = """
import { runScopedQueueTask } from '@/lib/cron/task-runner';
import { createAdminClientTyped } from '@/lib/supabase/admin';
export async function POST(request: Request) {
  return runScopedQueueTask({ request, work: async () => createAdminClientTyped().from('jobs') });
}
"""
        rec = RAM.analyze_file("src/app/api/tasks/finalize/route.ts", src, is_api_route=True)
        assert rec is not None
        self.assertEqual(rec["auth_class"], "cron-or-token")
        self.assertTrue(rec["uses_service_role"])
        self.assertIn("createAdminClientTyped", rec["db_clients"])
        self.assertIn("jobs", rec["tables"])

    def test_per_method_scoping_flags_unguarded_delete(self):
        src = """
import { getAuthContext, requireUser } from '@/lib/api-helpers';
export async function GET(req: Request) {
  const auth = await getAuthContext(req);
  return requireUser(auth);
}
export async function DELETE(req: Request) {
  return new Response('oops');
}
"""
        rec = RAM.analyze_file("src/app/api/items/route.ts", src, is_api_route=True)
        assert rec is not None
        self.assertTrue(rec["has_unguarded_method"])
        self.assertEqual(rec["unguarded_methods"], ["DELETE"])
        self.assertEqual(rec["method_auth"]["GET"]["auth_class"], "session-rbac")
        self.assertEqual(rec["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")

    def test_named_exports_isolate_method_guards(self):
        src = """
import { requireAdmin } from '@/lib/auth';
async function read(req: Request) { return requireAdmin(req); }
async function remove() { return null; }
export { read as GET, remove as DELETE };
"""
        rec = RAM.analyze_file("src/app/api/named/route.ts", src, is_api_route=True)
        assert rec is not None
        self.assertTrue(rec["has_unguarded_method"])
        self.assertEqual(rec["unguarded_methods"], ["DELETE"])
        self.assertEqual(rec["method_auth"]["GET"]["auth_class"], "session-rbac")
        self.assertEqual(rec["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")

    def test_expression_arrow_asi_boundary_isolates_named_exports(self):
        src = """
import { requireAdmin } from '@/lib/auth';
const remove = () => new Response(null, { status: 204 })
async function read(req: Request) {
  await requireAdmin(req);
  return Response.json({});
}
export { read as GET, remove as DELETE };
"""
        rec = RAM.analyze_file("src/app/api/asi/route.ts", src, is_api_route=True)
        assert rec is not None
        self.assertTrue(rec["has_unguarded_method"])
        self.assertEqual(rec["unguarded_methods"], ["DELETE"])
        self.assertEqual(rec["method_auth"]["GET"]["auth_class"], "session-rbac")
        self.assertEqual(rec["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")

    def test_local_helper_propagation(self):
        src = """
import { getAuthContext, requireOwnerRole } from '@/lib/api-helpers';
async function authorize(req: Request) {
  const auth = await getAuthContext(req);
  return requireOwnerRole(auth);
}
export async function GET(req: Request) {
  return authorize(req);
}
export async function PATCH(req: Request) {
  return authorize(req);
}
"""
        rec = RAM.analyze_file("src/app/api/saved/route.ts", src, is_api_route=True)
        assert rec is not None
        self.assertFalse(rec["has_unguarded_method"])
        self.assertEqual(rec["method_auth"]["GET"]["auth_class"], "session-rbac")
        self.assertEqual(rec["method_auth"]["PATCH"]["auth_class"], "session-rbac")

    def test_wrapper_reference_to_local_handler_inherits_guards(self):
        src = """
import { withAdminMutation } from '@/lib/admin-route';
import { withPublicFirmDataInvalidation } from '@/lib/public-cache-invalidation';
const patchFirm = withAdminMutation(async () => null);
export const PATCH = withPublicFirmDataInvalidation(patchFirm, { scope: 'firm' });
"""
        rec = RAM.analyze_file("src/app/api/admin/firms/[id]/route.ts", src, is_api_route=True)
        assert rec is not None
        self.assertEqual(rec["auth_class"], "session-rbac")
        self.assertEqual(rec["method_auth"]["PATCH"]["auth_class"], "session-rbac")

    def test_dot_call_no_helper_collision_and_block_comment_space(self):
        src = """
import { requireAdmin } from '@/lib/auth';
function check(req: Request) { return requireAdmin(req); }
export async function GET(req: Request) { return check(req); }
export async function DELETE(v: any) { return v.check(1); }
"""
        rec = RAM.analyze_file("src/app/api/dot/route.ts", src, is_api_route=True)
        assert rec is not None
        self.assertTrue(rec["has_unguarded_method"])
        self.assertEqual(rec["unguarded_methods"], ["DELETE"])

        src_bc = "import { requireAdmin } from '@/lib/auth';\nexport async function GET(req: Request) { return/*x*/requireAdmin(req); }\n"
        rec_bc = RAM.analyze_file("src/app/api/bc/route.ts", src_bc, is_api_route=True)
        assert rec_bc is not None
        self.assertEqual(rec_bc["auth_class"], "session-rbac")

    def test_origin_guard_alone_stays_unclassified(self):
        src = """
import { requireTrustedMutatingOrigin } from '@/lib/origin';
export async function POST(req: Request) {
  requireTrustedMutatingOrigin(req);
  return new Response('ok');
}
"""
        rec = RAM.analyze_file("src/app/api/form/route.ts", src, is_api_route=True)
        assert rec is not None
        self.assertEqual(rec["auth_class"], "public-or-unclassified")
        self.assertEqual(rec["auth_guards"], [])
        self.assertIn("requireTrustedMutatingOrigin", rec["origin_guards"])

    def test_regex_braces_nested_templates_and_define_object_scope(self):
        src_rx = """
import { requireAdmin } from '@/lib/auth';
export async function GET(req: Request) {
  const s = 'x'.replace(/}/g, '');
  return requireAdmin(req) || s;
}
"""
        r_rx = RAM.analyze_file("src/app/api/rx/route.ts", src_rx, is_api_route=True)
        assert r_rx is not None
        self.assertEqual(r_rx["method_auth"]["GET"]["auth_class"], "session-rbac")

        src_tpl = """
export async function GET() {
  return `hi ${true ? `requireAdmin()` : 'b'}`;
}
"""
        r_tpl = RAM.analyze_file("src/app/api/tpl/route.ts", src_tpl, is_api_route=True)
        assert r_tpl is not None
        self.assertEqual(r_tpl["auth_class"], "public-or-unclassified")

        src_nested = """
import { defineApiRoute } from '@/lib/api-route';
export const POST = defineApiRoute({ rateBudget: 'pub', schema: { auth: 'admin' } }, async () => null);
"""
        r_nested = RAM.analyze_file("src/app/api/nested/route.ts", src_nested, is_api_route=True)
        assert r_nested is not None
        self.assertEqual(r_nested["auth_class"], "public-or-unclassified")

        src_client_admin = """
import { defineApiRoute } from '@/lib/api-route';
export const POST = defineApiRoute({ auth: 'admin', client: 'admin' }, async () => null);
"""
        r_ca = RAM.analyze_file("src/app/api/ca/route.ts", src_client_admin, is_api_route=True)
        assert r_ca is not None
        self.assertTrue(r_ca["uses_service_role"])

    def test_regex_literal_with_quote_or_backtick_preserves_exports(self):
        src = """
import { getAuthContext } from '@/lib/api-helpers';
function esc(v: string) {
  return v.replace(/"/g, '&quot;').replace(/[\\\\`*_]/g, 'x');
}
export async function GET(req: Request) {
  const auth = await getAuthContext(req);
  return esc(String(auth));
}
"""
        rec = RAM.analyze_file("src/app/api/esc/route.ts", src, is_api_route=True)
        assert rec is not None
        self.assertEqual(rec["methods"], ["GET"])
        self.assertEqual(rec["auth_class"], "session-rbac")

    def test_string_literals_and_comments_do_not_create_fake_guards(self):
        src = """
// requireAdmin(req)
export async function GET() {
  const msg = "Please call requireAdmin() or createAdminClient() or db.rpc('fake_rpc') before proceeding";
  return new Response(msg);
}
"""
        rec = RAM.analyze_file("src/app/api/fake/route.ts", src, is_api_route=True)
        assert rec is not None
        self.assertEqual(rec["auth_class"], "public-or-unclassified")
        self.assertFalse(rec["uses_service_role"])
        self.assertEqual(rec["rpcs"], [])

    def test_route_delegation_inherits_guards(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src/app/api/eye/recon").mkdir(parents=True)
            (root / "src/app/api/eye/snap").mkdir(parents=True)
            (root / "src/app/api/eye/recon/route.ts").write_text(
                "import { requireScannerWorker } from '@/lib/scanner';\n"
                "export async function POST(req: Request) { return requireScannerWorker(req); }\n",
                encoding="utf-8",
            )
            (root / "src/app/api/eye/snap/route.ts").write_text(
                "import { POST as reconPOST } from '../recon/route';\n"
                "export const POST = reconPOST;\n",
                encoding="utf-8",
            )
            r = self._run("audit", "--root", str(root), "--json", "--no-cache")
            self.assertEqual(r.returncode, 0, r.stderr)
            items = json.loads(r.stdout)["items"]
            snap = next(x for x in items if x["route"] == "/api/eye/snap")
            self.assertEqual(snap["auth_class"], "cron-or-token")
            self.assertIn("requireScannerWorker", snap["auth_guards"])
            self.assertEqual(snap["delegated_from"], ["src/app/api/eye/recon/route:POST"])
            self.assertFalse(any(g.startswith("delegated:") for g in snap["auth_guards"]))

    def test_unguarded_cyclic_and_partial_delegation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for sub in ("a", "b", "ca", "cb", "pm", "pd"):
                (root / f"src/app/api/{sub}").mkdir(parents=True)
            (root / "src/app/api/b/route.ts").write_text("export async function POST() { return null; }\n", encoding="utf-8")
            (root / "src/app/api/a/route.ts").write_text(
                "import { POST as bPOST } from '../b/route';\nexport const POST = bPOST;\n",
                encoding="utf-8",
            )
            (root / "src/app/api/ca/route.ts").write_text("export { POST } from '../cb/route';\n", encoding="utf-8")
            (root / "src/app/api/cb/route.ts").write_text("export { POST } from '../ca/route';\n", encoding="utf-8")
            (root / "src/app/api/pm/route.ts").write_text(
                "import { requireAdmin } from '@/lib/auth';\n"
                "export async function GET(req: Request) { return requireAdmin(req); }\n"
                "export async function POST() { return null; }\n",
                encoding="utf-8",
            )
            (root / "src/app/api/pd/route.ts").write_text("export { POST } from '../pm/route';\n", encoding="utf-8")

            r = self._run("audit", "--root", str(root), "--unclassified", "--json", "--no-cache")
            self.assertEqual(r.returncode, 0, r.stderr)
            routes = {x["route"] for x in json.loads(r.stdout)["items"]}
            self.assertEqual(routes, {"/api/a", "/api/b", "/api/ca", "/api/cb", "/api/pd", "/api/pm"})

    def test_no_cache_writes_zero_files(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "app"
            cache_xdg = Path(td) / "xdg"
            (root / "src/app/api/ping").mkdir(parents=True)
            (root / "src/app/api/ping/route.ts").write_text("export async function GET() { return null; }\n", encoding="utf-8")
            r = self._run("status", "--root", str(root), "--json", "--no-cache", env_extra={"XDG_RUNTIME_DIR": str(cache_xdg)})
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse((cache_xdg / "route-auth-map").exists())

    def test_cache_eviction_and_stale_tmp_reap(self):
        with tempfile.TemporaryDirectory() as td:
            cdir = Path(td) / "c"
            cdir.mkdir(mode=0o700)
            old_tmp = cdir / ".stale.123.abcdef.tmp"
            old_tmp.write_bytes(b"x" * 100)
            old_ts = time.time() - 600
            os.utime(old_tmp, (old_ts, old_ts))
            fresh_a = cdir / "a.json"
            fresh_a.write_bytes(b"a" * 500)
            fresh_b = cdir / "b.json"
            fresh_b.write_bytes(b"b" * 500)
            os.utime(fresh_a, (time.time() - 10, time.time() - 10))
            os.utime(fresh_b, (time.time(), time.time()))
            dfd = os.open(str(cdir), os.O_RDONLY | os.O_DIRECTORY)
            try:
                removed, rem_bytes = RAM._evict_cache_dir(dfd, keep_name="b.json", ttl_s=7200, max_files=8, max_bytes=600)
            finally:
                os.close(dfd)
            self.assertEqual(removed, 2)
            self.assertEqual(rem_bytes, 500)
            self.assertFalse(old_tmp.exists())
            self.assertFalse(fresh_a.exists())
            self.assertTrue(fresh_b.exists())

    def test_cleanroom_exit_2_tokens(self):
        for tok in ("ledgercheck", "lcui", "fliff-kalshi-tracker"):
            with tempfile.TemporaryDirectory() as td:
                bad = Path(td) / f"repo-{tok}"
                bad.mkdir()
                r = self._run("status", "--root", str(bad), "--no-cache")
                self.assertEqual(r.returncode, 2, f"{tok} expected exit 2, got {r.returncode}: {r.stderr}")

    def test_cleanroom_git_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "broken-git"
            root.mkdir()
            (root / ".git").write_text("gitdir: /nonexistent/path\n", encoding="utf-8")
            r = self._run("status", "--root", str(root), "--no-cache")
            self.assertEqual(r.returncode, 2, r.stderr)

    def test_nested_git_subdir_checks_remote_cleanroom(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "clean-outer"
            sub = repo / "apps" / "web"
            sub.mkdir(parents=True)
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", "https://example.com/ledgercheck.git"], check=True)
            r = self._run("status", "--root", str(sub), "--no-cache")
            self.assertEqual(r.returncode, 2, r.stderr)



    def test_asi_trailing_string_literal_helper_and_cli_audit(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rf = root / "src/app/api/items/route.ts"
            rf.parent.mkdir(parents=True)
            rf.write_text(
                """
const locale = (req: Request) =>
  req.headers.get('accept-language') ?? 'en'

async function read(req: Request) {
  await requireAdmin(req)
  return Response.json({})
}

const remove = (req: Request) =>
  new Response(null, {
    headers: { 'Content-Language': locale(req) }
  })

export { read as GET, remove as DELETE }
""",
                encoding="utf-8",
            )
            info = RAM.analyze_file(rf.relative_to(root).as_posix(), rf.read_text(encoding="utf-8"), True)
            self.assertEqual(info["method_auth"]["GET"]["auth_class"], "session-rbac")
            self.assertEqual(info["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
            self.assertTrue(info["has_unguarded_method"])
            self.assertEqual(info["unguarded_methods"], ["DELETE"])

            r = self._run("audit", "--root", str(root), "--unclassified", "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            payload = json.loads(r.stdout)
            files = [it["file"] for it in payload["items"]]
            self.assertIn("src/app/api/items/route.ts", files)

    def test_asi_trailing_template_regex_ternary_and_postfix(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rf = root / "src/app/api/edge/route.ts"
            rf.parent.mkdir(parents=True)
            rf.write_text(
                r"""
const tmpl = (x: string) => `prefix-${x}`
const re = (x: string) => /foo\/bar/i
const tern = (ok: boolean) => ok
  ? 'yes'
  : 'no'
let counter = 0
const bump = () => counter++

async function guarded(req: Request) {
  await requireAdmin(req)
  return Response.json({ ok: true })
}

export const GET = guarded
export const DELETE = () => Response.json({ t: tmpl('a'), r: re('b'), c: tern(true), n: bump() })
""",
                encoding="utf-8",
            )
            info = RAM.analyze_file(rf.relative_to(root).as_posix(), rf.read_text(encoding="utf-8"), True)
            self.assertEqual(info["method_auth"]["GET"]["auth_class"], "session-rbac")
            self.assertEqual(info["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
            self.assertTrue(info["has_unguarded_method"])
            self.assertEqual(info["unguarded_methods"], ["DELETE"])

    def test_regex_inside_template_interpolation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rf = root / "src/app/api/cron/eye-payout-confirm/route.ts"
            rf.parent.mkdir(parents=True)
            rf.write_text(
                r"""
import { verifyCronAuth } from "@/lib/api-helpers";

const quotedFilterValue = (value: string) => `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;

export async function GET(request: Request) {
  if (!verifyCronAuth(request)) {
    return new Response("Unauthorized", { status: 401 });
  }
  return new Response(quotedFilterValue("a"));
}
""",
                encoding="utf-8",
            )
            info = RAM.analyze_file(rf.relative_to(root).as_posix(), rf.read_text(encoding="utf-8"), True)
            self.assertEqual(info["methods"], ["GET"])
            self.assertEqual(info["auth_class"], "cron-or-token")

    def test_ident_ref_local_variable_shadowing(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rf = root / "src/app/api/shadow/route.ts"
            rf.parent.mkdir(parents=True)
            rf.write_text(
                """
function check() {
  return requireAdmin();
}

export async function GET() {
  return check();
}

export async function DELETE() {
  const check = false;
  return new Response(String(check));
}
""",
                encoding="utf-8",
            )
            info = RAM.analyze_file(rf.relative_to(root).as_posix(), rf.read_text(encoding="utf-8"), True)
            self.assertEqual(info["method_auth"]["GET"]["auth_class"], "session-rbac")
            self.assertEqual(info["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
            self.assertTrue(info["has_unguarded_method"])
            self.assertEqual(info["unguarded_methods"], ["DELETE"])

            rf2 = root / "src/app/api/wrap/route.ts"
            rf2.parent.mkdir(parents=True)
            rf2.write_text(
                """
async function patchFirm(req: Request) {
  await withAdminMutation(req);
  return Response.json({ ok: true });
}

export const PATCH = withPublicFirmDataInvalidation(patchFirm, { scope: "firm" });
""",
                encoding="utf-8",
            )
            info2 = RAM.analyze_file(rf2.relative_to(root).as_posix(), rf2.read_text(encoding="utf-8"), True)
            self.assertEqual(info2["method_auth"]["PATCH"]["auth_class"], "session-rbac")

            rf3 = root / "src/app/api/wrap-alias/route.ts"
            rf3.parent.mkdir(parents=True)
            rf3.write_text(
                """
async function refreshCalendar(req: Request) {
  if (!await verifyCronSecret(req)) return new Response("no", { status: 401 });
  return Response.json({ ok: true });
}
const refresh = withRateLimitUnavailable(refreshCalendar);
export const GET = withRateLimitUnavailable(async function GET(req: Request) {
  return await refresh(req);
});
""",
                encoding="utf-8",
            )
            info3 = RAM.analyze_file(rf3.relative_to(root).as_posix(), rf3.read_text(encoding="utf-8"), True)
            self.assertEqual(info3["method_auth"]["GET"]["auth_class"], "cron-or-token")


    def test_b1_standalone_literal_arrow_helpers_no_bleed(self):
        for expr in ("'en'", "/en/", "`en`"):
            with self.subTest(expr=expr):
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    rf = root / "src/app/api/lit/route.ts"
                    rf.parent.mkdir(parents=True)
                    rf.write_text(
                        f"""
const locale = () => {expr}

async function read(req: Request) {{
  await requireAdmin(req)
  return Response.json({{}})
}}

const remove = () =>
  new Response(null, {{
    headers: {{ 'Content-Language': locale() }}
  }})

export {{ read as GET, remove as DELETE }}
""",
                        encoding="utf-8",
                    )
                    info = RAM.analyze_file(rf.relative_to(root).as_posix(), rf.read_text(encoding="utf-8"), True)
                    self.assertEqual(info["method_auth"]["GET"]["auth_class"], "session-rbac")
                    self.assertEqual(info["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
                    self.assertTrue(info["has_unguarded_method"])
                    self.assertEqual(info["unguarded_methods"], ["DELETE"])
                    r = self._run("audit", "--root", str(root), "--unclassified", "--no-cache", "--json")
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertIn("src/app/api/lit/route.ts", [it["file"] for it in json.loads(r.stdout)["items"]])

    def test_b2_object_key_no_backtrack_and_nested_callback_shadow(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Object key `{ checks: [] }` must not backtrack to helper `check`
            rf1 = root / "src/app/api/objkey/route.ts"
            rf1.parent.mkdir(parents=True)
            rf1.write_text(
                """
function check() { return requireAdmin(); }
export async function GET() { return check(); }
export async function DELETE() { return Response.json({ checks: [] }); }
""",
                encoding="utf-8",
            )
            i1 = RAM.analyze_file(rf1.relative_to(root).as_posix(), rf1.read_text(encoding="utf-8"), True)
            self.assertEqual(i1["method_auth"]["GET"]["auth_class"], "session-rbac")
            self.assertEqual(i1["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
            self.assertTrue(i1["has_unguarded_method"])

            # Nested wrapper callback parameter shadowing
            rf2 = root / "src/app/api/cbshadow/route.ts"
            rf2.parent.mkdir(parents=True)
            rf2.write_text(
                """
function guarded(req: Request) { return requireAdmin(req); }
export async function GET(req: Request) { return guarded(req); }
export const POST = withWrapper(async (req: Request, guarded: (r: Request) => Response) => guarded(req));
export const DELETE = withWrapper(function (guarded: () => Response) { return guarded(); });
""",
                encoding="utf-8",
            )
            i2 = RAM.analyze_file(rf2.relative_to(root).as_posix(), rf2.read_text(encoding="utf-8"), True)
            self.assertEqual(i2["method_auth"]["GET"]["auth_class"], "session-rbac")
            self.assertEqual(i2["method_auth"]["POST"]["auth_class"], "public-or-unclassified")
            self.assertEqual(i2["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
            self.assertTrue(i2["has_unguarded_method"])

            # N1: non-exported `const GET = defineApiRoute(...)` + `export { GET }`
            rf3 = root / "src/app/api/n1/route.ts"
            rf3.parent.mkdir(parents=True)
            rf3.write_text(
                """
const GET = defineApiRoute({ auth: 'admin' }, async () => Response.json({ ok: true }));
export { GET };
""",
                encoding="utf-8",
            )
            i3 = RAM.analyze_file(rf3.relative_to(root).as_posix(), rf3.read_text(encoding="utf-8"), True)
            self.assertEqual(i3["method_auth"]["GET"]["auth_class"], "session-rbac")

            # Opus Med #1: string literals must not fabricate delegations or named exports
            other = root / "src/app/api/other/route.ts"
            other.parent.mkdir(parents=True)
            other.write_text("export async function GET() { return requireUser(); }\n", encoding="utf-8")
            rf4 = root / "src/app/api/fake-deleg/route.ts"
            rf4.parent.mkdir(parents=True)
            rf4.write_text(
                """
const doc = "import { GET as fakeGet } from '../other/route'";
const note = `export { read as GET }`;
export const POST = fakeGet;
export const GET = () => Response.json({ doc, note });
""",
                encoding="utf-8",
            )
            r = self._run("audit", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            items = {it["file"]: it for it in json.loads(r.stdout)["items"]}
            fake_it = items["src/app/api/fake-deleg/route.ts"]
            self.assertEqual(fake_it["auth_class"], "public-or-unclassified")
            self.assertFalse(fake_it.get("delegated_from"))


    def test_p1_1_expression_arrow_nested_callbacks_and_lexical_scope(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Astra P1-1: expression-bodied arrow with nested callbacks shadowing `check`
            for label, expr in (
                ("bare", "checks.map(check => ({ id: check.id }))"),
                ("paren", "checks.map((check) => { return check.id })"),
                ("fnexpr", "checks.map(function(check) { return check.id })"),
            ):
                with self.subTest(case=label):
                    rf = root / f"src/app/api/p1-{label}/route.ts"
                    rf.parent.mkdir(parents=True)
                    rf.write_text(
                        f"""
async function check(req: Request) {{
  await requireAdmin(req)
  return Response.json({{ ok: true }})
}}

export const GET = check
export const DELETE = () =>
  Response.json({expr})
""",
                        encoding="utf-8",
                    )
                    info = RAM.analyze_file(rf.relative_to(root).as_posix(), rf.read_text(encoding="utf-8"), True)
                    self.assertEqual(info["method_auth"]["GET"]["auth_class"], "session-rbac")
                    self.assertEqual(info["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
                    self.assertTrue(info["has_unguarded_method"])
                    self.assertEqual(info["unguarded_methods"], ["DELETE"])

            r_aud = self._run("audit", "--root", str(root), "--unclassified", "--no-cache", "--json")
            self.assertEqual(r_aud.returncode, 0, r_aud.stderr)
            aud_files = [it["file"] for it in json.loads(r_aud.stdout)["items"]]
            self.assertIn("src/app/api/p1-bare/route.ts", aud_files)

            # Astra P2: genuine outer call preserved even when later callback shadows same name
            rf_outer = root / "src/app/api/p2-outer/route.ts"
            rf_outer.parent.mkdir(parents=True)
            rf_outer.write_text(
                """
async function check(req: Request) {
  await requireAdmin(req)
  return Response.json({ ok: true })
}
export async function GET(req: Request) {
  await check(req)
  return Response.json(checks.map(check => check.id))
}
""",
                encoding="utf-8",
            )
            io = RAM.analyze_file(rf_outer.relative_to(root).as_posix(), rf_outer.read_text(encoding="utf-8"), True)
            self.assertEqual(io["method_auth"]["GET"]["auth_class"], "session-rbac")

            # Astra P2: complex generic on non-exported `const GET = defineApiRoute<{ id: string }>(...); export { GET }`
            rf_gen = root / "src/app/api/p2-generic/route.ts"
            rf_gen.parent.mkdir(parents=True)
            rf_gen.write_text(
                """
const GET = defineApiRoute<{ id: string; meta: { ok: boolean } }>(
  { auth: 'admin' },
  async () => Response.json({})
)
export { GET }
""",
                encoding="utf-8",
            )
            ig = RAM.analyze_file(rf_gen.relative_to(root).as_posix(), rf_gen.read_text(encoding="utf-8"), True)
            self.assertEqual(ig["method_auth"]["GET"]["auth_class"], "session-rbac")

            # Isolated handler RHS literal start
            rf_rhs = root / "src/app/api/p1-rhs/route.ts"
            rf_rhs.parent.mkdir(parents=True)
            rf_rhs.write_text(
                """
export const POST = 'ok'
async function secret() { await requireAdmin(); return Response.json({}); }
export { secret as GET }
""",
                encoding="utf-8",
            )
            ir = RAM.analyze_file(rf_rhs.relative_to(root).as_posix(), rf_rhs.read_text(encoding="utf-8"), True)
            self.assertEqual(ir["method_auth"]["GET"]["auth_class"], "session-rbac")
            self.assertEqual(ir["method_auth"]["POST"]["auth_class"], "public-or-unclassified")
            self.assertTrue(ir["has_unguarded_method"])

            # Effective fake named-export assertion (no real GET present, `read` exists and is guarded)
            rf_fake = root / "src/app/api/p2-fake-export/route.ts"
            rf_fake.parent.mkdir(parents=True)
            rf_fake.write_text(
                """
async function read() { return requireAdmin(); }
const note = `export { read as GET }`;
export async function POST() { return Response.json({ note }); }
""",
                encoding="utf-8",
            )
            ifk = RAM.analyze_file(rf_fake.relative_to(root).as_posix(), rf_fake.read_text(encoding="utf-8"), True)
            self.assertEqual(ifk["methods"], ["POST"])
            self.assertEqual(ifk["auth_class"], "public-or-unclassified")


    def test_r7_typed_callbacks_nested_generics_block_env_for_and_dot_catch(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # B1a: object return type on callback arrow
            rf1 = root / "src/app/api/r7-b1a/route.ts"
            rf1.parent.mkdir(parents=True)
            rf1.write_text(
                """
const checks = [{ id: 'A' }]
async function check(req: Request) {
  await requireAdmin(req)
  return Response.json(checks)
}
export const GET = check
export const DELETE = () =>
  Response.json(checks.map((check): { id: string } => ({ id: check.id })))
""",
                encoding="utf-8",
            )
            i1 = RAM.analyze_file(rf1.relative_to(root).as_posix(), rf1.read_text(encoding="utf-8"), True)
            self.assertEqual(i1["method_auth"]["GET"]["auth_class"], "session-rbac")
            self.assertEqual(i1["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
            self.assertTrue(i1["has_unguarded_method"])

            # B1b: nested generic `>>` before `=` must not erase subsequent genuine call
            rf2 = root / "src/app/api/r7-b1b/route.ts"
            rf2.parent.mkdir(parents=True)
            rf2.write_text(
                """
async function check(req: Request) {
  await requireAdmin(req)
  return Response.json({})
}
export async function GET(req: Request) {
  const rows: Array<Partial<Row>> = []
  return check(req)
}
""",
                encoding="utf-8",
            )
            i2 = RAM.analyze_file(rf2.relative_to(root).as_posix(), rf2.read_text(encoding="utf-8"), True)
            self.assertEqual(i2["method_auth"]["GET"]["auth_class"], "session-rbac")

            # B2a: nested function declaration inside handler shadows outer helper
            rf3 = root / "src/app/api/r7-b2a/route.ts"
            rf3.parent.mkdir(parents=True)
            rf3.write_text(
                """
async function check(req: Request) {
  await requireAdmin(req)
  return Response.json({})
}
export const GET = check
export function DELETE(req: Request) {
  function check(req: Request) {
    return req.headers.has('If-Match')
  }
  return Response.json(check(req))
}
""",
                encoding="utf-8",
            )
            i3 = RAM.analyze_file(rf3.relative_to(root).as_posix(), rf3.read_text(encoding="utf-8"), True)
            self.assertEqual(i3["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
            self.assertTrue(i3["has_unguarded_method"])

            # B2b: multi-declarator const list
            rf4 = root / "src/app/api/r7-b2b/route.ts"
            rf4.parent.mkdir(parents=True)
            rf4.write_text(
                """
const checks = [{ id: 'A' }]
async function check(req: Request) { await requireAdmin(req); return Response.json({}) }
export const GET = check
export function DELETE() {
  const rows = checks, check = rows[0]
  return Response.json(check)
}
""",
                encoding="utf-8",
            )
            i4 = RAM.analyze_file(rf4.relative_to(root).as_posix(), rf4.read_text(encoding="utf-8"), True)
            self.assertEqual(i4["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
            self.assertTrue(i4["has_unguarded_method"])

            # B2c: hoisted/captured const inside same block
            rf5 = root / "src/app/api/r7-b2c/route.ts"
            rf5.parent.mkdir(parents=True)
            rf5.write_text(
                """
const checks = [{ id: 'A' }]
async function check(req: Request) { await requireAdmin(req); return Response.json({}) }
export const GET = check
export function DELETE() {
  const getId = () => check.id
  const check = checks[0]
  return Response.json(getId())
}
""",
                encoding="utf-8",
            )
            i5 = RAM.analyze_file(rf5.relative_to(root).as_posix(), rf5.read_text(encoding="utf-8"), True)
            self.assertEqual(i5["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
            self.assertTrue(i5["has_unguarded_method"])

            # B2c: for-loop binding does NOT shadow outer call after loop
            rf6 = root / "src/app/api/r7-for/route.ts"
            rf6.parent.mkdir(parents=True)
            rf6.write_text(
                """
const checks = [{ id: 'A' }]
async function check(req: Request) { await requireAdmin(req); return Response.json({}) }
export async function GET(req: Request) {
  for (const check of checks) { void check }
  return check(req)
}
""",
                encoding="utf-8",
            )
            i6 = RAM.analyze_file(rf6.relative_to(root).as_posix(), rf6.read_text(encoding="utf-8"), True)
            self.assertEqual(i6["method_auth"]["GET"]["auth_class"], "session-rbac")

            # N4: member .catch(...) must not be parsed as try/catch binding
            rf7 = root / "src/app/api/r7-dot-catch/route.ts"
            rf7.parent.mkdir(parents=True)
            rf7.write_text(
                """
async function check(req: Request) { await requireAdmin(req); return Response.json({}) }
export function GET(req: Request) {
  return wrap(req).catch(error => check(req))
}
""",
                encoding="utf-8",
            )
            i7 = RAM.analyze_file(rf7.relative_to(root).as_posix(), rf7.read_text(encoding="utf-8"), True)
            self.assertEqual(i7["method_auth"]["GET"]["auth_class"], "session-rbac")

            r_aud = self._run("audit", "--root", str(root), "--unclassified", "--no-cache", "--json")
            self.assertEqual(r_aud.returncode, 0, r_aud.stderr)
            aud_files = [it["file"] for it in json.loads(r_aud.stdout)["items"]]
            for expected_uncl in ("r7-b1a", "r7-b2a", "r7-b2b", "r7-b2c"):
                self.assertIn(f"src/app/api/{expected_uncl}/route.ts", aud_files)


    def test_r8_loop_header_braces_generic_init_unbraced_stmt_and_compact_assign(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # P1-1: loop header callbacks/braces must not consume loop binding
            for label, stmt in (
                ("filter-block", "for (const check of checks.filter(x => { return x.id })) { void check.id }"),
                ("for-await-block", "for await (const check of checks.filter(x => { return x.id })) { void check.id }"),
                ("obj-array", "for (const check of [{ id: 1 }]) { void check.id }"),
                ("unbraced-if-nl", "for (const check of checks)\n  if (check.id)\n    return Response.json(check.id)"),
                ("unbraced-if-else", "for (const check of checks)\n  if (!check.id) continue\n  else return Response.json(check.id)"),
            ):
                with self.subTest(case=label):
                    rf = root / f"src/app/api/r8-{label}/route.ts"
                    rf.parent.mkdir(parents=True)
                    rf.write_text(
                        f"""
const checks = [{{ id: 'A' }}]
async function check(req: Request) {{ await requireAdmin(req); return Response.json({{}}) }}
export const GET = check
export async function DELETE() {{
  {stmt}
  return Response.json({{}})
}}
""",
                        encoding="utf-8",
                    )
                    info = RAM.analyze_file(rf.relative_to(root).as_posix(), rf.read_text(encoding="utf-8"), True)
                    self.assertEqual(info["method_auth"]["GET"]["auth_class"], "session-rbac")
                    self.assertEqual(info["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
                    self.assertTrue(info["has_unguarded_method"])

            # P1-2: generic initializer comma + comparison controls
            for label, body in (
                ("gen-map", "const byId = new Map<string, number>(), check = checks[0]\n  byId.set(check.id, 1)\n  return Response.json(byId.size)"),
                ("cmp-1", "const ok = a < b, check = checks[0]\n  return Response.json({ ok, check })"),
                ("cmp-2", "const ok = a < b, c = d > e, check = checks[0]\n  return Response.json({ ok, c, check })"),
            ):
                with self.subTest(case=label):
                    rf = root / f"src/app/api/r8-{label}/route.ts"
                    rf.parent.mkdir(parents=True)
                    rf.write_text(
                        f"""
const checks = [{{ id: 'A' }}]
async function check(req: Request) {{ await requireAdmin(req); return Response.json({{}}) }}
export const GET = check
export function DELETE() {{
  {body}
}}
""",
                        encoding="utf-8",
                    )
                    info = RAM.analyze_file(rf.relative_to(root).as_posix(), rf.read_text(encoding="utf-8"), True)
                    self.assertEqual(info["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
                    self.assertTrue(info["has_unguarded_method"])

            # P1-3: unbraced `if` loop body must NOT leak into subsequent same-line helper call
            rf_same = root / "src/app/api/r8-unbraced-same/route.ts"
            rf_same.parent.mkdir(parents=True)
            rf_same.write_text(
                """
const checks = [{ id: 'A' }]
async function check(req: Request) { await requireAdmin(req); return Response.json({}) }
export async function GET(req: Request) {
  for (const check of checks) if (!check.id) { break } return check(req)
}
""",
                encoding="utf-8",
            )
            isame = RAM.analyze_file(rf_same.relative_to(root).as_posix(), rf_same.read_text(encoding="utf-8"), True)
            self.assertEqual(isame["method_auth"]["GET"]["auth_class"], "session-rbac")

            # P2: compact `>>=` nested generic assignment
            rf_rsh = root / "src/app/api/r8-rsh-eq/route.ts"
            rf_rsh.parent.mkdir(parents=True)
            rf_rsh.write_text(
                """
async function check(req: Request) { await requireAdmin(req); return Response.json({}) }
export async function GET(req: Request) {
  const rows: Array<Partial<Row>>=[]
  return check(req)
}
""",
                encoding="utf-8",
            )
            irsh = RAM.analyze_file(rf_rsh.relative_to(root).as_posix(), rf_rsh.read_text(encoding="utf-8"), True)
            self.assertEqual(irsh["method_auth"]["GET"]["auth_class"], "session-rbac")

            r_aud = self._run("audit", "--root", str(root), "--unclassified", "--no-cache", "--json")
            self.assertEqual(r_aud.returncode, 0, r_aud.stderr)
            aud_files = {it["file"] for it in json.loads(r_aud.stdout)["items"]}
            expected_r8 = {
                f"src/app/api/r8-{name}/route.ts"
                for name in ("filter-block", "for-await-block", "obj-array", "unbraced-if-nl", "unbraced-if-else", "gen-map", "cmp-1", "cmp-2")
            }
            self.assertEqual(aud_files, expected_r8)


    def test_r9_optional_generic_array_assert_postfix_bang_and_var_hoisting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # B1a & B1b: optional generic call + generic array assertion
            for label, body in (
                ("opt-gen", "const byId = createIndex?.<string, number>(), check = checks[0]\n  return Response.json(check.id)"),
                ("as-arr", "const rows = await req.json() as Record<string, string>[], check = rows[0]\n  return Response.json(check.id)"),
            ):
                with self.subTest(case=label):
                    rf = root / f"src/app/api/r9-{label}/route.ts"
                    rf.parent.mkdir(parents=True)
                    rf.write_text(
                        f"""
const checks = [{{ id: 'A' }}]
async function check(req: Request) {{ await requireAdmin(req); return Response.json({{}}) }}
export const GET = check
export async function DELETE(req: Request) {{
  {body}
}}
""",
                        encoding="utf-8",
                    )
                    info = RAM.analyze_file(rf.relative_to(root).as_posix(), rf.read_text(encoding="utf-8"), True)
                    self.assertEqual(info["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
                    self.assertTrue(info["has_unguarded_method"])

            # B3: function-scoped `for (var check of checks)` in route.js
            rf_var = root / "src/app/api/r9-var/route.js"
            rf_var.parent.mkdir(parents=True)
            rf_var.write_text(
                """
const checks = [{ id: 'A', active: true }]
async function check(req) { await requireAdmin(req); return Response.json({}) }
export const GET = check
export function DELETE() {
  for (var check of checks) {
    if (check.active) break
  }
  return Response.json(check?.id ?? null)
}
""",
                encoding="utf-8",
            )
            iv = RAM.analyze_file(rf_var.relative_to(root).as_posix(), rf_var.read_text(encoding="utf-8"), True)
            self.assertEqual(iv["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
            self.assertTrue(iv["has_unguarded_method"])

            # B2a/B2b: postfix `!` does NOT extend loop scope; prefix `!` DOES continue; nested fn `var` stays local
            for label, body in (
                ("bang-ifelse", "let lastId = ''\n  for (const check of checks)\n    if (check.active) lastId = check.id!\n    else { break } return check(req, lastId)"),
                ("bang-plain", "let lastId = ''\n  for (const check of checks) lastId = check.id!\n  return check(req, lastId)"),
                ("bang-prefix", "const ok = !\n  check(req)\n  return Response.json(ok)"),
                ("nested-var", "const x = checks.map(function () { var check = 1; return check; })\n  return check(req, x)"),
                ("hdr-nested-decl", "for (const row of checks.filter(x => { const check = 1; return x.id && check; })) { return check(req) }"),
            ):
                with self.subTest(case=label):
                    rf = root / f"src/app/api/r9-{label}/route.ts"
                    rf.parent.mkdir(parents=True)
                    rf.write_text(
                        f"""
const checks = [{{ id: 'A', active: true }}]
async function check(req: Request, v?: unknown) {{ await requireAdmin(req); return Response.json({{ v }}) }}
export async function GET(req: Request) {{
  {body}
}}
""",
                        encoding="utf-8",
                    )
                    info = RAM.analyze_file(rf.relative_to(root).as_posix(), rf.read_text(encoding="utf-8"), True)
                    self.assertEqual(info["method_auth"]["GET"]["auth_class"], "session-rbac")

            r_aud = self._run("audit", "--root", str(root), "--unclassified", "--no-cache", "--json")
            self.assertEqual(r_aud.returncode, 0, r_aud.stderr)
            aud_files = {it["file"] for it in json.loads(r_aud.stdout)["items"]}
            self.assertEqual(
                aud_files,
                {
                    "src/app/api/r9-opt-gen/route.ts",
                    "src/app/api/r9-as-arr/route.ts",
                    "src/app/api/r9-var/route.js",
                },
            )


    def test_r10_b3_semicolon_free_var_and_inline_return_type(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # P1-1: semicolon-free var inside if branch followed by else branch with for(var check of checks)
            rf_js = root / "src/app/api/r10-var-branch/route.js"
            rf_js.parent.mkdir(parents=True)
            rf_js.write_text(
                """
const checks = [{ id: 'A', active: true }]
async function check(req) { await requireAdmin(req); return Response.json({}) }
export const GET = check
export function DELETE() {
  if (!checks.length) {
    var empty = true
  } else {
    for (var check of checks) {
      if (check.active) break
    }
  }
  return Response.json({ empty, id: check?.id })
}
""",
                encoding="utf-8",
            )
            i_js = RAM.analyze_file(rf_js.relative_to(root).as_posix(), rf_js.read_text(encoding="utf-8"), True)
            self.assertEqual(i_js["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
            self.assertTrue(i_js["has_unguarded_method"])

            # Stronger prefix `!` control inside unbraced loop body
            rf_bp = root / "src/app/api/r10-bang-loop/route.ts"
            rf_bp.parent.mkdir(parents=True)
            rf_bp.write_text(
                """
const checks = [{ id: 'A', active: true }]
async function check(req: Request) { await requireAdmin(req); return Response.json({}) }
export const GET = check
export function DELETE() {
  for (const check of checks) void !
    check.id
  return Response.json({})
}
""",
                encoding="utf-8",
            )
            i_bp = RAM.analyze_file(rf_bp.relative_to(root).as_posix(), rf_bp.read_text(encoding="utf-8"), True)
            self.assertEqual(i_bp["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
            self.assertTrue(i_bp["has_unguarded_method"])

            # P1-2: inline object return type on nested function expression must not leak `var check`
            rf_ret = root / "src/app/api/r10-obj-ret/route.ts"
            rf_ret.parent.mkdir(parents=True)
            rf_ret.write_text(
                """
const checks = [{ id: 'A' }]
async function check(req: Request) { await requireAdmin(req); return Response.json({}) }
export async function GET(req: Request) {
  const rows = checks.map(function (row): { id: string } {
    var check = row
    return { id: check.id }
  })
  return check(req)
}
""",
                encoding="utf-8",
            )
            i_ret = RAM.analyze_file(rf_ret.relative_to(root).as_posix(), rf_ret.read_text(encoding="utf-8"), True)
            self.assertEqual(i_ret["method_auth"]["GET"]["auth_class"], "session-rbac")

            r_aud = self._run("audit", "--root", str(root), "--unclassified", "--no-cache", "--json")
            self.assertEqual(r_aud.returncode, 0, r_aud.stderr)
            aud_files = {it["file"] for it in json.loads(r_aud.stdout)["items"]}
            self.assertEqual(
                aud_files,
                {
                    "src/app/api/r10-var-branch/route.js",
                    "src/app/api/r10-bang-loop/route.ts",
                },
            )

    def test_skips_cleanroom_named_regular_files_and_refuses_symlinks(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "app"
            (root / "src/app/api/ok").mkdir(parents=True)
            (root / "src/app/api/ok/route.ts").write_text(
                "export async function GET() { return Response.json({ ok: true }); }\n",
                encoding="utf-8",
            )
            (root / "src/app/api/ledgercheck-sync").mkdir(parents=True)
            (root / "src/app/api/ledgercheck-sync/route.ts").write_text(
                "export async function POST() { return Response.json({ nope: true }); }\n",
                encoding="utf-8",
            )
            (root / "src/lib/fliff-kalshi-tracker").mkdir(parents=True)
            (root / "src/lib/fliff-kalshi-tracker/actions.ts").write_text(
                "'use server';\nexport async function hidden() { return 1; }\n",
                encoding="utf-8",
            )
            r = self._run("audit", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn("ledgercheck", r.stdout.lower())
            self.assertNotIn("fliff-kalshi-tracker", r.stdout.lower())
            items = json.loads(r.stdout)["items"]
            self.assertEqual([it["file"] for it in items], ["src/app/api/ok/route.ts"])

            # Symlinked route file pointing to clean-room path MUST exit 2
            ext_cr = Path(td) / "ledgercheck" / "secret.ts"
            ext_cr.parent.mkdir(parents=True)
            ext_cr.write_text("export async function GET() {}\n", encoding="utf-8")
            sym_f = root / "src/app/api/ok/extra.ts"
            sym_f.symlink_to(ext_cr)
            r_sym_f = self._run("audit", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r_sym_f.returncode, 2, r_sym_f.stderr)
            sym_f.unlink()

            # Symlinked directory pointing to clean-room path MUST exit 2
            sym_d = root / "src/app/api/linkdir"
            sym_d.symlink_to(ext_cr.parent)
            r_sym_d = self._run("audit", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r_sym_d.returncode, 2, r_sym_d.stderr)


    def test_schema_qualified_from_and_rpc_calls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "package.json").write_text('{"name":"schema-test","dependencies":{"next":"15.0.0"}}')
            rfile = root / "src/app/api/archive/route.ts"
            rfile.parent.mkdir(parents=True, exist_ok=True)
            rfile.write_text(
                "import { requireAdmin } from '@/lib/auth';\n"
                "const outerDb = createClient().schema('analytics');\n"
                "export async function GET() {\n"
                "  await requireAdmin();\n"
                "  const sb = createClient();\n"
                "  const db = sb.schema('archive');\n"
                "  await db.from('orders').select('*');\n"
                "  await sb.from('archive.invoices').select('*');\n"
                "  await sb.schema('archive').rpc('calc_totals');\n"
                "  await obj.db.from('prop_not_alias').select('*');\n"
                "  // sb.schema('fake').from('ignored')\n"
                "  return Response.json({});\n"
                "}\n"
                "export async function POST() {\n"
                "  await requireAdmin();\n"
                "  const sb = createClient();\n"
                "  const db = sb.schema('public');\n"
                "  await db.rpc('calc');\n"
                "  return Response.json({});\n"
                "}\n"
                "export async function PUT(outerDb: any) {\n"
                "  await requireAdmin();\n"
                "  await outerDb.from('shadowed_param').select('*');\n"
                "  return Response.json({});\n"
                "}\n"
                "export async function DELETE() {\n"
                "  await requireAdmin();\n"
                "  const outerDb = createClient();\n"
                "  await outerDb.from('shadowed_local').select('*');\n"
                "  return Response.json({});\n"
                "}\n",
                encoding="utf-8",
            )
            r = self._run("audit", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            items = json.loads(r.stdout)["items"]
            self.assertEqual(len(items), 1)
            it = items[0]
            self.assertEqual(
                it["tables"],
                ["archive.invoices", "archive.orders", "prop_not_alias", "shadowed_local", "shadowed_param"],
            )
            self.assertEqual(it["rpcs"], ["archive.calc_totals", "public.calc"])

            # Single-line exported arrow handler must NOT swallow nested `const db = sb.schema('archive')`!
            afile = root / "src/app/api/arrow-alias/route.ts"
            afile.parent.mkdir(parents=True, exist_ok=True)
            afile.write_text(
                "import { requireAdmin } from '@/lib/auth';\n"
                "export const GET = async () => { const db = sb.schema('archive'); return Response.json(await db.from('orders').select()); };\n",
                encoding="utf-8",
            )
            r2 = self._run("audit", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r2.returncode, 0, r2.stderr)
            by_r = {x["route"]: x for x in json.loads(r2.stdout)["items"]}
            self.assertEqual(by_r["/api/arrow-alias"]["tables"], ["archive.orders"])


    def test_v22_kj_brain_authority_wrappers_and_guards(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-kj"
            # 1. authenticated_session via withRateLimit
            f1 = root / "src/app/api/auth/2fa/status/route.ts"
            f1.parent.mkdir(parents=True, exist_ok=True)
            f1.write_text(
                'import { withRateLimit } from "@/lib/api-handler";\n'
                'export const GET = withRateLimit("settings", async () => Response.json({}), {\n'
                '  authority: { accepts: ["authenticated_session"] },\n'
                '});\n',
                encoding="utf-8",
            )
            # 2. public + authenticated_session -> public-explicit (unauthenticated callers admitted!)
            f2 = root / "src/app/api/health/route.ts"
            f2.parent.mkdir(parents=True, exist_ok=True)
            f2.write_text(
                'import { withRateLimit } from "@/lib/api-handler";\n'
                'export const GET = withRateLimit("health", async () => Response.json({}), {\n'
                '  authority: { accepts: ["authenticated_session", "public"] },\n'
                '});\n',
                encoding="utf-8",
            )
            # 3. cron_identity -> cron-or-token
            f3 = root / "src/app/api/cron/tick/route.ts"
            f3.parent.mkdir(parents=True, exist_ok=True)
            f3.write_text(
                'import { withErrorHandler } from "@/lib/api-handler";\n'
                'export const POST = withErrorHandler(async () => Response.json({}), {\n'
                '  authority: { accepts: ["cron_identity"] },\n'
                '});\n',
                encoding="utf-8",
            )
            # 4. session + scopedApiKey -> session-rbac
            f4 = root / "src/app/api/search/route.ts"
            f4.parent.mkdir(parents=True, exist_ok=True)
            f4.write_text(
                'import { withRateLimit } from "@/lib/api-handler";\n'
                'export const GET = withRateLimit("search", async () => Response.json({}), {\n'
                '  authority: { accepts: ["authenticated_session", { scopedApiKey: "vault:search" }] },\n'
                '});\n',
                encoding="utf-8",
            )
            # 5. withResearchProjectRoute + projectOptionsRoute / projectMethodNotAllowedRoute -> session-rbac, no fake unguarded
            f5 = root / "src/app/api/research-projects/route.ts"
            f5.parent.mkdir(parents=True, exist_ok=True)
            f5.write_text(
                'import { withResearchProjectRoute, projectOptionsRoute, projectMethodNotAllowedRoute } from "./route-helpers";\n'
                'export const OPTIONS = projectOptionsRoute(["GET"]);\n'
                'export const DELETE = projectMethodNotAllowedRoute(["GET"]);\n'
                'export const GET = withResearchProjectRoute("rp", async () => Response.json({}), {\n'
                '  authority: { accepts: ["authenticated_session"] },\n'
                '});\n',
                encoding="utf-8",
            )
            # 6. pure scopedApiKey without session -> cron-or-token
            f6 = root / "src/app/api/machine/route.ts"
            f6.parent.mkdir(parents=True, exist_ok=True)
            f6.write_text(
                'import { declareRoute } from "@/lib/api-handler";\n'
                'export const POST = declareRoute(async () => Response.json({}), {\n'
                '  authority: { accepts: [{ scopedApiKey: "ingest:write" }] },\n'
                '});\n',
                encoding="utf-8",
            )
            r = self._run("audit", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            by_r = {x["route"]: x for x in json.loads(r.stdout)["items"]}
            self.assertEqual(by_r["/api/auth/2fa/status"]["auth_class"], "session-rbac")
            self.assertTrue(by_r["/api/auth/2fa/status"]["rate_limited"])
            self.assertEqual(by_r["/api/health"]["auth_class"], "public-explicit")
            self.assertEqual(by_r["/api/cron/tick"]["auth_class"], "cron-or-token")
            self.assertEqual(by_r["/api/search"]["auth_class"], "session-rbac")
            self.assertEqual(by_r["/api/research-projects"]["auth_class"], "session-rbac")
            self.assertFalse(by_r["/api/research-projects"]["has_unguarded_method"])
            self.assertEqual(by_r["/api/machine"]["auth_class"], "cron-or-token")

    def test_v22_propvault_and_vaultdash_guards_plus_sibling_delegation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-pv-vd"
            # 1. PropVault getAuthenticatedUser
            f1 = root / "src/app/api/account/route.ts"
            f1.parent.mkdir(parents=True, exist_ok=True)
            f1.write_text(
                'import { getAuthenticatedUser } from "@/lib/supabase/session-user";\n'
                'export async function GET() { const { user } = await getAuthenticatedUser(sb); return Response.json({ user }); }\n',
                encoding="utf-8",
            )
            # 2. PropVault sibling `./job.ts` delegation (`export const GET = job.GET;`)
            jdir = root / "src/app/api/cron/blog"
            jdir.mkdir(parents=True, exist_ok=True)
            (jdir / "job.ts").write_text(
                'import { defineCronJob } from "@/lib/cron/durable-cron-runner";\n'
                'import { createAdminSupabase } from "@/lib/supabase/server";\n'
                'export const job = defineCronJob({ name: "blog", run: async () => {\n'
                '  const sb = createAdminSupabase();\n'
                '  await sb.from("blog_posts").select("*");\n'
                '} });\n',
                encoding="utf-8",
            )
            (jdir / "route.ts").write_text(
                'import { job } from "./job";\n'
                'export const GET = job.GET;\n',
                encoding="utf-8",
            )
            # 3. VaultDash workerAuth, getAuthContextWithBearer, queueTask
            f3 = root / "src/app/api/worker/claim/route.ts"
            f3.parent.mkdir(parents=True, exist_ok=True)
            f3.write_text(
                'export async function POST(req: Request) { const a = await workerAuth(req); return Response.json({ a }); }\n',
                encoding="utf-8",
            )
            f4 = root / "src/app/api/auth/ticket/route.ts"
            f4.parent.mkdir(parents=True, exist_ok=True)
            f4.write_text(
                'export async function POST(req: Request) { const a = await getAuthContextWithBearer(req, sb); return Response.json({ a }); }\n',
                encoding="utf-8",
            )
            f5 = root / "src/app/api/tasks/backfill/route.ts"
            f5.parent.mkdir(parents=True, exist_ok=True)
            f5.write_text(
                'import { defineApiRoute } from "@/lib/http/define-api-route";\n'
                'export const POST = defineApiRoute<Payload>({ tag: "t", queueTask: { taskName: "bf" } }, async () => Response.json({}));\n',
                encoding="utf-8",
            )
            r = self._run("audit", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            by_r = {x["route"]: x for x in json.loads(r.stdout)["items"]}
            self.assertEqual(by_r["/api/account"]["auth_class"], "session-rbac")
            self.assertEqual(by_r["/api/cron/blog"]["auth_class"], "cron-or-token")
            self.assertTrue(by_r["/api/cron/blog"]["uses_service_role"])
            self.assertIn("blog_posts", by_r["/api/cron/blog"]["tables"])
            self.assertEqual(by_r["/api/worker/claim"]["auth_class"], "cron-or-token")
            self.assertEqual(by_r["/api/auth/ticket"]["auth_class"], "session-rbac")
            self.assertEqual(by_r["/api/tasks/backfill"]["auth_class"], "cron-or-token")



    def test_v22_r2_sibling_method_isolation_workerauth_call_and_shorthand_queuetask(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-r2-ram"
            # Sibling file has guarded GET, unguarded DELETE, guarded job, and unguarded openHandler!
            d = root / "src/app/api/mixed-sib"
            d.mkdir(parents=True)
            (d / "handlers.ts").write_text(
                'import { requireAdmin, defineCronJob } from "@/lib/auth";\n'
                'export async function GET() { await requireAdmin(); return Response.json({}); }\n'
                'export async function DELETE() { return Response.json({}); }\n'
                'export const job = defineCronJob({ name: "c", run: async () => {} });\n'
                'export async function openHandler() { return Response.json({ ok: true }); }\n',
                encoding="utf-8",
            )
            (d / "route.ts").write_text(
                'import { GET as g, DELETE as del, openHandler } from "./handlers";\n'
                'export const GET = g;\n'
                'export const DELETE = del;\n'
                'export const POST = openHandler;\n',
                encoding="utf-8",
            )
            # Bare-word `workerAuth: false` config must NOT classify as guarded!
            w = root / "src/app/api/false-worker"
            w.mkdir(parents=True)
            (w / "route.ts").write_text(
                'const cfg = { workerAuth: false };\nexport async function GET() { return Response.json(cfg); }\n',
                encoding="utf-8",
            )
            # Shorthand `{ queueTask }` inside defineApiRoute must classify as cron-or-token!
            q = root / "src/app/api/shorthand-qt"
            q.mkdir(parents=True)
            (q / "route.ts").write_text(
                'const queueTask = { taskName: "x" };\n'
                'export const POST = defineApiRoute({ tag: "x", queueTask }, async () => Response.json({}));\n',
                encoding="utf-8",
            )
            r = self._run("audit", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            by_r = {x["route"]: x for x in json.loads(r.stdout)["items"]}
            ms = by_r["/api/mixed-sib"]
            self.assertEqual(ms["method_auth"]["GET"]["auth_class"], "session-rbac")
            self.assertEqual(ms["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
            self.assertEqual(ms["method_auth"]["POST"]["auth_class"], "public-or-unclassified")
            self.assertTrue(ms["has_unguarded_method"])
            self.assertEqual(by_r["/api/false-worker"]["auth_class"], "public-or-unclassified")
            self.assertEqual(by_r["/api/shorthand-qt"]["auth_class"], "cron-or-token")



    def test_v22_r3_sibling_object_property_isolation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-r3-obj-prop"
            d = root / "src/app/api/obj-sib"
            d.mkdir(parents=True)
            (d / "handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'export const handlers = {\n'
                '  GET: async () => { await requireAdmin(); return Response.json({}); },\n'
                '  POST: async () => { return Response.json({}); },\n'
                '};\n',
                encoding="utf-8",
            )
            (d / "route.ts").write_text(
                'import { handlers } from "./handlers";\n'
                'export const GET = handlers.GET;\n'
                'export const POST = handlers.POST;\n',
                encoding="utf-8",
            )
            r = self._run("audit", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            by_r = {x["route"]: x for x in json.loads(r.stdout)["items"]}
            rec = by_r["/api/obj-sib"]
            self.assertEqual(rec["method_auth"]["GET"]["auth_class"], "session-rbac")
            self.assertEqual(rec["method_auth"]["POST"]["auth_class"], "public-or-unclassified")
            self.assertTrue(rec["has_unguarded_method"])



    def test_v22_r4_transitive_sibling_object_property_isolation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-r4-trans-prop"
            d = root / "src/app/api/trans-sib"
            d.mkdir(parents=True)
            (d / "handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'export const shared = {\n'
                '  GET: async () => { await requireAdmin(); return Response.json({}); },\n'
                '  POST: async () => { return Response.json({}); },\n'
                '};\n'
                'export const handlers = {\n'
                '  GET: shared.GET,\n'
                '  POST: shared.POST,\n'
                '};\n',
                encoding="utf-8",
            )
            (d / "route.ts").write_text(
                'import { handlers } from "./handlers";\n'
                'export const GET = handlers.GET;\n'
                'export const POST = handlers.POST;\n',
                encoding="utf-8",
            )
            r = self._run("audit", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            by_r = {x["route"]: x for x in json.loads(r.stdout)["items"]}
            rec = by_r["/api/trans-sib"]
            self.assertEqual(rec["method_auth"]["GET"]["auth_class"], "session-rbac")
            self.assertEqual(rec["method_auth"]["POST"]["auth_class"], "public-or-unclassified")
            self.assertTrue(rec["has_unguarded_method"])



    def test_v22_r5_typed_handler_map_alias_chain_and_method_shorthand(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-r5-sib"
            # 1. Typed handler map with `=>` in TS annotation (Fresh Opus P1 repro)
            d1 = root / "src/app/api/typed-sib"
            d1.mkdir(parents=True)
            (d1 / "handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'export const handlers: Record<string, (req: Request) => Promise<Response>> = {\n'
                '  GET: async () => { await requireAdmin(); return Response.json({}); },\n'
                '  POST: async () => Response.json({}),\n'
                '};\n',
                encoding="utf-8",
            )
            (d1 / "route.ts").write_text(
                'import { handlers } from "./handlers";\nexport const GET = handlers.GET;\nexport const POST = handlers.POST;\n',
                encoding="utf-8",
            )
            # 2. Plain-object alias chain `const alias = shared` (Fresh Opus + Fresh Astra P1 repro)
            d2 = root / "src/app/api/alias-sib"
            d2.mkdir(parents=True)
            (d2 / "handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'export const shared = {\n'
                '  GET: async () => { await requireAdmin(); return Response.json({}); },\n'
                '  POST: async () => Response.json({}),\n'
                '};\n'
                'export const alias = shared;\n'
                'export const handlers = { GET: alias.GET, POST: alias.POST };\n',
                encoding="utf-8",
            )
            (d2 / "route.ts").write_text(
                'import { handlers } from "./handlers";\nexport const GET = handlers.GET;\nexport const POST = handlers.POST;\n',
                encoding="utf-8",
            )
            # 3. Direct alias export `export const handlers = shared;`
            d3 = root / "src/app/api/direct-alias"
            d3.mkdir(parents=True)
            (d3 / "handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'export const shared = {\n'
                '  GET: async () => { await requireAdmin(); return Response.json({}); },\n'
                '  POST: async () => Response.json({}),\n'
                '};\n'
                'export const handlers = shared;\n',
                encoding="utf-8",
            )
            (d3 / "route.ts").write_text(
                'import { handlers } from "./handlers";\nexport const GET = handlers.GET;\nexport const POST = handlers.POST;\n',
                encoding="utf-8",
            )
            # 4. Object-literal method shorthand (Fresh Opus P2)
            d4 = root / "src/app/api/method-sib"
            d4.mkdir(parents=True)
            (d4 / "handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'export const handlers = {\n'
                '  async GET() { await requireAdmin(); return Response.json({}); },\n'
                '  async POST() { return Response.json({}); },\n'
                '};\n',
                encoding="utf-8",
            )
            (d4 / "route.ts").write_text(
                'import { handlers } from "./handlers";\nexport const GET = handlers.GET;\nexport const POST = handlers.POST;\n',
                encoding="utf-8",
            )
            r = self._run("audit", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            by_r = {x["route"]: x for x in json.loads(r.stdout)["items"]}
            for url in ("/api/typed-sib", "/api/alias-sib", "/api/direct-alias", "/api/method-sib"):
                rec = by_r[url]
                self.assertEqual(rec["method_auth"]["GET"]["auth_class"], "session-rbac", url)
                self.assertEqual(rec["method_auth"]["POST"]["auth_class"], "public-or-unclassified", url)
                self.assertTrue(rec["has_unguarded_method"], url)



    def test_v22_r6_local_alias_compact_typed_assignment_and_sibling_metadata_isolation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-r6-sib"
            # 1. Local non-exported plain object + local alias chain (`const shared = ...; const alias = shared`)
            d1 = root / "src/app/api/local-alias"
            d1.mkdir(parents=True)
            (d1 / "handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'const shared = {\n'
                '  GET: async () => { await requireAdmin(); return Response.json({}); },\n'
                '  POST: async () => Response.json({}),\n'
                '};\n'
                'const alias = shared;\n'
                'export const handlers = { GET: alias.GET, POST: alias.POST };\n',
                encoding="utf-8",
            )
            (d1 / "route.ts").write_text(
                'import { handlers } from "./handlers";\nexport const GET = handlers.GET;\nexport const POST = handlers.POST;\n',
                encoding="utf-8",
            )
            # 2. Compact typed assignment with NO space before `=` (`>>= {`)
            d2 = root / "src/app/api/compact-typed"
            d2.mkdir(parents=True)
            (d2 / "handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'export const handlers: Record<string, (req: Request) => Promise<Response>>= {\n'
                '  GET: async () => { await requireAdmin(); return Response.json({}); },\n'
                '  POST: async () => Response.json({}),\n'
                '};\n',
                encoding="utf-8",
            )
            (d2 / "route.ts").write_text(
                'import { handlers } from "./handlers";\nexport const GET = handlers.GET;\nexport const POST = handlers.POST;\n',
                encoding="utf-8",
            )
            # 3. Unrelated sibling export metadata (`uses_service_role`, `tables`) MUST NOT leak into delegated route
            #    Uses recognized `createAdminSupabase` + positive control route delegating to `unusedSecret`!
            d3 = root / "src/app/api/isolated-meta"
            d3.mkdir(parents=True)
            (d3 / "handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'import { createAdminSupabase, createClient } from "@/lib/supabase";\n'
                'export async function unusedSecret() {\n'
                '  const admin = createAdminSupabase();\n'
                '  return admin.from("private_notes").select("*");\n'
                '}\n'
                'export async function GET() {\n'
                '  await requireAdmin();\n'
                '  const sb = await createClient();\n'
                '  return sb.from("public_posts").select("*");\n'
                '}\n',
                encoding="utf-8",
            )
            (d3 / "route.ts").write_text('export { GET } from "./handlers";\n', encoding="utf-8")
            d3b = root / "src/app/api/admin-meta"
            d3b.mkdir(parents=True)
            (d3b / "handlers.ts").write_text((d3 / "handlers.ts").read_text(encoding="utf-8"), encoding="utf-8")
            (d3b / "route.ts").write_text('import { unusedSecret } from "./handlers";\nexport const GET = unusedSecret;\n', encoding="utf-8")

            # 4. Astra R6 P1 #1: Named HTTP re-export `export { GET, POST } from "./handlers"` where sibling uses local alias!
            d4 = root / "src/app/api/named-reexport-alias"
            d4.mkdir(parents=True)
            (d4 / "handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'const shared = {\n'
                '  GET: async () => { await requireAdmin(); return Response.json({}); },\n'
                '  POST: async () => Response.json({}),\n'
                '};\n'
                'const alias = shared;\n'
                'export const GET = alias.GET;\n'
                'export const POST = alias.POST;\n',
                encoding="utf-8",
            )
            (d4 / "route.ts").write_text('export { GET, POST } from "./handlers";\n', encoding="utf-8")

            # 5. Astra R6 P1 #2: Reachable sibling metadata preserves declaration order (`db = sb.schema("archive")` before `loadOrders`)!
            d5 = root / "src/app/api/schema-order"
            d5.mkdir(parents=True)
            (d5 / "handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'const db = sb.schema("archive");\n'
                'function loadOrders() {\n'
                '  return db.from("orders").select("*");\n'
                '}\n'
                'export async function GET() {\n'
                '  await requireAdmin();\n'
                '  return Response.json(await loadOrders());\n'
                '}\n',
                encoding="utf-8",
            )
            (d5 / "route.ts").write_text('export { GET } from "./handlers";\n', encoding="utf-8")

            r = self._run("audit", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            by_r = {x["route"]: x for x in json.loads(r.stdout)["items"]}
            for url in ("/api/local-alias", "/api/compact-typed", "/api/named-reexport-alias"):
                rec = by_r[url]
                self.assertEqual(rec["method_auth"]["GET"]["auth_class"], "session-rbac", url)
                self.assertEqual(rec["method_auth"]["POST"]["auth_class"], "public-or-unclassified", url)
                self.assertTrue(rec["has_unguarded_method"], url)
            meta = by_r["/api/isolated-meta"]
            self.assertEqual(meta["auth_class"], "session-rbac")
            self.assertFalse(meta["uses_service_role"], f"unusedSecret leaked service role: {meta}")
            self.assertIn("public_posts", meta["tables"])
            self.assertNotIn("private_notes", meta["tables"], f"unusedSecret leaked private_notes: {meta}")
            # Positive control: delegating to unusedSecret DOES detect service role and private_notes
            admin_meta = by_r["/api/admin-meta"]
            self.assertTrue(admin_meta["uses_service_role"])
            self.assertIn("private_notes", admin_meta["tables"])
            # Schema qualification order preserved!
            sch_ord = by_r["/api/schema-order"]
            self.assertEqual(sch_ord["tables"], ["archive.orders"], f"lost archive schema: {sch_ord}")



    def test_v22_r8_sibling_member_ref_lexical_shadowing(self):
        """Astra R7 P1 #1: local shadowed `const handlers = ...` inside DELETE() MUST NOT inherit module-level handlers.DELETE."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-r8-shadow"
            d = root / "src/app/api/shadow-reexport"
            d.mkdir(parents=True)
            (d / "handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'export const handlers = {\n'
                '  async DELETE() { await requireAdmin(); return Response.json({}); },\n'
                '};\n'
                'export async function GET() {\n'
                '  await requireAdmin();\n'
                '  return Response.json({});\n'
                '}\n'
                'export async function DELETE() {\n'
                '  const handlers = { DELETE: async () => Response.json({}) };\n'
                '  return handlers.DELETE();\n'
                '}\n',
                encoding="utf-8",
            )
            (d / "route.ts").write_text('export { GET, DELETE } from "./handlers";\n', encoding="utf-8")
            r = self._run("audit", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            rec = {x["route"]: x for x in json.loads(r.stdout)["items"]}["/api/shadow-reexport"]
            self.assertEqual(rec["method_auth"]["GET"]["auth_class"], "session-rbac")
            self.assertEqual(rec["method_auth"]["DELETE"]["auth_class"], "public-or-unclassified")
            self.assertTrue(rec["has_unguarded_method"])



    def test_v22_r9_parenthesized_satisfies_handler_map_and_cwd_git_cleanroom(self):
        """Astra #2 P1 #1 & P1 #2: parenthesized `({ ... } satisfies T)` preserves isolation & neutral CWD with cleanroom remote refused even with external --root."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-r9-wrap"
            d = root / "src/app/api/paren-satisfies"
            d.mkdir(parents=True)
            (d / "handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'type HandlerMap = Record<string, () => Promise<Response>>;\n'
                'export const handlers = ({\n'
                '  GET: async () => { await requireAdmin(); return Response.json({}); },\n'
                '  POST: async () => Response.json({}),\n'
                '} satisfies HandlerMap);\n',
                encoding="utf-8",
            )
            (d / "route.ts").write_text(
                'import { handlers } from "./handlers";\nexport const GET = handlers.GET;\nexport const POST = handlers.POST;\n',
                encoding="utf-8",
            )
            # Astra #2 R10 P1 #1: Object.freeze({ ... },) with trailing argument comma
            df = root / "src/app/api/frozen-comma"
            df.mkdir(parents=True)
            (df / "handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'export const handlers = Object.freeze(\n'
                '  {\n'
                '    GET: async () => { await requireAdmin(); return Response.json({}); },\n'
                '    POST: async () => Response.json({}),\n'
                '  },\n'
                ');\n',
                encoding="utf-8",
            )
            (df / "route.ts").write_text(
                'import { handlers } from "./handlers";\nexport const GET = handlers.GET;\nexport const POST = handlers.POST;\n',
                encoding="utf-8",
            )
            # Astra #2 R11 P1 #1: Object.freeze<Record<"GET" | "POST", () => Promise<Response>>>({ ... },)
            dft = root / "src/app/api/frozen-typed"
            dft.mkdir(parents=True)
            (dft / "handlers.ts").write_text(
                'import { requireAdmin } from "@/lib/auth";\n'
                'export const handlers = Object.freeze<Record<"GET" | "POST", () => Promise<Response>>>(\n'
                '  {\n'
                '    GET: async () => { await requireAdmin(); return Response.json({}); },\n'
                '    POST: async () => Response.json({}),\n'
                '  },\n'
                ');\n',
                encoding="utf-8",
            )
            (dft / "route.ts").write_text(
                'import { handlers } from "./handlers";\nexport const GET = handlers.GET;\nexport const POST = handlers.POST;\n',
                encoding="utf-8",
            )
            r = self._run("audit", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            by_r = {x["route"]: x for x in json.loads(r.stdout)["items"]}
            for url in ("/api/paren-satisfies", "/api/frozen-comma", "/api/frozen-typed"):
                rec = by_r[url]
                self.assertEqual(rec["method_auth"]["GET"]["auth_class"], "session-rbac", url)
                self.assertEqual(rec["method_auth"]["POST"]["auth_class"], "public-or-unclassified", url)
                self.assertTrue(rec["has_unguarded_method"], url)

            # Neutral CWD whose git remote is cleanroom MUST exit 2 even when external safe --root is passed!
            cr_cwd = Path(td) / "neutral-cwd"
            cr_cwd.mkdir()
            subprocess.run(["git", "init", "-q", "-b", "main", str(cr_cwd)], check=True)
            subprocess.run(["git", "-C", str(cr_cwd), "remote", "add", "origin", "https://github.com/kjgryboski/ledgercheck.git"], check=True)
            rc_cr = subprocess.run(
                [sys.executable, str(TOOL_PATH), "audit", "--root", str(root), "--no-cache", "--json"],
                cwd=str(cr_cwd),
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(rc_cr.returncode, 2, f"route-auth-map failed to refuse cleanroom git CWD with external --root: {rc_cr.stderr}")



    def test_v23_multi_app_subapp_discovery_and_v6_auth_precision(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-monorepo"
            (root / "web/ai-capacity/app/api/owner/status").mkdir(parents=True)
            (root / "web/ai-capacity/app/api/connector/sync").mkdir(parents=True)
            (root / "src/app/api/vault/audit").mkdir(parents=True)
            (root / "src/app/api/recon/export").mkdir(parents=True)
            (root / "src/app/api/webhook/hmac").mkdir(parents=True)
            (root / "src/app/api/frozen").mkdir(parents=True)
            (root / "src/app/api/unguarded-bug").mkdir(parents=True)

            (root / "web/ai-capacity/app/api/owner/status/route.ts").write_text(
                'import { requireOwner } from "../../../../lib/security";\n'
                'export async function GET(req: Request) { await requireOwner(req); return Response.json({}); }\n'
            )
            (root / "web/ai-capacity/app/api/connector/sync/route.ts").write_text(
                'import { verifyConnectorRequest } from "../../../../lib/security";\n'
                'export async function POST(req: Request) { await verifyConnectorRequest(req); return Response.json({}); }\n'
            )
            (root / "src/app/api/vault/audit/route.ts").write_text(
                'import { defineApiRoute } from "@/lib/http/define-api-route";\n'
                'export const GET = defineApiRoute({ tag: "vault/audit", vaultAuth: "unlocked" }, async () => Response.json({}));\n'
            )
            (root / "src/app/api/recon/export/route.ts").write_text(
                'export async function GET(req: Request) {\n'
                '  if (!reconExportTokenMatches(req.headers.get("authorization"))) return new Response(null, { status: 401 });\n'
                '  return Response.json({});\n'
                '}\n'
            )
            (root / "src/app/api/webhook/hmac/route.ts").write_text(
                'import { createHmac, timingSafeEqual } from "crypto";\n'
                'export async function POST(req: Request) {\n'
                '  const h = createHmac("sha256", process.env.WEBHOOK_SECRET || "").update("").digest();\n'
                '  if (!timingSafeEqual(h, h)) return new Response(null, { status: 401 });\n'
                '  return Response.json({});\n'
                '}\n'
            )
            (root / "src/app/api/frozen/route.ts").write_text(
                '// audit-coverage: exempt frozen endpoint\n'
                'export async function GET() { return new Response(null, { status: 409 }); }\n'
            )
            (root / "src/app/api/unguarded-bug/route.ts").write_text(
                'export async function POST(req: Request) { return Response.json({ deleted: true }); }\n'
            )
            r = subprocess.run(
                [sys.executable, str(TOOL_PATH), "audit", "--root", str(root), "--no-cache", "--json"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            by_f = {x["file"]: x for x in json.loads(r.stdout)["items"]}
            self.assertEqual(by_f["web/ai-capacity/app/api/owner/status/route.ts"]["auth_class"], "session-rbac")
            self.assertEqual(by_f["web/ai-capacity/app/api/owner/status/route.ts"]["app_prefix"], "web/ai-capacity")
            self.assertEqual(by_f["web/ai-capacity/app/api/connector/sync/route.ts"]["auth_class"], "cron-or-token")
            self.assertEqual(by_f["src/app/api/vault/audit/route.ts"]["auth_class"], "session-rbac")
            self.assertEqual(by_f["src/app/api/recon/export/route.ts"]["auth_class"], "cron-or-token")
            self.assertEqual(by_f["src/app/api/webhook/hmac/route.ts"]["auth_class"], "cron-or-token")
            self.assertEqual(by_f["src/app/api/frozen/route.ts"]["auth_class"], "public-explicit")
            self.assertEqual(by_f["src/app/api/unguarded-bug/route.ts"]["auth_class"], "public-or-unclassified")


    def test_delegated_monitor_tracks_only_the_imported_binding_and_invalidates_cache(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo"
            app = root / "web/ai-capacity"
            route = app / "app/api/monitor/route.ts"
            handler = app / "lib/hosted-monitor.ts"
            route.parent.mkdir(parents=True)
            handler.parent.mkdir()
            route.write_text(
                'import { hostedMonitor } from "../../../lib/hosted-monitor";\n'
                'export const GET = hostedMonitor;\n'
                'export async function POST(req: Request) { return requireOwner(req); }\n'
            )
            unrelated = 'export function other() { requireAdmin(); return db.rpc("unrelated"); }\n'
            handler.write_text(
                'import { timingSafeEqual } from "node:crypto";\n'
                'export async function hostedMonitor(req: Request) {\n'
                '  const secret = process.env.CRON_SECRET ?? "";\n'
                '  const supplied = Buffer.from(req.headers.get("authorization") ?? "");\n'
                '  const expected = Buffer.from("Bearer " + secret);\n'
                '  if (!secret || supplied.length !== expected.length || !timingSafeEqual(supplied, expected))\n'
                '    return new Response(null, { status: 401 });\n'
                '  return Response.json({ status: "checked" });\n'
                '}\n' + unrelated
            )
            env = {"XDG_RUNTIME_DIR": td}

            def audit():
                p = self._run("audit", "--root", str(root), "--json", env_extra=env)
                self.assertEqual(p.returncode, 0, p.stderr)
                result = json.loads(p.stdout)
                self.assertFalse(result["incomplete"], result["read_errors"])
                self.assertEqual(result["count"], 1)
                return result["items"][0], result["cache_hit"]

            item, hit = audit()
            self.assertFalse(hit)
            self.assertEqual(item["method_auth"]["GET"]["auth_class"], "cron-or-token")
            self.assertEqual(item["method_auth"]["GET"]["auth_guards"], ["hmacOrSecretVerify"])
            self.assertEqual(item["method_auth"]["POST"]["auth_guards"], ["requireOwner"])
            self.assertFalse(item["has_unguarded_method"])
            self.assertEqual(item["rpcs"], [])
            self.assertEqual(item["delegated_from"], ["web/ai-capacity/lib/hosted-monitor:hostedMonitor"])
            self.assertEqual(audit(), (item, True))

            handler.write_text('export const hostedMonitor = () => checked();\n' + unrelated)
            unguarded, hit = audit()
            self.assertFalse(hit)
            self.assertTrue(unguarded["has_unguarded_method"])
            self.assertEqual(unguarded["unguarded_methods"], ["GET"])
            self.assertEqual(unguarded["method_auth"]["GET"]["auth_guards"], [])
            self.assertEqual(unguarded["rpcs"], [])

    def test_cross_directory_delegation_requires_an_unambiguous_static_export(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            app = root / "apps/admin/src"
            route = app / "app/api/status/route.ts"
            route.parent.mkdir(parents=True)
            (app / "lib").mkdir()
            (app / "lib/status.ts").write_text(
                'export function read() { return requireOwner(); }\n'
                'function hidden() { return requireAdmin(); }\n'
            )
            for ext in ("ts", "js"):
                (app / f"lib/ambiguous.{ext}").write_text("export function run() { return requireUser(); }\n")
            route.write_text(
                'import { read as status, hidden } from "../../../lib/status";\n'
                'import { run } from "../../../lib/ambiguous";\n'
                'export const GET = status;\n'
                'export const POST = status\n  ? alternate : fallback;\n'
                'export const DELETE = hidden;\n'
                'export const PUT = run;\n'
            )
            p = self._run("audit", "--root", str(root), "--no-cache", "--json")
            self.assertEqual(p.returncode, 0, p.stderr)
            item, = json.loads(p.stdout)["items"]
            self.assertEqual(item["method_auth"]["GET"]["auth_guards"], ["requireOwner"])
            self.assertEqual(set(item["unguarded_methods"]), {"POST", "DELETE", "PUT"})

    def test_v23_r1_review_regressions_vaultauth_monorepo_sibs_methods_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "demo-ram-r2"
            (root / "src/app/api/vault-none").mkdir(parents=True)
            (root / "src/app/api/vault-pub-override").mkdir(parents=True)
            (root / "src/app/api/health").mkdir(parents=True)
            (root / "src/app/(public)").mkdir(parents=True)
            (root / "apps/admin/src/app/api/jobs").mkdir(parents=True)

            # Opus B1: vaultAuth: "none" MUST NOT classify as session-rbac, nor override auth: "public"
            (root / "src/app/api/vault-none/route.ts").write_text(
                'import { defineApiRoute } from "@/lib/http/define-api-route";\n'
                'export const GET = defineApiRoute({ vaultAuth: "none" }, async () => Response.json({}));\n'
            )
            (root / "src/app/api/vault-pub-override/route.ts").write_text(
                'import { defineApiRoute } from "@/lib/http/define-api-route";\n'
                'export const GET = defineApiRoute({ auth: "public", vaultAuth: "none" }, async () => Response.json({}));\n'
            )
            # Astra B5: unguarded DELETE on /api/health MUST NOT become public-explicit
            (root / "src/app/api/health/route.ts").write_text(
                'export async function DELETE() { return Response.json({ wiped: true }); }\n'
            )
            # Astra B5: unguarded mutation action under /(public)/ with rateLimit MUST NOT become public-explicit
            (root / "src/app/(public)/mutate.ts").write_text(
                '"use server";\n'
                'export async function deleteEverything(req: any) { await rateLimit(req); return true; }\n'
            )
            # Astra B4: multi-app delegated sibling under apps/admin/src/app/api/jobs/
            (root / "apps/admin/src/app/api/jobs/handlers.ts").write_text(
                'export async function GET(req: Request) { await requireAdmin(req); return Response.json({}); }\n'
            )
            (root / "apps/admin/src/app/api/jobs/route.ts").write_text(
                'export { GET } from "./handlers";\n'
            )
            r = subprocess.run(
                [sys.executable, str(TOOL_PATH), "audit", "--root", str(root), "--no-cache", "--json"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            by_f = {x["file"]: x for x in json.loads(r.stdout)["items"]}
            self.assertEqual(by_f["src/app/api/vault-none/route.ts"]["auth_class"], "public-or-unclassified")
            self.assertEqual(by_f["src/app/api/vault-pub-override/route.ts"]["auth_class"], "public-explicit")
            self.assertEqual(by_f["src/app/api/health/route.ts"]["auth_class"], "public-or-unclassified")
            self.assertEqual(by_f["src/app/(public)/mutate.ts"]["auth_class"], "public-or-unclassified")
            self.assertEqual(by_f["apps/admin/src/app/api/jobs/route.ts"]["auth_class"], "session-rbac")

            # Opus B2: clean-room symlink at web/node_modules or web/evil MUST exit 2 BEFORE PRUNE_DIRS skip!
            (root / "web").mkdir()
            (root / "web/node_modules").symlink_to("/nonexistent/ledgercheck/pkg")
            r_cr = subprocess.run(
                [sys.executable, str(TOOL_PATH), "audit", "--root", str(root), "--no-cache", "--json"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r_cr.returncode, 2, f"failed to refuse cleanroom symlink under web/node_modules: {r_cr.stderr}")

if __name__ == "__main__":
    unittest.main()
