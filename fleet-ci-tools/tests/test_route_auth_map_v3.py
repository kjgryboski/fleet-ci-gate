"""End-to-end contracts for the V3 AST, checked resolution and conservative fallback."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "bin" / "route-auth-map"
UNKNOWN = "public-or-unclassified"
SESSION = "session-rbac"
TOKEN = "cron-or-token"
PUBLIC = "public-explicit"


class RouteAstTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "checkout"
        self.env = dict(os.environ, XDG_RUNTIME_DIR=tmp.name, PYTHONDONTWRITEBYTECODE="1")

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(text, encoding="utf-8")
        return rel

    def route(self, name, text):
        return self.write(f"src/app/api/{name}/route.ts", text)

    def scan(self, *names, cache=False, parser="typescript-ast"):
        cmd = [sys.executable, str(TOOL)]
        if names:
            cmd.extend(["analyze-files", "--files-from", "-"])
        else:
            cmd.append("audit")
        if not cache:
            cmd.append("--no-cache")
        out = subprocess.run([*cmd, "--root", str(self.root), "--json"], cwd=self.root, env=self.env,
                             input=b"".join(os.fsencode(n) + b"\0" for n in names),
                             capture_output=True, timeout=20)
        self.assertEqual(out.returncode, 0, out.stderr)
        result = json.loads(out.stdout)
        self.assertFalse(result["incomplete"], result["read_errors"])
        self.assertEqual((result["version"], result["parser"]), (9, parser))
        return {row["route"]: row for row in result["items"]}

    def test_dynamic_alias_and_namespace_called_from_inner_helper(self):
        rel = self.route("annual", """
          async function read(req) {
            const {GET: show, POST: unused} = await import("./worker");
            return show(req);
          }
          export const GET = withErrorHandler(read);
          export const DELETE = withErrorHandler(async req => {
            const mod = await import("./worker"); return mod.DELETE(req);
          });
        """)
        self.write("src/app/api/annual/worker.ts", """
          export async function GET(req) {
            await db.auth.getClaims(); rateLimit(); return db.schema("audit").rpc("read_year");
          }
          export const DELETE = () => createAdminSupabase().from("deleted");
          export function POST() { return createAdminClient().from("private"); }
        """)
        item = self.scan()["/api/annual"]
        self.assertEqual(self.scan(rel)["/api/annual"], item)
        self.assertEqual(item["unguarded_methods"], ["DELETE"])
        self.assertEqual(item["tables"], ["deleted"])
        get, delete = (item["method_auth"][m] for m in ("GET", "DELETE"))
        self.assertEqual((get["auth_class"], get["rpcs"], get["rate_limited"]), (SESSION, ["audit.read_year"], True))
        self.assertFalse(get["uses_service_role"])
        self.assertTrue(delete["uses_service_role"])
        self.assertEqual(delete["db_clients"], ["createAdminSupabase"])
        self.assertFalse(delete["rate_limited"])

    def test_dynamic_tsconfig_alias_and_static_barrel(self):
        self.write("tsconfig.json", '{"compilerOptions":{"paths":{"@/*":["./src/shared/*"]}}}')
        self.write("src/shared/entry.ts", 'export {run as handle} from "./impl";')
        self.write("src/shared/impl.ts", 'export const run = () => client.auth.getSession();')
        rel = self.route("entry", """
           export async function GET() {
             const {handle: go} = await import("@/entry");
             return go();
           }
        """)
        self.assertEqual(self.scan(rel)["/api/entry"]["auth_class"], SESSION)
        self.assertEqual(self.scan()["/api/entry"]["auth_class"], SESSION)

    def test_two_hop_wrapper_and_missing_or_private_exports(self):
        self.write("apps/site/tsconfig.json", '{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"]}}}')
        self.write("apps/site/src/lib/access.ts", """
           import {read} from "./session";
           function privateOnly() { return sb.auth.getUser() }
           export function protect(fn) { return async req => { await read(req); return fn(req); } }
           export function requireAdmin(fn) { return fn; }
        """)
        self.write("apps/site/src/lib/session.ts", 'export function read(req) { return sb.auth.getUser(); }')
        rel = self.write("apps/site/src/app/api/scope/route.ts", """
           import {protect, privateOnly, requireAdmin} from "@/lib/access";
           export const GET = protect(async () => null);
           export const DELETE = requireAdmin(async () => null);
           export const POST = privateOnly;
        """)
        item = self.scan()["/api/scope"]
        self.assertEqual(item, self.scan(rel)["/api/scope"])
        self.assertEqual(item["app_prefix"], "apps/site")
        self.assertEqual(item["method_auth"]["GET"]["auth_class"], SESSION)
        self.assertEqual(item["unguarded_methods"], ["POST", "DELETE"])

    def test_third_module_hop_is_out_of_scope_and_unused_bindings_are_inert(self):
        self.write("src/lib/a.ts", 'import {b} from "./b"; export function a() { return b(); }')
        self.write("src/lib/b.ts", 'import {c} from "./c"; export function b() { return c(); }')
        self.write("src/lib/c.ts", 'export function c() { return auth.getUser(); }')
        self.route("deep", """
            import {a} from "@/lib/a";
            export const GET = () => a();
            export async function PATCH() {
              const { c } = await import("@/lib/c");
              function notCalled() { c(); }
              return db.from("accounts").update({});
            }
        """)
        item = self.scan()["/api/deep"]
        self.assertEqual(item["auth_class"], UNKNOWN)
        self.assertEqual(item["auth_guards"], [])

    def test_cookie_clear_only_when_no_other_side_effects(self):
        for i, statement in enumerate(["", 'db.from(name).delete()', 'db.rpc("revoke")', 'fetch(url)',
                                       'const flag = process.env.DEBUG', 'createAdminClient()', 'createClientTyped()']):
            self.route(str(i), """
              async function expire() {
                const cookieStore = await cookies();
                cookieStore.set("factor", "", {secure:true, maxAge:0});
              }
              export const GET = () => sb.auth.getUser();
              export async function DELETE() { await expire(); %s; return new Response(); }
            """ % statement)
        for path, row in self.scan().items():
            method = row["method_auth"]["DELETE"]
            if path == "/api/0":
                self.assertEqual(method["auth_guards"], ["public:cookie-clear"])
                self.assertFalse(row["has_unguarded_method"])
            else:
                self.assertEqual(method["auth_class"], UNKNOWN, path)
                self.assertTrue(row["has_unguarded_method"], path)

    def test_cookie_clear_hidden_db_in_imported_helper(self):
        self.write("src/lib/clear.ts", """
            export function clearCookie() { res.cookies.delete('id'); return db.from("a").delete() }
        """)
        self.route("clear", 'import {clearCookie} from "@/lib/clear"; export function DELETE(){return clearCookie()}')
        self.assertEqual(self.scan()["/api/clear"]["auth_class"], UNKNOWN)

    def test_session_write_and_cookie_expiry_are_not_a_session_lookup(self):
        self.route("sessions", """
            export function GET(req) {
                const id = req.headers.get('cookie');
                return db.from('user_sessions').select('user_id').eq('id', id);
            }
            export function DELETE(req) {
                const id = req.headers.cookie;
                res.cookies.delete('id');
                return db.from('user_sessions').delete().eq('id', id);
            }
        """)
        row = self.scan()["/api/sessions"]
        self.assertEqual(row["method_auth"]["GET"]["auth_class"], SESSION)
        self.assertEqual(row["unguarded_methods"], ["DELETE"])

    def test_loopback_origin_is_evidence_but_never_grants_auth(self):
        self.write("src/lib/local.ts", """
            export function allowed(request) {
              const expected = `http://127.0.0.1:${process.env.PORT}`;
              return request.headers.get("origin") === expected;
            }
        """)
        self.route("local", """
            import {allowed} from "@/lib/local";
            export function POST(req) { if (!allowed(req)) return deny(); return write(); }
        """)
        item = self.scan()["/api/local"]
        self.assertEqual(item["auth_class"], UNKNOWN)
        self.assertEqual(item["auth_guards"], [])
        self.assertEqual(item["origin_guards"], ["loopbackOrigin"])

    def test_declarative_policy_survives_optional_session_and_signature_calls(self):
        self.route("optional", """
            export const GET = defineApiRoute({auth:'public'}, async () => db.auth.getUser());
            export const POST = declareRoute(() => crypto.verify(k, sig, data), {
                authority:{accepts:["login_challenge"]}
            });
            export const PATCH = withErrorHandler(() => crypto.verify(k, sig, data), {
                authority:{accepts:["authenticated_session"]}
            });
        """)
        methods = self.scan()["/api/optional"]["method_auth"]
        self.assertEqual([methods[k]["auth_class"] for k in ("GET", "POST", "PATCH")], [PUBLIC, PUBLIC, SESSION])

    def test_capability_requires_request_input(self):
        self.route("token", """
            export function GET(request) {
              const token = request.nextUrl.searchParams.get("token");
              return planFollowVerificationTokenSchema.safeParse(token);
            }
            export const POST = req => grantCapabilitySchema.parse(req.body.value);
            export const PUT = () => grantTokenSchema.parse("constant");
            export function DELETE(req) { const token = "fixture"; return grantTokenSchema.safeParse(token); }
        """)
        row = self.scan()["/api/token"]
        self.assertEqual(row["unguarded_methods"], ["PUT", "DELETE"])
        for method in ("GET", "POST"):
            self.assertEqual(row["method_auth"][method]["auth_guards"], ["capabilityTokenVerify"])

    def test_explicit_directive_is_comment_only_and_no_automatic_public_posts(self):
        for path, text in {"intake": "createAdminSupabase()", "contact": "sendMail()",
                           "fake": 'log("// route-auth: public")', "public": "sendMail()"}.items():
            self.route(path, ("// route-auth: public\n" if path == "public" else "") + "export const POST = () => " + text)
        for url, row in self.scan().items():
            self.assertEqual(row["auth_class"], PUBLIC if url == "/api/public" else UNKNOWN, url)

    def test_inline_directives_do_not_exempt_sibling_mutations(self):
        self.route("mixed", """
            export const GET = () => client.auth.getUser();
            export function POST() {
                // route-auth: public
                return sendMail()
            }
            export function DELETE() { return db.from("leads").delete() }
        """)
        self.route("pair", """
            // route-auth: public
            export const GET = () => load();
            export const PUT = () => db.rpc("update");
        """)
        rows = self.scan()
        self.assertEqual(rows["/api/mixed"]["method_auth"]["POST"]["auth_class"], PUBLIC)
        self.assertEqual(rows["/api/mixed"]["unguarded_methods"], ["DELETE"])
        self.assertEqual(rows["/api/pair"]["unguarded_methods"], ["PUT"])

    def test_exempt_alias_can_describe_its_identical_read_only_stub(self):
        self.route("frozen", """
            export function GET() { return conflict() }
            // audit-coverage: exempt frozen handler
            export const POST = GET;
            export const PATCH = () => mutate();
        """)
        row = self.scan()["/api/frozen"]
        self.assertEqual(row["method_auth"]["GET"]["auth_class"], PUBLIC)
        self.assertEqual(row["unguarded_methods"], ["PATCH"])

    def test_helper_directives_cannot_exempt_an_unrelated_single_method(self):
        self.route("helper", """
            import {db} from "./data"
            // route-auth: public
            export const readHints = () => hints()
            export const DELETE = () => db.from("profiles").delete()
        """)
        self.route("header", """
            // route-auth: public
            import {contact} from "./mail"
            export const POST = () => contact()
        """)
        rows = self.scan()
        self.assertEqual(rows["/api/helper"]["auth_class"], UNKNOWN)
        self.assertEqual(rows["/api/header"]["auth_class"], PUBLIC)

    def test_factory_injected_guard_only_on_the_method_that_invokes_it(self):
        self.write("src/lib/session.ts", "export const read = () => supabase.auth.getUser();")
        self.write("src/app/api/account/handler.ts", """
            async function readAccount(req, deps) {
              const user = await deps.authenticate();
              if (!user) return reject();
              return show(user);
            }
            export function make(deps) {
              return { GET: req => readAccount(req, deps), DELETE: () => destroy() };
            }
        """)
        path = self.route("account", """
            import {read} from "@/lib/session";
            import {make} from "./handler";
            const handlers = make({ async authenticate() { return read() } });
            export const GET = withRateLimit(handlers.GET);
            export const DELETE = withRateLimit(handlers.DELETE);
        """)
        row = self.scan(path)["/api/account"]
        self.assertEqual(row, self.scan()["/api/account"])
        self.assertEqual(row["method_auth"]["GET"]["auth_class"], SESSION)
        self.assertEqual(row["unguarded_methods"], ["DELETE"])

    def test_webhook_callbacks_must_be_invoked(self):
        self.write("src/lib/relay.ts", """
            export function dispatch(req, delivery) { delivery.verify(req); return send(req); }
            export function skip(req, delivery) { return send(req); }
        """)
        self.route("hook", """
            import {dispatch, skip} from "@/lib/relay";
            export const POST = req => dispatch(req, {verify: body => stripe.webhooks.constructEvent(body)});
            export const DELETE = req => skip(req, {verify: body => stripe.webhooks.constructEvent(body)});
        """)
        row = self.scan()["/api/hook"]
        self.assertEqual(row["auth_class"], TOKEN)
        self.assertEqual(row["unguarded_methods"], ["DELETE"])

    def test_dynamic_env_key_and_cron_verifier_configuration(self):
        self.write("src/lib/cron.ts", """
            function secret(req, name) {
              return timingSafeEqual(req.headers.authorization, process.env[name]);
            }
            export function check(req) { return secret(req, "CRON_SECRET") }
            export function defineCronJob() {
              return {GET: observe({enforceAuth:true, deps:{verifyCronSecret:deps.verifyCronSecret}})}
            }
        """)
        self.write("src/app/api/task/job.ts", """
            import {defineCronJob} from "@/lib/cron";
            export const job = defineCronJob({});
        """)
        self.route("task", """
            import {check} from "@/lib/cron";
            import {job} from "./job";
            export const GET = job.GET;
            export const POST = req => check(req);
            export function DELETE() {
              const options = {enforceAuth:true, deps:{verifyCronSecret:deps.verifyCronSecret}};
              return destroy();
            }
        """)
        row = self.scan()["/api/task"]
        self.assertEqual([row["method_auth"][m]["auth_class"] for m in ("GET", "POST")], [TOKEN, TOKEN])
        self.assertEqual(row["unguarded_methods"], ["DELETE"])

    def test_cookie_with_checksum_is_not_a_session_verifier(self):
        self.route("checksum", """
            export const POST = req => {
                const cacheTag = createHash('sha256').update(req.headers.cookie).digest()
                return db.from('history').insert({cacheTag});
            }
            export const PATCH = req => verifyAuthenticationResponse(req.body)
            export const DELETE = req => toString(req)
        """)
        row = self.scan()["/api/checksum"]
        self.assertEqual(row["method_auth"]["PATCH"]["auth_class"], SESSION)
        self.assertEqual(row["unguarded_methods"], ["POST", "DELETE"])

    def test_unrelated_rate_limit_hmac_cannot_verify_a_cookie(self):
        self.write("src/lib/client.ts", "export function client() { return make(cookies()) }")
        self.write("src/lib/budget.ts", "export function budget() { return createHmac('sha256', key) }")
        self.route("budget", """
            import {client} from "@/lib/client";
            import {budget} from "@/lib/budget";
            export async function POST(req) {
              const db = client();
              await budget();
              return db.from("events").insert(req.body);
            }
        """)
        self.assertEqual(self.scan()["/api/budget"]["auth_class"], UNKNOWN)

    def test_optional_injected_verifier_and_session_rpc(self):
        self.write("src/lib/session.ts", """
            export function validate(req) {
              const token = req.cookies.get('session')?.value;
              return db.rpc('get_valid_session', {token});
            }
        """)
        self.write("src/lib/auth.ts", """
            import {validate} from "./session";
            export function allow(req, deps) { return (deps?.validate ?? validate)(req) }
            export function skip(req) { return null }
        """)
        self.route("access", """
            import {allow, skip} from "@/lib/auth";
            export const GET = req => allow(req);
            export const DELETE = req => skip(req);
        """)
        item = self.scan()["/api/access"]
        self.assertEqual(item["method_auth"]["GET"]["auth_class"], SESSION)
        self.assertEqual(item["unguarded_methods"], ["DELETE"])

    def test_bearer_identity_token_has_a_bound_audience(self):
        self.route("push", """
            export const POST = req => verifier.verifyIdToken({idToken:req.body.token, audience:config.id});
            export const PUT = req => verifier.verifyIdToken({example:req.body.id});
        """)
        item = self.scan()["/api/push"]
        self.assertEqual(item["auth_class"], TOKEN)
        self.assertEqual(item["unguarded_methods"], ["PUT"])

    def test_pages_discovery_and_archive_pruning(self):
        for rel in ("src/pages/api/path/[id].tsx", "pages/api/ping/index.js", "apps/web/src/pages/api/review.mjs",
                    "web/site/pages/api/hello.cjs"):
            self.write(rel, "export default (req, res) => res.json({})")
        for rel in ("pages/api/_reserved.ts", "pages/api/skip.test.ts", "pages/api/__tests__/skip.ts",
                    "pages/api/tests/skip.ts",
                    "src/pages/api/readiness-20261230-old/skip.ts", "apps/delivery-12/pages/api/skip.js",
                    "web/site/pages/api/site-acde1234/skip.ts", "pages/api/ignored.d.ts"):
            self.write(rel, "export default () => true")
        self.write("src/app/api/readiness-202612/foo/route.ts", "export function GET() {}")
        (self.root / "src/app/api/readiness-202612/bad").symlink_to("missing")
        (self.root / "src/app/api/site-abcdef0").symlink_to("readiness-202612")
        rows = self.scan()
        self.assertEqual(set(rows), {"/api/path/[id]", "/api/ping", "/api/review", "/api/hello"})
        for row in rows.values():
            self.assertEqual((row["kind"], row["methods"], row["auth_class"]), ("pages-api-route", ["ALL"], UNKNOWN))

    def test_pages_method_conditionals_and_early_returns(self):
        rel = self.write("src/pages/api/record.ts", """
            const handler = async (req,res) => {
              if (req.method === "GET") { client.auth.getClaims(); return res.end(); }
              if (req.method === "DELETE") return db.from("t").delete();
              if (req.method !== "POST") return res.status(405).end();
              await client.auth.getSession(); res.end();
            }
            export default handler;
        """)
        item = self.scan()["/api/record"]
        self.assertEqual(self.scan(rel)["/api/record"], item)
        self.assertEqual(item["methods"], ["GET", "POST", "DELETE"])
        self.assertEqual(item["unguarded_methods"], ["DELETE"])

    def test_pages_switch_and_prebranch_guard(self):
        self.write("pages/api/tasks.ts", """
          export default function handler(req, res) {
            if (req.headers.authorization !== "Bearer " + process.env.CRON_SECRET) return res.end();
            switch(req.method) { case "GET": return res.json({}); case "POST": return res.end() }
          }
        """)
        self.write("pages/api/mixed.ts", """
          export default (req,res) => {
            switch(req.method) {
              case "GET": db.auth.getUser(); break;
              case "DELETE": db.from("x").delete(); break;
              default: return res.status(405).end()
            }
          }
        """)
        rows = self.scan()
        self.assertEqual(rows["/api/tasks"]["methods"], ["GET", "POST"])
        self.assertEqual({v["auth_class"] for v in rows["/api/tasks"]["method_auth"].values()}, {TOKEN})
        self.assertEqual(rows["/api/mixed"]["unguarded_methods"], ["DELETE"])

    def test_pages_includes_and_review_cookie(self):
        self.write("src/lib/review-auth.ts", """
          function check(value) { return timingSafeEqual(value, createHmac("sha256", key)); }
          export function accepted(req) { return check(req.headers.cookie); }
        """)
        self.write("src/pages/api/review.ts", """
          import {accepted} from "@/lib/review-auth";
          export default (req,res) => {
            if (["GET","HEAD"].includes(req.method)) return accepted(req);
            if (req.method === "PATCH") return res.end();
          };
        """)
        row = self.scan()["/api/review"]
        self.assertEqual(row["unguarded_methods"], ["PATCH"])
        self.assertEqual(row["auth_class"], SESSION)

    def test_pages_login_and_logout_are_classified_independently(self):
        self.write("src/lib/session.ts", """
            export function verify(p) { return timingSafeEqual(createHash("sha256").update(p), expected); }
            export function issue() { return createHmac("sha256", key).digest() }
            export function secure() { return process.env.NODE_ENV === "production" }
        """)
        self.write("src/pages/api/session.ts", """
            import {verify, issue, secure} from "@/lib/session";
            export default function handler(req, res) {
              if (req.method === "DELETE") {
                res.setHeader("Set-Cookie", buildClearSessionCookie(secure()));
                return res.end();
              }
              if (req.method === "POST") {
                if (!verify(req.body.password)) return res.status(401).end()
                res.setHeader("Set-Cookie", issue());
              }
            }
        """)
        row = self.scan()["/api/session"]
        self.assertEqual(row["auth_class"], SESSION)
        self.assertEqual(row["unguarded_methods"], ["DELETE"])

    def test_webhook_verification_and_origin_only(self):
        self.route("events", """
          export const GET = () => stripe.webhooks.constructEvent(payload, signature);
          export const POST = () => crypto.subtle.verify(key, sig, data);
          export const DELETE = req => requireTrustedMutatingOrigin(req);
        """)
        row = self.scan()["/api/events"]
        self.assertEqual(row["auth_class"], TOKEN)
        self.assertEqual(row["unguarded_methods"], ["DELETE"])
        self.assertEqual(row["origin_guards"], ["requireTrustedMutatingOrigin"])

    def test_alias_changes_invalidate_cache(self):
        self.write("src/lib/one.ts", "export function gate(){return db.auth.getSession()}")
        self.write("src/lib/two.ts", "export function gate(){return true}")
        self.route("cached", 'import {gate} from "@/lib/security"; export const POST = () => gate();')
        for name, expected in [("one", SESSION), ("two", UNKNOWN)]:
            self.write("tsconfig.json", json.dumps({"compilerOptions":{"paths":{"@/lib/security":[f"src/lib/{name}"]}}}))
            self.assertEqual(self.scan(cache=True)["/api/cached"]["auth_class"], expected)

    def test_repo_local_runtime_is_never_executed(self):
        self.route("runtime", "export const DELETE = () => true")
        node = self.root / "node"
        node.write_text("#!/bin/sh\nexit 9\n")
        node.chmod(0o755)
        self.env["PATH"] = str(self.root) + os.pathsep + self.env["PATH"]
        row = self.scan(parser="regex-fallback")["/api/runtime"]
        self.assertEqual((row["auth_class"], row["methods"]), (UNKNOWN, ["DELETE"]))
