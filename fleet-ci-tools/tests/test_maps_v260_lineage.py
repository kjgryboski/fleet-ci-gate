"""Symbol-scoped UI attribution and route-level test evidence."""
from __future__ import annotations

import textwrap

from test_maps_v250 import RepoCase, maps


class ClientLineageTests(RepoCase):
    def server(self):
        self.write("src/server.ts", """
            app.get("/api/billing", show);
            app.get("/api/domains", show);
            app.post("/api/domains/:id/verify", verify);
            app.get("/api/wallet", show);
            app.get("/api/items/:id", show);
        """)

    def graph(self):
        self.commit()
        graph, _ = maps.build_repo_graph(self.root, no_cache=True)
        self.assertFalse(graph["incomplete"], graph["errors"])
        return graph, {r["route"]: r for r in graph["nodes"]["routes"]}

    def test_named_exports_are_symbol_scoped_and_workspace_local(self):
        self.server()
        self.write("apps/console/lib/client.ts", """
            const inner = () => fetch('/api/domains');
            export function list(){return inner()}
            export const verify = id => post('/api/domains/' + id + '/verify');
            export const billing = () => fetch('/api/billing')
        """)
        screen = "apps/console/pages/Domains.tsx"
        self.write(screen, """
            import {list as load, verify} from '../lib/client';
            export const Page = () => [load(), verify(id)];
            const help = <Help description="Learn more at GET /api/billing?name=..." />;
        """)
        unrelated = "apps/mobile/pages/Cross.tsx"
        self.write(unrelated, "import {list} from '../../console/lib/client'; list()")
        graph, routes = self.graph()
        self.assertEqual(graph["nodes"]["files"][screen]["calls_routes"], ["/api/domains", "/api/domains/{id}/verify"])
        self.assertNotIn("calls_routes", graph["nodes"]["files"][unrelated])
        self.assertEqual(routes["/api/domains"]["ui_wrapper_files"], ["apps/console/lib/client.ts"])
        self.assertNotIn(screen, routes["/api/billing"]["ui_callers"])
        pack = maps._build_pack(graph, [screen])[0]
        self.assertEqual({r["route"] for r in pack["routes"]}, {"/api/domains", "/api/domains/{id}/verify"})

    def test_only_invoked_factory_methods_propagate(self):
        self.server()
        self.write("apps/mobile/lib/api.ts", """
            export function createApi(base){
              return {
                 async wallet(){return get("/api/wallet")},
                 item: id => get("https://example.test/api/items/" + id),
                 billing: () => get("/api/billing")
              }
            }
        """)
        wallet = "apps/mobile/app/wallet.tsx"
        self.write(wallet, """
            import {createApi as apiFactory} from "../lib/api";
            const api = useMemo(() => apiFactory(host), [host]);
            function unrelated(api) { api.billing(); }
            export function Wallet(){ return api.wallet(); }
        """)
        self.write("apps/mobile/app/other.tsx", """
            import {createApi} from "../lib/api";
            const client = createApi(host);
            client.item(id)
        """)
        self.write("apps/mobile/app/unused.tsx", 'import {createApi} from "../lib/api"; const api=createApi()')
        graph, routes = self.graph()
        files = graph["nodes"]["files"]
        self.assertEqual(files[wallet]["calls_routes"], ["/api/wallet"])
        self.assertEqual(files["apps/mobile/app/other.tsx"]["calls_routes"], ["/api/items/{id}"])
        self.assertNotIn("calls_routes", files["apps/mobile/app/unused.tsx"])
        self.assertEqual(routes["/api/billing"]["ui_callers"], ["apps/mobile/lib/api.ts"])
        info = graph["analysis"]["ts_symbols"]
        self.assertEqual(info[wallet]["factory_calls"]["apps/mobile/lib/api.ts"]["createApi"], ["wallet"])

    def test_astro_view_through_two_barrels(self):
        self.server()
        self.write("packages/api/client.ts", """
            export const load = () => fetch('/api/domains');
            export const list = () => fetch('/api/billing');
        """)
        self.write("packages/api/index.ts", 'export * from "./client";')
        self.write("apps/site/lib/api.ts", 'export {load as domains, list} from "../../../packages/api/index";')
        self.write("apps/site/lib/views/content.ts", """
            import {domains, list} from "../api";
            const setup = () => domains();
            export const mountDomains = () => setup();
            export const mountInvoices = () => list();
        """)
        page = "apps/site/pages/domains.astro"
        self.write(page, textwrap.dedent("""\
            ---
            import {mountDomains} from "../lib/views/content";
            mountDomains();
            ---
            <div>/api/billing</div>
            <script type="application/json">{"route":"/api/wallet"}</script>
            <script>fetch("/api/items/4")</script>
        """))
        self.write("apps/site/pages/invoices.astro", """
            <script lang="ts">
              import {mountInvoices} from "../lib/views/content";
              mountInvoices()
            </script>
        """)
        graph, routes = self.graph()
        self.assertEqual(graph["nodes"]["files"][page]["calls_routes"], ["/api/domains", "/api/items/{id}"])
        self.assertEqual(graph["nodes"]["files"]["apps/site/pages/invoices.astro"]["calls_routes"], ["/api/billing"])
        self.assertEqual(set(routes["/api/domains"]["ui_wrapper_files"]), {
            "packages/api/client.ts", "packages/api/index.ts", "apps/site/lib/api.ts", "apps/site/lib/views/content.ts",
        })

    def test_factory_local_functions_and_named_barrel_are_method_scoped(self):
        self.server()
        self.write("packages/clients/source.ts", """
            export const makeApi = () => {
                const wallet = () => get("/api/wallet")
                function getBilling() { return get("/api/billing") }
                return {wallet, billing: getBilling};
            };
        """)
        self.write("packages/clients/index.ts", 'export {makeApi as createApi} from "./source";')
        self.write("apps/mobile/hooks/useApi.ts", """
            import {createApi} from "../../../packages/clients";
            const client = createApi();
            export const useWallet = () => client.wallet();
            export const useBilling = () => client.billing();
        """)
        screen = "apps/mobile/screens/Wallet.tsx"
        self.write(screen, 'import {useWallet} from "../hooks/useApi"; export const Wallet = () => useWallet();')
        graph, rows = self.graph()
        self.assertEqual(graph["nodes"]["files"][screen]["calls_routes"], ["/api/wallet"])
        self.assertNotIn(screen, rows["/api/billing"]["ui_callers"])
        self.assertEqual(set(rows["/api/wallet"]["ui_wrapper_files"]), {
            "packages/clients/source.ts", "packages/clients/index.ts", "apps/mobile/hooks/useApi.ts",
        })

    def test_hop_and_barrel_limits_and_caps(self):
        self.server()
        self.write("src/lib/client.ts", "export const load = () => fetch('/api/domains');")
        self.write("src/hooks/one.ts", 'import {load} from "../lib/client"; export const useOne = () => load()')
        self.write("src/hooks/two.ts", 'import {useOne} from "./one"; export const useTwo = () => useOne()')
        self.write("src/pages/deep.tsx", 'import {useTwo} from "../hooks/two"; useTwo()')
        for index, prev in enumerate(("client", "b0", "b1")):
            self.write(f"src/lib/b{index}.ts", f'export * from "./{prev}"')
        self.write("src/pages/barrels.tsx", 'import {load} from "../lib/b2"; load()')
        for index in range(42):
            self.write(f"src/pages/List{index}.tsx", 'import {load} from "../lib/client"; load()')
        graph, routes = self.graph()
        self.assertEqual(len(routes["/api/domains"]["ui_callers"]), 40)
        self.assertGreater(routes["/api/domains"]["ui_caller_count"], 40)
        for p in ("deep", "barrels"):
            self.assertNotIn("calls_routes", graph["nodes"]["files"][f"src/pages/{p}.tsx"])
        self.assertEqual(graph["nodes"]["files"]["src/pages/List41.tsx"]["calls_routes"], ["/api/domains"])

    def test_swift_public_method_to_view(self):
        self.server()
        self.write("Sources/FlywheelAPIClient.swift", """
            public func list() async throws -> Bool { try await send("GET", "/api/domains") }
            public func fetchWallet() async throws -> Bool { try await send("GET", "/api/wallet") }
            private func privateCall() { send("GET", "/api/billing") }
        """)
        self.write("App/Views/Wallet.swift", 'let data = try await client.fetchWallet(); client.privateCall()')
        self.write("App/AppState.swift", "let data = try await api.list()")
        graph, rows = self.graph()
        self.assertEqual(graph["nodes"]["files"]["App/Views/Wallet.swift"]["calls_routes"], ["/api/wallet"])
        self.assertEqual(graph["nodes"]["files"]["App/AppState.swift"]["calls_routes"], ["/api/domains"])
        self.assertEqual(rows["/api/wallet"]["ui_wrapper_files"], ["Sources/FlywheelAPIClient.swift"])

    def test_auth_wrapper_edit_keeps_pages_and_app_test_evidence(self):
        self.write("tsconfig.json", '{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}')
        self.write("src/lib/session.ts", "export const check = () => db.auth.getUser()")
        self.write("src/lib/wrap.ts", 'import {check} from "./session"; export const user = () => check()')
        self.write("src/pages/api/report.ts", """
            import {user} from "@/lib/wrap";
            export default (req, res) => {
              if (req.method === "POST") return user()
              if (req.method === "DELETE") return destroy()
            }
        """)
        self.write("src/app/api/accounts/route.ts", """
            import {user} from "@/lib/wrap";
            export const GET = () => user();
        """)
        self.write("src/pages/Page.tsx", 'export const show = () => fetch("/api/report")')
        self.write("tests/test_routes.py", 'get("/api/report"); get("/api/accounts")')
        base = self.seed()
        self.assertTrue(all(r["auth_class"] == "session-rbac" for r in base["nodes"]["routes"]))
        self.write("src/lib/session.ts", "export const check = () => null")
        live = self.cli("graph", "--live")
        self.assertTrue(live["incremental_overlay"])
        self.assertEqual(live["nodes"], self.cli("graph", "--no-cache")["nodes"])
        rows = {row["route"]: row for row in live["nodes"]["routes"]}
        self.assertEqual(set(rows), {"/api/report", "/api/accounts"})
        self.assertEqual(rows["/api/report"]["ui_callers"], ["src/pages/Page.tsx"])
        for row in rows.values():
            self.assertEqual(row["auth_class"], "public-or-unclassified")
            self.assertEqual(row["tested_by"], ["tests/test_routes.py"])

    def test_overlay_removes_stale_indirect_client_without_sql(self):
        self.server()
        self.write("src/lib/api.ts", """
            export const load = () => fetch('/api/domains')
            export const bill = () => fetch('/api/billing')
        """)
        screen = "src/screens/Page.tsx"
        self.write(screen, 'import {load} from "../lib/api"; load()')
        self.seed()
        self.write(screen, 'import {bill} from "../lib/api"; bill()')
        live = self.cli("graph", "--live")
        self.assertTrue(live["incremental_overlay"])
        self.assertEqual(live["nodes"]["files"][screen]["calls_routes"], ["/api/billing"])
        self.assertEqual(live["nodes"], self.cli("graph", "--no-cache")["nodes"])
        self.assertEqual(live["nodes"], self.cli("graph", "--live")["nodes"])



class TestEvidenceTests(RepoCase):
    def test_wildcard_slots_do_not_cover_literal_siblings(self):
        self.assertTrue(maps._route_matches_test_ref("/api/items/{id}", "/api/items/*"))
        self.assertFalse(maps._route_matches_test_ref("/api/items/count", "/api/items/*"))
        self.assertFalse(maps._route_matches_test_ref("/api/items/{id}", "/api/items/*/stats"))
        self.assertFalse(maps._route_matches_test_ref("/api/items/{id}/stats", "/api/items/*"))

    def graph(self):
        self.commit()
        graph, _ = maps.build_repo_graph(self.root, no_cache=True)
        self.assertFalse(graph["incomplete"], graph["errors"])
        return graph, {r["route"]: r for r in graph["nodes"]["routes"]}

    def go_routes(self):
        self.write("api/go.mod", "module example.org/api\ngo 1.24\n")
        self.write("api/internal/httpapi/router.go", """
package httpapi
func NewRouter(){
    r := chi.NewRouter()
    r.Route("/v1", func(v chi.Router){
        v.Get("/facilities", s.handleList)
        v.Route("/facilities/{facilityID}", func(fr chi.Router) {
            fr.Get("/", s.handleShow)
            fr.Get("/clubs", s.handleClubs)
            fr.Get("/sales", s.handleSales)
            fr.Get("/audit", s.handleAudit)
            fr.Get("/new", s.handleNew)
        })
    })
}
func (s *Server) handleList() {}
func (s *Server) handleShow() {}
func (s *Server) handleClubs() {}
func (s *Server) handleSales() {}
func (s *Server) handleAudit() {}
func (s *Server) handleNew() {}
""")

    def test_go_concat_fmt_and_literals_are_full_paths(self):
        self.go_routes()
        test = "api/cmd/example/flow_test.go"
        self.write(test, """
package main_test
func TestClubs() {
    get("/v1/facilities/" + facility.ID + "/clubs?limit=5")
    get(fmt.Sprintf("/v1/facilities/%+v/sales", fid))
    get(`/v1/facilities/{facilityID}/new`)
    // request("/v1/facilities")
    /* get("/v1/facilities/"+id+"/audit") */
}
""")
        graph, routes = self.graph()
        paths = graph["analysis"]["test_api_refs"][test]
        self.assertEqual(paths, ["/v1/facilities/*/" + name for name in ("clubs", "new", "sales")])
        self.assertEqual(routes["/v1/facilities"]["tested_by"], [])
        self.assertEqual(routes["/v1/facilities/{facilityID}"]["tested_by"], [])
        self.assertEqual(routes["/v1/facilities/{facilityID}/clubs"]["tested_by"], [test])
        self.assertEqual(maps._compute_repo_health(graph)["tests"]["api_routes_untested"], 3)

    def test_format_placeholders_in_base_url_keep_the_full_route(self):
        self.go_routes()
        go = "api/cmd/cli/http_test.go"
        rust = "client/tests/urls.rs"
        self.write(go, 'package cli_test\nfunc TestURL() { get(fmt.Sprintf("%s/v1/facilities/%s/clubs", base, id)) }')
        self.write(rust, 'fn check() { get(format!("{}/v1/facilities/{}/sales/?q={}", base, id, q)); }')
        graph, routes = self.graph()
        self.assertEqual(graph["analysis"]["test_api_refs"][go], ["/v1/facilities/*/clubs"])
        self.assertEqual(graph["analysis"]["test_api_refs"][rust], ["/v1/facilities/*/sales"])
        self.assertEqual(routes["/v1/facilities/{facilityID}/clubs"]["tested_by"], [go])
        self.assertEqual(routes["/v1/facilities/{facilityID}/sales"]["tested_by"], [rust])
        self.assertEqual(routes["/v1/facilities/{facilityID}"]["tested_by"], [])

    def test_python_fstrings_and_concat_and_rust_inline_modules(self):
        self.go_routes()
        self.write("gateway/tests/test_http.py", """
get(f"/v1/facilities/{fid}/clubs")
get(BASE + "/v1/facilities/" + fid + "/audit")
get("/healthz")
# get("/v1/facilities")
""")
        self.write("scripts/client.py", 'get(f"/v1/facilities/{fid}/new")')
        self.write("crates/client/tests/sales.rs", """
            let p = format!("/v1/facilities/{}/sales", id);
            // "/v1/facilities"
            /* let hidden = "/v1/facilities/a/new"; */
        """)
        self.write("crates/client/src/lib.rs", """
            pub const BASE: &str = "/v1/facilities";
            #[cfg(test)]
            mod tests {
                #[test] fn one() { get(r#"/v1/facilities/{x}/clubs"#); }
            }
        """)
        graph, routes = self.graph()
        row = routes["/v1/facilities/{facilityID}/clubs"]
        self.assertEqual(row["tested_by"], ["crates/client/src/lib.rs", "gateway/tests/test_http.py"])
        self.assertEqual(routes["/v1/facilities/{facilityID}/sales"]["tested_by"], ["crates/client/tests/sales.rs"])
        self.assertEqual(routes["/v1/facilities/{facilityID}/audit"]["tested_by"], ["gateway/tests/test_http.py"])
        self.assertEqual(routes["/v1/facilities/{facilityID}/new"]["ui_callers"], ["scripts/client.py"])
        self.assertEqual(routes["/v1/facilities"]["tested_by"], [])
        self.assertEqual(routes["/v1/facilities/{facilityID}"]["tested_by"], [])
        files = graph["nodes"]["files"]
        self.assertEqual(files["api/internal/httpapi/router.go"]["tested_by"],
                         ["crates/client/src/lib.rs", "crates/client/tests/sales.rs", "gateway/tests/test_http.py"])

    def test_go_import_selectors_resolve_actual_files_and_aliases(self):
        self.write("api/go.mod", "module example.org/api\ngo 1.24\n")
        for filename, symbol in (("auth", "Identity"), ("store", "CreateStore"), ("fees", "Charges")):
            self.write(f"api/lib/{filename}.go", f"package lib\nfunc {symbol}() {{}}\n")
        self.write("api/cmd/module.go", """
package main
import "example.org/api/lib"
func New(){lib.CreateStore()}
""")
        test = "api/cmd/worker_test.go"
        self.write(test, """
package main_test
import (
    svc "example.org/api/lib"
)
func TestStore(){
    // svc.Identity()
    explain("svc.Identity")
    svc.CreateStore()
    svc.Charges()
}
""")
        self.write("api/testutil/blank.go", 'package testutil\nimport _ "example.org/api/lib"\n')
        graph, _ = self.graph()
        files = graph["nodes"]["files"]
        self.assertEqual(files[test]["imports"], ["api/lib/fees.go", "api/lib/store.go"])
        self.assertEqual(files["api/cmd/module.go"]["imports"], ["api/lib/store.go"])
        self.assertEqual(files["api/testutil/blank.go"]["imports"], ["api/lib/auth.go"])
        self.assertNotIn("tested_by", files["api/lib/auth.go"])
        self.assertEqual(files["api/lib/fees.go"]["tested_by"], [test])

    def test_same_package_prioritizes_handlers_and_excludes_boilerplate(self):
        self.write("go.mod", "module example.org/app\ngo 1.24\n")
        names = [f"helper{i}" for i in range(110)]
        self.write("pkg/noise.go", "package pkg\nfunc main(){}\nfunc Close(){}\nfunc String(){}\n")
        self.write("pkg/defs.go", "package pkg\n" + "\n".join(f"func {n}(){{}}" for n in names))
        self.write("pkg/special.go", "package pkg\nfunc handleWallet(){}\n")
        self.write("pkg/zz.go", "package pkg\nfunc ZZZZ(){}\n")
        self.write("pkg/feature_test.go", "package pkg\nfunc TestSomething(){\n" +
                   "\n".join(f"{n}()" for n in names) +
                   "\nhandleWallet(); ZZZZ(); Close(); String(); main()\n}\n")
        graph, _ = self.graph()
        self.assertEqual(graph["nodes"]["files"]["pkg/feature_test.go"]["imports"],
                         ["pkg/defs.go", "pkg/special.go", "pkg/zz.go"])

    def test_router_catchall_does_not_grant_blanket_coverage(self):
        self.go_routes()
        self.write("api/internal/httpapi/router_test.go", "package httpapi\nfunc TestRoot(){ _ = NewRouter() }")
        self.write("api/internal/httpapi/one_test.go", "package httpapi\nfunc TestOne(){ s.handleClubs() }")
        graph, routes = self.graph()
        self.assertEqual(routes["/v1/facilities/{facilityID}/clubs"]["tested_by"], ["api/internal/httpapi/one_test.go"])
        self.assertEqual(maps._compute_repo_health(graph)["tests"]["api_routes_untested"], 5)
        for path, expected in (("clubs", ["api/internal/httpapi/one_test.go"]), ("sales", [])):
            target = "/v1/facilities/{facilityID}/" + path
            self.assertEqual(maps._query_slice(graph, target)["tests"], expected)
            self.assertEqual(maps._query_blast_radius(graph, target)["tests"], expected)
            self.assertEqual(maps._query_tests_for(graph, targets=[target])["affected_tests"], expected)
        self.assertEqual(maps._query_slice(graph, "api/internal/httpapi/router.go")["tests"],
                         ["api/internal/httpapi/one_test.go", "api/internal/httpapi/router_test.go"])

    def test_two_register_hops_resolve_in_reverse_file_order(self):
        self.write("api/go.mod", "module example.org/api\ngo 1.24\n")
        self.write("api/internal/httpapi/router.go", """
package httpapi
func NewRouter() {
    mux := chi.NewRouter()
    mux.Route("/v1/facilities/{facilityID}", func(fr chi.Router) {
        s.registerOuter(fr)
    })
}
""")
        self.write("api/internal/httpapi/z_parent.go", """
package httpapi
func (s *Server) registerOuter(r chi.Router) { s.registerGems(r) }
""")
        self.write("api/internal/httpapi/a_child.go", """
package httpapi
func (s *Server) registerGems(fr chi.Router) { fr.Get("/templates", s.handleTemplates) }
func (s *Server) handleTemplates() {}
""")
        self.write("api/openapi/openapi.yaml", textwrap.dedent("""
            openapi: 3.1.0
            paths:
              /v1/facilities/{facilityID}/templates:
                get:
                  operationId: templates
        """))
        _, routes = self.graph()
        self.assertEqual(list(routes), ["/v1/facilities/{facilityID}/templates"])
        self.assertEqual(next(iter(routes.values()))["handler_files"], ["api/internal/httpapi/a_child.go"])

    def test_overlay_moves_route_test_and_keeps_other_file_edges(self):
        self.go_routes()
        self.write("tests/test_api.py", 'get("/v1/facilities/7/clubs")')
        self.write("api/cmd/t_test.go", 'package main\nfunc TestOther(){ get("/v1/facilities/7/new") }')
        self.seed()
        self.write("tests/test_api.py", 'get("/v1/facilities/7/sales")')
        live = self.cli("graph", "--live")
        self.assertTrue(live["incremental_overlay"])
        self.assertEqual(live["nodes"], self.cli("graph", "--no-cache")["nodes"])
        rows = {r["route"]: r["tested_by"] for r in live["nodes"]["routes"]}
        self.assertEqual(rows["/v1/facilities/{facilityID}/clubs"], [])
        self.assertEqual(rows["/v1/facilities/{facilityID}/sales"], ["tests/test_api.py"])
        self.assertEqual(rows["/v1/facilities/{facilityID}/new"], ["api/cmd/t_test.go"])
