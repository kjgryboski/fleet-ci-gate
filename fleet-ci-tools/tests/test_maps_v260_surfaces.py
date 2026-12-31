"""Polyglot HTTP, tool, mobile and database contracts for Maps 2.6."""
from __future__ import annotations

import textwrap

from test_maps_v250 import RepoCase, maps


class SurfaceTests(RepoCase):
    def graph(self):
        self.commit()
        graph, _ = maps.build_repo_graph(self.root, no_cache=True)
        self.assertFalse(graph["incomplete"], graph["errors"])
        self.assertEqual((graph["schema_version"], graph["tool_version"]), (1, "2.9.0"))
        return graph, {r["route"]: r for r in graph["nodes"]["routes"]}

    def test_monorepo_tables_and_drizzle_symbol_lineage(self):
        self.write("web/console/db/main-schema.ts", """
            // export const fake = sqliteTable('fake', {});
            export const schedules = sqliteTable("schedules", {});
            export const jobs = sqliteTable("jobs", {});
        """)
        self.write("web/console/src/lib/use.ts", """
            import {jobs as queue} from "../../db/main-schema";
            export const getJobs = () => db.select().from(queue);
        """)
        self.write("web/console/src/app/api/jobs/route.ts", """
            import {getJobs} from "../../../lib/use";
            export const GET = () => getJobs()
        """)
        self.write("web/console/package.json", '{"dependencies":{"next":"16"}}')
        self.write("facility/src/db/schema.sql", """
            CREATE TABLE IF NOT EXISTS "visits"(id int);
            -- CREATE TABLE old(id int);
            SELECT 'CREATE TABLE hidden (id INT)';
        """)
        self.write("services/x/drizzle/001.sql", "create table logs(id int)")
        self.write("packages/core/src/db/migrations/001.sql", "CREATE TABLE entries(id int)")
        self.write("apps/mobile/db/schema.tsx", "export const item = sqliteTable('items', {});")
        graph, routes = self.graph()
        tables = graph["nodes"]["sql_tables"]
        self.assertEqual(set(tables), {"sqlite." + x for x in ("schedules", "jobs", "visits", "logs", "entries", "items")})
        self.assertTrue(all(t["kind"] == "sqlite-table" for t in tables.values()))
        self.assertIn("web/console/src/lib/use.ts", tables["sqlite.jobs"]["service_files"])
        self.assertEqual(routes["/api/jobs"]["transitive_tables"], ["sqlite.jobs"])

    def test_node_method_constraints_and_capture_normalization(self):
        self.write("src/server.ts", r"""
            function handleRoute(req) {
              const method = req.method, path = url.pathname;
              if (req.method === "GET" && url.pathname === "/healthz") return ok();
              if (method === "POST" && path === "/api/items") {
                if (!auth.verifyMember(req)) return deny();
                return create()
              }
              if (path === "/api/items" && method === "DELETE") return unsafe();
              const m = /^\/api\/orders\/([^/]+)$/.exec(path);
              if (m && method === "PATCH") return patch();
              if (method === "GET" && path.match(/^\/api\/users\/(\d+)$/)) return users();
              const sha = path.match(/^\/api\/git\/([0-9a-f]{40})$/);
              if (sha && method === "POST") return git();
              if (method === 'GET') {
                 if (path === '/api/tree') return children();
              }
            }
            const example = 'router.delete("/no-route")';
            // app.get("/no-comment", x)
        """)
        graph, routes = self.graph()
        self.assertEqual(set(routes), {"/healthz", "/api/items", "/api/orders/{param}", "/api/users/{param}",
                                       "/api/git/{param}", "/api/tree"})
        self.assertEqual(graph["stats"]["http_routes"], 6)
        self.assertEqual(routes["/healthz"]["auth_class"], "public-explicit")
        items = routes["/api/items"]
        self.assertTrue(items["has_unguarded_method"])
        self.assertEqual(items["unguarded_methods"], ["DELETE"])
        self.assertEqual(items["method_auth"]["POST"]["auth_class"], "session-rbac")
        self.assertEqual(routes["/api/orders/{param}"]["methods"], ["PATCH"])

    def test_single_http_method_uses_route_auth_without_a_partial_list(self):
        self.write("src/server.ts", """
            router.delete("/api/records", destroy);
            router.delete("/api/mixed", destroy);
            router.get("/api/mixed", requireAuth, read);
        """)
        self.write("sidecar.py", "@app.post('/write')\ndef post(): return save()")
        graph, rows = self.graph()
        for url in ("/api/records", "/write"):
            self.assertEqual(rows[url]["auth_class"], "public-or-unclassified")
            self.assertFalse(rows[url]["has_unguarded_method"])
            self.assertEqual(rows[url]["unguarded_methods"], [])
        self.assertEqual(rows["/api/mixed"]["unguarded_methods"], ["DELETE"])
        self.assertEqual(maps._compute_repo_health(graph)["auth"]["unclassified_count"], 2)

    def test_same_drizzle_export_is_bound_to_its_schema_module(self):
        for app, table in (("west", "invoices"), ("east", "orders")):
            self.write(f"apps/{app}/db/schema.ts", f"""
                const sample = "export const fake = sqliteTable('ignored', {{}})";
                export const entries = orm.sqliteTable("{table}", {{}}) as const;
            """)
            self.write(f"apps/{app}/service.ts", """
                import {entries as items} from "./db/schema";
                export const list = () => db.select().from(items);
            """)
            self.write(f"apps/{app}/server.ts", f"""
                import {{entries}} from "./db/schema";
                app.get("/api/{app}", () => db.select().from(entries));
            """)
        self.write("src/app/api/unresolved/route.ts", """
            import {entries} from "@/db/missing-schema";
            export const GET = () => db.select().from(entries);
        """)
        graph, _ = self.graph()
        tables = graph["nodes"]["sql_tables"]
        self.assertEqual(set(tables), {"sqlite.invoices", "sqlite.orders"})
        for app, table in (("west", "invoices"), ("east", "orders")):
            data = tables["sqlite." + table]
            self.assertEqual([r["route"] for r in data["route_callers"]], [f"/api/{app}"])
            self.assertEqual(data["service_files"], [f"apps/{app}/service.ts"])

    def test_node_string_dispatch_and_express_gates(self):
        self.write("src/server.js", """
            createServer((req,res) => {
              const route = `${req.method} ${url.pathname}`;
              if (route === 'GET /api/free') return free();
              if (!timingSafeEqual(token, expected)) return deny();
              switch (route) {
                case 'POST /api/update': return update();
                case 'GET /api/read': return read();
              }
            });
            app.get("/api/items/:key", requireAuth, show)
            router.delete("/api/items/:key", destroy)
            app.patch("/config", async () => { await verifySessionAccess(); return change(); })
        """)
        _, routes = self.graph()
        self.assertEqual(routes["/api/free"]["auth_class"], "public-or-unclassified")
        for path in ("/api/update", "/api/read"):
            self.assertEqual(routes[path]["auth_class"], "cron-or-token")
        self.assertEqual(routes["/api/items/{key}"]["unguarded_methods"], ["DELETE"])
        self.assertEqual(routes["/config"]["auth_class"], "session-rbac")

    def test_sql_attribution_is_scoped_to_dispatch_branches(self):
        self.write("src/db/schema.ts", """
            export const articles = sqliteTable("articles", {});
            export const receipts = sqliteTable("receipts", {});
        """)
        self.write("src/service.ts", """
            import {receipts} from "./db/schema";
            export const listReceipts = () => db.select().from(receipts);
        """)
        self.write("src/server.ts", """
            import {articles as docs, receipts} from "./db/schema";
            import {listReceipts} from "./service";
            app.get("/api/articles", () => db.select().from(docs));
            app.get("/api/latest", () => db.query("SELECT * FROM articles ORDER BY id DESC"));
            app.get("/api/receipts", () => listReceipts());
            app.get("/health", () => "ok");
        """)
        graph, routes = self.graph()
        tables = graph["nodes"]["sql_tables"]
        self.assertEqual({r["route"] for r in tables["sqlite.articles"]["route_callers"]},
                         {"/api/articles", "/api/latest"})
        self.assertEqual(tables["sqlite.receipts"]["route_callers"], [])
        self.assertEqual(routes["/api/receipts"]["transitive_tables"], ["sqlite.receipts"])
        for name in ("/api/articles", "/api/latest", "/health"):
            self.assertNotIn("transitive_tables", routes[name])
        self.assertEqual(routes["/health"]["tables"], [])
        for name, expected in (("/api/articles", ["sqlite.articles"]), ("/api/receipts", ["sqlite.receipts"]),
                               ("/health", [])):
            self.assertEqual(list(maps._query_slice(graph, name)["tables"]), expected)

    def test_incremental_sql_does_not_treat_http_or_mcp_dispatch_as_a_service(self):
        self.write("db/schema.sql", "CREATE TABLE logs(id int)")
        self.write("src/server.ts", 'app.post("/api/log", () => db.from("logs").insert({}));')
        self.write("src/tools.ts", 'server.registerTool("read", {}, () => db.from("logs").select("*"));')
        self.write("src/service.ts", 'export const load = () => db.from("logs").select("*");')
        graph, rows = self.graph()
        self.assertEqual(set(rows), {"/api/log", "mcp:read"})
        nodes = graph["nodes"]["files"]
        touched = {"src/server.ts", "src/tools.ts", "src/service.ts"}
        expected = graph["nodes"]["sql_tables"]["sqlite.logs"]["service_files"]
        self.assertEqual(expected, ["src/service.ts"])
        # Recompute SQL edges in isolation. A direct edit of the dispatch file
        # itself normally forces a cold graph before this stage.
        symbols = graph["analysis"]["ts_symbols"]
        cg = {"lang": {f: "ts" for f in touched}, "ts_sym_info": symbols, "ts_ctx": {}}
        old = {f: dict(nodes[f]) for f in touched}
        self.assertTrue(maps._patch_sql(graph, self.root, set(nodes), cg, touched, set(), old, symbols))
        self.assertEqual(graph["nodes"]["sql_tables"]["sqlite.logs"]["service_files"], expected)
        for rel in ("src/server.ts", "src/tools.ts"):
            self.assertNotIn("sql_tables", nodes[rel])

    def test_optional_verifiers_do_not_guard_mutations(self):
        self.write("server.ts", """
            function dispatch(req, path) {
                const owner = auth.verifyOwner(req);
                if (req.method === "POST" && path === "/send") {
                    if (!owner) return deny();
                    return send()
                }
                if (req.method === "DELETE" && path === "/send") {
                    const optional = verifySession(req);
                    return destroy(optional);
                }
                if (req.method === "POST" && path === "/open") return write();
            }
        """)
        self.write("gateway/server.py", textwrap.dedent("""
            class Gateway(BaseHTTPRequestHandler):
                def do_POST(self):
                    if self._authorized():
                        return self.extra()
                    if self.path == "/fallback":
                        return self.write()
            @app.delete("/optional")
            def optional():
                if hmac.compare_digest(a, b):
                    log()
                return clear()
        """))
        _, routes = self.graph()
        self.assertEqual(routes["/send"]["unguarded_methods"], ["DELETE"])
        self.assertEqual(routes["/send"]["method_auth"]["POST"]["auth_class"], "session-rbac")
        for key in ("/fallback", "/optional", "/open"):
            self.assertEqual(routes[key]["auth_class"], "public-or-unclassified")

    def test_mcp_definitions_list_and_sdk_are_local(self):
        rel = "src/mcp.ts"
        self.write(rel, """
            export const CAPACITY_TOOLS = [
                {name:'capacity.read', inputSchema:{}}, {name:'example-no-schema'}
            ] as const;
            const EXAMPLES = [{name:'ignore', inputSchema:{}}];
            function examples() { return [{name:"not_a_tool",inputSchema:{}}] }
            function handle(name) {
                if (name === "tools/list") return {tools:[{name:"list_db",inputSchema:{}}]};
            }
            server.setRequestHandler(ListToolsRequestSchema, async () => ({
                tools: [{name:'list_jobs', inputSchema:{}}]
            }));
            server.tool("run-task", {}, run)
            server.registerTool("show_task", {}, show)
            router.post("/unsafe", change);
        """)
        graph, routes = self.graph()
        names = {"mcp:capacity.read", "mcp:list_db", "mcp:list_jobs", "mcp:run-task", "mcp:show_task"}
        self.assertEqual(set(routes), names | {"/unsafe"})
        self.assertEqual((graph["stats"]["mcp_tools"], graph["stats"]["api_routes"]), (5, 1))
        self.assertEqual(maps._compute_repo_health(graph)["auth"]["unclassified_count"], 1)
        for name in names:
            item = routes[name]
            self.assertEqual((item["kind"], item["methods"], item["auth_class"]), ("mcp-tool", ["TOOL"], "local-ipc"))
        self.assertEqual({r["route"] for r in maps._query_diff_impact(graph, [rel])["impacted_routes"]}, set(routes))
        self.assertEqual({r["route"] for r in maps._query_blast_radius(graph, rel)["api_routes"]}, set(routes))
        self.assertEqual({r["route"] for r in maps._build_pack(graph, ["mcp:show_task"])[0]["routes"]}, {"mcp:show_task"})

    def test_python_sidecar_and_router(self):
        self.write("gateway/server.py", textwrap.dedent("""
            from http.server import BaseHTTPRequestHandler
            class Server(BaseHTTPRequestHandler):
                def do_GET(self):
                    if self.path == "/healthz":
                        return self.ok()
                    if self.path.startswith("/authz"):
                        if not self._authorized():
                            return self.deny()
                        return self.ok()

                def do_POST(self):
                    if not self._authorized():
                        return self.deny()
                    try:
                        return self._handle_flow()
                    except Exception:
                        return self.error()

                def _handle_flow(self):
                    if self.path == "/v1/ask":
                        return ask()
                    if self.path == "/v1/extract":
                        return extract()

                def _unused(self):
                    if self.path == "/ignored":
                        return fail()

            @app.post("/public")
            async def post():
                return write()

            @router.delete("/remove")
            def remove():
                if not hmac.compare_digest(actual, expected):
                    raise ValueError()
                return clear()
        """))
        _, routes = self.graph()
        self.assertEqual(set(routes), {"/healthz", "/authz", "/v1/ask", "/v1/extract", "/public", "/remove"})
        self.assertTrue(all(r["source"] == "python-http" for r in routes.values()))
        self.assertEqual(routes["/healthz"]["auth_class"], "public-explicit")
        self.assertEqual(routes["/public"]["auth_class"], "public-or-unclassified")
        for url in ("/authz", "/v1/ask", "/v1/extract", "/remove"):
            self.assertEqual(routes[url]["auth_class"], "cron-or-token")

    def test_swift_standalone_and_matching_clients(self):
        self.write("Client/Session.swift", 'let url = base.appendingPathComponent("api/session")')
        self.write("Client/Voice.swift", """
            func call() {
                makeVoiceRequest(.get, "/health")
                makeVoiceRequest(.post, "/interview/turn", body)
                // makeVoiceRequest(.post, "/not-a-route")
            }
        """)
        self.write("facility/src/http/server.ts", 'app.post("/interview/turn", handler);')
        graph, routes = self.graph()
        self.assertEqual(graph["nodes"]["files"]["Client/Session.swift"]["calls_routes"], ["/api/session"])
        self.assertEqual(graph["nodes"]["files"]["Client/Voice.swift"]["calls_routes"], ["/health", "/interview/turn"])
        self.assertEqual(routes["/interview/turn"]["ui_callers"], ["Client/Voice.swift"])

    def test_pages_route_lives_in_the_http_graph(self):
        self.write("apps/site/src/pages/api/catalog/index.ts", """
            export default (req, res) => {
                if (req.method !== "GET") return res.status(405);
                return res.json([]);
            }
        """)
        self.write("apps/site/src/pages/List.tsx", 'export const load = () => fetch("/api/catalog")')
        graph, rows = self.graph()
        self.assertEqual((graph["stats"]["api_routes"], graph["stats"]["pages_api_routes"]), (1, 1))
        self.assertEqual(rows["/api/catalog"]["kind"], "pages-api-route")
        self.assertEqual(rows["/api/catalog"]["ui_callers"], ["apps/site/src/pages/List.tsx"])

    def duckdb(self):
        self.write("package.json", '{"dependencies":{"@duckdb/node-api":"1"}}')
        self.write("src/db.ts", """
            const SCHEMA_BY_STREAM = {ticks: 'id int', "events": 'id int'} as const;
            const streams = {ignore: "ignored"};
            export const make = (stream) => db.exec(`CREATE TABLE IF NOT EXISTS ${stream} (id INT)`);
            export const stats = () => db.exec("CREATE OR REPLACE TABLE summary AS SELECT * FROM events");
        """)
        self.write("src/storage/compact.sql", """
            -- CREATE TABLE phantom(id int);
            CREATE VIEW IF NOT EXISTS v_orders AS SELECT * FROM ticks JOIN events USING(id);
            CREATE OR REPLACE VIEW v_summary AS SELECT * FROM v_orders ASOF JOIN summary USING(id);
        """)
        self.write("src/reports.ts", """
            export const daily = () => db.all("SELECT * FROM v_orders JOIN ticks USING(id)");
        """)

    def test_duckdb_streams_views_and_real_queries(self):
        self.duckdb()
        graph, _ = self.graph()
        tables, views = graph["nodes"]["sql_tables"], graph["nodes"]["sql_views"]
        self.assertEqual(set(tables), {"duckdb.ticks", "duckdb.events", "duckdb.summary"})
        self.assertEqual(set(views), {"duckdb.v_orders", "duckdb.v_summary"})
        self.assertEqual(views["duckdb.v_orders"]["referenced_tables"], ["duckdb.events", "duckdb.ticks"])
        self.assertEqual(views["duckdb.v_summary"]["referenced_views"], ["duckdb.v_orders"])
        self.assertTrue(all(n["kind"] == "duckdb-view" and n["dialect"] == "duckdb" for n in views.values()))
        self.assertTrue(all(n["kind"] == "duckdb-table" for n in tables.values()))
        self.assertIn("src/reports.ts", tables["duckdb.ticks"]["service_files"])
        self.assertEqual(views["duckdb.v_orders"]["service_files"], ["src/reports.ts"])

    def test_duckdb_has_no_postgres_rls_exposure(self):
        self.duckdb()
        graph, _ = self.graph()
        report = "src/reports.ts"
        diff = maps._query_diff_impact(graph, [report])
        self.assertIn("duckdb.ticks", diff["impacted_tables"])
        self.assertNotIn("rls_disabled_table", diff["risk_flags"])
        risk = next(x for x in maps._compute_risk_rank(graph)["top"] if x["file"] == report)
        self.assertEqual(risk["table_count"], 1)
        self.assertFalse(any(reason.startswith("rls_off") for reason in risk["reasons"]))
        for dialect in ("duckdb", "sqlite", "postgres"):
            table = {"dialect": dialect, "rls_enabled": False}
            labels = maps._classify_protected_labels([], [], {"demo.logs": table}, {})
            self.assertEqual("rls_disabled" in labels, dialect == "postgres")

    def test_duckdb_view_callers_and_reverse_links_are_sorted_and_unique(self):
        self.duckdb()
        self.write("src/zzz.ts", """
            export const read = () => db.all("SELECT * FROM main.v_orders JOIN v_orders USING(id)");
        """)
        self.write("src/aaa.ts", 'export const read = () => db.all("SELECT * FROM v_orders");')
        self.write("src/storage/more.sql", """
            CREATE VIEW v_z AS SELECT * FROM v_orders JOIN ticks USING(id);
            CREATE VIEW v_a AS SELECT * FROM v_orders JOIN v_orders USING(id) JOIN ticks USING(id);
        """)
        graph, _ = self.graph()
        view = graph["nodes"]["sql_views"]["duckdb.v_orders"]
        self.assertEqual(view["service_files"], ["src/aaa.ts", "src/reports.ts", "src/zzz.ts"])
        self.assertEqual(view["referenced_by_views"], ["duckdb.v_a", "duckdb.v_summary", "duckdb.v_z"])
        self.assertEqual(graph["nodes"]["sql_tables"]["duckdb.ticks"]["referenced_by_views"],
                         ["duckdb.v_a", "duckdb.v_orders", "duckdb.v_z"])

    def test_ddl_without_duckdb_signal_is_not_inferred(self):
        self.write("src/migrations.sql", "-- read_parquet('example')\nCREATE TABLE other(id int); CREATE VIEW v AS SELECT * FROM other;")
        self.write("src/defs.ts", """
            // DuckDB is not used here.
            const extensions = ["db", "duckdb"];
            const STREAMS = { ignore: true };
        """)
        graph, _ = self.graph()
        self.assertEqual(graph["stats"]["sql_tables"], 0)
        self.assertEqual(graph["stats"]["sql_views"], 0)

    def test_duckdb_dependency_is_scoped_to_its_workspace(self):
        self.write("apps/analytics/package.json", '{"dependencies":{"duckdb":"1"}}')
        self.write("apps/analytics/db/schema.sql", """
            CREATE TABLE clicks(id int);
            CREATE VIEW v_daily AS SELECT * FROM clicks;
        """)
        self.write("apps/payments/db/schema.sql", "CREATE TABLE receipts(id int)")
        self.write("apps/payments/src/bootstrap.ts", "db.exec('CREATE TABLE accounts (id int)')")
        graph, _ = self.graph()
        self.assertEqual(set(graph["nodes"]["sql_tables"]), {"duckdb.clicks", "sqlite.receipts"})
        self.assertEqual(graph["nodes"]["sql_views"]["duckdb.v_daily"]["referenced_tables"], ["duckdb.clicks"])

    def test_python_duckdb_dependency_can_enable_sql_only_views(self):
        self.write("src/load.py", "from duckdb import connect")
        self.write("analytics.sql", "CREATE TABLE raw(id int); CREATE VIEW v_input AS SELECT * FROM raw;")
        self.seed()
        graph = self.cli("graph", "--live")
        self.assertEqual(graph["nodes"]["sql_views"]["duckdb.v_input"]["referenced_tables"], ["duckdb.raw"])
        self.write("src/load.py", "from sqlite3 import connect")
        changed = self.cli("graph", "--live")
        self.assertEqual(changed, self.cli("graph", "--no-cache"))
        self.assertEqual(changed["stats"]["sql_views"], 0)
        self.assertFalse(changed["nodes"].get("sql_views"))

    def test_index_shows_same_tools_routes_and_views_as_cold(self):
        self.duckdb()
        self.write("src/server.ts", 'server.registerTool("daily", {}, run); app.get("/api/report", get)')
        self.seed()
        self.cli("graph", "--live")
        for cmd, query in (("blast-radius", "duckdb.v_orders"), ("slice", "v_orders"), ("pack", "v_summary"),
                           ("pack", "mcp:daily"), ("slice", "/api/report"), ("blast-radius", "src/server.ts")):
            with self.subTest(cmd=cmd, query=query):
                warm = self.cli(cmd, query)
                cold = self.cli(cmd, query, "--no-cache")
                self.assertTrue(warm.pop("cache_hit"))
                cold.pop("cache_hit", None)
                self.assertEqual(warm, cold)
                if "v_orders" in query:
                    self.assertEqual(warm["views"]["duckdb.v_orders"]["kind"], "duckdb-view")
                if query == "v_summary":
                    self.assertEqual(warm["views"], ["duckdb.v_orders", "duckdb.v_summary"])
                    self.assertEqual(warm["tables"], ["duckdb.events", "duckdb.summary", "duckdb.ticks"])

    def test_surface_edits_take_a_clean_cold_path(self):
        self.write("src/server.ts", 'router.get("/api/first", one);')
        self.write("apps/demo/db/schema.ts", 'export const books = sqliteTable("books", {})')
        self.seed()
        self.write("src/server.ts", 'router.post("/api/second", two);')
        live = self.cli("graph", "--live")
        self.assertNotIn("incremental_overlay", live)
        self.assertEqual(live, self.cli("graph", "--no-cache"))
        self.assertEqual([r["route"] for r in live["nodes"]["routes"]], ["/api/second"])
        self.write("apps/demo/db/schema.ts", 'export const people = sqliteTable("people", {})')
        live = self.cli("graph", "--live")
        self.assertEqual(list(live["nodes"]["sql_tables"]), ["sqlite.people"])
        self.assertEqual(live, self.cli("graph", "--no-cache"))
