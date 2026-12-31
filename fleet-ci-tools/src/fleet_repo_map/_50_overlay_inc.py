# Incremental overlays on hydrated repository graphs. A failed precondition
# discards the private, freshly decoded artifact and takes the normal cold path.
INCREMENTAL_MAX_DIRTY = 50
INCREMENTAL_INVALIDATOR_BASENAMES = frozenset({
    "package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", "package-lock.json", "yarn.lock",
    "go.mod", "go.sum", "Cargo.toml", "Cargo.lock", "vercel.json", "designs.json", "CLAUDE.md",
    "AGENTS.md", "ARCHITECTURE.md", "CONSTITUTION.md", "openapi.yaml", "openapi.yml", "openapi.json",
    "swagger.yaml", "swagger.json", "pyproject.toml", "Package.swift", "project.pbxproj",
    "next.config.ts", "next.config.js", "next.config.mjs",
})
INCREMENTAL_INVALIDATOR_EXACT = frozenset({
    ".fleet-map.json",
    ".codex/context-manifest.json", ".doc-hygiene.json", "docs/INDEX.md", "docs/repo-map.md",
    "docs/generated/REPO-MAP.md", "REPO-MAP.md", "src/lib/api-route-manifest.generated.ts",
    "src/lib/runtime-migration-catalog.generated.ts", "api/openapi/openapi.yaml", "api/SCHEMA_SNAPSHOT.sql",
})


def _invalidates_graph(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return bool(
        _match_cleanroom(path) or _validate_rel_spec(path) != path
        or name in INCREMENTAL_INVALIDATOR_BASENAMES or path in INCREMENTAL_INVALIDATOR_EXACT
        or path.startswith((*DISCOVERY_ROOTS, "api/openapi/"))
        or fnmatch.fnmatchcase(name, "tsconfig*.json") or path.lower().endswith((".sql", *TS_DECLARATION_EXTS))
        or _is_generated_type_file(path)
        or SQLITE_SCHEMA_RE.match(path)
        or (path.endswith(".go") and not path.endswith("_test.go") and ("httpapi/" in path or name in ("router.go", "routes.go")))
        or (path.startswith("requirements") and path.endswith(".txt"))
        or any(_prune_dir(part) for part in path.split("/")[:-1])
        # Swift symbol discovery is global and Rust module declarations can shadow one another.
        or path.endswith((".swift", ".rs"))
    )


def _tracked_delta(state: _GitState, base_sha: str) -> tuple[set[str], set[str], set[str]] | None:
    """Net added/modified/deleted paths from a CI commit to the current worktree."""
    added, modified, deleted = set(), set(), set()
    for xy, rel, old in state.changes:
        if xy == "??":
            if _discovery_path(rel):
                return None
            continue
        if "T" in xy or "U" in xy or xy in ("AA", "DD") or not set(xy) <= set(" AMDRC"):
            return None
        if old and _passive_tracked_path(state.root, old):
            old = None
            xy = "A " if "D" not in xy else xy
        if old and _invalidates_graph(old):
            return None
        if old and "R" in xy:
            deleted.add(old)
        if _passive_tracked_path(state.root, rel):
            continue
        if xy.endswith("D") and xy[0] in "ARC":
            continue  # staged addition removed in the worktree
        if "D" in xy:
            deleted.add(rel)
        elif "A" in xy or old:
            added.add(rel)
        else:
            modified.add(rel)
    if base_sha != state.head_sha:
        # One raw, no-renames diff composes the branch, index and unstaged changes,
        # including paths added on the branch and subsequently removed locally.
        r = subprocess.run(
            _git_cmd(state.root, ["diff", "--no-renames", "--no-ext-diff", "--raw", "-z", base_sha, "--"]),
            env=_sanitized_git_env(), capture_output=True, timeout=15,
        )
        if r.returncode:
            return None
        added.clear()
        modified.clear()
        deleted.clear()
        records = iter(r.stdout.split(b"\0"))
        for header in records:
            if not header:
                continue
            fields = header.removeprefix(b":").split()
            path = os.fsdecode(next(records, b""))
            if (not path or len(fields) != 5 or fields[-1] not in (b"A", b"M", b"D")
                    or any(mode not in (b"100644", b"100755", b"000000") for mode in fields[:2])):
                return None
            if _passive_tracked_path(state.root, path):
                continue
            {b"A": added, b"M": modified, b"D": deleted}[fields[-1]].add(path)
    excluded = tuple(_repo_scope(state.root).get("exclude_prefixes", ()))
    if excluded:
        for entries in (added, modified, deleted):
            entries.difference_update({p for p in entries if p.startswith(excluded)})
    delta = added | modified | deleted
    if len(delta) > INCREMENTAL_MAX_DIRTY or any(_invalidates_graph(path) for path in delta):
        return None
    return added, modified, deleted


def _overlay_files(state: _GitState, graph: dict, added: set[str], deleted: set[str]) -> set[str] | None:
    """Apply index membership changes to the complete artifact's verified file set."""
    raw = state.ls_files
    if raw and (not raw.startswith(b"H 100") or raw.count(b"\0H 100") + 1 != raw.count(b"\0")):
        return None  # sparse, assume-unchanged, submodule, symlink or conflict
    files = set(graph["nodes"]["files"])
    files.update(graph["analysis"]["unindexed"])
    if not deleted <= files or added & files:
        return None
    files.difference_update(deleted)
    files.update(added)
    return files


def _module_shadow(path: str, files: set[str]) -> bool:
    if not path.endswith(ROUTE_CODE_EXTS):
        return False
    stem = path.rsplit(".", 1)[0]
    base = stem.removesuffix("/index")
    return any(candidate != path and candidate in files
               for prefix in (base, base + "/index")
               for ext in ROUTE_CODE_EXTS for candidate in (prefix + ext,))


def _overlay_reparse_set(
    root: Path, graph: dict, files: set[str], added: set[str], modified: set[str], deleted: set[str],
) -> set[str] | None:
    nodes = graph["nodes"]["files"]
    facts = graph["analysis"]
    delta = added | modified | deleted
    if not (added | modified) <= files:
        return None
    # A provider edit can change both the public export set and the origins
    # of aliases. A partial source batch cannot reconstruct these globally.
    if graph.get("package_name") and any(p.endswith(ROUTE_CODE_EXTS) for p in delta):
        return None
    if any(row.get("file") in delta for row in graph["nodes"]["sql_tables"].values()):
        return None
    candidates = files | deleted if deleted else files
    if any(path in facts["use_server"] or NEXT_API_ROUTE_RE.match(path) or PAGES_API_ROUTE_RE.match(path)
           or _module_shadow(path, candidates) for path in added | deleted):
        return None
    if graph.get("design_catalog") and any(p.startswith("pieces/") for p in added | deleted):
        return None
    membership_changes = added | deleted
    for r in graph["nodes"]["routes"]:
        if r.get("source") in ("go-chi", "openapi") or r.get("kind") in ("http-route", "mcp-tool"):
            if r["file"] in delta or delta.intersection(r.get("handler_files") or ()):
                return None
        elif r["file"] in membership_changes:
            return None

    if (any(p.endswith((*ROUTE_CODE_EXTS, ".py")) for p in delta)
            and any(t.get("dialect") == "duckdb" for t in (
                *graph["nodes"]["sql_tables"].values(), *graph["nodes"].get("sql_views", {}).values()
            ))):
        return None
    reparse = added | modified
    for path in deleted:
        nd = nodes.get(path, {})
        reparse.update(nd.get("imported_by", ()))
        reparse.update(nd.get("tested_by", ()))

    # New modules can resolve formerly missing imports. Recheck only the recorded
    # non-relative or unresolved references, including workspaces and Python aliases.
    if added and facts["pending"]:
        ctx = _load_monorepo_ts_context(root, files, files)
        py_names = set()
        for path in added:
            if path.endswith(".py"):
                module = path[:-3].replace("/", ".")
                py_names.add(module.removesuffix(".__init__"))
                if path.startswith(("src/", "lib/", "scripts/")):
                    py_names.add(module.split(".", 1)[1])
        for rel, specs in facts["pending"].items():
            if rel in deleted:
                continue
            if rel.endswith(".py"):
                if py_names.intersection(specs):
                    reparse.add(rel)
            elif any(_resolve_ts_spec(rel, spec, files, ctx) in added for spec in specs):
                reparse.add(rel)

    packages = {os.path.dirname(p) for p in delta if p.endswith(".go")}
    if packages:
        _load_section("_40_discovery")
        for directory in packages:
            members = {p for p in files if p.endswith(".go") and os.path.dirname(p) == directory}
            reparse.update(p for p in members if p.endswith("_test.go"))
            old = (members - added) | {p for p in deleted if p.endswith(".go") and os.path.dirname(p) == directory}
            if (min((p for p in old if not p.endswith("_test.go")), default=None) !=
                    min((p for p in members if not p.endswith("_test.go")), default=None)):
                return None
        for path in (added | modified):
            if path.endswith(".go") and not path.endswith("_test.go"):
                text, error = _safe_read_text_rel(root, path, max_bytes=SOURCE_FILE_MAX_BYTES)
                if error or any(rx.search(text or "") for rx in (GO_HANDLER_DEF_RE, GO_CHI_METHOD_RE,
                               GO_CHI_ROUTE_RE, GO_CHI_GROUP_RE, GO_REGISTER_DEF_RE, GO_REGISTER_CALL_RE)):
                    return None
    reparse.difference_update(deleted)
    if len(reparse) > INCREMENTAL_MAX_DIRTY or not reparse <= files:
        return None
    return reparse


def _refresh_routes(
    root: Path, graph: dict, touched: set[str], files: set[str], use_server: set[str], ts_symbols: dict,
) -> set[str] | None:
    routes = graph["nodes"]["routes"]
    next_routes = {r["file"]: r for r in routes
                   if r.get("source") not in ("go-chi", "openapi") and r.get("kind") not in ("http-route", "mcp-tool")}
    # An older CI graph can report a directive without a corresponding route.
    # The bounded analyzer can refresh existing routes only.
    if not use_server.issubset(next_routes):
        return None
    if not next_routes:
        return set()
    selected = touched.intersection(next_routes)
    nodes = graph["nodes"]["files"]
    # A changed primitive can affect its wrapper and that wrapper's consumers.
    frontier = touched
    for _ in range(2):
        frontier = {f for path in frontier for f in nodes.get(path, {}).get("imported_by", ())}
        selected.update(next_routes.keys() & frontier)
    # A route alias can depend on a route that delegates to a one-hop helper.
    stems = {p.rsplit(".", 1)[0] for p in touched | selected}
    while True:
        more = {rel for rel, route in next_routes.items() if rel not in selected
                and any(tag.split(":", 1)[0] in stems for tag in route.get("delegated_from", ()))}
        if not more:
            break
        selected.update(more)
        stems.update(p.rsplit(".", 1)[0] for p in more)
        if len(selected) > INCREMENTAL_MAX_DIRTY:
            return None
    if not selected:
        return selected
    ram = _find_sibling_tool("route-auth-map")
    if not ram or len(selected) > INCREMENTAL_MAX_DIRTY:
        return None
    result = subprocess.run(
        [ram, "analyze-files", "--root", str(root), "--files-from", "-", "--json"],
        input=b"".join(os.fsencode(f) + b"\0" for f in sorted(selected)),
        capture_output=True, timeout=20,
    )
    if result.returncode == 2:
        _refuse("sibling route-auth-map refused analysis")
    if result.returncode:
        return None
    reply = json.loads(result.stdout)
    if not reply.get("ok") or reply.get("incomplete"):
        return None
    actual = {r["file"]: r for r in reply["items"]}
    if actual.keys() != selected or any(
        (r["route"], r["kind"]) != (next_routes[f]["route"], next_routes[f]["kind"]) for f, r in actual.items()
    ):
        return None
    sqlite = {k: t for k, t in graph["nodes"]["sql_tables"].items() if t.get("dialect") == "sqlite"}
    if sqlite:
        _load_section("_40_discovery")
        _load_section("_40_lineage")
        syms = {(t["file"], t["symbol"]): k for k, t in sqlite.items() if t.get("symbol")}
        names = {t["name"]: k for k, t in sqlite.items()}
        symbols = {**graph["analysis"].get("ts_symbols", {}), **ts_symbols}
        callers = _turso_route_callers(root, files, reply["items"], syms, names, symbols)
        _attach_turso_routes(reply["items"], callers)
    for i, route in enumerate(routes):
        if route["file"] in actual and route["kind"] == actual[route["file"]]["kind"]:
            replacement = actual[route["file"]]
            # The path and kind are unchanged. URL and import evidence only
            # needs recomputing when a test itself is reparsed.
            if "tested_by" in route:
                replacement["tested_by"] = route["tested_by"]
            routes[i] = replacement
    return selected


def _set_links(obj: dict, key: str, values) -> None:
    if values:
        obj[key] = sorted(values)
    else:
        obj.pop(key, None)


def _patch_code_nodes(graph: dict, cg: dict, files: set[str], touched: set[str]) -> set[str]:
    nodes = graph["nodes"]["files"]
    manifest = graph["nodes"]["context_manifest_routes"]
    always = any(r.get("name") == "always" for r in manifest)
    affected = set(touched)
    needs_rank = False

    def rank_input(node: dict):
        if node.get("lang"):
            return node.get("imports", []), node.get("type_imports", []), node.get("exports", [])[:8]
        return None

    for rel in sorted(touched):
        previous = nodes.pop(rel, {})
        affected.update(previous.get("imports", ()))
        fresh = {}
        if rel in cg["lang"]:
            fresh = _code_file_node(rel, cg, files, manifest, always)
            affected.update(fresh.get("imports", ()))
            for field in ("tested_by", "imported_by", "calls_routes"):
                if field in previous:
                    fresh[field] = previous[field]
            nodes[rel] = fresh
        if not _is_test_file(rel) and rank_input(previous) != rank_input(fresh):
            needs_rank = True

    for target in affected:
        node = nodes.get(target)
        if node is None:
            continue
        for field in ("imported_by", "tested_by"):
            reverse = set(node.get(field, ())) - touched
            reverse.update(cg[field].get(target, ()))
            _set_links(node, field, reverse)

    # Rebuild route projections from actual imports, never the previous file
    # union. A changed URL can remove a test from one sibling but retain another.
    routes = graph["nodes"]["routes"]
    if routes and any(_is_test_file(path) for path in touched):
        direct = collections.defaultdict(set)
        for test, nd in nodes.items():
            if _is_test_file(test):
                for target in nd.get("imports", ()):
                    direct[target].add(test)
        facts = graph["analysis"]
        _attach_route_tests(routes, direct, facts["test_api_refs"], facts["go_test_handlers"])
        for file, items in _routes_per_file(routes).items():
            if file in nodes:
                tests = direct[file].union(*(rt.get("tested_by", ()) for rt in items))
                if tests != set(nodes[file].get("tested_by", ())):
                    _set_links(nodes[file], "tested_by", tests)
                    affected.add(file)

    if needs_rank:
        ranking = _compute_hubs_and_cycles(
            {f: n["lang"] for f, n in nodes.items() if "lang" in n},
            {f: n["imports"] for f, n in nodes.items() if "imports" in n},
            {f: n["type_imports"] for f, n in nodes.items() if "type_imports" in n},
            {f: n["exports"] for f, n in nodes.items() if "exports" in n},
            graph.get("scope", {}).get("deprioritize_prefixes", ()),
        )
        for field in ("hubs", "schema_type_files", "cycles", "type_cycles"):
            graph[field] = ranking[field]
        graph["stats"].update(hubs=len(ranking["hubs"]), cycles=ranking["cycle_count"],
                              type_cycles=ranking["type_cycle_count"])
    return affected


def _patch_client_links(graph: dict, before: set[str]) -> set[str]:
    _load_section("_40_lineage")
    facts = graph["analysis"]
    nodes = graph["nodes"]
    calls, ui, cron, count = _attach_client_lineage(
        nodes["routes"], facts["client_api_refs"], facts["cron_callers"],
        facts["ts_symbols"], facts["swift_info"],
    )
    affected = set()
    for f in before | calls.keys():
        new_calls = sorted(calls.get(f, ()))[:24]
        if f in nodes["files"] and new_calls != nodes["files"][f].get("calls_routes", []):
            _set_links(nodes["files"][f], "calls_routes", new_calls)
            affected.add(f)
    graph["stats"].update(ui_linked_routes=ui, cron_linked_routes=cron, top_half_edges=count)
    return affected


def _sql_cone(nodes: dict, changed: set[str], routes_by_file: dict) -> tuple | None:
    """Find affected endpoints, then all alternative <=3-hop paths to each endpoint.

    Removed edges are covered because the deleted file's importers are reparsed.
    Go callers target a package representative, so consider its siblings too.
    """
    go_packages: dict[str, list[str]] = collections.defaultdict(list)
    if any(f.endswith(".go") for f in changed) or any(f.endswith(".go") for f in routes_by_file):
        for f in nodes:
            if f.endswith(".go") and not _is_test_file(f):
                go_packages[os.path.dirname(f)].append(f)

    def package(f: str):
        return go_packages.get(os.path.dirname(f), ()) if f.endswith(".go") else ()

    def runtime_imports(f: str):
        row = nodes.get(f, {})
        return [t for t in row.get("imports", ()) if t not in row.get("type_imports", ())]

    visited = set(changed)
    wave = changed
    for _ in range(3):
        upstream = set()
        for f in wave:
            for target in package(f) or (f,):
                for source in nodes.get(target, {}).get("imported_by", ()):
                    if source not in visited and target in runtime_imports(source):
                        upstream.add(source)
        visited.update(upstream)
        if len(visited) > INCREMENTAL_MAX_DIRTY:
            return None
        wave = upstream

    affected = {(r["file"], r["route"]) for f in visited for r in routes_by_file.get(f, ())}
    frontier = {f for f, routes in routes_by_file.items()
                if any((r["file"], r["route"]) in affected for r in routes)}
    cone = set(frontier)
    for _ in range(3):
        new = set()
        for caller in frontier:
            for target in runtime_imports(caller):
                new.update(package(target) or (target,))
        frontier = new - cone
        cone.update(frontier)
        if len(visited | cone) > INCREMENTAL_MAX_DIRTY:
            return None
    rev: dict[str, list[str]] = collections.defaultdict(list)
    for caller in sorted(cone):
        if not _is_test_file(caller):
            for target in runtime_imports(caller):
                if target in cone:
                    rev[target].append(caller)
    return cone, rev, affected


def _patch_sql(
    graph: dict, root: Path, files: set[str], cg: dict, touched: set[str], refreshed: set[str],
    old_edges: dict, old_symbols: dict,
) -> bool:
    records = graph["nodes"]
    tables = records["sql_tables"]
    rpcs = records["sql_rpcs"]
    if not tables and not rpcs:
        return True
    nodes = records["files"]
    routes = records["routes"]
    candidates = {f for f in touched if not _is_test_file(f) and f.endswith((*ROUTE_CODE_EXTS, ".go"))}
    if not candidates and not refreshed:
        return True
    _load_section("_40_services")
    services = _extract_service_and_go_sql_refs(
        root, candidates & files, cg["lang"], tables, rpcs, _service_sql_skip_files(routes),
        ts_sym_info=cg["ts_sym_info"],
    )
    changed = set(refreshed)
    for f in candidates:
        row = nodes.get(f, {})
        before = old_edges.get(f, {})
        if (any(before.get(field) != row.get(field) for field in ("imports", "type_imports"))
                or old_symbols.get(f) != graph["analysis"]["ts_symbols"].get(f)):
            changed.add(f)
        for field, refs in zip(("sql_tables", "sql_rpcs"), services):
            _set_links(row, field, refs.get(f))
            if row.get(field) != before.get(field):
                changed.add(f)
    if not changed:
        return True

    _load_section("_40_lineage")
    _, route_index, table_seen, rpc_seen, direct = _route_sql_links(routes, tables, rpcs)
    region = _sql_cone(nodes, changed, route_index)
    if region is None:
        return False
    cone, reverse, affected = region
    scoped_routes = {f: [r for r in rs if (r["file"], r["route"]) in affected]
                     for f, rs in route_index.items() if f in cone}
    ctx = cg["ts_ctx"]
    if not ctx.get("ordered_dirs") and any(r.get("delegated_reachable_imports") for r in routes):
        ctx = _load_monorepo_ts_context(root, files, files)
    trans_tables, trans_rpcs, route_tables, route_rpcs = _propagate_transitive_sql_callers(
        root,
        {f: set(nodes[f]["sql_tables"]) for f in cone if nodes.get(f, {}).get("sql_tables")},
        {f: set(nodes[f]["sql_rpcs"]) for f in cone if nodes.get(f, {}).get("sql_rpcs")},
        reverse, {f: nodes.get(f, {}).get("lang") for f in cone}, scoped_routes,
        table_seen, rpc_seen, active_sql_tables=tables, active_sql_funcs=rpcs, files_set=files,
        ts_ctx=ctx, ts_sym_info=graph["analysis"]["ts_symbols"], max_hops=3,
    )
    for route in routes:
        key = (route["file"], route["route"])
        if key in affected:
            _set_links(route, "transitive_tables", route_tables.get(key))
            _set_links(route, "transitive_rpcs", route_rpcs.get(key))

    # Retain untouched transitive callers and service memberships. Drop stale derived
    # keys before the shared projection reconstructs via-RPC links and trigger edges.
    def merge(catalog: dict, trans: dict, fresh: dict) -> tuple[dict, dict]:
        service_index = {}
        raw = {}
        for key, rec in catalog.items():
            old = [r for r in rec.get("transitive_route_callers", ())
                   if (r["file"], r["route"]) not in affected]
            if old:
                trans.setdefault(key, []).extend(old)
            service_index[key] = set(rec.get("service_files", ())) - touched
            raw[key] = {k: v for k, v in rec.items() if k not in (
                "route_callers", "transitive_route_callers", "ambiguous_route_callers",
                "rpc_route_callers", "service_files", "called_by_rpcs", "trigger_touches_tables",
            )}
        for file, keys in fresh.items():
            for key in keys:
                service_index[key].add(file)
        return raw, {k: sorted(v) for k, v in service_index.items() if v}

    raw_tables, table_services = merge(tables, trans_tables, services[0])
    raw_rpcs, rpc_services = merge(rpcs, trans_rpcs, services[1])
    records["sql_tables"], records["sql_rpcs"] = _sql_lineage(
        raw_tables, raw_rpcs, direct, trans_tables, trans_rpcs, table_services, rpc_services,
    )
    graph["stats"]["sql_tables_via_rpc_linked"] = sum(
        bool(t.get("rpc_route_callers")) for t in records["sql_tables"].values()
    )
    return True


def _apply_incremental_overlay(
    root: Path, state: _GitState, base_sha: str, graph: dict, *, dirty_rows: set[str] | None = None,
) -> bool:
    """Patch one private CI graph without a repository scan or a partial parser batch."""
    delta = _tracked_delta(state, base_sha)
    if delta is None or "analysis" not in graph:
        return False
    added, modified, deleted = delta
    count = len(added | modified | deleted)
    stats = graph["stats"]
    if count:
        files = _overlay_files(state, graph, added, deleted)
        if files is None or len(files) != stats["tracked_files"] + len(added) - len(deleted):
            return False
        if added or deleted:
            _load_section("_10_walk_stacks")
            if _detect_stacks(root, sorted(files)) != graph["stacks"]:
                return False
            # Declaration edits invalidate the overlay. Only indexed declarations count.
            ts_count = sum(f.endswith((*ROUTE_CODE_EXTS, ".astro")) and
                           (not f.endswith(TS_DECLARATION_EXTS) or f in graph["nodes"]["files"])
                           for f in files)
            if ts_count > TS_MAX_FILES or any(sum(f.endswith(ext) for f in files) > cap
                                              for ext, cap in ((".go", GO_MAX_FILES), (".py", PY_MAX_FILES))):
                return False
        reparse = _overlay_reparse_set(root, graph, files, added, modified, deleted)
        if reparse is None:
            return False
        facts = graph["analysis"]
        # A capped base cannot tell us which previously hidden call to promote
        # after a deletion or rename. Take the complete projection in that case.
        external = graph["nodes"]["external_http_calls"]
        if len(external) >= EXTERNAL_CALL_LIMIT and any(
            p.endswith(_EXTERNAL_SOURCE_EXTS) for p in reparse | deleted
        ):
            return False
        prior = graph["nodes"]["files"] if stats["ts_parser"] == "typescript-ast" and not added and not deleted else None
        cg = _extract_code_graph(root, files, files, only=reparse, previous=facts, prior_nodes=prior)
        # A factory can gain, lose or change its remote database. Re-resolve
        # direct readers even though their own source has not changed.
        importers = set()
        for path in reparse:
            if facts["supabase_clients"].get(path) != cg["supabase_clients"].get(path):
                importers.update(graph["nodes"]["files"].get(path, {}).get("imported_by", ()))
        if importers - reparse - deleted:
            reparse.update(importers - deleted)
            if len(reparse) > INCREMENTAL_MAX_DIRTY or not reparse <= files:
                return False
            cg = _extract_code_graph(root, files, files, only=reparse, previous=facts, prior_nodes=prior)
        # An exported Go declaration moving between files can redirect selectors
        # in any dependent package. Preserve the fast path for private edits.
        for rel in reparse | deleted:
            if rel.endswith(".go") and not rel.endswith("_test.go"):
                old = {n for n in facts["go_symbols"].get(rel, ()) if n[0].isupper()}
                new = {n for n in cg["go_symbols"].get(rel, ()) if n[0].isupper()}
                if old != new:
                    return False
        # New server entry points and DDL can change the catalog globally.
        if cg["surface_routes"] or cg["ddl_tables"] or cg["duckdb_sources"]:
            return False
        if cg["truncated_files"] or cg["skipped_large_files"] or cg["discovery_errors"]:
            return False
        if cg["ts_parser"] != "none":
            if stats["ts_parser"] == "none" and _ci_parser_matches(root, cg["ts_parser"]):
                stats["ts_parser"] = cg["ts_parser"]
            if cg["ts_parser"] != stats["ts_parser"]:
                return False
        if deleted and not ts_count:
            stats["ts_parser"] = "none"
        touched = reparse | deleted
        directives = set(cg["use_server"])
        if set(facts["use_server"]).intersection(touched) != directives:
            return False

        refreshed = _refresh_routes(root, graph, touched, files, directives, cg["ts_sym_info"])
        if refreshed is None:
            return False
        old_edges = {p: graph["nodes"]["files"].get(p, {}) for p in touched}
        old_symbols = {p: facts.get("ts_symbols", {}).get(p) for p in touched}
        has_sql = bool(graph["nodes"]["sql_tables"] or graph["nodes"]["sql_rpcs"])
        fresh = _analysis_facts(cg, has_sql, facts["cron_callers"])
        # A literal-only edit can reuse both the parser projection and the
        # projected clients. Import or factory changes can affect other files.
        clients_changed = any(
            facts[key].get(path) != fresh[key].get(path)
            for key in ("client_api_refs", "ts_symbols", "swift_info") for path in touched
        )
        if clients_changed or refreshed:
            previous_clients = {f for f, item in graph["nodes"]["files"].items() if item.get("calls_routes")}
        for key in ("go_symbols", "go_test_handlers", "swift_info", "pending", "test_api_refs",
                    "client_api_refs", "ts_symbols", "ts_projection", "supabase_clients"):
            if key not in fresh:
                continue
            for path in touched:
                facts[key].pop(path, None)
            facts[key].update(fresh[key])
        affected = _patch_code_nodes(graph, cg, files, touched)
        graph["nodes"]["external_http_calls"] = _project_external_calls(
            [row for row in external if row["file"] not in touched] + cg["external_http_calls"]
        )
        callers = {name: set(paths) - touched for name, paths in graph["nodes"]["env_vars"].items()}
        for name, paths in cg["env_vars"].items():
            callers.setdefault(name, set()).update(paths)
        graph["nodes"]["env_vars"] = _environment_projection(callers)
        if cg["client_route_calls"] is not None:
            calls = [row for row in graph.get("client_route_calls", []) if row["file"] not in touched]
            graph["client_route_calls"] = sorted(calls + cg["client_route_calls"], key=_client_call_key)
        if not _patch_sql(graph, root, files, cg, touched, refreshed, old_edges, old_symbols):
            return False
        if clients_changed or refreshed:
            affected.update(_patch_client_links(graph, previous_clients))
        if dirty_rows is not None:
            dirty_rows.update(affected)
        if added or deleted or any(p.endswith(".ps1") for p in touched):
            facts["unindexed"] = sorted(files - graph["nodes"]["files"].keys())
        stats.update(tracked_files=len(files), indexed_code_files=len(graph["nodes"]["files"]))

    graph.update(tool_version=VERSION, git_head=state.head_sha, hydrated_base_sha=base_sha,
                 incremental_overlay=True, incremental_dirty_count=count)
    return True


def _compact_overlay(graph: dict, digest: str, dirty_rows: set[str]) -> dict:
    """Write changed file rows and parser facts only. Keep the public graph whole."""
    nodes = graph["nodes"]
    files = nodes["files"]
    # A missing row (including a deleted file) is represented by a JSON null.
    rows = {name: files.get(name) for name in sorted(dirty_rows)}
    facts = {
        key: {f: value[f] for f in rows if f in value} if isinstance(value, dict) else value
        for key, value in graph["analysis"].items()
    }
    patch = {**graph, "nodes": {**nodes, "files": rows}, "analysis": facts}
    return {"_ci_delta": patch, "base_sha256": digest}


def _replay_cached_overlay(payload: dict) -> dict | None:
    """Reconstruct a private graph only from the exact artifact the patch used."""
    try:
        graph = payload["_ci_delta"]
        if not graph["incremental_overlay"] or graph["hydrated_base_sha"] != graph["hydrated_sha"]:
            return None
        digest = hashlib.sha256()
        base = _ci_cache_load(graph["repo"], graph["hydrated_base_sha"], digest=digest)
        if not base or digest.hexdigest() != payload["base_sha256"]:
            return None
        files = base["nodes"]["files"]
        rows = graph["nodes"]["files"]
        for name, row in rows.items():
            if row is None:
                files.pop(name, None)
            else:
                files[name] = row
        if len(files) != graph["stats"]["indexed_code_files"]:
            return None
        graph["nodes"]["files"] = files
        for key, changes in graph["analysis"].items():
            if isinstance(changes, dict):
                records = base["analysis"][key]
                for name in rows:
                    records.pop(name, None)
                records.update(changes)
                graph["analysis"][key] = records
        return graph
    except (TypeError, ValueError, KeyError, AttributeError):
        return None
