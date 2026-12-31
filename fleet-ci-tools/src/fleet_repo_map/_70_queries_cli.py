def _sql_rpc_base_name(key: str) -> str:
    """Strip `(args)` signature and optional schema prefix: `public.get_orders(uuid)` -> `get_orders`."""
    no_sig = key.split("(", 1)[0].strip()
    return no_sig.split(".")[-1].lower()


def _sql_rpc_schema_name(key: str) -> str:
    """Strip `(args)` signature keeping schema: `public.get_orders(uuid)` -> `public.get_orders`."""
    return key.split("(", 1)[0].strip().lower()


def _rls_disabled(table: dict) -> bool:
    """Apply the PostgreSQL RLS check only to dialects that support it."""
    return (table.get("dialect") not in ("sqlite", "duckdb") and table.get("defined", True)
            and not table.get("dropped") and not table.get("rls_uncertain") and not table.get("rls_enabled"))


def _build_sql_ref_index(sql_tables: dict, sql_rpcs: dict) -> dict:
    """Group active objects once. Keep all schemas and overloads in each bucket."""
    by_name: dict[tuple[str, str], dict] = collections.defaultdict(dict)
    for key, obj in sorted(sql_tables.items()):
        if not obj.get("dropped"):
            by_name["table", key.lower().rsplit(".", 1)[-1]][key] = obj
    for key, obj in sorted(sql_rpcs.items()):
        if not obj.get("dropped"):
            by_name["rpc", _sql_rpc_base_name(key)][key] = obj
    return dict(by_name)


def _sql_bucket(records, index: dict | None, kind: str, name: str):
    if index is not None:
        return index.get((kind, name), {}).items()
    if isinstance(records, _IndexedRecords):
        return records.by_name(name)
    return sorted(records.items())


def _match_sql_rpcs(sql_rpcs: dict[str, dict], query: str, index: dict | None = None) -> list[tuple[str, dict]]:
    """Match signature-keyed sql_rpcs for explicit user CLI queries (`slice`/`blast-radius`)."""
    q = query.strip().lower()
    if not q:
        return []
    has_sig = "(" in q
    q_no_sig = q.split("(", 1)[0]
    has_schema = "." in q_no_sig
    exact: list[tuple[str, dict]] = []
    by_name: list[tuple[str, dict]] = []
    for k, rec in _sql_bucket(sql_rpcs, index, "rpc", _sql_rpc_base_name(q)):
        if rec.get("dropped"):
            continue
        kl = k.lower()
        if kl == q or (has_sig and not has_schema and kl.split(".", 1)[-1] == q):
            exact.append((k, rec))
        elif not has_sig:
            if has_schema and _sql_rpc_schema_name(k) == q_no_sig:
                by_name.append((k, rec))
            elif not has_schema and _sql_rpc_base_name(k) == q_no_sig:
                by_name.append((k, rec))
    return exact if has_sig else (exact or by_name)


def _resolve_sql_rpc_ref(
    raw_ref: str,
    sql_rpcs: dict[str, dict],
    index: dict | None = None,
) -> tuple[list[str], list[str]]:
    """Resolve a route `.rpc(raw_ref)` reference into `(definitive_keys, ambiguous_candidates)`.

    - Qualified `schema.fn`: all active overloads in that exact schema are definitive.
    - Unqualified `fn`:
      - If active overloads exist in `public`, those are definitive (PostgREST default schema).
      - Else if all active matches live in a SINGLE non-public schema, those are definitive.
      - Else if active matches span >1 non-public schemas, returns `([], all_keys)` (AMBIGUOUS).
    """
    q = raw_ref.strip().lower()
    if not q:
        return [], []
    matches = _match_sql_rpcs(sql_rpcs, q, index)
    if not matches:
        return [], []
    q_no_sig = q.split("(", 1)[0]
    if "." in q_no_sig:
        return [k for k, _ in matches], []
    pub = [k for k, _ in matches if _sql_rpc_schema_name(k).startswith("public.")]
    if pub:
        return pub, []
    schemas = {_sql_rpc_schema_name(k).split(".", 1)[0] for k, _ in matches if "." in _sql_rpc_schema_name(k)}
    keys = [k for k, _ in matches]
    if len(schemas) <= 1:
        return keys, []
    return [], keys


def _match_sql_tables_query(sql_tables: dict[str, dict], query: str, index: dict | None = None) -> list[str]:
    """Match active tables for explicit user CLI queries (`slice`/`blast-radius`)."""
    ref = query.strip().lower()
    if not ref:
        return []
    bucket = _sql_bucket(sql_tables, index, "table", ref.rsplit(".", 1)[-1])
    active = [tk for tk, tv in bucket if not tv.get("dropped")]
    if "." in ref:
        return [tk for tk in active if tk.lower() == ref]
    return [tk for tk in active if tk.lower() == ref or tk.lower().split(".")[-1] == ref]


def _resolve_sql_table_ref(
    raw_ref: str,
    sql_tables: dict[str, dict],
    index: dict | None = None,
) -> tuple[list[str], list[str]]:
    """Resolve a route `.from(raw_ref)` reference into `(definitive_keys, ambiguous_candidates)`.

    - Qualified `schema.table`: exact match on active tables -> `([tk], [])` or `([], [])`.
    - Unqualified `table`:
      - If `public.<table>` is active, returns `(["public.<table>"], [])` (PostgREST default schema).
      - Else if exactly 1 non-public active table matches, returns `([tk], [])`.
      - Else if >1 non-public active tables match, returns `([], sorted_candidates)` (AMBIGUOUS).
    """
    ref = raw_ref.strip().lower()
    if not ref:
        return [], []
    matches = _match_sql_tables_query(sql_tables, ref, index)
    if "." in ref:
        return matches, []
    if not matches:
        return [], []
    pub = [tk for tk in matches if tk.lower() == f"public.{ref}"]
    if pub:
        return pub, []
    if len(matches) == 1:
        return matches, []
    return [], matches


def _looks_like_file_path(q: str) -> bool:
    return "/" in q or q.lower().endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rs", ".sql", ".md", ".yml", ".yaml", ".json"))


# --- DEFER: _70_lookup ---
def _query_slice(graph: dict, target: str, hops: int = 1) -> dict:
    """Compute 1-hop or 2-hop neighborhood around a repo file or API route."""
    files_map = graph["nodes"]["files"]
    routes = graph["nodes"]["routes"]
    sql_rpcs = graph["nodes"]["sql_rpcs"]
    sql_tables = graph["nodes"]["sql_tables"]
    q = target.strip()
    q_norm = re.sub(r"^\./+", "", q.replace("\\", "/"))

    matched_files: list[str] = []
    matched_routes: list[dict] = []
    direct_rpcs: dict[str, dict] = {}
    direct_tables: dict[str, dict] = {}
    direct_views: dict[str, dict] = {}
    if q_norm in files_map:
        matched_files = [q_norm]
    else:
        candidates = routes.matching(q, q_norm) if isinstance(routes, _IndexedRoutes) else routes
        for r in candidates:
            if r.get("route") == q or r.get("route") == "/" + q_norm.lstrip("/") or r.get("file") == q_norm:
                matched_routes.append(r)
                if r.get("file") and r["file"] not in matched_files:
                    matched_files.append(r["file"])
        # Direct SQL RPC / table target resolution BEFORE filename substring fallback!
        if not matched_files and not _looks_like_file_path(q):
            rpc_hits = _match_sql_rpcs(sql_rpcs, q)
            for rk, rv in rpc_hits:
                direct_rpcs[rk] = rv
                for rc in rv.get("route_callers", []):
                    cf = rc.get("file")
                    if cf and cf not in matched_files:
                        matched_files.append(cf)
            if "(" not in q:
                for tk in _match_sql_tables_query(sql_tables, q):
                    tv = sql_tables[tk]
                    direct_tables[tk] = tv
                    for rc in tv.get("route_callers", []):
                        cf = rc.get("file")
                        if cf and cf not in matched_files:
                            matched_files.append(cf)
                views = graph["nodes"].get("sql_views", {})
                for vk in _match_sql_tables_query(views, q):
                    direct_views[vk] = views[vk]
                    for caller in views[vk].get("service_files", ()):
                        if caller not in matched_files:
                            matched_files.append(caller)
        if not matched_files and not direct_rpcs and not direct_tables and not direct_views:
            if isinstance(files_map, _IndexedRecords):
                matched_files = files_map.matching_paths(q_norm)
            else:
                matched_files = sorted(f for f in files_map if q_norm in f)[:10]

    # Preserve the exact URL/tool selection before expanding a file into all of its routes.
    requested_routes = {
        (r["file"], r["route"]) for r in matched_routes
        if r.get("file") and r.get("route") in (q, "/" + q_norm.lstrip("/"))
    }
    if not matched_routes:
        routes_by_file: dict[str, list[dict]] = collections.defaultdict(list)
        candidates = routes.for_files(matched_files) if isinstance(routes, _IndexedRoutes) else routes
        for r in candidates:
            if r.get("file"):
                routes_by_file[r["file"]].append(r)
        for mf in matched_files:
            for r in routes_by_file.get(mf, ()):
                if r not in matched_routes:
                    matched_routes.append(r)

    callers_1: set[str] = set()
    callees_1: set[str] = set()
    callers_2: set[str] = set()
    callees_2: set[str] = set()
    tests: set[str] = set()
    docs: set[str] = set()
    rpcs_seen: dict[str, dict] = dict(direct_rpcs)
    tables_seen: dict[str, dict] = dict(direct_tables)
    cycles_hit: list[list[str]] = []

    route_tests = collections.defaultdict(set)
    for mr in matched_routes:
        if (mr.get("file"), mr.get("route")) in requested_routes and "tested_by" in mr:
            route_tests[mr["file"]].update(mr["tested_by"])
    for mf in matched_files:
        nd = files_map.get(mf, {})
        callers_1.update(nd.get("imported_by", []))
        callees_1.update(nd.get("imports", []))
        tests.update(route_tests.get(mf, nd.get("tested_by", [])))
        docs.update(nd.get("governing_docs", []))
        for cyc in graph.get("cycles", []):
            if mf in cyc and cyc not in cycles_hit:
                cycles_hit.append(cyc)

    if hops >= 2:
        for c1 in list(callers_1):
            for c2 in files_map.get(c1, {}).get("imported_by", []):
                if c2 not in matched_files and c2 not in callers_1:
                    callers_2.add(c2)
            tests.update(files_map.get(c1, {}).get("tested_by", []))
        for c1 in list(callees_1):
            for c2 in files_map.get(c1, {}).get("imports", []):
                if c2 not in matched_files and c2 not in callees_1:
                    callees_2.add(c2)

    # Pull SQL RPC & table lineage using the single definitive-vs-ambiguous resolver!
    for mr in matched_routes:
        for rn in mr.get("rpcs", []):
            def_rks, amb_rks = _resolve_sql_rpc_ref(rn, sql_rpcs)
            if def_rks:
                primary_k = def_rks[0]
                primary_rec = sql_rpcs[primary_k]
                if len(def_rks) == 1:
                    rpcs_seen[primary_k] = primary_rec
                else:
                    rpcs_seen[primary_k] = {**primary_rec, "overloads_matched": def_rks}
            elif amb_rks:
                rpcs_seen[rn] = {"name": rn, "ambiguous": True, "candidates": amb_rks}
            else:
                rpcs_seen[rn] = {"name": rn, "note": "not in migration index"}
        for tn in mr.get("tables", []):
            def_tks, amb_tks = _resolve_sql_table_ref(tn, sql_tables)
            if def_tks:
                tk = def_tks[0]
                tables_seen[tk] = sql_tables[tk]
            elif amb_tks:
                tables_seen[tn] = {"name": tn, "ambiguous": True, "candidates": amb_tks}
            else:
                tables_seen[tn] = {"name": tn, "note": "not in migration index"}

    for mr in matched_routes:
        for tn in mr.get("transitive_tables", []):
            if tn in sql_tables and tn not in tables_seen:
                tables_seen[tn] = sql_tables[tn]
        for rn in mr.get("transitive_rpcs", []):
            if rn in sql_rpcs and rn not in rpcs_seen:
                rpcs_seen[rn] = sql_rpcs[rn]

    mf_set = set(matched_files)
    if mf_set:
        for mf in matched_files:
            nd = files_map.get(mf, {})
            # A dispatcher can serve unrelated handlers. Its file-wide SQL is
            # only useful for a file query, not for an individual route or tool.
            if requested_routes and (nd.get("lang") == "go" or any(
                r.get("file") == mf and r.get("kind") in ("http-route", "mcp-tool") for r in matched_routes
            )):
                continue
            for tk in nd.get("sql_tables", []):
                if tk in sql_tables and tk not in tables_seen:
                    tables_seen[tk] = sql_tables[tk]
            for rk in nd.get("sql_rpcs", []):
                if rk in sql_rpcs and rk not in rpcs_seen:
                    rpcs_seen[rk] = sql_rpcs[rk]
        if isinstance(sql_tables, _IndexedRecords):
            keys = {key for f in mf_set for key in sql_tables.for_file(f, "sqlite_caller")}
            candidates = ((k, sql_tables[k]) for k in sorted(keys))
        else:
            candidates = sql_tables.items()
        for tk, tv in candidates:
            if tv.get("dialect") == "sqlite" and tk not in tables_seen:
                if any(rc.get("file") in mf_set and (
                    not requested_routes or (rc.get("file"), rc.get("route")) in requested_routes
                ) for rc in tv.get("route_callers", [])):
                    tables_seen[tk] = tv

    ui_callers_s: set[str] = set()
    cron_callers_s: list[dict] = []
    seen_sc: set[tuple[str, str, str]] = set()
    for mr in matched_routes:
        ui_callers_s.update(mr.get("ui_callers") or [])
        for cc in mr.get("cron_callers") or []:
            ck = (str(cc.get("source", "")), str(cc.get("schedule", "")), str(cc.get("path", "")))
            if ck not in seen_sc:
                seen_sc.add(ck)
                cron_callers_s.append(cc)
    calls_routes_s: set[str] = set()
    for mf in matched_files:
        calls_routes_s.update((files_map.get(mf) or {}).get("calls_routes") or [])

    return {
        "ok": bool(matched_files or matched_routes or rpcs_seen or tables_seen or direct_views),
        **({"views": direct_views} if direct_views else {}),
        "incomplete": bool(graph.get("incomplete")),
        "repo": graph["repo"],
        "query": target,
        "hops": hops,
        "matched_files": matched_files,
        "routes": matched_routes,
        "ui_callers": sorted(ui_callers_s)[:60],
        "cron_callers": cron_callers_s[:20],
        "calls_routes": sorted(calls_routes_s)[:24],
        "callers_1hop": sorted(callers_1),
        "callees_1hop": sorted(callees_1),
        "callers_2hop": sorted(callers_2) if hops >= 2 else [],
        "callees_2hop": sorted(callees_2) if hops >= 2 else [],
        "rpcs": rpcs_seen,
        "tables": tables_seen,
        "tests": sorted(tests),
        "governing_docs": sorted(docs),
        "cycles": cycles_hit,
    }


def _query_blast_radius(graph: dict, query: str) -> dict:
    """Compute reverse-lineage blast radius for a SQL table, SQL RPC, file, or route."""
    q = query.strip()
    q_low = q.lower()
    is_file_q = _looks_like_file_path(q)
    q_short = q_low if is_file_q else _sql_rpc_base_name(q_low)
    q_rel = re.sub(r"^\./+", "", q.replace("\\", "/"))
    # Older schema-1 graphs can omit unused surfaces.
    files_map = graph["nodes"].get("files", {})
    routes = graph["nodes"].get("routes", [])
    sql_rpcs = graph["nodes"].get("sql_rpcs", {})
    sql_tables = graph["nodes"].get("sql_tables", {})

    matched_tables: dict[str, dict] = {}
    matched_views: dict[str, dict] = {}
    matched_rpcs: dict[str, dict] = {}
    has_sig_q = "(" in q_low
    has_schema_q = (not is_file_q) and ("." in (q_low.split("(", 1)[0] if has_sig_q else q_low))
    ref_index = None
    if not is_file_q:
        if not isinstance(sql_tables, _IndexedRecords):
            ref_index = _build_sql_ref_index(sql_tables, sql_rpcs)
        if not has_sig_q:
            for tk in _match_sql_tables_query(sql_tables, q, ref_index):
                matched_tables[tk] = sql_tables[tk]
            views = graph["nodes"].get("sql_views", {})
            for vk in _match_sql_tables_query(views, q):
                matched_views[vk] = views[vk]
        for rk, rv in _match_sql_rpcs(sql_rpcs, q, ref_index):
            matched_rpcs[rk] = rv

    matched_table_keys = set(matched_tables.keys())
    matched_rpc_keys = set(matched_rpcs.keys())
    impacted_routes: list[dict] = []
    impacted_actions: list[dict] = []
    ambiguous_routes: list[dict] = []
    seen_rf: set[tuple[str, str]] = set()
    seen_ambig_rf: set[tuple[str, str]] = set()
    route_tests = collections.defaultdict(set)
    candidates = routes.blast(q_low, q_rel.lower(), q_short) if isinstance(routes, _IndexedRoutes) else routes
    for it in candidates:
        r_rpcs_raw = {x.lower() for x in it.get("rpcs", [])}
        r_tbls_raw = {x.lower() for x in it.get("tables", [])}
        r_def_rpcs: set[str] = set()
        r_amb_rpcs: set[str] = set()
        # Only references with the queried name can intersect the matched keys.
        # Keep all overloads and schemas available to the ambiguity resolver.
        for rn in it.get("rpcs", []):
            if not matched_rpc_keys or _sql_rpc_base_name(rn) != q_short:
                continue
            dr, ar = _resolve_sql_rpc_ref(rn, sql_rpcs, ref_index)
            r_def_rpcs.update(dr)
            r_amb_rpcs.update(ar)
        r_def_tbls: set[str] = set()
        r_amb_tbls: set[str] = set()
        for tn in it.get("tables", []):
            if not matched_table_keys or tn.strip().lower().rsplit(".", 1)[-1] != q_short:
                continue
            dt, at = _resolve_sql_table_ref(tn, sql_tables, ref_index)
            r_def_tbls.update(dt)
            r_amb_tbls.update(at)

        rpc_hit = bool(r_def_rpcs & matched_rpc_keys) or (
            not has_sig_q and not matched_rpc_keys and (
                q_low in r_rpcs_raw
                or (not has_schema_q and q_short in {_sql_rpc_base_name(x) for x in r_rpcs_raw})
            )
        )
        tbl_hit = (not has_sig_q) and (
            bool(r_def_tbls & matched_table_keys)
            or (
                not matched_table_keys and (
                    q_low in r_tbls_raw
                    or (not has_schema_q and q_short in {x.split(".")[-1] for x in r_tbls_raw})
                )
            )
        )
        hit = (
            (not is_file_q and (tbl_hit or rpc_hit))
            or it.get("route", "").lower() == q_low
            or it.get("file", "").lower() == q_rel.lower()
        )
        ambig_hit = (not hit) and (not is_file_q) and (
            bool(r_amb_tbls & matched_table_keys) or bool(r_amb_rpcs & matched_rpc_keys)
        )
        rec = {
            "route": it.get("route"),
            **({"kind": it["kind"]} if it.get("kind") in SURFACE_ROUTE_KINDS else {}),
            "file": it.get("file"),
            "methods": it.get("methods", []),
            "auth_class": it.get("auth_class"),
            "uses_service_role": bool(it.get("uses_service_role")),
            "has_unguarded_method": bool(it.get("has_unguarded_method")),
        }
        if hit and (rec["file"], rec["route"]) not in seen_rf:
            seen_rf.add((rec["file"], rec["route"]))
            if rec["file"] and rec["route"].lower() == q_low and "tested_by" in it:
                route_tests[rec["file"]].update(it["tested_by"])
            if it.get("kind") == "server-action":
                impacted_actions.append(rec)
            else:
                impacted_routes.append(rec)
        elif ambig_hit and (rec["file"], rec["route"]) not in seen_ambig_rf:
            seen_ambig_rf.add((rec["file"], rec["route"]))
            ambiguous_routes.append(rec)

    service_files_set: set[str] = set()
    transitive_routes: list[dict] = []
    via_rpc_routes: list[dict] = []
    seen_trans_rf: set[tuple[str, str]] = set()
    for obj in list(matched_tables.values()) + list(matched_rpcs.values()) + list(matched_views.values()):
        for sf in obj.get("service_files", []):
            service_files_set.add(sf)
        for rc in obj.get("route_callers", []):
            rf = rc.get("file", "")
            if rf and (rf, rc.get("route")) not in seen_rf:
                seen_rf.add((rf, rc.get("route")))
                rec = {
                    "route": rc.get("route"),
                    "file": rf,
                    "methods": rc.get("methods", []),
                    "auth_class": rc.get("auth_class"),
                    "uses_service_role": bool(rc.get("uses_service_role")),
                    "has_unguarded_method": bool(rc.get("has_unguarded_method")),
                }
                if rc.get("kind") == "server-action":
                    impacted_actions.append(rec)
                else:
                    impacted_routes.append(rec)
        for trc in obj.get("transitive_route_callers", []):
            rf = trc.get("file", "")
            rurl = trc.get("route", "")
            if (rf, rurl) in seen_rf or (rf, rurl) in seen_trans_rf:
                continue
            seen_trans_rf.add((rf, rurl))
            rec = {
                "route": rurl,
                "file": rf,
                "methods": trc.get("methods", []),
                "auth_class": trc.get("auth_class"),
                "uses_service_role": bool(trc.get("uses_service_role")),
                "hops": trc.get("hops", 1),
                "via": trc.get("via", []),
            }
            transitive_routes.append(rec)
            if trc.get("kind") == "server-action":
                impacted_actions.append(rec)
            else:
                impacted_routes.append(rec)
        for vrc in obj.get("rpc_route_callers", []):
            rf = vrc.get("file", "")
            rurl = vrc.get("route", "")
            if (rf, rurl) in seen_rf or (rf, rurl) in seen_trans_rf:
                continue
            seen_trans_rf.add((rf, rurl))
            rec = {
                "route": rurl,
                "file": rf,
                "kind": vrc.get("kind"),
                "methods": vrc.get("methods", []),
                "auth_class": vrc.get("auth_class"),
                "uses_service_role": bool(vrc.get("uses_service_role")),
                "has_unguarded_method": bool(vrc.get("has_unguarded_method")),
                "via_rpc": vrc.get("via_rpc"),
            }
            if vrc.get("kind") == "server-action":
                impacted_actions.append(rec)
            else:
                via_rpc_routes.append(rec)
                impacted_routes.append(rec)

    seed_files: set[str] = (
        {f for f, _ in seen_rf}
        | service_files_set
        | {t["file"] for t in transitive_routes if t.get("file")}
        | {t["file"] for t in via_rpc_routes if t.get("file")}
    )
    if q_rel in files_map:
        seed_files.add(q_rel)

    importers_1: set[str] = set()
    importers_2: set[str] = set()
    tests: set[str] = set()
    docs: set[str] = set()
    for sf in seed_files:
        nd = files_map.get(sf, {})
        importers_1.update(nd.get("imported_by", []))
        tests.update(route_tests.get(sf, nd.get("tested_by", [])))
        docs.update(nd.get("governing_docs", []))
    for i1 in list(importers_1):
        nd = files_map.get(i1, {})
        for i2 in nd.get("imported_by", []):
            if i2 not in seed_files and i2 not in importers_1:
                importers_2.add(i2)
        tests.update(nd.get("tested_by", []))
        docs.update(nd.get("governing_docs", []))

    mig_set: set[str] = set()
    for v in list(matched_tables.values()) + list(matched_rpcs.values()) + list(matched_views.values()):
        if v.get("file"):
            mig_set.add(v["file"])
        for sf in v.get("sql_files") or []:
            if sf:
                mig_set.add(sf)
    migrations = sorted(mig_set)

    policies = [
        {"table": tk, **p}
        for tk, tv in matched_tables.items()
        for p in tv.get("policies", [])
    ]
    triggers = [
        {"table": tk, **tr}
        for tk, tv in matched_tables.items()
        for tr in tv.get("triggers", [])
    ]

    route_keys = {(r.get("file"), r.get("route")) for r in impacted_routes + transitive_routes + via_rpc_routes}
    if isinstance(routes, _IndexedRoutes):
        routes = routes.for_files(f for f, _ in route_keys if f)
    linked = [r for r in routes if (r.get("file"), r.get("route")) in route_keys]
    found = bool(matched_tables or matched_views or matched_rpcs or impacted_routes or impacted_actions or (q_rel in files_map))
    return {
        "ok": found,
        **({"views": matched_views} if matched_views else {}),
        "incomplete": bool(graph.get("incomplete")),
        "repo": graph["repo"],
        "query": query,
        "migrations": migrations,
        "tables": {
            k: {
                "rls_enabled": bool(v.get("rls_enabled")),
                "force_rls": bool(v.get("force_rls", v.get("rls_forced", False))),
                "rls_uncertain": bool(v.get("rls_uncertain", False)),
                "rls_forced_uncertain": bool(v.get("rls_forced_uncertain", False)),
                "file": v.get("file", ""),
                "policy_count": len(v.get("policies", [])),
                "trigger_count": len(v.get("triggers", [])),
                **({"foreign_keys": v["foreign_keys"]} if v.get("foreign_keys") else {}),
                **({"referenced_by_fks": v["referenced_by_fks"]} if v.get("referenced_by_fks") else {}),
                **({"referenced_by_rpcs": v["referenced_by_rpcs"]} if v.get("referenced_by_rpcs") else {}),
                **({"referenced_by_views": v["referenced_by_views"]} if v.get("referenced_by_views") else {}),
                **({"trigger_touches_tables": v["trigger_touches_tables"]} if v.get("trigger_touches_tables") else {}),
            }
            for k, v in matched_tables.items()
        },
        "rls_policies": policies[:30],
        "triggers": triggers[:20],
        "rpcs": {
            k: {
                "name": v.get("name"),
                "security": v.get("security"),
                "file": v.get("file", ""),
                "line": v.get("line", 0),
                "overloads": v.get("overloads", 1),
                **({"referenced_tables": v["referenced_tables"]} if v.get("referenced_tables") else {}),
                **({"referenced_rpcs": v["referenced_rpcs"]} if v.get("referenced_rpcs") else {}),
                **({"called_by_rpcs": v["called_by_rpcs"]} if v.get("called_by_rpcs") else {}),
            }
            for k, v in matched_rpcs.items()
        },
        "api_routes": impacted_routes,
        "transitive_api_routes": transitive_routes,
        "via_rpc_api_routes": via_rpc_routes,
        "ui_callers": sorted({
            uc
            for rt in linked
            for uc in (rt.get("ui_callers") or [])
        })[:60],
        "cron_callers": sorted(
            {
                (str(cc.get("path", "")), str(cc.get("source", "")), str(cc.get("schedule", ""))): cc
                for rt in linked
                for cc in (rt.get("cron_callers") or [])
            }.values(),
            key=lambda x: (str(x.get("path", "")), str(x.get("source", "")), str(x.get("schedule", ""))),
        )[:30],
        "service_files": sorted(service_files_set),
        "server_actions": impacted_actions,
        "ambiguous_routes": ambiguous_routes,
        "service_role_routes": [r["route"] for r in impacted_routes + impacted_actions if r["uses_service_role"]],
        "importers_1hop": sorted(importers_1),
        "importers_2hop": sorted(importers_2),
        "tests": sorted(tests),
        "governing_docs": sorted(docs),
    }


# --- END DEFER ---
# --- DEFER: _70_changes ---
def _build_staged_snapshot_graph(root_res: Path, snap_dir: Path) -> tuple[dict | None, str | None]:
    """Materialize the exact Git index snapshot into a private temp dir and build its repo-graph.

    Ensures `--staged` queries reflect exact staged blob contents rather than unstaged working-tree edits.
    """
    if not (root_res / ".git").exists():
        return None, "not a git repository"
    genv = _sanitized_git_env()
    try:
        r_ls = subprocess.run(
            _git_cmd(root_res, ["ls-files", "--stage", "-z"]),
            capture_output=True,
            env=genv,
            timeout=15,
        )
        if r_ls.returncode != 0:
            return None, f"git ls-files --stage failed rc={r_ls.returncode}"
        selected = []
        for ent in r_ls.stdout.split(b"\x00"):
            if not ent or b"\t" not in ent:
                continue
            meta_b, path_b = ent.split(b"\t", 1)
            rel = os.fsdecode(path_b).replace("\\", "/")
            parts = meta_b.decode("ascii", errors="replace").split()
            if _match_cleanroom(rel):
                if not parts or parts[0] not in ("100644", "100755"):
                    _refuse("unsafe staged clean-room entry")
                _passive_tracked_path(root_res, rel)
                continue
            selected.append(path_b + b"\x00")
            if parts and parts[0] == "120000" and len(parts) >= 2:
                r_cat = subprocess.run(
                    _git_cmd(root_res, ["cat-file", "blob", parts[1]]),
                    capture_output=True,
                    env=genv,
                    timeout=5,
                )
                if r_cat.returncode == 0:
                    tgt = r_cat.stdout.decode("utf-8", errors="replace").strip()
                    if _match_cleanroom(tgt):
                        _refuse(f"staged symlink {rel!r} points to clean-room path")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"git index inspection failed: {exc}"

    repo_label = _repo_name(root_res)
    try:
        r_co = subprocess.run(
            _git_cmd(root_res, ["checkout-index", "--stdin", "-z", "--force", "--ignore-skip-worktree-bits", f"--prefix={snap_dir}/"]),
            input=b"".join(selected),
            capture_output=True,
            env=genv,
            timeout=60,
        )
        if r_co.returncode != 0:
            return None, f"git checkout-index failed: {r_co.stderr.decode('utf-8', errors='replace').strip()[:160]}"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"git checkout-index error: {exc}"
    g_snap, _ = build_repo_graph(snap_dir, no_cache=True, use_live_cache=False, repo_name_override=repo_label)
    return g_snap, None


FILES_FROM_MAX_BYTES = 16 * 1024 * 1024


def _checked_changed_path(root_res: Path, rel: str, label: str, *, nul_delimited: bool = False) -> str:
    if _match_cleanroom(rel):
        _refuse(f"{label} matched clean-room token")
    rel = re.sub(r"^(?:\./)+", "", rel.replace("\\", "/"))
    norm = _validate_rel_spec(rel, allow_edge_whitespace=nul_delimited)
    if norm is None:
        _refuse(f"invalid path in {label}")
    # Deleted files need not exist. Check existing symlink targets for the boundary.
    _check_contained_path(root_res, norm, allow_missing=True, allow_edge_whitespace=nul_delimited)
    return norm


def _read_changed_files(root_res: Path, source: str) -> list[str]:
    """Accept git diff -z output (including embedded newlines) or one path per line."""
    if source == "-":
        try:
            raw = sys.stdin.buffer.read(FILES_FROM_MAX_BYTES + 1)
        except OSError as exc:
            _refuse(f"--files-from stdin read failed: {exc}")
        if len(raw) > FILES_FROM_MAX_BYTES:
            _refuse(f"--files-from stdin exceeds {FILES_FROM_MAX_BYTES} byte cap")
    else:
        raw, err = _safe_read_external_bytes(Path(source), "--files-from", FILES_FROM_MAX_BYTES)
        if raw is None:
            _refuse(err or "invalid --files-from path")
    delim = b"\x00" if b"\x00" in raw else b"\n"
    records = raw.split(delim)
    if not records[-1]:
        records.pop()  # Empty git diff or one final delimiter, never an empty record.
    changed: list[str] = []
    for i, entry in enumerate(records, 1):
        if delim == b"\n":
            entry = entry.removesuffix(b"\r")
        changed.append(_checked_changed_path(
            root_res, os.fsdecode(entry), f"--files-from entry {i}", nul_delimited=delim == b"\x00"
        ))
    return changed


def _git_changed_files(
    root_res: Path, base_ref: str = "origin/main", staged: bool = False, include_worktree_status: bool = True,
    state: _GitState | None = None, *, verified_repo: bool = False,
) -> tuple[list[str], str | None]:
    if not (root_res / ".git").exists():
        return [], "not a git repository"
    if not staged and (not base_ref or base_ref.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._/~^@-]+", base_ref)):
        return [], f"invalid base ref: {base_ref!r}"
    genv = _sanitized_git_env()
    genv["LC_ALL"] = "C"  # Match Git's merge-base diagnostics independently of the host locale.
    changed: set[str] = set()
    diff_args = ["diff", "--no-renames", "--name-only", "-z"]
    try:
        revs = ["--cached"] if staged else [f"{base_ref}...HEAD"]
        r = subprocess.run(
            _git_cmd(root_res, diff_args + revs),
            capture_output=True,
            env=genv,
            timeout=15,
        )
        if r.returncode and not staged and re.search(
            rb"no merge[- ]base|no common ancestor|invalid symmetric difference|shallow (?:clone|repository|history|file)",
            r.stderr, re.I,
        ):
            r = subprocess.run(
                _git_cmd(root_res, diff_args + [f"{base_ref}..HEAD"]),
                capture_output=True,
                env=genv,
                timeout=15,
            )
        if r.returncode:
            return [], f"git diff failed rc={r.returncode}: {r.stderr.decode('utf-8', errors='replace').strip()[:160]}"
        for raw in r.stdout.split(b"\x00"):
            if not raw:
                continue
            rel = os.fsdecode(raw).replace("\\", "/")
            if _match_cleanroom(rel):
                if not verified_repo:
                    _refuse("git diff path matched clean-room token")
                _passive_tracked_path(root_res, rel)
                continue
            changed.add(rel)
        if not staged and include_worktree_status:
            if state is not None:
                changes = state.changes
            else:
                r2 = subprocess.run(
                    _git_cmd(root_res, ["-c", "core.trustctime=true", "status", "--porcelain=v1", "-z", "-uall"]),
                    capture_output=True, env=genv, timeout=15,
                )
                if r2.returncode != 0:
                    return [], f"git status failed rc={r2.returncode}: {r2.stderr.decode('utf-8', errors='replace').strip()[:160]}"
                changes = list(_status_records(r2.stdout))
            for xy, rel, old in changes:
                # Status can collapse the deletion side of a rename. Retain
                # visible sources even if the destination is passively pruned.
                if old and "R" in xy and not _match_cleanroom(old):
                    changed.add(old.replace("\\", "/"))
                if _match_cleanroom(rel) or (old and _match_cleanroom(old)):
                    if not verified_repo or xy in ("??", "!!") or "T" in xy:
                        _refuse("git status path matched clean-room token")
                    if old:
                        _passive_tracked_path(root_res, old)
                    if _passive_tracked_path(root_res, rel):
                        continue
                changed.add(rel.replace("\\", "/"))
    except ValueError as exc:
        return [], str(exc)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], str(exc)
    return sorted(changed), None


# --- END DEFER ---
def _markdown_text(text: str) -> str:
    """Escape undecodable filesystem characters consistently for display, write and check."""
    return text.encode("utf-8", errors="backslashreplace").decode("utf-8")


# --- DEFER: _70_diff ---
def _suggest_hz_test_command(tests: list[str], stacks: list[str], root_res: Path | None = None) -> str | None:
    return _group_tests_by_runner(tests, stacks, root_res)[1]


def _query_diff_impact(
    graph: dict,
    changed_files: list[str],
    max_routes: int | None = 80,
    max_tests: int | None = 60,
    *,
    root_res: Path | None = None,
    review: bool = True,
    review_args: argparse.Namespace | None = None,
) -> dict:
    """Compute exact blast radius, risk flags, governing docs, and minimal test set for a diff."""
    files_map = graph["nodes"]["files"]
    routes = graph["nodes"]["routes"]
    sql_rpcs = graph["nodes"]["sql_rpcs"]
    sql_tables = graph["nodes"]["sql_tables"]
    hub_files = {h["file"] for h in graph.get("hubs", [])[:10]}

    norm_changed = [re.sub(r"^(?:\./)+", "", f.replace("\\", "/")) for f in changed_files if f]
    changed_details: list[dict] = []
    importers_1: set[str] = set()
    importers_2: set[str] = set()
    impacted_table_keys: set[str] = set()
    impacted_rpc_keys: set[str] = set()
    docs_set: set[str] = set()
    tests_set: set[str] = set()
    risk_flags: set[str] = set()
    changed_set = set(norm_changed)

    for cf in norm_changed:
        nd = files_map.get(cf, {})
        kind = nd.get("kind") or _classify_file_kind(cf)
        if kind == "workflow" or cf.startswith(".github/workflows/"):
            risk_flags.add("workflow_change")
        if kind == "sql-migration" or cf.endswith(".sql"):
            risk_flags.add("migration_change")
            if isinstance(sql_tables, _IndexedRecords):
                impacted_table_keys.update(sql_tables.for_file(cf))
                impacted_rpc_keys.update(sql_rpcs.for_file(cf))
            else:
                for tk, tv in sql_tables.items():
                    if tv.get("file") == cf or cf in (tv.get("sql_files") or []):
                        impacted_table_keys.add(tk)
                for rk, rv in sql_rpcs.items():
                    if rv.get("file") == cf or any(cf in (rv.get(k) or []) for k in ("sql_files", "touched_files", "grant_files")):
                        impacted_rpc_keys.add(rk)
        if cf in hub_files:
            risk_flags.add("shared_core_hub")
        if _is_test_file(cf):
            tests_set.add(cf)
        for tk in nd.get("sql_tables", []):
            impacted_table_keys.add(tk)
        for rk in nd.get("sql_rpcs", []):
            impacted_rpc_keys.add(rk)
        importers_1.update(x for x in nd.get("imported_by", []) if x not in changed_set)
        tests_set.update(nd.get("tested_by", []))
        docs_set.update(nd.get("governing_docs", []))
        changed_details.append({
            "file": cf,
            "kind": kind,
            "lang": nd.get("lang", ""),
            "exports": nd.get("exports", [])[:12],
            "sql_tables": nd.get("sql_tables", []),
            "sql_rpcs": nd.get("sql_rpcs", []),
            "governing_docs": nd.get("governing_docs", []),
        })

    for f1 in list(importers_1):
        nd = files_map.get(f1, {})
        tests_set.update(nd.get("tested_by", []))
        docs_set.update(nd.get("governing_docs", []))
        for f2 in nd.get("imported_by", []):
            if f2 not in changed_set and f2 not in importers_1:
                importers_2.add(f2)

    for f2 in list(importers_2):
        nd = files_map.get(f2, {})
        tests_set.update(nd.get("tested_by", []))

    # Collect impacted routes/actions from changed files, 1-2 hop importers, and impacted SQL tables/RPCs
    impacted_routes: list[dict] = []
    impacted_actions: list[dict] = []
    seen_rt: set[tuple[str, str]] = set()
    via_rpcs: dict[tuple[str, str], set[str]] = collections.defaultdict(set)

    def _add_route(rt: dict) -> None:
        key = (rt.get("file", ""), rt.get("route", ""))
        # Direct file/import matches usually arrive before SQL callers. Retain
        # every distinct entry RPC while counting each route only once.
        if rt.get("via_rpc"):
            via_rpcs[key].add(rt["via_rpc"])
        if key in seen_rt:
            return
        seen_rt.add(key)
        rec = {
            "route": rt.get("route"),
            **({"kind": rt["kind"]} if rt.get("kind") in SURFACE_ROUTE_KINDS else {}),
            **({"handler_files": rt["handler_files"]} if rt.get("handler_files") else {}),
            "file": rt.get("file"),
            "methods": rt.get("methods", []),
            "auth_class": rt.get("auth_class"),
            "uses_service_role": bool(rt.get("uses_service_role")),
            "has_unguarded_method": bool(rt.get("has_unguarded_method")),
            **({"unguarded_methods": rt["unguarded_methods"]} if rt.get("unguarded_methods") else {}),
        }
        if rec["uses_service_role"]:
            risk_flags.add("service_role_route")
        if rec["auth_class"] == "public-or-unclassified" and rt.get("kind") != "mcp-tool":
            risk_flags.add("unclassified_route")
        if rec["has_unguarded_method"]:
            risk_flags.add("unguarded_method_route")
        if rt.get("kind") == "server-action":
            impacted_actions.append(rec)
        else:
            impacted_routes.append(rec)
        rf = rt.get("file", "")
        if rf in files_map:
            tests_set.update(files_map[rf].get("tested_by", []))
            docs_set.update(files_map[rf].get("governing_docs", []))

    hits = changed_set | importers_1 | importers_2
    candidates = routes.for_files(hits, handlers=True) if isinstance(routes, _IndexedRoutes) else routes
    route_by_file: dict[str, list[dict]] = collections.defaultdict(list)
    for rt in candidates:
        rf = rt.get("file", "")
        if rf:
            route_by_file[rf].append(rt)
        for hf in rt.get("handler_files") or []:
            if hf and hf != rf:
                route_by_file[hf].append(rt)

    for f_hit in sorted(hits):
        for rt in route_by_file.get(f_hit, []):
            _add_route(rt)
            for tn in rt.get("tables", []):
                dt, _ = _resolve_sql_table_ref(tn, sql_tables)
                impacted_table_keys.update(dt)
            for rn in rt.get("rpcs", []):
                dr, _ = _resolve_sql_rpc_ref(rn, sql_rpcs)
                impacted_rpc_keys.update(dr)
            for tk in rt.get("transitive_tables", []):
                impacted_table_keys.add(tk)
            for rk in rt.get("transitive_rpcs", []):
                impacted_rpc_keys.add(rk)

    # Forward SQL-to-SQL closure: expand any impacted entry RPC into its callee RPCs & referenced tables
    seen_fw_rpc: set[str] = set(impacted_rpc_keys)
    q_fw_rpc: collections.deque[tuple[str, int]] = collections.deque((rk0, 0) for rk0 in sorted(impacted_rpc_keys))
    while q_fw_rpc:
        cur_rk, d_fw = q_fw_rpc.popleft()
        rv_fw = sql_rpcs.get(cur_rk)
        if not rv_fw:
            continue
        for tk_fw in rv_fw.get("referenced_tables") or []:
            if tk_fw in sql_tables:
                impacted_table_keys.add(tk_fw)
        if d_fw >= 6:
            continue
        for nxt_rk in rv_fw.get("referenced_rpcs") or []:
            if nxt_rk in sql_rpcs and nxt_rk not in seen_fw_rpc:
                seen_fw_rpc.add(nxt_rk)
                impacted_rpc_keys.add(nxt_rk)
                q_fw_rpc.append((nxt_rk, d_fw + 1))

    for tk in sorted(impacted_table_keys):
        tv = sql_tables.get(tk)
        if not tv:
            continue
        if _rls_disabled(tv):
            risk_flags.add("rls_disabled_table")
        for rc in tv.get("route_callers", []) + tv.get("transitive_route_callers", []) + tv.get("rpc_route_callers", []):
            _add_route(rc)

    for rk in sorted(impacted_rpc_keys):
        rv = sql_rpcs.get(rk)
        if not rv:
            continue
        if str(rv.get("security", "")).upper() == "DEFINER":
            risk_flags.add("security_definer_rpc")
        for rc in rv.get("route_callers", []) + rv.get("transitive_route_callers", []) + rv.get("rpc_route_callers", []):
            _add_route(rc)

    via_rpc_routes: list[dict] = []
    all_impacted_routes = impacted_routes
    routes_truncated = max_routes is not None and len(impacted_routes) > max_routes
    if max_routes is not None:
        impacted_routes = impacted_routes[:max_routes]
        impacted_actions = impacted_actions[:40]
    for records in (impacted_routes, impacted_actions):
        for rec in records:
            hops = sorted(via_rpcs.get((rec["file"], rec["route"]), ()))
            if not hops:
                continue
            if records is impacted_routes:
                via_rpc_routes.extend({**rec, "kind": "api-route", "via_rpc": hop} for hop in hops)
            rec["via_rpc"] = hops[0]
            if len(hops) > 1:
                rec["via_rpcs"] = hops

    tests_sorted = _expand_runnable_tests(tests_set, graph["nodes"]["files"])
    untested_changed = sorted(
        cf
        for cf in norm_changed
        if cf in files_map
        and not _is_test_file(cf)
        and not _is_nonprod_fixture_file(cf)
        and files_map[cf].get("kind") not in ("doc", "config", "workflow", "sql-migration")
        and not _expand_runnable_tests(set(files_map[cf].get("tested_by") or ()), files_map)
    )
    touched_cycles = [
        c for c in (graph.get("cycles") or []) if any(f in changed_set for f in c)
    ]
    if touched_cycles:
        risk_flags.add("runtime_cycle_touched")

    if isinstance(routes, _IndexedRoutes):
        routes = routes.for_files(f for f, _ in seen_rt if f)
    result = {
        "ok": True,
        "repo": graph["repo"],
        "incomplete": bool(graph.get("incomplete")),
        "changed_count": len(norm_changed),
        "untested_changed_count": len(untested_changed),
        "untested_changed_files": untested_changed[:30],
        "touched_runtime_cycle_count": len(touched_cycles),
        "touched_runtime_cycles": touched_cycles[:10],
        "changed_files": changed_details,
        "impacted_files_1hop": sorted(importers_1)[:80],
        "impacted_files_2hop": sorted(importers_2)[:80],
        "impacted_routes": impacted_routes,
        "impacted_routes_truncated": routes_truncated,
        "via_rpc_api_routes": via_rpc_routes,
        "impacted_ui_callers": sorted({
            uc
            for rt in routes
            if (rt.get("file"), rt.get("route")) in seen_rt
            for uc in (rt.get("ui_callers") or [])
        })[:40],
        "impacted_cron_callers": sorted(
            {
                (str(cc.get("path", "")), str(cc.get("source", "")), str(cc.get("schedule", ""))): cc
                for rt in routes
                if (rt.get("file"), rt.get("route")) in seen_rt
                for cc in (rt.get("cron_callers") or [])
            }.values(),
            key=lambda x: (str(x.get("path", "")), str(x.get("source", "")), str(x.get("schedule", ""))),
        )[:20],
        "impacted_actions": impacted_actions,
        "impacted_tables": {
            tk: {
                "rls_enabled": bool(sql_tables[tk].get("rls_enabled")),
                "force_rls": bool(sql_tables[tk].get("force_rls", False)),
                "policy_count": len(sql_tables[tk].get("policies", [])),
                "file": sql_tables[tk].get("file", ""),
            }
            for tk in sorted(impacted_table_keys)
            if tk in sql_tables
        },
        "impacted_rpcs": {
            rk: {
                "name": sql_rpcs[rk].get("name"),
                "security": sql_rpcs[rk].get("security"),
                "file": sql_rpcs[rk].get("file", ""),
            }
            for rk in sorted(impacted_rpc_keys)
            if rk in sql_rpcs
        },
        "risk_flags": sorted(risk_flags),
        "governing_docs": sorted(docs_set)[:20],
        "affected_tests": tests_sorted[:max_tests],
        "affected_tests_truncated": max_tests is not None and len(tests_sorted) > max_tests,
        "affected_test_count": len(tests_sorted),
        "hz_test_command": _suggest_hz_test_command(tests_sorted, graph.get("stacks", []), root_res),
    }
    if getattr(review_args, "fleet_data", None):
        result.update(_context_peers(graph, review_args.fleet_data, changed_set | importers_1 | importers_2,
                                     all_impacted_routes, impacted_table_keys))
    if review:
        _load_section("_65_invariants")
        report = _invariant_report(graph, root_res, review_args, result, all_impacted_routes)
        result["invariant_errors"] = report["errors"]
        result["invariants"] = {
            "errors": report["errors"], "warnings": report["warnings"], "suppressed": len(report["suppressed"]),
            "by_rule": dict(sorted(collections.Counter(r["rule"] for r in report["findings"]).items())),
        }
        if "impacted_package_consumers" in report:
            result["impacted_package_consumers"] = report["impacted_package_consumers"]
        for field in ("review_tier", "review_tier_code", "requires_two_family", "min_non_author_families", "protected_labels",
                      "standing_policy_refs", "review_reasons"):
            result[field] = report[field]
    return result


def _render_diff_impact_markdown(res: dict) -> str:
    """Render compact, bounded Markdown PR diff-impact briefing suitable for $GITHUB_STEP_SUMMARY."""
    lines: list[str] = []
    repo = res.get("repo", "repo")
    lines.append(f"### Repo Map Diff Impact (`{repo}`)")
    lines.append("")
    flags = res.get("risk_flags") or []
    routes = res.get("impacted_routes") or []
    tables = res.get("impacted_tables") or {}
    rpcs = res.get("impacted_rpcs") or {}
    untested = res.get("untested_changed_files") or []
    cycles = res.get("touched_runtime_cycles") or []
    lines.append("| Signal | Value |")
    lines.append("|---|---|")
    lines.append(f"| Changed files | `{res.get('changed_count', 0)}` |")
    if "review_tier" in res:
        badge = " **2-family review REQUIRED**" if res["requires_two_family"] else ""
        lines.append(f"| Review tier (`review_tier`) | `{res['review_tier_code']}` · `{res['review_tier']}`{badge} |")
        lines.append(f"| Requires two families | {'yes' if res['requires_two_family'] else 'no'} |")
        lines.append(f"| Minimum non-author families | {res['min_non_author_families']} |")
        for label, key in (("Protected labels", "protected_labels"), ("Review reasons", "review_reasons"),
                           ("Standing policy", "standing_policy_refs")):
            values = ", ".join(f"`{value}`" for value in res[key])
            lines.append(f"| {label} | {values or 'none'} |")
        counts = res["invariants"]
        rules = ", ".join(f"`{rule}` ({n})" for rule, n in counts["by_rule"].items())
        errors = "error" if counts["errors"] == 1 else "errors"
        warnings = "warning" if counts["warnings"] == 1 else "warnings"
        lines.append(f"| Invariants | {counts['errors']} {errors} · {counts['warnings']} {warnings} · "
                     f"{counts['suppressed']} allowed{' · ' + rules if rules else ''} |")
        lines.append("| Policy | `STANDING-AUTHORIZATIONS-ACTIVE.md` |")
    lines.append(f"| Risk flags | {', '.join(f'`{f}`' for f in flags) if flags else '`none`'} |")
    lines.append(f"| Impacted API routes | `{len(routes)}` |")
    lines.append(f"| Impacted SQL tables / RPCs | `{len(tables)}` tables / `{len(rpcs)}` RPCs |")
    lines.append(f"| Untested changed source files | `{res.get('untested_changed_count', len(untested))}` |")
    lines.append(f"| Touched runtime cycles | `{res.get('touched_runtime_cycle_count', len(cycles))}` |")
    lines.append(f"| Affected tests | `{res.get('affected_test_count', 0)}` |")
    if res.get("xrepo_callers") or res.get("xrepo_providers"):
        lines.append("")
        lines.extend(_peer_lines(res))

    def _rpc_note(record: dict) -> str:
        if not record.get("via_rpc"):
            return ""
        hops = record.get("via_rpcs") or [record["via_rpc"]]
        extra = f" (+{len(hops) - 5} more)" if len(hops) > 5 else ""
        return " · via_rpc " + ", ".join(f"`{hop}`" for hop in hops[:5]) + extra

    if res.get("impacted_package_consumers"):
        lines.extend(["", "**Affected package imports (up to 20)**"])
        for row in res["impacted_package_consumers"][:20]:
            lines.append(f"- `{row['repo']}/{row['file']}` · `{row['subpath']}` · `{row['symbol']}`")
    if routes:
        lines.append("")
        lines.append("**Touched API Routes (up to 15):**")
        for r in routes[:15]:
            sr = " · `service_role`" if r.get("uses_service_role") else ""
            ug = " · `UNGUARDED_METHOD`" if r.get("has_unguarded_method") else ""
            lines.append(f"- `{r.get('route')}` (`{r.get('auth_class')}`{sr}{ug}) — `{r.get('file')}`{_rpc_note(r)}")
    actions = [a for a in res.get("impacted_actions", []) if a.get("via_rpc")]
    if actions:
        lines.extend(["", "**Server actions reached through RPCs (up to 15):**"])
        for a in actions[:15]:
            lines.append(f"- `{a['file']}`{_rpc_note(a)}")
    ui_callers = res.get("impacted_ui_callers") or []
    cron_callers = res.get("impacted_cron_callers") or []
    if ui_callers:
        lines.append("")
        lines.append(f"**Impacted UI/Client Callers (up to 15 of {len(ui_callers)}):**")
        for uc in ui_callers[:15]:
            lines.append(f"- `{uc}`")
    if cron_callers:
        lines.append("")
        lines.append("**Impacted Cron/Scheduled Callers (up to 10):**")
        for cc in cron_callers[:10]:
            sched = f" (`{cc.get('schedule')}`)" if cc.get("schedule") else ""
            lines.append(f"- `{cc.get('path')}` ← `{cc.get('source')}`{sched}")
    if tables:
        lines.append("")
        lines.append("**Impacted SQL Tables (up to 15):**")
        for tk, tv in list(tables.items())[:15]:
            lines.append(f"- `{tk}` (`rls={tv.get('rls_enabled')}`)")
    if rpcs:
        lines.append("")
        lines.append("**Impacted SQL RPCs (up to 15):**")
        for rk, rv in list(rpcs.items())[:15]:
            lines.append(f"- `{rk}` (`{rv.get('security')}`)")
    if untested:
        lines.append("")
        lines.append("**Untested Changed Files (up to 10):** " + ", ".join(f"`{u}`" for u in untested[:10]))
    if cycles:
        lines.append("")
        lines.append("**Touched Runtime Cycles:**")
        for cy in cycles[:5]:
            lines.append("- " + " -> ".join(f"`{f}`" for f in cy))
    if res.get("hz_test_command"):
        lines.append("")
        lines.append(f"**Suggested verify command:** `{res['hz_test_command']}`")
    lines.append("")
    return _markdown_text("\n".join(lines))


def _append_step_summary_safe(summary_path: Path, markdown: str) -> None:
    """Safely append Markdown to a regular non-symlink summary file (e.g. $GITHUB_STEP_SUMMARY)."""
    _check_path_cleanroom(str(summary_path), "step_summary")
    if ".." in summary_path.parts:
        _refuse(f"step-summary path contains parent traversal: {summary_path}")
    parent_fd = _open_dir_fd_no_symlink(summary_path.parent, create=False)
    if parent_fd is None:
        _refuse(f"step-summary parent directory missing or symlinked: {summary_path.parent}")
    try:
        o_flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(summary_path.name, o_flags, 0o644, dir_fd=parent_fd)
        except OSError as exc:
            _refuse(f"step-summary target refused ({exc})")
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                _refuse(f"step-summary target is not a regular file: {summary_path}")
            os.write(fd, markdown.encode("utf-8"))
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


# --- END DEFER ---
# --- DEFER: _70_health ---
def _compute_repo_health(graph: dict) -> dict:
    """Compute actionable repository architecture, auth, SQL, cycle, and test-coverage health scorecard."""
    nodes = graph.get("nodes") or {}
    files = nodes.get("files") or {}
    routes = nodes.get("routes") or []
    tables = nodes.get("sql_tables") or {}
    rpcs = nodes.get("sql_rpcs") or {}
    views = nodes.get("sql_views") or {}
    stats = graph.get("stats") or {}

    auth_dist: dict[str, int] = {}
    unclassified_routes: list[dict] = []
    partial_unguarded_routes: list[dict] = []
    untested_routes: list[str] = []
    per_file = collections.Counter(r.get("file") for r in routes if r.get("kind") in HTTP_ROUTE_KINDS)
    for rt in routes:
        ac = str(rt.get("auth_class") or "public-or-unclassified")
        auth_dist[ac] = auth_dist.get(ac, 0) + 1
        rf = str(rt.get("file") or "")
        if ac == "public-or-unclassified" and rt.get("kind") != "mcp-tool":
            unclassified_routes.append({"route": rt.get("route"), "file": rf, "methods": rt.get("methods", [])})
        if rt.get("has_unguarded_method"):
            partial_unguarded_routes.append({
                "route": rt.get("route"),
                "file": rf,
                "unguarded_methods": rt.get("unguarded_methods", []),
            })
        if rt.get("kind") in HTTP_ROUTE_KINDS and rf and not rt.get("tested_by"):
            if per_file[rf] != 1 or not files.get(rf, {}).get("tested_by"):
                untested_routes.append(rf)

    total_routes = len(routes)
    classified_routes = total_routes - len(unclassified_routes)
    auth_pct = round(classified_routes * 100.0 / total_routes, 1) if total_routes else None

    hubs = graph.get("hubs") or []
    untested_top15_hubs = [
        {"file": h.get("file"), "in_degree": h.get("in_degree", 0), "pagerank": h.get("pagerank", 0)}
        for h in hubs[:15]
        if h.get("file") and not (files.get(h["file"], {}).get("tested_by") or [])
    ]

    api_route_count = sum(1 for rt in routes if rt.get("kind") in HTTP_ROUTE_KINDS)
    tested_files = sum(1 for fv in files.values() if fv.get("tested_by"))
    gov_files = sum(1 for fv in files.values() if fv.get("governing_docs"))
    gov_pct = round(gov_files * 100.0 / len(files), 1) if files else 100.0

    # Dead-SQL candidates AFTER direct + transitive + via_rpc + RPC/view/service_files lineage
    system_schemas = ("auth.", "storage.", "realtime.", "supabase_functions.", "extensions.", "vault.", "pgsodium.")
    tables_route_linked = 0
    tables_via_rpc_linked = 0
    zero_caller_tables: list[str] = []
    for tk, tv in sorted(tables.items()):
        has_route = bool(tv.get("route_callers") or tv.get("transitive_route_callers") or tv.get("rpc_route_callers"))
        if has_route:
            tables_route_linked += 1
        if tv.get("rpc_route_callers"):
            tables_via_rpc_linked += 1
        has_any = (
            has_route
            or bool(tv.get("service_files"))
            or bool(tv.get("referenced_by_rpcs"))
            or bool(tv.get("referenced_by_views"))
        )
        if not has_any and not tk.startswith(system_schemas):
            zero_caller_tables.append(tk)

    trigger_fn_sn: set[tuple[str, str]] = set()
    for _tk, tv in tables.items():
        tsch = str(tv.get("schema", "public"))
        for trig in tv.get("triggers") or []:
            fref = str(trig.get("function") or "").strip().split("(")[0].strip()
            if not fref:
                continue
            if "." in fref:
                fs, fn = [p.strip('"').lower() for p in fref.split(".", 1)]
            else:
                fs, fn = tsch.lower(), fref.strip('"').lower()
            trigger_fn_sn.add((fs, fn))
            if "." not in fref:
                trigger_fn_sn.add(("public", fn))

    rpcs_linked = 0
    zero_caller_rpcs: list[str] = []
    for rk, rv in sorted(rpcs.items()):
        rsn = (str(rv.get("schema", "public")).lower(), str(rv.get("name", "")).lower())
        has_any = bool(
            rv.get("route_callers")
            or rv.get("transitive_route_callers")
            or rv.get("rpc_route_callers")
            or rv.get("called_by_rpcs")
            or rv.get("service_files")
            or rsn in trigger_fn_sn
        )
        if has_any:
            rpcs_linked += 1
        elif not rk.startswith(system_schemas):
            zero_caller_rpcs.append(rk)

    runtime_cycles = graph.get("cycles") or []
    type_cycles = graph.get("type_cycles") or []

    return {
        "ok": True,
        "incomplete": bool(graph.get("incomplete")),
        "repo": graph.get("repo"),
        "tool_version": graph.get("tool_version", VERSION),
        "ts_parser": stats.get("ts_parser", "none"),
        "auth": {
            "total": total_routes,
            "classified": classified_routes,
            "pct": auth_pct,
            "by_class": dict(sorted(auth_dist.items())),
            "unclassified_count": len(unclassified_routes),
            "unclassified_routes": unclassified_routes[:30],
            "partial_unguarded_count": len(partial_unguarded_routes),
            "partial_unguarded_routes": partial_unguarded_routes[:20],
        },
        "tests": {
            "indexed_files": len(files),
            "tested_files": tested_files,
            "api_routes_total": api_route_count,
            "api_routes_untested": len(untested_routes),
            "api_routes_untested_sample": sorted(untested_routes)[:25],
            "top15_untested_hubs": untested_top15_hubs,
        },
        "cycles": {
            "runtime_count": int(stats.get("cycles", len(runtime_cycles))),
            "type_only_count": int(stats.get("type_cycles", len(type_cycles))),
            "runtime_cycles": runtime_cycles[:20],
        },
        "sql": {
            "tables_total": len(tables),
            "tables_route_linked": tables_route_linked,
            "tables_via_rpc_linked": tables_via_rpc_linked,
            "tables_zero_callers": len(zero_caller_tables),
            "tables_zero_callers_sample": zero_caller_tables[:25],
            "rpcs_total": len(rpcs),
            "rpcs_linked": rpcs_linked,
            "rpcs_zero_callers": len(zero_caller_rpcs),
            "rpcs_zero_callers_sample": zero_caller_rpcs[:25],
            "views_total": len(views),
        },
        "top_half": {
            "total_routes": api_route_count,
            "ui_linked_routes": sum(1 for rt in routes if rt.get("kind") in HTTP_ROUTE_KINDS and rt.get("ui_callers")),
            "cron_linked_routes": sum(1 for rt in routes if rt.get("kind") in HTTP_ROUTE_KINDS and rt.get("cron_callers")),
            "linked_routes": sum(1 for rt in routes if rt.get("kind") in HTTP_ROUTE_KINDS and (rt.get("ui_callers") or rt.get("cron_callers"))),
            "linked_pct": round(
                100.0
                * sum(1 for rt in routes if rt.get("kind") in HTTP_ROUTE_KINDS and (rt.get("ui_callers") or rt.get("cron_callers")))
                / api_route_count,
                1,
            )
            if api_route_count
            else 100.0,
        },
        "docs": {
            "governing_docs_pct": gov_pct,
            "tracked_files": stats.get("tracked_files", 0),
        },
        **({"design_catalog": graph["design_catalog"]} if graph.get("design_catalog") else {}),
    }


# --- END DEFER ---
# --- DEFER: _70_reports ---
_load_section("_00_source")


def _build_brief(
    graph: dict,
    targets: list[str],
    *,
    diff_files: list[str] | None = None,
    max_tokens: int = 1500,
    root_res: Path | None = None,
) -> tuple[dict, str]:
    """Build a compact, token-budgeted agent orientation packet."""
    stats = graph.get("stats", {})
    top_hubs = [
        {"file": h["file"], "in": h["in_degree"], "out": h["out_degree"], "exports": h.get("exports", [])[:4]}
        for h in graph.get("hubs", [])[:6]
    ]
    payload: dict = {
        "ok": True,
        "repo": graph["repo"],
        "tool_version": graph.get("tool_version", VERSION),
        "stacks": graph.get("stacks", []),
        "hydrated_from_ci": bool(graph.get("hydrated_from_ci", False)),
        "stats": {
            "files": stats.get("indexed_code_files", 0),
            "api_routes": stats.get("api_routes", 0),
            "sql_tables": stats.get("sql_tables", 0),
            "sql_rpcs": stats.get("sql_rpcs", 0),
            "cycles": stats.get("cycles", 0),
        },
        "top_hubs": top_hubs,
    }
    lines = [
        f"# Brief: `{graph['repo']}`",
        f"- **Stacks:** {', '.join(f'`{x}`' for x in graph.get('stacks', [])) or 'generic'} · "
        f"**Files:** `{stats.get('indexed_code_files', 0)}` · **Routes:** `{stats.get('api_routes', 0)}` · "
        f"**Tables:** `{stats.get('sql_tables', 0)}` · **RPCs:** `{stats.get('sql_rpcs', 0)}` · "
        f"**Runtime cycles:** `{stats.get('cycles', 0)}`",
    ]
    if top_hubs:
        hub_s = ", ".join(f"`{h['file']}` ({h['in']} in)" for h in top_hubs[:5])
        lines.append(f"- **Top hubs:** {hub_s}")

    if diff_files is not None:
        di = _query_diff_impact(graph, diff_files, root_res=root_res)
        payload["diff_impact"] = di
        lines.append(f"\n## Diff Impact ({di['changed_count']} changed)")
        if di["risk_flags"]:
            lines.append("- **Risk flags:** " + ", ".join(f"`{x}`" for x in di["risk_flags"]))
        if di["impacted_routes"]:
            rt_s = ", ".join(f"`{r['route']}` [{r['auth_class']}]" for r in di["impacted_routes"][:10])
            lines.append(f"- **Impacted routes ({len(di['impacted_routes'])}):** {rt_s}")
        if di["impacted_tables"]:
            tb_s = ", ".join(f"`{k}` (rls={v['rls_enabled']})" for k, v in list(di["impacted_tables"].items())[:10])
            lines.append(f"- **Impacted tables ({len(di['impacted_tables'])}):** {tb_s}")
        if di["impacted_rpcs"]:
            rp_s = ", ".join(f"`{k}` ({v['security']})" for k, v in list(di["impacted_rpcs"].items())[:8])
            lines.append(f"- **Impacted RPCs ({len(di['impacted_rpcs'])}):** {rp_s}")
        if di["governing_docs"]:
            lines.append("- **Governing docs:** " + ", ".join(f"`{d}`" for d in di["governing_docs"][:8]))
        if di["affected_tests"]:
            lines.append(f"- **Affected tests ({di['affected_test_count']}):** " + ", ".join(f"`{t}`" for t in di["affected_tests"][:10]))
        if di.get("hz_test_command"):
            lines.append(f"- **Selective verify:** `{di['hz_test_command']}`")

    if targets:
        t_items: list[dict] = []
        for t in targets[:8]:
            sl = _query_slice(graph, t, hops=1)
            br = _query_blast_radius(graph, t)
            t_items.append({"target": t, "slice": sl, "blast_radius": br})
            lines.append(f"\n## Target `{t}`")
            if sl["matched_files"]:
                lines.append("- **Files:** " + ", ".join(f"`{x}`" for x in sl["matched_files"][:6]))
            if sl["callers_1hop"]:
                lines.append("- **Callers (1-hop):** " + ", ".join(f"`{x}`" for x in sl["callers_1hop"][:8]))
            if sl["callees_1hop"]:
                lines.append("- **Callees (1-hop):** " + ", ".join(f"`{x}`" for x in sl["callees_1hop"][:8]))
            if br["api_routes"]:
                lines.append("- **Routes:** " + ", ".join(f"`{r['route']}` [{r['auth_class']}]" for r in br["api_routes"][:8]))
            if br.get("service_files"):
                lines.append("- **Service modules:** " + ", ".join(f"`{x}`" for x in br["service_files"][:8]))
            if br["tables"]:
                lines.append("- **Tables:** " + ", ".join(f"`{k}` (rls={v['rls_enabled']}, pol={v['policy_count']})" for k, v in list(br["tables"].items())[:8]))
            if br["rpcs"]:
                lines.append("- **RPCs:** " + ", ".join(f"`{k}` ({v['security']})" for k, v in list(br["rpcs"].items())[:8]))
            gdocs = sorted(set(sl.get("governing_docs", [])) | set(br.get("governing_docs", [])))
            if gdocs:
                lines.append("- **Governing docs:** " + ", ".join(f"`{d}`" for d in gdocs[:6]))
            tests = sorted(set(sl.get("tests", [])) | set(br.get("tests", [])))
            if tests:
                lines.append(f"- **Tests ({len(tests)}):** " + ", ".join(f"`{x}`" for x in tests[:8]))
        payload["targets"] = t_items

    md = _markdown_text("\n".join(lines) + "\n")
    char_budget = max(800, max_tokens * 4)
    if len(md) > char_budget:
        md = md[: char_budget - 42].rstrip() + "\n\n_...truncated to token budget..._\n"
    return payload, md


PROTECTED_LABEL_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("auth", re.compile(r"(?:^|[/._-])(?:auth|rbac|sessions?|middleware|oauth|jwt|guards?|permissions?|acl)(?:$|[/._\-()]|(?-i:(?=[A-Z])))", re.I)),
    ("money", re.compile(r"(?:^|[/._-])(?:billing|stripe|payments?|invoices?|ledgers?|payouts?|wallets?|tax(?:es)?|1099|subscriptions?|pricing|checkout|escrow|ach|plaid|charges?)(?:$|[/._\-()]|(?-i:(?=[A-Z])))", re.I)),
    ("migration", re.compile(r"(?:^|/)(?:supabase/migrations|drizzle|migrations)/|\.sql$", re.I)),
    ("workflow", re.compile(r"^\.github/(?:workflows|actions)/", re.I)),
)


def _has_local_test_config(root_res: Path, parent: Path) -> bool:
    """Only regular runner configs make an otherwise passive package a test root."""
    dfd = _open_dir_fd_no_symlink(root_res / parent)
    if dfd is None:
        return False
    try:
        for name in os.listdir(dfd):
            if name.startswith(("vitest.config.", "playwright.config.")):
                _, err = _check_contained_path(root_res, (parent / name).as_posix(), require_regular=True)
                if not err:
                    return True
    except OSError:
        return False
    finally:
        os.close(dfd)
    return False


def _imports_node_test(root_res: Path | None, rel: str) -> bool:
    if root_res is None:
        return False
    prefix, _ = _safe_read_text_rel(root_res, rel, prefix_bytes=8192, allow_edge_whitespace=True)
    if not prefix or "node:test" not in prefix:
        return False
    return bool(re.search(
        r"""\b(?:from\s*|import\s*(?:\(\s*)?|require\s*\(\s*)['"]node:test['"]""",
        _strip_ts_comments_preserve_strings(prefix),
    ))


def _group_tests_by_runner(
    tests: list[str], stacks: list[str], root_res: Path | None = None, *, uncapped=False, units=None,
) -> tuple[dict[str, list[str]], str | None]:
    """Keep repo-relative paths in JSON and run each group from its own module root."""
    import shlex
    groups: dict[str, dict[Path, list[str]]] = collections.defaultdict(lambda: collections.defaultdict(list))
    manifest_cache: dict[str, str | None] = {}

    def _nearest_manifest(test: Path, name: str) -> tuple[Path, str]:
        if root_res is not None:
            for parent in test.parents:
                if parent == Path("."):
                    break
                rel = (parent / name).as_posix()
                if rel not in manifest_cache:
                    if name == "go.mod":
                        _, err = _check_contained_path(root_res, rel, require_regular=True)
                        manifest_cache[rel] = None if err else ""
                    else:
                        pkg = _safe_read_json_rel(root_res, rel)
                        script = None
                        if isinstance(pkg, dict):
                            scripts = pkg.get("scripts")
                            value = scripts.get("test") if isinstance(scripts, dict) else None
                            if isinstance(value, str) and value.strip():
                                script = value.strip()
                            elif _has_local_test_config(root_res, parent):
                                script = ""
                        manifest_cache[rel] = script
                script = manifest_cache[rel]
                if script is not None:
                    return parent, script
        return Path("."), ""

    for t in sorted(set(tests)):
        if _match_cleanroom(t):
            _refuse("test path matched clean-room token")
        path = Path(t)
        if path.is_absolute() or ".." in path.parts:
            _refuse("invalid repo-relative test path")
        if not _is_runnable_test_file(t):
            continue
        cwd = Path(".")
        if t.endswith("_test.go"):
            cwd, _ = _nearest_manifest(path, "go.mod")
            runner = "go_test"
        elif t.endswith(".py"):
            runner = "unittest"
        elif t.endswith(".rs"):
            runner = "cargo_test"
        elif t.endswith(".swift"):
            runner = "swift_test"
        elif t.endswith((".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")):
            cwd, script = _nearest_manifest(path, "package.json")
            e2e = "/e2e/" in f"/{t.lower()}" or ".e2e." in t.lower()
            node_script = bool(re.match(r"^node\s+--test(?:\s|$)", script))
            custom = bool(script and not node_script and not re.search(r"\bvitest\b", script))
            # A custom workspace script may build prerequisites even for node:test files.
            imports_node = (e2e or not custom) and _imports_node_test(root_res, t)
            if e2e and not imports_node:
                runner = "playwright"
            elif custom:
                runner = "npm_test"
            elif imports_node or node_script:
                runner = "node_test"
            else:
                runner = "vitest"
        else:
            continue
        groups[runner][cwd].append(t)
        if units is not None and runner != "swift_test":
            unit = path.parent if runner == "go_test" else cwd if runner in ("npm_test", "cargo_test") else path
            units[(runner, cwd, unit)].append(t)

    def _arg(path: Path) -> str:
        s = path.as_posix()
        return "./" + s if s.startswith("-") else s

    by_runner = {
        runner: sorted(t for paths in workspaces.values() for t in paths)
        for runner, workspaces in groups.items()
    }
    # Limit the command across workspaces, never the JSON groups. Swift stays JSON-only on Linux.
    cmds: list[str] = []
    for runner in ("vitest", "node_test", "npm_test", "go_test", "unittest", "cargo_test", "playwright"):
        if runner not in groups or (runner == "playwright" and cmds and not uncapped):
            continue
        remaining = len(tests) if uncapped else {"go_test": 10, "playwright": 8}.get(runner, 16)
        for cwd, paths in sorted(groups[runner].items()):
            if not remaining:
                break
            if runner in ("vitest", "node_test", "unittest", "playwright"):
                rels = [_arg(Path(t).relative_to(cwd)) for t in paths[:remaining]]
                remaining -= len(rels)
            if runner == "vitest":
                cmd = shlex.join(["npx", "vitest", "run", *rels])
            elif runner == "node_test":
                cmd = shlex.join(["node", "--test", *rels])
            elif runner == "npm_test":
                cmd = "npm test"
            elif runner == "go_test":
                packages = sorted({Path(t).relative_to(cwd).parent.as_posix() for t in paths})[:remaining]
                remaining -= len(packages)
                cmd = shlex.join(["go", "test", *("." if p == "." else "./" + p for p in packages)])
            elif runner == "unittest":
                direct = []
                for t in rels:
                    parent = _arg(Path(t).parent)
                    if "-" in parent:
                        cmds.append(shlex.join(["python3", "-m", "unittest", "discover", "-s", parent, "-p=" + Path(t).name]))
                    else:
                        direct.append(t)
                if not direct:
                    continue
                cmd = shlex.join(["python3", "-m", "unittest", *direct])
            elif runner == "cargo_test":
                cmd = "cargo test"
            else:
                cmd = shlex.join(["npx", "playwright", "test", *rels])
            if cwd != Path("."):
                cmd = f"(cd {shlex.quote(_arg(cwd))} && {cmd})"
            cmds.append(cmd)
    hz_cmd = f"hz --time 2m {shlex.quote(' && '.join(cmds))}" if cmds else None
    return by_runner, hz_cmd


def _query_tests_for(
    graph: dict,
    *,
    targets: list[str] | None = None,
    diff_files: list[str] | None = None,
    root_res: Path | None = None,
    fleet: dict | None = None,
) -> dict:
    """Compute deduplicated 1-2 hop affected tests + runner-grouped `hz` command for a diff or target list."""
    tests_set: set[str] = set()
    sources: list[str] = []
    paths = set(diff_files or ())
    routes, tables = [], set()
    if diff_files is not None:
        di = _query_diff_impact(graph, diff_files, max_routes=None, max_tests=None, root_res=root_res, review=False)
        tests_set.update(di.get("affected_tests") or [])
        sources.extend(diff_files[:40])
        routes.extend(di["impacted_routes"])
        tables.update(di["impacted_tables"])
    for t in (targets or [])[:25]:
        sl = _query_slice(graph, t, hops=2)
        br = _query_blast_radius(graph, t)
        tests_set.update(sl.get("tests") or [])
        tests_set.update(br.get("tests") or [])
        sources.append(t)
        paths.add(t)
        paths.update(sl.get("matched_files") or [])
        routes.extend(sl.get("routes") or [])
        routes.extend(br.get("api_routes") or [])
        tables.update(sl.get("tables") or {})
        tables.update(br.get("tables") or {})
    tests_sorted = _expand_runnable_tests(tests_set, graph["nodes"]["files"])
    by_runner, hz_cmd = _group_tests_by_runner(tests_sorted, graph.get("stacks") or [], root_res)
    return {
        "ok": True,
        "incomplete": bool(graph.get("incomplete")),
        "repo": graph.get("repo"),
        "tool_version": graph.get("tool_version", VERSION),
        "target_count": len(sources),
        **({"cross_repo_tests": _consumer_tests(graph, fleet, paths, routes, tables)} if fleet is not None else {}),
        "targets": sources[:40],
        "affected_test_count": len(tests_sorted),
        "affected_tests": tests_sorted,
        "by_runner": by_runner,
        "hz_command": hz_cmd,
    }


def _classify_protected_labels(
    paths: list[str],
    routes: list[dict],
    tables: dict[str, dict],
    rpcs: dict[str, dict],
    risk_flags: list[str] | None = None,
) -> list[str]:
    """Deterministically classify protected review surfaces (auth/money/migration/workflow/service_role/rls_disabled/security_definer)."""
    labels: set[str] = set()
    for p in paths:
        for lbl, rx in PROTECTED_LABEL_RULES:
            if rx.search(p):
                labels.add(lbl)
    for rt in routes:
        if rt.get("uses_service_role"):
            labels.add("service_role")
            labels.add("auth")
        if rt.get("has_unguarded_method") or rt.get("auth_class") == "public-or-unclassified":
            labels.add("auth")
        rurl = str(rt.get("route") or "")
        for lbl, rx in PROTECTED_LABEL_RULES:
            if rx.search(rurl):
                labels.add(lbl)
    for tk, tv in tables.items():
        if isinstance(tv, dict) and "rls_enabled" in tv and not tv.get("ambiguous") and not tv.get("note"):
            if _rls_disabled(tv):
                labels.add("rls_disabled")
        for lbl, rx in PROTECTED_LABEL_RULES:
            if rx.search(tk):
                labels.add(lbl)
    for rk, rv in rpcs.items():
        if isinstance(rv, dict) and str(rv.get("security", "")).upper() == "DEFINER":
            labels.add("security_definer")
            labels.add("auth")
        for lbl, rx in PROTECTED_LABEL_RULES:
            if rx.search(rk):
                labels.add(lbl)
    for rf in (risk_flags or []):
        if rf == "migration_change":
            labels.add("migration")
        elif rf == "service_role_route":
            labels.add("service_role")
            labels.add("auth")
        elif rf == "rls_disabled_table":
            labels.add("rls_disabled")
        elif rf == "security_definer_rpc":
            labels.add("security_definer")
        elif rf in ("unclassified_route", "unguarded_method_route"):
            labels.add("auth")
    return sorted(labels)


def _build_pack(
    graph: dict,
    targets: list[str],
    *,
    diff_files: list[str] | None = None,
    budget_tokens: int = 1500,
    root_res: Path | None = None,
    context_args: argparse.Namespace | None = None,
    traffic: dict | None = None,
) -> tuple[dict, str]:
    """Build a single deterministic, token-budgeted context packet with protected labels & full top-to-bottom lineage."""
    nodes_g = graph.get("nodes") or {}
    g_tables = nodes_g.get("sql_tables") or {}
    g_views = nodes_g.get("sql_views") or {}
    g_rpcs = nodes_g.get("sql_rpcs") or {}
    g_routes = nodes_g.get("routes") or []
    routes_by_url: dict[str, list[dict]] = collections.defaultdict(list)
    if not isinstance(g_routes, _IndexedRoutes):
        for rt_g in g_routes:
            ru = str(rt_g.get("route") or "")
            if ru:
                routes_by_url[ru].append(rt_g)

    all_paths: set[str] = set()
    all_routes: list[dict] = []
    seen_rt_k: set[tuple[str, str]] = set()
    all_tables: dict[str, dict] = {}
    all_views: set[str] = set()
    all_rpcs: dict[str, dict] = {}
    all_ui: set[str] = set()
    all_crons: dict[tuple[str, str, str], dict] = {}
    all_docs: set[str] = set()
    all_tests: set[str] = set()
    all_risk_flags: set[str] = set()
    sections: list[dict] = []

    def _absorb_table(tk: str, tv: dict | None = None) -> None:
        canon = g_tables.get(tk)
        if isinstance(canon, dict):
            all_tables[tk] = canon
            for ref_rk in canon.get("referenced_by_rpcs") or []:
                if ref_rk in g_rpcs and ref_rk not in all_rpcs:
                    all_rpcs[ref_rk] = g_rpcs[ref_rk]
        elif isinstance(tv, dict) and tk not in all_tables:
            all_tables[tk] = tv

    def _absorb_rpc(rk: str, rv: dict | None = None) -> None:
        canon = g_rpcs.get(rk)
        if isinstance(canon, dict):
            all_rpcs[rk] = canon
        elif isinstance(rv, dict) and rk not in all_rpcs:
            all_rpcs[rk] = rv

    def _absorb_route(rt: dict) -> None:
        rk = (str(rt.get("file", "")), str(rt.get("route", "")))
        if rk not in seen_rt_k:
            seen_rt_k.add(rk)
            all_routes.append(rt)
        all_ui.update(rt.get("ui_callers") or [])
        for cc in rt.get("cron_callers") or []:
            ck = (str(cc.get("path", "")), str(cc.get("source", "")), str(cc.get("schedule", "")))
            all_crons[ck] = cc
        if rt.get("via_rpc"):
            _absorb_rpc(str(rt["via_rpc"]))
        for vr in rt.get("via_rpcs") or []:
            _absorb_rpc(str(vr))
        for raw_t in list(rt.get("tables") or []) + list(rt.get("transitive_tables") or []):
            if raw_t in g_tables:
                _absorb_table(raw_t)
            else:
                dt, _ = _resolve_sql_table_ref(raw_t, g_tables)
                for tk_d in dt:
                    _absorb_table(tk_d)
        for raw_r in list(rt.get("rpcs") or []) + list(rt.get("transitive_rpcs") or []):
            if raw_r in g_rpcs:
                _absorb_rpc(raw_r)
            else:
                dr, _ = _resolve_sql_rpc_ref(raw_r, g_rpcs)
                for rk_d in dr:
                    _absorb_rpc(rk_d)

    di_out: dict | None = None
    if diff_files is not None:
        di_out = _query_diff_impact(graph, diff_files, max_routes=None, max_tests=None,
                                    root_res=root_res, review_args=context_args)
        all_paths.update(diff_files)
        all_risk_flags.update(di_out.get("risk_flags") or [])
        all_docs.update(di_out.get("governing_docs") or [])
        all_tests.update(di_out.get("affected_tests") or [])
        all_ui.update(di_out.get("impacted_ui_callers") or [])
        for cc in di_out.get("impacted_cron_callers") or []:
            all_crons[(str(cc.get("path", "")), str(cc.get("source", "")), str(cc.get("schedule", "")))] = cc
        for r in (di_out.get("impacted_routes") or []) + (di_out.get("impacted_actions") or []):
            _absorb_route(r)
        for tk, tv in (di_out.get("impacted_tables") or {}).items():
            _absorb_table(tk, tv if isinstance(tv, dict) else None)
        for rk, rv in (di_out.get("impacted_rpcs") or {}).items():
            _absorb_rpc(rk, rv if isinstance(rv, dict) else None)

    for t in targets[:12]:
        sl = _query_slice(graph, t, hops=2)
        br = _query_blast_radius(graph, t)
        all_paths.add(t)
        all_paths.update(sl.get("matched_files") or [])
        for r in (
            (sl.get("routes") or [])
            + (br.get("api_routes") or [])
            + (br.get("transitive_api_routes") or [])
            + (br.get("via_rpc_api_routes") or [])
            + (br.get("server_actions") or [])
        ):
            _absorb_route(r)
        # Forward lineage from UI/client targets: resolve `calls_routes` into full route -> RPC -> table records
        # (workspace-scoped when both caller file and route live in distinct web/*/apps/* workspaces).
        m_ws_t = [re.match(r"^((?:web|apps)/[^/]+)/", mf) for mf in (sl.get("matched_files") or [])]
        t_ws_set = {m.group(1) for m in m_ws_t if m}
        for called_url in sl.get("calls_routes") or []:
            candidates = g_routes.by_url(called_url) if isinstance(g_routes, _IndexedRoutes) else routes_by_url.get(called_url, [])
            for rt_c in candidates:
                m_ws_r = re.match(r"^((?:web|apps)/[^/]+)/", str(rt_c.get("file") or ""))
                r_ws = m_ws_r.group(1) if m_ws_r else None
                if t_ws_set and r_ws and r_ws not in t_ws_set:
                    continue
                _absorb_route(rt_c)
        all_ui.update(sl.get("ui_callers") or [])
        all_ui.update(br.get("ui_callers") or [])
        for cc in (sl.get("cron_callers") or []) + (br.get("cron_callers") or []):
            all_crons[(str(cc.get("path", "")), str(cc.get("source", "")), str(cc.get("schedule", "")))] = cc
        for tk, tv in {**(sl.get("tables") or {}), **(br.get("tables") or {})}.items():
            _absorb_table(tk, tv if isinstance(tv, dict) else None)
        all_views.update(sl.get("views") or {})
        all_views.update(br.get("views") or {})
        for rk, rv in {**(sl.get("rpcs") or {}), **(br.get("rpcs") or {})}.items():
            _absorb_rpc(rk, rv if isinstance(rv, dict) else None)
        all_docs.update(sl.get("governing_docs") or [])
        all_docs.update(br.get("governing_docs") or [])
        all_tests.update(sl.get("tests") or [])
        all_tests.update(br.get("tests") or [])
        sections.append({"target": t, "slice": sl, "blast_radius": br})

    # Views can read other views. Keep the same depth bound as RPC lineage.
    pending_views = collections.deque((vk, 0) for vk in sorted(all_views))
    while pending_views:
        vk, depth = pending_views.popleft()
        view = g_views.get(vk, {})
        for tk in view.get("referenced_tables", ()):
            _absorb_table(tk)
        for other in view.get("referenced_views", ()):
            if depth < 6 and other not in all_views and other in g_views:
                all_views.add(other)
                pending_views.append((other, depth + 1))

    # Forward SQL-to-SQL closure: expand impacted RPCs -> callee RPCs -> referenced tables
    seen_pr: set[str] = set(all_rpcs.keys())
    q_pr: collections.deque[tuple[str, int]] = collections.deque((rk0, 0) for rk0 in sorted(all_rpcs.keys()))
    while q_pr:
        cur_rk, d_pr = q_pr.popleft()
        rv_pr = g_rpcs.get(cur_rk) or all_rpcs.get(cur_rk)
        if not isinstance(rv_pr, dict):
            continue
        for tk_hit in rv_pr.get("referenced_tables") or []:
            if tk_hit in g_tables and tk_hit not in all_tables:
                all_tables[tk_hit] = g_tables[tk_hit]
        if d_pr >= 6:
            continue
        for nxt_rk in rv_pr.get("referenced_rpcs") or []:
            if nxt_rk in g_rpcs and nxt_rk not in seen_pr:
                seen_pr.add(nxt_rk)
                all_rpcs[nxt_rk] = g_rpcs[nxt_rk]
                q_pr.append((nxt_rk, d_pr + 1))

    sorted_crons = sorted(
        all_crons.values(),
        key=lambda x: (str(x.get("path", "")), str(x.get("source", "")), str(x.get("schedule", ""))),
    )
    protected_labels = _classify_protected_labels(
        sorted(all_paths), all_routes, all_tables, all_rpcs, sorted(all_risk_flags)
    )
    pack_tests = _expand_runnable_tests(all_tests, graph["nodes"]["files"])
    by_runner, hz_cmd = _group_tests_by_runner(pack_tests, graph.get("stacks") or [], root_res)
    total_tests_cnt = len(pack_tests)
    _load_section("_69_context")
    hits = []
    if context_args and root_res and not getattr(context_args, "no_fsfs", False):
        hits = _fsfs_docs(root_res, targets + (diff_files or []), repo=graph.get("repo", ""))
    fleet = getattr(context_args, "fleet_data", {})
    payload: dict = {
        "ok": True,
        "incomplete": bool(graph.get("incomplete")),
        "repo": graph.get("repo"),
        "tool_version": graph.get("tool_version", VERSION),
        "budget_tokens": budget_tokens,
        "protected_labels": protected_labels,
        "ui_callers": sorted(all_ui)[:40],
        "cron_callers": sorted_crons[:20],
        "routes": [{**rt, **_route_heat(rt, traffic)} for rt in all_routes[:40]],
        **_context_peers(graph, fleet, all_paths, all_routes, all_tables),
        "tables": sorted(all_tables.keys())[:40],
        **({"views": sorted(all_views)[:40]} if all_views else {}),
        "rpcs": sorted(all_rpcs.keys())[:40],
        "governing_docs": (hits + sorted(all_docs.difference(hits)))[:20],
        "fsfs_docs": hits,
        "affected_test_count": total_tests_cnt,
        "affected_tests": pack_tests[:40],
        "by_runner": by_runner,
        "hz_command": hz_cmd,
        **({"diff_impact": di_out} if di_out is not None else {}),
        "targets": sections,
    }

    lines = [
        f"# Context Pack: `{graph.get('repo')}`",
        f"- **Protected labels:** {', '.join(f'`{x}`' for x in protected_labels) if protected_labels else '`none`'}"
        f" · **Routes:** `{len(all_routes)}` · **UI/Cron callers:** `{len(all_ui)}u/{len(sorted_crons)}c`"
        f" · **Tables/RPCs:** `{len(all_tables)}/{len(all_rpcs)}` · **Tests:** `{total_tests_cnt}`",
    ]
    if hz_cmd:
        lines.append(f"- **Verify command:** `{hz_cmd}`")
    if payload["governing_docs"]:
        lines.append("- **Governing docs:** " + ", ".join(f"`{d}`" for d in payload["governing_docs"][:10]))
    lines.extend(_peer_lines(payload))
    if all_ui:
        lines.append("- **UI/Client callers:** " + ", ".join(f"`{u}`" for u in sorted(all_ui)[:12]))
    if sorted_crons:
        lines.append(
            "- **Cron callers:** "
            + ", ".join(f"`{c['path']}` ({c['source']})" for c in sorted_crons[:8])
        )
    if all_routes:
        lines.append("\n## API Routes")
        for r in payload["routes"][:15]:
            sr = " `service_role`" if r.get("uses_service_role") else ""
            ug = " `UNGUARDED`" if r.get("has_unguarded_method") else ""
            heat = (f" · {r['traffic_band']} ({r['prod_hits']} hits/{r['prod_window_days']:g}d)"
                    if r["prod_hits"] is not None else "")
            lines.append(f"- `{r.get('route')}` [{r.get('auth_class')}]{sr}{ug}{heat} — `{r.get('file')}`")
    if all_views:
        lines.append("\n## SQL Views")
        lines.extend(f"- `{vk}`" for vk in sorted(all_views)[:15])
    if all_tables:
        lines.append("\n## SQL Tables")
        for tk in sorted(all_tables)[:15]:
            tv = all_tables[tk]
            pol_c = tv.get("policy_count", len(tv.get("policies") or []))
            lines.append(f"- `{tk}` (rls={tv.get('rls_enabled')}, pol={pol_c})")
    if all_rpcs:
        lines.append("\n## SQL RPCs")
        for rk in sorted(all_rpcs)[:15]:
            rv = all_rpcs[rk]
            lines.append(f"- `{rk}` ({rv.get('security', 'INVOKER')})")
    for sec in sections:
        sl = sec["slice"]
        lines.append(f"\n## Target `{sec['target']}`")
        if sl.get("matched_files"):
            lines.append("- **Matched files:** " + ", ".join(f"`{x}`" for x in sl["matched_files"][:6]))
        if sl.get("calls_routes"):
            lines.append("- **Calls routes:** " + ", ".join(f"`{x}`" for x in sl["calls_routes"][:10]))
        if sl.get("callers_1hop"):
            lines.append("- **Callers (1-hop):** " + ", ".join(f"`{x}`" for x in sl["callers_1hop"][:10]))
        if sl.get("callees_1hop"):
            lines.append("- **Callees (1-hop):** " + ", ".join(f"`{x}`" for x in sl["callees_1hop"][:10]))
        if sl.get("cycles"):
            lines.append("- **Cycles:** " + "; ".join(" -> ".join(c[:5]) for c in sl["cycles"][:3]))
    if pack_tests:
        lines.append(f"\n## Affected Tests ({len(pack_tests)})")
        lines.append(", ".join(f"`{x}`" for x in pack_tests[:20]))

    md = _markdown_text("\n".join(lines) + "\n")
    char_budget = max(800, budget_tokens * 4)
    if len(md) > char_budget:
        md = md[: char_budget - 44].rstrip() + "\n\n_...truncated to pack token budget..._\n"
    return payload, md


# --- END DEFER ---
# --- DEFER: _70_risk ---
_load_section("_00_source")


def _risk_exposure(nd, f_routes, tables, rpcs, ref_index):
    """Resolve SQL depth and exposure only for files with a route or SQL edge."""
    f_tables = set(nd.get("sql_tables") or [])
    f_rpcs = set(nd.get("sql_rpcs") or [])
    ui_cnt = 0
    cron_cnt = 0
    has_sr = False
    has_ug = False
    has_unclass = False
    for rt in f_routes:
        f_tables.update(rt.get("tables") or [])
        f_tables.update(rt.get("transitive_tables") or [])
        f_rpcs.update(rt.get("rpcs") or [])
        f_rpcs.update(rt.get("transitive_rpcs") or [])
        ui_cnt += int(rt.get("ui_caller_count") or len(rt.get("ui_callers") or []))
        cron_cnt += len(rt.get("cron_callers") or [])
        if rt.get("uses_service_role"):
            has_sr = True
        if rt.get("has_unguarded_method"):
            has_ug = True
        if rt.get("auth_class") == "public-or-unclassified":
            has_unclass = True

    resolved_tables: set[str] = set()
    for raw_t in f_tables:
        if raw_t in tables:
            resolved_tables.add(raw_t)
        else:
            dt, _ = _resolve_sql_table_ref(raw_t, tables, ref_index)
            resolved_tables.update(dt)
    resolved_rpcs: set[str] = set()
    for raw_r in f_rpcs:
        if raw_r in rpcs:
            resolved_rpcs.add(raw_r)
        else:
            dr, _ = _resolve_sql_rpc_ref(raw_r, rpcs, ref_index)
            resolved_rpcs.update(dr)
    # Appending newly discovered RPCs preserves breadth-first traversal.
    q_rr = [(key, 0) for key in sorted(resolved_rpcs)]
    for cur_rk, d_rr in q_rr:
        rv_rr = rpcs.get(cur_rk) or {}
        for tk_via in rv_rr.get("referenced_tables") or []:
            if tk_via in tables:
                resolved_tables.add(tk_via)
        if d_rr >= 6:
            continue
        for nxt_rk in rv_rr.get("referenced_rpcs") or []:
            if nxt_rk in rpcs and nxt_rk not in resolved_rpcs:
                resolved_rpcs.add(nxt_rk)
                q_rr.append((nxt_rk, d_rr + 1))
    f_tables = resolved_tables
    f_rpcs = resolved_rpcs

    rls_off = sum(
        1 for t in f_tables
        if (tv := tables.get(t)) and _rls_disabled(tv)
    )
    sec_def = sum(
        1 for r in f_rpcs
        if (rv := rpcs.get(r)) and str(rv.get("security", "")).upper() == "DEFINER"
    )
    return len(f_tables), len(f_rpcs), rls_off, sec_def, ui_cnt, cron_cnt, has_ug, has_sr, has_unclass


def _compute_risk_rank(graph: dict, top_n: int = 20, traffic: dict | None = None) -> dict:
    """Rank production files by composite risk (centrality x auth x SQL depth x untested x cycles x top-half exposure)."""
    _load_section("_69_context")
    nodes = graph.get("nodes") or {}
    files = nodes.get("files") or {}
    routes = nodes.get("routes") or []
    tables = nodes.get("sql_tables") or {}
    rpcs = nodes.get("sql_rpcs") or {}
    ref_index = _build_sql_ref_index(tables, rpcs)
    hub_pr = {h.get("file"): float(h.get("pagerank") or 0.0) for h in (graph.get("hubs") or []) if h.get("file")}
    cycle_files: set[str] = set()
    for cy in graph.get("cycles") or []:
        if isinstance(cy, list):
            cycle_files.update(str(x) for x in cy)

    routes_by_file: dict[str, list[dict]] = collections.defaultdict(list)
    hot_untested = set()
    for rt in routes:
        rf = rt.get("file") or ""
        if rf:
            routes_by_file[rf].append(rt)
        if (traffic and rt.get("kind", "api-route") in HTTP_ROUTE_KINDS
                and _route_heat(rt, traffic)["traffic_band"] == "hot"
                and not rt.get("tested_by", files.get(rf, {}).get("tested_by"))):
            hot_untested.add(rf)
            hot_untested.update(rt.get("handler_files") or ())
        for hf in rt.get("handler_files") or []:
            if hf and hf != rf:
                routes_by_file[hf].append(rt)

    # The common case is a plain module. Keep its sort key small and defer
    # formatting reasons and allocating result dictionaries until after ranking.
    scored = []
    deprioritized = tuple(graph.get("scope", {}).get("deprioritize_prefixes", ()))
    no_exposure = (0, 0, 0, 0, 0, 0, False, False, False)
    for rel, nd in files.items():
        incoming = nd.get("imported_by")
        routes_for_file = routes_by_file.get(rel, ())
        has_sql = "sql_tables" in nd or "sql_rpcs" in nd
        if not (incoming or routes_for_file or has_sql or rel in hub_pr or rel in cycle_files):
            continue  # No component can contribute any points.
        kind = nd.get("kind") or _classify_file_kind(rel)
        if kind in ("test", "workflow", "sql-migration") or _is_nonprod_fixture_file(rel):
            continue
        in_deg = len(incoming) if incoming else 0
        if incoming and deprioritized:
            in_deg = sum(not f.startswith(deprioritized) for f in incoming)
        score = in_deg * 0.5
        if rel in hub_pr:
            pr = hub_pr[rel]
            score += 10.0 if pr >= 0.01 else (5.0 if pr > 0 else 0.0)
        if score > 30.0:
            score = 30.0
        exposure = no_exposure
        if routes_for_file or has_sql:
            exposure = _risk_exposure(nd, routes_for_file, tables, rpcs, ref_index)
            nt, nr, rls, sec, ui, cron, ug, sr, unclassified = exposure
            score += 25 * ug + 20 * sr + 15 * unclassified
            score += min(25, nt * 3 + nr * 4 + rls * 10 + sec * 8)
            score += min(10, ui + cron * 2)
        if (in_deg >= 5 or routes_for_file or exposure[0] or exposure[1]) and not nd.get("tested_by"):
            score += 15
        if rel in hot_untested:
            score += 20
        if rel in cycle_files:
            score += 15
        if score > 0:
            scored.append((rel.startswith(deprioritized), -score, -in_deg, rel, exposure))

    top = []
    limit = max(1, min(200, top_n))
    scored.sort()
    for secondary, neg_score, neg_deg, rel, exposure in scored[:limit]:
        in_deg = -neg_deg
        nt, nr, rls, sec, ui, cron, ug, sr, unclassified = exposure
        route_count = len(routes_by_file.get(rel, ()))
        tested = bool(files[rel].get("tested_by"))
        reasons = []
        heat = [{"route": rt["route"], **_route_heat(rt, traffic)} for rt in routes_by_file.get(rel, ())
                if rt.get("route") and rt.get("kind", "api-route") in HTTP_ROUTE_KINDS]
        if rel in hot_untested:
            reasons.append("hot_untested")
        if in_deg >= 10:
            reasons.append(f"hub(in={in_deg})")
        if ug:
            reasons.append("unguarded_method")
        if sr:
            reasons.append("service_role")
        if unclassified:
            reasons.append("unclassified_route")
        if rls:
            reasons.append(f"rls_off({rls})")
        if sec:
            reasons.append(f"sec_def({sec})")
        if not rls and not sec and (nt or nr):
            reasons.append(f"sql({nt}t/{nr}r)")
        if not tested and (in_deg >= 5 or route_count or nt or nr):
            reasons.append("untested")
        if rel in cycle_files:
            reasons.append("runtime_cycle")
        if ui or cron:
            reasons.append(f"callers({ui}u/{cron}c)")
        top.append({
            "file": rel, "score": -neg_score, "in_degree": in_deg,
            "pagerank": round(hub_pr.get(rel, 0.0), 5),
            "route_count": route_count, "table_count": nt, "rpc_count": nr,
            "ui_callers": ui, "cron_callers": cron, "tested": tested,
            "in_cycle": rel in cycle_files, "reasons": reasons,
            **({"deprioritized": True} if secondary else {}),
            **({"routes": heat} if heat else {}),
        })
    return {
        "ok": True,
        "incomplete": bool(graph.get("incomplete")),
        "repo": graph.get("repo"),
        "tool_version": graph.get("tool_version", VERSION),
        "total_scored": len(scored),
        "top": top,
    }


# --- END DEFER ---
def _safe_read_external_bytes(path: Path, label: str, max_bytes: int | None = None) -> tuple[bytes | None, str | None]:
    """Read an external regular file without following symlinks in any component."""
    raw_str = str(path)
    _check_path_cleanroom(raw_str, label)
    if ".." in path.parts:
        return None, f"refusing parent traversal in {label}: {raw_str}"
    anchored = path if path.is_absolute() else (Path(os.getcwd()) / path)
    if not anchored.name or anchored.name in (".", ".."):
        return None, f"invalid {label} path: {raw_str}"
    if os.path.lexists(anchored) and anchored.is_symlink():
        return None, f"refusing symlink in {label}: {anchored}"
    pfd = _open_dir_fd_no_symlink(anchored.parent, create=False)
    if pfd is None:
        return None, f"{label} parent missing or symlinked: {raw_str}"
    try:
        fd = os.open(
            anchored.name,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
            dir_fd=pfd,
        )
    except OSError as exc:
        return None, f"{label} open error: {exc}"
    finally:
        os.close(pfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, f"{label} must be a regular file"
        if max_bytes is not None and st.st_size > max_bytes:
            return None, f"{label} exceeds {max_bytes} byte cap"
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1 if max_bytes is not None else -1)
        if max_bytes is not None and len(raw) > max_bytes:
            return None, f"{label} exceeded read cap"
        return raw, None
    except OSError as exc:
        return None, f"{label} read error: {exc}"
    finally:
        if fd >= 0:
            os.close(fd)


# --- DEFER: _70_inputs ---
import datetime


def _safe_read_external_json(path: Path, label: str, max_bytes: int = 16 * 1024 * 1024) -> tuple[dict | None, str | None]:
    raw, err = _safe_read_external_bytes(path, label, max_bytes)
    if raw is None:
        return None, err
    try:
        parsed = json.loads(raw.decode("utf-8"))
        _check_cleanroom_strings(parsed, label)
        if not isinstance(parsed, dict):
            return None, f"{label} must be a JSON object"
        return parsed, None
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        return None, f"{label} read/parse error: {exc}"


def _parse_iso_dt(val: str | None) -> datetime.datetime | None:
    if not val or not isinstance(val, str):
        return None
    s_val = val.strip()
    if s_val.endswith("Z"):
        s_val = s_val[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s_val)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt
    except ValueError:
        return None


# --- END DEFER ---
# --- DEFER: _70_fleet ---
import math

_load_section("_00_source")
_load_section("_20_json")
_load_section("_70_inputs")


def _load_all_hydrated_graphs(*, only_repo: str | None = None) -> dict[str, tuple[str, dict]]:
    """Load newest hydrated graph per non-cleanroom repo from CI cache (aligned with tool_version & TTL)."""
    _check_cleanroom_strings(only_repo, "hydrated repository")
    cdir = _ci_cache_dir()
    dfd = _open_verified_private_dir_safe(cdir, create=False)
    if dfd is None:
        return {}
    by_repo: dict[str, tuple[float, str, dict]] = {}
    now = time.time()
    try:
        for name in sorted(os.listdir(dfd)):
            if not CI_CACHE_FILE_RE.fullmatch(name):
                continue
            if only_repo and name.rsplit("-", 1)[0] != only_repo:
                continue
            _check_cleanroom_strings(name, "hydrated filename")
            try:
                fd = os.open(
                    name,
                    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
                    dir_fd=dfd,
                )
            except OSError:
                continue
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or (hasattr(os, "getuid") and st.st_uid != os.getuid()):
                    continue
                if (now - st.st_mtime) > CI_CACHE_TTL_S or st.st_size > CI_CACHE_MAX_BYTES:
                    continue
                ctime = st.st_ctime
                with os.fdopen(fd, "rb") as fh:
                    fd = -1
                    raw_gz = fh.read(CI_CACHE_MAX_BYTES + 1)
                if len(raw_gz) > CI_CACHE_MAX_BYTES:
                    continue
            finally:
                if fd >= 0:
                    os.close(fd)
            try:
                with gzip.GzipFile(fileobj=__import__("io").BytesIO(raw_gz), mode="rb") as gzf:
                    raw = gzf.read(CI_GRAPH_MAX_UNCOMPRESSED_BYTES + 1)
                if len(raw) > CI_GRAPH_MAX_UNCOMPRESSED_BYTES:
                    continue
                obj = json.loads(raw.decode("utf-8"))
            except (OSError, EOFError, zlib.error, ValueError, RecursionError):
                continue
            m_fn = re.fullmatch(r"([A-Za-z0-9._-]+)-([0-9a-f]{12})\.json\.gz", name)
            if not m_fn:
                continue
            fn_repo, fn_sha12 = m_fn.group(1), m_fn.group(2)
            valid_sha = _validate_ci_graph_obj(obj, fn_repo, fn_sha12, allow_same_schema_older_minor=True)
            if valid_sha is None:
                continue
            sha = valid_sha[:12]
            prev = by_repo.get(fn_repo)
            if prev is None or ctime > prev[0]:
                by_repo[fn_repo] = (ctime, sha, obj)
    finally:
        os.close(dfd)
    return {k: (v[1], v[2]) for k, v in sorted(by_repo.items())}


def _build_fleet_graph(
    topology_path: Path | None = None,
    hydrated_graphs: dict[str, tuple[str, dict]] | None = None,
) -> tuple[dict, str]:
    """Stitch all hydrated non-cleanroom repo-graph.json artifacts into a cross-repo contract graph."""
    loaded = hydrated_graphs if hydrated_graphs is not None else _load_all_hydrated_graphs()
    _load_section("_68_contracts")
    # Pre-2.8.0 hydrated graphs admitted by the rollout bridge predate V2.8.0 passive export pruning.
    # Strip clean-room symbol names from legacy nodes.files[*].exports before the strict full-input check.
    for _rname, (_sha, _g) in loaded.items():
        if isinstance(_g, dict) and not _tool_version_compatible(_g.get("tool_version", ""), VERSION):
            _fmap = (_g.get("nodes") or {}).get("files") if isinstance(_g.get("nodes"), dict) else None
            if isinstance(_fmap, dict):
                for _nd in _fmap.values():
                    if isinstance(_nd, dict) and isinstance(_nd.get("exports"), list):
                        _nd["exports"] = [s for s in _nd["exports"] if not (isinstance(s, str) and _match_cleanroom(s))]
    _check_cleanroom_strings(loaded, "fleet graph input")
    repos_summary: dict[str, dict] = {}
    pkg_consumers: dict[str, dict[str, list[dict]]] = collections.defaultdict(lambda: collections.defaultdict(list))
    ci_pin_consumers: dict[str, list[dict]] = collections.defaultdict(list)
    openapi_providers: dict[str, dict] = {}

    # Package name -> provider repo mapping
    pkg_providers = {
        "@kj/vault-core": "vault-core",
        "@kjgryboski/vault-core": "vault-core",
    }

    for rname, (sha, g) in loaded.items():
        st = g.get("stats", {})
        repos_summary[rname] = {
            "sha": sha,
            "tool_version": g.get("tool_version", ""),
            "stacks": g.get("stacks", []),
            "files": st.get("indexed_code_files", 0),
            "api_routes": st.get("api_routes", 0),
            "ui_linked_routes": st.get("ui_linked_routes", 0),
            "cron_linked_routes": st.get("cron_linked_routes", 0),
            "skipped_large_files": st.get("skipped_large_files", 0),
            "sql_tables": st.get("sql_tables", 0),
            "sql_rpcs": st.get("sql_rpcs", 0),
            "cycles": (
                0 if (
                    isinstance(g.get("nodes", {}).get("files"), dict)
                    and any(isinstance(nd, dict) and nd.get("lang") == "swift" for nd in g["nodes"]["files"].values())
                    and all(
                        not isinstance(nd, dict) or not nd.get("lang") or nd.get("lang") == "swift"
                        for nd in g["nodes"]["files"].values()
                    )
                ) else max(
                    0,
                    int(st.get("cycles", 0)) - sum(
                        1 for c in (g.get("cycles") or [])
                        if isinstance(c, list) and c and all(isinstance(x, str) and x.endswith(".swift") for x in c)
                    ),
                )
            ),
            "top_hubs": [h["file"] for h in g.get("hubs", [])[:5]],
        }
        files_map = g.get("nodes", {}).get("files", {})
        seen_pkg_file: dict[tuple[str, str], dict] = {}
        for frel, nd in files_map.items():
            for epkg in nd.get("external_pkg_imports", []):
                parts = epkg.split("/")
                base_pkg = "/".join(parts[:2]) if len(parts) >= 2 else epkg
                k_pf = (base_pkg, frel)
                if k_pf in seen_pkg_file:
                    if epkg not in seen_pkg_file[k_pf]["specs"]:
                        seen_pkg_file[k_pf]["specs"].append(epkg)
                else:
                    rec_pf = {
                        "file": frel,
                        "spec": epkg,
                        "specs": [epkg],
                        "tested_by": _expand_runnable_tests(set(nd.get("tested_by", [])), files_map),
                        "imported_by_count": len(nd.get("imported_by", [])),
                    }
                    seen_pkg_file[k_pf] = rec_pf
                    pkg_consumers[base_pkg][rname].append(rec_pf)
        if "openapi-postgres" in g.get("stacks", []):
            openapi_providers[rname] = {
                "routes": st.get("api_routes", 0),
                "tables": st.get("sql_tables", 0),
                "rpcs": st.get("sql_rpcs", 0),
            }
        for wf in g.get("nodes", {}).get("workflows", []):
            wf_file = wf.get("file", "")
            if wf_file:
                ci_pin_consumers[rname].append({
                    "workflow": wf_file,
                    "triggers": wf.get("triggers", []),
                    "runners": wf.get("runners", []),
                })

    topo_pins: dict = {}
    topo_error: str | None = None
    if topology_path is not None:
        td, terr = _safe_read_external_json(topology_path, "topology")
        if terr or not isinstance(td, dict):
            topo_error = terr or "invalid topology JSON"
        else:
            scan_obj = td.get("scan")
            if isinstance(scan_obj, dict) and "pins" in scan_obj:
                if isinstance(scan_obj["pins"], dict):
                    topo_pins = scan_obj["pins"]
                else:
                    topo_error = "invalid topology schema: scan.pins must be an object"
            elif "pins" in td:
                if isinstance(td["pins"], dict):
                    topo_pins = td["pins"]
                else:
                    topo_error = "invalid topology schema: pins must be an object"
            else:
                topo_error = "invalid topology schema: missing scan.pins or pins object"

    vault_core_exports: dict[str, list[str]] = {}
    if "vault-core" in loaded:
        vc_files = loaded["vault-core"][1].get("nodes", {}).get("files", {})
        for frel, nd in sorted(vc_files.items()):
            if nd.get("exports") and not _is_test_file(frel):
                vault_core_exports[frel] = nd["exports"]

    design_catalogs: dict[str, dict] = {}
    for rname, (_sha, g) in sorted(loaded.items()):
        dc = g.get("design_catalog")
        if isinstance(dc, dict) and dc.get("total_designs"):
            design_catalogs[rname] = dc

    ci_gate_consumers: dict[str, list[str]] = {}
    for pin_name, pin_map in sorted(topo_pins.items()):
        if not isinstance(pin_map, dict):
            continue
        repos_set: set[str] = set()
        for _val, rlist in pin_map.items():
            if isinstance(rlist, list):
                for entry in rlist:
                    r_id = str(entry).split(":", 1)[0].strip()
                    if r_id and not _match_cleanroom(r_id):
                        repos_set.add(r_id)
        if repos_set:
            ci_gate_consumers[pin_name] = sorted(repos_set)

    fg: dict = {
        "ok": topo_error is None,
        **({"error": topo_error} if topo_error else {}),
        "schema_version": 1,
        "tool_version": VERSION,
        "repo_count": len(repos_summary),
        "repos": repos_summary,
        "contracts": {
            **_stitch_service_calls(loaded),
            "shared_packages": {
                pkg: {
                    "provider_repo": pkg_providers.get(pkg, "unknown"),
                    "provider_exports": vault_core_exports if pkg_providers.get(pkg) == "vault-core" else {},
                    "provider_export_sources": loaded.get(pkg_providers.get(pkg), ("", {}))[1].get("package_export_sources", {}),
                    "consumers": {rn: flist for rn, flist in sorted(cmap.items())},
                    "consumer_file_count": sum(len(v) for v in cmap.values()),
                }
                for pkg, cmap in sorted(pkg_consumers.items())
            },
            "openapi_providers": openapi_providers,
            "design_catalogs": design_catalogs,
            "ci_gate_consumers": ci_gate_consumers,
            "workflow_inventory": dict(sorted(ci_pin_consumers.items())),
            "topology_pins": topo_pins,
        },
    }

    md_lines = [
        "# Fleet Contract Graph",
        "",
        f"- **Hydrated repositories:** `{len(repos_summary)}` · **Tool version:** `{VERSION}`",
        "",
        "## Hydrated Repo Graphs",
        "",
        "| Repo | SHA | Stacks | Files | Routes | UI/Cron Linked | Tables | RPCs | Runtime Cycles |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for rname, rs in sorted(repos_summary.items()):
        linked_str = f"{rs['ui_linked_routes']}u/{rs['cron_linked_routes']}c"
        md_lines.append(
            f"| `{rname}` | `{rs['sha']}` | {', '.join(rs['stacks'])} | {rs['files']} | {rs['api_routes']} | {linked_str} | {rs['sql_tables']} | {rs['sql_rpcs']} | {rs['cycles']} |"
        )
    if fg["contracts"]["shared_packages"]:
        md_lines.extend(["", "## Shared Package Contracts", ""])
        for pkg, info in sorted(fg["contracts"]["shared_packages"].items()):
            c_summary = ", ".join(f"`{rn}` ({len(fl)} {'file' if len(fl) == 1 else 'files'})" for rn, fl in sorted(info["consumers"].items()))
            md_lines.append(f"- **`{pkg}`** (provider: `{info['provider_repo']}`) → {c_summary}")
    if ci_gate_consumers:
        md_lines.extend(["", "## CI Gate & Governance Pin Consumers", ""])
        for pin_name, rlist in sorted(ci_gate_consumers.items()):
            r_str = ", ".join(f"`{rn}`" for rn in rlist[:25])
            extra = f" (+{len(rlist) - 25} more)" if len(rlist) > 25 else ""
            md_lines.append(f"- **`{pin_name}`** (`{len(rlist)}` repos): {r_str}{extra}")
    if openapi_providers:
        md_lines.extend(["", "## OpenAPI Providers & Client Surfaces", ""])
        for op_repo, op_info in sorted(openapi_providers.items()):
            md_lines.append(
                f"- **`{op_repo}`** — `{op_info['routes']}` routes, `{op_info['tables']}` tables, `{op_info['rpcs']}` RPCs"
            )
    if design_catalogs:
        md_lines.extend(["", "## Design Library Catalogs", ""])
        for dc_repo, dc_info in sorted(design_catalogs.items()):
            apps = ", ".join(f"`{a}` ({c})" for a, c in list((dc_info.get("by_app") or {}).items())[:8])
            md_lines.append(
                f"- **`{dc_repo}`** (`{dc_info.get('source', 'designs.json')}`): `{dc_info.get('total_designs', 0)}` entries, `{dc_info.get('pieces_dirs', 0)}` piece dirs"
                + (f" — apps: {apps}" if apps else "")
            )
    md_lines.extend(_service_markdown(fg["contracts"]))
    md_lines.append("")
    return fg, _markdown_text("\n".join(md_lines))


def _query_fleet_impact(query: str, topology_path: Path | None = None) -> dict:
    """Answer cross-repo blast radius for `<repo>:<file_or_symbol>` or `<@scope/pkg>`."""
    _check_path_cleanroom(query, "fleet_impact_query")
    loaded = _load_all_hydrated_graphs()
    fg, _ = _build_fleet_graph(topology_path=topology_path, hydrated_graphs=loaded)
    if not fg.get("ok", True):
        return {"ok": False, "query": query.strip(), "error": fg.get("error", "topology error")}
    q = query.strip()

    # Package query (`@kj/vault-core` or `vault-core:...`)
    target_repo = ""
    target_sub = ""
    if ":" in q and not q.startswith("@"):
        target_repo, target_sub = q.split(":", 1)
        target_repo = target_repo.strip()
        target_sub = target_sub.strip()
    elif q.startswith("@"):
        q_parts = q.split("/")
        base_pkg = "/".join(q_parts[:2]) if len(q_parts) >= 2 else q
        pkg_info = fg["contracts"]["shared_packages"].get(base_pkg)
        filtered_consumers: dict[str, list[dict]] = {}
        if pkg_info:
            for cons_repo, flist in pkg_info["consumers"].items():
                if len(q_parts) > 2:
                    matched = [
                        rec for rec in flist
                        if any(sp == q or sp.startswith(q + "/") for sp in (rec.get("specs") or [rec["spec"]]))
                    ]
                else:
                    matched = list(flist)
                if matched:
                    filtered_consumers[cons_repo] = matched
        c_count = sum(len(v) for v in filtered_consumers.values())
        return {
            "ok": bool(pkg_info and (len(q_parts) <= 2 or c_count > 0)),
            "query": q,
            "kind": "package",
            "package": base_pkg,
            "provider_repo": pkg_info["provider_repo"] if pkg_info else None,
            "cross_repo_consumers": filtered_consumers,
            "cross_repo_consumer_files": c_count,
            "consumers": filtered_consumers,
            "consumer_file_count": c_count,
        }
    else:
        target_repo = q

    local_br = None
    matched_provider_files: list[str] = []
    match_stems: set[str] = set()
    if target_sub:
        match_stems.add(Path(target_sub).stem.lower())
    if target_repo in loaded and target_sub:
        prov_graph = loaded[target_repo][1]
        local_br = _query_blast_radius(prov_graph, target_sub)
        prov_files = prov_graph.get("nodes", {}).get("files", {})
        ts_lo = target_sub.lower()
        for pf, pnd in sorted(prov_files.items()):
            exps = pnd.get("exports") or []
            if pf == target_sub or pf.lower() == ts_lo or target_sub in exps or any(e.lower() == ts_lo for e in exps):
                matched_provider_files.append(pf)
                p_stem = Path(pf).stem.lower()
                if p_stem and p_stem != "index":
                    match_stems.add(p_stem)
                # Also match relative subpath without `src/` prefix and extension (e.g. `src/crypto.ts` -> `crypto`)
                rel_no_src = re.sub(r"^src/", "", pf)
                rel_no_ext = re.sub(r"\.(?:[cm]?tsx?|[cm]?jsx?)$", "", rel_no_src).lower()
                if rel_no_ext.endswith("/index"):
                    rel_no_ext = rel_no_ext[:-6]
                if rel_no_ext and rel_no_ext != "index":
                    match_stems.add(rel_no_ext)

    downstream: dict[str, list[dict]] = {}
    for pkg, info in fg["contracts"]["shared_packages"].items():
        if info["provider_repo"] != target_repo:
            continue
        for cons_repo, flist in info["consumers"].items():
            matched_files = [
                rec for rec in flist
                if not match_stems
                or any(
                    sp == pkg or any(ms in sp.lower() for ms in match_stems)
                    for sp in (rec.get("specs") or [rec["spec"]])
                )
            ]
            if matched_files:
                ex_list = downstream.setdefault(cons_repo, [])
                ex_files = {x["file"] for x in ex_list}
                for mf in matched_files:
                    if mf["file"] not in ex_files:
                        ex_list.append(mf)
                        ex_files.add(mf["file"])

    ci_downstream: list[str] = []
    if target_repo == "fleet-ci-gate":
        ci_downstream = sorted(r for r in loaded if r != "fleet-ci-gate")

    contracts, providers = _service_impact(
        fg["contracts"], target_repo, target_sub, matched_provider_files, downstream,
    )
    return {
        "ok": bool(local_br or downstream or providers or ci_downstream or target_repo in loaded),
        "query": q,
        "repo": target_repo,
        "target": target_sub,
        "matched_provider_files": matched_provider_files,
        "local_blast_radius": local_br,
        "cross_repo_consumers": downstream,
        "cross_repo_consumer_files": sum(len(v) for v in downstream.values()),
        "cross_repo_providers": providers,
        "cross_repo_provider_files": sum(len(v) for v in providers.values()),
        "contracts": contracts,
        "ci_downstream_repos": ci_downstream,
    }


def _safe_nonneg_int(val: object, field: str) -> int:
    if val is None:
        return 0
    if (isinstance(val, bool) or not isinstance(val, (int, float))
            or isinstance(val, float) and not math.isfinite(val)):
        raise ValueError(f"invalid numeric telemetry count for {field}: {val!r}")
    iv = int(val)
    if iv < 0 or iv != val:
        raise ValueError(f"telemetry count for {field} must be a non-negative integer: {val!r}")
    return iv


def _runtime_windows(tel: dict, graph: dict, min_window_days: int) -> dict:
    """Keep database counter history separate from the coverage of HTTP buckets."""
    snapshot = tel.get("window_mode") == "snapshot_diff" or "window_start" in tel
    mode = "snapshot_diff" if snapshot else tel.get("window_mode") or "stats_reset"
    complete = not graph.get("incomplete") and not graph.get("sparse")
    reset = _parse_iso_dt(tel.get("stats_reset"))
    collected = _parse_iso_dt(tel.get("collected_at"))
    start = _parse_iso_dt(tel.get("window_start")) if snapshot else reset
    days = None
    sufficient = False
    warnings = []
    if mode != "http_only":
        if start is None:
            field = "window_start" if snapshot else "stats_reset"
            warnings.append(f"{field} missing or invalid; refusing dead_candidate verdicts")
        elif collected is None:
            warnings.append("collected_at missing or invalid; refusing dead_candidate verdicts (no wall-clock fallback)")
        else:
            seconds = (collected - start).total_seconds()
            days = round(seconds / 86400.0, 4)
            if snapshot:
                if seconds <= 0:
                    warnings.append("collected_at must be after window_start")
                if tel.get("stats_reset_stable") is not True:
                    warnings.append("stats_reset_stable must be true")
                if "snapshot_count" in tel:
                    try:
                        if _safe_nonneg_int(tel["snapshot_count"], "snapshot_count") < 2:
                            warnings.append("snapshot_count must be at least 2")
                    except ValueError as exc:
                        warnings.append(str(exc))
                if tel.get("stats_reset") is not None:
                    if reset is None:
                        warnings.append("invalid stats_reset")
                    elif reset > start:
                        warnings.append("stats_reset occurred after window_start")
            if complete and seconds < min_window_days * 86400:
                warnings.append(f"observation window ({round(seconds / 86400.0, 2)}d) < {min_window_days}d; refusing dead_candidate verdicts")
            sufficient = complete and not warnings

    if not complete:
        warnings.append("static repo-graph is incomplete or sparse; refusing dead_candidate verdicts")
    # Legacy telemetry measured all three sections over the same interval.
    route_sufficient = sufficient
    http_days = tel.get("http_window_days")
    if "http_window_days" in tel or mode == "http_only":
        if (isinstance(http_days, bool) or not isinstance(http_days, (int, float))
                or http_days < 0 or isinstance(http_days, float) and not math.isfinite(http_days)):
            warnings.append("http_window_days must be a non-negative finite number")
            http_days = None
            route_sufficient = False
        else:
            route_sufficient = complete and http_days >= min_window_days
            if http_days < min_window_days:
                warnings.append(f"HTTP observation window ({http_days}d) < {min_window_days}d")
    if tel.get("http_overlap_conflict") is True:
        route_sufficient = False
        warnings.append("http_overlap_conflict: overlapping HTTP buckets cannot be summed safely")
    return {
        "window_mode": mode,
        "window_start": tel.get("window_start"),
        "stats_reset": tel.get("stats_reset"),
        "stats_reset_stable": tel.get("stats_reset_stable"),
        "collected_at": collected.isoformat() if collected else tel.get("collected_at"),
        "window_days": days,
        "min_window_days": min_window_days,
        "window_sufficient": sufficient,
        "http_window_days": http_days,
        "route_window_sufficient": route_sufficient,
        "warning": "; ".join(warnings) or None,
    }


def _compute_runtime_overlay(
    graph: dict,
    telemetry_path: Path,
    *,
    min_window_days: int = 30,
    extra_safelist: list[str] | None = None,
) -> dict:
    """Safely overlay offline read-only runtime telemetry JSON onto repo-graph.json (stats_reset + safelist guarded)."""
    tel, terr = _safe_read_external_json(telemetry_path, "telemetry", max_bytes=16 * 1024 * 1024)
    if terr or tel is None:
        return {"ok": False, "error": terr or "telemetry read failed"}

    windows = _runtime_windows(tel, graph, min_window_days)
    _check_cleanroom_strings(extra_safelist, "safelist")
    safelist_pats = list(DEFAULT_OVERLAY_SAFELIST) + [x.strip() for x in (extra_safelist or []) if x.strip()]

    def _is_safelisted(name: str, is_route: bool = False) -> bool:
        low = name.lower()
        if is_route:
            segs = [seg for seg in low.strip("/").split("/") if seg]
            return any(fnmatch.fnmatch(low, pat.lower()) for pat in safelist_pats) or any(
                fnmatch.fnmatch(seg, pat.lower()) for seg in segs for pat in safelist_pats
            )
        base = low.split(".")[-1]
        return any(fnmatch.fnmatch(base, pat.lower()) or fnmatch.fnmatch(low, pat.lower()) for pat in safelist_pats)

    has_tables_obs = windows["window_mode"] != "http_only" and isinstance(tel.get("tables"), list)
    has_rpcs_obs = windows["window_mode"] != "http_only" and isinstance(tel.get("rpcs"), list)
    has_routes_obs = isinstance(tel.get("routes"), list)

    rt_tables_qual: dict[str, int] = {}
    rt_tables_bare: dict[str, int] = {}
    rt_rpcs_qual: dict[str, int] = {}
    rt_rpcs_bare: dict[str, int] = {}
    rt_routes: dict[str, int] = {}

    rt_rpcs_sig: dict[str, int] = {}
    tbl_counter_keys = ("seq_scan", "idx_scan", "n_tup_ins", "n_tup_upd", "n_tup_del", "hits")
    rpc_counter_keys = ("calls", "hits")
    rt_counter_keys = ("hits", "requests")

    try:
        if has_tables_obs:
            for row in tel["tables"]:
                if not isinstance(row, dict) or not row.get("name"):
                    continue
                present_k = [k for k in tbl_counter_keys if row.get(k) is not None]
                if not present_k:
                    continue  # No measured counter present; keep unobserved instead of synthetic zero
                raw_name = str(row["name"]).strip().lower()
                sch = str(row.get("schema") or "").strip().lower()
                if "." in raw_name:
                    qname = raw_name
                    bname = raw_name.split(".", 1)[1]
                elif sch:
                    qname = f"{sch}.{raw_name}"
                    bname = raw_name
                else:
                    qname = ""
                    bname = raw_name
                hits = sum(_safe_nonneg_int(row.get(k), k) for k in present_k)
                if qname:
                    rt_tables_qual[qname] = rt_tables_qual.get(qname, 0) + hits
                else:
                    rt_tables_bare[bname] = rt_tables_bare.get(bname, 0) + hits

        if has_rpcs_obs:
            for row in tel["rpcs"]:
                if not isinstance(row, dict) or not row.get("name"):
                    continue
                present_k = [k for k in rpc_counter_keys if row.get(k) is not None]
                if not present_k:
                    continue  # No measured counter present; keep unobserved
                raw_full = str(row["name"]).strip().lower()
                sch = str(row.get("schema") or "").strip().lower()
                hits = _safe_nonneg_int(row.get(present_k[0]), present_k[0])
                if "(" in raw_full:
                    sig_k = raw_full if "." in raw_full.split("(", 1)[0] else (f"{sch}.{raw_full}" if sch else raw_full)
                    rt_rpcs_sig[sig_k] = rt_rpcs_sig.get(sig_k, 0) + hits
                else:
                    if "." in raw_full:
                        rt_rpcs_qual[raw_full] = rt_rpcs_qual.get(raw_full, 0) + hits
                    elif sch:
                        rt_rpcs_qual[f"{sch}.{raw_full}"] = rt_rpcs_qual.get(f"{sch}.{raw_full}", 0) + hits
                    else:
                        rt_rpcs_bare[raw_full] = rt_rpcs_bare.get(raw_full, 0) + hits

        if has_routes_obs:
            for row in tel["routes"]:
                if not isinstance(row, dict) or not row.get("route"):
                    continue
                present_k = [k for k in rt_counter_keys if row.get(k) is not None]
                if not present_k:
                    continue  # No measured counter present; keep unobserved
                rpath = str(row["route"]).rstrip("/") or "/"
                hits = _safe_nonneg_int(row.get(present_k[0]), present_k[0])
                rt_routes[rpath] = rt_routes.get(rpath, 0) + hits
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    sql_tables = graph.get("nodes", {}).get("sql_tables", {})
    sql_rpcs = graph.get("nodes", {}).get("sql_rpcs", {})
    routes = graph.get("nodes", {}).get("routes", [])

    dead_tables: list[str] = []
    safelisted_tables: list[str] = []
    static_only_tables: list[str] = []
    runtime_unlinked_tables: list[str] = []
    unobserved_tables: list[str] = []

    tbl_bare_counts: dict[str, int] = collections.Counter(
        (tv.get("name") or tk.split(".")[-1]).lower() for tk, tv in sql_tables.items()
    )

    trigger_fn_sn: set[tuple[str, str]] = set()
    for _tk, _tv in sql_tables.items():
        tsch = str(_tv.get("schema", "public"))
        for trig in _tv.get("triggers") or []:
            fref = str(trig.get("function") or "").strip().split("(")[0].strip()
            if not fref:
                continue
            if "." in fref:
                fs, fn = [part.strip('"').lower() for part in fref.split(".", 1)]
            else:
                fs, fn = tsch.lower(), fref.strip('"').lower()
            trigger_fn_sn.add((fs, fn))
            if "." not in fref:
                trigger_fn_sn.add(("public", fn))

    for tk, tv in sorted(sql_tables.items()):
        tkl = tk.lower()
        tname = (tv.get("name") or tk.split(".")[-1]).lower()
        has_static = bool(
            tv.get("route_callers")
            or tv.get("transitive_route_callers")
            or tv.get("rpc_route_callers")
            or tv.get("service_files")
            or tv.get("referenced_by_rpcs")
            or tv.get("referenced_by_views")
        )
        if not has_tables_obs:
            unobserved_tables.append(tk)
            continue
        if tkl in rt_tables_qual:
            hits = rt_tables_qual[tkl]
        elif tname in rt_tables_bare and tbl_bare_counts[tname] == 1:
            hits = rt_tables_bare[tname]
        else:
            unobserved_tables.append(tk)
            continue
        if hits > 0 and not has_static:
            runtime_unlinked_tables.append(tk)
        elif hits == 0:
            if _is_safelisted(tkl):
                safelisted_tables.append(tk)
            elif has_static:
                static_only_tables.append(tk)
            elif windows["window_sufficient"]:
                dead_tables.append(tk)

    dead_rpcs: list[str] = []
    safelisted_rpcs: list[str] = []
    static_only_rpcs: list[str] = []
    runtime_unlinked_rpcs: list[str] = []
    unobserved_rpcs: list[str] = []

    # Count overloads per schema-qualified & bare name so signature-less telemetry never conflates overloads
    rpc_sch_counts: dict[str, int] = collections.Counter(_sql_rpc_schema_name(k) for k in sql_rpcs)
    rpc_bare_counts: dict[str, int] = collections.Counter(_sql_rpc_base_name(k) for k in sql_rpcs)

    for rk, rv in sorted(sql_rpcs.items()):
        r_sig = rk.strip().lower()
        r_sig_nosch = r_sig.split(".", 1)[-1]
        r_sch = _sql_rpc_schema_name(rk)
        r_bare = _sql_rpc_base_name(rk)
        rsn = (str(rv.get("schema", "public")).lower(), str(rv.get("name", "")).lower())
        has_static = bool(
            rv.get("route_callers")
            or rv.get("transitive_route_callers")
            or rv.get("rpc_route_callers")
            or rv.get("called_by_rpcs")
            or rv.get("service_files")
            or rsn in trigger_fn_sn
        )
        if not has_rpcs_obs:
            unobserved_rpcs.append(rk)
            continue
        if r_sig in rt_rpcs_sig:
            hits = rt_rpcs_sig[r_sig]
        elif r_sig_nosch in rt_rpcs_sig and rpc_bare_counts[r_bare] == 1:
            hits = rt_rpcs_sig[r_sig_nosch]
        elif r_sch in rt_rpcs_qual and rpc_sch_counts[r_sch] == 1:
            hits = rt_rpcs_qual[r_sch]
        elif r_bare in rt_rpcs_bare and rpc_bare_counts[r_bare] == 1:
            hits = rt_rpcs_bare[r_bare]
        else:
            unobserved_rpcs.append(rk)
            continue
        if hits > 0 and not has_static:
            runtime_unlinked_rpcs.append(rk)
        elif hits == 0:
            if _is_safelisted(r_sch):
                safelisted_rpcs.append(rk)
            elif has_static:
                static_only_rpcs.append(rk)
            elif windows["window_sufficient"]:
                dead_rpcs.append(rk)

    zero_hit_routes: list[str] = []
    unobserved_routes: list[str] = []
    for rt in routes:
        if rt.get("kind") and rt.get("kind") not in HTTP_ROUTE_KINDS:
            continue
        rpath = (rt.get("route") or "").rstrip("/") or "/"
        if not rpath:
            continue
        if not has_routes_obs or rpath not in rt_routes:
            unobserved_routes.append(rpath)
            continue
        if rt_routes[rpath] == 0 and windows["route_window_sufficient"] and not _is_safelisted(rpath, is_route=True):
            zero_hit_routes.append(rpath)

    return {
        "ok": True,
        "repo": graph["repo"],
        **windows,
        "observed_sections": {
            "tables": has_tables_obs,
            "rpcs": has_rpcs_obs,
            "routes": has_routes_obs,
        },
        "counts": {
            "dead_table_candidates": len(dead_tables),
            "safelisted_zero_hit_tables": len(safelisted_tables),
            "static_only_zero_hit_tables": len(static_only_tables),
            "runtime_unlinked_tables": len(runtime_unlinked_tables),
            "unobserved_tables": len(unobserved_tables),
            "dead_rpc_candidates": len(dead_rpcs),
            "safelisted_zero_hit_rpcs": len(safelisted_rpcs),
            "static_only_zero_hit_rpcs": len(static_only_rpcs),
            "runtime_unlinked_rpcs": len(runtime_unlinked_rpcs),
            "unobserved_rpcs": len(unobserved_rpcs),
            "zero_hit_routes": len(zero_hit_routes),
            "unobserved_routes": len(unobserved_routes),
        },
        "dead_table_candidates": dead_tables[:100],
        "safelisted_zero_hit_tables": safelisted_tables[:50],
        "static_only_zero_hit_tables": static_only_tables[:50],
        "runtime_unlinked_tables": runtime_unlinked_tables[:50],
        "dead_rpc_candidates": dead_rpcs[:100],
        "runtime_unlinked_rpcs": runtime_unlinked_rpcs[:50],
        "zero_hit_routes": sorted(set(zero_hit_routes))[:100],
    }


def _atomic_write_external(out_path: Path, content: str) -> None:
    """Safe clean-room-checked, symlink-refusing atomic write for external `--output` paths."""
    _check_path_cleanroom(str(out_path), "output")
    if ".." in out_path.parts:
        _refuse(f"output path contains parent traversal: {out_path!r}")
    anchored = out_path if out_path.is_absolute() else (Path(os.getcwd()) / out_path)
    if os.path.lexists(anchored) and anchored.is_symlink():
        _refuse(f"refusing symlink target in output path: {anchored}")
    dir_fd = _open_dir_fd_no_symlink(anchored.parent, create=True, mode=0o755)
    if dir_fd is None:
        _refuse(f"refusing symlinked or unsafe parent in output path: {out_path}")
    _check_path_cleanroom(str(anchored.parent.resolve()), "output_parent")
    tmp_name = f".{out_path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    fd = -1
    created_tmp = False
    try:
        fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644, dir_fd=dir_fd)
        created_tmp = True
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fd = -1
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, out_path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        created_tmp = False
    finally:
        if fd >= 0:
            os.close(fd)
        if created_tmp:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)

def collect_snapshot(
    root: Path,
    *,
    target_rel: str | None = None,
    no_cache: bool = False,
    mode: str = "full",
    use_live_cache: bool = False,
    info: _GitInfo | None = None,
) -> dict:
    _ensure_cold_modules()
    root_res = root.resolve()
    fp: str | None = None
    state = _collect_git_state(root_res, info) if use_live_cache and not no_cache else None
    if state:
        fp = _compute_live_fingerprint(root_res, "snapshot", mode, target_rel or "", state)
        if fp:
            cached = _live_cache_load(root_res, "snapshot", mode, target_rel or "", fp)
            if isinstance(cached, dict) and cached.get("repo") and not cached.get("is_sparse") and not cached.get("incomplete"):
                live_manifest = _verify_context_manifest(root_res, planned_target_rel=target_rel, is_sparse=False)
                live_docs_index = _verify_docs_index(root_res, is_sparse=False)
                if (
                    live_manifest == cached.get("context_manifest")
                    and live_docs_index == cached.get("docs_index")
                ):
                    return cached

    files, materialized_files, top_counts, used_git, sparse_info, skip_worktree = _walk_repo_files(root_res, exclude_rel=target_rel, state=state)
    is_sparse = sparse_info is not None
    stacks = _detect_stacks(root_res, files)
    workflows = _parse_workflows(root_res, materialized_files)
    manifest = _verify_context_manifest(root_res, planned_target_rel=target_rel, tracked_set=skip_worktree, is_sparse=is_sparse)
    docs_index = _verify_docs_index(root_res, tracked_set=skip_worktree, is_sparse=is_sparse)

    pj = _safe_read_json_rel(root_res, "package.json")
    scripts: list[str] = []
    workspaces: list[str] = []
    if isinstance(pj, dict):
        if isinstance(pj.get("scripts"), dict):
            scripts = sorted(pj["scripts"].keys())[:20]
        ws = pj.get("workspaces")
        if isinstance(ws, list):
            workspaces = sorted(str(x) for x in ws)

    root_docs = [name for name in ("AGENTS.md", "ARCHITECTURE.md", "CLAUDE.md", "CONSTITUTION.md", "README.md") if name in files]
    docs_subdirs = sorted({f.split("/")[1] for f in files if f.startswith("docs/") and len(f.split("/")) > 2})

    snap: dict = {
        "repo": _repo_name(root_res, info),
        "mode": mode,
        "is_sparse": is_sparse,
        "stacks": stacks,
        "used_git_ls_files": used_git,
        "total_files": len(files),
        "top_dirs": top_counts,
        "root_docs": root_docs,
        "docs_subdirs": docs_subdirs,
        "docs_file_count": sum(1 for f in files if f.startswith("docs/")),
        "docs_index": docs_index,
        "context_manifest": manifest,
        "workflows": workflows,
        "scripts_sample": scripts,
        "workspaces": workspaces,
    }
    if "nextjs-supabase" in stacks:
        if mode == "structural":
            # Zero-churn structural surface: route prefix names, migrations/catalog presence (no volatile counts)
            prefixes = sorted(_next_route_prefixes(files))
            catalogs = [c for c in SUPABASE_KNOWN_CATALOGS if c in files]
            snap["supabase"] = {
                "has_migrations": any(f.startswith("supabase/migrations/") and f.endswith(".sql") for f in files),
                "route_prefixes": prefixes[:20],
                "existing_catalogs": catalogs,
            }
        else:
            snap["supabase"] = _inspect_nextjs_supabase(root_res, files, no_cache=no_cache)
    if "nextjs-turso" in stacks:
        if mode == "structural":
            snap["turso"] = {
                "route_prefixes": sorted(_next_route_prefixes(files))[:24],
                "has_migrations": any("migrations/" in f and f.endswith(".sql") for f in files),
                "has_manifest": any("api-route-manifest" in f for f in files),
                "db_dir_present": any(f.startswith(("src/db/", "db/")) for f in files),
            }
        else:
            snap["turso"] = _inspect_nextjs_turso(root_res, files)
    if "go" in stacks or "openapi-postgres" in stacks:
        go = _inspect_go_openapi(root_res, files)
        if mode == "structural":
            snap["go_openapi"] = {
                "has_openapi": bool(go.get("openapi_paths") or go.get("openapi_ops") or any("openapi" in f for f in files)),
                "has_schema_snapshot": "schema_tables" in go or "api/SCHEMA_SNAPSHOT.sql" in files,
                "go_cmds": go.get("go_cmds", []),
                "apps": go.get("apps", []),
                "packages": go.get("packages", []),
                "deploy_configs": go.get("deploy_configs", []),
            }
        else:
            snap["go_openapi"] = go
    if "rust" in stacks:
        snap["rust"] = _inspect_rust(root_res, files)
    extra = _inspect_python_swift_design(root_res, files, stacks)
    if extra:
        snap["extra"] = extra
    if sparse_info is not None:
        snap["sparse"] = sparse_info

    # Phase 2: PageRank hubs & circular import summary in full mode when source files are materialized
    snap_incomplete = False
    if mode == "full" and materialized_files:
        cg = _extract_code_graph(root_res, files, materialized_files)
        if cg.get("truncated_files", 0) > 0 or cg.get("discovery_errors"):
            snap_incomplete = True
            snap["incomplete"] = True
        if cg["hubs"] or cg["cycle_count"]:
            snap["code_graph"] = {
                "hubs": cg["hubs"][:15],
                "cycle_count": cg["cycle_count"],
                "cycles": cg["cycles"][:5],
            }

    if use_live_cache and not no_cache and not snap_incomplete and fp:
        _live_cache_save(root_res, "snapshot", mode, target_rel or "", fp, snap)
    return snap


def render_markdown_body(snap: dict, max_lines: int = 250, mode: str | None = None) -> str:
    eff_mode = mode or snap.get("mode") or "full"
    is_struct = eff_mode == "structural"
    label_scope = "tracked" if snap.get("used_git_ls_files") else "non-ignored"
    lines: list[str] = [
        FENCE_START,
        f"## Automated Repository Map — `{snap['repo']}`",
        "",
    ]
    if is_struct:
        lines.append(
            f"- **Stacks:** {', '.join(f'`{s}`' for s in snap['stacks'])} · **Mode:** `structural` · **Workflows:** `{len(snap['workflows'])}`"
        )
    else:
        lines.append(
            f"- **Stacks:** {', '.join(f'`{s}`' for s in snap['stacks'])} · **Files ({label_scope}):** `{snap['total_files']}` · **Workflows:** `{len(snap['workflows'])}` · **Docs files:** `{snap['docs_file_count']}`"
            + (f" · **Checkout:** sparse (`{snap['sparse']['materialized_files']}/{snap['sparse']['tracked_files']}` files materialized)" if snap.get("sparse") else "")
        )
    lines.append(
        f"- **Entry docs:** {', '.join(f'`{d}`' for d in snap['root_docs']) or 'none'} · **`docs/INDEX.md`:** `{'present' if snap['docs_index']['present'] else 'absent'}`"
    )
    cm = snap["context_manifest"]
    if cm["present"]:
        miss_r = cm["missing_required"]
        miss_o = cm["missing_optional"]
        status = f"BROKEN ({len(miss_r)} missing required)" if miss_r else "OK"
        if is_struct:
            lines.append(f"- **Context manifest (`.codex/context-manifest.json`):** `{status}`")
        else:
            lines.append(f"- **Context manifest (`.codex/context-manifest.json`):** `{cm['total']}` refs · `{status}`" + (f" · optional missing: `{len(miss_o)}`" if miss_o else ""))
        for mp in miss_r[:8]:
            lines.append(f"  - MISSING required: `{mp}`")

    if "supabase" in snap:
        sb = snap["supabase"]
        lines.extend(["", "### Next.js + Supabase Surface"])
        if is_struct:
            if sb.get("route_prefixes"):
                lines.append("- **API route prefixes:** " + ", ".join(f"`{p}`" for p in sb["route_prefixes"]))
            lines.append(f"- **SQL migrations:** `{'present' if sb.get('has_migrations') else 'absent'}`")
            if sb.get("existing_catalogs"):
                lines.append(f"- **Existing generated catalogs:** {', '.join(f'`{c}`' for c in sb['existing_catalogs'])}")
        else:
            if "route_auth_map" in sb:
                rm = sb["route_auth_map"]
                inc = " (incomplete)" if rm.get("incomplete") else ""
                lines.append(
                    f"- **API routes:** `{rm['api_route_count']}` · **Server actions:** `{rm['server_action_count']}` · "
                    f"**`service_role`:** `{rm['service_role_count']}` · **Session/RBAC:** `{rm['session_rbac_count']}` · "
                    f"**Cron/token:** `{rm['cron_or_token_count']}` · **Public explicit:** `{rm['public_explicit_count']}` · "
                    f"**Unclassified:** `{rm['unclassified_count']}` · **Mixed unguarded methods:** `{rm['unguarded_method_count']}`{inc}"
                )
            else:
                lines.append(f"- **API route files:** `{sb['api_route_files']}`")
            if "sql_rpc_map" in sb:
                sm = sb["sql_rpc_map"]
                sinc = " (incomplete)" if sm.get("incomplete") else ""
                lines.append(
                    f"- **SQL schema:** `{sm['migration_count']}` migrations · `{sm['function_count']}` RPCs/functions · `{sm['table_count']}` tables{sinc}"
                )
            else:
                lines.append(f"- **SQL migrations:** `{sb['migration_count']}`")
            if sb.get("top_route_prefixes"):
                pref_s = ", ".join(f"`{k}` ({v})" for k, v in sb["top_route_prefixes"])
                lines.append(f"- **Top route prefixes:** {pref_s}")
            if sb.get("existing_catalogs"):
                lines.append(f"- **Existing generated catalogs:** {', '.join(f'`{c}`' for c in sb['existing_catalogs'])}")

    if "turso" in snap:
        tr = snap["turso"]
        lines.extend(["", "### Next.js + Turso/Drizzle Surface"])
        if is_struct:
            if tr.get("route_prefixes"):
                lines.append("- **API route prefixes:** " + ", ".join(f"`{p}`" for p in tr["route_prefixes"]))
            lines.append(
                f"- **Migrations:** `{'present' if tr.get('has_migrations') else 'absent'}` · "
                f"**Route manifest:** `{'present' if tr.get('has_manifest') else 'absent'}` · "
                f"**DB modules:** `{'present' if tr.get('db_dir_present') else 'absent'}`"
            )
        else:
            parts = [f"**API route files:** `{tr['api_route_files']}`"]
            if "manifest_routes" in tr:
                parts.append(f"**Manifest routes:** `{tr['manifest_routes']}`")
            if "migration_count" in tr:
                parts.append(f"**Migrations:** `{tr['migration_count']}`")
            lines.append("- " + " · ".join(parts))
            if tr.get("top_route_prefixes"):
                lines.append("- **Top route prefixes:** " + ", ".join(f"`{k}` ({v})" for k, v in tr["top_route_prefixes"]))
            if tr.get("db_files"):
                lines.append("- **DB modules:** " + ", ".join(f"`{f}`" for f in tr["db_files"][:8]))

    if "go_openapi" in snap:
        go = snap["go_openapi"]
        lines.extend(["", "### Go + OpenAPI + PostgreSQL Surface"])
        if is_struct:
            lines.append(
                f"- **OpenAPI contract:** `{'present' if go.get('has_openapi') else 'absent'}` · "
                f"**Schema snapshot:** `{'present' if go.get('has_schema_snapshot') else 'absent'}`"
            )
            if go.get("go_cmds"):
                lines.append("- **Go `cmd/`:** " + ", ".join(f"`{c}`" for c in go["go_cmds"]))
            if go.get("apps"):
                lines.append("- **Apps:** " + ", ".join(f"`{a}`" for a in go["apps"]))
            if go.get("packages"):
                lines.append("- **Packages:** " + ", ".join(f"`{p}`" for p in go["packages"]))
            if go.get("deploy_configs"):
                lines.append("- **Deploy configs:** " + ", ".join(f"`{c}`" for c in go["deploy_configs"]))
        else:
            if go.get("openapi_paths") or go.get("openapi_ops"):
                lines.append(f"- **OpenAPI contract:** `{go.get('openapi_paths', 0)}` paths · `{go.get('openapi_ops', 0)}` operations")
            if "schema_tables" in go:
                lines.append(
                    f"- **Schema snapshot:** `{go['schema_tables']}` tables · "
                    f"`{go['schema_enable_rls']}` ENABLE RLS · `{go['schema_force_rls']}` FORCE RLS · "
                    f"`{go['schema_triggers']}` triggers · `{go['schema_functions']}` functions"
                )
            if go.get("go_cmds"):
                lines.append("- **Go `cmd/`:** " + ", ".join(f"`{c}`" for c in go["go_cmds"]))
            if go.get("go_internal_packages"):
                lines.append(
                    f"- **Go `internal/` ({go['go_internal_pkg_count']} pkgs):** "
                    + ", ".join(f"`{k}` ({v})" for k, v in go["go_internal_packages"][:12])
                )
            if go.get("apps"):
                lines.append("- **Apps:** " + ", ".join(f"`{a}`" for a in go["apps"]))
            if go.get("packages"):
                lines.append("- **Packages:** " + ", ".join(f"`{p}`" for p in go["packages"]))
            if go.get("deploy_configs"):
                lines.append("- **Deploy configs:** " + ", ".join(f"`{c}`" for c in go["deploy_configs"]))

    if "rust" in snap:
        rs = snap["rust"]
        lines.extend(["", "### Rust Surface"])
        if rs.get("package"):
            lines.append(f"- **Package:** `{rs['package']}`")
        if rs.get("bins"):
            lines.append("- **Binaries:** " + ", ".join(f"`{b}`" for b in rs["bins"]))
        if rs.get("workspace_members"):
            lines.append("- **Workspace members:** " + ", ".join(f"`{m}`" for m in rs["workspace_members"]))
        if rs.get("contracts"):
            lines.append("- **Contracts:** " + ", ".join(f"`{c}`" for c in rs["contracts"]))

    if "extra" in snap:
        ex = snap["extra"]
        if "design_count" in ex:
            lines.extend(["", "### Design Library Surface"])
            if is_struct:
                if ex.get("tools"):
                    lines.append("- **Build tools:** " + ", ".join(f"`{t}`" for t in ex["tools"]))
            else:
                lines.append(f"- **`designs.json` entries:** `{ex['design_count']}` · **`pieces/` dirs:** `{ex['piece_dirs']}`")
                if ex.get("tools"):
                    lines.append("- **Build tools:** " + ", ".join(f"`{t}`" for t in ex["tools"]))
        if "swift_files" in ex:
            lines.extend(["", "### Swift / iOS Surface"])
            if is_struct:
                lines.append(f"- **Projects:** {', '.join(f'`{p}`' for p in ex.get('xcode_projects', [])) or 'none'}")
            else:
                lines.append(f"- **Swift files:** `{ex['swift_files']}` · **Projects:** {', '.join(f'`{p}`' for p in ex.get('xcode_projects', [])) or 'none'}")
        if "py_files" in ex:
            lines.extend(["", "### Python Surface"])
            if is_struct:
                lines.append(f"- **Root scripts:** {', '.join(f'`{p}`' for p in ex.get('py_roots', [])) or 'none'}")
            else:
                lines.append(f"- **Python files:** `{ex['py_files']}` · **Root scripts:** {', '.join(f'`{p}`' for p in ex.get('py_roots', [])) or 'none'}")
            if ex.get("systemd_units"):
                lines.append("- **Systemd units:** " + ", ".join(f"`{u}`" for u in ex["systemd_units"]))

    if is_struct:
        top_names = sorted(k for k in snap["top_dirs"].keys() if k != ".")
        lines.extend(["", "### Top-Level Directories", ""])
        lines.append(", ".join(f"`{d}/`" for d in top_names) or "(root only)")
    else:
        lines.extend(["", "### Top-Level Layout", "", "| Path | Files |", "|---|---:|"])
        for path_name, count in sorted(snap["top_dirs"].items(), key=lambda kv: (-kv[1], kv[0]))[:16]:
            label = "(root)" if path_name == "." else f"`{path_name}/`"
            lines.append(f"| {label} | {count} |")

    if not is_struct and snap.get("code_graph", {}).get("hubs"):
        cg = snap["code_graph"]
        lines.extend(["", "### Core Module Hubs (PageRank)", "", "| Module | In | Out | Key Exports |", "|---|---:|---:|---|"])
        for hb in cg["hubs"][:12]:
            ex_s = ", ".join(f"`{e}`" for e in hb.get("exports", [])[:4]) or "—"
            lines.append(f"| `{hb['file']}` | {hb['in_degree']} | {hb['out_degree']} | {ex_s} |")
        if cg.get("cycle_count", 0) > 0:
            cyc_s = "; ".join(" ↔ ".join(f"`{x}`" for x in c[:4]) for c in cg.get("cycles", [])[:3])
            lines.append(f"- **Import cycles:** `{cg['cycle_count']}` ({cyc_s})")

    if snap["workflows"]:
        lines.extend(["", "### CI Workflows", "", "| Workflow | Triggers | Runners |", "|---|---|---|"])
        for wf in snap["workflows"][:20]:
            trigs = ", ".join(wf["triggers"]) or "—"
            runs = ", ".join(f"`{r}`" for r in wf["runners"]) or "—"
            lines.append(f"| `{wf['file']}` | {trigs} | {runs} |")

    if snap["docs_subdirs"]:
        lines.extend(["", f"**`docs/` sections:** {', '.join(f'`{d}/`' for d in snap['docs_subdirs'][:16])}"])

    if is_struct:
        lines.extend([
            "",
            "- **Quick queries:** `fleet-repo-map brief <path> --live` · `fleet-repo-map diff-impact --base origin/main --live` · `fleet-repo-map blast-radius <table|rpc|route|file> --live`",
        ])
    lines.extend(["", FENCE_END])
    if len(lines) > max_lines:
        lines = lines[: max_lines - 2] + ["_...truncated to max-lines budget..._", FENCE_END]
    return "\n".join(lines)


def _frontmatter_for_target(target_rel: str, repo_name: str) -> str:
    if not target_rel.startswith("docs/"):
        return ""
    return (
        "---\n"
        f"title: \"{repo_name} Automated Repository Map\"\n"
        "status: current\n"
        "owner: engineering\n"
        "generated_by: fleet-repo-map\n"
        "---\n\n"
    )


def build_target_content(root_res: Path, target_rel: str, snap: dict, max_lines: int) -> str:
    body = render_markdown_body(snap, max_lines=max_lines)
    existing, err = _safe_read_text_rel(root_res, target_rel)
    if err and err != "missing":
        _refuse(f"target {target_rel!r} failed safe read ({err})")
    if existing is not None:
        n_start = existing.count(FENCE_START)
        n_end = existing.count(FENCE_END)
        if (n_start, n_end) not in ((0, 0), (1, 1)):
            sys.stderr.write(
                f"fleet-repo-map: malformed fence markers in {target_rel} (start={n_start}, end={n_end})\n"
            )
            raise SystemExit(2)
        if n_start == 1 and n_end == 1:
            norm_existing = existing.replace("\r\n", "\n")
            s_idx = norm_existing.index(FENCE_START)
            e_idx = norm_existing.index(FENCE_END) + len(FENCE_END)
            if e_idx <= s_idx or norm_existing.index(FENCE_END) < s_idx:
                sys.stderr.write(f"fleet-repo-map: inverted fence markers in {target_rel}\n")
                raise SystemExit(2)
            updated = norm_existing[:s_idx] + body + norm_existing[e_idx:]
            return updated if updated.endswith("\n") else updated + "\n"
    header = _frontmatter_for_target(target_rel, snap["repo"])
    note = "> Auto-generated by `fleet-repo-map`. Do not edit inside the fenced block.\n\n"
    return header + note + body + "\n"


# --- END DEFER ---
SUBCOMMANDS = (
    "graph", "slice", "blast-radius", "diff-impact", "brief", "health", "hydrate",
    "fleet-graph", "fleet-impact", "overlay", "capabilities",
    "tests-for", "pack", "risk-rank", "invariants", "env-audit",
)


class _QueryHelpFormatter(argparse.HelpFormatter):
    """Keep argparse's validation, but load its Python 3.14 color theme on first use."""

    def _set_color(self, color):
        # The formatter is constructed even for successful non-interactive
        # queries. Older argparse versions do not call this hook.
        self._requested_color = color

    def __getattr__(self, name):
        if name in ("_theme", "_decolor") and "_requested_color" in vars(self):
            super()._set_color(self._requested_color)
            return vars(self)[name]
        raise AttributeError(name)


def _parse_args(parser: argparse.ArgumentParser, argv: list[str]) -> argparse.Namespace:
    """Suggest corrections without executing them. Syntax errors must stay fail-closed."""
    args, extra = parser.parse_known_args(argv)
    if extra:
        token = extra[0].split("=", 1)[0]
        options = re.findall(r"--[\w-]+", parser.format_usage())
        hint = ""
        if token.startswith("-"):
            import difflib
            match = difflib.get_close_matches(token, options, n=1, cutoff=0.7)
            if match:
                hint = f" Did you mean {match[0]}?"
        elif token == "verify" and "--check" in options:
            hint = " Use --check --mode structural to verify the map."
        elif "--root" in options:
            hint = " Use --root PATH for the repository."
        parser.error(f"unrecognized arguments: {' '.join(extra)}{hint}")
    return args


# --- DEFER: _70_admin ---
def _run_admin_command(cmd: str, rest: list[str]) -> int:
    if cmd == "hydrate":
        _load_section("_20_hydrate")
        check_cleanroom(root=Path(os.getcwd()), raw_root=os.getcwd())
        ap = argparse.ArgumentParser(prog="fleet-repo-map hydrate")
        ap.add_argument("--root", default=None)
        ap.add_argument("--repo", default=None, help="GitHub owner/repo slug")
        ap.add_argument("--sha", default=None, help="Target commit SHA (defaults to HEAD)")
        ap.add_argument("--artifact", default="repo-graph")
        ap.add_argument("--allow-latest", action="store_true", help="Fallback to latest artifact if exact SHA unavailable")
        ap.add_argument("--force", action="store_true")
        ap.add_argument("--json", action="store_true")
        args = _parse_args(ap, rest)
        root_res: Path | None = None
        if args.root:
            check_cleanroom(raw_root=args.root)
            rpath = Path(args.root)
            check_cleanroom(root=rpath, raw_root=args.root)
            if not rpath.is_dir():
                sys.stderr.write(f"fleet-repo-map: root not found: {args.root}\n")
                return 1
            root_res = rpath.resolve()
        elif not args.repo:
            check_cleanroom(raw_root=os.getcwd())
            rpath = Path(os.getcwd())
            check_cleanroom(root=rpath, raw_root=os.getcwd())
            root_res = rpath.resolve()
        res = _hydrate_ci_graph(
            root_res,
            repo_slug=args.repo,
            sha=args.sha,
            artifact_name=args.artifact,
            allow_latest=bool(args.allow_latest),
            force=bool(args.force),
        )
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            if res.get("ok"):
                print(f"fleet-repo-map hydrate: OK {res.get('repo')}@{str(res.get('sha', ''))[:12]} (cached={res.get('cached')}) -> {res.get('path')}")
            else:
                print(f"fleet-repo-map hydrate: ERROR {res.get('error')}", file=sys.stderr)
        return 0 if res.get("ok") else 1

    if cmd == "fleet-graph":
        check_cleanroom(root=Path(os.getcwd()), raw_root=os.getcwd())
        ap = argparse.ArgumentParser(prog="fleet-repo-map fleet-graph")
        ap.add_argument("--topology", default=None, help="Optional path to fleet-topology.json")
        ap.add_argument("--output", default=None, help="Optional JSON output path")
        ap.add_argument("--markdown-out", default=None, help="Optional Markdown summary output path")
        ap.add_argument("--json", action="store_true")
        args = _parse_args(ap, rest)

        def _prepare_ext_out(raw_out: str, label: str) -> Path:
            _check_path_cleanroom(raw_out, label)
            p_raw = Path(raw_out)
            if ".." in p_raw.parts:
                _refuse(f"{label} contains parent traversal: {raw_out!r}")
            return p_raw if p_raw.is_absolute() else (Path(os.getcwd()) / p_raw)

        out_p = _prepare_ext_out(args.output, "output") if args.output else None
        md_out_p = _prepare_ext_out(args.markdown_out, "markdown_out") if args.markdown_out else None
        topo_p = Path(args.topology) if args.topology else None
        if args.topology:
            _check_path_cleanroom(args.topology, "topology")
        _load_section("_70_fleet")
        fg, md = _build_fleet_graph(topology_path=topo_p)
        if not fg.get("ok", True):
            if args.json:
                print(json.dumps(fg, indent=2, sort_keys=True))
            else:
                print(f"fleet-repo-map fleet-graph: ERROR {fg.get('error')}", file=sys.stderr)
            return 1
        if out_p is not None:
            _atomic_write_external(out_p, json.dumps(fg, indent=2, sort_keys=True) + "\n")
        if md_out_p is not None:
            _atomic_write_external(md_out_p, md)
        if args.json:
            print(json.dumps(fg, indent=2, sort_keys=True))
        elif not args.output:
            sys.stdout.write(md)
        else:
            print(f"fleet-repo-map fleet-graph: wrote {args.output} ({fg['repo_count']} repos)")
        return 0

    if cmd == "fleet-impact":
        check_cleanroom(root=Path(os.getcwd()), raw_root=os.getcwd())
        ap = argparse.ArgumentParser(prog="fleet-repo-map fleet-impact")
        ap.add_argument("target", help="<repo>:<file_or_symbol> or <@scope/pkg>")
        ap.add_argument("--topology", default=None)
        ap.add_argument("--json", action="store_true")
        ap.add_argument("--strict-exit", action="store_true")
        args = _parse_args(ap, rest)
        topo_p = Path(args.topology) if args.topology else None
        _load_section("_70_fleet")
        _load_section("_70_lookup")
        res = _query_fleet_impact(args.target, topology_path=topo_p)
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            print(f"Fleet impact `{args.target}` (ok={res['ok']}, cross_repo_files={res.get('cross_repo_consumer_files', 0)})")
            for rn, flist in sorted((res.get("cross_repo_consumers") or {}).items()):
                print(f"  {rn}: {len(flist)} file(s) — " + ", ".join(x["file"] for x in flist[:6]))
            for rn, flist in sorted((res.get("cross_repo_providers") or {}).items()):
                print(f"  Calls {rn}: {len(flist)} file(s) — " + ", ".join(x["file"] for x in flist[:6]))
            if res.get("error"):
                print(f"fleet-repo-map fleet-impact: ERROR {res['error']}", file=sys.stderr)
            if res.get("ci_downstream_repos"):
                print("  CI downstream:", ", ".join(res["ci_downstream_repos"]))
        if res.get("error"):
            return 1
        return 1 if (args.strict_exit and not res["ok"]) else 0

# --- END DEFER ---
def _run_subcommand(cmd: str, rest: list[str]) -> int:
    if cmd in ("hydrate", "fleet-graph", "fleet-impact"):
        _load_section("_70_admin")
        return _run_admin_command(cmd, rest)

    ap = argparse.ArgumentParser(prog=f"fleet-repo-map {cmd}", formatter_class=_QueryHelpFormatter)
    if cmd in ("slice", "blast-radius"):
        ap.add_argument("target", help="Repo-relative file path, API route, SQL table, or RPC name")
    elif cmd in ("brief", "tests-for", "pack"):
        ap.add_argument("targets", nargs="*", help="Optional files, routes, tables, or RPCs")
    ap.add_argument("--root", default=os.getcwd())
    ap.add_argument("--json", action="store_true")
    if cmd != "capabilities":
        ap.add_argument("--live", action="store_true", help="Use bounded working-tree LRU cache + CI hydration")
        ap.add_argument("--no-cache", action="store_true")
    if cmd == "graph":
        ap.add_argument("--output", default=None, help="Write unified repo-graph.json to path")
    if cmd == "env-audit":
        ap.add_argument("--plan", required=True, help="Names-only Infisical sync-plan-v2 or repos JSON file")
    if cmd in ("pack", "diff-impact", "tests-for", "invariants", "health"):
        ap.add_argument("--fleet-graph", help="Local fleet-graph.json with verified contracts")
    if cmd in ("pack", "risk-rank"):
        ap.add_argument("--telemetry-dir", help="Directory of production HTTP snapshot JSONL files")
    if cmd in ("slice", "blast-radius"):
        ap.add_argument("--strict-exit", action="store_true", help="Exit 1 when target is not found (ok=False)")
    if cmd in ("diff-impact", "tests-for", "pack", "invariants"):
        files = ap.add_mutually_exclusive_group()
        files.add_argument("--files", default=None, help="Comma-separated explicit repo-relative files")
        files.add_argument("--files-from", metavar="PATH", help="NUL- or newline-delimited repo-relative paths (- for stdin)")
        ap.add_argument("--no-worktree-status", action="store_true", help="Skip git status and status-dependent graph caches")
    if cmd in ("invariants", "diff-impact"):
        ap.add_argument("--binary-tier", action="store_true", help="Require two families for all protected changes")
        ap.add_argument("--allowlist", help="Exact rule, target and reason exceptions (default .fleet-invariants.json)")
        ap.add_argument("--topology", help="Offline fleet topology JSON")
        ap.add_argument("--provider-root", help="Local package provider checkout")
    if cmd == "slice":
        ap.add_argument("--hops", type=int, choices=(1, 2), default=1)
    elif cmd == "health":
        ap.add_argument("--ratchet", action="store_true", help="Check limits in .fleet-map-ratchet.json")
    elif cmd == "invariants":
        ap.add_argument("--base", help="Limit to the impact of changes from this Git base")
        ap.add_argument("--only", action="append", default=[], help="Include only these comma-separated rules")
        ap.add_argument("--exclude", action="append", default=[], help="Exclude these comma-separated rules")
        ap.add_argument("--strict-exit", action="store_true", help="Exit 1 on invariant errors (default observe)")
    elif cmd == "diff-impact":
        ap.add_argument("--base", default="origin/main", help="Git base ref (default: origin/main)")
        ap.add_argument("--staged", action="store_true", help="Inspect only staged git diff")
        ap.add_argument("--markdown", action="store_true", help="Render compact Markdown table (suitable for PR summaries)")
        ap.add_argument("--step-summary", nargs="?", const="__ENV__", default=None, help="Append Markdown summary to $GITHUB_STEP_SUMMARY or explicit path")
    elif cmd == "brief":
        ap.add_argument("--diff", action="store_true", help="Include git diff-impact section")
        ap.add_argument("--base", default="origin/main")
        ap.add_argument("--staged", action="store_true")
        ap.add_argument("--max-tokens", type=int, default=1500)
    elif cmd == "tests-for":
        ap.add_argument("--base", default="origin/main", help="Git base ref (default: origin/main)")
        ap.add_argument("--staged", action="store_true", help="Inspect only staged git diff")
        ap.add_argument("--cmd", action="store_true", help="Print only the runnable Hetzner hz verify command")
        ap.add_argument("--cross-repo", action="store_true", help="Include tests in verified consumer repos")
        ap.add_argument("--max-slot-s", type=int, help="Pack tests into Hetzner slots of 1 to 120 seconds")
        ap.add_argument("--timings", help="Test file to elapsed seconds JSON for slot estimates")
    elif cmd == "pack":
        ap.add_argument("--diff", action="store_true", help="Include git diff-impact lineage")
        ap.add_argument("--base", default="origin/main")
        ap.add_argument("--staged", action="store_true")
        ap.add_argument("--budget", type=int, default=1500, help="Token budget for packed Markdown (default: 1500)")
        ap.add_argument("--no-fsfs", action="store_true", help="Skip offline ADR and runbook lookup")
    elif cmd == "risk-rank":
        ap.add_argument("--top", type=int, default=20, help="Number of highest-risk files to return (default: 20)")
    elif cmd == "overlay":
        ap.add_argument("--telemetry", required=True, help="Path to read-only runtime telemetry JSON")
        ap.add_argument("--min-window-days", type=int, default=30)
        ap.add_argument("--safelist", default="", help="Comma-separated extra glob safelist patterns")
    args = _parse_args(ap, rest)

    raw_root = args.root
    root = Path(raw_root)
    info = check_cleanroom(root=root, raw_root=raw_root)
    for label in ("fleet_graph", "telemetry_dir", "timings", "plan"):
        value = getattr(args, label, None)
        if value is not None:
            _check_path_cleanroom(value, label)
    if cmd == "env-audit":
        _load_section("_66_env_audit")
        try:
            args.env_plan = _read_environment_plan(Path(args.plan))
        except (OSError, ValueError, RecursionError):
            sys.stderr.write("fleet-repo-map: --plan must be readable names-only plan JSON\n")
            return 1
    if cmd == "tests-for":
        if args.max_slot_s is not None and not 1 <= args.max_slot_s <= 120:
            ap.error("--max-slot-s must be between 1 and 120")
        if args.timings and args.max_slot_s is None:
            ap.error("--timings requires --max-slot-s")
    if (cmd in ("pack", "diff-impact", "invariants") or cmd == "tests-for" and args.cross_repo
            or getattr(args, "fleet_graph", None) or getattr(args, "ratchet", False)):
        _load_section("_69_context")
        try:
            args.fleet_data = _query_fleet(args)
        except ValueError as exc:
            ap.error(str(exc))
    if cmd in ("slice", "blast-radius") and _match_cleanroom(args.target):
        _refuse(f"target {args.target!r} matched clean-room token")
    if cmd in ("brief", "tests-for", "pack"):
        for t in (args.targets or []):
            if _match_cleanroom(t):
                _refuse(f"target {t!r} matched clean-room token")
    if cmd in ("diff-impact", "brief", "tests-for", "pack", "invariants") and getattr(args, "base", None):
        _check_path_cleanroom(args.base, "base")
    if cmd in ("diff-impact", "tests-for", "pack", "invariants") and getattr(args, "files", None):
        _check_path_cleanroom(args.files, "files")
    if cmd in ("invariants", "diff-impact"):
        for label in ("allowlist", "topology", "provider_root"):
            value = getattr(args, label)
            if value is not None:
                _check_path_cleanroom(value, label)
        for value in getattr(args, "only", []) + getattr(args, "exclude", []):
            if _match_cleanroom(value):
                _refuse("rule filter matched clean-room token")
        if args.provider_root is not None:
            provider = Path(args.provider_root)
            check_cleanroom(provider, args.provider_root)
            if not provider.is_dir():
                ap.error("--provider-root must name a directory")
        if args.topology is not None:
            _load_section("_70_fleet")
            args.topology_data, err = _safe_read_external_json(Path(args.topology), "topology")
            if err:
                ap.error(err)
            providers = args.topology_data.get("providers", {})
            if not isinstance(providers, dict):
                ap.error("topology providers must be an object")
            for package, repo in providers.items():
                if _match_cleanroom(package) or (isinstance(repo, str) and _match_cleanroom(repo)):
                    _refuse("topology provider matched clean-room token")
            if "@kj/vault-core" in providers:
                repo = providers["@kj/vault-core"]
                if not isinstance(repo, str) or not _safe_repo_token(repo):
                    ap.error("invalid vault-core provider in topology")
    if getattr(args, "files_from", None) not in (None, "-"):
        _check_path_cleanroom(args.files_from, "files_from")
    if cmd == "diff-impact" and getattr(args, "step_summary", None) is not None:
        raw_ss = os.environ.get("GITHUB_STEP_SUMMARY", "").strip() if args.step_summary == "__ENV__" else str(args.step_summary)
        if raw_ss:
            _check_path_cleanroom(raw_ss, "step_summary")
    if cmd == "overlay":
        _check_path_cleanroom(args.telemetry, "telemetry")
        if args.safelist:
            _check_path_cleanroom(args.safelist, "safelist")
    if not root.is_dir():
        sys.stderr.write(f"fleet-repo-map: root not found: {raw_root}\n")
        return 1
    root_res = root.resolve()

    if cmd == "capabilities":
        codes = {
            "0": "success",
            "1": "drift, invalid input or requested findings",
            "2": "clean-room refusal, unsafe --target or other unsafe path, or invalid syntax",
            "3": "Git operational error",
        }
        if args.json:
            print(json.dumps({
                "tool": "fleet-repo-map", "version": VERSION, "commands": SUBCOMMANDS,
                "map_actions": ["--stdout", "--write", "--check"], "exit_codes": codes,
                "clean_room": {"exit_code": 2, "stdout": "empty", "stderr_contains": "refused"},
            }, sort_keys=True, indent=2))
        else:
            print(f"fleet-repo-map {VERSION} — " + ", ".join(SUBCOMMANDS))
            for code, meaning in codes.items():
                print(f"  {code}  {meaning}")
        return 0

    include_status = not getattr(args, "no_worktree_status", False)
    use_live = include_status and not args.no_cache and (args.live or cmd != "graph")
    diff_files: list[str] | None = None
    if getattr(args, "files_from", None) is not None or getattr(args, "files", None) is not None:
        _load_section("_70_changes")
    if getattr(args, "files_from", None) is not None:
        diff_files = _read_changed_files(root_res, args.files_from)
    elif getattr(args, "files", None) is not None:
        diff_files = [_checked_changed_path(root_res, x.strip(), "--files") for x in args.files.split(",") if x.strip()]
    state = None
    if use_live and not getattr(args, "staged", False):
        state = _collect_git_state(root_res, info, scan_routes=True)
    if diff_files is None and (
        cmd == "diff-impact"
        or (cmd == "invariants" and args.base is not None)
        or (cmd in ("brief", "pack") and args.diff)
        or (cmd == "tests-for" and (args.staged or not args.targets))
    ):
        _load_section("_70_changes")
        diff_files, gerr = _git_changed_files(
            root_res, base_ref=args.base, staged=getattr(args, "staged", False), include_worktree_status=include_status,
            state=state, verified_repo=info is not None and info.top == root_res,
        )
        if gerr:
            sys.stderr.write(f"fleet-repo-map {cmd}: {gerr}\n")
            return 3
        if getattr(args, "staged", False):
            # Runner selection must inspect the same index snapshot as the graph.
            import tempfile
            with tempfile.TemporaryDirectory(prefix="frm-staged-") as td:
                snap_dir = Path(td).resolve()
                snap_g, snap_err = _build_staged_snapshot_graph(root_res, snap_dir)
                if snap_err or snap_g is None:
                    sys.stderr.write(f"fleet-repo-map {cmd}: {snap_err}\n")
                    return 3
                return _run_graph_query(cmd, args, snap_dir, snap_g, False, diff_files)

    indexed = cmd in INDEXED_COMMANDS and state is not None
    fp = _compute_live_fingerprint(root_res, "graph", "full", "", state) if indexed else None
    if fp:
        result = _run_indexed_query(cmd, args, root_res, state, fp, diff_files)
        if result is not None:
            return result
    graph, cache_hit = build_repo_graph(
        root_res, no_cache=args.no_cache, use_live_cache=use_live and state is not None and (not indexed or bool(fp)),
        state=state, info=info, fingerprint=fp,
    )
    # An edit may be followed by another edit immediately. Materialize an index for
    # that fingerprint on its first reuse instead of indexing every intermediate save.
    if fp and (cache_hit or not graph.get("incremental_overlay")):
        _load_section("_60_writer")
        _save_sqlite_index(graph, fp, root_res)
    return _run_graph_query(cmd, args, root_res, graph, cache_hit, diff_files)


def _run_graph_query(
    cmd: str, args: argparse.Namespace, root_res: Path, graph: dict, cache_hit: bool, diff_files: list[str] | None
) -> int:
    if cmd == "env-audit":
        _load_section("_66_env_audit")
        return _run_environment_audit(graph, args, cache_hit)
    if cmd in ("pack", "risk-rank", "tests-for"):
        _load_section("_69_context")
    if cmd in ("pack", "risk-rank"):
        traffic = _route_traffic(graph["repo"], getattr(args, "telemetry_dir", None))
    if cmd in ("slice", "blast-radius", "brief", "tests-for", "pack"):
        _load_section("_70_lookup")
    if cmd in ("brief", "tests-for", "pack", "diff-impact", "invariants"):
        _load_section("_70_reports")
        if cmd == "diff-impact" or diff_files is not None:
            _load_section("_70_diff")
    if cmd in ("health", "risk-rank") and not isinstance(graph["nodes"]["routes"], _IndexedRoutes):
        _load_section("_70_health" if cmd == "health" else "_70_risk")
    if cmd == "overlay" or (cmd == "graph" and args.output):
        _load_section("_70_fleet")
    if cmd == "graph":
        text = json.dumps(graph, separators=(",", ":"), sort_keys=True) + "\n"
        if args.output:
            out_p = Path(args.output)
            if not out_p.is_absolute():
                rel = _validate_rel_spec(args.output)
                if rel is None:
                    sys.stderr.write(f"fleet-repo-map: invalid output path: {args.output!r}\n")
                    return 2
                _, oerr = _check_contained_path(root_res, rel, require_regular=True, allow_missing=True)
                if oerr:
                    _refuse(f"output {rel!r} failed containment ({oerr})")
                _load_section("_00_write")
                _atomic_write_contained(root_res, rel, text)
            else:
                _atomic_write_external(out_p, text)
            if args.json:
                print(json.dumps({"ok": True, "incomplete": bool(graph.get("incomplete")), "errors": graph.get("errors", []), "output": str(args.output), "cache_hit": cache_hit, "stats": graph["stats"]}))
            else:
                print(f"fleet-repo-map: wrote graph {args.output} (cache_hit={cache_hit}, files={graph['stats']['indexed_code_files']}, hubs={graph['stats']['hubs']}, cycles={graph['stats']['cycles']})")
            return 0
        sys.stdout.write(text)
        return 0

    if cmd == "slice":
        res = _query_slice(graph, args.target, hops=args.hops)
        res["cache_hit"] = cache_hit
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            print(f"Slice `{args.target}` in `{res['repo']}` (ok={res['ok']}, cache_hit={cache_hit}, hops={args.hops})")
            if res["matched_files"]:
                print("  Files:      ", ", ".join(res["matched_files"][:8]))
            if res["routes"]:
                for r in res["routes"][:5]:
                    print(f"  Route:       {r.get('route')} [{r.get('auth_class')}] sr={r.get('uses_service_role')} methods={r.get('methods')}")
            if res.get("ui_callers"):
                print("  UI callers: ", ", ".join(res["ui_callers"][:10]))
            if res.get("cron_callers"):
                print("  Crons:      ", ", ".join(f"{c['path']}({c['source']})" for c in res["cron_callers"][:6]))
            if res.get("calls_routes"):
                print("  Calls API:  ", ", ".join(res["calls_routes"][:10]))
            if res["callers_1hop"]:
                print("  Callers(1): ", ", ".join(res["callers_1hop"][:10]))
            if res["callees_1hop"]:
                print("  Callees(1): ", ", ".join(res["callees_1hop"][:10]))
            if res.get("callers_2hop"):
                print("  Callers(2): ", ", ".join(res["callers_2hop"][:10]))
            if res.get("callees_2hop"):
                print("  Callees(2): ", ", ".join(res["callees_2hop"][:10]))
            if res["rpcs"]:
                print("  RPCs:       ", ", ".join(sorted(res["rpcs"].keys())[:10]))
            if res["tables"]:
                print("  Tables:     ", ", ".join(sorted(res["tables"].keys())[:10]))
            if res.get("cycles"):
                print("  Cycles:     ", "; ".join(" -> ".join(c) for c in res["cycles"][:5]))
            if res["tests"]:
                print("  Tests:      ", ", ".join(res["tests"][:10]))
            if res["governing_docs"]:
                print("  Docs:       ", ", ".join(res["governing_docs"][:8]))
        return 1 if (args.strict_exit and not res["ok"]) else 0

    if cmd == "invariants":
        _load_section("_65_invariants")
        impact = None
        if diff_files is not None:
            impact = _query_diff_impact(graph, diff_files, max_routes=None, root_res=root_res, review=False)
        res = _invariant_report(graph, root_res, args, impact)
        res["cache_hit"] = cache_hit
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            print(f"{res['repo']} invariants — {res['errors']} errors, {res['warnings']} warnings, "
                  f"{len(res['suppressed'])} allowed")
            if res["incomplete"]:
                print("Incomplete repository graph")
            if impact is not None:
                print(f"Review tier {res['review_tier']}")
            for item in res["findings"]:
                print(f"{item['severity']} {item['rule']} {item['target']} ({item['file']}:{item['line']})")
        return 1 if args.strict_exit and res["errors"] else 0

    if cmd == "diff-impact":
        res = _query_diff_impact(graph, diff_files or [], root_res=root_res, review_args=args)
        res["cache_hit"] = cache_hit
        md_summary = _render_diff_impact_markdown(res) if (args.markdown or args.step_summary is not None) else ""
        if args.step_summary is not None:
            sp_raw = os.environ.get("GITHUB_STEP_SUMMARY", "").strip() if args.step_summary == "__ENV__" else str(args.step_summary).strip()
            if sp_raw:
                _append_step_summary_safe(Path(sp_raw), md_summary)
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        elif args.markdown:
            sys.stdout.write(md_summary)
        else:
            print(f"Diff impact in `{res['repo']}` (changed={res['changed_count']}, cache_hit={cache_hit})")
            print(f"  Review tier {res['review_tier']}")
            if res.get("xrepo_callers") or res.get("xrepo_providers"):
                print("\n".join(_peer_lines(res)))
            if res["risk_flags"]:
                print("  Risk flags: ", ", ".join(res["risk_flags"]))
            if res["impacted_routes"]:
                print("  Routes:     ", ", ".join(f"{r['route']}[{r['auth_class']}]" for r in res["impacted_routes"][:10]))
            if res["impacted_tables"]:
                print("  Tables:     ", ", ".join(f"{k}(rls={v['rls_enabled']})" for k, v in list(res["impacted_tables"].items())[:10]))
            if res["impacted_rpcs"]:
                print("  RPCs:       ", ", ".join(f"{k}({v['security']})" for k, v in list(res["impacted_rpcs"].items())[:8]))
            if res["governing_docs"]:
                print("  Docs:       ", ", ".join(res["governing_docs"][:8]))
            if res["affected_tests"]:
                print(f"  Tests ({res['affected_test_count']}): ", ", ".join(res["affected_tests"][:10]))
            if res.get("hz_test_command"):
                print("  Verify cmd: ", res["hz_test_command"])
        return 0

    if cmd == "brief":
        payload, md = _build_brief(graph, args.targets, diff_files=diff_files, max_tokens=max(200, args.max_tokens), root_res=root_res)
        payload["cache_hit"] = cache_hit
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            sys.stdout.write(md)
        return 0

    if cmd == "tests-for":
        fleet = getattr(args, "fleet_data", {}) if getattr(args, "cross_repo", False) else None
        res = _query_tests_for(graph, targets=args.targets, diff_files=diff_files, root_res=root_res, fleet=fleet)
        res["cache_hit"] = cache_hit
        if getattr(args, "max_slot_s", None):
            try:
                _shard_tests(res, root_res, args.max_slot_s, args.timings)
                for consumer in res.get("cross_repo_tests", []):
                    _shard_tests(consumer, None, args.max_slot_s, None)
            except ValueError as exc:
                sys.stderr.write(f"fleet-repo-map tests-for: {exc}\n")
                return 1
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        elif args.cmd:
            for command in _test_commands(res):
                print(command)
        else:
            print(f"Tests-for in `{res['repo']}` (targets={res['target_count']}, tests={res['affected_test_count']}, cache_hit={cache_hit})")
            for runner, tlist in sorted((res.get("by_runner") or {}).items()):
                print(f"  {runner:11s} ({len(tlist)}): " + ", ".join(tlist[:10]))
            for consumer in res.get("cross_repo_tests", []):
                print(f"  {consumer['repo']} tests: " + ", ".join(consumer["files"]))
            for command in _test_commands(res):
                print(f"  Command:    {command}")
        return 0

    if cmd == "pack":
        payload, md = _build_pack(graph, args.targets, diff_files=diff_files, budget_tokens=max(200, args.budget),
                                  root_res=root_res, context_args=args, traffic=traffic)
        payload["cache_hit"] = cache_hit
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            sys.stdout.write(md)
        return 0

    if cmd == "risk-rank":
        if isinstance(graph["nodes"]["routes"], _IndexedRoutes) and not traffic:
            res = dict(graph["_risk"])
            res["top"] = res["top"][:max(1, min(200, args.top))]
        else:
            _load_section("_70_risk")
            res = _compute_risk_rank(graph, top_n=args.top, traffic=traffic)
        res["cache_hit"] = cache_hit
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            print(f"Risk rank `{res['repo']}` (top {len(res['top'])} of {res['total_scored']} scored, cache_hit={cache_hit})")
            for i, item in enumerate(res["top"], 1):
                rsn = ", ".join(item["reasons"][:4])
                for row in item.get("routes", []):
                    if row["prod_hits"] is not None:
                        rsn += f" · {row['route']} {row['traffic_band']} {row['prod_hits']}/{row['prod_window_days']:g}d"
                print(f"  {i:2d}. [{item['score']:5.1f}] {item['file']} ({rsn})")
        return 0

    if cmd == "overlay":
        extra_sl = [x for x in (args.safelist or "").split(",") if x.strip()]
        res = _compute_runtime_overlay(
            graph,
            Path(args.telemetry),
            min_window_days=max(1, args.min_window_days),
            extra_safelist=extra_sl,
        )
        res["cache_hit"] = cache_hit
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            if not res.get("ok"):
                print(f"fleet-repo-map overlay: ERROR {res.get('error')}", file=sys.stderr)
                return 1
            print(f"Runtime overlay `{res['repo']}` (mode={res['window_mode']}, window_days={res['window_days']}, "
                  f"sufficient={res['window_sufficient']}, route_sufficient={res['route_window_sufficient']})")
            if res.get("warning"):
                print(f"  WARNING: {res['warning']}")
            for k, v in sorted(res["counts"].items()):
                print(f"  {k}: {v}")
        return 0 if res.get("ok") else 1

    if cmd == "health":
        res = graph["_health"] if isinstance(graph["nodes"]["routes"], _IndexedRoutes) else _compute_repo_health(graph)
        res["cache_hit"] = cache_hit
        if getattr(args, "ratchet", False):
            _load_section("_65_invariants")
            res["ratchet"] = _health_ratchet(graph, root_res, args, res)
            res["ok"] = res["ratchet"]["ok"]
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            a = res["auth"]
            t = res["tests"]
            c = res["cycles"]
            s = res["sql"]
            print(f"Health `{res['repo']}` (v{res['tool_version']}, parser={res['ts_parser']}, cache_hit={cache_hit})")
            if a["total"]:
                print(f"  Auth:    {a['classified']}/{a['total']} ({a['pct']}%) classified | unclassified={a['unclassified_count']} partial_unguarded={a['partial_unguarded_count']} | {a['by_class']}")
            print(f"  Tests:   {t['tested_files']}/{t['indexed_files']} indexed files tested | untested_api_routes={t['api_routes_untested']}/{t['api_routes_total']} | untested_top15_hubs={len(t['top15_untested_hubs'])}")
            print(f"  Cycles:  {c['runtime_count']} runtime / {c['type_only_count']} type-only")
            if s["tables_total"] or s["rpcs_total"]:
                print(f"  SQL:     tables={s['tables_total']} (route_linked={s['tables_route_linked']}, via_rpc={s['tables_via_rpc_linked']}, zero_callers={s['tables_zero_callers']}) | rpcs={s['rpcs_total']} (linked={s['rpcs_linked']}, zero={s['rpcs_zero_callers']}) | views={s['views_total']}")
            th = res.get("top_half") or {}
            if th.get("total_routes"):
                print(f"  TopHalf: {th.get('linked_routes', 0)}/{th['total_routes']} ({th.get('linked_pct', 0.0)}%) linked (ui={th.get('ui_linked_routes', 0)}, cron={th.get('cron_linked_routes', 0)})")
            print(f"  Docs:    governing_docs={res['docs']['governing_docs_pct']}%")
            if a["unclassified_routes"]:
                print("  Unclassified routes:", ", ".join(r["file"] for r in a["unclassified_routes"][:8]))
            if t["top15_untested_hubs"]:
                print("  Untested top hubs:  ", ", ".join(f"{h['file']}(in={h['in_degree']})" for h in t["top15_untested_hubs"][:8]))
            if c["runtime_cycles"]:
                print("  Runtime cycles:     ", "; ".join(" -> ".join(cy[:4]) for cy in c["runtime_cycles"][:5]))
            if "ratchet" in res:
                print("  Health ratchet", "passed" if res["ok"] else "failed")
                if res["incomplete"]:
                    print("    Incomplete graph")
                for item in res["ratchet"]["violations"]:
                    print(f"    {item['metric']} limit {item['limit']}, actual {item['actual']} ({item['delta']:+})")
        return 0 if res["ok"] else 1

    # blast-radius
    res = _query_blast_radius(graph, args.target)
    res["cache_hit"] = cache_hit
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(f"Blast radius `{args.target}` in `{res['repo']}` (ok={res['ok']}, cache_hit={cache_hit})")
        if res["tables"]:
            print("  Tables:     ", ", ".join(f"{k}(rls={v['rls_enabled']},pol={v['policy_count']})" for k, v in res["tables"].items()))
        if res.get("rls_policies"):
            print("  RLS Policies:", ", ".join(f"{p.get('table')}:{p.get('name', '?')}" for p in res["rls_policies"][:10]))
        if res.get("triggers"):
            print("  Triggers:   ", ", ".join(f"{t.get('table')}:{t.get('name', '?')}" for t in res["triggers"][:10]))
        if res["rpcs"]:
            print("  RPCs:       ", ", ".join(f"{k}({v['security']})" for k, v in res["rpcs"].items()))
        if res["migrations"]:
            print("  Migrations: ", ", ".join(res["migrations"][:8]))
        if res["api_routes"]:
            print("  API routes: ", ", ".join(f"{r['route']}[{r['auth_class']}]" for r in res["api_routes"][:10]))
        if res.get("ui_callers"):
            print("  UI callers: ", ", ".join(res["ui_callers"][:10]))
        if res.get("cron_callers"):
            print("  Crons:      ", ", ".join(f"{c['path']}({c['source']})" for c in res["cron_callers"][:6]))
        if res.get("service_files"):
            print("  Services:   ", ", ".join(res["service_files"][:10]))
        if res["server_actions"]:
            print("  Actions:    ", ", ".join(r["file"] for r in res["server_actions"][:8]))
        if res.get("service_role_routes"):
            print("  ServiceRole:", ", ".join(res["service_role_routes"][:10]))
        if res.get("ambiguous_routes"):
            print("  Ambiguous:  ", ", ".join(r["route"] for r in res["ambiguous_routes"][:8]))
        if res["importers_1hop"]:
            print("  Importers:  ", ", ".join(res["importers_1hop"][:10]))
        if res.get("importers_2hop"):
            print("  Importers(2):", ", ".join(res["importers_2hop"][:10]))
        if res["tests"]:
            print("  Tests:      ", ", ".join(res["tests"][:10]))
        if res["governing_docs"]:
            print("  Docs:       ", ", ".join(res["governing_docs"][:8]))
    return 1 if (args.strict_exit and not res["ok"]) else 0


def _split_subcommand_argv(raw_argv: list[str]) -> tuple[str | None, list[str]]:
    """Recognize subcommands even when preceded by global flags like --root <dir>."""
    val_flags = {
        "--root", "--target", "--mode", "--max-lines", "--output", "--hops",
        "--base", "--files", "--files-from", "--max-tokens", "--repo", "--sha", "--artifact",
        "--topology", "--markdown-out", "--telemetry", "--min-window-days", "--safelist",
        "--budget", "--top", "--only", "--exclude", "--allowlist", "--provider-root",
        "--fleet-graph", "--telemetry-dir", "--max-slot-s", "--timings", "--plan",
    }
    i = 0
    while i < len(raw_argv):
        tok = raw_argv[i]
        if tok == "--":
            break
        if tok in SUBCOMMANDS:
            return tok, raw_argv[:i] + raw_argv[i + 1 :]
        if tok in val_flags:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        break
    return None, raw_argv


def main(argv: list[str] | None = None) -> int:
    for _stream in (sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(errors="backslashreplace")
            except Exception:
                pass
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if __name__ != "__main__" or argv is not None:
        _check_cleanroom_strings(raw_argv, "argument")
        _check_cleanroom_strings(FLEET_SERVICE_REGISTRY, "fleet service registry")
    sub_cmd, sub_rest = _split_subcommand_argv(raw_argv)
    if sub_cmd is not None:
        return _run_subcommand(sub_cmd, sub_rest)

    _load_section("_70_map")
    return _run_map_command(raw_argv)


# --- DEFER: _70_map ---
def _run_map_command(raw_argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        description="Deterministic polyglot repository map generator, code graph & manifest verifier",
        epilog="Commands: " + ", ".join(SUBCOMMANDS) +
               ". Run fleet-repo-map capabilities --json for commands and exit codes.",
    )
    ap.add_argument("--version", action="version", version=f"fleet-repo-map {VERSION}")
    ap.add_argument("--root", default=os.getcwd())
    ap.add_argument("--target", default="docs/generated/REPO-MAP.md")
    ap.add_argument("--mode", choices=("structural", "full"), default="full", help="structural (zero-churn PR gate) or full (counts + PageRank hubs)")
    mode_grp = ap.add_mutually_exclusive_group()
    mode_grp.add_argument("--write", action="store_true")
    mode_grp.add_argument("--check", action="store_true")
    mode_grp.add_argument("--stdout", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--live", action="store_true", help="Use bounded working-tree LRU cache for <150ms local reads")
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--max-lines", type=int, default=250)
    args = _parse_args(ap, raw_argv)

    raw_root = args.root
    root = Path(raw_root)
    info = check_cleanroom(root=root, raw_root=raw_root)
    if not root.is_dir():
        sys.stderr.write(f"fleet-repo-map: root not found: {raw_root}\n")
        return 1
    root_res = root.resolve()

    # Validate raw --target BEFORE any normalization.
    target_rel = _validate_rel_spec(args.target)
    if target_rel is None:
        sys.stderr.write(f"fleet-repo-map: invalid relative target path: {args.target!r}\n")
        return 2
    _, terr = _check_contained_path(root_res, target_rel, require_regular=True, allow_missing=True)
    if terr:
        _refuse(f"target {target_rel!r} failed containment ({terr})")

    _load_section("_70_fleet")
    snap = collect_snapshot(
        root_res,
        target_rel=target_rel,
        no_cache=bool(args.no_cache),
        mode=args.mode,
        use_live_cache=bool(args.live),
        info=info,
    )
    if args.json and not args.write and not args.check:
        print(json.dumps(snap, indent=2, sort_keys=True))
        return 0

    rendered = _markdown_text(build_target_content(root_res, target_rel, snap, max_lines=max(40, args.max_lines)))

    if args.stdout or (not args.write and not args.check):
        sys.stdout.write(rendered)
        return 0

    if args.write:
        _load_section("_00_write")
        _atomic_write_contained(root_res, target_rel, rendered)
        if args.json:
            print(json.dumps({"ok": True, "target": target_rel, "mode": args.mode, "lines": len(rendered.splitlines())}))
        else:
            print(f"fleet-repo-map: wrote {target_rel} ({len(rendered.splitlines())} lines, mode={args.mode})")
        return 0

    # --check mode (LF-normalized comparison against generated map + manifest & index verification)
    ok = True
    stale = False
    missing_target = False
    actual, rerr = _safe_read_text_rel(root_res, target_rel)
    if rerr == "missing":
        missing_target = True
        ok = False
    elif rerr or actual is None:
        _refuse(f"target {target_rel!r} failed safe read ({rerr})")
    else:
        norm_actual = actual.replace("\r\n", "\n")
        if norm_actual != rendered:
            stale = True
            ok = False

    cm = snap["context_manifest"]
    manifest_missing = list(cm.get("missing_required", []))
    if manifest_missing:
        ok = False

    di = snap["docs_index"]
    index_missing = list(di.get("missing", []))
    if index_missing:
        ok = False

    if args.json:
        print(json.dumps({
            "ok": ok,
            "target": target_rel,
            "mode": args.mode,
            "missing_target": missing_target,
            "stale": stale,
            "lines": len(rendered.splitlines()),
            "manifest_missing_required": manifest_missing,
            "index_missing": index_missing,
        }, indent=2, sort_keys=True))
        return 0 if ok else 1

    if missing_target:
        print(f"fleet-repo-map: MISSING {target_rel}", file=sys.stderr)
    elif stale and actual is not None:
        print(f"fleet-repo-map: STALE {target_rel}", file=sys.stderr)
        import difflib
        diff = list(difflib.unified_diff(
            actual.replace("\r\n", "\n").splitlines(),
            rendered.splitlines(),
            fromfile=f"a/{target_rel}",
            tofile=f"b/{target_rel}",
            lineterm="",
            n=2,
        ))
        for dline in diff[:40]:
            print(dline, file=sys.stderr)
        if len(diff) > 40:
            print(f"... ({len(diff) - 40} more diff lines)", file=sys.stderr)
    if manifest_missing:
        print(f"fleet-repo-map: BROKEN .codex/context-manifest.json ({len(manifest_missing)} missing required):", file=sys.stderr)
        for mp in manifest_missing:
            print(f"  MISSING: {mp}", file=sys.stderr)
    if index_missing:
        print(f"fleet-repo-map: BROKEN docs/INDEX.md ({len(index_missing)} missing links):", file=sys.stderr)
        for mp in index_missing:
            print(f"  MISSING: {mp}", file=sys.stderr)

    if ok:
        print(f"fleet-repo-map: OK {target_rel} ({len(rendered.splitlines())} lines, mode={args.mode}, manifest_missing=0, index_missing=0)")
        return 0
    return 1


# --- END DEFER ---
if __name__ == "__main__":
    raise SystemExit(main())
