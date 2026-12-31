# --- DEFER: _68_contracts ---
_load_section("_30_external")
_load_section("_00_source")

_VERIFIED_SECTIONS = ("http_contracts", "mobile_contracts", "xrepo_supabase")
_WEBHOOK_PROVIDER = re.compile(r"(?:^|[/-])(stripe|clerk|resend|twilio|github|sentry|plaid|usdc|stream)(?=[/-]|$)", re.I)


def _contract_file(value: object) -> bool:
    return isinstance(value, str) and _validate_rel_spec(value) == value and not re.search(r"[\x00-\x1f]", value)


def _route_receivers(loaded: dict) -> tuple:
    """Index actual HTTP routes. Keep independent handlers for the same URL."""
    routes = collections.defaultdict(lambda: collections.defaultdict(list))
    webhooks = []
    for repo, (_, graph) in sorted(loaded.items()):
        for row in graph["nodes"].get("routes", ()):
            if not isinstance(row, dict) or row.get("kind", "api-route") not in HTTP_ROUTE_KINDS:
                continue
            route = row.get("route")
            if not isinstance(route, str) or not _contract_file(row.get("file")):
                continue
            path = _normalized_fleet_path(route, repo)
            if not path:
                continue
            routes[repo][path].append(row)
            if re.search(r"/webhooks?(?:/|$)", path, re.I) and (provider := _WEBHOOK_PROVIDER.search(path)):
                webhooks.append({"provider": provider[1].lower(), "receiver_repo": repo,
                                 "receiver_file": row["file"], "route": route})
    return routes, webhooks


def _route_receiver(index: dict, path: str, method: str | None) -> tuple[dict | None, str]:
    # Prefer the literal endpoint over a sibling dynamic route. An unknown
    # caller parameter must never fan out to unrelated literal endpoints.
    candidates = index.get(path, [])
    if not candidates:
        segments = path.split("/")
        for pattern, handlers in index.items():
            if "[param]" not in pattern:
                continue
            parts = pattern.split("/")
            if len(parts) == len(segments) and all(
                server == client or server == "[param]" for server, client in zip(parts, segments)
            ):
                candidates.extend(handlers)
    if not candidates:
        return None, "route_unmatched"
    if method:
        candidates = [r for r in candidates if not r.get("methods") or any(
            isinstance(verb, str) and verb.upper() in (method, "ANY", "*") for verb in r["methods"]
        )]
        if not candidates:
            return None, "method_mismatch"
    if len(candidates) > 1:
        return None, "ambiguous_route"
    return candidates[0], ""


def _stitch_service_calls(loaded: dict) -> dict:
    """Join caller facts only to the registered receiver's own route or table."""
    _check_cleanroom_strings(FLEET_SERVICE_REGISTRY, "fleet service registry")
    routes, webhooks = _route_receivers(loaded)
    table_indexes = {}
    contracts = {key: [] for key in _VERIFIED_SECTIONS}
    contracts["external_webhooks"] = webhooks
    diagnostics = contracts["unverified_or_external_http"] = []
    for repo, (_, graph) in sorted(loaded.items()):
        calls = graph["nodes"].get("external_http_calls", [])
        if not isinstance(calls, list):
            continue
        for call in calls[:EXTERNAL_CALL_LIMIT]:
            if not isinstance(call, dict) or not _contract_file(call.get("file")):
                continue
            kind, target = call.get("kind"), call.get("target_service")
            embedded = (repo == target == "flywheel-facility" and kind == "mobile"
                        and "flywheel-control-ios" in call["file"].lower().split("/")[:-1]
                        and call["file"].endswith(".swift"))
            if (not isinstance(target, str) or not _safe_repo_token(target)
                    or (target == repo and not embedded) or kind not in ("http", "mobile", "xrepo-supabase")):
                continue
            edge = {"caller_repo": "flywheel-control-ios" if embedded else repo,
                    "caller_file": call["file"], "kind": kind, "receiver_repo": target}
            if embedded:
                edge.update(caller_checkout=repo, intra_monorepo=True)
            files_nodes = graph["nodes"].get("files", {})
            tests = files_nodes.get(call["file"], {}).get("tested_by", [])
            if tests:
                expanded = [test for test in _expand_runnable_tests(set(tests), files_nodes) if _contract_file(test)]
                if expanded:
                    edge["caller_tests"] = expanded
            service = FLEET_SERVICE_REGISTRY.get(target)
            reason = ""
            if service is None:
                reason = "unknown_service"
            elif service.get("external_target"):
                reason = "external_target"
            elif target not in loaded:
                reason = "receiver_missing"
            if kind == "xrepo-supabase":
                names = call.get("tables")
                if not isinstance(names, list):
                    continue
                tables = {} if reason else loaded[target][1]["nodes"].get("sql_tables", {})
                if target not in table_indexes:
                    table_indexes[target] = _build_sql_ref_index(tables, {})
                for name in sorted({n for n in names if isinstance(n, str) and _TABLE_LITERAL.fullmatch(n)}):
                    matches, ambiguous = _resolve_sql_table_ref(name, tables, table_indexes[target])
                    row = tables[matches[0]] if len(matches) == 1 else {}
                    if (len(matches) != 1 or row.get("defined") is False
                            or row.get("dialect") in ("sqlite", "duckdb")
                            or row.get("kind", "sql-table") != "sql-table"):
                        why = reason or ("ambiguous_table" if ambiguous else "table_unmatched")
                        diagnostics.append({**edge, "table": name, "verified": False, "reason": why})
                        continue
                    table_edge = {**edge, "table": matches[0], "verified": True}
                    sources = [f for f in (row.get("file"), *(row.get("sql_files") or ())) if _contract_file(f)]
                    if sources:
                        table_edge["receiver_file"] = sources[0]
                        if others := sorted(set(sources) - {sources[0]}):
                            table_edge["receiver_files"] = others
                    contracts["xrepo_supabase"].append(table_edge)
                continue
            raw_path = call.get("path", call.get("route"))
            if not isinstance(raw_path, str) or not (path := _normalized_fleet_path(raw_path, target)):
                continue
            method = call.get("method")
            if method is not None:
                if not isinstance(method, str) or method.lower() not in HTTP_METHODS_LOWER:
                    continue
                edge["method"] = method = method.upper()
            receiver = None
            if not reason:
                receiver, reason = _route_receiver(routes.get(target, {}), path, method)
            if not receiver:
                diagnostics.append({**edge, "path": path, "verified": False, "reason": reason})
                continue
            edge.update(verified=True, route=receiver["route"], receiver_file=receiver["file"])
            if path != receiver["route"]:
                edge["caller_path"] = path
            files = sorted({f for f in receiver.get("handler_files", ()) if _contract_file(f)} - {receiver["file"]})
            if files:
                edge["receiver_files"] = files
            contracts["mobile_contracts" if kind == "mobile" else "http_contracts"].append(edge)
    return contracts


def _verified_edges(fleet: dict):
    """Only project typed, verified edges, never diagnostic candidates or raw call text."""
    contracts = fleet.get("contracts")
    if not isinstance(contracts, dict):
        return
    for section, kind in zip(_VERIFIED_SECTIONS, ("http", "mobile", "xrepo-supabase")):
        rows = contracts.get(section, [])
        if not isinstance(rows, list):
            continue
        for edge in rows:
            if not isinstance(edge, dict) or edge.get("verified") is not True:
                continue
            if not all(isinstance(edge.get(key), str) and _safe_repo_token(edge[key]) and edge[key] not in (".", "..")
                       for key in ("caller_repo", "receiver_repo")) or not _contract_file(edge.get("caller_file")):
                continue
            if kind == "xrepo-supabase":
                if not isinstance(edge.get("table"), str) or not _TABLE_LITERAL.fullmatch(edge["table"]):
                    continue
            else:
                route = edge.get("route")
                if (not isinstance(route, str) or "?" in route or "#" in route
                        or not _normalized_fleet_path(route, edge["receiver_repo"])):
                    continue
            record = {key: edge[key] for key in ("caller_repo", "caller_file", "caller_checkout", "receiver_repo", "receiver_file",
                                                "receiver_files", "caller_tests", "tested_by", "method") if key in edge}
            target = "table" if kind == "xrepo-supabase" else "route"
            yield {**record, "kind": kind, target: edge[target]}


def _receiver_files(edge: dict) -> set[str]:
    files = edge.get("receiver_files", [])
    return {f for f in [edge.get("receiver_file"), *(files if isinstance(files, list) else [])] if _contract_file(f)}


def _package_edges(graph: dict, fleet: dict, paths: set[str]):
    """Join package import specs to the entrypoint and any known re-export sources."""
    shared = (fleet.get("contracts") or {}).get("shared_packages", {})
    if not isinstance(shared, dict):
        return
    for package in ("@kj/vault-core", "@kjgryboski/vault-core"):
        info = shared.get(package)
        if not isinstance(info, dict) or not isinstance(info.get("consumers"), dict):
            continue
        provider = info.get("provider_repo")
        if not isinstance(provider, str) or not _safe_repo_token(provider) or provider in (".", ".."):
            continue
        local = provider == graph["repo"]
        sources = graph.get("package_export_sources") if local else None
        sources = sources or info.get("provider_export_sources", {})
        exports = info.get("provider_exports", {})
        if not isinstance(exports, dict) or not isinstance(sources, dict):
            continue
        for peer, imports in sorted(info["consumers"].items()):
            if (not _safe_repo_token(peer) or peer in (".", "..") or not isinstance(imports, list)
                    or not (local or peer == graph["repo"])):
                continue
            for row in imports:
                if not isinstance(row, dict) or not _contract_file(row.get("file")):
                    continue
                specs = row.get("specs") or [row.get("spec", package)]
                if not isinstance(specs, list):
                    continue
                for spec in specs:
                    if not isinstance(spec, str) or not (spec == package or spec.startswith(package + "/")):
                        continue
                    sub = "." + spec[len(package):]
                    if sub != "." and not _contract_file(sub[2:]):
                        continue
                    origins = sources.get(sub)
                    if isinstance(origins, dict):
                        files = {path for path in origins if _contract_file(path)}
                    else:
                        # Older fleet graphs only list source files with public exports.
                        files = {path for path in exports if _contract_file(path)
                                 and (sub == "." or Path(path).stem == Path(sub).name)}
                        if not files and local and not exports and not sources:
                            files = {path for path in paths if path.startswith("src/") and
                                     (sub == "." or Path(path).stem == Path(sub).name)}
                    yield {"caller_repo": peer, "caller_file": row["file"], "caller_tests": row.get("tested_by"),
                           "receiver_repo": provider, "receiver_files": sorted(files | {"package.json"}),
                           "kind": "package", "package": spec}


def _context_edges(graph: dict, fleet: dict, paths, routes, tables):
    """Return local direction and the underlying edge, retaining tests for tests-for."""
    import itertools
    if not fleet or not isinstance(fleet.get("contracts"), dict):
        return
    repo = graph["repo"]
    paths = {p.removeprefix("./") for p in paths}
    urls = {r["route"] for r in routes if r.get("route")}
    paths.update(r["file"] for r in routes if r.get("file"))
    for edge in itertools.chain(_verified_edges(fleet), _package_edges(graph, fleet, paths)):
        if repo == edge["receiver_repo"]:
            target = edge.get("route") or edge.get("table") or edge.get("package")
            if (_receiver_files(edge) & paths or target in paths or target in urls or target in tables
                    or "table" in edge and target.rsplit(".", 1)[-1] in paths):
                yield "xrepo_callers", edge
        if repo in (edge["caller_repo"], edge.get("caller_checkout")) and edge["caller_file"] in paths:
            yield "xrepo_providers", edge


def _context_peers(graph: dict, fleet: dict, paths, routes, tables) -> dict:
    peers = {"xrepo_callers": set(), "xrepo_providers": set()}
    for direction, edge in _context_edges(graph, fleet, paths, routes, tables):
        inbound = direction == "xrepo_callers"
        repo = edge["caller_repo" if inbound else "receiver_repo"]
        target = edge.get("package") or edge.get("table") or edge["route"]
        files = {edge["caller_file"]} if inbound else _receiver_files(edge)
        if not inbound and edge["kind"] == "package" and len(files) > 1:
            files.discard("package.json")
        for file in files or {""}:
            peers[direction].add((repo, file, edge["kind"], target))
    return {key: [{"repo": r, "file": f, "kind": k, "target": t} for r, f, k, t in sorted(rows)]
            for key, rows in peers.items()}


def _service_markdown(contracts: dict) -> list[str]:
    lines = []
    for key, title in (
        ("http_contracts", "HTTP Contracts"),
        ("mobile_contracts", "Mobile Contracts"),
        ("xrepo_supabase", "Cross-Repo Supabase"),
        ("external_webhooks", "External Webhooks"),
        ("unverified_or_external_http", "Unverified or External Calls (diagnostic only)"),
    ):
        rows = contracts[key]
        if not rows:
            continue
        lines.extend(["", f"## {title} ({len(rows)})", ""])
        for row in rows[:12]:
            caller = row.get("caller_repo") or row["provider"]
            label = row.get("route") or row.get("table") or row["path"]
            verb = row.get("method", "")
            detail = f" ({row['reason']})" if "reason" in row else ""
            lines.append(f"- `{caller}` → `{row['receiver_repo']}` · `{(verb + ' ' + label).strip()}`{detail}")
        if len(rows) > 12:
            lines.append(f"- {len(rows) - 12} more in the JSON graph")
    return lines


def _service_impact(contracts: dict, repo: str, target: str, matched_files: list[str], downstream: dict) -> tuple:
    """Use only verified contracts for inbound consumers and outbound providers."""
    hits = {key: [] for key in (*_VERIFIED_SECTIONS, "external_webhooks")}
    providers = {}
    files = set(matched_files)
    files.add(target.removeprefix("./").replace("\\", "/"))

    def matches(row: dict, side: str) -> bool:
        if row.get(side + "_repo") != repo and (side != "caller" or row.get("caller_checkout") != repo):
            return False
        if not target or row.get(side + "_file") in files or files.intersection(row.get(side + "_files", ())):
            return True
        if "table" in row:
            table = row["table"].lower()
            return target.lower() in (table, table.rsplit(".", 1)[-1])
        if target.startswith("/"):
            service = row["receiver_repo"]
            query = _normalized_fleet_path(target, service)
            return bool(query and query in (
                _normalized_fleet_path(row["route"], service), row.get("caller_path")
            ))
        return False

    def add_file(index, peer, file, edge):
        if not file:
            return
        rows = index.setdefault(peer, [])
        if not any(item["file"] == file for item in rows):
            rows.append({"file": file, "kind": edge["kind"], "verified": True})

    for section in _VERIFIED_SECTIONS:
        for edge in contracts[section]:
            if edge.get("verified") is not True:
                continue
            if matches(edge, "receiver"):
                add_file(downstream, edge["caller_repo"], edge["caller_file"], edge)
            elif matches(edge, "caller"):
                add_file(providers, edge["receiver_repo"], edge.get("receiver_file"), edge)
                for file in edge.get("receiver_files", ()):
                    add_file(providers, edge["receiver_repo"], file, edge)
            else:
                continue
            hits[section].append(edge)
    hits["external_webhooks"] = [row for row in contracts["external_webhooks"] if matches(row, "receiver")]
    return hits, providers
# --- END DEFER ---
