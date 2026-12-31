# --- DEFER: _65_invariants ---
# Queries operate on the same graph rows on cold, incremental and SQLite paths.
_load_section("_00_source")

_INVARIANT_RULES = frozenset({
    "rls_disabled_exposed_table", "permissive_rls_write", "secdef_missing_search_path",
    "secdef_public_execute", "route_unguarded_method", "route_unclassified_auth",
    "vault_core_symbol_drift", "openapi_client_route_drift",
    "xrepo_contract_breakage", "sql_column_drift", "webhook_signature_missing",
})
_PUBLIC_ROLES = frozenset({"public", "anon", "authenticated"})
_TENANT_COLUMNS = frozenset({"facility_id", "tenant_id", "workspace_id"})
_TAUTOLOGY = re.compile(r"(?:true|1\s*=\s*1|'t(?:rue)?'\s*::\s*bool(?:ean)?|not(?:\s+false|\s*\(\s*false\s*\)))", re.I)
_LIGHT_REPOS = frozenset({"vaultdash", "propvault", "bookclub"})


def _invariant_input_error(message: str) -> None:
    sys.stderr.write(f"fleet-repo-map: {message}\n")
    raise SystemExit(2)


def _selected_rules(args) -> set[str]:
    def names(option):
        result = {name.strip() for value in getattr(args, option, []) for name in value.split(",")}
        unknown = result - _INVARIANT_RULES
        if unknown:
            _invariant_input_error(f"invalid --{option} rule {sorted(unknown)[0]!r}")
        return result

    return (names("only") or set(_INVARIANT_RULES)) - names("exclude")


def _read_invariant_allowlist(root: Path | None, explicit: str | None) -> dict[tuple[str, str], str]:
    if explicit is None and root is None:
        return {}
    path = Path(explicit) if explicit is not None else root / ".fleet-invariants.json"
    if explicit is None and not os.path.lexists(path):
        return {}
    raw, error = _safe_read_external_bytes(path, "invariant allowlist", 1024 * 1024)
    if raw is None:
        _invariant_input_error(error or "unreadable invariant allowlist")
    try:
        entries = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError):
        _invariant_input_error("invalid invariant allowlist JSON")
    _check_cleanroom_strings(entries, "invariant allowlist")
    if isinstance(entries, dict):
        entries = entries.get("allowlist")
    if not isinstance(entries, list):
        _invariant_input_error("expected a list of exact invariant exceptions")
    result = {}
    for i, row in enumerate(entries, 1):
        if (not isinstance(row, dict) or set(row) != {"rule", "target", "reason"}
                or not all(isinstance(v, str) and v.strip() for v in row.values())):
            _invariant_input_error(f"exception {i} requires rule, target and reason")
        rule, target = row["rule"], row["target"]
        if _match_cleanroom(target):
            _refuse("allowlist target matched clean-room token")
        if rule not in _INVARIANT_RULES or any(c in target for c in "*?[]"):
            _invariant_input_error(f"exception {i} requires a known rule and an exact target without wildcards")
        key = (rule, target)
        if key in result:
            _invariant_input_error(f"duplicate invariant exception {i}")
        result[key] = row["reason"].strip()
    return result


def _rule_finding(rule: str, target: str, source: dict, message: str, *, severity: str = "error", **extra) -> dict:
    return {
        "rule": rule, "severity": severity, "target": target, "file": source.get("file", ""),
        "line": source.get("line") or 0, "message": message, **extra,
    }


def _rls_exposed(table: dict, stacks: set[str]) -> bool:
    if (not table.get("defined") or table.get("dropped") or table.get("schema") != "public"
            or table.get("rls_uncertain") or not _rls_disabled(table)):
        return False
    grants = set(table.get("granted_roles") or ())
    restricted = bool(table.get("revoked_public"))
    if stacks.intersection({"openapi-postgres", "go"}) and "nextjs-supabase" not in stacks:
        if not _TENANT_COLUMNS.intersection(table.get("tenant_not_null_cols") or ()):
            return False
        return not (restricted and grants <= {"komplex_super_owner", "postgres"})
    return not (restricted and grants.isdisjoint(_PUBLIC_ROLES))


def _is_tautology(predicate: str) -> bool:
    # Only accept paired wrappers around a single, fully matched predicate.
    start, end = 0, len(predicate)
    while True:
        while start < end and predicate[start].isspace():
            start += 1
        while start < end and predicate[end - 1].isspace():
            end -= 1
        if start >= end or predicate[start] != "(" or predicate[end - 1] != ")":
            return bool(_TAUTOLOGY.fullmatch(predicate, start, end))
        start += 1
        end -= 1


def _permissive_write(policy: dict) -> bool:
    if (not policy.get("permissive") or policy.get("dropped")
            or policy.get("command") not in {"ALL", "INSERT", "UPDATE", "DELETE"}):
        return False
    roles = policy.get("roles") or "public"
    if isinstance(roles, str):
        roles = roles.split(",")
    if _PUBLIC_ROLES.isdisjoint(r.strip().strip('"').lower() for r in roles):
        return False
    return any(_is_tautology(policy.get(k) or "") for k in ("using", "with_check"))


def _security_findings(graph: dict, impact: dict | None, routes):
    nodes = graph["nodes"]
    stacks = set(graph.get("stacks", []))
    tables = nodes["sql_tables"]
    rpcs = nodes["sql_rpcs"]
    for key in impact["impacted_tables"] if impact is not None else tables:
        table = tables[key]
        if table.get("dropped") or not table.get("defined"):
            continue
        if _rls_exposed(table, stacks):
            yield _rule_finding("rls_disabled_exposed_table", key, table, "Exposed table has RLS disabled.")
        for policy in table.get("policies", []):
            if _permissive_write(policy):
                yield _rule_finding(
                    "permissive_rls_write", f"{key}.{policy['name']}", policy,
                    "A permissive write policy has an unconditional predicate.", table=key,
                    command=policy["command"], policy=policy["name"],
                )
    for key in impact["impacted_rpcs"] if impact is not None else rpcs:
        fn = rpcs[key]
        if fn.get("dropped") or fn.get("security") != "DEFINER" or fn.get("security_uncertain"):
            continue
        if fn.get("search_path") is None:
            yield _rule_finding("secdef_missing_search_path", key, fn, "SECURITY DEFINER has no SET search_path.")
        if fn.get("schema") == "public" and not fn.get("returns_trigger") and not fn.get("revoked_public"):
            yield _rule_finding("secdef_public_execute", key, fn, "PUBLIC retains EXECUTE on a SECURITY DEFINER function.")
    for route in routes:
        if route.get("kind") not in HTTP_ROUTE_KINDS:
            continue
        target = route["route"]
        if route.get("has_unguarded_method"):
            yield _rule_finding("route_unguarded_method", target, route, "A route method has no guard.",
                                methods=sorted(route.get("unguarded_methods", [])))
        elif route.get("auth_class") == "public-or-unclassified":
            yield _rule_finding("route_unclassified_auth", target, route, "Route auth is unclassified.", severity="warn")


def _package_imports(graph: dict, package: str, paths: set[str] | None = None):
    files = graph["nodes"].get("files", {})
    for rel in sorted(files if paths is None else paths):
        if _match_cleanroom(rel):
            _refuse("consumer path matched clean-room token")
        symbols = files.get(rel, {}).get("external_pkg_symbols", {})
        for spec, names in sorted(symbols.items()):
            if spec != package and not spec.startswith(package + "/"):
                continue
            if _match_cleanroom(spec):
                _refuse("package specifier matched clean-room token")
            subpath = "." + spec[len(package):]
            for name in sorted(set(names)):
                yield rel, subpath, name


def _vault_core_findings(graph: dict, args, paths, checks: dict):
    package = "@kj/vault-core"
    imports = list(_package_imports(graph, package, paths))
    if not imports:
        return
    local = getattr(args, "provider_root", None)
    if local:
        root = Path(local)
        info = check_cleanroom(root, local)
        provider, _ = build_repo_graph(root.resolve(), no_cache=True, info=info)
        if provider.get("package_name") != package:
            _invariant_input_error(f"--provider-root must provide {package}")
        source = "provider-root"
    else:
        _load_section("_70_fleet")
        topology = getattr(args, "topology_data", {})
        repo = topology.get("providers", {}).get(package, "vault-core")
        cached = _load_all_hydrated_graphs(only_repo=repo)
        provider = cached.get(repo, ("", {}))[1]
        source = "ci-cache"
    summary = checks["vault_core"] = {
        "source": source, "imports": len(imports), "checked": 0, "unchecked": 0,
        "provider_head": provider.get("git_head"),
    }
    public = provider.get("package_exports")
    if (not isinstance(public, dict) or provider.get("incomplete")
            or provider.get("package_name", package) != package):
        summary["unchecked"] = len(imports)
        summary["status"] = "provider_unavailable"
        return
    for file, subpath, symbol in imports:
        if subpath in public and not isinstance(public[subpath], list):
            summary["unchecked"] += 1
            continue
        summary["checked"] += 1
        if subpath in public and (symbol == "*" or symbol in public[subpath]):
            continue
        spec = package + subpath[1:]
        reason = "subpath_not_exported" if subpath not in public else "symbol_not_exported"
        yield _rule_finding("vault_core_symbol_drift", f"{file}:{spec}#{symbol}", {"file": file},
                            "The provider does not export this import.", subpath=subpath, symbol=symbol, reason=reason)
    summary["status"] = "partial" if summary["unchecked"] else "checked"


def _impacted_consumers(graph: dict, paths: set[str]) -> tuple[bool, list[dict]]:
    """An entrypoint affects its subpath. A re-export source affects only the names it provides."""
    package = graph.get("package_name")
    if not package:
        return False, []
    all_paths = "package.json" in paths
    affected = {}
    for subpath, origins in graph.get("package_export_sources", {}).items():
        changed = paths.intersection(origins)
        if changed:
            affected[subpath] = {name for f in changed for name in origins[f]}
    if not all_paths and not affected:
        return False, []
    _load_section("_70_fleet")
    consumers = []
    for repo, (_, consumer) in sorted(_load_all_hydrated_graphs().items()):
        if repo == graph["repo"]:
            continue
        for file, subpath, symbol in _package_imports(consumer, package):
            names = affected.get(subpath)
            if all_paths or (names is not None and (symbol == "*" or "*" in names or symbol in names)):
                consumers.append({"repo": repo, "file": file, "subpath": subpath, "symbol": symbol})
    return True, consumers


def _openapi_findings(graph: dict, paths, checks: dict):
    if "client_route_calls" not in graph:
        return
    declared = graph.get("openapi_paths", {})
    calls = graph["client_route_calls"]
    if paths is not None and not any(Path(p).name in {"openapi.yaml", "openapi.yml", "openapi.json"} for p in paths):
        calls = [row for row in calls if row["file"] in paths]
    checks["openapi"] = {
        "paths": len(declared), "calls": len(calls), "known_methods": sum(bool(c["method"]) for c in calls),
        "status": "checked" if declared else "no_declared_paths",
    }
    if not declared:
        return
    templates = []
    for path, methods in declared.items():
        if "{" in path:
            parts = re.split(r"\{[^/{}]+\}", path.rstrip("/"))
            pattern = re.compile("[^/]+".join(map(re.escape, parts)))
            templates.append((sum(map(len, parts)), pattern, methods))
    templates.sort(key=lambda item: -item[0])
    for call in calls:
        path, method = call["path"], call["method"]
        methods = declared.get(path)
        if methods is None:
            methods = next((verbs for _, pattern, verbs in templates if pattern.fullmatch(path)), None)
        if methods is not None and (not method or method in methods):
            continue
        reason = "path_not_in_openapi" if methods is None else "method_not_in_openapi"
        target = f"{method or 'ANY'} {path.replace('*', '{param}')}"
        yield _rule_finding("openapi_client_route_drift", target, call, reason, reason=reason,
                            path=path, method=method, declared_methods=methods or [])


def _contract_findings(graph: dict, fleet: dict, paths: set[str] | None):
    """Provider review is driven by edited definitions, never by downstream readership alone."""
    if not fleet:
        return
    _load_section("_68_contracts")
    nodes = graph["nodes"]
    routes = nodes["routes"]
    route_index = collections.defaultdict(list)
    if not isinstance(routes, _IndexedRoutes):
        for route in routes:
            route_index[route.get("route")].append(route)
    changes = {}
    for edge in _verified_edges(fleet):
        if edge["receiver_repo"] != graph["repo"]:
            continue
        files = _receiver_files(edge)
        source = {"file": edge["receiver_file"] if _contract_file(edge.get("receiver_file")) else ""}
        if "table" in edge:
            target = edge["table"]
            keys, ambiguous = _resolve_sql_table_ref(target, nodes["sql_tables"])
            if ambiguous:
                continue
            table = nodes["sql_tables"][keys[0]] if len(keys) == 1 else {}
            exists = bool(table and table.get("defined", True) and not table.get("dropped"))
            if exists:
                source = table
                files.update(table.get("sql_files") or [])
                files.add(table.get("file", ""))
            elif retired := graph.get("retired_sql_tables", {}).get(target):
                files.add(retired)
                source = {"file": retired}
        else:
            target = edge["route"]
            method = edge.get("method")
            candidates = routes.by_url(target) if isinstance(routes, _IndexedRoutes) else route_index[target]
            matches = [r for r in candidates if r.get("route") == target and r.get("kind", "api-route") in HTTP_ROUTE_KINDS
                       and (not method or not r.get("methods") or any(
                           verb in (method, "*", "ANY") for verb in r["methods"]))]
            if len(matches) > 1 and files:
                matches = [r for r in matches if r["file"] in files]
            exists = bool(matches)
            for route in matches:
                source = route
                files.add(route["file"])
                files.update(route.get("handler_files", []))
        touched = paths is not None and files.intersection(paths)
        if paths is not None and not touched:
            continue
        if not touched and (exists or graph.get("incomplete") or graph.get("sparse")):
            continue
        key = (target, source.get("file", ""))
        if key not in changes:
            reason = "modified" if exists else "missing"
            changes[key] = _rule_finding(
                "xrepo_contract_breakage", target, source, f"Verified provider contract {reason}. Review consumers.",
                reason=reason, consumers=[],
            )
        changes[key]["consumers"].append(edge["caller_repo"])
    for finding in changes.values():
        finding["consumers"] = sorted(set(finding["consumers"]))
        yield finding


# Keep quotes on string tokens to distinguish literal arguments from identifiers.
# Only identifier-shaped column names are ever copied into a report.
_JS_CHECK_TOKEN = re.compile(
    r"""//[^\n]*|/\*[\s\S]*?(?:\*/|$)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|[\w$]+|[^\s]"""
)
_COLUMN_NAME = re.compile(r"[a-zA-Z_][a-zA-Z_0-9]*")


def _check_tokens(text: str):
    tokens, lines, end, stack = [], [], {}, []
    line, start = 1, 0
    for match in _JS_CHECK_TOKEN.finditer(text):
        token = match[0]
        if token.startswith(("//", "/*")):
            continue
        line += text.count("\n", start, match.start())
        start = match.start()
        if token in ("(", "{", "["):
            stack.append(len(tokens))
        elif token in (")", "}", "]") and stack:
            opening = stack.pop()
            if tokens[opening] == {")": "(", "}": "{", "]": "["}[token]:
                end[opening] = len(tokens)
        tokens.append(token)
        lines.append(line)
    return tokens, lines, end


def _js_literal(token: str) -> str:
    return token[1:-1] if len(token) >= 2 and token[0] in "'\"`" and token[-1] == token[0] and "\\" not in token else ""


def _selected_columns(value: str):
    depth, start = 0, 0
    for i, char in enumerate(value + ","):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                return
        elif char == "," and not depth:
            name = value[start:i].strip()
            if _COLUMN_NAME.fullmatch(name):
                yield name
            start = i + 1


def _insert_columns(tokens: list, end: dict, start: int):
    """Object-literal keys only. Ignore spreads, computed keys, methods and nested payloads."""
    i = start + 1
    while i < end[start]:
        key = _js_literal(tokens[i]) or tokens[i]
        if _COLUMN_NAME.fullmatch(key) and tokens[i + 1] in (":", ",", "}"):
            yield key
        while i < end[start] and tokens[i] != ",":
            i = end.get(i, i) + 1
        i += 1


def _column_references(text: str):
    tokens, lines, end = _check_tokens(text)
    for i, token in enumerate(tokens):
        if token != "from" or i < 2 or tokens[i - 1] != "." or tokens[i - 2] in ("storage", "Array", "Buffer"):
            continue
        if tokens[i + 1:i + 2] != ["("] or end.get(i + 1) != i + 3:
            continue
        table = _js_literal(tokens[i + 2])
        if not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?", table, re.ASCII):
            continue
        if tokens[i - 2] == ")" and i >= 6 and tokens[i - 5:i - 3] == ["schema", "("]:
            schema = _js_literal(tokens[i - 3])
            if not _COLUMN_NAME.fullmatch(schema):
                continue
            table = f"{schema}.{table}"
        j = i + 4
        while j + 3 < len(tokens) and tokens[j] == "." and tokens[j + 2] == "(" and j + 2 in end:
            method, arg, stop = tokens[j + 1], j + 3, end[j + 2]
            if method in ("select", "eq") and arg < stop and tokens[arg + 1] in (",", ")"):
                value = _js_literal(tokens[arg])
                if method == "select":
                    for name in _selected_columns(value):
                        yield table, name, lines[j + 1]
                elif _COLUMN_NAME.fullmatch(value):
                    yield table, value, lines[j + 1]
            elif method == "insert" and tokens[arg] == "{" and arg in end and tokens[end[arg] + 1] in (",", ")"):
                for name in _insert_columns(tokens, end, arg):
                    yield table, name, lines[j + 1]
            j = stop + 1


def _column_findings(graph: dict, root: Path | None, paths: set[str] | None):
    nodes = graph["nodes"]
    tables = nodes["sql_tables"]
    if root is None or not tables or graph.get("incomplete") or graph.get("sparse"):
        return
    changed_tables = set()
    if paths is not None:
        for rel in paths:
            if not rel.endswith(".sql"):
                continue
            if isinstance(tables, _IndexedRecords):
                changed_tables.update(tables.for_file(rel))
            else:
                changed_tables.update(key for key, row in tables.items()
                                      if row.get("file") == rel or rel in row.get("sql_files", ()))
    remote = {(row.get("file"), name.lower().split(".")[-1]) for row in nodes.get("external_http_calls", [])
              if row.get("kind") == "xrepo-supabase" for name in row.get("tables", []) if isinstance(name, str)}
    candidates = nodes["files"] if paths is None or changed_tables else paths
    seen, resolved = set(), {}
    for rel in sorted(candidates):
        if (not rel.endswith(ROUTE_CODE_EXTS) or rel.endswith(TS_DECLARATION_EXTS) or rel not in nodes["files"]
                or _is_test_file(rel) or _is_nonprod_fixture_file(rel) or _is_generated_type_file(rel)):
            continue
        text, _ = _safe_read_text_rel(root, rel, max_bytes=SOURCE_FILE_MAX_BYTES)
        if not text or "from" not in text:
            continue
        for name, column, line in _column_references(text):
            if (rel, name.lower().split(".")[-1]) in remote or _match_cleanroom(column) or _match_cleanroom(name):
                continue
            if name not in resolved:
                resolved[name] = _resolve_sql_table_ref(name, tables)[0]
            matches = resolved[name]
            if len(matches) != 1:
                continue
            key = matches[0]
            if paths is not None and rel not in paths and key not in changed_tables:
                continue
            table = tables[key]
            columns = table.get("columns")
            if (not isinstance(columns, (list, dict)) or not columns or column in columns or not table.get("columns_complete", True)
                    or table.get("incomplete") or table.get("has_conditional_ddl") or not table.get("defined", True)
                    or table.get("kind", "sql-table") != "sql-table" or table.get("dialect") in ("sqlite", "duckdb")
                    or (rel, key, column) in seen):
                continue
            seen.add((rel, key, column))
            yield _rule_finding("sql_column_drift", f"{key}.{column}", {"file": rel, "line": line},
                                "Literal column is absent from the replayed table.",
                                severity="error" if paths is not None else "warn", table=key, column=column)


_WEBHOOK_SERVICE = re.compile(r"(?:^|[/-])(stripe|clerk|resend|stream|twilio|usdc|plaid)(?=[/-]|$)", re.I)
_SIGNATURE_CALL = re.compile(r"(?:constructEvent(?:Async)?|construct_event|Webhook|verify|verifyWebhook|validateRequest|"
                             r"createHmac|timingSafeEqual|verifySignature|verify_signature|compare_digest|svix)", re.I)


def _signature_evidence(text: str) -> bool:
    tokens, _, _ = _check_tokens(text)
    for i, token in enumerate(tokens):
        if _SIGNATURE_CALL.fullmatch(token) and tokens[i + 1:i + 2] == ["("] and (not i or tokens[i - 1] != "function"):
            return True
        if (_js_literal(token).lower() in {"x-signature", "stripe-signature", "x-twilio-signature", "svix-signature"}
                and i >= 2 and (tokens[i - 1] == "[" or tokens[i - 2:i] in (["get", "("], ["header", "("]))):
            return True
    return False


def _webhook_findings(graph: dict, root: Path | None, routes, paths):
    if root is None:
        return
    files = graph["nodes"]["files"]
    evidence = {}
    for route in routes:
        target = route.get("route", "")
        if (route.get("kind") not in HTTP_ROUTE_KINDS or not re.search(r"(?:^|[/-])webhooks?(?:[/-]|$)", target, re.I)
                or not (provider := _WEBHOOK_SERVICE.search(target))):
            continue
        handlers = {route["file"], *route.get("handler_files", [])}
        helpers = {dep for file in handlers for dep in files.get(file, {}).get("imports", [])
                   if dep in files and dep not in files.get(file, {}).get("type_imports", [])}
        if paths is not None and not paths.intersection(handlers | helpers):
            continue
        for file in sorted(handlers | helpers):
            if file not in evidence:
                text, error = _safe_read_text_rel(root, file, max_bytes=SOURCE_FILE_MAX_BYTES)
                evidence[file] = None if error else _signature_evidence(text)
        if all(evidence[f] is False for f in handlers | helpers):
            yield _rule_finding("webhook_signature_missing", target, route,
                                "Handler and directly imported helpers lack mapped signature verification evidence.",
                                provider=provider[1].lower())



def _review_tokens(path: str) -> set[str]:
    # Split words at separators and camel-case boundaries. Never match arbitrary substrings.
    parts = re.findall(r"[a-z0-9]+", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", path).lower())
    return set(parts) | {"_".join(parts[i:i + 2]) for i in range(len(parts) - 1)}


def _review_tier(graph: dict, impact: dict, routes, errors: list[dict], binary: bool) -> dict:
    changed = {row["file"] for row in impact["changed_files"]}
    paths = {p for p in changed if _openapi_file(p) or p.lower().endswith(".sql")
             or p.startswith((".github/workflows/", ".github/actions/"))
             or not (_is_test_file(p) or _is_nonprod_fixture_file(p) or p.startswith("docs/")
                     or p.lower().endswith((".md", ".mdx", ".rst", ".txt")))}
    labels, reasons, full = set(), set(), set()
    if errors:
        full.add("invariant_error")
    if paths:
        if "cross_repo_contract" in impact["risk_flags"]:
            full.add("cross_repo_contract")
        if any(p.lower().endswith(".sql") for p in paths):
            full.add("migration_change")
            labels.add("migration")
        if any(p.startswith((".github/workflows/", ".github/actions/")) for p in paths):
            full.add("workflow_change")
        for key in impact["impacted_rpcs"]:
            fn = graph["nodes"]["sql_rpcs"][key]
            if fn.get("security") == "DEFINER" and (
                fn.get("file") in paths or any(paths.intersection(fn.get(k) or ()) for k in
                                                ("sql_files", "grant_files", "touched_files"))
            ):
                full.add("security_definer_rpc")
                labels.add("auth")
        for p in paths:
            tokens = _review_tokens(p)
            if tokens & {"release", "releases", "publish", "deploy", "killswitch", "kill_switch", "ship_off", "shipoff"}:
                full.add("release_or_killswitch")
            if tokens & {"secrets", "secret", "secrets_contract", "secret_contract"} or p.endswith(".env.example"):
                full.add("secrets_contract")
            if (tokens & {"cross_repo", "crossrepo", "fleet_topology"} or _openapi_file(p)
                    or graph["nodes"]["files"].get(p, {}).get("external_pkg_symbols")):
                full.add("cross_repo_contract")
        surfaces = paths | {r["route"] for r in routes if r.get("route")}
        for name in surfaces:
            tokens = _review_tokens(name)
            for label, rx in PROTECTED_LABEL_RULES:
                if label in ("auth", "money") and rx.search(name):
                    labels.add(label)
            if tokens & {"auth", "authentication", "authorization", "authn", "authz", "oauth", "login", "rbac", "jwt"}:
                labels.add("auth")
            if tokens & {"money", "pay", "payments", "payment", "billing", "stripe", "refund", "refunds"}:
                labels.add("money")
            if tokens & {"service_role", "servicerole"}:
                reasons.add("service_role")
                labels.add("auth")
            if tokens & {"trading_safety", "tradingsafety"}:
                labels.add("trading-safety")
                full.add("trading-safety")
            elif tokens & {"trade", "trades", "trading", "trader"}:
                labels.add("trading")
        if "service_role_route" in impact["risk_flags"]:
            reasons.add("service_role")
            labels.add("auth")
        if "unguarded_method_route" in impact["risk_flags"]:
            labels.add("auth")
    reasons.update(labels - {"migration"})
    reasons.update(full)
    refs = {"SA-L232"}
    families = 0
    if reasons:
        light = not full and graph["repo"] in _LIGHT_REPOS and not binary
        families = 1 if light else 2
        refs.update({"SA-L251"} if light else {"SA-L235", "SA-L236", "SA-L238"})
        if full:
            refs.add("SA-L270")
    return {
        "review_tier": ("standard", "protected_light", "protected_two_family")[families],
        "review_tier_code": ("TIER_1" if paths else "TIER_0", "TIER_2", "TIER_3")[families],
        "requires_two_family": families == 2, "min_non_author_families": families,
        "protected_labels": sorted(labels), "standing_policy_refs": sorted(refs),
        "review_reasons": sorted(reasons),
    }


def _invariant_report(graph: dict, root: Path | None, args, impact: dict | None = None, routes=None) -> dict:
    selected = _selected_rules(args)
    allowed = _read_invariant_allowlist(root, getattr(args, "allowlist", None))
    if routes is None:
        routes = graph["nodes"]["routes"] if impact is None else impact["impacted_routes"]
    rows = list(_security_findings(graph, impact, routes))
    paths = None if impact is None else {row["file"] for row in impact["changed_files"]}
    checks = {}
    if "xrepo_contract_breakage" in selected or impact is not None:
        contracts = list(_contract_findings(graph, getattr(args, "fleet_data", {}), paths))
        rows.extend(contracts)
        if contracts and impact is not None:
            impact["risk_flags"] = sorted(set(impact["risk_flags"]) | {"cross_repo_contract"})
    if "sql_column_drift" in selected or impact is not None:
        rows.extend(_column_findings(graph, root, paths))
    if "webhook_signature_missing" in selected or impact is not None:
        rows.extend(_webhook_findings(graph, root, routes, paths))
    if "vault_core_symbol_drift" in selected or impact is not None:
        rows.extend(_vault_core_findings(graph, args, paths, checks))
    if "openapi_client_route_drift" in selected or impact is not None:
        rows.extend(_openapi_findings(graph, paths, checks))
    findings, suppressed, errors = [], [], []
    for row in sorted(rows, key=lambda r: (r["rule"], r["target"], r["file"], r["line"])):
        reason = allowed.get((row["rule"], row["target"]))
        if not reason and row["severity"] == "error":
            errors.append(row)
        if row["rule"] in selected:
            if reason:
                suppressed.append({**row, "reason": reason})
            else:
                findings.append(row)
    n = sum(r["severity"] == "error" for r in findings)
    result = {
        "repo": graph["repo"], "tool_version": VERSION, "incomplete": bool(graph.get("incomplete")),
        "ok": n == 0, "errors": n, "warnings": len(findings) - n, "findings": findings, "suppressed": suppressed,
        "contract_checks": checks,
    }
    if impact is not None:
        touched, consumers = _impacted_consumers(graph, paths)
        if touched:
            impact["risk_flags"] = sorted(set(impact["risk_flags"]) | {"cross_repo_contract"})
            result["impacted_package_consumers"] = consumers
        # Presentation filters never demote a review required by a different rule.
        result.update(_review_tier(graph, impact, routes, errors, getattr(args, "binary_tier", False)))
    return result
def _health_ratchet(graph: dict, root: Path, args, health: dict) -> dict:
    try:
        limits = _context_json(root / ".fleet-map-ratchet.json", "health ratchet", required=True)
    except ValueError as exc:
        _invariant_input_error(str(exc))
    current = {
        "max_runtime_cycles": health["cycles"]["runtime_count"],
        "min_auth_pct": health["auth"]["pct"],
        "max_untested_routes": health["tests"]["api_routes_untested"],
    }
    if "max_invariant_errors" in limits:
        current["max_invariant_errors"] = _invariant_report(graph, root, args)["errors"]
    if not limits or set(limits).difference(current):
        _invariant_input_error("expected one or more known health ratchet limits")
    violations = []
    for name, limit in sorted(limits.items()):
        minimum = name == "min_auth_pct"
        if (minimum and (type(limit) not in (int, float) or not 0 <= limit <= 100)
                or not minimum and (type(limit) is not int or limit < 0)):
            _invariant_input_error(f"invalid health ratchet limit for {name}")
        value = current[name]
        if value is not None and (value < limit if minimum else value > limit):
            violations.append({"metric": name, "limit": limit, "actual": value, "delta": round(value - limit, 4)})
    return {"ok": not violations and not health["incomplete"], "limits": limits,
            "actual": {key: current[key] for key in limits}, "violations": violations}


# --- END DEFER ---
