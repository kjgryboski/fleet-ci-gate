# --- DEFER: _65_invariants ---
# Queries operate on the same graph rows on cold, incremental and SQLite paths.
_load_section("_00_source")

_INVARIANT_RULES = frozenset({
    "rls_disabled_exposed_table", "permissive_rls_write", "secdef_missing_search_path",
    "secdef_public_execute", "route_unguarded_method", "route_unclassified_auth",
})
_PUBLIC_ROLES = frozenset({"public", "anon", "authenticated"})
_TENANT_COLUMNS = frozenset({"facility_id", "tenant_id", "workspace_id"})
_TAUTOLOGY = re.compile(r"\(?\s*(?:true|1\s*=\s*1|'t'\s*::\s*bool(?:ean)?|not\s+false)\s*\)?", re.I)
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


def _permissive_write(policy: dict) -> bool:
    if (not policy.get("permissive") or policy.get("dropped")
            or policy.get("command") not in {"ALL", "INSERT", "UPDATE", "DELETE"}):
        return False
    roles = policy.get("roles") or "public"
    if isinstance(roles, str):
        roles = roles.split(",")
    if _PUBLIC_ROLES.isdisjoint(r.strip().strip('"').lower() for r in roles):
        return False
    return any(_TAUTOLOGY.fullmatch((policy.get(k) or "").strip()) for k in ("using", "with_check"))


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


def _review_tokens(path: str) -> set[str]:
    # Split words at separators and camel-case boundaries. Never match arbitrary substrings.
    parts = re.findall(r"[a-z0-9]+", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", path).lower())
    return set(parts) | {"_".join(parts[i:i + 2]) for i in range(len(parts) - 1)}


def _review_tier(graph: dict, impact: dict, routes, errors: list[dict], binary: bool) -> dict:
    changed = {row["file"] for row in impact["changed_files"]}
    paths = {p for p in changed if p.endswith(".sql") or p.startswith(".github/workflows/") or not (
        _is_test_file(p) or _is_nonprod_fixture_file(p) or p.startswith("docs/")
        or p.lower().endswith((".md", ".mdx", ".rst", ".txt"))
    )}
    labels, reasons, full = set(), set(), set()
    if paths:
        if any(p.lower().endswith(".sql") for p in paths):
            full.add("migration_change")
            labels.add("migration")
        if any(p.startswith((".github/workflows/", ".github/actions/")) for p in paths):
            full.add("workflow_change")
        if errors:
            full.add("invariant_error")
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
            if tokens & {"cross_repo", "crossrepo", "fleet_topology"}:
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
        "requires_two_family": families == 2, "min_non_author_families": families,
        "protected_labels": sorted(labels), "standing_policy_refs": sorted(refs),
        "review_reasons": sorted(reasons),
    }


def _invariant_report(graph: dict, root: Path | None, args, impact: dict | None = None, routes=None) -> dict:
    selected = _selected_rules(args)
    allowed = _read_invariant_allowlist(root, getattr(args, "allowlist", None))
    if routes is None:
        routes = graph["nodes"]["routes"] if impact is None else impact["impacted_routes"]
    rows = _security_findings(graph, impact, routes)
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
    }
    if impact is not None:
        # Presentation filters never demote a review required by a different rule.
        result.update(_review_tier(graph, impact, routes, errors, getattr(args, "binary_tier", False)))
    return result
# --- END DEFER ---
