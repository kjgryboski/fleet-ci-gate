# --- DEFER: _66_env_audit ---
def _read_environment_plan(path: Path) -> dict[str, set[str]]:
    """Decode a names-only plan once. No plan contents enter graph storage."""
    raw, _ = _safe_read_external_bytes(path, "--plan", 16 * 1024 * 1024)
    if raw is None:
        raise ValueError
    text = raw.decode("utf-8")
    _check_cleanroom_strings(text, "environment plan")
    invalid = False

    def pairs(items):
        nonlocal invalid
        obj = {}
        for field, value in items:
            if field in obj:
                # Do not let a duplicate hide an escaped token.
                _check_cleanroom_strings(obj[field], "environment plan")
                invalid = True
            compact = field.lower().replace("_", "").replace("-", "")
            if compact in ("value", "values", "secretvalue", "secretvalues", "plaintext"):
                invalid = True
            if compact == "valuesincluded" and value is not False:
                invalid = True
            obj[field] = value
        return obj

    plan = json.loads(text, object_pairs_hook=pairs)
    _check_cleanroom_strings(plan, "environment plan")
    if invalid or not isinstance(plan, dict) or ("repos" in plan) == ("projects" in plan):
        raise ValueError

    groups: dict[str, set[str]] = {}

    def add(repo, names):
        if not isinstance(repo, str) or not re.fullmatch(r"(?:[\w.-]+/)?[\w.-]+", repo):
            raise ValueError
        if not isinstance(names, list) or not all(isinstance(k, str) and _ENV_KEY.fullmatch(k) for k in names):
            raise ValueError
        groups.setdefault(repo.rsplit("/", 1)[-1].lower(), set()).update(names)

    if "repos" in plan:
        if not isinstance(plan["repos"], dict):
            raise ValueError
        for repo, names in plan["repos"].items():
            add(repo, names)
        return groups

    # Infisical sync-plan-v2. Only active destinations declare expected keys.
    # Dropped syncs, paths, counts and reference expressions are not key names.
    if not isinstance(plan["projects"], dict) or not isinstance(plan.get("secret_references", []), list):
        raise ValueError
    for project, spec in plan["projects"].items():
        if not isinstance(spec, dict) or not isinstance(spec.get("syncs", []), list):
            raise ValueError
        slug = spec.get("project_slug") or project
        add(slug, [])
        for sync in spec.get("syncs", []):
            if not isinstance(sync, dict):
                raise ValueError
            names = sync.get("expected_keys", [])
            add(sync.get("repo") or slug, names)
            if not sync.get("repo") and sync.get("project"):
                add(sync["project"], names)
    for ref in plan.get("secret_references", []):
        if not isinstance(ref, dict):
            raise ValueError
        add(ref.get("project"), [ref.get("key")])
    return groups


def _environment_audit(graph: dict, plan: dict[str, set[str]]) -> dict:
    repo = graph["repo"]
    callers = graph["nodes"].get("env_vars")
    _check_cleanroom_strings(repo, "environment audit")
    if not _valid_env_vars(callers) or graph.get("incomplete") or graph.get("sparse") is not None:
        raise ValueError
    planned = plan.get(repo.lower(), set())
    code = set(callers)
    return {
        "repo": repo, "tool_version": VERSION, "repo_in_plan": repo.lower() in plan,
        "referenced_count": len(code), "planned_count": len(planned),
        "missing_from_plan": sorted(code - planned),
        "unreferenced_in_code": sorted(planned - code),
    }


def _run_environment_audit(graph, args, cache_hit) -> int:
    try:
        result = _environment_audit(graph, args.env_plan)
    except ValueError:
        sys.stderr.write("fleet-repo-map: env-audit needs a complete graph with environment references\n")
        return 1
    result["cache_hit"] = cache_hit
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"Environment audit for {result['repo']} ({result['referenced_count']} referenced, "
              f"{result['planned_count']} planned)")
        if not result["repo_in_plan"]:
            print("Repository absent from plan")
        for key in ("missing_from_plan", "unreferenced_in_code"):
            print(f"{key} ({len(result[key])})")
            for name in result[key]:
                print(f"  {name}")
    return 0


# --- END DEFER ---
