def _fleet_state_dir() -> Path:
    override = os.environ.get("FLEET_REPO_MAP_STATE_DIR", "").strip()
    if override:
        _check_path_cleanroom(override, "env:FLEET_REPO_MAP_STATE_DIR")
        return Path(override)
    return Path.home() / ".local" / "state" / "fleet-repo-map"


# --- DEFER: _69_context ---
# Query-only inputs stay outside graph fingerprints, hydrated graphs and sidecars.
_load_section("_70_inputs")
_load_section("_68_contracts")


def _context_json(path: Path, label: str, *, required: bool = False) -> dict:
    data, error = _safe_read_external_json(path, label)
    if error and required:
        raise ValueError(f"invalid or unreadable {label}")
    return data or {}


def _query_fleet(args: argparse.Namespace) -> dict:
    explicit = getattr(args, "fleet_graph", None)
    path = Path(explicit) if explicit else _fleet_state_dir() / "fleet-graph.json"
    data = _context_json(path, "fleet graph", required=explicit is not None)
    if explicit and not isinstance(data.get("contracts"), dict):
        raise ValueError("fleet graph requires a contracts object")
    return data


def _traffic_band(hits: int, days: float) -> str:
    if not hits:
        return "cold"
    return "hot" if hits >= 100 * days else "warm"


def _route_traffic(repo: str, directory: str | None) -> dict:
    """Prefer exact HTTP buckets. Replace duplicates and never sum overlapping intervals."""
    if not _safe_repo_token(repo):
        return {}
    root = Path(directory) if directory else _fleet_state_dir() / "telemetry"
    raw, _ = _safe_read_external_bytes(root / f"{repo}-snapshots.jsonl", "telemetry", 16 * 1024 * 1024)
    if not raw:
        return {}
    buckets, latest = {}, None
    oldest = datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)
    for idx, line in enumerate(raw.splitlines()):
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            continue
        _check_cleanroom_strings(row, "telemetry")
        if (not isinstance(row, dict) or row.get("repo", repo) != repo
                or row.get("environment", row.get("env", "prod")) not in ("prod", "production")
                or row.get("http_overlap_conflict") or not isinstance(row.get("routes"), list)):
            continue
        counts = collections.Counter()
        for record in row["routes"]:
            if not isinstance(record, dict):
                continue
            route, hits = record.get("route"), record.get("hits", record.get("requests"))
            if isinstance(route, str) and route.startswith("/") and type(hits) is int and 0 <= hits < 2**63:
                counts[route.rstrip("/") or "/"] += hits
        if not counts:
            continue
        stamp = (_parse_iso_dt(row.get("collected_at")) or oldest, idx)
        if "http_bucket_start" in row or "http_bucket_end" in row:
            start, end = (_parse_iso_dt(row.get("http_bucket_" + key)) for key in ("start", "end"))
            if start and end and end > start:
                key = (start, end)
                if key not in buckets or stamp > buckets[key][0]:
                    buckets[key] = (stamp, counts)
        else:
            days = row.get("http_window_days", row.get("window_days"))
            if (type(days) in (int, float) and 0 < days <= 36500
                    and (latest is None or stamp > latest[0])):
                latest = (stamp, counts, days)
    totals, days = collections.Counter(), collections.Counter()
    last = None
    for (start, end), (_, counts) in sorted(buckets.items()):
        if last and start < last:
            continue
        last = end
        totals.update(counts)
        for route in counts:
            days[route] += (end - start).total_seconds() / 86400
    if not buckets and latest:
        _, totals, window = latest
        days = dict.fromkeys(totals, window)
    return {route: {"prod_hits": hits, "prod_window_days": round(days[route], 6),
                    "traffic_band": _traffic_band(hits, days[route])} for route, hits in totals.items()}


def _route_heat(route: dict, traffic: dict | None) -> dict:
    return (traffic or {}).get((route.get("route") or "").rstrip("/") or "/",
                               {"prod_hits": None, "prod_window_days": None, "traffic_band": "unobserved"})


def _fsfs_docs(root: Path, targets: list[str]) -> list[str]:
    """Use only repository-local documentation paths. Never publish snippets or run an indexer."""
    if not targets or os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"):
        return []
    exe = shutil.which("fsfs")
    if not exe:
        return []
    _check_path_cleanroom(exe, "fsfs")
    configured = os.environ.get("FSFS_INDEX_DIR")
    data = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    candidates = ([Path(configured)] if configured else
                  [root / ".fsfs/index", root / ".fsfs", data / "frankensearch/index", data / "fsfs/index"])
    for index in candidates:
        _check_path_cleanroom(str(index), "fsfs index")
        if index.is_dir() and not index.is_symlink():
            break
    else:
        return []
    words = re.findall(r"[\w-]+", " ".join(targets[:8]))
    if not words:
        return []
    try:
        result = subprocess.run(
            [exe, "search", " ".join(words)[:300], "--format", "json", "--limit", "15", "--fast-only",
             "--no-daemon", "--offline", "--index-dir", str(index.absolute())],
            cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=0.5, check=False,
        )
        if result.returncode or len(result.stdout) > 1024 * 1024:
            return []
        rows = json.loads(result.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError, RecursionError):
        return []
    _check_cleanroom_strings(rows, "fsfs results")
    if isinstance(rows, dict):
        rows = rows.get("hits", rows.get("results"))
    docs = []
    for hit in rows if isinstance(rows, list) else []:
        if not isinstance(hit, dict):
            continue
        meta = hit.get("metadata")
        raw = hit.get("path") or hit.get("file_path") or (meta.get("path") if isinstance(meta, dict) else None) or hit.get("doc_id")
        if not isinstance(raw, str):
            continue
        path = Path(raw.removeprefix("file://"))
        if path.is_absolute():
            if not path.is_relative_to(root):
                continue
            path = path.relative_to(root)
        rel = path.as_posix()
        if (not re.search(r"(?:^|[/_.-])(?:adrs?|runbooks?)(?:[/_.-]|$)", rel, re.I)
                or path.suffix.lower() not in (".md", ".mdx", ".rst") or not _contract_file(rel)
                or _check_contained_path(root, rel, require_regular=True)[1] or rel in docs):
            continue
        docs.append(rel)
        if len(docs) == 3:
            break
    return docs


def _peer_lines(payload: dict) -> list[str]:
    lines = []
    for key, title in (("xrepo_callers", "Cross-repo callers"), ("xrepo_providers", "Cross-repo providers")):
        rows = payload.get(key)
        if rows:
            lines.append(f"- **{title}** " + ", ".join(
                f"`{r['repo']}:{r['file']}` ({r['kind']} `{r['target']}`)" for r in rows[:8]))
    return lines


def _consumer_tests(graph: dict, fleet: dict, paths, routes, tables) -> list[dict]:
    """Old graphs lack caller_tests. Resolve only their matching caller files in local CI artifacts."""
    consumers = collections.defaultdict(set)
    missing = collections.defaultdict(set)
    for direction, edge in _context_edges(graph, fleet, paths, routes, tables):
        if direction != "xrepo_callers":
            continue
        repo = edge["caller_repo"]
        tests = edge.get("caller_tests", edge.get("tested_by"))
        if isinstance(tests, list) and tests:
            consumers[repo].update(t for t in tests if _contract_file(t))
        else:
            missing[repo].add(edge["caller_file"])
    if missing:
        _load_section("_70_fleet")
    for repo, files in sorted(missing.items()):
        record = _load_all_hydrated_graphs(only_repo=repo).get(repo)
        if record:
            nodes = record[1]["nodes"]["files"]
            for path in files:
                consumers[repo].update(t for t in nodes.get(path, {}).get("tested_by", []) if _contract_file(t))
    result = []
    for repo, tests in sorted(consumers.items()):
        if not tests:
            continue
        groups, command = _group_tests_by_runner(sorted(tests), [], uncapped=True)
        result.append({"repo": repo, "files": sorted(tests), "by_runner": groups, "hz_command": command})
    return result


def _shard_tests(result: dict, root: Path | None, max_seconds: int, timings: str | None) -> None:
    """Deterministic first-fit decreasing over the smallest runnable units (e.g. Go packages)."""
    repo = result["repo"]
    specs = _context_json(Path(timings) if timings else _fleet_state_dir() / "test-timings" / f"{repo}.json",
                          "test timings", required=timings is not None) if _safe_repo_token(repo) else {}
    specs = specs.get("files", specs)
    if not isinstance(specs, dict):
        raise ValueError("test timings must map test paths to seconds")

    def estimate(path):
        value = specs.get(path)
        if isinstance(value, dict):
            value = value.get("duration_s", value.get("seconds"))
        return value if type(value) in (float, int) and 0 < value <= 86400 else 3

    units = collections.defaultdict(list)
    _group_tests_by_runner(result.get("affected_tests", result.get("files", [])), [], root, units=units)
    weighted = [(sum(estimate(t) for t in tests), tests) for tests in units.values()]
    bins = []
    for seconds, tests in sorted(weighted, key=lambda unit: (-unit[0], unit[1])):
        for shard in bins:
            if shard["estimated_s"] + seconds <= max_seconds:
                break
        else:
            shard = {"estimated_s": 0, "files": []}
            bins.append(shard)
        shard["files"].extend(tests)
        shard["estimated_s"] += seconds
    commands = []
    for shard in bins:
        shard["files"].sort()
        shard["over_budget"] = shard["estimated_s"] > max_seconds
        _, command = _group_tests_by_runner(shard["files"], [], root, uncapped=True)
        commands.append(command)
    result.update(max_slot_s=max_seconds, shards=bins, sharded_cmds=commands)


def _test_commands(result: dict):
    import shlex
    for entry in (result, *result.get("cross_repo_tests", [])):
        for command in entry.get("sharded_cmds", [entry.get("hz_command")]):
            if command:
                if entry["repo"] != result["repo"]:
                    command = f"(cd {shlex.quote('../' + entry['repo'])} && {command})"
                yield command
# --- END DEFER ---
