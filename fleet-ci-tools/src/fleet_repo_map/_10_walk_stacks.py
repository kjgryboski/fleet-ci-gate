import urllib.parse


def _walk_repo_files(
    root_res: Path, exclude_rel: str | None = None, *, state: _GitState | None = None
) -> tuple[list[str], list[str], dict[str, int], bool, dict | None, set[str]]:
    """Return (tracked_files, materialized_files, top_counts, used_git, sparse_info, skip_worktree).

    Uses `git ls-files -v -s -z` inside git repositories (fail-closed on git error).
    Excludes tracked symlinks (120000) and submodules (160000). Under sparse
    checkouts (`core.sparseCheckout = true`), unmaterialized tracked regular files
    stay in `tracked_files` for accurate structural counts while `materialized_files`
    only contains verified on-disk regular files.
    """
    tracked: list[str] = []
    materialized: list[str] = []
    top_counts: dict[str, int] = collections.Counter()
    excluded = tuple(_repo_scope(root_res).get("exclude_prefixes", ()))
    if os.path.lexists(root_res / ".git"):
        genv = _sanitized_git_env()
        if state is not None:
            is_sparse_cfg = state.info.sparse
            ls_files = state.ls_files
        else:
            is_sparse_cfg = False
            try:
                rs = subprocess.run(
                    _git_cmd(root_res, ["config", "--bool", "core.sparseCheckout"]),
                    env=genv,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if rs.returncode == 0 and rs.stdout.strip().lower() == "true":
                    is_sparse_cfg = True
            except (OSError, subprocess.TimeoutExpired):
                is_sparse_cfg = False
            try:
                r = subprocess.run(
                    _git_cmd(root_res, ["ls-files", "-v", "-s", "-z"]),
                    env=genv,
                    capture_output=True,
                    timeout=15,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                sys.stderr.write(f"fleet-repo-map: git ls-files failed ({type(exc).__name__})\n")
                raise SystemExit(3)
            if r.returncode != 0:
                sys.stderr.write(f"fleet-repo-map: git ls-files exited {r.returncode}\n")
                raise SystemExit(3)
            ls_files = r.stdout
        seen_tracked: set[str] = set()
        skip_worktree: set[str] = set()
        for raw in ls_files.split(b"\x00"):
            if not raw:
                continue
            tab_idx = raw.find(b"\t")
            if tab_idx == -1:
                continue
            meta = raw[:tab_idx].decode("ascii", errors="ignore").split()
            if len(meta) < 2:
                continue
            tag, mode = meta[0], meta[1]
            if mode == "120000":
                rel = raw[tab_idx + 1 :].decode("utf-8", errors="surrogateescape").replace("\\", "/")
                norm = _validate_rel_spec(rel)
                if norm is not None:
                    _check_contained_path(root_res, norm, require_regular=False, check_name_cleanroom=False)
                continue
            if mode not in ("100644", "100755"):
                continue
            is_skip = (tag == "S")
            rel = raw[tab_idx + 1 :].decode("utf-8", errors="surrogateescape").replace("\\", "/")
            norm = _validate_rel_spec(rel)
            if norm is None or norm == exclude_rel or norm in seen_tracked:
                continue
            parts = norm.split("/")
            if any(_prune_dir(seg) for seg in parts[:-1]):
                continue
            _, err = _check_contained_path(
                root_res, norm, require_regular=True, check_name_cleanroom=False
            )
            if _match_cleanroom(norm) or norm.startswith(excluded):
                continue
            if err is None:
                seen_tracked.add(norm)
                tracked.append(norm)
                materialized.append(norm)
                top = parts[0] if len(parts) > 1 else "."
                top_counts[top] += 1
            elif err == "missing" and is_sparse_cfg and is_skip:
                seen_tracked.add(norm)
                skip_worktree.add(norm)
                tracked.append(norm)
                top = parts[0] if len(parts) > 1 else "."
                top_counts[top] += 1
        tracked.sort()
        materialized.sort()
        sparse_info = (
            {"materialized_files": len(materialized), "tracked_files": len(tracked)}
            if is_sparse_cfg and skip_worktree
            else None
        )
        return tracked, materialized, dict(sorted(top_counts.items())), True, sparse_info, skip_worktree

    for dirpath, dirnames, filenames in os.walk(root_res, followlinks=False):
        dp = Path(dirpath)
        next_dirs: list[str] = []
        for d in sorted(dirnames):
            dd = dp / d
            if dd.is_symlink():
                try:
                    rel_d = dd.relative_to(root_res).as_posix()
                    _check_path_cleanroom(os.readlink(dd), f"symlink:{rel_d}")
                    _check_path_cleanroom(str(dd.resolve()), f"symlink_resolved:{rel_d}")
                except OSError:
                    pass
                continue
            if _prune_dir(d):
                continue
            rel_d = dd.relative_to(root_res).as_posix()
            if _match_cleanroom(rel_d) or (rel_d + "/").startswith(excluded):
                continue
            next_dirs.append(d)
        dirnames[:] = next_dirs
        for fn in sorted(filenames):
            fp = dp / fn
            if fp.is_symlink():
                try:
                    rel_f = fp.relative_to(root_res).as_posix()
                    _check_path_cleanroom(os.readlink(fp), f"symlink:{rel_f}")
                    _check_path_cleanroom(str(fp.resolve()), f"symlink_resolved:{rel_f}")
                except OSError:
                    pass
                continue
            try:
                st = os.lstat(fp)
                if not stat.S_ISREG(st.st_mode):
                    continue
            except OSError:
                continue
            rel = fp.relative_to(root_res).as_posix()
            if rel == exclude_rel or _match_cleanroom(rel):
                continue
            tracked.append(rel)
            top = rel.split("/", 1)[0] if "/" in rel else "."
            top_counts[top] += 1
    tracked.sort()
    return tracked, list(tracked), dict(sorted(top_counts.items())), False, None, set()


def _parse_workflows(root_res: Path, files: list[str]) -> list[dict]:
    wf_paths = sorted(
        f for f in files
        if f.startswith(".github/workflows/")
        and f.count("/") == 2
        and f.endswith((".yml", ".yaml"))
    )
    out: list[dict] = []
    for rel in wf_paths:
        txt, err = _safe_read_text_rel(root_res, rel)
        if err or txt is None:
            continue
        triggers: list[str] = []
        in_on = False
        on_indent = 0
        runners: set[str] = set()
        for line in txt.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(line.lstrip(" "))
            if re.match(r"^on\s*:", line):
                rhs = _strip_yaml_comment(line.split(":", 1)[1])
                if rhs.startswith("[") and rhs.endswith("]"):
                    for t in rhs[1:-1].split(","):
                        tt = t.strip().strip("'\"")
                        if tt:
                            triggers.append(tt)
                    in_on = False
                elif rhs:
                    triggers.append(rhs.strip("'\""))
                    in_on = False
                else:
                    in_on = True
                    on_indent = indent
                continue
            if in_on:
                if indent <= on_indent:
                    in_on = False
                else:
                    m_seq = re.match(r"^\s*-\s*([A-Za-z_][A-Za-z0-9_-]*)\s*(?:#.*)?$", line)
                    m_map = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_-]*)\s*:", line)
                    if m_seq and indent == on_indent + 2:
                        triggers.append(m_seq.group(1))
                    elif m_map and indent == on_indent + 2:
                        triggers.append(m_map.group(1))
            m_ro = re.match(r"^\s*runs-on\s*:\s*(.+)$", line)
            if m_ro:
                raw_ro = _strip_yaml_comment(m_ro.group(1))
                if raw_ro:
                    runners.add(raw_ro)
        out.append({
            "file": rel.rsplit("/", 1)[-1],
            "triggers": sorted(set(triggers)),
            "runners": sorted(runners),
        })
    return out


def _next_route_prefixes(files: list[str]) -> collections.Counter[str]:
    """Count route files per URL prefix, excluding workspace names and route groups."""
    counts: collections.Counter[str] = collections.Counter()
    for path in files:
        if _is_test_file(path) or path.endswith((".d.ts", *ROUTE_TEST_SUFFIXES)) or _in_archive_snapshot(path):
            continue
        page = PAGES_API_ROUTE_RE.match(path)
        match = page or NEXT_API_ROUTE_RE.match(path)
        if match:
            url = match[1].removesuffix("/index") if page else match[1]
            segments = [s for s in url.split("/") if not (s.startswith("(") and s.endswith(")"))]
            counts["/" + "/".join(segments[:2])] += 1
    return counts


def _detect_stacks(root_res: Path, files: list[str]) -> list[str]:
    files = [f for f in files if not _in_archive_snapshot(f)]
    stacks: list[str] = []
    pj = _safe_read_json_rel(root_res, "package.json")
    pkg_objs: list[dict] = []
    if isinstance(pj, dict):
        pkg_objs.append(pj)
    # A root manifest may only contain tooling. Also inspect conventional and
    # declared workspaces, retaining the shallow fallback for rootless repos.
    ws = pj.get("workspaces") if isinstance(pj, dict) else None
    if isinstance(ws, dict):
        ws = ws.get("packages")
    patterns = [p.rstrip("/") for p in ws if isinstance(p, str)] if isinstance(ws, list) else []
    skip = {"node_modules", "vendor", "dist", "build", "archive", "archives", "docs", "test", "tests", "__fixtures__"}
    nested = sorted(
        f for f in files
        if f.endswith("/package.json") and 1 <= f.count("/") <= 2
        and not any(seg.startswith(".") or seg in skip for seg in f.split("/")[:-1])
        and (not isinstance(pj, dict) or f.startswith(WORKSPACE_ROOTS)
             or any(fnmatch.fnmatchcase(f.rsplit("/", 1)[0], pat) for pat in patterns))
    )
    for npj in nested[:WORKSPACE_PKG_MAX_FILES]:
        obj = _safe_read_json_rel(root_res, npj)
        if isinstance(obj, dict):
            pkg_objs.append(obj)
    deps: dict = {}
    for obj in pkg_objs:
        for k in ("dependencies", "devDependencies"):
            if isinstance(obj.get(k), dict):
                deps.update(obj[k])
    has_next = "next" in deps or any(f.endswith(("next.config.ts", "next.config.mjs", "next.config.js")) for f in files)
    has_api_dir = any(
        PAGES_API_ROUTE_RE.match(f) or f.startswith(("src/app/api/", "app/api/"))
        or bool(re.match(r"^(?:web|apps)/[^/]+/(?:src/)?app/api/", f))
        for f in files
    )
    has_supa = any(f.startswith("supabase/migrations/") and f.endswith(".sql") for f in files)
    has_turso = (
        any("libsql" in d or "drizzle" in d for d in deps)
        or "src/lib/api-route-manifest.generated.ts" in files
    )
    if has_next and has_turso:
        stacks.append("nextjs-turso")
    elif has_next and has_api_dir and has_supa:
        stacks.append("nextjs-supabase")
    elif has_next:
        stacks.append("nextjs")
    elif pkg_objs:
        stacks.append("node")

    if "api/go.mod" in files or "go.mod" in files:
        stacks.append("go")
    if "api/SCHEMA_SNAPSHOT.sql" in files or any(f.startswith("api/openapi/") or _openapi_file(f) for f in files):
        stacks.append("openapi-postgres")
    if "Cargo.toml" in files:
        stacks.append("rust")
    if "pyproject.toml" in files or any(f.startswith("requirements") and f.endswith(".txt") for f in files):
        stacks.append("python")
    if "Package.swift" in files or any(f.endswith(".xcodeproj/project.pbxproj") for f in files):
        stacks.append("swift")
    if "designs.json" in files and any(f.startswith("pieces/") for f in files):
        stacks.append("design-library")
    if not stacks:
        stacks.append("generic")
    return stacks


def _verify_context_manifest(root_res: Path, planned_target_rel: str | None = None, *, tracked_set: set[str] | None = None, is_sparse: bool = False) -> dict:
    txt, err = _safe_read_text_rel(root_res, ".codex/context-manifest.json")
    if err == "missing":
        return {"present": False, "total": 0, "missing_required": [], "missing_optional": []}
    if err or txt is None:
        return {"present": True, "parse_error": True, "total": 0, "missing_required": [f".codex/context-manifest.json ({err})"], "missing_optional": []}
    try:
        data = json.loads(txt)
    except json.JSONDecodeError:
        return {"present": True, "parse_error": True, "total": 0, "missing_required": [".codex/context-manifest.json"], "missing_optional": []}
    if not isinstance(data, dict):
        return {"present": True, "parse_error": True, "total": 0, "missing_required": [".codex/context-manifest.json"], "missing_optional": []}
    refs: list[tuple[str, bool]] = []
    for item in data.get("always", []) if isinstance(data.get("always"), list) else []:
        if isinstance(item, dict) and isinstance(item.get("path"), str):
            refs.append((item["path"], bool(item.get("required", True))))
    for route in data.get("routes", []) if isinstance(data.get("routes"), list) else []:
        if not isinstance(route, dict):
            continue
        docs_list = route.get("documents") if isinstance(route.get("documents"), list) else route.get("docs")
        if not isinstance(docs_list, list):
            continue
        for item in docs_list:
            if isinstance(item, dict) and isinstance(item.get("path"), str):
                refs.append((item["path"], bool(item.get("required", True))))
            elif isinstance(item, str):
                refs.append((item, True))
    seen: dict[str, bool] = {}
    for p, req in refs:
        seen[p] = seen.get(p, False) or req
    missing_req: list[str] = []
    missing_opt: list[str] = []
    for p, req in sorted(seen.items()):
        p_norm = _validate_rel_spec(p)
        if planned_target_rel is not None and p_norm == planned_target_rel:
            continue
        _, perr = _check_contained_path(root_res, p, require_regular=True)
        if perr == "missing" and is_sparse and tracked_set is not None and p_norm in tracked_set:
            perr = None
        if perr:
            if req:
                missing_req.append(p)
            else:
                missing_opt.append(p)
    return {
        "present": True,
        "total": len(seen),
        "missing_required": missing_req,
        "missing_optional": missing_opt,
    }


def _strip_query_fragment(dest: str) -> str:
    for sep in ("#", "?"):
        idx = dest.find(sep)
        if idx != -1:
            dest = dest[:idx]
    return dest.strip()


def _extract_markdown_local_links(txt: str) -> list[str]:
    """Extract all CommonMark link destinations via markdown-it-py (fail-closed if missing)."""
    from markdown_it import MarkdownIt  # type: ignore[import-not-found]

    md = MarkdownIt("commonmark")
    links: list[str] = []

    def walk(toks: list) -> None:
        for tok in toks:
            if tok.type == "link_open":
                href = tok.attrGet("href") or ""
                if href:
                    links.append(href)
            if tok.children:
                walk(tok.children)

    walk(md.parse(txt))
    return links


def _verify_docs_index(root_res: Path, *, tracked_set: set[str] | None = None, is_sparse: bool = False) -> dict:
    txt, err = _safe_read_text_rel(root_res, "docs/INDEX.md")
    if err == "missing":
        return {"present": False, "links": 0, "missing": [], "error": None}
    if err or txt is None:
        return {"present": True, "links": 0, "missing": [f"docs/INDEX.md ({err})"], "error": err}
    missing: set[str] = set()
    links = 0
    try:
        extracted_links = _extract_markdown_local_links(txt)
    except ImportError:
        return {"present": True, "links": 0, "missing": ["docs/INDEX.md (missing python3-markdown-it)"], "error": "missing-markdown-it"}
    for href in extracted_links:
        raw_pre = _strip_query_fragment(href)
        if not raw_pre or raw_pre.startswith(("/", "#")):
            continue
        parsed = urllib.parse.urlsplit(raw_pre)
        if parsed.scheme and len(parsed.scheme) > 1:
            continue
        raw = urllib.parse.unquote(raw_pre)
        if not raw:
            continue
        links += 1
        rel_candidate = os.path.normpath(f"docs/{raw}").replace("\\", "/")
        norm = _validate_rel_spec(rel_candidate)
        if norm is None:
            missing.add(raw)
            continue
        _, perr = _check_contained_path(root_res, norm, require_regular=True)
        if perr == "missing" and is_sparse and tracked_set is not None and norm in tracked_set:
            perr = None
        if perr:
            missing.add(raw)
    return {"present": True, "links": links, "missing": sorted(missing), "error": None}


def _inspect_nextjs_supabase(root_res: Path, files: list[str], no_cache: bool) -> dict:
    prefixes = _next_route_prefixes(files)
    info: dict = {
        "migration_count": sum(1 for f in files if f.startswith("supabase/migrations/") and f.endswith(".sql")),
        "api_route_files": sum(prefixes.values()),
        "top_route_prefixes": sorted(prefixes.items(), key=lambda kv: (-kv[1], kv[0]))[:10],
    }
    ram = _find_sibling_tool("route-auth-map")
    if ram:
        # Authorization counts describe materialized files in a sparse checkout.
        use_nc = no_cache and _tool_supports_no_cache(ram)
        if no_cache and not use_nc:
            sys.stderr.write("fleet-repo-map: warning: skipping route-auth-map under --no-cache (missing --no-cache flag)\n")
        else:
            acmd = [ram, "audit", "--root", str(root_res), "--json"]
            if no_cache:
                acmd.append("--no-cache")
            try:
                ra = subprocess.run(acmd, capture_output=True, text=True, timeout=45)
                if ra.returncode == 2:
                    _refuse("sibling route-auth-map refused repository (exit 2)")
                if ra.returncode == 0:
                    ad = json.loads(ra.stdout)
                    items = [it for it in ad.get("items", []) if not _in_archive_snapshot(it["file"])]
                    api_items = [e for e in items if e.get("kind") in HTTP_ROUTE_KINDS]
                    act_items = [e for e in items if e.get("kind") == "server-action"]
                    info["route_auth_map"] = {
                        "version": ad.get("version"),
                        "incomplete": bool(ad.get("incomplete")),
                        "api_route_count": len(api_items),
                        "server_action_count": len(act_items),
                        "service_role_count": sum(1 for e in items if e.get("uses_service_role")),
                        "session_rbac_count": sum(1 for e in items if e.get("auth_class") == "session-rbac"),
                        "cron_or_token_count": sum(1 for e in items if e.get("auth_class") == "cron-or-token"),
                        "public_explicit_count": sum(1 for e in items if e.get("auth_class") == "public-explicit"),
                        "unclassified_count": sum(1 for e in items if e.get("auth_class") == "public-or-unclassified"),
                        "unguarded_method_count": sum(1 for e in items if e.get("has_unguarded_method")),
                    }
            except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
                pass

    srm = _find_sibling_tool("sql-rpc-map")
    if srm and info["migration_count"] > 0:
        if no_cache and not _tool_supports_no_cache(srm):
            # Never invoke sql-rpc-map under --no-cache unless it genuinely supports --no-cache.
            sys.stderr.write("fleet-repo-map: warning: skipping sql-rpc-map under --no-cache (missing --no-cache flag)\n")
        else:
            try:
                cmd = [srm, "status", "--root", str(root_res), "--json"]
                if no_cache:
                    cmd.append("--no-cache")
                senv = os.environ.copy()
                senv["SQL_RPC_MAP_STRICT_CONTAINMENT"] = "1"
                r = subprocess.run(cmd, env=senv, capture_output=True, text=True, timeout=45)
                if r.returncode == 2:
                    _refuse("sibling sql-rpc-map refused repository (exit 2)")
                if r.returncode == 0:
                    d = json.loads(r.stdout)
                    info["sql_rpc_map"] = {
                        "incomplete": bool(d.get("incomplete")),
                        "migration_count": d.get("migration_count", 0),
                        "function_count": d.get("function_count", 0),
                        "table_count": d.get("table_count", 0),
                    }
            except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
                pass

    catalogs = [rel for rel in SUPABASE_KNOWN_CATALOGS if rel in files]
    info["existing_catalogs"] = catalogs
    return info


def _inspect_nextjs_turso(root_res: Path, files: list[str]) -> dict:
    prefixes = _next_route_prefixes(files)
    info: dict = {
        "api_route_files": sum(prefixes.values()),
        "db_files": sorted(f for f in files if f.startswith("src/db/") and f.endswith((".ts", ".sql", ".js", ".mjs")))[:12],
    }
    arm, err = _safe_read_text_rel(root_res, "src/lib/api-route-manifest.generated.ts")
    if not err and arm:
        routes = re.findall(r"""['"](/api/[^'"]+)['"]""", arm)
        uniq = sorted(set(routes))
        info["manifest_routes"] = len(uniq)
        if not prefixes:
            prefixes.update(
                "/" + "/".join([x for x in rt.split("/") if x][:2])
                for rt in uniq
            )
    info["top_route_prefixes"] = sorted(prefixes.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    rmc, err = _safe_read_text_rel(root_res, "src/lib/runtime-migration-catalog.generated.ts")
    if not err and rmc:
        migs = set(re.findall(r"""['"]([0-9]{3,}_[^'"]+)['"]""", rmc))
        if not migs:
            migs = set(re.findall(r"""\bid\s*:\s*['"]([^'"]+)['"]""", rmc))
        info["migration_count"] = len(migs)
    return info


def _count_openapi_paths_ops(root_res: Path, files: list[str]) -> tuple[int, int]:
    paths_count = 0
    ops_count = 0
    oa, err = _safe_read_text_rel(root_res, "api/openapi/openapi.yaml")
    if not err and oa:
        in_paths = False
        cur_path_indent: int | None = None
        for line in oa.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent == 0:
                in_paths = bool(re.match(r"^paths\s*:", line))
                cur_path_indent = None
                continue
            if not in_paths:
                continue
            m_p = re.match(r"^\s*(['\"]?/[^:'\"]*['\"]?)\s*:", line)
            if indent == 2 and m_p:
                paths_count += 1
                cur_path_indent = indent
                continue
            if cur_path_indent is not None and indent == cur_path_indent + 2:
                m_op = re.match(r"^\s*([a-z]+)\s*:", line)
                if m_op and m_op.group(1) in HTTP_METHODS_LOWER:
                    ops_count += 1
    if paths_count == 0:
        for rel in sorted(f for f in files if f.startswith("api/openapi/paths/") and f.endswith(".yaml")):
            txt, perr = _safe_read_text_rel(root_res, rel)
            if perr or not txt:
                continue
            for line in txt.splitlines():
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                indent = len(line) - len(line.lstrip(" "))
                if indent == 0 and re.match(r"^['\"]?/", line):
                    paths_count += 1
                elif indent == 2:
                    m_op = re.match(r"^\s*([a-z]+)\s*:", line)
                    if m_op and m_op.group(1) in HTTP_METHODS_LOWER:
                        ops_count += 1
    return paths_count, ops_count


def _inspect_go_openapi(root_res: Path, files: list[str]) -> dict:
    info: dict = {}
    go_base = "api" if "api/go.mod" in files else ""
    cmd_prefix = f"{go_base}/cmd/" if go_base else "cmd/"
    int_prefix = f"{go_base}/internal/" if go_base else "internal/"
    cmds: set[str] = set()
    pkgs: dict[str, int] = collections.Counter()
    for f in files:
        if f.startswith(cmd_prefix) and f.endswith(".go"):
            parts = f[len(cmd_prefix):].split("/")
            if parts:
                cmds.add(parts[0])
        elif f.startswith(int_prefix) and f.endswith(".go"):
            parts = f[len(int_prefix):].split("/")
            if parts:
                pkgs[parts[0]] += 1
    info["go_cmds"] = sorted(cmds)
    info["go_internal_packages"] = sorted(pkgs.items(), key=lambda kv: (-kv[1], kv[0]))[:15]
    info["go_internal_pkg_count"] = len(pkgs)

    oa_paths, oa_ops = _count_openapi_paths_ops(root_res, files)
    if oa_paths or oa_ops:
        info["openapi_paths"] = oa_paths
        info["openapi_ops"] = oa_ops

    snap, err = _safe_read_text_rel(root_res, "api/SCHEMA_SNAPSHOT.sql")
    if not err and snap:
        info["schema_tables"] = len(re.findall(r"(?im)^CREATE\s+TABLE\s+", snap))
        info["schema_enable_rls"] = len(re.findall(r"(?im)\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b", snap))
        info["schema_force_rls"] = len(re.findall(r"(?im)\bFORCE\s+ROW\s+LEVEL\s+SECURITY\b", snap))
        info["schema_triggers"] = len(re.findall(r"(?im)^CREATE\s+TRIGGER\s+", snap))
        info["schema_functions"] = len(re.findall(r"(?im)^CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+", snap))

    apps = sorted({f.split("/")[1] for f in files if f.startswith("apps/") and len(f.split("/")) > 2})
    pkgs_js = sorted({f.split("/")[1] for f in files if f.startswith("packages/") and len(f.split("/")) > 2})
    if apps:
        info["apps"] = apps
    if pkgs_js:
        info["packages"] = pkgs_js
    info["deploy_configs"] = sorted(
        f for f in files if "/" not in f and (re.match(r"^railway\..*\.toml$", f) or re.match(r"^fly(\..*)?\.toml$", f))
    )
    return info


def _inspect_rust(root_res: Path, files: list[str]) -> dict:
    txt, err = _safe_read_text_rel(root_res, "Cargo.toml")
    txt = "" if (err or txt is None) else txt
    members: list[str] = []
    bins: list[str] = []
    pkg_name = ""
    in_members = False
    in_pkg = False
    in_bin = False
    for line in txt.splitlines():
        s = _strip_toml_comment(line)
        if not s:
            continue
        if s.startswith("["):
            in_pkg = (s == "[package]")
            in_bin = (s == "[[bin]]")
            in_members = False
            continue
        if in_pkg:
            m = re.match(r'^name\s*=\s*"([^"]+)"', s)
            if m:
                pkg_name = m.group(1)
        elif in_bin:
            m = re.match(r'^name\s*=\s*"([^"]+)"', s)
            if m:
                bins.append(m.group(1))
        elif re.match(r"^members\s*=\s*\[", s):
            in_members = "]" not in s
            for mm in re.findall(r'"([^"]+)"', s):
                members.append(mm)
        elif in_members:
            for mm in re.findall(r'"([^"]+)"', s):
                members.append(mm)
            if "]" in s:
                in_members = False
    contracts = sorted({f.split("/")[1] for f in files if f.startswith("contracts/") and len(f.split("/")) > 2})
    return {
        "package": pkg_name,
        "workspace_members": sorted(members),
        "bins": sorted(bins),
        "contracts": contracts,
    }


def _inspect_python_swift_design(root_res: Path, files: list[str], stacks: list[str]) -> dict:
    info: dict = {}
    if "python" in stacks:
        info["py_files"] = sum(1 for f in files if f.endswith(".py"))
        info["systemd_units"] = sorted(f for f in files if f.endswith((".service", ".timer")))[:12]
        info["py_roots"] = sorted(f for f in files if "/" not in f and f.endswith(".py"))[:12]
    if "swift" in stacks:
        info["swift_files"] = sum(1 for f in files if f.endswith(".swift"))
        info["xcode_projects"] = sorted({f.split("/")[0] for f in files if f.endswith(".xcodeproj/project.pbxproj")})
        info["swift_dirs"] = sorted({f.rsplit("/", 1)[0] for f in files if f.endswith(".swift") and "/" in f})[:12]
    if "design-library" in stacks:
        dj = _safe_read_json_rel(root_res, "designs.json")
        if isinstance(dj, list):
            info["design_count"] = len(dj)
        elif isinstance(dj, dict):
            designs_v = dj.get("designs")
            info["design_count"] = len(designs_v) if isinstance(designs_v, (list, dict)) else len(dj)
        info["piece_dirs"] = len({f.split("/")[1] for f in files if f.startswith("pieces/") and len(f.split("/")) > 2})
        info["tools"] = sorted(f for f in files if f.startswith("tools/") and f.endswith((".mjs", ".js", ".ts")))[:12]
    return info
