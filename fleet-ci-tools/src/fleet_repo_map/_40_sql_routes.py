# --- DEFER: _40_sql_routes ---
def _match_manifest_docs_for_path(rel: str, manifest_routes: list[dict]) -> list[str]:
    docs: list[str] = []
    for route in manifest_routes:
        pats = route.get("paths") or []
        matched = False
        for pat in pats:
            if not isinstance(pat, str):
                continue
            pnorm = pat.lstrip("./")
            if pnorm in ("*", "**", "**/*"):
                matched = True
                break
            if pnorm.endswith("/**"):
                if rel.startswith(pnorm[:-2]) or rel == pnorm[:-3]:
                    matched = True
                    break
            elif fnmatch.fnmatch(rel, pnorm):
                matched = True
                break
        if matched:
            for d in route.get("documents") or []:
                dp = d.get("path") if isinstance(d, dict) else (d if isinstance(d, str) else None)
                if dp and dp not in docs:
                    docs.append(dp)
    return docs


def _load_manifest_routes(root_res: Path) -> list[dict]:
    cm = _safe_read_json_rel(root_res, ".codex/context-manifest.json")
    if not isinstance(cm, dict):
        return []
    out: list[dict] = []
    always_val = cm.get("always")
    if isinstance(always_val, list) and always_val:
        out.append({"name": "always", "paths": ["**/*"], "documents": always_val})
    for key in ("routes", "topics", "scopes"):
        val = cm.get(key)
        if isinstance(val, list):
            for entry in val:
                if isinstance(entry, dict):
                    out.append(entry)
    return out


def _resolve_ancestor_docs(rel: str, all_files_set: set[str], has_manifest_always: bool) -> list[str]:
    """Walk nearest-ancestor module CLAUDE.md/AGENTS.md up to root (+ root guides if no manifest always)."""
    docs: list[str] = []
    parts = Path(rel).parent.parts
    # Nearest-first directory walk for module-specific CLAUDE.md / AGENTS.md
    for depth in range(len(parts), 0, -1):
        prefix = "/".join(parts[:depth])
        for fname in ("CLAUDE.md", "AGENTS.md"):
            cand = f"{prefix}/{fname}"
            if cand in all_files_set and cand not in docs:
                docs.append(cand)
    if not has_manifest_always:
        for root_doc in (
            "AGENTS.md",
            "CLAUDE.md",
            "ARCHITECTURE.md",
            "CONSTITUTION.md",
            "docs/repo-map.md",
            "docs/generated/REPO-MAP.md",
            "REPO-MAP.md",
        ):
            if root_doc in all_files_set and root_doc not in docs:
                docs.append(root_doc)
    return docs


def _attach_route_tests(routes: list[dict], by_file: dict, test_api_refs: dict, go_test_handlers: dict) -> None:
    """Keep URL evidence on its route before projecting the file-level union."""
    by_ref = collections.defaultdict(set)
    for test, paths in test_api_refs.items():
        for ref in paths:
            by_ref[ref].add(test)
    static = {rt["route"] for rt in routes if rt.get("kind") in HTTP_ROUTE_KINDS
              and not any(c in rt["route"] for c in "[{")}
    for rt in routes:
        if rt.get("kind") not in HTTP_ROUTE_KINDS:
            continue
        tested = set()
        url = rt["route"]
        for ref, tests in by_ref.items():
            if ref != url and ref in static:
                continue
            if _route_matches_test_ref(url, ref):
                tested.update(tests)
        for handler in rt.get("handler_files") or [rt["file"]]:
            for test in by_file.get(handler, ()):
                if handler.rsplit("/", 1)[-1] == "router.go":
                    if not set(rt.get("handlers", ())).intersection(go_test_handlers.get(test, ())):
                        continue
                tested.add(test)
        rt["tested_by"] = sorted(tested)


def _routes_per_file(routes: list[dict]) -> dict[str, list[dict]]:
    by_file = collections.defaultdict(list)
    for rt in routes:
        if rt.get("file"):
            by_file[rt["file"]].append(rt)
        for handler in rt.get("handler_files", ()):
            if handler and handler != rt.get("file"):
                by_file[handler].append(rt)
    return by_file



def _route_matches_test_ref(rurl: str, cand_ref: str) -> bool:
    """Match API route patterns (Next.js [param], [...slug], [[...slug]]) against static or wildcard test refs."""
    if not rurl or not cand_ref:
        return False
    r_norm = rurl.rstrip("/")
    c_norm = cand_ref.split("?")[0].rstrip("/")
    if not r_norm or not c_norm:
        return False
    if c_norm == r_norm:
        return True
    r_has_dyn = ("[" in r_norm) or ("{" in r_norm)
    c_has_wild = "*" in c_norm
    if not r_has_dyn and not c_has_wild:
        return False
    r_segs = [s for s in r_norm.split("/") if s]
    c_segs = [s for s in c_norm.split("/") if s]
    i = 0
    j = 0
    while i < len(r_segs) and j < len(c_segs):
        rs = r_segs[i]
        cs = c_segs[j]
        if rs.startswith("[[...") and rs.endswith("]]"):
            return True
        if rs.startswith("[...") and rs.endswith("]"):
            return True
        if (rs.startswith("[") and rs.endswith("]")) or (rs.startswith("{") and rs.endswith("}")):
            i += 1
            j += 1
            continue
        if cs == "*":
            # A positional value is evidence for a parameter, not for every
            # literal sibling such as /api/items/count or /api/items/mine.
            return False
        if "*" in cs:
            if not fnmatch.fnmatchcase(rs, cs):
                return False
            i += 1
            j += 1
            continue
        if rs != cs:
            return False
        i += 1
        j += 1
    if i < len(r_segs) and r_segs[i].startswith("[[...") and r_segs[i].endswith("]]"):
        return True
    return i == len(r_segs) and j == len(c_segs)


def _route_matches_client_ref(rurl: str, cand_ref: str) -> bool:
    """Strict segment-level matcher for UI/mobile/cron -> API route lineage (prevents prefix carpet-bombing)."""
    if not rurl or not cand_ref:
        return False
    r_norm = rurl.split("?")[0].split("#")[0].rstrip("/")
    c_norm = cand_ref.split("?")[0].split("#")[0].rstrip("/")
    if not r_norm or not c_norm:
        return False
    if c_norm == r_norm:
        return True
    r_segs = [s for s in r_norm.split("/") if s]
    c_segs = [s for s in c_norm.split("/") if s]
    if not r_segs or not c_segs:
        return False
    c_lit_count = sum(1 for s in c_segs if "*" not in s)
    i = 0
    j = 0
    while i < len(r_segs) and j < len(c_segs):
        rs = r_segs[i]
        cs = c_segs[j]
        if rs.startswith("[[...") and rs.endswith("]]"):
            return True
        if rs.startswith("[...") and rs.endswith("]"):
            return j < len(c_segs)
        is_r_dyn = (
            (rs.startswith("[") and rs.endswith("]"))
            or (rs.startswith("{") and rs.endswith("}"))
            or rs.startswith(":")
        )
        if is_r_dyn:
            i += 1
            j += 1
            continue
        if cs == "*":
            # Only allow a client wildcard to match a literal route segment if the client path
            # has >= 2 literal segments (e.g. /api/admin/*/status), preventing /api/* fanout.
            if c_lit_count < 2:
                return False
            i += 1
            j += 1
            continue
        if "*" in cs:
            if c_lit_count < 2 or not fnmatch.fnmatchcase(rs, cs):
                return False
            i += 1
            j += 1
            continue
        if rs != cs:
            return False
        i += 1
        j += 1
    if i == len(r_segs) - 1 and r_segs[i].startswith("[[...") and r_segs[i].endswith("]]"):
        return j == len(c_segs)
    return i == len(r_segs) and j == len(c_segs)


# --- END DEFER ---
# --- DEFER: _40_discovery ---
def _extract_cron_callers(
    root_res: Path,
    files: list[str],
    mat_set: set[str],
) -> list[dict]:
    """Extract scheduled/cron HTTP callers from root & workspace vercel.json plus scheduled GitHub workflows."""
    out: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    vercel_files = sorted(
        f for f in files
        if f in mat_set
        and (f == "vercel.json" or re.fullmatch(r"(?:web|apps)/[^/]+/vercel\.json", f))
        and not _match_cleanroom(f)
    )
    for vf in vercel_files[:16]:
        vtxt, verr = _safe_read_text_rel(root_res, vf, max_bytes=256 * 1024)
        if verr or not vtxt:
            continue
        try:
            obj = json.loads(vtxt)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        crons = obj.get("crons")
        if not isinstance(crons, list):
            continue
        for item in crons:
            if not isinstance(item, dict):
                continue
            raw_p = str(item.get("path") or "").strip()
            sched = str(item.get("schedule") or "").strip()
            if not raw_p.startswith("/"):
                continue
            clean_p = raw_p.split("?")[0].split("#")[0].rstrip("/") or "/"
            key = (vf, sched, clean_p)
            if key not in seen:
                seen.add(key)
                out.append({"source": vf, "schedule": sched, "path": clean_p})

    wf_files = sorted(
        f for f in files
        if f in mat_set
        and f.startswith(".github/workflows/")
        and f.count("/") == 2
        and f.endswith((".yml", ".yaml"))
        and not _match_cleanroom(f)
    )
    wf_expr_re = re.compile(r"\$\{\{[^}]+\}\}")
    wf_api_re = re.compile(r"(\/(?:api|v[1-9])(?:\/[A-Za-z0-9_.\-\[\]{}:*]+)+)")
    cron_line_re = re.compile(r"cron\s*:\s*['\"]?([^'\"#\n]+)['\"]?")
    for wf in wf_files[:64]:
        txt, err = _safe_read_text_rel(root_res, wf, max_bytes=256 * 1024)
        if err or not txt:
            continue
        active_lines = [_strip_yaml_comment(ln) for ln in txt.splitlines() if not ln.lstrip().startswith("#")]
        active = "\n".join(active_lines)
        if not re.search(r"(?m)^\s*schedule\s*:", active):
            continue
        crons_found = [m.group(1).strip() for m in cron_line_re.finditer(active) if m.group(1).strip()]
        sched = ", ".join(dict.fromkeys(crons_found[:3])) if crons_found else "schedule"
        active_norm = wf_expr_re.sub("*", active)
        for m_ep in wf_api_re.finditer(active_norm):
            clean_p = re.sub(r"\{[^}/]+\}", "*", m_ep.group(1)).split("?")[0].split("#")[0].rstrip("/")
            if clean_p and clean_p != "/api" and not re.fullmatch(r"/v[1-9]", clean_p):
                key = (wf, sched, clean_p)
                if key not in seen:
                    seen.add(key)
                    out.append({"source": wf, "schedule": sched, "path": clean_p})
    out.sort(key=lambda x: (x["path"], x["source"], x["schedule"]))
    return out


DUCKDB_SIGNAL_RE = re.compile(r"\b(?:duckdb|read_parquet\s*\(|read_json_auto\s*\(|ASOF\s+JOIN\b)", re.I)
DUCKDB_DDL_RE = re.compile(
    r'\bCREATE\s+(?:OR\s+REPLACE\s+)?(TABLE|VIEW)\s+(?:IF\s+NOT\s+EXISTS\s+)?'
    r'(?:(?:"?main"?)\.)?"?([a-z_]\w*)"?\s*(?=AS\b|\()', re.I,
)
DUCKDB_REF_RE = re.compile(r'\b(?:FROM|JOIN)\s+(?:main\.)?"?([a-z_]\w*)"?', re.I)


def _clean_sql(text: str) -> str:
    """Ignore comments and literal values while retaining declaration offsets."""
    return re.sub(r"--[^\n]*|/\*.*?(?:\*/|\Z)|'(?:[^']|'')*'", lambda m: " " * len(m[0]), text, flags=re.S)


def _extract_duckdb_tables_and_views(root: Path, files: set[str], cg: dict) -> tuple[dict, dict]:
    """Collect physical streams and analytical views without running any SQL."""
    def workspace(path):
        match = re.match(r"^((?:apps|packages|web|services|libs)/[^/]+)/", path)
        return match[1] if match else ""

    enabled = {workspace(f) for f in cg["duckdb_sources"]}
    sqlite = {workspace(f) for f in files if SQLITE_SCHEMA_RE.match(f)}
    for rel in sorted(f for f in files if f == "package.json" or f.endswith("/package.json"))[:WORKSPACE_PKG_MAX_FILES]:
        obj = _safe_read_json_rel(root, rel)
        if isinstance(obj, dict):
            deps = {name.lower() for field in ("dependencies", "devDependencies")
                    for name in (obj.get(field) if isinstance(obj.get(field), dict) else {})}
            if any("duckdb" in name for name in deps):
                enabled.add(workspace(rel))
            if deps.intersection({"sqlite3", "better-sqlite3", "@libsql/client"}):
                sqlite.add(workspace(rel))
    definitions = []
    for rel in sorted(f for f in files if f.lower().endswith(".sql") and not _is_test_file(f)
                      and not _match_cleanroom(f) and not _is_nonprod_fixture_file(f)
                      and not f.startswith(("supabase/", "api/schema/", "packages/migrate/"))):
        txt, err = _safe_read_text_rel(root, rel, max_bytes=SOURCE_FILE_MAX_BYTES)
        if err or not txt:
            continue
        clean = _clean_sql(txt)
        signal = DUCKDB_SIGNAL_RE.search(clean)
        if signal:
            enabled.add(workspace(rel))
        if (SQLITE_MIGRATION_RE.match(rel) and not signal
                and (workspace(rel) in sqlite or "drizzle" in rel.split("/"))):
            continue
        if "create" not in txt.lower():
            continue
        for m in DUCKDB_DDL_RE.finditer(clean):
            end = clean.find(";", m.end())
            sql = clean[m.end():end if end >= 0 else len(clean)]
            refs = {f"duckdb.{s.lower()}" for s in DUCKDB_REF_RE.findall(sql)}
            definitions.append((rel, txt.count("\n", 0, m.start()) + 1, m[1].lower(), m[2].lower(), refs))
    if not enabled:
        return {}, {}
    for rel, items in sorted(cg["ddl_tables"].items()):
        if SQLITE_SCHEMA_RE.match(rel):
            continue
        definitions.extend((rel, line, "table", name.lower(), set()) for name, line in items)

    tables, views, refs = {}, {}, {}
    for rel, line, kind, name, targets in definitions:
        if "" not in enabled and workspace(rel) not in enabled:
            continue
        key = f"duckdb.{name}"
        node = {"schema": "duckdb", "name": name, "kind": f"duckdb-{kind}", "dialect": "duckdb",
                "key": key, "file": rel, "line": line, "created_in": f"{rel}:{line}",
                "sql_files": [rel], "dropped": False}
        if kind == "table":
            tables.setdefault(key, node)
        else:
            views[key] = node
            refs[key] = targets
    # Visit each referencing view once in key order, regardless of SQL file
    # order. A view can itself be the source of another view.
    for key in sorted(refs):
        targets = refs[key]
        views[key]["referenced_tables"] = sorted(targets & tables.keys())
        views[key]["referenced_views"] = sorted((targets - {key}) & views.keys())
        for target in views[key]["referenced_tables"]:
            tables[target].setdefault("referenced_by_views", []).append(key)
        for target in views[key]["referenced_views"]:
            views[target].setdefault("referenced_by_views", []).append(key)
    for rel, info in sorted(cg["ts_sym_info"].items()):
        # main.v, duckdb.v and v can occur in the same service.
        names = {"duckdb." + ref.removeprefix("main.").removeprefix("duckdb.")
                 for ref in info.get("sql_refs", ())}
        for name in names & views.keys():
            views[name].setdefault("service_files", []).append(rel)
    return tables, views



DRIZZLE_SQLITE_TABLE_RE = re.compile(
    r"export\s+const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*sqliteTable\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"
)
SQLITE_CREATE_TABLE_RE = re.compile(
    r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[\"`]?([A-Za-z_][A-Za-z0-9_]*)[\"`]?\s*\(",
    re.IGNORECASE,
)


def _extract_turso_tables(
    root_res: Path,
    files: list[str],
    mat_set: set[str],
    stacks: list[str],
    routes_items: list[dict],
    ts_sym_info: dict,
) -> tuple[dict[str, dict], dict[str, list[dict]], int, list[str], set[str]]:
    """Extract SQLite/Turso/Drizzle tables (sqliteTable + src/db/migrations/*.sql) and link route callers."""
    has_turso_surface = (
        "nextjs-turso" in stacks
        or any(SQLITE_SCHEMA_RE.match(f) or SQLITE_MIGRATION_RE.match(f) for f in mat_set)
    )
    if not has_turso_surface:
        return {}, {}, 0, [], set()

    tables: dict[str, dict] = {}
    sym_to_tkey: dict[tuple[str, str], str] = {}
    tname_to_tkey: dict[str, str] = {}
    trunc_count = 0
    trunc_errors: list[str] = []

    schema_files = sorted(
        f for f in mat_set
        if SQLITE_SCHEMA_RE.match(f)
        and not _is_test_file(f)
        and not _match_cleanroom(f)
    )
    if len(schema_files) > TURSO_SCHEMA_MAX_FILES:
        n_sc = len(schema_files) - TURSO_SCHEMA_MAX_FILES
        trunc_count += n_sc
        trunc_errors.append(f"turso schema discovery truncated {n_sc} file(s) (cap={TURSO_SCHEMA_MAX_FILES})")
    turso_skipped_large: set[str] = set()
    for rel in schema_files[:TURSO_SCHEMA_MAX_FILES]:
        if rel in ts_sym_info:
            declarations = ts_sym_info[rel].get("sqlite_tables", ())
        else:
            txt, err = _safe_read_text_rel(root_res, rel, max_bytes=SOURCE_FILE_MAX_BYTES)
            if err == "too-large":
                turso_skipped_large.add(rel)
                trunc_errors.append(f"turso schema exceeded size cap: {rel}")
                continue
            if err or not txt:
                continue
            declarations = [(m[1], m[2], txt.count("\n", 0, m.start()) + 1)
                            for m in DRIZZLE_SQLITE_TABLE_RE.finditer(_strip_ts_comments_preserve_strings(txt))]
        for sym, tname, line_no in declarations:
            tkey = f"sqlite.{tname.lower()}"
            if tkey not in tables:
                tables[tkey] = {
                    "key": tkey,
                    "name": tname.lower(),
                    "schema": "sqlite",
                    "dialect": "sqlite",
                    "kind": "sqlite-table",
                    "symbol": sym,
                    "file": rel,
                    "line": line_no,
                    "created_in": f"{rel}:{line_no}",
                    "dropped": False,
                    "rls_enabled": False,
                    "force_rls": False,
                    "rls_uncertain": False,
                    "rls_forced_uncertain": False,
                    "policies": [],
                    "triggers": [],
                    "sql_files": [],
                }
            sym_to_tkey[rel, sym] = tkey
            tname_to_tkey[tname.lower()] = tkey

    mig_files = sorted(
        f for f in mat_set
        if SQLITE_MIGRATION_RE.match(f) and not _is_test_file(f)
        and not _match_cleanroom(f)
    )
    if len(mig_files) > TURSO_MIG_MAX_FILES:
        n_mg = len(mig_files) - TURSO_MIG_MAX_FILES
        trunc_count += n_mg
        trunc_errors.append(f"turso migration discovery truncated {n_mg} file(s) (cap={TURSO_MIG_MAX_FILES})")
    for rel in mig_files[:TURSO_MIG_MAX_FILES]:
        txt, err = _safe_read_text_rel(root_res, rel, max_bytes=SOURCE_FILE_MAX_BYTES)
        if err == "too-large":
            turso_skipped_large.add(rel)
            trunc_errors.append(f"turso migration exceeded size cap: {rel}")
            continue
        if err or not txt:
            continue
        for m in SQLITE_CREATE_TABLE_RE.finditer(_clean_sql(txt)):
            tname = m.group(1).lower()
            tkey = f"sqlite.{tname}"
            line_no = txt.count("\n", 0, m.start()) + 1
            if tkey not in tables:
                tables[tkey] = {
                    "key": tkey,
                    "name": tname,
                    "schema": "sqlite",
                    "dialect": "sqlite",
                    "kind": "sqlite-table",
                    "symbol": "",
                    "file": rel,
                    "line": line_no,
                    "created_in": f"{rel}:{line_no}",
                    "dropped": False,
                    "rls_enabled": False,
                    "force_rls": False,
                    "rls_uncertain": False,
                    "rls_forced_uncertain": False,
                    "policies": [],
                    "triggers": [],
                    "sql_files": [rel],
                }
            elif rel not in tables[tkey]["sql_files"]:
                tables[tkey]["sql_files"].append(rel)
            tname_to_tkey[tname] = tkey

    if not tables:
        return {}, {}, trunc_count, trunc_errors, turso_skipped_large

    callers_by_key = _turso_route_callers(root_res, mat_set, routes_items, sym_to_tkey, tname_to_tkey, ts_sym_info)
    return tables, callers_by_key, trunc_count, trunc_errors, turso_skipped_large


def _turso_route_callers(
    root_res: Path, mat_set: set[str], routes_items: list[dict],
    sym_to_tkey: dict[tuple[str, str], str], tname_to_tkey: dict[str, str], ts_sym_info: dict,
) -> dict[str, list[dict]]:
    callers_by_key: dict[str, list[dict]] = collections.defaultdict(list)
    unique_symbols = {}
    for (_, sym), key in sym_to_tkey.items():
        if unique_symbols.setdefault(sym, key) != key:
            unique_symbols[sym] = None
    sql_ref_re = re.compile(r"\b(?:FROM|INTO|UPDATE|JOIN)\s+[\"`]?([A-Za-z_][A-Za-z0-9_]*)[\"`]?\b", re.IGNORECASE)
    sym_import_re = re.compile(r"import\s*\{([^}]{1,2000})\}\s*from\s*['\"][^'\"]*db/[^'\"]*schema[^'\"]*['\"]")
    for it in routes_items:
        rf = it.get("file", "")
        if not rf or rf not in mat_set or it.get("kind") == "mcp-tool":
            continue
        hit_keys: set[str] = set()
        info = ts_sym_info.get(rf)
        if info is not None:
            if it.get("kind") == "http-route":
                branch = info.get("http_deps", {}).get(it["route"], {})
                refs, deps = branch.get("sql", ()), branch.get("imports", {})
            else:
                refs, deps = info.get("sql_refs", ()), info.get("mod_dep_map", {})
                for sym in info.get("unresolved_schema_symbols", ()):
                    if key := unique_symbols.get(sym):
                        hit_keys.add(key)
            for ref in refs:
                name = ref.removeprefix("sqlite.")
                if name in tname_to_tkey:
                    hit_keys.add(tname_to_tkey[name])
            for module, symbols in deps.items():
                hit_keys.update(sym_to_tkey[module, sym] for sym in symbols if (module, sym) in sym_to_tkey)
        elif it.get("kind") != "http-route":
            # Legacy regex-only installations have no TypeScript binding facts.
            txt, err = _safe_read_text_rel(root_res, rf, max_bytes=256 * 1024)
            if err or not txt:
                continue
            for sm in sym_import_re.finditer(txt):
                for tok in sm.group(1).split(","):
                    name = tok.strip().split(" as ", 1)[0].strip()
                    if key := unique_symbols.get(name):
                        hit_keys.add(key)
            for qm in sql_ref_re.finditer(txt):
                tn = qm.group(1).lower()
                if tn in tname_to_tkey:
                    hit_keys.add(tname_to_tkey[tn])
            if "tbl(" in txt:
                for tm in re.finditer(r"\btbl\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\)", txt):
                    tn = tm.group(1).lower()
                    if tn in tname_to_tkey:
                        hit_keys.add(tname_to_tkey[tn])
            for cm in re.finditer(r"\bconst\s+[A-Z][A-Z0-9_]*TABLE[A-Z0-9_]*\s*=\s*['\"]([a-z][a-z0-9_]*)['\"]", txt):
                tn = cm.group(1).lower()
                if tn in tname_to_tkey:
                    hit_keys.add(tname_to_tkey[tn])
        if not hit_keys:
            continue
        summary = {
            "route": it.get("route", ""),
            "file": rf,
            "kind": it.get("kind"),
            "methods": it.get("methods", []),
            "auth_class": it.get("auth_class"),
            "uses_service_role": bool(it.get("uses_service_role")),
            "has_unguarded_method": bool(it.get("has_unguarded_method")),
            "unguarded_methods": it.get("unguarded_methods", []),
        }
        for tk in sorted(hit_keys):
            callers_by_key[tk].append(summary)
    return callers_by_key


GO_CHI_METHOD_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)(?:\.With\([^)]*\))?\.(Get|Post|Put|Patch|Delete|Head|Options)\s*\(\s*\"([^\"]+)\"\s*,\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)?([A-Za-z_][A-Za-z0-9_]*)?"
)
GO_CHI_ROUTE_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\.Route\s*\(\s*\"([^\"]+)\"\s*,\s*func\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s+"
)
GO_CHI_GROUP_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\.Group\s*\(\s*func\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s+"
)
GO_REGISTER_CALL_RE = re.compile(
    r"\b(?:[A-Za-z_][A-Za-z0-9_]*\.)?(register[A-Za-z0-9_]+)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)"
)
GO_REGISTER_DEF_RE = re.compile(
    r"(?m)^func\s+(?:\([^)]*\)\s*)?(register[A-Za-z0-9_]+)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s+"
)
GO_HANDLER_DEF_RE = re.compile(
    r"(?m)^func\s+(?:\([^)]*\)\s*)?(handle[A-Za-z0-9_]+)\s*\("
)
GO_ROLE_GUARD_RE = re.compile(
    r"\b(Role[A-Z][A-Za-z0-9_]*|requireFacilityRole|requireAdmin|authorizeOpsRequest|serveTenantReadJSON|serveTenantWriteJSON|verifyWebhook|verifyStripe|verifyClerk|verifyTwilio|verifyResend)\b"
)


def _join_url_path(prefix: str, sub: str) -> str:
    p = prefix.rstrip("/")
    s_part = sub.strip()
    if not s_part or s_part == "/":
        return p or "/"
    if not s_part.startswith("/"):
        s_part = "/" + s_part
    return (p + s_part) if p else s_part


def _norm_route_template(path: str) -> str:
    """Normalize `/v1/facilities/{facilityID}` and `/v1/facilities/{id}` to comparable form."""
    return re.sub(r"\{[^}]+\}", "{*}", path.rstrip("/") or "/")


def _parse_openapi_routes(root_res: Path, mat_set: set[str]) -> list[dict]:
    """Parse OpenAPI 3.x YAML paths, methods, operationIds, tags, and security posture."""
    oa_files = sorted(f for f in mat_set if _openapi_file(f))
    if not oa_files:
        return []
    txt, err = _safe_read_text_rel(root_res, oa_files[0], max_bytes=2 * 1024 * 1024)
    if err or not txt:
        return []
    routes: list[dict] = []
    in_paths = False
    cur_path: str | None = None
    cur_method: str | None = None
    cur_methods: dict[str, dict] = {}

    def _flush() -> None:
        nonlocal cur_path, cur_methods
        if cur_path and cur_methods:
            methods = sorted(cur_methods.keys())
            op_ids = [cur_methods[m]["op_id"] for m in methods if cur_methods[m].get("op_id")]
            all_pub = all(cur_methods[m].get("public") for m in methods)
            if "/webhooks/" in cur_path or cur_path in ("/metrics", "/doctor"):
                acls = "cron-or-token"
                aguards = ["openapi:webhook-or-ops"]
            elif all_pub or cur_path.startswith(("/v1/public/", "/public/", "/.well-known/", "/healthz", "/readyz")):
                acls = "public-explicit"
                aguards = ["openapi:public"]
            else:
                acls = "session-rbac"
                aguards = ["openapi:bearerAuth"]
            routes.append({
                "kind": "api-route",
                "route": cur_path,
                "file": oa_files[0],
                "methods": methods,
                "exported_actions": [],
                "auth_class": acls,
                "auth_guards": aguards,
                "rate_limited": False,
                "uses_service_role": False,
                "rpcs": [],
                "tables": [],
                "operation_ids": op_ids,
                "source": "openapi",
            })
        cur_path = None
        cur_methods = {}

    if oa_files[0].endswith(".json") or txt.lstrip().startswith("{"):
        try:
            document = json.loads(txt)
        except (ValueError, RecursionError):
            return []
        paths = document.get("paths") if isinstance(document, dict) else None
        if isinstance(paths, dict):
            for key, value in sorted(paths.items()):
                if key.startswith("/") and isinstance(value, dict):
                    cur_path = key
                    cur_methods = {k.upper(): {"op_id": v.get("operationId"), "public": v.get("security") == []}
                                   for k, v in value.items() if k in HTTP_METHODS_LOWER and isinstance(v, dict)}
                    _flush()
        return routes

    for raw_ln in txt.splitlines():
        if not raw_ln.strip() or raw_ln.lstrip().startswith("#"):
            continue
        indent = len(raw_ln) - len(raw_ln.lstrip(" "))
        stripped = raw_ln.strip()
        if indent == 0:
            if stripped == "paths:":
                in_paths = True
            elif in_paths:
                _flush()
                in_paths = False
            continue
        if not in_paths:
            continue
        if indent == 2 and ":" in stripped:
            no_cmt = stripped.split(" #", 1)[0].strip()
            if no_cmt.endswith(":"):
                cand_p = no_cmt[:-1].strip().strip("\"'")
                if cand_p.startswith("/"):
                    _flush()
                    cur_path = cand_p
                    cur_method = None
        elif indent == 4 and cur_path and ":" in stripped:
            cand = stripped.split(":", 1)[0].strip().strip("\"'").lower()
            if cand in HTTP_METHODS_LOWER:
                cur_method = cand.upper()
                cur_methods[cur_method] = {"op_id": "", "public": False}
            else:
                cur_method = None
        elif indent == 6 and cur_path and cur_method:
            if stripped.startswith("operationId:"):
                cur_methods[cur_method]["op_id"] = stripped.split(":", 1)[1].strip().strip("\"'")
            elif stripped == "security: []":
                cur_methods[cur_method]["public"] = True
    _flush()
    return routes


def _extract_go_openapi_routes(
    root_res: Path,
    mat_set: set[str],
    stacks: list[str],
    *, openapi_paths: dict | None = None,
) -> tuple[list[dict], dict[str, set[str]]]:
    """Extract Go Chi HTTP routes + merge with OpenAPI spec; returns (route_items, handler_file_to_routes)."""
    if "go" not in stacks and "openapi-postgres" not in stacks:
        return [], {}
    oa_routes = _parse_openapi_routes(root_res, mat_set)
    if openapi_paths is not None:
        # Go can implement more methods than are declared in the client contract.
        openapi_paths.update({r["route"]: r["methods"] for r in oa_routes})
    go_http_files = sorted(
        f for f in mat_set
        if f.endswith(".go") and not f.endswith("_test.go") and not _match_cleanroom(f)
        and ("httpapi/" in f or f.endswith("router.go") or f.endswith("routes.go"))
    )
    handler_def_file: dict[str, str] = {}
    handler_guards: dict[str, list[str]] = {}
    router_texts: dict[str, str] = {}
    for gf in go_http_files[:200]:
        txt, err = _safe_read_text_rel(root_res, gf, max_bytes=SOURCE_FILE_MAX_BYTES)
        if err or not txt:
            continue
        txt = _go_without_comments(txt)
        router_texts[gf] = txt
        matches = list(GO_HANDLER_DEF_RE.finditer(txt))
        for hm in matches:
            hname = hm.group(1)
            handler_def_file[hname] = gf
            body = _extract_go_handler_body(txt, hname) or txt[hm.start() : hm.start() + 3000]
            gfound = sorted(set(GO_ROLE_GUARD_RE.findall(body)))
            if gfound:
                handler_guards[hname] = gfound

    go_by_norm: dict[str, dict] = {}
    prefixes: set[tuple[str, str]] = set()

    def _walk_chi_scope(text: str, start_i: int, end_i: int, scope_vars: dict[str, str], src_gf: str, collect_routes: bool) -> None:
        # Find direct Route/Group child scopes at this lexical level so shadowed vars (e.g. `r` -> `r`) never collide!
        child_spans: list[tuple[int, int, int, str, str]] = []
        pos = start_i
        while pos < end_i:
            m_rt = GO_CHI_ROUTE_RE.search(text, pos, end_i)
            m_gr = GO_CHI_GROUP_RE.search(text, pos, end_i)
            cand = None
            is_rt = False
            if m_rt and (not m_gr or m_rt.start() <= m_gr.start()):
                cand, is_rt = m_rt, True
            elif m_gr:
                cand, is_rt = m_gr, False
            if cand is None:
                break
            b_open = text.find("{", cand.end(), end_i)
            if b_open == -1:
                pos = cand.end()
                continue
            b_close = _find_go_brace_end(text, b_open)
            if b_close > end_i:
                b_close = end_i
            if is_rt:
                pv, seg, cv = cand.group(1), cand.group(2), cand.group(3)
                if pv in scope_vars:
                    child_spans.append((cand.start(), b_open, b_close + 1, cv, _join_url_path(scope_vars[pv], seg)))
            else:
                pv, cv = cand.group(1), cand.group(2)
                if pv in scope_vars:
                    child_spans.append((cand.start(), b_open, b_close + 1, cv, scope_vars[pv]))
            pos = b_close + 1

        # Scan non-child slices at this scope level
        cur = start_i
        for cs, b_open_c, ce, cv, cpref in child_spans:
            seg_txt = text[cur:cs]
            for cm in GO_REGISTER_CALL_RE.finditer(seg_txt):
                if cm.group(2) in scope_vars:
                    prefixes.add((cm[1], scope_vars[cm[2]]))
            if collect_routes:
                for mm in GO_CHI_METHOD_RE.finditer(seg_txt):
                    rv, meth, subp, hname = mm.group(1), mm.group(2).upper(), mm.group(3), mm.group(4) or ""
                    if rv not in scope_vars:
                        continue
                    full_p = _join_url_path(scope_vars[rv], subp)
                    np = _norm_route_template(full_p)
                    slot = go_by_norm.setdefault(np, {"route": full_p, "methods": set(), "files": set(), "handlers": set(), "guards": set()})
                    slot["methods"].add(meth)
                    slot["files"].add(handler_def_file.get(hname, src_gf))
                    if hname:
                        slot["handlers"].add(hname)
                        slot["guards"].update(handler_guards.get(hname, []))
            # Recurse into child block with a fresh copy of scope_vars using exact `b_open_c`
            child_vars = dict(scope_vars)
            child_vars[cv] = cpref
            _walk_chi_scope(text, b_open_c + 1, max(b_open_c + 1, ce - 1), child_vars, src_gf, collect_routes)
            cur = ce
        tail_txt = text[cur:end_i]
        for cm in GO_REGISTER_CALL_RE.finditer(tail_txt):
            if cm.group(2) in scope_vars:
                prefixes.add((cm[1], scope_vars[cm[2]]))
        if collect_routes:
            for mm in GO_CHI_METHOD_RE.finditer(tail_txt):
                rv, meth, subp, hname = mm.group(1), mm.group(2).upper(), mm.group(3), mm.group(4) or ""
                if rv not in scope_vars:
                    continue
                full_p = _join_url_path(scope_vars[rv], subp)
                np = _norm_route_template(full_p)
                slot = go_by_norm.setdefault(np, {"route": full_p, "methods": set(), "files": set(), "handlers": set(), "guards": set()})
                slot["methods"].add(meth)
                slot["files"].add(handler_def_file.get(hname, src_gf))
                if hname:
                    slot["handlers"].add(hname)
                    slot["guards"].update(handler_guards.get(hname, []))

    # Pass 1: walk ONLY the function containing `chi.NewRouter()` (never sibling `register*` helpers in same file!)
    for gf, txt in router_texts.items():
        nr_idx = txt.find("chi.NewRouter")
        if nr_idx != -1:
            fn_matches = list(re.finditer(r"(?m)^func\s+", txt[:nr_idx]))
            fn_start = fn_matches[-1].start() if fn_matches else 0
            fb_open = txt.find("{", fn_start)
            if fb_open != -1:
                fb_close = _find_go_brace_end(txt, fb_open)
                assignment = re.search(r"(\w+)\s*:?=\s*chi\.NewRouter", txt[fb_open:fb_close])
                variable = assignment[1] if assignment else "r"
                _walk_chi_scope(txt, fb_open + 1, fb_close, {variable: ""}, gf, collect_routes=True)
    # Resolve registrations in rounds. A child may be defined lexically before
    # its parent, and one helper can be mounted under two distinct prefixes.
    definitions = {}
    for gf, txt in router_texts.items():
        for dm in GO_REGISTER_DEF_RE.finditer(txt):
            opening = txt.find("{", dm.end())
            if opening >= 0:
                definitions[dm[1]] = (gf, dm[2], opening, _find_go_brace_end(txt, opening))
    visited = set()
    for _ in range(3):
        frontier = prefixes - visited
        if not frontier:
            break
        visited.update(frontier)
        for name, prefix in sorted(frontier):
            if name in definitions:
                gf, parameter, opening, closing = definitions[name]
                _walk_chi_scope(router_texts[gf], opening+1, closing, {parameter: prefix}, gf, collect_routes=True)

    merged: list[dict] = []
    seen_norms: set[str] = set()
    handler_file_routes: dict[str, set[str]] = collections.defaultdict(set)

    for oa in oa_routes:
        np = _norm_route_template(oa["route"])
        seen_norms.add(np)
        gb = go_by_norm.get(np)
        if gb:
            primary_file = sorted(gb["files"])[0]
            oa["file"] = primary_file
            oa["handler_files"] = sorted(gb["files"])
            oa["handlers"] = sorted(gb["handlers"])
            oa["methods"] = sorted(set(oa["methods"]) | gb["methods"])
            oa["auth_guards"] = sorted(set(oa["auth_guards"]) | gb["guards"])
            for hf in gb["files"]:
                handler_file_routes[hf].add(oa["route"])
        merged.append(oa)

    for np, gb in sorted(go_by_norm.items()):
        if np in seen_norms:
            continue
        rpath = gb["route"]
        primary_file = sorted(gb["files"])[0]
        if "/webhooks/" in rpath or rpath in ("/metrics", "/doctor"):
            acls = "cron-or-token"
        elif rpath.startswith(("/v1/public/", "/public/", "/.well-known/", "/healthz", "/readyz")):
            acls = "public-explicit"
        else:
            acls = "session-rbac"
        merged.append({
            "kind": "api-route",
            "route": rpath,
            "file": primary_file,
            "handler_files": sorted(gb["files"]),
            "handlers": sorted(gb["handlers"]),
            "methods": sorted(gb["methods"]),
            "exported_actions": [],
            "auth_class": acls,
            "auth_guards": sorted(gb["guards"]) or [f"chi:{acls}"],
            "rate_limited": False,
            "uses_service_role": False,
            "rpcs": [],
            "tables": [],
            "source": "go-chi",
        })
        for hf in gb["files"]:
            handler_file_routes[hf].add(rpath)

    return merged, handler_file_routes


# --- END DEFER ---
# --- DEFER: _40_services ---
SERVICE_FROM_RE = re.compile(
    r"(?<!\bBuffer)(?<!\bArray)(?<!\bObject)\.from\s*(?:<[\s\S]{0,120}?>)?\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)['\"]"
)
SERVICE_RPC_RE = re.compile(
    r"\.rpc\s*(?:<[\s\S]{0,120}?>)?\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)['\"]"
)
GO_SQL_TBL_RE = re.compile(
    r"\b(?:FROM|JOIN|INTO|UPDATE)\s+(?:ONLY\s+)?(?:(?:\"?([A-Za-z_][A-Za-z0-9_]*)\"?\.)?\"?([A-Za-z_][A-Za-z0-9_]*)\"?)",
    re.IGNORECASE,
)
GO_SQL_RPC_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(?:(?:\"?([A-Za-z_][A-Za-z0-9_]*)\"?\.)?\"?([a-z_][a-z0-9_]{2,})\"?)\s*\(",
)


def _service_sql_skip_files(routes: list[dict]) -> set[str]:
    """Keep handler SQL scoped to the route on both cold and incremental scans."""
    return {r["file"] for r in routes if r.get("file") and r.get("source") not in ("openapi", "go-chi")}


def _extract_service_and_go_sql_refs(
    root_res: Path,
    mat_set: set[str],
    lang_map: dict[str, str],
    active_sql_tables: dict[str, dict],
    active_sql_funcs: dict[str, dict],
    route_files: set[str],
    ts_sym_info: dict[str, dict] | None = None,
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Extract direct SQL table & RPC references from non-route TS/JS/Go service files."""
    if not active_sql_tables and not active_sql_funcs:
        return {}, {}
    ref_index = _build_sql_ref_index(active_sql_tables, active_sql_funcs)
    known_table_names: set[str] = set()
    sqlite_sym_to_key: dict[tuple[str, str], str] = {}
    for tk, tv in active_sql_tables.items():
        tname = (tv.get("name") or tk.split(".")[-1]).lower()
        known_table_names.add(tname)
        sym = tv.get("symbol")
        if sym:
            sqlite_sym_to_key[tv["file"], sym] = tk
    known_rpc_names: set[str] = {_sql_rpc_base_name(rk) for rk in active_sql_funcs}

    file_tables: dict[str, set[str]] = collections.defaultdict(set)
    file_rpcs: dict[str, set[str]] = collections.defaultdict(set)

    schema_def_files: set[str] = {
        str(tv.get("file") or "")
        for tv in active_sql_tables.values()
        if tv.get("file") and lang_map.get(str(tv.get("file"))) in ("ts", "js")
    }
    sym_map = ts_sym_info or {}
    for srel, sinfo in sym_map.items():
        if sinfo.get("drizzle_def_syms") or sinfo.get("is_ddl_bootstrap"):
            schema_def_files.add(srel)
    ts_cands = sorted(
        f for f in mat_set
        if lang_map.get(f) in ("ts", "js")
        and not _is_test_file(f)
        and not _is_nonprod_fixture_file(f)
        and f not in route_files
        and f not in schema_def_files
        and not _is_generated_type_file(f)
        and not _match_cleanroom(f)
    )
    tbl_helper_re = re.compile(r"\btbl\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\)")
    sql_from_inline_re = re.compile(
        r"\b(?:FROM|INTO|UPDATE|JOIN)\s+(?:ONLY\s+)?(?:(?:[\"`]?([A-Za-z_][A-Za-z0-9_]*)[\"`]?\.)?[\"`]?([A-Za-z_][A-Za-z0-9_]*)[\"`]?)",
        re.IGNORECASE,
    )
    sch_chain_re = re.compile(r"\.schema\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\)\s*$")
    decl_alias_re = re.compile(
        r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:[^=;\n{}]+)?\s*="
    )
    decl_sch_rhs_re = re.compile(r"\.schema\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\)\s*(?:$|(?=(?:as|satisfies)\b))")
    recv_ident_re = re.compile(r"(?<![A-Za-z0-9_$.])([A-Za-z_$][A-Za-z0-9_$]*)\s*$")

    def _mask_ts_strings_only(s: str) -> str:
        out: list[str] = []
        i_s = 0
        n_s = len(s)
        while i_s < n_s:
            ch = s[i_s]
            if ch in ("'", '"', "`"):
                q = ch
                out.append(" ")
                i_s += 1
                while i_s < n_s:
                    c2 = s[i_s]
                    if c2 == "\\" and i_s + 1 < n_s:
                        out.append("  ")
                        i_s += 2
                        continue
                    out.append("\n" if c2 == "\n" else " ")
                    i_s += 1
                    if c2 == q:
                        break
                continue
            out.append(ch)
            i_s += 1
        return "".join(out)

    for rel in ts_cands[:TS_MAX_FILES]:
        txt, err = _safe_read_text_rel(root_res, rel, max_bytes=SOURCE_FILE_MAX_BYTES)
        if err or not txt:
            continue
        txt = _strip_ts_comments_preserve_strings(txt)
        has_from = ".from(" in txt or ".from<" in txt
        has_rpc = ".rpc(" in txt or ".rpc<" in txt
        if has_from or has_rpc:
            masked_txt = _mask_ts_strings_only(txt)
            events: list[tuple[int, int, str, object]] = []
            for idx_ch, ch in enumerate(masked_txt):
                if ch == "{":
                    events.append((idx_ch, 0, "open", None))
                elif ch == "}":
                    events.append((idx_ch, 3, "close", None))
            for dm in decl_alias_re.finditer(txt):
                if masked_txt[dm.start() : dm.start() + 3].strip():
                    vname = dm.group(1)
                    # Scan ONLY the exact initializer statement: stop at `{` or `;` at paren/bracket depth 0,
                    # AND stop at `\n` at depth 0 unless the next non-blank line continues with `.` or `?.`!
                    rhs_win = txt[dm.end() : dm.end() + 240]
                    rhs_m = masked_txt[dm.end() : dm.end() + 240]
                    n_r = len(rhs_m)
                    # Skip leading whitespace/newlines immediately after `=` (`const db =\n  createClient().schema("archive")`)
                    k_r = 0
                    while k_r < n_r and rhs_m[k_r] in " \t\r\n":
                        k_r += 1
                    stop_idx = len(rhs_win)
                    p_d = 0
                    while k_r < n_r:
                        c_r = rhs_m[k_r]
                        if c_r in "([":
                            p_d += 1
                        elif c_r in ")]":
                            p_d = max(0, p_d - 1)
                        elif p_d == 0:
                            if c_r in ("{", ";"):
                                stop_idx = k_r
                                break
                            if c_r == "\n":
                                j_r = k_r + 1
                                while j_r < n_r and rhs_m[j_r] in " \t\r\n":
                                    j_r += 1
                                if j_r >= n_r or not (
                                    rhs_m[j_r] == "."
                                    or (rhs_m[j_r] == "?" and j_r + 1 < n_r and rhs_m[j_r + 1] == ".")
                                ):
                                    stop_idx = k_r
                                    break
                        k_r += 1
                    rhs_stmt = rhs_win[:stop_idx].strip()
                    sm_rhs = decl_sch_rhs_re.search(rhs_stmt)
                    events.append((dm.start(), 1, "decl", (vname, sm_rhs.group(1) if sm_rhs else None)))
            if has_from:
                for m in SERVICE_FROM_RE.finditer(txt):
                    if masked_txt[m.start() : m.start() + 5] == ".from":
                        events.append((m.start(), 2, "from", m))
            if has_rpc:
                for m in SERVICE_RPC_RE.finditer(txt):
                    if masked_txt[m.start() : m.start() + 4] == ".rpc":
                        events.append((m.start(), 2, "rpc", m))
            events.sort(key=lambda e: (e[0], e[1]))
            scopes: list[dict[str, str | None]] = [{}]

            def _qualify_svc_call(m: re.Match[str]) -> str:
                ref = m.group(1)
                if "." in ref:
                    return ref
                p_start = max(0, m.start() - 120)
                prefix = txt[p_start : m.start()]
                sm = sch_chain_re.search(prefix)
                if sm and masked_txt[p_start + sm.start() : p_start + sm.start() + 7] == ".schema":
                    return f"{sm.group(1)}.{ref}"
                rm = recv_ident_re.search(prefix)
                if rm:
                    ident = rm.group(1)
                    abs_pos = p_start + rm.start(1)
                    if masked_txt[abs_pos : abs_pos + len(ident)] == ident:
                        prev_i = abs_pos - 1
                        while prev_i >= 0 and masked_txt[prev_i].isspace():
                            prev_i -= 1
                        if prev_i < 0 or masked_txt[prev_i] != ".":
                            for sc in reversed(scopes):
                                if ident in sc:
                                    if sc[ident]:
                                        return f"{sc[ident]}.{ref}"
                                    break
                return ref

            for _pos, _prio, kind, payload in events:
                if kind == "open":
                    scopes.append({})
                elif kind == "close":
                    if len(scopes) > 1:
                        scopes.pop()
                elif kind == "decl":
                    vname, sval = payload  # type: ignore[misc]
                    scopes[-1][vname] = sval
                elif kind == "from":
                    tref = _qualify_svc_call(payload)  # type: ignore[arg-type]
                    def_tks, _ = _resolve_sql_table_ref(tref, active_sql_tables, ref_index)
                    for tk in def_tks:
                        file_tables[rel].add(tk)
                elif kind == "rpc":
                    rref = _qualify_svc_call(payload)  # type: ignore[arg-type]
                    def_rks, _ = _resolve_sql_rpc_ref(rref, active_sql_funcs, ref_index)
                    for rk in def_rks:
                        file_rpcs[rel].add(rk)
        if sqlite_sym_to_key and ("db/" in txt or "drizzle" in txt or sym_map.get(rel, {}).get("mod_dep_map")):
            # Exclude schema-definition declarations (`export const x = sqliteTable(...)`) and pure import-only refs
            rel_sinfo = sym_map.get(rel)
            if rel_sinfo:
                if not rel_sinfo.get("is_db_bootstrap"):
                    for module, deps in rel_sinfo.get("mod_dep_map", {}).items():
                        for sym in deps:
                            key = sqlite_sym_to_key.get((module, sym))
                            if key:
                                file_tables[rel].add(key)
            else:
                # Strip single- and multi-line import statements before regex fallback
                non_imp_txt = re.sub(r"(?ms)^\s*import\b[^;]*?;", "", txt)
                non_imp_txt = re.sub(r"(?m)^\s*import\b[^\n]*$", "", non_imp_txt)
                counts = collections.Counter(sym for _, sym in sqlite_sym_to_key)
                for (_, sym), tk in sqlite_sym_to_key.items():
                    if counts[sym] != 1:
                        continue
                    if sym in non_imp_txt and re.search(rf"\b{re.escape(sym)}\b", non_imp_txt):
                        if not re.search(rf"\b{re.escape(sym)}\s*=\s*(?:sqliteTable|pgTable|mysqlTable)\s*\(", non_imp_txt):
                            file_tables[rel].add(tk)
        rel_sinfo_ddl = sym_map.get(rel)
        if rel_sinfo_ddl and not rel_sinfo_ddl.get("is_db_bootstrap"):
            for ref in rel_sinfo_ddl.get("sql_refs", ()):
                keys, _ = _resolve_sql_table_ref(ref.removeprefix("main."), active_sql_tables, ref_index)
                file_tables[rel].update(k for k in keys if active_sql_tables[k].get("dialect") in ("sqlite", "duckdb"))
        if known_table_names and not (rel_sinfo_ddl and rel_sinfo_ddl.get("is_db_bootstrap")):
            has_inline_sql = any(kw in txt for kw in ("executeSQL", "SELECT ", "SELECT\n", "INSERT INTO ", "INSERT INTO\n", "UPDATE ", "DELETE FROM ", "tbl("))
            if has_inline_sql:
                for sm in sql_from_inline_re.finditer(txt):
                    sch = (sm.group(1) or "").lower()
                    tname = sm.group(2).lower()
                    if tname in known_table_names:
                        raw_ref = f"{sch}.{tname}" if sch else tname
                        def_tks, _ = _resolve_sql_table_ref(raw_ref, active_sql_tables, ref_index)
                        for tk in def_tks:
                            file_tables[rel].add(tk)
                if "tbl(" in txt:
                    for tm in tbl_helper_re.finditer(txt):
                        tname = tm.group(1).lower()
                        if tname in known_table_names:
                            def_tks, _ = _resolve_sql_table_ref(tname, active_sql_tables, ref_index)
                            for tk in def_tks:
                                file_tables[rel].add(tk)
                for cm in re.finditer(r"\bconst\s+[A-Z][A-Z0-9_]*TABLE[A-Z0-9_]*\s*=\s*['\"]([a-z][a-z0-9_]*)['\"]", txt):
                    tname = cm.group(1).lower()
                    if tname in known_table_names:
                        def_tks, _ = _resolve_sql_table_ref(tname, active_sql_tables, ref_index)
                        for tk in def_tks:
                            file_tables[rel].add(tk)

    go_cands = sorted(
        f for f in mat_set
        if lang_map.get(f) == "go"
        and not _is_test_file(f)
        and not _match_cleanroom(f)
    )
    go_comment_re = re.compile(r"(?m)^\s*//[^\n]*$")
    for rel in go_cands[:GO_MAX_FILES]:
        txt, err = _safe_read_text_rel(root_res, rel, max_bytes=SOURCE_FILE_MAX_BYTES)
        if err or not txt:
            continue
        txt = go_comment_re.sub("", txt)
        if known_table_names:
            for m in GO_SQL_TBL_RE.finditer(txt):
                sch = (m.group(1) or "").lower()
                tname = m.group(2).lower()
                if tname in known_table_names:
                    raw_ref = f"{sch}.{tname}" if sch else tname
                    def_tks, _ = _resolve_sql_table_ref(raw_ref, active_sql_tables, ref_index)
                    for tk in def_tks:
                        file_tables[rel].add(tk)
        if known_rpc_names:
            for m in GO_SQL_RPC_RE.finditer(txt):
                sch = (m.group(1) or "").lower()
                rname = m.group(2).lower()
                if rname in known_rpc_names:
                    raw_ref = f"{sch}.{rname}" if sch else rname
                    def_rks, _ = _resolve_sql_rpc_ref(raw_ref, active_sql_funcs, ref_index)
                    for rk in def_rks:
                        file_rpcs[rel].add(rk)

    return file_tables, file_rpcs


# --- END DEFER ---
# --- DEFER: _40_lineage ---
def _propagate_transitive_sql_callers(
    root_res: Path,
    file_tables: dict[str, set[str]],
    file_rpcs: dict[str, set[str]],
    imported_by: dict[str, list[str]],
    lang_map: dict[str, str],
    file_to_routes: dict[str, list[dict]],
    direct_table_seen: dict[str, set[tuple[str, str]]],
    direct_rpc_seen: dict[str, set[tuple[str, str]]],
    active_sql_tables: dict[str, dict] | None = None,
    active_sql_funcs: dict[str, dict] | None = None,
    files_set: set[str] | None = None,
    ts_ctx: dict | None = None,
    ts_sym_info: dict[str, dict] | None = None,
    max_hops: int = 3,
) -> tuple[dict[str, list[dict]], dict[str, list[dict]], dict[str, set[str]], dict[str, set[str]]]:
    """Reverse-BFS 1..3 hops along imported_by from SQL-touching modules up to API routes/actions."""
    go_dir_to_rep_importers: dict[str, list[str]] = collections.defaultdict(list)
    for tgt, imps in imported_by.items():
        if lang_map.get(tgt) == "go":
            d = str(Path(tgt).parent).replace("\\", "/")
            for imp in imps:
                if imp not in go_dir_to_rep_importers[d]:
                    go_dir_to_rep_importers[d].append(imp)

    def _importers_of(f: str) -> list[str]:
        res = list(imported_by.get(f, []))
        if lang_map.get(f) == "go":
            d = str(Path(f).parent).replace("\\", "/")
            for imp in go_dir_to_rep_importers.get(d, []):
                if imp not in res and imp != f:
                    res.append(imp)
        return res

    go_comment_line_re = re.compile(r"(?m)^\s*//[^\n]*$")

    def _go_hbody_sql_keys(hbody: str, is_rpc: bool) -> set[str]:
        clean = go_comment_line_re.sub("", hbody)
        res_keys: set[str] = set()
        if is_rpc:
            if not active_sql_funcs:
                return res_keys
            for m in GO_SQL_RPC_RE.finditer(clean):
                sch = (m.group(1) or "").lower()
                rname = m.group(2).lower()
                raw_ref = f"{sch}.{rname}" if sch else rname
                def_rks, _ = _resolve_sql_rpc_ref(raw_ref, active_sql_funcs)
                res_keys.update(def_rks)
        else:
            if not active_sql_tables:
                return res_keys
            for m in GO_SQL_TBL_RE.finditer(clean):
                sch = (m.group(1) or "").lower()
                tname = m.group(2).lower()
                raw_ref = f"{sch}.{tname}" if sch else tname
                def_tks, _ = _resolve_sql_table_ref(raw_ref, active_sql_tables)
                res_keys.update(def_tks)
        return res_keys

    def _bfs_for_sources(
        sources_by_key: dict[str, set[str]],
        direct_seen: dict[str, set[tuple[str, str]]],
        is_rpc: bool = False,
    ) -> tuple[dict[str, list[dict]], dict[str, set[str]]]:
        trans_by_key: dict[str, list[dict]] = collections.defaultdict(list)
        route_file_to_keys: dict[tuple[str, str], set[str]] = collections.defaultdict(set)
        go_src_cache: dict[str, str] = {}
        go_consts_cache: dict[str, dict[str, str]] = {}
        go_hbody_cache: dict[tuple[str, str], tuple[str, str]] = {}
        ts_ext_re = re.compile(r"\.(?:[cm]?tsx?|[cm]?jsx?)$")
        # Build pre-enqueue edge-gating map for NON-ROUTE delegated sibling modules (`handlers.ts`, `job.ts`):
        # `(route_file, sib_file) -> allowed_upstream_files | None`.
        # Route-to-route re-exports (`alias/route.ts -> deleg/route.ts`) are NOT in `deleg_sib_files`, so
        # valid paths flow cleanly through multi-route re-export chains while rejected sibling paths are
        # stopped at the `(sib_file -> route_file)` boundary before they can enter or expand further!
        stem_to_non_route_files: dict[str, set[str]] = collections.defaultdict(set)
        if files_set is not None:
            for f_cand in files_set:
                if f_cand not in file_to_routes:
                    stem_to_non_route_files[ts_ext_re.sub("", f_cand)].add(f_cand)
        deleg_edge_allowed: dict[tuple[str, str], set[str] | None] = {}
        deleg_sib_files: set[str] = set()
        for rf_key, rlist in file_to_routes.items():
            for rt in rlist:
                d_from = rt.get("delegated_from") or []
                if not d_from:
                    continue
                reach_map = rt.get("delegated_reachable_imports") or {}
                for d_ent in d_from:
                    d_stem = str(d_ent).split(":", 1)[0]
                    for sib_f in stem_to_non_route_files.get(d_stem, ()):
                        deleg_sib_files.add(sib_f)
                        ek = (rf_key, sib_f)
                        if d_stem in reach_map and files_set is not None:
                            resolved_set = {
                                tgt
                                for sp in reach_map[d_stem]
                                for tgt in [_resolve_ts_spec(sib_f, sp, files_set, ts_ctx or {})]
                                if tgt
                            }
                            if ek not in deleg_edge_allowed:
                                deleg_edge_allowed[ek] = set(resolved_set)
                            elif deleg_edge_allowed[ek] is not None:
                                deleg_edge_allowed[ek].update(resolved_set)  # type: ignore[union-attr]
                        else:
                            deleg_edge_allowed[ek] = None

        sym_map = ts_sym_info or {}

        def _seed_active_syms(sf: str, key: str, is_rpc_key: bool) -> frozenset[str]:
            if lang_map.get(sf) not in ("ts", "js"):
                return frozenset({"*"})
            sinfo = sym_map.get(sf)
            if not sinfo:
                return frozenset({"*"})
            out_syms: set[str] = set()
            if is_rpc_key:
                r_sch_name = _sql_rpc_schema_name(key).lower()
                rname = _sql_rpc_base_name(key).lower()
                rpc_map = sinfo.get("sql_rpc_exp", {})
                if r_sch_name in rpc_map:
                    out_syms.update(rpc_map[r_sch_name])
                if r_sch_name.startswith("public.") and rname in rpc_map:
                    out_syms.update(rpc_map[rname])
                elif not out_syms and rname in rpc_map:
                    # Only use unqualified name if no other schema-qualified entry exists for this name
                    if not any(k2.endswith("." + rname) and k2 != r_sch_name for k2 in rpc_map):
                        out_syms.update(rpc_map[rname])
            else:
                trec = (active_sql_tables or {}).get(key) or {}
                tsch = str(trec.get("schema") or (key.split(".", 1)[0] if "." in key else "public")).lower()
                tname = str(trec.get("name") or key.split(".")[-1]).lower()
                tqual = f"{tsch}.{tname}"
                from_map = sinfo.get("sql_from_exp", {})
                if tqual in from_map:
                    out_syms.update(from_map[tqual])
                if tsch in ("public", "sqlite", "duckdb") and tname in from_map:
                    out_syms.update(from_map[tname])
                elif not out_syms and tname in from_map:
                    if not any(k2.endswith("." + tname) and k2 != tqual for k2 in from_map):
                        out_syms.update(from_map[tname])
                dsym = trec.get("symbol")
                dfile = trec.get("file")
                if dsym and dfile:
                    out_syms.update(sinfo.get("mod_dep_map", {}).get(dfile, {}).get(dsym, set()))
            # Conservative fallback: if AST didn't attribute to a specific export (e.g., computed SQL/dynamic table),
            # keep wildcard `*` unless the file has explicit per-export SQL attributions for OTHER tables AND none for this one
            # (meaning it was only referenced in an unexported/dead helper -> still fallback `*` if file has 0 attributed SQL).
            if out_syms:
                return frozenset(out_syms)
            has_any_exp_sql = bool(sinfo.get("sql_rpc_exp") if is_rpc_key else sinfo.get("sql_from_exp"))
            if has_any_exp_sql and not sinfo.get("star_reexports"):
                # File has explicit per-export SQL attributions; if this table wasn't in any exported function,
                # check whether any exported symbol exists at all — only return empty if truly unexported dead code,
                # otherwise be safe for schema-qualified / dynamic cases!
                return frozenset({"*"})
            return frozenset({"*"})

        def _propagate_syms_across_edge(
            caller: str, cur: str, active_syms: frozenset[str]
        ) -> tuple[bool, frozenset[str]]:
            """Check if `caller` imports/re-exports any symbol in `active_syms` from `cur`.
            Returns `(edge_matches, next_active_syms_of_caller)`."""
            if lang_map.get(caller) not in ("ts", "js") or lang_map.get(cur) not in ("ts", "js"):
                return True, frozenset({"*"})
            cinfo = sym_map.get(caller)
            if not cinfo:
                return True, frozenset({"*"})
            if cinfo.get("is_db_bootstrap") or cinfo.get("is_ddl_bootstrap"):
                # Do not propagate internal schema/startup helpers through generic DB driver init to every route!
                return False, frozenset()
            caller_imps = cinfo.get("imp_syms", {}).get(cur, set())
            is_star_reexp = cur in cinfo.get("star_reexports", set())
            is_wild_active = "*" in active_syms
            is_wild_imp = "*" in caller_imps
            matched_syms: set[str] = set()
            if is_wild_active:
                if caller_imps or is_star_reexp:
                    matched_syms = set(caller_imps) | ({"*"} if is_star_reexp else set())
            elif is_wild_imp:
                matched_syms = set(active_syms)
            else:
                matched_syms = set(active_syms.intersection(caller_imps))
                if is_star_reexp:
                    matched_syms.update(active_syms)
            if not matched_syms:
                return False, frozenset()

            if cinfo.get("http_deps"):
                paths = {url for url, branch in cinfo["http_deps"].items()
                         if (used := branch["imports"].get(cur)) and
                         (is_wild_active or "*" in used or active_syms.intersection(used))}
                return bool(paths), frozenset(paths)
            next_syms: set[str] = set()
            if is_star_reexp:
                # Exact symbol passthrough for `export * from cur` (NO wildcard blowup!)
                next_syms.update(active_syms)
            for orig_n, exp_n in cinfo.get("named_reexports", {}).get(cur, []):
                if orig_n == "*" or is_wild_active or orig_n in active_syms:
                    next_syms.add(exp_n)
            dep_for_cur = cinfo.get("mod_dep_map", {}).get(cur, {})
            for orig_n, exp_set in dep_for_cur.items():
                if orig_n == "*" or is_wild_active or orig_n in active_syms:
                    next_syms.update(exp_set)
            # If caller imported via `import * as ns` (orig == "*") and dep_for_cur had no entry (e.g. dynamic/unknown),
            # fallback only if caller is not a pure non-re-exporting leaf
            if not next_syms and is_wild_imp and not dep_for_cur and not is_star_reexp and not cinfo.get("named_reexports", {}).get(cur):
                next_syms.add("*")
            return True, frozenset(next_syms)

        def _is_define_api_route_dispatcher(rel_p: str) -> bool:
            low = rel_p.lower()
            return "define-api-route" in low or "define_api_route" in low

        def _define_api_route_branch_allows(rt: dict, path: list[str]) -> bool:
            """For defineApiRoute routes, prune conditional vaultAuth/queueTask branches (including via re-export barrels)."""
            if not rt.get("define_api_route") or len(path) < 3:
                return True
            guards_low = [str(g).lower() for g in (rt.get("auth_guards") or [])]
            for idx_p in range(1, len(path) - 1):
                if not _is_define_api_route_dispatcher(path[idx_p]):
                    continue
                prev = path[idx_p - 1].lower()
                if any(tok in prev for tok in ("vault-auth", "vault-session", "/vault/")):
                    if not any(g.startswith("defineapiroute:vaultauth=") for g in guards_low):
                        return False
                elif any(tok in prev for tok in ("cron/task-runner", "task-runner")):
                    if not any(g == "defineapiroute:queuetask" for g in guards_low):
                        return False
                elif "cron-auth" in prev:
                    if not any(g in ("defineapiroute:queuetask", "defineapiroute:auth=cron") for g in guards_low):
                        return False
            return True

        for key, seed_files in sorted(sources_by_key.items()):
            # Key visited/expanded states by (file, incoming_context_or_syms) so symbol-scoped paths stay isolated!
            visited_states: set[tuple[str, str]] = set()
            expanded_states: set[tuple[str, str]] = set()
            q: collections.deque[tuple[str, int, list[str], frozenset[str]]] = collections.deque()
            for sf in sorted(seed_files):
                if sym_map.get(sf, {}).get("is_db_bootstrap") or sym_map.get(sf, {}).get("is_ddl_bootstrap"):
                    continue
                s_syms = _seed_active_syms(sf, key, is_rpc)
                if not s_syms:
                    continue
                sym_sig = "*" if "*" in s_syms else ",".join(sorted(s_syms)[:16])
                st_init = (sf, sym_sig)
                if st_init not in visited_states:
                    visited_states.add(st_init)
                    q.append((sf, 0, [sf], s_syms))
            emitted_route_keys: set[tuple[str, str]] = set()
            while q:
                cur, depth, path, active_syms = q.popleft()
                if cur in file_to_routes:
                    is_go_cur = lang_map.get(cur) == "go"
                    h_src = ""
                    pkg_consts: dict[str, str] = {}
                    if is_go_cur:
                        if cur not in go_src_cache:
                            txt_go, _ = _safe_read_text_rel(root_res, cur, max_bytes=SOURCE_FILE_MAX_BYTES)
                            go_src_cache[cur] = txt_go or ""
                            go_consts_cache[cur] = _extract_go_pkg_string_consts(go_src_cache[cur])
                        h_src = go_src_cache[cur]
                        pkg_consts = go_consts_cache[cur]
                    for rt in file_to_routes[cur]:
                        rf = rt.get("file", cur)
                        rpath = rt.get("route", "")
                        rk_id = (rf, rpath)
                        if rk_id in direct_seen.get(key, set()) or rk_id in emitted_route_keys:
                            continue

                        if rt.get("kind") == "mcp-tool":
                            continue
                        if rt.get("source") == "node-http" and depth and rpath not in active_syms:
                            continue
                        if is_go_cur and rt.get("handlers") and h_src:
                            if depth > 0:
                                imm_pkg = Path(path[-2]).parent.name
                                dep_pkgs = {imm_pkg} - {"", "."}
                                if imm_pkg:
                                    for am in re.finditer(
                                        rf'(?m)^\s*(?:import\s+)?([A-Za-z_][A-Za-z0-9_]*)\s+"[^"]*/{re.escape(imm_pkg)}"',
                                        h_src,
                                    ):
                                        alias = am.group(1)
                                        if alias not in ("import", "_"):
                                            dep_pkgs.add(alias)
                            else:
                                dep_pkgs = set()
                            any_match = False
                            for hname in rt.get("handlers", []):
                                hk = (cur, hname)
                                if hk not in go_hbody_cache:
                                    hb = _extract_go_handler_body(h_src, hname)
                                    go_hbody_cache[hk] = (hb, _strip_go_comments_and_strings(hb))
                                hbody, hbody_code = go_hbody_cache[hk]
                                if not hbody:
                                    continue
                                if depth > 0:
                                    if any(re.search(rf"(?<![A-Za-z0-9_.]){re.escape(dp)}\s*\.", hbody_code) for dp in dep_pkgs):
                                        any_match = True
                                        break
                                else:
                                    # Depth 0: resolve canonical qualified SQL keys strictly inside brace-bounded hbody
                                    # plus any package-level string const/var explicitly referenced by hbody!
                                    probe_src = hbody
                                    if pkg_consts:
                                        extra_vals = [
                                            cval for cname, cval in pkg_consts.items()
                                            if re.search(rf"\b{re.escape(cname)}\b", hbody_code)
                                        ]
                                        if extra_vals:
                                            probe_src = hbody + "\n" + "\n".join(extra_vals)
                                    if key in _go_hbody_sql_keys(probe_src, is_rpc=is_rpc):
                                        any_match = True
                                        break
                            if not any_match:
                                continue
                        if not _define_api_route_branch_allows(rt, path):
                            continue
                        emitted_route_keys.add(rk_id)
                        route_file_to_keys[(rf, rpath)].add(key)
                        trans_by_key[key].append({
                            "route": rpath,
                            "file": rf,
                            "kind": rt.get("kind"),
                            "methods": rt.get("methods", []),
                            "auth_class": rt.get("auth_class"),
                            "uses_service_role": bool(rt.get("uses_service_role")),
                            "has_unguarded_method": bool(rt.get("has_unguarded_method")),
                            "unguarded_methods": rt.get("unguarded_methods", []),
                            "hops": depth,
                            "via": list(reversed(path)),
                        })
                cur_is_deleg_sib = cur in deleg_sib_files
                cur_is_dar = _is_define_api_route_dispatcher(cur)
                sym_sig_cur = "*" if "*" in active_syms else ",".join(sorted(active_syms)[:16])
                if (cur_is_deleg_sib or cur_is_dar) and len(path) >= 2:
                    exp_ctx = f"{path[-2]}|{sym_sig_cur}"
                else:
                    exp_ctx = sym_sig_cur
                exp_key = (cur, exp_ctx)
                if depth >= max_hops or not active_syms or exp_key in expanded_states:
                    continue
                expanded_states.add(exp_key)
                cur_pkg = Path(cur).parent.name
                for caller in _importers_of(cur):
                    if _is_test_file(caller) or _is_nonprod_fixture_file(caller):
                        continue
                    # Pre-enqueue delegation boundary gate: blocked paths NEVER enter `caller` or expand upstream!
                    if (caller, cur) in deleg_edge_allowed:
                        if depth == 0:
                            # Direct SQL inside non-route sibling is already per-binding isolated by route-auth-map.
                            continue
                        allowed_up = deleg_edge_allowed[(caller, cur)]
                        if allowed_up is not None and len(path) >= 2 and path[-2] not in allowed_up:
                            continue
                    # Pre-enqueue defineApiRoute conditional branch gate (prevents rejected dispatcher edge from
                    # poisoning visited_states for legitimate direct/sibling service edges!).
                    if caller in file_to_routes and any(_is_define_api_route_dispatcher(p_el) for p_el in path[1:]):
                        cand_path = path + [caller]
                        if not any(_define_api_route_branch_allows(rt_c, cand_path) for rt_c in file_to_routes[caller]):
                            continue
                    edge_ok, next_syms = _propagate_syms_across_edge(caller, cur, active_syms)
                    if not edge_ok:
                        continue
                    # Non-route caller with empty next_syms cannot pass tainted symbols upstream (dead/unexported use)
                    if caller not in file_to_routes and not next_syms:
                        continue
                    is_go_rt = lang_map.get(caller) == "go" and caller in file_to_routes
                    next_sig = "*" if "*" in next_syms else ",".join(sorted(next_syms)[:16])
                    if is_go_rt:
                        st_key = (caller, cur_pkg)
                    elif caller in deleg_sib_files or _is_define_api_route_dispatcher(caller):
                        st_key = (caller, f"{cur}|{next_sig}")
                    elif caller in file_to_routes:
                        st_key = (caller, f"{cur}|{next_sig}")
                    else:
                        st_key = (caller, next_sig)
                    if st_key not in visited_states:
                        visited_states.add(st_key)
                        q.append((caller, depth + 1, path + [caller], next_syms))
        return trans_by_key, route_file_to_keys

    key_to_tbl_files: dict[str, set[str]] = collections.defaultdict(set)
    for f, tks in file_tables.items():
        for tk in tks:
            key_to_tbl_files[tk].add(f)
    key_to_rpc_files: dict[str, set[str]] = collections.defaultdict(set)
    for f, rks in file_rpcs.items():
        for rk in rks:
            key_to_rpc_files[rk].add(f)

    trans_tbl, route_trans_tbl = _bfs_for_sources(key_to_tbl_files, direct_table_seen, is_rpc=False)
    trans_rpc, route_trans_rpc = _bfs_for_sources(key_to_rpc_files, direct_rpc_seen, is_rpc=True)
    return trans_tbl, trans_rpc, route_trans_tbl, route_trans_rpc


def _attach_turso_routes(routes_items: list[dict], turso_callers: dict) -> None:
    # Attach direct SQLite/Turso tables back onto matching route items so forward diff-impact sees them
    rf_to_sqlite_tks: dict[tuple[str, str], set[str]] = collections.defaultdict(set)
    for tkey, clist in turso_callers.items():
        for rec_c in clist:
            rf = rec_c.get("file", "")
            if rf:
                rf_to_sqlite_tks[rf, rec_c["route"]].add(tkey)
    for it_r in routes_items:
        rf = it_r.get("file", "")
        extra_tks = rf_to_sqlite_tks.get((rf, it_r["route"]))
        if extra_tks:
            cur_t = list(it_r.get("tables") or [])
            for tk in sorted(extra_tks):
                if tk not in cur_t:
                    cur_t.append(tk)
            it_r["tables"] = cur_t


def _route_sql_links(routes_items: list[dict], active_sql_tables: dict, active_sql_funcs: dict) -> tuple:
    """Compute direct route caller summaries, keeping ambiguous refs separate."""
    ref_index = _build_sql_ref_index(active_sql_tables, active_sql_funcs)
    rpc_callers_by_key: dict[str, list[dict]] = collections.defaultdict(list)
    rpc_seen_files: dict[str, set[tuple[str, str]]] = collections.defaultdict(set)
    rpc_ambig_by_key: dict[str, list[dict]] = collections.defaultdict(list)
    rpc_ambig_seen: dict[str, set[tuple[str, str]]] = collections.defaultdict(set)
    table_callers_by_key: dict[str, list[dict]] = collections.defaultdict(list)
    table_seen_files: dict[str, set[tuple[str, str]]] = collections.defaultdict(set)
    table_ambig_by_key: dict[str, list[dict]] = collections.defaultdict(list)
    table_ambig_seen: dict[str, set[tuple[str, str]]] = collections.defaultdict(set)
    file_to_route: dict[str, dict] = {}
    for it in routes_items:
        f = it.get("file", "")
        rpath = it.get("route", "")
        surface = (f, rpath)
        if f:
            file_to_route[f] = it
        summary = {
            "route": rpath,
            "file": f,
            "kind": it.get("kind"),
            "methods": it.get("methods", []),
            "auth_class": it.get("auth_class"),
            "uses_service_role": bool(it.get("uses_service_role")),
            "has_unguarded_method": bool(it.get("has_unguarded_method")),
            "unguarded_methods": it.get("unguarded_methods", []),
        }
        pending_rpc_ambig: list[tuple[str, str]] = []
        for rpc_name in it.get("rpcs", []):
            def_rks, amb_rks = _resolve_sql_rpc_ref(rpc_name, active_sql_funcs, ref_index)
            for rk in def_rks:
                if surface not in rpc_seen_files[rk]:
                    rpc_seen_files[rk].add(surface)
                    rpc_callers_by_key[rk].append(summary)
            for rk in amb_rks:
                pending_rpc_ambig.append((rk, rpc_name))
        for rk, rpc_name in pending_rpc_ambig:
            if surface not in rpc_seen_files[rk] and surface not in rpc_ambig_seen[rk]:
                rpc_ambig_seen[rk].add(surface)
                rpc_ambig_by_key[rk].append({**summary, "raw_ref": rpc_name})
        pending_tbl_ambig: list[tuple[str, str]] = []
        for tbl_name in it.get("tables", []):
            def_tks, amb_tks = _resolve_sql_table_ref(tbl_name, active_sql_tables, ref_index)
            for tk in def_tks:
                if surface not in table_seen_files[tk]:
                    table_seen_files[tk].add(surface)
                    table_callers_by_key[tk].append(summary)
            for tk in amb_tks:
                pending_tbl_ambig.append((tk, tbl_name))
        for tk, tbl_name in pending_tbl_ambig:
            if surface not in table_seen_files[tk] and surface not in table_ambig_seen[tk]:
                table_ambig_seen[tk].add(surface)
                table_ambig_by_key[tk].append({**summary, "raw_ref": tbl_name})

    file_to_routes_multi = _routes_per_file(routes_items)
    direct = (table_callers_by_key, rpc_callers_by_key, table_ambig_by_key, rpc_ambig_by_key)
    return file_to_route, file_to_routes_multi, table_seen_files, rpc_seen_files, direct


def _sql_lineage(
    active_sql_tables: dict, active_sql_funcs: dict, direct: tuple,
    trans_tbl_callers: dict, trans_rpc_callers: dict, svc_files_by_table: dict, svc_files_by_rpc: dict,
) -> tuple[dict, dict]:
    """Project direct and transitive service/route links through the SQL catalog."""
    table_callers_by_key, rpc_callers_by_key, table_ambig_by_key, rpc_ambig_by_key = direct
    for refs in (trans_tbl_callers, trans_rpc_callers):
        for callers in refs.values():
            callers.sort(key=lambda row: (row["hops"], row["via"][::-1], row["route"], row["file"]))
    rpc_called_by: dict[str, set[str]] = collections.defaultdict(set)
    for rk_p, rrec_p in active_sql_funcs.items():
        for rk_c in rrec_p.get("referenced_rpcs") or []:
            if rk_c in active_sql_funcs and rk_c != rk_p:
                rpc_called_by[rk_c].add(rk_p)

    # Transitive RPC -> reachable (helper RPCs, SQL tables) bounded depth <= 6 (cycle-safe)
    rpc_trans_tables: dict[str, set[str]] = {}
    rpc_trans_callees: dict[str, set[str]] = {}
    for rk_root in active_sql_funcs:
        seen_r: set[str] = {rk_root}
        q_r: collections.deque[tuple[str, int]] = collections.deque([(rk_root, 0)])
        rt_acc: set[str] = set()
        rc_acc: set[str] = set()
        while q_r:
            cur_r, d_r = q_r.popleft()
            rec_r = active_sql_funcs.get(cur_r) or {}
            for tk_r in rec_r.get("referenced_tables") or []:
                if tk_r in active_sql_tables:
                    rt_acc.add(tk_r)
            if d_r >= 6:
                continue
            for nxt_r in rec_r.get("referenced_rpcs") or []:
                if nxt_r in active_sql_funcs and nxt_r not in seen_r:
                    seen_r.add(nxt_r)
                    rc_acc.add(nxt_r)
                    q_r.append((nxt_r, d_r + 1))
        if rt_acc:
            rpc_trans_tables[rk_root] = rt_acc
        if rc_acc:
            rpc_trans_callees[rk_root] = rc_acc

    # Propagate Route -> RPC callers onto (a) helper RPCs and (b) referenced SQL tables (`via_rpc`)
    rpc_via_rpc_callers: dict[str, list[dict]] = collections.defaultdict(list)
    rpc_via_rpc_seen: dict[str, set[tuple[str, str]]] = collections.defaultdict(set)
    tbl_via_rpc_callers: dict[str, list[dict]] = collections.defaultdict(list)
    tbl_via_rpc_seen: dict[str, set[tuple[str, str]]] = collections.defaultdict(set)
    for tk_s in active_sql_tables:
        for c in table_callers_by_key.get(tk_s, []):
            tbl_via_rpc_seen[tk_s].add((str(c.get("file", "")), str(c.get("route", ""))))
        for c in trans_tbl_callers.get(tk_s, []):
            tbl_via_rpc_seen[tk_s].add((str(c.get("file", "")), str(c.get("route", ""))))
    for rk_s in active_sql_funcs:
        for c in rpc_callers_by_key.get(rk_s, []):
            rpc_via_rpc_seen[rk_s].add((str(c.get("file", "")), str(c.get("route", ""))))
        for c in trans_rpc_callers.get(rk_s, []):
            rpc_via_rpc_seen[rk_s].add((str(c.get("file", "")), str(c.get("route", ""))))

    for rk_entry in sorted(active_sql_funcs):
        entry_callers = list(rpc_callers_by_key.get(rk_entry, [])) + list(trans_rpc_callers.get(rk_entry, []))
        if not entry_callers:
            continue
        for c in entry_callers:
            c_pair = (str(c.get("file", "")), str(c.get("route", "")))
            compact_c = {
                "route": c.get("route"),
                "file": c.get("file"),
                "kind": c.get("kind"),
                "via_rpc": rk_entry,
                "methods": c.get("methods", []),
                "auth_class": c.get("auth_class"),
                "uses_service_role": bool(c.get("uses_service_role")),
                "has_unguarded_method": bool(c.get("has_unguarded_method")),
                "unguarded_methods": c.get("unguarded_methods", []),
            }
            for tk_hit in sorted(rpc_trans_tables.get(rk_entry, ())):
                if c_pair not in tbl_via_rpc_seen[tk_hit]:
                    tbl_via_rpc_seen[tk_hit].add(c_pair)
                    tbl_via_rpc_callers[tk_hit].append(compact_c)
            for rk_child in sorted(rpc_trans_callees.get(rk_entry, ())):
                if c_pair not in rpc_via_rpc_seen[rk_child]:
                    rpc_via_rpc_seen[rk_child].add(c_pair)
                    rpc_via_rpc_callers[rk_child].append(compact_c)

    # Trigger -> Trigger Function -> Touched SQL tables
    fn_by_sn_map: dict[tuple[str, str], list[str]] = collections.defaultdict(list)
    for rk_f, rrec_f in active_sql_funcs.items():
        fn_by_sn_map[(str(rrec_f.get("schema", "public")), str(rrec_f.get("name", "")))].append(rk_f)
    tbl_trigger_touches: dict[str, list[str]] = {}
    for tk_t, trec_t in active_sql_tables.items():
        touched_t: set[str] = set()
        for trig in trec_t.get("triggers") or []:
            fref = str(trig.get("function") or "").strip().split("(")[0].strip()
            if not fref:
                continue
            if "." in fref:
                fsch, fnm = [p.strip('"').lower() for p in fref.split(".", 1)]
            else:
                fsch, fnm = str(trec_t.get("schema", "public")), fref.strip('"').lower()
            for matched_rk in fn_by_sn_map.get((fsch, fnm), []) or fn_by_sn_map.get(("public", fnm), []):
                for hit_t in rpc_trans_tables.get(matched_rk, ()):
                    if hit_t != tk_t:
                        touched_t.add(hit_t)
        if touched_t:
            tbl_trigger_touches[tk_t] = sorted(touched_t)

    sql_rpcs_out: dict[str, dict] = {
        rkey: {
            **rec,
            "route_callers": rpc_callers_by_key.get(rkey, []),
            **(
                {"transitive_route_callers": trans_rpc_callers[rkey]}
                if trans_rpc_callers.get(rkey)
                else {}
            ),
            **(
                {"rpc_route_callers": rpc_via_rpc_callers[rkey]}
                if rpc_via_rpc_callers.get(rkey)
                else {}
            ),
            **(
                {"called_by_rpcs": sorted(rpc_called_by[rkey])}
                if rpc_called_by.get(rkey)
                else {}
            ),
            **(
                {"service_files": svc_files_by_rpc[rkey]}
                if svc_files_by_rpc.get(rkey)
                else {}
            ),
            **(
                {"ambiguous_route_callers": rpc_ambig_by_key[rkey]}
                if rpc_ambig_by_key.get(rkey)
                else {}
            ),
        }
        for rkey, rec in active_sql_funcs.items()
    }
    sql_tables_out: dict[str, dict] = {
        tkey: {
            "kind": "sql-table",
            **rec,
            "route_callers": table_callers_by_key.get(tkey, []),
            **(
                {"transitive_route_callers": trans_tbl_callers[tkey]}
                if trans_tbl_callers.get(tkey)
                else {}
            ),
            **(
                {"rpc_route_callers": tbl_via_rpc_callers[tkey]}
                if tbl_via_rpc_callers.get(tkey)
                else {}
            ),
            **(
                {"trigger_touches_tables": tbl_trigger_touches[tkey]}
                if tbl_trigger_touches.get(tkey)
                else {}
            ),
            **(
                {"service_files": svc_files_by_table[tkey]}
                if svc_files_by_table.get(tkey)
                else {}
            ),
            **(
                {"ambiguous_route_callers": table_ambig_by_key[tkey]}
                if table_ambig_by_key.get(tkey)
                else {}
            ),
        }
        for tkey, rec in active_sql_tables.items()
    }

    return sql_tables_out, sql_rpcs_out


def _ws_prefix(rel: str) -> str | None:
    match = re.match(r"^((?:web|apps)/[^/]+)/", rel)
    return match[1] if match else None


def _expand_ui_refs(direct: dict, symbols: dict, swift: dict) -> tuple[dict, dict]:
    """Follow named bindings across at most two re-exports and two consumer edges."""
    refs = collections.defaultdict(set, {client: set(paths) for client, paths in direct.items()})
    via = collections.defaultdict(set)
    consumers = collections.defaultdict(list)
    for rel, info in sorted(symbols.items()):
        if _is_nonprod_fixture_file(rel) or NEXT_API_ROUTE_RE.match(rel) or PAGES_API_ROUTE_RE.match(rel):
            continue
        for target in info.get("imp_syms", {}):
            consumers[target].append(rel)

    def visit(file, symbol, method, ref, chain, hops, barrels, workspace):
        for client in consumers.get(file, ()):
            if client in chain:
                continue
            ws = _ws_prefix(client)
            if ws and workspace and ws != workspace:
                continue
            info = symbols[client]
            names = info["imp_syms"][file]
            renamed = {new for original, new in info.get("named_reexports", {}).get(file, ())
                       if original == symbol}
            if symbol != "default" and file in info.get("star_reexports", ()):
                renamed.add(symbol)
            if renamed and barrels < 2:
                for new in sorted(renamed):
                    visit(client, new, method, ref, (*chain, client), hops, barrels+1, workspace or ws)
            if symbol not in names:
                continue
            if method and method not in info.get("factory_calls", {}).get(file, {}).get(symbol, ()):
                continue
            dependency = symbol + "." + method if method else symbol
            forwarded = info.get("mod_dep_map", {}).get(file, {}).get(dependency, ())
            if renamed and not forwarded:
                continue  # pure re-exports are intermediate files only
            helper = re.search(r"(?:^|/)(?:hooks?|views?)/|(?:^|/)use[A-Z]\w*\.[jt]sx?$", client)
            ui = (client.endswith((".tsx", ".jsx", ".astro")) or
                  re.search(r"(?:^|/)(?:pages?|app|screens?|components?)/", client))
            if not (helper or ui):
                continue
            refs[client].add(ref)
            via[client, ref].update(chain)
            if helper and hops < 1:
                for exported in sorted(forwarded):
                    if exported != "*":
                        visit(client, exported, "", ref, (*chain, client), hops+1, barrels, workspace or ws)

    for file, info in sorted(symbols.items()):
        if not consumers.get(file) or file.endswith(".astro") or _is_nonprod_fixture_file(file):
            continue
        if re.search(r"(?:^|/)(?:pages|app|screens|components)/", file) and not re.search(
            r"(?:^|/)(?:lib|api|client|hooks|views)/", file
        ):
            continue
        factories = info.get("factory_api_refs", {})
        for ref, exports in info.get("api_refs_exp", {}).items():
            for symbol in exports:
                if symbol != "*" and symbol not in factories:
                    visit(file, symbol, "", ref, (file,), 0, 0, _ws_prefix(file))
        for factory, methods in factories.items():
            for method, paths in methods.items():
                for ref in paths:
                    visit(file, factory, method, ref, (file,), 0, 0, _ws_prefix(file))

    # Swift clients and SwiftUI views share public method names, not TS imports.
    implementations = collections.defaultdict(list)
    for file, info in swift.items():
        for method, paths in info.get("methods", {}).items():
            implementations[method].append((file, paths))
    for client, info in swift.items():
        for call in info.get("calls", ()):
            matches = [(file, paths) for file, paths in implementations[call]
                       if not _ws_prefix(client) or _ws_prefix(file) in (None, _ws_prefix(client))]
            if len(matches) == 1:
                file, paths = matches[0]
                for path in paths:
                    refs[client].add(path)
                    via[client, path].add(file)
    return refs, via



def _attach_client_lineage(
    routes_items: list[dict], client_api_refs: dict, cron_callers_all: list[dict],
    ts_symbols: dict, swift_info: dict,
) -> tuple:
    """Project the sparse set of client references and cron paths onto route URLs."""
    client_api_refs, via = _expand_ui_refs(client_api_refs, ts_symbols, swift_info)
    for item in routes_items:
        for field in ("ui_callers", "ui_caller_count", "ui_wrapper_files", "cron_callers"):
            item.pop(field, None)
    client_refs_by_path: dict[str, set[str]] = collections.defaultdict(set)
    for cfile, crefs in client_api_refs.items():
        for cr in crefs:
            client_refs_by_path[cr].add(cfile)
    exact_client_refs = {k: sorted(v) for k, v in client_refs_by_path.items() if "*" not in k}
    wild_client_refs = [(k, sorted(v)) for k, v in sorted(client_refs_by_path.items()) if "*" in k]
    file_calls_routes: dict[str, set[str]] = collections.defaultdict(set)

    exact_static_routes: set[str] = set()
    for it_s in routes_items:
        if it_s.get("kind") not in HTTP_ROUTE_KINDS:
            continue
        rp_s = str(it_s.get("route") or "").split("?")[0].split("#")[0].rstrip("/")
        if rp_s and "[" not in rp_s and "{" not in rp_s and ":" not in rp_s:
            exact_static_routes.add(rp_s)

    ui_linked_routes_cnt = 0
    cron_linked_routes_cnt = 0
    top_half_edge_cnt = 0
    for it in routes_items:
        if it.get("kind") not in HTTP_ROUTE_KINDS:
            continue
        rpath = str(it.get("route") or "")
        if not rpath:
            continue
        r_norm = rpath.split("?")[0].split("#")[0].rstrip("/")
        r_ws = _ws_prefix(str(it.get("file") or ""))
        self_files = {it.get("file", "")} | set(it.get("handler_files") or [])
        matched_ui: set[str] = set()
        if r_norm in exact_client_refs:
            matched_ui.update(exact_client_refs[r_norm])
        r_has_dyn = ("[" in r_norm) or ("{" in r_norm) or (":" in r_norm)
        if r_has_dyn:
            for cand_ref, cfiles in exact_client_refs.items():
                if cand_ref in exact_static_routes:
                    continue
                if cand_ref != r_norm and _route_matches_client_ref(rpath, cand_ref):
                    matched_ui.update(cfiles)
        for cand_ref, cfiles in wild_client_refs:
            if _route_matches_client_ref(rpath, cand_ref):
                matched_ui.update(cfiles)
        matched_ui.difference_update(self_files)
        # Scope workspace-local UI callers when BOTH caller and route live in distinct web/*/apps/* workspaces
        if r_ws:
            matched_ui = {cf for cf in matched_ui if (c_ws := _ws_prefix(cf)) is None or c_ws == r_ws}
        matched_ui_sorted = sorted(matched_ui)
        if matched_ui_sorted:
            wrappers = set()
            for client in matched_ui_sorted:
                for ref in client_api_refs[client]:
                    if (client, ref) in via and _route_matches_client_ref(rpath, ref):
                        wrappers.update(via[client, ref])
            if wrappers:
                it["ui_wrapper_files"] = sorted(wrappers)[:16]
            it["ui_callers"] = matched_ui_sorted[:40]
            it["ui_caller_count"] = len(matched_ui_sorted)
            ui_linked_routes_cnt += 1
            top_half_edge_cnt += len(matched_ui_sorted)
            for cf_u in matched_ui_sorted:
                file_calls_routes[cf_u].add(rpath)

        matched_crons: list[dict] = []
        seen_cr: set[tuple[str, str, str]] = set()
        for cc in cron_callers_all:
            c_ws = _ws_prefix(cc["source"])
            if c_ws and r_ws and c_ws != r_ws:
                continue
            if r_has_dyn and cc["path"] in exact_static_routes:
                continue
            if _route_matches_client_ref(rpath, cc["path"]):
                ck = (cc["source"], cc["schedule"], cc["path"])
                if ck not in seen_cr:
                    seen_cr.add(ck)
                    matched_crons.append(cc)
        matched_crons.sort(key=lambda x: (x["path"], x["source"], x["schedule"]))
        if matched_crons:
            it["cron_callers"] = matched_crons[:20]
            cron_linked_routes_cnt += 1
            top_half_edge_cnt += len(matched_crons)

    # Standalone mobile repositories may have no local server. Keep concrete
    # Swift call paths even when no local route can supply a canonical URL.
    for client, refs in client_api_refs.items():
        if not client.endswith(".swift"):
            continue
        matched = file_calls_routes.get(client, ())
        external = {ref for ref in refs if "*" not in ref and
                    not any(_route_matches_client_ref(route, ref) for route in matched)}
        if external:
            file_calls_routes[client].update(external)
    return file_calls_routes, ui_linked_routes_cnt, cron_linked_routes_cnt, top_half_edge_cnt


# --- END DEFER ---
# --- DEFER: _40_nodes ---
def _analysis_facts(cg: dict, has_sql: bool, cron_callers: list[dict]) -> dict:
    """Keep sparse, uncapped extractor facts needed to patch the public projections.

    No source bodies are retained. In particular a route's capped UI preview and
    a file's tested_by union cannot reconstruct the original URL references.
    """
    facts = {key: cg[key] for key in ("go_symbols", "pending", "test_api_refs", "client_api_refs",
                                     "use_server", "ts_projection", "supabase_clients")}
    facts["cron_callers"] = cron_callers
    facts["swift_info"] = cg["swift_info"]
    facts["go_test_handlers"] = cg["go_test_handlers"]
    # UI lineage needs symbol edges even when the repo has no SQL catalog.
    ui = {"imp_syms", "star_reexports", "named_reexports", "mod_dep_map",
          "api_refs_exp", "factory_api_refs", "factory_calls"}
    symbols = {}
    for rel, rec in cg["ts_sym_info"].items():
        entry = {key: value for key, value in rec.items() if value and (has_sql or key in ui)}
        if entry or has_sql and rel in cg["imports"]:
            symbols[rel] = entry or {"parsed": True}
    facts["ts_symbols"] = json.loads(json.dumps(symbols, default=sorted))
    return facts


def _code_file_node(
    rel: str, cg: dict, all_files_set: set[str], manifest_routes: list[dict], has_manifest_always: bool,
) -> dict:
    node = {"kind": _classify_file_kind(rel)}
    for field in ("lang", "imports", "type_imports", "external_pkg_imports", "external_pkg_symbols", "exports"):
        if rel in cg[field]:
            node[field] = cg[field][rel]
    # Merge nearest-ancestor module CLAUDE.md/AGENTS.md + context-manifest docs (incl. "always")
    gdocs = _resolve_ancestor_docs(rel, all_files_set, has_manifest_always)
    for md in _match_manifest_docs_for_path(rel, manifest_routes):
        if md not in gdocs:
            gdocs.append(md)
    if gdocs:
        node["governing_docs"] = gdocs
    return node


# --- END DEFER ---
# --- DEFER: _40_build ---
def _build_cold_graph(
    root_res: Path, *, no_cache: bool, repo_name_override: str | None, state: _GitState | None,
    info: _GitInfo | None,
) -> dict:
    files, materialized_files, _top_counts, used_git, sparse_info, _skip_wt = _walk_repo_files(root_res, state=state)
    scope = _repo_scope(root_res)
    excluded = tuple(scope.get("exclude_prefixes", ()))
    stacks = _detect_stacks(root_res, files)
    workflows = _parse_workflows(root_res, materialized_files)
    manifest_routes = _load_manifest_routes(root_res)
    cg = _extract_code_graph(root_res, files, materialized_files)

    incomplete = False
    errors: list[str] = []
    if cg.get("truncated_files", 0) > 0:
        incomplete = True
        errors.append(f"code graph truncated {cg['truncated_files']} file(s) due to file-count cap")
    if cg.get("discovery_errors"):
        incomplete = True
        errors.extend(cg["discovery_errors"])

    # Pull full route-auth-map items for ALL Next.js / route / server-action repos
    routes_items: list[dict] = []
    ram = _find_sibling_tool("route-auth-map")
    needs_ram = (
        any(s.startswith("nextjs") for s in stacks)
        or any("/api/" in f or f.startswith("app/api/") or f.endswith(("actions.ts", "actions.tsx")) or "/actions/" in f for f in files)
    )
    if needs_ram and not ram:
        incomplete = True
        errors.append("route-auth-map binary unavailable for Next.js/route repository")
    if ram and needs_ram:
        use_nc = no_cache and _tool_supports_no_cache(ram)
        if no_cache and not use_nc:
            incomplete = True
            errors.append("route-auth-map skipped under --no-cache (missing --no-cache support)")
        else:
            cmd = [ram, "audit", "--root", str(root_res), "--json"]
            if no_cache:
                cmd.append("--no-cache")
            try:
                ra = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                if ra.returncode == 2:
                    _refuse("sibling route-auth-map refused repository (exit 2)")
                elif ra.returncode == 0:
                    ad = json.loads(ra.stdout)
                    # The sibling also walks workspace roots independently of our pruned index.
                    routes_items = [it for it in ad.get("items", []) if not _in_archive_snapshot(it["file"])]
                    if ad.get("incomplete"):
                        incomplete = True
                        errors.append("route-auth-map reported incomplete scan")
                else:
                    incomplete = True
                    errors.append(f"route-auth-map failed rc={ra.returncode}")
            except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
                incomplete = True
                errors.append(f"route-auth-map error: {exc}")

    # Pull full sql-rpc-map dump across ALL supported migration roots with strict containment
    sql_dump: dict = {"functions": {}, "tables": {}, "migration_count": 0}
    srm = _find_sibling_tool("sql-rpc-map")
    def _has_or_blocked_migration_root() -> bool:
        for mr in SQL_MIGRATION_ROOT_PREFIXES:
            cur = root_res
            reached = True
            for seg in Path(mr.rstrip("/")).parts:
                cur = cur / seg
                try:
                    st = os.lstat(str(cur))
                except FileNotFoundError:
                    reached = False
                    break
                except OSError as exc:
                    if exc.errno == errno.ENOTDIR:
                        reached = False
                        break
                    # EACCES / ELOOP / etc.: delegate to sql-rpc-map so strict containment
                    # and discovery errors are preserved rather than silently suppressed.
                    return True
                if stat.S_ISLNK(st.st_mode):
                    return True
            if reached:
                return True
        return False

    needs_srm = (
        "nextjs-supabase" in stacks
        or any(f.startswith(SQL_MIGRATION_ROOT_PREFIXES) and f.lower().endswith(".sql") for f in files)
        or _has_or_blocked_migration_root()
    )
    if needs_srm and not srm:
        incomplete = True
        errors.append("sql-rpc-map binary unavailable for SQL migration repository")
    if srm and needs_srm:
        use_nc = no_cache and _tool_supports_no_cache(srm)
        if no_cache and not use_nc:
            incomplete = True
            errors.append("sql-rpc-map skipped under --no-cache (missing --no-cache support)")
        else:
            cmd = [srm, "dump", "--root", str(root_res), "--json"]
            if no_cache:
                cmd.append("--no-cache")
            srm_env = dict(os.environ)
            srm_env["SQL_RPC_MAP_STRICT_CONTAINMENT"] = "1"
            try:
                rs = subprocess.run(cmd, capture_output=True, text=True, env=srm_env, timeout=60)
                if rs.returncode == 2:
                    _refuse("sibling sql-rpc-map refused repository (exit 2)")
                elif rs.returncode == 0:
                    sd = json.loads(rs.stdout)
                    if isinstance(sd, dict) and sd.get("ok"):
                        sql_dump = sd
                        if sd.get("incomplete"):
                            incomplete = True
                            errors.append("sql-rpc-map reported incomplete scan")
                    else:
                        incomplete = True
                        errors.append("sql-rpc-map dump returned non-ok payload")
                else:
                    incomplete = True
                    errors.append(f"sql-rpc-map dump failed rc={rs.returncode}")
            except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
                incomplete = True
                errors.append(f"sql-rpc-map error: {exc}")

    # Merge Go + OpenAPI routes whenever repo has Go/OpenAPI surface (even in hybrid Go+Next.js monorepos)
    openapi_paths = {}
    if "go" in stacks or "openapi-postgres" in stacks:
        go_routes, _go_hmap = _extract_go_openapi_routes(root_res, set(materialized_files), stacks,
                                                         openapi_paths=openapi_paths)
        if go_routes:
            existing_rpaths = {r.get("route") for r in routes_items}
            routes_items.extend(gr for gr in go_routes if gr.get("route") not in existing_rpaths)

    routes_items.extend(cg["surface_routes"])
    routes_items = [row for row in routes_items if not row["file"].startswith(excluded) and not _test_harness(row["file"])]

    _attach_route_tests(routes_items, cg["tested_by"], cg["test_api_refs"], cg["go_test_handlers"])

    active_sql_funcs = {k: v for k, v in sorted(sql_dump.get("functions", {}).items())
                        if not v.get("dropped") and not v.get("file", "").startswith(excluded)}
    active_sql_tables = {k: v for k, v in sorted(sql_dump.get("tables", {}).items())
                         if not v.get("dropped") and not v.get("file", "").startswith(excluded)}
    duck_tables, duck_views = _extract_duckdb_tables_and_views(root_res, set(materialized_files), cg)
    # A DuckDB project can also name its SQL directory db/. Attribute a
    # physical DDL source to one dialect only.
    duck_sql = {node["file"] for node in duck_tables.values() if node["file"].endswith(".sql")}
    turso_tables, turso_callers, turso_trunc, turso_errors, turso_skipped_large = _extract_turso_tables(
        root_res, files, set(materialized_files) - duck_sql, stacks, routes_items, cg["ts_sym_info"]
    )
    if turso_trunc > 0 or turso_errors or turso_skipped_large:
        incomplete = True
        errors.extend(turso_errors)
    for tkey, trec in turso_tables.items():
        if tkey not in active_sql_tables:
            active_sql_tables[tkey] = trec
    active_sql_tables.update(duck_tables)
    _attach_turso_routes(routes_items, turso_callers)
    file_to_route, file_to_routes_multi, table_seen_files, rpc_seen_files, direct = _route_sql_links(
        routes_items, active_sql_tables, active_sql_funcs,
    )

    # Extract service-layer & Go SQL refs + propagate 1..3 hops transitively to API routes/actions
    svc_file_tables, svc_file_rpcs = _extract_service_and_go_sql_refs(
        root_res,
        set(materialized_files),
        cg["lang"],
        active_sql_tables,
        active_sql_funcs,
        _service_sql_skip_files(routes_items),
        ts_sym_info=cg.get("ts_sym_info"),
    )
    # Stream definitions and queries can share a file. The ordinary service
    # scan omits schema bootstrap files, so use the AST's actual SQL reads here.
    for rel, symbols in cg["ts_sym_info"].items():
        for ref in symbols.get("sql_refs", ()):
            key = "duckdb." + ref.removeprefix("main.").removeprefix("duckdb.")
            if key in duck_tables:
                svc_file_tables.setdefault(rel, set()).add(key)
    trans_tbl_callers, trans_rpc_callers, route_trans_tbl, route_trans_rpc = _propagate_transitive_sql_callers(
        root_res,
        svc_file_tables,
        svc_file_rpcs,
        cg.get("runtime_imported_by", cg["imported_by"]),
        cg["lang"],
        file_to_routes_multi,
        table_seen_files,
        rpc_seen_files,
        active_sql_tables=active_sql_tables,
        active_sql_funcs=active_sql_funcs,
        files_set=set(materialized_files),
        ts_ctx=cg.get("ts_ctx"),
        ts_sym_info=cg.get("ts_sym_info"),
        max_hops=3,
    )
    # Invert service files per table/RPC for blast-radius visibility
    svc_files_by_table: dict[str, list[str]] = collections.defaultdict(list)
    for sf, tks in sorted(svc_file_tables.items()):
        for tk in sorted(tks):
            svc_files_by_table[tk].append(sf)
    svc_files_by_rpc: dict[str, list[str]] = collections.defaultdict(list)
    for sf, rks in sorted(svc_file_rpcs.items()):
        for rk in sorted(rks):
            svc_files_by_rpc[rk].append(sf)
    # Attach transitive_tables / transitive_rpcs onto route items
    for it in routes_items:
        rf = it.get("file", "")
        rpath = it.get("route", "")
        tt = sorted(route_trans_tbl.get((rf, rpath), set()))
        tr = sorted(route_trans_rpc.get((rf, rpath), set()))
        if tt:
            it["transitive_tables"] = tt
        if tr:
            it["transitive_rpcs"] = tr

    # Top-Half Lineage (V2.4): stitch UI/Mobile client callers & Cron/Scheduled workflow callers onto API routes
    cron_callers_all = _extract_cron_callers(root_res, files, set(materialized_files))
    file_calls_routes, ui_linked_routes_cnt, cron_linked_routes_cnt, top_half_edge_cnt = _attach_client_lineage(
        routes_items, cg["client_api_refs"], cron_callers_all, cg["ts_sym_info"], cg["swift_info"],
    )

    all_files_set = set(files)
    has_manifest_always = any(r.get("name") == "always" for r in manifest_routes)
    file_nodes: dict[str, dict] = {}
    for rel in sorted(files):
        if _match_cleanroom(rel):
            continue
        kind = _classify_file_kind(rel)
        if rel not in cg["lang"] and rel not in file_to_route and rel not in file_to_routes_multi and kind not in HTTP_ROUTE_KINDS and kind not in ("sql-migration", "workflow"):
            continue
        tlist = set(cg["tested_by"].get(rel, []))
        for rt in file_to_routes_multi.get(rel, ()):
            tlist.update(rt.get("tested_by", ()))
        node = _code_file_node(rel, cg, all_files_set, manifest_routes, has_manifest_always)
        if rel in cg["imported_by"]:
            node["imported_by"] = cg["imported_by"][rel]
        if rel in svc_file_tables:
            node["sql_tables"] = sorted(svc_file_tables[rel])
        if rel in svc_file_rpcs:
            node["sql_rpcs"] = sorted(svc_file_rpcs[rel])
        if rel in file_calls_routes:
            node["calls_routes"] = sorted(file_calls_routes[rel])[:24]
        if tlist:
            node["tested_by"] = sorted(tlist)
        file_nodes[rel] = node

    # End-to-end SQL-to-SQL lineage: Route -> RPC -> (helper RPC*) -> SQL Table + Triggers + Views + FKs
    sql_views_out: dict[str, dict] = {
        vk: vrec
        for vk, vrec in sorted((sql_dump.get("views") or {}).items())
        if isinstance(vrec, dict)
    }
    sql_views_out.update(duck_views)
    sql_tables_out, sql_rpcs_out = _sql_lineage(
        active_sql_tables, active_sql_funcs, direct, trans_tbl_callers, trans_rpc_callers,
        svc_files_by_table, svc_files_by_rpc,
    )

    head_sha_cur = (info.head_sha if info is not None else _git_head(root_res)) if used_git else None
    repo_name = repo_name_override or _repo_name(root_res, info)
    _check_cleanroom_strings(repo_name, "repository")
    graph: dict = {
        "schema_version": GRAPH_SCHEMA_VERSION,
        "tool_version": VERSION,
        "repo": repo_name,
        **({"scope": scope} if scope else {}),
        **({"retired_sql_tables": sql_dump["retired_tables"]} if sql_dump.get("retired_tables") else {}),
        **cg["package_contract"],
        **({"openapi_paths": openapi_paths, "client_route_calls": cg["client_route_calls"]}
           if cg["client_route_calls"] is not None else {}),
        **({"git_head": head_sha_cur} if head_sha_cur else {}),
        "stacks": stacks,
        "used_git_ls_files": used_git,
        "incomplete": incomplete,
        "errors": errors,
        "stats": {
            "tracked_files": len(files),
            "indexed_code_files": len(file_nodes),
            "truncated_files": cg.get("truncated_files", 0) + turso_trunc,
            "skipped_large_files": len(set(cg.get("skipped_large_paths", [])) | turso_skipped_large),
            "skipped_large_paths": sorted(set(cg.get("skipped_large_paths", [])) | turso_skipped_large)[:25],
            "ts_parser": cg.get("ts_parser", "none"),
            "api_routes": sum(1 for r in routes_items if r.get("kind") in HTTP_ROUTE_KINDS),
            "pages_api_routes": sum(1 for r in routes_items if r.get("kind") == "pages-api-route"),
            "http_routes": sum(1 for r in routes_items if r.get("kind") == "http-route"),
            "mcp_tools": sum(1 for r in routes_items if r.get("kind") == "mcp-tool"),
            "server_actions": sum(1 for r in routes_items if r.get("kind") == "server-action"),
            "ui_linked_routes": ui_linked_routes_cnt,
            "cron_linked_routes": cron_linked_routes_cnt,
            "top_half_edges": top_half_edge_cnt,
            "sql_migrations": sql_dump.get("migration_count", 0),
            "sql_rpcs": len(sql_rpcs_out),
            "sql_tables": len(sql_tables_out),
            "sql_views": len(sql_views_out),
            "sql_tables_via_rpc_linked": sum(1 for v in sql_tables_out.values() if v.get("rpc_route_callers")),
            "workflows": len(workflows),
            "hubs": len(cg["hubs"]),
            "cycles": cg["cycle_count"],
            "type_cycles": cg.get("type_cycle_count", 0),
        },
        "nodes": {
            "files": file_nodes,
            "routes": routes_items,
            "external_http_calls": cg["external_http_calls"],
            "env_vars": cg["env_vars"],
            "sql_rpcs": sql_rpcs_out,
            "sql_tables": sql_tables_out,
            **({"sql_views": sql_views_out} if sql_views_out else {}),
            "workflows": workflows,
            "context_manifest_routes": manifest_routes,
        },
        "analysis": _analysis_facts(cg, bool(sql_tables_out or sql_rpcs_out), cron_callers_all),
        "hubs": cg["hubs"],
        "schema_type_files": cg.get("schema_type_files", []),
        "cycles": cg["cycles"],
        "type_cycles": cg.get("type_cycles", []),
    }
    graph["analysis"]["unindexed"] = sorted(all_files_set - file_nodes.keys())
    if "designs.json" in set(materialized_files):
        dj_obj = _safe_read_json_rel(root_res, "designs.json")
        if isinstance(dj_obj, list) and dj_obj and isinstance(dj_obj[0], dict) and "id" in dj_obj[0]:
            by_kind: dict[str, int] = collections.Counter()
            by_app: dict[str, int] = collections.Counter()
            for entry in dj_obj:
                if not isinstance(entry, dict):
                    continue
                k_val = str(entry.get("kind") or "other")
                by_kind[k_val] += 1
                w_list = entry.get("where")
                for w_ent in (w_list if isinstance(w_list, list) else []):
                    if isinstance(w_ent, dict) and w_ent.get("app"):
                        by_app[str(w_ent["app"])] += 1
            piece_dirs = {
                f.split("/")[1]
                for f in files
                if f.startswith("pieces/") and len(f.split("/")) >= 3
            }
            graph["design_catalog"] = {
                "source": "designs.json",
                "total_designs": len(dj_obj),
                "pieces_dirs": len(piece_dirs),
                "by_kind": dict(sorted(by_kind.items(), key=lambda kv: (-kv[1], kv[0]))),
                "by_app": dict(sorted(by_app.items(), key=lambda kv: (-kv[1], kv[0]))),
            }
            graph["stats"]["design_catalog_entries"] = len(dj_obj)
    if sparse_info is not None:
        graph["sparse"] = sparse_info

    return graph
# --- END DEFER ---
