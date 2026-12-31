# Optional, immutable query index. The full JSON graph remains authoritative.
from collections.abc import Mapping

try:
    import sqlite3
except ImportError:  # Python builds without _sqlite3 can still run every command.
    sqlite3 = None


SQLITE_IDX_SCHEMA_VERSION = 3
SQLITE_CACHE_MAX_FILES = _safe_int_env("FLEET_REPO_MAP_SQLITE_MAX_FILES", 4, 1)
SQLITE_CACHE_MAX_BYTES = _safe_int_env("FLEET_REPO_MAP_SQLITE_MAX_MB", 60, 1) * 1024 * 1024
SQLITE_CACHE_TTL_S = 14 * 86400
# SQLITE_CACHE_FILE_RE is defined in _20_cache.py so unified cache eviction shares one pattern.
INDEXED_COMMANDS = frozenset({
    "health", "risk-rank", "slice", "blast-radius", "diff-impact", "tests-for", "pack", "brief", "env-audit",
})
_INDEX_ERRORS = (ValueError, TypeError, KeyError, IndexError, OSError, AttributeError, OverflowError,
                 RecursionError) + ((sqlite3.Error,) if sqlite3 is not None else ())


def _ci_index_key(repo: str, sha: str, fp: str) -> str | None:
    name = _ci_cache_filename(repo, sha)
    return f"ci-{name.removesuffix('.json.gz')}-{fp[:12]}" if name else None


def _index_key(graph: dict, fp: str) -> str:
    if graph.get("hydrated_from_ci") and not graph.get("incremental_overlay"):
        key = _ci_index_key(graph["repo"], graph["git_head"], fp)
        if key:
            return key
    return "live-" + fp[:24]


def _index_candidates(root: Path, state: _GitState, fp: str):
    if not state.changes and _ci_eligible(root, state):
        repo = _repo_name(root, state.info)
        if not _match_cleanroom(repo):
            key = _ci_index_key(repo, state.head_sha, fp)
            if key:
                yield key
    yield "live-" + fp[:24]


def _live_graph_stat(dfd: int, root: Path):
    token = hashlib.sha256(os.fsencode(f"{root}|graph|full|")).hexdigest()[:24]
    try:
        st = os.stat(f"graph-{token}.json.gz", dir_fd=dfd, follow_symlinks=False)
        return st if stat.S_ISREG(st.st_mode) else None
    except OSError:
        return None


def _live_graph_stamp(dfd: int, root: Path) -> str:
    st = _live_graph_stat(dfd, root)
    if st is None:
        return ""
    return f"{st.st_dev}:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}"


def _index_uri(directory: Path, dfd: int, name: str, options: str) -> str:
    # On Linux anchor SQLite's path resolution to the same verified directory.
    pinned = Path(f"/proc/self/fd/{dfd}")
    parent = pinned if pinned.is_dir() else directory.absolute()
    return (parent / name).as_uri() + "?" + options


def _private_index_file(st: os.stat_result) -> bool:
    return (stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600
            and st.st_nlink == 1 and st.st_uid == os.getuid())


def _sqlite_owned_stat(dfd: int, name: str):
    """Only single-link regular files owned by this UID in verified private directories."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    try:
        st = os.fstat(fd)
        if stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1:
            return st
    finally:
        os.close(fd)
    return None


def _sweep_sqlite_indexes(directories, keep=None) -> None:
    """Share one newest-first budget across tmpfs and fallback directories.

    Writers populate private temporary databases without journals and readers
    open immutable files. Any WAL/SHM siblings of published indexes are stale.
    """
    opened, seen, entries = [], set(), []
    now = time.time()
    try:
        for directory in directories:
            dfd = _open_verified_private_dir_safe(directory, create=False)
            if dfd is None:
                continue
            opened.append(dfd)
            st = os.fstat(dfd)
            identity = (st.st_dev, st.st_ino)
            if identity in seen:
                continue
            seen.add(identity)
            for name in os.listdir(dfd):
                base = name.removesuffix("-wal").removesuffix("-shm")
                if not SQLITE_CACHE_FILE_RE.fullmatch(base) or name not in (base, base + "-wal", base + "-shm"):
                    continue
                try:
                    entry = _sqlite_owned_stat(dfd, name)
                except OSError:
                    continue
                if entry:
                    current = keep is not None and os.path.samestat(keep, entry)
                    entries.append((not current, -entry.st_mtime_ns, name, dfd, entry))
        count = size = 0
        for _, _, name, dfd, st in sorted(entries):
            if (name.endswith(".sqlite") and now - st.st_mtime <= SQLITE_CACHE_TTL_S
                    and count < SQLITE_CACHE_MAX_FILES and size + st.st_size <= SQLITE_CACHE_MAX_BYTES):
                count += 1
                size += st.st_size
                continue
            try:
                live = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                if (os.path.samestat(live, st) and live.st_uid == os.getuid() and live.st_nlink == 1
                        and live.st_mtime_ns == st.st_mtime_ns):
                    os.unlink(name, dir_fd=dfd)
            except OSError:
                continue
    except OSError:
        pass  # Cache housekeeping must not prevent authoritative JSON queries.
    finally:
        for dfd in opened:
            os.close(dfd)



# --- DEFER: _60_writer ---
_load_section("_20_json")

_INDEX_SCHEMA = """
PRAGMA journal_mode=OFF;
PRAGMA synchronous=OFF;
PRAGMA temp_store=MEMORY;
PRAGMA trusted_schema=OFF;
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE env_vars (name TEXT PRIMARY KEY, callers TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE files (key TEXT PRIMARY KEY, data TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE file_edges (src TEXT, kind TEXT, dst TEXT, PRIMARY KEY(src, kind, dst)) WITHOUT ROWID;
CREATE INDEX edges_reverse ON file_edges(dst, kind, src);
CREATE TABLE routes (id INTEGER PRIMARY KEY, file TEXT, url TEXT, file_lower TEXT, url_lower TEXT,
                     data TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX route_file ON routes(file);
CREATE INDEX route_url ON routes(url);
CREATE INDEX route_file_lower ON routes(file_lower);
CREATE INDEX route_url_lower ON routes(url_lower);
CREATE TABLE route_handlers (file TEXT, id INTEGER, PRIMARY KEY(file, id)) WITHOUT ROWID;
CREATE TABLE sql_tables (key TEXT PRIMARY KEY, name TEXT, data TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX table_name ON sql_tables(name);
CREATE TABLE sql_rpcs (key TEXT PRIMARY KEY, name TEXT, data TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX rpc_name ON sql_rpcs(name);
CREATE TABLE sql_file_objects (file TEXT, kind TEXT, key TEXT, PRIMARY KEY(file, kind, key)) WITHOUT ROWID;
CREATE TABLE route_sql_refs (name TEXT, kind TEXT, id INTEGER, PRIMARY KEY(name, kind, id)) WITHOUT ROWID;
"""


def _index_json(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


def _populate_index(db, key: str, fp: str, graph: dict, live_stamp: str) -> None:
    _load_section("_70_health")
    _load_section("_70_risk")
    nodes = graph["nodes"]
    db.executescript(_INDEX_SCHEMA)
    db.execute(f"PRAGMA user_version={SQLITE_IDX_SCHEMA_VERSION}")
    if nodes.get("sql_views"):
        db.execute("CREATE TABLE sql_views (key TEXT PRIMARY KEY, name TEXT, data TEXT NOT NULL) WITHOUT ROWID")
        db.execute("CREATE INDEX view_name ON sql_views(name)")
    db.execute("BEGIN")
    # Keep the query header small. Unbounded file, route and object maps live in
    # individually addressable rows. Neither source bodies nor overlay facts are copied.
    header = {k: v for k, v in graph.items() if k not in ("nodes", "analysis")}
    # This projection is capped at 200 calls. Keep it alongside the query
    # header so it round-trips without reading file rows or parser facts.
    calls = nodes.get("external_http_calls", [])
    _check_cleanroom_strings(calls, "indexed external calls")
    meta = {
        "schema_version": str(SQLITE_IDX_SCHEMA_VERSION), "tool_version": VERSION,
        "cache_version": str(LIVE_CACHE_VERSION), "key": key, "fingerprint": fp,
        "ci_sha": graph.get("hydrated_sha", ""), "live_stamp": live_stamp,
        "has_views": "1" if nodes.get("sql_views") else "0",
        "graph_json": _index_json(header),
        "external_http_calls_json": _index_json(calls),
        "health_json": _index_json(_compute_repo_health(graph)),
        "risk_rank_top200_json": _index_json(_compute_risk_rank(graph, top_n=200)),
    }
    db.executemany("INSERT INTO meta VALUES (?,?)", meta.items())
    env_vars = nodes.get("env_vars", {})
    if not _valid_env_vars(env_vars):
        raise ValueError("invalid environment references")
    db.executemany("INSERT INTO env_vars VALUES (?,?)", (
        (name, _index_json(paths)) for name, paths in env_vars.items()
    ))
    reverse = ("imported_by", "tested_by")
    db.executemany("INSERT INTO files VALUES (?,?)", (
        (name, _index_json({k: v for k, v in node.items() if k not in reverse}))
        for name, node in nodes["files"].items()
    ))
    db.executemany("INSERT INTO file_edges VALUES (?,?,?)", (
        (source, kind, target) for target, node in nodes["files"].items()
        for kind in reverse for source in node.get(kind, ())
    ))
    for i, route in enumerate(nodes["routes"]):
        file, url = route.get("file", ""), route.get("route", "")
        db.execute("INSERT INTO routes VALUES (?,?,?,?,?,?)",
                   (i, file, url, file.lower(), url.lower(), _index_json(route)))
        db.executemany("INSERT INTO route_handlers VALUES (?,?)", (
            (f, i) for f in {file, *(route.get("handler_files") or ())} if f
        ))
        refs = {(_sql_rpc_base_name(r), "rpc", i) for r in route.get("rpcs", ())}
        refs.update((r.strip().lower().rsplit(".", 1)[-1], "table", i) for r in route.get("tables", ()))
        db.executemany("INSERT INTO route_sql_refs VALUES (?,?,?)", refs)
    for kind in ("sql_tables", "sql_rpcs", "sql_views"):
        for obj_key, obj in nodes.get(kind, {}).items():
            name = _sql_rpc_base_name(obj_key) if kind == "sql_rpcs" else obj_key.lower().rsplit(".", 1)[-1]
            db.execute(f"INSERT INTO {kind} VALUES (?,?,?)", (obj_key, name, _index_json(obj)))
            files = {obj.get("file"), *(obj.get("sql_files") or ())}
            if kind == "sql_rpcs":
                files.update(obj.get("touched_files") or ())
                files.update(obj.get("grant_files") or ())
            db.executemany("INSERT INTO sql_file_objects VALUES (?,?,?)", (
                (f, kind, obj_key) for f in files if f
            ))
            if kind == "sql_tables" and obj.get("dialect") == "sqlite":
                db.executemany("INSERT INTO sql_file_objects VALUES (?,?,?)", (
                    (f, "sqlite_caller", obj_key) for f in {c.get("file") for c in obj.get("route_callers", ())} if f
                ))
    db.commit()


def _save_sqlite_index(graph: dict, fp: str, root: Path) -> Path | None:
    if (sqlite3 is None or graph.get("incomplete") or graph.get("sparse")
            or graph.get("stats", {}).get("ts_parser") == "partial-regex-fallback"):
        return None
    key = _index_key(graph, fp)
    name = f"graph-idx-{key}.sqlite"
    if not SQLITE_CACHE_FILE_RE.fullmatch(name):
        return None
    directories = _candidate_cache_dirs()
    for directory in directories:
        dfd = _open_verified_private_dir_safe(directory, create=True)
        if dfd is None:
            continue
        tmp = f".{name}.{uuid.uuid4().hex}.tmp"
        fd = -1
        try:
            if stat.S_IMODE(os.fstat(dfd).st_mode) != 0o700:
                continue
            try:
                current = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if not _private_index_file(current):
                    return None
            fd = os.open(tmp, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
            os.fchmod(fd, 0o600)
            db = sqlite3.connect(_index_uri(directory, dfd, tmp, "mode=rw"), uri=True, timeout=0)
            try:
                page_size = db.execute("PRAGMA page_size").fetchone()[0]
                db.execute(f"PRAGMA max_page_count={max(1, SQLITE_CACHE_MAX_BYTES // page_size)}")
                _populate_index(db, key, fp, graph, _live_graph_stamp(dfd, root))
            finally:
                db.close()
            st = os.fstat(fd)
            live_st = _live_graph_stat(dfd, root) if key.startswith("live-") else None
            pair_bytes = st.st_size + (live_st.st_size if live_st is not None else 0)
            if (not _private_index_file(st) or not 0 < st.st_size <= SQLITE_CACHE_MAX_BYTES
                    or pair_bytes > TOTAL_CACHE_MAX_BYTES
                    or not os.path.samestat(st, os.stat(tmp, dir_fd=dfd, follow_symlinks=False))):
                return None
            os.fsync(fd)
            os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
            _sweep_sqlite_indexes(directories, st)
            _enforce_total_cache_cap(directories, keep_stats=(st, live_st))
            return directory / name
        except _INDEX_ERRORS:
            return None
        finally:
            if fd >= 0:
                os.close(fd)
                try:
                    os.unlink(tmp, dir_fd=dfd)
                except OSError:
                    pass
            os.close(dfd)
    return None


# --- END DEFER ---
class _IndexedRecords(Mapping):
    """A lazy file or SQL-object map with query-local row reuse."""

    def __init__(self, db, table: str):
        if table not in ("files", "sql_tables", "sql_rpcs", "sql_views"):
            raise ValueError("unexpected object table")
        self.db = db
        self.table = table
        self.cache: dict[str, dict] = {}

    def __len__(self):
        return self.db.execute(f"SELECT count(*) FROM {self.table}").fetchone()[0]

    def __iter__(self):
        return (key for key, in self.db.execute(f"SELECT key FROM {self.table} ORDER BY key"))

    def __getitem__(self, key):
        if key not in self.cache:
            result = self.db.execute(f"SELECT data FROM {self.table} WHERE key=?", (key,)).fetchone()
            if result is None:
                raise KeyError(key)
            row = json.loads(result[0])
            if not isinstance(row, dict):
                raise ValueError("malformed indexed record")
            if self.table == "files":
                for kind, source in self.db.execute(
                    "SELECT kind,src FROM file_edges WHERE dst=? ORDER BY kind,src", (key,)
                ):
                    row.setdefault(kind, []).append(source)
            self.cache[key] = row
        return self.cache[key]

    def by_name(self, name: str):
        return [(key, self[key]) for key, in self.db.execute(
            f"SELECT key FROM {self.table} WHERE name=? ORDER BY key", (name,),
        )]

    def for_file(self, path: str, kind: str | None = None):
        return [key for key, in self.db.execute(
            "SELECT key FROM sql_file_objects WHERE file=? AND kind=? ORDER BY key", (path, kind or self.table),
        )]

    def matching_paths(self, text: str):
        return [key for key, in self.db.execute(
            "SELECT key FROM files WHERE instr(key,?)>0 ORDER BY key LIMIT 10", (text,),
        )]


class _IndexedRoutes:
    """Return only candidate routes in their original graph order."""

    def __init__(self, db):
        self.db = db

    def _select(self, condition: str, params=()):
        return [json.loads(data) for data, in self.db.execute(
            "SELECT data FROM routes WHERE " + condition + " ORDER BY id", params,
        )]

    def __iter__(self):
        return iter(self._select("1"))

    def matching(self, q, norm):
        return self._select("url IN (?,?) OR file=?", (q, "/" + norm.lstrip("/"), norm))

    def by_url(self, url):
        return self._select("url=?", (url,))

    def for_files(self, paths, *, handlers=False):
        paths = sorted(set(paths))
        if not paths:
            return []
        if len(paths) > 800:
            selected = set(paths)
            return [r for r in self if r.get("file") in selected or
                    (handlers and selected.intersection(r.get("handler_files") or ()))]
        clause = "file IN (" + ",".join("?" for _ in paths) + ")"
        if handlers:
            clause = f"id IN (SELECT id FROM route_handlers WHERE {clause})"
        return self._select(clause, paths)

    def blast(self, url: str, file: str, short: str):
        return self._select(
            "url_lower=? OR file_lower=? OR id IN (SELECT id FROM route_sql_refs WHERE name=?)",
            (url, file, short),
        )


def _indexed_graph(db, key: str, fp: str, cmd: str, head_sha: str | None, live_stamp: str) -> dict:
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA query_only=ON")
    if db.execute("PRAGMA user_version").fetchone()[0] != SQLITE_IDX_SCHEMA_VERSION:
        raise ValueError("incompatible index")
    meta = dict(db.execute("SELECT key,value FROM meta"))
    if (meta["schema_version"] != str(SQLITE_IDX_SCHEMA_VERSION) or meta["tool_version"] != VERSION
            or meta["cache_version"] != str(LIVE_CACHE_VERSION) or meta["key"] != key or meta["fingerprint"] != fp):
        raise ValueError("stale index")
    if key.startswith("live-") and meta["live_stamp"] != live_stamp:
        raise ValueError("modified source graph")
    graph = json.loads(meta["graph_json"])
    # Compare complete SHAs, never just the abbreviated filename. Sidecar
    # mtimes are for eviction only and may have whole-second resolution.
    ci_sha = head_sha if key.startswith("ci-") else graph.get("hydrated_base_sha", "")
    if meta["ci_sha"] != ci_sha or graph.get("hydrated_sha", "") != ci_sha:
        raise ValueError("mismatched CI artifact")
    if graph.get("hydrated_from_ci") and graph["git_head"] != head_sha:
        raise ValueError("mismatched checkout")
    if (graph["schema_version"] != GRAPH_SCHEMA_VERSION or graph["incomplete"]
            or _index_key(graph, fp) != key or not _tool_version_compatible(graph["tool_version"])):
        raise ValueError("mismatched graph")
    if cmd == "health":
        graph["_health"] = json.loads(meta["health_json"])
        if graph["_health"]["repo"] != graph["repo"] or "auth" not in graph["_health"]:
            raise ValueError("invalid health")
    if cmd == "risk-rank":
        graph["_risk"] = json.loads(meta["risk_rank_top200_json"])
        if graph["_risk"]["repo"] != graph["repo"] or not isinstance(graph["_risk"]["top"], list):
            raise ValueError("invalid rank")
    graph["nodes"] = {table: _IndexedRecords(db, table) for table in ("files", "sql_tables", "sql_rpcs")}
    if meta["has_views"] == "1":
        graph["nodes"]["sql_views"] = _IndexedRecords(db, "sql_views")
    graph["nodes"]["routes"] = _IndexedRoutes(db)
    calls = json.loads(meta["external_http_calls_json"])
    _check_cleanroom_strings(calls, "indexed external calls")
    if not isinstance(calls, list) or len(calls) > EXTERNAL_CALL_LIMIT or not all(isinstance(c, dict) for c in calls):
        raise ValueError("invalid external calls")
    graph["nodes"]["external_http_calls"] = calls
    if cmd == "env-audit":
        env_vars = {name: json.loads(paths) for name, paths in db.execute("SELECT name,callers FROM env_vars")}
        if not _valid_env_vars(env_vars):
            raise ValueError("invalid environment references")
        graph["nodes"]["env_vars"] = env_vars
    return graph


def _run_indexed_query(cmd, args, root: Path, state: _GitState, fp: str, diff_files) -> int | None:
    """Use the same query engines. A miss or bad index returns to authoritative JSON."""
    if sqlite3 is None:
        return None
    keys = tuple(_index_candidates(root, state, fp))
    directories = _candidate_cache_dirs()
    for directory in directories:
        dfd = _open_verified_private_dir_safe(directory, create=False)
        if dfd is None:
            continue
        try:
            if stat.S_IMODE(os.fstat(dfd).st_mode) != 0o700:
                continue
            for key in keys:
                name = f"graph-idx-{key}.sqlite"
                fd = -1
                db = None
                try:
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
                    st = os.fstat(fd)
                    if (not _private_index_file(st) or not 0 < st.st_size <= SQLITE_CACHE_MAX_BYTES
                            or time.time() - st.st_mtime > SQLITE_CACHE_TTL_S):
                        continue
                    uri = _index_uri(directory, dfd, name, "mode=ro&immutable=1")
                    db = sqlite3.connect(uri, uri=True, timeout=0)
                    st = os.fstat(fd)
                    if (not _private_index_file(st)
                            or not os.path.samestat(st, os.stat(name, dir_fd=dfd, follow_symlinks=False))):
                        continue
                    graph = _indexed_graph(db, key, fp, cmd, state.head_sha, _live_graph_stamp(dfd, root))
                    try:
                        os.utime(fd, None)
                    except OSError:
                        pass
                    _sweep_sqlite_indexes(directories, st)
                    return _run_graph_query(cmd, args, root, graph, True, diff_files)
                except _INDEX_ERRORS:
                    continue
                finally:
                    if db is not None:
                        db.close()
                    if fd >= 0:
                        os.close(fd)
        finally:
            os.close(dfd)
    _sweep_sqlite_indexes(directories)
    return None
