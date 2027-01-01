# ===========================================================================
# Phase 1 & Phase 2: Bounded LRU Live Cache, Polyglot Code Graph,
# PageRank Module Hubs, Tarjan SCC Cycles, Unified repo-graph.json,
# `slice` and `blast-radius` Subcommands.
# ===========================================================================
GRAPH_SCHEMA_VERSION = 1
LIVE_CACHE_VERSION = 11

def _safe_int_env(key: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(key, "").strip()
    if not raw:
        return max(minimum, default)
    try:
        return max(minimum, int(raw))
    except ValueError:
        return max(minimum, default)


LIVE_CACHE_TTL_S = _safe_int_env("FLEET_REPO_MAP_CACHE_TTL_S", 7200, 0)
LIVE_CACHE_MAX_FILES = _safe_int_env("FLEET_REPO_MAP_CACHE_MAX_FILES", 8, 1)
LIVE_CACHE_MAX_BYTES = _safe_int_env("FLEET_REPO_MAP_CACHE_MAX_BYTES", 15 * 1024 * 1024, 1)
TOTAL_CACHE_MAX_BYTES = _safe_int_env("FLEET_REPO_MAP_TOTAL_CACHE_MAX_MB", 60, 1) * 1024 * 1024
SQLITE_CACHE_FILE_RE = re.compile(r"^graph-idx-(?:ci-[A-Za-z0-9._-]+-[0-9a-f]{12}(?:-[0-9a-f]{12})?|live-[0-9a-f]{24})\.sqlite$")
LIVE_CACHE_MAX_DECOMPRESSED = 128 * 1024 * 1024
TS_MAX_FILES = _safe_int_env("FLEET_REPO_MAP_TS_MAX_FILES", 25000, 1)
GO_MAX_FILES = _safe_int_env("FLEET_REPO_MAP_GO_MAX_FILES", 5000, 1)
PY_MAX_FILES = _safe_int_env("FLEET_REPO_MAP_PY_MAX_FILES", 15000, 1)
SOURCE_FILE_MAX_BYTES = _safe_int_env("FLEET_REPO_MAP_MAX_FILE_BYTES", 2 * 1024 * 1024, 64 * 1024)
RS_MAX_FILES = _safe_int_env("FLEET_REPO_MAP_RS_MAX_FILES", 5000, 1)
SWIFT_MAX_FILES = _safe_int_env("FLEET_REPO_MAP_SWIFT_MAX_FILES", 5000, 1)
TSCONFIG_MAX_FILES = _safe_int_env("FLEET_REPO_MAP_TSCONFIG_MAX_FILES", 256, 1)
WORKSPACE_PKG_MAX_FILES = _safe_int_env("FLEET_REPO_MAP_WORKSPACE_PKG_MAX_FILES", 256, 1)
GO_MOD_MAX_FILES = _safe_int_env("FLEET_REPO_MAP_GO_MOD_MAX_FILES", 128, 1)
TURSO_SCHEMA_MAX_FILES = _safe_int_env("FLEET_REPO_MAP_TURSO_SCHEMA_MAX_FILES", 256, 1)
TURSO_MIG_MAX_FILES = _safe_int_env("FLEET_REPO_MAP_TURSO_MIG_MAX_FILES", 2048, 1)
TS_BATCH_SIZE = 800


def _candidate_cache_dirs() -> list[Path]:
    override = os.environ.get("FLEET_REPO_MAP_CACHE_DIR", "").strip()
    if override:
        _check_path_cleanroom(override, "env:FLEET_REPO_MAP_CACHE_DIR")
        return [Path(override) / "fleet-repo-map"]
    dirs: list[Path] = []
    xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg:
        dirs.append(Path(xdg) / "fleet-repo-map")
    uid = os.getuid() if hasattr(os, "getuid") else 0
    tmp_dir = Path(f"/tmp/fleet-repo-map-{uid}")
    if tmp_dir not in dirs:
        dirs.append(tmp_dir)
    return dirs


def _open_dir_fd_no_symlink(target_dir: Path, *, create: bool = False, mode: int = 0o755) -> int | None:
    """Walk/create `target_dir` segment-by-segment anchored by `dir_fd` with `O_NOFOLLOW` (zero TOCTOU race)."""
    raw_str = str(target_dir)
    _check_path_cleanroom(raw_str, "dir_path")
    if ".." in target_dir.parts:
        return None
    anchored = target_dir if target_dir.is_absolute() else (Path(os.getcwd()) / target_dir)
    _check_path_cleanroom(str(anchored), "dir_path_anchored")
    if not anchored.anchor:
        return None
    o_dir = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        dfd = os.open(anchored.anchor, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return None
    try:
        for seg in anchored.parts[1:]:
            if seg in ("", "."):
                continue
            if create:
                try:
                    os.mkdir(seg, mode, dir_fd=dfd)
                except FileExistsError:
                    pass
            next_fd = os.open(seg, o_dir, dir_fd=dfd)
            os.close(dfd)
            dfd = next_fd
        return dfd
    except OSError:
        os.close(dfd)
        return None


def _open_verified_private_dir_safe(p: Path, create: bool = True) -> int | None:
    """Open private UID-owned 0700 cache dir via O_DIRECTORY|O_NOFOLLOW + fstat verification."""
    _check_path_cleanroom(str(p), "cache_dir")
    if ".." in p.parts:
        return None
    anchored = p if p.is_absolute() else (Path(os.getcwd()) / p)
    _check_path_cleanroom(str(anchored), "cache_dir_anchored")
    try:
        if os.path.lexists(anchored):
            _check_path_cleanroom(str(anchored.resolve()), "cache_dir_resolved")
    except OSError:
        pass
    dfd = _open_dir_fd_no_symlink(anchored, create=create, mode=0o700)
    if dfd is None:
        return None
    try:
        st = os.fstat(dfd)
        if not stat.S_ISDIR(st.st_mode):
            os.close(dfd)
            return None
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            os.close(dfd)
            return None
        if (st.st_mode & 0o077) != 0:
            if not create:
                os.close(dfd)
                return None
            os.fchmod(dfd, 0o700)
            st2 = os.fstat(dfd)
            if (
                not stat.S_ISDIR(st2.st_mode)
                or (hasattr(os, "getuid") and st2.st_uid != os.getuid())
                or (st2.st_mode & 0o077) != 0
            ):
                os.close(dfd)
                return None
        return dfd
    except OSError:
        try:
            os.close(dfd)
        except OSError:
            pass
        return None


LIVE_CACHE_FILE_RE = re.compile(r"^(?:(?:graph|snapshot|snap|map)-[0-9a-f]{24}|legacy-[A-Za-z0-9_-]+)\.json(?:\.gz)?$")
CI_CACHE_FILE_RE = re.compile(r"^[A-Za-z0-9._-]+-[0-9a-f]{12}\.json\.gz$")


DIRECT_DISCOVERY_EXACT = frozenset({
    ".fleet-map.json",
    "package.json", "tsconfig.json", ".codex/context-manifest.json", "docs/INDEX.md",
    "src/lib/api-route-manifest.generated.ts", "src/lib/runtime-migration-catalog.generated.ts",
    "api/openapi/openapi.yaml", "api/SCHEMA_SNAPSHOT.sql", "Cargo.toml", "designs.json",
    "vercel.json", "go.mod", "api/go.mod",
})
ROUTE_PRUNE = frozenset({
    "node_modules", ".next", ".git", "dist", "build", "__tests__", "__mocks__", "coverage", "e2e-fixtures",
})
ROUTE_CODE_EXTS = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
TS_DECLARATION_EXTS = (".d.ts", ".d.mts", ".d.cts")
ROUTE_TEST_SUFFIXES = tuple(mark + ext for mark in (".test", ".spec", ".fixture") for ext in ROUTE_CODE_EXTS)
DISCOVERY_ROOTS = (*SQL_MIGRATION_ROOT_PREFIXES, ".github/workflows/")


def _discovery_path(rel: str) -> bool:
    """Classify a Git path. A trailing slash denotes a collapsed directory."""
    clean = rel.replace("\\", "/").rstrip("/")
    if not clean:
        return False
    if _match_cleanroom(clean):
        return True
    parts = clean.split("/")
    is_dir = rel.endswith("/")
    dirs = parts if is_dir else parts[:-1]
    if any(_prune_dir(seg) for seg in dirs):
        return False
    if len(parts) == 1 and fnmatch.fnmatchcase(clean, "tsconfig*.json"):
        return True
    if clean in DIRECT_DISCOVERY_EXACT or clean.startswith(DISCOVERY_ROOTS):
        return True
    if any(clean == prefix.rstrip("/") or (is_dir and prefix.startswith(clean + "/"))
           for prefix in DISCOVERY_ROOTS):
        return True
    if any(clean.startswith(path + "/") or (is_dir and path.startswith(clean + "/"))
           for path in DIRECT_DISCOVERY_EXACT):
        return True
    if (parts[-1].startswith(".env") or clean.endswith((".log", ".tsbuildinfo"))
            or fnmatch.fnmatchcase(parts[-1], "..gitignore.*.replaced")
            or any(seg in {".vercel", ".supabase", ".playwright-mcp", ".claude"} for seg in dirs)):
        return False
    if parts[0] not in ("src", "app", "lib", "pages", "web", "apps"):
        return False
    if parts[0] in ("web", "apps") and len(parts) >= 3 and parts[2] not in ("src", "app", "lib", "pages", "vercel.json") and not fnmatch.fnmatchcase(parts[2], "tsconfig*.json"):
        return False
    return not any(seg in ROUTE_PRUNE for seg in dirs)


def _status_records(raw: bytes):
    """Porcelain -z has an extra, unprefixed OLD path after a rename/copy."""
    tokens = iter(raw.split(b"\0"))
    for entry in tokens:
        if not entry:
            continue
        if len(entry) < 4 or entry[2:3] != b" ":
            raise ValueError("malformed git status")
        xy = entry[:2].decode("ascii")
        old = None
        if "R" in xy or "C" in xy:
            old = os.fsdecode(next(tokens, b""))
            if not old:
                raise ValueError("missing rename source")
        yield xy, os.fsdecode(entry[3:]), old


class _GitState:
    """One immutable index/status snapshot per call. Resolve the merge base only on a CI miss."""

    def __init__(self, root: Path, info: _GitInfo, ls_files: bytes, status_z: bytes):
        self.root = root
        self.info = info
        self.head_sha = info.head_sha
        self.ls_files = ls_files
        self.status_z = status_z
        self.route_digest: bytes | None = b""  # Empty until scanned, None on unsafe input.
        self.changes = []
        self.ignored = []
        for xy, rel, old in _status_records(status_z):
            if xy == "!!":
                self.ignored.append(rel)
            else:
                self.changes.append((xy, rel, old))
        self._merge_base: str | None = None
        self._looked_up_base = False

    @property
    def merge_base_main(self) -> str | None:
        if not self._looked_up_base:
            self._looked_up_base = True
            refs = ("origin/main", "main") if self.info.origin_main else ("main",)
            for ref in refs:
                try:
                    r = subprocess.run(
                        _git_cmd(self.root, ["merge-base", "HEAD", ref]), env=_sanitized_git_env(),
                        capture_output=True, timeout=10,
                    )
                except (OSError, subprocess.TimeoutExpired):
                    return None
                if r.returncode == 0 and re.fullmatch(rb"[0-9a-f]{40}", r.stdout.strip()):
                    self._merge_base = r.stdout.strip().decode("ascii")
                    break
        return self._merge_base


def _collect_git_state(
    root_res: Path, info: _GitInfo | None = None, *, scan_routes: bool = False,
) -> _GitState | None:
    """Share HEAD, index, porcelain and ignored entries between all cache decisions."""
    env = _sanitized_git_env()

    def read(args: list[str]) -> bytes:
        return subprocess.run(_git_cmd(root_res, args), env=env, capture_output=True, timeout=15,
                              check=True).stdout

    try:
        if info is None:
            # Library callers may not have the CLI's already validated checkout metadata.
            info = _parse_git_info(root_res, os.fsdecode(read(_git_info_args())))
            info.sparse = bool(info.sparse_path and os.path.lexists(info.sparse_path))
        # --ignored=matching collapses ignored trees while preserving individual paths
        # matched within tracked directories. Never feed !! records to diff-impact.
        status_args = ["-c", "core.trustctime=true", "status", "--porcelain=v1", "-z", "-uall", "--ignored=matching"]
        snapshot = None

        def read_checkout():
            nonlocal snapshot
            try:
                # Keep Git operations ordered. Status can refresh the index.
                status = read(status_args)
                snapshot = _GitState(root_res, info, read(["ls-files", "-v", "-s", "-z"]), status)
            except (OSError, subprocess.SubprocessError, ValueError):
                return  # A failed Git operation disables both caches.

        # The route tree does not depend on Git. Perform all path checks on
        # the calling thread and drain Git's pipes while the tree is scanned.
        if not scan_routes:
            read_checkout()
            return snapshot
        import threading
        worker = threading.Thread(target=read_checkout)
        try:
            worker.start()
        except RuntimeError:  # Resource-constrained hosts can still scan serially.
            read_checkout()
            route_digest = _route_discovery_digest(root_res)
        else:
            try:
                route_digest = _route_discovery_digest(root_res)
            finally:
                worker.join()
        if snapshot is not None:
            snapshot.route_digest = route_digest
        return snapshot
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def _has_gitignored_discovery_files(root_res: Path, state: _GitState | None = None) -> bool:
    if state is not None:
        return any(_discovery_path(rel) for rel in state.ignored)
    try:
        # --directory can collapse a non-ignored parent containing only local
        # clutter (e.g. supabase/.temp) into the migration parent itself.
        r = subprocess.run(
            _git_cmd(root_res, ["-c", "core.trustctime=true", "status", "--porcelain=v1", "-z", "-uall", "--ignored=matching"]),
            capture_output=True, env=_sanitized_git_env(), timeout=15,
        )
        return r.returncode != 0 or any(
            _discovery_path(rel) for xy, rel, _ in _status_records(r.stdout) if xy == "!!"
        )
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return True


def _fingerprint_migrations(root: Path, digest) -> bool:
    """Validate before filtering extensions, including ignored non-SQL symlinks."""
    for prefix in SQL_MIGRATION_ROOT_PREFIXES:
        cur = root
        try:
            for seg in prefix.rstrip("/").split("/"):
                cur /= seg
                mode = cur.lstat().st_mode
                if stat.S_ISLNK(mode):
                    return False
        except (FileNotFoundError, NotADirectoryError):
            continue
        if not stat.S_ISDIR(mode):
            return False
        stack = [(os.fspath(cur), prefix)]
        while stack:
            directory, rel_dir = stack.pop()
            with os.scandir(directory) as it:
                entries = sorted(it, key=lambda ent: ent.name)
            for ent in entries:
                if ent.is_symlink() or _match_cleanroom(ent.name):
                    return False
                rel = rel_dir + ent.name
                if ent.is_dir(follow_symlinks=False):
                    stack.append((ent.path, rel + "/"))
                elif ent.name.lower().endswith(".sql"):
                    if not ent.is_file(follow_symlinks=False):
                        return False
                    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                    fd = os.open(ent.path, flags)
                    try:
                        st = os.fstat(fd)
                    finally:
                        os.close(fd)
                    if not stat.S_ISREG(st.st_mode):
                        return False
                    digest.update(os.fsencode(
                        f"sql:{rel}:{st.st_mode}:{st.st_uid}:{st.st_gid}:{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}\n"
                    ))
    return True


def _fingerprint_route_tree(root: Path, prefix: str, digest) -> bool:
    """Use one pinned parent for all metadata checks on its children."""
    stack = [(os.fspath(root), prefix)]
    while stack:
        directory, rel_dir = stack.pop()
        dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            with os.scandir(dfd) as it:
                entries = sorted(it, key=lambda ent: ent.name)
            for ent in entries:
                # Even filtered files and pruned directories must pass this check.
                if ent.is_symlink():
                    return False
                name = ent.name
                if _match_cleanroom(name):
                    continue
                rel = f"{rel_dir}/{name}".replace("\\", "/")
                if ent.is_dir(follow_symlinks=False):
                    if name not in ROUTE_PRUNE and not ARCHIVE_SNAPSHOT_DIR_RE.fullmatch(name):
                        stack.append((os.path.join(directory, name), rel))
                    continue
                if not fnmatch.fnmatchcase(name, "tsconfig*.json") and (
                    not name.endswith(ROUTE_CODE_EXTS) or name.endswith(ROUTE_TEST_SUFFIXES)
                ):
                    continue
                st = ent.stat(follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode) or not os.access(name, os.R_OK, dir_fd=dfd, follow_symlinks=False):
                    return False
                digest.update(os.fsencode(
                    f"rt:{rel}:{st.st_mode}:{st.st_uid}:{st.st_gid}:{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}\n"
                ))
        finally:
            os.close(dfd)
    return True


def _route_discovery_digest(root_res: Path) -> bytes | None:
    """Fingerprint every route source root, failing closed on links and read errors."""
    h = hashlib.sha256()
    try:
        fp_route_roots: list[str] = ["src", "app", "lib", "pages"]
        for mroot in ("web", "apps"):
            mp = root_res / mroot
            try:
                mst = os.lstat(str(mp))
            except FileNotFoundError:
                continue
            except OSError:
                return None
            if stat.S_ISLNK(mst.st_mode):
                return None
            if not stat.S_ISDIR(mst.st_mode):
                continue
            try:
                sub_names = sorted(os.listdir(mp))
            except OSError:
                return None
            for sname in sub_names:
                sp_sub = mp / sname
                try:
                    sst = os.lstat(str(sp_sub))
                except OSError:
                    return None
                if stat.S_ISLNK(sst.st_mode):
                    return None
                if (sname in ROUTE_PRUNE or sname.startswith(".") or _match_cleanroom(sname)
                        or ARCHIVE_SNAPSHOT_DIR_RE.fullmatch(sname)):
                    continue
                if not stat.S_ISDIR(sst.st_mode):
                    continue
                for leaf in ("src", "app", "lib", "pages"):
                    if os.path.lexists(sp_sub / leaf):
                        fp_route_roots.append(f"{mroot}/{sname}/{leaf}")
        for rname in fp_route_roots:
            rb = root_res / rname
            try:
                rst = os.lstat(str(rb))
            except FileNotFoundError:
                continue
            except OSError:
                return None
            if stat.S_ISLNK(rst.st_mode) or not stat.S_ISDIR(rst.st_mode):
                return None
            if not _fingerprint_route_tree(rb, rname, h):
                return None
        return h.digest()
    except (OSError, NotImplementedError):
        return None


def _resolve_ts_runtime_trusted(root_res: Path | None = None) -> tuple[str, str] | None:
    """Resolve (canonical_node_bin, canonical_typescript_js) ONLY from trusted tool dirs."""
    node_bin = shutil.which("node")
    if not node_bin:
        return None
    try:
        real_node = Path(node_bin).resolve(strict=True)
        if _match_cleanroom(str(real_node)):
            _refuse(f"node runtime resolves to clean-room path: {real_node}")
        if root_res is not None:
            try:
                real_node.relative_to(root_res)
                return None
            except ValueError:
                pass
        if not stat.S_ISREG(os.stat(real_node).st_mode):
            return None
        node_bin = str(real_node)
    except (OSError, RuntimeError):
        return None

    candidates: list[Path] = []
    env_nm = os.environ.get("FLEET_CI_TOOLS_NODE_MODULES", "").strip()
    if env_nm:
        _check_path_cleanroom(env_nm, "env:FLEET_CI_TOOLS_NODE_MODULES")
        candidates.append(Path(env_nm))
    candidates.append(Path("/opt/fleet-ci-tools/node_modules"))
    try:
        candidates.append(Path.home() / ".local" / "lib" / "fleet-ci-tools" / "node_modules")
    except (RuntimeError, KeyError, OSError):
        pass
    candidates.append(Path(__file__).resolve().parent.parent / "node_modules")
    for base in candidates:
        ts_js = base / "typescript" / "lib" / "typescript.js"
        try:
            st_b = os.lstat(base)
            if not stat.S_ISDIR(st_b.st_mode):
                continue
            real_ts = ts_js.resolve(strict=True)
            if _match_cleanroom(str(real_ts)):
                _refuse(f"typescript runtime resolves to clean-room path: {real_ts}")
            if root_res is not None:
                try:
                    real_ts.relative_to(root_res)
                    continue
                except ValueError:
                    pass
            if not stat.S_ISREG(os.stat(real_ts).st_mode):
                continue
            return node_bin, str(real_ts)
        except (OSError, RuntimeError):
            continue
    return None


def _compute_live_fingerprint(
    root_res: Path, kind: str, mode: str, target_rel: str, state: _GitState | None = None,
) -> str | None:
    """Fingerprint one checkout, including discovery inputs outside the index."""
    h = hashlib.sha256()
    env_cfg = os.environ.get('FLEET_CI_TOOLS_NODE_MODULES', '')
    h.update(os.fsencode(f"v{VERSION}|c{LIVE_CACHE_VERSION}|g{GRAPH_SCHEMA_VERSION}|{kind}|{mode}|{target_rel}|{root_res}|{env_cfg}\n"))
    h.update(b"swift_type_edges_v292|py_auth_helpers_v294\n")
    h.update(
        f"caps:{TS_MAX_FILES}:{GO_MAX_FILES}:{PY_MAX_FILES}:{RS_MAX_FILES}:{SWIFT_MAX_FILES}:"
        f"{TSCONFIG_MAX_FILES}:{WORKSPACE_PKG_MAX_FILES}:{GO_MOD_MAX_FILES}:"
        f"{TURSO_SCHEMA_MAX_FILES}:{TURSO_MIG_MAX_FILES}:{SOURCE_FILE_MAX_BYTES}\n".encode("utf-8")
    )
    rt = _resolve_ts_runtime_trusted(root_res)
    if rt:
        try:
            st_ts = os.stat(rt[1])
            h.update(os.fsencode(f"tsrt:{rt[0]}:{rt[1]}:{st_ts.st_size}:{st_ts.st_mtime_ns}\n"))
        except OSError:
            h.update(b"tsrt:err\n")
    else:
        h.update(b"tsrt:none\n")
    for tool_name in ("route-auth-map", "sql-rpc-map"):
        tp = _find_sibling_tool(tool_name)
        if tp:
            try:
                st = os.stat(tp)
                h.update(os.fsencode(f"tool:{tool_name}:{st.st_size}:{st.st_mtime_ns}\n"))
            except OSError:
                pass
    state = state or _collect_git_state(root_res)
    if state is None:
        return None
    try:
        git_top = state.info.top
        h.update(os.fsencode(f"head:{state.head_sha}\nsparse:{state.info.sparse}\norigin:{state.info.origin}\n"))
        sp_path = state.info.sparse_path
        if state.info.sparse and sp_path and sp_path.exists():
            _check_path_cleanroom(str(sp_path), "git:sparse-checkout")
            if sp_path.is_symlink():
                return None
            h.update(b"sparsefile:" + sp_path.read_bytes() + b"\n")
        if b" 120000 " in state.ls_files:
            # A tracked link can change destination without a status change.
            return None
        h.update(state.ls_files)
        for rel in state.ignored:
            if _discovery_path(rel):
                h.update(b"ignored:" + os.fsencode(rel) + b"\0")
        for xy, rel, old in state.changes:
            if xy == "??" and _match_cleanroom(rel):
                return None
            if old:
                _passive_tracked_path(git_top, old)
            if _passive_tracked_path(git_top, rel):
                continue
            h.update(os.fsencode(f"st:{xy}:{rel}\0{old or ''}\0"))
            p, err = _check_contained_path(git_top, rel, allow_missing=True, allow_edge_whitespace=True)
            if err or p is None:
                return None
            try:
                lst = os.lstat(p)
                if stat.S_ISLNK(lst.st_mode):
                    return None
                h.update(os.fsencode(
                    f"stat:{lst.st_mode}:{lst.st_uid}:{lst.st_gid}:{lst.st_size}:{lst.st_mtime_ns}:{lst.st_ctime_ns}:{lst.st_ino}\n"
                ))
            except FileNotFoundError:
                h.update(b"stat:missing\n")
        if not _fingerprint_migrations(root_res, h):
            return None
        # Route-discovery clean-room & readability parity with `route-auth-map`
        # whenever the live cache entry involves route discovery (`graph` or `full` map mode).
        if kind == "graph" or mode == "full":
            routes = state.route_digest
            if routes == b"":
                routes = _route_discovery_digest(root_res)
            if routes is None:
                return None
            h.update(b"routes:" + routes)
        # Direct fixed config/manifest/schema paths read outside git ls-files (ancestor-checked!).
        # Any symlinked/unreadable ancestor or target (e.g. ignored `tsconfig.json -> cleanroom`)
        # returns None so fresh execution runs `_check_contained_path` and exits 2!
        dyn_direct = sorted(DIRECT_DISCOVERY_EXACT | {f.name for f in root_res.glob("tsconfig*.json") if not _match_cleanroom(f.name)})
        # Include workspace (web|apps)/*/vercel.json and top-level .github/workflows/*.{yml,yaml}
        # with ancestor lstat + readability + ctime_ns checks so chmod 000 / timestamp-preserving swaps
        # never serve stale cron_callers from live cache.
        for mroot in ("web", "apps"):
            mp = root_res / mroot
            try:
                mst = os.lstat(mp)
            except FileNotFoundError:
                continue
            except OSError:
                return None
            if stat.S_ISLNK(mst.st_mode):
                return None
            if not stat.S_ISDIR(mst.st_mode):
                continue
            try:
                m_subs = sorted(os.listdir(mp))
            except OSError:
                return None
            for sname in m_subs:
                if sname.startswith(".") or _prune_dir(sname) or _match_cleanroom(sname):
                    continue
                if (mp / sname).is_symlink():
                    return None
                dyn_direct.extend(f.relative_to(root_res).as_posix() for f in (mp / sname).glob("tsconfig*.json")
                                  if not _match_cleanroom(f.name))
                if os.path.lexists(mp / sname / "vercel.json"):
                    dyn_direct.append(f"{mroot}/{sname}/vercel.json")
        wf_dir = root_res / ".github" / "workflows"
        wf_dir_ok = True
        cur_w = root_res
        for wseg in (".github", "workflows"):
            cur_w = cur_w / wseg
            try:
                wst = os.lstat(cur_w)
            except FileNotFoundError:
                wf_dir_ok = False
                break
            except OSError:
                return None
            if stat.S_ISLNK(wst.st_mode):
                return None
            if not stat.S_ISDIR(wst.st_mode):
                wf_dir_ok = False
                break
        if wf_dir_ok:
            try:
                wf_names = sorted(os.listdir(wf_dir))
            except OSError:
                return None
            for wfn in wf_names:
                if wfn.endswith((".yml", ".yaml")) and not _match_cleanroom(wfn):
                    dyn_direct.append(f".github/workflows/{wfn}")

        for drel in dyn_direct:
            cur = root_res
            reached = True
            last_st = None
            for seg in Path(drel).parts:
                cur = cur / seg
                try:
                    last_st = os.lstat(str(cur))
                except FileNotFoundError:
                    reached = False
                    break
                except OSError as exc:
                    if exc.errno == errno.ENOTDIR:
                        reached = False
                        break
                    return None
                if stat.S_ISLNK(last_st.st_mode):
                    return None
            if not reached or last_st is None:
                h.update(os.fsencode(f"dp:{drel}:absent\n"))
                continue
            if not stat.S_ISREG(last_st.st_mode) or not os.access(str(cur), os.R_OK):
                return None
            h.update(
                os.fsencode(f"dp:{drel}:{last_st.st_mode}:{last_st.st_uid}:{last_st.st_gid}:{last_st.st_size}:{last_st.st_mtime_ns}:{last_st.st_ctime_ns}\n")
            )
        # Nested monorepo root parity: when `root_res` lacks its own `.git` (`git_top != root_res`),
        # `_walk_repo_files` uses filesystem traversal rather than `git ls-files`, so walk `root_res`
        # directly checking every symlink BEFORE skipping directories or files!
        if git_top != root_res or not (root_res / ".git").exists():
            nstack: list[Path] = [root_res]
            while nstack:
                cur_d = nstack.pop()
                try:
                    with os.scandir(cur_d) as it:
                        ents = sorted(it, key=lambda e: e.name)
                except OSError:
                    return None
                for ent in ents:
                    try:
                        if ent.is_symlink():
                            return None
                        is_d = ent.is_dir(follow_symlinks=False)
                    except OSError:
                        return None
                    ep = Path(ent.path)
                    rel_e = str(ep.relative_to(root_res)).replace("\\", "/")
                    if is_d:
                        if _prune_dir(ent.name):
                            continue
                        if _match_cleanroom(rel_e):
                            continue
                        nstack.append(ep)
                        continue
                    if _match_cleanroom(rel_e):
                        continue
                    try:
                        fst = ent.stat(follow_symlinks=False)
                    except OSError:
                        return None
                    if not stat.S_ISREG(fst.st_mode) or not os.access(ent.path, os.R_OK):
                        return None
                    h.update(
                        os.fsencode(f"nf:{rel_e}:{fst.st_mode}:{fst.st_uid}:{fst.st_gid}:{fst.st_size}:{fst.st_mtime_ns}:{fst.st_ctime_ns}\n")
                    )
        return h.hexdigest()
    except (OSError, NotImplementedError, subprocess.TimeoutExpired):
        return None


def _safe_repo_token(name: str) -> str | None:
    if not name or not re.fullmatch(r"[A-Za-z0-9._-]+", name):
        return None
    if _match_cleanroom(name):
        _refuse(f"clean-room refusal for repository {name!r}")
    return name


def _ci_cache_filename(repo_name: str, head_sha: str) -> str | None:
    rn = _safe_repo_token(repo_name)
    if not rn or not re.fullmatch(r"[0-9a-fA-F]{7,40}", head_sha):
        return None
    return f"{rn}-{head_sha[:12].lower()}.json.gz"


_ENV_KEY = re.compile(r"[A-Z][A-Z0-9_]{2,}")


def _valid_env_vars(items: object) -> bool:
    """Hydrated rows must be names and source paths only, even on a cache hit."""
    _check_cleanroom_strings(items, "environment references")
    return isinstance(items, dict) and all(
        isinstance(name, str) and _ENV_KEY.fullmatch(name)
        and isinstance(paths, list) and paths and all(
            isinstance(path, str) and _validate_rel_spec(path) == path
            and path.endswith((*ROUTE_CODE_EXTS, ".astro", ".go", ".py", ".rs", ".swift", ".ps1"))
            for path in paths
        ) for name, paths in items.items()
    )


def _check_external_nodes(graph: dict) -> bool:
    """CI, live and delta graphs all cross the same decoded-data boundary."""
    nodes = graph.get("nodes")
    facts = graph.get("analysis")
    _check_cleanroom_strings(graph.get("repo"), "repository")
    if isinstance(nodes, dict):
        _check_cleanroom_strings(nodes.get("external_http_calls"), "external calls")
    if isinstance(facts, dict):
        _check_cleanroom_strings(facts.get("supabase_clients"), "Supabase clients")
    return not isinstance(nodes, dict) or _valid_env_vars(nodes.get("env_vars", {}))


def _tool_version_compatible(
    graph_ver: object,
    cur_ver: str = VERSION,
    *,
    allow_prev_minor: bool = False,
    allow_same_schema_older_minor: bool = False,
) -> bool:
    """Keep local hydration patch-compatible. Fleet inventory can span a rollout."""
    if not isinstance(graph_ver, str) or graph_ver != graph_ver.strip():
        return False
    g_parts = graph_ver.split(".")
    c_parts = cur_ver.strip().split(".")
    if len(g_parts) != 3 or len(c_parts) != 3:
        return graph_ver == cur_ver
    if not all(p.isascii() and p.isdigit() for p in g_parts) or not all(p.isascii() and p.isdigit() for p in c_parts):
        return False
    if g_parts[0] != c_parts[0] or len(g_parts[1]) > 9 or len(c_parts[1]) > 9:
        return False
    gm, cm = int(g_parts[1]), int(c_parts[1])
    if allow_same_schema_older_minor and g_parts[0] == "2":
        return 3 <= gm <= cm
    if allow_prev_minor:
        return gm == cm or (cm > 0 and gm == cm - 1)
    return gm == cm


# --- DEFER: _20_json ---
import gzip
import uuid
import zlib


def _evict_cache_dir_fd(
    dfd: int,
    keep_name: str | None = None,
    max_files: int | None = None,
    max_bytes: int | None = None,
    ttl_s: int | None = None,
    owned_re: re.Pattern[str] | None = None,
) -> tuple[int, int]:
    """Enforce TTL, file count, and byte cap on a verified dir_fd; return (kept_files, kept_bytes).

    Only considers filenames matching `owned_re` (default: LIVE_CACHE_FILE_RE) so custom
    cache dirs (`FLEET_REPO_MAP_CACHE_DIR`) never touch or delete unrelated JSON files.
    """
    limit_files = LIVE_CACHE_MAX_FILES if max_files is None else max(0, max_files)
    limit_bytes = LIVE_CACHE_MAX_BYTES if max_bytes is None else max(0, max_bytes)
    eff_ttl_s = LIVE_CACHE_TTL_S if ttl_s is None else ttl_s
    eff_re = LIVE_CACHE_FILE_RE if owned_re is None else owned_re
    now = time.time()
    entries: list[tuple[float, str, int]] = []
    keep_count = 0
    keep_bytes = 0
    try:
        with os.scandir(dfd) as it:
            for ent in it:
                name = ent.name
                # Writers use .<name>.<nonce>.tmp or .<name>.<pid>.<nonce>.tmp.
                is_tmp = name.startswith(".") and name.endswith(".tmp") and any(
                    eff_re.fullmatch(name[1:].rsplit(".", parts)[0]) for parts in (2, 3)
                )
                if eff_re is LIVE_CACHE_FILE_RE and re.fullmatch(r"\.[A-Za-z0-9_-]+\.\d+\.tmp", name):
                    is_tmp = True  # legacy live writer
                is_cache = bool(eff_re.fullmatch(name))
                if not is_cache and not is_tmp:
                    continue
                try:
                    st = ent.stat(follow_symlinks=False)
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    if hasattr(os, "getuid") and st.st_uid != os.getuid():
                        continue
                except OSError:
                    continue
                if is_tmp:
                    if (now - st.st_mtime) > 300:
                        try:
                            os.unlink(name, dir_fd=dfd)
                        except OSError:
                            pass
                    continue
                if keep_name and name == keep_name:
                    keep_count += 1
                    keep_bytes += st.st_size
                    continue
                if eff_ttl_s > 0 and (now - st.st_mtime) > eff_ttl_s:
                    try:
                        os.unlink(name, dir_fd=dfd)
                    except OSError:
                        pass
                    continue
                entries.append((st.st_mtime, name, st.st_size))
        allowed_files = max(0, limit_files - keep_count)
        total_bytes = keep_bytes + sum(sz for _, _, sz in entries)
        entries.sort(key=lambda x: x[0])
        while entries and (len(entries) > allowed_files or total_bytes > limit_bytes):
            _, old_name, old_sz = entries.pop(0)
            try:
                os.unlink(old_name, dir_fd=dfd)
                total_bytes -= old_sz
            except FileNotFoundError:
                total_bytes -= old_sz
            except OSError:
                continue
        return keep_count + len(entries), total_bytes
    except OSError:
        return keep_count + len(entries), keep_bytes + sum(sz for _, _, sz in entries)


def _live_cache_load(root_res: Path, kind: str, mode: str, target_rel: str, fp: str) -> dict | None:
    key = hashlib.sha256(os.fsencode(f"{root_res}|{kind}|{mode}|{target_rel}")).hexdigest()[:24]
    fname = f"{kind}-{key}.json.gz"
    for cdir in _candidate_cache_dirs():
        dfd = _open_verified_private_dir_safe(cdir, create=False)
        if dfd is None:
            continue
        try:
            fd = -1
            try:
                fd = os.open(
                    fname,
                    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
                    dir_fd=dfd,
                )
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    continue
                if hasattr(os, "getuid") and st.st_uid != os.getuid():
                    continue
                if LIVE_CACHE_TTL_S > 0 and (time.time() - st.st_mtime) > LIVE_CACHE_TTL_S:
                    continue
                if st.st_size > LIVE_CACHE_MAX_BYTES:
                    continue
                with os.fdopen(fd, "rb") as fh:
                    fd = -1
                    with gzip.GzipFile(fileobj=fh, mode="rb") as gzf:
                        # The envelope puts the fingerprint before the graph.
                        # Reject a stale entry without decoding thousands of file nodes.
                        prefix = gzf.read(160)
                        match = re.search(rb'"_fingerprint":"([0-9a-f]{64})"', prefix)
                        if match and match[1].decode("ascii") != fp:
                            continue
                        raw = prefix + gzf.read(LIVE_CACHE_MAX_DECOMPRESSED + 1 - len(prefix))
                if len(raw) > LIVE_CACHE_MAX_DECOMPRESSED:
                    continue
                data = _decode_graph_json(raw)
            except (
                OSError,
                EOFError,
                gzip.BadGzipFile,
                zlib.error,
                UnicodeDecodeError,
                json.JSONDecodeError,
                ValueError,
            ):
                continue
            finally:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            if not isinstance(data, dict):
                continue
            if (
                data.get("_cache_version") != LIVE_CACHE_VERSION
                or data.get("_fingerprint") != fp
                or data.get("_root") != str(root_res)
                or data.get("_kind") != kind
            ):
                continue
            try:
                # Repeated JSON reads within a minute should not invalidate a
                # sidecar tied to this file's mtime. Keep short TTLs sliding.
                if LIVE_CACHE_TTL_S < 120 or time.time() - st.st_mtime >= 60:
                    os.utime(fname, None, dir_fd=dfd, follow_symlinks=False)
            except OSError:
                pass
            payload = data.get("payload")
            if kind == "graph" and isinstance(payload, dict):
                record = payload.get("_ci_delta", payload)
                if isinstance(record, dict) and not _check_external_nodes(record):
                    continue
            if kind == "graph" and isinstance(payload, dict) and "_ci_delta" in payload:
                _load_section("_50_overlay_inc")
                return _replay_cached_overlay(payload)
            return payload
        finally:
            os.close(dfd)
    return None


def _evict_cache_family(
    dfd: int, directories: list[Path], name: str, max_files: int, max_bytes: int, ttl_s: int, owned_re,
) -> None:
    """Apply a shared budget across the active directory and distinct fallbacks."""
    def trim(fd, keep):
        nonlocal max_files, max_bytes
        count, size = _evict_cache_dir_fd(fd, keep_name=keep, max_files=max_files, max_bytes=max_bytes,
                                          ttl_s=ttl_s, owned_re=owned_re)
        max_files = max(0, max_files - count)
        max_bytes = max(0, max_bytes - size)

    trim(dfd, name)
    current = os.fstat(dfd)
    seen = {(current.st_dev, current.st_ino)}
    for path in directories:
        other = _open_verified_private_dir_safe(path, create=False)
        if other is None:
            continue
        try:
            st = os.fstat(other)
            identity = (st.st_dev, st.st_ino)
            if identity not in seen:
                seen.add(identity)
                trim(other, None)
        finally:
            os.close(other)


def _enforce_total_cache_cap(
    directories: list[Path],
    keep_stats=None,
    max_bytes: int | None = None,
) -> tuple[int, int]:
    """Enforce one unified byte ceiling across both gzipped JSON caches and SQLite sidecars."""
    limit = TOTAL_CACHE_MAX_BYTES if max_bytes is None else max(0, max_bytes)
    pinned = [s for s in (keep_stats or ()) if s is not None]
    opened: list[int] = []
    seen: set[tuple[int, int]] = set()
    entries: list[tuple[bool, int, str, int, os.stat_result]] = []
    uid = os.getuid() if hasattr(os, "getuid") else None
    try:
        for directory in directories:
            dfd = _open_verified_private_dir_safe(directory, create=False)
            if dfd is None:
                continue
            opened.append(dfd)
            dst = os.fstat(dfd)
            ident = (dst.st_dev, dst.st_ino)
            if ident in seen:
                continue
            seen.add(ident)
            try:
                names = os.listdir(dfd)
            except OSError:
                continue
            for name in names:
                base = name.removesuffix("-wal").removesuffix("-shm")
                is_json = bool(LIVE_CACHE_FILE_RE.fullmatch(name))
                is_sql = bool(SQLITE_CACHE_FILE_RE.fullmatch(base) and name in (base, base + "-wal", base + "-shm"))
                if not (is_json or is_sql):
                    continue
                try:
                    st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                if uid is not None and st.st_uid != uid:
                    continue
                if st.st_nlink != 1:
                    continue
                if is_sql and not name.endswith(".sqlite"):
                    try:
                        live = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                        if (os.path.samestat(live, st) and (uid is None or live.st_uid == uid)
                                and live.st_nlink == 1 and live.st_mtime_ns == st.st_mtime_ns):
                            os.unlink(name, dir_fd=dfd)
                    except OSError:
                        pass
                    continue
                is_keep = any(os.path.samestat(ks, st) for ks in pinned)
                entries.append((not is_keep, -st.st_mtime_ns, name, dfd, st))
        kept_files = 0
        kept_bytes = 0
        for not_keep, _, name, dfd, st in sorted(entries):
            if (not not_keep) or (kept_bytes + st.st_size <= limit):
                kept_files += 1
                kept_bytes += st.st_size
                continue
            removed = False
            try:
                live = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                if (os.path.samestat(live, st) and (uid is None or live.st_uid == uid)
                        and live.st_nlink == 1 and live.st_mtime_ns == st.st_mtime_ns):
                    os.unlink(name, dir_fd=dfd)
                    removed = True
            except FileNotFoundError:
                removed = True
            except OSError:
                removed = False
            if not removed:
                kept_files += 1
                kept_bytes += st.st_size
        return kept_files, kept_bytes
    except OSError:
        return 0, 0
    finally:
        for dfd in opened:
            try:
                os.close(dfd)
            except OSError:
                pass


def _live_cache_save(root_res: Path, kind: str, mode: str, target_rel: str, fp: str, payload: dict) -> None:
    key = hashlib.sha256(os.fsencode(f"{root_res}|{kind}|{mode}|{target_rel}")).hexdigest()[:24]
    fname = f"{kind}-{key}.json.gz"
    blob_raw = json.dumps(
        {
            "_cache_version": LIVE_CACHE_VERSION,
            "_fingerprint": fp,
            "_root": str(root_res),
            "_kind": kind,
            "payload": payload,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    if len(blob_raw) > LIVE_CACHE_MAX_DECOMPRESSED:
        return
    blob_gz = gzip.compress(blob_raw, compresslevel=1)
    if len(blob_gz) > LIVE_CACHE_MAX_BYTES:
        return
    cands = _candidate_cache_dirs()
    for cdir in cands:
        dfd = _open_verified_private_dir_safe(cdir, create=True)
        if dfd is None:
            continue
        tmp_name = f".{fname}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
        fd = -1
        try:
            fd = os.open(
                tmp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
                dir_fd=dfd,
            )
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fd = -1
                fh.write(blob_gz)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, fname, src_dir_fd=dfd, dst_dir_fd=dfd)
            try:
                kept_st = os.stat(fname, dir_fd=dfd, follow_symlinks=False)
            except OSError:
                kept_st = None
            _evict_cache_family(dfd, cands, fname, LIVE_CACHE_MAX_FILES, LIVE_CACHE_MAX_BYTES,
                                LIVE_CACHE_TTL_S, LIVE_CACHE_FILE_RE)
            _enforce_total_cache_cap(cands, keep_stats=(kept_st,))
            return
        except OSError:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                os.unlink(tmp_name, dir_fd=dfd)
            except OSError:
                pass
        finally:
            os.close(dfd)


# ---------------------------------------------------------------------------
# Wave B: CI Graph Hydration, Incremental Patching, Diff-Impact, Brief,
#         Cross-Repo Fleet Graph & Offline Runtime Telemetry Overlay
# ---------------------------------------------------------------------------

CI_CACHE_MAX_FILES = 24
CI_CACHE_MAX_BYTES = 50 * 1024 * 1024
CI_CACHE_TTL_S = 14 * 86400
CI_GRAPH_MAX_UNCOMPRESSED_BYTES = 128 * 1024 * 1024
DEFAULT_OVERLAY_SAFELIST = (
    "tax_*",
    "*1099*",
    "filing_*",
    "audit_*",
    "ledger_*",
    "backup_*",
    "migration_*",
    "schema_migrations",
    "*_archive*",
    "*_snapshot*",
)


def _ci_cache_dir() -> Path:
    return _fleet_state_dir() / "ci-cache"


def _ensure_private_dir_no_symlink(p: Path) -> bool:
    """Safely create directory hierarchy without traversing any existing symlink ancestor (anchors relative paths)."""
    _check_path_cleanroom(str(p), "private_dir")
    if ".." in p.parts:
        return False
    anchored = p if p.is_absolute() else (Path(os.getcwd()) / p)
    _check_path_cleanroom(str(anchored), "private_dir_anchored")
    cur = Path(anchored.anchor)
    for part in anchored.parts[1:]:
        cur = cur / part
        if os.path.lexists(cur):
            if cur.is_symlink():
                return False
            if not cur.is_dir():
                return False
        else:
            try:
                os.mkdir(cur, 0o700)
            except FileExistsError:
                if cur.is_symlink() or not cur.is_dir():
                    return False
            except OSError:
                return False
    return True


def _validate_ci_graph_obj(
    obj: object,
    expected_repo: str,
    expected_sha_prefix: str | None = None,
    *,
    allow_prev_minor: bool = False,
    allow_same_schema_older_minor: bool = False,
) -> str | None:
    """Unified strict validator for hydrated CI repo-graph objects across download, load, and fleet-graph.

    Returns canonical 40-hex embedded `git_head` if valid, else `None`.
    """
    if not isinstance(obj, dict):
        return None
    if not _check_external_nodes(obj):
        return None
    if (
        type(obj.get("schema_version")) is not int or obj["schema_version"] != GRAPH_SCHEMA_VERSION
        or not _tool_version_compatible(
            obj.get("tool_version"), VERSION, allow_prev_minor=allow_prev_minor,
            allow_same_schema_older_minor=allow_same_schema_older_minor and obj["schema_version"] == 1,
        )
        or obj.get("incomplete") is not False
        or obj.get("sparse") is not None
        or obj.get("repo") != expected_repo
        or not isinstance(obj.get("nodes"), dict)
    ):
        return None
    gh_sha = str(obj.get("git_head") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{40}", gh_sha):
        return None
    if expected_sha_prefix:
        ep = expected_sha_prefix.strip().lower()
        if len(ep) < 7 or not gh_sha.startswith(ep):
            return None
    return gh_sha


def _decode_graph_json(raw: bytes):
    """JSON is acyclic. Avoid repeated cyclic-GC sweeps during large artifact loads."""
    import gc
    pause = len(raw) >= 1024 * 1024 and gc.isenabled()
    if pause:
        gc.disable()
    try:
        return json.loads(raw.decode("utf-8"))
    finally:
        if pause:
            gc.enable()


def _ci_cache_load(repo_name: str, head_sha: str, *, digest=None, min_mtime: float | None = None) -> dict | None:
    fname = _ci_cache_filename(repo_name, head_sha)
    if not fname:
        return None
    cdir = _ci_cache_dir()
    dfd = _open_verified_private_dir_safe(cdir, create=False)
    if dfd is None:
        return None
    try:
        try:
            fd = os.open(
                fname,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
                dir_fd=dfd,
            )
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or (hasattr(os, "getuid") and st.st_uid != os.getuid()):
                return None
            if (time.time() - st.st_mtime) > CI_CACHE_TTL_S:
                return None
            if min_mtime is not None and st.st_mtime < min_mtime:
                return None
            if st.st_size > CI_CACHE_MAX_BYTES:
                return None
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                raw_gz = fh.read(CI_CACHE_MAX_BYTES + 1)
            if len(raw_gz) > CI_CACHE_MAX_BYTES:
                return None
        finally:
            if fd >= 0:
                os.close(fd)
        try:
            with gzip.GzipFile(fileobj=__import__("io").BytesIO(raw_gz), mode="rb") as gzf:
                raw_json = gzf.read(CI_GRAPH_MAX_UNCOMPRESSED_BYTES + 1)
        except (OSError, EOFError, zlib.error):
            return None
        if len(raw_json) > CI_GRAPH_MAX_UNCOMPRESSED_BYTES:
            return None
        obj = _decode_graph_json(raw_json)
        if _validate_ci_graph_obj(obj, repo_name, head_sha) is None:
            return None
        if digest is not None:
            digest.update(raw_gz)
        return obj
    except (OSError, ValueError, json.JSONDecodeError):
        return None
    finally:
        os.close(dfd)


def _ci_cache_save(repo_name: str, head_sha: str, graph: dict) -> Path | None:
    fname = _ci_cache_filename(repo_name, head_sha)
    if not fname:
        return None
    cdir = _ci_cache_dir()
    dfd = _open_verified_private_dir_safe(cdir, create=True)
    if dfd is None:
        return None
    try:
        payload = gzip.compress(json.dumps(graph, separators=(",", ":")).encode("utf-8"), compresslevel=5)
        if len(payload) > CI_CACHE_MAX_BYTES:
            return None
        tmp_name = f".{fname}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
        tfd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dfd)
        try:
            with os.fdopen(tfd, "wb") as fh:
                tfd = -1
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
        except Exception:
            if tfd >= 0:
                os.close(tfd)
            try:
                os.unlink(tmp_name, dir_fd=dfd)
            except OSError:
                pass
            raise
        os.replace(tmp_name, fname, src_dir_fd=dfd, dst_dir_fd=dfd)
        # Keep only the newest hydrated artifact for THIS exact repo (never delete prefix-matching siblings like grandma-tv-ios!)
        rn_tok = _safe_repo_token(repo_name)
        same_repo_re = re.compile(rf"^{re.escape(rn_tok)}-[0-9a-f]{{12}}\.json\.gz$") if rn_tok else None
        if same_repo_re is not None:
            for existing in sorted(os.listdir(dfd)):
                if existing != fname and same_repo_re.fullmatch(existing):
                    try:
                        os.unlink(existing, dir_fd=dfd)
                    except OSError:
                        pass
        _evict_cache_dir_fd(
            dfd,
            keep_name=fname,
            max_files=CI_CACHE_MAX_FILES,
            max_bytes=CI_CACHE_MAX_BYTES,
            ttl_s=CI_CACHE_TTL_S,
            owned_re=CI_CACHE_FILE_RE,
        )
        return cdir / fname
    except OSError:
        return None
    finally:
        os.close(dfd)


def _git_head(root_res: Path) -> str | None:
    if not (root_res / ".git").exists():
        return None
    try:
        r = subprocess.run(_git_cmd(root_res, ["rev-parse", "HEAD"]), capture_output=True,
                           env=_sanitized_git_env(), timeout=10)
        if r.returncode == 0 and re.fullmatch(rb"[0-9a-f]{40}", r.stdout.strip()):
            return r.stdout.strip().decode("ascii")
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


# --- END DEFER ---
HYDRATION_CAP_ENV_KEYS = (
    "FLEET_REPO_MAP_TS_MAX_FILES",
    "FLEET_REPO_MAP_GO_MAX_FILES",
    "FLEET_REPO_MAP_PY_MAX_FILES",
    "FLEET_REPO_MAP_RS_MAX_FILES",
    "FLEET_REPO_MAP_SWIFT_MAX_FILES",
    "FLEET_REPO_MAP_TSCONFIG_MAX_FILES",
    "FLEET_REPO_MAP_WORKSPACE_PKG_MAX_FILES",
    "FLEET_REPO_MAP_TURSO_SCHEMA_MAX_FILES",
    "FLEET_REPO_MAP_TURSO_MIG_MAX_FILES",
    "FLEET_REPO_MAP_GO_MOD_MAX_FILES",
    "FLEET_REPO_MAP_MAX_FILE_BYTES",
)


def _ci_eligible(root: Path, state: _GitState) -> bool:
    return bool(
        state.head_sha and state.info.top == root and (root / ".git").exists()
        and not state.info.sparse and not any(os.environ.get(key, "").strip() for key in HYDRATION_CAP_ENV_KEYS)
        and not _has_gitignored_discovery_files(root, state)
        and all(xy != "??" or not _discovery_path(rel) for xy, rel, _ in state.changes)
    )


def _ci_parser_matches(root: Path, parser: str) -> bool:
    if parser == "none":
        return True
    return parser == ("typescript-ast" if _resolve_ts_runtime_trusted(root) else "regex-fallback")


# --- DEFER: _20_overlay ---
_load_section("_20_json")


def _try_hydrated_graph(root_res: Path, fp: str | None, state: _GitState | None = None) -> dict | None:
    """Prefer an exact artifact, then a bounded delta against the main merge base."""
    if not fp:
        return None
    state = state or _collect_git_state(root_res)
    if state is None or not _ci_eligible(root_res, state):
        return None
    repo = _repo_name(root_res, state.info)
    if _match_cleanroom(repo) or not _safe_repo_token(repo):
        return None
    sha = state.head_sha
    digest = hashlib.sha256()
    graph = _ci_cache_load(repo, sha, digest=digest)
    if graph is None:
        if not os.path.lexists(_ci_cache_dir()):
            return None
        sha = state.merge_base_main
        if not sha or sha == state.head_sha:
            return None
        graph = _ci_cache_load(repo, sha, digest=digest)
    if not graph or graph.get("git_head") != sha or graph.get("incremental_overlay"):
        return None
    stats = graph.get("stats")
    if (not isinstance(stats, dict) or stats.get("truncated_files") != 0 or stats.get("skipped_large_files") != 0
            or not _ci_parser_matches(root_res, stats.get("ts_parser"))
            or not isinstance(graph["nodes"].get("files"), dict)
            or not isinstance(graph["nodes"].get("routes"), list)):
        return None
    if stats.get("ts_parser") == "none" and any(
            row.get("lang") in ("js", "ts") for row in graph["nodes"]["files"].values() if isinstance(row, dict)):
        return None
    if any(
            isinstance(row, dict) and row.get("lang") == "swift"
            and set(row.get("imports") or ()) - set(row.get("type_imports") or ())
            for row in graph["nodes"]["files"].values()):
        return None
    dirty_rows: set[str] = set()
    if sha != state.head_sha or state.changes:
        _ensure_cold_modules(incremental=True)
        try:
            if not _apply_incremental_overlay(root_res, state, sha, graph, dirty_rows=dirty_rows):
                return None
        except (KeyError, ValueError, TypeError, AttributeError, IndexError, OSError, subprocess.SubprocessError):
            # An unusable artifact or an uninspectable delta must not suppress a cold scan.
            return None
    graph["hydrated_from_ci"] = True
    graph["hydrated_sha"] = sha
    payload = graph
    if graph.get("incremental_overlay"):
        payload = _compact_overlay(graph, digest.hexdigest(), dirty_rows)
    _live_cache_save(root_res, "graph", "full", "", fp, payload)
    return graph


# --- END DEFER ---
def build_repo_graph(
    root_res: Path, *, no_cache: bool = False, use_live_cache: bool = False,
    repo_name_override: str | None = None, state: _GitState | None = None,
    info: _GitInfo | None = None, fingerprint: str | None = None,
) -> tuple[dict, bool]:
    """Build unified schema-v1 repo-graph.json stitching code, routes and SQL."""
    _load_section("_20_json")
    fp: str | None = None
    if use_live_cache and not no_cache:
        if state is None and info is None:
            info = _check_git_cleanroom(root_res)
        state = state or _collect_git_state(root_res, info)
        if state is not None:
            fp = fingerprint or _compute_live_fingerprint(root_res, "graph", "full", "", state)
        if fp:
            cached = _live_cache_load(root_res, "graph", "full", "", fp)
            if isinstance(cached, dict) and cached.get("schema_version") == GRAPH_SCHEMA_VERSION and not cached.get("incomplete"):
                return cached, True
            _load_section("_20_overlay")
            hydrated = _try_hydrated_graph(root_res, fp, state)
            if hydrated is not None:
                return hydrated, not hydrated.get("incremental_overlay", False)

    _ensure_cold_modules()
    graph = _build_cold_graph(root_res, no_cache=no_cache, repo_name_override=repo_name_override, state=state, info=info)
    if fp and not graph["incomplete"]:
        _live_cache_save(root_res, "graph", "full", "", fp, graph)
    return graph, False


# --- DEFER: _20_hydrate ---
_load_section("_20_json")


def _resolve_repo_slug(root_res: Path) -> str | None:
    genv = _sanitized_git_env()
    try:
        r = subprocess.run(
            _git_cmd(root_res, ["remote", "get-url", "origin"]),
            capture_output=True,
            text=True,
            errors="surrogateescape",
            env=genv,
            timeout=10,
        )
        if r.returncode != 0:
            return None
        url = r.stdout.strip()
        m = re.search(r"github\.com[:/]([A-Za-z0-9._-]+/[A-Za-z0-9._-]+?)(?:\.git)?$", url)
        if m:
            slug = m.group(1)
            _check_path_cleanroom(slug, "origin_slug")
            return slug
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def _artifact_created_ts(art: dict) -> float:
    raw = art.get("created_at")
    if not isinstance(raw, str) or not raw.strip():
        return 0.0
    from datetime import datetime, timezone
    try:
        s = raw.strip()
        if s.endswith(("Z", "z")):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return 0.0


def _artifact_sort_key(art: dict, *, prefer_default_branch: bool = False) -> tuple:
    wr = art.get("workflow_run") if isinstance(art.get("workflow_run"), dict) else {}
    branch = str(wr.get("head_branch") or "")
    repo_id = wr.get("repository_id")
    head_repo_id = wr.get("head_repository_id")
    same_repo = (repo_id is None or head_repo_id is None or repo_id == head_repo_id)
    is_default = 1 if (same_repo and branch in ("main", "master")) else 0
    ts = _artifact_created_ts(art)
    raw_id = art.get("id")
    aid = raw_id if isinstance(raw_id, int) and not isinstance(raw_id, bool) else 0
    return (is_default, ts, aid) if prefer_default_branch else (ts, aid)


def _hydrate_ci_graph(
    root_res: Path | None,
    repo_slug: str | None = None,
    sha: str | None = None,
    artifact_name: str = "repo-graph",
    allow_latest: bool = False,
    force: bool = False,
) -> dict:
    """Download and cache a verified repo-graph.json CI artifact for fast local queries."""
    if repo_slug:
        _check_path_cleanroom(repo_slug, "repo_slug")
    _check_path_cleanroom(artifact_name, "artifact_name")
    slug = repo_slug or (_resolve_repo_slug(root_res) if root_res else None)
    if not slug or not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", slug):
        return {"ok": False, "error": f"invalid or unresolved GitHub repo slug: {slug!r}"}
    repo_name = slug.split("/", 1)[1]
    _safe_repo_token(repo_name)
    if not re.fullmatch(r"[A-Za-z0-9._-]+", artifact_name):
        return {"ok": False, "error": f"invalid artifact name: {artifact_name!r}"}

    target_sha = sha
    if not target_sha and root_res:
        target_sha = _git_head(root_res)
    if target_sha and not re.fullmatch(r"[0-9a-fA-F]{7,40}", target_sha):
        return {"ok": False, "error": f"invalid sha: {target_sha!r}"}

    if target_sha and not force:
        existing = _ci_cache_load(repo_name, target_sha)
        if existing is not None:
            return {
                "ok": True,
                "repo": repo_name,
                "sha": target_sha,
                "cached": True,
                "path": str(_ci_cache_dir() / (_ci_cache_filename(repo_name, target_sha) or "")),
            }

    gh_bin = shutil.which("gh")
    if not gh_bin:
        return {"ok": False, "error": "gh CLI not available in PATH"}
    try:
        r_list = subprocess.run(
            [gh_bin, "api", f"repos/{slug}/actions/artifacts?name={artifact_name}&per_page=100"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if r_list.returncode != 0:
            return {"ok": False, "error": f"gh api artifacts failed rc={r_list.returncode}: {r_list.stderr.strip()[:160]}"}
        data = json.loads(r_list.stdout)
        raw_arts = data.get("artifacts") if isinstance(data, dict) else None
        arts = [a for a in (raw_arts if isinstance(raw_arts, list) else []) if isinstance(a, dict) and not a.get("expired")]
        if not arts:
            # Support run-scoped artifact names (e.g. repo-graph-<run_id> in inline workflows)
            r_all = subprocess.run(
                [gh_bin, "api", f"repos/{slug}/actions/artifacts?per_page=100"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if r_all.returncode == 0:
                d_all = json.loads(r_all.stdout)
                raw_all = d_all.get("artifacts") if isinstance(d_all, dict) else None
                pref = artifact_name + "-"
                arts = [
                    a for a in (raw_all if isinstance(raw_all, list) else [])
                    if isinstance(a, dict)
                    and not a.get("expired")
                    and (a.get("name") == artifact_name or str(a.get("name") or "").startswith(pref))
                ]
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        return {"ok": False, "error": f"artifact list error: {exc}"}

    # GitHub artifact IDs are non-monotonic with created_at; always sort newest created_at first.
    arts = sorted(arts, key=lambda a: _artifact_sort_key(a, prefer_default_branch=False), reverse=True)

    chosen = None
    explicit_sha = target_sha
    if explicit_sha:
        tlow = explicit_sha.lower()
        for a in arts:
            wr = a.get("workflow_run") if isinstance(a.get("workflow_run"), dict) else {}
            wsha = str(wr.get("head_sha") or "").lower()
            if len(wsha) >= 7 and wsha.startswith(tlow):
                chosen = a
                target_sha = wsha
                break
    if chosen is None and (allow_latest or not explicit_sha) and arts:
        chosen = max(arts, key=lambda a: _artifact_sort_key(a, prefer_default_branch=True))
        wr0 = chosen.get("workflow_run") if isinstance(chosen.get("workflow_run"), dict) else {}
        wsha0 = str(wr0.get("head_sha") or "")
        if re.fullmatch(r"[0-9a-fA-F]{7,40}", wsha0):
            target_sha = wsha0

    if chosen is None:
        return {"ok": False, "repo": repo_name, "sha": target_sha or "", "error": "no matching non-expired repo-graph artifact found"}

    # Re-check local CI cache after resolving latest artifact's head_sha (avoids re-downloading unchanged zips,
    # while refreshing via the verified dir_fd/fstat path if a newer rerun artifact was created after caching).
    if target_sha and not force:
        chosen_ts = _artifact_created_ts(chosen)
        min_mtime = chosen_ts if chosen_ts > 0.0 else None
        existing2 = _ci_cache_load(repo_name, target_sha, min_mtime=min_mtime)
        if existing2 is not None:
            return {
                "ok": True,
                "repo": repo_name,
                "sha": target_sha,
                "cached": True,
                "path": str(_ci_cache_dir() / (_ci_cache_filename(repo_name, target_sha) or "")),
            }

    art_id = chosen.get("id")
    if not isinstance(art_id, int) or isinstance(art_id, bool):
        return {"ok": False, "error": "invalid artifact id"}

    import tempfile
    import zipfile
    with tempfile.TemporaryDirectory(prefix="frm-hydrate-") as td:
        os.chmod(td, 0o700)
        zip_path = Path(td) / "artifact.zip"
        try:
            r_dl = subprocess.run(
                [gh_bin, "api", f"repos/{slug}/actions/artifacts/{art_id}/zip"],
                capture_output=True,
                timeout=60,
            )
            if r_dl.returncode != 0 or not r_dl.stdout:
                return {"ok": False, "error": f"artifact download failed rc={r_dl.returncode}"}
            if len(r_dl.stdout) > CI_CACHE_MAX_BYTES:
                return {"ok": False, "error": "downloaded artifact zip exceeds size cap"}
            zip_path.write_bytes(r_dl.stdout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"ok": False, "error": f"download error: {exc}"}

        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                target_info = None
                for zi in zf.infolist():
                    # Clean-room guard EVERY zip member name BEFORE any skip/filter!
                    _check_path_cleanroom(zi.filename, "artifact_zip_member")
                    norm = zi.filename.replace("\\", "/")
                    if norm.startswith("/") or ".." in Path(norm).parts:
                        continue
                    if (zi.external_attr >> 16) & 0o170000 == 0o120000:
                        continue
                    if norm == "repo-graph.json" or norm.endswith("/repo-graph.json"):
                        target_info = zi
                if target_info is None:
                    return {"ok": False, "error": "repo-graph.json not found in artifact zip"}
                if target_info.file_size > CI_GRAPH_MAX_UNCOMPRESSED_BYTES:
                    return {"ok": False, "error": "uncompressed repo-graph.json exceeds size cap"}
                with zf.open(target_info, "r") as zfh:
                    raw = zfh.read(CI_GRAPH_MAX_UNCOMPRESSED_BYTES + 1)
                if len(raw) > CI_GRAPH_MAX_UNCOMPRESSED_BYTES:
                    return {"ok": False, "error": "uncompressed repo-graph.json exceeded stream cap"}
                graph = json.loads(raw.decode("utf-8"))
        except (OSError, zipfile.BadZipFile, json.JSONDecodeError, UnicodeDecodeError) as exc:
            return {"ok": False, "error": f"artifact parse error: {exc}"}

    req_sha_prefix = explicit_sha if (explicit_sha and not allow_latest) else None
    cache_sha = _validate_ci_graph_obj(graph, repo_name, expected_sha_prefix=req_sha_prefix)
    if not cache_sha:
        return {
            "ok": False,
            "error": f"downloaded graph failed validation (expected version={VERSION.rsplit('.', 1)[0]}.x, repo={repo_name}, incomplete=False, non-sparse, valid git_head)",
        }

    saved = _ci_cache_save(repo_name, cache_sha, graph)
    if saved is None:
        return {"ok": False, "error": "failed to write private CI cache"}
    return {
        "ok": True,
        "repo": repo_name,
        "sha": cache_sha,
        "artifact_id": art_id,
        "tool_version": graph.get("tool_version", ""),
        "cached": False,
        "path": str(saved),
        "bytes_gz": saved.stat().st_size,
    }
# --- END DEFER ---
