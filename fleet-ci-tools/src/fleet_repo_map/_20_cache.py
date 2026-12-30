# ===========================================================================
# Phase 1 & Phase 2: Bounded LRU Live Cache, Polyglot Code Graph,
# PageRank Module Hubs, Tarjan SCC Cycles, Unified repo-graph.json,
# `slice` and `blast-radius` Subcommands.
# ===========================================================================
GRAPH_SCHEMA_VERSION = 1
LIVE_CACHE_VERSION = 6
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
                is_tmp = name.startswith(".") and name.endswith(".tmp")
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


def _compute_live_fingerprint(root_res: Path, kind: str, mode: str, target_rel: str) -> str | None:
    """Fast (<20ms) working-tree fingerprint from git HEAD + status + dirty file stats."""
    h = hashlib.sha256()
    env_cfg = os.environ.get('FLEET_CI_TOOLS_NODE_MODULES', '')
    h.update(os.fsencode(f"v{VERSION}|c{LIVE_CACHE_VERSION}|g{GRAPH_SCHEMA_VERSION}|{kind}|{mode}|{target_rel}|{root_res}|{env_cfg}\n"))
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
    try:
        r_top = subprocess.run(_git_cmd(root_res, ["rev-parse", "--show-toplevel"]), env=_sanitized_git_env(), capture_output=True, text=True, errors="surrogateescape", timeout=5)
        git_top = Path(r_top.stdout.strip()).resolve() if (r_top.returncode == 0 and r_top.stdout.strip()) else root_res
        r_head = subprocess.run(_git_cmd(root_res, ["rev-parse", "HEAD"]), env=_sanitized_git_env(), capture_output=True, text=True, timeout=5)
        head = r_head.stdout.strip() if r_head.returncode == 0 else "no-head"
        r_sparse = subprocess.run(_git_cmd(root_res, ["config", "--bool", "core.sparseCheckout"]), env=_sanitized_git_env(), capture_output=True, text=True, timeout=5)
        if r_sparse.returncode not in (0, 1):
            return None
        is_sparse = r_sparse.returncode == 0 and r_sparse.stdout.strip().lower() == "true"
        h.update(f"sparse:{int(is_sparse)}\n".encode("utf-8"))
        if is_sparse:
            r_sp = subprocess.run(_git_cmd(root_res, ["rev-parse", "--git-path", "info/sparse-checkout"]), env=_sanitized_git_env(), capture_output=True, text=True, errors="surrogateescape", timeout=5)
            if r_sp.returncode != 0:
                return None
            sp_raw = r_sp.stdout.strip()
            if sp_raw:
                sp_path = Path(sp_raw)
                if not sp_path.is_absolute():
                    sp_path = root_res / sp_path
                try:
                    if sp_path.exists():
                        h.update(b"sparsefile:" + sp_path.read_bytes() + b"\n")
                except OSError:
                    return None
        r_ls = subprocess.run(_git_cmd(root_res, ["ls-files", "-v", "-s", "-z"]), env=_sanitized_git_env(), capture_output=True, timeout=10)
        if r_ls.returncode != 0:
            return None
        for raw_ent in r_ls.stdout.split(b"\0"):
            if not raw_ent:
                continue
            hdr = raw_ent.split(b"\t", 1)[0]
            hparts = hdr.split(b" ")
            if len(hparts) >= 2 and hparts[1] == b"120000":
                # Repository contains a committed Git symlink -> disable live cache reuse so
                # `_check_contained_path` always validates current resolved destinations fresh!
                return None
        h.update(b"lsfiles:" + hashlib.sha256(r_ls.stdout).hexdigest().encode("utf-8") + b"\n")
        r_st = subprocess.run(_git_cmd(root_res, ["status", "--porcelain=v1", "-z", "-uall"]), env=_sanitized_git_env(), capture_output=True, timeout=10)
        if r_st.returncode != 0:
            return None
        h.update(f"head:{head}\n".encode("utf-8"))
        raw = os.fsdecode(r_st.stdout)
        if raw:
            toks = raw.split("\0")
            i = 0
            while i < len(toks):
                ent = toks[i]
                i += 1
                if not ent or len(ent) < 4:
                    continue
                xy = ent[:2]
                rel = ent[3:]
                if xy[0] in ("R", "C") and i < len(toks):
                    i += 1  # skip old path in rename
                if _match_cleanroom(rel):
                    # Dirty/type-changed clean-room-named path (e.g. symlink replacement) must run fresh!
                    return None
                h.update(os.fsencode(f"st:{xy}:{rel}\n"))
                p = git_top / rel
                try:
                    lst = os.lstat(p)
                    if stat.S_ISLNK(lst.st_mode):
                        return None
                    h.update(f"stat:{lst.st_mode}:{lst.st_uid}:{lst.st_gid}:{lst.st_size}:{lst.st_mtime_ns}:{lst.st_ctime_ns}:{lst.st_ino}\n".encode("utf-8"))
                except OSError:
                    h.update(b"stat:missing\n")
        # Validate EVERY ancestor segment of each migration root with os.lstat before walking.
        # Any symlinked/inaccessible ancestor or child disables live cache reuse (returns None) so
        # strict containment / clean-room / incomplete reporting ALWAYS runs fresh via sql-rpc-map.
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
                    return None
                if stat.S_ISLNK(st.st_mode):
                    return None
            if not reached:
                continue
            if not stat.S_ISDIR(st.st_mode):
                return None
            walk_failed = False

            def _on_walk_err(_exc: OSError) -> None:
                nonlocal walk_failed
                walk_failed = True

            for cur_d, dnames, fnames in os.walk(cur, followlinks=False, onerror=_on_walk_err):
                if walk_failed:
                    return None
                keep_dirs: list[str] = []
                for d in sorted(dnames):
                    if _match_cleanroom(d):
                        return None
                    dp = Path(cur_d) / d
                    try:
                        dst = os.lstat(str(dp))
                    except OSError:
                        return None
                    if stat.S_ISLNK(dst.st_mode):
                        return None
                    keep_dirs.append(d)
                dnames[:] = keep_dirs
                for fn in sorted(fnames):
                    if _match_cleanroom(fn):
                        return None
                    fp_ent = Path(cur_d) / fn
                    try:
                        lst = os.lstat(str(fp_ent))
                    except OSError:
                        return None
                    # Check symlink status BEFORE `.sql` filtering so ignored non-SQL symlinks
                    # (e.g. `supabase/migrations/notes.txt -> cleanroom`) ALWAYS invalidate live cache!
                    if stat.S_ISLNK(lst.st_mode):
                        return None
                    if not fn.lower().endswith(".sql"):
                        continue
                    if not stat.S_ISREG(lst.st_mode):
                        return None
                    # Verify real readability via O_NOFOLLOW|O_NONBLOCK and hash uid/gid/ctime parity.
                    oflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                    try:
                        fd = os.open(str(fp_ent), oflags)
                        try:
                            fst = os.fstat(fd)
                        finally:
                            os.close(fd)
                    except OSError:
                        return None
                    if not stat.S_ISREG(fst.st_mode):
                        return None
                    rel_sql = str(fp_ent.relative_to(root_res)).replace("\\", "/")
                    h.update(
                        os.fsencode(f"sql:{rel_sql}:{fst.st_mode}:{fst.st_uid}:{fst.st_gid}:{fst.st_size}:{fst.st_mtime_ns}:{fst.st_ctime_ns}\n")
                    )
            if walk_failed:
                return None
        # Route-discovery clean-room & readability parity with `route-auth-map`
        # whenever the live cache entry involves route discovery (`graph` or `full` map mode).
        if kind == "graph" or mode == "full":
            route_prune = frozenset({"node_modules", ".next", ".git", "dist", "build", "__tests__", "__mocks__", "coverage", "e2e-fixtures"})
            route_code_exts = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
            route_test_re = re.compile(r"(?:^|/)(?:__tests__|__mocks__|e2e-fixtures)/|\.(?:test|spec|fixture)\.[cm]?[jt]sx?$")
            fp_route_roots: list[str] = ["src", "app", "lib"]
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
                    if sname in route_prune or sname.startswith(".") or _match_cleanroom(sname):
                        continue
                    if not stat.S_ISDIR(sst.st_mode):
                        continue
                    for leaf in ("src", "app", "lib"):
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
                # Carry the repository-relative directory through the walk. Each
                # scandir name is a single component and symlinks still stop reuse.
                stack = [(os.fspath(rb), rname)]
                while stack:
                    cur_dir, rel_dir = stack.pop()
                    try:
                        with os.scandir(cur_dir) as it:
                            entries = sorted(it, key=lambda e: e.name)
                    except OSError:
                        return None
                    for ent in entries:
                        try:
                            if ent.is_symlink():
                                # Check symlinks BEFORE prune/extension filters (matches route-auth-map
                                # clean-room contract for filtered files like `src/app/api/ok/readme.md`)!
                                return None
                            is_d = ent.is_dir(follow_symlinks=False)
                        except OSError:
                            return None
                        rel_e = f"{rel_dir}/{ent.name}".replace("\\", "/")
                        if is_d:
                            if _match_cleanroom(rel_e):
                                return None
                            if ent.name in route_prune:
                                continue
                            stack.append((ent.path, rel_e))
                            continue
                        if not ent.name.endswith(route_code_exts) or route_test_re.search(rel_e):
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
                            os.fsencode(f"rt:{rel_e}:{fst.st_mode}:{fst.st_uid}:{fst.st_gid}:{fst.st_size}:{fst.st_mtime_ns}:{fst.st_ctime_ns}\n")
                        )
        # Direct fixed config/manifest/schema paths read outside git ls-files (ancestor-checked!).
        # Any symlinked/unreadable ancestor or target (e.g. ignored `tsconfig.json -> cleanroom`)
        # returns None so fresh execution runs `_check_contained_path` and exits 2!
        direct_paths = (
            "package.json",
            "tsconfig.json",
            ".codex/context-manifest.json",
            "docs/INDEX.md",
            "src/lib/api-route-manifest.generated.ts",
            "src/lib/runtime-migration-catalog.generated.ts",
            "api/openapi/openapi.yaml",
            "api/SCHEMA_SNAPSHOT.sql",
            "Cargo.toml",
            "designs.json",
            "vercel.json",
            "go.mod",
            "api/go.mod",
        )
        dyn_direct: list[str] = list(direct_paths)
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
                            return None
                        nstack.append(ep)
                        continue
                    if _match_cleanroom(rel_e):
                        return None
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
    except (OSError, subprocess.TimeoutExpired):
        return None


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
                        raw = gzf.read(LIVE_CACHE_MAX_DECOMPRESSED + 1)
                if len(raw) > LIVE_CACHE_MAX_DECOMPRESSED:
                    continue
                data = json.loads(raw.decode("utf-8"))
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
                os.utime(fname, None, dir_fd=dfd, follow_symlinks=False)  # dir_fd + no-follow LRU touch
            except OSError:
                pass
            return data.get("payload")
        finally:
            os.close(dfd)
    return None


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
        sort_keys=True,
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
            active_files, active_bytes = _evict_cache_dir_fd(
                dfd, keep_name=fname, max_files=LIVE_CACHE_MAX_FILES, max_bytes=LIVE_CACHE_MAX_BYTES
            )
            active_st = os.fstat(dfd)
            seen_ids: set[tuple[int, int]] = {(active_st.st_dev, active_st.st_ino)}
            rem_files = max(0, LIVE_CACHE_MAX_FILES - active_files)
            rem_bytes = max(0, LIVE_CACHE_MAX_BYTES - active_bytes)
            for other_d in cands:
                odfd = _open_verified_private_dir_safe(other_d, create=False)
                if odfd is None:
                    continue
                try:
                    ost = os.fstat(odfd)
                    oid = (ost.st_dev, ost.st_ino)
                    if oid in seen_ids:
                        continue
                    seen_ids.add(oid)
                    ofiles, obytes = _evict_cache_dir_fd(
                        odfd, keep_name=None, max_files=rem_files, max_bytes=rem_bytes
                    )
                    rem_files = max(0, rem_files - ofiles)
                    rem_bytes = max(0, rem_bytes - obytes)
                finally:
                    os.close(odfd)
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
INCREMENTAL_MAX_DIRTY = 25
INCREMENTAL_INVALIDATOR_EXACT = frozenset({
    "package.json",
    "pnpm-workspace.yaml",
    "go.mod",
    "Cargo.toml",
    ".codex/context-manifest.json",
    ".doc-hygiene.json",
    "docs/INDEX.md",
})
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
    override = os.environ.get("FLEET_REPO_MAP_STATE_DIR", "").strip()
    if override:
        _check_path_cleanroom(override, "env:FLEET_REPO_MAP_STATE_DIR")
        return Path(override) / "ci-cache"
    return Path.home() / ".local" / "state" / "fleet-repo-map" / "ci-cache"


def _fleet_state_dir() -> Path:
    override = os.environ.get("FLEET_REPO_MAP_STATE_DIR", "").strip()
    if override:
        _check_path_cleanroom(override, "env:FLEET_REPO_MAP_STATE_DIR")
        return Path(override)
    return Path.home() / ".local" / "state" / "fleet-repo-map"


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


def _tool_version_compatible(
    graph_ver: object,
    cur_ver: str = VERSION,
    *,
    allow_prev_minor: bool = False,
) -> bool:
    """Allow patch-compatible CI graphs within the same major.minor series (or previous minor for cross-repo fleet-graph)."""
    if not isinstance(graph_ver, str) or graph_ver != graph_ver.strip():
        return False
    g_parts = graph_ver.split(".")
    c_parts = cur_ver.strip().split(".")
    if len(g_parts) != 3 or len(c_parts) != 3:
        return graph_ver == cur_ver
    if not all(p.isascii() and p.isdigit() for p in g_parts) or not all(p.isascii() and p.isdigit() for p in c_parts):
        return False
    if g_parts[0] != c_parts[0]:
        return False
    gm, cm = int(g_parts[1]), int(c_parts[1])
    if allow_prev_minor:
        return gm == cm or (cm > 0 and gm == cm - 1)
    return gm == cm


def _validate_ci_graph_obj(
    obj: object,
    expected_repo: str,
    expected_sha_prefix: str | None = None,
    *,
    allow_prev_minor: bool = False,
) -> str | None:
    """Unified strict validator for hydrated CI repo-graph objects across download, load, and fleet-graph.

    Returns canonical 40-hex embedded `git_head` if valid, else `None`.
    """
    if not isinstance(obj, dict):
        return None
    if (
        obj.get("schema_version") != GRAPH_SCHEMA_VERSION
        or not _tool_version_compatible(obj.get("tool_version"), VERSION, allow_prev_minor=allow_prev_minor)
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


def _ci_cache_load(repo_name: str, head_sha: str) -> dict | None:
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
        obj = json.loads(raw_json.decode("utf-8"))
        if _validate_ci_graph_obj(obj, repo_name, head_sha) is None:
            return None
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


def _git_head_and_dirty(root_res: Path, *, include_worktree_status: bool = True) -> tuple[str | None, list[str] | None]:
    """Return (head_sha, dirty_rel_paths) or (None, None) if not a clean-inspectable git checkout."""
    if not (root_res / ".git").exists():
        return None, None
    genv = _sanitized_git_env()
    try:
        r_head = subprocess.run(
            _git_cmd(root_res, ["rev-parse", "HEAD"]),
            capture_output=True,
            text=True,
            env=genv,
            timeout=10,
        )
        if r_head.returncode != 0:
            return None, None
        head_sha = r_head.stdout.strip()
        if not re.fullmatch(r"[0-9a-fA-F]{40}", head_sha):
            return None, None
        if not include_worktree_status:
            return head_sha, None
        r_st = subprocess.run(
            _git_cmd(root_res, ["status", "--porcelain=v1", "-z", "-uall"]),
            capture_output=True,
            env=genv,
            timeout=15,
        )
        if r_st.returncode != 0:
            return head_sha, None
        dirty: list[str] = []
        raw_parts = r_st.stdout.split(b"\x00")
        i = 0
        while i < len(raw_parts):
            entry = raw_parts[i]
            i += 1
            if not entry or len(entry) < 4:
                continue
            code = entry[:2].decode("utf-8", errors="replace")
            rel = os.fsdecode(entry[3:]).replace("\\", "/")
            if any(ch in code for ch in ("D", "R", "C", "U", "T")):
                return head_sha, None
            dirty.append(rel)
            if code[0] in ("R", "C") and i < len(raw_parts):
                i += 1
        return head_sha, dirty
    except (OSError, subprocess.TimeoutExpired):
        return None, None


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


def _is_default_full_checkout(root_res: Path) -> bool:
    """Return True only if checkout is non-sparse and uses default analysis limits (exact CI equivalence)."""
    for k in HYDRATION_CAP_ENV_KEYS:
        if os.environ.get(k, "").strip():
            return False
    genv = _sanitized_git_env()
    try:
        r_sp = subprocess.run(
            _git_cmd(root_res, ["config", "--bool", "--get", "core.sparseCheckout"]),
            capture_output=True,
            text=True,
            env=genv,
            timeout=5,
        )
        if r_sp.returncode == 0 and r_sp.stdout.strip().lower() == "true":
            return False
    except (OSError, subprocess.TimeoutExpired):
        return False
    return True


def _has_gitignored_discovery_files(root_res: Path) -> bool:
    """Return True if ANY non-pruned gitignored file exists (universal equivalence across configs/manifests/SQL/code).

    Uses `--directory` so heavy ignored directories (`node_modules/`, `.next/`, `target/`, etc.)
    collapse to a single top-level entry in <5ms without negative pathspec compatibility issues.
    """
    genv = _sanitized_git_env()
    try:
        r = subprocess.run(
            _git_cmd(root_res, ["ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "-z"]),
            capture_output=True,
            env=genv,
            timeout=15,
        )
        if r.returncode != 0:
            return True
        for raw_p in r.stdout.split(b"\x00"):
            if not raw_p:
                continue
            rel = os.fsdecode(raw_p).replace("\\", "/")
            if not rel:
                continue
            if _match_cleanroom(rel):
                return True
            if any(_prune_dir(seg) for seg in rel.split("/")[:-1]):
                continue
            # Any non-pruned ignored entry (manifest, CLAUDE.md, tsconfig, SQL, source, etc.)
            # may affect local graph discovery -> conservatively rebuild for exact cold equivalence!
            return True
        return False
    except (OSError, subprocess.TimeoutExpired):
        return True


def _try_hydrated_graph(root_res: Path, fp: str | None) -> dict | None:
    """Unified clean-tree-only hydration fast-path (100% equivalent to fresh cold build on HEAD).

    Only activates when `_compute_live_fingerprint` succeeded (`fp` is non-None), working tree
    has zero dirty/untracked/deleted/typechanged entries, no gitignored discovery files exist,
    and the hydrated graph's embedded `git_head` + `tool_version` + `repo` match exact `HEAD`.
    Dirty branches fall through to a fresh full build (cached under `fp` in live LRU cache).
    """
    if not fp:
        return None
    if not _is_default_full_checkout(root_res):
        return None
    head_sha, dirty = _git_head_and_dirty(root_res)
    if not head_sha or dirty is None or len(dirty) > 0:
        return None
    if _has_gitignored_discovery_files(root_res):
        return None
    repo_name = _repo_name(root_res)
    if _match_cleanroom(repo_name):
        return None
    base_graph = _ci_cache_load(repo_name, head_sha)
    if base_graph is None:
        return None
    # Require embedded git_head match AND matching TS parser availability for exact cold-vs-warm equivalence
    if str(base_graph.get("git_head") or "").lower() != head_sha.lower():
        return None
    ci_ts_parser = str((base_graph.get("stats") or {}).get("ts_parser") or "none")
    if ci_ts_parser == "partial-regex-fallback":
        return None
    if ci_ts_parser not in ("none", "typescript-ast", "regex-fallback"):
        return None
    if ci_ts_parser != "none":
        local_ts_ast = _resolve_ts_runtime_trusted(root_res) is not None
        expected_parser = "typescript-ast" if local_ts_ast else "regex-fallback"
        if ci_ts_parser != expected_parser:
            return None
    base_graph["hydrated_from_ci"] = True
    base_graph["hydrated_sha"] = head_sha
    _live_cache_save(root_res, "graph", "full", "", fp, base_graph)
    return base_graph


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
        target_sha, _ = _git_head_and_dirty(root_res)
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
            [gh_bin, "api", f"repos/{slug}/actions/artifacts?name={artifact_name}&per_page=15"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if r_list.returncode != 0:
            return {"ok": False, "error": f"gh api artifacts failed rc={r_list.returncode}: {r_list.stderr.strip()[:160]}"}
        data = json.loads(r_list.stdout)
        arts = [a for a in data.get("artifacts", []) if not a.get("expired")]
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
                pref = artifact_name + "-"
                arts = [
                    a for a in d_all.get("artifacts", [])
                    if not a.get("expired")
                    and (a.get("name") == artifact_name or str(a.get("name") or "").startswith(pref))
                ]
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        return {"ok": False, "error": f"artifact list error: {exc}"}

    chosen = None
    explicit_sha = target_sha
    if explicit_sha:
        tlow = explicit_sha.lower()
        for a in arts:
            wsha = str((a.get("workflow_run") or {}).get("head_sha") or "").lower()
            if len(wsha) >= 7 and wsha.startswith(tlow):
                chosen = a
                target_sha = wsha
                break
    if chosen is None and (allow_latest or not explicit_sha) and arts:
        chosen = arts[0]
        wsha0 = str((chosen.get("workflow_run") or {}).get("head_sha") or "")
        if re.fullmatch(r"[0-9a-fA-F]{7,40}", wsha0):
            target_sha = wsha0

    if chosen is None:
        return {"ok": False, "repo": repo_name, "sha": target_sha or "", "error": "no matching non-expired repo-graph artifact found"}

    # Re-check local CI cache after resolving latest artifact's head_sha (avoids re-downloading unchanged zips)
    if target_sha and not force:
        existing2 = _ci_cache_load(repo_name, target_sha)
        if existing2 is not None:
            return {
                "ok": True,
                "repo": repo_name,
                "sha": target_sha,
                "cached": True,
                "path": str(_ci_cache_dir() / (_ci_cache_filename(repo_name, target_sha) or "")),
            }

    art_id = chosen.get("id")
    if not isinstance(art_id, int):
        return {"ok": False, "error": "invalid artifact id"}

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
