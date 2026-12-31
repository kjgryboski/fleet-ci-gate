"""Exit codes: 0=OK, 1=stale/missing map or broken manifest/index, 2=clean-room/invalid arg, 3=git operational error.

Deterministic, polyglot, zero-daemon repository map generator & manifest link verifier.

Uses `markdown-it-py` (CommonMark) for `docs/INDEX.md` local-link verification (fails closed if absent).

Generates compact, zero-timestamp, zero-SHA Markdown repository maps (`<=250` lines default)
from live repository structure and sibling static analyzers (`route-auth-map`, `sql-rpc-map`).

Features:
  - Hard clean-room guard (exit 2) for `ledgercheck`, `lcui`, `fliff-kalshi-tracker` across
    --root, --target, CWD, GIT_*/TSGO_LSP_* env vars, symlinked ancestors/targets, sanitized
    git metadata (incl. nested repo subdirs and all remotes; fail-closed when `.git` exists),
    and propagated exit-2 refusals from sibling analyzers.
  - Ancestor-symlink-safe, root-contained reads and atomic `dir_fd` + `O_NOFOLLOW` +
    `O_CREAT|O_EXCL` + `os.replace` writes.
  - Full-file mode and fenced-block mode (`<!-- fleet-repo-map:start -->` /
    `<!-- fleet-repo-map:end -->`). Fails closed (exit 2) on missing, duplicate, or inverted markers.
  - `--check` verifies LF-normalized freshness of target map AND validates
    `.codex/context-manifest.json` required regular-file paths + local links in `docs/INDEX.md`
    (ignoring code blocks and supporting optional link titles).
  - Auto-detected adapters: Universal, Next.js + Supabase, Next.js + Turso/Drizzle,
    Go + Next + Postgres + OpenAPI, Rust Workspace, Python / Swift / Design Library.
  - `--no-cache` guarantees zero cache writes (skips `sql-rpc-map` unless it advertises `--no-cache`).
"""
from __future__ import annotations

import sys

CLEANROOM_TOKENS = ("ledgercheck", "lcui", "fliff-kalshi-tracker")


def _match_cleanroom(val: str) -> str | None:
    low = (val or "").lower()
    for tok in CLEANROOM_TOKENS:
        if tok in low:
            return tok
    return None


def _refuse(reason: str) -> None:
    sys.stderr.write(f"fleet-repo-map: refused on clean-room boundary ({reason})\n")
    raise SystemExit(2)


def _check_cleanroom_strings(value: object, label: str) -> None:
    """Check decoded input, including object keys and strings nested in arrays."""
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            if _match_cleanroom(item):
                _refuse(f"{label} matched a clean-room token")
        elif isinstance(item, dict):
            pending.extend(item)
            pending.extend(item.values())
        elif isinstance(item, (list, tuple, set, frozenset)):
            pending.extend(item)


def _strict_input_json(raw: bytes, label: str, *, field_allowed=None):
    """Check all decoded strings, including values hidden by duplicate keys."""
    text = raw.decode("utf-8")
    _check_cleanroom_strings(text, label)
    invalid = False

    def checked_object(pairs):
        nonlocal invalid
        obj = {}
        for key, value in pairs:
            if key in obj:
                _check_cleanroom_strings(obj[key], label)
                invalid = True
            if field_allowed is not None and not field_allowed(key, value):
                invalid = True
            obj[key] = value
        return obj

    data = json.loads(text, object_pairs_hook=checked_object)
    _check_cleanroom_strings(data, label)
    if invalid:
        raise ValueError("duplicate or disallowed JSON field")
    return data


if __name__ == "__main__":
    # Resolved paths, environment and Git metadata are checked by check_cleanroom.
    _check_cleanroom_strings(sys.argv[1:], "argument")


import argparse
import collections
import fnmatch
import hashlib
import time
import errno
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

TOOL_VERSION = "2.9.0"
VERSION = TOOL_VERSION
FENCE_START = "<!-- fleet-repo-map:start -->"
FENCE_END = "<!-- fleet-repo-map:end -->"
SUPABASE_KNOWN_CATALOGS = (
    "docs/reference/route-rpc-catalog.md",
    "docs/generated/table-acl-posture.json",
    "docs/generated/container-catalog.md",
    "docs/generated/permission-matrix.md",
    "docs/generated/financial-sql-entry-catalog.json",
)
SQL_MIGRATION_ROOT_PREFIXES = (
    "supabase/migrations/",
    "packages/migrate/",
    "db/migrations/",
    "api/schema/",
)
GIT_ENV_STRIP = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)
PATH_ENV_HINT_KEYS = ("XDG_RUNTIME_DIR", "PWD", "FLEET_CI_TOOLS_NODE_MODULES", "TSGO_NATIVE_BIN", "FLEET_REPO_MAP_CACHE_DIR", "FLEET_REPO_MAP_STATE_DIR")
PRUNE_DIRS = frozenset({
    ".git",
    "node_modules",
    ".next",
    ".turbo",
    ".cache",
    "dist",
    "build",
    "target",
    ".beads",
    "coverage",
    "vendor",
    "playwright-report",
    "test-results",
    "__pycache__",
    ".venv",
    "venv",
})
ARCHIVE_SNAPSHOT_DIR_RE = re.compile(r"^(?:readiness-\d{6,8}|delivery-\d+|site-[0-9a-f]{7,12}|fixes-\d{8})(?:[-_].*)?$", re.I)
HTTP_METHODS_LOWER = ("get", "post", "put", "patch", "delete", "head", "options")
WORKSPACE_ROOTS = ("apps/", "web/", "packages/", "libs/")
HTTP_ROUTE_KINDS = frozenset({"api-route", "pages-api-route", "http-route"})
SURFACE_ROUTE_KINDS = HTTP_ROUTE_KINDS | frozenset({"mcp-tool"})
# Exact authorities only. Several services share a machine with unrelated apps.
# An empty host list admits only explicitly named configuration variables.
FLEET_SERVICE_REGISTRY = {
    "propvault": {"hosts": ("propvault.co", "www.propvault.co"), "env_prefixes": ("PROPVAULT",)},
    "vaultdash": {"hosts": (), "env_prefixes": ("VAULTDASH",)},
    "kj-brain": {"hosts": (), "env_prefixes": ("KJ_BRAIN",)},
    "ops-steward": {"hosts": ("ops-steward-ai-capacity-live.vercel.app",), "env_prefixes": ("OPS_STEWARD",)},
    "grandma-tv": {"hosts": ("macbook-pro-3.tail51371a.ts.net",),
                   "env_prefixes": ("GRANDMA_TV",), "mount_prefix": "/gtv"},
    "flywheel-facility": {
        "hosts": ("flywheel-vm-metal.tail51371a.ts.net", "agent-flywheel-windows.tail51371a.ts.net:8445"),
        "env_prefixes": ("FACILITY",), "mount_prefix": "/facility-api",
    },
    "komplex": {"hosts": (), "env_prefixes": ("KOMPLEX",), "external_target": True},
    "bookclub": {"hosts": (), "env_prefixes": ("BOOKCLUB", "BOOK_CLUB")},
    "komplex-v2": {"hosts": (), "env_prefixes": ("KOMPLEX_V2",)},
}
EXTERNAL_CALL_LIMIT = 200
_check_cleanroom_strings(FLEET_SERVICE_REGISTRY, "fleet service registry")
SQLITE_DB_PREFIX = r"^(?:(?:web|apps|packages|facility|services)/[^/]+/)?(?:src/)?"
SQLITE_SCHEMA_RE = re.compile(SQLITE_DB_PREFIX + r"db/(?:.*/)?[^/]*schema[^/]*\.tsx?$", re.I)
SQLITE_MIGRATION_RE = re.compile(SQLITE_DB_PREFIX + r"(?:db|drizzle)/.*\.sql$", re.I)
PAGES_API_ROUTE_RE = re.compile(
    r"^(?:(?:web|apps)/[^/]+/)?(?:src/)?pages/(api/(?:(?!tests?/)[^/]+/)*(?!_)[^/]+)\.(?:[jt]sx?|[cm]js)$"
)
NEXT_API_ROUTE_RE = re.compile(
    r"^(?:(?:web|apps)/[^/]+/)?(?:src/)?app/(api(?:/[^/]+)*)/route\.[cm]?[jt]sx?$"
)


# Only the amalgamator supplies source. No input path, cache or graph can add code.
_EMBEDDED: dict[str, str] = {}


def _load_section(name: str) -> None:
    source = _EMBEDDED.get(name)
    if source is not None:
        exec(compile(source, f"<fleet-repo-map:{name}>", "exec"), globals())
        del _EMBEDDED[name]


def _ensure_cold_modules(*, incremental: bool = False) -> None:
    """Compile only the builders required by this graph path, once per process."""
    _load_section("_00_source")
    if incremental:
        # The overlay requests the other extractors only when their inputs change.
        required = ("_30_code_graph", "_30_external", "_30_env", "_40_sql_routes", "_40_nodes", "_50_overlay_inc")
    else:
        required = tuple(k for k in _EMBEDDED if k.startswith(("_10_", "_30_", "_40_", "_50_")))
    for name in required:
        _load_section(name)


def __getattr__(name: str):
    """Expose the same graph helpers to callers loading the executable as a module."""
    if _EMBEDDED and not name.startswith("__"):
        _ensure_cold_modules()
        for section in tuple(_EMBEDDED):
            _load_section(section)
        if name in globals():
            return globals()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _prune_dir(name: str) -> bool:
    return name in PRUNE_DIRS or bool(ARCHIVE_SNAPSHOT_DIR_RE.fullmatch(name))


def _in_archive_snapshot(rel: str) -> bool:
    return any(ARCHIVE_SNAPSHOT_DIR_RE.fullmatch(seg) for seg in rel.split("/")[:-1])


def _check_path_cleanroom(raw_val: str, label: str, split_pathsep: bool = False) -> None:
    parts = raw_val.split(os.pathsep) if split_pathsep else [raw_val]
    for part in parts:
        p = part.strip()
        if not p:
            continue
        hit = _match_cleanroom(p)
        if hit:
            _refuse(f"{label} matched {hit!r}")
        if "/" in p or "\\" in p or p.startswith(".") or os.path.lexists(p):
            try:
                rp = str(Path(p).resolve())
            except (OSError, RuntimeError):
                rp = os.path.realpath(p)
            hit = _match_cleanroom(rp)
            if hit:
                _refuse(f"{label}_resolved matched {hit!r}")


def _sanitized_git_env() -> dict[str, str]:
    env = os.environ.copy()
    for k in list(env.keys()):
        if k in GIT_ENV_STRIP or k.startswith("GIT_"):
            env.pop(k, None)
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _git_cmd(root: Path, args: list[str]) -> list[str]:
    return ["git", "-c", "safe.directory=*", "-c", "core.fsmonitor=false", "-C", str(root), *args]


class _GitInfo:
    """Metadata obtained while checking this checkout's existing Git boundaries."""

    def __init__(self, root: Path):
        self.top = root
        self.sparse = False
        self.sparse_path: Path | None = None
        self.head_sha: str | None = None
        self.origin = ""
        self.origin_main = False


def _git_info_args() -> list[str]:
    # rev-parse echoes the ^ marker. Tag HEAD so that a missing revision
    # cannot shift origin/main into its place on an unborn branch.
    return ["rev-parse", "--git-common-dir", "--show-toplevel", "--git-path", "info/sparse-checkout",
            "--revs-only", "^HEAD", "refs/remotes/origin/main"]


def _parse_git_info(root: Path, raw: str) -> _GitInfo:
    info = _GitInfo(root)
    lines = raw.splitlines()
    if len(lines) >= 3:
        info.top = Path(lines[1]).resolve()
        info.sparse_path = root / lines[2]
    for rev in lines[3:]:
        if re.fullmatch(r"\^[0-9a-f]{40}", rev):
            info.head_sha = rev[1:]
        elif re.fullmatch(r"[0-9a-f]{40}", rev):
            info.origin_main = True
    return info


def _check_git_cleanroom(root: Path) -> _GitInfo | None:
    if not root.is_dir():
        return
    has_git = os.path.lexists(root / ".git")
    git_discovered = False
    info = _GitInfo(root)
    env = _sanitized_git_env()
    try:
        r = subprocess.run(
            _git_cmd(root, _git_info_args()),
            env=env,
            capture_output=True,
            text=True,
            errors="surrogateescape",
            timeout=5,
        )
        if r.returncode == 0:
            git_discovered = True
            for ln in r.stdout.splitlines():
                _check_path_cleanroom(ln, "git:rev-parse")
            info = _parse_git_info(root, r.stdout)
        elif has_git:
            _refuse("git:rev-parse failed on git repository")
    except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
        if has_git:
            _refuse(f"git:rev-parse error ({type(exc).__name__})")
    if not has_git and not git_discovered:
        return
    for args in (
        ["config", "--get-regexp", r"^(remote\..*\.url|core\.sparsecheckout)$"],
        ["symbolic-ref", "--short", "-q", "HEAD"],
    ):
        try:
            r = subprocess.run(
                _git_cmd(root, args),
                env=env,
                capture_output=True,
                text=True,
                errors="surrogateescape",
                timeout=5,
            )
            if r.returncode == 0:
                for ln in r.stdout.splitlines():
                    hit = _match_cleanroom(ln)
                    if hit:
                        _refuse(f"git:{args[0]} matched {hit!r}")
                    if args[0] == "config":
                        key, _, value = ln.partition(" ")
                        if key == "core.sparsecheckout":
                            info.sparse = value.lower() not in ("0", "false", "no", "off")
                        elif key == "remote.origin.url":
                            info.origin = value.strip()
            elif r.returncode not in (0, 1):
                _refuse(f"git:{args[0]} unexpected exit {r.returncode}")
        except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
            _refuse(f"git:{args[0]} error ({type(exc).__name__})")
    return info


def check_cleanroom(root: Path | None = None, raw_root: str | None = None) -> _GitInfo | None:
    for k, v in os.environ.items():
        if not v:
            continue
        if k.startswith(("GIT_", "TSGO_LSP_")) or k in PATH_ENV_HINT_KEYS or k == "FLYWHEEL_BEAD":
            _check_path_cleanroom(v, f"env:{k}", split_pathsep=(k == "GIT_ALTERNATE_OBJECT_DIRECTORIES"))
    if raw_root:
        _check_path_cleanroom(raw_root, "raw_root")
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = ""
    info = None
    cwd_path: Path | None = None
    if cwd:
        _check_path_cleanroom(cwd, "cwd")
        cwd_path = Path(cwd)
        info = _check_git_cleanroom(cwd_path)
    if root is not None:
        try:
            rr = str(root.resolve())
        except OSError:
            rr = str(root)
        hit = _match_cleanroom(rr)
        if hit:
            _refuse(f"resolved_root matched {hit!r}")
        try:
            same_as_cwd = cwd_path is not None and root.resolve() == cwd_path.resolve()
        except OSError:
            same_as_cwd = False
        if not same_as_cwd:
            info = _check_git_cleanroom(root)
    return info


def _validate_rel_spec(raw: str, *, allow_dot_files: bool = True, allow_edge_whitespace: bool = False) -> str | None:
    """Validate a repo-relative path BEFORE any normalization.

    Returns normalized POSIX relative path, or None if invalid/traversal/absolute.
    """
    if not raw or "\x00" in raw or (not allow_edge_whitespace and raw != raw.strip()):
        return None
    s = raw.replace("\\", "/")
    if s.startswith("/") or re.match(r"^[A-Za-z]:", s):
        return None
    if s.endswith("/"):
        return None
    parts = s.split("/")
    out_parts: list[str] = []
    for i, seg in enumerate(parts):
        if seg == "" or seg == "..":
            return None
        if seg == ".":
            continue
        if not allow_dot_files and seg.startswith("."):
            return None
        out_parts.append(seg)
    if not out_parts:
        return None
    return "/".join(out_parts)


def _check_contained_path(
    root_res: Path,
    rel: str,
    *,
    require_regular: bool = False,
    allow_missing: bool = False,
    check_name_cleanroom: bool = True,
    allow_edge_whitespace: bool = False,
) -> tuple[Path | None, str | None]:
    """Validate EVERY path component inside root_res against symlinks, traversal, and clean-room.

    Returns (full_path, error_reason).
    """
    norm = _validate_rel_spec(rel, allow_edge_whitespace=allow_edge_whitespace)
    if norm is None:
        return None, "invalid-relpath"
    if check_name_cleanroom:
        hit = _match_cleanroom(norm)
        if hit:
            _refuse(f"path matched {hit!r}")
    # Validate each component afresh. Avoid constructing all the Path parents
    # again for every entry in a large git index.
    base = os.fspath(root_res)
    cur = base
    parts = norm.split("/")
    for i, seg in enumerate(parts):
        is_last = (i == len(parts) - 1)
        cur = os.path.join(cur, seg)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            if allow_missing:
                continue
            return None, "missing"
        except OSError as exc:
            return None, f"lstat-error:{exc.errno}"
        if stat.S_ISLNK(st.st_mode):
            try:
                tgt = os.readlink(cur)
                _check_path_cleanroom(tgt, f"symlink:{norm}")
                _check_path_cleanroom(str(Path(cur).resolve()), f"symlink_resolved:{norm}")
            except (OSError, RuntimeError):
                pass
            return None, "symlink"
        if not is_last and not stat.S_ISDIR(st.st_mode):
            return None, "parent-not-dir"
        if is_last and require_regular and not stat.S_ISREG(st.st_mode):
            return None, "not-regular-file"
    full = Path(cur)
    try:
        resolved = os.path.realpath(cur, strict=True) if full.exists() else cur
        if os.path.commonpath((base, resolved)) != base:
            return None, "escapes-root"
    except (OSError, ValueError):
        return None, "escapes-root"
    return full, None


# --- DEFER: _00_source ---
def _is_generated_type_file(rel: str) -> bool:
    low = rel.lower()
    if not low.endswith(".ts"):
        return False
    base = low.rsplit("/", 1)[-1]
    return (
        base in ("database.types.ts", "database.ts", "schema.gen.ts", "openapi.gen.ts")
        and ("types/" in low or "supabase/" in low or base.endswith((".types.ts", ".gen.ts")))
    ) or low.endswith((".generated.ts", ".gen.ts", "database.types.ts"))


def _openapi_file(rel: str) -> bool:
    return (rel.rsplit("/", 1)[-1] in {"openapi.yaml", "openapi.yml", "openapi.json"}
            and not _match_cleanroom(rel) and not _is_test_file(rel))


def _test_harness(rel: str) -> bool:
    return bool(re.search(r"(?:^|/)scripts/e2e(?:/|[^/]*\.mjs$)|(?:^|/)[^/]*(?:stub|sink)[^/]*\.mjs$", rel, re.I))


def _is_test_file(rel: str) -> bool:
    low = rel.lower()
    if _test_harness(low):
        return True
    if low.startswith(("e2e/", "test/", "tests/", "__tests__/", "benchmarks/", "evals/")):
        return True
    if any(part in low for part in ("/__tests__/", "/__mocks__/", "/fixtures/", "/tests/", "/test/")):
        return True
    if "test" not in low and ".spec." not in low:
        return False
    if re.search(r"(?:^|/)[A-Za-z0-9_]+Tests\.[A-Za-z0-9]+$", rel):
        return True
    return bool(re.search(r"(?:^|/)(?:test_[^/]+|[^/]+\.(?:test|spec)|[^/]+[-_.]tests|[^/]+_test)\.[a-z0-9]+$", low))


def _is_nonprod_fixture_file(rel: str) -> bool:
    """Detect non-production test fixtures / synthetic local harnesses (never counted as prod SQL callers)."""
    low = rel.lower()
    if _test_harness(low):
        return True
    if "fixture" not in low and "real-local" not in low and "src/test" not in low:
        return False
    if "/static-rule-fixtures/" in low or low.startswith("config/static-rule-fixtures/"):
        return True
    if "/__fixtures__/" in low or low.startswith("__fixtures__/"):
        return True
    if any(seg in low for seg in ("/e2e-fixtures/", "/test-fixtures/")) or low.startswith(("e2e-fixtures/", "test-fixtures/")):
        return True
    if "/real-local/" in low or ".real-local." in low:
        return True
    if low.startswith(("src/test/", "src/tests/")) or "/src/test/" in low:
        return True
    return bool(re.search(r"(?:^|/)[^/]+[-_.]fixture\.[a-z0-9]+$", low))


_NON_RUNNABLE_TEST_DIR_SEGS = frozenset({
    "__mocks__", "mocks", "fixtures", "__fixtures__", "helpers", "support", "configs",
    "benchmarks", "evals", "static-rule-fixtures", "e2e-fixtures", "test-fixtures", "real-local",
})
_NON_RUNNABLE_TEST_BASENAME_RE = re.compile(
    r"(?:\.(?:bench|setup|teardown|config|real-local)\.[a-z0-9]+$|[-_.](?:mock|mocks|stub|stubs|helper|helpers|fixture|fixtures)\.[a-z0-9]+$)",
    re.I,
)
_JS_DOTTED_TEST_RE = re.compile(r"\.(?:test|spec|e2e|canary)\.[cm]?[jt]sx?$", re.I)
_JS_BARE_TEST_RE = re.compile(r"^(?:test|spec|e2e|canary)\.[cm]?[jt]sx?$", re.I)
_PY_RUNNABLE_TEST_RE = re.compile(r"^(?:test_[^/]+|[^/]+_test)\.py$", re.I)
_SWIFT_RUNNABLE_TEST_RE = re.compile(r"^[A-Za-z0-9_]+Tests?\.swift$")
_RUST_NON_RUNNABLE_BASENAMES = frozenset({"common.rs", "helpers.rs", "support.rs", "fixtures.rs", "mod.rs"})


def _is_runnable_test_file(rel: str) -> bool:
    """Return True only for executable test specs safe to hand to vitest/node/go/unittest/playwright/cargo."""
    norm = rel.replace("\\", "/").lstrip("./")
    low = norm.lower()
    if not low or _test_harness(low):
        return False
    if low.endswith((".d.ts", ".d.mts", ".d.cts")):
        return False
    parts = low.split("/")
    if any(seg in _NON_RUNNABLE_TEST_DIR_SEGS for seg in parts[:-1]):
        return False
    if (len(parts) >= 3 and parts[0] == "e2e" and parts[1] == "lib") or "/e2e/lib/" in low:
        return False
    base = parts[-1]
    if ".real-local." in base:
        return False
    if low.endswith(".py"):
        # Python test_* suites legitimately test helpers/fixtures/mocks (e.g. test_helpers.py)
        return bool(_PY_RUNNABLE_TEST_RE.match(base))
    if _NON_RUNNABLE_TEST_BASENAME_RE.search(base):
        return False
    if low.endswith("_test.go"):
        return True
    if low.endswith(".rs"):
        # Preserve extractor-confirmed inline Rust #[cfg(test)] modules while excluding Rust helpers/fixtures
        return "common" not in parts[:-1] and base not in _RUST_NON_RUNNABLE_BASENAMES
    if low.endswith(".swift"):
        return bool(_SWIFT_RUNNABLE_TEST_RE.match(norm.rsplit("/", 1)[-1]))
    if low.endswith((".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")):
        if _JS_DOTTED_TEST_RE.search(base):
            return True
        return bool(_JS_BARE_TEST_RE.match(base) and _is_test_file(norm))
    return False


def _expand_runnable_tests(tests_set: set[str], files_map: dict) -> list[str]:
    """Expand non-runnable test fixtures/helpers up to 2 hops into runnable test specs."""
    out = set(tests_set)
    frontier = [t for t in out if not _is_runnable_test_file(t)]
    seen = set(frontier)
    for _ in range(2):
        if not frontier:
            break
        nxt: list[str] = []
        for hf in frontier:
            hnd = files_map.get(hf, {}) or {}
            for caller in (hnd.get("tested_by") or ()):
                if _is_runnable_test_file(caller):
                    out.add(caller)
                elif (_is_test_file(caller) or _is_nonprod_fixture_file(caller)) and caller not in seen:
                    seen.add(caller)
                    nxt.append(caller)
            for caller in (hnd.get("imported_by") or ()):
                if _is_runnable_test_file(caller) and (not caller.lower().endswith(".rs") or _is_test_file(caller)):
                    out.add(caller)
                elif (_is_test_file(caller) or _is_nonprod_fixture_file(caller)) and caller not in seen:
                    seen.add(caller)
                    nxt.append(caller)
        frontier = nxt
    return sorted(t for t in out if _is_runnable_test_file(t))

def _classify_file_kind(rel: str) -> str:
    if _is_test_file(rel):
        return "test"
    if rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml")):
        return "workflow"
    if (
        rel.startswith(SQL_MIGRATION_ROOT_PREFIXES)
        or SQLITE_MIGRATION_RE.match(rel)
    ) and rel.lower().endswith(".sql"):
        return "sql-migration"
    if PAGES_API_ROUTE_RE.match(rel) and not rel.endswith((".d.ts", *ROUTE_TEST_SUFFIXES)):
        return "pages-api-route"
    if NEXT_API_ROUTE_RE.match(rel):
        return "api-route"
    if rel.endswith(".astro"):
        return "ui"
    if rel.startswith(("src/app/", "app/", "src/components/", "components/", "apps/")) and rel.endswith((".tsx", ".jsx")):
        return "ui"
    if rel.endswith(".md"):
        return "doc"
    if rel.startswith(("src/lib/", "lib/", "packages/", "api/internal/", "crates/")):
        return "lib"
    if rel.endswith((".json", ".toml", ".yml", ".yaml")):
        return "config"
    return "source"


def _strip_ts_comments_preserve_strings(src: str) -> str:
    """Strip JS/TS `//` and `/* */` comments while preserving string/template literals and line counts."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch in ("'", '"', "`"):
            q = ch
            out.append(ch)
            i += 1
            while i < n:
                c2 = src[i]
                out.append(c2)
                if c2 == "\\" and i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c2 == q:
                    break
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            i = min(n, i + 2)
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_yaml_comment(val: str) -> str:
    """Strip inline YAML # comments while respecting quotes and backslash escapes."""
    in_sq = in_dq = False
    i = 0
    while i < len(val):
        ch = val[i]
        if in_dq and ch == "\\" and i + 1 < len(val):
            i += 2
            continue
        if in_sq and ch == "'" and i + 1 < len(val) and val[i + 1] == "'":
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq:
            if i == 0 or val[i - 1].isspace():
                return val[:i].strip()
        i += 1
    return val.strip()


def _strip_toml_comment(val: str) -> str:
    """Strip inline TOML # comments while respecting quotes and escapes."""
    in_sq = in_dq = False
    i = 0
    while i < len(val):
        ch = val[i]
        if in_dq and ch == "\\" and i + 1 < len(val):
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq:
            return val[:i].strip()
        i += 1
    return val.strip()


# --- END DEFER ---
def _safe_read_text_rel(
    root_res: Path, rel: str, max_bytes: int | None = None, *,
    prefix_bytes: int | None = None, allow_edge_whitespace: bool = False,
) -> tuple[str | None, str | None]:
    """Read a contained regular file via O_NOFOLLOW | O_NONBLOCK. Returns (text, error)."""
    fp, err = _check_contained_path(root_res, rel, require_regular=True, allow_edge_whitespace=allow_edge_whitespace)
    if err or fp is None:
        return None, err
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(fp), flags)
    except OSError as exc:
        return None, f"open-error:{exc.errno}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not-regular-file"
        if max_bytes is not None and st.st_size > max_bytes:
            return None, "too-large"
        if prefix_bytes is not None:
            return os.read(fd, prefix_bytes).decode("utf-8", errors="replace"), None
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if max_bytes is not None and total > max_bytes:
                return None, "too-large"
            chunks.append(buf)
        return b"".join(chunks).decode("utf-8", errors="replace"), None
    except OSError as exc:
        return None, f"read-error:{exc.errno}"
    finally:
        os.close(fd)


def _repo_scope(root: Path) -> dict[str, list[str]]:
    """Normalize relative directory prefixes once per discovery pass. Never accept globbing or traversal."""
    if not os.path.lexists(root / ".fleet-map.json"):
        return {}
    raw, _ = _safe_read_text_rel(root, ".fleet-map.json", max_bytes=65536)
    try:
        data = json.loads(raw or "")
        _check_cleanroom_strings(data, "repository scope")
        if not isinstance(data, dict):
            raise ValueError
        scope = {}
        for key in ("exclude_prefixes", "deprioritize_prefixes"):
            prefixes = data.get(key, [])
            if not isinstance(prefixes, list):
                raise ValueError
            clean = set()
            for prefix in prefixes:
                if not isinstance(prefix, str) or re.search(r"[\x00-\x1f*?\\]", prefix):
                    raise ValueError
                rel = prefix.removesuffix("/")
                if _validate_rel_spec(rel) != rel or not rel:
                    raise ValueError
                clean.add(rel + "/")
            if clean:
                scope[key] = sorted(clean)
        return scope
    except (ValueError, RecursionError):
        sys.stderr.write("fleet-repo-map: invalid .fleet-map.json directory prefixes\n")
        raise SystemExit(2)


def _passive_tracked_path(root: Path, rel: str) -> bool:
    """Called only for Git-tracked entries after repository identity checks."""
    if not _match_cleanroom(rel):
        return False
    _, error = _check_contained_path(root, rel, check_name_cleanroom=False, require_regular=True,
                                     allow_missing=True, allow_edge_whitespace=True)
    if error:
        _refuse("unsafe tracked clean-room path")
    return True


def _safe_read_text(path: Path, root_res: Path | None = None) -> str | None:
    if root_res is not None:
        try:
            rel = path.relative_to(root_res).as_posix()
        except ValueError:
            return None
        txt, _ = _safe_read_text_rel(root_res, rel)
        return txt
    try:
        if not path.is_file() or path.is_symlink():
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _safe_read_json_rel(root_res: Path, rel: str) -> object | None:
    txt, err = _safe_read_text_rel(root_res, rel)
    if err or txt is None:
        return None
    try:
        return json.loads(txt)
    except json.JSONDecodeError:
        return None


# --- DEFER: _00_write ---
def _atomic_write_contained(root_res: Path, norm_rel: str, content: str) -> None:
    """Create non-symlink parent dirs and atomically write content inside root_res."""
    import uuid

    _, err = _check_contained_path(root_res, norm_rel, require_regular=True, allow_missing=True)
    if err:
        _refuse(f"target {norm_rel!r} failed containment ({err})")

    parts = norm_rel.split("/")
    dir_parts = parts[:-1]
    fname = parts[-1]

    # Walk/create directories anchored by dir_fd with O_NOFOLLOW
    dfd = os.open(str(root_res), os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    try:
        for seg in dir_parts:
            try:
                os.mkdir(seg, 0o755, dir_fd=dfd)
            except FileExistsError:
                pass
            next_fd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0), dir_fd=dfd)
            os.close(dfd)
            dfd = next_fd
        tmp_name = f".{fname}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
        tfd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o644,
            dir_fd=dfd,
        )
        try:
            with os.fdopen(tfd, "wb") as fh:
                tfd = -1
                fh.write(content.encode("utf-8"))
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
        try:
            os.replace(tmp_name, fname, src_dir_fd=dfd, dst_dir_fd=dfd)
        except Exception:
            try:
                os.unlink(tmp_name, dir_fd=dfd)
            except OSError:
                pass
            raise
    finally:
        os.close(dfd)


# --- END DEFER ---
def _find_sibling_tool(name: str) -> str | None:
    here = Path(__file__).resolve().parent / name
    if here.is_file() and os.access(here, os.X_OK):
        return str(here)
    return shutil.which(name)


def _tool_supports_no_cache(path: str) -> bool:
    try:
        r = subprocess.run([path, "status", "--help"], capture_output=True, text=True, timeout=5)
        return r.returncode == 0 and "--no-cache" in (r.stdout + r.stderr)
    except (OSError, subprocess.TimeoutExpired):
        return False


def _repo_name(root: Path, info: _GitInfo | None = None) -> str:
    if info is not None:
        match = re.search(r"[:/]([^/]+?)(?:\.git)?$", info.origin)
        if match:
            return match.group(1)
    elif os.path.lexists(root / ".git"):
        try:
            r = subprocess.run(
                _git_cmd(root, ["config", "--get", "remote.origin.url"]),
                env=_sanitized_git_env(),
                capture_output=True,
                text=True,
                errors="surrogateescape",
                timeout=3,
            )
            if r.returncode == 0:
                url = r.stdout.strip()
                m = re.search(r"[:/]([^/]+?)(?:\.git)?$", url)
                if m and m.group(1):
                    return m.group(1)
        except (OSError, subprocess.TimeoutExpired):
            pass
    pj = _safe_read_json_rel(root.resolve(), "package.json")
    if isinstance(pj, dict) and isinstance(pj.get("name"), str) and pj["name"].strip():
        nm = pj["name"].strip()
        return nm.split("/")[-1] if nm.startswith("@") and "/" in nm else nm
    return root.resolve().name
