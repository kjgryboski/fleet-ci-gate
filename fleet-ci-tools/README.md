# fleet-ci-tools

Shared SHA-pinned OCI container (`ghcr.io/kjgryboski/fleet-ci-gate-tools`) bundling CI-only scanners and
deterministic repository mapping analyzers so application lockfiles stay minimal:

- Node scanners: `@lhci/cli`, `lighthouse`, `@stryker-mutator/core`, `react-doctor`, and headless Chromium on Node 24 Alpine.
- Python analyzers (`/opt/fleet-ci-tools/bin/`): `fleet-repo-map` (CommonMark via `py3-markdown-it-py`), `route-auth-map`, and `sql-rpc-map`.

## Rebuilding fleet-repo-map

Edit `src/fleet_repo_map/_*.py` and run `python3 scripts/build_fleet_repo_map.py` from
this directory. Commit the generated `bin/fleet-repo-map` alongside the sources.
The builder joins the modules in filename order into a single executable with one
shared namespace. The container and standalone installations only need the binaries.

`python3 scripts/build_fleet_repo_map.py --check` checks Python 3.10 syntax in each
module and the combined program, then verifies the executable byte for byte.

## Incremental repository maps

With a complete 2.5.x CI graph, live queries use HEAD or the main merge base and
reparse up to 50 changed files and affected dependents. Parser changes, sparse
checkouts, discovery inputs, and changes that can invalidate global resolution
fall back to a cold build. A patched graph records its base SHA and dirty count.
Use `fleet-repo-map graph --live` to inspect these fields or `--no-cache` for a
fresh scan.

To analyze selected Next.js handlers and their static delegation targets, supply
up to 50 NUL-terminated repository-relative paths. This command bypasses caches.

```sh
printf '%s\0' src/app/api/example/route.ts | route-auth-map analyze-files --root . --files-from - --json
```

## Fast local queries

`health`, `risk-rank`, `slice`, `blast-radius`, `diff-impact`, `tests-for`, `pack`
and `brief` can read an immutable SQLite index in the private live cache directory.
A clean hydrated checkout uses the repository name and commit in the filename.
Other checkouts use the live fingerprint. An incremental edit is indexed on first
reuse so a series of edits does not rewrite a large index at each save.
`graph`, `fleet-graph` and `overlay` continue to use JSON. Missing SQLite support,
corruption or a mismatched index falls back to the normal graph path. The index
budget is 16 files, 128 MiB and 14 days. `--no-cache` bypasses all graph caches.

The executable uses `env -S` and Python's isolated source loader to reuse the
interpreter's standard bytecode cache beside the installed tool when writable.
The image includes GNU coreutils for this launch mode. To run on systems without
`env -S`, invoke `python3 bin/fleet-repo-map` directly. Both entry points execute
the same generated Python source and require no daemon.
