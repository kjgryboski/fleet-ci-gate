# fleet-ci-tools

Shared SHA-pinned OCI container (`ghcr.io/kjgryboski/fleet-ci-gate-tools`) bundling CI-only scanners and
deterministic repository mapping analyzers so application lockfiles stay minimal:

- Node scanners: `@lhci/cli`, `lighthouse`, `@stryker-mutator/core`, `react-doctor`, and headless Chromium on Node 24 Alpine.
- Python analyzers (`/opt/fleet-ci-tools/bin/`): `fleet-repo-map` (CommonMark via `py3-markdown-it-py`), `route-auth-map`, and `sql-rpc-map`.

## Rebuilding fleet-repo-map

Edit `src/fleet_repo_map/_*.py` and run `python3 scripts/build_fleet_repo_map.py` from
this directory. Commit the generated `bin/fleet-repo-map` alongside the sources.
The builder joins the eight modules in filename order into a single executable
with one shared namespace. The container and standalone installations only need
the binaries.

`python3 scripts/build_fleet_repo_map.py --check` checks Python 3.10 syntax in each
module, the combined program and the source strings recovered from its syntax
tree. It also verifies the executable byte for byte.

## Incremental repository maps

With a complete 2.5.x CI graph, live queries use HEAD or the main merge base and
reparse up to 50 changed files and affected dependents. Parser changes, sparse
checkouts, discovery inputs, and changes that can invalidate global resolution
fall back to a cold build. A patched graph records its base SHA and dirty count.
The live JSON cache stores changed file rows against a digest of the CI artifact.
If that artifact changes or is evicted, the next graph read rebuilds the result.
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
A clean hydrated checkout uses the repository name, commit and worktree
fingerprint in the filename so two worktrees can reuse their own indexes.
Other checkouts use the live fingerprint. An incremental edit is indexed on first
reuse so a series of edits does not rewrite a large index at each save.
`graph`, `fleet-graph` and `overlay` continue to use JSON. Missing SQLite support,
corruption or a mismatched index falls back to the normal graph path. The index
budget is 16 files, 128 MiB and 14 days. `--no-cache` bypasses all graph caches.

Both `bin/fleet-repo-map` and `python3 bin/fleet-repo-map` run the same plain-text
Python script. They work with a read-only installation and leave no bytecode
beside the executable. The CLI compiles the embedded graph builders on demand.
SQLite hits skip that work. Large query and reporting helpers are grouped by
command with `DEFER` markers in the sources. Python callers loading the script as
a module can access the same helpers through module-level `__getattr__`.

## Differential and performance checks

From the repository root, run each check in the Hetzner short-run lane.

```sh
hz --time 2m 'pnpm --dir fleet-ci-tools install --frozen-lockfile --ignore-scripts && PYTHONPATH=fleet-ci-tools/tests python3 -B -m unittest -v test_incremental_differential'
hz --time 2m 'pnpm --dir fleet-ci-tools install --frozen-lockfile --ignore-scripts && python3 fleet-ci-tools/scripts/benchmark_mixed10k.py --rounds 3'
```

The differential suite uses seed `20261229` for 35 eligible edits and 15 fallback
cases. It checks all graph facts and seven JSON query results, with cache flags
and hydration metadata asserted separately.

The benchmark builds 10,000 tracked files, seeds a private CI artifact and primes
the SQLite index. It times fresh CLI processes through exit, including Git checks.
Each round takes five warm samples per command and five first-query samples per
dirty file count from one through five. Edits change an integer, a boolean, both,
an operator, and a function call. The trusted TypeScript AST marks simple literal
and arithmetic spans whose values can change without changing dependencies. An
edit outside those spans, such as introducing a call, requires a fresh parse.
Use `--rounds 3` for 15 samples per median. The JSON report includes raw times.
The script exits nonzero if any warm median reaches 150 ms or any dirty median
reaches 200 ms.
