# fleet-ci-tools

Shared SHA-pinned OCI container (`ghcr.io/kjgryboski/fleet-ci-gate-tools`) bundling CI-only scanners and
deterministic repository mapping analyzers so application lockfiles stay minimal:

- Node scanners: `@lhci/cli`, `lighthouse`, `@stryker-mutator/core`, `react-doctor`, and headless Chromium on Node 24 Alpine.
- Python analyzers (`/opt/fleet-ci-tools/bin/`): `fleet-repo-map` (CommonMark via `py3-markdown-it-py`), `route-auth-map`, and `sql-rpc-map`.

## Rebuilding fleet-repo-map

Edit `src/fleet_repo_map/_*.py` and run `python3 -B scripts/build_fleet_repo_map.py` from
this directory. Commit the generated `bin/fleet-repo-map` alongside the sources.
The builder joins the eight modules in filename order into a single executable
with one shared namespace. The container and standalone installations only need
the binaries. Keep the three commands together. `route-auth-map` reads the adjacent
`fleet-repo-map` to share its trusted TypeScript runtime and workspace resolver.

`python3 -B scripts/build_fleet_repo_map.py --check` checks Python 3.10 syntax in each
module, the combined program and the source strings recovered from its syntax
tree. It also verifies the executable byte for byte.

## Reading a 2.6 graph

Graph schema 1 keeps the existing top-level keys. `stats.api_routes` counts HTTP
routes across App Router, Pages Router and standalone Node and Python servers.
`stats.pages_api_routes` and `stats.http_routes` give the latter two counts.
MCP tools use `mcp:<name>`, method `TOOL` and auth class `local-ipc`. Query them
with `pack`, `blast-radius` or `diff-impact`. HTTP health counts exclude them.

For a multi-method endpoint, inspect `method_auth` and `unguarded_methods`.
The route summary can contain a guard even when a sibling mutation has none.
`route-auth-map audit --json` reports the parser. With a trusted TypeScript
installation it follows static imports, literal dynamic imports and local calls
through two module hops. If Node or TypeScript is unavailable, `regex-fallback`
provides an inventory without inferring authentication from names in the text.
Use `// route-auth: public` immediately above a deliberately public handler.
Origin checks and service-role clients alone do not establish authentication.

Route `tested_by` lists the tests attributed to that URL or its handlers. A
file's list can include tests of several routes. `ui_callers` shows up to 40
direct clients and screens, and `ui_wrapper_files` shows up to 16 intermediate
files. Start with `pack path/to/screen.tsx` to follow `calls_routes` forward.
The graph follows named imports, returned client methods, hooks and views,
including executable Astro scripts and Swift client calls.

SQL nodes distinguish `sql-table`, `sqlite-table` and `duckdb-table`. DuckDB
views are in `nodes.sql_views` with their referenced tables, views and service
files. For example, `fleet-repo-map pack duckdb.v_orders --json` follows a
view to its underlying streams.

## Incremental repository maps

With a complete 2.6.x CI graph, live queries use HEAD or the main merge base and
reparse up to 50 changed files and affected dependents. Parser changes, sparse
checkouts, discovery inputs, server dispatch or database schema changes,
and changes that can invalidate global resolution
fall back to a cold build. A patched graph records its base SHA and dirty count.
The live JSON cache stores changed file rows against a digest of the CI artifact.
If that artifact changes or is evicted, the next graph read rebuilds the result.
Use `fleet-repo-map graph --live` to inspect these fields or `--no-cache` for a
fresh scan.

To analyze selected Next.js handlers and their reachable wrappers, supply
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
For the full Python suite, keep the checkout fixed and run shards 1 through
12. The runner uses CI's unittest discovery, sorts test IDs and distributes
them round-robin. Each run prints the same full-suite digest and its own count.

```sh
for index in $(seq 1 12); do
  hz --time 2m "pnpm --dir fleet-ci-tools install --frozen-lockfile --ignore-scripts && PYTHONDONTWRITEBYTECODE=1 python3 -B fleet-ci-tools/scripts/run_map_test_shard.py $index 12" || break
done
hz --time 2m 'node --test deps-admission-gate.test.mjs npm-provenance-audit.test.mjs'
```

Use these commands to check the build, rerun just the differential cases or
measure query latency.

```sh
hz --time 2m 'python3 -B fleet-ci-tools/scripts/build_fleet_repo_map.py --check'
for group in ASTEdits RegexEdits Fallbacks; do
  hz --time 2m "pnpm --dir fleet-ci-tools install --frozen-lockfile --ignore-scripts && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=fleet-ci-tools/tests python3 -B -m unittest test_incremental_differential.$group"
done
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
