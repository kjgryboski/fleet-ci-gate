# fleet-ci-tools

Shared SHA-pinned OCI container (`ghcr.io/kjgryboski/fleet-ci-gate-tools`) bundling CI-only scanners and
deterministic repository mapping analyzers so application lockfiles stay minimal:

- Node scanners: `@lhci/cli`, `lighthouse`, `@stryker-mutator/core`, `react-doctor`, and headless Chromium on Node 24 Alpine.
- Python analyzers (`/opt/fleet-ci-tools/bin/`): `fleet-repo-map` (CommonMark via `py3-markdown-it-py`), `route-auth-map`, and `sql-rpc-map`.

## Rebuilding fleet-repo-map

Edit `src/fleet_repo_map/_*.py` and run `python3 -B scripts/build_fleet_repo_map.py` from
this directory. Commit the generated `bin/fleet-repo-map` alongside the sources.
The builder joins the modules in filename order into a single executable
with one shared namespace. The container and standalone installations only need
the binaries. Keep the three commands together. `route-auth-map` reads the adjacent
`fleet-repo-map` to share its trusted TypeScript runtime and workspace resolver.

`python3 -B scripts/build_fleet_repo_map.py --check` checks Python 3.10 syntax in each
module, the combined program and the source strings recovered from its syntax
tree. It also verifies the executable byte for byte.

## Reading a 2.9 graph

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
Use `// @public-route` or `// route-auth: public` immediately above a
deliberately public handler. Route-auth-map 3.1 also recognizes cookie-only
logout operations, entry guards and delegated calls. Node dispatchers respect
the registration order, receiver and path prefix of Express middleware.
Origin checks and service-role clients alone do not establish authentication.

## Repository scope

Set directory prefixes in `.fleet-map.json` at the repository root. For example,
`{"exclude_prefixes":["snapshots/"],"deprioritize_prefixes":["fork/"]}` removes
snapshot sources from discovery and keeps forked code available for queries.
Deprioritized files follow first-party files in `risk-rank` and stay out of
hub and cycle calculations. Changes to these settings invalidate the graph.
The tools also recognize `fixes-YYYYMMDD` archives and treat E2E scripts and
stub or sink modules as test harnesses.

After verifying the repository, passive Git diff, staged and live scans skip
tracked consumer paths behind the clean-room boundary. Explicit path lists
and targets remain subject to hard refusal, as do repository roots, remotes,
branch names, working directories and unsafe symlinks.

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

## Environment references and names-only plans

`nodes.env_vars` maps a static variable name to its sorted caller files.
The graph records reads in TypeScript, JavaScript, Go, Python, Rust, Swift
and PowerShell. Only names matching `[A-Z][A-Z0-9_]{2,}` are eligible.
The analyzer skips dynamic names and clean-room identifiers. It never
reads environment values or dotenv files to populate this field.

`fleet-repo-map env-audit --plan names.json --json` compares the current
repository with a names-only plan such as
`{"repos":{"demo":["API_REGION","WORKER_QUEUE"]}}`. Infisical sync-plan-v2
exports use active project syncs' `expected_keys` and `secret_references`
keys. An explicit sync repository selects the destination. Dropped syncs
and counts without names do not contribute keys.

`missing_from_plan` lists code references absent from that plan.
`unreferenced_in_code` lists planned names without a static read. Check
dynamic lookups and platform-provided variables before retiring a name.
`repo_in_plan` distinguishes a missing repository from an empty entry.
Differences are informational. Invalid or value-bearing plans fail with
exit 1, and a clean-room token anywhere in the plan triggers exit 2.
Plan data stays out of the graph and caches, including after hydration.

## Cross-repository contracts

`nodes.external_http_calls` holds up to 200 distinct calls per repository.
HTTP and mobile calls carry a registered destination and a normalized path.
Supabase calls group literal table names by client destination and caller file.
Relative paths without a known origin can still contribute to local `ui_callers`.

`fleet-repo-map fleet-graph --json --markdown-out FLEET-CONTRACT-GRAPH.md`
joins complete, hydrated schema-1 graphs from 2.3.x through 2.9.x.
`http_contracts`, `mobile_contracts` and `xrepo_supabase` contain verified
matches. `external_webhooks` lists known inbound providers. Missing, ambiguous
and external targets stay in `unverified_or_external_http` for diagnosis.
For example, `fleet-repo-map fleet-impact propvault:/api/export/rules --json`
lists verified callers in `cross_repo_consumers`. Query a caller file to see
its `cross_repo_providers`.

## Context and test selection

`pack` and `diff-impact` read `~/.local/state/fleet-repo-map/fleet-graph.json`
when present. Use `--fleet-graph PATH` to select another file. Verified HTTP,
mobile, Supabase and vault-core links appear in `xrepo_callers` and
`xrepo_providers`. The state directory follows `FLEET_REPO_MAP_STATE_DIR`.
Optional local context is read at query time, including on SQLite hits.

`pack` defaults to an estimated 1,500 Markdown tokens (four characters per
token). JSON retains the structured details. Outside CI, an existing local
`fsfs` index can add up to three ADR or runbook paths. The offline search
times out after 1.5 seconds. It looks in `$XDG_STATE_HOME/fsfs-indexes/<repo>`
(by default `~/.local/state/fsfs-indexes/<repo>`) before trying local `.fsfs`
and shared data directories. Set `FSFS_INDEX_DIR` to override discovery or
pass `--no-fsfs` to disable lookup.

`pack` and `risk-rank` read `telemetry/<repo>-snapshots.jsonl` under the state
directory, or use `--telemetry-dir DIR`. Exact HTTP buckets use the latest
observation per interval and skip overlaps. Without buckets the latest
`http_window_days` snapshot wins. A route is hot at 100 or more hits per
observed day, warm below that with positive traffic, cold at an explicit zero,
and unobserved without counts. A hot untested route adds 20 risk points once
per file.

```sh
fleet-repo-map pack src/app/api/export/rules/route.ts
fleet-repo-map tests-for --base origin/main --cross-repo --max-slot-s 90 --cmd
```

`--cross-repo` lists consumer test files and commands in `cross_repo_tests`.
Embedded apps use their parent checkout for test discovery and execution.
Commands for other checkouts assume sibling directories. Review runner
selection in the consumer checkout. `--max-slot-s` groups runnable
tests into independent `hz --time 2m` commands. JSON includes `sharded_cmds`
and per-shard estimates. `--timings PATH` overrides `test-timings/<repo>.json`,
a mapping from test file to seconds. Unknown durations cost three seconds.
An indivisible suite or package can exceed a slot and is marked `over_budget`.
Swift tests remain listed separately for a compatible host.

## PR governance

`fleet-repo-map invariants --base origin/main --strict-exit` limits checks to
the changed files and affected surfaces. It returns 1 for unsuppressed errors.
Without a scope it checks the whole graph. `--only` and `--exclude` select
rules. Use `.fleet-invariants.json` for exact rule, target and reason exceptions.
Duplicate JSON keys anywhere in the allowlist cause an input error (exit 2).

* `xrepo_contract_breakage` reports edits or removals of a verified provider
  route or table. A full scan also reports contracts missing from the current
  graph. This triggers `TIER_3` review even if the edit preserves compatibility.
* `sql_column_drift` checks literal Supabase select lists, equality filters and
  object inserts against replayed column names. It skips incomplete schemas
  and dynamic expressions. A full check warns and a scoped check reports errors.
* `webhook_signature_missing` checks mapped provider webhook handlers and their
  direct imports for verification calls or signature header access. Treat the
  result as static evidence and review the actual verification logic separately.

`diff-impact --markdown` includes the rule counts, standing policy references
and review triggers. `TIER_0` covers documentation and tests, `TIER_1` ordinary
code, `TIER_2` protected light review and `TIER_3` protected two-family review.
The reusable PR workflow defaults `invariants_mode` to `observe`. Set it to
`enforce` to block scoped errors independently of structural map drift.

`fleet-repo-map health --ratchet` compares live health with the limits present
in `.fleet-map-ratchet.json`. A regression or incomplete graph exits 1. An empty
route inventory has no auth percentage to compare.

```json
{"max_runtime_cycles": 2, "min_auth_pct": 95, "max_invariant_errors": 0, "max_untested_routes": 8}
```

## Runtime telemetry

`fleet-repo-map overlay --telemetry telemetry.json --min-window-days 60 --json`
reports `window_sufficient` for database counters and `route_window_sufficient`
for HTTP observations. A `snapshot_diff` window runs from `window_start` to
`collected_at` and requires `stats_reset_stable: true`. A null `stats_reset`
is valid. Any recorded reset must precede or equal the start. Legacy snapshots
continue to measure elapsed time from `stats_reset`.

Set `http_window_days` to the measured HTTP coverage to evaluate routes
independently. For route counts alone, use `window_mode: "http_only"` with that
coverage and a `routes` array. Unobserved database objects remain unobserved.
Incomplete or sparse graphs cannot produce zero-hit candidates.

## Incremental repository maps

With a complete 2.9.x CI graph, live queries use HEAD or the main merge base and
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
budget defaults to four files, 60 MiB and 14 days since last use. Set
`FLEET_REPO_MAP_SQLITE_MAX_FILES` or `FLEET_REPO_MAP_SQLITE_MAX_MB` to change
the shared limits. `--no-cache` bypasses all graph caches.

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
