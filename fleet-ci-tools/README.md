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
