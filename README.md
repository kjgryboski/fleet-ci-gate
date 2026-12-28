# fleet-ci-gate

Zero-dependency Node 24+ supply-chain admission gate, lockfile-native npm ECDSA/SLSA provenance verifier, reusable GitHub Actions workflow, and shared SHA-pinned CI tools container image (`ghcr.io/kjgryboski/fleet-ci-gate-tools`).

## Components
- `deps-admission-gate.mjs`: Fail-closed PR dependency admission gate (budget ceilings, lockfile integrity, install-script guard, retired packages, 48h npm soak, OSV batch CVE check, ECDSA/SLSA provenance regression guard, optional BOM check, optional `--first-party-pkg` / `--first-party-repo` verification).
- `npm-provenance-audit.mjs`: Lockfile-native npm registry ECDSA signature + integrity + SLSA provenance verifier.
- `.github/workflows/reusable-deps-admission-gate.yml`: Reusable `workflow_call` workflow pinned by 40-char commit SHA.
- `.github/workflows/reusable-repo-map-refresh.yml`: Reusable post-merge structural map refresh + `repo-graph.json` workflow; see `docs/generated/REPO-MAP.md`.
- `fleet-ci-tools/`: Container image bundling `@lhci/cli`, `lighthouse`, `@stryker-mutator/core`, `react-doctor`, headless Chromium, and Python repo-mapping analyzers (`fleet-repo-map`, `route-auth-map`, `sql-rpc-map`) outside application lockfiles.

## Testing
```bash
node --test deps-admission-gate.test.mjs npm-provenance-audit.test.mjs
python3 -m unittest discover -s fleet-ci-tools/tests -v
```
