#!/usr/bin/env python3
"""Reproducible mixed10k wall-clock gates. Run via hz --time 2m from the project root."""
from __future__ import annotations

import argparse
import gzip
import json
import os
from pathlib import Path
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import types

TOOL = Path(__file__).resolve().parents[1] / "bin" / "fleet-repo-map"
QUERIES = {
    "health": ["health"],
    "risk-rank": ["risk-rank", "--top", "20"],
    "slice": ["slice", "src/lib/m1232.ts", "--hops", "2"],
    "blast-radius": ["blast-radius", "public.items42"],
    "tests-for": ["tests-for", "src/lib/m1232.ts"],
    "pack": ["pack", "src/app/api/items42/route.ts"],
}


EDITS = ("integer", "boolean", "both", "operator", "call")


def ts_source(i: int, value: int, *, edit: str = "") -> str:
    active = "false" if edit in ("boolean", "both") else "true"
    operand = f"f{i-1}(x)" if edit == "call" else "x"
    op = "-" if edit == "operator" else "+"
    return (f"import {{ f{i-1} }} from './m{i-1}';\n" if i else "") + (
        f"export function f{i}(x: number) {{ return {active} ? {operand} {op} {value} : x; }}\n"
    )


def fixture(root: Path) -> str:
    """7,500 production files, 1,500 tests, 200 migrations, 800 docs/config files."""
    count = 0

    def put(rel: str, text: str):
        nonlocal count
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
        count += 1

    put("package.json", '{"name":"mixed10k","dependencies":{"next":"16"}}')
    put("go.mod", "module example.org/mixed\n")
    put("tsconfig.json", '{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"]}}}')
    for i in range(3600):
        put(f"src/lib/m{i}.ts", ts_source(i, i))
    for i in range(300):
        put(f"src/services/s{i}.ts",
            f"export const read = () => db.from('items{i % 200}').select('*');\n")
    for i in range(200):
        put(f"src/app/api/items{i}/route.ts",
            f"import {{ read }} from '@/services/s{i}';\n"
            f"export async function GET() {{ requireAdmin(); await db.rpc('get_items{i}'); return read(); }}\n")
        put(f"supabase/migrations/{i:04}_items.sql",
            f"CREATE TABLE public.items{i} (id int);\n"
            f"CREATE FUNCTION public.get_items{i}() RETURNS int LANGUAGE SQL AS "
            f"$$ SELECT count(*)::int FROM public.items{i}; $$;\n")
    for i in range(400):
        put(f"src/components/card{i}.tsx", f"export const read = () => fetch('/api/items{i % 200}');\n")
    for i in range(1600):
        put(f"tools/m{i}.py", f"from tools import m{i // 2}\ndef render(): return {i}\n")
    for i in range(1400):
        put(f"pkg/g{i // 10}/m{i}.go", f"package g{i // 10}\nfunc Compute{i}() int {{return {i}}}\n")
    for i in range(750):
        put(f"tests/m{i}.test.ts", f"import {{f{i * 4}}} from '../src/lib/m{i * 4}'; f{i * 4}(0);\n")
    for i in range(500):
        put(f"tests/test_m{i}.py", f"from tools import m{i}\n")
    for i in range(250):
        put(f"pkg/g{i // 10}/m{i}_test.go", f"package g{i // 10}\nfunc TestCompute{i}() {{Compute{i}()}}\n")
    for i in range(797):
        put(f"docs/note{i}.md", f"# Topic {i}\n")
    assert count == 10000

    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()

    git("init", "-q", "-b", "main")
    git("add", "-A")
    git("-c", "user.name=Benchmark", "-c", "user.email=bench@example.com", "commit", "-qm", "mixed10k")
    return git("rev-parse", "HEAD")


def load_tool():
    # The untimed reference uses the same source bytes as every CLI invocation.
    # Leave the install directory and interpreter bytecode settings untouched.
    module = types.ModuleType("maps_bench")
    module.__file__ = str(TOOL)
    exec(compile(TOOL.read_bytes(), str(TOOL), "exec"), vars(module))
    return module


def cli(root, arguments):
    """Time process creation through exit. Decode and verify the reply outside the timer."""
    command = [str(TOOL), *arguments, "--root", str(root), "--json"]
    start = time.perf_counter_ns()
    out = subprocess.check_output(command, cwd=root, timeout=30)
    elapsed = (time.perf_counter_ns() - start) / 1_000_000
    reply = json.loads(out)
    assert reply["ok"] and not reply["incomplete"], reply
    return elapsed, reply


def measure(mod, root, cache, sha, rounds):
    # Prime a CI-keyed index. A fallback would recreate it, changing its identity.
    _, first = cli(root, QUERIES["health"])
    assert first["cache_hit"] and first["ts_parser"] == "typescript-ast"
    fp = mod._compute_live_fingerprint(root, "graph", "full", "")
    index = cache / f"graph-idx-ci-mixed10k-{sha[:12]}-{fp[:12]}.sqlite"
    before = index.stat()
    db = sqlite3.connect(index.as_uri() + "?mode=ro&immutable=1", uri=True)
    try:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert db.execute("SELECT count(*) FROM files").fetchone() == (9200,)
    finally:
        db.close()
    warm = {k: [] for k in QUERIES}
    names = list(QUERIES)
    for turn in range(rounds * len(EDITS)):
        start = turn % len(names)
        for key in names[start:] + names[:start]:
            ms, reply = cli(root, QUERIES[key])
            assert reply["cache_hit"]
            if key == "tests-for":
                assert "tests/m308.test.ts" in reply["affected_tests"]
            warm[key].append(ms)
    after = index.stat()
    assert os.path.samestat(before, after) and before.st_mtime_ns == after.st_mtime_ns
    print("Warm CLI ms", medians(warm), file=sys.stderr, flush=True)

    # Every timed call follows a new worktree change. Vary literal values, an
    # operator and a function call, including edits requiring a new TS AST batch.
    live, = cache.glob("graph-*.json.gz")
    dirty = {}
    for count in range(1, 6):
        samples = []
        for sample, edit in enumerate(EDITS * rounds):
            for i in range(1232, 1232 + count):
                path = root / f"src/lib/m{i}.ts"
                value = i if edit == "boolean" else (i + 10000 + sample)
                path.write_text(ts_source(i, value, edit=edit), encoding="utf-8")
            old = live.stat()
            ms, reply = cli(root, QUERIES["slice"])
            assert not reply["cache_hit"] and not os.path.samestat(old, live.stat())
            with gzip.open(live) as fh:
                fingerprint = json.load(fh)["_fingerprint"]
            graph = mod._live_cache_load(root, "graph", "full", "", fingerprint)
            assert graph["incremental_overlay"] and graph["hydrated_from_ci"]
            assert graph["hydrated_base_sha"] == sha and graph["incremental_dirty_count"] == count
            assert graph["stats"]["ts_parser"] == "typescript-ast" and not graph["incomplete"]
            samples.append(ms)
        dirty[str(count)] = samples
        print(f"Dirty {count} CLI ms", [round(t, 2) for t in samples], file=sys.stderr, flush=True)
    return warm, dirty


def medians(groups):
    return {k: round(statistics.median(values), 3) for k, values in groups.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=1, help="repeat five samples per command and edit size")
    args = parser.parse_args()
    if args.rounds < 1 or not __debug__:
        parser.error("run without -O and with at least one round")
    with tempfile.TemporaryDirectory(prefix="mixed10k-") as td:
        tmp = Path(td)
        root = tmp / "mixed10k"
        os.environ.update(FLEET_REPO_MAP_CACHE_DIR=str(tmp / "cache"), FLEET_REPO_MAP_STATE_DIR=str(tmp / "state"),
                          XDG_RUNTIME_DIR=str(tmp / "runtime"))
        mod = load_tool()
        sha = fixture(root)
        graph, _ = mod.build_repo_graph(root, no_cache=True)
        stats = graph["stats"]
        assert not graph["incomplete"] and stats["tracked_files"] == 10000, graph["errors"]
        assert stats["ts_parser"] == "typescript-ast" and not stats["skipped_large_files"]
        assert stats["api_routes"] == stats["sql_tables"] == stats["sql_rpcs"] == 200
        artifact = mod._ci_cache_save(graph["repo"], sha, graph)
        assert artifact is not None
        files = graph["nodes"]["files"]
        rank_inputs = [{f: row[field] for f, row in files.items() if field in row}
                       for field in ("lang", "imports", "type_imports", "exports")]
        assert sum(not mod._is_test_file(f) for f in rank_inputs[0]) == 7500
        in_memory = {"risk-rank": [], "blast-radius": [], "hubs_and_cycles": []}
        for _ in range(5):
            start = time.perf_counter_ns()
            mod._compute_risk_rank(graph)
            in_memory["risk-rank"].append((time.perf_counter_ns() - start) / 1_000_000)
            start = time.perf_counter_ns()
            mod._query_blast_radius(graph, "public.items42")
            in_memory["blast-radius"].append((time.perf_counter_ns() - start) / 1_000_000)
            start = time.perf_counter_ns()
            rank = mod._compute_hubs_and_cycles(*rank_inputs)
            in_memory["hubs_and_cycles"].append((time.perf_counter_ns() - start) / 1_000_000)
            assert rank["hubs"] == graph["hubs"] and rank["cycles"] == graph["cycles"]
        warm, dirty = measure(mod, root, tmp / "cache/fleet-repo-map", sha, args.rounds)

    passed = all(statistics.median(v) < limit for series, limit in ((warm, 150), (dirty, 200))
                 for v in series.values())
    result = {
        "benchmark": "mixed10k", "version": mod.VERSION, "python": sys.version.split()[0],
        "tracked_files": stats["tracked_files"], "indexed_files": stats["indexed_code_files"],
        "ts_parser": stats["ts_parser"], "samples_per_median": len(EDITS) * args.rounds,
        "warm_cli_median_ms": medians(warm), "dirty_slice_cli_median_ms": medians(dirty),
        "in_memory_median_ms": medians(in_memory), "edit_order_per_round": EDITS,
        "dirty_samples_ms": {k: [round(x, 3) for x in v] for k, v in dirty.items()},
        "warm_samples_ms": {k: [round(x, 3) for x in v] for k, v in warm.items()},
        "passed": passed,
    }
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
