"""Compare fresh, snapshot and incremental scans in separate long-lived VMs."""

import argparse
import csv
import json
import math
import os
import sys
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory, TemporaryFile

from bench.scanner.source_memory import FILES, generate

MODES = ("fresh", "snapshot", "incremental")


def trial(root, mode, edits, clients, sources, apps):
    args = [
        "elixir", "-pa", "_build/prod/lib/jason/ebin",
        "-pa", "_build/prod/lib/sobelow/ebin", "bench/incremental/measure.exs",
        str(root), mode, str(edits), str(clients),
    ]
    with TemporaryFile() as output:
        actions = [(os.POSIX_SPAWN_DUP2, output.fileno(), 1)]
        pid = os.posix_spawnp(args[0], args, os.environ, file_actions=actions)
        _, status, usage = os.wait4(pid, 0)
        if status:
            raise RuntimeError(f"{mode} failed with {os.waitstatus_to_exitcode(status)}")
        output.seek(0)
        data = json.load(output)

    samples = data["samples"]
    latencies = sorted(s["ms"] for s in samples)
    peak = usage.ru_maxrss / (1024**2 if sys.platform == "darwin" else 1024)
    stats = [
        data["initial"]["ms"], median(latencies),
        latencies[math.ceil(0.95 * len(samples)) - 1],
        median(s["link_ms"] for s in samples),
        peak, data["rss_kib"] / 1024, data["cache_bytes"] / 1024**2,
    ]
    rows = [data["initial"]] + samples
    if len(rows) != 1 + edits * clients:
        raise RuntimeError("missing samples")
    for index, row in enumerate(rows):
        edit = math.ceil(index / clients)
        grades = ["low" if edit % 2 else "high"] + ["high"] * (apps - 1)
        if (row["scanned"] != sources or row["grades"] != grades
                or row["exit"] != int("high" in grades)):
            raise RuntimeError(f"{mode} unexpected coverage, grades or exit at edit {edit}")
    expected = [(s["digest"], s["reads"], s["checks"] + s["reused"]) for s in rows]
    counters = ("reads", "parses", "checks", "reused", "changed")
    work = [median(s[k] for s in samples) for k in counters]
    for key in ("flow_evaluated", "flow_reused"):
        work.append(median(s[key] for s in samples) if mode == "incremental" else "")
    return expected, [round(x, 2) for x in stats] + work


def compare(writer, trial_number, profile, files, edits, clients):
    with TemporaryDirectory() as directory:
        root = Path(directory)
        apps = [root / "apps" / name for name in ("a", "b")] if profile == "umbrella" else [root]
        for app in apps:
            (app / "lib").mkdir(parents=True)
            generate(app, profile, files)
        caller = apps[0] / "lib" / "entry.ex"
        original = caller.read_bytes()
        sources = (files + 2) * len(apps)
        # Rotate execution order across trials. Each mode starts from the
        # original bytes and must match the fresh VM, wherever it runs.
        first = (trial_number - 1) % len(MODES)
        results = {}
        for mode in MODES[first:] + MODES[:first]:
            caller.write_bytes(original)
            results[mode] = trial(root, mode, edits, clients, sources, len(apps))

        reference, _ = results["fresh"]
        for mode in MODES:
            observed, stats = results[mode]
            for index, (actual, expected) in enumerate(zip(observed, reference)):
                if actual != expected:
                    raise RuntimeError(f"{profile} {mode} diverged at request {index}")
            writer.writerow([trial_number, profile, sources, edits, clients, mode, *stats])
            sys.stdout.flush()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edits", type=int, default=20)
    parser.add_argument("--files", type=int, default=FILES)
    parser.add_argument("--runs", type=int, default=1)
    args = parser.parse_args()
    if min(args.edits, args.files, args.runs) < 1:
        parser.error("edits, files and runs must be positive")

    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow("run profile files edits clients mode initial_ms p50_ms p95_ms link_ms peak_mib "
                    "retained_mib cache_mib reads parses checks reused changed "
                    "flow_evaluated flow_reused".split())
    for run in range(1, args.runs + 1):
        for profile in ("pipelines", "controllers", "project"):
            compare(writer, run, profile, args.files, args.edits, 1)
        compare(writer, run, "umbrella", min(10, args.files), args.edits, 1)
        compare(writer, run, "pipelines", min(100, args.files), args.edits, 4)


if __name__ == "__main__":
    main()
