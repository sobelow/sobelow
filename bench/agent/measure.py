"""Repeatable adapter timings. Uses only copies of the public quality fixture."""

import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from statistics import median
from time import perf_counter

from test.support.agent.client import BINARY, BUDGET, FIXTURE, MODES, connect, normalized
from test.support.agent.edits import edit


def fixture(root, copies):
    shutil.copytree(FIXTURE, root)
    for number in range(1, copies):
        for source in (FIXTURE / "lib").glob("*.ex"):
            target = root / "lib" / f"copy_{number}_{source.name}"
            target.write_text(source.read_text().replace("Quality", f"Sample{number}"))


def compact(value):
    return len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode())


def elapsed(start):
    return (perf_counter() - start) * 1000


def one_shot(root, count, runs):
    controller = root / "lib/page_controller.ex"
    source = controller.read_text()
    times = []
    command = [str(BINARY), "--no-config", "--strict", "--skip", "--root", str(root),
               "--exit", "high", "--format", "json-v2"]
    for i in range(runs):
        controller.write_text(source)
        edit(root, "callers" if i % 2 == 0 else "field")
        start = perf_counter()
        scan = subprocess.run(command, capture_output=True, check=False)
        report = json.loads(scan.stdout)
        times.append(elapsed(start))
        assert scan.returncode == report["policy"]["exit_status"] == 1
        assert report["status"] == "complete" and len(report["findings"]) == count
        if i == 0:
            wire = len(scan.stdout)
            content = compact(report)
    controller.write_text(source)
    print(json.dumps({"mode": "json-v2", "findings": count, "median_ms": round(median(times), 2),
                      "wire_bytes": wire, "content_bytes": content}), flush=True)


def measure(root, count, runs, mode, budget):
    controller = root / "lib/page_controller.ex"
    source = controller.read_text()
    times = []
    verify_times = []
    revisions = []
    start = perf_counter()
    with connect(root, mode, budget) as client:
        ready = elapsed(start)
        warmup = client.call("changes")
        assert warmup["counts"]["unchanged"] == count
        for i in range(runs):
            controller.write_text(source)
            edit(root, "callers" if i % 2 == 0 else "field")
            start = perf_counter()
            result = client.call("changes")
            times.append(elapsed(start))
            assert result["coverage"] == "complete" and result["ci_exit"] == 1
            assert result["counts"]["changed"] == (2 if i % 2 == 0 else 1)
            revisions.append(result)
            if i == 0:
                wire = client.wire_bytes
                content = compact(result)
            start = perf_counter()
            verification = client.call("verify")
            verify_times.append(elapsed(start))
            assert verification["decision"] == "needs_review"
            assert normalized(result["changes"]) == normalized(verification["changes"])
            revisions.append(verification)
        if mode == "native":
            client.write("stats")
            stats = client.read()
        else:
            stats = {}
        rss = int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(client.process.pid)]))
        controller.write_text(source)
    print(json.dumps({"mode": mode, "findings": count, "budget": budget, "ready_ms": round(ready, 2),
                      "median_ms": round(median(times), 2), "wire_bytes": wire, "content_bytes": content,
                      "verify_ms": round(median(verify_times), 2), "rss_kib": rss, **stats}), flush=True)
    return normalized(revisions)


def main():
    if not __debug__:
        raise RuntimeError("The agent benchmark requires enabled assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--copies", type=int, nargs="+", default=[40, 200])
    parser.add_argument("--runs", type=int, default=11)
    args = parser.parse_args()
    if min(args.copies) < 1 or args.runs < 1:
        parser.error("supply a positive number of copies and runs")
    for copies in sorted({1, *args.copies}):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve() / "app"
            fixture(root, copies)
            count = 15 * copies
            one_shot(root, count, args.runs)
            expected = None
            for mode in MODES:
                for budget in (0, BUDGET):
                    result = measure(root, count, args.runs, mode, budget)
                    if expected is None:
                        expected = result
                    assert expected == result, (mode, budget)


if __name__ == "__main__":
    main()
