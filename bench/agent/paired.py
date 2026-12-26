"""Alternate fresh and cached native feedback on edited and unchanged synthetic trees."""

import argparse
import json
import shutil
import tempfile
from pathlib import Path
from statistics import median
from time import perf_counter

from test.support.agent.client import BUDGET, FIXTURE, connect, normalized
from test.support.agent.edits import edit


def nested(root, files):
    shutil.copytree(FIXTURE, root)
    for i in range(files):
        folder = root / f"lib/samples/shard_{i // 360}/section/group_{i // 40}/items"
        folder.mkdir(parents=True, exist_ok=True)
        lines = [f"defmodule Sample.Entry{i} do"]
        lines.extend(f"  def pick_{j}(item), do: {{{j}, item}}" for j in range(7))
        (folder / f"entry_{i}.ex").write_text("\n".join([*lines, "end", ""]))


def run(root, files, runs, budget):
    controller = root / "lib/page_controller.ex"
    original = controller.read_text()
    with connect(root, "native", 0) as fresh, connect(root, "native", budget) as cached:
        clients = [fresh, cached]
        for client in clients:
            warmup = client.call("changes")
            assert warmup["total"] == 0
        for index in range(runs):
            controller.write_text(original)
            edit(root, "callers" if index % 2 == 0 else "field")
            for phase in ["edit", "repeat"]:
                durations = {}
                answers = []
                for client in clients:
                    start = perf_counter()
                    response = client.call("changes")
                    durations[client] = round((perf_counter() - start) * 1000, 1)
                    assert response["ok"] and response["total"] == (2 if index % 2 == 0 else 1)
                    answers.append(normalized(response))
                assert answers[0] == answers[1]
                cached.write("stats")
                stats = cached.read()
                assert stats["cache_bytes"] <= budget
                if phase == "edit":
                    assert not stats.get("unchanged_inputs")
                yield {"files": files + 2, "phase": phase, "pair": index + 1,
                       "fresh_ms": durations[fresh], "cached_ms": durations[cached], **stats}
            clients.reverse()
        controller.write_text(original)


def main():
    if not __debug__:
        raise RuntimeError("The agent benchmark requires enabled assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--files", type=int, default=1800, help="additional inert modules")
    parser.add_argument("--runs", type=int, default=6)
    parser.add_argument("--budget", type=int, default=BUDGET)
    args = parser.parse_args()
    if min(args.files, args.runs, args.budget) < 1:
        parser.error("supply positive counts and budget")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve() / "app"
        nested(root, args.files)
        rows = []
        for row in run(root, args.files, args.runs, args.budget):
            print(json.dumps(row), flush=True)
            rows.append(row)
        for phase in ["edit", "repeat"]:
            group = [row for row in rows if row["phase"] == phase]
            print(json.dumps({"phase": phase, "pairs": len(group), "medians": {
                key: median(row[key] for row in group) for key in ["fresh_ms", "cached_ms"]
            }}))


if __name__ == "__main__":
    main()
