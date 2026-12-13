"""Compare the frozen end-to-end fixtures at one absolute root using Elixir 1.20."""

from collections import Counter
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


BENCH = Path(__file__).resolve().parent
REPO = BENCH.parent
BASE = "e1b5b89aeec1450c29b5530e3cbe9938dec4d395"


def instrument(root, engine):
    # Insert test hooks only in the archived harness. Keep the original
    # assertions, with two small, explicit adaptations for repeatability.
    def replace(file, old, new):
        path = root / "test" / file
        text = path.read_text()
        if text.count(old) != 1:
            raise ValueError(f"unexpected frozen fixture: {file}")
        path.write_text(text.replace(old, new))

    shutil.copyfile(BENCH / "historical.ex", root / "test/support/historical.ex")
    harness = "support/scan_case.ex"
    replace(harness, "  setup do", "  setup context do\n    Historical.start(context)")
    replace(harness, "    prepare_env(fixture, opts)\n",
            "    prepare_env(fixture, opts)\n    sample = Historical.prepare(fixture)\n")
    replace(harness, "        send(self(), {:stdout, stdout})",
            "        Historical.record(sample, stdout)\n        send(self(), {:stdout, stdout})")
    replace("e2e/skips_file_test.exs", r'Enum.map_join(2..12, "\n", fn _ ->',
            r'Enum.map_join(2..12, "\n", fn line ->')
    replace("e2e/skips_file_test.exs", "def a#{System.unique_integer([:positive])}",
            "def action_#{line}")
    if engine == "next":
        replace("e2e/github_test.exs", '    output = cli_scan(Path.expand(fixture_path("basic")))',
                '''    root = Path.expand(fixture_path("basic"))
    output = cli_scan(root)
    assert Sobelow.FindingLog.log() == original
    assert output == cli_scan(root, ["--engine", "legacy"])''')


def capture(work, engine):
    root = work / "scanner"
    root.mkdir()
    archive = subprocess.check_output(["git", "archive", BASE], cwd=REPO)
    subprocess.run(["tar", "-xf", "-"], cwd=root, input=archive, check=True)
    if engine == "next":
        shutil.rmtree(root / "lib")
        shutil.copytree(REPO / "lib", root / "lib")
        for name in ("mix.exs", "mix.lock"):
            shutil.copyfile(REPO / name, root / name)

    instrument(root, engine)
    output = work / (engine + ".jsonl")
    env = dict(os.environ, MIX_ENV="test", MIX_DEPS_PATH=str(REPO / "deps"),
               MIX_BUILD_PATH=str(root / "_build/test"),
               HISTORY_ENGINE=engine, HISTORY_FILE=str(output))
    subprocess.run(["mix", "test", "test/e2e", "--seed", "2193"], env=env, cwd=root,
                   check=True, stdout=sys.stderr)
    shutil.rmtree(root)
    observations = {}
    for line in output.read_text().splitlines():
        row = json.loads(line)
        key = tuple(row["key"])
        if key in observations:
            raise ValueError(f"duplicate call: {key}")
        observations[key] = row
    return observations


def compare(before, after):
    if before.keys() != after.keys():
        raise ValueError(f"unpaired calls: {before.keys() ^ after.keys()}")
    totals, changes = Counter(), Counter()
    for key, old in before.items():
        new = after[key]
        left, right = old["rows"], new["rows"]
        if Counter(r[0] for r in left) != Counter(r[0] for r in right):
            raise ValueError(f"occurrences or fingerprints changed: {key}")
        traces = Counter((ident, trace) for ident, _, trace in left if trace)
        if traces - Counter((ident, trace) for ident, _, trace in right):
            raise ValueError(f"lost trace: {key}")
        if old["output"] != new["output"]:
            raise ValueError(f"{key[-1]} output changed: {key}")
        totals["calls"] += 1
        totals["occurrences"] += len(left)
        totals["traces"] += sum(traces.values())
        totals["json"] += int(key[-1] == "json" and old["output"] is not None)
        totals[new["status"]] += 1
        # Match unchanged duplicate grades before pairing the remaining rows.
        prior = Counter((ident, grade) for ident, grade, _ in left)
        current = Counter((ident, grade) for ident, grade, _ in right)
        removed = sorted((prior - current).elements())
        added = sorted((current - prior).elements())
        for (_, start), (_, end) in zip(removed, added):
            changes[f"{start} to {end}"] += 1

    print(json.dumps({"observations": totals, "grades": changes}, indent=2, sort_keys=True))
    if totals != dict(calls=483, occurrences=3495, traces=109, json=316,
                      complete=473, partial=8, empty=2):
        raise ValueError("unexpected coverage or fixture counts")
    if changes != {"high to low": 3, "high to medium": 3, "low to high": 6, "medium to high": 15}:
        raise ValueError("unexpected confidence changes")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sobelow-history-") as directory:
        work = Path(directory)
        compare(capture(work, "original"), capture(work, "next"))
