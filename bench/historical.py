"""Replay the merged default's fixture requests in an independent production build."""

from collections import Counter
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parent.parent
REFERENCE = "60bde2b19a1b1acada889f847421e32ac45c52b5"  # merged #89
HELPER = REPO / "bench/historical.ex"


def replay(work):
    frozen = work / "frozen"
    frozen.mkdir()
    archive = subprocess.check_output(["git", "archive", REFERENCE], cwd=REPO)
    subprocess.run(["tar", "-xf", "-"], cwd=frozen, input=archive, check=True)

    # Only the archived test harness is instrumented. Its assertions, fixtures
    # and production code stay intact. Compare before any writes to the project.
    support = frozen / "test/support"
    shutil.copyfile(HELPER, support / "historical.ex")
    harness = support / "scan_case.ex"
    text = harness.read_text()
    anchor = "    assert {:ok, report} = Sobelow.scan(request)"
    if text.count(anchor) != 1:
        raise ValueError("the frozen harness has changed")
    hook = "\n    Sobelow.Benchmark.Replay.compare!(request, report)"
    harness.write_text(text.replace(anchor, anchor + hook))

    output = work / "calls.jsonl"
    build = work / "candidate"
    env = dict(os.environ, MIX_DEPS_PATH=str(REPO / "deps"),
               MIX_ENV="prod", MIX_BUILD_PATH=str(build))
    subprocess.run(["mix", "compile", "--warnings-as-errors"], env=env, cwd=REPO, check=True)
    env.update(MIX_ENV="test", MIX_BUILD_PATH=str(work / "reference"),
               REPLAY_BUILD=str(build), REPLAY_HELPER=str(HELPER), REPLAY_FILE=str(output))
    subprocess.run(["mix", "test", "test/e2e", "--seed", "2193", "--max-failures", "1",
                    "--timeout", "180000"], env=env, cwd=frozen, check=True)
    counts = Counter()
    for line in output.read_text().splitlines():
        counts.update(json.loads(line))
    print(json.dumps(counts, indent=2, sort_keys=True))
    expected = dict(calls=876, findings=4075, suppressed=189, traces=1140,
                    complete=801, partial=21, empty=54)
    if counts != expected:
        raise ValueError("unexpected reference coverage")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sobelow-replay-") as directory:
        replay(Path(directory))
