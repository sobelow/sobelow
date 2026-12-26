"""Check standalone report consumers against production escript output."""

import json
import subprocess
import tempfile
from pathlib import Path

JASON = ("elixir", "-pa", "_build/prod/lib/jason/ebin")


def run(*args, expected=0):
    result = subprocess.run(args, capture_output=True, timeout=60)
    assert result.returncode == expected, (args, result.returncode, result.stderr)
    return result.stdout


def check_compare(work):
    # Freeze real outputs once. Replay one altered document per comparison.
    basic = Path("test/fixtures/apps/basic").resolve()
    for engine in ("legacy", "next"):
        for fmt in ("json", "sarif", "json-v2"):
            if engine == "legacy" and fmt == "json-v2":
                continue
            data = run("./sobelow", "--private", "--no-config", "--root", basic,
                       "--engine", engine, "--format", fmt)
            (work / f"{engine}-{fmt}").write_bytes(data)
    replay = work / "replay"
    replay.write_text("""#!/bin/sh
set -eu
engine=legacy
while [ "$1" != --format ]; do
  if [ "$1" = --engine ]; then engine=$2; fi
  shift
done
cat "$(dirname "$0")/$engine-$2"
""")
    replay.chmod(0o700)
    compare = (*JASON, "-pa", "_build/prod/lib/sobelow/ebin", "tools/compatibility/compare.exs",
               "--candidate", replay, "--reference", replay, "--fail-on-change", basic)

    def check(fmt, value, status="unavailable", code=2, engine="next"):
        path = work / f"{engine}-{fmt}"
        original = path.read_bytes()
        path.write_text(json.dumps(value))
        project, = json.loads(run(*compare, expected=code))["projects"]
        path.write_bytes(original)
        assert project["status"] == status, (fmt, project["status"])
        if status == "unavailable":
            expected = "candidate" if engine == "next" else "reference"
            assert project["errors"] == [{"engine": expected, "format": fmt, "exit_status": 0}]
            if fmt != "json-v2":
                assert project["candidate_status"] == "complete" and project["coverage"]["scanned"] > 0
        return project

    sarif = json.loads((work / "next-sarif").read_bytes())
    scan, = sarif["runs"]
    rows = scan["results"]

    def report(**fields):
        return dict(sarif, runs=[dict(scan, **fields)])

    def notification(kind):
        return {"executionSuccessful": True, "toolExecutionNotifications": [{"descriptor": {"id": kind}}]}

    assert not check("sarif", sarif, "complete", 0)["changed"]
    check("sarif", report(invocations=[notification("missing_router")]), "complete", 0)
    changed = report(results=[dict(rows[0], level="note"), *rows[1:]])
    assert check("sarif", changed, "complete", 1)["changed"]
    check("sarif", report(results=rows[1:]), "inconsistent")
    check("sarif", report(invocations=[{"executionSuccessful": False}]), "inconsistent")
    notice = report(invocations=[notification("unparseable")])
    check("sarif", notice, "inconsistent")
    check("sarif", notice, "partial", engine="legacy")
    frozen = dict(sarif, runs=[{"results": rows}])
    check("sarif", frozen, "complete", 0, engine="legacy")
    for invalid in (report(results=[0]), report(results=[dict(rows[0], partialFingerprints=[])]),
                    report(invocations=[]), report(invocations=[0]),
                    report(invocations=[dict(notification("unknown"), toolExecutionNotifications=[0])])):
        check("sarif", invalid)
    check("sarif", report(invocations=[0]), engine="legacy")
    # The frozen reference can omit both locations and partial fingerprints.
    minimal = [{"ruleId": row["ruleId"]} for row in rows]
    check("sarif", report(results=minimal), "complete", 1, engine="legacy")
    for fields in (dict(locations=[{}]), dict(locations=[{"physicalLocation": 123}]),
                   dict(codeFlows=[{}]), dict(codeFlows=[{"threadFlows": []}]),
                   dict(codeFlows=[{"threadFlows": [{"locations": [{"location": 0}]}]}])):
        check("sarif", report(results=[dict(rows[0], **fields), *rows[1:]]))

    grouped = json.loads((work / "next-json").read_bytes())
    groups = grouped["findings"]
    groups["high"] = groups.pop("high_confidence")
    check("json", grouped)
    groups["high_confidence"] = groups.pop("high")
    groups["low_confidence"].append(groups["high_confidence"].pop())
    check("json", grouped, "inconsistent")
    groups["high_confidence"].append(groups["low_confidence"].pop())
    groups["high_confidence"][0].pop("line")
    check("json", grouped)

    v2 = json.loads((work / "next-json-v2").read_bytes())
    check("json-v2", dict(v2, diagnostics=[{"status": "analysis_error"}]), "inconsistent")
    for key in ("coverage", "diagnostics", "suppressed", "findings"):
        check("json-v2", {k: v for k, v in v2.items() if k != key})
    for invalid in (dict(v2, diagnostics=[0]), dict(v2, suppressed=[{"reason": []}]),
                    dict(v2, findings=[dict(v2["findings"][0], fingerprints={})]),
                    dict(v2, coverage={}), dict(v2, findings=[dict(v2["findings"][0], evidence=0)]),
                    dict(v2, policy={})):
        check("json-v2", invalid)
    first, *rest = v2["findings"]
    for fields in (dict(confidence=[]), dict(rule_id=""), dict(location=0)):
        check("json-v2", dict(v2, findings=[dict(first, **fields), *rest]))

    policy = v2["policy"]
    for fields in (dict(suppressed={}), dict(threshold=[]), dict(by_confidence=[]),
                   dict(by_confidence={"high": False})):
        check("json-v2", dict(v2, policy=dict(policy, **fields)))
    check("json-v2", dict(v2, policy={k: v for k, v in policy.items() if k != "unsuppressed"}))
    for fields in (dict(unsuppressed=0), dict(suppressed=1), dict(threshold="high"),
                   dict(exit="low"), dict(by_confidence={"high": policy["unsuppressed"]})):
        check("json-v2", dict(v2, policy=dict(policy, **fields)), "inconsistent")


def check_queue(work):
    baseline = Path("test/fixtures/compatibility/65303a5_reviews.json").resolve()
    fresh, report = work / "fresh.json", work / "report.json"
    scan = ("./sobelow", "--private", "--no-config", "--no-router", "--format", "json-v2",
            "--root", "test/fixtures/apps/quality")
    report.write_bytes(run(*scan, "--baseline", baseline))
    run(*scan, "--write-baseline", fresh, "--baseline-owner", "team", "--baseline-reason", "checked")

    def ids(path):
        return sorted(item["id"] for item in json.loads(path.read_bytes())["entries"])

    def queue(path, code):
        return run(*JASON, "tools/review/review.exs", path, report, expected=code)

    assert ids(fresh) == ids(baseline)
    correct = json.loads(queue(baseline, 0))
    assert correct["changes"] == {"new_path": 4, "lost_path": 1, "changed_evidence": 2}
    assert not queue(fresh, 2)
    fresh.write_bytes(baseline.read_bytes() + b"\n")
    assert not queue(fresh, 2)

    # Early JSON v2 had no inputs object. Current metadata must identify the baseline.
    data = json.loads(report.read_bytes())
    data["inputs"].pop("baseline_sha256")
    report.write_text(json.dumps(data))
    assert not queue(baseline, 2)
    data.pop("inputs")
    report.write_text(json.dumps(data))
    assert json.loads(queue(baseline, 0)) == correct


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("The compatibility replay requires enabled assertions")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        check_compare(root)
        check_queue(root)
