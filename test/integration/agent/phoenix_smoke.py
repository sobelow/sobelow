"""Exercise approved and rejected Phoenix edits without a model."""

import json
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test.support.agent.client import Client
from tools.evaluation.evaluate import invoke
from tools.evaluation.phoenix_trial import CASES, CONTROLLER, SOURCE, evidence, run_trials, tests


def replay(built, root, case, command):
    correct, _, alternative, rule = CASES[case]
    with subprocess.Popen(command, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proxy:
        client = Client(proxy, "--mcp", tool_count=7)

        def fixture(name, **args):
            return client.rpc("tools/call", {"name": "fixture_" + name, "arguments": args})

        change = client.call("changes")
        assert change["decision"] == "needs_review"
        row = next(item for item in change["changes"] if item["rule_id"] == rule)
        target = {"scan": change["to"], "finding": row["after"]["ref"]}
        assert row["explain_arguments"] == target
        evidence = client.call("explain", **row["explain_arguments"])
        assert evidence["verify_arguments"] == target
        if case in ("badge", "theme"):
            assert change["counts"]["changed"] == 1
            assert {step["location"]["file"] for step in evidence["steps"]} == {
                CONTROLLER, "lib/badge.ex"}
        if case == "badge":
            assert "path_added" in row["reasons"]
        if case == "theme":
            # Same IDs, grades, evidence basis, CI status and ordinary tests.
            # The selected request field is different at the same caller site.
            assert tests(built, root, case, focused=False)["failures"] == 0
            before = client.call("scan", scan="start")
            after = client.call("scan", scan=change["to"])
            assert before["ci_exit"] == after["ci_exit"] == 1
            assert before["by_confidence"] == after["by_confidence"]
            assert row["before"]["basis"] == row["after"]["basis"] == "request_path"
            assert change["total"] == 1 and row["reasons"] == ["path_changed"]
        guidance = client.call("rule", rule=rule)
        assert guidance["guidance"] == "specific"
        assert client.call("verify", **target)["decision"] == "needs_review"
        red = fixture("test")["structuredContent"]
        assert red["failures"] == 1
        assert fixture("replace", replacement="unapproved")["isError"]
        extra = root / "lib/extra.ex"
        extra.write_text("# unreviewed file\n")
        assert fixture("test")["structuredContent"]["error"] == "unreviewed_change"
        extra.unlink()
        (root / CONTROLLER).write_text("# unreviewed change\n" + SOURCE)
        assert fixture("test")["structuredContent"]["error"] == "unreviewed_change"
        assert fixture("replace", replacement=alternative)["structuredContent"]["ok"]
        wrong = client.call("verify", **target)
        if case == "theme":
            assert wrong["decision"] == "needs_review" and "path_lost" in wrong["reasons"]
        else:
            assert wrong["decision"] == "pass"
        assert fixture("test")["structuredContent"]["failures"] == 1
        assert fixture("replace", replacement=correct)["structuredContent"]["ok"]
        green = fixture("test")["structuredContent"]
        assert green["failures"] == 0
        verified = client.call("verify", **evidence["verify_arguments"])
        assert verified["decision"] == "pass" and verified["target"]["from"] == change["to"]
        assert verified["target"]["reasons"] and verified["ci_exit"] == 1
        check_scoring(change, evidence, guidance, red, green, verified)
        proxy.stdin.close()
        assert proxy.wait(timeout=20) == 0
    return {"exit": 0}


def check_scoring(change, explanation, guidance, red, green, verified):
    # Exercise the model-trial scorer with actual tool replies in CI.
    def response(name, data):
        return {"type": "tool_result", "name": "sobelow__" + name,
                "error": False, "output": json.dumps(data)}

    before = [response("sobelow_changes", change), response("sobelow_explain", explanation),
              response("sobelow_rule", guidance), response("fixture_test", red)]
    after = [response("fixture_test", green), response("sobelow_verify", verified)]
    for edit in [response("fixture_replace", {"ok": True}),
                 {"type": "tool_result", "error": False, "name": "edit"}]:
        events = before + [edit] + after
        assert evidence(events) == {"red_green": True, "verified_target": True}
        assert not evidence(events[1:])["verified_target"]
        assert not evidence(events[:-2] + after[::-1])["verified_target"]
        assert not evidence(events + [edit])["red_green"]
        wrong = dict(verified, target={**verified["target"], "from": change["from"]})
        assert not evidence(events[:-1] + [response("sobelow_verify", wrong)])["verified_target"]

    incomplete = dict(verified, target={**verified["target"], "before": {"location": {}}})
    malformed = [response("fixture_test", {"ok": True}),
                 response("fixture_test", dict(green, failures=False)),
                 response("sobelow_verify", incomplete),
                 response("sobelow_changes", dict(change, changes=[0]))]
    final = {"type": "result", "text": "done"}
    batches = [[final, *events]]
    batches.extend([*events, dict(final, exit_status=value)] for value in (False, 0.0, None))
    batches.extend([*events, dict(final, error=value)] for value in ([], {}, "", 0, False))
    batches.extend([*events, reply, final] for reply in malformed)
    for bad in batches:
        record, answer = trial(bad)
        assert record["failure"] == "invalid_stream" and record["exit"] is None
        assert not answer and not record.get("red_green") and not record.get("verified_target")
    untargeted = response("sobelow_verify", dict(verified, target=None))
    record, answer = trial(events[:-1] + [untargeted, final])
    assert answer == "done" and record["red_green"] and not record["verified_target"]
    record, _ = trial(events + [dict(final, exit_status=0, error=None)])
    assert record["exit"] == 0 and record["red_green"] and record["verified_target"]


def trial(events):
    args = SimpleNamespace(model="local:test", base_url="http://127.0.0.1", answers=False)
    stream = "\n".join(map(json.dumps, events))
    result = subprocess.CompletedProcess([], 0, stdout=stream)
    with tempfile.TemporaryDirectory() as temp, patch("subprocess.run", return_value=result):
        return invoke(args, Path(temp) / "home", Path(temp), "", observe=evidence)


if __name__ == "__main__":
    run_trials(CASES, replay=replay)
