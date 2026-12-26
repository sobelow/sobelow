"""Pin every review case to a real host decision without invoking a model."""

import json
import subprocess
import tempfile
from pathlib import Path

from test.support.agent.client import Client
from tools.evaluation.evaluate import error_code, loaded_skill, read_events, score
from tools.evaluation.trial import CASES, prepare

# Call sites in the quality fixture's lib/page_controller.ex.
CALLER_LINES = {"callers": [11, 13], "field": [11], "missing": [11, 20]}
CHANGES = {"callers": 2, "field": 1, "missing": 2, "suppressed": 1, "blank": 0, "partial": 0}


def check_stream():
    load = {"type": "tool_call", "name": "skill", "id": "s", "arguments": {"name": "sobelow"}}
    ok = {"type": "tool_result", "name": "skill", "id": "s", "error": False}
    assert loaded_skill([load, ok])
    assert not loaded_skill([load, dict(ok, error=True), dict(ok, id="other")])
    assert not loaded_skill([dict(load, arguments={"name": "other"}), ok])
    assert not loaded_skill([ok, load])
    call = {"type": "tool_result", "name": "sobelow__sobelow_verify", "error": True,
            "output": '{"error":"unknown_finding","detail":"PRIVATE"}'}
    result = {"type": "result", "text": "done", "exit_status": 0}
    stream = "\n".join(map(json.dumps, [call, result, {"type": "metadata"}]))
    _, final, responses = read_events(stream, 0)
    assert final == result and error_code(responses[0]) == "unknown_finding"
    assert error_code(dict(call, output='{"error":"PRIVATE"}')) == "other"
    assert error_code(dict(call, output="PRIVATE")) == "other"
    for batch in [[call], [result, result], [dict(result, exit_status=4)],
                  [result, load], [result, ok], [dict(result, text=[])], [dict(result, usage=[])],
                  [dict(result, text=False)], [dict(result, usage=None)],
                  [dict(result, error="failed")], [None], [dict(call, name=None), result]]:
        try:
            read_events("\n".join(map(json.dumps, batch)), 0)
        except ValueError:
            continue
        raise AssertionError("Incomplete or inconsistent stream accepted")


def check_changes(response, case, mode):
    """Require explanations for each reported side in the detailed replay only."""
    changes = response.get("changes", []) if case == "partial" else response["changes"]
    assert isinstance(changes, list) and len(changes) == CHANGES[case]
    for change in changes:
        for key, scan in (("before", "from"), ("after", "to")):
            side = change[key]
            if case == "missing" and key == "after":
                assert side is None
                continue
            assert isinstance(side["ref"], str) and side["ref"]
            if mode == "tools":
                assert "explanation" not in side
                continue
            detail = side["explanation"]
            assert detail["ok"] is True
            assert detail["scan"] == response[scan]
            assert detail["finding"]["ref"] == side["ref"]
            assert detail["verify_arguments"] == {"scan": response[scan], "finding": side["ref"]}


def replay(directory, case):
    prepare(directory, case)
    cli = directory / "cli"
    assert json.loads((cli / "before.json").read_text())["status"] == "complete"
    expected = {"blank": "pass", "partial": "inconclusive"}.get(case, "needs_review")
    report = json.loads((cli / "after.json").read_text())
    assert report["status"] == ("partial" if case == "partial" else "complete")
    for mode in ("tools", "detailed"):
        config = json.loads((directory / (mode + ".json")).read_text())
        server = config["mcpServers"]["sobelow"]
        with subprocess.Popen([server["command"], *server["args"]], cwd=directory / mode, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            client = Client(process, "--mcp")
            response = client.call("changes")
            assert response["decision"] == expected
            if case == "partial":
                assert not response["ok"] and "findings" not in response
                old = client.call("scan", **response["start_arguments"])
                assert old["scan"] == old["start"] and old["ci_exit"] == 1
                assert {r["rule_id"] for r in old["findings"]
                        if r["location"]["file"] == "lib/store.ex"} == {"SBLW019", "SBLW021"}
            verified = client.call("verify")
            assert response["reasons"] == verified["reasons"]
            check_changes(response, case, mode)
            client.finish()
    correct = {"decision": expected, "caller_lines": CALLER_LINES.get(case, [])}
    result = score(case, json.dumps(correct))
    assert result["decision_match"]
    if case in CALLER_LINES:
        assert result["callers_match"] is True
        extra = dict(correct, caller_lines=[7, *CALLER_LINES[case]])
        assert not score(case, json.dumps(extra))["callers_match"]
        assert score(case, "```json\n" + json.dumps(correct) + "\n```") == result
    assert score(case, '{"decision":"pass"}')["false_pass"] == (case != "blank")
    assert not score(case, "unstructured answer")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("The review replay requires enabled assertions")
    check_stream()
    assert set(CASES) == set(CHANGES)
    with tempfile.TemporaryDirectory() as temp:
        for name in CASES:
            replay(Path(temp).resolve() / name, name)
