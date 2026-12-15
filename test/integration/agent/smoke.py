"""Exercise both real stdio adapters with a disposable fixture and no model."""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from examples.agent.runner import BINARY, run

FIXTURE = BINARY.parent / "test/fixtures/apps/quality"


def read(process):
    raw = process.stdout.readline()
    assert raw and b"PRIVATE" not in raw
    return json.loads(raw)


def write(process, value):
    process.stdin.write(json.dumps(value).encode() + b"\n")
    process.stdin.flush()


def replay(root, mode):
    command = [str(BINARY), mode, "--root", str(root), "--exit", "high"]
    controller = root / "lib/page_controller.ex"
    original = controller.read_text()
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as process:
        def rpc(method, params):
            write(process, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
            return read(process)["result"]

        def call(name, **args):
            request = {"name": "sobelow_" + name, "arguments": args}
            if mode == "--agent":
                write(process, request)
                return read(process)
            result = rpc("tools/call", request)
            data = result["structuredContent"]
            assert json.loads(result["content"][0]["text"]) == data
            assert result["isError"] != data["ok"]
            return data

        if mode == "--mcp":
            rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                               "clientInfo": {"name": "smoke", "version": "1"}})
            write(process, {"jsonrpc": "2.0", "method": "notifications/initialized"})
            assert len(rpc("tools/list", {})["tools"]) == 5
        else:
            start = read(process)
            assert start["event"] == "start" and start["ok"]

        assert call("scan", scan="start")["total"] == 15
        controller.write_text(original.replace('Store.read(params["path"])', 'Store.read("guide.txt")')
                              .replace('from_constant("guide.txt")', 'from_constant(params["PRIVATE"])'))
        delta = call("changes")
        assert delta["counts"]["changed"] == 2
        first, second = delta["changes"]
        assert "path_added" in first["reasons"] and "path_lost" in second["reasons"]
        target = {"scan": delta["to"], "finding": first["after"]["ref"]}
        steps = call("explain", **target)["steps"]
        assert any(step["location"]["line"] == 13 for step in steps)
        assert call("rule", rule=first["rule_id"])["name"] == "Traversal.FileModule"
        assert call("rule", rule="PRIVATE")["error"] == "unknown_rule"
        assert call("verify", **target)["decision"] == "needs_review"
        controller.write_text(original)
        revised = call("verify", **target)
        assert revised["decision"] == "pass" and "path_lost" in revised["target"]["reasons"]

        controller.write_text(original.replace('Store.read(params["path"])', 'Store.read(params["PRIVATE"])'))
        field = call("verify")
        assert field["changes"][0]["reasons"] == ["path_changed"]
        assert field["decision"] == "needs_review"
        controller.write_text("defmodule PRIVATE do")
        assert call("verify")["decision"] == "inconclusive"
        controller.write_text("\n" + original)
        assert call("verify")["decision"] == "pass"
        process.stdin.close()
        if mode == "--agent":
            assert read(process)["decision"] == "pass"
        assert process.wait(timeout=30) == 0
        assert not process.stdout.read() and not process.stderr.read()
        controller.write_text(original)
        return steps, delta["counts"], field["coverage"], field["ci_exit"]


def main():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve() / "app"
        shutil.copytree(FIXTURE, root)
        (root / ".sobelow-conf").write_text("[PRIVATE")
        with (root / "mix.exs").open("a") as project:
            project.write('\nraise "PRIVATE"\n')

        assert replay(root, "--agent") == replay(root, "--mcp")
        # No tool requests at all. Also check a failed task and an invalid start.
        command = [sys.executable, "-c"]
        status, result = run(root, command + ["pass"])
        assert status == 0 and result["decision"] == "pass"
        assert result["can_complete"] and result["task_exit"] == 0
        assert result["task_status"] == "succeeded" and result["ci_exit"] == 1
        status, result = run(root, command + ["raise SystemExit(7)"])
        assert status == 2 and result["verification_decision"] == "pass"
        assert result["task_status"] == "failed" and result["task_exit"] == 7
        assert result["decision"] == "inconclusive" and result["action"] == "task_failed"
        assert result["reasons"] == ["task_failed"] and not result["can_complete"]
        status, result = run(root, [str(root / "missing-command")])
        assert status == 2 and result["task_status"] == "launch_failed"
        assert result["task_exit"] is None and not result["can_complete"]
        assert result["event"] == "finish" and result["verification_decision"] == "pass"
        controller = root / "lib/page_controller.ex"
        edit = "import pathlib,sys; p=pathlib.Path(sys.argv[1]); "
        swap = 'p.write_text(p.read_text().replace(\'Store.read(params["path"])\', \'Store.read(params["other"])\'))'
        status, result = run(root, command + [edit + swap, str(controller)])
        assert status == 1 and result["decision"] == "needs_review"
        assert result["task_status"] == "succeeded" and not result["can_complete"]
        fail_edit = swap.replace('params["other"]', 'params["third"]').replace('params["path"]', 'params["other"]')
        status, result = run(root, command + [edit + fail_edit + "; raise SystemExit(1)", str(controller)])
        assert status == 2 and result["event"] == "finish"
        assert result["verification_decision"] == "needs_review" and not result["can_complete"]
        status, result = run(root, command + [edit + 'p.write_text("defmodule Bad do")', str(controller)])
        assert status == 2 and result["decision"] == "inconclusive"
        status, result = run(root, command + [edit + "p.unlink()", str(controller)])
        assert status == 2 and result["event"] == "start" and controller.exists()
        assert result["task_status"] == "not_started" and not result["can_complete"]


if __name__ == "__main__":
    main()
