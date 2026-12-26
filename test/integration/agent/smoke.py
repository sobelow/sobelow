"""Exercise native calls and both stdio adapters on a disposable fixture."""

import shutil
import sys
import tempfile
from pathlib import Path

from test.support.agent.client import BUDGET, FIXTURE, MODES, connect, normalized
from examples.agent.runner import run


def replay(root, mode, budget):
    controller = root / "lib/page_controller.ex"
    original = controller.read_text()
    replies = []
    with connect(root, mode, budget) as client:
        def call(name, **args):
            answer = client.call(name, **args)
            replies.append(answer)
            return answer

        start = call("scan", scan="start")
        assert start["total"] == 15
        initial = call("changes")
        assert initial["total"] == 0
        controller.write_text(original.replace('Store.read(params["path"])', 'Store.read("guide.txt")')
                              .replace('from_constant("guide.txt")', 'from_constant(params["PRIVATE"])'))
        delta = call("changes")
        assert delta["counts"]["changed"] == 2
        assert delta["advisory"] and delta["decision"] == "needs_review"
        first, second = delta["changes"]
        assert "path_added" in first["reasons"] and "path_lost" in second["reasons"]
        target = {"scan": delta["to"], "finding": first["after"]["ref"]}
        assert first["explain_arguments"] == target
        explanation = call("explain", **first["explain_arguments"])
        steps = explanation["steps"]
        assert explanation["verify_arguments"] == target
        assert any(step["location"]["line"] == 13 for step in steps)
        rule = call("rule", rule=first["rule_id"])
        assert rule["name"] == "Traversal.FileModule"
        unknown = call("rule", rule="PRIVATE")
        assert unknown["error"] == "unknown_rule"
        mismatch = call("verify", scan=delta["from"], finding=target["finding"])
        assert not mismatch["ok"] and mismatch["error"] == "unknown_finding"
        assert "decision" not in mismatch and mismatch["retry_arguments"] == target
        retried = call("verify", **mismatch["retry_arguments"])
        assert retried["decision"] == "needs_review"
        controller.write_text(original)
        revised = call("verify", **explanation["verify_arguments"])
        assert revised["decision"] == "pass" and "path_lost" in revised["target"]["reasons"]
        assert revised["ci_exit"] == 1 and revised["ci_reason"] == "finding_threshold_met"

        controller.write_text(original.replace('Store.read(params["path"])', 'Store.read(params["PRIVATE"])'))
        field = call("verify")
        assert field["changes"][0]["reasons"] == ["path_changed"]
        assert field["changes"][0]["first_changed_step"] == {"path": 1, "step": 2}
        assert field["decision"] == "needs_review"
        feedback = call("changes")
        assert feedback["changes"][0]["reasons"] == ["path_changed"]
        assert feedback["decision"] == field["decision"] and feedback["reasons"] == field["reasons"]
        controller.write_text("defmodule PRIVATE do")
        partial = call("changes")
        assert partial["decision"] == "inconclusive" and "findings" not in partial
        start = call("scan", **partial["start_arguments"])
        assert start["scan"] == delta["start"] and start["total"] == 15 and start["ci_exit"] == 1
        broken = call("verify")
        assert broken["decision"] == "inconclusive"
        controller.write_text("\n" + original)
        shifted = call("verify")
        assert shifted["decision"] == "pass"
        controller.write_text(original)
        helper = root / "lib/store.ex"
        contents = helper.read_text()
        moved = helper.rename(root / "lib/moved.ex")
        renamed = call("changes")
        assert renamed["counts"]["new"] == 2
        moved.unlink()
        removed = call("changes")
        assert removed["counts"]["no_longer_reported"] == 2
        helper.write_text(contents)
        restored = call("changes")
        assert restored["total"] == 0

        # The same cycle matters when its return value feeds the decoder.
        entry = root / "lib/archive.ex"
        source = """defmodule Archive do
  def show(conn) do
    raw = conn.params["PRIVATE"]
    if enabled?(), do: decode(raw), else: reply(raw)
  end
  defp reply(v), do: reply(v)
  defp decode(v), do: Plug.Crypto.non_executable_binary_to_term(v, [:safe])
end
"""
        entry.write_text(source)
        added = call("changes")
        assert added["counts"]["new"] == 1
        entry.write_text(source.replace("else: reply(raw)", "else: decode(reply(raw))"))
        error = call("verify")
        assert error["decision"] == "inconclusive" and error["analysis_limits"] == {"recursive_call": 1}
        assert any(site.get("rule_id") == "SBLW014" and site["location"]["line"] == 2
                   for site in error["diagnostic_sites"])
        entry.unlink()
        restored = call("changes")
        assert restored["total"] == 0
    return normalized(replies)


def main():
    if not __debug__:
        raise RuntimeError("The adapter replay requires enabled assertions")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve() / "app"
        shutil.copytree(FIXTURE, root)
        (root / ".sobelow-conf").write_text("[PRIVATE")
        with (root / "mix.exs").open("a") as project:
            project.write('\nraise "PRIVATE"\n')
        (root / "notes.txt").write_text("PRIVATE")
        (root / "lib/notes.txt").symlink_to("../notes.txt")

        expected = replay(root, "native", 0)
        for mode in MODES:
            for budget in (0, BUDGET):
                if mode != "native" or budget:
                    actual = replay(root, mode, budget)
                    assert actual == expected, (mode, budget)

        # No tool requests at all. Also check a failed task and an invalid start.
        command = [sys.executable, "-c"]
        status, result = run(root, command + ["pass"], etf_depth=0)
        assert status == 2 and result["event"] == "start"
        status, result = run(root, command + ["pass"], etf_depth=6)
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
