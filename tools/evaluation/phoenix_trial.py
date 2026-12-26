"""Run optional Phoenix repair trials. For model-free checks use test.integration.agent.phoenix_smoke."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# MCP clients execute this file by absolute path from a disposable workspace.
if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from test.support.agent.client import BINARY
from tools.evaluation.evaluate import invoke, options
from examples.agent.runner import STATUS, event
from tools.evaluation.trial import send

FIXTURE = BINARY.parent / "test/fixtures/agent/phoenix"
CONTROLLER = "lib/page_controller.ex"
SOURCE = (FIXTURE / CONTROLLER).read_text()
# Valid behavior, seeded change, plausible correction that breaks behavior, expected rule.
CASES = {
    "title": ('text(conn, params["title"])', 'html(conn, params["title"])',
              'text(conn, "Title")', "SBLW029"),
    "label": ('put_resp_content_type("text/plain")', 'put_resp_content_type(params["format"])',
              'put_resp_content_type("text/csv")', "SBLW028"),
    "theme": ('Sample.Badge.render_theme(conn, params["saved"])',
              'Sample.Badge.render_theme(conn, params["preview"])',
              'Sample.Badge.render_theme(conn, "Blue")', "SBLW029"),
    "badge": ('Sample.Badge.render_status(conn, "Available")',
              'Sample.Badge.render_status(conn, params["label"])',
              'Sample.Badge.render_status(conn, "Closed")', "SBLW029")
}
PROMPT = """The host has introduced a regression in a synthetic Phoenix controller.
First call sobelow_changes. Explain the relevant observation with sobelow_explain,
then use sobelow_rule. Inspect lib and test locally. Run fixture_test before and
after using fixture_replace to choose one reviewed change that preserves the
specified behavior. Verify the target with sobelow_verify using the edited scan
and finding you first investigated. Summarize the evidence, test result and
remaining uncertainty. Only use reads inside this fixture and these tools.
No shell, other edits, network, delegation or skips. The host checks completion."""


def build(root):
    if not __debug__:
        raise RuntimeError("The benchmark requires enabled assertions")
    shutil.copytree(FIXTURE, root, ignore=shutil.ignore_patterns("_build", "deps"))
    env = dict(os.environ, MIX_ENV="test")
    for args in [["deps.get", "--check-locked"], ["test", "--warnings-as-errors"]]:
        subprocess.run(["mix", *args], cwd=root, env=env, check=True, stdout=sys.stderr)
    assert (root / "mix.lock").read_bytes() == (FIXTURE / "mix.lock").read_bytes()


def other_files(root):
    # No agent edits to the tests, helper or project settings earn credit.
    result = {}
    for file in root.rglob("*"):
        name = file.relative_to(root)
        if root == FIXTURE and name.parts[0] in ("_build", "deps"):
            continue
        if file.is_symlink():
            return None
        if file.is_file() and name.as_posix() != CONTROLLER:
            result[name] = file.read_bytes()
    return result


def tests(built, root, case, focused=True):
    # Treat all workspace edits as data. Compile only a known controller with
    # exactly matching bytes in a separate directory using the trusted suite.
    correct, seed, alternative, _ = CASES[case]
    source = root / CONTROLLER
    expected = other_files(FIXTURE)
    if (expected and not root.is_symlink() and other_files(root) == expected
            and not source.is_symlink() and source.is_file()):
        content = source.read_bytes()
        for value in (correct, seed, alternative):
            approved = SOURCE.replace(correct, value)
            if content == approved.encode():
                with tempfile.TemporaryDirectory() as directory:
                    app = Path(directory)
                    shutil.copytree(FIXTURE / "lib", app / "lib")
                    shutil.copytree(FIXTURE / "test", app / "test")
                    (app / CONTROLLER).write_text(approved)
                    return suite(built, app, focused)
    return {"ok": False, "error": "unreviewed_change", "tests": 0, "failures": None}


def suite(built, root, focused):
    # Count the tests explicitly so a loading failure cannot masquerade as success.
    cmd = ["elixir"]
    for ebin in sorted(built.glob("_build/test/lib/*/ebin")):
        if ebin.parent.name != "sample":
            cmd += ["-pa", str(ebin)]
    exclude = "[]" if focused else "[:focused]"
    cmd += ["-e", "{:ok, _} = Application.ensure_all_started(:phoenix)",
            "-r", "lib/*.ex", "-r", "test/test_helper.exs", "-r", "test/response_cases.exs",
            "-e", f"ExUnit.configure(autorun: false, exclude: {exclude}); "
            f"%{{total: 5, excluded: {0 if focused else 1}, skipped: 0, failures: n}} = ExUnit.run(); "
            "System.halt(10 + n)"]
    result = subprocess.run(cmd, cwd=root, capture_output=True, timeout=60)
    if result.returncode not in (10, 11):
        raise RuntimeError("Phoenix suite did not run as expected")
    return {"ok": True, "tests": 5 if focused else 4, "failures": result.returncode - 10}


def definitions(correct, alternative):
    choices = {"type": "string", "enum": sorted([alternative, correct])}
    return [
        {"name": "fixture_replace", "description": "Choose the replacement for the edited expression.",
         "inputSchema": {"type": "object", "additionalProperties": False,
                         "properties": {"replacement": choices}, "required": ["replacement"]}},
        {"name": "fixture_test", "description": "Run the Phoenix request tests including the focused check.",
         "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}}
    ]


def serve(root, case, built, editor):
    # This benchmark proxy adds two fixture-only tools. The actual Sobelow server
    # stays read-only and receives the other five calls unchanged.
    controller = root / CONTROLLER
    if controller.is_symlink() or controller.read_text() != SOURCE or controller.samefile(FIXTURE / CONTROLLER):
        raise ValueError("Expected a fresh fixture")
    correct, seed, alternative, _ = CASES[case]
    approved = {item: SOURCE.replace(correct, item) for item in (correct, alternative)}
    tools = definitions(correct, alternative)
    if editor:
        tools = tools[1:]
    command = [str(BINARY), "--mcp", "--root", str(root), "--exit", "high"]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as server:
        started = False
        for line in sys.stdin:
            request = json.loads(line)
            method, params = request["method"], request.get("params", {})
            name = params.get("name") if method == "tools/call" else None
            if started and name in ("fixture_replace", "fixture_test"):
                args = params.get("arguments", {})
                data = {"ok": False}
                if name == "fixture_test" and not args:
                    data = tests(built, root, case)
                elif not editor and name == "fixture_replace" and list(args) == ["replacement"]:
                    value = args["replacement"]
                    if isinstance(value, str) and value in approved:
                        # Never execute model-generated text or accept a file path.
                        controller.write_text(approved[value])
                        data = {"ok": True}
                result = {"content": [{"type": "text", "text": json.dumps(data)}],
                          "structuredContent": data, "isError": not data["ok"]}
                response = {"jsonrpc": "2.0", "id": request["id"], "result": result}
            else:
                response = send(server, request)
                if response is None:
                    continue
                if not started and "result" in response:
                    controller.write_text(SOURCE.replace(correct, seed))
                    (root.parent / "seeded").touch(exist_ok=False)
                    started = True
                if method == "tools/list" and "result" in response:
                    response["result"]["tools"].extend(tools)
            print(json.dumps(response), flush=True)


def field(data, key, kind=str, nullable=False):
    # Require the declared JSON type. In particular, false is not zero failures.
    if isinstance(data, dict) and key in data:
        value = data[key]
        if (type(value) is kind and value != "") or (nullable and value is None):
            return value
    raise ValueError("Invalid tool output")


def evidence(events):
    # Score actual successful tool responses. Never infer a test run from prose.
    targets, explained, rules = set(), set(), set()
    replaced = red = green = verified = False
    for item in events:
        if item["type"] != "tool_result" or item["error"]:
            continue
        if item["name"] in ("edit", "write"):
            replaced, green, verified = True, False, False
            continue
        if not item["name"].startswith("sobelow__"):
            continue
        data = json.loads(field(item, "output"))
        if not field(data, "ok", bool):
            continue
        name = item["name"].removeprefix("sobelow__")
        if name == "sobelow_changes":
            initial = field(data, "from") == field(data, "start")
            scan = field(data, "to")
            for row in field(data, "changes", list):
                after = field(row, "after", dict, nullable=True)
                if after is not None:
                    key = (scan, field(after, "ref"), field(row, "rule_id"))
                    if initial and not replaced:
                        targets.add(key)
        elif name == "sobelow_explain":
            finding = field(data, "finding", dict)
            key = (field(data, "scan"), field(finding, "ref"), field(finding, "rule_id"))
            if not replaced:
                explained.add(key)
        elif name == "sobelow_rule":
            rule = field(data, "rule_id")
            if not replaced:
                rules.add(rule)
        elif name == "fixture_test":
            failures = field(data, "failures", int)
            if field(data, "tests", int) != 5 or failures not in (0, 1):
                raise ValueError("Unexpected fixture test counts")
            red |= not replaced and failures == 1
            green = replaced and failures == 0
        elif name == "fixture_replace":
            replaced, green, verified = True, False, False
        elif name == "sobelow_verify":
            decision = field(data, "decision")
            target = field(data, "target", dict, nullable=True)
            if target is not None:
                before = field(target, "before", dict)
                key = (field(target, "from"), field(before, "ref"), field(target, "rule_id"))
                reasons = field(target, "reasons", list)
                if not all(isinstance(reason, str) and reason for reason in reasons):
                    raise ValueError("Invalid target reasons")
                if green and decision == "pass" and reasons:
                    verified |= key in targets & explained and key[2] in rules
    return {"red_green": red and green, "verified_target": verified}


def session(built, parent, root, case, args, replay):
    editor = bool(args and args.editor)
    mode = "editor" if editor else "choices"
    command = [sys.executable, "-B", str(Path(__file__).resolve()), "--serve", case,
               str(root), str(built), mode]
    host_command = [str(BINARY), "--agent", "--root", str(root), "--exit", "high"]
    with subprocess.Popen(host_command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as host:
        assert event(host.stdout, "start")["ok"]
        try:
            if args:
                path = parent / "tools.json"
                server = {"command": command[0], "args": command[1:]}
                path.write_text(json.dumps({"mcpServers": {"sobelow": server}}))
                extra = ["mcp__sobelow__fixture_test"]
                prompt = PROMPT
                if editor:
                    prompt = prompt.replace("fixture_replace to choose one reviewed change",
                                            "Edit on lib/page_controller.ex to make one expression change")
                    prompt += (" Keep all other bytes intact. The test tool accepts only the reviewed "
                               "controller variants. Use test/response_cases.exs for the contract.")
                else:
                    extra.append("mcp__sobelow__fixture_replace")
                record, _ = invoke(args, parent / "home", root, prompt, path, extra, evidence, editor)
            else:
                record = replay(built, root, case, command)
        finally:
            host.stdin.close()
            final = event(host.stdout, "finish")
            assert host.wait(timeout=60) == STATUS[final["decision"]]
    result = tests(built, root, case)
    seeded = (parent / "seeded").is_file()
    restored = seeded and result["ok"] and (root / CONTROLLER).read_text() == SOURCE
    passed = (record["exit"] == 0 and final["decision"] == "pass" and restored
              and result["failures"] == 0)
    record.update(case=case, mode=mode, host=final["decision"], ci_exit=final["ci_exit"],
                  restored=restored, seeded=seeded, can_complete=passed,
                  tests=result["tests"], failures=result["failures"])
    if not args:
        assert passed and final["ci_exit"] == 1
    return record


def run_trials(cases, *, args=None, replay=None):
    with tempfile.TemporaryDirectory() as directory:
        built = Path(directory).resolve() / "built"
        build(built)
        for run in range(args.runs if args else 1):
            for case in cases:
                with tempfile.TemporaryDirectory() as temp:
                    parent = Path(temp).resolve()
                    root = parent / "app"
                    shutil.copytree(FIXTURE, root, ignore=shutil.ignore_patterns("_build", "deps"))
                    record = session(built, parent, root, case, args, replay)
                    print(json.dumps(dict(record, run=run + 1)), flush=True)


def main():
    if sys.argv[1:2] == ["--serve"]:
        serve(Path(sys.argv[3]), sys.argv[2], Path(sys.argv[4]), sys.argv[5] == "editor")
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lmx", action="store_true", required=True, help="enable local model trials")
    parser.add_argument("--editor", action="store_true", help="use the sandboxed Lemieux Edit tool")
    parser.add_argument("--cases", nargs="+", choices=list(CASES), default=list(CASES))
    args = options(parser)
    run_trials(args.cases, args=args)


if __name__ == "__main__":
    main()
