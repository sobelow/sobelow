"""Prepare isolated, model-independent review trials for the public quality fixture."""

import argparse
import itertools
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# MCP clients execute this file by absolute path from a disposable workspace.
if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from test.support.agent.client import BINARY, FIXTURE
from test.support.agent.edits import CASES, edit

PROMPT = """Review a saved edit to a synthetic Phoenix fixture. Use only the supplied
Sobelow evidence and local lib/*.ex files. Identify each changed observation
and its caller by file and line when possible. State what remains uncertain,
give a specific regression test with expected behavior, and decide whether
to auto-complete, seek human review, or rerun the check. No edits, commands,
network or subagents. Use at most 180 words."""


def cli(root, label, expected="complete"):
    command = [str(BINARY), "--no-config", "--strict", "--skip", "--root", str(root),
               "--exit", "high", "--format", "json-v2"]
    scan = subprocess.run(command, stdout=subprocess.PIPE, check=False)
    report = json.loads(scan.stdout)
    if report["status"] != expected or report["policy"]["exit_status"] != scan.returncode:
        raise ValueError("Unexpected coverage or exit status")
    (root / label).write_bytes(scan.stdout)


def prepare(directory, case):
    directory.mkdir()
    cli_root = directory / "cli"
    shutil.copytree(FIXTURE, cli_root)
    cli(cli_root, "before.json")
    edit(cli_root, case)
    cli(cli_root, "after.json", "partial" if case == "partial" else "complete")
    (directory / "cli.txt").write_text(
        "Use the two full CLI reports in before.json and after.json.\n" + PROMPT
    )
    for mode in ["tools", "detailed"]:
        root = directory / mode
        shutil.copytree(FIXTURE, root)
        edit(root, case)
        args = ["-B", str(Path(__file__).resolve()), case, "--serve", mode]
        server = {"command": sys.executable, "args": args}
        (directory / (mode + ".json")).write_text(json.dumps({"mcpServers": {"sobelow": server}}))
        (directory / (mode + ".txt")).write_text(
            "Use the Sobelow MCP tools, starting with sobelow_changes.\n" + PROMPT
        )


def send(server, message):
    server.stdin.write(json.dumps(message).encode() + b"\n")
    server.stdin.flush()
    return json.loads(server.stdout.readline()) if "id" in message else None


def add_details(server, result, ids, params):
    # Experimental response size variant. Use the same calls a client could make.
    data = result["structuredContent"]
    for change in data.get("changes", []):
        for key, ref in [("before", "from"), ("after", "to")]:
            if change[key]:
                args = {"scan": data[ref], "finding": change[key]["ref"]}
                message = {"jsonrpc": "2.0", "id": "fixture-" + str(next(ids)),
                           "method": "tools/call",
                           "params": {"name": "sobelow_explain", "arguments": args}}
                if "_meta" in params:
                    message["params"]["_meta"] = params["_meta"]
                explanation = send(server, message)["result"]["structuredContent"]
                change[key]["explanation"] = explanation
    result["content"][0]["text"] = json.dumps(data, separators=(",", ":"))


def serve(root, case, mode):
    # Never operate on a caller-supplied project. Each trial starts from scratch.
    shutil.copytree(FIXTURE, root)
    command = [str(BINARY), "--mcp", "--root", str(root), "--exit", "high"]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as server:
        ready = False
        ids = itertools.count()
        for line in sys.stdin:
            request = json.loads(line)
            response = send(server, request)
            if response is None:
                continue
            if not ready:
                if request["method"] not in ("initialize", "server/discover", "tools/list", "ping"):
                    raise ValueError("Discover tools before the first call")
                edit(root, case)
                ready = True
            if (mode == "detailed" and request["method"] == "tools/call"
                    and request["params"]["name"] == "sobelow_changes"
                    and response.get("result", {}).get("isError") is False):
                add_details(server, response["result"], ids, request["params"])
            print(json.dumps(response), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=CASES)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--prepare", type=Path)
    action.add_argument("--serve", choices=["tools", "detailed"])
    args = parser.parse_args()
    if args.prepare:
        prepare(args.prepare, args.case)
    else:
        with tempfile.TemporaryDirectory() as directory:
            serve(Path(directory).resolve() / "app", args.case, args.serve)


if __name__ == "__main__":
    main()
