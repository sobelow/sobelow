"""Run an operator-selected command between two mandatory offline checks."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

BINARY = Path(__file__).resolve().parents[2] / "sobelow"
STATUS = {"pass": 0, "needs_review": 1, "inconclusive": 2}
ASSISTANTS = ("lmx", "claude", "codex")
BUDGETS = ("etf-depth", "etf-clauses", "etf-evaluations", "etf-branches")
FLAGS = ("workspace", "include-scripts", "include-mix-tasks", "no-router", "no-skip")
VALUES = ("baseline", "only", "ignore", "router", "new-finding-threshold")


def event(stream, name):
    value = json.loads(stream.readline())
    if not isinstance(value, dict) or value.get("schema_version") != 1 or value.get("event") != name:
        raise ValueError("Missing verification event")
    return value


def outcome(check, task_status, task_exit=None):
    """Keep the scanner verdict while making the host's completion decision explicit."""
    decision = check.get("decision", "inconclusive")
    code = STATUS[decision] if task_status == "succeeded" else 2
    result = dict(check, verification_decision=decision, task_status=task_status,
                  task_exit=task_exit, can_complete=code == 0)
    if task_status in ("failed", "launch_failed"):
        result.update(decision="inconclusive", action="task_failed",
                      reasons=["task_failed", *check.get("reasons", [])])
    return code, result


def assistant_command(client, options, directory, stack):
    """Configure a single invocation without modifying personal or project settings."""
    executable = shutil.which(client)
    if not executable or client not in ASSISTANTS:
        raise OSError("Unavailable assistant")
    executable = str(Path(executable).absolute())
    config = subprocess.run([str(BINARY), "--mcp-config", client, *options], capture_output=True)
    if config.returncode or not config.stdout:
        raise OSError("Invalid assistant configuration")
    if client == "codex":
        section, *settings = config.stdout.decode().rstrip("\n").split("\n")
        if section != "[mcp_servers.sobelow]" or not settings:
            raise OSError("Invalid Codex configuration")
        inline = "mcp_servers.sobelow={" + ", ".join(settings) + "}"
        return [executable, "exec", "-c", inline]
    path = Path(directory).resolve() / "tools.json"
    if client == "lmx":
        settings = json.loads(config.stdout)
        if hasattr(os, "mkfifo"):
            if __package__:
                from .lmx_stdio import prepared
            else:
                from lmx_stdio import prepared
            servers = settings["mcpServers"]
            servers["sobelow"] = stack.enter_context(prepared(servers["sobelow"], path.parent))
        path.write_text(json.dumps(settings))
        return [executable, "run", "--no-project-mcp", "--mcp-config", str(path)]
    path.write_bytes(config.stdout)
    return [executable, "-p", "--mcp-config", str(path), "--strict-mcp-config"]


def launch(command, root, options, assistant):
    if assistant is None:
        return subprocess.run(command, stdout=sys.stderr, check=False)
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        prefix = assistant_command(assistant, options, directory, stack)
        return subprocess.run([*prefix, *command], cwd=root, stdout=sys.stderr, check=False)


def run(root, command, timeout_ms=30000, assistant=None, exit_level="high", **settings):
    # Both sessions use the same operator arguments. Keep the mandatory pipes private.
    options = ["--root", str(root), "--exit", exit_level, "--timeout-ms", str(timeout_ms)]
    for name in FLAGS:
        if settings.pop(name.replace("-", "_"), False):
            options.append("--" + name)
    for name in (*VALUES, *BUDGETS, "max-cache-bytes"):
        value = settings.pop(name.replace("-", "_"), None)
        if value is not None:
            options.extend(["--" + name, str(value)])
    if settings:
        raise ValueError("Unexpected operator setting")
    args = [str(BINARY), "--agent", *options]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as scanner:
        start = event(scanner.stdout, "start")
        if start.get("ok") is not True or start.get("coverage") != "complete":
            return outcome(start, "not_started")

        task = None
        try:
            task = launch(command, root, options, assistant)
        except (OSError, ValueError):
            # A missing executable must still trigger the independent final scan.
            pass
        finally:
            # Even a failed task closes the request stream and triggers the final scan.
            scanner.stdin.close()
            finish = event(scanner.stdout, "finish")

        status = STATUS[finish["decision"]]
        if scanner.stdout.read() or scanner.wait() != status:
            raise ValueError("Invalid verification response")
        if status == 0 and (finish.get("coverage") != "complete" or finish.get("ci_exit") not in (0, 1)):
            raise ValueError("Invalid coverage")
        if task is None:
            return outcome(finish, "launch_failed")
        return outcome(finish, "succeeded" if task.returncode == 0 else "failed", task.returncode)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--assistant", choices=ASSISTANTS, help="launch this client with temporary settings")
    parser.add_argument("--exit", dest="exit_level", choices=["high", "medium", "low"], default="high")
    for name in FLAGS:
        parser.add_argument("--" + name, action="store_true")
    for name in VALUES:
        parser.add_argument("--" + name)
    parser.add_argument("--timeout-ms", type=int, default=30000)
    for name in (*BUDGETS, "max-cache-bytes"):
        parser.add_argument("--" + name, type=int)
    parser.add_argument("command", nargs="+")
    args = vars(parser.parse_args())
    args["root"] = args["root"].absolute()
    try:
        code, result = run(**args)
    except (OSError, KeyError, ValueError, TypeError):
        code, result = outcome({"schema_version": 1, "decision": "inconclusive",
                                "action": "check_runner", "reasons": ["runner_error"]}, "unknown")
    print(json.dumps(result))
    return code


if __name__ == "__main__":
    sys.exit(main())
