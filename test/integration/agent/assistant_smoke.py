"""Exercise the client launchers and real MCP process without an installed assistant."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from examples.agent.runner import ASSISTANTS, BINARY

PROBE = r"""#!/usr/bin/env python3
import json, os, subprocess, sys
from pathlib import Path
args = sys.argv[1:]
config = None
if "--mcp-config" in args:
    config = json.loads(Path(args[args.index("--mcp-config") + 1]).read_text())
if args[0] == "run" and hasattr(os, "mkfifo"):
    server = config["mcpServers"]["sobelow"]
    pipes = [Path(name) for name in server["args"][-2:]]
    assert all(pipe.is_fifo() and pipe.stat().st_mode & 0o777 == 0o600 for pipe in pipes)
    controller = Path("lib/page_controller.ex")
    original = controller.read_text()
    try:
        # The MCP session must include an edit made before its first request.
        changed = original.replace('Store.read(params["path"])', 'Store.read(params["document"])')
        controller.write_text(changed)
        with subprocess.Popen([server["command"], *server["args"]], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as tools:
            def send(method, params, index=None):
                request = {"jsonrpc": "2.0", "method": method, "params": params}
                if index is not None:
                    request["id"] = index
                print(json.dumps(request), file=tools.stdin, flush=True)
                if index is not None:
                    return json.loads(tools.stdout.readline())["result"]
            send("initialize", {"protocolVersion": "2025-11-25"}, 1)
            send("notifications/initialized", {})
            assert len(send("tools/list", {}, 2)["tools"]) == 5
            data = send("tools/call", {"name": "sobelow_changes"}, 3)["structuredContent"]
            assert data["decision"] == "needs_review" and "path_changed" in data["reasons"]
            assert all(not pipe.exists() for pipe in pipes)
            tools.stdin.close()
            assert tools.wait(timeout=10) == 0
    finally:
        controller.write_text(original)
Path(os.environ["PROBE"]).write_text(json.dumps([args, str(Path.cwd()), config]))
print("assistant output")
"""


def handshake(server, root):
    assert server["command"] == str(BINARY)
    assert server["args"][:3] == ["--mcp", "--root", str(root)]
    assert "--timeout-ms" in server["args"] and "90001" in server["args"]
    assert "--no-router" in server["args"] and "--include-scripts" in server["args"]
    assert "--only" in server["args"] and "Traversal,XSS" in server["args"]
    hello = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-11-25"}}
    response = subprocess.run([server["command"], *server["args"]], text=True, capture_output=True,
                              input=json.dumps(hello) + "\n", check=True)
    assert json.loads(response.stdout)["result"]["serverInfo"]["name"] == "sobelow"


def failed_start(code, timeout=5000):
    from examples.agent.lmx_stdio import prepared
    server = dict(command=sys.executable, args=["-c", "input()\n" + code], startup_timeout=timeout)
    with tempfile.TemporaryDirectory() as directory:
        try:
            with prepared(server, Path(directory)):
                raise AssertionError("Launched the client without an MCP session")
        except OSError as error:
            assert "startup failed" in str(error)


def main():
    if not __debug__:
        raise RuntimeError("The assistant replay requires enabled assertions")
    if hasattr(os, "mkfifo"):
        ping = '{"jsonrpc":"2.0","id":0,"result":{}}'
        failed_start("")  # Silent exit after accepting the ping.
        failed_start(f"print({ping!r}, end='')")
        failed_start(f"print(' ' * 4096 + {ping!r})")
        failed_start("""print('{"jsonrpc":"2.0","id":false,"result":{}}')""")
        # Each gap fits the budget, but the complete reply arrives too late.
        failed_start("""import select, sys
for part in ('{"jsonrpc":"2.0",', '"id":0,'):
    print(part, end='', flush=True)
    if select.select([sys.stdin], [], [], 0.2)[0]:
        sys.exit()
print('"result":{}}', flush=True)
sys.stdin.read()
""", timeout=300)

    with tempfile.TemporaryDirectory() as directory:
        parent = Path(directory).resolve()
        root = parent / 'app "with spaces"'
        shutil.copytree(BINARY.parent / "test/fixtures/apps/quality", root)
        (root / ".sobelow-conf").write_text("[invalid")
        probe = parent / "probe.json"
        env = dict(os.environ, PATH=str(parent) + os.pathsep + os.environ["PATH"], PROBE=str(probe))
        options = ["--root", str(root), "--timeout-ms", "90001", "--include-scripts", "--no-router",
                   "--only", "Traversal,XSS"]
        config = [str(BINARY), "--mcp-config"]
        for name in ASSISTANTS:
            double = parent / name
            double.write_text(PROBE)
            double.chmod(0o700)
            command = [sys.executable, "-B", str(BINARY.parent / "examples/agent/runner.py"),
                       *options, "--assistant", name, "--", "--model", "sample", "one argument"]
            host = subprocess.run(command, text=True, capture_output=True, check=True, env=env)
            result = json.loads(host.stdout)
            assert result["can_complete"] and result["task_status"] == "succeeded"
            assert result["ci_exit"] == 1 and result["decision"] == "pass"
            assert "assistant output" in host.stderr
            args, cwd, data = json.loads(probe.read_text())
            assert cwd == str(root) and args[-3:] == ["--model", "sample", "one argument"]
            if name == "codex":
                assert args[:2] == ["exec", "-c"]
                toml = subprocess.check_output([*config, name, *options], text=True).splitlines()
                assert toml[0] == "[mcp_servers.sobelow]"
                assert args[2] == "mcp_servers.sobelow={" + ", ".join(toml[1:]) + "}"
                fields = dict(line.split(" = ", 1) for line in toml[1:])
                assert fields["startup_timeout_sec"] == fields["tool_timeout_sec"] == "106"
                server = {key: json.loads(fields[key]) for key in ("command", "args")}
            else:
                assert not Path(args[args.index("--mcp-config") + 1]).exists()
                if name == "lmx":
                    assert args[:3] == ["run", "--no-project-mcp", "--mcp-config"]
                else:
                    assert args[:2] == ["-p", "--mcp-config"] and args[3] == "--strict-mcp-config"
                server = data["mcpServers"]["sobelow"]
                if name == "lmx":
                    assert server["startup_timeout"] == 105001
                    server = json.loads(subprocess.check_output([*config, name, *options]))["mcpServers"]["sobelow"]
            handshake(server, root)
            probe.unlink()
            if name == "claude":
                (root / "-router.ex").write_text("defmodule Site.Router do\n  use Phoenix.Router\nend\n")
                flagged = ["--router=-router.ex" if arg == "--no-router" else arg for arg in command]
                host = subprocess.run(flagged, text=True, capture_output=True, check=True, env=env)
                assert json.loads(host.stdout)["can_complete"]
                server = json.loads(probe.read_text())[2]["mcpServers"]["sobelow"]
                assert "--router=-router.ex" in server["args"]
                probe.unlink()
            blocked = [*command[:3], "--baseline", str(root / "local.json"), *command[3:]]
            host = subprocess.run(blocked, text=True, capture_output=True, env=env)
            result = json.loads(host.stdout)
            assert host.returncode == 2 and not probe.exists() and not result["can_complete"]
            assert result["task_status"] == "not_started" and "untrusted_baseline" in result["reasons"]
        editor = json.loads(subprocess.check_output([*config, "vscode", *options]))
        server = editor["servers"]["sobelow"]
        assert server["type"] == "stdio"
        handshake(server, root)
        error = subprocess.run([*config, "unknown", *options], capture_output=True)
        assert error.returncode == 2 and not error.stdout
        assert json.loads(error.stderr)["error"] == "invalid_mcp_config"


if __name__ == "__main__":
    main()
