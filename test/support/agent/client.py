"""Shared replay client. Fixtures, tools and subprocesses all stay local."""

import itertools
import json
import re
import subprocess
from contextlib import contextmanager
from pathlib import Path

from examples.agent.runner import BINARY

FIXTURE = BINARY.parent / "test/fixtures/apps/quality"
MODES = ("native", "--agent", "--mcp")
BUDGET = 16 * 1024 * 1024


def normalized(replies):
    """Keep reference relationships while ignoring random session tokens."""
    refs = {}

    def token(match):
        value = match.group()
        return refs.setdefault(value, f'"{value[1]}{len(refs)}"')

    return re.sub(r'"[SF][A-Za-z0-9_-]{16}"', token, json.dumps(replies, sort_keys=True))


class Client:
    def __init__(self, process, mode, tool_count=5):
        self.process = process
        self.mode = mode
        self.ids = itertools.count()
        self.wire_bytes = 0
        if mode == "--mcp":
            self.rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                    "clientInfo": {"name": "smoke", "version": "1"}})
            self.write({"jsonrpc": "2.0", "method": "notifications/initialized"})
            assert len(self.rpc("tools/list", {})["tools"]) == tool_count
        else:
            start = self.read()
            assert start["event"] == "start" and start["ok"]

    def read(self):
        raw = self.process.stdout.readline()
        assert raw and b"PRIVATE" not in raw
        self.wire_bytes = len(raw)
        return json.loads(raw)

    def write(self, value):
        self.process.stdin.write(json.dumps(value).encode() + b"\n")
        self.process.stdin.flush()

    def rpc(self, method, params):
        index = next(self.ids)
        self.write({"jsonrpc": "2.0", "id": index, "method": method, "params": params})
        response = self.read()
        assert response["id"] == index
        return response["result"]

    def call(self, name, **args):
        request = {"name": "sobelow_" + name, "arguments": args}
        if self.mode != "--mcp":
            self.write(request)
            return self.read()
        result = self.rpc("tools/call", request)
        data = result["structuredContent"]
        assert json.loads(result["content"][0]["text"]) == data
        assert result["isError"] != data["ok"]
        return data

    def finish(self):
        self.process.stdin.close()
        if self.mode != "--mcp":
            assert self.read()["decision"] == "pass"
        assert self.process.wait(timeout=60) == 0
        assert not self.process.stdout.read() and not self.process.stderr.read()


@contextmanager
def connect(root, mode, budget):
    if mode == "native":
        lib = BINARY.parent / "_build/prod/lib"
        script = Path(__file__).with_name("native.exs")
        command = ["elixir", "-pa", str(lib / "jason/ebin"), "-pa", str(lib / "sobelow/ebin"),
                   str(script), str(root), str(budget)]
    else:
        command = [str(BINARY), mode, "--root", str(root), "--exit", "high",
                   "--max-cache-bytes", str(budget)]

    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as process:
        client = Client(process, mode)
        yield client
        client.finish()
