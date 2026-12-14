"""Measure end-to-end diagnostics in fresh server VMs on disposable projects."""

import argparse
import json
import os
import signal
import subprocess
import sys
from math import ceil
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import monotonic, sleep

HERE = Path(__file__).resolve().parent


def caller(high):
    value = 'params["path"]' if high else '"fixed"'
    return f"""defmodule Demo.Web do
  defmacro __using__(:controller), do: :ok
end

defmodule Demo.EntryController do
  use Demo.Web, :controller
  def show(_conn, params), do: {{params, Demo.Store.read({value})}}
end
"""


def generate(root, files):
    (root / "mix.exs").write_text(
        """defmodule Demo.MixProject do
  use Mix.Project
  def project, do: [app: :demo, version: "0.1.0", compilers: [:sobelow_probe] ++ Mix.compilers()]
end
"""
    )
    lib = root / "lib"
    lib.mkdir()
    (lib / "entry.ex").write_text(caller(True))
    (lib / "store.ex").write_text(
        """defmodule Demo.Store do
  def read(path), do: File.read(path)
end
"""
    )
    functions = "".join(
        f"  def clean_{i}(items), do: items |> Enum.map(&String.trim/1) |> Enum.uniq()\n"
        for i in range(10)
    )
    for i in range(files - 2):
        (lib / f"other_{i}.ex").write_text(f"defmodule Demo.Other{i} do\n{functions}end\n")


def command(elixir_ls):
    if not elixir_ls:
        return ["elixir", str(HERE / "server.exs")]
    return [
        "elixir",
        "-pa",
        str(elixir_ls / "_build/shared/lib/*/ebin"),
        "-pa",
        str(HERE.parents[1] / "_build/prod/lib/*/ebin"),
        "-r",
        str(HERE / "diagnostics.ex"),
        "-r",
        str(HERE / "compiler.exs"),
        "-e",
        "ElixirLS.LanguageServer.main()",
    ]


def send(server, method, params, **extra):
    packet = dict(jsonrpc="2.0", method=method, params=params, **extra)
    data = json.dumps(packet).encode()
    server.stdin.write(b"Content-Length: %d\r\n\r\n" % len(data) + data)
    server.stdin.flush()


def read(server):
    length = server.stdout.readline()
    if not length.startswith(b"Content-Length: ") or server.stdout.readline() != b"\r\n":
        raise RuntimeError(f"bad frame or unexpected EOF: {length!r}")
    return json.loads(server.stdout.read(int(length.split()[1])))


def response(server, request):
    while True:
        packet = read(server)
        if packet.get("id") == request:
            if "error" in packet:
                raise RuntimeError(packet["error"])
            return packet["result"]


def helper(server, root, high, position):
    uri = (root / "lib/store.ex").as_uri()
    confidence = "high confidence" if high else "low confidence"
    while True:
        packet = read(server)
        if packet.get("method") != "textDocument/publishDiagnostics":
            continue
        params = packet["params"]
        for diag in params["diagnostics"]:
            if diag["source"] != "Sobelow":
                continue
            if params["uri"] != uri or diag["range"]["start"] != position:
                raise RuntimeError(f"unexpected diagnostic: {params}")
            if "Traversal.FileModule" not in diag["message"]:
                raise RuntimeError("missing rule name")
            if confidence in diag["message"]:
                steps = diag.get("relatedInformation", [])
                return any(s["location"]["uri"] == (root / "lib/entry.ex").as_uri() for s in steps)


def rss(server):
    return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(server.pid)])) / 1024


def initialize(server, folder, doc, elixir_ls):
    capabilities = {"textDocument": {"publishDiagnostics": {"relatedInformation": True}}}
    send(
        server,
        "initialize",
        dict(
            processId=os.getpid(),
            rootUri=folder["uri"],
            workspaceFolders=[folder],
            capabilities=capabilities,
        ),
        id=1,
    )
    response(server, 1)
    before = rss(server)
    start = monotonic()
    send(server, "initialized", {})
    if elixir_ls:
        settings = {"autoBuild": True, "dialyzerEnabled": False, "fetchDeps": False}
        send(
            server,
            "workspace/didChangeConfiguration",
            {"settings": {"elixirLS": settings}},
        )
        send(
            server,
            "textDocument/didOpen",
            {"textDocument": dict(doc, languageId="elixir", text=caller(True), version=1)},
        )
    return before, start


def exercise(server, root, saves, elixir_ls, position):
    file = root / "lib/entry.ex"
    doc = {"uri": file.as_uri()}
    folder = {"name": "demo", "uri": root.as_uri()}
    before, start = initialize(server, folder, doc, elixir_ls)
    links = helper(server, root, True, position)
    cold = (monotonic() - start) * 1000
    times = []
    for version in range(2, saves + 2):
        high = version % 2 == 1
        text = caller(high)
        file.write_text(text)
        if elixir_ls:
            send(
                server,
                "textDocument/didChange",
                {
                    "textDocument": dict(doc, version=version),
                    "contentChanges": [{"text": text}],
                },
            )
        start = monotonic()
        send(server, "textDocument/didSave", {"textDocument": doc})
        if helper(server, root, high, position) != (high and links):
            raise RuntimeError("unexpected change in evidence support")
        times.append((monotonic() - start) * 1000)
    if not elixir_ls:
        if not links:
            raise RuntimeError("missing related location")
        send(
            server,
            "workspace/didChangeWorkspaceFolders",
            {"event": {"removed": [folder], "added": []}},
        )
        clear = read(server)
        expected = {"uri": (root / "lib/store.ex").as_uri(), "diagnostics": []}
        if clear.get("method") != "textDocument/publishDiagnostics" or clear["params"] != expected:
            raise RuntimeError("expected the helper to be cleared on folder removal")
    send(server, "shutdown", None, id=2)
    response(server, 2)
    # Keep the process alive so the OS can account for freed pages before exit.
    sleep(1)
    after = rss(server)
    send(server, "exit", None)
    _, status, usage = os.wait4(server.pid, 0)
    server.returncode = os.waitstatus_to_exitcode(status)
    if server.returncode:
        raise RuntimeError(f"server exit {server.returncode}")
    peak = usage.ru_maxrss / (1024**2 if sys.platform == "darwin" else 1024)
    return (
        cold,
        median(times),
        sorted(times)[ceil(0.95 * saves) - 1],
        before,
        peak,
        after,
        links,
    )


def timeout(*_):
    raise TimeoutError("server did not return expected diagnostics")


def measure(files, saves, els, position):
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        generate(root, files)
        with subprocess.Popen(
            command(els),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            cwd=root,
            env=dict(os.environ, MIX_ENV="prod"),
        ) as server:
            try:
                signal.alarm(300)
                return exercise(server, root, saves, els, position)
            finally:
                signal.alarm(0)
                if server.returncode is None:
                    server.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--elixir-ls", type=Path, help="also test a compiled ElixirLS v0.31.1 checkout"
    )
    parser.add_argument("--files", type=int, nargs="+", default=[2, 102, 1002, 5002])
    parser.add_argument("--saves", type=int, default=20)
    args = parser.parse_args()
    if min(args.files) < 2 or args.saves < 2:
        parser.error("use at least two files and two saves")
    # Match the parser's call position before starting either timed VM.
    version = subprocess.check_output(["elixir", "-e", "IO.write(System.version())"])
    position = {"line": 1, "character": 26 if version.startswith(b"1.12.") else 27}
    signal.signal(signal.SIGALRM, timeout)
    print("server files initial_ms p50_ms p95_ms before_MiB peak_MiB shutdown_MiB cross_file")
    servers = [None]
    if args.elixir_ls:
        servers.append(args.elixir_ls.resolve())
    for files in args.files:
        for els in servers:
            *metrics, links = measure(files, args.saves, els, position)
            name = "ElixirLS" if els else "standalone"
            print(name, files, *(f"{n:.1f}" for n in metrics), links, flush=True)


if __name__ == "__main__":
    main()
