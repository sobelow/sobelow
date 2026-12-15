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

REPO = Path(__file__).resolve().parents[2]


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


def generate(root, files, incremental):
    options = (
        "[incremental: true, max_cache_bytes: 67108864, timeout_ms: 30000]"
        if incremental else "[]"
    )
    (root / "mix.exs").write_text(
        """defmodule Demo.MixProject do
  use Mix.Project
  def project do
    [
      app: :demo,
      version: "0.1.0",
      compilers: compilers(),
      sobelow: OPTIONS,
      deps: [
        {:sobelow, path: System.fetch_env!("SOBELOW_PATH"), only: [:dev, :test], runtime: false}
      ]
    ]
  end

  defp compilers do
    if System.get_env("ELS_MODE") == "language_server" and Mix.env() in [:dev, :test] do
      [:sobelow | Mix.compilers()]
    else
      Mix.compilers()
    end
  end
end
""".replace("OPTIONS", options)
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


def package(directory):
    # Only files included by Hex are available to the consumer.
    archive = directory / "sobelow.tar"
    subprocess.run(
        ["mix", "hex.build", "--output", archive],
        cwd=REPO,
        env=dict(os.environ, MIX_ENV="prod"),
        check=True,
        stdout=sys.stderr,
    )
    contents = subprocess.check_output(["tar", "-xOf", archive, "contents.tar.gz"])
    subprocess.run(["tar", "-xzf", "-"], input=contents, cwd=directory, check=True)


def send(server, method, params, **extra):
    packet = dict(jsonrpc="2.0", method=method, params=params, **extra)
    data = json.dumps(packet).encode()
    server.stdin.write(b"Content-Length: %d\r\n\r\n" % len(data) + data)
    server.stdin.flush()


def read(server):
    length = server.stdout.readline()
    if not length.startswith(b"Content-Length: ") or server.stdout.readline() != b"\r\n":
        raise RuntimeError(f"bad frame or unexpected EOF: {length!r}")
    packet = json.loads(server.stdout.read(int(length.split()[1])))
    # A server may close stdio immediately after its error notification.
    # Preserve that error alongside a failed trial, outside the timing data.
    if packet.get("method") == "window/logMessage" and packet["params"]["type"] == 1:
        print(packet["params"]["message"], file=sys.stderr, flush=True)
    return packet


def response(server, request, *, index_query=False):
    while True:
        packet = read(server)
        if packet.get("id") == request:
            if "error" in packet:
                error = packet["error"]
                message = error.get("message", "")
                # On large projects initial module discovery can occupy
                # WorkspaceSymbols beyond its five-second call timeout.
                if (
                    index_query
                    and error.get("code") == -32603
                    and "WorkspaceSymbols" in message
                    and message.endswith("(EXIT) time out")
                ):
                    print("Waiting for ElixirLS workspace indexing", file=sys.stderr)
                    return []
                raise RuntimeError(error)
            return packet["result"]


def wait_for_initial_index(server):
    # ElixirLS publishes compiler diagnostics before its workspace index is
    # ready. Recompiling the controller at that instant can unload it while
    # the indexer is reading module_info/1. Wait outside both timing windows.
    request = 3
    while True:
        send(server, "workspace/symbol", {"query": "EntryController"}, id=request)
        symbols = response(server, request, index_query=True)
        if any(s["name"] == "Demo.EntryController" for s in symbols or []):
            return
        request += 1
        sleep(0.05)


def publication(server):
    while True:
        packet = read(server)
        if packet.get("method") == "textDocument/publishDiagnostics":
            return packet["params"]
        if packet.get("method") == "window/showMessage":
            print(packet["params"]["message"], file=sys.stderr)


def helper(server, root, high, position, elixir_ls, broken=False):
    """Time the helper publication and independently check the call site."""
    entry = (root / "lib/entry.ex").as_uri()
    store = (root / "lib/store.ex").as_uri()
    confidence = "high confidence" if high else "low confidence"
    caller_ready = not elixir_ls and not broken
    received = None
    while not (caller_ready and received):
        params = publication(server)
        items = [d for d in params["diagnostics"] if d["source"] == "Sobelow"]
        if params["uri"] == entry:
            if broken:
                caller_ready = any(
                    "partial" in d["message"] and d["range"]["start"]["line"] == 1
                    for d in items
                )
                if elixir_ls and caller_ready:
                    # The compiler's own syntax error must remain visible.
                    caller_ready = any(
                        d["severity"] == 1 and d["source"] != "Sobelow"
                        for d in params["diagnostics"]
                    )
            elif elixir_ls and high:
                caller_ready = any(
                    d["severity"] == 3
                    and "Evidence for SBLW019 at lib/store.ex:2:" in d["message"]
                    and d["range"]["start"] == {"line": 6, "character": 51}
                    for d in items
                )
            else:
                caller_ready = not items
        elif params["uri"] == store and items:
            (diag,) = items
            if confidence not in diag["message"]:
                continue
            received = received or monotonic()
            if diag["range"]["start"] != position or diag["severity"] != 2:
                raise RuntimeError(f"unexpected helper location or severity: {params}")
            if "Traversal.FileModule" not in diag["message"]:
                raise RuntimeError("missing rule name")
            if elixir_ls:
                traced = "lib/entry.ex:7:" in diag["message"]
                if "SBLW019" not in diag["message"] or traced != high:
                    raise RuntimeError("unexpected compiler evidence")
            else:
                steps = diag.get("relatedInformation", [])
                linked = any(s["location"]["uri"] == entry for s in steps)
                if diag.get("code") != "SBLW019" or linked != high:
                    raise RuntimeError("unexpected related information")
    return received


def rss(server):
    return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(server.pid)])) / 1024


def initialize(server, folder, doc, elixir_ls, incremental):
    capabilities = {"textDocument": {"publishDiagnostics": {"relatedInformation": True}}}
    send(
        server,
        "initialize",
        dict(
            processId=os.getpid(),
            rootUri=folder["uri"],
            workspaceFolders=[folder],
            capabilities=capabilities,
            initializationOptions=(
                {"incremental": True, "max_cache_bytes": 67108864, "timeout_ms": 30000}
                if incremental and not elixir_ls else {}
            ),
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


def save(server, file, version, text, elixir_ls):
    file.write_text(text)
    doc = {"uri": file.as_uri()}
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
    return start


def check_changes(server, root, elixir_ls, position):
    """Change a caller and an unopened helper with the packaged integrations."""
    entry = root / "lib/entry.ex"
    old = root / "lib/store.ex"
    new = root / "lib/renamed.ex"
    save(server, entry, 4, "defmodule Demo.Web do\n  def broken(", elixir_ls)
    helper(server, root, False, position, elixir_ls, broken=True)
    save(server, entry, 5, caller(True), elixir_ls)
    helper(server, root, True, position, elixir_ls)

    old.rename(new)
    send(
        server,
        "workspace/didChangeWatchedFiles",
        {"changes": [{"type": 3, "uri": old.as_uri()}, {"type": 1, "uri": new.as_uri()}]},
    )
    cleared = moved = False
    while not (cleared and moved):
        update = publication(server)
        if update["uri"] == old.as_uri():
            cleared = not update["diagnostics"]
        if update["uri"] == new.as_uri():
            moved = any(
                d["source"] == "Sobelow"
                and "high confidence" in d["message"]
                and d["range"]["start"] == position
                for d in update["diagnostics"]
            )

    # Finish a burst at a new location. A build-start clear alone cannot pass.
    save(server, entry, 6, caller(False), elixir_ls)
    save(server, entry, 7, caller(True), elixir_ls)
    new.write_text(new.read_text().replace("File.read(path)", "path"))
    save(server, entry, 8, caller(True).replace("Demo.Store.read", "File.read"), elixir_ls)
    cleared = direct = False
    while not (cleared and direct):
        update = publication(server)
        if update["uri"] == new.as_uri():
            cleared = not update["diagnostics"]
        if update["uri"] == entry.as_uri():
            direct = any(
                d["source"] == "Sobelow"
                and d["severity"] == 2
                and "Traversal.FileModule" in d["message"]
                and "high confidence" in d["message"]
                for d in update["diagnostics"]
            )


def exercise(server, root, saves, elixir_ls, position, smoke, incremental):
    file = root / "lib/entry.ex"
    doc = {"uri": file.as_uri()}
    folder = {"name": "demo", "uri": root.as_uri()}
    before, start = initialize(server, folder, doc, elixir_ls, incremental)
    cold = (helper(server, root, True, position, elixir_ls) - start) * 1000
    if elixir_ls:
        wait_for_initial_index(server)
    times = []
    for version in range(2, saves + 2):
        high = version % 2 == 1
        start = save(server, file, version, caller(high), elixir_ls)
        received = helper(server, root, high, position, elixir_ls)
        times.append((received - start) * 1000)
    if smoke:
        check_changes(server, root, elixir_ls, position)
    if not elixir_ls:
        send(
            server,
            "workspace/didChangeWorkspaceFolders",
            {"event": {"removed": [folder], "added": []}},
        )
        clear = publication(server)
        target = file if smoke else root / "lib/store.ex"
        expected = {"uri": target.as_uri(), "diagnostics": []}
        if clear != expected:
            raise RuntimeError("expected a final clear on folder removal")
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
    )


def timeout(*_):
    raise TimeoutError("server did not return expected diagnostics")


def measure(files, saves, els, position, source, smoke, incremental):
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        generate(root, files, incremental)
        env = dict(os.environ, MIX_ENV="test")
        command = [REPO / "sobelow", "--lsp"]
        if els:
            command = [els]
            env["SOBELOW_PATH"] = str(source)
            subprocess.run(
                ["mix", "deps.get", "--only", "test"],
                cwd=root,
                env=env,
                stdout=sys.stderr,
                check=True,
            )
            if smoke:
                # The dependency is absent in production. The documented
                # compiler guard must leave an ordinary build functional.
                subprocess.run(
                    ["mix", "compile", "--warnings-as-errors"],
                    cwd=root,
                    env=dict(env, MIX_ENV="prod"),
                    stdout=sys.stderr,
                    check=True,
                )
        with subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=root, env=env
        ) as server:
            try:
                signal.alarm(300)
                return exercise(server, root, saves, els, position, smoke, incremental)
            finally:
                signal.alarm(0)
                if server.returncode is None:
                    server.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--elixir-ls", type=Path, help="also test a stock ElixirLS language_server.sh"
    )
    parser.add_argument("--files", type=int, nargs="+", default=[2, 102, 1002, 5002])
    parser.add_argument("--saves", type=int, default=20)
    parser.add_argument(
        "--smoke", action="store_true", help="check changes and recovery on a two-file app"
    )
    parser.add_argument(
        "--incremental", action="store_true", help="enable dependency-aware reuse in both editors"
    )
    args = parser.parse_args()
    if args.smoke:
        args.files, args.saves = [2], 2
    if min(args.files) < 2 or args.saves < 2:
        parser.error("use at least two files and two saves")
    # Match the parser's call position before starting either timed VM.
    version = subprocess.check_output(["elixir", "-e", "IO.write(System.version())"])
    position = {"line": 1, "character": 26 if version.startswith(b"1.12.") else 27}
    signal.signal(signal.SIGALRM, timeout)
    with TemporaryDirectory() as tmp:
        source = Path(tmp).resolve()
        servers = [None]
        if args.elixir_ls:
            package(source)
            servers.append(args.elixir_ls.resolve())
        if not args.smoke:
            print("server files initial_ms p50_ms p95_ms before_MiB peak_MiB shutdown_MiB")
        for files in args.files:
            for els in servers:
                name = "ElixirLS" if els else "standalone"
                metrics = measure(
                    files, args.saves, els, position, source, args.smoke, args.incremental
                )
                if args.smoke:
                    print(name, "editor checks passed", flush=True)
                else:
                    print(name, files, *(f"{n:.1f}" for n in metrics), flush=True)


if __name__ == "__main__":
    main()
