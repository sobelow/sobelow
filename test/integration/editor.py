"""Check diagnostic updates, recovery, rename and clearing on a two-file app."""

import argparse
from pathlib import Path

from test.support.editor import caller, helper, publication, run, save, send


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
    return entry


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elixir-ls", type=Path, help="also test a stock ElixirLS language_server.sh")
    parser.add_argument("--incremental", action="store_true", help="enable dependency-aware reuse")
    args = parser.parse_args()
    for name, _, _ in run([2], 2, args.elixir_ls, args.incremental, after_saves=check_changes):
        print(name, "editor checks passed", flush=True)


if __name__ == "__main__":
    main()
