"""Measure end-to-end diagnostics in fresh server VMs on disposable projects."""

import argparse
from pathlib import Path

from test.support.editor import run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--elixir-ls", type=Path, help="also test a stock ElixirLS language_server.sh"
    )
    parser.add_argument("--files", type=int, nargs="+", default=[2, 102, 1002, 5002])
    parser.add_argument("--saves", type=int, default=20)
    parser.add_argument(
        "--incremental", action="store_true", help="enable dependency-aware reuse in both editors"
    )
    args = parser.parse_args()
    if min(args.files) < 2 or args.saves < 2:
        parser.error("use at least two files and two saves")
    print("server files initial_ms p50_ms p95_ms before_MiB peak_MiB shutdown_MiB")
    for name, files, metrics in run(args.files, args.saves, args.elixir_ls, args.incremental):
        print(name, files, *(f"{n:.1f}" for n in metrics), flush=True)


if __name__ == "__main__":
    main()
