"""Compare peak RSS of two production escripts on generated source trees."""

import argparse
import json
import os
import sys
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory, TemporaryFile
from time import monotonic


FILES = 1000
FUNCTIONS = 25


def generate(root, profile, files=FILES):
    (root / "mix.exs").write_text(
        "defmodule Bench.MixProject do\n  def project, do: [app: :bench]\nend\n"
    )
    controllers = profile == "controllers"
    header = "use Bench.Web, :controller" if controllers else ""
    if controllers:
        body = 'def page_{}(_conn, params), do: params["name"] |> Text.trim() |> Text.upcase()'
    else:
        body = (
            "def clean_{}(values), do: values |> Enum.map(&Text.trim/1) "
            '|> Enum.reject(&(&1 == "")) |> Enum.uniq() |> Enum.sort()'
        )
    functions = "\n".join(body.format(i) for i in range(FUNCTIONS))

    for i in range(files):
        (root / "lib" / f"module_{i}.ex").write_text(f"""
        defmodule Bench.Module{i} do
          {header}
          alias String, as: Text
          {functions}
        end
        """)

    # Require a resolved cross-file flow as well as complete file coverage.
    (root / "lib" / "entry.ex").write_text("""
    defmodule Bench.Entry do
      use Bench.Web, :controller
      def show(_conn, params), do: Bench.Store.read(params["file"])
    end
    """)
    # Exercise the supplemental project pass on the same pipeline workload.
    decoder = ""
    if profile == "project":
        decoder = "def decode(x), do: Plug.Crypto.non_executable_binary_to_term(x, [:safe])"
    (root / "lib" / "store.ex").write_text(f"""
    defmodule Bench.Store do
      def read(path), do: File.read(path)
      {decoder}
    end
    """)


def measure_child(spawn, args, error):
    """Return decoded output, per-child peak MiB and elapsed seconds before decoding."""
    with TemporaryFile() as output:
        actions = [(os.POSIX_SPAWN_DUP2, output.fileno(), 1)]
        start = monotonic()
        pid = spawn(args[0], args, os.environ, file_actions=actions)
        _, status, usage = os.wait4(pid, 0)
        seconds = monotonic() - start
        if status:
            raise RuntimeError(f"{error} {os.waitstatus_to_exitcode(status)}")
        output.seek(0)
        data = json.load(output)
    mib = usage.ru_maxrss / (1024**2 if sys.platform == "darwin" else 1024)
    return data, mib, seconds


def check_flow(finding):
    def location(step):
        return step["file"], step["line"]

    sink = ("lib/store.ex", 3)
    evidence = finding.get("evidence", {})
    if (
        finding["confidence"] != "high"
        or finding["rule_id"] != "SBLW019"
        or location(finding["location"]) != sink
        or evidence.get("basis") != "request_path"
        or not any(
            path and location(path[0]) == ("lib/entry.ex", 4) and location(path[-1]) == sink
            for path in evidence["paths"]
        )
    ):
        raise RuntimeError("expected a high-confidence request path from Bench.Entry to Bench.Store")


def measure(scanner, root):
    args = [
        scanner, "--private", "--strict", "--no-config", "--no-router",
        "--root", str(root), "--format", "json-v2",
    ]
    report, mib, seconds = measure_child(os.posix_spawn, args, "scanner exit")
    if (
        report["status"] != "complete"
        or report["coverage"]["scanned"] != FILES + 2
        or report["diagnostics"]
        or len(report["findings"]) != 1
    ):
        raise RuntimeError("unexpected coverage, diagnostics or findings")
    check_flow(report["findings"][0])
    return report, mib, seconds


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference")
    parser.add_argument("candidate")
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")

    for profile in ("pipelines", "controllers", "project"):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lib").mkdir()
            generate(root, profile)
            expected = None
            samples = {"reference": [], "candidate": []}
            for _ in range(args.runs):
                for label, results in samples.items():
                    report, mib, seconds = measure(getattr(args, label), root)
                    if expected is None:
                        expected = report
                    if report != expected:
                        raise RuntimeError(f"{profile} json-v2 reports differ")
                    results.append((mib, seconds))
            for label, results in samples.items():
                memory, duration = zip(*results)
                print(f"{profile} {label}: {median(memory):.1f} MiB, {median(duration):.2f} s")


if __name__ == "__main__":
    main()
