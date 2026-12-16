"""Replay pinned source trees as data. Requires Git, Python 3.9+ and Sobelow deps."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
CHECKOUT = HERE.parent.parent
FROZEN = "075df40d543126ccd01ff7cf50269f4fa9d19bca"


def build(scanner, frozen=False):
    scanner.mkdir()
    if frozen:
        archive = subprocess.check_output(
            ["git", "archive", FROZEN, "lib", "mix.exs", "mix.lock"], cwd=CHECKOUT
        )
        subprocess.run(["tar", "-xf", "-"], cwd=scanner, input=archive, check=True)
    else:
        for name in ("mix.lock", "mix.exs"):
            shutil.copyfile(CHECKOUT / name, scanner / name)
        shutil.copytree(CHECKOUT / "lib", scanner / "lib")
    shutil.copyfile(HERE / "layout_probe.ex", scanner / "lib/layout_probe.ex")

    # Replace the whole inventory in a private copy. Both builds must dispatch
    # only inert probes. The driver also verifies this before opening inputs.
    registry = scanner / "lib/sobelow/registry.ex"
    source = registry.read_text()
    index = source.index("  @categories ")
    probe = """
  @groups Enum.map(@groups, fn
    {Sobelow.XSS, _} -> {Sobelow.XSS, [{Sobelow.XSS.LayoutProbe, :render}]}
    {Sobelow.Config, _} -> {Sobelow.Config, [{Sobelow.Config.FileProbe, :config}]}
    {category, _} -> {category, []}
  end)
"""
    # Preserve input metadata for compiled modules, including helpers which
    # inspect their own kind at compile time. Only probes are selectable.
    inputs = "  @inputs Map.new(Enum.flat_map(@groups, &elem(&1, 1)))"
    source = source.replace(inputs, "  @inputs Map.merge(@inputs, Map.new(Enum.flat_map(@groups, &elem(&1, 1))))")
    registry.write_text(source[:index] + inputs + "\n" + probe + source[index:])

    env = dict(os.environ, MIX_ENV="prod", MIX_DEPS_PATH=str(CHECKOUT / "deps"),
               MIX_BUILD_PATH=str(scanner / "_build/prod"))
    subprocess.run(["mix", "compile"], env=env, cwd=scanner, check=True,
                   stdout=subprocess.DEVNULL)
    command = ["elixir"]
    for path in sorted((scanner / "_build/prod/lib").glob("*/ebin")):
        command.extend(["-pa", str(path)])
    return [*command, str(HERE / "corpus.exs")]


def sources(cache, root, repo, revision, subdir, offline):
    if not (re.fullmatch(r"[\w-]+/[\w-]+", repo) and re.fullmatch(r"[0-9a-f]{40}", revision)
            and (subdir == "." or re.fullmatch(r"\w+", subdir))):
        raise ValueError("invalid pin")
    store = cache / repo.split("/")[1]

    def git(*args, **kwargs):
        return subprocess.check_output(["git", "-C", store, *args], **kwargs)

    if not store.exists() and not offline:
        subprocess.run(["git", "init", "-q", "--bare", store], check=True)
    if subprocess.call(["git", "-C", store, "cat-file", "-e", revision + "^{commit}"],
                       stderr=subprocess.DEVNULL):
        if offline:
            raise ValueError(f"{repo} missing from offline cache")
        git("fetch", "--quiet", "--no-tags", "--depth=1", f"https://github.com/{repo}.git", revision)
    tree = revision if subdir == "." else revision + ":" + subdir
    blobs = []
    entries = git("ls-tree", "-rz", tree, "--", "lib", "web", "mix.exs", "priv", "scripts", "config")
    for entry in entries.split(b"\0"):
        if not entry:
            continue
        header, name = entry.decode().split("\t", 1)
        mode, kind, oid = header.split()
        if mode not in ("100644", "100755") or kind != "blob":
            continue
        if "\\" in name or any(s in ("", ".", "..") for s in name.split("/")):
            raise ValueError("unexpected source path")
        code = name.startswith(("lib/", "web/", "priv/", "scripts/"))
        template = name.startswith(("lib/", "web/")) and name.endswith((".html.heex", ".html.eex"))
        config = name.startswith("config/") and name.count("/") == 1 and name.endswith(".exs")
        if name == "mix.exs" or config or template or (code and name.endswith((".ex", ".exs"))):
            blobs.append((root / name, oid))

    # Read raw blobs. No checkout, submodules, symlinks, filters or project Mix tasks.
    data = git("cat-file", "--batch", input="".join(oid + "\n" for _, oid in blobs).encode())
    offset = 0
    for path, oid in blobs:
        line = data.index(b"\n", offset)
        actual, kind, size = data[offset:line].decode().split()
        if (actual, kind) != (oid, "blob"):
            raise ValueError("unexpected blob")
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as out:
            out.write(data[line + 1:line + 1 + int(size)])
        offset = line + 2 + int(size)
    if offset != len(data) or not (root / "mix.exs").is_file():
        raise ValueError("incomplete source tree")
    return len(blobs)


def main(work):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=work / "objects")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--group", choices=("initial", "holdout", "all"), default="all")
    args = parser.parse_args()
    scanner = work / "scanner"
    command = build(scanner)
    frozen = work / "frozen"
    history = build(frozen, frozen=True)
    failures = []
    print("project\trevision\tbase_inputs\tdefinitions\ttemplates\tscripts\t"
          "script_definitions\tscript_bodies\tconfigs\tignored_configs\thidden_files\tscanned",
          flush=True)
    for pin in (HERE / "corpus.lock").read_text().splitlines():
        repo, revision, subdir, group, files, definitions, templates = pin.split()
        if args.group not in (group, "all"):
            continue
        root = work / "inputs" / repo
        count = sources(args.cache, root, repo, revision, subdir, args.offline)
        print(f"Comparing {repo} at {revision}", file=os.sys.stderr, flush=True)
        parameters = [root, str(count), revision, files, definitions, templates]
        before = subprocess.check_output([*history, *parameters], cwd=frozen)
        after = subprocess.check_output([*command, *parameters], cwd=scanner)
        if before != after:
            failures.append(repo)
            continue
        columns = after.decode().strip().split("\t")
        if len(columns) != 13 or not re.fullmatch(r"[A-F0-9]{64}", columns[-1]):
            raise ValueError(f"invalid result for {repo}")
        print("\t".join(columns[:-1]), flush=True)
    if failures:
        raise SystemExit("Failed comparison: " + ", ".join(failures))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sobelow-source-") as directory:
        main(Path(directory))
