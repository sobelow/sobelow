#!/usr/bin/env bash
set -euo pipefail

# Use the official launcher with its own installation and no user setup.
# The consumer builds the packaged compiler through its normal Mix dependency.
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
(
  cd "$scratch"
  curl -fsSL --retry 3 -o elixir-ls.zip \
    https://github.com/elixir-lsp/elixir-ls/releases/download/v0.31.1/elixir-ls-v0.31.1.zip
  echo 'bac08322ea3698157eb2373bb5b65e38c15df9dd41e1c06f142f874367fa472f  elixir-ls.zip' | shasum -a 256 -c -
  unzip -q elixir-ls.zip
)

export XDG_CONFIG_HOME="$scratch/config" MIX_INSTALL_DIR="$scratch/installs" SHELL=/bin/bash
python3 bench/editor/measure.py --smoke --elixir-ls "$scratch/language_server.sh"
python3 bench/editor/measure.py --smoke --incremental --elixir-ls "$scratch/language_server.sh"
