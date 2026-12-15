defmodule Mix.Tasks.Compile.Sobelow do
  @moduledoc """
  Return Sobelow diagnostics to Mix during editor builds.

  To enable this in ElixirLS, add Sobelow to the dependencies for the
  environment ElixirLS builds (normally `:test`). In `project/0`, set
  `compilers: compilers()` and define this helper in the Mix project:

      defp compilers do
        if System.get_env("ELS_MODE") == "language_server" and Mix.env() in [:dev, :test] do
          [:sobelow | Mix.compilers()]
        else
          Mix.compilers()
        end
      end

  Put Sobelow first so a syntax error in a source file still allows a
  partial scan. Keep any other compilers in the list. Set the optional
  `:sobelow` project key to scan options such as `[skip: true, threshold: :medium]`.
  For repeated ElixirLS builds, `[incremental: true, max_cache_bytes: 67_108_864]`
  enables dependency-aware reuse with a 64 MiB cache per root. Set
  `timeout_ms` to limit each scan, including the first.
  The task reads saved files and returns warnings and evidence locations.
  It generates no files. Use `mix sobelow` for command-line reports.
  """
  use Mix.Task.Compiler

  # Otherwise Mix switches back to the umbrella root and drops child options.
  @recursive true

  alias Sobelow.Editor.Compiler

  @impl true
  def run(_args) do
    root = File.cwd!()
    options = Keyword.get(Mix.Project.config(), :sobelow, [])
    {:noop, Compiler.diagnostics(root, options, Process.whereis(ElixirLS.LanguageServer.Server))}
  end
end
