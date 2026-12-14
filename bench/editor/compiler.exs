# Comparison only. The benchmark starts a fresh ElixirLS VM for one generated
# Mix project. The agent and its snapshot die with that VM.
defmodule Mix.Tasks.Compile.SobelowProbe do
  @moduledoc false
  use Mix.Task.Compiler

  alias Sobelow.Editor.Diagnostics

  @impl true
  def run(_) do
    root = File.cwd!()
    {:noop, Agent.get_and_update(__MODULE__, &scan(root, &1), :infinity)}
  end

  defp scan(root, snapshot) do
    case Sobelow.scan(root: root, router: :none, snapshot: snapshot) do
      {:ok, report} ->
        {Enum.map(Diagnostics.entries(report), &diagnostic/1), report.snapshot}

      {:error, _} ->
        {Enum.map(Diagnostics.failure(root), &diagnostic/1), true}
    end
  end

  defp diagnostic(entry) do
    %Mix.Task.Compiler.Diagnostic{
      compiler_name: "Sobelow",
      file: entry.file,
      position: {max(entry.line || 1, 1), max(entry.column || 1, 1)},
      severity: :warning,
      message: "#{entry.code} #{entry.message}",
      details: %{sobelow_paths: entry.paths}
    }
  end
end

{:ok, _} = Agent.start(fn -> true end, name: Mix.Tasks.Compile.SobelowProbe)
