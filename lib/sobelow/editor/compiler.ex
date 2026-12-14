defmodule Sobelow.Editor.Compiler do
  @moduledoc false
  use GenServer

  alias Mix.Task.Compiler.Diagnostic
  alias Sobelow.Editor.Diagnostics

  # ElixirLS runs successive builds in short-lived processes. Keep
  # one snapshot per project with that server, including umbrella children.
  # Other Mix callers can still request diagnostics without starting a cache.
  def diagnostics(root, options, nil), do: elem(scan(root, options, false), 0)

  def diagnostics(root, options, owner) do
    pid =
      case GenServer.start(__MODULE__, owner, name: __MODULE__) do
        {:ok, pid} -> pid
        {:error, {:already_started, pid}} -> pid
      end

    GenServer.call(pid, {root, options}, :infinity)
  catch
    :exit, _ -> diagnostics(root, options, nil)
  end

  @impl true
  def init(owner), do: {:ok, {Process.monitor(owner), %{}}}

  @impl true
  def handle_call({root, options}, _from, {ref, snapshots}) do
    {diagnostics, next} = scan(root, options, Map.get(snapshots, root, true))
    {:reply, diagnostics, {ref, Map.put(snapshots, root, next)}, :hibernate}
  end

  @impl true
  def handle_info({:DOWN, ref, :process, _, _}, {ref, _}), do: {:stop, :normal, nil}

  defp scan(root, options, snapshot) do
    {entries, next} = Diagnostics.scan(root, options, snapshot)
    {Enum.flat_map(entries, &render(&1, root)), next}
  end

  # ElixirLS doesn't forward arbitrary compiler details as relatedInformation.
  # Keep the ordered trace on the warning and provide a selectable entry at
  # each cross-file call site in the editor's Problems list.
  defp render(%{code: "coverage"} = entry, _root) do
    [diagnostic(entry, :warning, entry.message)]
  end

  defp render(entry, root) do
    message = "#{entry.code} " <> Diagnostics.describe(entry, root)
    warning = diagnostic(entry, :warning, message)
    target = Diagnostics.location(entry, root)

    callers =
      for [step, next] <- Enum.chunk_every(entry.steps, 2, 1, :discard),
          step.path == next.path,
          step.file != next.file,
          step.file != entry.file do
        diagnostic(
          step,
          :information,
          "Evidence for #{entry.code} at #{target}\n#{step.message}"
        )
      end

    [warning | Enum.uniq(callers)]
  end

  defp diagnostic(site, severity, message) do
    %Diagnostic{
      compiler_name: "Sobelow",
      file: site.file,
      position: Diagnostics.position(site),
      severity: severity,
      message: message
    }
  end
end
