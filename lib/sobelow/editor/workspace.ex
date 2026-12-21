defmodule Sobelow.Editor.Workspace do
  @moduledoc false

  alias Sobelow.Editor.Diagnostics
  alias Sobelow.Scan.Scheduler

  @doc """
  Start a workspace and publish changed diagnostics, clearing files that no longer have
  entries.
  """
  @spec open(keyword(), boolean(), (String.t(), [map()] -> term()), Diagnostics.scanner()) ::
          pid()
  def open(options, related?, publish, scan \\ &Sobelow.scan/1) do
    {root, options} = Keyword.pop!(options, :root)

    run = fn :refresh, cache ->
      {entries, next} = Diagnostics.scan(root, options, cache || true, scan)
      {Diagnostics.by_uri(entries, root, related?), next}
    end

    failure = fn -> Diagnostics.by_uri(Diagnostics.failure(root), root, false) end
    Scheduler.open(run, &update(publish, &1, &2), failure)
  end

  @doc "Schedule a scan of the latest saved workspace revision."
  @spec refresh(pid()) :: :ok
  defdelegate refresh(pid), to: Scheduler

  @doc "Stop the workspace and optionally clear its published diagnostics."
  @spec close(pid(), boolean()) :: :ok
  def close(pid, clear? \\ true), do: Scheduler.close(pid, clear?)

  defp update(publish, previous, current) do
    for uri <- Map.keys(previous), not Map.has_key?(current, uri) do
      publish.(uri, [])
    end

    for {uri, items} <- current, previous[uri] != items do
      publish.(uri, items)
    end
  end
end
