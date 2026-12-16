defmodule Sobelow.Editor.Workspace do
  @moduledoc false

  alias Sobelow.Editor.Diagnostics
  alias Sobelow.Scan.Scheduler

  def open(options, related?, publish, scan \\ &Sobelow.scan/1) do
    {root, options} = Keyword.pop!(options, :root)

    run = fn :refresh, cache ->
      {entries, next} = Diagnostics.scan(root, options, cache || true, scan)
      {Diagnostics.by_uri(entries, root, related?), next}
    end

    failure = fn -> Diagnostics.by_uri(Diagnostics.failure(root), root, false) end
    Scheduler.open(run, &update(publish, &1, &2), failure)
  end

  defdelegate refresh(pid), to: Scheduler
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
