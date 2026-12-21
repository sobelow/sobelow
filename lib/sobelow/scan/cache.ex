defmodule Sobelow.Scan.Cache do
  @moduledoc false

  alias Sobelow.{Scan, Snapshot}

  # The coordinator holds immutable inputs. Workers only contribute new
  # artifacts, so they never copy the entire previous generation into ETS.
  def with_previous(%{incremental: %{projects: projects}} = request, fun),
    do: with_projects(request, projects, fun)

  def with_previous(%{snapshot: %Snapshot{version: version, projects: projects}} = request, fun) do
    if version === %Snapshot{}.version,
      do: with_projects(request, projects, fun),
      else: fun.()
  end

  def with_previous(_, fun), do: fun.()

  defp with_projects(request, projects, fun) do
    key = {__MODULE__, Scan.current()}
    prior = Map.get(projects, project(request.root, request.skip), %{})
    Process.put(key, prior)

    try do
      if Scan.Inputs.observer(), do: mark_evicted(prior)
      fun.()
    after
      Process.delete(key)
    end
  end

  # A feedback session can retain a file's checks while evicting all of its
  # syntax. Avoid repacking the same file on each edit just to evict it again.
  # This only affects admission to the cache. Parse the current source and
  # validate every check dependency as usual. New files remain eligible.
  defp mark_evicted(prior) do
    skipped =
      for {{:checks, path}, _} <- prior,
          not Map.has_key?(prior, {:metadata, path}),
          not Map.has_key?(prior, {:handoffs, path}),
          not Map.has_key?(prior, {:ast, path}),
          do: {{:checks_only, path}, true}

    :ets.insert(Scan.current(), skipped)
    Scan.increment(:checks_only_files, length(skipped))
  end

  def keep_syntax?(path) do
    is_nil(Scan.Inputs.observer()) or not :ets.member(Scan.current(), {:checks_only, path})
  end

  def previous, do: Process.get({__MODULE__, Scan.current()}, %{})
  defp project(root, skip), do: {Path.expand(root), root, skip}

  def retain(key), do: :ets.insert(Scan.current(), {{:retained, key}, true})
  def put(key, value), do: :ets.insert(Scan.current(), {{:artifact, key}, value})

  # Unused rows, including deleted files and unselected checks, expire here.
  def finish do
    if Scan.env(:snapshot) do
      table = Scan.current()
      retained = :ets.select(table, [{{{:retained, :"$1"}, true}, [], [:"$1"]}])
      cached = Map.take(previous(), retained)

      items =
        for {{:artifact, key}, value} <- :ets.match_object(table, {{:artifact, :_}, :_}),
            into: cached,
            do: {key, value}

      {project(Scan.env(:root), Scan.env(:skip)), items}
    end
  end
end
