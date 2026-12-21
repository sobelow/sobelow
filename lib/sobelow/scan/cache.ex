defmodule Sobelow.Scan.Cache do
  @moduledoc false

  alias Sobelow.{Scan, Snapshot}

  # The coordinator holds immutable inputs. Workers only contribute new
  # artifacts, so they never copy the entire previous generation into ETS.
  @doc """
  Make eligible artifacts available to the coordinator only for the duration of the callback.
  """
  @spec with_previous(Sobelow.Request.t(), (-> result)) :: result when result: term()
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

  @doc "Decide whether to retain syntax for a file after a feedback cache eviction."
  @spec keep_syntax?(Path.t()) :: boolean()
  def keep_syntax?(path) do
    is_nil(Scan.Inputs.observer()) or not :ets.member(Scan.current(), {:checks_only, path})
  end

  @doc "Return this scan's project-local input cache or an empty map."
  @spec previous() :: map()
  def previous, do: Process.get({__MODULE__, Scan.current()}, %{})
  defp project(root, skip), do: {Path.expand(root), root, skip}

  @doc "Mark one artifact from the previous generation for reuse."
  @spec retain(term()) :: true
  def retain(key), do: :ets.insert(Scan.current(), {{:retained, key}, true})

  @doc "Publish a newly computed artifact to the current scan."
  @spec put(term(), term()) :: true
  def put(key, value), do: :ets.insert(Scan.current(), {{:artifact, key}, value})

  # Unused rows, including deleted files and unselected checks, expire here.
  @doc "Collect retained and new artifacts for the current project when caching is enabled."
  @spec finish() :: {{Path.t(), Path.t(), boolean()}, map()} | nil
  def finish do
    if Scan.option(:snapshot) do
      table = Scan.current()
      retained = :ets.select(table, [{{{:retained, :"$1"}, true}, [], [:"$1"]}])
      cached = Map.take(previous(), retained)

      items =
        for {{:artifact, key}, value} <- :ets.match_object(table, {{:artifact, :_}, :_}),
            into: cached,
            do: {key, value}

      {project(Scan.option(:root), Scan.option(:skip)), items}
    end
  end
end
