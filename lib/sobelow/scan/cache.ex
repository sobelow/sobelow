defmodule Sobelow.Scan.Cache do
  @moduledoc false

  alias Sobelow.{Scan, Snapshot}

  @snapshot_version %Snapshot{}.version

  # The coordinator holds immutable inputs. Workers only contribute new
  # artifacts, so they never copy the entire previous generation into ETS.
  def with_previous(%{incremental: %{projects: projects}} = request, fun),
    do: with_projects(request, projects, fun)

  def with_previous(%{snapshot: %Snapshot{version: @snapshot_version}} = request, fun),
    do: with_projects(request, request.snapshot.projects, fun)

  def with_previous(_, fun), do: fun.()

  defp with_projects(request, projects, fun) do
    key = {__MODULE__, Scan.current()}
    Process.put(key, Map.get(projects, project(request.root, request.skip), %{}))

    try do
      fun.()
    after
      Process.delete(key)
    end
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
