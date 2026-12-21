defmodule Sobelow.Incremental.Flows do
  @moduledoc false

  alias Sobelow.Parse.Flow.{Eval, Index}
  alias Sobelow.{Scan, Snapshot}
  alias Sobelow.Scan.{Cache, Packed}

  # The evaluator reads definitions through Index. Each request builds a
  # fresh index from the currently eligible files. A contribution is valid
  # exactly while its source and every observed definition still match.
  @doc "Reuse valid entry observations and merge their argument flows and socket assignments."
  @spec evaluate([map()], [Sobelow.Parse.Flow.prepared()], Index.storage()) :: {map(), map()}
  def evaluate(files, entries, index) do
    paths = Map.new(files, &{&1.filename, &1.file_path})

    entries
    |> Enum.chunk_by(&elem(&1.entry, 0))
    |> Enum.reduce({%{}, %{}}, fn [first | _] = group, {flows, sockets} ->
      path = Map.fetch!(paths, elem(first.entry, 0))
      {events, assigns} = contribution(path, group, index)
      {Eval.replay(events, flows), Map.merge(sockets, assigns)}
    end)
  end

  defp contribution(path, group, index) do
    key = {:flow, path}
    source = Snapshot.digest(path)

    with {^source, reads, packed} <- Map.get(Cache.previous(), key),
         true <- Index.current?(index, reads) do
      Cache.retain(key)
      Scan.increment(:flow_files_reused)
      Packed.read(packed)
    else
      _ ->
        Scan.increment(:flow_files_evaluated)
        {result, reads} = Index.track(index, &Eval.observations(group, &1))
        Cache.put(key, {source, reads, Packed.new(result)})
        result
    end
  end
end
