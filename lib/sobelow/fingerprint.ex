defmodule Sobelow.Fingerprint do
  @moduledoc false

  use Agent
  @batch_key {__MODULE__, :batch}

  @doc "Start the named sets of observed and ignored fingerprints for a legacy scan."
  @spec start_link() :: Agent.on_start()
  def start_link do
    Agent.start_link(fn -> {MapSet.new(), MapSet.new()} end, name: __MODULE__)
  end

  @doc "Return the observed set followed by the set loaded from the skip file."
  @spec value() :: {MapSet.t(String.t()), MapSet.t(String.t())}
  def value do
    Agent.get(__MODULE__, & &1)
  end

  @doc "List observed fingerprints that the current skip file does not contain."
  @spec new_skips() :: [String.t()]
  def new_skips do
    Agent.get(__MODULE__, fn {total_set, ignore_set} ->
      MapSet.difference(total_set, ignore_set) |> MapSet.to_list()
    end)
  end

  @doc "Accumulate fingerprints in the worker and merge the batch when it finishes."
  @spec with_batch((-> result)) :: result when result: term()
  def with_batch(fun) do
    if Process.get(@batch_key) do
      fun.()
    else
      Process.put(@batch_key, MapSet.new())

      try do
        fun.()
      after
        fingerprints = Process.delete(@batch_key)
        if MapSet.size(fingerprints) > 0, do: put_many(fingerprints)
      end
    end
  end

  @doc "Mark a fingerprint as observed in this scan."
  @spec put(String.t()) :: :ok
  def put(fingerprint) do
    if batch = Process.get(@batch_key) do
      Process.put(@batch_key, MapSet.put(batch, fingerprint))
      :ok
    else
      put_many(MapSet.new([fingerprint]))
    end
  end

  defp put_many(fingerprints) do
    Agent.update(__MODULE__, fn {total_set, ignore_set} ->
      {MapSet.union(total_set, fingerprints), ignore_set}
    end)
  end

  @doc "Add one existing skip to the ignored set."
  @spec put_ignore(String.t()) :: :ok
  def put_ignore(fingerprint) do
    Agent.update(__MODULE__, fn {total_set, ignore_set} ->
      {total_set, MapSet.put(ignore_set, fingerprint)}
    end)
  end

  @doc "Check membership in the ignored set."
  @spec member?(String.t()) :: boolean()
  def member?(fingerprint) do
    Agent.get(__MODULE__, fn {_, ignore_set} -> MapSet.member?(ignore_set, fingerprint) end)
  end
end
