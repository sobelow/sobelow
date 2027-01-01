defmodule Sobelow.Parse.Flow.Index do
  @moduledoc false

  alias Sobelow.Scan
  alias Sobelow.Scan.Packed

  @type key :: {atom() | [atom()], atom(), non_neg_integer()}
  @type storage :: map() | :ets.tid()
  @type t :: storage() | {:tracked, storage(), reference()}

  # Keep the project-wide index off the evaluator's heap while it creates
  # short-lived branch values. Packed definitions share their binaries with
  # the prepared files. Legacy definitions contain full ASTs that ETS would
  # copy, so keep those in the original map.
  @doc "Run with a project definition index and release temporary storage on exit."
  @spec with_functions([map()], (storage() -> result)) :: result when result: term()
  def with_functions(files, run) do
    if Scan.next?() do
      table = :ets.new(__MODULE__, [:protected, read_concurrency: true])

      try do
        run.(build(files, table))
      after
        :ets.delete(table)
      end
    else
      run.(build(files, %{}))
    end
  end

  defp build(files, initial) do
    for file <- files, fun <- file.flow_definitions, arity <- fun.arities, reduce: initial do
      index -> insert(index, {fun.module, fun.name, arity}, fun.value)
    end
  end

  defp insert(index, key, value) when is_map(index),
    do: Map.update(index, key, value, fn _ -> :ambiguous end)

  defp insert(table, key, value) do
    unless :ets.insert_new(table, {key, value}), do: :ets.insert(table, {key, :ambiguous})
    table
  end

  # Track actual reads, including failed lookups, local shadowing of an
  # import, ambiguous arities and lookups made inside resolved helpers.
  @doc """
  Record the signatures read by the callback, including missing and ambiguous definitions.
  """
  @spec track(storage(), (t() -> result)) :: {result, map()} when result: term()
  def track(table, run) do
    ref = make_ref()

    try do
      {run.({:tracked, table, ref}), Process.get(ref, %{})}
    after
      Process.delete(ref)
    end
  end

  @doc "Check that each recorded lookup still resolves to the same definition stamp."
  @spec current?(storage(), map()) :: boolean()
  def current?(table, dependencies) do
    Enum.all?(dependencies, fn {key, expected} -> stamp(get(table, key)) == expected end)
  end

  defp stamp(%Packed{data: data}), do: :crypto.hash(:sha256, data)
  defp stamp(other), do: other

  @doc "Check for a signature while recording the lookup when tracking is active."
  @spec member?(t(), key()) :: boolean()
  def member?({:tracked, _, _} = index, key), do: not is_nil(get(index, key))
  def member?(index, key) when is_map(index), do: Map.has_key?(index, key)
  def member?(table, key), do: :ets.member(table, key)

  @doc "Resolve a signature to a definition, an ambiguous match or a missing entry."
  @spec get(t(), key()) :: map() | Packed.t() | :ambiguous | nil
  def get({:tracked, table, ref}, key) do
    value = get(table, key)
    reads = Map.put_new_lazy(Process.get(ref, %{}), key, fn -> stamp(value) end)
    Process.put(ref, reads)
    value
  end

  def get(index, key) when is_map(index), do: Map.get(index, key)

  def get(table, key) do
    case :ets.lookup(table, key) do
      [] -> nil
      [{_, value}] -> value
    end
  end
end
