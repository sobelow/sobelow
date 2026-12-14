defmodule Sobelow.Parse.Flow.Index do
  @moduledoc false

  alias Sobelow.Scan

  # Keep the project-wide index off the evaluator's heap while it creates
  # short-lived branch values. Packed definitions share their binaries with
  # the prepared files. Legacy definitions contain full ASTs that ETS would
  # copy, so keep those in the original map.
  def with_functions(files, run) do
    if Scan.next?() do
      table = :ets.new(__MODULE__, [:private])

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

  def member?(index, key) when is_map(index), do: Map.has_key?(index, key)
  def member?(table, key), do: :ets.member(table, key)

  def get(index, key) when is_map(index), do: Map.get(index, key)

  def get(table, key) do
    case :ets.lookup(table, key) do
      [] -> nil
      [{_, value}] -> value
    end
  end
end
