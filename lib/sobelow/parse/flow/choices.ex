defmodule Sobelow.Parse.Flow.Choices do
  @moduledoc false

  alias Sobelow.Parse.Flow.{Bounds, Limits}

  @fields Bounds.fetch!(:fields)
  @variants Bounds.fetch!(:variants)
  @storage Bounds.fetch!(:choice_fields)

  # Independent fields share the enclosing shape. Width and depth describe
  # a single possible value. Storage counts every retained field across all
  # alternatives, so nesting a choice cannot bypass the allocation bound.
  defstruct [:rows, :width, :depth, :storage]

  @type t :: %__MODULE__{
          rows:
            Sobelow.Parse.Flow.Value.t()
            | {:atom, [atom()]}
            | {atom() | {:tuple, non_neg_integer()}, Sobelow.Parse.Flow.Value.t()},
          width: non_neg_integer(),
          depth: non_neg_integer(),
          storage: non_neg_integer()
        }

  # Store a single value inline as before. For multiple alternatives only
  # the selected field needs a choice, regardless of its siblings.
  @doc "Store a single field inline or retain its alternatives together in a choice."
  @spec field(Sobelow.Parse.Flow.Value.t()) :: Sobelow.Parse.Flow.Value.shape()
  def field([shape]), do: shape
  def field(rows), do: %{[] => %{measure(rows) | rows: rows}}

  defp measure(rows) do
    Enum.reduce(rows, %__MODULE__{width: 0, depth: 0, storage: 0}, fn shape, acc ->
      {width, depth, storage} = dimensions(shape)

      %{
        acc
        | width: max(acc.width, width),
          depth: max(acc.depth, depth),
          storage: acc.storage + storage
      }
    end)
  end

  defp dimensions(shape) do
    Enum.reduce(shape, {0, 0, 0}, fn
      {path, %__MODULE__{} = item}, {width, depth, storage} ->
        {width + item.width, max(depth, length(path) + item.depth), storage + item.storage}

      {path, _}, {width, depth, storage} ->
        {width + 1, max(depth, length(path)), storage + 1}
    end)
  end

  @doc "Replace an oversized shape with an unknown value and report its limit."
  @spec check(Sobelow.Parse.Flow.Value.shape()) :: Sobelow.Parse.Flow.Value.shape()
  def check(shape) do
    case dimensions(shape) do
      {width, _, _} when width > @fields -> overflow(:fields)
      {_, _, storage} when storage > @storage -> overflow(:choice_fields)
      _ -> shape
    end
  end

  defp overflow(kind) do
    Limits.reached(kind)
    %{[] => :unknown}
  end

  @doc "Return the additional field depth stored by a choice, or zero for an ordinary tag."
  @spec depth(term()) :: non_neg_integer()
  def depth(%__MODULE__{depth: depth}), do: depth
  def depth(_), do: 0

  # On a wide join, factor consecutive records with the same constructor
  # or a run of atom tags into an ordered table. Limit both the number of
  # rows and the total storage. Never recursively group tables at a join.
  @doc "Combine consecutive alternatives with a common constructor while preserving row order."
  @spec compact(Sobelow.Parse.Flow.Value.t()) :: Sobelow.Parse.Flow.Value.t()
  def compact(values) when length(values) > @variants * @variants, do: values

  def compact(values) do
    values
    |> Enum.chunk_by(&constructor/1)
    |> Enum.flat_map(&Enum.chunk_every(&1, @variants))
    |> Enum.flat_map(&group/1)
  end

  defp constructor(%{[] => {:literal, value}} = shape)
       when is_atom(value) and map_size(shape) == 1, do: :atom

  defp constructor(%{[] => {:tuple, _} = tag}), do: tag
  defp constructor(%{[] => tag}) when tag in [:map, :open_map, :socket], do: tag
  defp constructor(_), do: nil

  defp group([first | _] = values) do
    case constructor(first) do
      nil -> values
      :atom -> pack(values, :atom, fn %{[] => {:literal, value}} -> value end)
      tag -> pack(values, tag, &Map.delete(&1, []))
    end
  end

  defp pack([_] = values, _, _), do: values

  defp pack(values, tag, payload) do
    choice = measure(values)

    if choice.storage <= @fields do
      table = {tag, Enum.map(values, payload)}
      [%{[] => %{choice | rows: table}}]
    else
      # Wide records may still fit in smaller tables. Keep the original
      # order and count every resulting table against the variant limit.
      {left, right} = Enum.split(values, div(length(values), 2))
      pack(left, tag, payload) ++ pack(right, tag, payload)
    end
  end

  @doc "Restore the alternatives stored in each top-level choice."
  @spec expand(Sobelow.Parse.Flow.Value.t()) :: Sobelow.Parse.Flow.Value.t()
  def expand([%{[] => %__MODULE__{} = choices}]), do: rows(choices)
  def expand([_] = values), do: values
  def expand(values), do: Enum.flat_map(values, &expand([&1]))

  defp rows(%__MODULE__{rows: {:atom, values}}),
    do: Enum.map(values, &%{[] => {:literal, &1}})

  defp rows(%__MODULE__{rows: {tag, fields}}), do: Enum.map(fields, &Map.put(&1, [], tag))
  defp rows(%__MODULE__{rows: values}), do: expand(values)

  @doc "Transform stored fields without changing their constructor or literal atom rows."
  @spec step(t(), (Sobelow.Parse.Flow.Value.t() -> Sobelow.Parse.Flow.Value.t())) :: t()
  def step(%__MODULE__{rows: {:atom, _}} = choices, _fun), do: choices

  def step(%__MODULE__{rows: {tag, fields}} = choices, fun),
    do: %{choices | rows: {tag, fun.(fields)}}

  def step(%__MODULE__{rows: values} = choices, fun), do: %{choices | rows: fun.(values)}
end
