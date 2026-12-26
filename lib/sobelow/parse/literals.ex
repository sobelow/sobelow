defmodule Sobelow.Parse.Literals do
  @moduledoc false

  @typep position :: {pos_integer(), pos_integer()}
  @typep locations :: %{optional(String.t()) => [position()]}
  @typep parser(result) :: ((Macro.t(), keyword() -> {:ok, Macro.t()}) -> result)

  @doc "Return the parse result alongside ordered source positions for plain string literals."
  @spec index(String.t(), parser(result)) :: {result, locations()} when result: term()
  def index(content, parse), do: index(content, parse, fn value, _position -> value end)

  # Literal coordinates disappear from the quoted AST. Tag plain strings only
  # during parsing, then restore them before caching or exposing any nodes.
  @doc "Also index direct option values by the config call and their original keyword offset."
  @spec config_index(String.t(), parser(tuple())) ::
          {tuple(), {locations(), %{optional({keyword(), non_neg_integer()}) => position()}}}
  def config_index(content, parse) do
    tag = make_ref()
    {result, locations} = index(content, parse, &{tag, {&1, &2}})

    case result do
      {:ok, ast} ->
        {ast, options} = restore(ast, tag)
        {{:ok, ast}, {locations, options}}

      {:ok, ast, warnings} ->
        {ast, options} = restore(ast, tag)
        {{:ok, ast, warnings}, {locations, options}}

      error ->
        {error, {%{}, %{}}}
    end
  end

  defp restore(ast, tag) do
    Macro.prewalk(ast, %{}, fn
      {^tag, {value, _}}, acc ->
        {value, acc}

      {:config, meta, args} = node, acc when is_list(args) ->
        options = List.last(args)

        sites =
          for {{_, {^tag, {_, pos}}}, i} <- Enum.with_index(List.wrap(options)),
              into: acc,
              do: {{meta, i}, pos}

        {node, sites}

      node, acc ->
        {node, acc}
    end)
  end

  defp index(content, parse, encode) do
    lines = content |> String.split("\n") |> List.to_tuple()
    key = make_ref()

    encoder = fn value, meta ->
      line = meta[:line]
      column = meta[:column]

      if is_binary(value) and plain?(lines, value, line, column) do
        position = {line, column}
        Process.put(key, Map.update(Process.get(key, %{}), value, [position], &[position | &1]))
        {:ok, encode.(value, position)}
      else
        {:ok, value}
      end
    end

    try do
      result = parse.(encoder)

      locations =
        Process.get(key, %{}) |> Map.new(fn {v, positions} -> {v, Enum.sort(positions)} end)

      {result, locations}
    after
      Process.delete(key)
    end
  end

  # Escapes and heredocs retain the historical fallback to the config line.
  defp plain?(lines, value, line, column) when is_integer(column) and is_integer(line) do
    source = lines |> elem(line - 1) |> String.slice((column - 1)..-1//1)
    String.starts_with?(source, "\"" <> value <> "\"")
  end

  defp plain?(_, _, _, _), do: false
end
