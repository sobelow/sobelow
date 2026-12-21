defmodule Sobelow.Parse.Literals do
  @moduledoc false

  # The parser calls the encoder before stripping literal coordinates. It
  # receives the original literal back, so the resulting AST is unchanged.
  # Keep locations only for plain quoted binaries to preserve historical
  # fallback lines for escaped strings and heredocs.
  @doc "Return the parse result alongside ordered source positions for plain string literals."
  @spec index(String.t(), ((Macro.t(), keyword() -> {:ok, Macro.t()}) -> result)) ::
          {result, %{optional(String.t()) => [{pos_integer(), pos_integer()}]}}
        when result: term()
  def index(content, parse) do
    lines = content |> String.split("\n") |> List.to_tuple()
    key = make_ref()

    encoder = fn value, meta ->
      if is_binary(value) do
        collect(key, lines, value, meta[:line], meta[:column])
      end

      {:ok, value}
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

  defp collect(key, lines, value, line, column) when is_integer(column) and is_integer(line) do
    source = lines |> elem(line - 1) |> String.slice((column - 1)..-1//1)

    if String.starts_with?(source, "\"" <> value <> "\"") do
      position = {line, column}
      Process.put(key, Map.update(Process.get(key, %{}), value, [position], &[position | &1]))
    end
  end

  defp collect(_, _, _, _, _), do: :ok
end
