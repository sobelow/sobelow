defmodule Sobelow.Parse.Directives do
  @moduledoc false

  @attempt ~r/^#\s*sobelow_skip\s*\[/
  @directive ~r/^#\s*sobelow_skip\s*\[\s*("[^"]+"(?:\s*,\s*"[^"]+")*)\s*,?\s*\]/

  # Parse the original bytes. Only synthesize the old marker in statement lists
  # after parsing. A trailing directive, sigil or heredoc cannot change syntax.
  @doc "Attach skip markers after parsing and report the lines of malformed directives."
  @spec parse(String.t(), keyword()) :: {:ok, Macro.t(), [pos_integer()]} | {:error, tuple()}
  def parse(content, opts) do
    if function_exported?(Code, :string_to_quoted_with_comments, 2) do
      with {:ok, ast, comments} <- apply(Code, :string_to_quoted_with_comments, [content, opts]) do
        attach(ast, content, comments)
      end
    else
      parse_lines(content, opts)
    end
  end

  # Elixir 1.12 has no public comment reader. Only whole lines immediately
  # before an actual declaration (possibly across blank/comment lines) qualify.
  @doc false
  @spec parse_lines(String.t(), keyword()) ::
          {:ok, Macro.t(), [pos_integer()]} | {:error, tuple()}
  def parse_lines(content, opts) do
    with {:ok, ast} <- Code.string_to_quoted(content, opts) do
      comments =
        for {line, i} <- Enum.with_index(String.split(content, "\n"), 1),
            text = String.trim_leading(line),
            String.starts_with?(text, "#"),
            do: %{line: i, text: text}

      attach(ast, content, comments)
    end
  end

  defp attach(ast, content, comments) do
    lines = content |> String.split("\n") |> List.to_tuple()

    {by_line, invalid} =
      Enum.reduce(comments, {%{}, []}, fn %{line: line, text: text}, {markers, invalid} ->
        case Regex.run(@directive, text) do
          [_, names] ->
            if String.starts_with?(String.trim_leading(elem(lines, line - 1)), "#") do
              checks = for [_, name] <- Regex.scan(~r/"([^"]+)"/, names), do: name
              attr = {:@, [line: line], [{:sobelow_skip, [line: line], [checks]}]}
              target = next_statement(lines, line)
              {Map.update(markers, target, [attr], &[attr | &1]), invalid}
            else
              {markers, [line | invalid]}
            end

          _ ->
            if Regex.match?(@attempt, text),
              do: {markers, [line | invalid]},
              else: {markers, invalid}
        end
      end)

    {:ok, annotate(ast, by_line), Enum.reverse(invalid)}
  end

  defp next_statement(lines, index) when index < tuple_size(lines) do
    case String.trim_leading(elem(lines, index)) do
      "" -> next_statement(lines, index + 1)
      "#" <> _ -> next_statement(lines, index + 1)
      _ -> index + 1
    end
  end

  defp next_statement(_, _), do: nil

  defp annotate(ast, attrs) when map_size(attrs) == 0, do: ast

  defp annotate(ast, attrs) do
    ast
    |> Macro.postwalk(fn
      {:__block__, meta, nodes} ->
        {nodes, _} = Enum.map_reduce(nodes, attrs, &insert(&1, &2))
        {:__block__, meta, Enum.concat(nodes)}

      {:do, node} ->
        {:do, single(node, attrs)}

      node ->
        node
    end)
    |> single(attrs)
  end

  defp single(node, attrs) do
    case insert(node, attrs) do
      {[^node], _} -> node
      {nodes, _} -> {:__block__, [], nodes}
    end
  end

  defp insert({kind, meta, _} = node, attrs) when kind in [:def, :defp, :pipeline, :@] do
    {markers, rest} = Map.pop(attrs, meta[:line], [])
    {Enum.reverse(markers, [node]), rest}
  end

  defp insert(node, attrs), do: {[node], attrs}
end
