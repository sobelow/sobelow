defmodule Sobelow.HEEx do
  @moduledoc false

  @comments ~r/<%!--.*?--%>/s
  @void_tags ~w(area base br col embed hr img input link meta param source track wbr)
  @tag ~r/\A<(\/?)([\w.:-]+)/
  @disable_attribute ~r/\Aphx-no-curly-interpolation(?:\s|=|\/?>)/

  @doc "Combine EEx and HEEx expressions, preserving the source file and starting line."
  @spec ast(String.t(), Path.t(), pos_integer()) :: Macro.t()
  def ast(source, file, line \\ 1) do
    if not String.valid?(source), do: syntax_error(file, line, 1)

    masked =
      Regex.replace(@comments, source, fn comment ->
        String.replace(comment, ~r/[^\n]/u, " ")
      end)

    eex = EEx.compile_string(masked, file: file, line: line)
    parser = {file, brace_columns(source, masked)}
    {:__block__, [], [eex | scan(masked, parser, line, 1, [], [])]}
  end

  defp scan("", _parser, _line, _column, _stack, asts), do: Enum.reverse(asts)

  defp scan(source, parser, line, column, [{name, _} | rest], asts)
       when name in ["script", "style"] do
    # Phoenix treats these bodies as text until their own closing tag. Literal
    # HTML examples inside JavaScript or CSS cannot change interpolation scope.
    advance(source, through(source, "</#{name}>"), parser, line, column, rest, asts)
  end

  defp scan("<!--" <> _ = source, parser, line, column, stack, asts) do
    advance(source, through(source, "-->"), parser, line, column, stack, asts)
  end

  defp scan("<%" <> _ = source, parser, line, column, stack, asts) do
    length = through(source, "%>")
    advance(source, length, parser, line, column, stack, asts)
  end

  defp scan("<" <> _ = source, parser, line, column, stack, asts) do
    case Regex.run(@tag, source) do
      [_prefix, closing, name] ->
        {size, tag_asts, disabled?} = tag(source, parser, line, column, nil, 0, [], false)
        tag = binary_part(source, 0, size)
        asts = if closing == "", do: tag_asts ++ asts, else: asts
        stack = update_stack(stack, tag, closing, String.downcase(name), disabled?)
        advance(source, size, parser, line, column, stack, asts)

      _ ->
        advance(source, 1, parser, line, column, stack, asts)
    end
  end

  defp scan("{" <> rest = source, parser, line, column, stack, asts) do
    if Enum.any?(stack, &elem(&1, 1)) do
      advance(source, 1, parser, line, column, stack, asts)
    else
      {length, ast} = interpolation(rest, parser, line, column, 0)
      advance(source, length + 1, parser, line, column, stack, [ast | asts])
    end
  end

  defp scan(source, parser, line, column, stack, asts) do
    <<char::utf8, _::binary>> = source
    advance(source, byte_size(<<char::utf8>>), parser, line, column, stack, asts)
  end

  # Collect attribute expressions while locating the end of the tag.
  # A closing angle bracket inside an expression does not end the tag.
  defp tag("", _parser, _line, _column, _quote, size, asts, disabled?),
    do: {size, asts, disabled?}

  defp tag(source, parser, line, column, quote, size, asts, disabled?) do
    <<char::utf8, rest::binary>> = source
    width = byte_size(<<char::utf8>>)

    case {quote, char} do
      {nil, ?>} ->
        {size + width, asts, disabled?}

      {nil, char} when char in [?\s, ?\t, ?\n, ?\r, ?\f] ->
        # Only attribute names outside quoted values and Elixir expressions
        # can disable interpolation. Expression values are consumed below.
        disabled? = disabled? or Regex.match?(@disable_attribute, rest)
        {line, column} = location(<<char::utf8>>, line, column)
        tag(rest, parser, line, column, nil, size + width, asts, disabled?)

      {nil, ?{} ->
        {length, ast} = interpolation(rest, parser, line, column, 1)
        consumed = binary_part(source, 0, length + 1)
        {line, column} = location(consumed, line, column)
        rest = binary_part(source, length + 1, byte_size(source) - length - 1)
        tag(rest, parser, line, column, nil, size + length + 1, [ast | asts], disabled?)

      {nil, char} when char in [?", ?'] ->
        tag(rest, parser, line, column + 1, char, size + width, asts, disabled?)

      {^char, _} ->
        tag(rest, parser, line, column + 1, nil, size + width, asts, disabled?)

      _ ->
        {line, column} = location(<<char::utf8>>, line, column)
        tag(rest, parser, line, column, quote, size + width, asts, disabled?)
    end
  end

  # The scanner counts single codepoints in text but complete graphemes in
  # consumed tags. Keep that position for skip hashes. Index actual columns
  # once by the bytes left after each brace, including across masked comments.
  @spec brace_columns(String.t(), String.t()) :: %{optional(non_neg_integer()) => pos_integer()}
  defp brace_columns(source, masked) do
    if Regex.match?(~r/[^\x00-\x7F]/, source) do
      text = Regex.replace(@comments, source, &String.replace(&1, "{", " "))

      {columns, _} =
        Enum.map_reduce(String.split(text, "{"), 1, fn part, column ->
          {_, column} = location(part, 1, column)
          {column, column + 1}
        end)

      :binary.matches(masked, "{")
      |> Enum.zip(columns)
      |> Map.new(fn {{offset, _}, column} -> {byte_size(masked) - offset - 1, column} end)
    else
      %{}
    end
  end

  @spec interpolation(String.t(), {Path.t(), map()}, pos_integer(), pos_integer(), 0 | 1) ::
          {pos_integer(), Macro.t()}
  defp interpolation(rest, {file, columns}, line, legacy, error_offset) do
    column = Map.get(columns, byte_size(rest), legacy)
    opts = [file: file, line: line, column: column + 1, columns: true]

    case expression(rest, opts) do
      {text, ast} when legacy == column ->
        {byte_size(text) + 1, ast}

      {text, ast} ->
        # Only the display parse should emit warnings. Elixir before 1.16
        # uses a separate option for unnecessarily quoted keywords.
        historical =
          Keyword.merge(opts,
            column: legacy + 1,
            emit_warnings: false,
            warn_on_unnecessary_quotes: false
          )

        original = Code.string_to_quoted!(text, historical)
        {byte_size(text) + 1, remember_offsets(ast, original)}

      nil ->
        syntax_error(file, line, column + error_offset)
    end
  end

  # Elixir 1.16–1.18 carry the starting column across newlines, except in
  # contexts such as heredocs. Compare the same expression at both starting
  # columns. Relative offsets survive the later shift for inline sigils.
  @spec remember_offsets(Macro.t(), Macro.t()) :: Macro.t()
  defp remember_offsets(ast, original) do
    {_, columns} =
      Macro.prewalk(original, [], fn
        {_, meta, _} = node, acc when is_list(meta) -> {node, [meta[:column] | acc]}
        node, acc -> {node, acc}
      end)

    {marked, _} =
      Macro.prewalk(ast, Enum.reverse(columns), fn
        {name, meta, args}, [previous | rest] when is_list(meta) ->
          current = meta[:column]
          delta = if is_integer(previous) and is_integer(current), do: previous - current, else: 0
          {{name, [{:sobelow_heex_offset, delta} | meta], args}, rest}

        node, rest ->
          {node, rest}
      end)

    marked
  end

  @doc "Reproduce the HEEx source columns used by historical skip files."
  @spec fingerprint_source(Macro.t()) :: Macro.t()
  def fingerprint_source({_, [{:sobelow_heex_offset, _} | _], _} = ast) do
    Macro.prewalk(ast, fn
      {name, [{:sobelow_heex_offset, 0} | meta], args} ->
        {name, meta, args}

      {name, [{:sobelow_heex_offset, offset} | meta], args} ->
        {name, Keyword.update!(meta, :column, &(&1 + offset)), args}

      node ->
        node
    end)
  end

  def fingerprint_source(ast), do: ast

  # Ask Elixir to recognize the complete expression. This also handles quoted
  # braces, sigils and nested maps without reproducing the Elixir tokenizer.
  defp expression(source, opts, offset \\ 0) do
    case :binary.match(source, "}", scope: {offset, byte_size(source) - offset}) do
      {position, _} ->
        candidate = binary_part(source, 0, position)

        case Code.string_to_quoted(candidate, opts) do
          {:ok, ast} ->
            if closes_interpolation?(candidate) do
              {candidate, ast}
            else
              expression(source, opts, position + 1)
            end

          {:error, _} ->
            expression(source, opts, position + 1)
        end

      :nomatch ->
        nil
    end
  end

  # Phoenix counts unescaped braces even in comments like `{# note #}`.
  # The closing brace itself is just outside the candidate. Keep the Elixir
  # fallback for quoted braces and sigils that throw off the count.
  defp closes_interpolation?(candidate) do
    not String.ends_with?(candidate, "\\") and
      (balanced?(candidate) or match?({:error, _}, Code.string_to_quoted(candidate <> "}")))
  end

  defp balanced?(source) do
    source = String.replace(source, ["\\{", "\\}"], "")
    length(:binary.matches(source, "{")) == length(:binary.matches(source, "}"))
  end

  defp syntax_error(file, line, column) do
    raise EEx.SyntaxError,
      message: "could not parse HEEx interpolation at column #{column}",
      file: file,
      line: line
  end

  defp update_stack(stack, _tag, "/", name, _disabled?) do
    case Enum.split_while(stack, &(elem(&1, 0) != name)) do
      {_, [_ | rest]} -> rest
      _ -> stack
    end
  end

  defp update_stack(stack, tag, "", name, disabled?) do
    if name in @void_tags or String.ends_with?(tag, "/>") do
      stack
    else
      [{name, disabled?} | stack]
    end
  end

  defp through(source, ending) do
    case :binary.match(source, ending) do
      {position, length} -> position + length
      :nomatch -> byte_size(source)
    end
  end

  defp advance(source, length, parser, line, column, stack, asts) do
    consumed = binary_part(source, 0, length)
    rest = binary_part(source, length, byte_size(source) - length)
    {line, column} = location(consumed, line, column)
    scan(rest, parser, line, column, stack, asts)
  end

  defp location("\n", line, _column), do: {line + 1, 1}
  defp location(<<_char::utf8>>, line, column), do: {line, column + 1}

  defp location(source, line, column) do
    case String.split(source, "\n") do
      [single] -> {line, column + String.length(single)}
      lines -> {line + length(lines) - 1, String.length(List.last(lines)) + 1}
    end
  end
end
