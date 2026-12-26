defmodule Sobelow.Parse.Source do
  @moduledoc false

  alias Sobelow.Parse.{Directives, Literals}

  @doc "Load a quoted source file, returning an empty tuple on a recoverable parse failure."
  @spec ast(Path.t(), :direct | :compact) :: Macro.t() | {}
  def ast(filepath, storage \\ :direct), do: elem(load(filepath, storage), 0)

  @doc "Look up the source positions of plain string literals by value."
  @spec literals(Path.t()) :: %{optional(String.t()) => [{pos_integer(), pos_integer()}]}
  def literals(filepath), do: load(filepath) |> elem(2) |> elem(0)

  @doc "Return the AST with plain literal positions keyed by config call metadata and option offset."
  @spec config_ast(Path.t()) ::
          {Macro.t() | {},
           %{optional({keyword(), non_neg_integer()}) => {pos_integer(), pos_integer()}}}
  def config_ast(filepath) do
    {ast, _, {_, positions}} = load(filepath)
    {ast, positions}
  end

  @doc false
  @spec ast_with_skip_warnings(Path.t()) :: Macro.t() | {}
  def ast_with_skip_warnings(filepath) do
    {ast, warnings, _} = load(filepath)
    emit_warnings(filepath, warnings)
    ast
  end

  # An unchanged source can supply metadata without copying its AST and
  # lexical index into ETS again. Replay the same warnings and coverage.
  @doc "Build or reuse file metadata and replay skip warnings and scan coverage."
  @spec prepare(Path.t(), (Macro.t() | {} -> result)) :: result when result: term()
  def prepare(filepath, build) do
    result =
      Sobelow.Snapshot.fetch(:metadata, filepath, fn ->
        {ast, warnings, _} = load(filepath, :compact)
        file = build.(ast)
        if ast == {}, do: {:failed, file}, else: {:ok, {file, warnings}}
      end)

    case result do
      {:ok, {file, warnings}} ->
        Sobelow.Scan.record(filepath, :scanned)
        emit_warnings(filepath, warnings)
        file

      {:failed, file} ->
        file
    end
  end

  defp emit_warnings(_, []), do: :ok

  defp emit_warnings(filepath, warnings) do
    Sobelow.Scan.fetch({:skip_warnings, Path.expand(filepath)}, fn ->
      Enum.each(warnings, &warn_unrecognised_skip(filepath, &1))
    end)
  end

  defp load(filepath, storage \\ :direct) do
    path = Path.expand(filepath)
    skip? = Sobelow.get_env(:skip)

    Sobelow.Scan.fetch({:ast, path, skip?}, storage, fn ->
      case Sobelow.Scan.source(filepath) do
        {:ok, content} ->
          case Sobelow.Snapshot.fetch(:ast, filepath, fn -> parse(content, filepath, skip?) end) do
            {:ok, result} ->
              Sobelow.Scan.record(filepath, :scanned)
              result

            :error ->
              {{}, [], {%{}, %{}}}
          end

        {:error, reason} ->
          record_unreadable(filepath, reason)
          {{}, [], {%{}, %{}}}
      end
    end)
  end

  @doc "Record a failed source or template read and warn on the legacy CLI."
  @spec record_unreadable(Path.t(), File.posix()) :: :ok
  def record_unreadable(filepath, reason) do
    message = "Could not read #{filepath}: #{:file.format_error(reason)}"
    Sobelow.Scan.record(filepath, :unreadable, message)
    unless Sobelow.Scan.next?(), do: IO.puts(:stderr, message <> "; skipping it.")
    :ok
  end

  defp parse(content, filepath, skip?) do
    Sobelow.Scan.increment(:ast_parses)
    opts = [columns: true, file: filepath]

    opts =
      if Sobelow.Scan.next?(),
        do: [emit_warnings: false, warn_on_unnecessary_quotes: false] ++ opts,
        else: opts

    parse =
      if skip? && String.contains?(content, "sobelow_skip"),
        do: &Directives.parse/2,
        else: &Code.string_to_quoted/2

    {result, locations} =
      if Path.extname(filepath) == ".exs" and String.contains?(content, "config") do
        Literals.config_index(content, fn encoder ->
          parse.(content, [literal_encoder: encoder] ++ opts)
        end)
      else
        {parse.(content, opts), {%{}, %{}}}
      end

    case result do
      {:ok, ast} ->
        {:ok, {ast, [], locations}}

      {:ok, ast, warnings} ->
        {:ok, {ast, warnings, locations}}

      {:error, {location, err, token}} ->
        syntax_error(filepath, location, err, token)
    end
  rescue
    # Code.string_to_quoted raises before returning a parser error on non-UTF-8 input.
    UnicodeConversionError ->
      syntax_error(filepath, [], "Invalid UTF-8 source", "")
  end

  defp syntax_error(filepath, location, err, token) do
    detail = if Sobelow.Scan.next?(), do: "Could not parse source", else: format_error(err, token)
    message = "#{filepath}:#{format_location(location)} #{detail}"
    Sobelow.Scan.record(filepath, :unparseable, message, location)

    if Sobelow.get_env(:strict) do
      IO.puts(:stderr, message)
      System.halt(2)
    end

    :error
  end

  @doc false
  # Some errors are reported as a `{prefix, suffix}` pair around the offending token.
  @spec format_error(term(), term()) :: String.t()
  def format_error({prefix, suffix}, token), do: "#{prefix}#{token}#{suffix}"
  def format_error(err, token) when is_binary(err), do: "#{err}#{token}"
  def format_error(err, token), do: "#{inspect(err)}#{token}"

  @doc false
  # Elixir >= 1.13 reports the error location as a keyword list of metadata.
  # Older versions report a bare line number.
  @spec format_location(term()) :: String.t()
  def format_location(location) when is_list(location) do
    line = Keyword.get(location, :line)
    column = Keyword.get(location, :column)

    case {line, column} do
      {nil, _} -> ""
      {line, nil} -> "#{line}:"
      {line, column} -> "#{line}:#{column}:"
    end
  end

  def format_location(line) when is_integer(line), do: "#{line}:"
  def format_location(_), do: ""

  defp warn_unrecognised_skip(filepath, line_no) do
    Sobelow.Scan.warn(
      "#{filepath}:#{line_no}: could not read this `# sobelow_skip` comment, so it was " <>
        "ignored. Expected a list of double-quoted checks, " <>
        ~s(for example: # sobelow_skip ["Config.CSRF"]),
      :invalid_directive,
      filepath
    )
  end
end
