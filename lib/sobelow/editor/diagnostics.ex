defmodule Sobelow.Editor.Diagnostics do
  @moduledoc false

  alias Sobelow.{Identity, Incremental, Report, ScanError, Snapshot}
  alias Sobelow.Parse.UncheckedTerms.{Budgets, Limits}

  @type cache :: boolean() | Incremental.t() | Snapshot.t()
  @type scanner :: (keyword() -> {:ok, Report.t()} | {:error, ScanError.t()})
  @type entry :: %{
          file: Path.t(),
          line: non_neg_integer() | nil,
          column: non_neg_integer() | nil,
          code: String.t(),
          message: String.t(),
          steps: [map()]
        }

  @options Budgets.keys() ++
             ~w(only ignore ignore_files threshold skip include_mix_tasks include_scripts
    workspace baseline router incremental max_cache_bytes timeout_ms)a

  @keys Map.new(@options, &{Atom.to_string(&1), &1})
  @levels %{"high" => :high, "medium" => :medium, "low" => :low}

  # Only accept the documented keys. Never intern strings from the wire.
  @doc """
  Translate known client settings into scan options without creating atoms from user input.
  """
  @spec options(term()) :: keyword()
  def options(nil), do: []

  def options(values) when is_map(values) do
    Enum.map(values, fn
      {"threshold", level} -> {:threshold, @levels[level]}
      {key, value} -> {Map.get(@keys, key, :invalid), value}
    end)
  end

  def options(_), do: [invalid: true]

  @doc "Scan saved files and return diagnostic entries and the cache for the next revision."
  @spec scan(Path.t(), keyword(), cache(), scanner()) :: {[entry()], cache()}
  def scan(root, options, previous, scan \\ &Sobelow.scan/1) do
    with true <- Keyword.keyword?(options) and Keyword.keys(options) -- @options == [],
         opts = Keyword.put_new(options, :router, :none),
         {mode, opts} when is_boolean(mode) <- Keyword.pop(opts, :incremental, false),
         {:ok, report} <- scan.([{:root, root}, cache(mode, previous)] ++ opts) do
      {entries(report), report.incremental || report.snapshot || true}
    else
      {:error, %ScanError{reason: :timeout_ms}} ->
        {[warning(root, nil, nil, "Scan timed out. Increase timeout_ms and save again.")], true}

      _ ->
        {failure(root), true}
    end
  rescue
    # An editor build must survive unexpected analysis failures. Exceptions
    # can include source or configuration data, so never forward them.
    _ -> {failure(root), true}
  end

  # Only the owning worker supplies cache contents. Project configuration
  # and LSP messages can select a mode and limits, or switch back to defaults.
  defp cache(true, %Incremental{} = previous), do: {:incremental, previous}
  defp cache(true, _), do: {:incremental, true}
  defp cache(false, %Snapshot{} = previous), do: {:snapshot, previous}
  defp cache(false, previous), do: {:snapshot, previous != false}

  # Both adapters consume exactly the same occurrences and coverage failures.
  @doc "Combine visible findings and coverage warnings for both editor adapters."
  @spec entries(Report.t()) :: [entry()]
  def entries(report) do
    findings =
      for item <- Report.visible(report) do
        %{
          file: Path.expand(item.path, report.root),
          line: item.vuln_line_no,
          column: item.vuln_col_no,
          code: Sobelow.Finding.rule_id(item),
          message: "#{item.type} (#{item.confidence} confidence)",
          steps: steps(item.code_flows, report.root)
        }
      end

    findings ++ coverage(report)
  end

  @doc "Return a workspace warning that contains no source or exception payload."
  @spec failure(Path.t()) :: [entry()]
  def failure(root) do
    [
      warning(
        root,
        nil,
        nil,
        "Scan failed. Check the project root, mix.exs and Sobelow options, then save again."
      )
    ]
  end

  defp coverage(%{status: :complete}), do: []

  defp coverage(report) do
    messages = %{
      unparseable: "Could not parse this file.",
      unreadable: "Could not read this path.",
      analysis_error: "Analysis did not finish.",
      analysis_limit: "Analysis reached a limit."
    }

    warnings =
      for d <- report.diagnostics, message = messages[d.status] do
        warning(
          report.root,
          d.file,
          d[:line],
          "Coverage is #{report.status}. #{coverage_message(d, message)}",
          d[:column]
        )
      end

    if warnings == [] do
      [warning(report.root, nil, nil, "Coverage is #{report.status}. Check the scan inputs.")]
    else
      warnings
    end
  end

  defp coverage_message(%{status: :analysis_limit, rule_id: id, reason: _} = item, _) do
    "#{id} stopped at this entry (#{Limits.describe(item)})."
  end

  defp coverage_message(_, message), do: message

  defp warning(root, file, line, message, column \\ nil) do
    %{
      file: absolute(file || "mix.exs", root),
      line: line,
      column: column,
      code: "coverage",
      message: message,
      steps: []
    }
  end

  # Some evidence paths have the same slash-stripped prefix as legacy filenames.
  defp absolute(path, root), do: Path.expand(Identity.relative(path, root), root)

  defp steps(paths, root) do
    multiple? = match?([_, _ | _], paths)

    for {path, index} <- Enum.with_index(paths, 1), {file, line, col, label} <- path do
      prefix = if multiple?, do: "Path #{index} · ", else: ""

      %{
        file: absolute(file, root),
        line: line,
        column: col,
        message: prefix <> label,
        path: index
      }
    end
  end

  # Editors without relatedInformation can still show the full ordered path.
  @doc "Append an ordered evidence trace for clients that display only a message."
  @spec describe(entry(), Path.t()) :: String.t()
  def describe(entry, root) do
    trace =
      Enum.map_join(entry.steps, "", fn step ->
        "\n  #{location(step, root)} #{step.message}"
      end)

    entry.message <> trace
  end

  @doc "Format a project-relative path with a one-based line and column."
  @spec location(map(), Path.t()) :: String.t()
  def location(site, root) do
    {line, column} = position(site)
    "#{Path.relative_to(site.file, root)}:#{line}:#{column}"
  end

  @doc "Normalize missing or nonpositive coordinates to the first line or column."
  @spec position(map()) :: {pos_integer(), pos_integer()}
  def position(site), do: {positive(site.line), positive(site.column)}

  defp positive(value) when is_integer(value) and value > 0, do: value
  defp positive(_), do: 1

  @doc "Group diagnostics by file URI with UTF-16 positions and optional related information."
  @spec by_uri([entry()], Path.t(), boolean()) :: %{optional(String.t()) => [map()]}
  def by_uri(entries, root, related?) do
    entries =
      if related? do
        entries
      else
        Enum.map(entries, &%{&1 | message: describe(&1, root), steps: []})
      end

    # Read each referenced file at most once for UTF-16 translation. Drop
    # these lines before handing the diagnostics back to the publisher.
    lines =
      entries
      |> Enum.flat_map(&[&1 | &1.steps])
      |> Enum.filter(&(is_integer(&1.column) and &1.column > 1))
      |> Enum.uniq_by(& &1.file)
      |> Map.new(&{&1.file, lines(&1.file)})

    Enum.group_by(entries, &uri(&1.file), &diagnostic(&1, lines))
  end

  @doc "Encode a filesystem path as a file URI while preserving its separators."
  @spec uri(Path.t()) :: String.t()
  def uri(path) do
    path = if String.starts_with?(path, "/"), do: path, else: "/" <> path
    "file://" <> URI.encode(path, &(&1 == ?/ or URI.char_unreserved?(&1)))
  end

  defp diagnostic(entry, lines) do
    diagnostic = %{
      source: "Sobelow",
      code: entry.code,
      message: entry.message,
      severity: 2,
      range: range(entry, lines)
    }

    related =
      for step <- entry.steps do
        %{location: %{uri: uri(step.file), range: range(step, lines)}, message: step.message}
      end

    if related == [], do: diagnostic, else: Map.put(diagnostic, :relatedInformation, related)
  end

  defp lines(file) do
    case Sobelow.IO.read_file(file) do
      {:ok, text} -> text |> :binary.split("\n", [:global]) |> List.to_tuple()
      _ -> {}
    end
  end

  defp range(site, lines) do
    line = positive(site.line) - 1
    column = positive(site.column) - 1
    text = Map.get(lines, site.file, {})

    character =
      if column > 0 and line < tuple_size(text) do
        prefix = String.slice(elem(text, line), 0, column)

        case :unicode.characters_to_binary(prefix, :utf8, :utf16) do
          encoded when is_binary(encoded) -> div(byte_size(encoded), 2)
          _ -> column
        end
      else
        column
      end

    position = %{line: line, character: character}
    %{start: position, end: position}
  end
end
