defmodule Sobelow.Editor.Diagnostics do
  @moduledoc false

  alias Sobelow.{Identity, Report}

  # Both adapters consume exactly the same occurrences and coverage failures.
  def entries(report) do
    findings =
      for item <- Report.visible(report) do
        %{
          file: Path.expand(item.path, report.root),
          line: item.vuln_line_no,
          column: item.vuln_col_no,
          code: item.rule.id(),
          message: "#{item.type} (#{item.confidence} confidence)",
          paths: item.code_flows
        }
      end

    findings ++ coverage(report)
  end

  def failure(root) do
    [warning(root, nil, nil, "Scan failed. Check the project root and mix.exs, then save again.")]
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
        warning(report.root, d.file, d[:line], "Coverage is #{report.status}. #{message}")
      end

    if warnings == [] do
      [warning(report.root, nil, nil, "Coverage is #{report.status}. Check the scan inputs.")]
    else
      warnings
    end
  end

  defp warning(root, file, line, message) do
    %{
      file: absolute(file || "mix.exs", root),
      line: line,
      column: nil,
      code: "coverage",
      message: message,
      paths: []
    }
  end

  # Some evidence paths have the same slash-stripped prefix as legacy filenames.
  defp absolute(path, root), do: Path.expand(Identity.relative(path, root), root)

  def by_uri(entries, root, related?) do
    entries =
      for entry <- entries do
        multiple? = match?([_, _ | _], entry.paths)

        steps =
          for {path, index} <- Enum.with_index(entry.paths, 1),
              related?,
              {file, line, col, label} <- path do
            prefix = if multiple?, do: "Path #{index} · ", else: ""
            %{file: absolute(file, root), line: line, column: col, message: prefix <> label}
          end

        Map.put(entry, :steps, steps)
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

  def uri(path), do: "file://" <> URI.encode(path, &(&1 == ?/ or URI.char_unreserved?(&1)))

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
    line = zero_based(site.line)
    column = zero_based(site.column)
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

  defp zero_based(value) when is_integer(value) and value > 0, do: value - 1
  defp zero_based(_), do: 0
end
