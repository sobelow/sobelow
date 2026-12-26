defmodule Sobelow.Render.Machine do
  @moduledoc false
  alias Sobelow.{Finding, SafeWrite, Utils}

  @doc "Encode confidence groups and the total finding count as legacy JSON."
  @spec json(Sobelow.FindingLog.log(), String.t()) :: String.t()
  def json(log, vsn) do
    %{high: highs, medium: meds, low: lows} = log
    highs = normalize_json_log(highs)
    meds = normalize_json_log(meds)
    lows = normalize_json_log(lows)

    Jason.encode!(
      format_json(%{
        findings: %{high_confidence: highs, medium_confidence: meds, low_confidence: lows},
        total_findings: length(highs) + length(meds) + length(lows),
        sobelow_version: vsn
      }),
      pretty: true
    )
  end

  @doc "Encode a SARIF run with built-in and custom rules, diagnostics and execution status."
  @spec sarif(Sobelow.FindingLog.log(), String.t(), Path.t(), [map()], boolean(), [map()]) ::
          String.t()
  def sarif(log, vsn, root, diagnostics, success, custom_rules \\ []) do
    Jason.encode!(
      %{
        version: "2.1.0",
        "$schema":
          "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
        runs: [
          %{
            tool: %{
              driver: %{
                name: "Sobelow",
                informationUri: "https://sobelow.io",
                semanticVersion: vsn,
                rules: Sobelow.rules() ++ custom_rules
              }
            },
            results: sarif_results(log, root),
            invocations: sarif_invocations(diagnostics, success)
          }
        ]
      },
      pretty: true
    )
  end

  defp sarif_invocations(diagnostics, success) do
    notifications =
      diagnostics
      |> Enum.map(fn diagnostic ->
        %{
          level: "warning",
          descriptor: %{id: Atom.to_string(diagnostic.status)},
          message: %{text: diagnostic.message}
        }
      end)

    [%{executionSuccessful: success, toolExecutionNotifications: notifications}]
  end

  @doc "Convert the three confidence groups into SARIF results with relative source locations."
  @spec sarif_results(Sobelow.FindingLog.log(), Path.t()) :: [map()]
  def sarif_results(log, root) do
    %{high: highs, medium: meds, low: lows} = log

    highs = normalize_sarif_log(highs)
    meds = normalize_sarif_log(meds)
    lows = normalize_sarif_log(lows)

    Enum.map(highs, &format_sarif(&1, root)) ++
      Enum.map(meds, &format_sarif(&1, root)) ++ Enum.map(lows, &format_sarif(&1, root))
  end

  @doc "Return a short count message, remaining silent for zero findings."
  @spec quiet(non_neg_integer()) :: String.t() | nil
  def quiet(total) do
    findings = if total > 1, do: "findings", else: "finding"

    if total > 0 do
      "Sobelow: #{total} #{findings} found. Run again without --quiet to review findings."
    end
  end

  @doc "Sort and escape GitHub annotations, rewriting paths relative to the workspace."
  @spec github(Sobelow.FindingLog.log(), Path.t(), Path.t()) :: String.t() | nil
  def github(log, project_root, base) do
    %{high: highs, medium: meds, low: lows} = log
    root = Path.expand(project_root)
    paths = {Utils.normalize_path(project_root), root, workspace_bases(root, base)}

    (highs ++ meds ++ lows)
    |> sort_findings()
    |> Enum.map_join("\n", &format_github(&1, paths))
    |> case do
      "" -> nil
      text -> text
    end
  end

  defp format_github({_details, finding, _custom_metadata}, base) do
    properties = github_properties(finding, base)

    message =
      "Sobelow: #{finding.type} (#{finding.confidence} confidence)"
      |> escape_data()

    "::warning #{properties}::#{message}"
  end

  defp github_properties(finding, base) do
    line = positive_integer(finding.vuln_line_no)
    column = positive_integer(finding.vuln_col_no)

    properties =
      [
        {"file", github_filename(finding.filename, base)},
        {"line", line},
        {"endLine", line},
        {"col", column}
      ]

    properties
    |> Enum.reject(fn {_key, value} -> is_nil(value) end)
    |> Enum.map_join(",", fn {key, value} -> "#{key}=#{escape_property(value)}" end)
  end

  # Resolve the workspace spelling once per report. A symlink may name
  # the workspace itself or a project directory below it.
  defp workspace_bases(root, base) do
    aliases =
      case workspace_ancestor(root, base) do
        ^base -> []
        nil -> linked_project(root, base)
        ancestor -> [{ancestor, ""}]
      end

    [{base, ""} | aliases]
  end

  defp workspace_ancestor(path, base) do
    parent = Path.dirname(path)

    cond do
      Path.relative_to(path, base) != path -> base
      SafeWrite.same_file?(path, base) -> path
      path == parent -> nil
      true -> workspace_ancestor(parent, base)
    end
  end

  defp linked_project(root, base) do
    with {:ok, link} <- File.read_link(root),
         target = Path.expand(link, Path.dirname(root)),
         true <- SafeWrite.same_file?(root, target),
         ancestor when is_binary(ancestor) <- workspace_ancestor(target, base) do
      [{root, Path.relative_to(target, ancestor)}]
    else
      _ -> []
    end
  end

  defp github_filename(nil, _base), do: nil

  defp github_filename(filename, {root, project_root, bases}) do
    relative = Path.relative_to(filename, root)

    # Findings retain their historical normalized paths (including the removed
    # leading slash). Reconstruct the real path using the scan root, then make
    # only this output relative to the repository workspace.
    path =
      cond do
        Path.type(filename) == :absolute ->
          Path.expand(filename)

        root == "" or relative != filename ->
          Path.expand(relative, project_root)

        true ->
          Path.expand(filename)
      end

    Enum.find_value(bases, fn {from, prefix} ->
      suffix = Path.relative_to(path, from)
      if Path.type(suffix) == :relative, do: Path.join(prefix, suffix)
    end) || path
  end

  defp positive_integer(value) when is_integer(value) and value > 0, do: value
  defp positive_integer(_value), do: 1

  defp escape_data(value) do
    value
    |> to_string()
    |> String.replace("%", "%25")
    |> String.replace("\r", "%0D")
    |> String.replace("\n", "%0A")
  end

  defp escape_property(value) do
    value
    |> escape_data()
    |> String.replace(":", "%3A")
    |> String.replace(",", "%2C")
  end

  # Location first, so a report reads in file order. The fingerprint is a final
  # tiebreaker so that two findings sharing a location still sort stably.
  @doc """
  Order entries by location, type and fingerprint so worker completion order cannot change the
  report.
  """
  @spec sort_findings([entry]) :: [entry] when entry: tuple()
  def sort_findings(findings) do
    Enum.sort_by(findings, fn entry ->
      finding = elem(entry, 1)
      {finding.filename, finding.vuln_line_no, finding.type, finding.fingerprint}
    end)
  end

  @doc "Walk printable data, converting quoted variable tuples to their source representation."
  @spec format_json(term()) :: term()
  def format_json(map) when is_map(map) do
    map |> Enum.map(fn {k, v} -> {k, format_json(v)} end) |> Enum.into(%{})
  end

  def format_json(l) when is_list(l) do
    l |> Enum.map(&format_json(&1))
  end

  def format_json({_, _, _} = var) do
    details = {var, [], []} |> Macro.to_string()
    "\"#{details}\""
  end

  def format_json(n), do: n

  defp format_sarif(finding, root) do
    mod_struct = Finding.rule_module(finding)

    # `get_mod/1` returns the finding module or nil. Unregistered finding types
    # (and category modules, which have no `id/0`) get a null ruleId.
    rule_id =
      finding.rule_id ||
        if mod_struct != nil and Code.ensure_loaded?(mod_struct) and
             function_exported?(mod_struct, :id, 0) do
          apply(mod_struct, :id, [])
        end

    %{
      ruleId: rule_id,
      message: %{
        text: finding.type
      },
      locations: [
        sarif_location(finding.filename, finding.vuln_line_no, finding.vuln_col_no, root)
      ],
      partialFingerprints: %{
        primaryLocationLineHash: finding.fingerprint
      },
      level: to_level(finding.confidence)
    }
    |> put_code_flows(finding.code_flows, root)
  end

  defp put_code_flows(result, [], _), do: result

  defp put_code_flows(result, flows, root) do
    Map.put(result, :codeFlows, Enum.map(flows, &sarif_flow(&1, root)))
  end

  defp sarif_flow(steps, root) do
    locations =
      for {file, line, column, message} <- steps do
        location = sarif_location(file, line, column, root)
        %{location: Map.put(location, :message, %{text: message})}
      end

    %{threadFlows: [%{locations: locations}]}
  end

  defp sarif_location(file, line, column, root) do
    %{
      physicalLocation: %{
        artifactLocation: %{uri: sarif_uri(file, root)},
        region: %{
          startLine: sarif_num(line),
          startColumn: sarif_num(column),
          endLine: sarif_num(line),
          endColumn: sarif_num(column)
        }
      }
    }
  end

  defp to_level(:high), do: "error"
  defp to_level(_), do: "warning"

  # Only SARIF locations are rewritten. JSON filenames and the underlying
  # Finding stay unchanged because both are part of existing skip workflows.
  defp sarif_uri(filename, root) do
    relative =
      if root == "" do
        filename
      else
        String.replace_prefix(filename, root <> "/", "")
      end

    if relative == filename and File.regular?(Path.expand(filename, "/")) do
      "file:///" <> encode_path(filename)
    else
      encode_path(relative)
    end
  end

  defp encode_path(path), do: URI.encode(path, &(&1 == ?/ or URI.char_unreserved?(&1)))

  defp sarif_num(0), do: 1
  defp sarif_num(num), do: num

  defp normalize_json_log(finding),
    do: finding |> Stream.map(fn {d, _, _} -> d end) |> normalize()

  defp normalize_sarif_log(finding),
    do: Enum.map(finding, &elem(&1, 1))

  defp normalize(l), do: l |> Enum.map(&Map.new/1)
end
