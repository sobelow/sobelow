defmodule Sobelow.Render.Structured do
  @moduledoc false

  alias Sobelow.Identity

  # Explicit field selection keeps AST, snippets, literal values and the
  # caller's incremental cache out of serialized reports.
  @doc "Encode the versioned report using only the selected public fields and visible findings."
  @spec json(Sobelow.Report.t(), [Sobelow.Finding.t()], String.t()) :: String.t()
  def json(report, visible, version) do
    prefixes = Identity.prefixes(report.root)

    Jason.encode!(
      %{
        schema_version: 2,
        sobelow_version: version,
        engine: "next",
        status: report.status,
        inputs: report.inputs,
        coverage: report.counts,
        projects: report.projects,
        rules: report.rule_ids,
        diagnostics: Enum.map(report.diagnostics, &diagnostic(&1, prefixes)),
        policy: %{
          threshold: report.threshold,
          exit: report.exit,
          strict: report.strict,
          exit_status: report.exit_status,
          unsuppressed: length(report.findings),
          by_confidence: Enum.frequencies_by(report.findings, & &1.confidence),
          displayed: length(visible),
          suppressed: length(report.suppressed)
        },
        findings: Enum.map(visible, &finding(&1, prefixes)),
        suppressed: Enum.map(report.suppressed, &suppression/1),
        baseline: report.baseline
      },
      pretty: true
    )
  end

  defp diagnostic(%{file: nil} = item, _root), do: item

  defp diagnostic(%{file: file} = item, root) do
    relative = Identity.relative(file, root)
    %{item | file: relative, message: String.replace(item.message, file, relative)}
  end

  defp finding(item, root) do
    %{
      id: item.semantic_id,
      rule_id: Sobelow.Finding.rule_id(item),
      type: item.type,
      confidence: item.confidence,
      location: location(item),
      variable: label(item.vuln_variable),
      attributes: attributes(item.attributes, root),
      function: signature(item.scope),
      call: signature(item.call),
      evidence: %{
        basis: item.evidence,
        argument: item.argument,
        path_digest: Identity.review_context(item, root)["path_digest"],
        paths: for(path <- item.code_flows, do: Enum.map(path, &step(&1, root)))
      },
      fingerprints: %{phash2: item.fingerprint, md5: item.legacy_fingerprint}
    }
  end

  defp suppression(%{finding: item, reason: reason, review: review}) do
    %{
      id: item.semantic_id,
      rule_id: Sobelow.Finding.rule_id(item),
      location: location(item),
      reason: reason,
      review: review
    }
  end

  defp location(item) do
    %{file: item.path, line: item.vuln_line_no, column: item.vuln_col_no}
  end

  defp step({path, line, column, message}, root) do
    %{file: Identity.relative(path, root), line: line, column: column, message: message}
  end

  defp signature(%{module: parts} = info) when is_list(parts),
    do: %{info | module: Enum.map_join(parts, ".", &label/1)}

  defp signature(info), do: info

  defp attributes(attrs, root) do
    Map.new(attrs, fn
      {:template, path} -> {:template, Identity.relative(path, root)}
      {k, v} -> {k, label(v)}
    end)
  end

  defp label(value) when is_atom(value) or is_binary(value) or is_number(value), do: value
  defp label(_), do: "dynamic"
end
