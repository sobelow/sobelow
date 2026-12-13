defmodule Sobelow.Report do
  @moduledoc """
  One completed scan. `findings` contains all unsuppressed results, including
  results hidden by the display threshold. `suppressed` preserves the findings
  and their suppression reason for audit. Neither collection depends on a renderer.

  `status` describes input coverage (`:complete`, `:partial`, `:empty` or `:failed`).
  `exit_status` is a decision, never a call to halt the VM. 0 means pass, 1 means
  findings met the exit threshold and 2 means the scan could not satisfy policy.
  """

  defstruct [
    :root,
    :status,
    :exit_status,
    :threshold,
    :counts,
    :stats,
    :rules,
    findings: [],
    suppressed: [],
    diagnostics: []
  ]

  @type t :: %__MODULE__{}

  @doc """
  Render the same completed report multiple ways without repeating analysis.
  Returns a string, or `nil` when a format has nothing to display. Options are
  `:verbose` for text and `:github_workspace` for GitHub annotation paths.
  """
  defdelegate render(report, format, options \\ []), to: Sobelow.Render

  @doc "Findings selected for display, in deterministic file order."
  def visible(%__MODULE__{} = report) do
    Enum.filter(report.findings, &meets?(&1.confidence, report.threshold))
  end

  @doc false
  def build(request, findings, suppressed, rules, coverage, stats) do
    status = status(coverage, stats)

    %__MODULE__{
      root: request.root,
      rules: rules,
      threshold: request.threshold,
      findings: Enum.sort_by(findings, &order/1),
      suppressed: Enum.sort_by(suppressed, &order(&1.finding)),
      diagnostics: coverage.diagnostics,
      counts: coverage.counts,
      stats: stats,
      status: status,
      exit_status: decision(request, findings, status)
    }
  end

  defp order(finding) do
    {finding.filename, finding.vuln_line_no, finding.vuln_col_no, finding.type, finding.argument,
     finding.vuln_variable, finding.attributes, finding.fingerprint}
  end

  defp status(coverage, stats) do
    incomplete =
      Enum.any?(
        coverage.diagnostics,
        &(&1.status in [:unparseable, :unreadable, :analysis_error, :analysis_limit])
      )

    cond do
      incomplete and coverage.counts.scanned == 0 -> :failed
      incomplete -> :partial
      Map.get(stats, :checks_run, 0) == 0 or coverage.counts.scanned == 0 -> :empty
      true -> :complete
    end
  end

  defp decision(request, findings, status) do
    cond do
      status in [:empty, :failed] -> 2
      request.strict and status == :partial -> 2
      request.exit && Enum.any?(findings, &meets?(&1.confidence, request.exit)) -> 1
      true -> 0
    end
  end

  defp meets?(:high, _), do: true
  defp meets?(_, :low), do: true
  defp meets?(confidence, threshold), do: confidence == threshold
end
