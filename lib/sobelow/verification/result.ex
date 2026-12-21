defmodule Sobelow.Verification.Result do
  @moduledoc """
  Host-owned decision. Inspect `comparison` locally and use
  `Sobelow.Verification.summary/1` for a redacted response.
  """
  @derive {Inspect, only: [:decision, :reasons, :coverage, :ci_exit]}
  defstruct [
    :decision,
    :comparison,
    :ci_exit,
    :coverage,
    :proof,
    diagnostics: [],
    reviews: %{},
    reasons: []
  ]

  @typedoc "The host's decision, supporting evidence and private handoff proof."
  @type t :: %__MODULE__{
          decision: :pass | :needs_review | :inconclusive,
          comparison: map() | nil,
          ci_exit: 0 | 1 | 2 | nil,
          coverage: Sobelow.Report.status() | :unavailable,
          proof: {tuple(), struct()} | nil,
          diagnostics: [map()],
          reviews: map(),
          reasons: [atom()]
        }

  @doc false
  @spec inconclusive(atom(), Sobelow.Verification.Capture.t() | nil) :: t()
  def inconclusive(reason, scan \\ nil) do
    %__MODULE__{
      decision: :inconclusive,
      reasons: [reason],
      coverage: if(scan, do: scan.status, else: :unavailable),
      ci_exit: scan && scan.data.ci_exit,
      diagnostics: if(scan, do: scan.diagnostics, else: []),
      reviews: if(scan, do: scan.data.reviews, else: %{})
    }
  end

  @doc false
  @spec summary(t()) :: map()
  def summary(result) do
    %{
      schema_version: 1,
      decision: result.decision,
      reasons: result.reasons,
      action: action(result),
      coverage: result.coverage,
      ci_exit: result.ci_exit,
      ci_reason: ci_reason(result.ci_exit),
      diagnostics: Enum.frequencies_by(result.diagnostics, & &1.status),
      reviews: Map.new(result.reviews, fn {state, ids} -> {state, length(ids)} end),
      counts: result.comparison && result.comparison.counts
    }
    |> limit_summary(result.diagnostics)
  end

  # Include counts even when the list of public diagnostic sites is capped.
  defp limit_summary(summary, diagnostics) do
    limits =
      for %{status: :analysis_limit} = d <- diagnostics,
          do: d[:reason] || d[:limit] || :unspecified

    if limits == [],
      do: summary,
      else: Map.put(summary, :analysis_limits, Enum.frequencies(limits))
  end

  @doc false
  @spec ci_reason(0 | 1 | 2 | nil) ::
          :finding_threshold_met | :no_policy_failure | :incomplete_scan | :unavailable
  def ci_reason(1), do: :finding_threshold_met
  def ci_reason(0), do: :no_policy_failure
  def ci_reason(2), do: :incomplete_scan
  def ci_reason(nil), do: :unavailable

  defp action(%{decision: :pass}), do: :complete
  defp action(%{decision: :needs_review}), do: :review

  defp action(%{reasons: [reason]})
       when reason in [:policy_changed, :build_changed, :incompatible_reports, :wrong_task],
       do: :restore_starting_context

  defp action(result) do
    if Enum.any?(result.diagnostics, &(&1.status == :analysis_limit)),
      do: :review_analysis_limits,
      else: :correct_inputs_and_rescan
  end
end
