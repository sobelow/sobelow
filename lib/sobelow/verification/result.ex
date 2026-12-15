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

  @doc false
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
  def summary(result) do
    %{
      schema_version: 1,
      decision: result.decision,
      reasons: result.reasons,
      action: action(result),
      coverage: result.coverage,
      ci_exit: result.ci_exit,
      diagnostics: Enum.frequencies_by(result.diagnostics, & &1.status),
      reviews: Map.new(result.reviews, fn {state, ids} -> {state, length(ids)} end),
      counts: result.comparison && result.comparison.counts
    }
  end

  defp action(%{decision: :pass}), do: :complete
  defp action(%{decision: :needs_review}), do: :review

  defp action(%{reasons: [reason]})
       when reason in [:policy_changed, :build_changed, :incompatible_reports, :wrong_task],
       do: :restore_starting_context

  defp action(_), do: :correct_inputs_and_rescan
end
