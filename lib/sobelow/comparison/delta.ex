defmodule Sobelow.Comparison.Delta do
  @moduledoc false

  # Also used by the standalone Markdown consumer, which only has the
  # exported review context. Positions never take part in evidence equality.
  @doc "Report changes in confidence, basis and path digest independently of source positions."
  @spec evidence(map(), map()) :: [atom()]
  def evidence(left, right) do
    [
      if(left["confidence"] != right["confidence"], do: :confidence_changed),
      if(left["basis"] != right["basis"], do: :basis_changed),
      path(left["path_digest"], right["path_digest"])
    ]
    |> Enum.reject(&is_nil/1)
  end

  defp path(same, same), do: nil
  defp path(nil, _), do: :path_added
  defp path(_, nil), do: :path_lost
  defp path(_, _), do: :path_changed

  @doc """
  Classify one semantic occurrence, including additions, removals and suppression changes.
  """
  @spec compare(map() | nil, map() | nil) :: map()
  def compare(before, current) do
    {kind, reasons} = classify(before, current)
    row = current || before

    %{
      id: row.id,
      rule_id: row.rule_id,
      argument: row.argument,
      kind: kind,
      reasons: reasons,
      before: side(before),
      after: side(current)
    }
    |> trace_change(before, current)
  end

  defp trace_change(change, left, right) do
    if :path_changed in change.reasons do
      first =
        Enum.zip(left.step_keys, right.step_keys)
        |> Enum.find(fn {before, current} -> before != current end)

      step =
        case first do
          {{path, step, _}, {path, step, _}} -> %{path: path, step: step}
          _ -> nil
        end

      Map.put(change, :first_changed_step, step)
    else
      change
    end
  end

  defp side(nil), do: nil

  defp side(row) do
    %{
      confidence: row.context["confidence"],
      basis: row.context["basis"],
      path_digest: row.context["path_digest"],
      location: row.location,
      paths: row.paths,
      suppression: row.suppression,
      review: row.review
    }
  end

  defp classify(nil, row) do
    reasons = if row.suppression, do: [:new, :newly_suppressed], else: [:new]
    {:new, reasons}
  end

  defp classify(_, nil), do: {:no_longer_reported, [:no_longer_reported]}

  defp classify(left, right) do
    reasons =
      evidence(left.context, right.context) ++
        suppression(left.suppression, right.suppression) ++ review(left.review, right.review)

    cond do
      reasons == [] -> {:unchanged, []}
      :newly_suppressed in reasons -> {:newly_suppressed, reasons}
      true -> {:changed, reasons}
    end
  end

  defp suppression(same, same), do: []
  defp suppression(nil, _), do: [:newly_suppressed]
  defp suppression(_, nil), do: [:suppression_removed]
  defp suppression(_, _), do: [:suppression_changed]

  defp review(same, same), do: []
  defp review(_, :changed), do: [:review_reopened]
  defp review(_, :expired), do: [:review_expired]
  defp review(_, _), do: [:review_changed]
end
