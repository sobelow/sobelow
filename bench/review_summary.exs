Code.require_file("review_inputs.exs", __DIR__)

defmodule Sobelow.Benchmark.ReviewSummary do
  @moduledoc false
  alias Sobelow.Benchmark.ReviewInputs

  def compare(baseline, base, head) do
    before = decode(base)
    current = decode(head)
    reports = [{"Base", before}, {"Head", current}]

    {summary, details, status} =
      case ReviewInputs.compare(baseline, before, current) do
        {:ok, groups} ->
          {totals(groups), details(groups), current["policy"]["exit_status"]}

        {:error, reason} ->
          {"**Comparison unavailable.** #{reason}", "", 2}
      end

    markdown = """
    ## Sobelow review

    #{summary}

    | Revision | Coverage | Files scanned | Shown / unsuppressed | Exit policy | CI exit |
    | --- | --- | ---: | ---: | --- | ---: |
    #{Enum.map_join(reports, "\n", &coverage/1)}

    | Reviews | Accepted | Reopened | Expired | Stale | Unexamined |
    | --- | ---: | ---: | ---: | ---: | ---: |
    #{Enum.map_join(reports, "\n", &reviews/1)}
    #{Enum.map_join(reports, "", &diagnostics/1)}#{details}
    """

    {String.trim_trailing(markdown), status}
  end

  defp decode(bytes) do
    with true <- is_binary(bytes), {:ok, report} when is_map(report) <- Jason.decode(bytes) do
      report
    else
      _ -> %{}
    end
  end

  defp totals(groups) do
    new = length(Map.get(groups, :new, []))
    evidence = length(Map.get(groups, :evidence, []))
    review = length(Map.get(groups, :review, []))
    unchanged = Map.get(groups, :unchanged, [])
    unreviewed = Enum.count(unchanged, fn {_, row} -> row.state == "unreviewed" end)

    "**#{count(new, "new finding")} · #{count(evidence, "evidence change")} · " <>
      "#{count(review, "review-only change")}**\n\n" <>
      "#{length(unchanged)} unchanged (#{unreviewed} never reviewed) · #{groups.absent} only in base"
  end

  defp count(1, label), do: "1 #{label}"
  defp count(n, label), do: "#{n} #{label}s"

  # Also show coverage for unusable inputs. Only print known labels and counts.
  defp coverage({side, report}) do
    status = label(report["status"], ~w(complete empty partial failed))
    counts = object(report["coverage"])
    policy = object(report["policy"])
    files = "#{number(counts["scanned"])} / #{number(counts["discovered"])}"
    shown = "#{number(policy["displayed"])} / #{number(policy["unsuppressed"])}"
    exit = number(policy["exit_status"])
    "| #{side} | #{status} | #{files} | #{shown} | #{settings(policy)} | #{exit} |"
  end

  defp object(value) when is_map(value), do: value
  defp object(_), do: %{}

  defp settings(%{"exit" => level, "strict" => strict}) when is_boolean(strict) do
    threshold =
      if level == false, do: "no exit threshold", else: label(level, ~w(high medium low))

    if strict, do: threshold <> ", strict", else: threshold
  end

  defp settings(_), do: "—"

  defp reviews({side, report}) do
    groups = object(report["baseline"])

    counts =
      Enum.map_join(ReviewInputs.states(), " | ", fn state ->
        case groups[state] do
          ids when is_list(ids) -> length(ids)
          _ -> "—"
        end
      end)

    "| #{side} | #{counts} |"
  end

  @diagnostics ~w(unreadable unparseable analysis_error analysis_limit missing_router warning)
  defp diagnostics({side, report}) do
    coverage = object(report["coverage"])

    counts =
      for key <- ~w(ignored unreadable unparseable pending unselected),
          value = coverage[key],
          is_integer(value) and value > 0,
          do: "#{value} #{key}"

    issues = if is_list(report["diagnostics"]), do: report["diagnostics"], else: []

    diagnostics =
      for %{"status" => kind} = item <- issues,
          do: "#{label(kind, @diagnostics)}#{diagnostic_location(item)}"

    case counts ++ Enum.sort(diagnostics) do
      [] -> ""
      notes -> "\n- #{side} coverage · " <> Enum.join(notes, ", ") <> "\n"
    end
  end

  defp diagnostic_location(%{"file" => file} = item) when is_binary(file) do
    if ReviewInputs.relative?(file),
      do: " at " <> site({file, item["line"], item["column"]}),
      else: ""
  end

  defp diagnostic_location(_), do: ""
  defp label(value, allowed), do: if(value in allowed, do: value, else: "unavailable")
  defp number(n) when is_integer(n) and n >= 0, do: n
  defp number(_), do: "—"

  defp details(groups) do
    for {key, title} <- [
          evidence: "Changed evidence",
          new: "New findings",
          review: "Changed reviews"
        ],
        items = Map.get(groups, key, []),
        items != [],
        into: "" do
      "\n### #{title}\n\n" <> Enum.map_join(items, "\n", &finding/1) <> "\n"
    end
  end

  defp finding({base, head}) do
    argument = head.argument || (base && base.argument)
    arg = if argument, do: " · argument #{argument}", else: ""
    short_id = String.slice(head.id, 0, 15)
    old = if base && base.context != head.context, do: "#{evidence(base)} → ", else: ""
    state = if base && base.state != head.state, do: "#{state(base)} → ", else: ""

    "- `#{head.rule}` at #{site(head.location)}#{arg} · `#{short_id}` · #{state}#{state(head)}" <>
      "\n  - #{old}#{evidence(head)}#{path_change(base, head)}" <>
      paths("Base", base) <> paths("Head", head)
  end

  defp state(%{state: "matched"}), do: "accepted"
  defp state(%{state: "changed"}), do: "reopened"
  defp state(row), do: row.state

  defp evidence(%{context: context}), do: "#{context["confidence"]} (`#{context["basis"]}`)"

  defp path_change(nil, _), do: ""

  defp path_change(base, head) do
    case {base.context["path_digest"], head.context["path_digest"]} do
      {same, same} -> ""
      {nil, _} -> " · path added"
      {_, nil} -> " · path lost"
      _ -> " · path changed"
    end
  end

  defp paths(_, nil), do: ""

  defp paths(side, %{paths: nil, context: context}) do
    if context["path_digest"],
      do: "\n  - #{side} path unavailable for an accepted review",
      else: ""
  end

  defp paths(side, row) do
    Enum.map_join(row.paths, "", fn path ->
      "\n  - #{side} path · " <> Enum.map_join(path, " → ", &site/1)
    end)
  end

  # Source-derived step messages can contain expressions and literal values.
  # Show ordered coordinates only. Encode even newlines and Markdown delimiters.
  defp site({file, line, column}) do
    path = URI.encode(file, &(&1 == ?/ or URI.char_unreserved?(&1)))
    "`#{path}#{position(line)}#{position(column)}`"
  end

  defp position(n) when is_integer(n) and n > 0, do: ":#{n}"
  defp position(_), do: ""
end
