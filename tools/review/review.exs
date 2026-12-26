# Run from a trusted Sobelow checkout with Jason and the exported documents.
Code.require_file("review_summary.exs", __DIR__)

defmodule ReviewQueue do
  @moduledoc false
  alias Sobelow.Tools.{ReviewInputs, ReviewSummary}

  @paths ~w(request_path event_path)
  @states ReviewInputs.states()

  def build(
        %{"version" => 2, "entries" => entries},
        %{
          "schema_version" => 2,
          "status" => "complete",
          "baseline" => states,
          "findings" => findings,
          "policy" => %{"threshold" => "low"} = policy
        }
      ) do
    old = Map.new(entries, &{Map.fetch!(&1, "id"), &1})
    current = Map.new(findings, &{Map.fetch!(&1, "id"), &1})
    evaluated = Enum.flat_map(@states, &Map.fetch!(states, &1))

    unless map_size(old) == length(entries) and Enum.sort(Map.keys(old)) == Enum.sort(evaluated) and
             states["unexamined"] == [] and map_size(current) == length(findings) and
             policy["unsuppressed"] == length(findings) and
             policy["displayed"] == length(findings) do
      raise ArgumentError
    end

    items =
      for id <- states["changed"] do
        review = Map.fetch!(old, id)
        current_id = Map.get(states["aliases"] || %{}, id, id)
        row = Map.fetch!(current, current_id)

        unless review["rule_id"] == row["rule_id"] and review["file"] == row["location"]["file"],
          do: raise(ArgumentError)

        before = review["evidence"]
        after_basis = Map.fetch!(row["evidence"], "basis")

        %{
          id: id,
          rule: row["rule_id"],
          file: row["location"]["file"],
          line: row["location"]["line"],
          change: change(before["basis"], after_basis),
          from: %{basis: before["basis"], confidence: before["confidence"]},
          to: %{basis: after_basis, confidence: Map.fetch!(row, "confidence")}
        }
      end

    %{
      counts: Map.new(@states, &{&1, length(states[&1])}),
      changes: Enum.frequencies_by(items, & &1.change),
      queue: Enum.sort_by(items, &{&1.change != :new_path, &1.file, &1.line, &1.id})
    }
  end

  defp change(nil, _), do: :missing_previous_evidence
  defp change(old, new) when old not in @paths and new in @paths, do: :new_path
  defp change(old, new) when old in @paths and new not in @paths, do: :lost_path
  defp change(_, _), do: :changed_evidence

  def main(["--markdown", baseline, base, head]) do
    {markdown, code} = ReviewSummary.compare(read(baseline), read(base), read(head))
    IO.puts(markdown)
    System.halt(code)
  end

  def main(["--markdown" | _]) do
    IO.puts(
      :stderr,
      "Usage: tools/review/review.exs --markdown BASELINE.json BASE.json HEAD.json"
    )

    System.halt(2)
  end

  def main(args) do
    [baseline, bytes] = Enum.map(args, &File.read!/1)
    report = Jason.decode!(bytes)

    # Only early v2 reports without input metadata rely on the ID checks alone.
    if Map.has_key?(report, "inputs") and
         report["inputs"]["baseline_sha256"] != ReviewInputs.baseline_digest(baseline),
       do: raise(ArgumentError)

    IO.puts(Jason.encode!(build(Jason.decode!(baseline), report), pretty: true))
  rescue
    _ ->
      IO.puts(
        :stderr,
        "Expected a matching baseline and complete, unfiltered v2 report with visible changed reviews."
      )

      System.halt(2)
  end

  defp read(path) do
    with true <- File.regular?(path), {:ok, bytes} <- File.read(path) do
      bytes
    else
      _ -> nil
    end
  end
end

ReviewQueue.main(System.argv())
