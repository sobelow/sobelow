# Standalone consumer. Only Jason and the two exported documents are needed.
defmodule ReviewQueue do
  @paths ~w(request_path event_path)
  @states ~w(matched changed expired stale unexamined)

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

  def main(args) do
    [baseline, report] = Enum.map(args, fn path -> path |> File.read!() |> Jason.decode!() end)
    IO.puts(Jason.encode!(build(baseline, report), pretty: true))
  rescue
    _ ->
      IO.puts(
        :stderr,
        "Expected a matching baseline and complete, unfiltered v2 report with visible changed reviews."
      )

      System.halt(2)
  end
end

ReviewQueue.main(System.argv())
