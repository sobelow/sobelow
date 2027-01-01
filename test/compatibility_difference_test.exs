Code.require_file("../tools/compatibility/difference.exs", __DIR__)

defmodule Sobelow.CompatibilityDifferenceTest do
  use ExUnit.Case, async: true
  alias Sobelow.Compatibility.Difference

  defp finding(line, variable \\ "CANARY") do
    %{
      "type" => "Rule.Check: detail",
      "file" => "app/lib/s.ex",
      "line" => line,
      "variable" => variable
    }
  end

  defp input(high, low, sarif \\ [], code \\ 0) do
    %{
      v2: %{},
      json: %{
        "total_findings" => length(high) + length(low),
        "findings" => %{"high_confidence" => high, "low_confidence" => low}
      },
      sarif: %{"runs" => [%{"results" => sarif}]},
      exits: %{json: code, sarif: code}
    }
  end

  test "report multiplicity, confidence and unambiguous possible moves without printing values" do
    a = input([finding(1), finding(2), finding(2), finding(3, "x")], [finding(4, "y")])
    b = input([finding(1), finding(2), finding(8, "x")], [finding(2), finding(5, "z")])
    result = Difference.compare(a, b, "app")
    assert result.changed
    assert result.reference.count == result.candidate.count

    assert Enum.frequencies_by(result.changes, & &1.change) ==
             %{confidence: 1, possible_move: 1, removed: 1, added: 1}

    refute inspect(result) =~ "CANARY"
    assert Enum.all?(result.changes, &(&1.file == "lib/s.ex" and &1.rule == "Rule.Check"))
    refute Difference.compare(a, a, "app").changed
    assert Difference.compare(a, %{a | exits: %{json: 1, sarif: 1}}, "app").changed
  end

  test "a successful reference invocation can still report incomplete inputs" do
    valid = input([], [])
    assert %{status: "reported", diagnostics: %{}} = Difference.reference_coverage(valid)

    notification = %{
      "descriptor" => %{"id" => "unparseable"},
      "message" => %{"text" => "CANARY"}
    }

    invocation = %{
      "executionSuccessful" => true,
      "toolExecutionNotifications" => [notification, notification]
    }

    partial = put_in(valid, [:sarif, "runs", Access.at(0), "invocations"], [invocation])
    coverage = Difference.reference_coverage(partial)
    assert coverage.status == "partial"
    assert coverage.diagnostics == %{"unparseable" => 2}
    refute inspect(coverage) =~ "CANARY"

    failed =
      put_in(valid, [:sarif, "runs", Access.at(0), "invocations"], [
        %{"executionSuccessful" => false}
      ])

    assert Difference.reference_coverage(failed).status == "partial"
    assert Difference.reference_coverage(input([finding(1)], [])).status == "inconsistent"

    assert Difference.reference_coverage(put_in(valid, [:exits, :sarif], 1)).status ==
             "inconsistent"
  end

  test "v2-only evidence and review changes count without disclosing values" do
    before = input([], [])
    after_scan = %{before | v2: %{"suppressed" => [%{"reason" => "CANARY"}]}}
    result = Difference.compare(before, after_scan, "app")
    assert result.changed
    assert result.v2_changes == ["suppressed"]
    refute inspect(result) =~ "CANARY"
  end

  test "location, fingerprint and trace retention count every SARIF occurrence" do
    row = %{"ruleId" => "SBLW001", "locations" => [1], "partialFingerprints" => %{"hash" => "a"}}
    other = Map.put(row, "codeFlows", ["CANARY"])
    a = input([], [], [row, row])
    b = input([], [], [other, row])
    result = Difference.compare(a, b, "app")
    assert result.changed
    assert result.sarif.fingerprints.retained == 2
    assert result.sarif.locations.retained == 2
    assert result.sarif.traces == %{retained: 0, added: 1, removed: 0}
    refute inspect(result) =~ "CANARY"
  end
end
