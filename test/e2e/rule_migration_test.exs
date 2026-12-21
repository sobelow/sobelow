defmodule Sobelow.RuleMigrationTest do
  use Sobelow.ScanCase, async: false

  alias Sobelow.{FindingLog, Report}

  setup do
    # Never ask Mix to resolve these historical versions. Only the analyzer
    # sees these literal entries, in its fixture root.
    temp_fixture_file("all_rules", "mix.lock", """
    %{
      plug: {:hex, :plug, "1.3.1"},
      phoenix: {:hex, :phoenix, "1.2.0"},
      coherence: {:hex, :coherence, "0.5.1"},
      ecto: {:hex, :ecto, "2.2.0"}
    }
    """)

    {:ok, root: fixture_path("all_rules")}
  end

  @tag scenario: "clean"
  test "negative controls remain clean both together and under every rule selection" do
    temp_fixture_file("clean_controls", "mix.lock", """
    %{
      plug: {:hex, :plug, "1.16.0"},
      phoenix: {:hex, :phoenix, "1.7.0"},
      ecto: {:hex, :ecto, "3.12.0"}
    }
    """)

    root = fixture_path("clean_controls")
    assert findings(scan("clean_controls")) == []

    for only <- [[] | Enum.map(Sobelow.rules(), &[&1.name])] do
      assert {:ok, report} = Sobelow.scan(root: root, only: only, strict: true, exit: :low)
      assert report.status == :complete, inspect(only)
      assert report.diagnostics == []
      assert report.findings == []
      assert report.suppressed == []
      assert report.exit_status == 0
    end
  end

  @tag scenario: "findings"
  test "all active rules have positive controls with matching locations and both hashes", %{
    root: root
  } do
    {:ok, report} = Sobelow.scan(root: root)
    assert report.status == :complete
    assert report.diagnostics == []

    assert Enum.uniq(Enum.map(report.findings, & &1.rule)) |> Enum.sort() ==
             Enum.sort(report.rules)

    assert report.rules == Sobelow.finding_modules()

    scan_io("all_rules", format: "sarif")
    original = for {_, entries} <- FindingLog.log(), {_, finding, _} <- entries, do: finding
    assert contract(original) == contract(report.findings)

    for rule <- Sobelow.rules() do
      module = Sobelow.get_mod(rule.name)
      expected = Enum.filter(original, &(&1.rule == module))
      assert expected != [], rule.name
      assert {:ok, selected} = Sobelow.scan(root: root, only: [rule.name])
      assert selected.rules == [module]
      assert selected.status == :complete
      assert contract(selected.findings) == contract(expected), rule.name
      assert selected.findings == Enum.filter(report.findings, &(&1.rule == module))
    end
  end

  @tag scenario: "rendering"
  test "all rule results are present in each renderer without leaking configuration literals", %{
    root: root
  } do
    {:ok, report} = Sobelow.scan(root: root)
    count = length(report.findings)

    for format <- ~w(txt compact flycheck json github sarif quiet) do
      output = Report.render(report, format, verbose: true)
      refute output =~ "DEMONSTRATION_VALUE"

      case format do
        "json" ->
          assert Jason.decode!(output)["total_findings"] == count

        "sarif" ->
          [run] = Jason.decode!(output)["runs"]
          assert length(run["results"]) == count
          assert Enum.all?(run["results"], & &1["ruleId"])

        "txt" ->
          assert length(Regex.scan(~r/Confidence/, output)) == count

        "quiet" ->
          assert output =~ "#{count} findings"

        _ ->
          assert length(String.split(output, "\n", trim: true)) == count
      end
    end
  end

  defp contract(findings) do
    findings
    |> Enum.map(
      &Map.take(&1, [
        :rule,
        :type,
        :filename,
        :vuln_line_no,
        :vuln_col_no,
        :vuln_variable,
        :fingerprint,
        :legacy_fingerprint,
        :attributes
      ])
    )
    |> Enum.sort()
  end
end
