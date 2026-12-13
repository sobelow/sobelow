Code.require_file("../../bench/quality_cases.exs", __DIR__)

defmodule Sobelow.RefinementTest do
  use Sobelow.ScanCase, async: false

  alias Sobelow.Benchmark.QualityCases
  alias Sobelow.{FindingLog, Report}

  @opts [root: QualityCases.root(), router: :none, strict: true, exit: :high]

  test "independent labels check every site, argument and strength of evidence" do
    labels = QualityCases.labels()
    assert Enum.uniq_by(labels, & &1.name) == labels
    assert Enum.uniq_by(labels, & &1.site) == labels

    assert Enum.frequencies_by(labels, & &1.class) == %{
             "request" => 7,
             "fixed" => 3,
             "unknown" => 4,
             "unreachable" => 1,
             "clean" => 4
           }

    {:ok, report} = Sobelow.scan(@opts)
    assert report.status == :complete
    assert report.diagnostics == []
    assert report.exit_status == 1
    assert report.suppressed == []
    sarif = report |> Report.render("sarif") |> Jason.decode!()
    assert QualityCases.score(sarif).missed == []

    v2 = report |> Report.render("json-v2") |> Jason.decode!()
    assert v2["policy"]["by_confidence"] == %{"high" => 7, "medium" => 5, "low" => 3}

    rows =
      Enum.group_by(v2["findings"], fn row ->
        {row["location"]["file"], row["location"]["line"], row["rule_id"]}
      end)

    assert length(v2["findings"]) == length(labels) - 4

    for label <- labels do
      if label.class == "clean" do
        refute Map.has_key?(rows, label.site), label.name
      else
        assert [row] = Map.fetch!(rows, label.site)
        assert row["evidence"]["argument"] == label.argument, label.name
        assert_basis(row, label)
      end
    end
  end

  defp assert_basis(row, %{class: "request"} = label) do
    assert row["confidence"] == "high", label.name
    assert row["evidence"]["basis"] == "request_path", label.name
    assert [path] = row["evidence"]["paths"]
    assert {hd(path)["file"], hd(path)["line"]} == QualityCases.request_origin()
    assert hd(path)["message"] =~ "show/2 receives request data"
    assert Map.take(List.last(path), ~w(file line column)) == row["location"]
    assert List.last(path)["message"] =~ "argument #{label.argument + 1} here"

    if label.name in ~w(selected_field alias nested piped_download) do
      assert Enum.any?(path, &String.contains?(&1["message"], "Map.fetch!/2")), label.name
    end
  end

  defp assert_basis(row, label) do
    {confidence, basis} =
      if label.class == "fixed", do: {"low", "literal_argument"}, else: {"medium", "unresolved"}

    assert row["confidence"] == confidence, label.name
    assert row["evidence"]["basis"] == basis, label.name
    assert row["evidence"]["paths"] == [], label.name
  end

  test "selection, historical hashes and snapshot replay survive the refinement" do
    {:ok, report} = Sobelow.scan([snapshot: true] ++ @opts)
    {:ok, replay} = Sobelow.scan([snapshot: report.snapshot] ++ @opts)
    assert replay.stats.snapshot_hits > 0
    assert Report.render(report, "json-v2") == Report.render(replay, "json-v2")

    for name <- ~w(Traversal.FileModule Traversal.SendFile SQL.Query XSS.HTML) do
      rule = Sobelow.get_mod(name)
      {:ok, selected} = Sobelow.scan([snapshot: report.snapshot, only: [name]] ++ @opts)
      assert selected.findings == Enum.filter(report.findings, &(&1.rule == rule))
      assert Enum.any?(selected.findings, &(&1.evidence == :request_path)), name
    end

    # This fixture deliberately contradicts legacy reachability. Require the
    # single removed trace to be exactly the call after the missing-key raise.
    ExUnit.CaptureIO.capture_io(fn ->
      args = ~w(--engine legacy --format sarif --private --no-config --no-router --root)
      Mix.Tasks.Sobelow.run(args ++ [QualityCases.root()])
    end)

    old = for {_, items} <- FindingLog.log(), {_, f, _} <- items, do: f
    assert hashes(report.findings) == hashes(old)

    traced = fn entries ->
      for f <- entries, f.code_flows != [], do: {f.fingerprint, f.code_flows}
    end

    assert [{key, _}] = traced.(old) -- traced.(report.findings)

    assert [%{site: {file, line, id}}] =
             Enum.filter(QualityCases.labels(), &(&1.name == "absent_key"))

    assert [removed] = Enum.filter(report.findings, &(&1.fingerprint == key))
    assert {removed.path, removed.vuln_line_no, removed.rule.id()} == {file, line, id}
    assert removed.code_flows == []
  end

  test "a real pre-refinement review file reopens precisely the changed evidence" do
    baseline = Path.expand("test/fixtures/compatibility/65303a5_reviews.json")
    before = File.read!(baseline)
    {:ok, report} = Sobelow.scan([baseline: baseline] ++ @opts)
    assert report.status == :complete
    assert report.exit_status == 1
    assert File.read!(baseline) == before
    assert %{stale: [], expired: [], unexamined: []} = report.baseline
    assert length(report.baseline.matched) == 8
    assert length(report.baseline.changed) == 7

    assert Enum.sort(report.baseline.changed) ==
             Enum.sort(Enum.map(report.findings, & &1.semantic_id))

    assert length(report.suppressed) == 8
    assert Enum.all?(report.suppressed, &(&1.reason == :baseline))

    sites = Map.new(QualityCases.labels(), &{&1.site, &1.name})

    changed =
      for item <- report.findings do
        name = Map.fetch!(sites, {item.path, item.vuln_line_no, item.rule.id()})
        {name, item.evidence}
      end

    assert Map.new(changed) == %{
             "selected_field" => :request_path,
             "alias" => :request_path,
             "nested" => :request_path,
             "piped_download" => :request_path,
             "sibling_field" => :literal_argument,
             "overwritten" => :literal_argument,
             "absent_key" => :unresolved
           }
  end

  test "untracked connection fields are distinct from definitely absent map keys" do
    temp_fixture_file("no_router", "lib/partial_controller.ex", """
    defmodule PartialController do
      use TestWeb, :controller
      def show(conn, params) do
        # The model knows request fields on conn but not every key of the struct.
        Map.fetch!(conn, :assigns)
        read(Map.fetch!(params, "value"))
      end
      defp read(path), do: File.read(path)
    end
    """)

    assert {:ok, report} = Sobelow.scan(root: fixture_path("no_router"), router: :none)
    assert report.diagnostics == []
    assert [%{confidence: :high, evidence: :request_path}] = report.findings
  end

  test "a returning branch can carry evidence even if another branch raises" do
    temp_fixture_file("no_router", "lib/branch_controller.ex", """
    defmodule BranchController do
      use TestWeb, :controller
      def show(conn, params) do
        item = if params["on"], do: %{field: params["path"]}, else: %{other: "fixed"}
        read(Map.fetch!(item, :field))
        case conn do
          %{assigns: _} -> send_file(conn, 200, Map.fetch!(conn.params, "file"))
          _ -> :ok
        end
      end
      defp read(path), do: File.read(path)
    end
    """)

    assert {:ok, report} = Sobelow.scan(root: fixture_path("no_router"), router: :none)
    assert report.diagnostics == []
    assert [_, _] = report.findings
    assert Enum.all?(report.findings, &(&1.evidence == :request_path))
  end

  test "invalid evidence cannot earn credit on the labeled corpus" do
    {:ok, report} = Sobelow.scan(@opts)
    [run] = Jason.decode!(Report.render(report, "sarif"))["runs"]
    result = Enum.find(run["results"], & &1["codeFlows"])
    input = fn results -> %{"runs" => [%{run | "results" => results}]} end

    bad = %{result | "codeFlows" => [%{"threadFlows" => []}]}
    assert_raise RuntimeError, ~r/incomplete trace/, fn -> QualityCases.score(input.([bad])) end

    [flow] = result["codeFlows"]
    [thread] = flow["threadFlows"]
    [first | _] = steps = thread["locations"]
    wrong_source = put_in(first["location"]["physicalLocation"]["region"]["startLine"], 999)

    wrong_argument =
      put_in(List.last(steps), ~w(location message text), "used as argument 99 here")

    for altered <- [
          List.replace_at(steps, 0, wrong_source),
          List.replace_at(steps, -1, wrong_argument)
        ] do
      bad = %{result | "codeFlows" => [%{"threadFlows" => [%{"locations" => altered}]}]}
      assert_raise RuntimeError, ~r/incomplete trace/, fn -> QualityCases.score(input.([bad])) end
    end

    duplicate = input.([result, result])
    assert_raise RuntimeError, ~r/duplicate result/, fn -> QualityCases.score(duplicate) end

    extra = input.([%{result | "ruleId" => "SBLW999"}])
    assert_raise RuntimeError, ~r/unlabeled result/, fn -> QualityCases.score(extra) end

    partial = %{"runs" => [%{run | "invocations" => [%{"executionSuccessful" => false}]}]}
    assert_raise RuntimeError, ~r/complete run/, fn -> QualityCases.score(partial) end
  end

  defp hashes(items) do
    Enum.sort(for f <- items, do: {f.rule, f.vuln_line_no, f.fingerprint, f.legacy_fingerprint})
  end
end
