Code.require_file("../../examples/rule_pack/lib/example_pack.ex", __DIR__)

defmodule Sobelow.CustomRulesTest do
  use ExUnit.Case, async: false

  alias Sobelow.{Baseline, Report, ScanError}

  @moduletag :tmp_dir

  defmodule BrokenPack do
    def manifest, do: %{namespace: "BrokenPack", sobelow: ">= 0.0.0", rules: [__MODULE__]}

    def definition do
      %{
        id: "BrokenPack/failure",
        name: "BrokenPack.Failure",
        description: "Deliberate failure",
        inputs: [:function]
      }
    end

    def check(%{ast: {:def, _, [{:show, _, _} | _]}}), do: raise("private exception detail")
    def check(%{ast: {:def, _, [{:preview_mode, _, _} | _]}}), do: throw("private throw detail")
    def check(_), do: :invalid_return
  end

  defmodule CollidingPack do
    def manifest do
      %{ExamplePack.manifest() | rules: [ExamplePack.Choice, __MODULE__]}
    end

    def definition, do: %{ExamplePack.Choice.definition() | name: "ExamplePack.Duplicate"}
    def check(_), do: []
  end

  defmodule DuplicateNamePack do
    def manifest do
      %{ExamplePack.manifest() | rules: [ExamplePack.Choice, __MODULE__]}
    end

    def definition, do: %{ExamplePack.Choice.definition() | id: "ExamplePack/another-id"}
    def check(_), do: []
  end

  defmodule IncompatiblePack do
    def manifest, do: %{ExamplePack.manifest() | sobelow: ">= 999.0.0"}
  end

  defmodule ReservedPack do
    def manifest, do: %{ExamplePack.manifest() | namespace: "XSS"}
  end

  setup %{tmp_dir: root} do
    File.mkdir_p!(Path.join(root, "lib"))
    write(root, "mix.exs", "defmodule Fixture do\n def project, do: [app: :fixture]\nend\n")

    write(root, "lib/page_controller.ex", """
    defmodule Fixture.PageController do
      use FixtureWeb, :controller
      alias Choice, as: Picker

      def show(_conn, params) do
        helper(params["value"])
        preview(params)
        Picker.pick(params, "fixed")
        Other.pick(:label, params)
      end

      def preview_mode(_conn, params), do: Picker.pick(:preview, params["value"])

      # sobelow_skip ["ExamplePack.Choice"]
      defp helper(value), do: :label |> Picker.pick(value)
    end
    """)

    write(root, "lib/router.ex", """
    defmodule Fixture.Router do
      use FixtureWeb, :router
      # sobelow_skip ["ExamplePack"]
      pipeline :review do
        plug(:fetch_session)
      end

      pipeline :other do
        plug(:fetch_session)
      end
    end
    """)

    write(root, "lib/a.html.heex", "<p>{preview(@title)}</p>")
    write(root, "lib/b.html.eex", "<%= preview(@title) %>")
    write(root, "lib/fixed.html.heex", ~s|<p>{preview("fixed")}</p>|)
    :ok
  end

  test "a pack shares evidence, selection, locations, rendering and decisions", %{tmp_dir: root} do
    opts = [root: root, rule_packs: [ExamplePack], only: ["ExamplePack"], exit: :high]
    assert {:ok, report} = Sobelow.scan(opts)
    assert report.status == :complete
    assert report.exit_status == 1
    assert length(report.findings) == 6

    assert [pipe, preview_mode] =
             report.findings
             |> Enum.filter(&(&1.rule == ExamplePack.Choice))
             |> Enum.sort_by(& &1.confidence)

    assert pipe.call.kind == :pipe
    assert pipe.call.arity == 2
    assert pipe.argument == 1
    assert pipe.confidence == :high
    assert pipe.evidence == :request_path
    assert [_] = pipe.code_flows
    assert pipe.scope.name == :helper
    assert preview_mode.confidence == :medium
    assert preview_mode.evidence == :request_path
    assert [_] = preview_mode.code_flows

    json = report |> Report.render("json-v2") |> Jason.decode!()
    assert json["rules"] == report.rule_ids

    expected = %{
      "ExamplePack/dynamic-choice" => 2,
      "ExamplePack/dynamic-preview" => 3,
      "ExamplePack/review-pipeline" => 1
    }

    assert Enum.frequencies_by(json["findings"], & &1["rule_id"]) == expected

    [run] = report |> Report.render("sarif") |> Jason.decode!() |> Map.fetch!("runs")
    descriptors = Map.new(run["tool"]["driver"]["rules"], &{&1["id"], &1})
    assert descriptors["ExamplePack/dynamic-choice"]["help"]["text"] =~ "Choice.pick/2"
    assert Enum.frequencies_by(run["results"], & &1["ruleId"]) == expected

    for result <- run["results"] do
      assert descriptors[result["ruleId"]]
      assert result["partialFingerprints"]["primaryLocationLineHash"]
    end

    assert report |> Report.render("github", github_workspace: root) =~ "file=lib/a.html.heex"

    assert {:ok, mixed} = Sobelow.scan(opts |> Keyword.put(:only, ["XSS", "ExamplePack"]))
    assert Sobelow.XSS.Raw in mixed.rules
    assert ExamplePack.Choice in mixed.rules

    assert {:ok, ignored} = Sobelow.scan([ignore: ["ExamplePack.Preview"]] ++ opts)
    assert length(ignored.findings) == 3
    refute ExamplePack.Preview in ignored.rules
  end

  test "inline and historical skips and explicit v2 reviews use the same finding identities", %{
    tmp_dir: root
  } do
    opts = [root: root, rule_packs: [ExamplePack], only: ["ExamplePack"], exit: :high]
    assert {:ok, report} = Sobelow.scan(opts)
    assert {:ok, baseline} = Baseline.export(report, owner: "test", reason: "toy finding")
    write(root, "review.json", baseline)
    assert {:ok, reviewed} = Sobelow.scan([baseline: "review.json"] ++ opts)
    assert reviewed.findings == []
    assert reviewed.exit_status == 0
    assert length(reviewed.baseline.matched) == 6

    assert {:ok, source_only} =
             Sobelow.scan(
               opts
               |> Keyword.put(:only, ["ExamplePack.Choice"])
               |> Keyword.put(:baseline, "review.json")
             )

    assert length(source_only.baseline.matched) == 2
    assert length(source_only.baseline.unexamined) == 4

    template = Enum.find(report.findings, &(&1.path == "lib/a.html.heex"))
    write(root, ".sobelow-skips", template.legacy_fingerprint <> "\n")
    assert {:ok, skipped} = Sobelow.scan([skip: true] ++ opts)
    assert skipped.exit_status == 1

    assert Enum.sort(Enum.map(skipped.suppressed, & &1.reason)) ==
             [:inline, :inline, :legacy_fingerprint]

    assert Enum.sort(Enum.map(report.findings, & &1.semantic_id)) ==
             Enum.sort(
               Enum.map(
                 skipped.findings ++ Enum.map(skipped.suppressed, & &1.finding),
                 & &1.semantic_id
               )
             )
  end

  test "packs are per request, and source or config cannot opt into running them", %{
    tmp_dir: root
  } do
    write(root, ".sobelow-conf", ~s([rule_packs: [:"Elixir.ExamplePack"], format: "json-v2"]))

    assert {:ok, [rule_packs: [ExamplePack] = packs, format: "json-v2"]} =
             Mix.Tasks.Sobelow.read_config_file(Path.join(root, ".sobelow-conf"))

    canary = Path.join(root, "rule-executed")

    write(root, "lib/target_rule.ex", """
    defmodule Fixture.TargetRule do
      File.write!(#{inspect(canary)}, "unexpected")
      def manifest, do: %{namespace: "TargetRule", sobelow: ">= 0.0.0", rules: [__MODULE__]}
    end
    """)

    opts = [root: root, snapshot: true]
    assert {:ok, plain} = Sobelow.scan(opts)
    refute ExamplePack.Choice in plain.rules

    cli =
      ExUnit.CaptureIO.capture_io(fn ->
        Mix.Tasks.Sobelow.run(["--root", root, "--private"])
      end)

    assert Jason.decode!(cli)["rules"] == plain.rule_ids
    assert {:error, %ScanError{}} = Sobelow.scan([only: ["ExamplePack"]] ++ opts)
    assert {:error, %ScanError{}} = Sobelow.scan([rule_packs: [Fixture.TargetRule]] ++ opts)
    refute Code.ensure_loaded?(Fixture.TargetRule)
    refute File.exists?(canary)

    requests =
      Task.async_stream([[], packs, [], packs], fn selected ->
        Sobelow.scan(root: root, rule_packs: selected, snapshot: plain.snapshot)
      end)

    assert [[], external1, [], external2] =
             Enum.map(requests, fn {:ok, {:ok, report}} -> report.rule_ids -- plain.rule_ids end)

    assert external1 == external2
    assert length(external1) == 3
  end

  test "a piped dynamic receiver does not abort the rule invocation", %{tmp_dir: root} do
    write(root, "lib/page_controller.ex", """
    defmodule Fixture.PageController do
      use FixtureWeb, :controller
      def show(_conn, input), do: __MODULE__.Entries.list(input) |> preview()
    end
    """)

    assert {:ok, report} =
             Sobelow.scan(
               root: root,
               rule_packs: [ExamplePack],
               only: ["ExamplePack.Preview"],
               strict: true
             )

    assert report.status == :complete
    assert report.diagnostics == []

    assert [%{call: %{kind: :pipe}, argument: 0, vuln_variable: :dynamic_module}] =
             Enum.filter(report.findings, &(&1.path == "lib/page_controller.ex"))
  end

  test "an invalid function head cannot abort a scan of another file", %{tmp_dir: root} do
    write(root, "lib/invalid.ex", """
    defmodule Fixture.Invalid do
      def :invalid, do: :ok
    end
    """)

    assert {:ok, report} =
             Sobelow.scan(
               root: root,
               rule_packs: [ExamplePack],
               only: ["ExamplePack.Choice"],
               strict: true
             )

    assert report.status == :partial
    assert report.exit_status == 2
    assert length(report.findings) == 2

    assert [%{status: :analysis_error, rule_id: "ExamplePack/dynamic-choice"}] =
             report.diagnostics
  end

  test "a missing router omits the pipeline rule and a clean router is examined", %{tmp_dir: root} do
    opts = [
      root: root,
      rule_packs: [ExamplePack],
      only: ["ExamplePack.ReviewPipeline"],
      router: :none
    ]

    File.rm!(Path.join(root, "lib/router.ex"))
    assert {:ok, absent} = Sobelow.scan(opts)
    assert absent.status == :empty
    assert absent.exit_status == 2
    assert absent.rule_ids == []

    write(root, "lib/router.ex", "defmodule Fixture.Router do\n use FixtureWeb, :router\nend\n")
    assert {:ok, clean} = Sobelow.scan(opts)
    assert clean.status == :complete
    assert clean.rule_ids == ["ExamplePack/review-pipeline"]
    assert clean.findings == []
  end

  test "invalid registration fails before scanning", %{tmp_dir: root} do
    for {packs, message} <- [
          {[ExamplePack, ExamplePack], "Duplicate rule pack namespace"},
          {[CollidingPack], "Duplicate rule ID"},
          {[DuplicateNamePack], "Duplicate rule name"},
          {[IncompatiblePack], "requires a compatible Sobelow version"},
          {[ReservedPack], "reserved rule pack namespace"},
          {[String], "Expected a precompiled module"}
        ] do
      assert {:error, %ScanError{message: error}} = Sobelow.scan(root: root, rule_packs: packs)
      assert error =~ message
    end
  end

  test "custom rule errors use the actual source path for relative roots", %{tmp_dir: root} do
    relative = Path.relative_to_cwd(root)
    assert Path.type(relative) == :relative

    assert {:ok, report} =
             Sobelow.scan(root: relative, only: ["BrokenPack"], rule_packs: [BrokenPack])

    assert [%{file: file}] = report.diagnostics
    assert file == Path.join(root, "lib/page_controller.ex")
  end

  test "failed invocations are redacted and strict coverage fails while other rules continue", %{
    tmp_dir: root
  } do
    opts = [root: root, rule_packs: [ExamplePack, BrokenPack]]

    assert {:ok, partial} =
             Sobelow.scan(
               [only: ["ExamplePack.Choice", "BrokenPack"], strict: true, exit: :high] ++ opts
             )

    assert partial.status == :partial
    assert partial.exit_status == 2
    assert length(partial.findings) == 2

    assert [%{status: :analysis_error, rule_id: "BrokenPack/failure"}] = partial.diagnostics
    assert hd(partial.diagnostics).file == Path.join(root, "lib/page_controller.ex")
    refute Report.render(partial, "json-v2") =~ "private"
    refute Report.render(partial, "sarif") =~ "private"

    assert {:ok, failed} = Sobelow.scan([only: ["BrokenPack"]] ++ opts)
    assert failed.status == :failed
    assert failed.exit_status == 2
    assert failed.findings == []
  end

  defp write(root, path, contents), do: File.write!(Path.join(root, path), contents)
end
