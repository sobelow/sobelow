# After MIX_ENV=prod mix escript.build, run in a fresh VM.
# elixir -pa _build/prod/lib/jason/ebin test/integration/extensions.exs
ExUnit.start()

defmodule Sobelow.ExtensionTest do
  use ExUnit.Case, async: false

  @checkout Path.expand("../..", __DIR__)
  @probes [
    {"Misc", "ChoiceProbe", "{:function, 1}"},
    {"XSS", "PreviewProbe", "{:render, 0}"},
    {"Config", "PipelineProbe", ":router"}
  ]

  setup_all do
    dir =
      Path.join(
        System.tmp_dir!(),
        "sobelow-extension-#{System.pid()}-#{System.unique_integer([:positive])}"
      )

    File.mkdir!(dir)
    on_exit(fn -> File.rm_rf!(dir) end)
    scanner = Path.join(dir, "scanner")
    File.mkdir!(scanner)

    for file <- ~w(lib mix.exs mix.lock) do
      File.cp_r!(Path.join(@checkout, file), Path.join(scanner, file))
    end

    # This is the complete set of edits to production sources.
    File.cp!(
      Path.join(@checkout, "test/fixtures/extensions/checks.ex"),
      Path.join(scanner, "lib/extensions.ex")
    )

    registry = Path.join(scanner, "lib/sobelow/registry.ex")

    updated =
      Enum.reduce(@probes, File.read!(registry), fn {group, check, input}, source ->
        opening = ~r/\{Sobelow\.#{group},\s*\[/
        assert length(Regex.scan(opening, source)) == 1

        Regex.replace(opening, source, fn prefix ->
          prefix <> "\n       {Sobelow.#{group}.#{check}, #{input}},"
        end)
      end)

    File.write!(registry, updated)

    executable = build(scanner, "sobelow")
    app = Path.join(dir, "project")
    File.mkdir_p!(Path.join(app, "lib"))

    File.write!(
      Path.join(app, "mix.exs"),
      "defmodule Example do\n def project, do: [app: :example]\nend\n"
    )

    File.write!(Path.join(app, "lib/page_controller.ex"), """
    defmodule Example.PageController do
      use ExampleWeb, :controller
      def show(_conn, input) do
        example(input["value"])
        preview(input)
        Choice.pick(input, "fixed")
        Other.pick(:label, input)
      end
      # sobelow_skip ["Misc.ChoiceProbe"]
      defp example(value), do: :label |> Choice.pick(value)
    end
    defmodule Example.Router do
      use ExampleWeb, :router
      pipeline :review do
        plug(:fetch_session)
      end
    end
    """)

    File.write!(Path.join(app, "lib/a.html.heex"), "<p>{preview(@title)}</p>")
    File.write!(Path.join(app, "lib/b.html.eex"), "<%= preview(@title) %>")
    File.write!(Path.join(app, "lib/empty.html.heex"), "<p>{preview(\"fixed\")}</p>")
    {:ok, executable: executable, app: app}
  end

  defp build(project, name) do
    {log, code} =
      System.cmd("mix", ["escript.build"],
        cd: project,
        env: [
          {"MIX_ENV", "prod"},
          {"MIX_BUILD_PATH", Path.join(project, "_build/prod")},
          {"MIX_DEPS_PATH", Path.join(@checkout, "deps")}
        ],
        stderr_to_stdout: true
      )

    assert code == 0, log
    refute log =~ "is undefined or private", log
    Path.join(project, name)
  end

  defp run_scan(ctx, format, extra, code \\ 0) do
    args = ["--private", "--no-config", "--root", ctx.app, "--format", format]
    {output, actual} = System.cmd(ctx.executable, args ++ extra)
    assert actual == code, output
    Jason.decode!(output)
  end

  test "a new function rule inherits effective arguments, helper evidence and CI policy", ctx do
    flags = ["--only", "Misc.ChoiceProbe"]
    report = run_scan(ctx, "json-v2", flags ++ ["--exit", "high"], 1)
    assert report["status"] == "complete"
    assert [item] = report["findings"]
    assert item["rule_id"] == "SBLW991"
    assert item["call"]["kind"] == "pipe"
    assert item["call"]["arity"] == 2
    assert item["evidence"]["argument"] == 1
    assert item["evidence"]["basis"] == "request_path"
    assert [_] = item["evidence"]["paths"]
    assert item["confidence"] == "high"

    skipped = run_scan(ctx, "json-v2", flags ++ ["--skip", "--exit", "low"])
    assert skipped["findings"] == []
    assert [%{"id" => id, "reason" => "inline"}] = skipped["suppressed"]
    assert id == item["id"]
    assert run_scan(ctx, "json", flags ++ ["--skip"])["total_findings"] == 0
  end

  test "a check can grade one mode and still report the shared evidence", ctx do
    preview = Path.join(Path.dirname(ctx.app), "preview")
    File.mkdir_p!(Path.join(preview, "lib"))
    File.cp!(Path.join(ctx.app, "mix.exs"), Path.join(preview, "mix.exs"))

    File.write!(Path.join(preview, "lib/preview_controller.ex"), """
    defmodule Example.PreviewController do
      use ExampleWeb, :controller
      def show(_conn, input), do: Choice.pick(:preview, input["title"])
    end
    """)

    flags = ["--only", "Misc.ChoiceProbe", "--no-router", "--exit", "high"]
    report = run_scan(%{ctx | app: preview}, "json-v2", flags)
    assert report["status"] == "complete"
    assert [item] = report["findings"]
    assert item["confidence"] == "medium"
    assert item["evidence"]["basis"] == "request_path"
    assert [_] = item["evidence"]["paths"]
  end

  test "a second render rule receives source and template inputs", ctx do
    report = run_scan(ctx, "json", ["--only", "XSS.PreviewProbe"])
    entries = report["findings"] |> Map.values() |> List.flatten()
    files = Enum.map(entries, &Path.basename(&1["file"]))
    assert Enum.sort(files) == ~w(a.html.heex b.html.eex page_controller.ex)
  end

  test "the registry selects all three additions with complete SARIF metadata", ctx do
    names = Enum.map(@probes, fn {group, check, _} -> group <> "." <> check end)
    flags = ["--only", Enum.join(names, ",")]
    [run] = run_scan(ctx, "sarif", flags)["runs"]
    rules = run["tool"]["driver"]["rules"]

    for name <- names do
      assert [rule] = Enum.filter(rules, &(&1["name"] == name))
      assert rule["help"]["text"] != ""
    end

    assert Enum.frequencies_by(run["results"], & &1["ruleId"]) ==
             %{"SBLW991" => 1, "SBLW992" => 3, "SBLW993" => 1}

    for item <- run["results"] do
      assert is_binary(item["partialFingerprints"]["primaryLocationLineHash"])
    end

    ignored = run_scan(ctx, "json", flags ++ ["--ignore", "XSS,Config.PipelineProbe"])
    assert ignored["total_findings"] == 1
  end

  @tag timeout: 120_000
  test "the comparison driver detects added probes and separates incomplete or missing reports",
       ctx do
    comparison = fn root, reference, extra ->
      args = [
        "-pa",
        Path.join(@checkout, "_build/prod/lib/*/ebin"),
        Path.join(@checkout, "tools/compatibility/compare.exs"),
        "--reference",
        reference,
        "--candidate",
        ctx.executable,
        "--fail-on-change"
      ]

      {output, status} = System.cmd("elixir", args ++ extra ++ [root])
      [project] = Jason.decode!(output)["projects"]
      {status, project}
    end

    base = Path.join(@checkout, "sobelow")
    assert {0, %{"changed" => false}} = comparison.(ctx.app, base, ["--only", "SQL.Query"])
    assert {1, %{"status" => "complete", "changed" => true}} = comparison.(ctx.app, base, [])

    broken = Path.join(Path.dirname(ctx.app), "broken")
    File.cp_r!(ctx.app, broken)
    File.write!(Path.join(broken, "lib/broken.ex"), "def invalid(")

    assert {2, %{"status" => "partial", "reference_coverage" => %{"status" => "partial"}}} =
             comparison.(broken, base, ["--strict"])

    for unavailable <- [System.find_executable("false"), Path.join(ctx.app, "mix.exs")] do
      assert {2, %{"status" => "unavailable", "candidate_status" => "complete"}} =
               comparison.(ctx.app, unavailable, [])
    end
  end

  test "a separately compiled package produces the same findings without scanner edits", ctx do
    # Use the unmodified scanner as a path dependency of the operator's package.
    project = Path.join(Path.dirname(ctx.app), "operator")
    package = Path.join(project, "examples/rule_pack")
    File.mkdir_p!(Path.dirname(package))

    for file <- ~w(lib mix.exs mix.lock) do
      File.cp_r!(Path.join(@checkout, file), Path.join(project, file))
    end

    File.cp_r!(Path.join(@checkout, "examples/rule_pack"), package)
    File.cp!(Path.join(project, "mix.lock"), Path.join(package, "mix.lock"))
    executable = build(package, "example_pack")

    names = Enum.map_join(@probes, ",", fn {group, check, _} -> group <> "." <> check end)
    flags = ["--only", names, "--exit", "high"]
    registered = run_scan(ctx, "json-v2", flags, 1)
    {output, 1} = System.cmd(executable, [ctx.app])
    packaged = Jason.decode!(output)
    assert packaged["status"] == registered["status"]
    assert packaged["policy"] == registered["policy"]
    assert packaged["coverage"] == registered["coverage"]

    comparison = fn report ->
      report["findings"]
      |> Enum.map(fn item -> Map.take(item, ~w(location confidence call)) end)
      |> Enum.sort()
    end

    assert length(packaged["findings"]) == 5
    assert comparison.(packaged) == comparison.(registered)

    assert Enum.sort(packaged["rules"]) ==
             ~w(ExamplePack/dynamic-choice ExamplePack/dynamic-preview ExamplePack/review-pipeline)

    choice = fn report, id ->
      item = Enum.find(report["findings"], &(&1["rule_id"] == id))
      item["evidence"]
    end

    assert choice.(packaged, "ExamplePack/dynamic-choice") == choice.(registered, "SBLW991")
  end

  test "a router rule is excluded when no router was discovered", ctx do
    root = Path.join(@checkout, "test/fixtures/apps/no_router")
    report = run_scan(%{ctx | app: root}, "json-v2", ["--no-router"])
    refute "SBLW993" in report["rules"]
    assert report["status"] == "complete"
  end
end
