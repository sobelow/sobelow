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
        opening = ~r/\{:#{group},\s*\[/
        assert length(Regex.scan(opening, source)) == 1

        Regex.replace(opening, source, fn prefix ->
          prefix <> "\n       {:#{check}, #{input}},"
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

  defp run_scan(ctx, engine, format, extra, code \\ 0) do
    select = if engine, do: ["--engine", engine], else: []
    args = select ++ ["--private", "--no-config", "--root", ctx.app, "--format", format]
    {output, actual} = System.cmd(ctx.executable, args ++ extra)
    assert actual == code, output
    Jason.decode!(output)
  end

  # Optional independent control. The archive and patch are built outside
  # ExUnit so the normal CI run never needs git history or another build.
  if System.argv() != [] do
    test "the same probe on the frozen scanner needs a separate flow index entry", ctx do
      ["--compare", registered, indexed] = System.argv()
      flags = ["--only", "Misc.ChoiceProbe"]

      [without_index, with_index, candidate] =
        for {file, engine} <- [{registered, nil}, {indexed, nil}, {ctx.executable, "next"}] do
          scanner = %{ctx | executable: Path.expand(file)}
          report = run_scan(scanner, engine, "sarif", flags ++ ["--exit", "high"], 1)
          [%{"results" => [item]}] = report["runs"]
          assert item["ruleId"] == "SBLW991"
          assert run_scan(scanner, engine, "json", flags ++ ["--skip"])["total_findings"] == 0
          item
        end

      assert [_] = candidate["codeFlows"]
      assert candidate == with_index
      assert without_index == Map.delete(with_index, "codeFlows")
    end
  end

  test "a new function rule inherits effective arguments, helper evidence and CI policy", ctx do
    flags = ["--only", "Misc.ChoiceProbe"]
    report = run_scan(ctx, "next", "json-v2", flags ++ ["--exit", "high"], 1)
    assert report["status"] == "complete"
    assert [item] = report["findings"]
    assert item["rule_id"] == "SBLW991"
    assert item["call"]["kind"] == "pipe"
    assert item["call"]["arity"] == 2
    assert item["evidence"]["argument"] == 1
    assert item["evidence"]["basis"] == "request_path"
    assert [_] = item["evidence"]["paths"]
    assert item["confidence"] == "high"

    skipped = run_scan(ctx, "next", "json-v2", flags ++ ["--skip", "--exit", "low"])
    assert skipped["findings"] == []
    assert [%{"id" => id, "reason" => "inline"}] = skipped["suppressed"]
    assert id == item["id"]
    assert run_scan(ctx, "legacy", "json", flags ++ ["--skip"])["total_findings"] == 0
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
    report = run_scan(%{ctx | app: preview}, "next", "json-v2", flags)
    assert report["status"] == "complete"
    assert [item] = report["findings"]
    assert item["confidence"] == "medium"
    assert item["evidence"]["basis"] == "request_path"
    assert [_] = item["evidence"]["paths"]
  end

  for engine <- ["legacy", "next"] do
    @engine engine
    test "#{engine} gives a second render rule source and template inputs", ctx do
      report = run_scan(ctx, @engine, "json", ["--only", "XSS.PreviewProbe"])
      entries = report["findings"] |> Map.values() |> List.flatten()
      files = Enum.map(entries, &Path.basename(&1["file"]))
      assert Enum.sort(files) == ~w(a.html.heex b.html.eex page_controller.ex)
    end

    test "#{engine} selects all three additions with complete SARIF metadata", ctx do
      names = Enum.map(@probes, fn {group, check, _} -> group <> "." <> check end)
      flags = ["--only", Enum.join(names, ",")]
      [run] = run_scan(ctx, @engine, "sarif", flags)["runs"]
      rules = run["tool"]["driver"]["rules"]

      for name <- names do
        assert [rule] = Enum.filter(rules, &(&1["name"] == name))
        help = rule["help"]["text"]
        assert is_binary(help) and String.trim(help) != ""
      end

      assert Enum.frequencies_by(run["results"], & &1["ruleId"]) ==
               %{"SBLW991" => 1, "SBLW992" => 3, "SBLW993" => 1}

      for item <- run["results"] do
        assert is_binary(item["partialFingerprints"]["primaryLocationLineHash"])
      end

      ignored = run_scan(ctx, @engine, "json", flags ++ ["--ignore", "XSS,Config.PipelineProbe"])
      assert ignored["total_findings"] == 1

      assert [%{"type" => "Misc.ChoiceProbe:" <> _}] =
               ignored["findings"] |> Map.values() |> List.flatten()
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
    registered = run_scan(ctx, "next", "json-v2", flags, 1)
    {output, 1} = System.cmd(executable, [ctx.app])
    packaged = Jason.decode!(output)
    assert packaged["status"] == registered["status"]
    assert packaged["policy"] == registered["policy"]
    assert packaged["coverage"] == registered["coverage"]

    ids = %{
      "SBLW991" => "ExamplePack/dynamic-choice",
      "SBLW992" => "ExamplePack/dynamic-preview",
      "SBLW993" => "ExamplePack/review-pipeline"
    }

    mapped =
      for item <- registered["findings"] do
        Map.update!(item, "rule_id", &Map.fetch!(ids, &1))
      end

    comparison = fn findings ->
      findings
      |> Enum.map(&Map.take(&1, ~w(rule_id location confidence call)))
      |> Enum.sort()
    end

    assert length(packaged["findings"]) == 5
    assert comparison.(packaged["findings"]) == comparison.(mapped)
    assert Enum.sort(packaged["rules"]) == Enum.sort(Map.values(ids))

    choice = fn findings ->
      assert [item] = Enum.filter(findings, &(&1["rule_id"] == ids["SBLW991"]))
      assert is_map(item["evidence"])

      item["evidence"]
    end

    assert choice.(packaged["findings"]) == choice.(mapped)
  end

  test "a router rule is excluded when no router was discovered", ctx do
    root = Path.join(@checkout, "test/fixtures/apps/no_router")
    report = run_scan(%{ctx | app: root}, "next", "json-v2", ["--no-router"])
    refute "SBLW993" in report["rules"]
    assert report["status"] == "complete"
  end
end
