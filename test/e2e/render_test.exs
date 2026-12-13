defmodule Sobelow.RenderTest do
  use Sobelow.ScanCase, async: false

  import ExUnit.CaptureIO
  alias Sobelow.Report

  @args ~w(--engine next --no-config --root test/fixtures/apps/basic)

  test "a single report supports all existing formats and preserves paths and identities" do
    root = fixture_path("basic")
    {:ok, report} = Sobelow.scan(root: root)

    for format <- ~w(json sarif compact flycheck github quiet txt) do
      {old, _} = scan_io("basic", format: format, verbose: true)

      new =
        Report.render(report, format,
          verbose: true,
          github_workspace: System.get_env("GITHUB_WORKSPACE") || File.cwd!()
        )

      case format do
        type when type in ["compact", "flycheck"] -> assert sorted(old) == sorted(new)
        type when type in ["json", "sarif"] -> assert Jason.decode!(old) == Jason.decode!(new)
        _ -> assert String.trim_trailing(old) == String.trim_trailing(new)
      end

      assert Report.render(report, format) == Report.render(report, format)
    end

    assert_raise ArgumentError, fn -> Report.render(report, "unknown") end
    assert {:ok, empty} = Sobelow.scan(root: fixture_path("no_router"), router: :none)

    for format <- ~w(quiet flycheck compact txt github),
        do: assert(is_nil(Report.render(empty, format)))
  end

  defp sorted(text), do: text |> String.split("\n", trim: true) |> Enum.sort()

  test "the CLI opt-in preserves application state and writes only on explicit request", %{
    test: name
  } do
    before = Application.get_all_env(:sobelow) |> Map.new()

    stderr =
      capture_io(:stderr, fn ->
        quiet = capture_io(fn -> Mix.Tasks.Sobelow.run(@args ++ ~w(--summary --format quiet)) end)
        assert quiet =~ "10 findings"
      end)

    assert stderr =~ "Scan summary (complete)"

    assert capture_io(fn -> Mix.Tasks.Sobelow.run(@args ++ ~w(--version)) end) =~
             Mix.Project.config()[:version]

    assert capture_io(fn -> Mix.Tasks.Sobelow.run(@args ++ ~w(-d SQL.Query)) end) =~
             Sobelow.SQL.Query.details()

    assert capture_io(fn -> Mix.Tasks.Sobelow.run(@args ++ ~w(--all-details)) end) =~
             Sobelow.XSS.Raw.details()

    file = temp_fixture_file("basic", "#{name}.json", "")
    assert capture_io(fn -> Mix.Tasks.Sobelow.run(@args ++ ["--out", file]) end) == ""
    assert Jason.decode!(File.read!(file))["total_findings"] == 10
    assert Map.new(Application.get_all_env(:sobelow)) == before
  end

  test "CLI reports partial coverage without dropping findings" do
    temp_fixture_file("basic", "lib/invalid.ex", "def invalid(")

    stderr =
      capture_io(:stderr, fn ->
        sarif = capture_io(fn -> Mix.Tasks.Sobelow.run(@args ++ ~w(--format sarif)) end)
        [run] = Jason.decode!(sarif)["runs"]

        assert [%{"executionSuccessful" => false, "toolExecutionNotifications" => [_]}] =
                 run["invocations"]

        assert run["results"] != []
      end)

    assert stderr =~ "invalid.ex"
    assert stderr =~ "partial"
  end

  test "next rejects invalid requests and legacy write actions without side effects" do
    for {args, error} <- [
          {["--mark-skip-all"], ~r/legacy/},
          {["--clear-skip"], ~r/legacy/},
          {["--save-config"], ~r/legacy/},
          {["--out", fixture_path("basic")], ~r/Could not write/},
          {["--ignore", "Unexpected"], ~r/Invalid scan option/}
        ] do
      assert_raise Mix.Error, error, fn -> Mix.Tasks.Sobelow.run(@args ++ args) end
    end

    assert_raise Mix.Error, ~r/Invalid --engine/, fn ->
      Mix.Tasks.Sobelow.run(~w(--engine typo))
    end
  end

  test "a project cannot opt itself into the experiment or choose a next output destination" do
    temp_fixture_file("basic", ".sobelow-conf", ~s([engine: "next", out: "unwanted.json"]))

    assert capture_io(:stderr, fn ->
             assert_raise Mix.Error, ~r/explicit --out/, fn ->
               Mix.Tasks.Sobelow.run(["--root", fixture_path("basic"), "--engine", "next"])
             end
           end) =~ "Ignoring `engine`"
  end
end
