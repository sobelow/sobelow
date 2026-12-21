defmodule Sobelow.CutoverTest do
  use Sobelow.ScanCase, async: false
  import ExUnit.CaptureIO

  @moduletag :tmp_dir

  setup %{tmp_dir: dir} do
    root = Path.join(dir, "app [one]")
    File.cp_r!(fixture_path("basic"), root)

    {:ok,
     root: root,
     skips: Path.join(root, ".sobelow-skips"),
     config: Path.join(root, ".sobelow-conf")}
  end

  defp cli(root, args) do
    capture_io(fn ->
      Mix.Tasks.Sobelow.run(["--root", root] ++ args)
    end)
  end

  test "both entry points accept the explicit next compatibility spelling", %{root: root} do
    before = Map.new(Application.get_all_env(:sobelow))

    for format <- ~w(json json-v2 sarif github quiet compact flycheck txt) do
      argv = ["--private", "--root", root, "--format", format]
      expected = capture_io(fn -> Mix.Tasks.Sobelow.run(["--engine", "next" | argv]) end)
      assert capture_io(fn -> Mix.Tasks.Sobelow.run(argv) end) == expected
      assert capture_io(fn -> Mix.Tasks.Sobelow.main(argv) end) == expected
    end

    assert Map.new(Application.get_all_env(:sobelow)) == before
  end

  test "project configuration cannot opt out of the default or trigger file changes",
       %{root: root, config: path, skips: skips} do
    File.write!(path, ~s([engine: "legacy", version: true, clear_skip: true, only: ["SQL"]]))
    File.write!(skips, "retained")

    warnings =
      capture_io(:stderr, fn ->
        output =
          capture_io(fn -> Mix.Tasks.Sobelow.run(["--root", root, "--format", "json-v2"]) end)

        assert [%{"rule_id" => id}] = Jason.decode!(output)["findings"]
        assert id == Sobelow.SQL.Query.id()
      end)

    assert warnings =~ "Ignoring `engine`"
    assert warnings =~ "Ignoring `version`"
    assert warnings =~ "Ignoring `clear_skip`"
    assert File.read!(skips) == "retained"
  end

  test "an empty configured router still enables automatic discovery", %{root: root, config: path} do
    File.write!(path, ~s([router: ""]))
    with_router = cli(root, ~w(--format json --only Config.CSRF))
    assert Jason.decode!(with_router)["total_findings"] == 1
  end

  test "only explicit operator flags change ETF budgets", %{root: root, config: path} do
    File.write!(path, "[etf_depth: 1, etf_evaluations: 1]")

    warnings =
      capture_io(:stderr, fn ->
        auto = cli(root, ~w(--format json-v2)) |> Jason.decode!()
        refute Map.has_key?(auto["inputs"], "etf_limits")
      end)

    assert warnings =~ "Ignoring `etf_depth`"
    assert warnings =~ "Ignoring `etf_evaluations`"

    args = ~w(--format json-v2 --no-config --etf-depth 8 --etf-evaluations 320)
    explicit = cli(root, args) |> Jason.decode!()
    assert %{"etf_depth" => 8, "etf_evaluations" => 320} = explicit["inputs"]["etf_limits"]

    assert_raise Mix.Error, ~r/Invalid scan option etf_depth/, fn ->
      cli(root, ~w(--no-config --etf-depth 33))
    end

    assert_raise Mix.Error, ~r/legacy engine has been removed/, fn ->
      cli(root, ~w(--engine legacy --no-config --etf-depth 6))
    end
  end

  test "sorted and append-only skip files suppress every marked finding",
       %{root: root, skips: path} do
    args = ~w(--no-config --format json)
    initial = "# retained\nold-fingerprint\n"
    File.write!(path, initial)
    assert cli(root, args ++ ["--mark-skip-all"]) |> Jason.decode!() |> findings() != []
    saved = File.read!(path)
    assert cli(root, args ++ ["--skip"]) |> Jason.decode!() |> findings() == []

    cli(root, args ++ ["--mark-skip-all"])
    assert File.read!(path) == saved

    File.write!(path, initial)
    cli(root, args ++ ["--mark-skip-all", "--legacy-skips"])
    assert String.starts_with?(File.read!(path), initial <> "\n")
    assert cli(root, args ++ ["--skip"]) |> Jason.decode!() |> findings() == []
    assert cli(root, ["--clear-skip"]) == ""
    assert cli(root, ["--clear-skip"]) == ""
    refute File.exists?(path)
  end

  test "only visible results are marked and both historical hashes still suppress them",
       %{root: root, skips: path} do
    {:ok, report} = Sobelow.scan(root: root)
    high = Enum.filter(report.findings, &(&1.confidence == :high))
    assert high != [] and length(high) < length(report.findings)
    [first | _] = high
    File.write!(path, first.legacy_fingerprint <> "\n")

    args = ~w(--skip --mark-skip-all --threshold high --format json)
    printed = cli(root, args) |> Jason.decode!() |> findings()
    assert length(printed) == length(high) - 1
    {:ok, skipped} = Sobelow.scan(root: root, skip: true)
    assert skipped.findings == report.findings -- high
    assert Enum.count(skipped.suppressed, &(&1.reason == :legacy_fingerprint)) == 1
    assert Enum.count(skipped.suppressed, &(&1.reason == :fingerprint)) == length(printed)
  end

  test "saving local settings is portable, independent of global settings and CLI-only actions",
       %{root: root, config: path} do
    before = Application.get_all_env(:sobelow) |> Map.new()

    args =
      ~w(--save-config --no-router --only SQL --ignore-files lib/ignored.ex --threshold medium)

    output = Path.join(root, "report.json")

    stderr =
      capture_io(:stderr, fn ->
        assert cli(root, args ++ ["--out", output]) =~ "Updated .sobelow-conf"
      end)

    assert stderr =~ "--out"
    {:ok, saved} = Mix.Tasks.Sobelow.read_config_file(path)
    assert saved[:only] == ["SQL"]
    assert saved[:router] == :none
    assert saved[:ignore_files] == ["lib/ignored.ex"]
    assert saved[:threshold] == :medium
    assert saved[:out] == nil
    refute Keyword.has_key?(saved, :engine)
    refute Keyword.has_key?(saved, :save_config)
    assert cli(root, []) |> Jason.decode!() |> finding_modules() == ["SQL.Query"]
    assert Application.get_all_env(:sobelow) |> Map.new() == before
    refute File.exists?(output)
  end

  test "diff compares exactly the current report without launching the target",
       %{root: root} do
    target = Path.join(root, "before.json")
    args = ~w(--format json --only SQL)
    report = cli(root, args)
    File.write!(target, report)
    assert cli(root, args ++ ["--diff", target]) == ""
    File.write!(target, Jason.encode!(Jason.decode!(report)))
    assert cli(root, args ++ ["--diff", target]) == ""
    File.write!(target, "old\n")
    assert cli(root, args ++ ["--diff=" <> target]) =~ "old"
    assert File.read!(target) == "old\n"
    File.rm!(target)

    assert_raise Mix.Error, ~r/Could not compare/, fn ->
      cli(root, args ++ ["--diff", target])
    end
  end

  test "conflicting actions cannot edit or overwrite review files",
       %{root: root, config: config, skips: skips} do
    File.write!(config, "[private: true]")
    File.write!(skips, "keep\n")
    alias_path = Path.join(root, "linked")
    File.ln_s!(skips, alias_path)

    for args <- [
          ~w(--clear-skip --mark-skip-all),
          ~w(--clear-skip --workspace),
          ~w(--mark-skip-all --baseline review.json),
          ~w(--mark-skip-all --write-baseline review.json),
          ~w(--save-config --diff previous),
          ~w(--diff previous --out result.json),
          ~w(--write-baseline .sobelow-skips --baseline-owner team --baseline-reason check),
          ["--out", config],
          ["--out", alias_path],
          ["--out", skips]
        ] do
      assert_raise Mix.Error, fn -> cli(root, args) end
    end

    assert File.read!(config) == "[private: true]"
    assert File.read!(skips) == "keep\n"
    refute File.exists?(Path.join(root, "review.json"))
  end

  test "a baseline cannot also be the report through an alias",
       %{root: root, tmp_dir: dir} do
    alias_dir = Path.join(dir, "alias")
    File.ln_s!(root, alias_dir)
    path = Path.join(root, "review.json")
    link = Path.join(root, "out.json")
    File.ln_s!("review.json", link)
    create = ~w(--write-baseline review.json --baseline-owner owner --baseline-reason checked)

    for out <- [link, Path.join(alias_dir, "review.json")] do
      assert_raise Mix.Error, ~r/different paths/, fn ->
        cli(root, create ++ ["--out", out])
      end
    end

    refute File.exists?(path)
    cli(root, create)
    bytes = File.read!(path)
    hard = Path.join(root, "another.json")
    File.ln!(path, hard)

    for out <- [hard, link] do
      assert_raise Mix.Error, ~r/different paths/, fn ->
        cli(root, ["--baseline", "review.json", "--out", out])
      end
    end

    assert File.read!(path) == bytes
  end

  test "config saves validate the next scan before writing", %{root: root, config: path} do
    for {options, message} <- [
          {~w(--ignore SQL,Misspelled), ~r/Invalid --ignore module: Misspelled/},
          {~w(--only SQL --ignore SQL), ~r/no active checks/}
        ] do
      assert_raise Mix.Error, message, fn ->
        cli(root, ["--save-config" | options])
      end

      refute File.exists?(path)
    end

    # Persisted historical aliases are still accepted in an ignore list.
    cli(root, ~w(--ignore Misc.FilePath,Vuln.Plug --save-config))
    assert cli(root, ~w(--format json)) |> Jason.decode!() |> findings() != []
  end

  test "historical config values and help work without an engine option",
       %{root: root, config: path} do
    File.write!(path, ~s([private: true, legacy_skips: true, only: ["SQL"], format: "json"]))
    assert cli(root, []) |> Jason.decode!() |> finding_modules() == ["SQL.Query"]

    assert cli(root, ~w(--details SQL.Query)) |> Jason.decode!() |> Map.fetch!("details") ==
             Sobelow.SQL.Query.details()

    assert cli(root, ~w(--format txt --details SQL.Query)) =~ Sobelow.SQL.Query.details()
  end

  test "a rollback invocation fails before any action, even if a later option selects next",
       %{root: root, config: path, skips: skips} do
    File.write!(skips, "preserve\n")

    for flags <- [
          ~w(--engine legacy),
          ~w(--engine=LEGACY --engine next),
          ~w(--engine next --engine legacy)
        ] do
      for action <- [~w(--save-config), ~w(--clear-skip), ~w(--mark-skip-all), ~w(--version)] do
        assert_raise Mix.Error, ~r/legacy engine has been removed/, fn ->
          cli(root, flags ++ action)
        end

        refute File.exists?(path)
        assert File.read!(skips) == "preserve\n"
      end
    end
  end

  test "broken settings give a controlled error and can be bypassed explicitly",
       %{root: root, config: path} do
    assert_raise Mix.Error, ~r/Could not read/, fn -> Mix.Tasks.Sobelow.config_settings(path) end
    File.mkdir!(path)
    assert_raise Mix.Error, ~r/Could not read/, fn -> cli(root, []) end
    File.rmdir!(path)
    File.write!(path, "[only:")
    assert_raise Mix.Error, ~r/Could not read/, fn -> cli(root, []) end
    assert cli(root, ~w(--no-config --format json)) |> Jason.decode!() |> findings() != []
    assert File.read!(path) == "[only:"
  end

  test "marking an empty display preserves existing skips and a failed clear releases the lock",
       %{root: root, skips: path} do
    cli(root, ~w(--format json --mark-skip-all))
    saved = File.read!(path)
    result = cli(root, ~w(--format json --mark-skip-all --skip))
    assert Jason.decode!(result)["total_findings"] == 0
    assert File.read!(path) == saved

    File.rm!(path)
    File.mkdir!(path)
    assert_raise Mix.Error, ~r/Could not clear/, fn -> cli(root, ["--clear-skip"]) end
    assert File.dir?(path)
    refute File.exists?(path <> ".sobelow-lock")
  end

  test "a plain text comparison uses the chosen format and accepts paths containing spaces",
       %{root: root} do
    args = ~w(--format compact --only SQL)
    path = Path.join(root, "previous run")
    File.write!(path, cli(root, args))
    assert cli(root, args ++ ["--diff", path]) == ""
    assert cli(root, ["--diff=" <> path | args]) == ""
  end
end
