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

  defp cli(root, engine, args) do
    capture_io(fn ->
      Mix.Tasks.Sobelow.run(["--private", "--engine", engine, "--root", root] ++ args)
    end)
  end

  @tag :windows
  test "the default is the isolated next engine for Mix and escript callers", %{root: root} do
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
    with_router = cli(root, "next", ~w(--format json --only Config.CSRF))
    assert Jason.decode!(with_router)["total_findings"] == 1
  end

  test "only explicit operator flags change ETF budgets", %{root: root, config: path} do
    File.write!(path, "[etf_depth: 1, etf_evaluations: 1]")

    warnings =
      capture_io(:stderr, fn ->
        auto = cli(root, "next", ~w(--format json-v2)) |> Jason.decode!()
        refute Map.has_key?(auto["inputs"], "etf_limits")
      end)

    assert warnings =~ "Ignoring `etf_depth`"
    assert warnings =~ "Ignoring `etf_evaluations`"

    args = ~w(--format json-v2 --no-config --etf-depth 8 --etf-evaluations 320)
    explicit = cli(root, "next", args) |> Jason.decode!()
    assert %{"etf_depth" => 8, "etf_evaluations" => 320} = explicit["inputs"]["etf_limits"]

    assert_raise Mix.Error, ~r/Invalid scan option etf_depth/, fn ->
      cli(root, "next", ~w(--no-config --etf-depth 33))
    end

    assert_raise Mix.Error, ~r/Use --engine next/, fn ->
      cli(root, "legacy", ~w(--no-config --etf-depth 6))
    end
  end

  @tag :windows
  test "each engine reads the other's skip file, including legacy append mode",
       %{root: root, skips: path} do
    args = ~w(--no-config --format json)
    initial = "# retained\nold-fingerprint\n"
    File.write!(path, initial)
    assert cli(root, "legacy", args ++ ["--mark-skip-all"]) |> Jason.decode!() |> findings() != []
    saved = File.read!(path)
    assert cli(root, "next", args ++ ["--skip"]) |> Jason.decode!() |> findings() == []

    File.write!(path, initial)
    cli(root, "next", args ++ ["--mark-skip-all"])
    assert File.read!(path) == saved
    cli(root, "next", args ++ ["--mark-skip-all"])
    assert File.read!(path) == saved
    assert cli(root, "legacy", args ++ ["--skip"]) |> Jason.decode!() |> findings() == []

    File.write!(path, initial)
    cli(root, "next", args ++ ["--mark-skip-all", "--legacy-skips"])
    assert String.starts_with?(File.read!(path), initial <> "\n")
    assert cli(root, "legacy", args ++ ["--skip"]) |> Jason.decode!() |> findings() == []
    assert cli(root, "next", ["--clear-skip"]) == ""
    assert cli(root, "next", ["--clear-skip"]) == ""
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
    printed = cli(root, "next", args) |> Jason.decode!() |> findings()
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
        assert cli(root, "next", args ++ ["--out", output]) =~ "Updated .sobelow-conf"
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
    assert cli(root, "next", []) |> Jason.decode!() |> finding_modules() == ["SQL.Query"]
    assert Application.get_all_env(:sobelow) |> Map.new() == before
    refute File.exists?(output)
  end

  test "diff compares exactly the selected engine output without launching the target",
       %{root: root} do
    target = Path.join(root, "before.json")
    args = ~w(--format json --only SQL)
    report = cli(root, "next", args)
    File.write!(target, report)
    assert cli(root, "next", args ++ ["--diff", target]) == ""
    File.write!(target, Jason.encode!(Jason.decode!(report)))
    assert cli(root, "next", args ++ ["--diff", target]) == ""
    File.write!(target, "old\n")
    assert cli(root, "next", args ++ ["--diff=" <> target]) =~ "old"
    assert File.read!(target) == "old\n"
    File.rm!(target)

    assert_raise Mix.Error, ~r/Could not compare/, fn ->
      cli(root, "next", args ++ ["--diff", target])
    end
  end

  @tag :windows
  test "conflicting actions cannot edit or overwrite review files",
       %{root: root, config: config, skips: skips} do
    File.write!(config, "[private: true]")
    File.write!(skips, "keep\n")
    alias_path = Path.join(root, "linked")
    File.ln_s!(skips, alias_path)

    single_action = ~r/Choose a single action/
    single_project = ~r/Edit \.sobelow-skips one project at a time/
    reserved = ~r/Reserve \.sobelow-conf and \.sobelow-skips/

    for {args, message} <- [
          {~w(--clear-skip --mark-skip-all), single_action},
          {~w(--clear-skip --workspace), single_project},
          {~w(--mark-skip-all --baseline review.json), single_project},
          {~w(--mark-skip-all --write-baseline review.json), single_action},
          {~w(--save-config --diff previous), single_action},
          {~w(--diff previous --out result.json), ~r/Choose either --diff or --out/},
          {~w(--write-baseline .sobelow-skips --baseline-owner team --baseline-reason check),
           reserved},
          {["--out", config], reserved},
          {["--out", alias_path], reserved},
          {["--out", skips], reserved}
        ] do
      assert_raise Mix.Error, message, fn -> cli(root, "next", args) end
    end

    assert File.read!(config) == "[private: true]"
    assert File.read!(skips) == "keep\n"
    refute File.exists?(Path.join(root, "review.json"))
  end

  @tag :windows
  test "a new baseline cannot be replaced through a dangling report link", %{root: root} do
    path = Path.join(root, "pending.json")
    link = Path.join(root, "output.json")
    target = if match?({:win32, _}, :os.type()), do: path, else: "pending.json"
    File.ln_s!(target, link)
    create = ~w(--write-baseline pending.json --baseline-owner team --baseline-reason keep)

    assert_raise Mix.Error, ~r/different paths/, fn ->
      cli(root, "next", create ++ ["--out", link])
    end

    # Windows may only expose the link after the new baseline exists.
    if File.exists?(path) do
      assert match?({:win32, _}, :os.type())
      assert {:ok, report} = Sobelow.scan(root: root, baseline: "pending.json")
      assert report.findings == []
      assert report.baseline.matched != []
    end
  end

  @tag :windows
  test "new destinations follow the platform's case convention", %{root: root} do
    left = Path.join(root, "new.json")
    right = Path.join(root, "NEW.json")
    assert Sobelow.SafeWrite.same_file?(left, right) == match?({:win32, _}, :os.type())
  end

  @tag :windows
  test "a baseline cannot also be the report through an alias",
       %{root: root, tmp_dir: dir} do
    alias_dir = Path.join(dir, "alias")
    File.ln_s!(root, alias_dir)
    path = Path.join(root, "review.json")
    link = Path.join(root, "out.json")
    create = ~w(--write-baseline review.json --baseline-owner owner --baseline-reason checked)

    assert_raise Mix.Error, ~r/different paths/, fn ->
      cli(root, "next", create ++ ["--out", Path.join(alias_dir, "review.json")])
    end

    refute File.exists?(path)
    cli(root, "next", create)
    bytes = File.read!(path)
    File.ln_s!(path, link)

    assert_raise Mix.Error, ~r/different paths/, fn ->
      cli(root, "next", ["--baseline", "review.json", "--out", link])
    end

    assert File.read!(path) == bytes
  end

  @tag :windows
  test "a baseline cannot also be the report through a hard link", %{root: root} do
    path = Path.join(root, "review.json")
    hard = Path.join(root, "another.json")
    cli(root, "next", ~w(--write-baseline review.json --baseline-owner o --baseline-reason r))
    bytes = File.read!(path)
    File.ln!(path, hard)

    expected = if File.stat!(hard).inode == 0, do: ~r/hard links/, else: ~r/different paths/

    assert_raise Mix.Error, expected, fn ->
      cli(root, "next", ["--baseline", "review.json", "--out", hard])
    end

    assert File.read!(hard) == bytes
    assert File.read!(path) == bytes
  end

  test "config saves validate the next scan before writing", %{root: root, config: path} do
    for {options, message} <- [
          {~w(--ignore SQL,Misspelled), ~r/Invalid --ignore module: Misspelled/},
          {~w(--only SQL --ignore SQL), ~r/no active checks/}
        ] do
      assert_raise Mix.Error, message, fn ->
        cli(root, "next", ["--save-config" | options])
      end

      refute File.exists?(path)
    end

    # Persisted historical aliases are still accepted in an ignore list.
    cli(root, "next", ~w(--ignore Misc.FilePath,Vuln.Plug --save-config))
    assert cli(root, "next", ~w(--format json)) |> Jason.decode!() |> findings() != []
  end

  test "a config saved by the fallback and check help work on both engines",
       %{root: root, config: path} do
    assert cli(root, "legacy", ~w(--save-config --only SQL --format json)) =~ "Updated"
    assert cli(root, "legacy", []) |> Jason.decode!() == cli(root, "next", []) |> Jason.decode!()
    assert cli(root, "next", []) |> Jason.decode!() |> finding_modules() == ["SQL.Query"]
    help = cli(root, "legacy", ~w(--details SQL.Query))
    assert help != ""
    assert cli(root, "next", ~w(--details SQL.Query)) == help
    saved = File.read!(path)
    File.rm!(path)
    capture_io(fn -> Sobelow.save_config(path) end)
    assert File.read!(path) == saved
  end

  test "broken settings give a controlled error and can be bypassed explicitly",
       %{root: root, config: path} do
    assert_raise Mix.Error, ~r/Could not read/, fn -> Mix.Tasks.Sobelow.config_settings(path) end
    File.mkdir!(path)
    assert_raise Mix.Error, ~r/Could not read/, fn -> cli(root, "next", []) end
    File.rmdir!(path)
    File.write!(path, "[only:")
    assert_raise Mix.Error, ~r/Could not read/, fn -> cli(root, "next", []) end
    assert cli(root, "next", ~w(--no-config --format json)) |> Jason.decode!() |> findings() != []
    assert File.read!(path) == "[only:"
  end

  test "marking an empty display preserves existing skips and a failed clear releases the lock",
       %{root: root, skips: path} do
    cli(root, "next", ~w(--format json --mark-skip-all))
    saved = File.read!(path)
    result = cli(root, "next", ~w(--format json --mark-skip-all --skip))
    assert Jason.decode!(result)["total_findings"] == 0
    assert File.read!(path) == saved

    File.rm!(path)
    File.mkdir!(path)
    assert_raise Mix.Error, ~r/Could not clear/, fn -> cli(root, "next", ["--clear-skip"]) end
    assert File.dir?(path)
    refute File.exists?(path <> ".sobelow-lock")
  end

  test "a plain text comparison uses the chosen format and accepts paths containing spaces",
       %{root: root} do
    args = ~w(--format compact --only SQL)
    path = Path.join(root, "previous run")
    File.write!(path, cli(root, "next", args))
    assert cli(root, "next", args ++ ["--diff", path]) == ""
    assert Mix.Tasks.Sobelow.diff_args(["--diff", path | args]) == {path, args}
  end
end
