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
      assert_raise Mix.Error, fn -> cli(root, "next", args) end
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
        cli(root, "next", create ++ ["--out", out])
      end
    end

    refute File.exists?(path)
    cli(root, "next", create)
    bytes = File.read!(path)
    hard = Path.join(root, "another.json")
    File.ln!(path, hard)

    for out <- [hard, link] do
      assert_raise Mix.Error, ~r/different paths/, fn ->
        cli(root, "next", ["--baseline", "review.json", "--out", out])
      end
    end

    assert File.read!(path) == bytes
  end
end
