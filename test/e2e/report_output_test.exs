defmodule Sobelow.ReportOutputTest do
  use Sobelow.ScanCase, async: false
  import ExUnit.CaptureIO

  @moduletag :tmp_dir

  setup %{tmp_dir: dir} do
    root = Path.join(dir, "example app")
    File.cp_r!(fixture_path("basic"), root)
    {:ok, root: root, out: Path.join(dir, "report.json")}
  end

  defp scan_to(root, engine, args) do
    capture_io(fn ->
      Mix.Tasks.Sobelow.run(["--private", "--root", root, "--format", "json"] ++ engine ++ args)
    end)
  end

  if match?({:win32, _}, :os.type()) do
    test "an ambiguous report is rejected before creating a baseline", %{root: root, out: out} do
      File.write!(out, "original")
      File.ln!(out, out <> ".another")
      create = ~w(--write-baseline review.json --baseline-owner team --baseline-reason checked)

      assert_raise Mix.Error, ~r/hard links/, fn ->
        scan_to(root, [], create ++ ["--out", out])
      end

      refute File.exists?(Path.join(root, "review.json"))
      assert File.read!(out) == "original"
    end
  end

  for {label, engine} <- [{"default", []}, {"legacy", ~w(--engine legacy)}] do
    @engine engine

    test "#{label} creates and replaces a report through a symlink", %{root: root, out: out} do
      assert scan_to(root, @engine, ["--out", out]) == ""
      expected = File.read!(out) |> Jason.decode!()
      assert expected["total_findings"] > 0

      File.write!(out, "old")
      link = out <> ".link"
      File.ln_s!(out, link)
      assert scan_to(root, @engine, ["--out", link]) == ""
      assert File.lstat!(link).type == :symlink
      assert Jason.decode!(File.read!(out)) == expected
    end

    test "#{label} reserves settings and skips through direct and linked paths", %{root: root} do
      for name <- [".sobelow-conf", ".sobelow-skips"] do
        file = Path.join(root, name)
        File.write!(file, "keep")
        File.ln!(file, file <> ".hard")
        File.ln_s!(file, file <> ".link")

        for path <- [file, file <> ".hard", file <> ".link"] do
          assert_raise Mix.Error, ~r/Reserve|hard links/, fn ->
            scan_to(root, @engine, ["--no-config", "--out", path])
          end

          assert File.read!(path) == "keep"
          assert File.read!(file) == "keep"
        end
      end
    end

    test "#{label} protects skipped findings even when the new report would be empty", %{
      root: root
    } do
      skips = Path.join(root, ".sobelow-skips")
      File.write!(skips, "reviewed\n")

      for format <- ~w(quiet github) do
        assert_raise Mix.Error, ~r/Reserve/, fn ->
          scan_to(root, @engine, ["--format", format, "--only", "SQL.Stream", "--out", skips])
        end

        assert File.read!(skips) == "reviewed\n"
      end
    end

    test "#{label} requires an explicit destination even with a configured path", %{
      root: root,
      out: out
    } do
      File.write!(Path.join(root, ".sobelow-conf"), inspect(out: out))

      assert_raise Mix.Error, ~r/explicit --out/, fn -> scan_to(root, @engine, []) end
      refute File.exists?(out)
      assert scan_to(root, @engine, ["--out", out]) == ""
      assert File.regular?(out)
    end

    test "#{label} omits report destinations from saved settings", %{root: root, out: out} do
      assert capture_io(:stderr, fn ->
               scan_to(root, @engine, ["--out", out, "--save-config"])
             end) =~ "--out"

      assert {:ok, saved} = Mix.Tasks.Sobelow.read_config_file(Path.join(root, ".sobelow-conf"))
      assert saved[:out] == nil
      refute File.exists?(out)
    end

    test "#{label} rejects --diff with --out before writing", %{root: root, out: out} do
      assert_raise Mix.Error, ~r/Choose either --diff or --out/, fn ->
        scan_to(root, @engine, ["--diff", "previous.json", "--out", out])
      end

      refute File.exists?(out)
    end

    test "#{label} never truncates a second name for an unrelated output", %{root: root, out: out} do
      File.write!(out, "previous report")
      other = out <> ".hard"
      File.ln!(out, other)
      link = out <> ".link"
      File.ln_s!(out, link)
      stat = File.stat!(out)
      assert stat.links > 1

      if stat.inode == 0 do
        for path <- [out, link] do
          assert_raise Mix.Error, ~r/hard links/, fn ->
            scan_to(root, @engine, ["--out", path])
          end

          assert File.read!(out) == "previous report"
        end
      else
        assert scan_to(root, @engine, ["--out", link]) == ""
        assert Jason.decode!(File.read!(out))["total_findings"] > 0
      end

      assert File.read!(other) == "previous report"
    end
  end

  defp cli(args) do
    capture_io(fn ->
      Mix.Tasks.Sobelow.run(["--private", "--no-config", "--root", fixture_path("basic") | args])
    end)
  end

  test "a diff accepts saved reports and redirected stdout, but preserves edits and extra lines",
       %{tmp_dir: dir} do
    for format <- ~w(github quiet) do
      path = Path.join(dir, format)
      args = ["--format", format, "--only", "SQL"]
      diff = args ++ ["--diff", path]
      assert cli(args ++ ["--out", path]) == ""
      saved = File.read!(path)
      assert saved != ""
      assert cli(diff) == ""

      stdout = cli(args)
      assert stdout == saved <> "\n"
      File.write!(path, stdout)
      assert cli(diff) == ""

      for changed <- [stdout <> "\n", saved <> "!", saved <> " \n"] do
        File.write!(path, changed)
        assert cli(diff) != ""
        assert File.read!(path) == changed
      end
    end
  end

  test "stdout-only formats compare every byte, including the final newline", %{tmp_dir: dir} do
    for format <- ~w(txt compact flycheck) do
      path = Path.join(dir, format)
      args = ["--format", format, "--only", "SQL"]
      stdout = cli(args)
      assert String.ends_with?(stdout, "\n")
      File.write!(path, binary_part(stdout, 0, byte_size(stdout) - 1))
      assert cli(args ++ ["--diff", path]) != ""
    end
  end

  test "clean scans create or clear a requested report and stay silent on stdout",
       %{tmp_dir: dir} do
    for engine <- [[], ~w(--engine legacy)], format <- ~w(github quiet) do
      path = Path.join(dir, format)
      args = engine ++ ["--format", format]
      clean = args ++ ["--only", "SQL.Stream"]
      assert cli(clean) == ""
      assert cli(clean ++ ["--out", ""]) == ""
      assert cli(clean ++ ["--out", path]) == ""
      assert File.read!(path) == ""
      assert cli(args ++ ["--only", "SQL", "--out", path]) == ""
      assert File.read!(path) != ""
      assert cli(clean ++ ["--out", path]) == ""
      assert File.read!(path) == ""
      File.rm!(path)

      assert_raise Mix.Error, ~r/Could not write/, fn -> cli(clean ++ ["--out", dir]) end
    end
  end
end
