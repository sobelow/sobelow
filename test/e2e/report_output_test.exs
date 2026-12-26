defmodule Sobelow.ReportOutputTest do
  use Sobelow.ScanCase, async: false
  import ExUnit.CaptureIO

  @moduletag :tmp_dir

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
