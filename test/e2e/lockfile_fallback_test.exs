defmodule Sobelow.LockfileFallbackTest do
  use Sobelow.ScanCase, async: false

  @moduletag :tmp_dir

  setup %{tmp_dir: root} do
    File.mkdir!(Path.join(root, "lib"))

    for path <- ~w(mix.exs lib/no_router.ex) do
      File.cp!(Path.join(fixture_path("no_router"), path), Path.join(root, path))
    end

    {:ok, root: root, lockfile: Path.join(root, "mix.lock")}
  end

  test "Mix-written atom keys produce advisory findings without installed dependencies or warnings",
       %{root: root, lockfile: path} do
    refute File.dir?(Path.join(root, "deps"))

    File.write!(path, ~S'''
    %{
      "coherence": {:hex, :coherence, "0.5.1", "checksum", [:mix], [], "hexpm", "checksum"},
      "ash": {:hex, :ash, "1.0.0", "checksum", [:mix], [], "hexpm", "checksum"}
    }
    ''')

    {stdout, stderr} = scan_root(root)
    expected_path = Sobelow.Utils.normalize_path(path)

    assert [%{"file" => ^expected_path, "cve" => "CVE-2018-20301"}] =
             stdout |> Jason.decode!() |> findings_for("Vuln.Coherence")

    assert stderr == ""
  end

  test "absent advisory packages stay quiet while falling back to a Mix-written lockfile",
       %{root: root, lockfile: path} do
    File.write!(path, ~S'''
    %{"ash": {:hex, :ash, "1.0.0", "checksum", [:mix], [], "hexpm", "checksum"}}
    ''')

    {stdout, stderr} = scan_root(root)

    report = Jason.decode!(stdout)
    assert findings(report) == []
    assert report["total_findings"] == 0
    assert stderr == ""
  end

  test "an unusable dependency input cannot silently count as absent", %{
    root: root,
    lockfile: lock
  } do
    opts = [root: root, router: :none, only: ["Vuln"], strict: true]
    assert {:ok, clean} = Sobelow.scan([snapshot: true] ++ opts)
    assert clean.status == :complete

    mixfile = Path.join(root, "deps/plug/mix.exs")
    File.mkdir_p!(Path.dirname(mixfile))

    for path <- [lock, mixfile] do
      File.mkdir!(path)
      assert {:ok, bad} = Sobelow.scan([snapshot: clean.snapshot] ++ opts)
      assert bad.status == :partial
      assert bad.counts.unreadable == 1
      assert bad.exit_status == 2
      assert [%{status: :unreadable, file: ^path}] = bad.diagnostics
      File.rmdir!(path)

      File.ln_s!("missing", path)
      assert {:ok, dangling} = Sobelow.scan([incremental: true] ++ opts)
      assert dangling.exit_status == 2
      assert dangling.incremental == nil
      assert [%{status: :unreadable, file: ^path}] = dangling.diagnostics
      assert {:ok, ignored} = Sobelow.scan([ignore_files: [path]] ++ opts)
      assert ignored.status == :complete
      assert ignored.counts.ignored == 1
      File.rm!(path)

      assert {:ok, restored} = Sobelow.scan([snapshot: bad.snapshot] ++ opts)
      assert restored.status == :complete
      assert restored.counts == clean.counts
    end
  end

  defp scan_root(root) do
    stderr =
      ExUnit.CaptureIO.capture_io(:stderr, fn ->
        stdout =
          ExUnit.CaptureIO.capture_io(fn ->
            Mix.Tasks.Sobelow.run(
              ["--root", root] ++ ~w(--private --no-router --format json --only Vuln)
            )
          end)

        send(self(), {:lockfile_report, stdout})
      end)

    assert_receive {:lockfile_report, stdout}
    {stdout, stderr}
  end
end
