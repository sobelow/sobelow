defmodule Sobelow.DiscoveryContractTest do
  use Sobelow.ScanCase, async: false

  @moduletag :tmp_dir

  if match?({:win32, _}, :os.type()) do
    @tag :windows
    test "a junction to an ancestor is reported once and preserves findings", %{tmp_dir: root} do
      File.cp_r!(fixture_path("basic"), root)
      opts = [root: root, strict: true]
      assert {:ok, clean} = Sobelow.scan(opts)
      assert clean.status == :complete
      assert clean.findings != []

      lib = Path.join(root, "lib")
      assert {_, 0} = System.cmd("cmd.exe", ~w(/d /c mklink /J loop .), cd: lib)

      try do
        assert {:ok, report} = Sobelow.scan(opts)
        assert report.status == :partial
        assert report.exit_status == 2
        assert [%{file: file, status: :unreadable}] = report.diagnostics
        assert Path.basename(file) == "loop"
        assert report.findings == clean.findings
      after
        assert {_, 0} = System.cmd("cmd.exe", ~w(/d /c rmdir loop), cd: lib)
      end
    end
  end

  test "a mix/tasks segment above the project cannot hide the entire project", %{tmp_dir: dir} do
    root = Path.join([dir, "mix", "tasks", "sample"])
    File.mkdir_p!(Path.join(root, "lib/mix/tasks"))
    File.cp!(Path.join(fixture_path("no_router"), "mix.exs"), Path.join(root, "mix.exs"))

    for name <- ["lib/code.ex", "lib/mix/tasks/task.ex"] do
      File.write!(Path.join(root, name), "def read(path), do: File.read(path)")
    end

    opts = [root: root, only: ["Traversal.FileModule"], router: :none, strict: true]
    assert {:ok, ordinary} = Sobelow.scan(opts)
    assert ordinary.status == :complete
    assert [%{path: "lib/code.ex"}] = ordinary.findings

    assert {:ok, all} = Sobelow.scan([include_mix_tasks: true] ++ opts)
    assert Enum.map(all.findings, & &1.path) == ["lib/code.ex", "lib/mix/tasks/task.ex"]
  end

  test "older layouts include templates from both roots with suppression and replay" do
    for path <- ~w(lib/sample.html.heex web/sample.html.eex) do
      temp_fixture_file("no_router_legacy", path, "<%= raw(@title) %>")
    end

    opts = [router: :none, only: ["XSS.Raw"]]
    root = fixture_path("no_router_legacy")
    assert {:ok, report} = Sobelow.scan([root: root, snapshot: true] ++ opts)
    assert report.status == :complete
    assert Enum.map(report.findings, & &1.path) == ~w(lib/sample.html.heex web/sample.html.eex)
    assert scan("no_router_legacy", opts)["total_findings"] == 2

    assert {:ok, replay} =
             Sobelow.scan(
               [root: root, snapshot: report.snapshot, ignore_files: ["lib/sample.html.heex"]] ++
                 opts
             )

    assert replay.counts.ignored == 1
    assert replay.findings == [List.last(report.findings)]
  end

  test "a missing explicit router counts as unreadable even if another router was found" do
    for app <- ["basic", "no_router"] do
      root = fixture_path(app)
      opts = [root: root, router: "missing.ex", strict: true]
      assert {:ok, report} = Sobelow.scan(opts)
      assert report.status == :partial
      assert report.exit_status == 2
      assert report.counts.unreadable == 1

      assert Enum.any?(
               report.diagnostics,
               &(&1.status == :unreadable and
                   &1.file == Path.expand("missing.ex", root))
             )

      assert {:ok, ignored} = Sobelow.scan([ignore_files: ["missing.ex"]] ++ opts)
      assert ignored.status == :complete
      assert ignored.counts.ignored == 1
      assert ignored.counts.unreadable == 0
    end
  end

  test "invalid UTF-8 follows parse failure policy for each input", %{tmp_dir: dir} do
    File.cp_r!(fixture_path("no_router"), dir)
    File.mkdir_p!(Path.join(dir, "config"))
    paths = ~w(lib/broken.ex lib/broken.html.eex config/prod.exs mix.lock)
    for path <- paths, do: File.write!(Path.join(dir, path), <<254>> <> "PRIVATE_INPUT")
    opts = [root: dir, router: :none, skip: true, incremental: true]
    assert {:ok, partial} = Sobelow.scan(opts)
    assert partial.status == :partial
    assert partial.exit_status == 0
    assert partial.incremental == nil
    assert partial.counts.unparseable == length(paths)
    assert length(partial.diagnostics) == length(paths)
    assert Enum.all?(partial.diagnostics, &(&1.status == :unparseable))
    refute Sobelow.Report.render(partial, "json-v2") =~ "PRIVATE_INPUT"

    assert {:ok, strict} = Sobelow.scan([strict: true, timeout_ms: 5000] ++ opts)
    assert strict.exit_status == 2
    assert strict.diagnostics == partial.diagnostics

    for path <- paths, do: File.rm!(Path.join(dir, path))
    assert {:ok, %{status: :complete}} = Sobelow.scan(opts)
  end

  test "an unreadable directory is counted once and cannot pass strict coverage", %{tmp_dir: dir} do
    File.cp_r!(fixture_path("basic"), dir)
    blocked = Path.join(dir, "lib/blocked")
    File.mkdir!(blocked)
    File.write!(Path.join(blocked, "example.ex"), "defmodule Example do end")
    File.chmod!(blocked, 0o000)
    on_exit(fn -> File.chmod(blocked, 0o700) end)

    assert {:ok, report} = Sobelow.scan(root: dir, strict: true)
    assert report.status == :partial
    assert report.exit_status == 2
    assert report.counts.unreadable == 1
    assert report.findings != []
    assert [%{file: ^blocked, status: :unreadable}] = report.diagnostics
  end

  test "dangling directory roots count as unreadable while missing optional roots stay quiet", %{
    tmp_dir: root
  } do
    File.cp!(Path.join(fixture_path("no_router"), "mix.exs"), Path.join(root, "mix.exs"))
    File.mkdir!(Path.join(root, "lib"))
    File.write!(Path.join(root, "lib/example.ex"), "def read(path), do: File.read(path)")
    opts = [root: root, router: :none, strict: true, include_scripts: true]
    assert {:ok, clean} = Sobelow.scan([snapshot: true] ++ opts)
    assert clean.status == :complete
    roots = for name <- ~w(web config scripts priv), do: Path.join(root, name)
    for path <- roots, do: File.ln_s!("missing", path)
    assert {:ok, partial} = Sobelow.scan([snapshot: clean.snapshot] ++ opts)
    assert partial.status == :partial
    assert partial.exit_status == 2
    assert partial.counts.unreadable == length(roots)
    assert Enum.map(partial.diagnostics, & &1.file) == Enum.sort(roots)
    assert partial.findings == clean.findings

    for path <- roots, do: File.rm!(path)
    assert {:ok, restored} = Sobelow.scan([snapshot: partial.snapshot] ++ opts)
    assert restored.status == :complete
    assert restored.counts == clean.counts
  end

  test "cycles and dangling files cannot hide readable symlinked inputs", %{tmp_dir: dir} do
    File.cp_r!(fixture_path("no_router"), dir)
    File.mkdir!(Path.join(dir, "outside"))
    File.write!(Path.join(dir, "outside/code.ex"), "def read(path), do: File.read(path)")
    File.ln_s!("../outside", Path.join(dir, "lib/linked"))
    File.ln_s!(".", Path.join(dir, "lib/cycle"))
    File.ln_s!("missing", Path.join(dir, "lib/missing.ex"))
    File.ln_s!("missing", Path.join(dir, "lib/missing.txt"))
    File.write!(Path.join(dir, "lib/.hidden.ex"), "def invalid(")
    for i <- 1..20, do: File.write!(Path.join(dir, "lib/note_#{i}.txt"), "")
    assert {:ok, report} = Sobelow.scan(root: dir, strict: true, router: :none)
    assert report.status == :partial
    assert report.counts.unreadable == 2
    assert report.counts.unparseable == 0
    assert [%{path: "lib/linked/code.ex"}] = report.findings
    assert Enum.map(report.diagnostics, &Path.basename(&1.file)) == ["cycle", "missing.ex"]

    assert {:ok, current} =
             Sobelow.scan(root: dir, strict: true, router: :none, incremental: true)

    assert Map.delete(current, :stats) == Map.delete(report, :stats)
  end

  test "the compatibility listing helpers share source and template selection", %{tmp_dir: dir} do
    for name <- ["file.ex", "view.html.heex", "image.jpg"] do
      File.write!(Path.join(dir, name), "")
    end

    assert Sobelow.Utils.all_files(dir) == [Path.join(dir, "file.ex")]
    assert Sobelow.Utils.template_files(dir) == [Path.join(dir, "view.html.heex")]
  end

  if System.find_executable("mkfifo") do
    test "special sources and support files cannot block on an absent writer", %{tmp_dir: dir} do
      File.cp_r!(fixture_path("basic"), dir)
      input = Path.join(dir, "pipe")
      assert {_, 0} = System.cmd("mkfifo", [input])

      for relative <- ["lib/pipe.ex", "config/pipe.exs", ".sobelow-conf", ".sobelow-skips"] do
        File.ln_s!(input, Path.join(dir, relative))
      end

      assert {:error, _} = Mix.Tasks.Sobelow.read_config_file(Path.join(dir, ".sobelow-conf"))
      assert {:error, _} = Sobelow.scan(root: dir, baseline: "pipe")
      assert {:ok, report} = Sobelow.scan(root: dir, strict: true, skip: true)
      assert report.exit_status == 2
      assert report.findings != []
      assert report.counts.unreadable == 2

      assert Enum.sort(Enum.map(report.diagnostics, & &1.status)) == [
               :skip_file,
               :unreadable,
               :unreadable
             ]

      assert {:ok, current} =
               Sobelow.scan(
                 root: dir,
                 strict: true,
                 skip: true,
                 incremental: true,
                 timeout_ms: 5000
               )

      assert Map.delete(current, :stats) == Map.delete(report, :stats)
    end
  end

  test "definition-only scripts have no synthetic top-level check", %{tmp_dir: dir} do
    File.mkdir_p!(Path.join(dir, "priv"))
    File.cp!(Path.join(fixture_path("no_router"), "mix.exs"), Path.join(dir, "mix.exs"))

    File.write!(Path.join(dir, "priv/script.exs"), """
    defmodule Example do
      def one, do: 1
    end
    defmodule Another do
      def two, do: 2
    end
    """)

    assert {:ok, report} =
             Sobelow.scan(
               root: dir,
               router: :none,
               only: ["Traversal.FileModule"],
               include_scripts: true
             )

    assert report.status == :complete
    assert report.stats.checks_run == 2
  end
end
