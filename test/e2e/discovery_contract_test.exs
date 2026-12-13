defmodule Sobelow.DiscoveryContractTest do
  use Sobelow.ScanCase, async: false

  @moduletag :tmp_dir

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
