defmodule Sobelow.SnapshotTest do
  use Sobelow.ScanCase, async: false
  alias Sobelow.{Report, Snapshot}

  @moduletag :tmp_dir
  setup %{tmp_dir: root} do
    File.cp_r!(fixture_path("basic"), root)
    {:ok, root: root}
  end

  defp compare(options, snapshot) do
    assert {:ok, full} = Sobelow.scan(options)
    assert full.snapshot == nil
    assert {:ok, reused} = Sobelow.scan([snapshot: snapshot] ++ options)
    assert %Snapshot{} = reused.snapshot
    assert Map.drop(full, [:snapshot, :stats]) == Map.drop(reused, [:snapshot, :stats])

    for format <- ~w(txt json github sarif json-v2 compact flycheck quiet) do
      assert Report.render(full, format, verbose: true) ==
               Report.render(reused, format, verbose: true)
    end

    reused
  end

  test "unchanged files skip parsing while retaining diagnostics and reapplying policy", %{
    root: root
  } do
    File.write!(Path.join(root, "lib/warning.ex"), """
    defmodule Note do
      # sobelow_skip [bad]
      def hello(), do: "CANARY_SNAPSHOT"
    end
    """)

    initial = compare([root: root, skip: true], true)
    refute inspect(initial.snapshot) =~ "CANARY_SNAPSHOT"
    refute Report.render(initial, "json-v2") =~ "CANARY_SNAPSHOT"
    assert initial.diagnostics != []
    assert initial.stats.ast_parses > 0

    warmed = compare([root: root, skip: true, threshold: :high, exit: :low], initial.snapshot)
    assert warmed.diagnostics == initial.diagnostics
    assert warmed.stats.snapshot_hits > 0
    assert Map.get(warmed.stats, :snapshot_misses, 0) == 0
    assert Map.get(warmed.stats, :lexical_indexes, 0) == 0
    assert warmed.stats.source_reads == initial.stats.source_reads
    assert Map.get(warmed.stats, :ast_parses, 0) == 0
    assert warmed.exit_status == 1

    skip = hd(initial.findings)
    File.write!(Path.join(root, ".sobelow-skips"), skip.legacy_fingerprint)
    skipped = compare([root: root, skip: true], warmed.snapshot)
    assert Enum.any?(skipped.suppressed, &(&1.reason == :legacy_fingerprint))
    assert skipped.stats.snapshot_hits == warmed.stats.snapshot_hits

    cold = compare([root: root], skipped.snapshot)
    assert cold.suppressed == []
    assert cold.stats.ast_parses == initial.stats.ast_parses
  end

  test "only an exact snapshot version can reuse unchanged inputs", %{root: root} do
    options = [root: root]
    %{snapshot: snapshot, stats: stats} = compare(options, true)
    assert stats.ast_parses > 0
    {schema, elixir, otp} = snapshot.version

    for version <- [:obsolete, {schema * 1.0, elixir, otp}] do
      cold = compare(options, %{snapshot | version: version})
      assert cold.stats.ast_parses == stats.ast_parses
      assert Map.get(cold.stats, :snapshot_hits, 0) == 0
    end

    assert compare(options, snapshot).stats.snapshot_hits > 0
  end

  test "a snapshot from v0.20.0 is discarded even for unchanged inputs", %{
    root: root
  } do
    initial = compare([root: root], true)
    old = %{initial.snapshot | version: {5, System.version(), System.otp_release()}}
    rebuilt = compare([root: root], old)
    assert Map.get(rebuilt.stats, :snapshot_hits, 0) == 0
    assert rebuilt.stats.ast_parses == initial.stats.ast_parses
    assert rebuilt.snapshot.version != old.version
    assert compare([root: root], rebuilt.snapshot).stats.snapshot_hits > 0
  end

  test "same size and mtime edits relink an untouched file and deleted inputs disappear", %{
    root: root
  } do
    File.write!(Path.join(root, "lib/store.ex"), """
    defmodule Samples.Store do
      def read(p), do: File.read(p)
    end
    """)

    controller = Path.join(root, "lib/entry.ex")

    original = """
    defmodule Samples.EntryController do
      use Samples, :controller
      def show(_conn, p), do: Samples.Store.read(p)
    end
    """

    options = [root: root, only: ["Traversal.FileModule"]]
    File.write!(controller, original)
    time = File.stat!(controller).mtime
    initial = compare(options, true)
    store = fn report -> Enum.find(report.findings, &(&1.path == "lib/store.ex")) end
    assert store.(initial).confidence == :high

    File.write!(controller, String.replace(original, "read(p)", "read(0)"))
    File.touch!(controller, time)
    changed = compare(options, initial.snapshot)
    assert changed.stats.ast_parses == 1
    assert store.(changed).confidence == :low
    assert store.(changed).code_flows == []

    File.rm!(controller)
    deleted = compare(options, changed.snapshot)
    assert deleted.counts.discovered == changed.counts.discovered - 1
    File.write!(controller, original)
    restored = compare(options, deleted.snapshot)
    assert restored.stats.ast_parses == 1
    assert restored.findings == initial.findings
  end

  test "template, configuration and lock changes invalidate only matching inputs", %{root: root} do
    lock = Path.join(root, "mix.lock")
    File.write!(lock, ~s(%{ecto: {:hex, :ecto, "2.2.0"}}))
    config = Path.join(root, "config/prod.exs")
    template = Path.join(root, "lib/basic_web/controllers/page_html/index.html.heex")
    options = [root: root, strict: true]
    a = compare(options, true)
    assert Enum.any?(a.findings, &(&1.rule == Sobelow.Vuln.Ecto))
    assert Enum.any?(a.findings, &(&1.rule == Sobelow.XSS.Raw))

    File.write!(template, "<div>ok</div>")
    File.write!(lock, "%{}")
    File.write!(config, "config :basic, https: true\n")
    b = compare(options, a.snapshot)
    assert b.stats.ast_parses == 1
    refute Enum.any?(b.findings, &(&1.rule in [Sobelow.Vuln.Ecto, Sobelow.XSS.Raw]))

    File.write!(config, "config [")
    File.write!(template, "<%= broken( %>")
    failed = compare(options, b.snapshot)
    assert failed.status == :partial
    assert failed.exit_status == 2
    assert failed.counts.unparseable == 2

    retried = compare(options, failed.snapshot)
    assert retried.stats.ast_parses == 1
    assert retried.diagnostics == failed.diagnostics
    assert retried.stats.snapshot_misses >= 2
  end

  test "workspace snapshots separate same-named modules, roots and selection changes", %{
    root: root
  } do
    for app <- ~w(a b) do
      path = Path.join([root, "apps", app])
      File.mkdir_p!(path)
      File.cp_r!(fixture_path("basic"), path)
    end

    options = [root: root, workspace: true]
    first = compare(options, true)
    selected = compare([only: ["Traversal"]] ++ options, first.snapshot)
    assert selected.stats.snapshot_hits > 0
    assert Map.get(selected.stats, :ast_parses, 0) == 0
    File.rm_rf!(Path.join(root, "apps/a"))
    left = compare(options, selected.snapshot)
    assert Enum.map(left.projects, & &1.path) == [".", "apps/b"]
    assert map_size(left.snapshot.projects) == 2
    assert {:error, %Sobelow.ScanError{}} = Sobelow.scan(root: root, snapshot: :other)
  end
end
