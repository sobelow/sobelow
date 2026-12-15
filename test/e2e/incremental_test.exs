Code.require_file("../../bench/incremental/scan.exs", __DIR__)

defmodule Sobelow.IncrementalTest do
  use ExUnit.Case, async: false

  alias Sobelow.{Baseline, Report, Scan, ScanError}
  alias Sobelow.Benchmark.Incremental

  @moduletag :tmp_dir
  @helper """
  defmodule Store do
    def read(path), do: File.read(path)
  end
  """
  @caller """
  defmodule Entry do
    use Web, :controller
    def show(_, p), do: Store.read(p)
  end
  """

  setup %{tmp_dir: root} do
    project(root)
    opts = [root: root, only: ["Traversal.FileModule"], router: :none, skip: true, exit: :high]
    {:ok, opts: opts}
  end

  defp project(root) do
    File.mkdir_p!(Path.join(root, "lib"))
    write(root, "mix.exs", "defmodule Project do\n def project, do: [app: :sample]\nend")
    write(root, "lib/helper.ex", @helper)
    write(root, "lib/caller.ex", @caller)
    write(root, "lib/other.ex", "defmodule Other do\n def echo(x), do: x\nend")
  end

  defp write(root, path, bytes), do: File.write!(Path.join(root, path), bytes)
  defp constant, do: String.replace(@caller, "read(p)", "read(0)")

  # Carry both generations independently. Compare private fields (including
  # both hashes and all evidence) as well as the public structured report.
  defp compare(opts, {snapshot, cache} \\ {true, nil}, limits \\ []) do
    assert {:ok, fresh} = Sobelow.scan(opts)
    assert {:ok, warm} = Sobelow.scan([snapshot: snapshot] ++ opts)
    assert {:ok, result, next} = Incremental.scan(opts, cache, limits)

    for report <- [warm, result] do
      assert Map.drop(report, [:snapshot, :stats]) == Map.drop(fresh, [:snapshot, :stats])
      assert Report.render(report, "json-v2") == Report.render(fresh, "json-v2")

      assert Map.get(report.stats, :checks_run, 0) + Map.get(report.stats, :checks_reused, 0) ==
               Map.get(fresh.stats, :checks_run, 0)
    end

    {result, {warm.snapshot, next}}
  end

  test "a caller-only edit reopens an unchanged helper and keeps unrelated work", %{
    tmp_dir: root,
    opts: opts
  } do
    caller = Path.join(root, "lib/caller.ex")
    time = File.stat!(caller).mtime
    {first, state} = compare(opts)
    assert [%{confidence: :high, code_flows: [_]} = finding] = first.findings

    assert {:ok, json} =
             Baseline.export(first, owner: "team", reason: "review", expires: "2030-01-01")

    write(root, "review.json", json)
    review = [baseline: "review.json", as_of: ~D[2029-01-01]] ++ opts
    {accepted, state} = compare(review, state)
    assert [%{reason: :baseline}] = accepted.suppressed
    assert accepted.stats.files_checked == 0
    assert accepted.stats.checks_reused == 3
    assert accepted.exit_status == 0

    {expired, state} = compare(Keyword.put(review, :as_of, ~D[2030-01-01]), state)
    assert expired.baseline.expired == [finding.semantic_id]
    assert expired.exit_status == 1

    File.write!(caller, constant())
    File.touch!(caller, time)
    {changed, state} = compare([threshold: :high] ++ review, state)
    assert changed.stats.ast_parses == 1
    assert changed.stats.files_checked == 2
    assert changed.stats.dependencies_changed == 1
    assert changed.stats.files_reused == 1
    assert changed.baseline.changed == [finding.semantic_id]
    assert [%{confidence: :low, code_flows: []} = low] = changed.findings
    assert low.fingerprint == finding.fingerprint
    assert low.legacy_fingerprint == finding.legacy_fingerprint
    assert Report.visible(changed) == []
    assert changed.exit_status == 0

    write(root, ".sobelow-skips", finding.legacy_fingerprint)
    {skipped, state} = compare(opts, state)
    assert [%{reason: :legacy_fingerprint}] = skipped.suppressed
    assert skipped.stats.files_checked == 0
    {unskipped, _} = compare(Keyword.put(opts, :skip, false), state)
    assert unskipped.findings == [low]
    assert unskipped.stats.files_checked == 3
  end

  test "reused function checks preserve inline skips while the lockfile changes", %{
    tmp_dir: root,
    opts: opts
  } do
    opts = Keyword.delete(opts, :only)

    write(
      root,
      "lib/helper.ex",
      String.replace(@helper, "def read", ~s|# sobelow_skip ["Traversal"]\n  def read|)
    )

    write(root, "mix.lock", "%{}")
    {first, state} = compare(opts)
    assert [%{reason: :inline}] = first.suppressed
    write(root, "mix.lock", ~s(%{ecto: {:hex, :ecto, "2.2.0"}}))
    {edited, state} = compare(opts, state)
    assert edited.suppressed == first.suppressed
    assert edited.stats.files_checked == 0
    assert [%{rule: Sobelow.Vuln.Ecto}] = edited.findings
    write(root, "mix.lock", "unknown()")
    {partial, {_, nil}} = compare([strict: true] ++ opts, state)
    assert partial.status == :partial
    assert partial.exit_status == 2
    assert partial.findings == []
  end

  test "deleted, restored, shadowed and transitively changed definitions invalidate links", %{
    tmp_dir: root,
    opts: opts
  } do
    write(root, "lib/caller.ex", String.replace(@caller, "read(p)", "read(Select.path(p))"))
    select = "defmodule Select do\n def path(p), do: p\nend"
    write(root, "lib/select.ex", select)
    {first, state} = compare(opts)
    assert [%{confidence: :high}] = first.findings

    write(root, "lib/select.ex", String.replace(select, "do: p", "do: 0"))
    {changed, state} = compare(opts, state)
    assert [%{confidence: :low}] = changed.findings
    assert changed.stats.dependencies_changed >= 1

    write(root, "lib/select.ex", select)

    write(root, "lib/conflict.ex", ~S"""
    defmodule Store do
      def read(path, mode \\ :text), do: {path, mode}
    end
    """)

    {ambiguous, state} = compare(opts, state)
    assert [%{confidence: :low}] = ambiguous.findings
    File.rm!(Path.join(root, "lib/conflict.ex"))
    {linked, state} = compare(opts, state)
    assert linked.findings == first.findings

    File.rm!(Path.join(root, "lib/helper.ex"))
    {deleted, state} = compare(opts, state)
    assert deleted.findings == []
    assert deleted.status == :complete
    write(root, "lib/helper.ex", @helper)
    {restored, state} = compare(opts, state)
    assert restored.findings == first.findings
    assert restored.stats.ast_parses == 1
    {excluded, _} = compare([ignore_files: ["lib/caller.ex"]] ++ opts, state)
    assert [%{confidence: :low}] = excluded.findings
  end

  test "a new template, a removed assign and rule changes cannot reuse a render", %{
    tmp_dir: root,
    opts: opts
  } do
    write(root, "lib/page_controller.ex", """
    defmodule PageController do
      use Web, :controller
      def show(conn, name), do: render(conn, :show, name: name)
    end
    """)

    {_, state} = compare(opts)
    opts = Keyword.put(opts, :only, ["XSS.Raw"])
    {before, state} = compare(opts, state)
    assert before.findings == []
    assert before.stats.files_checked == 4
    File.mkdir_p!(Path.join(root, "lib/page_html"))
    template = "lib/page_html/show.html.heex"
    write(root, template, "{raw(@name)}")
    {linked, state} = compare(opts, state)
    assert Enum.any?(linked.findings, &(&1.evidence == :template_assignment))
    {warm, state} = compare(opts, state)
    assert warm.stats.files_checked == 0
    write(root, template, "{raw(@other)}")
    {changed, state} = compare(opts, state)
    refute Enum.any?(changed.findings, &(&1.evidence == :template_assignment))
    write(root, template, "<%= broken( %>")
    {failed, {_, nil}} = compare([strict: true] ++ opts, state)
    assert failed.exit_status == 2
    assert failed.stats.fallbacks == 1
  end

  test "the project pass still sees a caller change with a cached decoder", %{
    tmp_dir: root,
    opts: opts
  } do
    write(root, "lib/helper.ex", """
    defmodule Store do
      def read(p), do: Plug.Crypto.non_executable_binary_to_term(p, [:safe])
    end
    """)

    opts = Keyword.put(opts, :only, ["Misc.BinToTerm"])

    write(
      root,
      "lib/caller.ex",
      "defmodule Entry do\n def show(conn), do: Store.read(conn.params)\nend"
    )

    {first, state} = compare(opts)
    assert [%{evidence: :request_path}] = first.findings
    write(root, "lib/caller.ex", "defmodule Entry do\n def show(conn), do: :ok\nend")
    {after_edit, _} = compare(opts, state)
    assert after_edit.stats.files_reused == 2
    assert after_edit.findings == []
  end

  test "a helper return value changes the event evidence in an unedited inline render", %{
    tmp_dir: root,
    opts: opts
  } do
    write(root, "lib/page_live.ex", """
    defmodule PageLive do
      use Phoenix.LiveView
      def handle_event("preview", payload, socket) do
        {:noreply, assign(socket, :title, Other.echo(payload["name"]))}
      end
      def render(assigns), do: ~H"{raw(@title)}"
    end
    """)

    opts = Keyword.put(opts, :only, ["XSS.Raw"])
    {first, state} = compare(opts)
    assert [%{evidence: :event_path, code_flows: [_]}] = first.findings
    write(root, "lib/other.ex", "defmodule Other do\n def echo(_), do: 0\nend")
    {edited, _} = compare(opts, state)
    assert edited.stats.dependencies_changed == 1
    assert [%{code_flows: []}] = edited.findings
  end

  test "same-named modules stay isolated and removed children leave the next generation", %{
    tmp_dir: root,
    opts: opts
  } do
    for app <- ~w(a b), do: project(Path.join([root, "apps", app]))
    opts = [workspace: true] ++ opts
    {_, state} = compare(opts)
    write(root, "apps/a/lib/caller.ex", constant())
    {changed, state} = compare(opts, state)

    assert [{"apps/a/lib/helper.ex", :low}, {"apps/b/lib/helper.ex", :high}] ==
             Enum.map(changed.findings, &{&1.path, &1.confidence})

    assert changed.stats.files_reused == 4
    File.rm!(Path.join(root, "apps/a/lib/helper.ex"))
    write(root, "apps/a/lib/caller.ex", @caller)
    write(root, "apps/b/lib/caller.ex", constant())
    {split, state} = compare(opts, state)
    assert [%{path: "apps/b/lib/helper.ex", confidence: :low, code_flows: []}] = split.findings

    write(root, "apps/a/lib/helper.ex", @helper)
    File.rm_rf!(Path.join(root, "apps/b"))
    {left, {_, next}} = compare(opts, state)
    assert map_size(next.projects) == 1
    assert [%{path: "apps/a/lib/helper.ex", confidence: :high}] = left.findings
  end

  test "a cache budget evicts the generation without shortening the scan", %{opts: opts} do
    {first, state} = compare(opts)
    assert first.stats.cache_bytes > 0
    {evicted, {_, nil} = state} = compare(opts, state, max_cache_bytes: 0)
    assert evicted.stats.evictions == 1
    assert evicted.stats.cache_bytes == 0
    assert evicted.status == :complete
    {cold, _} = compare(opts, state)
    assert cold.stats.files_checked == 3
    assert cold.stats.ast_parses == first.stats.ast_parses
    assert_raise ArgumentError, fn -> Incremental.scan(opts, nil, max_cache_bytes: -1) end
    assert_raise ArgumentError, fn -> Incremental.scan(opts, nil, timeout_ms: 1.5) end

    assert_raise ArgumentError, fn ->
      Incremental.scan(opts, nil, timeout_ms: 1, timeout_ms: 2)
    end
  end

  test "a stale snapshot schema discards its associated checks", %{opts: opts} do
    {_, {snapshot, cache}} = compare(opts)
    obsolete = %{cache | snapshot: %{cache.snapshot | version: :obsolete}}
    {cold, _} = compare(opts, {snapshot, obsolete})
    assert cold.stats.files_checked == 3
    refute Map.has_key?(cold.stats, :checks_reused)
  end

  test "a bounded flow forces a full check and keeps the current strict decision", %{
    tmp_dir: root,
    opts: opts
  } do
    {_, state} = compare(opts)
    limit = Sobelow.Parse.Flow.Limits.bound(:variants)
    cases = Enum.map_join(1..limit, "\n", &"#{&1} -> #{&1}")

    write(root, "lib/caller.ex", """
    defmodule Entry do
      use Web, :controller
      def show(_, p) do
        case p["choice"] do
          #{cases}
          _ -> 0
        end
      end
    end
    """)

    {partial, {_, nil}} = compare(opts, state)
    assert partial.exit_status == 0
    assert partial.stats.fallbacks == 1
    assert [%{status: :analysis_limit, limit: :variants, value: ^limit}] = partial.diagnostics
    {strict, {_, nil}} = compare([strict: true] ++ opts, state)
    assert strict.exit_status == 2
    assert strict.status == :partial
    assert strict.diagnostics == partial.diagnostics
  end

  test "incomplete coverage, a failed scan and invalid requests never publish a generation", %{
    tmp_dir: root,
    opts: opts
  } do
    {_, {_, cache} = good} = compare(opts)
    write(root, "lib/caller.ex", "defmodule Entry do")
    {partial, {_, nil}} = compare([strict: true] ++ opts, good)
    assert partial.status == :partial
    assert partial.exit_status == 2
    assert partial.stats.fallbacks == 1
    assert [%{confidence: :low}] = partial.findings

    for file <- ~w(helper other), do: write(root, "lib/#{file}.ex", "def broken(")
    {failed, {_, nil}} = compare(opts, good)
    assert failed.status == :failed
    assert failed.exit_status == 2
    assert {:error, %ScanError{}} = Incremental.scan([baseline: "missing"] ++ opts, cache)
    project(root)
    write(root, "lib/caller.ex", constant())
    {recovered, _} = compare(opts, good)
    assert recovered.status == :complete
    assert [%{confidence: :low}] = recovered.findings
  end

  test "concurrent readers can branch from one generation through many edits", %{
    tmp_dir: root,
    opts: opts
  } do
    {_, state} = compare(opts)

    Enum.reduce(1..30, state, fn n, previous ->
      write(root, "lib/caller.ex", if(rem(n, 2) == 0, do: @caller, else: constant()))
      {report, next} = compare(opts, previous)
      assert report.stats.dependencies_changed == 1
      next
    end)

    1..24
    |> Task.async_stream(
      fn n ->
        extra = if rem(n, 2) == 0, do: [ignore_files: ["lib/caller.ex"]], else: []
        {report, _} = compare(extra ++ opts, state)
        assert report.exit_status == rem(n, 2)
      end,
      max_concurrency: 6,
      timeout: 15_000
    )
    |> Enum.each(fn {:ok, _} -> :ok end)
  end

  defmodule Gate do
    def manifest, do: %{namespace: "Gate", sobelow: ">= 0.0.0", rules: [__MODULE__]}

    def definition,
      do: %{id: "Gate/wait", name: "Gate.Wait", description: "Wait", inputs: [:function]}

    def check(%{path: "lib/helper.ex"}) do
      send(__MODULE__, {:checking, Scan.current()})

      receive do
        :continue -> []
      end
    end

    def check(_), do: []
  end

  test "cancellation during a check and a deadline cannot return a previous success", %{
    tmp_dir: root,
    opts: opts
  } do
    {_, {_, cache} = good} = compare(opts)
    true = Process.register(self(), Gate)
    blocked = Keyword.merge(opts, rule_packs: [Gate], only: ["Gate"])
    task = Task.async(fn -> Incremental.scan(blocked, cache) end)
    assert_receive {:checking, table}, 5000

    assert {:error, %{status: :failed, exit_status: 2, reason: :cancelled}} =
             Incremental.cancel(task)

    refute Process.alive?(task.pid)
    assert :ets.info(table) == :undefined

    assert {:error, %{status: :failed, exit_status: 2, reason: :timeout_ms, value: 25}} =
             Incremental.scan(blocked, cache, timeout_ms: 25)

    write(root, "lib/caller.ex", constant())
    {recovered, _} = compare(opts, good, timeout_ms: 5000)
    assert recovered.exit_status == 0
  end

  test "a completed but superseded task cannot publish a stale answer", %{
    tmp_dir: root,
    opts: opts
  } do
    {_, {_, cache} = good} = compare(opts)
    stale = Task.async(fn -> Incremental.scan(opts, cache) end)
    monitor = Process.monitor(stale.pid)
    assert_receive {:DOWN, ^monitor, :process, _, _}, 5000
    write(root, "lib/caller.ex", constant())
    {current, _} = compare(opts, good)
    assert current.exit_status == 0
    assert {:error, %{reason: :cancelled}} = Incremental.cancel(stale)
    refute_received {_, {:ok, _, _}}
  end
end
