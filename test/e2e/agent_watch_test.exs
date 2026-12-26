defmodule Sobelow.Agent.WatchTest do
  use Sobelow.ScanCase, async: false

  alias Sobelow.Agent
  alias Sobelow.Agent.Watch
  alias Sobelow.Scan.Scheduler
  alias Sobelow.Verification

  @moduletag :tmp_dir
  @budget 1_000_000

  setup %{tmp_dir: dir} do
    root = Path.join(dir, "app")
    File.cp_r!(fixture_path("quality"), root)
    controller = Path.join(root, "lib/page_controller.ex")
    helper = Path.join(root, "lib/store.ex")
    source = File.read!(controller)

    edit =
      String.replace(source, ~s|Store.read(params["path"])|, ~s|Store.read(params["PRIVATE"])|)

    {:ok, task} = Verification.start(root: root, exit: :high, timeout_ms: 15_000)

    {:ok,
     task: task, root: root, controller: controller, helper: helper, source: source, edit: edit}
  end

  defp open(task) do
    host = self()
    pid = Watch.open(task, &send(host, {:feedback, &1}), max_cache_bytes: @budget)
    assert_receive {:feedback, %{changes: [], coverage: :complete}}, 5_000
    pid
  end

  test "the native runner shares the exact starting state with a later tool session", ctx do
    work = fn task ->
      File.write!(ctx.controller, ctx.edit)
      {feedback, _} = Agent.call(Agent.new(task), "sobelow_changes")
      assert [%{reasons: [:path_changed]}] = feedback.changes
      :done
    end

    assert {:ok, :done, %{decision: :needs_review, reasons: [:path_changed]}} =
             Verification.run([root: ctx.task.request.root], work)
  end

  test "the same session explains an unchanged helper, then verifies a revision", ctx do
    pid = open(ctx.task)
    File.write!(ctx.controller, ctx.edit)
    Watch.refresh(pid)
    assert_receive {:feedback, changes}, 5_000
    assert [%{reasons: [:path_changed]} = item] = changes.changes
    assert item.after.location.file == "lib/store.ex"
    assert item.first_changed_step == %{path: 1, step: 2}
    assert item.note =~ "different input"
    refute Jason.encode!(changes) =~ "PRIVATE"
    target = %{"scan" => changes.to, "finding" => item.after.ref}
    explanation = Watch.call(pid, "sobelow_explain", target)
    assert Enum.at(explanation.steps, 1).location.line == 11

    assert Watch.call(pid, "sobelow_rule", %{"rule" => item.rule_id}).name ==
             "Traversal.FileModule"

    assert Watch.call(pid, "sobelow_verify", target).decision == :needs_review

    File.write!(ctx.controller, ctx.source)

    assert %{decision: :pass, target: %{reasons: [:path_changed]}} =
             Watch.call(pid, "sobelow_verify", target)

    # A write after advisory verification still reaches the mandatory scan.
    File.write!(ctx.controller, "defmodule PRIVATE do")
    Watch.refresh(pid)
    assert_receive {:feedback, %{decision: :inconclusive, coverage: :partial}}, 5000
    {worker, _} = :sys.get_state(pid).worker
    ref = Process.monitor(worker)
    assert Watch.close(pid) == :ok
    assert_receive {:DOWN, ^ref, :process, ^worker, _}
    assert Verification.finish(ctx.task).decision == :inconclusive
  end

  test "analysis limits block completion and surface the bound without an expression", ctx do
    count = Sobelow.Parse.Flow.Limits.bound(:steps)
    lines = Enum.map_join(1..(count + 1), "\n", fn n -> "p#{n} = p#{n - 1}" end)

    File.write!(ctx.controller, """
    defmodule BoundedController do
      use SamplesWeb, :controller
      def show(_conn, p0) do
        #{lines}
        File.read(p#{count + 1})
      end
    end
    """)

    {reply, _} = Agent.call(Agent.new(ctx.task), "sobelow_verify")
    assert reply.decision == :inconclusive and reply.action == :review_analysis_limits
    assert reply.ci_reason == :incomplete_scan

    assert Enum.any?(reply.diagnostic_sites, fn site ->
             site.code == :analysis_limit and site.limit == :steps and site.value == count
           end)

    refute Jason.encode!(reply) =~ "File.read"
    assert Verification.finish(ctx.task).decision == :inconclusive
  end

  test "a lost worker reports failure and the next edit rebuilds the cache", ctx do
    pid = open(ctx.task)
    {worker, _} = :sys.get_state(pid).worker
    Process.exit(worker, :kill)
    assert_receive {:feedback, %{decision: :inconclusive, error: :scan_failed}}, 5000
    File.write!(ctx.controller, ctx.edit)
    Watch.refresh(pid)
    assert_receive {:feedback, %{total: 1, ok: true}}, 5000
    assert Watch.call(pid, "sobelow_scan").total == 15
    Watch.close(pid)
  end

  # Hold the worker at a known boundary without timers. Every refresh is
  # acknowledged by the coordinator before the obsolete result is released.
  defp paused do
    host = self()

    run = fn data, state ->
      send(host, {:ready, self(), data, state})

      receive do
        {:release, value} -> {value, value}
      end
    end

    pid =
      Scheduler.open(run, fn _, reply -> send(host, {:feedback, reply}) end, fn -> :failed end)

    assert_receive {:ready, worker, :refresh, nil}
    {pid, worker}
  end

  test "rapid saves invalidate successes, clears, failures and interactive replies" do
    {pid, worker} = paused()
    for _ <- 1..20, do: Watch.refresh(pid)
    assert Watch.call(pid, "sobelow_scan").error == :busy
    send(worker, {:release, :obsolete})
    assert_receive {:ready, ^worker, :refresh, :obsolete}
    refute_received {:feedback, _}
    send(worker, {:release, :current})
    assert_receive {:feedback, :current}

    request = Task.async(fn -> Watch.call(pid, "sobelow_verify") end)
    assert_receive {:ready, ^worker, {"sobelow_verify", %{}}, :current}
    Watch.refresh(pid)
    send(worker, {:release, :obsolete})
    assert Task.await(request).error == :stale_scan
    assert_receive {:ready, ^worker, :refresh, :obsolete}
    Watch.refresh(pid)
    Process.exit(worker, :kill)
    assert_receive {:ready, next, :refresh, nil}
    refute_received {:feedback, _}
    send(next, {:release, :recovered})
    assert_receive {:feedback, :recovered}
    Watch.close(pid)
  end

  test "closing during a request terminates work, releases the caller and discards pending edits" do
    {pid, worker} = paused()
    send(worker, {:release, :current})
    assert_receive {:feedback, :current}
    request = Task.async(fn -> Watch.call(pid, "sobelow_scan") end)
    assert_receive {:ready, ^worker, _, :current}
    Watch.refresh(pid)
    ref = Process.monitor(worker)
    Watch.close(pid)
    assert Task.await(request).error == :closed
    assert_receive {:DOWN, ^ref, :process, ^worker, _}
    refute_received {:feedback, _}
  end

  test "bounded feedback agrees with fresh scans across edits, renames, deletions and reversals",
       ctx do
    session = Agent.new(ctx.task, max_cache_bytes: @budget)
    helper = File.read!(ctx.helper)
    moved = ctx.helper <> ".moved.ex"
    warm = check(session)
    assert Agent.stats(warm).cache_bytes in 1..@budget
    cached = check(warm)
    assert Agent.stats(cached).files_reused == 2
    assert Agent.stats(cached).checks_reused > 0

    File.write!(ctx.controller, ctx.edit)
    changed = check(cached)
    File.rename!(ctx.helper, moved)
    renamed = check(changed)
    File.rm!(moved)
    deleted = check(renamed)
    File.write!(ctx.helper, helper)
    restored = check(deleted)
    File.write!(ctx.controller, "defmodule PRIVATE do")
    assert {%{decision: :inconclusive}, ^restored} = Agent.call(restored, "sobelow_changes")
    File.write!(ctx.controller, ctx.source)
    final = check(restored)
    assert length(final.recent) == 3
    assert Verification.finish(ctx.task).decision == :pass
  end

  defp check(session) do
    {feedback, next} = Agent.call(session, "sobelow_changes", %{"limit" => 25})
    {fresh, _} = Agent.call(Agent.new(session.task), "sobelow_changes", %{"limit" => 25})
    assert feedback.ok and public_data(feedback) == public_data(fresh)
    assert Agent.stats(next).cache_bytes <= session.max_cache_bytes

    assert hd(next.recent).data ==
             Verification.finish(session.task).proof |> elem(1) |> Map.fetch!(:data)

    next
  end

  defp public_data(reply) do
    json = Jason.encode!(reply)
    refute json =~ "PRIVATE"
    String.replace(json, ~r/"[FS][A-Za-z0-9_-]{16}"/, "\"ref\"")
  end

  test "a map with the task fields cannot start a feedback session", ctx do
    assert_raise ArgumentError, "expected a task and a non-negative max_cache_bytes", fn ->
      Agent.new(Map.from_struct(ctx.task))
    end
  end

  test "feedback is opt-in, bounded and kept out of mandatory scans", ctx do
    assert_raise ArgumentError, fn -> Agent.new(ctx.task, max_cache_bytes: -1) end
    assert_raise ArgumentError, fn -> Agent.new(ctx.task, root: "/") end
    {_, direct} = Agent.call(Agent.new(ctx.task), "sobelow_scan")
    assert direct.cache == nil
    small = check(Agent.new(ctx.task, max_cache_bytes: 1))
    assert Agent.stats(small).evictions > 0 and small.cache == nil
    session = check(Agent.new(ctx.task, max_cache_bytes: @budget))
    assert session.cache != nil
    assert {%{decision: :pass}, after_verify} = Agent.call(session, "sobelow_verify")
    assert after_verify.cache == session.cache
    assert after_verify.stats == session.stats
    refute Map.has_key?(ctx.task.initial, :cache)
    assert ctx.task.request.incremental == false
  end

  test "repeated feedback revalidates inputs and issues new references", ctx do
    session = Agent.new(ctx.task, max_cache_bytes: @budget)
    {first, warm} = Agent.call(session, "sobelow_scan")
    {second, cached} = Agent.call(warm, "sobelow_scan")
    assert first.scan != second.scan
    refute hd(first.findings).ref == hd(second.findings).ref
    assert %{unchanged_inputs: 1, checks_run: 0} = stats = Agent.stats(cached)
    assert stats.checks_reused == Agent.stats(warm).checks_run
    assert stats.cache_bytes == :erlang.external_size(cached.cache)
    assert stats.cache_bytes <= @budget
    refute Jason.encode!(second) =~ "unchanged_inputs"

    # A second task in the same checkout cannot use the first task's proof.
    {:ok, other} = Verification.start(root: ctx.root, only: ["Traversal"])
    {:ok, _, _, other_stats} = Verification.feedback(other, cached.cache, @budget)
    refute Map.has_key?(other_stats, :unchanged_inputs)

    stamp = File.stat!(ctx.controller).mtime

    File.write!(
      ctx.controller,
      String.replace(ctx.source, ~s|Store.read(params["path"])|, ~s|Store.read(params["name"])|)
    )

    File.touch!(ctx.controller, stamp)
    changed = check(cached)
    refute Map.has_key?(Agent.stats(changed), :unchanged_inputs)
    assert Verification.finish(ctx.task).reasons == [:path_changed]
    assert Agent.stats(check(changed)).unchanged_inputs == 1

    File.write!(Path.join(ctx.root, ".sobelow-skips"), "unused")
    refute Map.has_key?(Agent.stats(check(changed)), :unchanged_inputs)
    assert :skip_file_changed in Verification.finish(ctx.task).reasons
  end

  test "recent changes are checked first without losing other input checks", ctx do
    caller = Path.expand(ctx.controller)
    helper = Path.expand(ctx.helper)
    {:ok, _, cold, _} = Verification.feedback(ctx.task, nil, @budget)
    File.write!(caller, ctx.edit)
    {:ok, changed, cache, _} = Verification.feedback(ctx.task, cold, @budget)
    assert [{{:read, ^caller}, _} | _] = changed.manifest

    {:ok, warm, _, %{unchanged_inputs: 1}} = Verification.feedback(ctx.task, cache, @budget)
    assert warm.manifest == changed.manifest
    File.write!(helper, "\n" <> File.read!(helper))
    {:ok, moved, _, stats} = Verification.feedback(ctx.task, cache, @budget)
    refute Map.has_key?(stats, :unchanged_inputs)
    assert [{{:read, ^helper}, _} | _] = moved.manifest
    assert {:ok, fresh} = Verification.refresh(ctx.task)
    assert Enum.sort(moved.manifest) == Enum.sort(fresh.manifest)
    assert moved.data == fresh.data
  end

  test "a large manifest covers new files, removals and nested directory changes", ctx do
    folder = Path.join(ctx.root, "lib/groups/nested")
    File.mkdir_p!(folder)
    for i <- 1..150, do: File.write!(Path.join(folder, "source_#{i}.ex"), "# valid source")
    {:ok, task} = Verification.start(root: ctx.root, exit: :high)
    result = Verification.finish(task)
    assert Verification.confirm(task, result).decision == :pass
    session = Agent.new(task, max_cache_bytes: @budget) |> check() |> check()
    assert Agent.stats(session).unchanged_inputs == 1
    file = Path.join(folder, "source_149.ex")
    File.write!(file, "defmodule Incomplete do")
    assert Verification.confirm(task, result).decision == :inconclusive
    assert {%{decision: :inconclusive}, ^session} = Agent.call(session, "sobelow_changes")
    File.rm!(file)
    refute Map.has_key?(Agent.stats(check(session)), :unchanged_inputs)
    File.write!(file, "# valid source")
    assert Verification.confirm(task, result).decision == :pass
    File.rename!(folder, folder <> "_moved")
    assert Verification.confirm(task, result).reasons == [:stale_scan]
    File.ln_s!(folder <> "_moved", folder)
    assert {%{error: :outside_workspace}, ^session} = Agent.call(session, "sobelow_scan")
  end

  test "bounded reuse falls back to function checks when the observation does not fit", ctx do
    small = Agent.new(ctx.task, max_cache_bytes: 4_096) |> check() |> check()
    stats = Agent.stats(small)
    refute Map.has_key?(stats, :unchanged_inputs)
    assert stats.cache_bytes <= 4_096
    assert stats.evictions > 0
    assert Map.get(stats, :checks_run, 0) > 0
    assert Map.get(stats, :checks_reused, 0) > 0
  end

  test "evicted syntax is rebuilt without hiding a later edit or its reversal", ctx do
    # Include a project check so the handoff index must also be rebuilt.
    File.cp!(
      Path.join(fixture_path("clean_controls"), "lib/controls_web.ex"),
      Path.join(ctx.root, "lib/controls_web.ex")
    )

    for i <- 1..24 do
      definitions = for j <- 1..6, do: "  def pick_#{j}(x), do: {#{j}, x}\n"
      source = ["defmodule Entry#{i} do\n", definitions, "end\n"]
      File.write!(Path.join(ctx.root, "lib/entry_#{i}.ex"), source)
    end

    {:ok, task} = Verification.start(root: ctx.root, exit: :high)
    initial = check(Agent.new(task, max_cache_bytes: 16_384))
    assert Agent.stats(initial).evictions > 0
    File.write!(ctx.controller, ctx.edit)
    changed = check(initial)
    assert Agent.stats(changed).checks_only_files > 0
    assert Agent.stats(changed).checks_reused > 0
    assert Agent.stats(changed).evictions < Agent.stats(initial).evictions
    assert Verification.finish(task).decision == :needs_review
    File.write!(ctx.controller, ctx.source)
    restored = check(changed)
    assert Agent.stats(restored).checks_only_files > 0
    assert Verification.finish(task).decision == :pass
  end

  test "a changed or missing operator review file invalidates unchanged source", ctx do
    path = Path.join(ctx.tmp_dir, "outside.json")
    {:ok, report} = Sobelow.scan(root: ctx.root)
    {:ok, bytes} = Sobelow.Baseline.export(report, owner: "PRIVATE", reason: "PRIVATE")
    File.write!(path, bytes)
    {:ok, task} = Verification.start(root: ctx.root, baseline: path)
    warm = Agent.new(task, max_cache_bytes: @budget) |> check() |> check()
    assert Agent.stats(warm).unchanged_inputs == 1
    File.write!(path, bytes <> "\n")
    assert {%{error: :incompatible_reports}, ^warm} = Agent.call(warm, "sobelow_changes")
    File.rm!(path)
    assert {%{decision: :inconclusive}, ^warm} = Agent.call(warm, "sobelow_scan")
    File.write!(path, bytes)
    assert Agent.stats(check(warm)).unchanged_inputs == 1
  end
end
