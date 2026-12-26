defmodule Sobelow.IncrementalTest do
  use ExUnit.Case, async: false

  alias Sobelow.{Baseline, Incremental, Report, Request, Scan, ScanError}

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
    assert {:ok, result} = Sobelow.scan([incremental: cache || true] ++ limits ++ opts)
    assert result.snapshot == nil

    for report <- [warm, result] do
      assert Map.drop(report, [:snapshot, :incremental, :stats]) ==
               Map.drop(fresh, [:snapshot, :incremental, :stats])

      assert Report.render(report, "json-v2") == Report.render(fresh, "json-v2")

      assert Map.get(report.stats, :checks_run, 0) + Map.get(report.stats, :checks_reused, 0) ==
               Map.get(fresh.stats, :checks_run, 0)
    end

    {result, {warm.snapshot, result.incremental}}
  end

  test "the shared fixture applications preserve complete findings and coverage" do
    apps = Path.expand("../fixtures/apps", __DIR__)
    roots = Path.join(apps, "*") |> Path.wildcard() |> Enum.filter(&File.dir?/1)
    assert Path.join(apps, "basic") in roots
    assert Path.join(apps, "malformed") in roots

    for root <- roots do
      opts = [root: root, strict: true, skip: true, exit: :medium]
      {cold, state} = compare(opts)
      {warm, _} = compare(opts, state)

      if cold.status == :complete do
        assert warm.stats.files_checked == 0
      else
        assert is_nil(warm.incremental)
      end
    end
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
    assert accepted.stats.flow_files_reused == 1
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
    assert changed.stats.flow_files_evaluated == 1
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

  test "production settings are interpreted for the current application on every scan", %{
    tmp_dir: root,
    opts: opts
  } do
    opts = Keyword.put(opts, :only, ["Traversal.FileModule", "Config.HTTPS"])
    File.mkdir!(Path.join(root, "config"))
    write(root, "lib/caller.ex", constant())
    write(root, "config/prod.exs", "config :sample, https: true")
    {first, state} = compare(opts)
    assert first.exit_status == 0

    write(root, "mix.exs", "defmodule Project do\n def project, do: [app: :renamed]\nend")
    {renamed, state} = compare(opts, state)
    assert renamed.exit_status == 1
    assert Enum.any?(renamed.findings, &(&1.rule == Sobelow.Config.HTTPS))
    assert renamed.stats.files_checked == 3
    assert renamed.stats.flow_files_reused == 1

    write(root, "config/prod.exs", "config :renamed, https: true")
    {fixed, state} = compare(opts, state)
    assert fixed.exit_status == 0
    assert fixed.findings == first.findings
    assert fixed.stats.files_reused == 3

    write(root, "config/prod.exs", "config [")
    {partial, {_, nil}} = compare([strict: true] ++ opts, state)
    assert partial.status == :partial
    assert partial.exit_status == 2
    assert partial.counts.unparseable == 1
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
    assert changed.stats.flow_files_evaluated == 1

    write(root, "lib/select.ex", select)

    write(root, "lib/conflict.ex", ~S"""
    defmodule Store do
      def read(path, mode \\ :text), do: {path, mode}
    end
    """)

    {ambiguous, state} = compare(opts, state)
    assert [%{confidence: :low}] = ambiguous.findings
    assert ambiguous.stats.flow_files_evaluated == 1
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
    assert restored.stats.flow_files_evaluated == 1
    assert restored.stats.ast_parses == 1
    {excluded, _} = compare([ignore_files: ["lib/caller.ex"]] ++ opts, state)
    assert [%{confidence: :low}] = excluded.findings
  end

  test "a local definition shadows an imported helper and leaving scope restores it", %{
    tmp_dir: root,
    opts: opts
  } do
    write(root, "lib/caller.ex", """
    defmodule Entry do
      use Web, :controller
      import Store, only: [read: 1]
      def show(_, p), do: read(p)
    end
    """)

    {first, state} = compare(opts)
    assert [%{confidence: :high}] = first.findings
    write(root, "lib/local.ex", "defmodule Entry do\n def read(p), do: p\nend")
    {shadowed, state} = compare(opts, state)
    assert shadowed.stats.flow_files_evaluated == 1
    assert [%{confidence: :low}] = shadowed.findings
    {restored, _} = compare([ignore_files: ["lib/local.ex"]] ++ opts, state)
    assert restored.findings == first.findings
  end

  test "replayed evidence preserves first paths, URL ceilings and the loss of the last caller", %{
    tmp_dir: root,
    opts: opts
  } do
    write(root, "lib/alpha.ex", """
    defmodule Alpha do
      use Phoenix.LiveView
      def handle_params(params, _, _), do: Store.read(params["path"])
    end
    """)

    write(
      root,
      "lib/caller.ex",
      String.replace(@caller, "Store.read(p)", "{Store.read(p), Store.read(p)}")
    )

    write(root, "lib/last.ex", String.replace(@caller, "Entry", "Last"))
    {first, state} = compare(opts)
    assert [%{confidence: :high, code_flows: [url, request]}] = first.findings
    assert first.stats.flow_files_evaluated == 3
    File.rm!(Path.join(root, "lib/caller.ex"))
    {next, state} = compare(opts, state)
    assert [%{confidence: :high, code_flows: [^url, replacement]}] = next.findings
    assert next.stats.flow_files_reused == 2
    assert replacement != request

    File.rename!(Path.join(root, "lib/alpha.ex"), Path.join(root, "lib/z.ex"))
    {renamed, state} = compare(opts, state)
    assert [%{code_flows: [^replacement, moved]}] = renamed.findings
    assert renamed.stats.flow_files_reused == 1
    assert renamed.stats.flow_files_evaluated == 1
    File.rm!(Path.join(root, "lib/last.ex"))
    {capped, state} = compare(opts, state)
    assert [%{confidence: :low, code_flows: [^moved]}] = capped.findings
    assert capped.exit_status == 0
    File.rm!(Path.join(root, "lib/z.ex"))
    {last, _} = compare(opts, state)
    assert [%{confidence: :low, code_flows: []}] = last.findings
  end

  test "a private literal summary reflects all visits across cached and edited callers", %{
    tmp_dir: root,
    opts: opts
  } do
    write(root, "lib/helper.ex", """
    defmodule Store do
      def read(value), do: open(value)
      defp open(path), do: File.read(path)
    end
    """)

    write(root, "lib/caller.ex", constant())
    {fixed, state} = compare(opts)
    assert [%{evidence: :literal_argument}] = fixed.findings
    write(root, "lib/last.ex", String.replace(@caller, "read(p)", "read(Unknown.value())"))
    {unknown, state} = compare(opts, state)
    assert [%{evidence: :unresolved}] = unknown.findings
    assert unknown.stats.flow_files_reused == 1
    File.rm!(Path.join(root, "lib/last.ex"))
    {again, _} = compare(opts, state)
    assert again.findings == fixed.findings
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
    assert linked.stats.files_checked == 1
    assert linked.stats.dependencies_changed == 1
    write(root, "lib/unrelated.html.heex", "{@name}")
    {warm, state} = compare(opts, state)
    assert warm.stats.files_checked == 0
    preferred = "lib/page_html/show.html.eex"
    write(root, preferred, "<%= @name %>")
    {replaced, state} = compare(opts, state)
    assert replaced.stats.files_checked == 1
    refute Enum.any?(replaced.findings, &(&1.evidence == :template_assignment))
    File.rm!(Path.join(root, preferred))
    {restored, state} = compare(opts, state)
    assert restored.findings == linked.findings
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

  test "cached project headers keep declaration defaults and imports in scope", %{
    tmp_dir: root,
    opts: opts
  } do
    write(root, "lib/helper.ex", ~S"""
    defmodule Store do
      def read(prefix \\ :plain, raw, mode \\ :json)
      def read(_prefix, raw, _mode), do: Plug.Crypto.non_executable_binary_to_term(raw, [:safe])
      def other(raw, _mode \\ :plain), do: Plug.Crypto.non_executable_binary_to_term(raw, [:safe])
    end
    """)

    caller = """
    defmodule Entry do
      use Web, :controller
      import Store, only: [read: 2, other: 1]
      def show(_, params), do: read(:prefix, params["item"])
    end
    """

    opts = Keyword.put(opts, :only, ["Misc.BinToTerm"])
    write(root, "lib/caller.ex", caller)
    {first, state} = compare(opts)
    assert [%{vuln_line_no: 3}] = first.findings
    {cached, state} = compare(opts, state)
    assert cached.stats.files_checked == 0
    assert cached.findings == first.findings
    write(root, "lib/caller.ex", String.replace(caller, "read(:prefix, ", "other("))
    {changed, _} = compare(opts, state)
    assert changed.stats.files_checked == 1
    assert [%{vuln_line_no: 4}] = changed.findings
  end

  @spec cold_live_view(keyword(), String.t()) ::
          {keyword(), {Sobelow.Snapshot.t(), Incremental.t()}}
  defp cold_live_view(opts, render \\ "") do
    source = """
    defmodule PageLive do
      use Phoenix.LiveView
      def handle_event("preview", payload, socket) do
        {:noreply, assign(socket, :title, Other.echo(payload["name"]))}
      end
    """

    write(opts[:root], "lib/page_live.ex", [source, render, "end\n"])
    opts = Keyword.put(opts, :only, ["XSS.Raw"])
    {first, state} = compare(opts)
    assert [%{evidence: :event_path, code_flows: [_]}] = first.findings
    {opts, state}
  end

  test "a helper return value changes the event evidence in an unedited inline render", %{
    tmp_dir: root,
    opts: opts
  } do
    {opts, state} = cold_live_view(opts, ~s|  def render(assigns), do: ~H"{raw(@title)}"\n|)
    write(root, "lib/other.ex", "defmodule Other do\n def echo(_), do: 0\nend")
    {edited, _} = compare(opts, state)
    assert edited.stats.dependencies_changed == 1
    assert [%{code_flows: []}] = edited.findings
  end

  test "external LiveView templates receive fresh assignments from cached callers", %{
    tmp_dir: root,
    opts: opts
  } do
    write(root, "lib/page_live.html.heex", "{raw(@title)}")
    {opts, state} = cold_live_view(opts)
    {warm, state} = compare(opts, state)
    assert warm.stats.files_checked == 0
    assert warm.stats.checks_run == 1
    write(root, "lib/other.ex", "defmodule Other do\n def echo(_), do: 0\nend")
    {changed, _} = compare(opts, state)
    assert changed.stats.flow_files_reused == 1
    assert changed.stats.flow_files_evaluated == 1
    assert [%{code_flows: []}] = changed.findings
  end

  test "moving identical sources to another root and then removing them leaves no stale work", %{
    tmp_dir: root,
    opts: opts
  } do
    {_, state} = compare(opts)
    other = Path.join(root, "copy")
    project(other)
    opts = Keyword.put(opts, :root, other)
    {moved, state} = compare(opts, state)
    assert moved.stats.files_checked == 3
    assert moved.stats.flow_files_evaluated == 1
    refute Map.has_key?(moved.stats, :checks_reused)
    File.rm_rf!(Path.join(other, "lib"))
    File.mkdir!(Path.join(other, "lib"))
    {empty, {_, nil}} = compare(opts, state)
    assert empty.status == :empty
    assert empty.exit_status == 2
    assert empty.findings == []
    assert empty.stats.cache_bytes == 0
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

  test "the byte budget keeps useful rows, including when the next scan has different limits", %{
    tmp_dir: root,
    opts: opts
  } do
    {_, state} = compare(opts)
    {warm, state} = compare(opts, state)
    limit = warm.stats.cache_bytes - 1
    {limited, {_, cache} = state} = compare(opts, state, max_cache_bytes: limit)
    assert %Incremental{} = cache
    assert limited.stats.cache_bytes == :erlang.external_size(cache)
    assert limited.stats.cache_bytes <= limit
    assert limited.stats.evictions > 0
    {again, state} = compare(opts, state, max_cache_bytes: limit)
    assert again.stats.checks_reused == 3
    assert again.stats.cache_bytes <= limit
    write(root, "lib/caller.ex", constant())
    {changed, state} = compare(opts, state, max_cache_bytes: div(limit, 2))
    assert changed.stats.cache_bytes <= div(limit, 2)
    assert changed.stats.files_checked == 2
    {unlimited, _} = compare(opts, state)
    assert unlimited.stats.evictions == 0
    assert unlimited.findings == changed.findings
  end

  test "the request struct and all renderers keep cached literals private", %{
    tmp_dir: root,
    opts: opts
  } do
    write(root, "lib/other.ex", """
    defmodule Other do
      # sobelow_skip [bad]
      def echo(_), do: "CANARY_INCREMENTAL"
    end
    """)

    request = struct!(Request, [incremental: true] ++ opts)
    assert {:ok, first} = Sobelow.scan(request)
    refute inspect(first.incremental) =~ "CANARY_INCREMENTAL"
    assert {:ok, second} = Sobelow.scan(%{request | incremental: first.incremental})
    assert second.stats.checks_reused == 3
    assert [%{status: :invalid_directive}] = second.diagnostics
    assert {:ok, fresh} = Sobelow.scan(opts)
    assert fresh.incremental == nil

    for format <- ~w(txt json github sarif json-v2 compact flycheck quiet) do
      output = Report.render(second, format, verbose: true)
      assert output == Report.render(fresh, format, verbose: true)
      refute to_string(output) =~ "CANARY_INCREMENTAL"
    end
  end

  test "a zero budget evicts everything without shortening the scan", %{opts: opts} do
    {first, state} = compare(opts)
    assert first.stats.cache_bytes > 0
    {evicted, {_, nil} = state} = compare(opts, state, max_cache_bytes: 0)
    assert evicted.stats.evictions > 1
    assert evicted.stats.cache_bytes == 0
    assert evicted.status == :complete
    {cold, _} = compare(opts, state)
    assert cold.stats.files_checked == 3
    assert cold.stats.ast_parses == first.stats.ast_parses
  end

  test "a deadline covers ordinary scans and preserves validation failures", %{opts: opts} do
    Process.flag(:trap_exit, true)

    assert {:error, %ScanError{reason: :timeout_ms, value: 0}} =
             Sobelow.scan([timeout_ms: 0] ++ opts)

    assert {:error, %ScanError{reason: :invalid_request}} =
             Sobelow.scan([timeout_ms: 5000, baseline: "missing"] ++ opts)

    assert {:ok, report} = Sobelow.scan([timeout_ms: 5000] ++ opts)
    assert report.status == :complete
    assert is_nil(report.incremental)
    refute_receive {:EXIT, _, :normal}
  end

  test "invalid cache and deadline options fail before analysis", %{opts: opts} do
    for invalid <- [
          [incremental: true, snapshot: true],
          [incremental: :on],
          [incremental: %Sobelow.Snapshot{}],
          [incremental: true, max_cache_bytes: -1],
          [max_cache_bytes: 1],
          [timeout_ms: 1.5],
          [timeout_ms: 4_294_967_296],
          [timeout_ms: 1, timeout_ms: 2]
        ] do
      assert {:error, %ScanError{reason: :invalid_request}} = Sobelow.scan(invalid ++ opts)
    end
  end

  test "a stale cache version discards its associated checks", %{opts: opts} do
    {_, {snapshot, cache}} = compare(opts)
    assert {{_, _, snapshot_version}, _} = cache.version
    assert snapshot_version === snapshot.version
    obsolete = %{cache | version: :obsolete}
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

    assert {:error, %ScanError{}} =
             Sobelow.scan([incremental: cache, baseline: "missing"] ++ opts)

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
      send(__MODULE__, {:checking, Scan.current(), self()})

      receive do
        :continue -> []
      end
    end

    def check(_), do: []
  end

  defmodule WaitingPack do
    def manifest do
      send(__MODULE__, {:registering, self()})

      receive do
        :continue -> %{}
      end
    end
  end

  test "the deadline includes rule registration and stops the isolated process", %{opts: opts} do
    true = Process.register(self(), WaitingPack)
    request = [timeout_ms: 200, rule_packs: [WaitingPack]] ++ opts
    task = Task.async(fn -> Sobelow.scan(request) end)
    assert_receive {:registering, worker}, 5000
    assert {:error, %ScanError{reason: :timeout_ms, value: 200}} = Task.await(task)
    refute Process.alive?(worker)
  end

  defmodule Dynamic do
    def manifest, do: %{namespace: "Dynamic", sobelow: ">= 0.0.0", rules: [__MODULE__]}

    def definition,
      do: %{id: "Dynamic/state", name: "Dynamic.State", description: "State", inputs: [:function]}

    def check(%{path: "lib/helper.ex", ast: ast}) do
      case Agent.get(__MODULE__, & &1) do
        :fail -> raise "CANARY_PACK"
        :clear -> []
        :flag -> [%Sobelow.Rule.Match{node: ast, confidence: :high}]
      end
    end

    def check(_), do: []
  end

  test "trusted pack callbacks run on every scan, including after an external state change", %{
    opts: opts
  } do
    start_supervised!(%{
      id: Dynamic,
      start: {Agent, :start_link, [fn -> :clear end, [name: Dynamic]]}
    })

    {_, state} = compare(opts)
    custom = Keyword.merge(opts, rule_packs: [Dynamic], only: ["Traversal.FileModule", "Dynamic"])
    {clear, state} = compare(custom, state)
    assert clear.stats.snapshot_hits > 0
    refute Map.has_key?(clear.stats, :checks_reused)
    Agent.update(Dynamic, fn _ -> :flag end)
    {flagged, state} = compare(custom, state)
    assert Enum.any?(flagged.findings, &(&1.rule == Dynamic))
    refute Map.has_key?(flagged.stats, :flow_files_reused)
    Agent.update(Dynamic, fn _ -> :fail end)
    {failed, {_, nil}} = compare(custom, state)
    assert failed.status == :partial
    refute inspect(failed.diagnostics) =~ "CANARY_PACK"
    {back, _} = compare(opts, state)
    assert back.findings == clear.findings
    assert back.stats.files_checked == 3
  end

  test "cancellation during a check and a deadline cannot return a previous success", %{
    tmp_dir: root,
    opts: opts
  } do
    {_, {_, cache} = good} = compare(opts)
    true = Process.register(self(), Gate)
    blocked = Keyword.merge(opts, rule_packs: [Gate], only: ["Gate"])

    for timeout <- [:infinity, 5000] do
      task =
        Task.async(fn -> Sobelow.scan([incremental: cache, timeout_ms: timeout] ++ blocked) end)

      assert_receive {:checking, table, worker}, 5000
      owner = :ets.info(table, :owner)
      owner_ref = Process.monitor(owner)
      worker_ref = Process.monitor(worker)

      assert {:error, %{status: :failed, exit_status: 2, reason: :cancelled}} =
               Sobelow.cancel(task)

      refute Process.alive?(task.pid)
      assert_receive {:DOWN, ^owner_ref, :process, ^owner, _}, 5000
      assert_receive {:DOWN, ^worker_ref, :process, ^worker, _}, 5000
      assert :ets.info(table) == :undefined
    end

    assert {:error, %{status: :failed, exit_status: 2, reason: :timeout_ms, value: 25}} =
             Sobelow.scan([incremental: cache, timeout_ms: 25] ++ blocked)

    write(root, "lib/caller.ex", constant())
    {recovered, _} = compare(opts, good, timeout_ms: 5000)
    assert recovered.exit_status == 0
  end

  test "a completed but superseded task cannot publish a stale answer", %{
    tmp_dir: root,
    opts: opts
  } do
    {_, {_, cache} = good} = compare(opts)
    stale = Task.async(fn -> Sobelow.scan([incremental: cache] ++ opts) end)
    monitor = Process.monitor(stale.pid)
    assert_receive {:DOWN, ^monitor, :process, _, _}, 5000
    write(root, "lib/caller.ex", constant())
    {current, _} = compare(opts, good)
    assert current.exit_status == 0
    assert {:error, %{reason: :cancelled}} = Sobelow.cancel(stale)
    refute_received {_, {:ok, _}}
  end
end
