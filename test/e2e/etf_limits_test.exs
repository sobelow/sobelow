defmodule Sobelow.ETFLimitsTest do
  use ExUnit.Case, async: false

  alias Sobelow.Editor.Diagnostics
  alias Sobelow.Parse.UncheckedTerms.{Limits, Reachability}
  alias Sobelow.{Agent, Report, Request, ScanError, Verification}

  @moduletag :tmp_dir
  @reader """
  defmodule Archive.Reader do
    alias Plug.Crypto, as: Codec
    def decode(bytes), do: bytes |> Codec.non_executable_binary_to_term([:safe])
  end
  """

  setup %{tmp_dir: root} do
    File.mkdir_p!(Path.join(root, "lib"))
    write(root, "mix.exs", "defmodule Project do\n def project, do: [app: :sample]\nend")
    write(root, "lib/reader.ex", @reader)

    opts = [
      root: root,
      only: ["Misc.BinToTerm"],
      router: :none,
      skip: true,
      strict: true,
      exit: :high
    ]

    {:ok, root: root, opts: opts}
  end

  defp write(root, path, bytes), do: File.write!(Path.join(root, path), bytes)

  defp entry(root, code),
    do: write(root, "lib/entry.ex", "defmodule Entry do\n" <> code <> "end\n")

  defp report(opts) do
    assert {:ok, report} = Sobelow.scan(opts)
    report
  end

  defp decoded(report), do: Jason.decode!(Report.render(report, "json-v2"))

  defp compare(opts, cache) do
    fresh = report(opts)
    reused = report([incremental: cache] ++ opts)
    omit = [:snapshot, :incremental, :stats]
    assert Map.drop(reused, omit) == Map.drop(fresh, omit)
    assert decoded(reused) == decoded(fresh)
    reused
  end

  defp chain(root) do
    entry(root, """
      def read(conn), do: one(conn.params["PRIVATE"])
      defp one(value), do: two(value)
      defp two(value), do: three(value)
      defp three(value), do: four(value)
      defp four(value), do: Archive.Reader.decode(value)
    """)
  end

  test "irrelevant entries cannot exhaust the budget of a reachable decoder", %{
    root: root,
    opts: opts
  } do
    entry(root, """
      def unrelated(conn), do: loop(conn.params)
      defp loop(value), do: loop(value)
      def other(conn), do: conn.params |> Other.decode() |> loop()
      def quoted(conn), do: quote(do: Archive.Reader.decode(unquote(conn))) && loop(conn)
      def indirect(conn), do: conn.params.decode && loop(conn.params)
      def read(conn), do: conn.params["input"] |> unpack()
      defp unpack(bytes) do
        import Archive.Reader, only: [decode: 1]
        bytes |> decode()
      end
    """)

    result = report(opts)
    assert result.status == :complete
    assert result.diagnostics == []
    assert result.stats.etf_entries == 5
    assert result.stats.etf_candidates == 1
    assert [%{path: "lib/reader.ex", vuln_line_no: 3}] = result.findings
  end

  test "a cross-file edit and reversal rebuild reachability even when callers are reused",
       %{root: root, opts: opts} do
    entry(root, """
      def read(conn), do: Bridge.pass(conn.params["input"])
    """)

    bridge = "defmodule Bridge do\n def pass(bytes), do: bytes\nend"
    write(root, "lib/bridge.ex", bridge)
    before = compare(opts, true)
    assert before.stats.etf_candidates == 0
    assert before.findings == []

    write(
      root,
      "lib/bridge.ex",
      String.replace(bridge, "do: bytes", "do: Archive.Reader.decode(bytes)")
    )

    during = compare(opts, before.incremental)
    assert %{files_reused: 2, checks_reused: 2, files_checked: 1} = during.stats
    assert during.stats.etf_candidates == 1
    assert [_] = during.findings

    write(root, "lib/bridge.ex", bridge)
    restored = compare(opts, during.incremental)
    assert %{files_reused: 2, checks_reused: 2, files_checked: 1} = restored.stats
    assert decoded(restored) == decoded(before)
  end

  test "an overrun belongs to its entry and never certifies a partial result",
       %{root: root, opts: opts} do
    chain(root)
    partial = compare(opts, true)
    assert partial.status == :partial and partial.exit_status == 2
    assert partial.incremental == nil
    refute Map.has_key?(partial.inputs, :etf_limits)

    assert [
             %{
               "file" => "lib/entry.ex",
               "line" => 2,
               "column" => 7,
               "rule_id" => "SBLW014",
               "status" => "analysis_limit",
               "reason" => "depth_limit",
               "limit" => "etf_depth",
               "value" => 5,
               "attempted" => 6
             }
           ] = decoded(partial)["diagnostics"]

    assert {:error, failed} = Verification.start(opts)
    assert failed.decision == :inconclusive and failed.reasons == [:incomplete_coverage]
    summary = Verification.summary(failed)
    assert summary.analysis_limits == %{depth_limit: 1}
    assert summary.action == :review_analysis_limits
    refute Jason.encode!(summary) =~ "entry.ex"

    assert [%{code: "coverage", line: 2, column: 7, message: message}] =
             Diagnostics.entries(partial)

    assert message =~ "SBLW014"
    assert message =~ "etf_depth 5, attempted 6"
    refute message =~ "PRIVATE"

    [etf_depth: 6] = more = Diagnostics.options(%{"etf_depth" => 6})
    complete = compare(more ++ opts, true)
    assert complete.status == :complete
    assert complete.inputs.etf_limits.etf_depth == 6
    assert [%{path: "lib/reader.ex", vuln_line_no: 3}] = complete.findings
    assert compare(opts, complete.incremental).status == :partial
  end

  test "entry-specific limits survive tool and host redaction after a change", %{
    root: root,
    opts: opts
  } do
    entry(root, "  def read(conn), do: conn.params\n")
    assert {:ok, task} = Verification.start(opts)
    session = Agent.new(task, max_cache_bytes: 1_000_000)
    chain(root)

    for tool <- ["sobelow_scan", "sobelow_changes", "sobelow_verify"] do
      {answer, ^session} = Agent.call(session, tool)
      assert answer.decision == :inconclusive and answer.coverage == :partial

      assert [
               %{
                 rule_id: "SBLW014",
                 reason: :depth_limit,
                 attempted: 6,
                 location: %{file: "lib/entry.ex", line: 2}
               }
             ] = answer.diagnostic_sites

      refute Jason.encode!(answer) =~ "PRIVATE"
      refute Jason.encode!(answer) =~ root
    end

    result = Verification.finish(task)
    assert result.decision == :inconclusive and result.ci_exit == 2
    assert [%{limit: :etf_depth, value: 5, attempted: 6}] = result.diagnostics
  end

  test "each bound has its own reason and each entry has its own counters", %{
    root: root,
    opts: opts
  } do
    entry(root, """
      def first(conn), do: choose(conn.params["input"])
      def second(conn), do: choose(conn.params["input"])
      defp choose("fixed"), do: :ok
      defp choose(input), do: if ready?(), do: Archive.Reader.decode(input), else: nil
    """)

    for {key, reason, attempted} <- [
          {:etf_evaluations, :evaluation_limit, 3},
          {:etf_clauses, :clause_limit, 2},
          {:etf_branches, :alternative_limit, 2}
        ] do
      result = report([{key, 1} | opts])
      assert result.status == :partial and result.exit_status == 2
      assert Enum.map(result.diagnostics, & &1.line) |> Enum.sort() == [2, 3]

      for diagnostic <- result.diagnostics do
        assert %{limit: ^key, reason: ^reason, value: 1, attempted: ^attempted} = diagnostic
      end
    end

    allowed = [etf_evaluations: 4, etf_clauses: 3, etf_branches: 2] ++ opts
    assert %{status: :complete, findings: [_]} = report(allowed)
  end

  test "limits are validated and pinned across reports, tasks and concurrent scans",
       %{root: root, opts: opts} do
    defaults = %{etf_depth: 5, etf_clauses: 12, etf_evaluations: 256, etf_branches: 256}
    assert Limits.defaults() == defaults
    assert Map.take(Request.new!(opts), Limits.keys()) == defaults

    for {key, cap} <- [etf_depth: 32, etf_clauses: 64, etf_evaluations: 4096, etf_branches: 4096] do
      assert Map.fetch!(Request.new!([{key, cap} | opts]), key) == cap

      for value <- [0, -1, cap + 1, "5", :infinity, nil] do
        assert {:error, %ScanError{}} = Sobelow.scan([{key, value} | opts])
      end
    end

    chain(root)

    [first, partial, second] =
      [6, 5, 7]
      |> Task.async_stream(fn n -> report([etf_depth: n] ++ opts) end)
      |> Enum.map(fn {:ok, result} -> result end)

    assert partial.status == :partial
    assert first.status == :complete and second.status == :complete
    assert {:error, :incompatible_reports} = Report.compare(first, second)
    {:ok, task} = Verification.start([etf_depth: 6] ++ opts)
    changed = %{task | request: %{task.request | etf_depth: 7}}
    assert Verification.finish(changed).reasons == [:policy_changed]
    assert Verification.finish(task).decision == :pass
  end

  test "changing a literal argument can end recursion while a repeated state stays incomplete",
       %{root: root, opts: opts} do
    source = """
      def read(conn), do: step(:start, conn.params["input"])
      defp step(:start, bytes), do: step(:finish, bytes)
      defp step(:finish, bytes), do: Archive.Reader.decode(bytes)
    """

    entry(root, source)
    assert %{status: :complete, findings: [_]} = complete = compare(opts, true)

    entry(root, String.replace(source, "do: step(:finish", "do: step(:start"))
    loop = compare(opts, complete.incremental)
    assert loop.status == :partial
    assert [%{reason: :recursive_call, line: 2}] = loop.diagnostics
    refute Map.has_key?(hd(loop.diagnostics), :value)
    entry(root, source)
    assert decoded(compare(opts, complete.incremental)) == decoded(complete)
  end

  test "a zero-arity helper resolves in its own module without running the project",
       %{root: root, opts: opts} do
    helper = """
    defmodule Select do
      alias Archive.Reader, as: Target
      def reader(), do: Target
    end
    """

    write(root, "lib/select.ex", helper)

    entry(root, """
      alias Select, as: Source
      def read(conn), do: relay(conn.params["input"])
      defp relay(mod \\\\ Source.reader(), bytes, _opts \\\\ %{})
      defp relay(mod, bytes, _opts), do: bytes |> mod.decode()
    """)

    assert %{status: :complete, findings: [_]} = first = compare(opts, true)

    for body <- [
          "defp reader(), do: Target",
          "def reader() when true, do: Target",
          "def reader(), do: runtime()",
          "def reader(), do: Target\n  def reader(), do: Other"
        ] do
      write(root, "lib/select.ex", String.replace(helper, "def reader(), do: Target", body))
      result = compare(opts, first.incremental)
      assert result.status == :partial
      assert [%{reason: :nonliteral_default, rule_id: "SBLW014"}] = result.diagnostics
    end

    write(root, "lib/select.ex", helper)
    assert decoded(compare(opts, first.incremental)) == decoded(first)
  end

  test "a literal __MODULE__ default preserves the defining module", %{root: root, opts: opts} do
    entry(root, """
      def read(conn), do: relay(conn.params["input"])
      defp relay(bytes, target \\\\ __MODULE__), do: target.run(bytes)
      def run(bytes), do: Archive.Reader.decode(bytes)
    """)

    assert %{status: :complete, findings: [_]} = report(opts)
  end

  test "tagged tuples can terminate, but growing containers alone do not prove progress",
       %{root: root, opts: opts} do
    entry(root, """
      def read(conn), do: step({:start, conn.params["input"]})
      defp step({:start, bytes}), do: step({:wrapped, bytes, 1})
      defp step({:wrapped, bytes, _}), do: step({:finish, bytes})
      defp step({:finish, bytes}), do: Archive.Reader.decode(bytes)
    """)

    assert %{status: :complete, findings: [_]} = report(opts)

    entry(root, """
      def read(conn), do: step(conn.params["input"])
      defp step(bytes), do: if done?(), do: Archive.Reader.decode(bytes), else: step([bytes, bytes])
    """)

    result = report([etf_depth: 32] ++ opts)
    assert result.status == :partial and length(result.findings) == 1
    assert [%{reason: :recursive_call}] = result.diagnostics
  end

  test "ordinary dispatch retains evidence from the full set of implementation clauses",
       %{root: root, opts: opts} do
    entry(root, """
      def read(conn), do: unpack(:plain, conn.params["input"])
      defp unpack(:plain, bytes), do: bytes
      defp unpack(:encoded, bytes), do: Archive.Reader.decode(bytes)
    """)

    first = compare(opts, true)
    assert first.status == :complete
    assert [%{path: "lib/reader.ex", code_flows: [_]}] = first.findings
    assert compare([etf_depth: 8] ++ opts, first.incremental).findings == first.findings
  end

  test "a failed reachability walk falls back to evaluating every caller" do
    entries = [%{module: [:Entry]}, %{module: [:Other]}]

    assert {^entries, plan} =
             Reachability.select(entries, %{functions: %{}}, fn _ -> raise "unknown shape" end)

    assert Reachability.possible?(plan, {[:Other], :read, 1})
    assert is_nil(Reachability.handoff_tail([:unknown], %{}, %{live: plan}))
  end

  test "a handoff-only block can stop after its last decoder only without a decoded binding",
       %{root: root, opts: opts} do
    source = """
      def read(conn), do: route(conn.params)
      defp route(data) do
        if enabled?() do
          Archive.Reader.decode(data)
        else
          output = repeat(data)
          finish(output)
        end
      end
      defp repeat(data), do: repeat(data)
      defp finish(value), do: value
    """

    entry(root, source)
    before = compare(opts, true)
    assert before.status == :complete and length(before.findings) == 1

    entry(root, String.replace(source, "finish(output)", "Archive.Reader.decode(output)"))
    linked = compare(opts, before.incremental)
    assert [%{reason: :recursive_call}] = linked.diagnostics

    entry(root, """
      def read(conn) do
        term = Archive.Reader.decode(conn.params)
        selected = finish(term)
        Consumer.send(selected)
      end
      defp finish(value), do: value
    """)

    retained = compare(opts, before.incremental)
    assert retained.status == :complete and length(retained.findings) == 1

    entry(root, """
      def read(conn), do: Archive.Reader.decode(transform(conn.params))
      defp transform(data) do
        item = data
        finish(item)
      end
      defp finish(value), do: value
    """)

    needed = compare(opts, retained.incremental)
    assert needed.status == :complete and length(needed.findings) == 1
    entry(root, source)
    assert decoded(compare(opts, needed.incremental)) == decoded(before)
  end

  test "a depth overrun keeps provenance in request fields, maps and branch results",
       %{root: root, opts: opts} do
    entry(root, """
      def field(conn), do: Archive.Reader.decode(conn.assigns)
      def fields(conn), do: Archive.Reader.decode(%{payload: conn.params})
      def updated(conn, data), do: Archive.Reader.decode(%{data | payload: conn.params})
      def chosen(conn), do: Archive.Reader.decode(if enabled?(), do: nil, else: conn.params)
    """)

    limited = report([etf_depth: 1] ++ opts)
    assert limited.status == :partial
    assert Enum.sort(Enum.map(limited.diagnostics, & &1.line)) == [2, 3, 4, 5]
    assert Enum.all?(limited.diagnostics, &(&1.reason == :depth_limit))
  end

  test "nested calls can exhaust the last remaining evaluation between clauses",
       %{root: root, opts: opts} do
    entry(root, """
      def read(conn), do: choose(conn.params["input"])
      defp choose("constant"), do: nil
      defp choose(raw), do: Archive.Reader.decode(raw)
    """)

    partial = report([etf_evaluations: 3] ++ opts)
    assert partial.status == :partial
    assert [%{reason: :evaluation_limit, value: 3, attempted: 4}] = partial.diagnostics
    assert %{status: :complete, findings: [_]} = report([etf_evaluations: 4] ++ opts)
  end

  test "an unresolved cycle is actionable even without a numeric bound",
       %{root: root, opts: opts} do
    entry(root, """
      def read(conn), do: relay(conn.params)
      defp relay(data) when is_binary(data), do: Archive.Reader.decode(data)
      defp relay(data), do: relay(data)
    """)

    assert {:error, result} = Verification.start(opts)
    assert result.decision == :inconclusive
    assert [%{rule_id: "SBLW014", reason: :recursive_call, line: 2} = site] = result.diagnostics
    refute Map.has_key?(site, :limit)
    assert Verification.summary(result).analysis_limits == %{recursive_call: 1}
  end

  test "only an eligible clause with a matching decoder can consume an entry budget",
       %{root: root, opts: opts} do
    entry(root, """
      def read(:skip, conn), do: loop(conn.params)
      def read(:use, conn), do: Archive.Reader.decode(conn.params["input"])
      def wrong(conn), do: Other.non_executable_binary_to_term(loop(conn), [:safe])
      defp loop(input), do: loop(input)
    """)

    result = report(opts)
    assert result.status == :complete and result.diagnostics == []
    assert result.stats.etf_entries == 3 and result.stats.etf_candidates == 1
    assert [%{code_flows: [_]}] = result.findings
  end

  test "dynamic calls follow reachable module values across edits and pipes",
       %{root: root, opts: opts} do
    entry(root, """
      def read(conn), do: send_to(choose(), conn.params["input"])
      defp send_to(module, raw), do: raw |> module.decode()
      defp choose(), do: Other
    """)

    file = Path.join(root, "lib/entry.ex")
    source = File.read!(file)
    before = compare(opts, true)
    assert before.stats.etf_candidates == 0
    assert before.findings == []
    File.write!(file, String.replace(source, "do: Other", "do: Archive.Reader"))
    during = compare(opts, before.incremental)
    assert during.stats.etf_candidates == 1
    assert [%{path: "lib/reader.ex"}] = during.findings
    File.write!(file, source)
    assert decoded(compare(opts, during.incremental)) == decoded(before)
  end

  test "only a terminal helper without decoded inputs can skip a request-only cycle",
       %{root: root, opts: opts} do
    source = """
      def read(conn) do
        if enabled?() do
          Archive.Reader.decode(conn.params["input"])
        else
          reply(conn.params)
        end
      end
      defp reply(raw), do: reply(raw)
    """

    entry(root, source)
    assert %{status: :complete, findings: [_]} = before = compare(opts, true)

    for expr <- [
          ~s|reply(Archive.Reader.decode(conn.params["body"]))|,
          ~s|Archive.Reader.decode(reply(conn.params))|,
          "reply(conn.params) |> Archive.Reader.decode()",
          ~s|raw = reply(conn.params); Archive.Reader.decode(raw)|,
          ~s|case reply(conn.params) do raw -> Archive.Reader.decode(raw) end|,
          ~s|with raw <- reply(conn.params), do: Archive.Reader.decode(raw)|
        ] do
      entry(root, String.replace(source, "reply(conn.params)", expr))
      partial = compare(opts, before.incremental)
      assert partial.status == :partial, expr
      assert [%{reason: :recursive_call, line: 2}] = partial.diagnostics
    end
  end
end
