Code.require_file("../../examples/rule_pack/lib/example_pack.ex", __DIR__)

defmodule Sobelow.AgentTest do
  use Sobelow.ScanCase, async: false
  import ExUnit.CaptureIO

  alias Sobelow.{Agent, Baseline, Verification}

  @moduletag :tmp_dir

  defmodule Pack do
    def manifest, do: %{namespace: "Custom", sobelow: ">= 0.0.0", rules: [__MODULE__]}

    def definition do
      %{
        name: "Custom.Sample",
        id: "Custom/sample",
        description: String.duplicate("X", 1200),
        help: "Check path. " <> String.duplicate("⅘", 1500),
        inputs: [:function]
      }
    end

    def check(input), do: Sobelow.Rule.dynamic_calls(input, :read, [:File], 0)
  end

  defmodule LongRule do
    @doc false
    @spec definition() :: Sobelow.Rule.definition()
    def definition do
      %{
        Pack.definition()
        | name: String.pad_trailing("Custom.Sample", 257, "A"),
          id: String.pad_trailing("Custom/sample", 257, "a")
      }
    end

    @doc false
    @spec check(Sobelow.Rule.Input.t()) :: [Sobelow.Rule.Match.t()]
    defdelegate check(input), to: Pack
  end

  defmodule BoundaryPack do
    @doc false
    @spec manifest() :: map()
    def manifest, do: %{Pack.manifest() | rules: [__MODULE__, LongRule]}

    @doc false
    @spec definition() :: Sobelow.Rule.definition()
    def definition do
      rule = LongRule.definition()
      %{rule | name: binary_part(rule.name, 0, 256), id: binary_part(rule.id, 0, 256)}
    end

    @doc false
    @spec check(Sobelow.Rule.Input.t()) :: [Sobelow.Rule.Match.t()]
    defdelegate check(input), to: Pack
  end

  defmodule PipelinePack do
    @behaviour Sobelow.RulePack
    @behaviour Sobelow.Rule

    @impl true
    def manifest,
      do: %{
        ExamplePack.manifest()
        | rules: [ExamplePack.Choice, ExamplePack.ReviewPipeline, __MODULE__]
      }

    @impl true
    def definition do
      rule = ExamplePack.ReviewPipeline.definition()

      %{
        rule
        | id: String.pad_trailing(rule.id, 257, "a"),
          name: String.pad_trailing(rule.name, 257, "A")
      }
    end

    @impl true
    defdelegate check(input), to: ExamplePack.ReviewPipeline
  end

  setup %{tmp_dir: dir} do
    root = Path.join(dir, "app")
    File.cp_r!(fixture_path("quality"), root)
    file = Path.join(root, "lib/page_controller.ex")
    original = File.read!(file)

    changed =
      original
      |> String.replace(~s|Store.read(params["path"])|, ~s|Store.read("guide.txt")|)
      |> String.replace(
        ~s|from_constant("guide.txt")|,
        ~s|from_constant(params["PRIVATE_FIELD"])|
      )

    {:ok, task} = Verification.start(root: root, exit: :high)

    {:ok,
     root: root, controller: file, changed: changed, original: original, session: Agent.new(task)}
  end

  defp call(session, name, input \\ %{}) do
    assert {%{schema_version: 1, ok: true} = reply, next} =
             Agent.call(session, "sobelow_" <> name, input)

    json = Jason.encode!(reply)

    refute String.contains?(json, [
             "PRIVATE",
             "params[",
             "path_digest",
             "fingerprint",
             "v2:",
             "from_constant",
             "File.read("
           ])

    {reply, next}
  end

  defp error(session, name, args, reason) do
    assert {%{ok: false, error: ^reason} = result, ^session} = Agent.call(session, name, args)
    refute Jason.encode!(result) =~ "PRIVATE"
    result
  end

  test "a short summary leads to a cross-file explanation, rule and fresh verification", %{
    session: session,
    controller: file,
    changed: changed,
    original: original
  } do
    File.write!(file, changed)
    {page, next} = call(session, "changes", %{"limit" => 1})
    assert page.total == 2 and page.next_offset == 1 and page.truncated
    assert page.from == page.start
    assert page.advisory and page.decision == :needs_review
    assert :path_added in page.reasons and :path_lost in page.reasons
    assert page.ci_exit == 1
    assert page.ci_reason == :finding_threshold_met
    assert [first] = page.changes
    assert first.kind == :changed and :path_added in first.reasons
    assert first.rule_id == "SBLW019"
    assert first.after.confidence == "high" and first.before.confidence == "low"

    {last, next} = call(next, "changes", %{"from" => page.from, "to" => page.to, "offset" => 1})
    assert last.next_offset == nil and last.truncated
    assert last.reasons == page.reasons
    assert [second] = last.changes
    assert :path_lost in second.reasons and second.after.location.file == "lib/store.ex"

    input = %{"scan" => page.from, "finding" => second.before.ref}
    {explain, next} = call(next, "explain", Map.put(input, "limit", 2))
    assert explain.verify_arguments == input
    assert explain.paths == 1
    assert explain.finding.argument == 0
    assert explain.next_offset == 2
    {rest, next} = call(next, "explain", Map.put(input, "offset", 2))
    steps = explain.steps ++ rest.steps
    assert Enum.map(steps, & &1.step) == Enum.to_list(1..length(steps))
    assert Enum.at(steps, 1).location.line == 11
    assert Enum.at(steps, 1).location.file == "lib/page_controller.ex"
    assert List.last(steps).location.file == "lib/store.ex"
    {rule, next} = call(next, "rule", %{"rule" => explain.finding.rule_id})
    assert rule.name == "Traversal.FileModule"
    assert rule.regression_test =~ "authorized"

    {verification, next} = call(next, "verify", explain.verify_arguments)
    assert verification.decision == :needs_review and verification.advisory
    assert verification.reasons == page.reasons
    assert verification.target.after.basis == "unresolved"
    assert verification.total == 2
    assert verification.target.from == page.from

    input = %{"scan" => page.to, "finding" => first.after.ref}
    assert first.explain_arguments == input
    {edited, next} = call(next, "explain", first.explain_arguments)
    File.write!(file, original)
    {revised, next} = call(next, "verify", edited.verify_arguments)
    assert revised.decision == :pass and revised.changes == []
    assert revised.target.after.confidence == "low"
    assert :path_lost in revised.target.reasons
    assert revised.target.from == page.to
    assert revised.target.after.ref != first.after.ref
    assert {same, _} = call(next, "verify")
    assert same.target == nil and same.decision == :pass
    File.write!(file, changed)
    assert Verification.finish(session.task).decision == :needs_review
  end

  test "only changes relative to task start carry the advisory policy", %{
    session: session,
    controller: file,
    original: original,
    root: root
  } do
    {same, current} = call(session, "changes")
    assert same.advisory and same.decision == :pass and same.reasons == []

    File.write!(
      file,
      String.replace(original, ~s|Store.read(params["path"])|, ~s|Store.read(params["name"])|)
    )

    {changed, current} = call(current, "changes")
    assert changed.decision == :needs_review and changed.reasons == [:path_changed]
    File.write!(file, original)
    {delta, current} = call(current, "changes", %{"from" => changed.to})
    assert delta.total == 1
    refute Map.has_key?(delta, :decision)
    refute Map.has_key?(delta, :advisory)
    {restored, _} = call(current, "changes", %{"to" => delta.to})
    assert restored.decision == :pass
    File.write!(Path.join(root, ".sobelow-skips"), "unused")
    {skips, _} = call(current, "changes")
    assert skips.total == 0 and skips.decision == :needs_review
    assert skips.reasons == [:skip_file_changed]
    assert skips.reasons == Verification.finish(session.task).reasons
  end

  test "scan paging pins a revision and binds both references", %{
    session: session,
    controller: file,
    changed: changed
  } do
    {first, next} = call(session, "scan", %{"limit" => 5})
    assert first.total == 15 and first.next_offset == 5 and first.truncated
    assert first.coverage == :complete and first.diagnostics == %{missing_router: 1}
    assert first.by_confidence == %{"high" => 7, "medium" => 5, "low" => 3}
    assert first.unsuppressed == 15 and first.suppressed == 0
    assert first.files.scanned == 2
    assert length(first.findings) == 5

    File.write!(file, changed)
    {last, next} = call(next, "scan", %{"scan" => first.scan, "offset" => 5})
    assert length(last.findings) == 10 and is_nil(last.next_offset)
    {all, next} = call(next, "scan", %{"scan" => first.scan, "limit" => 25})
    assert all.findings == first.findings ++ last.findings
    refute all.truncated
    {start, next} = call(next, "scan", %{"scan" => "start"})
    assert start.scan == first.start

    [item | _] = first.findings
    ref = %{"scan" => first.scan, "finding" => item.ref}
    missing = error(Agent.new(session.task), "sobelow_explain", ref, :unknown_scan)
    assert missing.hint =~ "unavailable"
    refute Map.has_key?(missing, :retry_arguments)
    mismatch = error(next, "sobelow_explain", %{ref | "scan" => first.start}, :unknown_finding)
    assert mismatch.retry_arguments == ref
    wrong = error(next, "sobelow_verify", %{ref | "finding" => "PRIVATE"}, :unknown_finding)
    assert wrong.hint =~ "verify_arguments"
    refute Map.has_key?(wrong, :retry_arguments)
    last = Enum.reduce(1..3, next, fn _, acc -> elem(call(acc, "scan"), 1) end)
    expired = error(last, "sobelow_verify", ref, :unknown_scan)
    refute Map.has_key?(expired, :retry_arguments)
    error(last, "sobelow_scan", %{"scan" => first.scan}, :unknown_scan)
    error(last, "sobelow_changes", %{"from" => first.scan}, :unknown_scan)
    assert {retained, _} = call(last, "scan", %{"scan" => first.start})
    assert retained == start
  end

  for budget <- [0, 1_000_000] do
    test "new results keep their oldest source usable with cache budget #{budget}", %{
      session: session,
      root: root
    } do
      session = Agent.new(session.task, max_cache_bytes: unquote(budget))
      {oldest, session} = call(session, "scan", %{"limit" => 25})
      {middle, session} = call(session, "scan")
      {latest, session} = call(session, "scan")
      store = Enum.find(oldest.findings, &(&1.location.file == "lib/store.ex"))
      target = %{"scan" => oldest.scan, "finding" => store.ref}
      File.rm!(Path.join(root, store.location.file))

      {delta, compared} = call(session, "changes", %{"from" => oldest.scan, "limit" => 1})
      assert delta.from == oldest.scan
      assert [removed] = delta.changes
      assert removed.explain_arguments == target

      {check, verified} = call(session, "verify", Map.put(target, "limit", 1))
      assert check.from == oldest.start and check.target.from == oldest.scan
      assert check.target.explain_arguments == target

      for {page, next} <- [{delta, compared}, {check, verified}] do
        assert page.total == 2 and page.next_offset == 1
        args = %{"from" => page.from, "to" => page.to, "offset" => page.next_offset}
        {last, ^next} = call(next, "changes", args)
        assert [%{kind: :no_longer_reported} = other] = last.changes
        assert other.before.ref != hd(page.changes).before.ref
        {explanation, ^next} = call(next, "explain", target)
        assert explanation.finding == store
        assert {^latest, ^next} = call(next, "scan", %{"scan" => latest.scan})
        error(next, "sobelow_scan", %{"scan" => middle.scan}, :unknown_scan)

        {_, later} = call(next, "scan")
        error(later, "sobelow_explain", target, :unknown_scan)
      end
    end
  end

  test "a failed target lookup requires an explicit retry using the original pair", %{
    session: session,
    controller: file,
    original: original,
    changed: changed
  } do
    File.write!(file, changed)
    {delta, next} = call(session, "changes")
    [first | _] = delta.changes
    {explanation, next} = call(next, "explain", first.explain_arguments)
    target = explanation.verify_arguments
    File.write!(file, original)
    {restored, next} = call(next, "changes")

    for {scan, reason} <- [{restored.to, :unknown_finding}, {"PRIVATE", :unknown_scan}] do
      failure = error(next, "sobelow_verify", %{target | "scan" => scan}, reason)
      assert failure.retry_arguments == target
      refute Map.has_key?(failure, :decision)
      {answer, _} = call(next, "verify", failure.retry_arguments)
      assert answer.target.from == delta.to
      assert :path_lost in answer.target.reasons
    end

    extra = Map.put(target, "verify_arguments", "PRIVATE")
    invalid = error(next, "sobelow_verify", extra, :invalid_arguments)
    assert invalid.hint =~ "Omit the wrapper"
    refute Map.has_key?(invalid, :retry_arguments)
  end

  test "a newly suppressed path under review omits source, notes and review identities", %{
    root: root,
    tmp_dir: dir,
    controller: file,
    changed: changed
  } do
    path = Path.join(dir, "trusted.json")
    {:ok, report} = Sobelow.scan(root: root)
    {:ok, bytes} = Baseline.export(report, owner: "PRIVATE_OWNER", reason: "PRIVATE_NOTE")
    File.write!(path, bytes)
    {:ok, task} = Verification.start(root: root, baseline: path)
    session = Agent.new(task)
    {start, session} = call(session, "scan", %{"scan" => "start"})
    assert start.reviews.matched == 15 and start.suppressed == 15
    assert start.unsuppressed == 0 and start.by_confidence == %{}

    File.write!(
      file,
      String.replace(
        changed,
        "  defp from_constant",
        "  # sobelow_skip [\"Traversal\"]\n  defp from_constant"
      )
    )

    {reply, session} = call(session, "verify")
    assert reply.decision == :needs_review and reply.reviews.changed == 2
    [gained, _] = reply.changes
    assert gained.after.suppression == :inline and gained.before.suppression == :baseline
    assert :path_added in gained.reasons
    {evidence, _} = call(session, "explain", %{"scan" => reply.to, "finding" => gained.after.ref})
    assert Enum.map(evidence.steps, & &1.location.line) == [7, 13, 46, 46]
    refute inspect(session) =~ root
    refute inspect(task) =~ root
    refute inspect(Verification.finish(task)) =~ root
  end

  test "a missing occurrence or weak evidence cannot be called fixed", %{
    session: session,
    root: root
  } do
    {initial, next} = call(session, "scan", %{"scan" => "start", "limit" => 25})
    store = Enum.find(initial.findings, &(&1.location.file == "lib/store.ex"))
    input = %{"scan" => initial.scan, "finding" => store.ref}
    File.rm!(Path.join(root, store.location.file))
    {result, next} = call(next, "verify", input)
    assert result.decision == :needs_review
    assert result.target.after == nil
    assert result.target.kind == :no_longer_reported
    assert result.target.explain_arguments == input

    File.write!(
      Path.join(root, "lib/a.ex"),
      "defmodule New do\n def read(p), do: File.read(p)\nend"
    )

    {page, next} = call(next, "changes")
    new = Enum.find(page.changes, &(&1.kind == :new))
    assert new.before == nil and new.after.basis == "unresolved"
    assert new.explain_arguments == %{"scan" => page.to, "finding" => new.after.ref}
    {explanation, _} = call(next, "explain", new.explain_arguments)
    assert explanation.steps == [] and explanation.limitation =~ "No path"
  end

  test "private errors and truncated diagnostics are bounded, never a previous pass", %{
    root: root,
    session: session
  } do
    {good, session} = call(session, "verify")
    assert good.decision == :pass
    for i <- 1..8, do: File.write!(Path.join(root, "lib/broken#{i}.ex"), "def PRIVATE(")

    assert {:error, failed_start} = Verification.start(root: root)
    refute Map.has_key?(Agent.failure(failed_start), :start_arguments)

    for name <- ~w(sobelow_scan sobelow_verify sobelow_changes) do
      failure = error(session, name, %{}, :incomplete_coverage)
      assert failure.coverage == :partial and failure.decision == :inconclusive
      assert failure.diagnostics.unparseable == 8
      assert failure.diagnostics_truncated and length(failure.diagnostic_sites) == 5
      refute Map.has_key?(failure, :findings)
      assert failure.hint =~ "historical"
      {start, ^session} = call(session, "scan", failure.start_arguments)
      assert start.scan == good.start and start.total == 15 and start.ci_exit == 1
      assert error(session, name, %{}, :incomplete_coverage).decision == :inconclusive
    end

    changed_build = put_in(session.start.build, :old)
    assert error(changed_build, "sobelow_changes", %{"to" => good.to}, :build_changed)

    for i <- 1..8, do: File.rm!(Path.join(root, "lib/broken#{i}.ex"))

    File.write!(
      Path.join(root, "mix.exs"),
      "defmodule M do\n def project, do: [app: :different]\nend"
    )

    assert error(session, "sobelow_changes", %{}, :incompatible_reports).decision == :inconclusive
    assert error(session, "sobelow_verify", %{}, :incompatible_reports).decision == :inconclusive
  end

  test "an uncertain call owner limits the explanation", %{root: root, session: session} do
    File.write!(Path.join(root, "lib/uncertain.ex"), """
    defmodule Page do
      use SampleWeb, :controller
      import Ecto.Adapters.SQL, only: @selection
      def index(_conn, input), do: query(Repo, input, [])
    end
    """)

    {page, next} = call(session, "changes")
    [item] = page.changes
    {evidence, _} = call(next, "explain", %{"scan" => page.to, "finding" => item.after.ref})
    assert evidence.finding.confidence == "low"
    assert evidence.finding.basis == "ambiguous_owner"
    assert evidence.limitation =~ "Confirm the selected module"
  end

  test "all inputs are typed, closed and read-only", %{session: session} do
    assert Enum.map(Agent.tools(), & &1.name) ==
             ~w(sobelow_scan sobelow_changes sobelow_explain sobelow_rule sobelow_verify)

    assert List.last(Agent.tools()).inputSchema.dependentRequired ==
             %{scan: ["finding"], finding: ["scan"]}

    {start, _} = call(session, "scan", %{"scan" => "start", "limit" => 1})

    required = %{
      "sobelow_explain" => %{"scan" => start.scan, "finding" => hd(start.findings).ref},
      "sobelow_rule" => %{"rule" => "SBLW019"}
    }

    for tool <- Agent.tools() do
      assert tool.annotations.readOnlyHint and not tool.inputSchema.additionalProperties
      valid = Map.get(required, tool.name, %{})
      assert :ok = Agent.Tools.validate(tool.name, valid)

      for extra <- [
            %{"root" => "../elsewhere"},
            %{"skip" => true},
            %{"baseline" => "PRIVATE"},
            %{"threshold" => "high"},
            %{"only" => []},
            %{"rule_packs" => ["PRIVATE"]},
            %{limit: 1}
          ] do
        error(session, tool.name, Map.merge(valid, extra), :invalid_arguments)
      end

      for malformed <- [nil, []] do
        error(session, tool.name, malformed, :invalid_arguments)
      end
    end

    for args <- [
          %{"limit" => 0},
          %{"limit" => 26},
          %{"offset" => -1},
          %{"offset" => 1.1},
          %{"scan" => nil},
          %{"scan" => ""}
        ] do
      error(session, "sobelow_scan", args, :invalid_arguments)
    end

    for args <- [%{"scan" => "start"}, %{"finding" => "PRIVATE"}] do
      error(session, "sobelow_verify", args, :invalid_arguments)
      error(session, "sobelow_explain", args, :invalid_arguments)
    end

    error(session, "change_policy", %{}, :unknown_tool)
    error(session, "sobelow_explain", %{}, :invalid_arguments)
    error(session, "sobelow_rule", %{}, :invalid_arguments)
    error(session, "sobelow_rule", %{"rule" => String.duplicate("x", 257)}, :invalid_arguments)

    for rule <- ["PRIVATE", "Traversal", "SBLW9999999", "Misc.FilePath"] do
      result = error(session, "sobelow_rule", %{"rule" => rule}, :unknown_rule)
      assert result.hint =~ "rule_id"
    end
  end

  test "all built-in rule names, stable IDs and existing aliases resolve", %{session: session} do
    for module <- Sobelow.finding_modules() do
      {by_id, _} = call(session, "rule", %{"rule" => module.id()})
      {by_name, _} = call(session, "rule", %{"rule" => module.rule().name})
      assert by_id == by_name
      assert by_id.rule_id == module.id()
      assert by_id.guidance == :specific
      refute by_id.truncated

      for text <- [by_id.remediation, by_id.limitations, by_id.regression_test] do
        assert byte_size(text) in 30..512
        assert String.valid?(text)
        refute text =~ ~r/sobelow_skip|--ignore|--skip|PRIVATE/
      end
    end

    {result, _} = call(session, "rule", %{"rule" => "Vuln.Plug"})
    assert result.rule_id == Sobelow.Vuln.CookieRCE.id()

    for engine <- ~w(next legacy) do
      args = ["--no-config", "--private", "--engine", engine, "--details"]

      by_id = capture_io(fn -> Mix.Tasks.Sobelow.run(args ++ ["SBLW019"]) end)
      assert by_id =~ Sobelow.Traversal.FileModule.details()

      assert by_id ==
               capture_io(fn -> Mix.Tasks.Sobelow.run(args ++ ["Traversal.FileModule"]) end)
    end
  end

  test "trusted pack descriptors are local to a session and bounded on UTF-8 boundaries", %{
    session: session,
    root: root
  } do
    {:ok, task} = Verification.start(root: root, rule_packs: [Pack], only: ["Custom"])
    custom = Agent.new(task)
    {page, _} = call(custom, "scan", %{"limit" => 25})
    assert page.total == 11 and length(page.findings) == 11
    refute page.truncated
    assert Enum.all?(page.findings, &(&1.rule_id == "Custom/sample"))
    {rule, _} = call(custom, "rule", %{"rule" => "Custom/sample"})
    assert rule.guidance == :pack and rule.truncated
    assert byte_size(rule.description) == 1024
    assert byte_size(rule.remediation) == 1023
    assert String.valid?(rule.remediation)
    assert {^rule, _} = call(custom, "rule", %{"rule" => "Custom.Sample"})
    error(session, "sobelow_rule", %{"rule" => "Custom.Sample"}, :unknown_rule)

    session = Agent.new(task, max_cache_bytes: 1_000_000)
    {_, next} = call(session, "scan")
    {_, again} = call(next, "scan")
    assert again.cache == nil
    refute Map.has_key?(Agent.stats(again), :unchanged_inputs)
  end

  test "long pack IDs have bounded session references distinct from a valid 256-byte prefix", %{
    root: root,
    controller: file
  } do
    File.rm!(file)
    {:ok, task} = Verification.start(root: root, rule_packs: [BoundaryPack], only: ["Custom"])
    {page, session} = call(Agent.new(task), "scan")
    assert [short, long] = page.findings
    assert short.rule_id == BoundaryPack.definition().id
    assert long.rule_id == LongRule.definition().id
    refute Map.has_key?(short, :rule_arguments)

    for key <- [short.rule_id, BoundaryPack.definition().name] do
      assert byte_size(key) == 256
      {rule, _} = call(session, "rule", %{"rule" => key})
      assert rule.rule_id == short.rule_id
    end

    for key <- [long.rule_id, LongRule.definition().name] do
      assert byte_size(key) == 257
      invalid = error(session, "sobelow_rule", %{"rule" => key}, :invalid_arguments)
      assert invalid.hint =~ "rule_arguments"
    end

    assert byte_size(long.rule_arguments["rule"]) in 1..256
    {rule, _} = call(session, "rule", long.rule_arguments)
    assert rule.rule_id == long.rule_id and rule.name == LongRule.definition().name
    assert rule.guidance == :pack and rule.truncated and byte_size(rule.remediation) == 1023
    error(Agent.new(task), "sobelow_rule", long.rule_arguments, :unknown_rule)

    File.write!(
      Path.join(root, long.location.file),
      "defmodule Quality.Store do\n def read(p), do: p\nend\n"
    )

    {delta, session} = call(session, "changes")
    assert [_, %{kind: :no_longer_reported} = removed] = delta.changes
    assert removed.rule_arguments == long.rule_arguments
    {explanation, _} = call(session, "explain", removed.explain_arguments)
    assert explanation.finding.rule_arguments == long.rule_arguments
    assert {^rule, _} = call(session, "rule", removed.rule_arguments)
  end

  test "a newly discovered router makes its selected pack guidance available", %{root: root} do
    {:ok, task} =
      Verification.start(root: root, rule_packs: [PipelinePack], only: ["ExamplePack"])

    session = Agent.new(task)
    short = ExamplePack.ReviewPipeline.definition()
    long = PipelinePack.definition()
    error(session, "sobelow_rule", %{"rule" => short.id}, :unknown_rule)

    router = Path.join(root, "lib/router.ex")

    File.write!(router, """
    defmodule Quality.Router do
      use Phoenix.Router
      pipeline :review do
        plug :fetch_session
      end
    end
    """)

    {page, session} = call(session, "scan")
    assert [regular, extended] = page.findings
    assert regular.rule_id == short.id and extended.rule_id == long.id
    {by_id, _} = call(session, "rule", %{"rule" => regular.rule_id})
    assert by_id.rule_id == short.id
    assert {^by_id, _} = call(session, "rule", %{"rule" => short.name})
    {by_ref, _} = call(session, "rule", extended.rule_arguments)
    assert by_ref.rule_id == long.id
    error(session, "sobelow_changes", %{"to" => page.scan}, :build_changed)

    {again, session} = call(session, "scan")
    assert List.last(again.findings).rule_arguments == extended.rule_arguments
    File.rm!(router)
    {_, session} = call(session, "scan")
    assert {^by_ref, _} = call(session, "rule", extended.rule_arguments)
    session = Enum.reduce(1..2, session, fn _, current -> elem(call(current, "scan"), 1) end)
    error(session, "sobelow_rule", extended.rule_arguments, :unknown_rule)
  end

  test "guidance points at checked arguments with matching clean controls", %{
    session: session,
    root: root,
    controller: file
  } do
    for {rule, id, positive, clean, keyword} <- [
          {"Traversal.FileModule", "SBLW019", ~s|File.read(params["path"])|,
           ~s|File.read("docs/guide.txt")|, "server-owned"},
          {"SQL.Query", "SBLW017", ~s|Repo.query(params["sql"], [])|,
           ~s|Repo.query("SELECT $1", [params["value"]])|, "parameter list"},
          {"XSS.Raw", "SBLW030", ~s|raw(params["text"])|,
           ~s|Phoenix.HTML.html_escape(params["text"])|, "HEEx"},
          {"XSS.HTML", "SBLW029", ~s|html(conn, params["title"])|,
           ~s|text(conn, params["title"])|, "text/2"},
          {"XSS.ContentType", "SBLW028", ~s|put_resp_content_type(conn, params["format"])|,
           ~s|put_resp_content_type(conn, "text/plain")|, "media type"},
          {"DOS.StringToAtom", "SBLW013", ~s|String.to_atom(params["label"])|,
           ~s|Map.fetch(@labels, params["label"])|, "fixed map"},
          {"DOS.Regex", "SBLW051", ~s|Regex.compile(params["pattern"])|,
           ~s|Regex.compile(Regex.escape(params["pattern"]))|, "Regex.escape"}
        ] do
      {guidance, _} = call(session, "rule", %{"rule" => id})
      assert guidance.guidance == :specific
      assert guidance.remediation =~ keyword
      assert guidance.name == rule

      for {expression, count} <- [{positive, 1}, {clean, 0}] do
        File.write!(
          file,
          "defmodule Page do\n use AppWeb, :controller\n def show(conn, params), do: #{expression}\nend"
        )

        assert {:ok, %{status: :complete} = report} = Sobelow.scan(root: root, only: [rule])

        assert length(Enum.filter(report.findings, &(&1.path == "lib/page_controller.ex"))) ==
                 count
      end
    end
  end

  test "source-derived locations cannot inject instructions in a response", %{
    root: root,
    session: session
  } do
    component = String.duplicate("a", 190)
    directory = Path.join([root, "lib", component, component, component])
    File.mkdir_p!(directory)

    for path <- [Path.join(directory, "b.ex"), Path.join(root, "lib/a`|\n::<details>.ex")] do
      File.write!(path, "defmodule Example do\n def read(p), do: File.read(p)\nend")
    end

    {page, _} = call(session, "changes")
    [one, two] = page.changes
    assert one.after.location.file =~ "%60%7C%0A%3A%3A%3Cdetails%3E"
    assert two.after.location.truncated and is_nil(two.after.location.file)
  end
end
