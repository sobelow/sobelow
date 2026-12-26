defmodule Sobelow.VerificationTest do
  use Sobelow.ScanCase, async: false

  alias Sobelow.{Baseline, Report, Verification}
  alias Sobelow.Scan.Inputs

  @moduletag :tmp_dir
  @fixed ~s|from_constant("guide.txt")|
  @traced ~s|from_constant(params["PRIVATE_FIELD"])|
  @caller ~s|Store.read(params["path"])|
  @helper "defp from_constant(value)"

  setup %{tmp_dir: dir} do
    root = Path.join(dir, "project")
    File.cp_r!(fixture_path("quality"), root)
    opts = [root: root, exit: :high, router: :none]
    {:ok, opts: opts, controller: Path.join(root, "lib/page_controller.ex"), root: root}
  end

  defp edit(path, changes) do
    data =
      Enum.reduce(changes, File.read!(path), fn {from, to}, text ->
        assert text =~ from
        String.replace(text, from, to)
      end)

    File.write!(path, data)
  end

  defp report(opts) do
    {:ok, report} = Sobelow.scan(opts)
    report
  end

  defp compare(left, right) do
    assert {:ok, %{schema_version: 1} = result} = Report.compare(left, right)
    result
  end

  defp changes(result), do: Enum.reject(result.changes, &(&1.kind == :unchanged))

  @spec confirmed_pass(Verification.t()) :: Verification.Result.t()
  defp confirmed_pass(task) do
    assert %{decision: :pass} = result = Verification.finish(task)
    assert Verification.confirm(task, result) == result
    result
  end

  defp baseline(dir, opts, extra) do
    path = Path.join(dir, "trusted.json")
    review = [owner: "PRIVATE_OWNER", reason: "PRIVATE_REASON"]
    {:ok, bytes} = Baseline.export(report(opts), review ++ extra)
    File.write!(path, bytes)
    path
  end

  test "an agent that never invokes a tool cannot skip the two-caller check", %{
    opts: opts,
    controller: file
  } do
    before = report(opts)

    assert {:ok, :done, result} =
             Verification.run(opts, fn ->
               edit(file, [{@caller, ~s|Store.read("guide.txt")|}, {@fixed, @traced}])
               :done
             end)

    current = report(opts)
    ids = fn scan -> MapSet.new(scan.findings, & &1.semantic_id) end
    assert ids.(before) == ids.(current)

    for side <- [before, current] do
      assert side.exit_status == 1
      assert Enum.frequencies_by(side.findings, & &1.confidence) == %{high: 7, medium: 5, low: 3}
    end

    assert result.decision == :needs_review
    assert result.ci_exit == 1

    assert result.comparison.counts == %{
             changed: 2,
             unchanged: 13,
             new: 0,
             newly_suppressed: 0,
             no_longer_reported: 0
           }

    assert result.comparison.ci_exit == %{before: 1, after: 1}
    assert [gained, lost] = changes(result.comparison)
    assert gained.rule_id == "SBLW019" and gained.argument == 0
    assert gained.before.basis == "literal_argument" and gained.after.basis == "request_path"
    assert gained.before.confidence == "low" and gained.after.confidence == "high"
    assert gained.reasons == [:confidence_changed, :basis_changed, :path_added]
    assert [steps] = gained.after.paths
    assert Enum.map(steps, & &1.line) == [7, 13, 45, 45]
    assert lost.after.location.file == "lib/store.ex"
    assert lost.after.basis == "unresolved"
    assert :path_lost in lost.reasons

    refute String.contains?(Jason.encode!(result.comparison), [
             "PRIVATE",
             "params",
             "File.read",
             file
           ])

    assert Verification.summary(result).counts.changed == 2
    assert {:ok, _, %{decision: :pass, ci_exit: 1}} = Verification.run(opts, fn -> :nothing end)
  end

  test "a dirty start is retained, including new files, and field-only changes count", %{
    opts: opts,
    controller: file,
    root: root
  } do
    edit(file, [{@fixed, @traced}])

    File.write!(
      Path.join(root, "lib/extra.ex"),
      "defmodule Extra do\n def read(x), do: File.read(x)\nend"
    )

    {:ok, task} = Verification.start(opts)
    original = File.read!(file)
    File.write!(file, "\n\n" <> original)
    result = Verification.finish(task)
    assert result.decision == :pass
    assert result.comparison.counts.unchanged == 16
    assert result.comparison.reviews.before.matched == []

    edit(file, [{"PRIVATE_FIELD", "PRIVATE_OTHER"}])
    result = Verification.finish(task)
    assert result.decision == :needs_review
    assert result.reasons == [:path_changed]
    assert [change] = changes(result.comparison)
    assert change.after.basis == change.before.basis
    assert change.after.confidence == change.before.confidence
    assert change.after.path_digest != change.before.path_digest
    File.write!(file, original)
    assert Verification.finish(task).decision == :pass
  end

  test "one edit can both add a path and suppress it", %{controller: file, opts: opts} do
    {:ok, task} = Verification.start(opts)

    edit(file, [
      {@fixed, @traced},
      {@helper, "# sobelow_skip [\"Traversal.FileModule\"]\n  " <> @helper}
    ])

    result = Verification.finish(task)
    assert result.decision == :needs_review
    assert Verification.confirm(task, %{result | decision: :pass}) == result
    assert [item] = changes(result.comparison)
    assert item.kind == :newly_suppressed
    assert item.after.suppression == :inline
    assert :newly_suppressed in item.reasons
    assert :path_added in item.reasons
    assert item.after.confidence == "high"

    {:ok, second} = Verification.start(opts)
    edit(file, [{"PRIVATE_FIELD", "PRIVATE_OTHER"}])
    assert Verification.finish(second).reasons == [:path_changed]
    edit(file, [{"# sobelow_skip", "# removed"}])
    assert :suppression_removed in Verification.finish(second).reasons
  end

  test "existing skips retain their evidence and skip-file changes need review", %{
    opts: opts,
    root: root
  } do
    [item | _] = report(opts).findings
    path = Path.join(root, ".sobelow-skips")
    {:ok, task} = Verification.start(opts)
    File.write!(path, item.fingerprint)
    result = Verification.finish(task)
    assert result.reasons == [:newly_suppressed, :skip_file_changed]
    assert [%{after: %{suppression: :fingerprint}}] = changes(result.comparison)
    {:ok, second} = Verification.start(opts)
    File.write!(path, item.legacy_fingerprint)
    assert Verification.finish(second).reasons == [:skip_file_changed, :suppression_changed]
    File.write!(path, "unused")
    assert Verification.finish(task).reasons == [:skip_file_changed]
  end

  test "accepted evidence, expiry and review aliases belong to the existing review", %{
    tmp_dir: dir,
    controller: file,
    opts: opts
  } do
    path = baseline(dir, opts, expires: "2030-01-02")
    settings = [baseline: path, as_of: ~D[2030-01-01]] ++ opts
    first = report(settings)
    expired = report(Keyword.put(settings, :as_of, ~D[2030-01-02]))
    delta = compare(first, expired)
    assert length(delta.reviews.after.expired) == 15
    assert Enum.sort(Enum.map(delta.changes, & &1.id)) == Enum.sort(delta.reviews.after.expired)
    assert Enum.all?(delta.changes, &(:review_expired in &1.reasons))

    assert {:error, :unexamined_reviews} =
             Report.compare(first, report([only: ["SQL"]] ++ settings))

    {:ok, task} = Verification.start(settings)
    edit(file, [{@fixed, @traced}])
    result = Verification.finish(task)
    assert [item] = changes(result.comparison)
    assert item.before.review == :matched
    assert item.after.review == :changed
    assert :review_reopened in item.reasons
    assert Verification.summary(result).reviews.changed == 1
    refute Jason.encode!(result.comparison) =~ "PRIVATE"
    assert Verification.confirm(task, result) == result
    File.write!(path, File.read!(path) <> "\n")
    assert Verification.confirm(task, result).decision == :inconclusive
    mismatch = Verification.finish(task)
    assert mismatch.decision == :inconclusive and mismatch.reasons == [:incompatible_reports]
    File.rm!(path)
    assert Verification.confirm(task, result).reasons == [:stale_scan]
    assert Verification.finish(task).decision == :inconclusive

    old = "test/fixtures/compatibility/187f7ce_field_reviews.json"
    legacy = report(root: fixture_path("field_selection"), baseline: Path.expand(old))
    [{historical, id}] = Map.to_list(legacy.baseline.aliases)
    row = Enum.find(compare(legacy, legacy).changes, &(&1.id == id))
    assert row.before.review == :matched
    assert historical in legacy.baseline.matched
  end

  test "late edits, additions, deletions, policy changes and other tasks invalidate a result", %{
    opts: opts,
    controller: file,
    root: root
  } do
    {:ok, task} = Verification.start(opts)
    result = confirmed_pass(task)
    {:ok, other} = Verification.start(opts)
    assert Verification.confirm(other, result).reasons == [:wrong_task]

    assert Verification.evaluate(task, %{other.initial | build: :different}).reasons == [
             :build_changed
           ]

    assert Verification.finish(%{task | threshold: :high}).reasons == [:policy_changed]

    assert Verification.finish(%{task | request: %{task.request | skip: false}}).reasons == [
             :policy_changed
           ]

    for relative <- ["lib/added.ex", "mix.lock", "config/prod.exs", "deps/plug/mix.exs"] do
      path = Path.join(root, relative)
      File.mkdir_p!(Path.dirname(path))
      before = confirmed_pass(task)
      File.write!(path, "")
      assert Verification.confirm(task, before).reasons == [:stale_scan]
      File.rm!(path)
    end

    before_edit = confirmed_pass(task)
    stamp = File.stat!(file).mtime
    edit(file, [{"guide.txt", "other.txt"}])
    File.touch!(file, stamp)
    assert Verification.confirm(task, before_edit).reasons == [:stale_scan]

    before_delete = confirmed_pass(task)
    File.rm!(file)
    assert Verification.confirm(task, before_delete).reasons == [:stale_scan]
  end

  test "a callback can fix a finding without proving why an ID went away", %{
    opts: opts,
    controller: file
  } do
    {:ok, _, result} =
      Verification.run(opts, fn ->
        edit(file, [
          {"defp from_constant(value), do: File.read(value)",
           "defp from_constant(value), do: value"}
        ])
      end)

    assert result.decision == :needs_review

    assert [%{kind: :no_longer_reported, after: nil, before: %{confidence: "low"}}] =
             changes(result.comparison)

    assert result.reasons == [:no_longer_reported]
  end

  test "only the host can set a threshold for new untraced findings", %{opts: opts, root: root} do
    {:ok, all} = Verification.start(opts)
    {:ok, high} = Verification.start([new_finding_threshold: :high] ++ opts)
    path = Path.join(root, "lib/new.ex")
    File.write!(path, "defmodule Example do\n def cp(p), do: File.cp(p, p)\nend")
    result = Verification.finish(all)
    assert result.decision == :needs_review
    assert result.reasons == [:new]
    assert [a, b] = changes(result.comparison)
    assert [a.argument, b.argument] == [0, 1]
    assert a.id != b.id
    assert Verification.finish(high).decision == :pass

    File.write!(
      path,
      "defmodule Example do\n # sobelow_skip [\"Traversal\"]\n def cp(p), do: File.cp(p, p)\nend"
    )

    assert Verification.finish(high).reasons == [:new, :newly_suppressed]
  end

  test "duplicates, relocation, selection, filtered and malformed results", %{
    opts: opts,
    root: root,
    tmp_dir: dir
  } do
    other = Path.join(dir, "copy")
    File.cp_r!(root, other)
    left = report(opts)
    right = report(Keyword.put(opts, :root, other))
    assert %{counts: %{unchanged: 15}} = expected = compare(left, right)
    assert expected == compare(left, %{right | findings: Enum.reverse(right.findings)})

    path = Path.join(root, "lib/new.ex")
    File.write!(path, "defmodule Example do\n def read(p), do: File.read(p)\nend")
    first = report(opts)
    edit(path, [{"File.read(p)", "(File.read(p); File.read(p))"}])
    doubled = report(opts)
    delta = compare(first, doubled)
    assert delta.counts.new == 2 and delta.counts.no_longer_reported == 1
    File.rename!(path, Path.join(root, "lib/renamed.ex"))
    assert %{new: 2, no_longer_reported: 2, unchanged: 15} = compare(doubled, report(opts)).counts

    a = report([ignore_files: ["lib/store.ex"]] ++ opts)
    b = report([ignore_files: ["lib/page_controller.ex"]] ++ opts)
    assert a.inputs == b.inputs
    assert {:error, :incompatible_reports} = Report.compare(a, b)

    for setting <- [[strict: true], [include_scripts: true], [only: ["Traversal"]], [skip: true]] do
      assert {:error, :incompatible_reports} = Report.compare(left, report(setting ++ opts))
    end

    assert {:error, :missing_report} = Report.compare(nil, right)
    assert {:error, :invalid_report} = Report.compare(left, %{right | comparison: nil})
    assert {:error, :filtered_report} = Report.compare(left, %{right | suppressed: [%{}]})

    assert {:error, :filtered_report} =
             Report.compare(left, %{right | findings: tl(right.findings)})

    assert {:error, :filtered_report} = Report.compare(left, %{right | threshold: :medium})
    assert {:error, :incomplete_coverage} = Report.compare(left, put_in(right.counts.scanned, 0))
    [one, _ | tail] = right.findings
    assert {:error, :duplicate_id} = Report.compare(left, %{right | findings: [one, one | tail]})

    assert {:error, :invalid_report} =
             Report.compare(left, %{
               right
               | findings: [%{one | path: "../external"} | tl(right.findings)]
             })
  end

  test "failed, partial, invalid and filtered scans are inconclusive even with CI exit zero", %{
    opts: opts,
    controller: file,
    root: root
  } do
    for {settings, reason} <- [
          {[], :invalid_request},
          {[root: root, unknown: :option], :invalid_request},
          {[root: root, new_finding_threshold: :other], :invalid_policy},
          {[root: root, incremental: true], :expected_fresh_scan},
          {[root: root, threshold: :high], :filtered_report},
          {[root: root, ignore_files: ["lib/store.ex"]], :excluded_inputs},
          {[root: root, baseline: Path.join(root, "trusted.json")], :untrusted_baseline},
          {[root: root, baseline: "trusted.json"], :untrusted_baseline},
          {[root: root, timeout_ms: 0], :timeout_ms},
          {[root: root <> "/absent"], :invalid_workspace}
        ] do
      assert {:error, %{decision: :inconclusive, reasons: [^reason]}} =
               Verification.run(settings, fn -> flunk("task ran") end)
    end

    assert_raise RuntimeError, "task failed", fn ->
      Verification.run(opts, fn -> raise "task failed" end)
    end

    {:ok, task} = Verification.start(root: root, strict: false)
    File.write!(file, "def PRIVATE(")
    result = Verification.finish(task)
    assert result.decision == :inconclusive and result.ci_exit == 0
    assert result.coverage == :partial
    assert Verification.summary(result).diagnostics.unparseable == 1
    assert Verification.confirm(task, result) == result
    refute Jason.encode!(Verification.summary(result)) =~ "PRIVATE"
    File.write!(Path.join(root, "lib/store.ex"), "def PRIVATE(")
    assert Verification.finish(task).coverage == :failed
    File.write!(file, "")
    File.write!(Path.join(root, "lib/store.ex"), "")
    assert {:error, %{coverage: :empty}} = Verification.start(root: root, only: ["Traversal"])
  end

  test "tracked reads reject links in source, config, dependencies and explicit paths", %{
    opts: opts,
    root: root,
    tmp_dir: dir
  } do
    outside = Path.join(dir, "outside")
    File.mkdir_p!(outside)
    File.write!(Path.join(outside, "router.ex"), "raise \"PRIVATE\"")

    for relative <- ["lib/link.ex", "lib/linked", "config", "deps", ".sobelow-skips"] do
      link = Path.join(root, relative)
      File.ln_s!(outside, link)
      assert {:error, %{reasons: [:outside_workspace]}} = Verification.start(opts)
      File.rm!(link)
    end

    assert {:error, %{reasons: [:outside_workspace]}} =
             Verification.start(root: root, router: Path.join(outside, "router.ex"))

    File.mkdir_p!(Path.join(root, ".sobelow-skips"))
    assert {:error, %{reasons: [:unreadable_input]}} = Verification.start(opts)
    assert Inputs.observer() == nil
  end

  test "a non-source link may only name a regular file within the root", %{
    opts: opts,
    root: root,
    tmp_dir: dir
  } do
    lib = Path.join(root, "lib")
    link = Path.join(lib, "notes.txt")
    doc = Path.join(root, "notes.txt")
    alt = Path.join(lib, "intro.txt")
    File.write!(doc, "PRIVATE")
    File.write!(alt, "PRIVATE")
    File.ln_s!("../notes.txt", link)
    {:ok, task} = Verification.start(opts)
    result = Verification.finish(task)
    assert result.decision == :pass
    assert Verification.confirm(task, result) == result
    File.write!(doc, "new unrelated text")
    assert Verification.confirm(task, result) == result

    File.rm!(link)
    File.ln_s!("intro.txt", link)
    assert Verification.confirm(task, result).reasons == [:stale_scan]
    {:ok, local} = Verification.start(opts)
    final = Verification.finish(local)
    File.rm!(alt)
    File.mkdir!(alt)
    assert Verification.confirm(local, final).reasons == [:stale_scan]
    assert {:error, %{reasons: [:outside_workspace]}} = Verification.start(opts)
    File.rm!(link)

    outside = Path.join(dir, "outside.txt")
    File.write!(outside, "PRIVATE")
    File.ln_s!(doc, Path.join(lib, "alias.txt"))

    for destination <- [
          outside,
          "absent.txt",
          "alias.txt",
          "alias.txt/../notes.txt",
          "../../project/notes.txt",
          "../notes.txt/",
          "../notes.txt/."
        ] do
      File.ln_s!(destination, link)
      assert {:error, %{reasons: [:outside_workspace]}} = Verification.start(opts)
      File.rm!(link)
    end
  end

  test "freshness checks coalesce a successful stat and read but retain missing inputs",
       %{root: root, controller: file} do
    dir = Path.dirname(file)
    missing = Path.join(root, "optional.ex")

    assert {:ok, :ok, manifest} =
             Inputs.capture(root, fn watch ->
               Inputs.track(watch, fn ->
                 assert Inputs.dir?(dir)
                 assert {:ok, _} = Inputs.ls(dir)
                 assert {:ok, _} = Inputs.lstat(file)
                 assert Inputs.regular?(file)
                 assert {:ok, _} = Inputs.read_file(file)
                 refute Inputs.exists?(missing)
                 :ok
               end)
             end)

    assert length(manifest) == 3
    assert Inputs.current?(root, manifest)
    File.write!(missing, "")
    refute Inputs.current?(root, manifest)
    File.rm!(missing)
    File.write!(file, "updated")
    refute Inputs.current?(root, manifest)

    assert {:ok, true, root_manifest} =
             Inputs.capture(root, fn watch -> Inputs.track(watch, fn -> Inputs.dir?(root) end) end)

    assert Inputs.current?(root, root_manifest)
  end

  test "the actual selection controls link handling, including scripts and explicit reads", %{
    root: root
  } do
    file = Path.join(root, "lib/example.exs")
    File.ln_s!("store.ex", file)
    assert {:ok, _} = Verification.start(root: root)

    assert {:error, %{reasons: [:outside_workspace]}} =
             Verification.start(root: root, include_scripts: true)

    assert {:error, %{reasons: [:outside_workspace]}} =
             Verification.start(root: root, router: file)

    File.rename!(file, Path.join(root, "lib/example.ex"))
    assert {:error, %{reasons: [:outside_workspace]}} = Verification.start(root: root)
  end

  test "umbrella membership, skip files and empty shared root are included", %{tmp_dir: dir} do
    root = Path.join(dir, "umbrella")
    File.mkdir_p!(Path.join(root, "apps"))
    app = Path.join(root, "apps/a")
    File.cp_r!(fixture_path("quality"), app)
    skips = Path.join(app, ".sobelow-skips")
    File.write!(skips, "first")
    {:ok, task} = Verification.start(root: root, workspace: true, only: ["Traversal"])
    result = confirmed_pass(task)

    File.write!(skips, "other")
    assert Verification.confirm(task, result).reasons == [:stale_scan]
    assert Verification.finish(task).reasons == [:skip_file_changed]
    File.write!(skips, "first")
    assert Verification.confirm(task, result) == result

    File.cp_r!(app, Path.join(root, "apps/b"))
    assert Verification.confirm(task, result).reasons == [:stale_scan]
    assert Verification.finish(task).decision == :inconclusive
    File.ln_s!(app, Path.join(root, "apps/c"))

    assert {:error, %{reasons: [:outside_workspace]}} =
             Verification.start(root: root, workspace: true)
  end

  test "an input modified between observations fails the scan", %{root: root, controller: file} do
    assert {:error, :stale_scan} =
             Inputs.capture(root, fn watch ->
               Inputs.track(watch, fn ->
                 assert {:ok, _} = Inputs.read_file(file)
                 File.write!(file, "")
                 assert {:ok, ""} = Inputs.read_file(file)
               end)
             end)

    assert Inputs.observer() == nil
  end
end
