defmodule Sobelow.BaselineTest do
  use Sobelow.ScanCase, async: false
  import ExUnit.CaptureIO

  alias Sobelow.{Baseline, Identity, Report, ScanError}

  @review [owner: "app-team", reason: "Approved example", expires: "2030-01-02"]
  @name "review.json"
  @copy """
  defmodule Documents do
    def copy(path), do: File.cp(path, path)
  end
  """

  @moduletag :tmp_dir
  setup %{tmp_dir: root} do
    File.cp_r!(fixture_path("no_router"), root)
    path = Path.join(root, "lib/example.ex")
    File.write!(path, @copy)
    {:ok, root: root, source: path, review_file: Path.join(root, @name)}
  end

  test "line moves, relocation and independent arguments", %{
    root: root,
    source: source,
    review_file: file
  } do
    assert {:ok, report} = Sobelow.scan(root: root, threshold: :high)
    assert Report.visible(report) == []
    assert [first, second] = report.findings
    assert first.fingerprint == second.fingerprint
    assert first.legacy_fingerprint == second.legacy_fingerprint
    assert first.semantic_id != second.semantic_id
    assert first.path == "lib/example.ex"
    assert first.argument == 0
    assert first.scope == %{module: [:Documents], name: :copy, arity: 1, visibility: :def}

    assert {:ok, encoded} = Baseline.export(report, @review)
    assert %{"version" => 2, "entries" => [entry, _]} = Jason.decode!(encoded)
    File.write!(file, Jason.encode!(%{version: 2, entries: [entry]}))
    File.write!(source, "\n\n" <> @copy)
    relocated = root <> "-moved"
    File.rename!(root, relocated)
    on_exit(fn -> File.rm_rf!(relocated) end)

    assert {:ok, moved} = Sobelow.scan(root: relocated, baseline: @name, as_of: ~D[2030-01-01])
    assert [%{reason: :baseline, finding: hidden, review: review}] = moved.suppressed
    assert review["owner"] == "app-team"
    assert hidden.fingerprint != first.fingerprint
    assert hidden.semantic_id == first.semantic_id
    assert [remaining] = moved.findings
    assert remaining.semantic_id == second.semantic_id
    assert moved.baseline.matched == [first.semantic_id]

    assert {:ok, expired} =
             Sobelow.scan(root: relocated, baseline: @name, as_of: ~D[2030-01-02], exit: :low)

    assert expired.suppressed == []
    assert expired.exit_status == 1
    assert expired.baseline.expired == [first.semantic_id]
  end

  test "adding descriptor metadata does not invalidate reviews or split duplicate groups", %{
    root: root
  } do
    {:ok, report} = Sobelow.scan(root: root)
    [first, _] = report.findings
    id = first.semantic_id

    richer = %{
      first
      | call: Map.put(first.call, :label, "copy file"),
        scope: Map.put(first.scope, :end_line, 18)
    }

    assert [%{semantic_id: ^id}] = Identity.assign([richer], root)

    [a, b] = Identity.assign([first, richer], root)
    refute id in [a.semantic_id, b.semantic_id]
    assert a.semantic_id != b.semantic_id

    for distinct <- [
          %{richer | call: %{richer.call | kind: :pipe}},
          %{richer | scope: %{richer.scope | visibility: :defp}}
        ] do
      assert [changed] = Identity.assign([distinct], root)
      assert changed.semantic_id != id
    end
  end

  test "new identical occurrences and edits force re-review", %{
    root: root,
    source: source,
    review_file: file
  } do
    {:ok, original} = Sobelow.scan(root: root)
    {:ok, bytes} = Baseline.export(original, owner: "team", reason: "Valid context")
    File.write!(file, bytes)
    ids = Enum.map(original.findings, & &1.semantic_id)

    for {new, arguments} <- [
          {"(File.cp(path, path); File.cp(path, path))", [0, 0, 1, 1]},
          {"File.cp(path, destination())", [0, 1]},
          {"File.copy(path, path)", [0, 1]}
        ] do
      File.write!(source, String.replace(@copy, "File.cp(path, path)", new))
      {:ok, next} = Sobelow.scan(root: root, baseline: @name)
      assert next.suppressed == []
      assert Enum.sort(next.baseline.stale) == Enum.sort(ids)
      new_ids = Enum.map(next.findings, & &1.semantic_id)
      assert new_ids == Enum.uniq(new_ids)
      assert Enum.sort(Enum.map(next.findings, & &1.argument)) == arguments
    end

    for opts <- [[only: ["SQL"]], [ignore_files: ["lib/example.ex"]]] do
      {:ok, limited} = Sobelow.scan([root: root, baseline: @name] ++ opts)
      assert limited.baseline.stale == []
      assert Enum.sort(limited.baseline.unexamined) == Enum.sort(ids)
    end
  end

  test "invalid, incomplete and duplicate reviews cannot silently suppress findings", %{
    root: root,
    source: source,
    review_file: file
  } do
    {:ok, original} = Sobelow.scan(root: root)
    {:ok, bytes} = Baseline.export(original, @review)
    %{"entries" => [entry | _]} = Jason.decode!(bytes)

    for invalid <- [
          "",
          "{}",
          "invalid",
          ~s({"version":1,"entries":[]}),
          Jason.encode!(%{version: 2, entries: [entry, entry]}),
          Jason.encode!(%{version: 2, entries: [%{}]}),
          Jason.encode!(%{version: 2, entries: [%{entry | "id" => "broken"}]})
        ] do
      File.write!(file, invalid)
      assert {:error, %ScanError{}} = Sobelow.scan(root: root, baseline: @name)
    end

    for options <- [
          [],
          [owner: "  ", reason: "checked"],
          [owner: "me", reason: ""],
          Keyword.put(@review, :expires, "2026-02-30")
        ] do
      assert {:error, %ScanError{}} = Baseline.export(original, options)
    end

    File.write!(source, "def missing(")
    {:ok, partial} = Sobelow.scan(root: root)
    assert {:error, %ScanError{}} = Baseline.export(partial, @review)
  end

  test "versioned JSON keeps policy decisions and redacted structured findings", %{root: root} do
    temp_fixture_file("basic", "lib/bad.ex", "def invalid(")
    temp_fixture_file("basic", "config/review.exs", ~s(config :basic, password: "ABSENT_CANARY"))
    {:ok, report} = Sobelow.scan(root: Path.expand(fixture_path("basic")), strict: true)
    bytes = Report.render(report, "json-v2")
    refute bytes =~ "ABSENT_CANARY"
    refute bytes =~ File.cwd!()

    assert %{
             "schema_version" => 2,
             "status" => "partial",
             "findings" => items,
             "policy" => %{"exit_status" => 2},
             "diagnostics" => [%{"file" => "lib/bad.ex"}]
           } =
             Jason.decode!(bytes)

    assert length(items) == length(report.findings)

    assert Enum.all?(
             items,
             &match?(%{"id" => "v2:" <> _, "fingerprints" => %{"phash2" => _, "md5" => _}}, &1)
           )

    assert Enum.any?(
             items,
             &match?(
               %{
                 "evidence" => %{"basis" => "request_path", "paths" => [_]},
                 "call" => %{"module" => "File"}
               },
               &1
             )
           )

    {:ok, report} = Sobelow.scan(root: root, threshold: :high, exit: :low)

    assert %{
             "findings" => [],
             "policy" => %{"unsuppressed" => 2, "displayed" => 0, "exit_status" => 1},
             "diagnostics" => [%{"status" => "missing_router"}]
           } = Jason.decode!(Report.render(report, "json-v2"))
  end

  test "the CLI never replaces a review, writes by default, or accepts v2 options on legacy", %{
    root: root,
    review_file: file
  } do
    args = ["--engine", "next", "--root", root, "--format", "json-v2", "--no-router"]

    before = Enum.sort(File.ls!(root))
    refute File.exists?(file)
    output = capture_io(fn -> Mix.Tasks.Sobelow.run(args) end)
    assert length(Jason.decode!(output)["findings"]) == 2
    assert Enum.sort(File.ls!(root)) == before

    create = args ++ ~w(--write-baseline review.json --baseline-reason reviewed)
    output = capture_io(fn -> Mix.Tasks.Sobelow.run(create ++ ~w(--baseline-owner core)) end)
    assert length(Jason.decode!(output)["findings"]) == 2
    bytes = File.read!(file)

    assert_raise Mix.Error, ~r/Could not create/, fn ->
      Mix.Tasks.Sobelow.run(create ++ ~w(--baseline-owner other))
    end

    assert File.read!(file) == bytes

    output = capture_io(fn -> Mix.Tasks.Sobelow.run(args ++ ["--baseline", @name]) end)

    assert %{"findings" => [], "suppressed" => [%{"reason" => "baseline"}, _]} =
             Jason.decode!(output)

    assert File.read!(file) == bytes

    for {extra, message} <- [
          {~w(--baseline a --write-baseline b), ~r/Choose either --write-baseline or --baseline/},
          {["--write-baseline", ""], ~r/Expected a path for --write-baseline/},
          {~w(--baseline-owner me), ~r/Review options require --write-baseline/},
          {~w(--write-baseline other.json), ~r/Expected a baseline owner, reason/},
          {["--baseline", @name, "--out", file],
           ~r/report and its baseline must have different paths/}
        ] do
      assert_raise Mix.Error, message, fn -> Mix.Tasks.Sobelow.run(args ++ extra) end
    end

    assert File.read!(file) == bytes

    for extra <- [~w(--format json-v2), ~w(--baseline example.json)] do
      assert_raise Mix.Error, ~r/--engine next/, fn ->
        Mix.Tasks.Sobelow.run(["--engine", "legacy" | extra])
      end
    end

    refute File.exists?(Path.join(root, "other.json"))
  end

  test "pipeline and TLS skips have the same audit trail as function annotations" do
    temp_fixture_file("basic", "lib/basic_web/router.ex", """
    defmodule BasicWeb.Router do
      use BasicWeb, :router
      # sobelow_skip ["Config.CSRF"]
      pipeline :web do
        plug :fetch_session
      end
      # sobelow_skip ["Config.TLSVerify"]
      def connect(host), do: :ssl.connect(host, 443, verify: :verify_none)
    end
    """)

    rules = ["Config.CSRF", "Config.TLSVerify"]
    assert findings(scan("basic", only: rules, skip: true)) == []
    {:ok, report} = Sobelow.scan(root: fixture_path("basic"), only: rules, skip: true)
    assert report.findings == []
    assert Enum.map(report.suppressed, & &1.reason) == [:inline, :inline]
    assert length(Jason.decode!(Report.render(report, "json-v2"))["suppressed"]) == 2
  end

  test "absolute and relative roots name the same v2 findings while retaining historical aliases" do
    relative = fixture_path("all_rules")
    assert {:ok, a} = Sobelow.scan(root: relative)
    assert {:ok, b} = Sobelow.scan(root: Path.expand(relative))

    assert Enum.sort(Enum.map(a.findings, & &1.semantic_id)) ==
             Enum.sort(Enum.map(b.findings, & &1.semantic_id))

    assert Enum.all?(a.findings, &String.starts_with?(&1.path, ["lib/", "config/"]))

    scan_io("all_rules", format: "sarif")
    original = for {_, entries} <- Sobelow.FindingLog.log(), {_, row, _} <- entries, do: row

    assert Enum.sort(Enum.map(a.findings, & &1.fingerprint)) ==
             Enum.sort(Enum.map(original, & &1.fingerprint))
  end

  test "an excluded script review remains unexamined", %{root: root, review_file: file} do
    paths = ["lib/example.exs", "scripts/task.exs", "priv/setup.ex"]

    for path <- paths do
      file = Path.join(root, path)
      File.mkdir_p!(Path.dirname(file))
      File.write!(file, "def read(input), do: File.read(input)")
    end

    {:ok, a} = Sobelow.scan(root: root, include_scripts: true)
    scripts = Enum.filter(a.findings, &(&1.path in paths))
    assert length(scripts) == length(paths)
    {:ok, bytes} = Baseline.export(a, @review)
    File.write!(file, bytes)
    {:ok, b} = Sobelow.scan(root: root, baseline: @name, as_of: ~D[2030-01-01])
    assert Enum.sort(b.baseline.unexamined) == Enum.sort(Enum.map(scripts, & &1.semantic_id))
    assert b.baseline.stale == []
  end

  test "an unchanged sink with new request evidence must be reviewed again", %{
    root: root,
    source: source,
    review_file: file
  } do
    File.write!(source, """
    defmodule Store do
      def load(path), do: File.read(path)
    end
    """)

    controller = Path.join(root, "lib/controller.ex")

    source_text = """
    defmodule PageController do
      use AppWeb, :controller
      def show(_conn, p), do: Store.load("fixed")
    end
    """

    opts = [root: root, baseline: @name, as_of: ~D[2030-01-01], exit: :high]
    File.write!(controller, source_text)
    {:ok, a} = Sobelow.scan(root: root)
    assert [%{confidence: :low, semantic_id: id}] = a.findings
    {:ok, json} = Baseline.export(a, @review)
    File.write!(file, json)

    changed = String.replace(source_text, ~s("fixed"), "p")
    File.write!(controller, changed)
    {:ok, b} = Sobelow.scan(opts)
    assert [%{confidence: :high, evidence: :request_path, semantic_id: ^id}] = b.findings
    assert b.exit_status == 1
    assert b.baseline.changed == [id]

    {:ok, json} = Baseline.export(b, @review)
    File.write!(file, json)
    File.write!(controller, "\n\n" <> changed)
    {:ok, moved} = Sobelow.scan(opts)
    assert moved.baseline.matched == [id]
    assert moved.findings == []

    File.write!(controller, String.replace(changed, "show", "preview"))
    {:ok, renamed} = Sobelow.scan(opts)
    assert renamed.baseline.changed == [id]
    assert renamed.exit_status == 1
  end
end
