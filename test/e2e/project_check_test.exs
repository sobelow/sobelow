defmodule Sobelow.ProjectCheckTest do
  use Sobelow.ScanCase, async: false

  alias Sobelow.Misc.BinToTerm
  alias Sobelow.{Registry, Report}

  @moduletag :tmp_dir

  @decoder """
  defmodule Archive.Reader do
    alias Plug.Crypto, as: Decoder
    def decode(bytes), do: bytes |> Decoder.non_executable_binary_to_term([:safe])
  end
  """

  setup %{tmp_dir: root} do
    File.cp_r!(fixture_path("no_router"), root)
    File.write!(Path.join(root, "lib/reader.ex"), @decoder)
    opts = [root: root, router: :none, only: ["Misc.BinToTerm"], skip: true, exit: :high]
    {:ok, opts: opts, caller: Path.join(root, "lib/caller.ex")}
  end

  test "a project with no definitions does not count as a completed check", %{
    opts: opts,
    tmp_dir: root
  } do
    File.rm!(Path.join(root, "lib/reader.ex"))
    File.write!(Path.join(root, "lib/no_router.ex"), "defmodule Blank do\nend\n")
    assert {:ok, %{status: :empty, exit_status: 2}} = Sobelow.scan(opts)
  end

  test "project passes are registered alongside their function checks" do
    rules = Registry.with_input(Sobelow.finding_modules(), :project)
    assert BinToTerm in rules
    assert Registry.argument(BinToTerm) == 0
    assert Registry.input(BinToTerm) == :function

    for rule <- rules do
      assert Code.ensure_loaded?(rule) and function_exported?(rule, :project_findings, 1)
    end
  end

  test "the decoder keeps its location and call identity while callers change", %{
    caller: caller,
    opts: opts
  } do
    source = """
    defmodule Caller do
      alias Archive.Reader
      # sobelow_skip ["Misc"]
      def hidden(conn), do: Reader.decode(conn.params["path"])
      def visible(conn), do: Reader.decode(conn.params["path"])
    end
    """

    File.write!(caller, source)
    assert {:ok, first} = Sobelow.scan([snapshot: true] ++ opts)
    assert first.status == :complete and first.exit_status == 1
    assert first.suppressed == []
    assert [f] = first.findings
    assert f.rule == BinToTerm and f.confidence == :high
    assert f.path == "lib/reader.ex" and f.vuln_line_no == 3
    assert f.argument == 0 and f.evidence == :request_path
    assert f.scope == %{module: [:Archive, :Reader], name: :decode, arity: 1, visibility: :def}
    assert %{kind: :pipe, arity: 2, module: [:Plug, :Crypto]} = f.call
    assert [row] = Jason.decode!(Report.render(first, "json-v2"))["findings"]
    assert row["function"]["module"] == "Archive.Reader"
    assert row["call"]["module"] == "Plug.Crypto"
    assert row["rule_id"] == "SBLW014"
    assert [[caller_site, decoder_site]] = row["evidence"]["paths"]
    assert caller_site["file"] == "lib/caller.ex"
    assert caller_site["message"] =~ "visible/1"
    assert decoder_site["file"] == "lib/reader.ex"

    assert {:ok, reused} = Sobelow.scan([snapshot: first.snapshot] ++ opts)
    assert reused.findings == [f]
    assert Map.get(reused.stats, :ast_parses, 0) == 0
    assert Map.get(reused.stats, :lexical_indexes, 0) == 0

    File.write!(
      caller,
      String.replace(source, "def visible", "# sobelow_skip [\"Misc.BinToTerm\"]\n  def visible")
    )

    assert {:ok, skipped} = Sobelow.scan([snapshot: reused.snapshot] ++ opts)
    assert skipped.findings == [] and skipped.exit_status == 0
    assert [%{reason: :inline, finding: suppressed}] = skipped.suppressed
    assert suppressed.fingerprint == f.fingerprint
    assert suppressed.legacy_fingerprint == f.legacy_fingerprint
    assert suppressed.semantic_id == f.semantic_id

    File.write!(caller, String.replace(source, ~s|conn.params["path"]|, ":local"))
    assert {:ok, local} = Sobelow.scan([snapshot: skipped.snapshot] ++ opts)
    assert local.findings == [] and local.suppressed == []

    File.write!(caller, source)

    for path <- ["lib/caller.ex", "lib/reader.ex"] do
      assert {:ok, omitted} =
               Sobelow.scan([snapshot: first.snapshot, ignore_files: [path]] ++ opts)

      assert omitted.findings == [] and omitted.suppressed == []
    end
  end

  test "line moves retain a review and a second caller reopens it", %{
    opts: opts,
    caller: caller,
    tmp_dir: root
  } do
    source = """
    defmodule Routes do
      def parse(conn), do: Archive.Reader.decode(conn.params["body"])
    end
    """

    File.write!(caller, source)
    assert {:ok, report} = Sobelow.scan(opts)
    assert [finding] = report.findings
    id = finding.semantic_id
    assert {:ok, review} = Sobelow.Baseline.export(report, owner: "team", reason: "reviewed")
    File.write!(Path.join(root, "review.json"), review)
    options = [baseline: "review.json"] ++ opts
    File.write!(caller, "\n" <> source)
    assert {:ok, moved} = Sobelow.scan(options)
    assert moved.baseline.matched == [id]
    assert moved.exit_status == 0

    extra = """
    defmodule Second do
      def parse(conn), do: Archive.Reader.decode(conn.params["cursor"])
    end
    """

    File.write!(caller, source <> extra)
    assert {:ok, changed} = Sobelow.scan(options)
    assert changed.baseline.changed == [id]
    assert changed.exit_status == 1
    assert [%{semantic_id: ^id, code_flows: [_, _]}] = changed.findings
  end

  test "bounded analysis returns available findings and diagnostics without printing", %{
    caller: caller,
    opts: opts
  } do
    File.write!(caller, """
    defmodule Caller do
      def show(conn), do: recur(conn.params["body"])
      defp recur(value) when is_binary(value), do: Archive.Reader.decode(value)
      defp recur(value), do: recur(value)
    end
    """)

    assert ExUnit.CaptureIO.capture_io(:stderr, fn ->
             assert {:ok, partial} = Sobelow.scan(opts)
             assert partial.status == :partial
             assert partial.exit_status == 1
             assert [%{rule: BinToTerm}] = partial.findings

             assert [%{status: :analysis_limit, file: path, message: message}] =
                      partial.diagnostics

             assert String.ends_with?(path, "caller.ex") and message =~ "recursive call"
             assert {:ok, strict} = Sobelow.scan([strict: true] ++ opts)
             assert strict.exit_status == 2 and strict.findings == partial.findings
             assert [diagnostic] = Jason.decode!(Report.render(strict, "json-v2"))["diagnostics"]

             assert diagnostic["file"] == "lib/caller.ex" and
                      diagnostic["status"] == "analysis_limit"

             assert [run] = Jason.decode!(Report.render(strict, "sarif"))["runs"]
             assert [%{"executionSuccessful" => false}] = run["invocations"]
             assert [%{"ruleId" => "SBLW014"}] = run["results"]

             for policy <- [
                   [only: ["Traversal"]],
                   [ignore: ["Misc.BinToTerm"]],
                   [ignore: ["Misc"]]
                 ] do
               assert {:ok, other} =
                        Sobelow.scan(Keyword.merge(Keyword.delete(opts, :only), policy))

               refute BinToTerm in other.rules
               refute Enum.any?(other.diagnostics, &(&1.status == :analysis_limit))
             end
           end) == ""
  end
end
