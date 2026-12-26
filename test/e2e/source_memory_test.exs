defmodule Sobelow.SourceMemoryTest do
  use Sobelow.ScanCase, async: false

  alias Sobelow.{Lexical, Parse, Program, Request, Scan, Snapshot}
  alias Sobelow.Parse.Flow
  alias Sobelow.Parse.Flow.Index

  @moduletag :tmp_dir

  setup %{tmp_dir: root} do
    File.mkdir_p!(Path.join(root, "lib"))

    File.write!(Path.join(root, "mix.exs"), """
    defmodule Bench.MixProject do
      def project, do: [app: :bench]
    end
    """)

    :ok
  end

  test "the flow index preserves arity conflicts and releases its table on return or error", %{
    tmp_dir: root
  } do
    helper = %{module: [:Store], name: :read, arities: 1..2, value: :helper}
    overlap = %{helper | arities: 1..1, value: :overlap}
    files = [%{flow_definitions: [helper]}, %{flow_definitions: [overlap]}]

    check = fn index ->
      assert Index.member?(index, {[:Store], :read, 1})
      assert Index.get(index, {[:Store], :read, 1}) == :ambiguous
      assert Index.get(index, {[:Store], :read, 2}) == :helper
      refute Index.member?(index, {[:Store], :read, 3})
      assert Index.get(index, {[:Store], :read, 3}) == nil
      index
    end

    assert is_map(Index.with_functions(files, check))

    Scan.with_scan(fn ->
      Scan.configure_request(Request.new!(root: root))
      table = Index.with_functions(files, check)
      assert :ets.info(table) == :undefined

      assert_raise RuntimeError, "stop", fn ->
        Index.with_functions(files, fn index ->
          assert :ets.info(index, :protection) == :protected
          send(self(), {:index, index})
          raise "stop"
        end)
      end

      assert_received {:index, failed}
      assert :ets.info(failed) == :undefined
    end)
  end

  test "a crash in a flow worker reaches the caller that reports it", %{tmp_dir: root} do
    # A controller action without its parameters raises inside the evaluator.
    action = %{visibility: :def, body: {:ok, nil}, kind: :controller, arity: 2}

    broken = fn file ->
      entry = %{module: [:Web], name: :show, arities: 2..2, entry: {file, 1, 1}, value: action}
      %{filename: file, scan_contexts: [], flow_definitions: [entry]}
    end

    files = Enum.map(["lib/a.ex", "lib/b.ex"], broken)

    Scan.with_scan(fn ->
      Scan.configure_request(Request.new!(root: root))
      assert Scan.protect(root, :flow, :fallback, fn -> Flow.attach(files, %{}) end) == :fallback
      assert [%{status: :analysis_error, message: "flow failed" <> _}] = Scan.report().diagnostics
    end)
  end

  test "prepared files and snapshots keep repeated syntax compact", %{tmp_dir: root} do
    functions =
      Enum.map_join(1..32, "\n", fn i ->
        "def clean_#{i}(values), do: values |> Enum.map(&Text.trim/1) |> Enum.uniq() |> Enum.sort()"
      end)

    source = """
    defmodule Bench.Store do
      alias String, as: Text
      #{functions}
    end
    """

    path = Path.join(root, "lib/store.ex")
    File.write!(path, source)

    Scan.with_scan(fn ->
      request = Request.new!(root: root, snapshot: true, router: :none)
      %{files: [file]} = Program.prepare(request, :single)
      [context] = file.scan_contexts
      expanded = Enum.to_list(context.functions)
      assert length(expanded) == 32
      assert Enum.to_list(context.functions) == expanded

      # Compare terms from the same scan, independent of GC and VM heap sizes.
      assert :erlang.external_size(file) < :erlang.external_size(expanded)
      snapshot = Snapshot.finish()
      key = {:ast, path}
      assert {_, %{^key => {_, stored}}} = snapshot
      assert :erlang.external_size(snapshot) < :erlang.external_size(expanded)

      ast = Parse.ast(file.file_path)
      assert ast == Code.string_to_quoted!(source, columns: true)
      assert {^ast, _, _} = Scan.Packed.read(stored)

      assert Lexical.index(file.file_path, ast).scopes ==
               Lexical.function_scopes(ast, project_modules: true)

      assert Scan.stats().lexical_indexes == 1
      assert Scan.stats().ast_parses == 2
    end)
  end

  test "an unchanged helper is relinked when another definition overlaps its arity", %{
    tmp_dir: root
  } do
    File.write!(Path.join(root, "lib/entry.ex"), """
    defmodule Bench.Entry do
      use Bench.Web, :controller
      def show(_conn, params), do: Bench.Store.read(params["file"])
    end
    """)

    File.write!(Path.join(root, "lib/store.ex"), """
    defmodule Bench.Store do
      alias File, as: Storage
      def read(path), do: Storage.read(path)
    end
    """)

    opts = [root: root, router: :none, only: ["Traversal.FileModule"]]
    assert {:ok, first} = Sobelow.scan([snapshot: true] ++ opts)
    assert [%{confidence: :high, code_flows: [_ | _]} = original] = first.findings
    assert {:ok, warm} = Sobelow.scan([snapshot: first.snapshot] ++ opts)
    assert warm.findings == first.findings
    assert Map.get(warm.stats, :ast_parses, 0) == 0

    File.write!(Path.join(root, "lib/overlap.ex"), ~S"""
    defmodule Bench.Store do
      def read(path, mode \\ :text), do: {path, mode}
    end
    """)

    assert {:ok, changed} = Sobelow.scan([snapshot: warm.snapshot] ++ opts)
    assert changed.stats.ast_parses == 1
    assert [%{confidence: :low, code_flows: []} = ambiguous] = changed.findings
    assert ambiguous.fingerprint == original.fingerprint
    assert ambiguous.legacy_fingerprint == original.legacy_fingerprint
    assert {:ok, fresh} = Sobelow.scan(opts)
    assert fresh.findings == changed.findings
  end
end
