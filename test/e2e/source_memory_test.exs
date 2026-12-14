defmodule Sobelow.SourceMemoryTest do
  use Sobelow.ScanCase, async: false

  alias Sobelow.{Lexical, Parse, Program, Request, Scan, Snapshot}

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

    File.write!(Path.join(root, "lib/store.ex"), source)

    Scan.with_scan(fn ->
      request = Request.new!(root: root, snapshot: true, router: :none)
      %{files: [file]} = Program.prepare(request, :single)
      [context] = file.scan_contexts
      expanded = Enum.to_list(context.functions)
      assert length(expanded) == 32
      assert Enum.to_list(context.functions) == expanded

      # Compare terms from the same scan, independent of GC and VM heap sizes.
      assert :erlang.external_size(file) < :erlang.external_size(expanded)
      assert :erlang.external_size(Snapshot.finish()) < :erlang.external_size(expanded)

      ast = Parse.ast(file.file_path)
      assert ast == Code.string_to_quoted!(source, columns: true)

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
