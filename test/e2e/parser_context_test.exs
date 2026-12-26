defmodule Sobelow.ParserContextTest do
  use Sobelow.ScanCase, async: false

  import ExUnit.CaptureIO

  alias Sobelow.{Config, Parse, Report}

  @moduletag :tmp_dir

  setup %{tmp_dir: dir} do
    root = Path.join(dir, "project")
    File.mkdir_p!(Path.join(root, "lib"))
    File.cp!(Path.join(fixture_path("no_router"), "mix.exs"), Path.join(root, "mix.exs"))
    {:ok, root: root}
  end

  test "parsed strings cannot supply paths to metadata and config checks", %{root: root} do
    router = Path.join(root, "router.ex")
    endpoint = Path.join(root, "endpoint.ex")
    literal = inspect(Path.join(root, "missing.ex"))
    File.write!(router, literal)
    File.write!(endpoint, "defmodule Endpoint do\n  #{literal}\nend")
    Application.put_env(:sobelow, :root, root)

    assert capture_io(:stderr, fn ->
             assert Parse.get_meta_funs(router).def_funs == []
             ast = Parse.ast(router)
             assert [empty] = Parse.get_module_meta_funs(ast)
             assert {^empty, [^empty]} = Parse.file_metadata(ast)
             assert Config.CSP.findings(router) == []
             assert Config.CSWH.findings(endpoint) == []
           end) == ""
  end

  test "module metadata fallback is independent of caller files and snapshot location", %{
    tmp_dir: caller,
    root: root
  } do
    File.write!(Path.join(caller, "helper.ex"), "def helper(path), do: File.read(path)")

    File.write!(Path.join(root, "lib/plain.ex"), """
    defmodule Plain do
      "helper.ex"
    end
    defprotocol Sample do
      def echo(value)
    end
    """)

    opts = [root: root, router: :none, only: ["Traversal.FileModule"]]

    first =
      File.cd!(caller, fn ->
        assert [{:def, _, _}] = Parse.get_meta_funs("helper.ex").def_funs
        assert {:ok, first} = Sobelow.scan([snapshot: true] ++ opts)
        assert first.status == :complete
        assert first.findings == []
        assert first.stats.checks_run == 1
        assert_cli(opts, first)
        first
      end)

    File.cd!(root, fn ->
      assert {:ok, fresh} = Sobelow.scan(opts)
      assert fresh.stats.checks_run == first.stats.checks_run
      assert fresh.findings == first.findings
      assert_snapshot(opts, first.snapshot, fresh)
    end)
  end

  test "only the declaring module gains the repository role", %{root: root} do
    source = """
    defmodule Parent do
      use Ecto.Repo
      alias Ecto.Repo, as: Database
      import Ecto.Adapters.SQL, only: [query!: 3]
      defmodule Child do
        def query(value), do: value
        def local(value), do: query(value)
        def piped(value), do: value |> query()
        def imported(value), do: query!(Repo, value, [])
      end
      defimpl Sample, for: Integer do
        def query(value), do: value
        def echo(value), do: value |> query()
      end
      defmodule Other do
        use Database
        def own(value), do: value |> query()
      end
      def outer(value), do: query(value)
    end
    """

    path = Path.join(root, "lib/parent.ex")
    File.write!(path, source)
    opts = [root: root, router: :none, only: ["SQL.Query"]]
    assert {:ok, first} = Sobelow.scan([snapshot: true] ++ opts)
    assert first.status == :complete
    assert Enum.sort(Enum.map(first.findings, & &1.fun_name)) == [:imported, :outer, :own]
    assert_cli(opts, first)
    assert_snapshot(opts, first.snapshot, first)

    assert {:ok, cold} = Sobelow.scan([incremental: true] ++ opts)
    assert {:ok, warm} = Sobelow.scan([incremental: cold.incremental] ++ opts)
    assert warm.findings == first.findings
    assert warm.stats.checks_reused > 0

    File.write!(path, String.replace(source, "use Database", ""))
    assert {:ok, edited} = Sobelow.scan([incremental: warm.incremental] ++ opts)
    assert Enum.sort(Enum.map(edited.findings, & &1.fun_name)) == [:imported, :outer]
    assert {:ok, fresh} = Sobelow.scan(opts)
    assert edited.findings == fresh.findings

    File.write!(path, source)
    assert {:ok, restored} = Sobelow.scan([incremental: edited.incremental] ++ opts)
    assert restored.findings == first.findings
  end

  defp assert_snapshot(opts, snapshot, expected) do
    assert {:ok, warm} = Sobelow.scan([snapshot: snapshot] ++ opts)
    assert warm.stats.snapshot_hits > 0
    assert warm.stats.checks_run == expected.stats.checks_run
    assert Map.drop(warm, [:snapshot, :stats]) == Map.drop(expected, [:snapshot, :stats])
  end

  defp assert_cli(opts, report) do
    args =
      ~w(--private --no-config --no-router --format json --root) ++
        [opts[:root], "--only", hd(opts[:only])]

    expected = report |> Report.render("json") |> Jason.decode!()

    for engine <- [[], ~w(--engine legacy)] do
      output = capture_io(fn -> Mix.Tasks.Sobelow.run(args ++ engine) end)
      assert Jason.decode!(output) == expected
    end
  end
end
