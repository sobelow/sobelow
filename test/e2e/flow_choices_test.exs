defmodule Sobelow.FlowChoicesTest do
  use Sobelow.ScanCase, async: false

  alias Sobelow.Parse.Flow.Limits
  alias Sobelow.Report

  @moduletag :tmp_dir

  setup %{tmp_dir: root} do
    File.mkdir_p!(Path.join(root, "lib"))

    File.write!(Path.join(root, "mix.exs"), """
    defmodule Choices.MixProject do
      def project, do: [app: :choices]
    end
    """)

    {:ok, opts: [root: root, router: :none, strict: true, only: ["Traversal.FileModule"]]}
  end

  defp controller(opts, body) do
    File.write!(Path.join(opts[:root], "lib/example.ex"), """
    defmodule ExampleController do
      use ExampleWeb, :controller
      #{body}
    end
    """)
  end

  test "independent records preserve both the selected input and the fixed sibling", %{opts: opts} do
    fields =
      Enum.map_join(1..12, ", ", fn i ->
        ~s|f#{i}: if(p["#{i}"], do: {:public, "index"}, else: {:custom, p["path"]})|
      end)

    controller(opts, """
    def show(_, p) do
      record = %{#{fields}}
      case record do
        %{f12: {:public, name}} -> fixed(name)
        other -> from_input(other)
      end
    end
    defp fixed(name), do: File.read(name)
    defp from_input(%{f12: {_, name}}), do: File.read(name)
    """)

    assert {:ok, report} = Sobelow.scan([snapshot: true, exit: :high] ++ opts)
    assert report.status == :complete
    assert report.exit_status == 1
    assert report.diagnostics == []

    assert [
             %{evidence: :literal_argument, confidence: :low, code_flows: []},
             %{evidence: :request_path, confidence: :high, code_flows: [_]}
           ] = report.findings

    assert {:ok, reused} = Sobelow.scan([snapshot: report.snapshot, exit: :high] ++ opts)
    assert reused.findings == report.findings
    assert Map.get(reused.stats, :ast_parses, 0) == 0

    assert Jason.decode!(Report.render(reused, "json-v2")) ==
             Jason.decode!(Report.render(report, "json-v2"))
  end

  test "a wide case keeps later tags with their payloads through a helper and a projection", %{
    opts: opts
  } do
    arms =
      Enum.map_join(1..12, "\n", fn i ->
        ~s|"#{i}" -> %{kind: :page_#{i}, data: {:ok, "fixed"}}|
      end)

    controller(opts, """
    def show(_, p) do
      rows = case p["mode"] do
        #{arms}
        _ -> %{kind: :custom, data: {:ok, p["name"]}}
      end
      select_page(%{row: rows})
    end
    defp select_page(table) do
      case Map.fetch!(table, :row) do
        %{kind: :page_11, data: {:ok, name}} -> public(name)
        %{kind: :custom, data: {:ok, name}} -> custom(name)
        _ -> :ok
      end
    end
    defp public(name), do: File.read(name)
    defp custom(name), do: File.read(name)
    """)

    assert {:ok, report} = Sobelow.scan(opts)
    assert report.status == :complete
    assert report.diagnostics == []

    assert [
             %{evidence: :literal_argument, confidence: :low, code_flows: []},
             %{evidence: :request_path, confidence: :high, code_flows: [steps]}
           ] = report.findings

    assert Enum.any?(steps, fn {_, _, _, text} -> text =~ "Map.fetch!" end)
  end

  test "repeated joins cannot nest tables to evade the variant limit", %{opts: opts} do
    limit = Limits.bound(:variants)
    total = limit * limit

    tags =
      Enum.map_join(1..(total - 1), "\n", &~s|"#{&1}" -> :option_#{&1}|)

    body = """
    options = case p["choice"] do
      #{tags}
      _ -> :last
    end
    """

    controller(opts, "def show(_, p) do\n#{body}\nif p, do: options, else: :last\nend")
    assert {:ok, %{status: :complete, diagnostics: []}} = Sobelow.scan(opts)

    controller(opts, "def show(_, p) do\n#{body}\nif p, do: options, else: :extra\nend")
    assert {:ok, report} = Sobelow.scan(opts)
    assert report.status == :partial
    assert report.exit_status == 2
    attempted = total + 1
    assert [%{limit: :variants, operation: :if, attempted: ^attempted}] = report.diagnostics
  end

  test "nested choices are charged for all stored fields", %{opts: opts} do
    choices =
      Enum.map_join(1..9, "\n", fn i ->
        "v#{i} = if p, do: %{left: v#{i - 1}}, else: %{right: v#{i - 1}}"
      end)

    body = "def show(_, p) do\nv0 = p\n#{choices}\n"
    controller(opts, body <> "%{item: v8}\nend")
    assert {:ok, %{status: :complete, diagnostics: []}} = Sobelow.scan(opts)

    controller(opts, body <> "%{item: v9}\nend")
    assert {:ok, report} = Sobelow.scan(opts)
    assert report.status == :partial
    assert report.exit_status == 2
    budget = Limits.bound(:fields) * Limits.bound(:variants)
    assert [%{limit: :choice_fields, value: ^budget, line: 3}] = report.diagnostics
  end

  test "a genuine overflow reports its operation once, preserves findings and rechecks strictness",
       %{opts: opts} do
    limit = Limits.bound(:variants)
    arms = Enum.map_join(1..limit, "\n", &~s|"private-#{&1}" -> #{&1}|)

    controller(opts, """
    def show(_, p) do
      x = case p["name"] do
        #{arms}
        _ -> 0
      end
      y = case p["other"] do
        #{arms}
        "more" -> #{limit + 1}
        _ -> 0
      end
      File.read(p["path"])
    end
    """)

    opts = [exit: :low] ++ opts
    assert {:ok, strict} = Sobelow.scan([snapshot: true] ++ opts)
    assert strict.status == :partial
    assert strict.exit_status == 2
    assert strict.counts.unparseable == 0
    assert [%{confidence: :high}] = strict.findings
    attempted = limit + 1

    assert [
             %{
               status: :analysis_limit,
               limit: :variants,
               value: ^limit,
               operation: :case,
               attempted: ^attempted,
               line: 3
             }
           ] = strict.diagnostics

    json = Report.render(strict, "json-v2")
    refute json =~ "private-"

    assert [%{"operation" => "case", "attempted" => ^attempted}] =
             Jason.decode!(json)["diagnostics"]

    relaxed_opts = opts |> Keyword.put(:strict, false) |> Keyword.put(:snapshot, strict.snapshot)
    assert {:ok, relaxed} = Sobelow.scan(relaxed_opts)
    assert relaxed.diagnostics == strict.diagnostics
    assert relaxed.findings == strict.findings
    assert relaxed.exit_status == 1
    assert Map.get(relaxed.stats, :ast_parses, 0) == 0
  end
end
