defmodule Sobelow.EvidenceTest do
  use Sobelow.ScanCase, async: false
  alias Sobelow.{FindingLog, Report}

  @controller """
  defmodule SamplesWeb.PageController do
    use SamplesWeb, :controller
    alias Samples.Store
    def show(_conn, %{"path" => path}) do
      File.read(path)
      local(path)
      fixed("manual.txt")
      Store.read(path)
      Store.copy(path)
    end

    defp local(path), do: File.read(path)
    defp fixed(path), do: File.read(path)
  end
  """
  @store """
  defmodule Samples.Store do
    def read(p), do: p |> File.read()
    def copy(p) do
      other = target()
      File.cp(p, other)
    end
  end
  """

  test "the same argument proof gives the same grade across helper boundaries" do
    temp_fixture_file("no_router", "lib/controller.ex", @controller)
    temp_fixture_file("no_router", "lib/store.ex", @store)

    scan_io("no_router", format: "sarif")
    legacy = for {_, entries} <- FindingLog.log(), {_, f, _} <- entries, do: f
    assert Enum.find(legacy, &(&1.fun_name == :fixed)).confidence == :high
    assert Enum.find(legacy, &(&1.fun_name == :read)).confidence == :low

    assert {:ok, report} = Sobelow.scan(root: fixture_path("no_router"), router: :none)
    assert report.status == :complete
    assert length(report.findings) == 6

    for name <- [:show, :local, :read] do
      finding = Enum.find(report.findings, &(&1.fun_name == name))
      assert finding.confidence == :high
      assert finding.evidence == :request_path
      assert [path] = finding.code_flows
      assert length(path) >= 2
    end

    fixed = Enum.find(report.findings, &(&1.fun_name == :fixed))
    assert fixed.confidence == :low
    assert fixed.evidence == :literal_argument
    assert fixed.code_flows == []

    assert [
             %{confidence: :high, argument: 0, code_flows: [_]},
             %{confidence: :low, argument: 1, code_flows: []}
           ] =
             Enum.filter(report.findings, &(&1.fun_name == :copy))

    for key <- [:fingerprint, :legacy_fingerprint] do
      assert Enum.sort(Enum.map(report.findings, &Map.fetch!(&1, key))) ==
               Enum.sort(Enum.map(legacy, &Map.fetch!(&1, key)))
    end

    assert Report.render(report, "txt", verbose: true) =~ "Argument 1 binds p"

    assert Jason.decode!(Report.render(report, "json"))["findings"]["high_confidence"] |> length() ==
             4

    [run] = Jason.decode!(Report.render(report, "sarif"))["runs"]
    assert Enum.count(run["results"], & &1["codeFlows"]) == 4
  end

  test "reporting a path limit keeps the matching check and makes strict mode fail" do
    steps = Enum.map_join(1..52, "\n", fn i -> "p#{i} = p#{i - 1}" end)

    file =
      temp_fixture_file("no_router", "lib/bounded.ex", """
      defmodule BoundedController do
        use SamplesWeb, :controller
        def show(_conn, p0) do
          #{steps}
          File.read(p52)
        end
      end
      """)

    assert {:ok, report} =
             Sobelow.scan(root: fixture_path("no_router"), router: :none, strict: true)

    assert report.status == :partial
    assert report.exit_status == 2

    assert [%{status: :analysis_limit, file: ^file, limit: :steps, value: 48, line: 3}] =
             report.diagnostics

    assert [%{code_flows: [], rule: Sobelow.Traversal.FileModule}] = report.findings
  end

  test "recorded private constants require agreement and uncertain owners do not gain confidence" do
    source = """
    defmodule SampleController do
      use SampleWeb, :controller
      import Ecto.Adapters.SQL, only: @selection
      def index(conn, input) do
        query(Repo, input, [])
        helper("fixed")
        helper(unknown())
        send_resp(conn, 200, input)
        System.cmd(input, [])
        :os.cmd(input)
        :erlang.binary_to_term(input, [:safe])
      end
      defp helper(path), do: File.read(path)
    end
    """

    temp_fixture_file("no_router", "lib/sample.ex", source)
    {:ok, report} = Sobelow.scan(root: fixture_path("no_router"), router: :none)
    assert report.diagnostics == []
    by_rule = Map.new(report.findings, &{&1.rule, &1})
    assert %{confidence: :medium, evidence: :unresolved} = by_rule[Sobelow.Traversal.FileModule]
    assert %{confidence: :low, evidence: :ambiguous_owner} = by_rule[Sobelow.SQL.Query]
    assert %{argument: 0, evidence: :request_path} = by_rule[Sobelow.CI.System]
    assert %{argument: 0, call: %{module: :os}, evidence: :request_path} = by_rule[Sobelow.CI.OS]
    assert %{argument: 2, evidence: :request_path} = by_rule[Sobelow.XSS.SendResp]
    assert %{confidence: :medium, evidence: :request_path} = by_rule[Sobelow.Misc.BinToTerm]
  end

  test "a wide map of defaulted values retains independent projections in strict mode" do
    fields = Enum.map_join(1..16, ", ", &~s(k#{&1}: input["#{&1}"] || "default"))

    temp_fixture_file("no_router", "lib/wide.ex", """
    defmodule WideController do
      use Web, :controller
      def show(_conn, input) do
        choice = %{#{fields}, fixed: "known"}
        from_param(choice.k16)
        from_constant(choice.fixed)
      end
      defp from_param(path), do: File.read(path)
      defp from_constant(path), do: File.read(path)
    end
    """)

    {:ok, report} = Sobelow.scan(root: fixture_path("no_router"), router: :none, strict: true)
    assert report.status == :complete
    assert report.diagnostics == []

    assert [
             %{evidence: :request_path, confidence: :high, code_flows: [_]},
             %{evidence: :literal_argument, confidence: :low}
           ] = report.findings
  end

  test "helper call count and depth limits are independently attributed to entry points" do
    many = Enum.map_join(1..260, "\n", fn _ -> "helper(input)" end)
    chain = Enum.map_join(1..13, "\n", fn i -> "defp chain#{i}(x), do: chain#{i + 1}(x)" end)

    temp_fixture_file("no_router", "lib/items.ex", """
    defmodule ItemsController do
      use EntryWeb, :controller
      def depth(_conn, input), do: chain1(input)
      def calls(_conn, input) do
        #{many}
      end
      #{chain}
      defp helper(x), do: File.read(x)
    end
    """)

    {:ok, report} = Sobelow.scan(root: fixture_path("no_router"), router: :none)
    assert report.status == :partial

    assert Enum.sort(Enum.map(report.diagnostics, &{&1.limit, &1.line})) ==
             [helper_calls: 4, helper_depth: 3]

    assert [%{confidence: :high}] = report.findings
  end

  test "separate template assignments and LiveView request paths remain distinct" do
    temp_fixture_file("basic", "lib/basic_web/controllers/trace_controller.ex", """
    defmodule BasicWeb.TraceController do
      use BasicWeb, :controller
      def show(conn, %{"name" => name}), do: render(conn, :show, name: name)
    end
    """)

    temp_fixture_file(
      "basic",
      "lib/basic_web/controllers/trace_html/show.html.heex",
      "{raw(@name)}"
    )

    temp_fixture_file("basic", "lib/basic_web/preview.ex", """
    defmodule BasicWeb.Preview do
      use Phoenix.LiveView
      def handle_event("preview", values, socket), do: {:noreply, assign(socket, :body, values["text"])}
      def render(assigns), do: ~H"<div>{raw(@body)}</div>"
    end
    """)

    {:ok, report} = Sobelow.scan(root: fixture_path("basic"), only: ["XSS.Raw"])
    assert report.diagnostics == []

    assert Enum.any?(
             report.findings,
             &(&1.evidence == :template_assignment and &1.code_flows != [])
           )

    assert Enum.any?(report.findings, &(&1.evidence == :event_path and &1.code_flows != []))
    assert Report.render(report, "txt", verbose: true) =~ "Template: "
  end

  test "an event assignment carries the same evidence to an external template" do
    temp_fixture_file("no_router", "lib/example_live.ex", """
    defmodule ExampleLive do
      use Phoenix.LiveView
      def handle_event("preview", values, socket) do
        {:noreply, assign(socket, :body, Map.fetch!(values, "text"))}
      end
    end
    """)

    temp_fixture_file("no_router", "lib/example_live.html.heex", "{raw(@body)} {raw(@other)}")

    {:ok, report} = Sobelow.scan(root: fixture_path("no_router"), only: ["XSS.Raw"])
    assert report.status == :complete
    assert [event, unrelated] = report.findings
    assert event.evidence == :event_path
    assert [path] = event.code_flows
    assert elem(hd(path), 3) =~ "handle_event/3"
    assert Enum.any?(path, &(elem(&1, 3) =~ "Map.fetch!/2"))
    assert elem(List.last(path), 0) == event.filename
    assert unrelated.evidence == :template_expression
    assert unrelated.code_flows == []
  end

  test "response headers cap confidence even with a request path" do
    temp_fixture_file("no_router", "lib/example_controller.ex", """
    defmodule ExampleController do
      use ExampleWeb, :controller
      def show(conn, params) do
        conn = put_resp_content_type(conn, "application/xml")
        send_resp(conn, 200, params["value"])
      end
    end
    """)

    {:ok, report} =
      Sobelow.scan(root: fixture_path("no_router"), only: ["XSS.SendResp"], exit: :high)

    assert [%{confidence: :low, evidence: :request_path, code_flows: [_]}] = report.findings
    assert report.exit_status == 0
  end

  test "oversized capture diagnostics survive reuse and unrelated checks still run" do
    temp_fixture_file("no_router", "lib/limits.ex", """
    defmodule Limits do
      def allowed, do: &SomeModule.example/255
      def callback, do: &SomeModule.example/256
      def larger, do: &SomeModule.example/257
      def read(path), do: File.read(path)
    end
    """)

    opts = [root: fixture_path("no_router"), router: :none, strict: true]
    assert {:ok, initial} = Sobelow.scan([snapshot: true] ++ opts)
    assert initial.status == :partial
    assert initial.exit_status == 2
    assert [%{limit: :capture_arity, line: 3, value: 255}] = initial.diagnostics
    assert [%{rule: Sobelow.Traversal.FileModule}] = initial.findings
    assert {:ok, reused} = Sobelow.scan([snapshot: initial.snapshot] ++ opts)
    assert reused.stats.snapshot_hits > 0
    assert Map.get(reused.stats, :ast_parses, 0) == 0
    assert reused.diagnostics == initial.diagnostics
    assert reused.findings == initial.findings
  end

  test "rule-pinned confidence does not imply the argument was a parameter" do
    temp_fixture_file("no_router", "lib/decoder.ex", """
    defmodule Decoder do
      def decode do
        value = read_source()
        :erlang.binary_to_term(value)
      end
    end
    """)

    {:ok, report} = Sobelow.scan(root: fixture_path("no_router"), only: ["Misc.BinToTerm"])
    assert [%{evidence: :rule, confidence: :high, code_flows: []}] = report.findings
  end
end
