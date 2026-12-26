defmodule Sobelow.FlowContinuationTest do
  use Sobelow.ScanCase, async: false

  @only ["Traversal.FileModule"]

  test "an assign on the URL callback socket preserves the path and its confidence ceiling" do
    check_assign("handle_params(payload, _uri, socket)", "socket", :low, 0)
  end

  test "an assign after a guarded helper preserves the independent event path" do
    check_assign("handle_event(_, payload, socket)", "checked(socket)", :high, 1)
  end

  defp check_assign(head, receiver, confidence, exit) do
    source = """
    defmodule PreviewLive do
      use Phoenix.LiveView
      def #{head} do
        socket = #{receiver}
        open(payload["path"])
        {:noreply, socket}
      end
      defp checked(socket) when is_map(socket), do: socket
      defp open(path), do: File.read(path)
    end
    """

    file = temp_fixture_file("no_router", "lib/preview_live.ex", source)
    initial = compare()

    assert [%{confidence: ^confidence, evidence: :request_path, argument: 0, code_flows: [_]}] =
             initial.findings

    assert initial.exit_status == exit

    File.write!(file, String.replace(source, "= #{receiver}", "= assign(#{receiver}, :item, 2)"))
    assigned = compare(initial.incremental)
    assert assigned.findings == initial.findings
    assert assigned.exit_status == exit
    assert legacy_traced?()
    assert compare(assigned.incremental).stats.flow_files_reused == 1

    File.write!(file, String.replace(source, "= #{receiver}", "= assign(nil, :item, 2)"))
    invalid = compare(assigned.incremental)
    assert [%{confidence: :low, evidence: :unresolved, code_flows: []}] = invalid.findings
    assert invalid.exit_status == 0
    refute legacy_traced?()

    File.write!(file, source)
    assert compare(invalid.incremental).findings == initial.findings
  end

  test "a guarded receiver does not establish an assignment on the returned socket" do
    temp_fixture_file("no_router", "lib/preview_live.ex", """
    defmodule PreviewLive do
      use Phoenix.LiveView
      def handle_event(_, payload, socket) do
        {:noreply, assign(checked(socket), :item, payload["text"])}
      end
      defp checked(socket) when is_map(socket), do: socket
      def render(assigns), do: ~H"{raw(@item)}"
    end
    """)

    {report, _, legacy, _} = scan_pair("no_router", only: ["XSS.Raw"], format: "sarif")

    assert [%{code_flows: [], evidence: :unresolved, confidence: :low, argument: 0}] =
             report.findings

    assert [%{"results" => [result]}] = Jason.decode!(legacy)["runs"]
    refute Map.has_key?(result, "codeFlows")
  end

  test "calls in map keys and tuple elements use the aliases in scope at each position" do
    temp_fixture_file("no_router", "lib/fields.ex", """
    defmodule Fields do
      alias File, as: Store
      def key(path), do: %{Store.read(path) => :done}
      def pair(path), do: {Store.read(path), :done}
      def renamed(path), do: {(alias Other, as: Store), Store.read(path)}
      def unrelated(path) do
        alias Other, as: Store
        %{Store.read(path) => :done}
      end
    end
    """)

    assert [3, 4] =
             scan("no_router", only: @only)
             |> findings_for("Traversal.FileModule")
             |> Enum.map(& &1["line"])
             |> Enum.sort()
  end

  test "aliases persist across map entries and tuples but stay inside their branch" do
    temp_fixture_file("no_router", "lib/fields.ex", """
    defmodule Fields do
      alias File, as: Store
      def through_value(path) do
        %{:first => (alias Other, as: Store), Store.read(path) => :done}
      end
      def through_key(path) do
        %{{(alias Other, as: Store), :first} => :ok, Store.read(path) => :done}
      end
      def through_pair(path) do
        _ = {(alias Other, as: Store), :first}
        Store.read(path)
      end
      def branch(path) do
        if path do
          %{do: (alias Other, as: Store), next: Store.read(path)}
        else
          Store.read(path)
        end
        Store.read(path)
      end
    end
    """)

    assert [17, 19] =
             scan("no_router", only: @only)
             |> findings_for("Traversal.FileModule")
             |> Enum.map(& &1["line"])
             |> Enum.sort()
  end

  test "a failed map key, value or base stops sibling and subsequent calls" do
    source = """
    defmodule ShowController do
      use Web, :controller
      def show(_, input) do
        _ = %{input["key"] => :ok}
        open(input["path"])
      end
      defp open(path), do: File.read(path)
    end
    """

    file = temp_fixture_file("no_router", "lib/show_controller.ex", source)
    initial = compare()

    assert [%{confidence: :high, evidence: :request_path, argument: 0, code_flows: [_]}] =
             initial.findings

    assert initial.exit_status == 1
    assert legacy_traced?()

    failed = "({:ok, _} = :error)"
    missing = "Map.fetch!(%{}, :missing)"

    # Only the isolated engine models Map.fetch!/2 on a closed map.
    cases = [
      {"%{input => #{failed}}", false},
      {"%{#{failed} => open(input)}", false},
      {"%{:first => #{failed}, input => open(input)}", false},
      {"%{#{failed} | input => open(input)}", false},
      {"%{input => #{missing}}", true},
      {"%{#{missing} => 1}", true},
      {"%{:first => #{missing}, input => 1}", true}
    ]

    cache =
      Enum.reduce(cases, initial.incremental, fn {expression, legacy_path?}, cache ->
        File.write!(file, String.replace(source, ~s|%{input["key"] => :ok}|, expression))
        report = compare(cache)

        assert [%{confidence: :medium, evidence: :unresolved, argument: 0, code_flows: []}] =
                 report.findings

        assert report.exit_status == 0
        assert legacy_traced?() == legacy_path?, expression
        report.incremental
      end)

    assert compare(cache).stats.flow_files_reused == 1
    File.write!(file, source)
    assert compare(cache).findings == initial.findings
  end

  defp compare(cache \\ true) do
    opts = [
      root: fixture_path("no_router"),
      only: @only,
      router: :none,
      exit: :high,
      strict: true
    ]

    assert {:ok, %{status: :complete} = fresh} = Sobelow.scan(opts)
    assert {:ok, %{status: :complete} = result} = Sobelow.scan([incremental: cache] ++ opts)
    assert result.findings == fresh.findings
    assert result.exit_status == fresh.exit_status
    result
  end

  defp legacy_traced? do
    {_, _, output, _} = scan_pair("no_router", only: @only, format: "sarif")
    assert [%{"results" => [result]}] = Jason.decode!(output)["runs"]
    Map.get(result, "codeFlows", []) != []
  end
end
