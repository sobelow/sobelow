defmodule Sobelow.TraceCorpusTest do
  use Sobelow.ScanCase, async: false

  @app "trace_corpus"
  @labels "test/fixtures/apps/trace_corpus/labels.json"
  @external_resource @labels
  @corpus @labels |> File.read!() |> Jason.decode!()
  @sink @corpus["sink"]
  # 1.12 locates a qualified call at the dot. Later parsers locate its name.
  @column if String.starts_with?(System.version(), "1.12."),
            do: @sink["column_elixir_1_12"],
            else: @sink["column"]
  @only [only: ["Traversal.FileModule"]]

  for label <- @corpus["cases"] do
    test "#{label["name"]} — #{label["reason"]}" do
      label = unquote(Macro.escape(label))

      if filename = label["overlay"] do
        source = File.read!(fixture_path(@app) <> "/variants/#{label["name"]}.ex")
        temp_fixture_file(@app, "lib/" <> filename, source)
      end

      report = report_for(label)
      assert label["finding"] == true and report["total_findings"] == 1, label["name"]
      assert [finding] = findings(report)
      assert finding["type"] == @sink["type"]
      assert finding["file"] == fixture_path(@app) <> "/" <> @sink["file"]
      assert finding["line"] == @sink["line"]
      assert finding["variable"] == "path"
      assert finding["confidence"] == @sink["confidence"]

      {sarif, _} = scan_io(@app, [format: "sarif"] ++ @only)
      assert [%{"results" => [result]}] = Jason.decode!(sarif)["runs"]
      assert result["ruleId"] == @sink["rule"]
      assert result["level"] == "warning"
      assert [loc] = result["locations"]
      assert site(loc) == {@sink["file"], @sink["line"], @column}
      assert_fingerprints(result)

      {text, _} = scan_io(@app, [format: "txt", verbose: true] ++ @only)
      assert text =~ @sink["type"]
      assert text =~ @sink["call"]
      assert_trace(label, result, text)
    end
  end

  # An independent controller path already qualified for promotion on
  # next. Pin the entire JSON delta, including the empty confidence groups.
  defp report_for(%{"name" => "controller_input"}) do
    {report, _, stdout, ""} = scan_pair(@app, @only)
    assert report.status == :complete

    assert [%{confidence: :high, evidence: :request_path, code_flows: [[_ | _]]}] =
             report.findings

    legacy = Jason.decode!(stdout)
    [row] = legacy["findings"]["low_confidence"]

    promoted =
      legacy
      |> put_in(["findings", "low_confidence"], [])
      |> put_in(["findings", "high_confidence"], [row])

    assert report |> Sobelow.Report.render("json") |> Jason.decode!() == promoted
    legacy
  end

  defp report_for(_), do: scan(@app, @only)

  test "only the first handle_params argument supplies URL data, including through a helper" do
    temp_fixture_file(@app, "lib/other.ex", """
    defmodule TraceCorpus.OtherLive do
      use TraceCorpusWeb, :live_view

      def handle_params(params, uri, socket) do
        File.read(uri)
        File.read(socket.assigns.path)
        File.read(selected(params))
        {:noreply, socket}
      end

      defp selected(params), do: params["upload"]["name"]
      def handle_params(params, _uri), do: File.read(params["upload"])
    end

    defmodule TraceCorpus.Child do
      use Phoenix.LiveComponent
      def handle_params(params, _, _), do: File.read(params["child"])
    end
    """)

    {sarif, _} = scan_io(@app, [format: "sarif"] ++ @only)
    [run] = Jason.decode!(sarif)["runs"]

    traced =
      for %{"codeFlows" => flows, "locations" => [loc]} <- run["results"], do: {site(loc), flows}

    assert [{{"lib/other.ex", 7, _}, [%{"threadFlows" => [%{"locations" => [source | _]}]}]}] =
             traced

    assert source["location"]["message"]["text"] =~ ~s|params["upload"]["name"]|
  end

  for filename <- ["before_live.ex", "later_controller.ex"] do
    test "both sources are retained when the controller is in #{filename}" do
      live = File.read!(fixture_path(@app) <> "/variants/live_url.ex")
      temp_fixture_file(@app, "lib/file_live.ex", live)
      options = [root: fixture_path(@app), exit: :high] ++ @only
      assert {:ok, first} = Sobelow.scan(options)
      assert first.exit_status == 0
      assert [%{confidence: :low, evidence: :request_path} = initial] = first.findings

      controller = File.read!(fixture_path(@app) <> "/variants/controller_input.ex")
      temp_fixture_file(@app, "lib/" <> unquote(filename), controller)
      assert {:ok, both} = Sobelow.scan(options)
      assert both.exit_status == 1
      assert [%{confidence: :high, evidence: :request_path} = found] = both.findings
      assert found.fingerprint == initial.fingerprint
      assert found.semantic_id == initial.semantic_id
      assert [_, _] = found.code_flows
      messages = for [{_, _, _, message} | _] <- found.code_flows, do: message
      assert Enum.any?(messages, &String.contains?(&1, "handle_params/3"))
      assert Enum.any?(messages, &String.contains?(&1, "show/2"))
    end
  end

  test "a private reader retains its grade when only the URL path is added" do
    source = """
    defmodule PrivateLive do
      use Phoenix.LiveView
      def handle_params(params, _uri, socket) do
        open(params["document"])
        {:noreply, socket}
      end
      defp open(path), do: File.read(path)
    end
    """

    path = temp_fixture_file(@app, "lib/private_live.ex", source)
    options = [root: fixture_path(@app), exit: :high] ++ @only
    assert {:ok, with_url} = Sobelow.scan(options)
    File.write!(path, String.replace(source, ~s|params["document"]|, "socket.assigns.document"))
    assert {:ok, local} = Sobelow.scan(options)

    assert [first] = Enum.filter(with_url.findings, &(&1.path == "lib/private_live.ex"))
    assert [second] = Enum.filter(local.findings, &(&1.path == "lib/private_live.ex"))
    assert first.confidence == second.confidence and first.confidence == :low
    assert with_url.exit_status == 0 and local.exit_status == 0
    assert first.evidence == :request_path and second.evidence == :unresolved
    assert [[{_, _, _, message} | _]] = first.code_flows
    assert message =~ ~s|params["document"]|
    assert second.code_flows == []
    assert first.semantic_id == second.semantic_id
    assert first.fingerprint == second.fingerprint
    assert first.legacy_fingerprint == second.legacy_fingerprint
  end

  test "deeply nested URL parameters report a field limit and keep the finding" do
    depth = Sobelow.Parse.Flow.Limits.bound(:field_depth)
    keys = String.duplicate(~s|["path"]|, depth + 1)
    source = File.read!(fixture_path(@app) <> "/variants/live_url.ex")
    temp_fixture_file(@app, "lib/file_live.ex", String.replace(source, ~s|["path"]|, keys))
    assert {:ok, report} = Sobelow.scan([root: fixture_path(@app), strict: true] ++ @only)
    assert report.status == :partial and report.exit_status == 2
    assert [%{status: :analysis_limit, limit: :field_depth, value: ^depth}] = report.diagnostics
    assert [%{confidence: :low, code_flows: [_]}] = report.findings
  end

  test "a limit reached in a callback pattern still identifies the entry point" do
    depth = Sobelow.Parse.Flow.Limits.bound(:field_depth)

    pattern =
      Enum.reduce(1..(depth + 1), "selected", fn _, inner ->
        ~s|%{"path" => #{inner}}|
      end)

    path =
      temp_fixture_file(@app, "lib/pattern.ex", """
      defmodule NestedLive do
        use Phoenix.LiveView
        def handle_params(#{pattern}, _, socket) do
          File.read(selected)
          {:noreply, socket}
        end
      end
      """)

    assert {:ok, report} = Sobelow.scan([root: fixture_path(@app), strict: true] ++ @only)
    assert report.exit_status == 2

    assert [%{status: :analysis_limit, file: ^path, line: 3, limit: :field_depth}] =
             report.diagnostics

    assert Enum.any?(report.findings, &(&1.path == "lib/pattern.ex" and &1.code_flows != []))
  end

  test "the pre-existing user skip hides the same read with URL evidence" do
    source = File.read!(fixture_path(@app) <> "/variants/live_url.ex")
    temp_fixture_file(@app, "lib/file_live.ex", source)
    temp_fixture_file(@app, ".sobelow-skips", current_fingerprint() <> "\n")
    assert [] == findings(scan(@app, [skip: true] ++ @only))
  end

  defp fingerprint_parts do
    ast = Code.string_to_quoted!("\n\n    File.read(path)", columns: true)
    [@sink["type"], ast, @sink["file"], @sink["line"]]
  end

  defp current_fingerprint, do: fingerprint_parts() |> :erlang.phash2() |> Integer.to_string(16)

  defp site(%{"physicalLocation" => physical}) do
    {physical["artifactLocation"]["uri"], physical["region"]["startLine"],
     physical["region"]["startColumn"]}
  end

  defp assert_fingerprints(result) do
    # Freeze the pre-change source independently of the analyzed node. The
    # Erlang external term encoding used by the old digest can vary with OTP.
    parts = fingerprint_parts()
    current = current_fingerprint()
    legacy = parts |> :erlang.term_to_binary() |> :erlang.md5() |> Base.encode16()
    assert result["partialFingerprints"]["primaryLocationLineHash"] == current
    assert [{_, finding, _}] = Sobelow.FindingLog.log() |> Map.values() |> List.flatten()
    assert finding.fingerprint == current
    assert finding.legacy_fingerprint == legacy
  end

  defp assert_trace(%{"trace" => false} = label, result, text) do
    refute Map.has_key?(result, "codeFlows"),
           "#{label["name"]} wrongly attributed #{@sink["call"]} to #{label["input"]}"

    refute text =~ "Possible path"
  end

  defp assert_trace(label, result, text) do
    assert [%{"threadFlows" => [%{"locations" => locations}]}] = result["codeFlows"],
           "#{label["name"]} lost the trace from #{label["input"]} to #{@sink["call"]}"

    assert [first, call, binding, sink] = Enum.map(locations, & &1["location"])
    assert elem(site(first), 0) == "lib/" <> label["overlay"]
    assert elem(site(call), 0) == "lib/" <> label["overlay"]
    assert elem(site(binding), 0) == @sink["file"]
    assert site(sink) == site(hd(result["locations"]))
    assert first["message"]["text"] =~ label["callback"]
    assert call["message"]["text"] =~ "passes #{label["passed"]} as argument 1 of read/1"
    assert binding["message"]["text"] =~ "Argument 1 binds path in read/1"
    assert sink["message"]["text"] =~ "path is used as argument #{@sink["argument"]} here"

    origin = if label["callback"] == "handle_params/3", do: first, else: call

    assert origin["message"]["text"] =~ label["input"],
           "#{label["name"]} attributed the read to the wrong input. Expected #{label["input"]}"

    expected =
      Enum.map_join([first, call, binding, sink], "\n", fn step ->
        {file, line, column} = site(step)
        "  #{file}:#{line}:#{column}  #{step["message"]["text"]}"
      end)

    assert text =~ "Possible path\n" <> expected
  end
end
