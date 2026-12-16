defmodule Sobelow.OutputBehaviorTest do
  use Sobelow.CoverageCase, async: false

  test "confidence grading handles parameter lists, connection params and pinned confidence" do
    assert Print.get_sev([:input], :input) == :medium
    assert Print.get_sev([:input], :other) == :low
    assert Print.get_sev([], "conn.params") == :medium
    assert Print.get_sev([:input], :input, false) == :high
    assert Print.get_sev([], :other, false) == :medium
    assert Print.get_sev([:input], [:other, :input], nil) == :high
    assert Print.get_sev([], [:one, :two], nil) == :medium
    assert Print.get_sev([], [], nil) == :low
    assert Print.get_sev([:input], :input, :low) == :low
  end

  test "flycheck preserves location and respects the display threshold" do
    finding = Finding.init("XSS.Raw: XSS", "page.ex", :medium)
    finding = %{finding | vuln_line_no: 7, vuln_source: :raw}
    assert render_findings([finding], "flycheck") == "page.ex:7: XSS.Raw: XSS"
    assert render_findings([finding], "flycheck", threshold: :high) == nil
  end

  test "dependency metadata and AST labels keep their reporting contract" do
    finding = Sobelow.Vuln.finding("mix.lock", "0.0.1", "Fixture", "Demo", "TBA", "Demo")
    assert Sobelow.Render.Fields.json(finding)[:details] == "Demo"
    assert finding.attributes.cve == "TBA"

    assert Sobelow.Render.Fields.headers(%{finding | attributes: %{pipeline: quoted("named()")}}) ==
             ["File: mix.lock", "Pipeline: named()", "Line: 0"]

    assert Sobelow.Crypto.findings([], quoted("def test(), do: 1"), %{}, "Crypto") == []
    assert Sobelow.Config.TLSOptions.findings(Sobelow.Config.WeakTLS, "Config", "", [], []) == []
  end

  defp snippet(source, sink) do
    finding = Finding.init("XSS.Raw: XSS", "page.ex", :low)
    finding = %{finding | fun_source: source, vuln_source: sink}

    Print.text(finding, [], ".", true)
    |> String.replace_prefix(Print.finding_header(finding.type, finding.confidence) <> "\n", "")
    |> String.replace_suffix(Print.finding_break(), "")
    |> String.trim()
  end

  test "verbose rendering highlights the original sink and normalizes template assigns" do
    ast = quoted("def read(path), do: File.read(path)")
    [sink] = Parse.get_funs_by_module(ast, [:File])
    output = snippet(ast, sink)
    highlighted_sink = IO.ANSI.light_magenta() <> "File.read(path)" <> IO.ANSI.reset()
    assert output =~ highlighted_sink

    # Preserve the surrounding source using this runtime's printer; Elixir
    # 1.12 prints the function head as `def(read(path))`.
    assert output |> String.replace(highlighted_sink, "File.read(path)") |> String.trim() ==
             Macro.to_string(ast)

    template = EEx.compile_string("<%= raw @body %>")
    output = snippet(template, :absent)
    assert output =~ "@body"
    refute output =~ "EEx.Engine.fetch_assign!"
  end

  test "verbose rendering supports custom text, whole expressions and absent sources" do
    assert snippet(nil, nil) == ""
    assert snippet(nil, "explanation") == "explanation"
    assert snippet(quoted("socket()"), :highlight_all) =~ IO.ANSI.light_magenta() <> "socket()"
    assert snippet(quoted("read(path)"), :absent) == "read(path)"
  end

  test "metadata supports AST locations, map access and unquoted function names" do
    assert Print.finding_line(quoted("read(path)")) == "Line: 1"
    assert Print.finding_variable(quoted("conn.params")) == "Variable: conn.params()"

    assert Print.finding_fun_metadata(:read, 2) == "Function: read:2"
    assert Print.finding_fun_metadata(quoted("unquote(name)"), 3) == "Function: unquote(name):3"
  end

  test "JSON recursively normalizes AST values and SARIF supports unknown rules" do
    value = %{one: [quoted("conn.params"), %{two: 2}]}
    assert Sobelow.Render.Machine.format_json(value) == %{one: ["\"conn.params()\"", %{two: 2}]}

    findings =
      for type <- ["Unknown.Rule: custom", "XSS: category"] do
        finding = Finding.init(type, "page.ex", :low)
        %{finding | vuln_line_no: 0, vuln_col_no: 0, fingerprint: "fingerprint"}
      end

    results = sarif_results(findings, "")
    assert length(results) == 2

    for result <- results do
      assert %{"ruleId" => nil} = result
      location = hd(result["locations"])["physicalLocation"]
      assert location["artifactLocation"]["uri"] == "page.ex"
      assert location["region"]["startLine"] == 1
    end
  end

  test "quiet output distinguishes zero, one and multiple findings" do
    finding = Finding.init("XSS.Raw: XSS", "page.ex", :low)
    assert render_findings([], "quiet") == nil
    assert render_findings([finding], "quiet") =~ "1 finding found."
    assert render_findings([finding, finding], "quiet") =~ "2 findings found."
  end

  test "the JSON report retains historical keys and empty confidence buckets" do
    finding = %Finding{
      type: "N/A",
      filename: "file.ex",
      vuln_line_no: 1,
      vuln_variable: "var",
      confidence: :high
    }

    assert render_findings([finding], "json") |> Jason.decode!() == %{
             "findings" => %{
               "high_confidence" => [
                 %{"file" => "file.ex", "line" => 1, "type" => "N/A", "variable" => "var"}
               ],
               "medium_confidence" => [],
               "low_confidence" => []
             },
             "sobelow_version" => to_string(Application.spec(:sobelow, :vsn)),
             "total_findings" => 1
           }
  end

  test "IO helpers handle confirmation, rejection, EOF and error messages" do
    for input <- ["\n", "y\n", "YES\n"] do
      assert capture_io(input, fn -> assert Sobelow.IO.yes?("Continue?") end) =~ "[Yn]"
    end

    for input <- ["n\n", "unexpected\n", ""] do
      capture_io(input, fn -> refute Sobelow.IO.yes?("Continue?") end)
    end

    assert capture_io(:stderr, fn -> Sobelow.IO.error("failure") end) =~ "failure"
  end
end
