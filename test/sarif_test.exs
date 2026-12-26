defmodule SobelowTest.SarifTest do
  use Sobelow.CoverageCase, async: false

  alias Sobelow.RCE.CodeModule

  @metafile %{filename: "test.ex", controller?: true}

  test "Unique rule ids" do
    ids = Sobelow.rules() |> Enum.map(& &1.id)

    assert Enum.uniq(ids) |> length() == length(ids)
  end

  test "All required fields available" do
    Application.put_env(:sobelow, :format, "sarif")
    ast = map_access_ast()

    CodeModule.run(ast, @metafile)

    output = Jason.decode!(Sobelow.FindingLog.sarif("1"))
    assert [run] = output["runs"]
    results = run["results"]

    assert output["$schema"] ==
             "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

    assert output["version"] == "2.1.0"
    assert run["tool"]["driver"]["name"] == "Sobelow"
    assert [%{"ruleId" => rule_id, "locations" => [_ | _]}] = results
    assert rule_id == CodeModule.id()
    assert Enum.all?(results, &is_binary(&1["ruleId"]))
    assert Enum.all?(results, &is_binary(&1["message"]["text"]))

    assert Enum.all?(results, fn result ->
             Enum.all?(result["locations"], fn location ->
               region = location["physicalLocation"]["region"]

               is_binary(location["physicalLocation"]["artifactLocation"]["uri"]) &&
                 is_number(region["startLine"]) && is_number(region["startColumn"]) &&
                 is_number(region["endLine"]) && is_number(region["endColumn"])
             end)
           end)

    assert Enum.all?(results, &is_binary(&1["partialFingerprints"]["primaryLocationLineHash"]))
  end

  @tag :tmp_dir
  test "reserved filename characters remain part of a SARIF path", %{tmp_dir: tmp_dir} do
    Application.put_env(:sobelow, :root, tmp_dir)

    # Exercise encoding without creating filenames forbidden on Windows.
    filenames = ["hash#query?.ex", "percent%20.ex", "scheme:name.ex"]

    for filename <- filenames do
      path = Path.join(tmp_dir, filename)

      finding =
        Sobelow.Finding.init("XSS.Raw: XSS", Sobelow.Utils.normalize_path(path), :low)
        |> Map.merge(%{vuln_source: :raw, vuln_line_no: 1, vuln_col_no: 1})
        |> Sobelow.Finding.fetch_fingerprint()

      Sobelow.FindingLog.add({%{}, finding, nil}, :low)
    end

    paths =
      for result <- Sobelow.FindingLog.sarif_results() do
        uri =
          get_in(result, [:locations, Access.at(0), :physicalLocation, :artifactLocation, :uri])

        parsed = URI.parse(uri)
        assert parsed.scheme == nil
        assert parsed.query == nil
        assert parsed.fragment == nil
        URI.decode(parsed.path)
      end

    assert Enum.sort(paths) == Enum.sort(filenames)
  end

  @tag :tmp_dir
  test "an external source uses an absolute file URI", %{tmp_dir: tmp_dir} do
    root = Path.join(tmp_dir, "project")
    outside = Path.join(tmp_dir, "external #100%.ex")
    File.mkdir_p!(root)
    File.write!(outside, "")

    Application.put_env(:sobelow, :root, root)

    finding =
      Sobelow.Finding.init("XSS.Raw: XSS", Sobelow.Utils.normalize_path(outside), :low)
      |> Map.merge(%{vuln_source: :raw, vuln_line_no: 1, vuln_col_no: 1})
      |> Sobelow.Finding.fetch_fingerprint()

    Sobelow.FindingLog.add({%{}, finding, nil}, :low)

    assert [result] = Sobelow.FindingLog.sarif_results()

    assert get_in(result, [:locations, Access.at(0), :physicalLocation, :artifactLocation, :uri]) ==
             Sobelow.Editor.Diagnostics.uri(outside)
  end
end
