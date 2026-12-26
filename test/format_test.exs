defmodule SobelowTest.FormatTest do
  use Sobelow.CoverageCase, async: false
  alias Sobelow.RCE.CodeModule

  @metafile %{filename: "test.ex", controller?: true}

  test "Formats variables with map access" do
    ast = map_access_ast()

    CodeModule.run(ast, @metafile)

    report = Jason.decode!(FindingLog.json("1"))
    assert [finding] = report["findings"]["medium_confidence"]
    assert finding["type"] == "RCE.CodeModule: Code Execution in `Code.eval_string`"
    assert finding["variable"] == "conn.body_params"
  end
end
