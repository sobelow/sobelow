defmodule SobelowTest.PrintTest do
  use Sobelow.CoverageCase, async: false

  test "Prints variables with map access" do
    output = capture_io(fn -> print_code_finding(map_access_ast()) end)
    assert output =~ "Code Execution in `Code.eval_string` - Medium Confidence"
    assert "Variable: conn.body_params" in String.split(output, "\n")
  end
end
