defmodule SobelowTest.CI.SystemTest do
  use ExUnit.Case
  import Sobelow, only: [vuln?: 1]
  import Sobelow.DefinitionFixture, only: [index: 1]
  alias Sobelow.CI.System

  test "Command Injection in `System.cmd`" do
    ast = index("System.cmd(test, [])")

    assert System.parse_def(ast) |> vuln?
  end

  test "Command Injection in indirect `System.cmd`" do
    ast = index("System.cmd(get_cmd(test), [])")

    assert System.parse_def(ast) |> vuln?
  end

  test "safe `System.cmd`" do
    ast = index(~S'System.cmd("ls", [])')

    refute System.parse_def(ast) |> vuln?
  end
end
