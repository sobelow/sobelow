defmodule SobelowTest.CI.OSTest do
  use ExUnit.Case
  import Sobelow, only: [vuln?: 1]
  import Sobelow.DefinitionFixture, only: [index: 1, index: 2]
  alias Sobelow.CI.OS

  test "Command Injection in `:os.cmd`" do
    ast = index(":os.cmd(test, [])")

    assert OS.parse_def(ast) |> vuln?
  end

  test "Command Injection in indirect `:os.cmd`" do
    ast = index(~S':os.cmd(params["test"], [])', "params")

    assert OS.parse_def(ast) |> vuln?
  end

  test "safe `:os.cmd`" do
    ast = index(~S':os.cmd("ls", [])')

    refute OS.parse_def(ast) |> vuln?
  end
end
