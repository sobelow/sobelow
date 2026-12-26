defmodule SobelowTest.Traversal.SendFile do
  use ExUnit.Case
  import Sobelow, only: [vuln?: 1]
  import Sobelow.DefinitionFixture, only: [index: 1, index: 2]
  alias Sobelow.Traversal.SendFile

  test "vulnerable send_file" do
    ast = index("send_file(conn, 200, test)")

    assert SendFile.parse_def(ast) |> vuln?
  end

  test "vulnerable aliased send_file" do
    ast = index("Plug.Conn.send_file(conn, 200, test)")

    assert SendFile.parse_def(ast) |> vuln?
  end

  test "vulnerable indirect aliased send_file" do
    ast = index("Plug.Conn.send_file(conn, 200, Path.expand(test))")

    assert SendFile.parse_def(ast) |> vuln?
  end

  test "safe send_file" do
    ast = index(~S'send_file(conn, 200, "file.txt")', ~S'%{"test" => _test}')

    refute SendFile.parse_def(ast) |> vuln?
  end
end
