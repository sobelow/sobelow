defmodule SobelowTest.Traversal.SendDownload do
  use ExUnit.Case
  import Sobelow, only: [vuln?: 1]
  import Sobelow.DefinitionFixture, only: [index: 1]
  alias Sobelow.Traversal.SendDownload

  test "vulnerable send_download" do
    ast = index("send_download conn, {:file, test}")

    assert SendDownload.parse_def(ast) |> vuln?
  end

  test "safe send_download" do
    ast = index("send_download conn, {:binary, test}")

    refute SendDownload.parse_def(ast) |> vuln?
  end

  test "safe send_download with filename key" do
    ast = index(~S'send_download conn, {:binary, test}, filename: "test"')

    refute SendDownload.parse_def(ast) |> vuln?

    ast =
      index("""
      conn
      |> send_download({:binary, test}, filename: "test")
      """)

    refute SendDownload.parse_def(ast) |> vuln?
  end

  test "vulnerable Phoenix.Controller.send_download" do
    ast = index("Phoenix.Controller.send_download(conn, {:file, test})")

    assert SendDownload.parse_def(ast) |> vuln?
  end
end
