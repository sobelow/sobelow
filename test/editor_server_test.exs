defmodule Sobelow.EditorServerTest do
  use ExUnit.Case, async: false

  alias Sobelow.Editor.{Diagnostics, Server, Stdio}

  test "separate frames can have extra headers and UTF-8 content" do
    text = "é🌲"
    packet = %{"id" => text, "jsonrpc" => "2.0"}
    {:ok, output} = StringIO.open("", encoding: :latin1)
    assert :ok = Stdio.write(output, %{id: text})
    {_, frame} = StringIO.contents(output)
    assert frame == frame(Jason.encode!(%{id: text, jsonrpc: "2.0"}))
    input = "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n" <> frame <> frame
    {:ok, input} = StringIO.open(input, encoding: :latin1)
    assert {:ok, ^packet} = Stdio.read(input)
    assert {:ok, ^packet} = Stdio.read(input)
    assert :eof = Stdio.read(input)
  end

  test "malformed or truncated framing terminates the session" do
    for bytes <- [
          "malformed\n",
          "Content-Length: 4\r\n",
          "Content-Length: foo\r\n\r\n",
          "Content-Length: -1\r\n\r\n",
          "Content-Length: 10000000000\r\n\r\n",
          "Content-Length: 9\r\nContent-Length: 2\r\n\r\n{}",
          "Content-Length: 8\r\n\r\n{}"
        ] do
      assert {1, []} = session(bytes)
    end

    assert {0, []} = session("")
    assert {1, []} = session(request("exit"))
  end

  test "a bad JSON packet or unknown method does not break the next request" do
    {0, packets} =
      session([
        frame("{"),
        frame("[]"),
        request("anything", %{}, 1),
        request("initialize", %{"rootUri" => nil, "capabilities" => %{"workspace" => false}}, 2),
        request("initialized"),
        request("unknownNotification"),
        request("unsupported", %{}, 3),
        request("shutdown", nil, 4),
        request("unsupported", %{}, 5),
        request("exit")
      ])

    assert [
             %{"error" => %{"code" => -32_700}},
             %{"error" => %{"code" => -32_600}},
             %{"id" => 1, "error" => %{"code" => -32_002}},
             %{"id" => 2, "result" => %{"capabilities" => _}},
             %{"id" => 3, "error" => %{"code" => -32_601}},
             %{"id" => 4, "result" => nil},
             %{"id" => 5, "error" => %{"code" => -32_600}}
           ] = packets
  end

  test "file URIs keep an empty host for paths with a drive letter" do
    assert Diagnostics.uri("/app/lib/a b.ex") == "file:///app/lib/a%20b.ex"
    assert Diagnostics.uri("c:/app/lib/a.ex") == "file:///c%3A/app/lib/a.ex"
  end

  @tag :tmp_dir
  test "registers file watches and accepts local folders and file operations", %{tmp_dir: root} do
    uri = Diagnostics.uri(root)
    folder = %{uri: uri, name: "demo"}
    doc = %{uri: uri <> "/lib/a.ex"}
    other = %{uri: uri <> "/lib/b.ex"}

    params = %{
      capabilities: %{workspace: %{didChangeWatchedFiles: %{dynamicRegistration: true}}},
      workspaceFolders: [
        folder,
        folder,
        %{uri: "file://other.host/project"},
        %{uri: "untitled:1"}
      ],
      initializationOptions: %{only: ["Traversal"], threshold: "medium"}
    }

    {0, packets} =
      session([
        request("initialize", params, 1),
        request("initialized"),
        frame(~s|{"jsonrpc":"2.0","id":"watch","result":null}|),
        request("textDocument/didSave", %{textDocument: doc}),
        request("workspace/didCreateFiles", %{files: [doc]}),
        request("workspace/didRenameFiles", %{files: [%{oldUri: doc.uri, newUri: other.uri}]}),
        request("workspace/didChangeWatchedFiles", %{changes: [Map.put(other, :type, 2)]}),
        request("workspace/didDeleteFiles", %{files: [other]}),
        request("workspace/didChangeWorkspaceFolders", %{
          event: %{added: [folder], removed: [folder]}
        }),
        request("shutdown", nil, 2),
        request("exit")
      ])

    assert [%{"id" => 1}, %{"id" => "watch", "method" => "client/registerCapability"} | _] =
             packets

    assert List.last(packets) == %{"id" => 2, "result" => nil, "jsonrpc" => "2.0"}
  end

  test "registers review file watches and tolerates a malformed change notification" do
    params = %{
      capabilities: %{workspace: %{didChangeWatchedFiles: %{dynamicRegistration: true}}},
      initializationOptions: %{skip: true, baseline: "reviews/accepted.json"}
    }

    assert {0, [_, watch, _]} =
             session([
               request("initialize", params, 1),
               request("initialized"),
               request("workspace/didChangeWatchedFiles", %{changes: nil}),
               request("shutdown", nil, 2),
               request("exit")
             ])

    assert [registration] = watch["params"]["registrations"]
    patterns = Enum.map(registration["registerOptions"]["watchers"], & &1["globPattern"])
    assert "**/.sobelow-skips" in patterns
    assert "**/accepted.json" in patterns
  end

  test "initialization options are restricted to known scan inputs" do
    options = Diagnostics.options(%{"threshold" => "high", "only" => ["XSS"], "skip" => true})
    assert options[:threshold] == :high
    assert options[:only] == ["XSS"]
    assert options[:skip]
    assert Diagnostics.options(nil) == []

    for invalid <- [[], %{"root" => ".."}, %{"snapshot" => true}, %{"threshold" => "typo"}] do
      assert {[%{code: "coverage"}], true} =
               Diagnostics.scan(".", Diagnostics.options(invalid), true)
    end
  end

  defp request(method, params \\ %{}, id \\ nil) do
    packet = %{jsonrpc: "2.0", method: method, params: params}
    frame(Jason.encode!(if id, do: Map.put(packet, :id, id), else: packet))
  end

  defp frame(body), do: "Content-Length: #{byte_size(body)}\r\n\r\n" <> body

  defp session(bytes) do
    {:ok, input} = StringIO.open(IO.iodata_to_binary(bytes), encoding: :latin1)
    {:ok, output} = StringIO.open("", encoding: :latin1)
    status = Server.run(input, output)
    {_, bytes} = StringIO.contents(output)
    {:ok, replies} = StringIO.open(bytes, encoding: :latin1)

    packets =
      Stream.repeatedly(fn -> Stdio.read(replies) end)
      |> Enum.take_while(&(&1 != :eof))
      |> Enum.map(fn {:ok, packet} -> packet end)

    {status, packets}
  end
end
