defmodule Sobelow.Agent.CLITest do
  use Sobelow.ScanCase, async: false
  import ExUnit.CaptureIO

  alias Sobelow.Agent.CLI

  @moduletag :tmp_dir

  defp run(messages, opts, mode \\ "--agent") do
    data =
      Enum.map_join(messages, fn
        message when is_binary(message) -> message <> "\n"
        message -> Jason.encode!(message) <> "\n"
      end)

    {:ok, input} = StringIO.open(data, encoding: :latin1)
    {:ok, output} = StringIO.open("", encoding: :latin1)
    status = CLI.run(mode, opts, input, output)
    {:ok, {_, text}} = StringIO.close(output)
    StringIO.close(input)
    refute text =~ "PRIVATE"
    {status, text |> String.split("\n", trim: true) |> Enum.map(&Jason.decode!/1)}
  end

  defp opts, do: ["--root", fixture_path("quality"), "--exit", "high"]
  defp mcp(messages), do: run(messages, opts(), "--mcp")

  defp request(method, params \\ %{}, id \\ 1),
    do: %{jsonrpc: "2.0", method: method, id: id, params: params}

  defp initialize(version \\ "2025-11-25"),
    do:
      request("initialize", %{
        protocolVersion: version,
        clientInfo: %{name: "local", version: "1"},
        capabilities: %{}
      })

  defp initialized, do: %{jsonrpc: "2.0", method: "notifications/initialized"}

  test "configuration uses absolute paths and preserves host settings across clients", %{
    tmp_dir: dir
  } do
    binary = ~s|tools/a "quoted" sobelow|
    root = Path.join(dir, ~s|app "café"|)
    File.cp_r!(fixture_path("quality"), root)
    File.write!(Path.join(root, ".sobelow-conf"), "[PRIVATE")
    File.write!(Path.join(root, "mix.exs"), ~s|\nraise "PRIVATE"|, [:append])

    settings = [
      "--root",
      Path.relative_to_cwd(root),
      "--no-skip",
      "--no-router",
      "--only",
      "Traversal,SQL",
      "--timeout-ms",
      "90001",
      "--include-scripts"
    ]

    for client <- ~w(lmx claude vscode) do
      assert {:ok, text} = CLI.config(binary, [client | settings])
      data = Jason.decode!(text)

      server =
        if client == "vscode", do: data["servers"]["sobelow"], else: data["mcpServers"]["sobelow"]

      assert server["command"] == Path.expand(binary)
      assert server["type"] == if(client == "vscode", do: "stdio")
      assert ["--mcp", "--root", ^root | args] = server["args"]
      assert "--no-skip" in args and "--no-router" in args and "--include-scripts" in args
      assert "Traversal,SQL" in args and "high" in args and "90001" in args

      if client == "lmx" do
        assert server["startup_timeout"] == 105_001
        assert server["tool_timeout"] == 600_000
      else
        refute Map.has_key?(server, "startup_timeout")
      end

      assert {0, [%{"result" => _}]} = run([initialize()], tl(server["args"]), "--mcp")
    end

    assert {:ok, text} = CLI.config(binary, ["codex" | settings])
    assert String.starts_with?(text, "[mcp_servers.sobelow]\n")
    assert text =~ "command = " <> Jason.encode!(Path.expand(binary))
    assert text =~ Jason.encode!(root)
    assert text =~ "startup_timeout_sec = 106\n"
    assert text =~ "tool_timeout_sec = 106\n"
  end

  @spec generated_args(String.t(), String.t()) :: [String.t()]
  defp generated_args("codex", text) do
    [_, args] = Regex.run(~r/^args = (.+)$/m, text)
    Jason.decode!(args)
  end

  defp generated_args(client, text) do
    key = if client == "vscode", do: "servers", else: "mcpServers"
    Jason.decode!(text)[key]["sobelow"]["args"]
  end

  test "all client argument lists preserve literal router paths", %{tmp_dir: root} do
    File.cp_r!(fixture_path("quality"), root)

    for path <- ["-router.ex", "--skip", "-router file.ex", "router.ex", "./-router.ex"] do
      File.write!(Path.join(root, path), "defmodule Demo.Router do\n use DemoWeb, :router\nend\n")
      router = "--router=" <> path
      opts = ["--root", root, router]
      assert {0, [%{"result" => _}]} = run([initialize()], opts, "--mcp")

      for client <- ~w(claude codex lmx vscode) do
        assert {:ok, text} = CLI.config("sobelow", [client | opts])
        assert ["--mcp" | args] = generated_args(client, text)
        assert {0, [%{"result" => _}]} = run([initialize()], args, "--mcp")

        if String.starts_with?(path, "-"),
          do: assert(router in args),
          else: assert(["--router", path] in Enum.chunk_every(args, 2, 1))
      end
    end
  end

  test "config generation fails closed on unsupported clients, settings and substitutions" do
    for argv <- [
          [],
          ["lmx"],
          ["unknown" | opts()],
          ["codex", "--invalid" | opts()],
          ["codex", "--router=-${PRIVATE}" | opts()],
          ["vscode", "--only", "Missing" | opts()],
          ["claude", "--timeout-ms", "-1" | opts()],
          ["lmx", "--root", "/missing-sobelow-fixture"],
          ["lmx", "--exit", "other", "--root", fixture_path("quality")]
        ] do
      assert :error = CLI.config("sobelow", argv)
    end

    for binary <- ["test/\ncommand", "test/${variable}/command", "test/\x7f"] do
      assert :error = CLI.config(binary, ["codex" | opts()])
    end
  end

  test "client config round-trips bounded reuse and analysis limits" do
    options = ["lmx", "--max-cache-bytes", "1000000", "--etf-depth", "6" | opts()]
    assert {:ok, text} = CLI.config("sobelow", options)
    ["--mcp" | args] = Jason.decode!(text)["mcpServers"]["sobelow"]["args"]
    assert "--max-cache-bytes" in args and "1000000" in args
    assert "--etf-depth" in args and "6" in args
    assert {0, [%{"result" => _}]} = run([initialize()], args, "--mcp")
    assert {:ok, large} = CLI.config("sobelow", ["lmx", "--timeout-ms", "800000" | opts()])
    server = Jason.decode!(large)["mcpServers"]["sobelow"]
    assert server["startup_timeout"] == 815_000 and server["tool_timeout"] == 815_000
  end

  test "the host checks completion even without a single tool call" do
    assert {0, [start, finish]} = run([], opts())
    assert %{"event" => "start", "ok" => true, "ci_exit" => 1, "coverage" => "complete"} = start
    assert start["ci_reason"] == "finding_threshold_met"
    refute Map.has_key?(finish, "diagnostic_sites")

    assert %{
             "event" => "finish",
             "decision" => "pass",
             "ci_exit" => 1,
             "ci_reason" => "finding_threshold_met",
             "counts" => %{"unchanged" => 15}
           } = finish
  end

  test "only the host can set analysis budgets and a failed start exposes bounded sites", %{
    tmp_dir: root
  } do
    File.cp_r!(fixture_path("no_router"), root)

    calls =
      Enum.map_join(1..7, "\n", fn n ->
        ~s|  def read#{n}(conn), do: unpack(conn.params["PRIVATE"])|
      end)

    File.write!(Path.join(root, "lib/entry.ex"), """
    defmodule Entry do
    #{calls}
      defp unpack(bytes), do: Plug.Crypto.non_executable_binary_to_term(bytes, [:safe])
    end
    """)

    args = ["--root", root, "--no-router", "--only", "Misc.BinToTerm"]
    limited = args ++ ~w(--etf-depth 1)
    assert {2, [failure]} = run([], limited)
    assert failure["analysis_limits"] == %{"depth_limit" => 7}
    assert failure["diagnostics_truncated"] and length(failure["diagnostic_sites"]) == 5

    for site <- failure["diagnostic_sites"] do
      assert %{
               "code" => "analysis_limit",
               "rule_id" => "SBLW014",
               "reason" => "depth_limit",
               "limit" => "etf_depth",
               "value" => 1,
               "attempted" => 2,
               "location" => %{"file" => "lib/entry.ex", "line" => line, "column" => 7}
             } = site

      assert line in 2..8
    end

    stderr = capture_io(:stderr, fn -> assert {2, []} = run([], limited, "--mcp") end)
    assert Jason.decode!(stderr) == Map.delete(failure, "event")
    assert {2, [%{"ok" => false}]} = run([], args ++ ~w(--etf-branches 0))
    allowed = args ++ ~w(--etf-depth 2 --etf-clauses 12 --etf-evaluations 2 --etf-branches 256)
    call = %{name: "sobelow_scan", arguments: %{etf_depth: 1}}
    assert {0, [_, %{"ok" => false}, %{"decision" => "pass"}]} = run([call], allowed)
  end

  test "trusted startup settings are separate from requests" do
    settings =
      opts() ++
        ~w(--only Traversal,SQL --ignore SQL.Query --no-router --no-skip --new-finding-threshold medium --timeout-ms 30000 --max-cache-bytes 1000000)

    assert {0, [start, scan, changes, verify, _]} =
             run(
               [
                 %{name: "sobelow_scan", arguments: %{scan: "start", limit: 2}},
                 %{name: "sobelow_changes"},
                 %{name: "sobelow_verify"}
               ],
               settings
             )

    assert scan["scan"] == start["start"]
    assert scan["total"] == 12 and length(scan["findings"]) == 2
    assert scan["diagnostics"] == %{}
    assert changes["changes"] == []
    assert verify["decision"] == "pass" and verify["advisory"]
  end

  test "an input error or incomplete final scan blocks the host", %{tmp_dir: root} do
    File.cp_r!(fixture_path("no_router"), root)
    parent = self()
    opts = ["--root", root, "--no-router", "--etf-depth", "1"]

    for reply <- [{:error, :eio}, :eof] do
      {:ok, output} = StringIO.open("", encoding: :latin1)
      task = Task.async(fn -> CLI.run("--agent", opts, parent, output) end)
      assert_receive {:io_request, pid, ref, _}, 5000

      if reply == :eof do
        File.write!(Path.join(root, "lib/entry.ex"), """
        defmodule Entry do
          def read(conn), do: unpack(conn.params["PRIVATE"])
          defp unpack(data), do: Plug.Crypto.non_executable_binary_to_term(data, [:safe])
        end
        """)
      end

      send(pid, {:io_reply, ref, reply})
      assert Task.await(task) == 2
      {:ok, {_, text}} = StringIO.close(output)
      refute text =~ "PRIVATE"
      [start | rest] = text |> String.split("\n", trim: true) |> Enum.map(&Jason.decode!/1)
      assert start["event"] == "start" and start["ok"]

      if reply == :eof do
        assert [
                 %{
                   "event" => "finish",
                   "decision" => "inconclusive",
                   "diagnostic_sites" => [%{"reason" => "depth_limit", "attempted" => 2}]
                 }
               ] = rest
      else
        assert rest == []
      end
    end
  end

  test "missing root, invalid options and incomplete starts block the task", %{tmp_dir: dir} do
    for args <- [
          [],
          opts() ++ ["--unknown"],
          opts() ++ ~w(--exit PRIVATE),
          opts() ++ ~w(--new-finding-threshold PRIVATE),
          opts() ++ ["--max-cache-bytes=-1"],
          ["--root", dir]
        ] do
      assert {2, [%{"event" => "start", "ok" => false, "decision" => "inconclusive"}]} =
               run([%{name: "sobelow_scan"}], args)
    end

    File.cp_r!(fixture_path("quality"), dir)
    File.write!(Path.join(dir, "lib/sample.ex"), "defmodule PRIVATE do")
    message = capture_io(:stderr, fn -> assert {2, []} = run([], ["--root", dir], "--mcp") end)
    assert %{"decision" => "inconclusive", "coverage" => "partial"} = Jason.decode!(message)
    refute message =~ "PRIVATE"
  end

  test "the runner rejects malformed, oversized and out-of-scope calls" do
    # run/2 appends the final newline, which counts towards the 65,536-byte limit.
    request = String.pad_trailing(Jason.encode!(%{name: "sobelow_scan"}), 65_535)

    messages = [
      "{",
      request,
      request <> " ",
      %{name: "sobelow_scan", root: "PRIVATE"},
      %{name: "sobelow_scan", arguments: %{root: "PRIVATE"}},
      %{name: "PRIVATE"}
    ]

    assert {0, [_, malformed, valid, oversized, extra, options, unknown, _]} =
             run(messages, opts() ++ ~w(--exit low))

    assert valid["ok"] and valid["total"] == 15
    for reply <- [malformed, oversized, extra], do: assert(reply["error"] == "invalid_request")
    assert options["error"] == "invalid_arguments"
    assert unknown["error"] == "unknown_tool"
  end

  test "MCP negotiates a handshake, lists the same tools and returns structured and text results" do
    name = "sobelow_scan"

    assert {0, [hello, list, good, bad]} =
             mcp([
               initialize(),
               initialized(),
               request("tools/list"),
               request("tools/call", %{name: name, arguments: %{limit: 1}}, "scan"),
               request("tools/call", %{name: name, arguments: %{root: "PRIVATE"}})
             ])

    assert hello["result"]["protocolVersion"] == "2025-11-25"
    assert hello["result"]["capabilities"] == %{"tools" => %{}}
    assert list["result"]["tools"] == Jason.decode!(Jason.encode!(Sobelow.Agent.tools()))
    refute Map.has_key?(list["result"], "ttlMs")
    refute Map.has_key?(list["result"], "cacheScope")

    assert %{
             "id" => "scan",
             "result" => %{
               "content" => [%{"text" => text}],
               "structuredContent" => data,
               "isError" => false
             }
           } = good

    assert Jason.decode!(text) == data
    assert data["total"] == 15 and length(data["findings"]) == 1
    assert bad["result"]["isError"]
    assert bad["result"]["structuredContent"]["error"] == "invalid_arguments"
  end

  test "MCP handles negotiation, notifications and protocol errors without echoing input" do
    messages = [
      "{",
      [],
      request("tools/list", []),
      request("tools/list"),
      request("ping"),
      initialize("future"),
      request("tools/list"),
      initialized(),
      initialized(),
      request("tools/list", %{cursor: "PRIVATE"}),
      request("tools/call"),
      request("tools/call", %{name: "PRIVATE"}),
      request("PRIVATE")
    ]

    assert {0, replies} = mcp(messages)

    assert Enum.map(replies, &get_in(&1, ["error", "code"])) ==
             [
               -32_700,
               -32_600,
               -32_602,
               -32_002,
               nil,
               nil,
               -32_002,
               -32_602,
               -32_602,
               -32_602,
               -32_601
             ]

    assert Enum.at(replies, 4)["result"] == %{}
    assert Enum.at(replies, 5)["result"]["protocolVersion"] == "2025-11-25"
  end

  test "MCP also accepts per-request protocol metadata" do
    version = "io.modelcontextprotocol/protocolVersion"

    meta = %{
      version => "2026-07-28",
      "io.modelcontextprotocol/clientInfo" => %{name: "test", version: "1"},
      "io.modelcontextprotocol/clientCapabilities" => %{}
    }

    assert {0, [discovery, list, reply, incomplete, future, invalid]} =
             mcp([
               request("server/discover", %{_meta: meta}),
               request("tools/list", %{_meta: meta}),
               request("tools/call", %{_meta: meta, name: "sobelow_changes"}),
               request("tools/list", %{_meta: %{version => "2026-07-28"}}),
               request("tools/list", %{_meta: %{version => "2099-01-01"}}),
               request("tools/list", %{_meta: %{version => "PRIVATE"}})
             ])

    assert "2026-07-28" in discovery["result"]["supportedVersions"]
    assert discovery["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "sobelow"

    for result <- [discovery["result"], list["result"]] do
      assert %{"resultType" => "complete", "cacheScope" => "private", "ttlMs" => 0} = result
    end

    assert list["result"]["tools"] == Jason.decode!(Jason.encode!(Sobelow.Agent.tools()))
    assert reply["result"]["resultType"] == "complete"
    refute Map.has_key?(reply["result"], "ttlMs")
    refute Map.has_key?(reply["result"], "cacheScope")
    assert reply["result"]["structuredContent"]["changes"] == []
    assert incomplete["error"]["code"] == -32_602
    assert future["error"]["code"] == -32_022
    assert future["error"]["data"]["requested"] == "2099-01-01"
    assert invalid["error"]["data"]["requested"] == "unknown"
  end
end
