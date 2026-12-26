defmodule Sobelow.EditorTest do
  use ExUnit.Case, async: false

  alias Sobelow.Editor.{Compiler, Diagnostics, Workspace}

  @moduletag :tmp_dir
  # Elixir 1.12 locates a qualified call at the dot, later parsers at the name.
  @call_offset if String.starts_with?(System.version(), "1.12."), do: -1, else: 0

  @caller """
  defmodule Demo.Controller do
    use Demo.Web, :controller
    def show(_conn, params), do: {File.read(params["first"]), Demo.Store.read(params["path"])}
  end
  """
  @helper """
  defmodule Demo.Store do
    def read(value), do: File.read(value)
  end
  """

  setup %{tmp_dir: dir} do
    root = Path.join(dir, "demo #1 %")
    caller = Path.join(root, "lib/caller.ex")
    helper = Path.join(root, "lib/store.ex")
    File.mkdir_p!(Path.dirname(caller))

    File.write!(Path.join(root, "mix.exs"), """
    raise "must not execute the project"
    defmodule Demo.MixProject do
      def project, do: [app: :demo]
    end
    """)

    File.write!(caller, @caller)
    File.write!(helper, @helper)
    {:ok, root: root, caller: caller, helper: helper}
  end

  test "the editor's entire diagnostic set follows a fresh scan, even for unopened files", ctx do
    %{root: root, caller: caller, helper: helper} = ctx
    server = start_server(root, true, true)
    store = Diagnostics.uri(helper)
    entry = Diagnostics.uri(caller)
    assert store =~ "demo%20%231%20%25"
    initial = compare(server, root, %{})
    assert [site] = initial[store]
    assert site["code"] == "SBLW019"
    assert site["message"] =~ "Traversal.FileModule"
    assert site["message"] =~ "high confidence"
    assert site["range"]["start"] == %{"line" => 1, "character" => 28 + @call_offset}
    assert hd(site["relatedInformation"])["location"]["uri"] == entry

    # The controller is the only document saved. Its own finding disappears
    # and the untouched helper no longer has a request path.
    File.write!(caller, String.replace(@caller, ~r/params\["\w+"\]/, "0"))
    save(server, caller)
    changed = compare(server, root, initial)
    refute Map.has_key?(changed, entry)
    assert [low] = changed[store]
    assert low["message"] =~ "low confidence"
    refute Map.has_key?(low, "relatedInformation")

    File.write!(caller, "defmodule Demo do\n def broken(CANARY_PRIVATE")
    save(server, caller)
    partial = compare(server, root, changed)
    assert [%{"code" => "coverage", "message" => message}] = partial[entry]
    assert message =~ "partial"
    assert hd(partial[entry])["range"]["start"]["line"] == 1
    refute message =~ "CANARY_PRIVATE"
    assert partial[store] == [low]

    File.write!(caller, @caller)
    save(server, caller)
    assert compare(server, root, partial) == initial

    renamed = Path.join(root, "lib/entrée.ex")
    File.rename!(caller, renamed)

    send_packet(server, "workspace/didRenameFiles", %{
      files: [%{oldUri: entry, newUri: Diagnostics.uri(renamed)}]
    })

    moved = compare(server, root, initial)
    refute Map.has_key?(moved, entry)
    assert hd(hd(moved[store])["relatedInformation"])["location"]["uri"] =~ "/entr%C3%A9e.ex"

    File.rm!(renamed)

    send_packet(server, "workspace/didChangeWatchedFiles", %{
      changes: [%{type: 3, uri: Diagnostics.uri(renamed)}]
    })

    assert compare(server, root, moved) == changed

    File.write!(helper, String.replace(@helper, "File.read(value)", "value"))
    save(server, helper)
    assert compare(server, root, changed) == %{}
    stop_server(server)
  end

  test "each path retains the locations of its own caller and helper", ctx do
    other = Path.join(ctx.root, "lib/second.ex")

    for {caller, name} <- [{ctx.caller, "First"}, {other, "Second"}] do
      File.write!(caller, """
      defmodule Demo.#{name} do
        def show(conn), do: Demo.Store.read(conn.params["data"])
      end
      """)
    end

    File.write!(ctx.helper, """
    defmodule Demo.Store do
      def read(value), do: Plug.Crypto.non_executable_binary_to_term(value, [:safe])
    end
    """)

    assert {:ok, report} = Sobelow.scan(root: ctx.root, only: ["Misc.BinToTerm"])
    view = Diagnostics.by_uri(Diagnostics.entries(report), ctx.root, true)
    store = Diagnostics.uri(ctx.helper)
    assert [%{relatedInformation: [first, target1, second, target2]}] = view[store]
    assert first.message =~ "Path 1"
    assert second.message =~ "Path 2"
    assert target1.location.uri == store
    assert target2.location.uri == store

    assert Enum.sort([first.location.uri, second.location.uri]) ==
             Enum.sort([Diagnostics.uri(ctx.caller), Diagnostics.uri(other)])

    assert [warning, a, b] = Compiler.diagnostics(ctx.root, [only: ["Misc.BinToTerm"]], nil)
    assert warning.file == ctx.helper
    assert warning.message =~ "Path 1"
    assert warning.message =~ "Path 2"
    assert a.severity == :information and b.severity == :information
    assert Enum.sort([a.file, b.file]) == Enum.sort([ctx.caller, other])
  end

  @spec paused_workspace(keyword(), :snapshot | :incremental) :: pid()
  defp paused_workspace(options, cache_key) do
    parent = self()
    publish = fn uri, items -> send(parent, {:publish, uri, items}) end

    scan = fn opts ->
      {:ok, report} = result = Sobelow.scan(opts)
      send(parent, {:ready, self(), opts[cache_key] == true, report.stats})

      receive do
        :release -> result
      end
    end

    Workspace.open(options, true, publish, scan)
  end

  test "several saves in flight discard obsolete publications and reuse the owned snapshot",
       ctx do
    workspace = paused_workspace([root: ctx.root, router: :none], :snapshot)
    assert_receive {:ready, worker, true, _}, 5000
    ref = Process.monitor(worker)

    for contents <- ["def broken(", @caller, "defmodule Demo do\nend"] do
      File.write!(ctx.caller, contents)
      Workspace.refresh(workspace)
    end

    send(worker, :release)
    assert_receive {:ready, ^worker, false, stats}, 5000
    assert stats.snapshot_hits > 0
    assert stats.ast_parses == 1
    refute_received {:publish, _, _}
    send(worker, :release)
    assert_receive {:publish, uri, [diagnostic]}, 5000
    assert uri == Diagnostics.uri(ctx.helper)
    assert diagnostic.message =~ "low confidence"

    File.write!(ctx.caller, @caller)
    Workspace.refresh(workspace)
    assert_receive {:ready, ^worker, false, _}, 5000
    Workspace.close(workspace)
    assert_receive {:DOWN, ^ref, :process, ^worker, _}
    assert_receive {:publish, ^uri, []}
    refute_received {:publish, _, _}
  end

  test "an incremental worker rechecks the newest save before publishing", ctx do
    options = [root: ctx.root, incremental: true, timeout_ms: 5000, max_cache_bytes: 1_000_000]
    workspace = paused_workspace(options, :incremental)
    assert_receive {:ready, worker, true, _}, 5000
    Workspace.refresh(workspace)
    send(worker, :release)
    assert_receive {:ready, ^worker, false, stats}, 5000
    assert stats.files_reused == 2
    assert stats.flow_files_reused == 1
    assert stats.cache_bytes <= 1_000_000
    File.rm!(ctx.caller)
    Workspace.refresh(workspace)
    send(worker, :release)
    assert_receive {:ready, ^worker, false, changed}, 5000
    assert changed.dependencies_changed == 1
    refute_received {:publish, _, _}
    send(worker, :release)
    assert_receive {:publish, uri, [diagnostic]}, 5000
    assert uri == Diagnostics.uri(ctx.helper)
    assert diagnostic.message =~ "low confidence"
    Workspace.close(workspace)
    assert_receive {:publish, ^uri, []}
  end

  test "LSP initialization accepts incremental limits and reports a deadline safely", ctx do
    server = start_server(ctx.root, true, false, %{incremental: true, timeout_ms: 0})
    uri = Diagnostics.uri(Path.join(ctx.root, "mix.exs"))
    view = publications(server, 1)
    assert %{^uri => [%{"code" => "coverage", "message" => message}]} = view
    assert message =~ "timed out"
    stop_server(server, view)
  end

  test "loss of mix.exs replaces findings with a warning, and creation starts a fresh scan",
       ctx do
    server = start_server(ctx.root)
    initial = compare(server, ctx.root, %{})
    mix = Path.join(ctx.root, "mix.exs")
    uri = Diagnostics.uri(mix)
    contents = File.read!(mix)
    File.rm!(mix)
    send_packet(server, "workspace/didDeleteFiles", %{files: [%{uri: uri}]})
    updates = publications(server, map_size(initial) + 1)
    assert [%{"code" => "coverage", "message" => message}] = updates[uri]
    assert message =~ "Scan failed"
    for key <- Map.keys(initial), do: assert(updates[key] == [])

    File.write!(mix, contents)
    send_packet(server, "workspace/didCreateFiles", %{files: [%{uri: uri}]})
    assert compare(server, ctx.root, Map.take(updates, [uri])) == initial
    stop_server(server, initial)
  end

  test "a worker exit is visible and a later save recovers without its snapshot", ctx do
    parent = self()
    publish = fn uri, items -> send(parent, {:publish, uri, items}) end

    scan = fn options ->
      send(parent, {:started, self(), options[:snapshot] == true})

      receive do
        :proceed -> Sobelow.scan(options)
      end
    end

    workspace = Workspace.open([root: ctx.root, router: :none], true, publish, scan)
    assert_receive {:started, first, true}, 5000
    Process.exit(first, :kill)
    assert_receive {:publish, warning, [%{code: "coverage"}]}, 5000
    assert warning == Diagnostics.uri(Path.join(ctx.root, "mix.exs"))
    Workspace.refresh(workspace)
    assert_receive {:started, next, true}, 5000
    refute first == next
    send(next, :proceed)
    assert_receive {:publish, ^warning, []}, 5000
    assert_receive {:publish, _, [%{code: "SBLW019"}]}, 5000
    Workspace.close(workspace)
  end

  test "UTF-16 positions, optional related locations and workspace removal", ctx do
    prefix = ~s|  def read(value), do: {"🌲", File.|
    File.write!(ctx.helper, "defmodule Demo.Store do\n" <> prefix <> "read(value)}\nend")
    server = start_server(ctx.root, false)
    initial = compare(server, ctx.root, %{}, false)
    [site] = initial[Diagnostics.uri(ctx.helper)]
    assert site["range"]["start"]["character"] == String.length(prefix) + 1 + @call_offset
    refute Map.has_key?(site, "relatedInformation")
    assert site["message"] =~ "lib/caller.ex:3:"
    refute site["message"] =~ ctx.root

    folder = %{name: "demo", uri: Diagnostics.uri(ctx.root)}

    send_packet(server, "workspace/didChangeWorkspaceFolders", %{
      event: %{removed: [folder], added: []}
    })

    assert publications(server, map_size(initial)) ==
             Map.new(initial, fn {uri, _} -> {uri, []} end)

    send_packet(server, "workspace/didChangeWorkspaceFolders", %{
      event: %{removed: [], added: [folder]}
    })

    assert compare(server, ctx.root, %{}, false) == initial
    stop_server(server, initial)
  end

  test "review edits clear existing diagnostics and changed evidence reopens the helper", ctx do
    assert {:ok, report} = Sobelow.scan(root: ctx.root, router: :none)
    assert {:ok, reviewed} = Sobelow.Baseline.export(report, owner: "team", reason: "reviewed")
    path = Path.join(ctx.root, "review.json")
    File.write!(path, Jason.encode!(%{version: 2, entries: []}))
    server = start_server(ctx.root, true, true, %{baseline: "review.json"})
    initial = compare(server, ctx.root, %{})

    File.write!(path, reviewed)

    send_packet(server, "workspace/didChangeWatchedFiles", %{
      changes: [%{uri: Diagnostics.uri(path), type: 2}]
    })

    assert publications(server, 2) == Map.new(initial, fn {uri, _} -> {uri, []} end)

    File.write!(ctx.caller, String.replace(@caller, ~s|params["path"]|, "0"))
    save(server, ctx.caller)
    store = Diagnostics.uri(ctx.helper)
    view = publications(server, 1)
    assert %{^store => [site]} = view
    assert site["message"] =~ "low confidence"
    refute site["relatedInformation"]
    stop_server(server, view)
  end

  test "folders with a shared prefix keep separate results and use the configured threshold",
       ctx do
    other = ctx.root <> "-other"
    File.cp_r!(ctx.root, other)
    server = start_server(ctx.root, true, false, %{threshold: "high", only: ["Traversal"]})
    first = compare(server, ctx.root, %{})
    assert map_size(first) == 2
    folder = %{uri: Diagnostics.uri(other), name: "Second"}

    send_packet(server, "workspace/didChangeWorkspaceFolders", %{
      event: %{removed: [], added: [folder]}
    })

    second = compare(server, other, %{})
    assert map_size(second) == 2
    for uri <- Map.keys(second), do: refute(Map.has_key?(first, uri))

    # Editing both files on disk but notifying only the second folder must
    # leave the first folder's diagnostics in place.
    for root <- [ctx.root, other] do
      File.write!(Path.join(root, "lib/caller.ex"), "defmodule Demo.Controller do\nend")
    end

    save(server, Path.join(other, "lib/caller.ex"))
    assert publications(server, 2) == Map.new(second, fn {uri, _} -> {uri, []} end)

    send_packet(server, "workspace/didChangeWorkspaceFolders", %{
      event: %{removed: [folder], added: []}
    })

    # Wait for the server to process the folder removal before requesting shutdown.
    send_packet(server, "test/sync", nil, 3)
    assert %{"id" => 3, "error" => %{"code" => -32_601}} = read_packet(server)
    stop_server(server, first)
  end

  test "umbrella scans keep the location and evidence in the selected child", ctx do
    child = Path.join(ctx.tmp_dir, "apps/demo")
    File.mkdir_p!(Path.dirname(child))
    File.rename!(ctx.root, child)
    options = %{workspace: true, only: ["Traversal"], ignore_files: ["apps/demo/lib/caller.ex"]}
    server = start_server(ctx.tmp_dir, true, false, options)
    uri = Diagnostics.uri(Path.join(child, "lib/store.ex"))
    view = publications(server, 1)
    assert %{^uri => [site]} = view
    assert site["message"] =~ "low confidence"
    refute site["relatedInformation"]
    stop_server(server, view)
  end

  test "an empty project reports missing coverage and an unexpected workspace exit releases the worker",
       ctx do
    File.rm!(ctx.caller)
    File.rm!(ctx.helper)
    parent = self()
    publish = fn uri, items -> send(parent, {:publish, uri, items}) end
    workspace = Workspace.open([root: ctx.root, only: ["Traversal"]], true, publish)
    assert_receive {:publish, uri, [%{code: "coverage"} = warning]}, 5000
    assert uri == Diagnostics.uri(Path.join(ctx.root, "mix.exs"))
    assert warning.message =~ "empty"
    {worker, _} = :sys.get_state(workspace).worker
    ref = Process.monitor(worker)
    Process.unlink(workspace)
    Process.exit(workspace, :kill)
    assert_receive {:DOWN, ^ref, :process, ^worker, :normal}, 5000
  end

  test "a race with a deleted or invalid source cannot drop an existing finding", ctx do
    assert {:ok, report} = Sobelow.scan(root: ctx.root)
    entries = Diagnostics.entries(report)
    File.rm!(ctx.helper)
    File.write!(ctx.caller, :binary.copy(<<255, 10>>, 5))
    view = Diagnostics.by_uri(entries, ctx.root, true)
    assert [site] = view[Diagnostics.uri(ctx.helper)]
    assert site.range.start.character == 28 + @call_offset
    assert [%{location: %{uri: caller}} | _] = site.relatedInformation
    assert caller == Diagnostics.uri(ctx.caller)
  end

  defp start_server(root, related? \\ true, watch? \\ false, options \\ %{}) do
    args = [
      "--erl",
      "+S 2:2",
      "-pa",
      Application.app_dir(:jason, "ebin"),
      "-pa",
      Application.app_dir(:sobelow, "ebin"),
      "-e",
      "Mix.Tasks.Sobelow.main([\"--lsp\"])"
    ]

    port =
      Port.open({:spawn_executable, System.find_executable("elixir")}, [
        :binary,
        :exit_status,
        args: args
      ])

    capabilities = %{
      textDocument: %{publishDiagnostics: %{relatedInformation: related?}},
      workspace: %{didChangeWatchedFiles: %{dynamicRegistration: watch?}}
    }

    send_packet(
      port,
      "initialize",
      %{
        rootUri: Diagnostics.uri(root),
        capabilities: capabilities,
        initializationOptions: options
      },
      1
    )

    assert %{"id" => 1, "result" => %{"capabilities" => caps}} = read_packet(port)
    assert caps["textDocumentSync"]["save"] == %{"includeText" => false}
    send_packet(port, "initialized", %{})

    if watch? do
      assert %{"method" => "client/registerCapability", "id" => id, "params" => params} =
               read_packet(port)

      assert [%{"method" => "workspace/didChangeWatchedFiles"}] = params["registrations"]
      write_packet(port, %{jsonrpc: "2.0", id: id, result: nil})
    end

    port
  end

  defp save(port, file) do
    send_packet(port, "textDocument/didSave", %{
      textDocument: %{uri: Diagnostics.uri(file)},
      text: "ignored"
    })
  end

  defp stop_server(port, view \\ %{}) do
    send_packet(port, "shutdown", nil, 2)
    assert publications(port, map_size(view)) == Map.new(view, fn {uri, _} -> {uri, []} end)
    assert %{"id" => 2, "result" => nil} = read_packet(port)
    send_packet(port, "exit", nil)
    assert_receive {^port, {:exit_status, 0}}, 5000
  end

  # Apply only the replacements received over stdio to the previous client view.
  defp compare(port, root, previous, related? \\ true) do
    assert {:ok, report} = Sobelow.scan(root: root, router: :none)
    assert is_nil(report.snapshot)

    fresh =
      report
      |> Diagnostics.entries()
      |> Diagnostics.by_uri(root, related?)
      |> Jason.encode!()
      |> Jason.decode!()

    changed =
      for uri <- Enum.uniq(Map.keys(fresh) ++ Map.keys(previous)),
          fresh[uri] != previous[uri],
          do: uri

    updates = publications(port, length(changed))

    actual =
      Map.merge(previous, updates) |> Enum.reject(fn {_, items} -> items == [] end) |> Map.new()

    assert actual == fresh
    actual
  end

  defp publications(_, 0), do: %{}

  defp publications(port, count) do
    for _ <- 1..count, into: %{} do
      assert %{"method" => "textDocument/publishDiagnostics", "params" => params} =
               read_packet(port)

      {params["uri"], params["diagnostics"]}
    end
  end

  defp send_packet(port, method, params, id \\ nil) do
    msg = %{jsonrpc: "2.0", method: method, params: params}
    write_packet(port, if(id, do: Map.put(msg, :id, id), else: msg))
  end

  defp write_packet(port, packet) do
    body = Jason.encode!(packet)
    Port.command(port, ["Content-Length: #{byte_size(body)}\r\n\r\n", body])
  end

  defp read_packet(port), do: read_packet(port, Process.get(port, ""))

  defp read_packet(port, data) do
    with ["Content-Length: " <> size, bytes] <- :binary.split(data, "\r\n\r\n"),
         length = String.to_integer(size),
         true <- byte_size(bytes) >= length do
      {packet, rest} = :erlang.split_binary(bytes, length)
      Process.put(port, rest)
      Jason.decode!(packet)
    else
      _ ->
        assert_receive {^port, {:data, chunk}}, 10_000
        read_packet(port, data <> chunk)
    end
  end
end
