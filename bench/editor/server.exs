# Run with elixir /path/to/bench/editor/server.exs after MIX_ENV=prod mix compile.
# An editor can start us in the target project. Never resolve modules from it.
:code.del_path(~c".")

for {app, module} <- [jason: Jason, sobelow: Sobelow], not Code.ensure_loaded?(module) do
  path = Path.expand("../../_build/prod/lib/#{app}/ebin", __DIR__)

  unless Code.prepend_path(path),
    do: raise("Run MIX_ENV=prod mix compile in the Sobelow checkout")
end

Code.require_file("diagnostics.ex", __DIR__)
Code.require_file("workspace.ex", __DIR__)

defmodule Sobelow.Editor.Server do
  @moduledoc false

  alias Sobelow.Editor.Workspace

  def main do
    # Reserve stdout for byte-framed messages, even if a parser emits output.
    :ok = :io.setopts(:user, binary: true, encoding: :latin1)
    Process.group_leader(self(), Process.whereis(:standard_error))
    :logger.remove_handler(:default)
    loop(:new)
  end

  defp loop(state) do
    case read() do
      {:ok, packet} ->
        loop(handle(packet, state))

      {:error, %Jason.DecodeError{}} ->
        error(nil, -32_700, "Parse error")
        loop(state)

      _ ->
        # The client closed the pipe. Leave without writing to a dead peer.
        :ok
    end
  end

  defp read(length \\ nil) do
    case IO.binread(:user, :line) do
      blank when blank in ["\r\n", "\n"] and is_integer(length) ->
        case IO.binread(:user, length) do
          data when byte_size(data) == length -> Jason.decode(data)
          _ -> :eof
        end

      header when is_binary(header) ->
        case String.split(header, ":", parts: 2) do
          [key, value] ->
            if String.downcase(key) == "content-length" do
              case Integer.parse(String.trim(value)) do
                {n, ""} when n > 0 -> read(n)
                _ -> :error
              end
            else
              read(length)
            end

          _ ->
            :error
        end

      _ ->
        :eof
    end
  end

  defp write(packet) do
    bytes = Jason.encode_to_iodata!(Map.put(packet, :jsonrpc, "2.0"))

    IO.binwrite(:user, ["Content-Length: ", to_string(IO.iodata_length(bytes)), "\r\n\r\n", bytes])
  end

  defp error(id, code, message), do: write(%{id: id, error: %{code: code, message: message}})

  defp publish(uri, diagnostics) do
    write(%{
      method: "textDocument/publishDiagnostics",
      params: %{uri: uri, diagnostics: diagnostics}
    })
  end

  defp handle(%{"method" => "exit"}, state) do
    System.halt(if state == :shutdown, do: 0, else: 1)
  end

  defp handle(%{"method" => "initialize", "id" => id, "params" => params}, :new) do
    files = %{filters: [%{scheme: "file", pattern: %{glob: "**/*"}}]}

    capabilities = %{
      textDocumentSync: %{openClose: false, change: 0, save: %{includeText: false}},
      workspace: %{
        workspaceFolders: %{supported: true, changeNotifications: true},
        fileOperations: %{didCreate: files, didRename: files, didDelete: files}
      }
    }

    write(%{id: id, result: %{capabilities: capabilities}})
    {:initializing, params}
  end

  defp handle(%{"method" => "initialized"}, {:initializing, params}) do
    client = params["capabilities"]
    if get_in(client, ~w(workspace didChangeWatchedFiles dynamicRegistration)), do: watch()

    state = %{
      folders: %{},
      related?: get_in(client, ~w(textDocument publishDiagnostics relatedInformation)) == true,
      umbrella?: get_in(params, ~w(initializationOptions workspace)) == true
    }

    add(state, params["workspaceFolders"] || [%{"uri" => params["rootUri"]}])
  end

  defp handle(%{"method" => "shutdown", "id" => id}, %{folders: _} = state) do
    close(state)
    write(%{id: id, result: nil})
    :shutdown
  end

  defp handle(
         %{"method" => "workspace/didChangeWorkspaceFolders", "params" => %{"event" => event}},
         %{folders: _} = state
       ) do
    folders =
      Enum.reduce(event["removed"], state.folders, fn folder, folders ->
        {pid, rest} = Map.pop(folders, path(folder["uri"]))
        if pid, do: Workspace.close(pid)
        rest
      end)

    add(%{state | folders: folders}, event["added"])
  end

  defp handle(%{"id" => id, "method" => _}, state) do
    case state do
      :new -> error(id, -32_002, "Server not initialized")
      :shutdown -> error(id, -32_600, "Server shut down")
      _ -> error(id, -32_601, "Method not found")
    end

    state
  end

  defp handle(%{"method" => method, "params" => params}, %{folders: folders} = state) do
    paths = method |> changes(params) |> Enum.map(&path/1) |> Enum.reject(&is_nil/1)

    for {root, pid} <- folders,
        Enum.any?(paths, &(&1 == root or String.starts_with?(&1, root <> "/"))) do
      Workspace.refresh(pid)
    end

    state
  end

  defp handle(_, state), do: state

  defp add(state, folders) do
    Enum.reduce(folders, state, fn folder, acc ->
      root = path(folder["uri"])

      if root && !Map.has_key?(acc.folders, root) do
        options = [root: root, router: :none, workspace: state.umbrella?]
        pid = Workspace.open(options, state.related?, &publish/2)
        put_in(acc.folders[root], pid)
      else
        acc
      end
    end)
  end

  defp close(%{folders: folders}), do: Enum.each(folders, fn {_, pid} -> Workspace.close(pid) end)
  defp close(_), do: :ok

  defp path(uri) when is_binary(uri) do
    case URI.parse(uri) do
      %URI{scheme: "file", host: host, path: "/" <> _ = path}
      when host in [nil, "", "localhost"] ->
        path |> URI.decode() |> Path.expand()

      _ ->
        nil
    end
  end

  defp path(_), do: nil

  defp changes("textDocument/didSave", params), do: [get_in(params, ~w(textDocument uri))]

  defp changes("workspace/didChangeWatchedFiles", params),
    do: Enum.map(params["changes"], & &1["uri"])

  defp changes("workspace/didRenameFiles", params) do
    Enum.flat_map(params["files"], &[&1["oldUri"], &1["newUri"]])
  end

  defp changes(method, params)
       when method in ["workspace/didCreateFiles", "workspace/didDeleteFiles"],
       do: Enum.map(params["files"], & &1["uri"])

  defp changes(_, _), do: []

  defp watch do
    registration = %{
      id: "sobelow-files",
      method: "workspace/didChangeWatchedFiles",
      registerOptions: %{watchers: [%{globPattern: "**/*.{ex,exs,eex,heex,lock}"}]}
    }

    write(%{
      id: "watch",
      method: "client/registerCapability",
      params: %{registrations: [registration]}
    })
  end
end

Sobelow.Editor.Server.main()
