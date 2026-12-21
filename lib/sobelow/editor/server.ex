defmodule Sobelow.Editor.Server do
  @moduledoc false

  alias Sobelow.Editor.{Diagnostics, Stdio, Workspace}

  @doc """
  Process language server messages until exit or a disconnected input and return the exit
  code.
  """
  @spec run(IO.device(), IO.device()) :: 0 | 1
  def run(input, output), do: loop(input, output, :new)

  defp loop(input, output, state) do
    case Stdio.read(input) do
      {:ok, %{"method" => "exit"}} ->
        close(state, false)
        if state == :shutdown, do: 0, else: 1

      {:ok, packet} ->
        loop(input, output, handle(packet, state, output))

      {:error, %Jason.DecodeError{}} ->
        error(output, nil, -32_700, "Parse error")
        loop(input, output, state)

      reason ->
        # EOF or a malformed frame. Do not write to a disconnected client.
        close(state, false)
        if reason == :eof, do: 0, else: 1
    end
  end

  defp handle(%{"method" => "initialize", "id" => id, "params" => params}, :new, output)
       when is_map(params) do
    files = %{filters: [%{scheme: "file", pattern: %{glob: "**/*"}}]}

    capabilities = %{
      textDocumentSync: %{openClose: false, change: 0, save: %{includeText: false}},
      workspace: %{
        workspaceFolders: %{supported: true, changeNotifications: true},
        fileOperations: %{didCreate: files, didRename: files, didDelete: files}
      }
    }

    Stdio.write(output, %{id: id, result: %{capabilities: capabilities}})
    {:initializing, params}
  end

  defp handle(%{"method" => "initialized"}, {:initializing, params}, output) do
    client = params["capabilities"]
    options = Diagnostics.options(params["initializationOptions"])

    if match?(
         %{"workspace" => %{"didChangeWatchedFiles" => %{"dynamicRegistration" => true}}},
         client
       ) do
      watch(output, options)
    end

    related? =
      match?(
        %{"textDocument" => %{"publishDiagnostics" => %{"relatedInformation" => true}}},
        client
      )

    state = %{folders: %{}, output: output, related?: related?, options: options}

    add(state, params["workspaceFolders"] || [%{"uri" => params["rootUri"]}])
  end

  defp handle(%{"method" => "shutdown", "id" => id}, %{folders: _} = state, output) do
    close(state, true)
    Stdio.write(output, %{id: id, result: nil})
    :shutdown
  end

  defp handle(
         %{
           "method" => "workspace/didChangeWorkspaceFolders",
           "params" => %{"event" => %{"removed" => removed, "added" => added}}
         },
         %{folders: _} = state,
         _
       )
       when is_list(removed) and is_list(added) do
    folders =
      Enum.reduce(uris(removed), state.folders, fn uri, folders ->
        {pid, rest} = Map.pop(folders, path(uri))
        if pid, do: Workspace.close(pid)
        rest
      end)

    add(%{state | folders: folders}, added)
  end

  defp handle(%{"id" => id, "method" => _}, state, output) do
    case state do
      :new -> error(output, id, -32_002, "Server not initialized")
      :shutdown -> error(output, id, -32_600, "Server shut down")
      _ -> error(output, id, -32_601, "Method not found")
    end

    state
  end

  defp handle(%{"method" => method, "params" => params}, %{folders: folders} = state, _) do
    paths = method |> changes(params) |> Enum.map(&path/1) |> Enum.reject(&is_nil/1)

    for {root, pid} <- folders,
        Enum.any?(paths, &(&1 == root or String.starts_with?(&1, root <> "/"))) do
      Workspace.refresh(pid)
    end

    state
  end

  # Unknown notifications and responses to our watcher registration.
  defp handle(%{"method" => method}, state, _) when is_binary(method), do: state
  defp handle(%{"id" => _}, state, _), do: state

  defp handle(_, state, output) do
    error(output, nil, -32_600, "Invalid request")
    state
  end

  defp error(output, id, code, message),
    do: Stdio.write(output, %{id: id, error: %{code: code, message: message}})

  defp publish(output, uri, diagnostics) do
    Stdio.write(output, %{
      method: "textDocument/publishDiagnostics",
      params: %{uri: uri, diagnostics: diagnostics}
    })
  end

  defp add(%{output: output} = state, folders) do
    Enum.reduce(uris(folders), state, fn uri, acc ->
      root = path(uri)

      if root && !Map.has_key?(acc.folders, root) do
        options = [root: root] ++ state.options
        pid = Workspace.open(options, state.related?, &publish(output, &1, &2))
        put_in(acc.folders[root], pid)
      else
        acc
      end
    end)
  end

  defp close(%{folders: folders}, clear?) do
    Enum.each(folders, fn {_, pid} -> Workspace.close(pid, clear?) end)
  end

  defp close(_, _), do: :ok

  defp path(uri) when is_binary(uri) do
    case URI.parse(uri) do
      %URI{scheme: "file", host: host, path: "/" <> _ = path}
      when host in [nil, "", "localhost"] ->
        path = URI.decode(path)
        if String.valid?(path) and not String.contains?(path, <<0>>), do: Path.expand(path)

      _ ->
        nil
    end
  end

  defp path(_), do: nil

  defp uris(files) when is_list(files), do: for(%{"uri" => uri} <- files, do: uri)
  defp uris(_), do: []

  defp changes("textDocument/didSave", %{"textDocument" => doc}), do: uris([doc])
  defp changes("workspace/didChangeWatchedFiles", %{"changes" => changes}), do: uris(changes)

  defp changes("workspace/didRenameFiles", %{"files" => files}) when is_list(files) do
    for %{"oldUri" => old, "newUri" => new} <- files, uri <- [old, new], do: uri
  end

  defp changes(method, %{"files" => files})
       when method in ["workspace/didCreateFiles", "workspace/didDeleteFiles"],
       do: uris(files)

  defp changes(_, _), do: []

  defp watch(output, options) do
    patterns = ["**/*.{ex,exs,eex,heex,lock}"]
    patterns = if options[:skip] == true, do: ["**/.sobelow-skips" | patterns], else: patterns

    patterns =
      case options[:baseline] do
        file when is_binary(file) -> ["**/" <> Path.basename(file) | patterns]
        _ -> patterns
      end

    registration = %{
      id: "sobelow-files",
      method: "workspace/didChangeWatchedFiles",
      registerOptions: %{watchers: Enum.map(patterns, &%{globPattern: &1})}
    }

    Stdio.write(output, %{
      id: "watch",
      method: "client/registerCapability",
      params: %{registrations: [registration]}
    })
  end
end
