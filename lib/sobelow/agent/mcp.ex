defmodule Sobelow.Agent.MCP do
  @moduledoc false

  alias Sobelow.Agent

  @type phase :: :new | :initializing | :ready

  @info %{name: "sobelow", version: Mix.Project.config()[:version]}
  @capabilities %{tools: %{}}
  @instructions "Read-only Sobelow tools. Use sobelow_changes after edits. The host owns completion and approvals."
  @modern "2026-07-28"
  @handshake ~w(2025-11-25 2025-06-18 2025-03-26 2024-11-05)
  @supported [@modern | @handshake]
  @version "io.modelcontextprotocol/protocolVersion"
  @client "io.modelcontextprotocol/clientInfo"
  @capability "io.modelcontextprotocol/clientCapabilities"

  # A stdio connection has one host-selected workspace. No client roots,
  # project configuration, sampling or client-initiated writes.
  @doc """
  Handle one decoded MCP message and return the optional reply, session and protocol phase.
  """
  @spec handle(term(), Agent.t(), phase()) :: {map() | nil, Agent.t(), phase()}
  def handle(:invalid_json, session, phase),
    do: error(nil, -32_700, "Parse error", session, phase)

  def handle(%{"jsonrpc" => "2.0", "method" => method} = message, session, phase)
      when is_binary(method) and not is_map_key(message, "id") do
    if method == "notifications/initialized" and phase == :initializing,
      do: {nil, session, :ready},
      else: {nil, session, phase}
  end

  def handle(%{"jsonrpc" => "2.0", "method" => method, "id" => id} = message, session, phase)
      when is_binary(method) and (is_integer(id) or is_binary(id)) do
    params = Map.get(message, "params", %{})

    if is_map(params) do
      route(method, params, id, session, phase)
    else
      error(id, -32_602, "Invalid params", session, phase)
    end
  end

  def handle(_, session, phase), do: error(nil, -32_600, "Invalid request", session, phase)

  defp route("initialize", %{"protocolVersion" => version}, id, session, :new)
       when is_binary(version) do
    result = %{
      protocolVersion: if(version in @handshake, do: version, else: hd(@handshake)),
      serverInfo: @info,
      capabilities: @capabilities,
      instructions: @instructions
    }

    respond(id, result, session, :initializing, false)
  end

  defp route(method, params, id, session, phase) do
    case Map.get(params, "_meta", %{}) do
      %{@version => @modern, @client => %{"name" => name, "version" => v}, @capability => caps}
      when is_binary(name) and is_binary(v) and is_map(caps) ->
        dispatch(method, params, id, session, phase, true)

      %{@version => version} when is_binary(version) and version != @modern ->
        unsupported(version, id, session, phase)

      %{@version => _} ->
        error(id, -32_602, "Invalid request metadata", session, phase)

      meta when is_map(meta) and (phase == :ready or method == "ping") ->
        dispatch(method, params, id, session, phase, false)

      _ ->
        error(id, -32_002, "Server not initialized", session, phase)
    end
  end

  defp dispatch("server/discover", _, id, session, phase, true) do
    result = %{
      supportedVersions: @supported,
      capabilities: @capabilities,
      instructions: @instructions
    }

    catalog(id, result, session, phase, true)
  end

  defp dispatch("ping", _, id, session, phase, modern),
    do: respond(id, %{}, session, phase, modern)

  defp dispatch("tools/list", params, id, session, phase, modern) do
    if Map.has_key?(params, "cursor"),
      do: error(id, -32_602, "Unknown cursor", session, phase),
      else: catalog(id, %{tools: Agent.tools()}, session, phase, modern)
  end

  defp dispatch("tools/call", %{"name" => name} = params, id, session, phase, modern)
       when is_binary(name) do
    case Agent.call(session, name, Map.get(params, "arguments", %{})) do
      {%{error: :unknown_tool}, _} ->
        error(id, -32_602, "Unknown tool", session, phase)

      {answer, next} ->
        result = %{
          isError: not answer.ok,
          structuredContent: answer,
          content: [%{type: "text", text: Jason.encode!(answer)}]
        }

        respond(id, result, next, phase, modern)
    end
  end

  defp dispatch("tools/call", _, id, session, phase, _),
    do: error(id, -32_602, "Expected a tool name", session, phase)

  defp dispatch(_, _, id, session, phase, _),
    do: error(id, -32_601, "Method not found", session, phase)

  # Discovery and tool lists are CacheableResult in the metadata-based
  # protocol. Supply both required fields even when caching is disabled.
  defp catalog(id, result, session, phase, modern) do
    fields = if modern, do: %{ttlMs: 0, cacheScope: "private"}, else: %{}
    respond(id, Map.merge(result, fields), session, phase, modern)
  end

  defp respond(id, result, session, phase, true) do
    meta = %{"io.modelcontextprotocol/serverInfo" => @info}
    respond(id, Map.merge(result, %{resultType: "complete", _meta: meta}), session, phase, false)
  end

  defp respond(id, result, session, phase, false),
    do: {%{jsonrpc: "2.0", id: id, result: result}, session, phase}

  defp unsupported(version, id, session, phase) do
    requested = if Regex.match?(~r/\A\d{4}-\d{2}-\d{2}\z/, version), do: version, else: "unknown"
    data = %{supported: @supported, requested: requested}
    error(id, -32_022, "Unsupported protocol version", session, phase, data)
  end

  defp error(id, code, message, session, phase, data \\ nil) do
    reason = %{code: code, message: message}
    error = if data, do: Map.put(reason, :data, data), else: reason
    {%{jsonrpc: "2.0", id: id, error: error}, session, phase}
  end
end
