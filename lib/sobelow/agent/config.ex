defmodule Sobelow.Agent.Config do
  @moduledoc false

  alias Sobelow.{Request, Verification}

  @clients ~w(claude codex lmx vscode)

  # Only the operator supplies these arguments. Emit data on stdout without
  # starting a server, running a project or touching any assistant settings.
  @doc """
  Render a client configuration after validating the root, rule selection and literal
  arguments.
  """
  @spec generate(String.t(), Path.t(), keyword()) :: {:ok, String.t()} | :error
  def generate(client, binary, opts) when client in @clients do
    opts = opts |> Keyword.put_new(:exit, :high) |> Keyword.put_new(:timeout_ms, 30_000)
    command = Path.expand(binary)

    with {:ok, request, _} <- Verification.settings(Keyword.delete(opts, :max_cache_bytes)),
         {:ok, %{type: :directory}} <- File.lstat(request.root) do
      Request.select!(request)
      settings = Keyword.put(opts, :root, request.root)
      args = ["--mcp" | Enum.flat_map(settings, &argument/1)]

      if Enum.all?([command | args], &literal?/1),
        do: {:ok, render(client, %{command: command, args: args}, request.timeout_ms)},
        else: :error
    else
      _ -> :error
    end
  rescue
    Sobelow.ScanError -> :error
  end

  def generate(_, _, _), do: :error

  # Several clients expand variables inside configuration strings.
  defp literal?(text) do
    String.valid?(text) and not String.contains?(text, "${") and
      not Regex.match?(~r/[\x00-\x1f\x7f]/, text)
  end

  defp argument({:router, :none}), do: ["--no-router"]
  defp argument({key, true}), do: ["--" <> flag(key)]
  defp argument({key, false}), do: ["--no-" <> flag(key)]
  defp argument({key, value}) when is_list(value), do: argument({key, Enum.join(value, ",")})
  defp argument({key, "-" <> _ = value}), do: ["--" <> flag(key) <> "=" <> value]
  defp argument({key, value}), do: ["--" <> flag(key), to_string(value)]
  defp flag(key), do: String.replace(Atom.to_string(key), "_", "-")

  defp render("codex", server, timeout) do
    seconds = div(timeout + 999, 1000) + 15

    """
    [mcp_servers.sobelow]
    command = #{Jason.encode!(server.command)}
    args = #{Jason.encode!(server.args)}
    startup_timeout_sec = #{seconds}
    tool_timeout_sec = #{seconds}
    """
  end

  defp render("vscode", server, _),
    do: json(%{servers: %{sobelow: Map.put(server, :type, "stdio")}})

  # Lemieux uses milliseconds. Allow for startup and input revalidation
  # outside the scan timeout without shortening its normal client budgets.
  defp render("lmx", server, timeout) do
    budgets = %{
      startup_timeout: max(60_000, timeout + 15_000),
      tool_timeout: max(600_000, timeout + 15_000)
    }

    json(%{mcpServers: %{sobelow: Map.merge(server, budgets)}})
  end

  defp render(_, server, _), do: json(%{mcpServers: %{sobelow: server}})

  defp json(value), do: Jason.encode!(value, pretty: true) <> "\n"
end
