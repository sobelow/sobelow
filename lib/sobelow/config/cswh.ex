defmodule Sobelow.Config.CSWH do
  @moduledoc """
  # Cross-Site Websocket Hijacking

  Websocket connections are not bound by the same-origin policy.
  Connections that do not validate the origin may leak information
  to an attacker.

  More information can be found here: https://www.christian-schneider.net/CrossSiteWebSocketHijacking.html

  Cross-Site Websocket Hijacking checks can be disabled with
  the following command:

      $ mix sobelow -i Config.CSWH
  """
  @uid 6
  @finding_type "Config.CSWH: Cross-Site Websocket Hijacking"

  use Sobelow.Finding.Definition
  alias Sobelow.Config

  @doc "Report WebSocket origin settings that merit review in an endpoint."
  @spec run(Path.t()) :: :ok
  def run(endpoint), do: findings(endpoint) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Path.t()) :: [Sobelow.Finding.t()]
  def findings(endpoint) do
    ast = Parse.ast(endpoint)

    Enum.flat_map(endpoint_contexts(ast), fn {module, body} ->
      body
      |> Parse.get_funs_of_type(:socket)
      |> handle_sockets(endpoint, endpoint_origin(module))
    end)
  end

  defp endpoint_contexts(ast) do
    {_, modules} = module_bodies(ast, [], [])

    endpoints =
      Enum.filter(modules, fn {_module, body} ->
        body |> Parse.get_meta_funs_from_ast() |> Map.fetch!(:use_funs) |> Utils.endpoint?()
      end)

    # Direct callers historically scan even bodies with no literal endpoint
    # declaration. Preserve that fallback while isolating recognized endpoints.
    cond do
      endpoints != [] -> endpoints
      modules != [] -> modules
      true -> [{nil, ast}]
    end
  end

  # Remove each nested module from its parent's body as we collect it so
  # that no socket can inherit settings from two different endpoints.
  defp module_bodies(ast, parent, modules) do
    Macro.prewalk(ast, modules, fn
      {:defmodule, _, [name, [do: body]]}, acc ->
        module = module_name(name, parent)
        {body, acc} = module_bodies(body, module, acc)
        {{}, [{module, body} | acc]}

      node, acc ->
        {node, acc}
    end)
  end

  defp module_name({:__aliases__, _, [:"Elixir" | parts]}, _), do: parts

  defp module_name({:__aliases__, _, [{:__MODULE__, _, _} | parts]}, parent)
       when is_list(parent),
       do: parent ++ parts

  defp module_name({:__aliases__, _, parts}, parent) when is_list(parent),
    do: parent ++ parts

  defp module_name(_, _), do: nil

  defp endpoint_origin(module) do
    if module do
      roots = [Sobelow.get_env(:shared_root), Sobelow.Utils.get_root()] |> Enum.reject(&is_nil/1)

      values =
        for(
          root <- roots,
          name <- ["config.exs", "prod.exs", "runtime.exs"],
          do: Path.join([root, "config", name])
        )
        |> Enum.reject(&Sobelow.Scan.ignored_file?(&1, Sobelow.get_env(:ignored_files) || []))
        |> Enum.flat_map(fn path ->
          case Config.effective_endpoint_config(
                 :check_origin,
                 path,
                 module
               ) do
            {:ok, value} -> [value]
            :error -> []
          end
        end)

      List.last(values)
    end
  end

  defp handle_sockets(sockets, endpoint, default) do
    Enum.map(sockets, fn socket ->
      check_socket_with_default(socket, default)
      |> socket_finding(socket, endpoint)
    end)
    |> Enum.reject(&is_nil/1)
  end

  @doc "Classify one socket declaration without a project-level origin override."
  @spec check_socket(Macro.t()) :: {boolean(), :high | :low}
  def check_socket(socket), do: check_socket_with_default(socket, nil)

  defp check_socket_with_default({_, _, [_, _, options]}, default),
    do: check_socket_options(options, default)

  defp check_socket_with_default({_, _, [_, _]}, default),
    do: check_websocket_options([], default)

  defp check_socket_with_default(_, _), do: {false, :high}

  defp check_socket_options([{:websocket, options} | _], default) when is_list(options) do
    if Keyword.keyword?(options) do
      check_websocket_options(options, default)
    else
      {true, :low}
    end
  end

  defp check_socket_options([{:websocket, false} | _], _default), do: {false, :high}

  defp check_socket_options([{:websocket, true} | _], default),
    do: check_websocket_options([], default)

  defp check_socket_options([{:websocket, _dynamic} | _], _default), do: {true, :low}

  defp check_socket_options([_ | t], default), do: check_socket_options(t, default)
  defp check_socket_options([], default), do: check_websocket_options([], default)
  defp check_socket_options(_dynamic, _default), do: {true, :low}

  defp check_websocket_options(options, default) do
    origin = Keyword.get(options, :check_origin, default)

    case origin do
      false ->
        if options[:check_csrf] == true, do: {true, :low}, else: {true, :high}

      value when value in [true, :conn, nil] ->
        {false, :high}

      origins when is_list(origins) ->
        if origins != [] and Enum.all?(origins, &is_binary/1),
          do: {false, :high},
          else: {true, :low}

      _ ->
        {true, :low}
    end
  end

  defp socket_finding({false, _}, _, _), do: nil

  defp socket_finding({true, confidence}, socket, endpoint) do
    finding = Finding.init(@finding_type, Utils.normalize_path(endpoint), confidence)

    %{
      finding
      | vuln_source: :highlight_all,
        vuln_line_no: Parse.get_fun_line(socket),
        vuln_col_no: Parse.get_fun_column(socket),
        fun_source: socket
    }
  end
end
