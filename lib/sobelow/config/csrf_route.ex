defmodule Sobelow.Config.CSRFRoute do
  @moduledoc """
  # Cross-Site Request Forgery

  In a Cross-Site Request Forgery (CSRF) attack, an untrusted
  application can cause a user's browser to submit requests or perform
  actions on the user's behalf.

  Read more about CSRF here:
  https://www.owasp.org/index.php/Cross-Site_Request_Forgery_(CSRF)

  This type of CSRF is flagged by `sobelow` when state-changing
  routes share an action with GET-based routes. For example:

      get "/users", UserController, :new
      post "/users", UserController, :new

  In this instance, it may be possible to trigger the POST
  functionality with a GET request and query parameters.

  CSRF checks can be ignored with the following command:

      $ mix sobelow -i Config.CSRFRoute
  """

  @uid 4
  @finding_type "Config.CSRFRoute: CSRF via Action Reuse"

  use Sobelow.Finding.Definition

  @state_changing_methods [:post, :put, :patch, :delete]

  @doc "Report GET routes that share an action with a state-changing route."
  @spec run(Path.t()) :: :ok
  def run(router), do: findings(router) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Path.t()) :: [Sobelow.Finding.t()]
  def findings(router) do
    finding = Finding.init(@finding_type, Utils.normalize_path(router))

    router
    |> Parse.ast()
    |> Parse.get_top_level_funs_of_type(:scope)
    |> Enum.reverse()
    |> route_findings(finding)
    # Sort for deterministic txt-format output
    |> Enum.sort()
  end

  @doc "Stream findings for GET routes with a matching controller and state-changing action."
  @spec route_findings(Macro.t(), Sobelow.Finding.t()) :: Enumerable.t()
  def route_findings(scope, finding) do
    scope
    |> collect_routes([], %{})
    |> Stream.filter(&get_and_state_changing?/1)
    |> Stream.flat_map(&put_finding_details(&1, finding))
  end

  defp put_finding_details({_, meta}, %Finding{fun_source: nil} = finding) do
    meta = Enum.reverse(meta)
    src = Enum.map(meta, fn {_, v} -> v end)

    Enum.reduce(
      meta,
      [],
      &put_finding_details(&1, &2, %{finding | fun_source: {:__block__, [], src}})
    )
  end

  defp put_finding_details({:get, {_, _, [_, _, action | _]} = fun}, acc, finding) do
    finding = %{
      finding
      | vuln_source: fun,
        vuln_line_no: Parse.get_fun_line(fun),
        vuln_col_no: Parse.get_fun_column(fun),
        fun_name: action,
        attributes: %{route: action},
        confidence: :high
    }

    [finding | acc]
  end

  defp put_finding_details(_, acc, _), do: acc

  @doc """
  Group the original bodies by outer scope alias. To compare effective controller
  names across nested scopes, pass the scope nodes directly to `route_findings/2`.
  """
  @spec combine_scopes([Macro.t()]) :: [Macro.t()]
  def combine_scopes(scopes) do
    scopes
    |> Enum.reduce(%{}, fn scope, groups ->
      case scope_parts(scope) do
        {opts, body} -> Map.update(groups, scope_alias(opts, []), [body], &[body | &1])
        nil -> groups
      end
    end)
    |> Map.values()
  end

  defp scope_parts({:scope, _, [_path, name, _opts, [do: body]]}), do: {name, body}
  defp scope_parts({:scope, _, [_path, opts, [do: body]]}), do: {opts, body}
  defp scope_parts({:scope, _, [opts, [do: body]]}), do: {opts, body}
  defp scope_parts(_), do: nil

  # Phoenix appends nested aliases, inherits omitted ones and resets on false.
  defp scope_alias(opts, parent) when is_list(opts), do: scope_alias(opts[:alias], parent)
  defp scope_alias(false, _), do: []
  defp scope_alias(nil, parent), do: parent

  defp scope_alias(name, parent) when is_atom(name) or is_tuple(name),
    do: parent ++ module_parts(name)

  defp scope_alias(_, parent), do: parent

  defp collect_routes(body, prefix, routes) do
    {_, routes} =
      Macro.prewalk(body, routes, fn
        {:scope, _, _} = scope, acc ->
          case scope_parts(scope) do
            {opts, nested} -> {[], collect_routes(nested, scope_alias(opts, prefix), acc)}
            nil -> {scope, acc}
          end

        {verb, _, [_, controller, action | opts]} = route, acc
        when verb in [:get | @state_changing_methods] ->
          key = {controller_name(controller, prefix, opts), action}
          entry = {verb, route}
          {route, Map.update(acc, key, [entry], &[entry | &1])}

        {kind, _, _} = definition, acc when kind in [:def, :defp, :defmacro] ->
          {block, _} = Parse.get_funs_of_type(definition, [], [])
          {[], collect_routes(block, prefix, acc)}

        node, acc ->
          {node, acc}
      end)

    routes
  end

  defp controller_name(controller, prefix, opts) do
    options =
      case opts do
        [options] when is_list(options) -> options
        _ -> []
      end

    # A lowercase atom denotes an Erlang plug, which Phoenix never prefixes.
    case module_parts(controller) do
      [<<first, _::binary>> | _] when is_atom(controller) and first in ?a..?z -> [controller]
      parts -> if Keyword.get(options, :alias, true), do: prefix ++ parts, else: parts
    end
  end

  defp get_and_state_changing?({_, meta}) do
    has_method?(meta, :get) && Enum.any?(@state_changing_methods, &has_method?(meta, &1))
  end

  defp has_method?(meta, action) do
    Enum.any?(meta, fn {method, _} -> method == action end)
  end

  defp module_parts({:__aliases__, _, [:"Elixir" | parts]}),
    do: Enum.flat_map(parts, &module_parts/1)

  defp module_parts({:__aliases__, _, parts}), do: Enum.flat_map(parts, &module_parts/1)

  defp module_parts(name) when is_atom(name) do
    name |> Atom.to_string() |> String.replace_prefix("Elixir.", "") |> String.split(".")
  end

  defp module_parts({fun, _, opts}), do: [{fun, [], opts}]
  defp module_parts(other), do: [other]
end
