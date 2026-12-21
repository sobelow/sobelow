defmodule Sobelow.Parse.Propagation do
  @moduledoc false

  alias Sobelow.Lexical
  alias Sobelow.Parse.Metadata
  alias Sobelow.Parse.Propagation.Eval

  @type owner :: [atom()] | [{:defimpl, Path.t(), keyword()}]
  @type signature :: {owner(), atom(), non_neg_integer()}
  @type clause :: {map(), [Macro.t()], map()}
  @type project :: %{
          optional(:live) => MapSet.t() | :all,
          functions: %{optional(signature()) => [clause()]},
          unresolved_defaults: MapSet.t()
        }
  @type result :: %{
          returns: list(),
          consumers: [{Macro.t(), list(), map()}],
          truncated: MapSet.t()
        }

  # A scan supplies only its eligible sources. Identity includes the full literal
  # module path and *call* arity; neither a BEAM lookup nor macro expansion occurs.
  @doc "Index the supplied sources by literal module path, function and call arity."
  @spec index([{Macro.t(), Path.t()}]) :: project()
  def index(sources) do
    sources |> Enum.flat_map(fn {ast, file} -> entries(ast, file) end) |> build()
  end

  # Keep declaration scopes and original nodes available to analyses that
  # attach their own seed, skip and reporting policies to the same index.
  @doc "Collect definitions and declarations with the lexical scopes of the file."
  @spec entries(Macro.t(), Path.t()) :: [map()]
  def entries(ast, file) do
    entries(ast, file, Lexical.function_scopes(ast, project_modules: true))
  end

  @doc "Collect declarations using an existing per-function scope index."
  @spec entries(Macro.t(), Path.t(), map()) :: [map()]
  def entries(ast, file, scopes), do: definitions(ast, [], file, scopes)

  @doc "Fill omitted optional parameters from the right while preserving required arguments."
  @spec align_arguments([Macro.t()], list(), list()) :: list()
  def align_arguments(params, arguments, defaults) do
    # Walk backwards. Omitted defaults are the rightmost optional
    # parameters, and required parameters always consume an argument.
    {values, [], []} =
      params
      |> Enum.reverse()
      |> Enum.reduce({[], Enum.reverse(arguments), Enum.reverse(defaults)}, fn
        {:\\, _, _}, {values, args, [default | rest]} -> {[default | values], args, rest}
        _, {values, [arg | rest], remaining} -> {[arg | values], rest, remaining}
      end)

    values
  end

  # Most callers can consume only literal defaults. The ETF evaluator also
  # inspects omitted expressions in the declaration's own lexical scope.
  @doc "Group clauses by callable arity and retain unresolved or deferred defaults."
  @spec build([map()], :literal | :defer_defaults) :: project()
  def build(entries, mode \\ :literal) do
    declarations =
      entries
      |> Enum.filter(&(&1.body == :declaration))
      |> Enum.group_by(&{&1.module, &1.name, &1.arity})

    {functions, unresolved} =
      entries
      |> Enum.reject(&(&1.body == :declaration))
      |> Enum.reduce({%{}, MapSet.new()}, fn entry, {functions, unresolved} ->
        declarations = Map.get(declarations, {entry.module, entry.name, entry.arity}, [])
        declarations = if declarations == [], do: [entry], else: declarations

        Enum.reduce(declarations, {functions, unresolved}, fn declaration,
                                                              {functions, unresolved} ->
          defaults = Enum.filter(declaration.params, &match?({:\\, _, _}, &1))

          Enum.reduce(0..length(defaults), {functions, unresolved}, fn missing,
                                                                       {functions, unresolved} ->
            key = {entry.module, entry.name, entry.arity - missing}
            # Elixir supplies optional arguments from the left, even with
            # required parameters between them.
            selected = Enum.take(defaults, -missing)

            if mode == :defer_defaults or
                 Enum.all?(selected, fn {:\\, _, [_, value]} -> Macro.quoted_literal?(value) end) do
              call =
                {entry, Enum.map(selected, fn {:\\, _, [_, value]} -> value end), declaration}

              {Map.update(functions, key, [call], &[call | &1]), unresolved}
            else
              {functions, MapSet.put(unresolved, key)}
            end
          end)
        end)
      end)

    %{
      functions: Map.new(functions, fn {key, clauses} -> {key, Enum.uniq(clauses)} end),
      unresolved_defaults: unresolved
    }
  end

  @doc """
  Propagate supplied values and return possible results, consumers and reasons for truncation.
  """
  @spec run(project(), signature(), list(), keyword()) :: result()
  def run(project, signature, arguments, opts \\ []) do
    Eval.run(project, signature, arguments, opts)
  end

  defp definitions({:__block__, _, nodes}, parent, file, scopes),
    do: Enum.flat_map(nodes, &definitions(&1, parent, file, scopes))

  defp definitions({kind, _, [{:__aliases__, _, names}, [do: body]]}, parent, file, scopes)
       when kind in [:defmodule, :defprotocol] and is_list(names) do
    module = if List.first(names) == :"Elixir", do: tl(names), else: parent ++ names

    if module != [] and Enum.all?(module, &is_atom/1) do
      body |> forms() |> Enum.flat_map(&definition(&1, module, file, scopes))
    else
      []
    end
  end

  # Generated implementations can call their own helpers. An opaque local
  # identity avoids dispatching to the protocol or a sibling implementation.
  defp definitions({:defimpl, meta, _} = node, _, file, scopes) do
    case Metadata.module_body(node) do
      {:ok, body} ->
        identity = [{:defimpl, file, meta}]
        body |> forms() |> Enum.flat_map(&definition(&1, identity, file, scopes))

      :error ->
        []
    end
  end

  defp definitions(_, _, _, _), do: []

  defp definition({visibility, _, [head | rest]} = node, module, file, scopes)
       when visibility in [:def, :defp] do
    case unguard(head) do
      {name, _, params} when is_atom(name) and (is_list(params) or is_nil(params)) ->
        body =
          case rest do
            # A function with implicit rescue/after clauses still has
            # a normal return path. It is not a default declaration.
            [options] when is_list(options) ->
              if Keyword.has_key?(options, :do),
                do: {:ok, Keyword.get(options, :do)},
                else: :declaration

            _ ->
              :declaration
          end

        [
          %{
            module: module,
            fun: node,
            name: name,
            arity: length(params || []),
            params: params || [],
            head: head,
            body: body,
            visibility: visibility,
            file: file,
            scope: Map.get(scopes, Metadata.definition_key(node), %{})
          }
        ]

      _ ->
        []
    end
  end

  defp definition(node, module, file, scopes), do: definitions(node, module, file, scopes)
  defp forms({:__block__, _, nodes}), do: nodes
  defp forms(node), do: [node]
  defp unguard({:when, _, [head | _]}), do: head
  defp unguard(head), do: head
end
