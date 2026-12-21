defmodule Sobelow.Parse.UncheckedTerms.Reachability do
  @moduledoc false

  alias Sobelow.Lexical
  alias Sobelow.Parse.{Propagation, UncheckedTerms}
  alias Sobelow.Scan

  # Build only the part of the call graph reachable from a request. Walk
  # backwards from potential decoders to select entries, even across cycles.
  # Keep helpers that can return a decoder, even through omitted arguments.
  # Input transformations still run wherever their return value is needed.
  @doc """
  Select request entries that can reach a decoder, retaining every entry on analysis failure.
  """
  @spec select([map()], Propagation.project(), (map() -> map())) ::
          {[map()], MapSet.t() | :all}
  def select([], _, _), do: {[], MapSet.new()}

  def select(entries, %{functions: functions}, unpack) do
    # A public clause is its own entry. Another clause with the same
    # signature may be reachable by a call but has a different request body.
    roots = entries |> Enum.with_index() |> Map.new(fn {entry, id} -> {id, entry} end)

    index = %{
      roots: roots,
      functions: functions,
      unpack: unpack,
      by_name: functions |> Map.keys() |> Enum.group_by(fn {_, f, a} -> {:any, f, a} end)
    }

    callers = visit(Map.keys(roots), %{}, %{}, index)
    live = reachable(callers)
    selected = for {entry, id} <- Enum.with_index(entries), Map.has_key?(live, id), do: entry
    Scan.increment(:etf_entries, length(entries))
    Scan.increment(:etf_candidates, length(selected))
    {selected, MapSet.new(Map.keys(live))}
  rescue
    # An unsupported AST shape must never justify discarding a caller.
    _ ->
      Scan.increment(:etf_fallbacks)
      {entries, :all}
  end

  @doc "Test whether a graph vertex remains eligible for evaluation."
  @spec possible?(MapSet.t() | :all, term()) :: boolean()
  def possible?(:all, _), do: true
  def possible?(live, key), do: MapSet.member?(live, key)

  # Find the first statement after the last potential decoder. Inspect
  # the suffix once, using the same call edges as the project pass.
  @doc "Locate the last statement that may reach a decoder when reachability is available."
  @spec handoff_tail([Macro.t()], map(), map()) :: non_neg_integer() | nil
  def handoff_tail(_, _, %{live: :all}), do: nil

  def handoff_tail(statements, entry, project) do
    statements
    |> Enum.reverse()
    |> Enum.reduce_while(length(statements), fn statement, position ->
      targets = references(statement, entry, project.functions)

      if Enum.any?(targets, &possible?(project.live, &1)),
        do: {:halt, position},
        else: {:cont, position - 1}
    end)
  end

  defp key(entry), do: {entry.module, entry.name, entry.arity}

  @typep vertex ::
           non_neg_integer()
           | :decoder
           | :default
           | {:module, Propagation.owner() | nil}
           | Propagation.signature()
           | {:any, atom(), non_neg_integer()}
  @typep visited :: %{optional(vertex()) => true}
  @typep callers :: %{optional(vertex()) => [vertex()]}

  @spec visit([vertex()], visited(), callers(), map()) :: callers()
  defp visit([], _, callers, _), do: callers

  defp visit([caller | rest], seen, callers, index) do
    if Map.has_key?(seen, caller) do
      visit(rest, seen, callers, index)
    else
      targets = edges(caller, index)

      reverse =
        Enum.reduce(targets, callers, &Map.update(&2, &1, [caller], fn xs -> [caller | xs] end))

      visit(targets ++ rest, Map.put(seen, caller, true), reverse, index)
    end
  end

  # A dynamic receiver can select only a module supplied as a value, not
  # every module in the program that happens to export the same function.
  # Collect all possible literals before filtering, even those reached via
  # cycles or other variable receivers. A nonliteral default on a possible
  # path remains eligible so the evaluator can resolve it or warn.
  @spec reachable(callers()) :: visited()
  defp reachable(callers) do
    possible = ancestors([:decoder], %{}, callers, :all)
    uncertain = Enum.filter(Map.get(callers, :default, []), &Map.has_key?(possible, &1))
    ancestors([:decoder | uncertain], %{}, callers, :literals)
  end

  @spec ancestors([vertex()], visited(), callers(), :all | :literals) :: visited()
  defp ancestors([], seen, _, _), do: seen

  defp ancestors([current | rest], seen, callers, mode) do
    if Map.has_key?(seen, current) do
      ancestors(rest, seen, callers, mode)
    else
      parents = parents(current, Map.get(callers, current, []), callers, mode)
      ancestors(parents ++ rest, Map.put(seen, current, true), callers, mode)
    end
  end

  defp parents({module, _, _}, parents, callers, :literals) when is_list(module) do
    if Map.has_key?(callers, {:module, module}),
      do: parents,
      else: Enum.reject(parents, &match?({:any, _, _}, &1))
  end

  defp parents(_, parents, _, _), do: parents

  defp edges(marker, _) when marker in [:decoder, :default], do: []
  defp edges({:module, _}, _), do: []
  defp edges(id, index) when is_integer(id), do: body(index.roots[id], index)

  # A variable receiver can select any of the literal modules carried by
  # the value analysis. Expand its name and effective arity once per project.
  defp edges({:any, _, _} = key, index), do: Map.get(index.by_name, key, [])

  defp edges(caller, index) do
    index.functions
    |> Map.fetch!(caller)
    |> Enum.flat_map(fn {entry, defaults, declaration} ->
      if defaults == [] do
        body(entry, index)
      else
        # A call with omitted arguments reaches the full implementation.
        owner = index.unpack.(declaration)
        refs = [key(entry) | references(defaults, owner, index.functions)]
        if Enum.all?(defaults, &Macro.quoted_literal?/1), do: refs, else: [:default | refs]
      end
    end)
    |> Enum.uniq()
  end

  defp body(entry, index) do
    %{body: {:ok, ast}} = entry = index.unpack.(entry)
    references(ast, entry, index.functions)
  end

  defp references(ast, entry, functions) do
    owner = entry.module

    Lexical.with_context(entry.scope, fn ->
      {_, edges} =
        Macro.prewalk(ast, [], fn
          {kind, _, args}, acc when kind in [:fn, :&, :quote] and is_list(args) ->
            {nil, acc}

          {:|>, _, [lhs, {_, _, args} = rhs]}, acc ->
            # Only the effective arity can be dispatched. Keep nested calls
            # in both the piped expression and its explicit arguments.
            {[lhs, args], edge(rhs, 1, owner, functions, acc)}

          {{:., _, [{:__aliases__, _, _}, _]}, _, args} = node, acc ->
            {args, edge(node, 0, owner, functions, acc)}

          {:__aliases__, _, _} = node, acc ->
            {nil, [{:module, Lexical.resolved_module(node)} | acc]}

          {:__MODULE__, _, _}, acc ->
            {nil, [{:module, owner} | acc]}

          node, acc ->
            {node, edge(node, 0, owner, functions, acc)}
        end)

      if :decoder in edges and not UncheckedTerms.decoder?(entry.fun),
        do: Enum.reject(edges, &(&1 == :decoder)),
        else: edges
    end)
  end

  defp edge({_, _, args} = node, extra, owner, functions, acc)
       when is_list(args) or (is_nil(args) and extra == 1) do
    acc = if UncheckedTerms.candidate?(node), do: [:decoder | acc], else: acc

    case target(node, length(args || []) + extra, owner, functions) do
      {:any, _, _} = key -> [key | acc]
      key when is_map_key(functions, key) -> [key | acc]
      _ -> acc
    end
  end

  defp edge(_, _, _, _, acc), do: acc

  defp target({{:., _, [receiver, name]}, _, _} = node, arity, _, _) when is_atom(name) do
    case Lexical.resolved_module(node) do
      module when is_list(module) -> {module, name, arity}
      _ -> dynamic_target(receiver, name, arity)
    end
  end

  defp target({name, _, _} = node, arity, owner, functions) when is_atom(name) do
    {local_owner(node, {name, arity}, owner, functions), name, arity}
  end

  defp target(_, _, _, _), do: nil

  # Match receiver_modules/4 in the evaluator. Only a variable can carry
  # module choices. A zero-argument access on a bound variable selects
  # a field and an unbound variable carries no module choices.
  defp dynamic_target({var, _, context}, name, arity)
       when arity > 0 and is_atom(var) and is_atom(context),
       do: {:any, name, arity}

  defp dynamic_target(_, _, _), do: nil

  @doc "Prefer a local definition over an explicitly imported function of the same arity."
  @spec local_owner(
          Macro.t(),
          {atom(), non_neg_integer()},
          Propagation.owner(),
          map()
        ) :: atom() | Propagation.owner()
  def local_owner(node, {name, arity} = signature, owner, functions) do
    if Map.has_key?(functions, {owner, name, arity}),
      do: owner,
      else: Lexical.imported_module(node, signature)
  end
end
