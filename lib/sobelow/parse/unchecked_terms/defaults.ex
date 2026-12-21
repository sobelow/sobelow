defmodule Sobelow.Parse.UncheckedTerms.Defaults do
  @moduledoc false

  alias Sobelow.Lexical
  alias Sobelow.Parse.Propagation
  alias Sobelow.Parse.UncheckedTerms.Reachability

  @doc """
  Resolve omitted arguments in their declaration scope and align them with supplied values.
  """
  @spec arguments(Propagation.clause(), list(), Propagation.project(), (map() -> map())) ::
          {:ok, list()} | :unknown
  def arguments({_, [], _}, values, _, _), do: {:ok, values}

  def arguments({_, defaults, declaration}, values, project, unpack) do
    owner = unpack.(declaration)

    Lexical.with_context(owner.scope, fn ->
      resolved = Enum.map(defaults, &resolve(&1, owner.module, project.functions, unpack))

      if Enum.all?(resolved, &match?({:ok, _}, &1)) do
        literals = Enum.map(resolved, &elem(&1, 1))
        {:ok, Propagation.align_arguments(owner.params, values, literals)}
      else
        :unknown
      end
    end)
  end

  # Inspect only a unique, unguarded zero-arity function with a single
  # literal body. Do not invoke code, expand macros or guess a runtime value.
  defp resolve({name, _, []} = node, owner, functions, unpack) when is_atom(name) do
    if Macro.quoted_literal?(node) do
      {:ok, node}
    else
      module = Reachability.local_owner(node, {name, 0}, owner, functions)
      constant(module, name, owner, functions, unpack)
    end
  end

  defp resolve({{:., _, [_, name]}, _, []} = node, owner, functions, unpack) do
    constant(Lexical.resolved_module(node), name, owner, functions, unpack)
  end

  defp resolve(node, owner, _, _), do: literal(node, owner)

  defp constant(module, name, owner, functions, unpack) do
    with [{entry, [], _}] <- Map.get(functions, {module, name, 0}),
         true <- module == owner or entry.visibility == :def,
         %{fun: {_, _, [{^name, _, _}, [do: body]]}, scope: scope} <- unpack.(entry) do
      Lexical.with_context(scope, fn -> literal(body, module) end)
    else
      _ -> :unknown
    end
  end

  defp literal({:__MODULE__, _, _}, module), do: {:ok, {:module, module}}

  defp literal({:__aliases__, _, _} = node, _) do
    case Lexical.resolved_module(node) do
      module when is_list(module) -> {:ok, {:module, module}}
      _ -> :unknown
    end
  end

  defp literal(value, _) do
    if Macro.quoted_literal?(value), do: {:ok, value}, else: :unknown
  end
end
