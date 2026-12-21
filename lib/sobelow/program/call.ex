defmodule Sobelow.Program.Call do
  @moduledoc false
  alias Sobelow.Lexical

  # `original` is the evidence location. `arguments` follows Elixir call
  # semantics without rewriting an AST or changing historical fingerprints.
  defstruct [:original, :arguments, :name, :kind, :arity]

  @type kind :: :direct | :pipe | :capture
  @type t :: %__MODULE__{
          original: Macro.t(),
          arguments: [Macro.t()] | atom(),
          name: atom(),
          kind: kind(),
          arity: non_neg_integer() | nil
        }

  @doc """
  Resolve effective arguments for direct, piped and captured calls while keeping the original
  node.
  """
  @spec new(Macro.t(), atom(), map(), map()) :: t()
  def new({_, _, args} = node, name, pipes, captures) do
    original = Map.get(captures, node, node)

    {kind, arguments} =
      case {original, Map.fetch(pipes, node)} do
        {{:&, _, [{:/, _, [_, 0]}]}, _} -> {:capture, []}
        {{:&, _, [{:/, _, _}]}, _} -> {:capture, args}
        {_, {:ok, value}} -> {:pipe, [value | args || []]}
        _ -> {:direct, args}
      end

    arity = if is_list(arguments), do: length(arguments)
    %__MODULE__{original: original, arguments: arguments, name: name, kind: kind, arity: arity}
  end

  @doc "Describe call ownership, kind and effective arity for evidence and identity."
  @spec describe(Macro.t(), map(), map()) :: %{
          name: atom(),
          kind: kind(),
          arity: non_neg_integer() | nil,
          module: atom() | [atom()]
        }
  def describe({:&, _, [{:/, _, [{fun, meta, _}, arity]}]} = capture, pipes, captures) do
    node = Sobelow.Parse.create_fun_cap(fun, meta, arity)
    describe(node, pipes, Map.put(captures, node, capture))
  end

  def describe(node, pipes, captures) do
    name =
      case node do
        {{:., _, [_, name]}, _, _} -> name
        {name, _, _} when is_atom(name) -> name
        _ -> nil
      end

    call = new(node, name, pipes, captures)
    %{name: name, kind: call.kind, arity: call.arity, module: owner(node, name, call.arity)}
  end

  defp owner({{:., _, [mod, _]}, _, _}, _, _) when is_atom(mod), do: mod
  defp owner({{:., _, _}, _, _} = node, _, _), do: Lexical.resolved_module(node)
  defp owner(node, name, arity), do: Lexical.imported_module(node, {name, arity})
end
