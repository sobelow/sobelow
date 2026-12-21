defmodule Sobelow.Parse.Calls do
  @moduledoc false

  alias Sobelow.Program.Call

  import Sobelow.Parse.Variables,
    only: [extract_opts: 2, get_fun_declaration: 1, get_pipe_val: 2, normalize_finding: 1]

  # Return original finding nodes alongside effective arguments (including pipes).
  # Unlike variable extraction, this also retains calls with entirely literal data.
  # Every pipe is considered, including chains containing `do` blocks, which
  # `get_pipe_funs/1` deliberately skips.
  @doc """
  Pair each original call with its name and effective arguments, including literal inputs.
  """
  @spec calls_with_args(Macro.t(), [
          {atom() | [atom()] | {:required, atom() | [atom()]}, atom(), [non_neg_integer()]}
        ]) :: [{Macro.t(), atom(), [Macro.t()]}]
  def calls_with_args(ast, specifications) do
    calls =
      Enum.flat_map(specifications, fn {module, name, arities} ->
        calls =
          if is_atom(module),
            do: erlang_calls_with_args(ast, name, module),
            else: elixir_calls_with_args(ast, name, module)

        calls |> Enum.uniq() |> Enum.map(&{&1, name, arities})
      end)

    if calls == [], do: [], else: effective_calls(ast, calls)
  end

  defp erlang_calls_with_args(ast, name, module) do
    qualified = get_erlang_aliased_funs_of_type(ast, name, module)
    qualified ++ imported_calls(ast, name, &Sobelow.Lexical.erlang_imported?(&1, module, &2))
  end

  defp elixir_calls_with_args(ast, name, module) do
    if Sobelow.Lexical.active?() and module != nil do
      target =
        case module do
          {:required, target} -> target
          target -> target
        end

      get_aliased_funs_of_type(ast, name, target) ++
        imported_calls(ast, name, &Sobelow.Lexical.unqualified?(&1, target, &2))
    else
      legacy_funs(ast, name, module)
    end
  end

  defp imported_calls(ast, name, resolver) do
    if Sobelow.Lexical.active?() do
      pipes = pipe_args(ast)
      captures = original_captures(ast)

      ast
      |> get_funs_of_type(name)
      |> Enum.filter(fn call ->
        extra = if Map.has_key?(pipes, call), do: 1, else: 0
        extra = if zero_arity_capture?(Map.get(captures, call)), do: extra - 1, else: extra
        resolver.(call, extra)
      end)
    else
      []
    end
  end

  defp pipe_args(ast) do
    Sobelow.FunctionAnalysis.fetch(ast, :pipe_args, fn ->
      Map.new(get_funs_of_type(ast, :|>), fn {:|>, _, [value, call]} -> {call, value} end)
    end)
  end

  # Pipes and captures are shared by every caller scanning the same function.
  defp effective_calls(ast, calls) do
    pipes = pipe_args(ast)

    captures = original_captures(ast)

    for {node, name, arities} <- calls,
        call = Call.new(node, name, pipes, captures),
        call.arity in arities do
      {call.original, name, call.arguments}
    end
  end

  @doc "Describe a call in its enclosing AST, accounting for pipes and captures."
  @spec describe(Macro.t(), Macro.t()) ::
          %{
            name: atom(),
            arity: non_neg_integer() | nil,
            module: atom() | [atom()],
            kind: Call.kind()
          }
          | nil
  def describe(ast, {_, _, _} = node),
    do: Call.describe(node, pipe_args(ast), original_captures(ast))

  def describe(_, _), do: nil

  defp original_captures(ast) do
    Sobelow.FunctionAnalysis.fetch(ast, :original_captures, fn ->
      {_, captures} =
        Macro.prewalk(ast, %{}, fn
          {:&, _, [{:/, _, [{fun, meta, _}, arity]}]} = node, captures ->
            {node, Map.put(captures, create_fun_cap(fun, meta, arity), node)}

          node, captures ->
            {node, captures}
        end)

      captures
    end)
  end

  defp zero_arity_capture?(node), do: match?({:&, _, [{:/, _, [_, 0]}]}, node)

  @doc "Find inputs to an Elixir argument by index and include the enclosing declaration."
  @spec get_fun_vars_and_meta(
          Macro.t(),
          non_neg_integer(),
          atom(),
          atom() | [atom()] | {:required, atom() | [atom()]}
        ) :: Sobelow.Finding.definition()
  def get_fun_vars_and_meta(fun, idx, type, module) do
    {params, {fun_name, line_no}} = get_fun_declaration(fun)

    pipefuns = get_funs_from_pipe(fun, type, module)
    pipevars = get_pipefuns_vars(pipefuns, fun, idx)

    vars =
      (get_funs(fun, type, module) -- pipefuns)
      |> get_funs_vars(idx, type, module)

    {vars ++ pipevars, params, {fun_name, line_no}}
  end

  @doc "Collect inputs to an Erlang argument and the enclosing function metadata."
  @spec get_erlang_fun_vars_and_meta(Macro.t(), non_neg_integer(), atom(), atom()) ::
          Sobelow.Finding.definition()
  def get_erlang_fun_vars_and_meta(fun, idx, type, module) do
    {params, {fun_name, line_no}} = get_fun_declaration(fun)

    pipefuns = get_erlang_funs_from_pipe(fun, type, module)
    pipevars = get_pipefuns_vars(pipefuns, fun, idx)

    vars =
      ((get_erlang_aliased_funs_of_type(fun, type, module) ++
          get_erlang_imported_funs(fun, type, module)) -- pipefuns)
      |> get_funs_vars(idx, type, module)

    {vars ++ pipevars, params, {fun_name, line_no}}
  end

  defp get_erlang_imported_funs(fun, type, module) do
    if Sobelow.Lexical.active?() do
      get_funs_of_type(fun, type)
      |> Enum.filter(&Sobelow.Lexical.erlang_imported?(&1, module))
    else
      []
    end
  end

  defp get_funs(fun, type, module) do
    if Sobelow.Lexical.active?() and module != nil do
      target =
        case module do
          {:required, target} -> target
          target -> target
        end

      get_aliased_funs_of_type(fun, type, target) ++
        Enum.filter(get_funs_of_type(fun, type), &Sobelow.Lexical.unqualified?(&1, target))
    else
      legacy_funs(fun, type, module)
    end
  end

  defp legacy_funs(fun, type, nil), do: get_funs_of_type(fun, type)

  defp legacy_funs(fun, type, module) when is_list(module),
    do: get_aliased_funs_of_type(fun, type, module)

  defp legacy_funs(fun, type, {:required, module}),
    do: get_aliased_funs_of_type(fun, type, module)

  defp legacy_funs(fun, type, module),
    do: get_aliased_funs_of_type(fun, type, module) ++ get_funs_of_type(fun, type)

  # A function can be checked for dozens of different calls. Group the
  # right-hand sides once, retaining original nodes and traversal order.
  defp pipe_targets(fun, type) do
    targets =
      Sobelow.FunctionAnalysis.fetch(fun, :pipe_targets, fn ->
        fun
        |> get_pipe_funs()
        |> Enum.map(fn {:|>, _, [_, call]} -> call end)
        |> Enum.group_by(&target_name/1)
      end)

    Map.get(targets, type, [])
  end

  defp target_name({{:., _, [_, name]}, _, _}), do: name
  defp target_name({name, _, _}), do: name
  defp target_name(_), do: nil

  defp get_funs_from_pipe(fun, type, module) do
    fun
    |> pipe_targets(type)
    |> Enum.flat_map(fn node ->
      case module do
        nil ->
          get_piped_funs_of_type(node, type)

        {:required, target} ->
          qualified_pipe(node, type, target)

        target when is_list(target) ->
          qualified_pipe(node, type, target)

        target ->
          if Sobelow.Lexical.active?(),
            do: qualified_pipe(node, type, target),
            else: qualified_pipe(node, type, target) ++ unqualified_pipe(node, type, target)
      end
    end)
    |> Enum.uniq()
  end

  defp qualified_pipe(node, type, target) do
    get_piped_aliased_funs_of_type(node, type, target) ++
      if(Sobelow.Lexical.active?(), do: unqualified_pipe(node, type, target), else: [])
  end

  defp unqualified_pipe(node, type, target) do
    get_piped_funs_of_type(node, type)
    |> Enum.filter(fn node ->
      not Sobelow.Lexical.active?() or Sobelow.Lexical.unqualified?(node, target, 1)
    end)
  end

  @doc "Find distinct qualified or imported Erlang calls on the right of a pipe."
  @spec get_erlang_funs_from_pipe(Macro.t(), atom(), atom()) :: [Macro.t()]
  def get_erlang_funs_from_pipe(fun, type, module) do
    fun
    |> pipe_targets(type)
    |> Enum.flat_map(fn node ->
      get_piped_erlang_aliased_funs_of_type(node, type, module) ++
        get_piped_erlang_imported_funs(node, type, module)
    end)
    |> Enum.uniq()
  end

  defp get_piped_erlang_imported_funs(node, type, module) do
    if Sobelow.Lexical.active?() do
      get_piped_funs_of_type(node, type)
      |> Enum.filter(&Sobelow.Lexical.erlang_imported?(&1, module, 1))
    else
      []
    end
  end

  defp get_funs_vars(funs, idx, _type, _module) do
    funs
    |> Enum.map(&{&1, extract_opts(&1, idx)})
    |> Enum.map(&normalize_finding/1)
    |> Enum.reject(fn {_, vars} ->
      is_list(vars) && Enum.empty?(vars)
    end)
  end

  defp get_pipefuns_vars(pipefuns, fun, 0) do
    pipefuns
    |> Enum.map(&{&1, get_pipe_val(fun, &1)})
    |> Enum.map(&normalize_finding/1)
    |> Enum.reject(fn {_, vars} ->
      is_list(vars) && Enum.empty?(vars)
    end)
  end

  defp get_pipefuns_vars(pipefuns, _fun, idx) do
    idx = idx - 1

    pipefuns
    |> Enum.map(&{&1, extract_opts(&1, idx)})
    |> Enum.map(&normalize_finding/1)
    |> Enum.reject(fn {_, vars} ->
      is_list(vars) && Enum.empty?(vars)
    end)
  end

  @doc "Find calls qualified with the Erlang module by function name."
  @spec get_erlang_funs_of_type(Macro.t(), atom()) :: [Macro.t()]
  def get_erlang_funs_of_type(ast, type) do
    indexed_funs(ast, :qualified, type, &get_erlang_funs_of_type(&1, &2, type, :erlang))
  end

  @doc "Accumulate qualified Erlang calls and captures during traversal."
  @spec get_erlang_funs_of_type(Macro.t(), [Macro.t()], atom(), atom()) ::
          {Macro.t(), [Macro.t()]}
  def get_erlang_funs_of_type({{:., _, [module, type]}, _, _} = ast, acc, type, module) do
    {ast, [ast | acc]}
  end

  def get_erlang_funs_of_type({:&, _, [{:/, _, [{fun, meta, _}, idx]}]}, acc, type, module) do
    fun_cap = create_fun_cap(fun, meta, idx)
    get_erlang_funs_of_type(fun_cap, acc, type, module)
  end

  def get_erlang_funs_of_type(ast, acc, _type, _module), do: {ast, acc}

  @doc "Find calls qualified with the given Erlang module atom."
  @spec get_erlang_aliased_funs_of_type(Macro.t(), atom(), atom()) :: [Macro.t()]
  def get_erlang_aliased_funs_of_type(ast, type, module) do
    indexed_funs(ast, :qualified, type, &get_erlang_funs_of_type(&1, &2, type, module))
  end

  @doc "Return a pipe target only when its Erlang module and function match."
  @spec get_piped_erlang_aliased_funs_of_type(Macro.t(), atom(), atom()) :: [Macro.t()]
  def get_piped_erlang_aliased_funs_of_type(ast, type, module) do
    case ast do
      {{:., _, [^module, ^type]}, _, _} ->
        [ast]

      _ ->
        []
    end
  end

  @doc "Collect calls made through the full module alias."
  @spec get_funs_by_module(Macro.t(), [atom()]) :: [Macro.t()]
  def get_funs_by_module(ast, module) do
    {_, acc} = Macro.prewalk(ast, [], &contains_module(&1, &2, module))
    acc
  end

  @doc "Extract assignment targets for expressions containing calls to the module."
  @spec get_assigns_from(Macro.t(), [atom()]) :: [Macro.t()]
  def get_assigns_from(fun, module) when is_list(module) do
    get_funs_of_type(fun, :=)
    |> Enum.filter(&contains_module?(&1, module))
    |> Enum.map(&get_assign/1)
  end

  defp contains_module?(ast, module) do
    {_, acc} = Macro.prewalk(ast, [], &contains_module(&1, &2, module))
    acc != []
  end

  defp contains_module({{:., _, [{:__aliases__, _, module}, _]}, _, _} = ast, acc, module) do
    {module, [ast | acc]}
  end

  defp contains_module(ast, acc, _), do: {ast, acc}

  defp get_assign({_, _, [{val, _, _} | _]}), do: val
  defp get_assign(_), do: ""

  # Lists require a complete alias match; atom targets accept the last segment
  # outside lexical analysis. Resolved lexical aliases take precedence.
  @doc "Find qualified calls by function name and module alias."
  @spec get_aliased_funs_of_type(Macro.t(), atom(), atom() | [atom()]) :: [Macro.t()]
  def get_aliased_funs_of_type(ast, type, module) when is_list(module) do
    indexed_funs(ast, :qualified, type, &get_strict_aliased_funs_of_type(&1, &2, type, module))
  end

  def get_aliased_funs_of_type(ast, type, module) do
    indexed_funs(ast, :qualified, type, &get_aliased_funs_of_type(&1, &2, type, module))
  end

  @doc "Accumulate qualified calls matching every segment of the target alias."
  @spec get_strict_aliased_funs_of_type(Macro.t(), [Macro.t()], atom(), [atom()]) ::
          {Macro.t(), [Macro.t()]}
  def get_strict_aliased_funs_of_type(ast, acc, type, module),
    do: get_aliased_funs_of_type(ast, acc, type, module)

  @doc "Collect matching aliased calls and captures in a prewalk."
  @spec get_aliased_funs_of_type(Macro.t(), [Macro.t()], atom(), atom() | [atom()]) ::
          {Macro.t(), [Macro.t()]}
  def get_aliased_funs_of_type(
        {{:., _, [{:__aliases__, _, aliases}, type]}, _, _opts} = ast,
        acc,
        type,
        module
      ) do
    if alias_matches?(ast, aliases, module) do
      {ast, [ast | acc]}
    else
      {ast, acc}
    end
  end

  def get_aliased_funs_of_type({:&, _, [{:/, _, [{fun, meta, _}, idx]}]}, acc, type, module) do
    fun_cap = create_fun_cap(fun, meta, idx)
    get_aliased_funs_of_type(fun_cap, acc, type, module)
  end

  def get_aliased_funs_of_type(ast, acc, _type, _module) do
    {ast, acc}
  end

  @doc "Match a target using the resolved alias when lexical information is available."
  @spec alias_matches?(Macro.t(), [atom()], atom() | [atom()]) :: boolean()
  def alias_matches?(ast, aliases, target) do
    if Sobelow.Lexical.active?() do
      case Sobelow.Lexical.matches?(ast, target) do
        nil -> legacy_alias_match?(aliases, target)
        matched? -> matched?
      end
    else
      legacy_alias_match?(aliases, target)
    end
  end

  defp legacy_alias_match?(aliases, target) do
    if is_list(target), do: aliases == target, else: List.last(aliases) == target
  end

  @doc "Select a qualified pipe target by alias and function."
  @spec get_piped_aliased_funs_of_type(Macro.t(), atom(), atom() | [atom()]) :: [Macro.t()]
  def get_piped_aliased_funs_of_type(ast, type, module) do
    case ast do
      {{:., _, [{:__aliases__, _, aliases}, ^type]}, _, _} ->
        if alias_matches?(ast, aliases, module), do: [ast], else: []

      _ ->
        []
    end
  end

  @doc "Find the outermost calls with this name, skipping nested matches."
  @spec get_top_level_funs_of_type(Macro.t(), atom()) :: [Macro.t()]
  def get_top_level_funs_of_type(ast, type) do
    {_, acc} = Macro.prewalk(ast, [], &get_top_level_funs_of_type(&1, &2, type))
    acc
  end

  @doc "Collect a matching call and prune its arguments from traversal."
  @spec get_top_level_funs_of_type(Macro.t(), [Macro.t()], atom()) :: {Macro.t(), [Macro.t()]}
  def get_top_level_funs_of_type({:&, _, [{:/, _, [{fun, meta, _}, idx]}]}, acc, type) do
    fun_cap = create_fun_cap(fun, meta, idx)
    get_top_level_funs_of_type(fun_cap, acc, type)
  end

  def get_top_level_funs_of_type({type, _, _} = ast, acc, type) do
    {[], [ast | acc]}
  end

  def get_top_level_funs_of_type(ast, acc, _type) do
    {ast, acc}
  end

  @doc "Find unqualified calls by one or more names in the function body."
  @spec get_funs_of_type(Macro.t(), atom() | [atom()]) :: [Macro.t()]
  def get_funs_of_type(ast, type) do
    indexed_funs(ast, :bare, type, &get_funs_of_type(&1, &2, type))
  end

  defp indexed_funs(ast, kind, type, matcher) do
    case Sobelow.FunctionAnalysis.candidates(ast, kind, type) do
      {:ok, nodes} ->
        Enum.filter(nodes, fn node -> elem(matcher.(node, []), 1) != [] end)

      :error ->
        {_, acc} = Macro.prewalk(ast, [], matcher)
        acc
    end
  end

  # Bare-call matching excludes declaration heads; qualified calls keep theirs.
  @doc "Accumulate unqualified calls while skipping definition heads."
  @spec get_funs_of_type(Macro.t(), [Macro.t()], atom() | [atom()]) :: {Macro.t(), [Macro.t()]}
  def get_funs_of_type({name, _, opts}, acc, type) when name in [:def, :defp, :defmacro] do
    case Macro.prewalk(opts, [], &get_do_block/2) do
      {_, [[{:do, block}]]} ->
        get_funs_of_type(block, acc, type)

      _ ->
        {[], acc}
    end
  end

  def get_funs_of_type({type, _, _} = ast, acc, types) when is_list(types) do
    if Enum.member?(types, type) do
      {ast, [ast | acc]}
    else
      {ast, acc}
    end
  end

  def get_funs_of_type({:&, _, [{:/, _, [{fun, meta, _}, idx]}]}, acc, type) do
    fun_cap = create_fun_cap(fun, meta, idx)
    get_funs_of_type(fun_cap, acc, type)
  end

  def get_funs_of_type({type, _, _} = ast, acc, type) do
    {ast, [ast | acc]}
  end

  def get_funs_of_type(ast, acc, _type), do: {ast, acc}

  @doc "Select a bare pipe target by name."
  @spec get_piped_funs_of_type(Macro.t(), atom()) :: [Macro.t()]
  def get_piped_funs_of_type(ast, type) do
    case ast do
      {^type, _, _} ->
        [ast]

      _ ->
        []
    end
  end

  # Source is parsed before compiler validation. Never allocate a list of
  # synthetic arguments from an arbitrary integer supplied by a project.
  @max_capture_arity 255
  @doc "Return the largest capture arity expanded into positional arguments."
  @spec max_capture_arity() :: pos_integer()
  def max_capture_arity, do: @max_capture_arity

  @doc false
  @spec create_fun_cap(Macro.t(), keyword(), term()) :: Macro.t()
  def create_fun_cap(fun, meta, idx) when is_integer(idx) and idx in 1..@max_capture_arity do
    opts = Enum.map(1..idx, fn i -> {:&, [], [i]} end)
    {fun, meta, opts}
  end

  def create_fun_cap(fun, meta, _) do
    {fun, meta, [{:&, [], []}]}
  end

  @doc "Select pipes without do blocks for legacy variable extraction."
  @spec get_pipe_funs(Macro.t()) :: [Macro.t()]
  def get_pipe_funs(ast) do
    Sobelow.FunctionAnalysis.fetch(ast, :pipes, fn ->
      ast
      |> get_funs_of_type(:|>)
      |> Enum.filter(fn pipe ->
        {_, acc} = Macro.prewalk(pipe, [], &get_do_block/2)
        Enum.empty?(acc)
      end)
    end)
  end

  @doc "Record do blocks and stop walking below each matching node."
  @spec get_do_block(Macro.t(), [Macro.t()]) :: {Macro.t(), [Macro.t()]}
  def get_do_block({:|>, _, [_, {_, _, [[do: _block]]}]} = ast, acc) do
    {[], [ast | acc]}
  end

  def get_do_block([do: _block] = ast, acc), do: {[], [ast | acc]}
  def get_do_block(ast, acc), do: {ast, acc}
end
