defmodule Sobelow.Lexical do
  @moduledoc false
  alias Sobelow.Parse.Metadata

  @context_key {__MODULE__, :context}
  @local_sinks %{raw: :HTML, put_resp_header: :Conn, put_resp_content_type: :Conn}
  @modules %{
    SQL: [:Ecto, :Adapters, :SQL],
    HTML: [:Phoenix, :HTML],
    Conn: [:Plug, :Conn],
    Controller: [:Phoenix, :Controller]
  }

  @doc "Index lexical call information by the original function definition."
  @spec functions(Macro.t()) :: %{optional(Macro.t()) => map()}
  def functions(ast), do: analyze(ast).functions

  @doc "Associate each definition key with the calls in its lexical scope."
  @spec function_scopes(Macro.t(), keyword()) :: map()
  def function_scopes(ast, opts \\ []) do
    scopes(analyze(ast, opts))
  end

  @doc "Merge calls inside and outside definitions for file-wide checks."
  @spec file_calls(Macro.t()) :: map()
  def file_calls(ast), do: all_calls(analyze(ast))

  # A source's scope table serves both per-definition and file-wide rules.
  # The latter include TLS calls outside definitions, e.g. in a config file.
  @doc "Build or reuse the per-function scopes and file-wide call index."
  @spec index(Path.t(), Macro.t(), :direct | :compact) :: %{scopes: map(), calls: map()}
  def index(path, ast, storage \\ :direct) do
    Sobelow.Scan.fetch({:lexical, Path.expand(path)}, storage, fn ->
      Sobelow.Snapshot.derive(:lexical, path, ast, fn ->
        Sobelow.Scan.increment(:lexical_indexes)
        analysis = analyze(ast, project_modules: Sobelow.Scan.next?())
        %{scopes: scopes(analysis), calls: all_calls(analysis)}
      end)
    end)
  end

  defp scopes(analysis) do
    Map.new(analysis.functions, fn {fun, scope} ->
      {Metadata.definition_key(fun), scope}
    end)
  end

  defp all_calls(analysis) do
    Enum.reduce(analysis.functions, analysis.calls, fn {_fun, calls}, acc ->
      Map.merge(acc, calls)
    end)
  end

  defp analyze(ast, opts \\ []) do
    env = %{aliases: %{}, imports: %{}, repo?: false, local_functions: []}
    env = if opts[:project_modules], do: Map.put(env, :module_path, []), else: env
    {_env, acc} = walk(ast, env, %{functions: %{}, calls: %{}})

    acc
  end

  @doc "Resolve calls against a temporary scope and restore the previous scope on exit."
  @spec with_context(map() | nil, (-> result)) :: result when result: term()
  def with_context(context, fun) do
    previous = Process.put(@context_key, context)

    try do
      fun.()
    after
      Process.put(@context_key, previous)
    end
  end

  @doc "Check whether the current process has a lexical context."
  @spec active?() :: boolean()
  def active?, do: is_map(Process.get(@context_key))

  @doc "Look up a qualified call’s resolved module segments."
  @spec resolved_module(Macro.t()) :: [atom()] | nil
  def resolved_module(call) do
    case resolution(call) do
      %{module: module} -> module
      _ -> nil
    end
  end

  @doc "Check whether imports allow a LiveView or Component assign call."
  @spec live_assign?(Macro.t()) :: boolean()
  def live_assign?(call) do
    case resolution(call) do
      %{imports: imports} ->
        owners = [[:Phoenix, :Component], [:Phoenix, :LiveView]]

        Enum.all?(imports, fn {owner, selection} ->
          if owner in owners,
            do: imported?(selection, {:assign, 3}),
            else: not possible_import?(selection, {:assign, 3})
        end)

      _ ->
        false
    end
  end

  # Only link an unqualified project helper when its import names one owner.
  @doc "Return a unique explicitly selected import owner, or nil for ambiguous calls."
  @spec imported_module(Macro.t(), {atom(), non_neg_integer() | nil}) :: atom() | [atom()]
  def imported_module(call, signature) do
    with %{imports: imports} <- resolution(call),
         [owner] <-
           for({owner, selection} <- imports, possible_import?(selection, signature), do: owner),
         {kind, _} when kind in [:only, :except] <- imports[owner] do
      owner
    else
      _ -> nil
    end
  end

  # Kernel sigils are implicitly imported unless a local definition or an
  # explicit import selection establishes a different owner.
  @doc "Check that a bare call has no known local or imported alternative to Kernel."
  @spec kernel_call?(Macro.t()) :: boolean()
  def kernel_call?({name, _, args} = node) when is_atom(name) and is_list(args) do
    case resolution(node) do
      %{imports: _} = env -> not shadowed?(env, [:Kernel], {name, length(args)})
      _ -> true
    end
  end

  def kernel_call?(_), do: false

  @doc "Index inline template calls using the scope of their enclosing sigil."
  @spec index_inline(Macro.t(), Macro.t()) :: Macro.t()
  def index_inline(ast, sigil) do
    case resolution(sigil) do
      %{aliases: _} = env ->
        {_env, acc} = walk(ast, env, %{functions: %{}, calls: %{}})
        Process.put(@context_key, Map.merge(Process.get(@context_key), acc.calls))

      _ ->
        :ok
    end

    ast
  end

  @doc "Compare a resolved module to the target, returning nil when resolution is unavailable."
  @spec matches?(Macro.t(), atom() | [atom()]) :: boolean() | nil
  def matches?(node, target) do
    case resolution(node) do
      %{module: module} when is_list(module) ->
        cond do
          is_list(target) -> module == target
          Map.has_key?(@modules, target) -> module == Map.fetch!(@modules, target)
          true -> List.last(module) == target
        end

      _ ->
        nil
    end
  end

  @doc "Test ownership of a bare call with an arity adjustment for pipes and captures."
  @spec unqualified?(Macro.t(), atom() | [atom()], integer()) :: boolean()
  def unqualified?({name, _, args} = node, target, extra \\ 0) do
    case resolution(node) do
      %{imports: imports, repo?: repo?} = env ->
        module = if is_list(target), do: target, else: Map.get(@modules, target, [target])
        arity = length(args || []) + extra

        if Map.get(@local_sinks, name) == target and shadowed?(env, module, {name, arity}) do
          false
        else
          (is_atom(target) and target not in [:SQL, :Repo]) or
            (target == :Repo and repo? and name in [:query, :query!]) or
            imported?(Map.get(imports, module), {name, arity})
        end

      _ ->
        is_atom(target) and target not in [:SQL, :Repo]
    end
  end

  @doc "Test whether a bare call matches an imported Erlang function at its effective arity."
  @spec erlang_imported?(Macro.t(), atom(), integer()) :: boolean()
  def erlang_imported?({name, _, args} = node, module, extra \\ 0) when is_atom(module) do
    case resolution(node) do
      %{imports: imports} ->
        imported?(Map.get(imports, module), {name, length(args || []) + extra})

      _ ->
        false
    end
  end

  defp shadowed?(env, module, signature) do
    signature in Map.get(env, :local_functions, []) or
      excluded_import?(env.imports, module, signature) or
      conflicting_import?(env.imports, module, signature)
  end

  defp excluded_import?(imports, module, signature) do
    case Map.fetch(imports, module) do
      {:ok, {:unknown, _}} -> module == [:Plug, :Conn]
      {:ok, selection} -> not imported?(selection, signature)
      :error -> false
    end
  end

  defp conflicting_import?(imports, module, signature) do
    known_target? = imported?(Map.get(imports, module), signature)

    Enum.any?(imports, fn
      {^module, _selection} ->
        false

      {_other, {:only, functions}} ->
        signature in functions

      {_other, selection} ->
        module == [:Plug, :Conn] and not known_target? and possible_import?(selection, signature)
    end)
  end

  defp possible_import?({:macros, _}, _signature), do: true
  defp possible_import?(selection, signature), do: imported?(selection, signature)

  defp resolution(node) do
    context = Process.get(@context_key) || %{}
    Map.get(context, node_key(node)) || Map.get(context, node)
  end

  # AST keys with large nested pipes lose heap sharing when sent to workers.
  # Encoded keys keep exact node identity while binaries share across processes.
  # Older OTP releases without deterministic encoding retain the AST keys.
  defp node_key(node) do
    capability = {__MODULE__, :binary_keys}

    supported? =
      case Process.get(capability) do
        nil ->
          supported? = deterministic_encoding?()
          Process.put(capability, supported?)
          supported?

        supported? ->
          supported?
      end

    if supported?, do: :erlang.term_to_binary(node, [:deterministic]), else: node
  end

  defp deterministic_encoding? do
    :erlang.term_to_binary(nil, [:deterministic])
    true
  rescue
    ArgumentError -> false
  end

  defp imported?({:only, functions}, signature) when is_list(functions),
    do: signature in functions

  defp imported?({:except, functions}, signature) when is_list(functions),
    do: signature not in functions

  defp imported?({:unknown, excluded}, signature), do: signature not in excluded

  defp imported?(_, _), do: false

  @doc "Identify calls whose import selection leaves their ownership uncertain."
  @spec uncertain?(Macro.t()) :: boolean()
  def uncertain?({name, _, _} = node) when name in [:query, :query!, :stream] do
    case resolution(node) do
      %{imports: imports} ->
        case Map.get(imports, [:Ecto, :Adapters, :SQL]) do
          {:unknown, _} -> true
          _ -> false
        end

      _ ->
        false
    end
  end

  def uncertain?(_node), do: false

  defp import_selection(options, previous) do
    if Keyword.keyword?(options) do
      cond do
        Keyword.get(options, :only) == :functions ->
          {:except, []}

        Keyword.get(options, :only) == :macros ->
          {:macros, []}

        Keyword.has_key?(options, :only) ->
          selection(:only, Keyword.get(options, :only))

        Keyword.has_key?(options, :except) ->
          case selection(:except, Keyword.get(options, :except)) do
            {:except, excluded} -> exclude(previous, excluded)
            unknown -> unknown
          end

        true ->
          {:except, []}
      end
    else
      {:unknown, []}
    end
  end

  defp selection(kind, signatures) when is_list(signatures) do
    if Enum.all?(signatures, fn
         {name, arity} -> is_atom(name) and is_integer(arity) and arity >= 0
         _ -> false
       end),
       do: {kind, signatures},
       else: {:unknown, []}
  end

  defp selection(_kind, _signatures), do: {:unknown, []}

  defp walk({:__block__, _, nodes}, env, acc), do: walk(nodes, env, acc)

  defp walk({kind, _, [name, [do: body]]}, env, acc) when kind in [:defmodule, :defprotocol] do
    walk_module(body, module_scope(name, env), acc)
  end

  defp walk({:defimpl, _, args} = node, env, acc) when is_list(args) do
    case Metadata.module_body(node) do
      {:ok, body} ->
        # The implementation's generated module is not the protocol or the
        # enclosing module. Preserve inherited aliases without guessing a name.
        walk_module(body, {env, Map.delete(env, :module_path)}, acc)

      :error ->
        walk(args, env, acc)
    end
  end

  defp walk({kind, _, [_head | _] = parts} = node, env, acc) when kind in [:def, :defp] do
    # Qualified checks can see defaults and implicit rescue/else/after clauses.
    {_inner, local} = walk_arguments(parts, env, %{functions: %{}, calls: %{}})
    functions = Map.merge(acc.functions, local.functions) |> Map.put(node, local.calls)
    {env, %{acc | functions: functions}}
  end

  defp walk({:alias, _, [module | options]}, env, acc) do
    aliases = alias_entries(module, env)
    options = List.flatten(options)
    as = if Keyword.keyword?(options), do: Keyword.get(options, :as)

    aliases =
      Enum.reduce(aliases, env.aliases, fn segments, aliases ->
        name =
          if as,
            do: List.last(module_name(as, %{env | aliases: %{}}) || segments),
            else: List.last(segments)

        Map.put(aliases, name, segments)
      end)

    {%{env | aliases: aliases}, acc}
  end

  defp walk({:import, _, [module | options]}, env, acc) do
    module = import_module(module, env)
    options = List.flatten(options)
    previous = Map.get(env.imports, module, {:except, []})

    selection = import_selection(options, previous)

    {%{env | imports: Map.put(env.imports, module, selection)}, acc}
  end

  defp walk({:use, _, [module | _]}, env, acc) do
    {%{env | repo?: env.repo? or module_name(module, env) == [:Ecto, :Repo]}, acc}
  end

  defp walk({:&, _, [{:/, _, [{fun, meta, _}, arity]}]}, env, acc) do
    # Parsing helpers represent named captures as synthetic calls. Index the
    # same call so alias resolution and import arities survive that conversion.
    walk(Sobelow.Parse.create_fun_cap(fun, meta, arity), env, acc)
  end

  # Preserve literal module values passed to statically selected project helpers.
  defp walk({:__aliases__, _, _} = node, env, acc),
    do: {env, put_call(acc, node, %{module: module_name(node, env)})}

  defp walk({:sigil_H, _, _} = node, env, acc) do
    # The string's AST is parsed later, after source locations and assigns have
    # been normalized. Retain this sigil's scope for indexing those new nodes.
    {env, put_call(acc, node, env)}
  end

  # A pipe into an unparenthesized bare function has variable-shaped AST.
  # Index it as a call in this scope without rewriting the reported node.
  defp walk({:|>, _, [value, {name, _, nil} = call]}, env, acc) when is_atom(name) do
    {_inner, acc} = walk(value, env, acc)
    {env, put_call(acc, call, bare_resolution(env))}
  end

  defp walk({{:., _, [module, _]}, _, args} = node, env, acc) do
    acc = put_call(acc, node, %{module: module_name(module, env)})
    {_inner, acc} = walk_arguments(args, env, acc)
    {env, acc}
  end

  defp walk({name, _, args} = node, env, acc) when is_atom(name) and is_list(args) do
    acc = put_call(acc, node, bare_resolution(env))

    if name in [:%{}, :%, :{}, :|, :=] do
      walk(args, env, acc)
    else
      {_inner, acc} = walk_arguments(args, env, acc)
      {env, acc}
    end
  end

  defp walk(nodes, env, acc) when is_list(nodes) do
    Enum.reduce(nodes, {env, acc}, fn node, {env, acc} -> walk(node, env, acc) end)
  end

  defp walk({left, right}, env, acc) do
    {inner, acc} = walk(left, env, acc)
    walk(right, inner, acc)
  end

  defp walk(_, env, acc), do: {env, acc}

  # Ordinary pairs, including map entries, share the enclosing scope. Each
  # branch of a do block starts with the scope at the call instead.
  defp walk_arguments(args, env, acc) when is_list(args) do
    Enum.reduce(args, {env, acc}, fn
      [{:do, _} | _] = branches, {env, acc} ->
        acc = Enum.reduce(branches, acc, fn branch, acc -> elem(walk(branch, env, acc), 1) end)
        {env, acc}

      arg, {env, acc} ->
        walk(arg, env, acc)
    end)
  end

  defp walk_arguments(args, env, acc), do: walk(args, env, acc)

  # Nested modules inherit imports and aliases. Local definitions and the
  # functions generated by use Ecto.Repo belong to the declaring module.
  @spec walk_module(Macro.t(), {map(), map()}, map()) :: {map(), map()}
  defp walk_module(body, {outer, inner}, acc) do
    inner = Map.merge(inner, %{repo?: false, local_functions: local_functions(body)})
    {_inner, acc} = walk(body, inner, acc)
    {outer, acc}
  end

  @spec bare_resolution(map()) :: map()
  defp bare_resolution(env) do
    %{
      imports: env.imports,
      repo?: env.repo?,
      local_functions: Map.get(env, :local_functions, [])
    }
  end

  # A nested defmodule A.B installs an alias for A in its enclosing module
  # and inside its own body. Explicit alias declarations can override it later.
  defp module_scope({:__aliases__, _, [:"Elixir" | parts]}, %{module_path: _} = env),
    do: {env, %{env | module_path: parts}}

  defp module_scope({:__aliases__, _, [first | _] = parts}, %{module_path: parent} = env)
       when is_atom(first) and is_list(parent) do
    outer = if parent == [], do: env, else: put_in(env, [:aliases, first], parent ++ [first])
    {outer, %{outer | module_path: parent ++ parts}}
  end

  defp module_scope(_, env), do: {env, env}

  defp local_functions({:__block__, _, nodes}) do
    signatures = Enum.flat_map(nodes, &local_functions/1) |> Enum.uniq()

    # A default declaration or a benign clause cannot hide an unsafe clause.
    if Enum.any?(nodes, &unsafe_raw_definition?/1),
      do: without_raw(signatures),
      else: signatures
  end

  defp local_functions({kind, _, [head | _]} = definition) when kind in [:def, :defp] do
    signatures = local_signatures(head)
    if unsafe_raw_definition?(definition), do: without_raw(signatures), else: signatures
  end

  defp local_functions({kind, _, [head | _]})
       when kind in [:defmacro, :defmacrop, :defdelegate] do
    # A macro or delegate may return the connection unchanged. It cannot prove
    # a content type, but an unresolved raw macro/delegate remains a possible sink.
    without_raw(local_signatures(head))
  end

  defp local_functions(_), do: []

  defp without_raw(signatures),
    do: Enum.reject(signatures, fn {name, _arity} -> name == :raw end)

  defp unsafe_raw_definition?({kind, _, [head, [do: body]]}) when kind in [:def, :defp] do
    Enum.any?(local_signatures(head), fn {name, _arity} -> name == :raw end) and
      unsafe_raw_body?(body)
  end

  defp unsafe_raw_definition?(_), do: false

  defp unsafe_raw_body?(body) do
    {_, unsafe?} =
      Macro.prewalk(body, false, fn
        {:safe, value} = node, unsafe? -> {node, unsafe? or not Macro.quoted_literal?(value)}
        {:raw, _, args} = node, _unsafe? when is_list(args) -> {node, true}
        {{:., _, [_, :raw]}, _, _} = node, _unsafe? -> {node, true}
        node, unsafe? -> {node, unsafe?}
      end)

    unsafe?
  end

  defp local_signatures({:when, _, [head | _]}), do: local_signatures(head)

  defp local_signatures({name, _, args})
       when is_map_key(@local_sinks, name) and is_list(args) do
    arity = length(args)
    defaults = Enum.count(args, &match?({:\\, _, _}, &1))
    Enum.map((arity - defaults)..arity, &{name, &1})
  end

  defp local_signatures(_), do: []

  defp put_call(acc, node, resolution),
    do: %{acc | calls: Map.put(acc.calls, node_key(node), resolution)}

  defp module_name({:__aliases__, _, [:"Elixir" | segments]}, _env), do: segments

  defp module_name({:__aliases__, _, [first | rest]}, env),
    do: Map.get(env.aliases, first, [first]) ++ rest

  defp module_name(_, _env), do: nil

  # Erlang modules are bare atoms and need special handling
  defp import_module(module, _env) when is_atom(module) and module not in [nil, true, false],
    do: module

  defp import_module(module, env), do: module_name(module, env)

  defp alias_entries({{:., _, [prefix, :{}]}, _, entries}, env) do
    case module_name(prefix, env) do
      prefix when is_list(prefix) ->
        Enum.flat_map(entries, fn entry ->
          case module_name(entry, %{env | aliases: %{}}) do
            suffix when is_list(suffix) -> [prefix ++ suffix]
            _ -> []
          end
        end)

      _ ->
        []
    end
  end

  defp alias_entries(module, env), do: List.wrap(module_name(module, env)) |> wrap_alias()
  defp wrap_alias([]), do: []
  defp wrap_alias(segments), do: [segments]

  defp exclude({:only, selected}, excluded) when is_list(excluded),
    do: {:only, selected -- excluded}

  defp exclude({kind, previous}, excluded) when kind in [:except, :unknown] and is_list(excluded),
    do: {kind, previous ++ excluded}

  defp exclude(_, _), do: {:unknown, []}
end
