defmodule Sobelow.Parse.UncheckedTerms do
  @moduledoc false

  alias Sobelow.Parse
  alias Sobelow.Parse.Metadata
  alias Sobelow.Parse.Propagation
  alias Sobelow.Parse.Source
  alias Sobelow.Parse.UncheckedTerms.{Defaults, Limits, Reachability}
  alias Sobelow.Scan
  alias Sobelow.Scan.Packed
  alias Sobelow.Snapshot

  @decoder [{[:Plug, :Crypto], :non_executable_binary_to_term, [2]}]
  @body_read [{[:Plug, :Conn], :read_body, [1, 2]}]
  @base64 [
    {[:Base], :decode64!, [1, 2]},
    {[:Base], :decode64, [1, 2]},
    {[:Base], :url_decode64!, [1, 2]},
    {[:Base], :url_decode64, [1, 2]}
  ]
  @scalar_guards [:is_integer, :is_binary, :is_atom, :is_float, :is_boolean]

  @request {__MODULE__, :request}
  @conn {__MODULE__, :conn}
  @none {__MODULE__, :none}

  # The rule runs once, after file selection. Reuse the prepared contexts
  # and the cached AST. Projects without a relevant decoder need neither a
  # project index nor diagnostics for unrelated request handlers.
  @doc """
  Group observed handoffs by original decoder, retaining caller and suppression information.
  """
  @spec project_handoffs([map()]) :: [{Macro.t(), map(), String.t(), non_neg_integer()}]
  def project_handoffs(files) do
    if Enum.any?(files, fn file -> protected(file, false, &decoder_file?/1) end) do
      entries = Enum.flat_map(files, fn file -> protected(file, [], &definitions/1) end)
      project = Propagation.build(entries, :defer_defaults)

      {selected, live} =
        entries
        |> Enum.filter(&(&1.visibility == :def and &1.body != :declaration))
        |> Enum.flat_map(&request_entry/1)
        |> Reachability.select(project, &unpack_entry/1)

      project = Map.put(project, :live, live)

      selected
      |> Enum.flat_map(fn entry ->
        Scan.protect(entry.file, __MODULE__, [], fn -> from_caller(entry, project) end)
      end)
      |> by_decoder()
    else
      []
    end
  end

  defp protected(file, fallback, run) do
    Scan.protect(file.filename, __MODULE__, fallback, fn -> run.(file) end)
  end

  defp from_caller(entry, project) do
    skipped = ignored?(entry.skips)

    if skipped and not Scan.next?() do
      []
    else
      caller = Map.take(entry, [:file, :head, :module, :name, :arity])

      uses =
        Limits.at(entry, not skipped, fn ->
          {_result, uses} = evaluate(entry, entry.inputs, project, [], 0, :entry)
          uses
        end)

      for use <- uses do
        %{use: use, caller: caller, skipped?: skipped}
      end
    end
  end

  # A skipped caller cannot hide another route to the decoder. Keep one
  # finding per original node and all the applicable callers for review.
  defp by_decoder(uses) do
    uses
    |> Enum.group_by(fn %{use: {node, origin, _, _}} -> {origin.file, node} end)
    |> Enum.map(fn {_, group} ->
      {skipped, visible} = Enum.split_with(group, & &1.skipped?)
      selected = if visible == [], do: skipped, else: visible
      {node, origin, source, line} = hd(selected).use
      callers = selected |> Enum.map(& &1.caller) |> Enum.uniq()
      suppression = if visible == [], do: :inline
      {node, Map.merge(origin, %{callers: callers, suppression: suppression}), source, line}
    end)
  end

  defp decoder_file?(%{decoder?: false}), do: false

  defp decoder_file?(file) do
    Enum.any?(file.scan_contexts, fn context ->
      Enum.any?(context.functions, fn {definition, scope} ->
        {fun, _} = unwrap(definition)

        possible_decoder?(fun) and
          Sobelow.Lexical.with_context(scope, fn -> decoder?(fun) end)
      end)
    end)
  end

  @doc "Check whether a definition contains a recognized decoder call."
  @spec decoder?(Macro.t()) :: boolean()
  def decoder?(fun), do: map_size(decoders(fun)) > 0

  # Check syntax before invoking scoped call resolution. This also covers
  # imports, escaped identifiers, aliases and pipes without matching comments.
  @doc "Identify syntax that warrants checking for a decoder in a file."
  @spec candidate?(Macro.t()) :: boolean()
  def candidate?({:non_executable_binary_to_term, _, _}), do: true
  def candidate?({{:., _, [_, :non_executable_binary_to_term]}, _, _}), do: true
  def candidate?(_), do: false

  defp possible_decoder?({name, _, args} = node),
    do: candidate?(node) or possible_decoder?(name) or possible_decoder?(args)

  defp possible_decoder?({left, right}), do: possible_decoder?(left) or possible_decoder?(right)
  defp possible_decoder?(args) when is_list(args), do: Enum.any?(args, &possible_decoder?/1)
  defp possible_decoder?(_), do: false

  defp definitions(file) do
    if Scan.incremental?() and Scan.Cache.keep_syntax?(file.file_path) do
      # Only source-local declarations and scopes survive an edit. Rebuild
      # the project index and walk every eligible caller on every request.
      {:ok, entries} =
        Snapshot.fetch(:handoffs, file.file_path, fn ->
          {:ok, local_entries(file, :incremental)}
        end)

      entries
    else
      local_entries(file, if(Scan.next?(), do: :next, else: :legacy))
    end
  end

  # The project index needs headers and defaults. Open a body and its
  # lexical scope only when the analysis reaches that implementation.
  defp pack_entry(%{body: {:ok, _}} = entry, :incremental) do
    body = Packed.new({entry.fun, entry.body, entry.scope})
    %{entry | fun: nil, body: body, scope: nil}
  end

  defp pack_entry(entry, :legacy), do: entry
  defp pack_entry(entry, _), do: %{entry | scope: Packed.new(entry.scope)}

  defp unpack_entry(%{body: %Packed{} = packed} = entry) do
    {fun, body, scope} = Packed.read(packed)
    %{entry | fun: fun, body: body, scope: scope}
  end

  defp unpack_entry(entry), do: %{entry | scope: Packed.read(entry.scope)}

  defp local_entries(file, mode) do
    next? = mode != :legacy

    # Reuse discovery's full module scopes on the next engine. Only open a
    # scope when evaluating its definition or default arguments.
    contexts =
      for context <- file.scan_contexts, {definition, scope} <- context.functions, into: %{} do
        {fun, skips} = unwrap(definition)
        key = Metadata.definition_key(fun)
        info = %{controller?: context.controller?, skips: skips, signature: file.signatures[key]}
        {key, if(next?, do: Map.put(info, :scope, scope || %{}), else: info)}
      end

    ast = Source.ast(file.file_path, :compact)

    # The fallback uses local scopes and needs a full-module lexical pass.
    entries =
      if next?,
        do: Propagation.entries(ast, file.filename, %{}),
        else: Propagation.entries(ast, file.filename)

    Enum.flat_map(entries, fn entry ->
      case Map.fetch(contexts, Metadata.definition_key(entry.fun)) do
        {:ok, context} -> [pack_entry(Map.merge(entry, context), mode)]
        :error -> []
      end
    end)
  end

  defp unwrap({fun, skips}), do: {fun, skips}
  defp unwrap(fun), do: {fun, []}

  # The project pass starts only at request-bearing public entry points. Its
  # facts are carried through a bounded set of literal project calls, never
  # inferred from trace rendering or from arbitrary dynamic dispatch.
  defp request_entry(entry) do
    params = entry.params
    env = Enum.reduce(params, %{}, &seed_param(&1, &2, entry.controller?))
    env = seed_resolver_args(env, :def, params)

    if Enum.any?(env, fn {_key, value} -> value in [@conn, @request] end) do
      [Map.put(entry, :inputs, Enum.map(params, &seeded_value(&1, env)))]
    else
      []
    end
  end

  defp ignored?(skips), do: Enum.any?(skips, &(&1 in ["Misc", "Misc.BinToTerm"]))

  defp seeded_value({:=, _, [_, {name, _, _}]}, env), do: Map.get(env, name)
  defp seeded_value({name, _, context}, env) when is_atom(context), do: Map.get(env, name)
  defp seeded_value(_, _), do: nil

  defp evaluate(entry, values, project, stack, depth, output) do
    frame = {signature(entry), Enum.map(values, &dispatch_tag/1)}

    cond do
      frame in stack ->
        incomplete(:recursive_call, values)

      depth >= Limits.bound(:etf_depth) ->
        if tracked_values?(values), do: Limits.hit(:depth_limit, :etf_depth, depth + 1)
        {nil, []}

      not Limits.available?(1) ->
        if tracked_values?(values), do: Limits.exhausted(1)
        {nil, []}

      true ->
        evaluate_body(entry, values, project, [frame | stack], depth, output)
    end
  end

  defp evaluate_body(entry, values, project, stack, depth, output) do
    entry = unpack_entry(entry)
    Limits.evaluate()
    fun = entry.fun
    {:ok, body} = entry.body

    locals = %{
      project: project,
      output: if(output == :entry, do: :handoff, else: output),
      stack: stack,
      depth: depth + 1
    }

    Sobelow.Lexical.with_context(entry.scope, fn ->
      params = entry.params

      env =
        Enum.zip(params, values)
        |> Enum.reduce(%{}, fn {param, value}, acc -> bind(param, value, acc) end)

      env = checked_guard(entry.head, env)

      {_env, uses, result} = walk(body, env, matches(fun), locals, entry, output == :entry)
      {result, uses}
    end)
  end

  defp incomplete(reason, values) do
    if tracked_values?(values), do: Limits.hit(reason)
    {nil, []}
  end

  defp tracked_values?(values), do: Enum.any?(values, &tracked_value?/1)

  defp tracked_value?(@request), do: true
  defp tracked_value?(@conn), do: true
  defp tracked_value?({:decoded, _, _, _}), do: true
  defp tracked_value?({:field, value}), do: tracked_value?(value)
  defp tracked_value?({:parts, values}), do: Enum.any?(values, &tracked_value?/1)
  defp tracked_value?({:alternatives, values}), do: Enum.any?(values, &tracked_value?/1)

  defp tracked_value?({:map, fields}),
    do: Enum.any?(fields, fn {_, value} -> tracked_value?(value) end)

  defp tracked_value?({:map_update, original, fields}),
    do: tracked_value?(original) or tracked_value?({:map, fields})

  defp tracked_value?(_), do: false

  defp branches_available?(count, values) do
    case Limits.branches(count) do
      :ok ->
        true

      {:error, attempted} ->
        if tracked_values?(values), do: Limits.hit(:alternative_limit, :etf_branches, attempted)
        false
    end
  end

  defp too_many?(n), do: n > Limits.bound(:etf_clauses)

  defp alternatives_overflow(n), do: Limits.hit(:alternative_limit, :etf_clauses, n)

  defp project_call({name, _, _} = call, values, locals, fun)
       when is_atom(name) do
    signature = {name, length(values)}
    module = Reachability.local_owner(call, signature, fun.module, locals.project.functions)

    project_clauses(module, signature, values, locals, fun.module)
  end

  defp project_call({{:., _, [receiver, name]}, _, _} = call, values, locals, fun)
       when is_atom(name) do
    signature = {name, length(values)}

    modules =
      case Sobelow.Lexical.resolved_module(call) do
        module when is_list(module) -> [module]
        _ -> receiver_modules(receiver, locals, fun, values)
      end

    modules =
      if too_many?(length(modules)) do
        if tracked_values?(values), do: alternatives_overflow(length(modules))
        []
      else
        modules
      end

    results =
      for module <- modules,
          result = project_clauses(module, signature, values, locals, fun.module),
          result != nil,
          do: result

    case results do
      [] ->
        nil

      [{result, uses}] ->
        {result, uses}

      results ->
        {alternatives(Enum.map(results, &elem(&1, 0))), Enum.flat_map(results, &elem(&1, 1))}
    end
  end

  defp project_call(_, _, _, _), do: nil

  defp receiver_modules({name, _, context}, locals, _fun, values)
       when is_atom(name) and is_atom(context) do
    # Evaluated by the caller's environment, not by a module loaded at scan time.
    locals |> Map.get(:receiver_env, %{}) |> Map.get(name) |> literal_modules(values)
  end

  defp receiver_modules(_, _, _, _), do: []

  defp literal_modules({:module, parts}, _values) when is_list(parts), do: [parts]

  defp literal_modules({:alternatives, options}, values) do
    options |> Enum.flat_map(&literal_modules(&1, values)) |> Enum.uniq()
  end

  defp literal_modules({__MODULE__, :too_many_choices, count}, values) do
    if tracked_values?(values), do: alternatives_overflow(count)
    []
  end

  defp literal_modules(_, _), do: []

  defp project_clauses(module, {name, arity}, values, locals, caller)
       when is_list(module) and is_atom(name) do
    key = {module, name, arity}
    clauses = Map.get(locals.project.functions, key, [])
    count = length(clauses)

    cond do
      clauses == [] ->
        nil

      terminal?(key, values, locals) ->
        {nil, []}

      too_many?(count) ->
        if tracked_values?(values), do: Limits.hit(:clause_limit, :etf_clauses, count)
        nil

      not Limits.available?(count) ->
        if tracked_values?(values), do: Limits.exhausted(count)
        nil

      module == caller or Enum.all?(clauses, fn {entry, _, _} -> entry.visibility == :def end) ->
        evaluate_clauses(clauses, values, locals)

      true ->
        nil
    end
  end

  defp project_clauses(_, _, _, _, _), do: nil

  # At the end of a request only decoded terms can be handed off. A
  # terminal helper without a decoder or decoded arguments cannot produce
  # one. Never apply this shortcut to a value needed by a later operation.
  defp terminal?(key, values, %{output: :handoff, project: project}) do
    not Reachability.possible?(project.live, key) and Enum.all?(values, &(decoded(&1) == []))
  end

  defp terminal?(_, _, _), do: false

  defp need_value(locals), do: %{locals | output: :value}

  defp evaluate_clauses(clauses, values, locals) do
    results =
      Enum.flat_map(clauses, fn {entry, _, _} = clause ->
        case Defaults.arguments(clause, values, locals.project, &unpack_entry/1) do
          {:ok, args} ->
            if compatible?(entry, args, locals.stack) do
              [evaluate(entry, args, locals.project, locals.stack, locals.depth, locals.output)]
            else
              []
            end

          :unknown ->
            if tracked_values?(values), do: Limits.hit(:nonliteral_default)
            []
        end
      end)

    case results do
      [] -> nil
      [result] -> result
      many -> {alternatives(Enum.map(many, &elem(&1, 0))), Enum.flat_map(many, &elem(&1, 1))}
    end
  end

  # Use a finite dispatch state. Rewrapping the same request in larger
  # containers must not count as progress through a recursive helper.
  defp dispatch_tag({:parts, [tag | _]}), do: if(scalar?(tag), do: {:tag, tag})
  defp dispatch_tag({:module, _} = module), do: module
  defp dispatch_tag(value), do: if(scalar?(value), do: value)

  defp signature(entry), do: {entry.module, entry.name, entry.arity}

  # Preserve the first call's conservative union of clauses. Narrow only
  # a recursive re-entry, where a changed tag can terminate the cycle.
  # In particular nil also represents unknown data.
  defp compatible?(entry, values, stack) do
    not List.keymember?(stack, signature(entry), 0) or
      Enum.all?(Enum.zip(entry.params, values), fn {pattern, value} ->
        compatible_value?(pattern, value)
      end)
  end

  defp compatible_value?({tag, _}, {:parts, [value | _]}), do: matches_tag?(tag, value)
  defp compatible_value?({:{}, _, [tag | _]}, {:parts, [value | _]}), do: matches_tag?(tag, value)
  defp compatible_value?(pattern, value), do: matches_tag?(pattern, value)

  defp matches_tag?(pattern, value),
    do: not scalar?(pattern) or not scalar?(value) or pattern === value

  defp scalar?(value),
    do:
      not is_nil(value) and
        (is_atom(value) or is_binary(value) or is_number(value))

  # An Absinthe resolver receives (parent, request arguments, resolution context).
  # Only a public three-argument resolver with an explicit context pattern has
  # enough evidence to treat its arguments as request-controlled.
  defp seed_resolver_args(env, :def, [_, {:args, _, context}, {:%{}, _, fields}])
       when is_atom(context) and is_list(fields) do
    if Enum.any?(fields, &match?({:context, _}, &1)),
      do: Map.put(env, :args, @request),
      else: env
  end

  defp seed_resolver_args(env, _, _), do: env

  defp seed_param({:=, _, [pattern, {name, _, context}]}, env, _controller?)
       when is_atom(name) and is_atom(context) do
    if plug_conn?(pattern) and name == :conn, do: Map.put(env, :conn, @conn), else: env
  end

  defp seed_param({:conn, _, _}, env, _), do: Map.put(env, :conn, @conn)
  defp seed_param({:params, _, _}, env, true), do: Map.put(env, :params, @request)
  defp seed_param(_, env, _), do: env

  defp plug_conn?({:%, _, [{:__aliases__, _, parts}, {:%{}, _, _}]}),
    do: parts in [[:Conn], [:Plug, :Conn]]

  defp plug_conn?(_), do: false

  defp request_value?(@request), do: true
  defp request_value?(@conn), do: true
  defp request_value?({:field, value}), do: request_value?(value)
  defp request_value?({:parts, values}), do: Enum.any?(values, &request_value?/1)

  defp request_value?({:map, fields}),
    do: Enum.any?(fields, fn {_, value} -> request_value?(value) end)

  defp request_value?({:map_update, original, fields}),
    do: request_value?(original) or request_value?({:map, fields})

  defp request_value?({:alternatives, values}), do: Enum.any?(values, &request_value?/1)
  defp request_value?(_), do: false

  defp decoders(fun) do
    for {node, _, [_input, options]} <- Parse.calls_with_args(fun, @decoder),
        not match?({:&, _, _}, node),
        is_list(options) and :safe in options,
        into: %{},
        do: {node, true}
  end

  defp matches(fun) do
    %{
      decoder: decoders(fun),
      body: MapSet.new(for {node, _, _} <- Parse.calls_with_args(fun, @body_read), do: node),
      base64:
        Map.new(for {node, name, _} <- Parse.calls_with_args(fun, @base64), do: {node, name})
    }
  end

  defp walk({:__block__, _, statements}, env, matches, locals, fun, returning?)
       when is_list(statements) do
    last = length(statements) - 1

    tail =
      if locals.output == :handoff,
        do: Reachability.handoff_tail(statements, fun, locals.project)

    statements
    |> Enum.with_index()
    |> Enum.reduce_while({env, [], nil}, fn {statement, index}, {env, uses, _result} ->
      # The rest of a handoff-only block cannot contribute when neither
      # the environment nor any remaining call can supply a decoded term.
      if index == tail and Enum.all?(env, fn {_, value} -> decoded(value) == [] end) do
        {:halt, {env, uses, nil}}
      else
        context = if index == last, do: locals, else: need_value(locals)

        {env, more, result} =
          walk(statement, env, matches, context, fun, returning? and index == last)

        {:cont, {env, uses ++ more, result}}
      end
    end)
  end

  defp walk(
         {operator, _, [pattern, expression]} = assignment,
         env,
         matches,
         locals,
         fun,
         returning?
       )
       when operator in [:=, :<-] do
    {env, uses, result} = walk(expression, env, matches, locals, fun, false)
    env = bind(pattern, result, env)
    uses = if returning?, do: uses ++ handoff(result, assignment), else: uses
    {env, uses, result}
  end

  defp walk({:with, _, parts} = with_node, env, matches, locals, fun, returning?)
       when is_list(parts) do
    case List.pop_at(parts, -1) do
      {options, clauses} when is_list(options) and is_list(clauses) ->
        {success_env, uses, failures} =
          Enum.reduce(clauses, {env, [], []}, fn
            {:<-, _, [pattern, expression]}, {env, uses, failures} ->
              {env, more, result} = walk(expression, env, matches, need_value(locals), fun, false)
              failures = if irrefutable?(pattern), do: failures, else: [result | failures]
              {checked_guard(pattern, bind(pattern, result, env)), uses ++ more, failures}

            clause, {env, uses, failures} ->
              {env, more, _} = walk(clause, env, matches, need_value(locals), fun, false)
              {env, uses ++ more, failures}
          end)

        {_env, success_uses, result} =
          walk(Keyword.get(options, :do), success_env, matches, locals, fun, returning?)

        else_clauses = clauses(options, :else)

        paths = length(failures) * max(length(else_clauses), 1)

        if too_many?(paths) or
             not branches_available?(paths, failures ++ Map.values(env)) do
          if too_many?(paths) and
               (tracked_values?(failures) or tracked_values?(Map.values(env))),
             do: alternatives_overflow(paths)

          {env, uses ++ success_uses, result}
        else
          else_results =
            for clause <- else_clauses,
                failure <- failures,
                do: branch(clause, failure, env, matches, locals, fun, returning?)

          failure_uses =
            if returning? and else_clauses == [],
              do: Enum.flat_map(failures, &handoff(&1, with_node)),
              else: []

          results =
            [result | Enum.map(else_results, &elem(&1, 1))] ++
              if(else_clauses == [], do: failures, else: [])

          {env, uses ++ success_uses ++ failure_uses ++ Enum.flat_map(else_results, &elem(&1, 0)),
           alternatives(results)}
        end

      _ ->
        {env, [], nil}
    end
  end

  defp walk({:case, _, [expression, options]}, env, matches, locals, fun, returning?)
       when is_list(options) do
    {env, uses, result} = walk(expression, env, matches, need_value(locals), fun, false)
    clauses = clauses(options, :do)

    if too_many?(length(clauses)) or
         not branches_available?(length(clauses), [result | Map.values(env)]) do
      if too_many?(length(clauses)) and
           (tracked_value?(result) or tracked_values?(Map.values(env))),
         do: alternatives_overflow(length(clauses))

      {env, uses, nil}
    else
      results =
        for clause <- clauses,
            do: branch(clause, result, env, matches, locals, fun, returning?)

      {env, uses ++ Enum.flat_map(results, &elem(&1, 0)),
       alternatives(Enum.map(results, &elem(&1, 1)))}
    end
  end

  defp walk({:if, _, [condition, options]}, env, matches, locals, fun, returning?)
       when is_list(options) do
    {env, uses, _result} = walk(condition, env, matches, need_value(locals), fun, false)
    checked = checked_condition(condition, env)

    if branches_available?(2, Map.values(env)) do
      {_do_env, do_uses, do_result} =
        walk(Keyword.get(options, :do), checked, matches, locals, fun, returning?)

      {_else_env, else_uses, else_result} =
        walk(Keyword.get(options, :else), env, matches, locals, fun, returning?)

      # Elixir branch assignments are scoped to the branch; only the condition
      # can rebind variables in the surrounding function.
      {env, uses ++ do_uses ++ else_uses, alternatives([do_result, else_result])}
    else
      {env, uses, nil}
    end
  end

  defp walk({kind, _, args}, env, _, _, _, _)
       when kind in [:case, :with, :if, :=] and is_list(args),
       do: {env, [], nil}

  defp walk(expression, env, matches, locals, fun, returning?) do
    {result, uses} = value(expression, env, matches, locals, fun)
    uses = if returning?, do: uses ++ handoff(result, expression), else: uses
    {env, uses, result}
  end

  defp clauses(options, key) do
    case Keyword.get(options, key, []) do
      clauses when is_list(clauses) -> clauses
      _ -> []
    end
  end

  # Normalize at the join, before a later pattern or consumer can expand
  # equal branches repeatedly. Never select the first N branches as truth.
  defp alternatives(values) do
    choices =
      values
      |> Enum.flat_map(fn
        {:alternatives, branches} -> branches
        value -> [value]
      end)
      |> Enum.uniq()

    limit = Limits.bound(:etf_clauses)

    case choices do
      [single] ->
        single

      many when length(many) > limit ->
        if tracked_values?(many), do: alternatives_overflow(length(many))
        {__MODULE__, :too_many_choices, length(many)}

      many ->
        {:alternatives, many}
    end
  end

  defp branch(clause, {:alternatives, values}, env, matches, locals, fun, returning?) do
    if branches_available?(length(values), values ++ Map.values(env)) do
      results = Enum.map(values, &branch(clause, &1, env, matches, locals, fun, returning?))

      {Enum.flat_map(results, &elem(&1, 0)), alternatives(Enum.map(results, &elem(&1, 1)))}
    else
      {[], nil}
    end
  end

  defp branch({:->, _, [[pattern], body]}, result, env, matches, locals, fun, returning?) do
    env = checked_guard(pattern, bind(pattern, result, env))
    {_env, uses, value} = walk(body, env, matches, locals, fun, returning?)
    {uses, value}
  end

  defp branch(_, _, _, _, _, _, _), do: {[], nil}

  defp irrefutable?({name, _, context}) when is_atom(name) and is_atom(context), do: true
  defp irrefutable?({:=, _, [left, right]}), do: irrefutable?(left) and irrefutable?(right)
  defp irrefutable?(_), do: false

  defp checked_guard({:when, _, [_pattern, guard]}, env), do: checked_condition(guard, env)
  defp checked_guard(_, env), do: env

  defp checked_condition({guard, _, [subject]} = call, env) when guard in @scalar_guards do
    if Sobelow.Lexical.kernel_call?(call) do
      case subject do
        {name, _, context} when is_atom(name) and is_atom(context) ->
          # Checking the encoded request body does not validate the decoded term.
          if request_value?(Map.get(env, name)),
            do: env,
            else: clear_guards(env, name) |> Map.delete(name)

        _ ->
          case field_key(subject) do
            {name, _} = key ->
              # A guard on conn.params["cursor"] validates only the encoded
              # bytes, not the decoded ETF term produced from those bytes.
              if request_value?(Map.get(env, name)),
                do: env,
                else: Map.put(env, {:guarded_field, key}, true)

            nil ->
              env
          end
      end
    else
      env
    end
  end

  defp checked_condition({operator, _, [left, right]}, env) when operator in [:and, :&&],
    do: checked_condition(right, checked_condition(left, env))

  defp checked_condition(_, env), do: env

  defp field_key({name, _, context}) when is_atom(name) and is_atom(context), do: {name, []}

  defp field_key({{:., _, [Access, :get]}, _, [receiver, key]})
       when is_atom(key) or is_binary(key) or is_integer(key),
       do: append_field(receiver, key)

  defp field_key({{:., _, [receiver, key]}, _, []}) when is_atom(key),
    do: append_field(receiver, key)

  defp field_key(_), do: nil

  defp append_field(receiver, key) do
    case field_key(receiver) do
      {name, path} -> {name, path ++ [key]}
      nil -> nil
    end
  end

  defp clear_guards(env, name) do
    Enum.reduce(Map.keys(env), env, fn
      {:guarded_field, {^name, _}} = key, acc -> Map.delete(acc, key)
      _, acc -> acc
    end)
  end

  defp selected_field(result, expression, env) do
    if Map.get(env, {:guarded_field, field_key(expression)}), do: nil, else: result
  end

  defp bind(pattern, {:alternatives, values}, env) do
    names = pattern_names(pattern)
    bound = Enum.map(values, &bind(pattern, &1, env))

    Enum.reduce(names, env, fn name, acc ->
      choices = Enum.map(bound, &Map.get(&1, name))
      Map.put(clear_guards(acc, name), name, alternatives(choices))
    end)
  end

  defp bind({:\\, _, [pattern, _default]}, result, env), do: bind(pattern, result, env)
  defp bind({:when, _, [pattern | _]}, result, env), do: bind(pattern, result, env)
  defp bind({:=, _, [left, right]}, result, env), do: bind(right, result, bind(left, result, env))

  defp bind({name, _, context}, result, env) when is_atom(name) and is_atom(context) do
    if name == :_, do: env, else: Map.put(clear_guards(env, name), name, result)
  end

  defp bind({:{}, _, patterns}, result, env), do: bind(patterns, result, env)
  defp bind({left, right}, result, env), do: bind([left, right], result, env)

  defp bind(patterns, {:parts, results}, env)
       when is_list(patterns) and length(patterns) == length(results) do
    Enum.zip(patterns, results)
    |> Enum.reduce(env, fn {pattern, result}, env -> bind(pattern, result, env) end)
  end

  defp bind(patterns, result, env) when is_list(patterns) do
    # A tuple or list pattern constrains the container, not each element.
    # Preserve a decoded element until that element is checked separately.
    item =
      case result do
        {:decoded, _, _, _} -> field(result)
        {:field, _} -> field(result)
        @request -> @request
        _ -> nil
      end

    Enum.reduce(patterns, env, &bind(&1, item, &2))
  end

  defp bind({:%{}, _, fields}, result, env) do
    Enum.reduce(fields, env, fn {key, pattern}, env ->
      bind(pattern, select_field(result, key), env)
    end)
  end

  defp bind(_pattern, _result, env), do: env

  defp pattern_names(pattern) do
    {_pattern, names} =
      Macro.prewalk(pattern, MapSet.new(), fn
        {name, _, context} = node, acc when is_atom(name) and is_atom(context) and name != :_ ->
          {node, MapSet.put(acc, name)}

        node, acc ->
          {node, acc}
      end)

    MapSet.to_list(names)
  end

  defp select_field({:alternatives, values}, key),
    do: alternatives(Enum.map(values, &select_field(&1, key)))

  defp select_field(result, _key) when result == @request, do: @request

  defp select_field({:map, fields}, key) do
    case List.keyfind(Enum.reverse(fields), key, 0) do
      {_, result} -> result
      nil -> nil
    end
  end

  defp select_field({:map_update, original, fields}, key) do
    case List.keyfind(Enum.reverse(fields), key, 0) do
      {_, result} -> result
      nil -> select_field(original, key)
    end
  end

  defp select_field(nil, _key), do: nil
  defp select_field(result, _key), do: field(result)

  defp field(value), do: {:field, value}

  defp value({kind, _, args}, _, _, _, _) when kind in [:fn, :&, :quote] and is_list(args),
    do: {nil, []}

  defp value({:__aliases__, _, parts} = alias_node, _env, _matches, _locals, _fun)
       when is_list(parts) do
    case Sobelow.Lexical.resolved_module(alias_node) do
      module when is_list(module) -> {{:module, module}, []}
      _ -> {nil, []}
    end
  end

  defp value({name, _, context}, env, _matches, _locals, _fun)
       when is_atom(name) and is_atom(context), do: {Map.get(env, name), []}

  defp value({:{}, _, items}, env, matches, locals, fun) when is_list(items),
    do: parts(items, env, matches, locals, fun)

  defp value({left, right}, env, matches, locals, fun),
    do: parts([left, right], env, matches, locals, fun)

  defp value({:%{}, _, [{:|, _, [original, updates]}]}, env, matches, locals, fun) do
    {result, uses} = value(original, env, matches, locals, fun)
    {updates, more} = map_fields(updates, env, matches, locals, fun)
    {{:map_update, result, updates}, uses ++ more}
  end

  defp value({:%{}, _, fields}, env, matches, locals, fun) do
    {fields, uses} = map_fields(fields, env, matches, locals, fun)
    {{:map, fields}, uses}
  end

  defp value(items, env, matches, locals, fun) when is_list(items),
    do: parts(items, env, matches, locals, fun)

  defp value({:|>, _, [input, call]}, env, matches, locals, fun) do
    {piped, uses} = value(input, env, matches, need_value(locals), fun)
    {result, more} = call_value(call, env, matches, locals, fun, piped)
    {result, uses ++ more}
  end

  defp value({{:., _, [receiver, name]}, _, []} = call, env, matches, locals, fun) do
    {result, uses} = value(receiver, env, matches, locals, fun)

    cond do
      name in [:params, :body_params] and result == @conn -> {@request, uses}
      result == @request -> {@request, uses}
      result != nil -> {selected_field(select_field(result, name), call, env), uses}
      true -> call_value(call, env, matches, locals, fun, @none)
    end
  end

  defp value({{:., _, [Access, :get]}, _, [receiver, key]} = access, env, matches, locals, fun) do
    {result, uses} = value(receiver, env, matches, locals, fun)
    {selected_field(select_field(result, key), access, env), uses}
  end

  defp value({kind, _, args} = expression, env, matches, locals, fun)
       when is_list(args) and kind in [:if, :case, :with, :__block__, :=] do
    {_env, uses, result} = walk(expression, env, matches, locals, fun, false)
    {result, uses}
  end

  defp value({_, _, args} = call, env, matches, locals, fun) when is_list(args),
    do: call_value(call, env, matches, locals, fun, @none)

  defp value(literal, _env, _matches, _locals, _fun), do: {literal, []}

  defp map_fields(fields, env, matches, locals, fun) do
    Enum.map_reduce(fields, [], fn {key, item}, uses ->
      {result, more} = value(item, env, matches, locals, fun)
      {{key, result}, uses ++ more}
    end)
  end

  defp parts(items, env, matches, locals, fun) do
    {results, uses} =
      Enum.map_reduce(items, [], fn item, uses ->
        {result, more} = value(item, env, matches, locals, fun)
        {result, uses ++ more}
      end)

    {{:parts, results}, uses}
  end

  defp call_value({_, _, args} = call, env, matches, locals, fun, piped)
       when is_list(args) or is_nil(args) do
    {{:parts, values}, uses} = parts(args || [], env, matches, need_value(locals), fun)
    values = if piped == @none, do: values, else: [piped | values]
    source = List.first(values)

    cond do
      Map.has_key?(matches.decoder, call) ->
        {decode(source, call, fun), uses}

      MapSet.member?(matches.body, call) and source == @conn ->
        {{:parts, [:ok, @request, @conn]}, uses}

      Map.has_key?(matches.base64, call) ->
        result =
          if matches.base64[call] in [:decode64, :url_decode64],
            do: {:parts, [:ok, source]},
            else: source

        {result, uses}

      pure_check?(call) ->
        {nil, uses}

      true ->
        case project_call(call, values, Map.put(locals, :receiver_env, env), fun) do
          {result, more} -> {result, uses ++ more}
          nil -> {nil, uses ++ Enum.flat_map(values, &handoff(&1, call))}
        end
    end
  end

  defp call_value(_call, _env, _matches, _locals, _fun, _piped), do: {nil, []}

  defp pure_check?({name, _, _} = call)
       when name in @scalar_guards or name in [:is_map, :is_list, :match?],
       do: Sobelow.Lexical.kernel_call?(call)

  defp pure_check?(_), do: false

  defp decode({:alternatives, values}, node, fun),
    do: alternatives(Enum.map(values, &decode(&1, node, fun)))

  defp decode(source, node, fun) when source == @request,
    do: {:decoded, node, fun, "request input"}

  defp decode(_, _, _), do: nil

  defp handoff(value, use) do
    line = use_line(use)
    for {node, fun, source} <- decoded(value), do: {node, fun, source, line}
  end

  defp use_line({_, meta, _}) when is_list(meta), do: Keyword.get(meta, :line, 0)

  defp use_line(use) do
    {_use, lines} =
      Macro.prewalk(use, [], fn
        {_, meta, _} = node, lines when is_list(meta) ->
          {node, [Keyword.get(meta, :line, 0) | lines]}

        node, lines ->
          {node, lines}
      end)

    List.last(lines) || 0
  end

  defp decoded({:decoded, node, fun, source}), do: [{node, fun, source}]
  defp decoded({:field, value}), do: decoded(value)
  defp decoded({:map, fields}), do: Enum.flat_map(fields, fn {_key, value} -> decoded(value) end)

  defp decoded({:map_update, original, fields}) do
    replaced = Enum.map(fields, &elem(&1, 0))
    decoded_original(original, replaced) ++ decoded({:map, fields})
  end

  defp decoded({:parts, values}), do: Enum.flat_map(values, &decoded/1)
  defp decoded({:alternatives, values}), do: Enum.flat_map(values, &decoded/1)
  defp decoded(_), do: []

  defp decoded_original({:map, fields}, replaced) do
    fields = Enum.reject(fields, fn {key, _value} -> key in replaced end)
    decoded({:map, fields})
  end

  defp decoded_original({:map_update, original, fields}, replaced) do
    fields = Enum.reject(fields, fn {key, _value} -> key in replaced end)

    decoded_original(original, replaced ++ Enum.map(fields, &elem(&1, 0))) ++
      decoded({:map, fields})
  end

  defp decoded_original(original, _replaced), do: decoded(original)
end
