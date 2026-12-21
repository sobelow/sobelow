defmodule Sobelow.Parse.Variables do
  @moduledoc false

  alias Sobelow.Parse.Calls

  @operators [
    :+,
    :-,
    :!,
    :^,
    :not,
    :"~~~",
    :*,
    :/,
    :++,
    :--,
    :..,
    :<>,
    :<<<,
    :>>>,
    :~>>,
    :<<~,
    :>,
    :<,
    :>=,
    :<=,
    :==,
    :!=,
    :=~,
    :===,
    :!==,
    :&&,
    :&&&,
    :and,
    :||,
    :|||,
    :or,
    :=,
    :|
  ]

  @doc "Flatten variable labels or render a field access while retaining the finding node."
  @spec normalize_finding({Macro.t(), Macro.t()}) :: {Macro.t(), [Macro.t()] | String.t()}
  def normalize_finding({finding, opts}) when is_list(opts) do
    {finding, List.flatten(opts)}
  end

  # This handles normalizations for the case where the finding is a dot-access tuple
  def normalize_finding({finding, {:., _, [{var, _, _}, field]}}) when is_atom(field) do
    {finding, "#{atom_to_string(var)}.#{atom_to_string(field)}"}
  end

  def normalize_finding({finding, opt}) do
    {finding, [opt]}
  end

  defp atom_to_string(atom) when is_atom(atom), do: Atom.to_string(atom)

  # New checks can retain an unknown value even when legacy extraction has no
  # variable label (for example a module attribute). Never rewrite finding ASTs.
  @doc "Collect variable labels, including a fallback for unrecognized dynamic expressions."
  @spec dynamic_vars(Macro.t()) :: [Macro.t()]
  def dynamic_vars(value) do
    normalized =
      Macro.prewalk(value, fn
        # Older Macro.quoted_literal?/1 versions do not classify __MODULE__
        # as a literal. Its value is fixed at compilation on every release.
        {:__MODULE__, _, context} when is_atom(context) or context == [] ->
          :__sobelow_current_module__

        {sigil, _, [{:<<>>, _, [literal]}, []]}
        when sigil in [:sigil_s, :sigil_S, :sigil_c, :sigil_C] and is_binary(literal) ->
          literal

        {sigil, _, [{:<<>>, _, _} = contents, []]}
        when sigil in [:sigil_s, :sigil_c] ->
          contents

        {{:., _, [List, :to_charlist]}, meta, [contents]} when is_list(contents) ->
          {:<<>>, meta, contents}

        node ->
          node
      end)

    if Macro.quoted_literal?(normalized) do
      []
    else
      variables = dynamic_labels(normalized)

      case Enum.uniq(variables) do
        [] -> ["dynamic value"]
        variables -> variables
      end
    end
  end

  # Binary/iodata checks need segment values and dynamic sizes, not type labels.
  # Normalize only the input used for labels; retain original finding ASTs.
  @doc "Extract segment values and dynamic sizes from binary and iodata expressions."
  @spec binary_input_vars(Macro.t()) :: [Macro.t()]
  def binary_input_vars(value) do
    value
    |> Macro.prewalk(fn
      {:<<>>, _, parts} ->
        Enum.flat_map(parts, &binary_part_inputs/1)

      {sigil, _, [{:<<>>, _, parts}, []]}
      when sigil in [:sigil_s, :sigil_S, :sigil_c, :sigil_C] ->
        # prewalk does not revisit the replacement root. Normalize the contents
        # here too: older Elixir releases do not classify binary ASTs as literals.
        Enum.flat_map(parts, &binary_part_inputs/1)

      {sign, _, [number]} when sign in [:+, :-] and is_number(number) ->
        number

      node ->
        node
    end)
    |> dynamic_vars()
  end

  defp binary_part_inputs({:"::", _, [value, spec]}),
    do: binary_part_inputs(value) ++ binary_size_inputs(spec)

  defp binary_part_inputs({{:., _, [Kernel, :to_string]}, _, [value]}), do: [value]
  defp binary_part_inputs(value), do: [value]

  defp binary_size_inputs({:-, _, [left, right]}),
    do: binary_size_inputs(left) ++ binary_size_inputs(right)

  defp binary_size_inputs({name, _, [value]}) when name in [:size, :unit], do: [value]

  defp binary_size_inputs({type, _, context})
       when type in [
              :integer,
              :float,
              :binary,
              :bytes,
              :bitstring,
              :bits,
              :utf8,
              :utf16,
              :utf32,
              :signed,
              :unsigned,
              :big,
              :little,
              :native
            ] and (is_atom(context) or context == []),
       do: []

  defp binary_size_inputs(value), do: [value]

  defp dynamic_labels(values) when is_list(values), do: Enum.flat_map(values, &dynamic_vars/1)

  defp dynamic_labels({:{}, _, values}), do: dynamic_labels(values)
  defp dynamic_labels({:%{}, _, values}), do: dynamic_labels(values)
  defp dynamic_labels({key, value}), do: dynamic_labels([key, value])
  defp dynamic_labels(value), do: value |> parse_opts() |> List.wrap() |> List.flatten()

  @doc "Pair interpolated word sigils that produce atoms with their dynamic inputs."
  @spec atom_sigil_findings(Macro.t()) :: [{Macro.t(), [Macro.t()]}]
  def atom_sigil_findings(fun) do
    bare =
      fun
      |> Calls.get_funs_of_type(:sigil_w)
      |> Enum.filter(&Sobelow.Lexical.kernel_call?/1)

    qualified = Calls.get_aliased_funs_of_type(fun, :sigil_w, [:Kernel])

    for {_, _, [{:<<>>, _, parts} = contents, [?a]]} = call <- Enum.uniq(bare ++ qualified),
        Enum.any?(parts, &(not is_binary(&1))),
        do: {call, dynamic_vars(contents)}
  end

  @doc "Extract variable labels from a call, interpolation or capture."
  @spec extract_opts(Macro.t()) :: Macro.t()
  def extract_opts({:send_resp, _, nil}), do: []
  def extract_opts({:send_resp, _, opts}), do: parse_opts(List.last(opts))

  def extract_opts({:&, _, [i]} = cap) when is_integer(i), do: parse_opts(cap)

  def extract_opts({{:., _, _}, _, _opts} = fun) do
    parse_opts(fun)
  end

  def extract_opts({:<<>>, _, opts}) do
    opts
    |> Enum.map(&parse_string_interpolation/1)
  end

  def extract_opts({val, _, nil}), do: [val]
  def extract_opts({val, _, []}), do: [val]

  def extract_opts({_, _, opts}) when is_list(opts) do
    opts
    |> Enum.map(&parse_opts/1)
  end

  def extract_opts(opts) when is_list(opts), do: Enum.map(opts, &parse_opts/1)
  def extract_opts(_), do: []

  # Extract the tainted argument at the check's zero-based argument index.
  @doc "Extract variable labels from a single argument by its zero-based index."
  @spec extract_opts(Macro.t(), integer()) :: Macro.t()
  def extract_opts({_, _, nil}, _idx), do: []

  def extract_opts({_, _, opts}, idx) do
    parse_opts(Enum.at(opts, idx))
  end

  defp parse_opts({:@, _, _}), do: []
  defp parse_opts({key, _, nil}), do: key

  defp parse_opts({:<<>>, _, opts}) do
    Enum.map(opts, &parse_string_interpolation/1)
    |> List.flatten()
  end

  defp parse_opts({{:., _, [Access, :get]}, _, [{{:., _, [{:conn, _, nil}, :params]}, _, _}, _]}) do
    "conn.params"
  end

  # Follow chained brackets before extracting a label; otherwise the inner
  # Access.get call leaks its dot AST instead of the original input variable.
  defp parse_opts({{:., _, [Access, :get]}, _, [{{:., _, [Access, :get]}, _, _} = value | _]}),
    do: parse_opts(value)

  # A bracket receiver can be a field, remote call or anonymous call. Keep its
  # complete expression printable, including when nested in interpolation.
  defp parse_opts({{:., _, [Access, :get]}, _, [{{:., _, _}, _, _} = value | _]}),
    do: Macro.to_string(value)

  defp parse_opts({{:., _, [Access, :get]}, _, [{val, _, _} | _]}), do: val
  defp parse_opts({{:., _, [Access, :get]}, _, [value | _]}), do: parse_opts(value)

  defp parse_opts({{:., _, _}, _, [{:var!, _, [{:assigns, _, EEx.Engine}]}, var]}) do
    "@#{var}"
  end

  defp parse_opts({{:., _, [{:__aliases__, _, module}, _func]}, _, _}) do
    # A receiver such as __MODULE__.Nested has an expression among the
    # alias segments. Keep the value dynamic without expanding that expression.
    if Enum.all?(module, &is_atom/1), do: Module.concat(module), else: :dynamic_module
  end

  # This is what an accessor func looks like, eg conn.params
  defp parse_opts({{:., _, [{val, _, nil}, _]}, _, _}), do: val
  defp parse_opts({:., _, [{val, _, nil}, _]}), do: val

  defp parse_opts({{:., _, opts}, _, _} = _fun) do
    parse_opts(opts)
  end

  defp parse_opts({:&, _, [i]} = cap) when is_integer(i), do: Macro.to_string(cap)

  defp parse_opts({fun, _, opts}) when fun in @operators do
    Enum.map(opts, &parse_opts/1)
  end

  defp parse_opts({:sigil_s, _, [{:<<>>, _, _} = contents, _modifiers]}),
    do: parse_opts(contents)

  # Other sigils aren't ordinary function calls.
  defp parse_opts({fun, _, _}) when fun in [:sigil_s, :sigil_e], do: []
  defp parse_opts({fun, _, opts}) when is_list(opts), do: fun
  defp parse_opts(opts) when is_tuple(opts), do: parse_opts(Tuple.to_list(opts))
  defp parse_opts(opts) when is_list(opts), do: Enum.map(opts, &parse_opts/1)
  defp parse_opts(_), do: []

  @doc "Return parameter names and the function name and line, unwrapping guards."
  @spec get_fun_declaration(Macro.t()) :: {[atom()], Sobelow.Finding.declaration()}
  def get_fun_declaration(ast) do
    Sobelow.FunctionAnalysis.fetch(ast, :declaration, fn -> do_get_fun_declaration(ast) end)
  end

  defp do_get_fun_declaration({_, _, fun_opts}) do
    [definition | _] = fun_opts

    declaration =
      case definition do
        {:when, _, [opts | _]} -> opts
        opts -> opts
      end

    params = get_params(declaration)
    {fun_name, _, _} = declaration

    {params, {fun_name, get_fun_line(declaration)}}
  end

  defp do_get_fun_declaration(_) do
    {[], {"", ""}}
  end

  ## Get function parameters.
  defp get_params({_, _, params}) when is_list(params) do
    Enum.flat_map(params, &get_params/1)
  end

  defp get_params({_, params}) when is_tuple(params) do
    get_params(params)
  end

  defp get_params({var, _, nil}), do: [var]
  defp get_params(_), do: []

  @doc "Find the values supplied by pipelines to a given call."
  @spec get_pipe_val(Macro.t(), Macro.t()) :: [Macro.t()]
  def get_pipe_val(ast, pipe_fun) do
    Sobelow.FunctionAnalysis.fetch(ast, {:pipe_value, pipe_fun}, fn ->
      {_, acc} = Macro.prewalk(ast, [], &get_pipe_val(&1, &2, pipe_fun))
      acc
    end)
  end

  @doc "Collect inputs to a matched pipe target during traversal."
  @spec get_pipe_val(Macro.t(), [Macro.t()], Macro.t()) :: {Macro.t(), [Macro.t()]}
  def get_pipe_val({:|>, _, [{:|>, _, opts}, pipefun]}, acc, pipefun) do
    key = extract_opts(List.last(opts))
    {[], [key | acc]}
  end

  def get_pipe_val({:|>, _, [opts, pipefun]}, acc, pipefun) do
    key = extract_opts(opts)
    {[], [key | acc]}
  end

  def get_pipe_val({:|>, _, [{fun, _, funopts} = opts, maybe_pipe]} = ast, acc, pipe)
      when fun not in [:|>] do
    {_, match_pipe} = Macro.prewalk(maybe_pipe, [], &get_match(&1, &2, pipe))
    {_, match_opts} = Macro.prewalk(opts, [], &get_match(&1, &2, pipe))

    cond do
      !Enum.empty?(match_pipe) ->
        {maybe_pipe, acc}

      !Enum.empty?(match_opts) ->
        key = extract_opts(funopts)
        {[], [key | acc]}

      true ->
        {ast, acc}
    end
  end

  def get_pipe_val(ast, acc, _pipe), do: {ast, acc}

  defp get_match(match, acc, match), do: {[], [match | acc]}
  defp get_match(ast, acc, _), do: {ast, acc}

  defp parse_string_interpolation({key, _, nil}), do: key

  defp parse_string_interpolation({:"::", _, opts}) do
    parse_string_interpolation(opts)
  end

  defp parse_string_interpolation([{{:., _, [Kernel, :to_string]}, _, vars}, _]) do
    Enum.map(vars, &parse_opts/1)
  end

  defp parse_string_interpolation({{:., _, [Kernel, :to_string]}, _, opts}) do
    Enum.map(opts, &parse_opts/1)
  end

  defp parse_string_interpolation({:<<>>, _, opts}) do
    opts
    |> Enum.map(&parse_string_interpolation/1)
  end

  defp parse_string_interpolation(_) do
    []
  end

  @doc "Read the recorded line number or zero when the metadata omits it."
  @spec get_fun_line(Macro.t()) :: non_neg_integer()
  def get_fun_line({_, meta, _}) when is_list(meta) do
    Keyword.get(meta, :line, 0)
  end

  @doc "Read the recorded column number or zero when the metadata omits it."
  @spec get_fun_column(Macro.t()) :: non_neg_integer()
  def get_fun_column({_, meta, _}) when is_list(meta) do
    Keyword.get(meta, :column, 0)
  end
end
