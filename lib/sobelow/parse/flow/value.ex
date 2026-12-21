defmodule Sobelow.Parse.Flow.Value do
  @moduledoc false

  # An alternative stores a shape tag at [] and individual fields at key paths.
  # Flat paths bound copying on code such as x = {x, x}. Keep branch alternatives
  # separate so a tag from one tuple cannot select the payload of another.
  alias Sobelow.Parse.Flow.{Bounds, Choices, Limits}

  @type key :: atom() | String.t() | number()
  @type step ::
          Sobelow.Finding.location()
          | {:input_site, Sobelow.Finding.location(), [key()]}
          | {:kept, Sobelow.Finding.location()}
          | {:kept, Sobelow.Finding.location(), key()}
  @type tag ::
          :unknown
          | :absent
          | :map
          | :open_map
          | :socket
          | {:tuple, non_neg_integer()}
          | {:literal, Macro.t()}
          | {:input | :open_map, [step()]}
          | {:optional, tag()}
          | Choices.t()
  @type shape :: %{optional([key()]) => tag()}
  @type t :: [shape()]

  @variants Bounds.fetch!(:variants)
  @fields Bounds.fetch!(:fields)
  @depth Bounds.fetch!(:field_depth)
  @steps Bounds.fetch!(:steps)

  @doc "Represent an expression whose value cannot be inferred."
  @spec unknown() :: t()
  def unknown, do: tag(:unknown)

  @doc "Start a request input without a recorded location."
  @spec input() :: t()
  def input, do: [%{[] => {:input, []}}]

  @doc "Start an input path that can record subsequent field selections at its source."
  @spec input(Sobelow.Finding.location()) :: t()
  def input(site), do: tag({:input, [{:input_site, site, []}]})

  @doc "Preserve the exact value of a known literal."
  @spec literal(Macro.t()) :: t()
  def literal(value), do: [%{[] => {:literal, value}}]

  @doc "Create one alternative with the given root tag."
  @spec tag(tag()) :: t()
  def tag(shape), do: [%{[] => shape}]

  @doc "Combine alternatives, compacting and bounding the result for the given operation."
  @spec union([t()], atom()) :: t()
  def union(values, operation \\ :union), do: values |> Enum.concat() |> bounded(operation)

  defp bounded([], _), do: []
  defp bounded([%{[] => tag}] = values, _) when not is_struct(tag, Choices), do: values

  defp bounded(values, operation) do
    rows = values |> Choices.expand() |> Enum.uniq()

    if length(rows) > @variants do
      case Choices.compact(rows) do
        compact when length(compact) <= @variants -> compact
        _ -> truncate(rows, operation)
      end
    else
      rows
    end
  end

  defp truncate(values, operation) do
    Limits.variants(operation, length(values))
    # A dropped branch cannot prove that the remaining values are fixed.
    # Keep an observed input even when it came after the literal branches.
    {inputs, others} = Enum.split_with(values, &match?(%{[] => {:input, _}}, &1))
    Enum.take(inputs ++ others, @variants - 1) ++ unknown()
  end

  @doc "Build a structured value from its root tag and keyed fields."
  @spec aggregate(tag(), [{key(), t()}]) :: t()
  def aggregate(tag, entries) do
    Enum.reduce(entries, tag(tag), fn {key, value}, acc -> put(acc, key, value) end)
  end

  @doc "Replace a field and its descendants in each possible container."
  @spec put(t(), key(), t()) :: t()
  def put([], _, _), do: []
  def put(_, _, []), do: []

  def put([%{[] => tag} = shape], key, replacements) when not is_struct(tag, Choices),
    do: [replace(shape, key, Choices.field(replacements))]

  def put(values, key, replacements) do
    replacement = Choices.field(replacements)

    values
    |> Choices.expand()
    |> Enum.map(&replace(&1, key, replacement))
    |> bounded(:put)
  end

  defp replace(container, key, replacement) do
    base =
      if Map.has_key?(container, [key]) do
        for {path, entry} <- container, not match?([^key | _], path), into: %{}, do: {path, entry}
      else
        container
      end

    replacement
    |> Enum.reduce(base, fn {path, entry}, fields ->
      if length(path) + Choices.depth(entry) < @depth do
        # A truncated descendant may have marked this parent first.
        Map.put_new(fields, [key | path], entry)
      else
        Limits.reached(:field_depth)
        # Losing a field must not turn an optional key into a definite
        # absence, or make a dropped key fall back to the original input.
        Map.put(fields, Enum.take([key | path], @depth), :unknown)
      end
    end)
    |> Choices.check()
  end

  @doc "Project a field from the alternatives and refine input paths with its key."
  @spec field(t(), key()) :: t()
  def field([%{[] => tag} = shape], key) when not is_struct(tag, Choices),
    do: bounded([project(shape, key)], :field)

  def field(values, key) do
    values |> Choices.expand() |> Enum.map(&project(&1, key)) |> bounded(:field)
  end

  defp project(%{[] => {kind, trail}} = shape, key)
       when kind in [:input, :open_map] and not is_map_key(shape, [key]),
       do: %{[] => {:input, select_param(trail, key)}}

  defp project(shape, key) when not is_map_key(shape, [key]), do: %{[] => :unknown}

  defp project(shape, key) do
    case Map.fetch!(shape, [key]) do
      {:optional, tag} -> %{[] => tag}
      :absent -> %{[] => :unknown}
      _ -> for {[^key | rest], v} <- shape, into: %{}, do: {rest, v}
    end
  end

  @doc "Add an evidence step to each tracked input within the path length bound."
  @spec step(t(), step()) :: t()
  def step(values, location) do
    Enum.map(values, fn shape ->
      Map.new(shape, fn {key, tag} -> {key, advance(tag, location)} end)
    end)
  end

  defp advance(%Choices{} = choices, location), do: Choices.step(choices, &step(&1, location))
  defp advance({:optional, tag}, location), do: {:optional, advance(tag, location)}

  defp advance({kind, trail}, location)
       when kind in [:input, :open_map] and length(trail) < @steps,
       do: {kind, [location | trail]}

  defp advance({kind, _}, _) when kind in [:input, :open_map] do
    Limits.reached(:steps)
    if kind == :open_map, do: :open_map, else: :unknown
  end

  defp advance(tag, _), do: tag

  # The first URL selection can happen in a callback pattern, a later
  # field access, or a helper. Refine the original site instead of adding
  # a synthetic location or changing the finding's AST.
  defp select_param(trail, key) do
    Enum.map(trail, fn
      {:kept, site} ->
        {:kept, site, key}

      {:input_site, site, path} when length(path) < @depth ->
        {:input_site, site, [key | path]}

      {:input_site, _, _} = step ->
        Limits.reached(:field_depth)
        step

      step ->
        step
    end)
  end

  @doc "Return input trails with field selections rendered at their source locations."
  @spec trails(t()) :: [[Sobelow.Finding.location()]]
  def trails(values),
    do: for(%{[] => {:input, trail}} <- values, do: Enum.map(trail, &location/1))

  defp location({:input_site, {file, line, column, text}, fields}) do
    path = fields |> Enum.reverse() |> Enum.map_join(&"[#{inspect(&1, printable_limit: 64)}]")
    {file, line, column, text <> path}
  end

  defp location({:kept, {file, line, column, text}, key}),
    do: {file, line, column, text <> " " <> inspect(key, printable_limit: 64)}

  defp location(site), do: site

  @doc "Model selection or removal of literal keys, preserving retained subtrees and evidence."
  @spec filter_fields(t(), :take | :drop, Macro.t(), Sobelow.Finding.location()) :: t()
  def filter_fields(maps, operation, keys, site) do
    case key_set(keys, %{}) do
      :unknown ->
        unknown()

      selected ->
        for shape <- Choices.expand(maps), possible_map?(shape) do
          filter_shape(shape, operation, selected, site)
        end
        |> bounded(operation)
    end
  end

  defp key_set([], set), do: set

  defp key_set([key | keys], set)
       when is_atom(key) or is_binary(key) or is_number(key) do
    set = Map.put(set, key, true)

    if map_size(set) >= @fields do
      Limits.reached(:fields)
      :unknown
    else
      key_set(keys, set)
    end
  end

  defp key_set(_, _), do: :unknown

  # Copy whole subtrees within each alternative. An overwritten field has
  # its own value, even when the original map came from the request.
  defp filter_shape(shape, operation, keys, site) do
    fields =
      for {[key | _] = path, tag} <- shape,
          Map.has_key?(keys, key) == (operation == :take),
          into: %{[] => :map},
          do: {path, advance(tag, {:kept, site, key})}

    case {Map.get(shape, []), operation} do
      {:map, _} -> fields
      {_, :take} -> take_fields(shape, keys, fields, site)
      {tag, :drop} -> drop_fields(tag, keys, fields, site)
    end
  end

  # take closes the map but cannot establish that a selected request key
  # exists. Keep one optional field per key instead of all possible subsets.
  defp take_fields(shape, keys, fields, site) do
    Enum.reduce(keys, fields, fn {key, _}, acc ->
      Map.put_new_lazy(acc, [key], fn ->
        %{[] => tag} = project(shape, key)
        {:optional, advance(tag, {:kept, site, key})}
      end)
    end)
    |> Choices.check()
  end

  # drop leaves the rest of the request open. Only a later lookup can
  # name the retained field. Mask excluded keys until an explicit write.
  defp drop_fields(tag, keys, fields, site) do
    root =
      case tag do
        {kind, trail} when kind in [:input, :open_map] ->
          advance({:open_map, trail}, {:kept, site})

        _ ->
          :open_map
      end

    Enum.reduce(keys, Map.put(fields, [], root), fn {key, _}, acc ->
      Map.put(acc, [key], :absent)
    end)
    |> Choices.check()
  end

  defp presence(shape, key) do
    case Map.fetch(shape, [key]) do
      {:ok, :absent} -> :absent
      {:ok, {:optional, _}} -> :maybe
      {:ok, _} -> :present
      :error -> missing(Map.get(shape, []))
    end
  end

  defp missing(:map), do: :absent
  defp missing({:tuple, _}), do: :absent
  defp missing(_), do: :maybe

  @doc "Evaluate a supported map operation or return an unknown value."
  @spec map_call(atom(), [t()]) :: t()
  def map_call(:put, [map, [%{[] => {:literal, key}}], value]),
    do: put(Enum.filter(Choices.expand(map), &possible_map?/1), key, value)

  def map_call(:get, [map, key]), do: map_call(:get, [map, key, literal(nil)])

  def map_call(:get, [map, [%{[] => {:literal, key}}], default]) do
    for shape <- Choices.expand(map), possible_map?(shape) do
      case presence(shape, key) do
        :present -> field([shape], key)
        :absent -> default
        :maybe -> union([field([shape], key), default], :field)
      end
    end
    |> union(:field)
  end

  # A known missing field in a closed map raises. It has no normal return
  # path. Keep the other alternatives and never mix their sibling fields.
  def map_call(:fetch!, [map, [%{[] => {:literal, key}}]]) do
    for shape <- Choices.expand(map),
        possible_map?(shape),
        presence(shape, key) != :absent do
      field([shape], key)
    end
    |> union(:field)
  end

  def map_call(:fetch, [map, [%{[] => {:literal, key}}]]) do
    for shape <- Choices.expand(map), possible_map?(shape) do
      ok = aggregate({:tuple, 2}, [{0, literal(:ok)}, {1, field([shape], key)}])

      case presence(shape, key) do
        :present -> ok
        :absent -> literal(:error)
        :maybe -> union([ok, literal(:error)])
      end
    end
    |> union(:field)
  end

  def map_call(_, _), do: unknown()

  defp possible_map?(%{[] => {kind, _}}) when kind in [:input, :open_map], do: true
  defp possible_map?(shape), do: Map.get(shape, []) in [:map, :open_map, :socket, :unknown]

  @doc "Carry input paths from parts of a string into its combined value."
  @spec text([t()]) :: t()
  def text(values) do
    case Enum.flat_map(values, &trails/1) do
      [] -> unknown()
      trails -> bounded(for(trail <- trails, do: %{[] => {:input, trail}}), :text)
    end
  end

  @doc false
  @spec known?(shape(), Macro.t()) :: :yes | :no | :maybe
  def known?(shape, pattern) do
    case split([shape], pattern) do
      {[], _} -> :no
      {_, []} -> :yes
      _ -> :maybe
    end
  end

  # Each arm receives only its matching rows. Unknown conditions can leave
  # a row on both sides, including when a guard might reject the pattern.
  @doc "Partition alternatives into possible pattern matches and possible remainders."
  @spec split(t(), Macro.t()) :: {t(), t()}
  def split([], _), do: {[], []}
  def split(values, {:when, _, [_, false]}), do: {[], values}
  def split(values, {:when, _, [pattern, true]}), do: split(values, pattern)

  def split(values, {:when, _, [pattern | _]}) do
    {matches, _} = split(values, pattern)
    {matches, values}
  end

  def split(values, {:=, _, [left, right]}) do
    {matched, rest} = split(values, left)
    {accepted, rejected} = split(matched, right)
    {accepted, union([rest, rejected], :pattern)}
  end

  def split(values, {name, _, nil}) when is_atom(name), do: {values, []}

  def split([%{[] => tag} = shape], pattern) when not is_struct(tag, Choices),
    do: partition(shape, pattern)

  def split(values, pattern) do
    {matches, rest} =
      values |> Choices.expand() |> Enum.map(&partition(&1, pattern)) |> Enum.unzip()

    {union(matches, :pattern), union(rest, :pattern)}
  end

  defp partition(shape, pattern)
       when is_atom(pattern) or is_number(pattern) or is_binary(pattern) do
    case Map.get(shape, []) do
      {:literal, value} when value === pattern -> {[shape], []}
      tag when tag in [nil, :unknown] -> {[shape], [shape]}
      {:input, _} -> {[shape], [shape]}
      _ -> {[], [shape]}
    end
  end

  defp partition(shape, {a, b}), do: partition(shape, {:{}, [], [a, b]})

  defp partition(shape, {:{}, _, parts}) when is_list(parts) do
    entries = parts |> Enum.with_index() |> Enum.map(fn {p, i} -> {i, p} end)
    match_fields(shape, {:tuple, length(parts)}, entries)
  end

  defp partition(shape, {:%{}, _, entries}) do
    if Enum.all?(entries, &literal_entry?/1),
      do: match_fields(shape, :map, entries),
      else: {[shape], [shape]}
  end

  defp partition(shape, _), do: {[shape], [shape]}

  @doc "Recognize a map entry with a literal key supported by the evaluator."
  @spec literal_entry?(Macro.t()) :: boolean()
  def literal_entry?({key, _}), do: is_atom(key) or is_binary(key) or is_number(key)
  def literal_entry?(_), do: false

  defp match_fields(shape, tag, entries) do
    case Map.get(shape, []) do
      ^tag -> match_entries(shape, entries)
      :open_map when tag == :map -> match_entries(shape, entries)
      {:open_map, _} when tag == :map -> match_entries(shape, entries)
      {:input, _} -> {[shape], [shape]}
      value when value in [:unknown, :socket, nil] -> {[shape], [shape]}
      _ -> {[], [shape]}
    end
  end

  # Refine only the fields tested by the pattern. On failure keep the
  # matching prefix and the first rejected field together for the next arm.
  # Untested siblings never need to be expanded into a product.
  defp match_entries(shape, entries) do
    Enum.reduce_while(entries, {[shape], []}, fn {key, pattern}, {[row], rest} ->
      case presence(row, key) do
        :absent ->
          {:halt, {[], [shape]}}

        :present ->
          narrow(shape, row, key, pattern, rest)

        :maybe ->
          optional(shape, row, key, pattern, rest)
      end
    end)
  end

  # A successful pattern proves membership. The next clause must also
  # consider the row where the key was absent, even for a wildcard match.
  defp optional(shape, row, key, pattern, rest) do
    present = replace(row, key, project(row, key))

    absent =
      if Map.get(row, []) == :map,
        do: Map.delete(row, [key]),
        else: replace(row, key, %{[] => :absent})

    narrow(shape, present, key, pattern, union([rest, [absent]], :pattern))
  end

  defp narrow(_, row, _, {name, _, nil}, rest) when is_atom(name), do: {:cont, {[row], rest}}

  defp narrow(shape, row, key, pattern, rest) do
    choices = field([row], key)

    case split(choices, pattern) do
      {[], _} ->
        {:halt, {[], [shape]}}

      {_, []} ->
        {:cont, {[row], rest}}

      {accepted, rejected} ->
        matched = replace(row, key, Choices.field(accepted))

        remaining =
          if choices == rejected or rest == [shape] do
            [shape]
          else
            union([rest, [replace(row, key, Choices.field(rejected))]], :pattern)
          end

        {:cont, {[matched], remaining}}
    end
  end
end
