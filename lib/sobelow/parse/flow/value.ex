defmodule Sobelow.Parse.Flow.Value do
  @moduledoc false

  # An alternative stores a shape tag at [] and individual fields at key paths.
  # Flat paths bound copying on code such as x = {x, x}. Keep branch alternatives
  # separate so a tag from one tuple cannot select the payload of another.
  alias Sobelow.Parse.Flow.{Choices, Limits}
  @variants Limits.bound(:variants)
  @fields Limits.bound(:fields)
  @depth Limits.bound(:field_depth)
  @steps Limits.bound(:steps)
  def unknown, do: tag(:unknown)
  def input, do: [%{[] => {:input, []}}]
  def input(site), do: tag({:input, [{:input_site, site, []}]})
  def literal(value), do: [%{[] => {:literal, value}}]
  def tag(shape), do: [%{[] => shape}]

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

  def aggregate(tag, entries) do
    Enum.reduce(entries, tag(tag), fn {key, value}, acc -> put(acc, key, value) end)
  end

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
        Map.put(fields, [key | path], entry)
      else
        Limits.reached(:field_depth)
        fields
      end
    end)
    |> Choices.check()
  end

  def field([%{[] => tag} = shape], key) when not is_struct(tag, Choices),
    do: bounded([project(shape, key)], :field)

  def field(values, key) do
    values |> Choices.expand() |> Enum.map(&project(&1, key)) |> bounded(:field)
  end

  defp project(%{[] => {:input, trail}} = shape, key) when not is_map_key(shape, [key]),
    do: %{[] => {:input, select_param(trail, key)}}

  defp project(shape, key) when not is_map_key(shape, [key]), do: %{[] => :unknown}

  defp project(shape, key) do
    case Map.fetch!(shape, [key]) do
      {:optional, tag} -> %{[] => tag}
      _ -> for {[^key | rest], v} <- shape, into: %{}, do: {rest, v}
    end
  end

  def step(values, location) do
    Enum.map(values, fn shape ->
      Map.new(shape, fn {key, tag} -> {key, advance(tag, location)} end)
    end)
  end

  defp advance(%Choices{} = choices, location), do: Choices.step(choices, &step(&1, location))
  defp advance({:optional, tag}, location), do: {:optional, advance(tag, location)}

  defp advance({:input, trail}, location) when length(trail) < @steps,
    do: {:input, [location | trail]}

  defp advance({:input, _}, _) do
    Limits.reached(:steps)
    :unknown
  end

  defp advance(tag, _), do: tag

  # The first URL selection can happen in a callback pattern, a later
  # field access, or a helper. Refine the original site instead of adding
  # a synthetic location or changing the finding's AST.
  defp select_param(trail, key) do
    Enum.map(trail, fn
      {:input_site, site, path} when length(path) < @depth ->
        {:input_site, site, [key | path]}

      {:input_site, _, _} = step ->
        Limits.reached(:field_depth)
        step

      step ->
        step
    end)
  end

  def trails(values),
    do: for(%{[] => {:input, trail}} <- values, do: Enum.map(trail, &location/1))

  defp location({:input_site, {file, line, column, text}, fields}) do
    path = fields |> Enum.reverse() |> Enum.map_join(&"[#{inspect(&1, printable_limit: 64)}]")
    {file, line, column, text <> path}
  end

  defp location(site), do: site

  # A literal key list closes the result, even for a request with unknown
  # keys. A selected key on that request can still be absent. Store that
  # uncertainty per field, without enumerating all subsets of the keys.
  def take(maps, keys, site) do
    case key_sites(keys, site, %{}) do
      :unknown ->
        unknown()

      sites ->
        for shape <- Choices.expand(maps), possible_map?(shape) do
          take_fields(shape, sites)
        end
        |> bounded(:take)
    end
  end

  defp key_sites([], _, sites), do: sites

  defp key_sites([key | keys], {file, line, column, text} = site, sites)
       when is_atom(key) or is_binary(key) or is_number(key) do
    cond do
      Map.has_key?(sites, key) ->
        key_sites(keys, site, sites)

      map_size(sites) + 1 >= @fields ->
        Limits.reached(:fields)
        :unknown

      true ->
        step = {file, line, column, text <> " " <> inspect(key, printable_limit: 64)}
        key_sites(keys, site, Map.put(sites, key, step))
    end
  end

  defp key_sites(_, _, _), do: :unknown

  defp take_fields(shape, sites) do
    fields =
      for {[key | _] = path, tag} <- shape,
          {:ok, step} <- [Map.fetch(sites, key)],
          into: %{[] => :map},
          do: {path, advance(tag, step)}

    if shape[[]] == :map do
      fields
    else
      Enum.reduce(sites, fields, fn {key, step}, acc ->
        Map.put_new_lazy(acc, [key], fn ->
          %{[] => tag} = project(shape, key)
          {:optional, advance(tag, step)}
        end)
      end)
      |> Choices.check()
    end
  end

  defp presence(shape, key) do
    case Map.fetch(shape, [key]) do
      {:ok, {:optional, _}} -> :maybe
      {:ok, _} -> :present
      :error -> if shape[[]] == :map, do: :absent, else: :maybe
    end
  end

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

  defp possible_map?(%{[] => {:input, _}}), do: true
  defp possible_map?(shape), do: Map.get(shape, []) in [:map, :open_map, :socket, :unknown]

  def text(values) do
    case Enum.flat_map(values, &trails/1) do
      [] -> unknown()
      trails -> bounded(for(trail <- trails, do: %{[] => {:input, trail}}), :text)
    end
  end

  @doc false
  def known?(shape, pattern) do
    case split([shape], pattern) do
      {[], _} -> :no
      {_, []} -> :yes
      _ -> :maybe
    end
  end

  # Each arm receives only its matching rows. Unknown conditions can leave
  # a row on both sides, including when a guard might reject the pattern.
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

  def literal_entry?({key, _}), do: is_atom(key) or is_binary(key) or is_number(key)
  def literal_entry?(_), do: false

  defp match_fields(shape, tag, entries) do
    case Map.get(shape, []) do
      actual when actual == tag or (actual == :open_map and tag == :map) ->
        match_entries(shape, entries, actual == :open_map)

      {:literal, _} ->
        {[], [shape]}

      {:tuple, _} ->
        {[], [shape]}

      actual when actual in [:map, :open_map] ->
        {[], [shape]}

      _ ->
        {[shape], [shape]}
    end
  end

  # Refine only the fields tested by the pattern. On failure keep the
  # matching prefix and the first rejected field together for the next arm.
  # Untested siblings never need to be expanded into a product.
  defp match_entries(shape, entries, open?) do
    Enum.reduce_while(entries, {[shape], []}, fn {key, pattern}, {[row], rest} ->
      case Map.fetch(row, [key]) do
        {:ok, {:optional, tag}} ->
          absent = Map.delete(row, [key])
          rest = union([rest, [absent]], :pattern)
          narrow(shape, Map.put(row, [key], tag), key, pattern, rest)

        {:ok, _} ->
          narrow(shape, row, key, pattern, rest)

        :error when open? ->
          {:cont, {[row], [shape]}}

        :error ->
          {:halt, {[], [shape]}}
      end
    end)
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
