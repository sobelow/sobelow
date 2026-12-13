defmodule Sobelow.Parse.Flow.Value do
  @moduledoc false

  # An alternative stores a shape tag at [] and individual fields at key paths.
  # Flat paths bound copying on code such as x = {x, x}. Keep branch alternatives
  # separate so a tag from one tuple cannot select the payload of another.
  alias Sobelow.Parse.Flow.Limits
  @variants Limits.bound(:variants)
  @fields Limits.bound(:fields)
  @depth Limits.bound(:field_depth)
  @steps Limits.bound(:steps)
  def unknown, do: tag(:unknown)
  def input, do: [%{[] => {:input, []}}]
  def input(site), do: tag({:input, [{:input_site, site, []}]})
  def literal(value), do: [%{[] => {:literal, value}}]
  def tag(shape), do: [%{[] => shape}]

  def union(values), do: values |> Enum.concat() |> Enum.uniq() |> bounded()

  defp bounded(values) when length(values) > @variants do
    Limits.reached(:variants)
    # A dropped branch cannot prove that the remaining values are fixed.
    # Keep an observed input even when it came after the literal branches.
    {inputs, others} = Enum.split_with(values, &match?(%{[] => {:input, _}}, &1))
    Enum.take(inputs ++ others, @variants - 1) ++ unknown()
  end

  defp bounded(values), do: values

  def aggregate(tag, entries) do
    Enum.reduce(entries, tag(tag), fn {key, value}, acc -> put(acc, key, value) end)
  end

  def put(values, key, replacements) do
    replacements = choices(values, replacements)

    for container <- values, replacement <- replacements do
      base =
        for {path, entry} <- container, not match?([^key | _], path), into: %{}, do: {path, entry}

      if map_size(base) + map_size(replacement) > @fields do
        Limits.reached(:fields)
        %{[] => :unknown}
      else
        Enum.reduce(replacement, base, fn {path, entry}, fields ->
          if length(path) < @depth do
            Map.put(fields, [key | path], entry)
          else
            Limits.reached(:field_depth)
            fields
          end
        end)
      end
    end
    |> Enum.uniq()
    |> bounded()
  end

  # A product of independent scalar fields can exceed the branch budget
  # after just four defaults. Store the new field's alternatives together.
  # Never merge distinct containers from a case, or a tag in one branch
  # could select the payload of a different branch.
  defp choices(values, replacements)
       when length(values) * length(replacements) > @variants and
              length(replacements) <= @variants do
    if Enum.all?(replacements, &scalar?/1) do
      tag({:choices, Enum.map(replacements, &Map.fetch!(&1, []))})
    else
      replacements
    end
  end

  defp choices(_, replacements), do: replacements

  defp scalar?(%{[] => tag} = shape) when map_size(shape) == 1,
    do: tag == :unknown or match?({:literal, _}, tag) or match?({:input, _}, tag)

  defp scalar?(_), do: false

  def field(values, key) do
    Enum.flat_map(values, fn shape ->
      fields = for {[^key | rest], v} <- shape, into: %{}, do: {rest, v}

      case {map_size(fields), Map.get(shape, [])} do
        {0, {:input, trail}} -> tag({:input, select_param(trail, key)})
        {0, _} -> unknown()
        _ -> expand(fields)
      end
    end)
    |> Enum.uniq()
    |> bounded()
  end

  defp expand(%{[] => {:choices, alternatives}}), do: Enum.map(alternatives, &%{[] => &1})
  defp expand(fields), do: [fields]

  def step(values, location) do
    Enum.map(values, fn shape ->
      Map.new(shape, fn {key, tag} -> {key, advance(tag, location)} end)
    end)
  end

  defp advance({:choices, alternatives}, location),
    do: {:choices, Enum.map(alternatives, &advance(&1, location))}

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

  def map_call(:put, [map, [%{[] => {:literal, key}}], value]),
    do: put(Enum.filter(map, &possible_map?/1), key, value)

  def map_call(:get, [map, key]), do: map_call(:get, [map, key, literal(nil)])

  def map_call(:get, [map, [%{[] => {:literal, key}}], default]) do
    for shape <- map, possible_map?(shape) do
      case {Map.has_key?(shape, [key]), Map.get(shape, [])} do
        {true, _} -> field([shape], key)
        {false, :map} -> default
        _ -> union([field([shape], key), default])
      end
    end
    |> union()
  end

  # A known missing field in a closed map raises. It has no normal return
  # path. Keep the other alternatives and never mix their sibling fields.
  def map_call(:fetch!, [map, [%{[] => {:literal, key}}]]) do
    for shape <- map,
        possible_map?(shape),
        Map.has_key?(shape, [key]) or Map.get(shape, []) != :map do
      field([shape], key)
    end
    |> union()
  end

  def map_call(:fetch, [map, [%{[] => {:literal, key}}]]) do
    for shape <- map, possible_map?(shape) do
      ok = aggregate({:tuple, 2}, [{0, literal(:ok)}, {1, field([shape], key)}])

      cond do
        Map.has_key?(shape, [key]) -> ok
        Map.get(shape, []) == :map -> literal(:error)
        true -> union([ok, literal(:error)])
      end
    end
    |> union()
  end

  def map_call(_, _), do: unknown()

  defp possible_map?(%{[] => {:input, _}}), do: true
  defp possible_map?(shape), do: Map.get(shape, []) in [:map, :open_map, :socket, :unknown]

  def text(values) do
    case Enum.flat_map(values, &trails/1) do
      [] -> unknown()
      trails -> bounded(for trail <- Enum.uniq(trails), do: %{[] => {:input, trail}})
    end
  end

  def known?(shape, pattern) when is_atom(pattern) or is_number(pattern) or is_binary(pattern) do
    case Map.get(shape, []) do
      {:literal, value} -> if value === pattern, do: :yes, else: :no
      tag when tag in [nil, :unknown] -> :maybe
      {:input, _} -> :maybe
      _ -> :no
    end
  end

  def known?(_, {name, _, nil}) when is_atom(name), do: :yes

  def known?(shape, {:=, _, [left, right]}) do
    case {known?(shape, left), known?(shape, right)} do
      {:yes, :yes} -> :yes
      {:no, _} -> :no
      {_, :no} -> :no
      _ -> :maybe
    end
  end

  def known?(shape, {a, b}), do: known?(shape, {:{}, [], [a, b]})

  def known?(shape, {:{}, _, parts}) when is_list(parts) do
    match_fields(
      shape,
      {:tuple, length(parts)},
      parts |> Enum.with_index() |> Enum.map(fn {p, i} -> {i, p} end)
    )
  end

  def known?(shape, {:%{}, _, entries}) do
    if Enum.all?(entries, &literal_entry?/1), do: match_fields(shape, :map, entries), else: :maybe
  end

  def known?(_, _), do: :maybe

  def literal_entry?({key, _}), do: is_atom(key) or is_binary(key) or is_number(key)
  def literal_entry?(_), do: false

  defp match_field(shape, key, pattern) do
    case field([shape], key) |> Enum.map(&known?(&1, pattern)) |> Enum.uniq() do
      [answer] -> answer
      _ -> :maybe
    end
  end

  defp match_fields(shape, tag, entries) do
    case Map.get(shape, []) do
      actual when actual == tag or (actual == :open_map and tag == :map) ->
        results =
          Enum.map(entries, fn {key, pattern} ->
            cond do
              Map.has_key?(shape, [key]) -> match_field(shape, key, pattern)
              actual == :open_map -> :maybe
              true -> :no
            end
          end)

        cond do
          :no in results -> :no
          :maybe in results -> :maybe
          true -> :yes
        end

      {:literal, _} ->
        :no

      {:tuple, _} ->
        :no

      actual when actual in [:map, :open_map] ->
        :no

      _ ->
        :maybe
    end
  end
end
