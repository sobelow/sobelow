defmodule Sobelow.PropagationMapTest do
  use ExUnit.Case, async: true

  alias Sobelow.Parse.Propagation

  test "the literal :unknown_key stays separate from dynamic fields across updates" do
    ast =
      Code.string_to_quoted!("""
      defmodule Fields do
        def select(value) do
          fields = %{unknown_key: value, other: :fixed}
          updated = %{fields | unknown_key: :changed}
          {fields.unknown_key, fields.other, updated.unknown_key}
        end

        def dynamic(key, value) do
          fields = %{key => value, unknown_key: :old}
          updated = %{fields | unknown_key: :changed}
          updated.unknown_key
        end
      end
      """)

    project = Propagation.index([{ast, "fields.ex"}])
    label = {:source, :payload}

    assert [{:tuple, [^label, :fixed, :changed]}] =
             Propagation.run(project, {[:Fields], :select, 1}, [label]).returns

    assert [:changed, {:unknown, [nil, ^label]}] =
             Propagation.run(project, {[:Fields], :dynamic, 2}, [nil, label]).returns
  end

  test "field alternatives retain nil, while overflowing branches retain repeated choices" do
    ast =
      Code.string_to_quoted!("""
      defmodule Fields do
        def select(fields), do: fields.item
        def choose(fields, fallback), do: if(enabled?(), do: fields.item, else: fallback)
      end
      """)

    project = Propagation.index([{ast, "fields.ex"}])
    values = [nil | Enum.to_list(1..11)] ++ [{:source, :late}]
    fields = {:choices, Enum.map(values ++ [nil], &{:map, [item: &1]})}
    selected = Propagation.run(project, {[:Fields], :select, 1}, [fields])
    assert selected.returns == values
    assert selected.truncated == MapSet.new()

    combined = Propagation.run(project, {[:Fields], :choose, 2}, [fields, nil])
    assert [{:unknown, all}] = combined.returns
    assert all == values ++ [nil]
    assert combined.truncated == MapSet.new([:alternative_limit])
  end
end
