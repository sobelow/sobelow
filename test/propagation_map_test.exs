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
end
