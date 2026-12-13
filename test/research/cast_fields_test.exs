defmodule Sobelow.Research.CastFieldsTest do
  use ExUnit.Case, async: true

  alias Sobelow.{Lexical, Parse, Utils}
  alias Sobelow.Parse.Propagation

  @api [{[:Ecto, :Changeset], :cast, [3, 4]}]
  @direct "Changes.cast(row, attrs, Profile.__schema__(:fields))"
  @request "params"

  # Broad match and evidence-backed advisory are independent expectations.
  @cases [
    {"direct", @request, @direct, true, true},
    {"import and pipe", @request, "row |> cast(attrs, Profile.__schema__(:fields))", true, true},
    {"binding and fourth argument", @request,
     "allowed = Profile.__schema__(:fields)\nrow |> Changes.cast(attrs, allowed, empty_values: [])",
     true, true},
    {"fixed allowlist", @request, "cast(row, attrs, [:display_name, :timezone])", false, false},
    {"attribute allowlist", @request, "cast(row, attrs, @allowed)", false, false},
    {"fixed incoming keys", ~S'Map.take(params, ["display_name", "timezone"])', @direct, true,
     false},
    {"server map", ~S'%{timezone: "UTC"}', @direct, true, false},
    {"unknown wrapper", "External.prepare(params)", @direct, true, false},
    {"unproved caller", :internal, @direct, true, false},
    {"subtracting fields", @request, "cast(row, attrs, Profile.__schema__(:fields) -- [:id])",
     false, false},
    {"different kind of field", @request, "cast(row, attrs, Profile.__schema__(:virtual_fields))",
     false, false},
    {"other module", @request, "Other.cast(row, attrs, Profile.__schema__(:fields))", false,
     false},
    {"unrelated reflection", @request, "cast(row, attrs, Other.__schema__(:fields))", false,
     false},
    {"binding replaced", @request,
     "allowed = Profile.__schema__(:fields)\nallowed = [:timezone]\ncast(row, attrs, allowed)",
     false, false},
    {"capture only", @request, "&Changes.cast(&1, attrs, Profile.__schema__(:fields))", false,
     false}
  ]

  for {name, input, body, broad, review} <- @cases do
    test name do
      {matched, advisory} = probe(unquote(input), unquote(body))
      assert matched == unquote(broad)
      assert is_binary(advisory) == unquote(review)

      if advisory do
        assert advisory =~ "new persisted field"
        assert advisory =~ "request"
      end
    end
  end

  defp probe(input, body) do
    # The controller's second argument is the only externally labelled value.
    # Its spelling and the spelling of the changeset arguments are irrelevant.
    role = if input == :internal, do: "", else: "use DemoWeb, :controller"
    payload = if input == :internal, do: "params", else: input

    ast =
      Code.string_to_quoted!(
        """
        defmodule Demo.Submit do
          #{role}
          def save(_conn, params), do: Demo.Form.change(%{}, #{payload})
        end
        defmodule Demo.Form do
          import Ecto.Changeset, only: [cast: 3, cast: 4]
          alias Ecto.Changeset, as: Changes
          alias Demo.Profile
          @allowed [:display_name, :timezone]
          def change(row, attrs) do
            #{body}
          end
        end
        """,
        columns: true
      )

    {:__block__, _, [{:defmodule, _, [_, [do: caller]]}, _]} = ast
    source = if Utils.controller?(forms(caller)), do: {:source, :request}
    [controller, change] = entries = Propagation.entries(ast, "form.ex")
    project = Propagation.build(entries)
    result = Propagation.run(project, {controller.module, controller.name, 2}, [nil, source])
    assert result.truncated == MapSet.new()

    candidate = Lexical.with_context(change.scope, fn -> reflected_cast(change.body) end)

    unchanged =
      Enum.any?(result.consumers, fn
        {^candidate, [_, {:source, :request} | _], _} -> true
        _ -> false
      end)

    advisory =
      if candidate && unchanged do
        "Adding a new persisted field to Demo.Profile can allow unchanged request parameters " <>
          "to set it here. Use an operation-specific list of permitted fields."
      end

    {candidate != nil, advisory}
  end

  defp forms({:__block__, _, nodes}), do: nodes
  defp forms(single), do: [single]

  # Restrict this experiment to a return call and its straight-line prefix.
  # The fixture schema is Demo.Profile. Other owners establish no evidence.
  defp reflected_cast({:ok, body}) do
    {last, prefix} = List.pop_at(forms(body), -1)

    call =
      case last do
        {:|>, _, [_, node]} -> node
        node -> node
      end

    bindings =
      Enum.reduce(prefix, %{}, fn
        {:=, _, [{name, _, nil}, value]}, env -> Map.put(env, name, reflected?(value))
        _, _ -> %{}
      end)

    case Parse.calls_with_args(last, @api) do
      [{^call, :cast, [_, _, fields | _]}] ->
        matched =
          case fields do
            {name, _, nil} -> Map.get(bindings, name)
            expr -> reflected?(expr)
          end

        if matched, do: call

      _ ->
        nil
    end
  end

  defp reflected?({{:., _, [_, :__schema__]}, _, [:fields]} = node),
    do: Lexical.resolved_module(node) == [:Demo, :Profile]

  defp reflected?(_), do: false
end
