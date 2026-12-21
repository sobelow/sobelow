defmodule Sobelow.Research.LiveSelectionTest do
  use ExUnit.Case, async: true

  alias Sobelow.{Lexical, Parse}
  alias Sobelow.Parse.Flow.{Eval, LiveView, Pattern, Value}
  alias Sobelow.Parse.Propagation

  # These are the known fixture owners. A Repo suffix or a get/2 name
  # alone does not establish an Ecto lookup.
  @calls [
    {[:Demo, :Repo], :get, [2]},
    {[:Demo, :Repo], :get!, [2]},
    {[:Phoenix, :PubSub], :subscribe, [2, 3]}
  ]

  defmodule Access do
    def check!(id, %{assigns: %{allowed_ids: ids}}) do
      if id in ids, do: :ok, else: raise(ArgumentError, "outside this membership")
    end
  end

  test "the paired access check actually rejects IDs outside the permitted set" do
    socket = %{assigns: %{allowed_ids: ["a"]}}
    assert :ok = Access.check!("a", socket)
    assert_raise ArgumentError, fn -> Access.check!("b", socket) end
  end

  @pairs [
    {:record, :view, "mount(%{\"id\" => selected}, _session, socket)",
     "Store.get(Item, selected)"},
    {:record, :view, "handle_params(%{\"id\" => selected}, _uri, socket)",
     "Item |> Store.get!(selected)"},
    {:topic, :view, "handle_event(\"join\", %{\"id\" => selected}, socket)",
     ~S'Bus.subscribe(Demo.PubSub, "group:#{selected}")'},
    {:topic, :component, "handle_event(\"join\", %{\"id\" => selected}, socket)",
     "Demo.PubSub |> Bus.subscribe(selected, metadata: :plain)"}
  ]

  for {kind, role, head, use} <- @pairs do
    test "#{kind} in #{role} #{head} survives a same-resource access check" do
      expected = {unquote(kind), ~s|input["id"]|}
      action = unquote(use)
      checked = "Access.check!(selected, socket)\n" <> action

      assert probe(unquote(role), unquote(head), action) == [expected]
      assert probe(unquote(role), unquote(head), checked) == [expected]
    end
  end

  test "public records and topics still match, while server selection and scoped queries abstain" do
    head = "handle_params(params, _uri, socket)"
    select = "id = params[\"id\"]\n"
    assert probe(:view, head, select <> "Store.get(Article, id)") == [{:record, ~s|input["id"]|}]

    assert probe(:view, head, select <> ~S'Bus.subscribe(Demo.PubSub, "public:#{id}")') ==
             [{:topic, ~s|input["id"]|}]

    for action <- [
          "Store.get(Queries.for_actor(socket.assigns.actor), id)",
          "Store.get(Item, socket.assigns.id)",
          "Store.get(Item, Context.visible(id, socket))",
          "Context.lookup(Item, id)",
          "Bus.subscribe(Demo.PubSub, Context.topic(id, socket))",
          ~S'Bus.subscribe(Demo.PubSub, "updates")',
          "Other.Repo.get(Item, id)",
          "Other.subscribe(Demo.PubSub, id)",
          "id = 1\nStore.get(Item, id)",
          "&Store.get(Item, &1)",
          "Store.get(Item, id, [])",
          "Bus.subscribe(id)"
        ] do
      assert probe(:view, head, select <> action) == [], action
    end
  end

  test "the callback, selected field and API determine the result, independently of spelling" do
    for {field, variable, helper} <- [{"resource", "key", "log"}, {"x", "q", "audit"}] do
      head = "handle_event(\"pick\", payload, socket)"
      prefix = "#{variable} = payload[#{inspect(field)}]\nOther.#{helper}(socket)\n"
      source = "input[#{inspect(field)}]"

      assert probe(:component, head, prefix <> "Store.get!(Item, #{variable})") == [
               {:record, source}
             ]

      assert probe(:view, head, prefix <> "Bus.subscribe(Demo.PubSub, #{variable})") == [
               {:topic, source}
             ]

      assert probe(:ordinary, head, prefix <> "Store.get(Item, #{variable})") == []
    end

    assert probe(:component, "mount(p, _, _)", "Store.get(Item, p.id)") == []
    assert probe(:view, "mount(_, session, _)", "Store.get(Item, session.id)") == []
  end

  # Evaluate just the straight-line prefix and the effective selector. The
  # test intentionally has no interprocedural or authorization model.
  defp probe(role, head, body) do
    use = %{view: "use Phoenix.LiveView", component: "use Phoenix.LiveComponent", ordinary: ""}

    ast =
      Code.string_to_quoted!(
        """
        defmodule Demo.Callback do
          #{use[role]}
          alias Demo.Repo, as: Store
          alias Demo.{Item, Article}
          alias Phoenix.PubSub, as: Bus
          alias Sobelow.Research.LiveSelectionTest.Access
          def #{head} do
            #{body}
            {:noreply, socket}
          end
        end
        """,
        columns: true
      )

    {:defmodule, _, [_, [do: {:__block__, _, forms}]]} = ast
    [fun] = Propagation.entries(ast, "callback.ex")
    view = LiveView.module?(forms)

    component =
      Enum.any?(forms, &match?({:use, _, [{:__aliases__, _, [:Phoenix, :LiveComponent]}]}, &1))

    source =
      cond do
        view and fun.name in [:mount, :handle_params] -> 0
        (view or component) and fun.name == :handle_event -> 1
        true -> nil
      end

    if source && fun.arity == 3 do
      origin = Eval.site(fun, fun.head, "input")
      input = Value.input(origin)
      env = Pattern.bind(Enum.at(fun.params, source), input, %{})

      ctx = %{
        fun: Map.put(fun, :kind, :live_view),
        functions: %{},
        stack: [],
        source: origin,
        url?: fun.name == :handle_params
      }

      {:ok, {:__block__, _, statements}} = fun.body

      Lexical.with_context(fun.scope, fn ->
        {matches, _} =
          Enum.map_reduce(statements, env, fn stmt, env ->
            state = %{flows: %{}, fuel: 32}

            root =
              case stmt do
                {:|>, _, [_, call]} -> call
                _ -> stmt
              end

            signals =
              for {^root, name, [target, selector | _]} <- Parse.calls_with_args(stmt, @calls),
                  kind = kind(name, target),
                  {value, _, _} = Eval.eval(selector, env, ctx, state),
                  trail <- Value.trails(value),
                  {_, _, _, path} = List.last(trail),
                  do: {kind, path}

            {_, env, _} = Eval.eval(stmt, env, ctx, state)
            {signals, env}
          end)

        Enum.concat(matches)
      end)
    else
      []
    end
  end

  defp kind(:subscribe, _), do: :topic

  defp kind(_, {:__aliases__, _, _} = node) do
    if Lexical.resolved_module(node) in [[:Demo, :Item], [:Demo, :Article]], do: :record
  end

  defp kind(_, _), do: nil
end
