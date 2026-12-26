defmodule SobelowTest.Config.CSRFRouteTest do
  use ExUnit.Case
  alias Sobelow.Config.CSRFRoute
  alias Sobelow.{Finding, Parse}

  test "flags vulnerable routes in standard case" do
    code = """
    scope "/", MyApp do
      get "/", MyController, :action
      post "/", MyController, :action
    end
    """

    assert [_] = route_findings(code)
  end

  test "flags vulnerable routes across scopes" do
    code = """
    scope "/", MyApp do
      get "/", MyController, :action
    end

    scope "/test", MyApp do
      post "/ing", MyController, :action
    end
    """

    assert [_] = route_findings(code)
  end

  test "does not flag safe routes across scopes" do
    code = """
    scope "/", MyApp do
      get "/", MyController, :action
    end

    scope "/test", MyAppTwo do
      post "/ing", MyController, :action
    end
    """

    assert [] = route_findings(code)
  end

  test "flags vulnerable routes in nested scopes" do
    code = """
    scope "/", MyApp do
      get "/", MyController, :action

      scope "/test" do
        post "/ing", MyController, :action
      end
    end
    """

    assert [_] = route_findings(code)
  end

  test "scope groups keep the original nested body for callers" do
    scope =
      Code.string_to_quoted!("""
      scope "/", MyApp do
        scope "/nested", Web do
          get "/", HomeController, :show
        end
      end
      """)

    {:scope, _, [_, _, [do: body]]} = scope
    assert [[^body]] = CSRFRoute.combine_scopes([scope])
  end

  test "a route-shaped function head does not count as a route" do
    assert [] ==
             route_findings("""
             scope "/", MyApp do
               def get(path, PageController, :update), do: path
               post "/", PageController, :update
             end
             """)
  end

  test "controller matching accounts for route options, module atoms and Erlang plugs" do
    routes =
      Code.string_to_quoted!("""
      scope "/", __MODULE__.Web do
        get "/a", PageController, :show, alias: nil
        get "/b", :"Elixir.PageController", :update
        get "/c", :handler, :remove
      end
      scope "/api", alias: __MODULE__.Web do
        post "/a", PageController, :show
        post "/b", PageController, :update
      end
      scope "/others", Admin.Web do
        post "/c", :handler, :remove
      end
      """)

    assert [:remove, :update] =
             CSRFRoute.route_findings(routes, %Finding{})
             |> Enum.map(& &1.fun_name)
             |> Enum.sort()
  end

  @spec route_findings(String.t()) :: [Finding.t()]
  defp route_findings(code) do
    code
    |> Code.string_to_quoted!()
    |> Parse.get_top_level_funs_of_type(:scope)
    |> CSRFRoute.combine_scopes()
    |> Enum.flat_map(&CSRFRoute.route_findings(&1, %Finding{}))
  end
end
