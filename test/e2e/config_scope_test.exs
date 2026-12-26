defmodule Sobelow.ConfigScopeTest do
  use Sobelow.ScanCase, async: false

  test "parenthesized header attributes cannot interrupt subsequent pipelines" do
    temp_fixture_file("no_router", "lib/router.ex", """
    defmodule Site.Router do
      use Phoenix.Router
      @headers %{"x-other" => "x"}
      @safe %{"content-security-policy" => "default-src 'self'"}
      pipeline :browser do
        plug :put_secure_browser_headers, @headers()
      end
      pipeline :safe do
        plug :put_secure_browser_headers, @safe()
      end
      pipeline :other do
        plug :put_secure_browser_headers
      end
    end
    """)

    assert [
             %{"pipeline" => "browser", "line" => 6, "confidence" => "high"},
             %{"pipeline" => "other", "line" => 12, "confidence" => "high"}
           ] =
             scan("no_router", only: ["Config.CSP"], strict: true)
             |> findings()
             |> Enum.sort_by(& &1["line"])
  end

  test "route grouping uses the spelling of a literal alias independently of its coordinates" do
    for {alias_form, other} <- [
          {"Site.Web", "Admin.Web"},
          {"alias: Site.Web", "alias: Admin.Web"},
          {~s(alias: :"Elixir.Site.Web"), ~s(alias: :"Elixir.Admin.Web")}
        ] do
      temp_fixture_file("no_router", "lib/router.ex", """
      defmodule Site.Router do
        use Phoenix.Router
        scope "/a", #{alias_form} do
          get "/", PageController, :update, as: :page
        end
        scope "/b", alias: Site.Web do
          post "/", PageController, :update
          post "/", PageController, :delete
        end
        scope "/c", #{other} do
          get "/", PageController, :delete
        end
      end
      """)

      assert [%{"route" => "update", "line" => 4, "confidence" => "high"}] =
               scan("no_router", only: ["Config.CSRFRoute"]) |> findings()
    end
  end

  test "nested scopes inherit, extend and reset the controller prefix" do
    temp_fixture_file("no_router", "lib/router.ex", """
    defmodule Site.Router do
      use Phoenix.Router
      scope "/a", alias: Site.Web do
        scope "/x", alias: Admin do
          get "/", PageController, :update, as: false
          get "/delete", PageController, :delete, as: false
          get "/show", PageController, :show, alias: false
          get "/edit", PageController, :edit, as: false
        end
        scope "/root", alias: false do
          get "/", PageController, :create, as: false
        end
      end
      scope "/b", alias: Site.Web do
        post "/edit", Admin.PageController, :edit
        scope "/y", User do
          post "/", PageController, :update
        end
      end
      scope "/c", Site.Web.Admin do
        post "/", PageController, :delete
        post "/show", PageController, :show
      end
      scope "/" do
        post "/", PageController, :create
      end
    end
    """)

    assert [
             %{"line" => 6, "route" => "delete"},
             %{"line" => 8, "route" => "edit"},
             %{"line" => 11, "route" => "create"}
           ] =
             scan("no_router", only: ["Config.CSRFRoute"])
             |> findings()
             |> Enum.sort_by(& &1["line"])
  end

  test "nested endpoints use their full module name and keep sibling sockets separate" do
    temp_fixture_file("no_router", "lib/site.ex", """
    defmodule Site do
      defmodule Web do
        use Phoenix.Endpoint, otp_app: :no_router
        socket "/web", Site.Socket, websocket: true
      end
      defmodule __MODULE__.Other do
        use Phoenix.Endpoint, otp_app: :no_router
        socket "/other", Site.Socket, websocket: true
      end
      defmodule Elixir.Root.Web do
        use Phoenix.Endpoint, otp_app: :no_router
        socket "/root", Site.Socket, websocket: true
      end
    end
    """)

    temp_fixture_file("no_router", "config/prod.exs", """
    config :no_router, Web, check_origin: false
    config :no_router, Site.Web, check_origin: true
    config :no_router, Elixir.Site.Other, check_origin: false
    config :no_router, Root.Web, check_origin: false
    """)

    assert [%{"line" => 8, "confidence" => "high"}, %{"line" => 12, "confidence" => "high"}] =
             scan("no_router", only: ["Config.CSWH"])
             |> findings()
             |> Enum.sort_by(& &1["line"])
  end

  test "an endpoint with a custom name inherits only its own origin setting" do
    temp_fixture_file("no_router", "lib/site.ex", """
    defmodule Site.Web do
      use Phoenix.Endpoint, otp_app: :no_router
      socket "/default", Site.Socket, websocket: true
      socket "/override", Site.Socket, websocket: [check_origin: true]
    end
    """)

    temp_fixture_file("no_router", "config/prod.exs", """
    config :no_router, Site.Web, check_origin: false, https: true
    config :other, Site.Web, check_origin: true
    config :no_router, Site.Other, check_origin: true
    """)

    report = scan("no_router", only: ~w(Config.CSWH Config.HTTPS Config.HSTS))
    assert [%{"line" => 3, "confidence" => "high"}] = findings_for(report, "Config.CSWH")
    assert [%{"confidence" => "high"}] = findings_for(report, "Config.HTTPS")
    assert [] == findings_for(report, "Config.HSTS")
  end
end
