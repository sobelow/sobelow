defmodule SobelowTest.Config.CSRFTest do
  use ExUnit.Case
  alias Sobelow.Config

  test "checks normal router" do
    refute vulnerable?("good_router.ex")
  end

  test "checks normal router with named session key" do
    refute vulnerable?("good_router_with_session_key.ex")
  end

  test "checks normal router with with" do
    refute vulnerable?("good_router_with_with.ex")
  end

  test "checks bad router" do
    assert vulnerable?("bad_router.ex")
  end

  test "a pipeline without a session does not require forgery protection" do
    pipeline = Code.string_to_quoted!(~s|pipeline :browser, do: plug(:accepts, ["html"])|)
    refute Config.vuln_pipeline?(pipeline, :csrf)
  end

  test "honors sobelow_skip on vulnerable pipelines" do
    Application.put_env(:sobelow, :skip, true)
    on_exit(fn -> Application.delete_env(:sobelow, :skip) end)

    router = "./test/fixtures/csrf/skipped_router.ex"

    vulnerable =
      Config.get_unskipped_pipelines(router, Sobelow.Config.CSRF)
      |> Enum.filter(&Config.vuln_pipeline?(&1, :csrf))

    # :browser is skipped, :other is not
    assert [{:pipeline, _, [:other, _]}] = vulnerable
  end

  @spec vulnerable?(String.t()) :: boolean()
  defp vulnerable?(fixture) do
    [pipeline] = Config.get_pipelines("./test/fixtures/csrf/#{fixture}")
    Config.vuln_pipeline?(pipeline, :csrf)
  end
end
