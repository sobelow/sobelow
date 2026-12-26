defmodule SobelowTest.Config.CSWHTest do
  use ExUnit.Case
  alias Sobelow.Parse
  alias Sobelow.Config.CSWH

  test "checks normal endpoint" do
    assert {false, _} = check_endpoint("good_endpoint.ex")
  end

  test "checks normal endpoint with configuration" do
    assert {false, _} = check_endpoint("good_endpoint_2.ex")
  end

  test "checks no-check endpoint" do
    assert {true, :high} = check_endpoint("bad_endpoint.ex")
  end

  test "an explicit origin allowlist is accepted" do
    assert {false, _} = check_endpoint("soso_endpoint.ex")
  end

  test "check_origin: :conn validates the request host" do
    refute CSWH.check_socket(socket("websocket: [check_origin: :conn]")) |> elem(0)
  end

  test "CSRF validation lowers confidence when origin checks are disabled" do
    assert {true, :low} =
             CSWH.check_socket(socket("websocket: [check_origin: false, check_csrf: true]"))
  end

  @spec check_endpoint(String.t()) :: {boolean(), :high | :low}
  defp check_endpoint(fixture) do
    [socket] = Parse.ast("./test/fixtures/cswh/#{fixture}") |> Parse.get_funs_of_type(:socket)
    CSWH.check_socket(socket)
  end

  defp socket(options) do
    Code.string_to_quoted!("socket \"/socket\", UserSocket, #{options}")
  end
end
