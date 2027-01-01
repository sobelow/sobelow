defmodule SobelowTest.Config.HstsTest do
  use Sobelow.CoverageCase, async: false
  alias Sobelow.Config.HSTS

  defp findings(name) do
    with_scan([app_name: "phoenix_app"], fn ->
      HSTS.findings("./test/fixtures/hsts/", [name])
    end)
  end

  test "complains when force_ssl is missing in prod.exs" do
    assert [%Finding{type: "Config.HSTS: HSTS Not Enabled"}] = findings("missing_prod.exs")
  end

  test "does not complain when force_ssl is present in prod.exs" do
    assert [] = findings("present_prod.exs")
  end

  test "does not complain when force_ssl is missing in runtime.exs" do
    assert [] = findings("runtime.exs")
  end
end
