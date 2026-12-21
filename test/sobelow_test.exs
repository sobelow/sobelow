defmodule SobelowTest do
  use ExUnit.Case
  doctest Sobelow

  test "the application starts without the retired update client's dependencies" do
    applications = Application.spec(:sobelow, :applications)
    assert :crypto in applications
    refute :inets in applications
    refute :public_key in applications
  end
end
