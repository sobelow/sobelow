defmodule Sobelow.RequestValidationTest do
  use ExUnit.Case, async: false

  alias Sobelow.{Request, ScanError}
  alias Sobelow.RulePack.Registry

  defmodule InvalidRules do
    def manifest, do: %{namespace: "Example", sobelow: ">= 0.0.0", rules: [__MODULE__ | :tail]}

    def definition do
      %{id: "Example/test", name: "Example.Test", description: "Test", inputs: [:function]}
    end

    def check(_), do: []
  end

  defmodule InvalidInputs do
    def manifest, do: %{InvalidRules.manifest() | rules: [__MODULE__]}
    def definition, do: %{InvalidRules.definition() | inputs: [:function | :tail]}
    def check(_), do: []
  end

  defmodule EmptyRules do
    def manifest, do: %{InvalidRules.manifest() | rules: []}
  end

  defmodule BrokenManifest do
    def manifest, do: raise("private_value")
  end

  test "improper option lists return controlled errors for keywords and requests" do
    assert {:error, %ScanError{}} = Sobelow.scan([{:only, ["XSS"]} | :tail])

    for {key, first} <- [only: "XSS", ignore: "SQL", ignore_files: "lib/a.ex", rule_packs: String],
        opts = [{key, [first | :tail]}],
        input <- [opts, struct!(Request, opts)] do
      assert {:error, %ScanError{message: message}} = Sobelow.scan(input)
      assert message == "Invalid scan option #{key}"
    end
  end

  test "registration rejects malformed lists before enumeration and redacts callback failures" do
    assert_raise ScanError, ~r/rule pack list/, fn ->
      Registry.register!([InvalidRules | :tail])
    end

    for {pack, expected} <- [
          {InvalidRules, "Invalid rule pack manifest"},
          {EmptyRules, "Invalid rule pack manifest"},
          {InvalidInputs, "Invalid rule definition"},
          {BrokenManifest, "Could not read manifest/0"}
        ],
        timeout <- [:infinity, 5_000] do
      assert {:error, %ScanError{message: message}} =
               Sobelow.scan(rule_packs: [pack], timeout_ms: timeout)

      assert message =~ expected
      refute message =~ "private_value"
    end
  end
end
