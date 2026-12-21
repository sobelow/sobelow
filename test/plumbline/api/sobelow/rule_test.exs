if Version.match?(System.version(), "~> 1.20") do
  defmodule Plumbline.Api.Sobelow.RuleTest do
    use Plumbline.APICase, async: true

    public_api Sobelow.Rule do
      @type definition() :: %{
              optional(:help) => String.t(),
              name: String.t(),
              id: String.t(),
              description: String.t(),
              inputs: [Sobelow.Rule.Input.kind()]
            }
      @spec dynamic_calls(Sobelow.Rule.Input.t(), atom(), [atom()] | nil, non_neg_integer()) :: [
              Sobelow.Rule.Match.t()
            ]
      @callback check(Sobelow.Rule.Input.t()) :: [Sobelow.Rule.Match.t()]
      @callback definition() :: definition()
    end
  end
end
