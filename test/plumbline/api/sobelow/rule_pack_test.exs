if Version.match?(System.version(), "~> 1.20") do
  defmodule Plumbline.Api.Sobelow.RulePackTest do
    use Plumbline.APICase, async: true

    public_api Sobelow.RulePack do
      @callback manifest() :: %{namespace: String.t(), sobelow: String.t(), rules: [module()]}
    end
  end
end
