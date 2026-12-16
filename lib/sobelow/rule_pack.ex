defmodule Sobelow.RulePack do
  @moduledoc """
  An experimental manifest for a trusted, precompiled set of custom rules.
  Supply pack modules explicitly through the `:rule_packs` option to
  `Sobelow.scan/1`. Sobelow resolves modules on the caller's code path.

  Choose a namespace unique to your organization or package. It selects the
  entire pack and prefixes every rule name and ID. Keep IDs stable across
  releases so SARIF consumers and v2 reviews retain their references.
  Declare a Sobelow version requirement using Elixir's version syntax.
  """

  @callback manifest() :: %{
              namespace: String.t(),
              sobelow: String.t(),
              rules: [module()]
            }
end
