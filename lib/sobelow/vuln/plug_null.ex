defmodule Sobelow.Vuln.PlugNull do
  @moduledoc """
  # Plug Version Vulnerable to Null Byte Injection

  For more information visit:
  https://github.com/advisories/GHSA-2q6v-32mr-8p8x

  Null Byte Injection checks can be ignored with the following command:

      $ mix sobelow -i Vuln.PlugNull
  """
  alias Sobelow.Vuln

  @uid 26
  @finding_type "Vuln.PlugNull: Known Vulnerable Dependency - Update Plug"

  use Sobelow.Finding.Definition

  @vuln_vsn ~w(1.3.1 1.3.0 1.2.2 1.2.1 1.2.0 1.1.6 1.1.5 1.1.4 1.1.3 1.1.2 1.1.1 1.1.0 1.0.3 1.0.2 1.0.1 1.0.0)

  @doc "Report a matching plug version through the legacy collector."
  @spec run(Path.t()) :: :ok
  def run(root), do: findings(root) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Path.t()) :: [Sobelow.Finding.t()]
  def findings(root) do
    Vuln.advisory(
      root,
      {"plug", "Plug"},
      {:exact, @vuln_vsn},
      "Null Byte Injection in Plug.Static",
      "CVE-2017-1000052",
      "PlugNull"
    )
  end
end
