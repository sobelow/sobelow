defmodule Sobelow.Vuln.Coherence do
  @moduledoc """
  # Coherence Version Vulnerable to Privilege Escalation

  For more information visit:
  https://github.com/advisories/GHSA-mrq8-53r4-3j5m

  Coherence checks can be ignored with the following command:

      $ mix sobelow -i Vuln.Coherence
  """
  alias Sobelow.Vuln

  @uid 22
  @finding_type "Vuln.Coherence: Known Vulnerable Dependency - Update Coherence"

  use Sobelow.Finding.Definition

  @vuln_vsn ["<=0.5.1"]

  @doc "Report a matching coherence version through the legacy collector."
  @spec run(Path.t()) :: :ok
  def run(root), do: findings(root) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Path.t()) :: [Sobelow.Finding.t()]
  def findings(root) do
    with {file, version} <- Vuln.dependency_version(root, "coherence"),
         {:ok, version} <- Version.parse(version),
         true <- Enum.any?(@vuln_vsn, &Version.match?(version, &1)) do
      [
        Vuln.finding(
          file,
          version,
          "Coherence",
          "Permissive parameters and privilege escalation",
          "CVE-2018-20301",
          "Coherence"
        )
      ]
    else
      _ -> []
    end
  end
end
