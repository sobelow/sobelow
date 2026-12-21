defmodule Sobelow.Vuln.Ecto do
  @moduledoc """
  # Ecto Version Lacks Protection Mechanism

  For more information visit:
  https://github.com/advisories/GHSA-2xxx-fhc8-9qvq

  Ecto checks can be ignored with the following command:

      $ mix sobelow -i Vuln.Ecto
  """
  alias Sobelow.Vuln

  @uid 24
  @finding_type "Vuln.Ecto: Known Vulnerable Dependency - Update Ecto"

  use Sobelow.Finding.Definition

  @vuln_vsn ["2.2.0"]

  @doc "Report a matching ecto version through the legacy collector."
  @spec run(Path.t()) :: :ok
  def run(root), do: findings(root) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Path.t()) :: [Sobelow.Finding.t()]
  def findings(root) do
    with {file, version} <- Vuln.dependency_version(root, "ecto"),
         {:ok, version} <- Version.parse(version),
         true <- Enum.any?(@vuln_vsn, &Version.match?(version, &1)) do
      [
        Vuln.finding(
          file,
          version,
          "Ecto",
          "Missing `is_nil` requirement",
          "CVE-2017-20166",
          "Ecto"
        )
      ]
    else
      _ -> []
    end
  end
end
