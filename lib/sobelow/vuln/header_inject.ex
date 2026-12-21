defmodule Sobelow.Vuln.HeaderInject do
  @moduledoc """
  # Plug Version Vulnerable to Header Injection

  For more information visit:
  https://github.com/advisories/GHSA-9h73-w7ch-rh73

  Header Injection checks can be ignored with the following command:

      $ mix sobelow -i Vuln.HeaderInject
  """
  alias Sobelow.Vuln

  @uid 25
  @finding_type "Vuln.HeaderInject: Known Vulnerable Dependency - Update Plug"

  use Sobelow.Finding.Definition

  # we could _probably_ remove some of these versions since if Sobelow is running,
  # it means there is a minimum version of Elixir on the system which the lower
  # versions of Plug wouldn't support - will leave for now to reflect CVE
  @vuln_vsn ["<=1.3.4 and >=1.3.0", "<=1.2.4 and >=1.2.0", "<=1.1.8 and >=1.1.0", "<=1.0.5"]

  @doc "Report a matching plug version through the legacy collector."
  @spec run(Path.t()) :: :ok
  def run(root), do: findings(root) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Path.t()) :: [Sobelow.Finding.t()]
  def findings(root) do
    with {file, version} <- Vuln.dependency_version(root, "plug"),
         {:ok, version} <- Version.parse(version),
         true <- Enum.any?(@vuln_vsn, &Version.match?(version, &1)) do
      [
        Vuln.finding(
          file,
          version,
          "Plug",
          "Header Injection",
          "CVE-2018-1000883",
          "HeaderInject"
        )
      ]
    else
      _ -> []
    end
  end
end
