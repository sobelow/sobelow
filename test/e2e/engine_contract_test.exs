defmodule Sobelow.EngineContractTest do
  use Sobelow.ScanCase, async: false
  alias Sobelow.FindingLog

  # Keep multiplicity, including two findings that happen to have the same
  # fingerprint. A set comparison would silently discard one of them.
  for fixture <- ~w(basic malformed no_router no_router_legacy secrets) do
    @fixture fixture

    test "#{fixture} has the same locations and suppression keys in every output" do
      scan(@fixture)
      expected = contracts()

      for format <- ~w(sarif txt compact flycheck github quiet) do
        scan_io(@fixture, format: format)
        assert contracts() == expected, format
      end
    end

    test "#{fixture} runs the union of the individually selected rules" do
      all = findings(scan(@fixture))

      individual =
        for rule <- Sobelow.rules(),
            result <- findings(scan(@fixture, only: [rule.name])) do
          assert String.starts_with?(result["type"], rule.name <> ":")
          result
        end

      assert Enum.sort(all) == Enum.sort(individual)
    end
  end

  defp contracts do
    for {confidence, entries} <- FindingLog.log(),
        {_, finding, _} <- entries do
      {confidence, finding.filename, finding.vuln_line_no, finding.vuln_col_no,
       finding.vuln_variable, finding.fingerprint, finding.legacy_fingerprint}
    end
    |> Enum.sort()
  end
end
