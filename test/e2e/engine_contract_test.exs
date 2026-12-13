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

  test "the active registry drives every rule exactly once" do
    alias Sobelow.Registry
    modules = Sobelow.finding_modules()
    # This fixture was captured from the frozen escript. Require every
    # historical pair while allowing new registrations without a count edit.
    original = "test/fixtures/compatibility/e1b5b89_rules.json" |> File.read!() |> Jason.decode!()
    current = Map.new(Sobelow.rules(), &{&1.name, &1.id})
    assert Map.take(current, Map.keys(original)) == original

    for module <- modules do
      assert Code.ensure_loaded?(module)

      input = Registry.input(module)

      arities = %{
        function: [2],
        render: [1, 4],
        config: [2],
        tls: [3],
        router: [1],
        endpoint: [1],
        dependency: [1]
      }

      for arity <- Map.fetch!(arities, input), name <- [:findings, :run] do
        assert function_exported?(module, name, arity), "#{inspect(module)}.#{name}/#{arity}"
      end

      case Registry.category(module) do
        Sobelow.Config -> assert input in [:config, :tls, :router, :endpoint]
        Sobelow.Vuln -> assert input == :dependency
        Sobelow.XSS -> assert input in [:function, :render]
        _ -> assert input == :function
      end
    end

    assert Enum.flat_map(Registry.categories(), &Registry.checks/1) == modules
    assert Enum.uniq(Registry.names()) == Registry.names()
    assert Enum.all?(Registry.names(), &Registry.active?/1)
    assert Registry.lookup("Vuln.Plug") == Sobelow.Vuln.CookieRCE
    assert Registry.active?("Vuln.Plug")
    refute Registry.active?("Misc.FilePath")
    assert Registry.lookup("Misc.FilePath") == Sobelow.Misc.FilePath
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
