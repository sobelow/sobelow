defmodule Sobelow.CompatibilityTest do
  use Sobelow.ScanCase, async: false
  @fixture "test/fixtures/compatibility/v0_15_0.json"
  # Parser metadata is part of the historical hash. This capture qualifies
  # hashes on its runtime; output and rule contracts apply on the full matrix.
  @captured_parser String.starts_with?(System.version(), "1.20.")
  @parser_family System.version() |> String.split(".") |> Enum.take(2) |> Enum.join(".")

  # Keep the original inventory unchanged. Only functions tied to the retired
  # implicit scanner, log collectors and updater are allowed to disappear.
  @retired ~w(allowed_checks/2 allowed_checks/3 details/0 format/0 get_env/1
    get_ignored/0 last_version_check/1 log_finding/1 log_finding/2 loggable?/2
    meets_threshold?/1 output_format/0 parse_remote_version/1 run/0 save_config/1
    version_check_file/0)

  test "all parser callbacks and independent facade functions remain callable" do
    inventory = "test/fixtures/compatibility/public_api.json" |> File.read!() |> Jason.decode!()

    for {name, functions} <- inventory do
      module = String.to_existing_atom(name)
      original = for [name, arity] <- functions, do: "#{name}/#{arity}"
      current = for {name, arity} <- module.__info__(:functions), do: "#{name}/#{arity}"
      removed = if module == Sobelow, do: @retired, else: []
      assert Enum.sort(original -- current) == Enum.sort(removed)
    end

    assert function_exported?(Sobelow, :scan, 1)
  end

  test "existing findings retain the 0.15.0 output and fingerprint contracts" do
    expected = @fixture |> File.read!() |> Jason.decode!()
    # The release version changes; the complete historical findings stay fixed.
    expected_report =
      Map.put(expected["report"], "sobelow_version", to_string(Application.spec(:sobelow, :vsn)))

    {report, stdout, _} = scan_result("basic")
    assert Jason.decode!(stdout) == expected_report

    contracts =
      report.findings
      |> Enum.map(fn finding ->
        Map.take(Map.from_struct(finding), [
          :type,
          :filename,
          :vuln_line_no,
          :vuln_variable,
          :confidence,
          :fingerprint,
          :legacy_fingerprint
        ])
      end)
      |> Enum.sort_by(&{&1.filename, &1.vuln_line_no, &1.type})
      |> Jason.encode!()
      |> Jason.decode!()

    strip_hashes = fn contracts ->
      Enum.map(contracts, &Map.drop(&1, ["fingerprint", "legacy_fingerprint"]))
    end

    assert strip_hashes.(contracts) == strip_hashes.(expected["contracts"])
    if @captured_parser, do: assert(contracts == expected["contracts"])
  end

  test "rule IDs and SARIF result fields retain the release contracts" do
    expected = @fixture |> File.read!() |> Jason.decode!()

    ids =
      Map.new(Sobelow.finding_modules(), fn mod ->
        {String.replace_prefix(Atom.to_string(mod), "Elixir.Sobelow.", ""), mod.id()}
      end)

    # New checks may add rule IDs; the release IDs must remain unchanged.
    assert Map.take(ids, Map.keys(expected["rule_ids"])) == expected["rule_ids"]
    {stdout, _stderr} = scan_io("basic", format: "sarif")
    results = hd(Jason.decode!(stdout)["runs"])["results"]
    # Source-to-sink paths are additive. Compare every historical field and
    # independently check which results acquired a path in this fixture.
    assert for(r <- results, r["codeFlows"], do: r["ruleId"]) == ["SBLW021", "SBLW019", "SBLW017"]
    results = Enum.map(results, &Map.delete(&1, "codeFlows"))
    strip_hashes = fn results -> Enum.map(results, &Map.delete(&1, "partialFingerprints")) end
    expected_results = release_columns(expected["sarif_results"])
    assert strip_hashes.(results) == strip_hashes.(expected_results)
    if @captured_parser, do: assert(results == expected["sarif_results"])
  end

  test "current rules have unique IDs and complete CLI and lookup registrations" do
    modules = Sobelow.finding_modules()
    ids = Enum.map(modules, & &1.id())
    assert length(ids) == length(Enum.uniq(ids))
    {:docs_v1, _, _, _, %{"en" => help}, _, _} = Code.fetch_docs(Mix.Tasks.Sobelow)

    for module <- modules do
      name = module |> Module.split() |> tl() |> Enum.join(".")
      assert Sobelow.get_mod(name) == module
      assert module.rule().name == name
      assert module.rule().id == module.id()
      assert String.contains?(help, "* " <> name <> "\n")
    end
  end

  # Elixir changed both qualified-call and EEx column metadata. These columns
  # come from the unmodified release on each older parser, not the new scanner.
  # Keep every result field, including both columns, in the comparison.
  defp release_columns(results) do
    captures =
      "test/fixtures/compatibility/v0_15_0_columns.json"
      |> File.read!()
      |> Jason.decode!()
      |> Map.fetch!("captures")

    case Map.get(captures, @parser_family) do
      nil ->
        results

      %{"columns" => columns} ->
        Enum.map(results, fn result ->
          column = Map.fetch!(columns, result["ruleId"])

          update_in(
            result,
            ["locations", Access.all(), "physicalLocation", "region"],
            fn region ->
              Map.merge(region, %{"startColumn" => column, "endColumn" => column})
            end
          )
        end)
    end
  end

  for fixture <- ["v0_15_0.skips", "legacy.skips"] do
    @tag skip: not @captured_parser
    test "historical #{fixture} still suppresses unchanged findings" do
      contents = File.read!("test/fixtures/compatibility/" <> unquote(fixture))
      temp_fixture_file("basic", ".sobelow-skips", contents)
      assert scan("basic", skip: true)["total_findings"] == 0
    end
  end
end
