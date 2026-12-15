# Accept only already produced SARIF reports for the labeled fixture.
Code.require_file("../../test/support/quality_cases.exs", __DIR__)
alias Sobelow.QualityCases

{options, paths} = OptionParser.parse!(System.argv(), strict: [verify: :boolean])
if paths == [], do: raise("supply SARIF files for test/fixtures/apps/quality")

{reports, results} =
  for path <- paths do
    sarif = path |> File.read!() |> Jason.decode!()
    result = QualityCases.score(sarif)
    [run] = sarif["runs"]
    {Map.put(result, :report, Path.basename(path)), run["results"]}
  end
  |> Enum.unzip()

if options[:verify] do
  [base, _draft, legacy, _next] = results
  unless Enum.sort(base) == Enum.sort(legacy), do: raise("legacy results differ from the base")

  occurrences =
    for rows <- results do
      Enum.sort(
        for row <- rows do
          {row["ruleId"], row["locations"],
           Map.fetch!(row["partialFingerprints"], "primaryLocationLineHash")}
        end
      )
    end

  unless length(Enum.uniq(occurrences)) == 1, do: raise("location or fingerprint drift")
  missed = List.last(reports).missed
  unless missed == [], do: raise("missed expectations on next: #{inspect(missed)}")
end

IO.puts(Jason.encode!(reports, pretty: true))
