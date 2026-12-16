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
  [reference, candidate] = results
  unless reference == candidate, do: raise("quality results changed")
  missed = List.last(reports).missed
  unless missed == [], do: raise("missed expectations: #{inspect(missed)}")
end

IO.puts(Jason.encode!(reports, pretty: true))
