# Accept only already produced SARIF reports for the labeled fixture.
Code.require_file("quality_cases.exs", __DIR__)
if System.argv() == [], do: raise("supply SARIF files for test/fixtures/apps/quality")

reports =
  for path <- System.argv() do
    result = path |> File.read!() |> Jason.decode!() |> Sobelow.Benchmark.QualityCases.score()
    Map.put(result, :report, Path.basename(path))
  end

IO.puts(Jason.encode!(reports, pretty: true))
