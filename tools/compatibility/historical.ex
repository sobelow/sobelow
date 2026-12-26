# Compiled only inside the two disposable copies in historical.py.
defmodule Historical do
  @moduledoc false
  @version Mix.Project.config()[:version]

  def start(context) do
    Process.put(__MODULE__, {context.module, context.test, 0})
  end

  # Capture on the same bytes before the fallback can write a skip file.
  # Only the branch exports the library functions. Resolve them at runtime.
  def prepare(fixture) do
    {module, test, index} = Process.get(__MODULE__)
    Process.put(__MODULE__, {module, test, index + 1})
    settings = Map.new(Application.get_all_env(:sobelow))

    observation =
      if System.fetch_env!("HISTORY_ENGINE") == "next" do
        request = apply(Sobelow.CLI, :request, [settings, []])
        {:ok, report} = apply(Sobelow, :scan, [request])
        results = apply(Sobelow.Report, :visible, [report])

        options = [
          verbose: settings.verbose,
          github_workspace: System.get_env("GITHUB_WORKSPACE") || File.cwd!()
        ]

        rendered = apply(Sobelow.Report, :render, [report, settings.format, options])

        if Enum.any?(report.diagnostics, &(&1.status == :analysis_error)),
          do: raise("unexpected analysis failure in #{inspect(test)}")

        output = if settings.out in [nil, ""], do: output(settings.format, rendered || "")
        {report.status, rows(results), output}
      end

    {[inspect(module), to_string(test), index, fixture, settings.format], settings.out,
     observation}
  end

  # An expected write error never reaches this hook in either build.
  def record({key, out, observation}, stdout) do
    previous = rows(original())
    fallback = if out in [nil, ""], do: output(List.last(key), stdout)
    {status, current, output} = observation || {:original, previous, fallback}

    data =
      Jason.encode!(%{
        key: key,
        status: status,
        rows: current,
        output: output,
        legacy: digest({Enum.sort(previous), fallback}),
        default_with_trace: output == fallback and default_with_trace?(current, previous),
        resolved_default: if(is_nil(observation), do: resolved_default(key, stdout)),
        promoted: if(is_nil(observation), do: promoted(key, stdout))
      })

    File.write!(System.fetch_env!("HISTORY_FILE"), data <> "\n", [:append])
  end

  # Match the site, both hashes and the grade across engines. Only the
  # default engine attaches the new evidence path to this finding.
  defp default_with_trace?([[id, :high, trace]], [[id, :high, nil]]), do: not is_nil(trace)
  defp default_with_trace?(_, _), do: false

  # The frozen report for this call was empty. Derive the full expected
  # JSON for both current engines without using the candidate's results.
  defp resolved_default(
         [
           "SobelowTest.E2E.BinToTermTest",
           "test nonliteral default dispatch warns when its omitted value cannot be evaluated",
           0,
           "basic",
           "json"
         ],
         stdout
       ) do
    original = Jason.decode!(stdout)
    %{"total_findings" => 0, "findings" => %{"high_confidence" => []}} = original

    row = %{
      "type" => "Misc.BinToTerm: Unsafe `binary_to_term`",
      "file" => "test/fixtures/apps/basic/lib/unknown_default_decoder.ex",
      "line" => 8,
      "variable" => "request input; unchecked handoff at line 2"
    }

    original
    |> put_in(["findings", "high_confidence"], [row])
    |> Map.put("total_findings", 1)
    |> digest()
  end

  defp resolved_default(_, _), do: nil

  # Derive the permitted confidence change from the frozen report, never
  # from the candidate. Preserve every field except the confidence group.
  defp promoted(
         ["Sobelow.TraceCorpusTest", "test controller_input " <> _, 0, "trace_corpus", "json"],
         stdout
       ) do
    original = Jason.decode!(stdout)

    %{
      "total_findings" => 1,
      "findings" => %{
        "low_confidence" => [row],
        "high_confidence" => [],
        "medium_confidence" => []
      }
    } = original

    original
    |> put_in(["findings", "low_confidence"], [])
    |> put_in(["findings", "high_confidence"], [row])
    |> digest()
  end

  defp promoted(_, _), do: nil

  defp rows(results) do
    for f <- results do
      id =
        digest(
          {f.filename, f.vuln_line_no, f.vuln_col_no, f.vuln_variable, f.vuln_source,
           f.fingerprint, f.legacy_fingerprint}
        )

      trace = if f.code_flows != [], do: digest(f.code_flows)
      [id, f.confidence, trace]
    end
  end

  defp original do
    for {_, group} <- Sobelow.FindingLog.log(), {_, finding, _} <- group, do: finding
  end

  # Both pins report 0.19.0. Check the build before comparing their JSON digests.
  defp output("json", bytes) do
    %{"sobelow_version" => @version} = report = Jason.decode!(bytes)
    digest(%{report | "sobelow_version" => "0.19.0"})
  end

  defp output(format, bytes) when format in ["compact", "flycheck"],
    do: bytes |> String.split("\n", trim: true) |> Enum.sort() |> digest()

  defp output(format, bytes) when format in ["quiet", "github"],
    do: digest(String.trim_trailing(bytes, "\n"))

  # Text and SARIF include intentional changes to evidence and presentation.
  defp output(_, _), do: nil

  defp digest(term),
    do: :crypto.hash(:sha256, :erlang.term_to_binary(term, [:deterministic])) |> Base.encode16()
end
