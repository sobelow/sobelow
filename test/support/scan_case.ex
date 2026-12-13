defmodule Sobelow.ScanCase do
  @moduledoc """
  Case template for end-to-end scans against the fixture applications in
  `test/fixtures/apps`.

  Exercise the same parser, scan and renderer as the real CLI, stopping at
  the process exit boundary. Tests that edit the shared fixtures run serially.
  """

  use ExUnit.CaseTemplate
  import ExUnit.Assertions
  import ExUnit.CaptureIO

  @fixture_root "test/fixtures/apps"

  using do
    quote do
      import Sobelow.ScanCase
    end
  end

  def scan(fixture, opts \\ []) do
    {stdout, _stderr} = scan_io(fixture, opts)
    Jason.decode!(stdout)
  end

  def scan_io(fixture, opts \\ []) do
    {_report, stdout, stderr} = scan_result(fixture, opts)
    {stdout, stderr}
  end

  def scan_report(fixture, opts \\ []) do
    {report, _, _} = scan_result(fixture, opts)
    report
  end

  def scan_result(fixture, opts \\ []) do
    args = opts |> Keyword.put_new(:format, "json") |> Enum.flat_map(&argument/1)
    argv = ["--root", fixture_path(fixture), "--no-config" | args]
    ref = make_ref()

    stderr =
      capture_io(:stderr, fn ->
        stdout = capture_io(fn -> send(self(), {ref, Mix.Tasks.Sobelow.execute(argv)}) end)
        send(self(), {ref, :stdout, stdout})
      end)

    assert_received {^ref, %Sobelow.Report{} = report}
    assert_received {^ref, :stdout, stdout}

    refute Enum.any?(report.diagnostics, &(&1.status == :analysis_error))

    if Enum.any?(report.diagnostics, &(&1.status == :analysis_limit)),
      do: assert(report.status in [:partial, :failed])

    {report, stdout, stderr}
  end

  defp argument({:ignored, list}), do: argument({:ignore, list})
  defp argument({:ignored_files, list}), do: argument({:ignore_files, list})
  defp argument({:router, :none}), do: ["--no-router"]
  defp argument({key, values}) when is_list(values), do: argument({key, Enum.join(values, ",")})
  defp argument({_, false}), do: []

  defp argument({key, value}) do
    flag = "--" <> String.replace(to_string(key), "_", "-")
    if value == true, do: [flag], else: [flag <> "=" <> to_string(value)]
  end

  # Compute the original rule's hashes under the same relative root, then
  # compare all its source fields without dropping the new report's evidence.
  def assert_original(fixture, observed, original) do
    expected =
      Sobelow.CoverageCase.with_scan([root: fixture_path(fixture)], fn ->
        Sobelow.Finding.fetch_fingerprint(original)
      end)

    fields =
      ~w(type confidence filename vuln_line_no vuln_col_no vuln_variable vuln_source fun_name
                fun_line_no fun_source fingerprint legacy_fingerprint rule)a

    assert Map.take(observed, fields) == Map.take(expected, fields)
  end

  @doc """
  Absolute-free path to a fixture app, relative to the project root.
  """
  def fixture_path(fixture), do: Path.join(@fixture_root, fixture)

  @doc """
  All findings in a report, flattened across confidence levels, each tagged with
  its confidence.
  """
  def findings(report) do
    Enum.flat_map([:high, :medium, :low], fn confidence ->
      report
      |> get_in(["findings", "#{confidence}_confidence"])
      |> List.wrap()
      |> Enum.map(&Map.put(&1, "confidence", to_string(confidence)))
    end)
  end

  @doc """
  Sorted, deduplicated finding type prefixes (e.g. `"Config.Secrets"`).
  """
  def finding_modules(report) do
    report
    |> findings()
    |> Enum.map(&(&1 |> Map.fetch!("type") |> String.split(":") |> hd()))
    |> Enum.uniq()
    |> Enum.sort()
  end

  @doc """
  Findings whose type starts with the given module prefix.
  """
  def findings_for(report, module) do
    report
    |> findings()
    |> Enum.filter(&String.starts_with?(Map.fetch!(&1, "type"), module <> ":"))
  end

  @doc """
  Writes a file into a fixture app for the duration of the test.

  Used for fixtures that must not be committed in a broken state, because
  `mix format --check-formatted` covers `test/**`.

  If the path is an existing, committed fixture, its original contents are
  restored afterwards rather than deleted, so a test can vary a checked-in
  fixture without destroying it.
  """
  def temp_fixture_file(fixture, relative_path, contents) do
    path = Path.join(fixture_path(fixture), relative_path)
    original = File.read(path)

    File.mkdir_p!(Path.dirname(path))
    File.write!(path, contents)

    ExUnit.Callbacks.on_exit(fn ->
      case original do
        {:ok, original} -> File.write!(path, original)
        {:error, _} -> File.rm_rf!(path)
      end
    end)

    path
  end
end
