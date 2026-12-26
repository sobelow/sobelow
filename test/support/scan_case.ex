defmodule Sobelow.ScanCase do
  @moduledoc """
  Case template for end-to-end scans against the fixture applications in
  `test/fixtures/apps`.

  Each fixture exercises both engines. The fallback drives named processes
  and application env, so these tests cannot run `async: true`. Use
  `Sobelow.scan/1` directly when testing intentional differences.
  """

  use ExUnit.CaseTemplate
  import ExUnit.Assertions

  alias Sobelow.FindingLog
  alias Sobelow.Fingerprint
  alias Sobelow.MetaLog

  @state_processes [FindingLog, MetaLog, Fingerprint]

  @fixture_root "test/fixtures/apps"

  # Every key `Sobelow.run/0` reads. Set them all on each scan so state cannot
  # leak between tests.
  @default_env [
    clear_skip: false,
    details: nil,
    exit_on: false,
    format: "json",
    ignored: [],
    ignored_files: [],
    only: [],
    include_mix_tasks: false,
    include_scripts: false,
    legacy_skips: false,
    mark_skip_all: false,
    out: nil,
    private: true,
    router: nil,
    skip: false,
    strict: false,
    summary: false,
    threshold: :low,
    verbose: false,
    version: false
  ]

  using do
    quote do
      import Sobelow.ScanCase
    end
  end

  setup do
    # A scan writes a dozen keys into the global :sobelow env. Restore whatever
    # was there so other tests, which may rely on ambient env, are unaffected by
    # the options a scan happened to run with.
    original_env = Application.get_all_env(:sobelow)

    on_exit(fn ->
      stop_state_processes()
      restore_env(original_env)
    end)

    :ok
  end

  @doc """
  Scans a fixture app and returns the decoded JSON report.

  Options are merged over the defaults and written to the `:sobelow`
  application env, using the same keys `Mix.Tasks.Sobelow` sets.
  """
  def scan(fixture, opts \\ []) do
    {stdout, _stderr} = scan_io(fixture, opts)
    Jason.decode!(stdout)
  end

  @doc """
  Check the isolated report against the fallback and return the fallback's
  raw `{stdout, stderr}`, including its historical diagnostic wording.
  """
  def scan_io(fixture, opts \\ []) do
    {_report, stdout, stderr} = scan_with_report(fixture, opts)
    {stdout, stderr}
  end

  @doc false
  @spec scan_with_report(String.t(), keyword()) :: {Sobelow.Report.t(), String.t(), String.t()}
  def scan_with_report(fixture, opts) do
    {report, settings, stdout, stderr} = scan_pair(fixture, opts)
    assert_compatible(report, settings, stdout, stderr)
    {report, stdout, stderr}
  end

  @doc false
  def scan_pair(fixture, opts) do
    stop_state_processes()
    settings = @default_env |> Keyword.merge(opts) |> Keyword.put(:root, fixture_path(fixture))

    # Read the same inputs before the legacy invocation can write skips.
    request = Sobelow.CLI.request(Map.new(settings), [])
    assert {:ok, report} = Sobelow.scan(request)
    Enum.each(settings, fn {key, value} -> Application.put_env(:sobelow, key, value) end)

    stderr =
      ExUnit.CaptureIO.capture_io(:stderr, fn ->
        stdout = ExUnit.CaptureIO.capture_io(fn -> Sobelow.run() end)
        send(self(), {:stdout, stdout})
      end)

    receive do
      {:stdout, stdout} ->
        {report, settings, stdout, stderr}
    after
      0 -> flunk("The fallback did not return its captured output")
    end
  end

  @doc """
  Absolute-free path to a fixture app, relative to the project root.
  """
  def fixture_path(fixture), do: Path.join(@fixture_root, fixture)

  @doc false
  @spec fresh_basic_fixture() :: String.t()
  def fresh_basic_fixture do
    fixture = "basic-#{System.unique_integer([:positive])}"
    root = fixture_path(fixture)
    File.mkdir!(root)
    ExUnit.Callbacks.on_exit(fn -> File.rm_rf!(root) end)

    for entry <- ~w(mix.exs config lib) do
      File.cp_r!(Path.join(fixture_path("basic"), entry), Path.join(root, entry))
    end

    fixture
  end

  @doc false
  @spec basic_endpoint(String.t() | [String.t()]) :: Path.t()
  def basic_endpoint(sockets \\ ~s|socket "/socket", BasicWeb.UserSocket, websocket: []|) do
    temp_fixture_file("basic", "lib/basic_web/endpoint.ex", """
    defmodule BasicWeb.Endpoint do
      use Phoenix.Endpoint, otp_app: :basic
      #{Enum.join(List.wrap(sockets), "\n  ")}
    end
    """)
  end

  @doc false
  @spec raw_show_template(String.t()) :: Path.t()
  def raw_show_template(controller) do
    path = "lib/basic_web/controllers/#{controller}_html/show.html.heex"
    temp_fixture_file("basic", path, "{raw(@name)}")
  end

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

  @doc false
  @spec finding_contracts([Sobelow.Finding.t()]) :: [map()]
  def finding_contracts(findings) do
    findings
    |> Enum.map(
      &Map.take(&1, [
        :rule,
        :type,
        :filename,
        :vuln_line_no,
        :vuln_col_no,
        :vuln_variable,
        :fingerprint,
        :legacy_fingerprint,
        :attributes
      ])
    )
    |> Enum.sort()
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

  @doc false
  @spec in_file(map(), String.t(), Path.t()) :: [map()]
  def in_file(report, rule, suffix) do
    report |> findings_for(rule) |> Enum.filter(&String.ends_with?(&1["file"], suffix))
  end

  @doc false
  @spec graded_sites(map(), String.t()) :: [{Path.t(), non_neg_integer(), String.t()}]
  def graded_sites(report, rule) do
    report
    |> findings_for(rule)
    |> Enum.map(fn finding ->
      # TLS source filenames can include the checkout path before the fixture root.
      [_, file] = String.split(finding["file"], fixture_path("basic") <> "/")
      {file, finding["line"], finding["confidence"]}
    end)
    |> Enum.sort()
  end

  @doc false
  @spec logged_at(Path.t()) :: [Sobelow.Finding.t()]
  def logged_at(path) do
    FindingLog.log()
    |> Enum.flat_map(fn {_, entries} -> Enum.map(entries, fn {_, finding, _} -> finding end) end)
    |> Enum.filter(&(&1.filename == path))
  end

  @doc false
  @spec assert_skip_fingerprints(
          Sobelow.Finding.t(),
          String.t(),
          Macro.t(),
          Path.t(),
          pos_integer()
        ) :: true
  def assert_skip_fingerprints(finding, type, node, relative_path, line) do
    parts = [type, node, relative_path, line]
    assert finding.type == type
    assert finding.vuln_source == node
    assert finding.vuln_line_no == line
    assert finding.fingerprint == Integer.to_string(:erlang.phash2(parts), 16)
    assert finding.legacy_fingerprint == Base.encode16(:erlang.md5(:erlang.term_to_binary(parts)))
  end

  @doc false
  @spec assert_rule_formats(String.t(), String.t(), keyword()) :: true
  def assert_rule_formats(rule, id, opts \\ []) do
    for format <- ~w(txt compact flycheck github) do
      {output, _} = scan_io("basic", [only: [rule], format: format] ++ opts)
      assert output =~ rule
    end

    {sarif, _} = scan_io("basic", [only: [rule], format: "sarif"] ++ opts)
    assert_sarif_rule(sarif, id)
  end

  @doc false
  @spec assert_sarif_rule(String.t(), String.t()) :: true
  def assert_sarif_rule(output, id) do
    [run] = Jason.decode!(output)["runs"]
    assert Enum.any?(run["tool"]["driver"]["rules"], &(&1["id"] == id))
    assert Enum.any?(run["results"], &(&1["ruleId"] == id))
  end

  @doc false
  @spec sarif_paths(map()) :: [[map()]]
  def sarif_paths(%{"codeFlows" => flows}) do
    [_ | _] = flows

    Enum.map(flows, fn flow ->
      %{"threadFlows" => [%{"locations" => [_ | _] = steps}]} = flow
      Enum.map(steps, &Map.fetch!(&1, "location"))
    end)
  end

  def sarif_paths(_result), do: []

  @doc false
  @spec assert_rule_ignored(String.t(), [String.t()]) :: :ok
  def assert_rule_ignored(rule, choices) do
    Enum.each(choices, fn ignored ->
      assert [] = scan("basic", ignored: [ignored]) |> findings_for(rule)
    end)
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

  # Compare multisets so a duplicate cannot silently disappear. Helper
  # evidence can change confidence and add traces. An existing trace must
  # still describe the same occurrence. JSON fixtures also pin grades and
  # display order via the actual renderer.
  defp assert_compatible(report, settings, stdout, stderr) do
    old = for {_, entries} <- FindingLog.log(), {_, finding, _} <- entries, do: finding
    current = Sobelow.Report.visible(report)

    refute Enum.any?(report.diagnostics, &(&1.status == :analysis_error))
    # The fallback prints bounded ETF analysis warnings to stderr. The
    # library must report exactly those limits, without emitting any IO.
    expected =
      stderr
      |> String.split("\n")
      |> Enum.filter(&String.starts_with?(&1, "WARNING: ETF handoff analysis for "))
      |> Enum.uniq()
      |> Enum.sort()

    limits = for %{status: :analysis_limit, message: message} <- report.diagnostics, do: message
    assert Enum.sort(limits) == expected
    if limits != [], do: assert(report.status == :partial)
    before = Enum.sort_by(old, &occurrence/1)
    after_scan = Enum.sort_by(current, &occurrence/1)
    assert Enum.map(before, &occurrence/1) == Enum.map(after_scan, &occurrence/1)
    assert traces(old) -- traces(current) == []

    for {previous, finding} <- Enum.zip(before, after_scan),
        previous.confidence != finding.confidence do
      assert_grade_change(previous.confidence, finding)
    end

    actual = if settings[:out] in [nil, ""], do: stdout, else: File.read!(settings[:out])
    assert_output(settings[:format], actual, report)
  end

  # Verbose text can describe new paths. Its formatting has separate tests.
  defp assert_output("txt", _, _), do: :ok

  defp assert_output(format, actual, report) do
    workspace = System.get_env("GITHUB_WORKSPACE") || File.cwd!()
    rendered = Sobelow.Report.render(report, format, github_workspace: workspace) || ""

    case format do
      "json" -> assert Jason.decode!(actual) == Jason.decode!(rendered)
      "sarif" -> assert sarif_sites(actual) == sarif_sites(rendered)
      editor when editor in ["compact", "flycheck"] -> assert lines(actual) == lines(rendered)
      _ -> assert String.trim_trailing(actual) == String.trim_trailing(rendered)
    end
  end

  defp lines(text), do: text |> String.split("\n", trim: true) |> Enum.sort()

  defp sarif_sites(text) do
    %{"runs" => [run]} = Jason.decode!(text)

    # Grades and traces are checked against their evidence above.
    run["results"] |> Enum.map(&Map.drop(&1, ["level", "codeFlows"])) |> Enum.sort()
  end

  defp assert_grade_change(_, %{confidence: :high} = finding) do
    assert finding.evidence in [:request_path, :event_path]
    assert finding.code_flows != []
  end

  defp assert_grade_change(:high, %{confidence: :medium} = finding) do
    assert finding.evidence == :unresolved
    assert finding.code_flows == []
  end

  defp assert_grade_change(_, %{confidence: :low} = finding) do
    assert finding.evidence == :literal_argument
    assert finding.code_flows == []
  end

  defp occurrence(finding) do
    {finding.type, finding.filename, finding.vuln_line_no, finding.vuln_col_no,
     finding.vuln_variable, finding.fingerprint, finding.legacy_fingerprint}
  end

  defp traces(findings) do
    for f <- findings, f.code_flows != [], do: {occurrence(f), f.code_flows}
  end

  # These are named, so a previous scan's process would silently be reused with
  # its accumulated findings. Stopping normally avoids killing the linked test
  # process.
  defp stop_state_processes do
    Enum.each(@state_processes, fn mod ->
      case Process.whereis(mod) do
        nil -> :ok
        pid -> safe_stop(pid)
      end
    end)
  end

  defp safe_stop(pid) do
    GenServer.stop(pid, :normal, 1_000)
  catch
    :exit, _ -> :ok
  end

  defp restore_env(original_env) do
    Enum.each(Application.get_all_env(:sobelow), fn {key, _} ->
      Application.delete_env(:sobelow, key)
    end)

    Enum.each(original_env, fn {key, value} ->
      Application.put_env(:sobelow, key, value)
    end)
  end
end
