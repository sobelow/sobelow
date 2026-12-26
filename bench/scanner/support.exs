defmodule Sobelow.Benchmark do
  @moduledoc false
  # This same harness also runs against the frozen tree without the new API.
  @compile {:no_warn_undefined, [Sobelow.Report, {Sobelow, :scan, 1}]}
  @profiles ~w(mixed config phoenix pipelines large-functions small-files heex)
  @formats ~w(quiet json sarif)
  # The base revision serialized these fields. New metadata is checked in
  # json-v2 and by the differential harness, not silently added to a v1 digest.
  @contract ~w(type confidence filename vuln_line_no vuln_col_no vuln_variable vuln_source fun_name fun_line_no fun_source fingerprint legacy_fingerprint code_flows)a

  @doc "Run and optionally compare the selected benchmark cases."
  @spec run([String.t()]) :: :ok
  def run(args) do
    {:ok, _} = Application.ensure_all_started(:ex_unit)

    {opts, rest, invalid} =
      OptionParser.parse(args,
        strict: [
          engine: :string,
          profile: :string,
          format: :string,
          files: :integer,
          endpoints: :integer,
          runs: :integer,
          reference: :string,
          save_reference: :string,
          out: :string,
          memory: :boolean
        ]
      )

    if rest != [] or invalid != [], do: raise("invalid benchmark arguments")
    engine = Keyword.get(opts, :engine, "legacy")
    if engine not in ~w(legacy next reuse), do: raise("unknown engine: #{engine}")
    profiles = select(Keyword.get(opts, :profile, "mixed"), @profiles)
    formats = select(Keyword.get(opts, :format, "quiet"), @formats)
    runs = Keyword.get(opts, :runs, 5)
    if runs < 1, do: raise("runs must be positive")
    runtime = %{"elixir" => System.version(), "otp" => System.otp_release()}
    {contracts, expected_evidence} = read_reference(opts[:reference], runtime)

    results =
      for profile <- profiles, format <- formats do
        root =
          Path.join(
            System.tmp_dir!(),
            "sobelow-bench-#{System.pid()}-#{System.unique_integer([:positive])}"
          )

        with_fixture(root, profile, opts, fn dimensions ->
          # Warm module loading outside the timed region. Reuse starts each
          # iteration with the very same immutable input snapshot.
          run = runner(root, format, engine)
          run.()
          measurements = for _ <- 1..runs, do: measure(root, format, run)
          signatures = Enum.map(measurements, & &1.signature) |> Enum.uniq()
          evidence = Enum.map(measurements, & &1.evidence_sha256) |> Enum.uniq()
          if length(evidence) != 1, do: raise("nondeterministic evidence: #{profile}/#{format}")

          if length(signatures) != 1,
            do: raise("nondeterministic findings/output: #{profile}/#{format}")

          signature = hd(signatures)
          evidence_sha256 = hd(evidence)
          key = profile <> "/" <> format

          if contracts && contracts[key] != signature,
            do: raise("findings/output changed: #{key}")

          if expected_evidence &&
               (is_nil(evidence_sha256) or expected_evidence[key] != evidence_sha256) do
            raise "versioned evidence changed: #{key}"
          end

          times = Enum.map(measurements, & &1.ms)
          memory = if opts[:memory], do: measure_memory(run), else: nil

          %{
            key: key,
            dimensions: dimensions,
            signature: signature,
            evidence_sha256: evidence_sha256,
            analysis: hd(measurements).analysis,
            median_ms: median(times),
            min_ms: Enum.min(times),
            max_ms: Enum.max(times),
            median_reductions: median(Enum.map(measurements, & &1.reductions)),
            sampled_memory: memory
          }
        end)
      end

    report = %{
      engine: engine,
      runtime: runtime,
      runs: runs,
      results: results,
      system: %{
        schedulers: System.schedulers_online(),
        architecture: to_string(:erlang.system_info(:system_architecture))
      }
    }

    if opts[:save_reference] do
      contracts = Map.new(results, &{&1.key, &1.signature})

      data = %{runtime: runtime, contracts: contracts}

      data =
        if engine == "legacy" do
          data
        else
          Map.put(data, :evidence, Map.new(results, &{&1.key, &1.evidence_sha256}))
        end

      File.write!(opts[:save_reference], Jason.encode!(data, pretty: true))
    end

    encoded = Jason.encode!(report, pretty: true)
    if opts[:out], do: File.write!(opts[:out], encoded), else: IO.puts(encoded)
  end

  defp read_reference(nil, _runtime), do: {nil, nil}

  defp read_reference(path, runtime) do
    reference = path |> File.read!() |> Jason.decode!()

    unless is_map(reference) and is_map(reference["contracts"]) and
             is_map(Map.get(reference, "evidence", %{})) do
      raise "invalid benchmark reference"
    end

    if reference["runtime"] != runtime, do: raise("reference runtime differs")
    {reference["contracts"], reference["evidence"]}
  end

  @doc "Generate a fixture in a new directory and remove it after the run."
  @spec with_fixture(Path.t(), String.t(), keyword(), (map() -> result)) :: result
        when result: var
  def with_fixture(root, profile, opts, fun) do
    File.mkdir!(root)

    try do
      fun.(fixture(root, profile, opts))
    after
      stop_state()
      File.rm_rf!(root)
    end
  end

  @doc "Return the middle sample or the mean of the two middle samples."
  @spec median(nonempty_list(number())) :: number()
  def median(samples) do
    sorted = Enum.sort(samples)
    count = length(sorted)
    index = div(count, 2)
    middle = Enum.at(sorted, index)
    if rem(count, 2) == 0, do: (Enum.at(sorted, index - 1) + middle) / 2, else: middle
  end

  defp select("all", choices), do: choices

  defp select(choice, choices) do
    if choice not in choices, do: raise("unknown selection: #{choice}")
    [choice]
  end

  defp runner(root, format, "legacy"), do: fn -> {scan(root, format), nil} end

  defp runner(root, format, engine) do
    opts = [root: root, router: :none]

    snapshot =
      if engine == "reuse" do
        {:ok, report} = Sobelow.scan([snapshot: true] ++ opts)
        report.snapshot
      else
        false
      end

    fn ->
      {:ok, report} = Sobelow.scan([snapshot: snapshot] ++ opts)

      output =
        case Sobelow.Report.render(report, format) do
          nil -> ""
          text -> text <> "\n"
        end

      {output, report}
    end
  end

  defp measure(root, format, run) do
    stop_state()
    {before, _} = :erlang.statistics(:reductions)
    {elapsed, {output, report}} = :timer.tc(run)
    {after_scan, _} = :erlang.statistics(:reductions)

    if report && report.status != :complete, do: raise("incomplete #{format} benchmark")

    evidence =
      if report do
        report |> Sobelow.Report.render("json-v2") |> Jason.decode!() |> canonical() |> digest()
      end

    %{
      ms: elapsed / 1000,
      reductions: after_scan - before,
      signature: signature(root, output, format, report),
      evidence_sha256: evidence,
      analysis:
        if(report,
          do: %{
            status: report.status,
            exit_status: report.exit_status,
            diagnostics: Enum.frequencies_by(report.diagnostics, & &1.status),
            stats: report.stats
          }
        )
    }
  end

  defp scan(root, format) do
    ExUnit.CaptureIO.capture_io(:stderr, fn ->
      output =
        ExUnit.CaptureIO.capture_io(fn ->
          # The frozen checkout predates --engine. The branch default may
          # change, so always select the named reference when available.
          engine =
            if Code.ensure_loaded?(Sobelow) and function_exported?(Sobelow, :scan, 1),
              do: ["--engine", "legacy"],
              else: []

          Mix.Tasks.Sobelow.run(
            engine ++ ["--private", "--root", root, "--no-router", "--format", format]
          )
        end)

      send(self(), {:benchmark_output, output})
    end)

    receive do
      {:benchmark_output, output} -> output
    end
  end

  defp signature(root, output, format, report) do
    findings =
      if report do
        report.findings
      else
        for {_, rows} <- Sobelow.FindingLog.log(), {_, finding, _} <- rows, do: finding
      end

    contracts =
      Enum.map(findings, fn finding ->
        finding
        |> Map.take(@contract)
        |> Map.update!(:filename, &normalize(&1, root))
        |> Map.update!(:code_flows, fn paths ->
          for steps <- paths do
            for {file, line, column, message} <- steps do
              {normalize(file, root), line, column, message}
            end
          end
        end)
      end)
      |> Enum.sort()

    rendered = if format in ["json", "sarif"], do: Jason.decode!(output), else: output

    %{
      "findings" => length(findings),
      "contracts_sha256" => contract_digest(contracts),
      "output_sha256" => rendered |> normalize(root) |> canonical() |> digest()
    }
  end

  # A large definition can appear in hundreds of rows. Keep one canonical
  # copy per definition and check equality before sharing it. Sorting and
  # the bytes included in the historical contract stay unchanged.
  defp contract_digest(contracts) do
    {canonical_rows, _} =
      Enum.map_reduce(contracts, %{}, fn row, cache ->
        key = {row.filename, row.fun_name, row.fun_line_no}
        source = row.fun_source

        {ast, cache} =
          case Map.get(cache, key) do
            {^source, ast} ->
              {ast, cache}

            _ ->
              ast = canonical(source)
              {ast, Map.put(cache, key, {source, ast})}
          end

        rest = canonical(Map.delete(row, :fun_source))
        {Enum.sort([{:fun_source, ast} | rest]), cache}
      end)

    digest(canonical_rows)
  end

  defp digest(term),
    do: :crypto.hash(:sha256, :erlang.term_to_binary(term)) |> Base.encode16(case: :lower)

  defp canonical(map) when is_map(map),
    do: map |> Enum.map(fn {k, v} -> {k, canonical(v)} end) |> Enum.sort()

  defp canonical(list) when is_list(list), do: Enum.map(list, &canonical/1)

  defp canonical(tuple) when is_tuple(tuple),
    do: tuple |> Tuple.to_list() |> Enum.map(&canonical/1) |> List.to_tuple()

  defp canonical(term), do: term

  defp normalize(map, root) when is_map(map),
    do: Map.new(map, fn {k, v} -> {k, normalize(v, root)} end)

  defp normalize(list, root) when is_list(list), do: Enum.map(list, &normalize(&1, root))

  defp normalize(string, root) when is_binary(string) do
    string
    |> String.replace(root <> "/", "")
    |> String.replace(String.trim_leading(root, "/") <> "/", "")
  end

  defp normalize(term, _root), do: term

  defp measure_memory(run) do
    stop_state()
    :erlang.garbage_collect()
    baseline = :erlang.memory(:total)
    owner = self()
    sampler = spawn_link(fn -> sample_memory(owner, baseline) end)
    run.()
    send(sampler, :stop)

    receive do
      {:peak_memory, peak} ->
        %{
          baseline_vm_bytes: baseline,
          peak_vm_bytes: peak,
          increase_bytes: max(0, peak - baseline),
          interval_ms: 5
        }
    end
  end

  defp sample_memory(owner, peak) do
    peak = max(peak, :erlang.memory(:total))

    receive do
      :stop -> send(owner, {:peak_memory, max(peak, :erlang.memory(:total))})
    after
      5 -> sample_memory(owner, peak)
    end
  end

  defp stop_state do
    for module <- [Sobelow.FindingLog, Sobelow.Fingerprint, Sobelow.MetaLog] do
      if pid = Process.whereis(module), do: GenServer.stop(pid, :normal)
    end
  end

  defp fixture(root, profile, opts) do
    write(
      root,
      "mix.exs",
      "defmodule Bench.MixProject do\n def project, do: [app: :bench]\nend\n"
    )

    {files, functions, endpoints} =
      case profile do
        "mixed" -> {Keyword.get(opts, :files, 200), 10, Keyword.get(opts, :endpoints, 400)}
        "config" -> {20, 10, 4000}
        "small-files" -> {1000, 2, 20}
        "large-functions" -> {10, 2, 20}
        "pipelines" -> {40, 10, 20}
        "phoenix" -> {24, 5, 20}
        "heex" -> {1, 1, 20}
      end

    if files < 1 or endpoints < 1, do: raise("fixture dimensions must be positive")

    controller? = profile in ["phoenix", "heex"]

    for index <- 1..files do
      if controller? do
        controller(root, index, functions, if(profile == "heex", do: 4000, else: 40))
      else
        functions = Enum.map_join(1..functions, "\n", &function(profile, &1))

        write(
          root,
          "lib/module#{index}.ex",
          "defmodule Bench.Module#{index} do\n#{functions}\nend\n"
        )
      end
    end

    settings =
      Enum.map_join(1..endpoints, "\n", fn index ->
        "config :bench, Bench.Web#{index}.Endpoint, https: [port: 443], force_ssl: true"
      end)

    write(root, "config/prod.exs", settings)

    %{
      source_files: files,
      functions_per_file: if(controller?, do: functions + 2, else: functions),
      endpoint_settings: endpoints,
      template_interpolations:
        if(profile == "heex", do: 4000, else: if(profile == "phoenix", do: files * 40, else: 0))
    }
  end

  defp function("pipelines", index) do
    pipeline = Enum.map_join(1..20, "\n", fn _ -> "|> String.trim()" end)
    "def read#{index}(path), do: path\n#{pipeline}\n|> File.read()"
  end

  defp function("large-functions", index) do
    statements =
      Enum.map_join(1..100, "\n", fn n ->
        "local#{n} = path\nFile.read(local#{n})\nif path != nil, do: String.to_atom(path)"
      end)

    "def read#{index}(path) do\n#{statements}\nend"
  end

  defp function(_profile, index), do: "def read#{index}(path), do: File.read(path)"

  defp controller(root, index, functions, interpolations) do
    functions =
      Enum.map_join(1..functions, "\n", fn n ->
        "def action#{n}(conn, params) do\n local = params\nFile.read(local[\"path\"])\nrender(conn, \"index.html\", name: params[\"name\"])\nend"
      end)

    write(root, "lib/bench_web/controllers/page#{index}_controller.ex", """
    defmodule Bench.Page#{index}Controller do
      use Bench.Web, :controller
      alias Plug.Conn, as: Connection
      import Phoenix.Controller
      #{functions}
      def response(conn, input), do: conn |> Connection.put_resp_content_type("text/html") |> Connection.send_resp(200, input)
      def inline(assigns), do: ~H"<section>{raw(@name)}</section>"
    end
    """)

    expressions =
      Enum.map_join(1..interpolations, "\n", fn n ->
        if rem(n, 2) == 0,
          do: "<span title={raw(@description)}>value</span>",
          else: "<span>{raw(@description)}</span>"
      end)

    write(root, "lib/bench_web/controllers/page#{index}_html/index.html.heex", """
    <%!-- {raw(@comment)} --%>
    <script>{raw(@script)}</script>
    <div phx-no-curly-interpolation>{raw(@disabled)}</div>
    <h1>{raw(@name)}</h1>
    <%= Phoenix.HTML.raw(@legacy) %>
    #{expressions}
    """)
  end

  defp write(root, relative, contents) do
    path = Path.join(root, relative)
    File.mkdir_p!(Path.dirname(path))
    File.write!(path, contents)
  end
end
