defmodule Sobelow.Scan do
  @moduledoc false

  alias Sobelow.Parse.UncheckedTerms.Limits
  alias Sobelow.Scan.{Inputs, Packed}

  @key {__MODULE__, :table}
  @options_key {__MODULE__, :options}
  @lock_key {__MODULE__, :exclusive}

  # The CLI environment and the named collectors are shared within this VM.
  # Workers participate in their owner's scan, never in the top-level lock.
  @doc """
  Serialize top-level legacy scans in this VM while allowing nested calls by the same owner.
  """
  @spec exclusive((-> result)) :: result | :aborted when result: term()
  def exclusive(fun) do
    if Process.get(@lock_key) do
      fun.()
    else
      :global.trans(
        {@lock_key, self()},
        fn ->
          Process.put(@lock_key, true)

          try do
            fun.()
          after
            Process.delete(@lock_key)
          end
        end,
        [node()]
      )
    end
  end

  @doc "Give a callback a fresh ETS table and delete it when the scan ends."
  @spec with_scan((-> result)) :: result when result: term()
  def with_scan(fun) do
    table = :ets.new(__MODULE__, [:set, :public, read_concurrency: true, write_concurrency: true])

    try do
      attach(table, fun)
    after
      :ets.delete(table)
    end
  end

  @doc "Return the table attached to this process, if any."
  @spec current() :: :ets.tid() | nil
  def current, do: Process.get(@key)

  @doc "Check whether this process participates in a scan."
  @spec active?() :: boolean()
  def active?, do: current() != nil

  @doc """
  Run a worker with the supplied scan state, restoring its previous table and options
  afterward.
  """
  @spec attach(:ets.tid() | nil, (-> result)) :: result when result: term()
  def attach(table, fun) do
    previous = current()
    previous_options = Process.get(@options_key)

    options =
      if table do
        case :ets.lookup(table, :options) do
          [{:options, options}] -> options
          [] -> nil
        end
      end

    Process.put(@key, table)
    Process.put(@options_key, options)

    try do
      fun.()
    after
      Process.put(@key, previous)
      Process.put(@options_key, previous_options)
    end
  end

  @doc "Bind legacy settings, enabled checks and existing skips before workers start."
  @spec configure([module()], map(), [module()]) :: :ok
  def configure(categories, overrides \\ %{}, ignored_checks \\ []) do
    env = Map.merge(Map.new(Application.get_all_env(:sobelow)), overrides)
    ignored = Enum.uniq(Sobelow.ignored_modules() ++ ignored_checks)
    {_, ignored_fingerprints} = Sobelow.Fingerprint.value()

    :ets.insert(current(), Enum.map(ignored_fingerprints, &{{:ignored_fingerprint, &1}, true}))
    bind(categories, env, ignored)
  end

  @doc """
  Bind isolated request and project options, leaving strictness for the final report decision.
  """
  @spec configure_request(Sobelow.Request.t(), map()) :: :ok
  def configure_request(request, project \\ %{}) do
    env = %{
      engine: :next,
      etf_limits: Map.take(request, Limits.keys()),
      snapshot: request.snapshot != false or request.incremental != false,
      incremental: request.incremental != false and request.rule_packs == [],
      root: request.root,
      app_name: Map.get(project, :app_name),
      shared_root: Map.get(project, :shared_root),
      ignored_files: Enum.map(request.ignore_files, &Path.expand(&1, request.root)),
      skip: request.skip,
      include_scripts: request.include_scripts,
      include_mix_tasks: request.include_mix_tasks,
      router: request.router,
      strict: false
    }

    ignored = Sobelow.Registry.ignored(request.only, request.ignore)
    bind(Sobelow.Registry.categories(), env, ignored ++ Map.get(project, :ignored_checks, []))
  end

  defp bind(categories, env, ignored) do
    checks =
      Map.new(categories, fn category -> {category, category.finding_modules() -- ignored} end)

    options = %{
      env: env,
      ignored: ignored,
      checks: checks,
      root: Sobelow.Utils.normalize_path(Map.get(env, :root, ""))
    }

    :ets.insert(current(), {:options, options})
    Process.put(@options_key, options)
    :ok
  end

  @doc "Check whether the attached scan uses the isolated engine."
  @spec next?() :: boolean()
  def next?, do: match?(%{env: %{engine: :next}}, Process.get(@options_key))

  @doc "Check whether the attached request permits reuse of function results."
  @spec incremental?() :: boolean()
  def incremental?,
    do: match?(%{env: %{engine: :next, incremental: true}}, Process.get(@options_key))

  @doc "Record a diagnostic in isolated mode or write a legacy warning to standard error."
  @spec warn(String.t(), atom(), Path.t() | nil) :: true | :ok
  def warn(message, status \\ :warning, file \\ nil) do
    if next?() do
      diagnostic = %{file: file, status: status, message: String.trim(message)}
      diagnostic(diagnostic)
    else
      IO.puts(:stderr, message)
    end
  end

  @doc "Store a diagnostic once in the current scan."
  @spec diagnostic(map()) :: true
  def diagnostic(item), do: :ets.insert(current(), {{:diagnostic, item}, true})

  # A rule failure must be observable without including the term that caused
  # it. Parser exceptions can contain snippets of sensitive configuration.
  @doc """
  Retain a failure diagnostic and use the fallback for isolated scans. Legacy exceptions
  propagate.
  """
  @spec protect(Path.t(), atom(), fallback, (-> result)) :: result | fallback
        when result: term(), fallback: term()
  def protect(file, stage, fallback, fun) do
    fun.()
  rescue
    error ->
      if next?() do
        warn("#{stage} failed (#{inspect(error.__struct__)})", :analysis_error, file)
        fallback
      else
        reraise error, __STACKTRACE__
      end
  end

  @doc "Count one rule evaluation when a scan is active."
  @spec checked() :: integer() | nil
  def checked, do: increment(:checks_run)

  @doc "Count the outcome of a rule invocation and return only fully prepared findings."
  @spec finish_check([Sobelow.Finding.t()] | :failed) :: [Sobelow.Finding.t()]
  def finish_check(:failed) do
    increment(:checks_failed)
    []
  end

  def finish_check(findings) do
    checked()
    findings
  end

  @doc "Update this worker's counter and return its new value, or nil outside a scan."
  @spec increment(atom(), integer()) :: integer() | nil
  def increment(key, amount \\ 1), do: if(table = current(), do: count(table, key, amount))

  @doc "Store template metadata by path for concurrent render checks."
  @spec index_templates(map()) :: true
  def index_templates(templates) do
    :ets.insert(current(), Enum.map(templates, fn {path, data} -> {{:template, path}, data} end))
  end

  @doc "Read the available subset of the requested templates."
  @spec templates([Path.t()]) :: map()
  def templates(paths) do
    for path <- paths,
        {_, data} <- :ets.lookup(current(), {:template, path}),
        into: %{},
        do: {path, data}
  end

  @doc """
  Read from the attached options or use the application environment outside a configured scan.
  """
  @spec env(atom()) :: term()
  def env(key) do
    case Process.get(@options_key) do
      %{env: env} -> Map.get(env, key)
      _ -> Application.get_env(:sobelow, key)
    end
  end

  @doc """
  Return the bound exclusion list, evaluating the fallback only when settings are unavailable.
  """
  @spec ignored((-> [module()])) :: [module()]
  def ignored(fallback) do
    case Process.get(@options_key) do
      %{ignored: ignored} -> ignored
      _ -> fallback.()
    end
  end

  @doc "Return the selected checks for a category, computing them on demand if absent."
  @spec allowed_checks(module(), (-> [module()])) :: [module()]
  def allowed_checks(category, fallback) do
    case Process.get(@options_key) do
      %{checks: checks} -> Map.get_lazy(checks, category, fallback)
      _ -> fallback.()
    end
  end

  @doc "Look up a saved skip in the attached table or the named legacy collector."
  @spec ignored_fingerprint?(String.t()) :: boolean()
  def ignored_fingerprint?(fingerprint) do
    case Process.get(@options_key) do
      options when is_map(options) -> :ets.member(current(), {:ignored_fingerprint, fingerprint})
      _ -> Sobelow.Fingerprint.member?(fingerprint)
    end
  end

  @doc "Return the path prefix used by historical skip identities."
  @spec normalized_root() :: Path.t()
  def normalized_root do
    case Process.get(@options_key) do
      %{root: root} -> root
      _ -> Sobelow.Utils.get_root() |> Sobelow.Utils.normalize_path()
    end
  end

  @doc "Cache the normalized filename relative to the current scan root."
  @spec relative_filename(Path.t()) :: Path.t()
  def relative_filename(filename) do
    fetch({:relative_filename, filename}, fn ->
      normalized_root()
      |> (&String.replace_prefix(filename, &1, "")).()
      |> Sobelow.Utils.normalize_path()
    end)
  end

  # Preparation is bounded and ordered. The same scan cache/diagnostics are
  # attached to each worker, and source/template checks still run in phases.
  @doc "Prepare items in order with bounded workers that share the scan and input observer."
  @spec map([input], (input -> output)) :: [output] when input: term(), output: term()
  def map([], _fun), do: []
  def map([value], fun), do: [fun.(value)]

  def map(values, fun) do
    table = current()
    observer = Inputs.observer()
    concurrency = System.schedulers_online()
    chunk_size = max(1, min(16, div(length(values), concurrency)))

    values
    |> Enum.chunk_every(chunk_size)
    |> Task.async_stream(
      fn chunk ->
        Inputs.track(observer, fn -> attach(table, fn -> Enum.map(chunk, fun) end) end)
      end,
      max_concurrency: concurrency,
      timeout: :infinity
    )
    |> Enum.flat_map(fn
      {:ok, values} -> values
      {:exit, reason} -> exit(reason)
    end)
  end

  @doc "Cache the first published result for a key, optionally packing large isolated inputs."
  @spec fetch(term(), :direct | :compact, (-> value)) :: value when value: term()
  def fetch(key, storage \\ :direct, fun) do
    if table = current() do
      case :ets.lookup(table, {:cache, key}) do
        [row] ->
          count(table, :cache_hits)
          cached(row)

        [] ->
          count_miss(table, key)
          value = fun.()

          if :ets.insert_new(table, cache_row(key, value, storage)) do
            value
          else
            [row] = :ets.lookup(table, {:cache, key})
            cached(row)
          end
      end
    else
      fun.()
    end
  end

  # Only pack the source inputs retained after parallel discovery. Config
  # checks repeatedly read the same terms and benefit from direct access.
  defp cache_row(key, value, :compact) do
    if next?(), do: {{:cache, key}, :packed, Packed.new(value)}, else: {{:cache, key}, value}
  end

  defp cache_row(key, value, :direct), do: {{:cache, key}, value}
  defp cached({_, :packed, value}), do: Packed.read(value)
  defp cached({_, value}), do: value

  @doc "Read a source through the input observer and cache the result under its expanded path."
  @spec source(Path.t()) :: {:ok, binary()} | {:error, File.posix()}
  def source(path), do: fetch({:source, Path.expand(path)}, fn -> Inputs.read_file(path) end)

  @doc "Compare an expanded path with the configured exclusions."
  @spec ignored_file?(Path.t(), [Path.t()]) :: boolean()
  def ignored_file?(path, ignored_files) do
    Path.expand(path) in ignored_files
  end

  @doc "Register initial coverage for each new path and return the original paths."
  @spec discover([Path.t()], (Path.t() -> boolean())) :: [Path.t()]
  def discover(paths, ignored?) do
    if table = current() do
      Enum.each(paths, fn path ->
        status = if ignored?.(path), do: :ignored, else: :pending
        :ets.insert_new(table, {{:file, Path.expand(path)}, status, nil})
      end)
    end

    paths
  end

  @doc "Update file coverage without erasing an earlier ignore or parse diagnosis."
  @spec record(Path.t(), atom(), String.t() | nil, non_neg_integer() | keyword() | map() | nil) ::
          :ok
  def record(path, status, message \\ nil, position \\ nil) do
    if table = current() do
      key = {:file, Path.expand(path)}
      details = if status in [:unparseable, :unreadable], do: details(message, position)
      from = if status == :unparseable, do: [:pending, :scanned], else: [:pending]

      Enum.each(from, fn previous ->
        :ets.select_replace(table, [{{key, previous, :_}, [], [{:const, {key, status, details}}]}])
      end)
    end

    :ok
  end

  # Keep positions without passing parser tokens or exception fields to reports.
  defp details(message, line) when is_integer(line), do: %{message: message, line: line}

  defp details(message, position) do
    for key <- [:line, :column],
        is_integer(position[key]),
        into: %{message: message},
        do: {key, position[key]}
  end

  @doc "Mark pending files as unselected and return the number of transitions."
  @spec finish_discovery() :: non_neg_integer()
  def finish_discovery do
    :ets.select_replace(current(), [
      {{{:file, :"$1"}, :pending, nil}, [], [{{{{:file, :"$1"}}, :unselected, nil}}]}
    ])
  end

  @doc "Summarize file coverage and return diagnostics sorted by file, status and message."
  @spec report() :: %{counts: map(), diagnostics: [map()]}
  def report do
    files = if table = current(), do: :ets.match_object(table, {{:file, :_}, :_, :_}), else: []

    counts =
      Enum.reduce(
        files,
        %{scanned: 0, ignored: 0, unreadable: 0, unparseable: 0, pending: 0, unselected: 0},
        fn
          {_, status, _}, counts -> Map.update!(counts, status, &(&1 + 1))
        end
      )

    extra =
      if table, do: :ets.select(table, [{{{:diagnostic, :"$1"}, true}, [], [:"$1"]}]), else: []

    diagnostics =
      files
      |> Enum.flat_map(fn
        {{:file, file}, status, details} when status in [:unreadable, :unparseable] ->
          [Map.merge(details, %{file: file, status: status})]

        _ ->
          []
      end)
      |> Enum.concat(extra)
      |> Enum.sort_by(&{&1.file, &1.status, &1.message})

    %{counts: Map.put(counts, :discovered, length(files)), diagnostics: diagnostics}
  end

  @doc "Print legacy parse warnings and optionally a summary of coverage counts."
  @spec print_summary(boolean() | nil) :: :ok | nil
  def print_summary(enabled?) do
    %{counts: counts, diagnostics: diagnostics} = report()

    Enum.each(diagnostics, fn
      %{status: :unparseable, message: message} ->
        IO.puts(:stderr, "WARNING: #{message}; skipping it.")

      _ ->
        :ok
    end)

    if enabled? do
      fields =
        Enum.map_join(
          [:discovered, :scanned, :ignored, :unreadable, :unparseable, :pending, :unselected],
          ", ",
          fn key -> "#{key}: #{counts[key]}" end
        )

      IO.puts(:stderr, "Scan summary: " <> fields)
    end
  end

  @doc "Sum counters across workers in this scan."
  @spec stats() :: %{optional(atom()) => integer()}
  def stats do
    if table = current() do
      table
      |> :ets.match_object({{:stat, :_, :_}, :_})
      |> Enum.reduce(%{}, fn {{:stat, key, _worker}, value}, stats ->
        Map.update(stats, key, value, &(&1 + value))
      end)
    else
      %{}
    end
  end

  defp count_miss(_table, {:lexical, _}), do: :ok
  defp count_miss(table, {:source, _}), do: count(table, :source_reads)
  defp count_miss(_table, {:ast, _, _}), do: :ok
  defp count_miss(table, _), do: count(table, :cache_misses)
  # Per-worker counters avoid serializing every cache hit on one hot ETS key.
  @spec count(:ets.tid(), atom(), integer()) :: integer()
  defp count(table, key, amount \\ 1) do
    counter = {:stat, key, self()}
    :ets.update_counter(table, counter, {2, amount}, {counter, 0})
  end
end
