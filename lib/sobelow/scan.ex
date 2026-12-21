defmodule Sobelow.Scan do
  @moduledoc false

  alias Sobelow.Parse.UncheckedTerms.Limits
  alias Sobelow.Scan.{Inputs, Packed}

  @key {__MODULE__, :table}
  @options_key {__MODULE__, :options}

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

  @doc "Bind request options before discovering project files and preparing scan workers."
  @spec configure_request(Sobelow.Request.t()) :: :ok
  def configure_request(request) do
    put_options(%{
      etf_limits: Map.take(request, Limits.keys()),
      snapshot: request.snapshot != false or request.incremental != false,
      incremental: request.incremental != false and request.rule_packs == [],
      root: request.root,
      normalized_root: Sobelow.Utils.normalize_path(request.root),
      ignored_files: Enum.map(request.ignore_files, &Path.expand(&1, request.root)),
      skip: request.skip,
      include_scripts: request.include_scripts,
      include_mix_tasks: request.include_mix_tasks,
      router: request.router
    })
  end

  @doc "Attach project settings and index template metadata for the current scan."
  @spec bind_project(map()) :: true
  def bind_project(project) do
    Process.get(@options_key)
    |> Map.merge(Map.take(project, [:app_name, :shared_root]))
    |> put_options()

    :ets.insert(
      current(),
      Enum.map(project.templates, fn {path, data} -> {{:template, path}, data} end)
    )
  end

  defp put_options(options) do
    :ets.insert(current(), {:options, options})
    Process.put(@options_key, options)
    :ok
  end

  @doc "Read an option from the attached request or return the default outside a scan."
  @spec option(atom(), term()) :: term()
  def option(key, default \\ nil), do: Map.get(Process.get(@options_key) || %{}, key, default)

  @doc "Check whether the attached request permits reuse of function results."
  @spec incremental?() :: boolean()
  def incremental?, do: option(:incremental, false)

  @doc "Record a diagnostic during a scan or write to standard error outside one."
  @spec warn(String.t(), atom(), Path.t() | nil) :: true | :ok
  def warn(message, status \\ :warning, file \\ nil) do
    if active?() do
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
  @doc "Record an analysis error and return the fallback when a check raises."
  @spec protect(Path.t(), atom(), fallback, (-> result)) :: result | fallback
        when result: term(), fallback: term()
  def protect(file, stage, fallback, fun) do
    fun.()
  rescue
    error ->
      warn("#{stage} failed (#{inspect(error.__struct__)})", :analysis_error, file)
      fallback
  end

  @doc "Count one rule evaluation when a scan is active."
  @spec checked() :: integer() | nil
  def checked, do: increment(:checks_run)

  @doc "Update this worker's counter and return its new value, or nil outside a scan."
  @spec increment(atom(), integer()) :: integer() | nil
  def increment(key, amount \\ 1), do: if(table = current(), do: count(table, key, amount))

  @doc "Read the available subset of the requested templates."
  @spec templates([Path.t()]) :: map()
  def templates(paths) do
    for path <- paths,
        {_, data} <- :ets.lookup(current(), {:template, path}),
        into: %{},
        do: {path, data}
  end

  @doc "Cache the normalized filename relative to the current scan root."
  @spec relative_filename(Path.t()) :: Path.t()
  def relative_filename(filename) do
    fetch({:relative_filename, filename}, fn ->
      filename
      |> String.replace_prefix(option(:normalized_root, ""), "")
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
    {{:cache, key}, :packed, Packed.new(value)}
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
      # A secondary consumer cannot undo an ignore or a parse diagnostic.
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
