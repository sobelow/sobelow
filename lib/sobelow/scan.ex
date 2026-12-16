defmodule Sobelow.Scan do
  @moduledoc false

  alias Sobelow.Parse.UncheckedTerms.Limits
  alias Sobelow.Scan.{Inputs, Packed}

  @key {__MODULE__, :table}
  @options_key {__MODULE__, :options}

  def with_scan(fun) do
    table = :ets.new(__MODULE__, [:set, :public, read_concurrency: true, write_concurrency: true])

    try do
      attach(table, fun)
    after
      :ets.delete(table)
    end
  end

  def current, do: Process.get(@key)
  def active?, do: current() != nil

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

  # Standalone parsing helpers have no request and never inherit CLI state.
  def option(key, default \\ nil), do: Map.get(Process.get(@options_key) || %{}, key, default)

  def incremental?, do: option(:incremental, false)

  def warn(message, status \\ :warning, file \\ nil) do
    if active?() do
      diagnostic = %{file: file, status: status, message: String.trim(message)}
      diagnostic(diagnostic)
    else
      IO.puts(:stderr, message)
    end
  end

  def diagnostic(item), do: :ets.insert(current(), {{:diagnostic, item}, true})

  # A rule failure must be observable without including the term that caused
  # it. Parser exceptions can contain snippets of sensitive configuration.
  def protect(file, stage, fallback, fun) do
    fun.()
  rescue
    error ->
      warn("#{stage} failed (#{inspect(error.__struct__)})", :analysis_error, file)
      fallback
  end

  def checked, do: increment(:checks_run)
  def increment(key, amount \\ 1), do: if(table = current(), do: count(table, key, amount))

  def templates(paths) do
    for path <- paths,
        {_, data} <- :ets.lookup(current(), {:template, path}),
        into: %{},
        do: {path, data}
  end

  def relative_filename(filename) do
    fetch({:relative_filename, filename}, fn ->
      filename
      |> String.replace_prefix(option(:normalized_root, ""), "")
      |> Sobelow.Utils.normalize_path()
    end)
  end

  # Preparation is bounded and ordered. The same scan cache/diagnostics are
  # attached to each worker, and source/template checks still run in phases.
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

  def source(path), do: fetch({:source, Path.expand(path)}, fn -> Inputs.read_file(path) end)

  def ignored_file?(path, ignored_files) do
    Path.expand(path) in ignored_files
  end

  def discover(paths, ignored?) do
    if table = current() do
      Enum.each(paths, fn path ->
        status = if ignored?.(path), do: :ignored, else: :pending
        :ets.insert_new(table, {{:file, Path.expand(path)}, status, nil})
      end)
    end

    paths
  end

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

  def finish_discovery do
    :ets.select_replace(current(), [
      {{{:file, :"$1"}, :pending, nil}, [], [{{{{:file, :"$1"}}, :unselected, nil}}]}
    ])
  end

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
  defp count(table, key, amount \\ 1) do
    counter = {:stat, key, self()}
    :ets.update_counter(table, counter, {2, amount}, {counter, 0})
  end
end
