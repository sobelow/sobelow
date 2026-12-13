defmodule Sobelow.Scan do
  @moduledoc false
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
      snapshot: request.snapshot != false,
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
  def increment(key), do: if(table = current(), do: count(table, key))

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
    concurrency = System.schedulers_online()
    chunk_size = max(1, min(16, div(length(values), concurrency)))

    values
    |> Enum.chunk_every(chunk_size)
    |> Task.async_stream(fn chunk -> attach(table, fn -> Enum.map(chunk, fun) end) end,
      max_concurrency: concurrency,
      timeout: :infinity
    )
    |> Enum.flat_map(fn
      {:ok, values} -> values
      {:exit, reason} -> exit(reason)
    end)
  end

  def fetch(key, fun) do
    if table = current() do
      case :ets.lookup(table, {:cache, key}) do
        [{_, value}] ->
          count(table, :cache_hits)
          value

        [] ->
          count_miss(table, key)
          value = fun.()

          if :ets.insert_new(table, {{:cache, key}, value}) do
            value
          else
            :ets.lookup_element(table, {:cache, key}, 2)
          end
      end
    else
      fun.()
    end
  end

  def source(path), do: fetch({:source, Path.expand(path)}, fn -> Sobelow.IO.read_file(path) end)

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

  def record(path, status, message \\ nil) do
    if table = current() do
      key = {:file, Path.expand(path)}
      # A secondary consumer cannot undo an ignore or a parse diagnostic.
      from = if status == :unparseable, do: [:pending, :scanned], else: [:pending]

      Enum.each(from, fn previous ->
        :ets.select_replace(table, [{{key, previous, :_}, [], [{:const, {key, status, message}}]}])
      end)
    end

    :ok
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
        {{:file, file}, status, message} when status in [:unreadable, :unparseable] ->
          [%{file: file, status: status, message: message}]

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
  defp count(table, key) do
    counter = {:stat, key, self()}
    :ets.update_counter(table, counter, {2, 1}, {counter, 0})
  end
end
