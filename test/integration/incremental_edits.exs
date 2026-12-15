# Differential replay in disposable projects. The input is a seed and edit
# count, never a path. Fail at the first difference with enough to replay it.
defmodule Sobelow.IncrementalEditReplay do
  @moduledoc false

  alias Sobelow.{Baseline, Report}

  @choices [
    :caller,
    :import,
    :return,
    :overlap,
    :helper,
    :rename,
    :template,
    :preferred,
    :live,
    :decoder,
    :lock,
    :skip,
    :script,
    :broken
  ]
  @selections [[], ["Traversal"], ["XSS.Raw"], ["Misc.BinToTerm"], ["Traversal", "XSS"]]
  @helper "defmodule Store do\n def read(path), do: File.read(path)\nend"
  @decoder "defmodule Decoder do\n def read(value), do: Plug.Crypto.non_executable_binary_to_term(value, [:safe])\nend"
  @limit 64 * 1024

  def run(seed, edits) do
    for workspace <- [false, true] do
      :rand.seed(:exsss, {seed, 1, 2})

      root =
        Path.join(
          System.tmp_dir!(),
          "sobelow-edits-" <> Base.url_encode64(:crypto.strong_rand_bytes(12))
        )

      File.mkdir!(root)

      try do
        projects =
          if workspace, do: Enum.map(~w(apps/a apps/b), &Path.join(root, &1)), else: [root]

        Enum.each(projects, &create/1)
        options = [root: root, workspace: workspace, router: :none, skip: true]
        {:ok, first} = Sobelow.scan([incremental: true] ++ options)
        :complete = first.status

        {:ok, data} =
          Baseline.export(first, owner: "team", reason: "review", expires: "2099-01-01")

        write(root, "review.json", data)

        skips =
          for finding <- first.findings,
              finding.rule == Sobelow.Traversal.FileModule,
              into: %{} do
            {Path.expand(finding.path, root), finding}
          end

        initial = {first.incremental, %{checks_reused: 0, evictions: 0, max_bytes: 0}}

        {_, totals} =
          Enum.reduce(1..edits, initial, fn step, {previous, stats} ->
            project = Enum.random(projects)
            action = Enum.random(@choices)
            mutate(action, project, Map.fetch!(skips, Path.join(project, "lib/store.ex")))
            opts = selection(options, project, step)
            limit = Enum.random([@limit, @limit, @limit, 8192, 2048])
            label = {seed, workspace, step, action}
            report = compare(opts, previous, limit, label)
            if action == :broken, do: File.rm!(Path.join(project, "lib/broken.ex"))
            {report.incremental, count(stats, report)}
          end)

        IO.puts(
          Jason.encode!(Map.merge(totals, %{workspace: workspace, edits: edits, seed: seed}))
        )
      after
        File.rm_rf!(root)
      end
    end
  end

  defp compare(opts, previous, limit, label) do
    {:ok, fresh} = Sobelow.scan(opts)
    {:ok, result} = Sobelow.scan([incremental: previous || true, max_cache_bytes: limit] ++ opts)
    public = fresh |> Map.from_struct() |> Map.drop([:stats, :snapshot, :incremental])
    diff = for {key, value} <- public, Map.fetch!(result, key) !== value, do: key
    work = Map.get(result.stats, :checks_run, 0) + Map.get(result.stats, :checks_reused, 0)
    size = if result.incremental, do: :erlang.external_size(result.incremental), else: 0

    unless diff == [] and Report.render(result, "json-v2") == Report.render(fresh, "json-v2") and
             work == Map.get(fresh.stats, :checks_run, 0) and size == result.stats.cache_bytes and
             size <= limit and (result.status == :complete or size == 0) do
      raise "mismatch at #{inspect(label)}, fields #{inspect(diff)}, work #{work}, cache #{size}/#{limit}"
    end

    result
  end

  defp count(stats, report) do
    stats
    |> Map.update(report.status, 1, &(&1 + 1))
    |> Map.update!(:checks_reused, &(&1 + Map.get(report.stats, :checks_reused, 0)))
    |> Map.update!(:evictions, &(&1 + report.stats.evictions))
    |> Map.update!(:max_bytes, &max(&1, report.stats.cache_bytes))
  end

  defp selection(opts, project, step) do
    ignored = Path.join(project, "lib/entry.ex")

    Keyword.merge(opts,
      only: Enum.at(@selections, rem(div(step, 13), length(@selections))),
      ignore_files: Enum.random([[], [], [], [ignored]]),
      skip: rem(step, 29) != 0,
      baseline: Enum.random(["review.json", nil]),
      as_of: Enum.random([~D[2098-12-31], ~D[2099-01-01]]),
      include_scripts: rem(step, 3) == 0,
      strict: Enum.random([false, true]),
      threshold: Enum.random([:low, :medium, :high]),
      exit: Enum.random([false, :low, :high])
    )
  end

  defp create(root) do
    for dir <- ~w(lib/page_html lib/alternate scripts), do: File.mkdir_p!(Path.join(root, dir))
    write(root, "mix.exs", "defmodule DemoProject do\n def project, do: [app: :demo]\nend")
    write(root, "lib/store.ex", @helper)
    write(root, "lib/decoder.ex", @decoder)
    write(root, "lib/choose.ex", "defmodule Select do\n def path(x), do: x\nend")
    write(root, "lib/page_html/show.html.heex", "{raw(@name)}")
    caller(root, "Select.path(params)", "Store.read")
  end

  defp caller(root, argument, call) do
    import = if call == "read", do: "import Store, only: [read: 1]"

    write(root, "lib/entry.ex", """
    defmodule Entry do
      use Web, :controller
      #{import}
      def show(conn, params), do: {#{call}(#{argument}), Decoder.read(conn.params["v"])}
    end
    """)

    write(root, "lib/page_controller.ex", """
    defmodule PageController do
      use Web, :controller
      def show(conn, params), do: render(conn, :show, name: #{argument})
    end
    """)
  end

  defp mutate(:caller, root, _) do
    argument = Enum.random(["Select.path(params)", "params", "0", "Select.path(42)"])
    caller(root, argument, Enum.random(["Store.read", "read"]))
  end

  defp mutate(:import, root, _),
    do: choose(root, "lib/shadow.ex", [nil, "defmodule Entry do\n def read(x), do: x\nend"])

  defp mutate(:return, root, _),
    do:
      choose(root, "lib/choose.ex", [
        nil,
        "defmodule Select do\n def path(x), do: x\nend",
        "defmodule Select do\n def path(_), do: 0\nend"
      ])

  defp mutate(:overlap, root, _),
    do: choose(root, "lib/overlap.ex", [nil, ~S|defmodule Store do
      def read(path, mode \\ :plain), do: {path, mode}
    end|])

  defp mutate(:helper, root, _) do
    write(root, "lib/alternate/store.ex", nil)

    choose(root, "lib/store.ex", [
      nil,
      @helper,
      "\n" <> @helper,
      String.replace(@helper, "def read", "# sobelow_skip [\"Traversal\"]\n def read")
    ])
  end

  defp mutate(:rename, root, _) do
    write(root, "lib/store.ex", nil)
    write(root, "lib/alternate/store.ex", @helper)
  end

  defp mutate(:template, root, _),
    do: choose(root, "lib/page_html/show.html.heex", ["{raw(@name)}", "{raw(@other)}", nil])

  defp mutate(:preferred, root, _),
    do: choose(root, "lib/page_html/show.html.eex", ["<%= @name %>", "<%= raw(@name) %>", nil])

  defp mutate(:live, root, _) do
    value = Enum.random(["payload", "Select.path(payload)", "0"])

    choose(root, "lib/item_live.ex", [
      nil,
      """
      defmodule ItemLive do
        use Phoenix.LiveView
        def handle_params(params, _, _), do: Store.read(params)
        def handle_event("preview", payload, socket), do: {:noreply, assign(socket, :title, #{value})}
        def render(assigns), do: ~H"{raw(@title)}"
      end
      """
    ])
  end

  defp mutate(:decoder, root, _), do: choose(root, "lib/decoder.ex", [nil, @decoder])

  defp mutate(:lock, root, _),
    do: choose(root, "mix.lock", ["%{}", ~s|%{ecto: {:hex, :ecto, "2.2.0"}}|])

  defp mutate(:skip, root, skip),
    do:
      choose(root, ".sobelow-skips", [nil, to_string(skip.fingerprint), skip.legacy_fingerprint])

  defp mutate(:script, root, _),
    do: choose(root, "scripts/task.exs", [nil, "File.read(path)", ":ok"])

  defp mutate(:broken, root, _), do: write(root, "lib/broken.ex", "def broken(")

  defp choose(root, path, values), do: write(root, path, Enum.random(values))

  defp write(root, path, nil) do
    File.rm(Path.join(root, path))
    :ok
  end

  defp write(root, path, value), do: File.write!(Path.join(root, path), value)
end

[seed, edits] = Enum.map(System.argv(), &String.to_integer/1)
true = edits > 0
Sobelow.IncrementalEditReplay.run(seed, edits)
