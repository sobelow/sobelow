# One process owns one successor across a stream of unique file names.
# Sample only at an even step, after restoring the same evidence and
# collecting garbage. The file count and set of Elixir identifiers are fixed.
defmodule Sobelow.Benchmark.Retention do
  @moduledoc false

  def run(count) do
    path =
      Path.join(
        System.tmp_dir!(),
        "sobelow-retain-" <> Base.url_encode64(:crypto.strong_rand_bytes(12))
      )

    File.mkdir!(path)

    try do
      File.mkdir!(Path.join(path, "lib"))
      write(path, "mix.exs", "defmodule DemoProject do\n def project, do: [app: :demo]\nend")
      write(path, "lib/store.ex", "defmodule Store do\n def read(path), do: File.read(path)\nend")

      for n <- 1..16 do
        write(path, "lib/other_#{n}.ex", """
        defmodule Other#{n} do
          use Web, :controller
          def show(_, params), do: Map.fetch!(params, "key")
        end
        """)
      end

      IO.puts(
        "edits,cache_bytes,owner_bytes,binary_bytes,rss_kib,atoms,ets_bytes,vm_bytes,processes"
      )

      Enum.reduce(0..count, true, fn step, previous ->
        if step > 0, do: File.rm!(Path.join(path, name(step - 1)))
        value = if rem(step, 2) == 0, do: "params", else: "0"

        write(path, name(step), """
        defmodule Entry do
          use Web, :controller
          def show(_, params), do: Store.read(#{value})
        end
        """)

        next = scan(path, step, previous)
        if rem(step, 100) == 0, do: sample(step, next)
        next
      end)
    after
      File.rm_rf!(path)
    end
  end

  defp scan(root, step, previous) do
    {:ok, report} =
      Sobelow.scan(
        root: root,
        incremental: previous,
        router: :none,
        strict: true,
        exit: :high,
        max_cache_bytes: 4 * 1024 * 1024
      )

    :complete = report.status
    18 = report.counts.scanned
    true = report.exit_status == 1 - rem(step, 2)
    0 = report.stats.evictions

    if step > 0 do
      16 = report.stats.files_reused
      16 = report.stats.flow_files_reused
      2 = report.stats.files_checked
    end

    report.incremental
  end

  defp sample(step, cache) do
    :erlang.garbage_collect()
    {:memory, owner} = Process.info(self(), :memory)
    memory = :erlang.memory()
    processes = :erlang.system_info(:process_count)
    {rss, 0} = System.cmd("ps", ["-o", "rss=", "-p", System.pid()])
    atoms = :erlang.system_info(:atom_count)
    bytes = :erlang.external_size(cache)

    [
      step,
      bytes,
      owner,
      memory[:binary],
      String.trim(rss),
      atoms,
      memory[:ets],
      memory[:total],
      processes
    ]
    |> Enum.join(",")
    |> IO.puts()
  end

  defp name(step), do: "lib/entry_" <> String.pad_leading(to_string(step), 8, "0") <> ".ex"
  defp write(root, name, text), do: File.write!(Path.join(root, name), text)
end

[count] = System.argv()
Sobelow.Benchmark.Retention.run(String.to_integer(count))
