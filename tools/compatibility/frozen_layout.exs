# Runs on the original Sobelow revision. Only construct parser inputs.
# No project compilation, scanner rule, output renderer or version check.
defmodule FrozenLayout do
  alias Sobelow.Scan

  def run([root, out]) do
    for {key, value} <- [
          root: root,
          format: "json",
          skip: false,
          router: :none,
          include_mix_tasks: true,
          include_scripts: true
        ],
        do: Application.put_env(:sobelow, key, value)

    Scan.with_scan(fn ->
      %{files: files, templates: templates} = Scan.Discovery.prepare(root <> "/", [])
      %{diagnostics: [], counts: counts} = Scan.report()
      true = counts.scanned == length(files) + map_size(templates)

      functions =
        for file <- files,
            context <- file.scan_contexts,
            {{kind, loc, _} = fun, _} <- context.functions do
          controller =
            if context.controller?,
              do: file.filename |> String.replace_suffix("_controller.ex", "") |> Path.basename()

          row(
            Path.relative_to(file.file_path, root),
            loc,
            {kind, fun, controller, context.controller?}
          )
        end

      prefix = Sobelow.Utils.normalize_path(root) <> "/"

      views =
        for {file, meta} <- templates,
            do: row(String.replace_prefix(file, prefix, ""), [], {:template, meta.ast})

      configs =
        for path <- Path.wildcard(Path.join(root, "config/*.exs")),
            Path.basename(path) not in ~w(dev.exs test.exs dev.secret.exs test.secret.exs) do
          row(Path.relative_to(path, root), [], Sobelow.Parse.ast(path))
        end

      true = Enum.all?(configs, fn [_, _, _, hash] -> hash != digest({}) end)
      File.write!(out, Jason.encode!(functions ++ views ++ configs))
    end)
  end

  defp row(file, loc, input) do
    [file, loc[:line] || 1, loc[:column] || 1, digest(input)]
  end

  defp digest(input), do: :crypto.hash(:sha256, :erlang.term_to_binary(input)) |> Base.encode16()
end

FrozenLayout.run(System.argv())
