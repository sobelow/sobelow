defmodule Sobelow.Render do
  @moduledoc false

  alias Sobelow.{Print, Report, Utils}
  alias Sobelow.Render.{Fields, Machine, Structured}

  @version Mix.Project.config()[:version]

  @doc "Apply visibility and render a report in the requested format without rescanning."
  @spec render(Sobelow.Report.t(), String.t(), keyword()) :: String.t() | nil
  def render(%Report{} = report, format, options) do
    visible = Report.visible(report)
    root = Utils.normalize_path(report.root)

    case format do
      "txt" ->
        verbose = Keyword.get(options, :verbose, false)
        lines(visible, &Print.text(&1, Fields.headers(&1), root, verbose))

      "compact" ->
        lines(visible, &Print.compact/1)

      "flycheck" ->
        lines(visible, &Print.flycheck/1)

      "quiet" ->
        Machine.quiet(length(visible))

      "json-v2" ->
        Structured.json(report, visible, @version)

      "json" ->
        Machine.json(visible, @version)

      "sarif" ->
        Machine.sarif(
          visible,
          @version,
          root,
          report.diagnostics,
          report.status == :complete,
          report.custom_rule_descriptors
        )

      "github" ->
        base = Keyword.get_lazy(options, :github_workspace, &File.cwd!/0)
        Machine.github(visible, report.root, Path.expand(base))

      _ ->
        raise ArgumentError, "Unknown report format #{inspect(format)}"
    end
  end

  defp lines([], _), do: nil
  defp lines(findings, render), do: Enum.map_join(findings, "\n", render)
end
