# Compiled only in the disposable scanner built by test/integration/extensions.exs.
# The fixture APIs are inert names. No code from a scan target is loaded.
defmodule Sobelow.Misc.ChoiceProbe do
  @moduledoc "Report a dynamic second argument to Choice.pick/2."
  @uid 991
  @finding_type "Misc.ChoiceProbe: Dynamic choice"

  use Sobelow.Finding

  def run(fun, meta), do: findings(fun, meta) |> Print.add_findings(__MODULE__)

  def confidence_policy(%{vuln_source: {_, _, [:preview, _]}}), do: :rule
  def confidence_policy(_), do: :infer

  def findings(fun, meta) do
    # Choice.pick(label, value)
    matches = Parse.get_fun_vars_and_meta(fun, 1, :pick, [:Choice])

    Finding.init(@finding_type, meta.filename, if(!meta.controller?, do: :low))
    |> Finding.multi_from_def(fun, matches)
    |> Enum.map(fn
      %{vuln_source: {_, _, [:preview, _]}} = finding ->
        # The preview mode changes the grade even when the argument has a path.
        %{finding | confidence: :medium}

      finding ->
        finding
    end)
  end
end

defmodule Sobelow.XSS.PreviewProbe do
  @moduledoc "Report a preview expression in a controller or external template."
  @uid 992
  @finding_type "XSS.PreviewProbe: Dynamic preview"

  use Sobelow.Finding

  def run(fun, meta, root, controller),
    do: findings(fun, meta, root, controller) |> Print.add_findings(__MODULE__)

  def run(meta), do: findings(meta) |> Print.add_findings(__MODULE__)

  def findings(_fun, _meta, _root, nil), do: []
  def findings(fun, meta, _root, _controller), do: preview(fun, meta)
  def findings(meta), do: preview(meta.ast, meta)

  defp preview(ast, meta) do
    # preview(value)
    matches = Parse.get_fun_vars_and_meta(ast, 0, :preview, nil)

    Finding.init(@finding_type, meta.filename, if(!meta.controller?, do: :low))
    |> Finding.multi_from_def(ast, matches)
  end
end

defmodule Sobelow.Config.PipelineProbe do
  @moduledoc "Identify the review pipeline."
  @uid 993
  @finding_type "Config.PipelineProbe: Review pipeline"

  use Sobelow.Finding

  def run(router), do: findings(router) |> Print.add_findings(__MODULE__)

  def findings(router) do
    Sobelow.Config.pipeline_findings(router, __MODULE__, fn
      {:pipeline, _, [:review, _]} = node ->
        %{
          Finding.init(@finding_type, Utils.normalize_path(router), :medium)
          | vuln_source: node,
            vuln_line_no: Parse.get_fun_line(node),
            vuln_col_no: Parse.get_fun_column(node),
            attributes: %{pipeline: :review}
        }

      _ ->
        nil
    end)
  end
end
