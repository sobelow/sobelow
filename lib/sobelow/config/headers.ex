defmodule Sobelow.Config.Headers do
  @moduledoc """
  # Missing Secure HTTP Headers

  By default, Phoenix HTTP responses contain a number of
  secure HTTP headers that attempt to mitigate XSS,
  click-jacking, and content-sniffing attacks.

  Missing Secure HTTP Headers is flagged by `sobelow` when
  a pipeline accepts "html" requests, but does not implement
  the `:put_secure_browser_headers` plug.

  Secure Headers checks can be ignored with the following
  command:

      $ mix sobelow -i Config.Headers

  False positives can be ignored at the pipeline level by
  adding a `# sobelow_skip` comment:

      # sobelow_skip ["Config.Headers"]
      pipeline :browser do
        ...
      end

  This requires the `--skip` flag. Listing the parent `Config`
  module instead skips every Config check on that pipeline.
  """
  alias Sobelow.Config

  @uid 7
  @finding_type "Config.Headers: Missing Secure Browser Headers"

  use Sobelow.Finding.Definition

  @doc "Report HTML pipelines without the secure browser headers plug."
  @spec run(Path.t()) :: :ok
  def run(router), do: findings(router) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Path.t()) :: [Sobelow.Finding.t()]
  def findings(router) do
    finding = Finding.init(@finding_type, Utils.normalize_path(router))

    Config.pipeline_findings(router, __MODULE__, fn pipeline ->
      if vuln_pipeline?(pipeline), do: pipeline_finding(pipeline, finding)
    end)
  end

  defp vuln_pipeline?(pipeline) do
    Config.vuln_pipeline?(pipeline, :headers)
  end

  defp pipeline_finding({:pipeline, _, [pipeline_name, _]} = pipeline, finding) do
    %{
      finding
      | vuln_source: pipeline_name,
        vuln_line_no: Parse.get_fun_line(pipeline),
        vuln_col_no: Parse.get_fun_column(pipeline),
        fun_source: pipeline,
        fun_name: pipeline_name,
        attributes: %{pipeline: pipeline_name},
        confidence: :high
    }
  end
end
