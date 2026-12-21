defmodule Sobelow.Config.CSRF do
  @moduledoc """
  # Cross-Site Request Forgery

  In a Cross-Site Request Forgery (CSRF) attack, an untrusted
  application can cause a user's browser to submit requests or perform
  actions on the user's behalf.

  Read more about CSRF here:
  https://owasp.org/www-community/attacks/csrf

  Cross-Site Request Forgery is flagged by `sobelow` when
  a pipeline fetches a session, but does not implement the
  `:protect_from_forgery` plug.

  CSRF checks can be ignored with the following command:

      $ mix sobelow -i Config.CSRF

  False positives can be ignored at the pipeline level by
  adding a `# sobelow_skip` comment:

      # sobelow_skip ["Config.CSRF"]
      pipeline :api do
        ...
      end

  This requires the `--skip` flag. Listing the parent `Config`
  module instead skips every Config check on that pipeline.
  """
  alias Sobelow.Config

  @uid 5
  @finding_type "Config.CSRF: Missing CSRF Protections"

  use Sobelow.Finding.Definition

  @doc "Report session pipelines missing forgery protection."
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
    Config.vuln_pipeline?(pipeline, :csrf)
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
