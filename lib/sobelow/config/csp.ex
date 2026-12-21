defmodule Sobelow.Config.CSP do
  @moduledoc """
  # Missing Content-Security-Policy

  Content-Security-Policy is an HTTP header that helps mitigate
  a number of attacks, including Cross-Site Scripting.

  Read more about CSP here:
  https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP

  Missing Content-Security-Policy is flagged by `sobelow` when
  a pipeline implements the `:put_secure_browser_headers` plug,
  but does not provide a Content-Security-Policy header in the
  custom headers map.

  When it comes to CSP, just about any policy is better than none.
  If you are unsure about which policy to use, the following
  mitigates most typical XSS vectors:

  `plug :put_secure_browser_headers, %{"content-security-policy" => "default-src 'self'"}`

  Documentation on the `put_secure_browser_headers` plug function
  can be found here:
  https://hexdocs.pm/phoenix/Phoenix.Controller.html#put_secure_browser_headers/2

  Content-Security-Policy checks can be ignored with the following command:

      $ mix sobelow -i Config.CSP

  False positives can be ignored at the pipeline level by
  adding a `# sobelow_skip` comment:

      # sobelow_skip ["Config.CSP"]
      pipeline :browser do
        ...
      end

  This requires the `--skip` flag. Listing the parent `Config`
  module instead skips every Config check on that pipeline.
  """
  alias Sobelow.Config

  @uid 3
  @finding_type "Config.CSP: Missing Content-Security-Policy"

  use Sobelow.Finding.Definition

  @doc "Report missing content security policies in router pipelines."
  @spec run(Path.t()) :: :ok
  def run(router), do: findings(router) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Path.t()) :: [Sobelow.Finding.t()]
  def findings(router) do
    meta_file = Parse.ast(router) |> Parse.get_meta_funs()
    finding = Finding.init(@finding_type, Utils.normalize_path(router))

    Config.pipeline_findings(router, __MODULE__, fn pipeline ->
      pipeline |> check_vuln_pipeline(meta_file) |> pipeline_finding(finding)
    end)
  end

  @doc "Return the decision, confidence, header plug and original pipeline for a CSP check."
  @spec check_vuln_pipeline(Macro.t(), map()) ::
          {boolean(), Sobelow.Finding.confidence(), Macro.t(), Macro.t()}
  def check_vuln_pipeline({:pipeline, _, [_name, [do: block]]} = pipeline, meta_file) do
    {vuln?, conf, plug} =
      Config.get_plug_list(block)
      |> Enum.find(&header_plug?/1)
      |> missing_csp_status(meta_file)

    {vuln?, conf, plug, pipeline}
  end

  defp header_plug?({:plug, _, [:put_secure_browser_headers]}), do: true
  defp header_plug?({:plug, _, [:put_secure_browser_headers, _]}), do: true
  defp header_plug?(_), do: false

  defp missing_csp_status({_, _, [:put_secure_browser_headers]} = plug, _),
    do: {true, :high, plug}

  defp missing_csp_status({_, _, [:put_secure_browser_headers, {:%{}, _, opts}]} = plug, _) do
    {missing?, confidence} = csp_status(opts)
    {missing?, confidence, plug}
  end

  defp missing_csp_status({_, _, [:put_secure_browser_headers, {:@, _, opts}]} = plug, meta_file) do
    [{attr, _, nil} | _] = opts

    headers =
      Enum.find_value(meta_file.module_attrs, fn mod_attr ->
        case mod_attr do
          {^attr, _, [{:%{}, _, definition}]} -> definition
          _ -> nil
        end
      end)

    {missing?, confidence} = csp_status(headers)
    {missing?, confidence, plug}
  end

  defp missing_csp_status({_, _, [:put_secure_browser_headers, _]} = plug, _),
    do: {true, :low, plug}

  defp missing_csp_status(plug, _), do: {false, :high, plug}

  defp csp_status(nil), do: {true, :low}

  defp csp_status(headers) do
    header =
      Enum.find(headers, fn
        {key, _} when is_binary(key) -> String.downcase(key) == "content-security-policy"
        _ -> false
      end)

    case header do
      nil -> {true, :high}
      {_, value} when is_binary(value) -> {String.trim(value) == "", :high}
      {_, nil} -> {true, :high}
      {_, _dynamic} -> {true, :low}
    end
  end

  defp pipeline_finding(
         {true, confidence, plug, {:pipeline, _, [pipeline_name, _]} = pipeline},
         finding
       ) do
    %{
      finding
      | vuln_source: :put_secure_browser_headers,
        vuln_line_no: Parse.get_fun_line(plug),
        vuln_col_no: Parse.get_fun_column(plug),
        fun_source: pipeline,
        fun_name: pipeline_name,
        attributes: %{pipeline: pipeline_name},
        confidence: confidence
    }
  end

  defp pipeline_finding(_, _), do: nil
end
