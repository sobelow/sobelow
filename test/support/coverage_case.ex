defmodule Sobelow.CoverageCase do
  @moduledoc false
  use ExUnit.CaseTemplate

  using do
    quote do
      import ExUnit.CaptureIO
      import Sobelow.CoverageCase
      alias Sobelow.{Finding, Parse, Print}
    end
  end

  def quoted(source), do: Code.string_to_quoted!(source, columns: true)

  def render_findings(findings, format, options \\ []) do
    {root, options} = Keyword.pop(options, :root, ".")
    {threshold, options} = Keyword.pop(options, :threshold, :low)

    report = %Sobelow.Report{
      root: root,
      status: :complete,
      threshold: threshold,
      strict: false,
      exit: false,
      exit_status: 0,
      rules: [],
      counts: %{},
      stats: %{},
      baseline: %{},
      inputs: %{},
      comparison: %{},
      findings: findings
    }

    Sobelow.Report.render(report, format, options)
  end

  def sarif_results(findings, root) do
    output = render_findings(findings, "sarif", root: root)
    %{"runs" => [%{"results" => results}]} = Jason.decode!(output)
    results
  end

  def with_scan(options, fun) do
    Sobelow.Scan.with_scan(fn ->
      {app_name, options} = Keyword.pop(options, :app_name, "basic")
      Sobelow.Scan.configure_request(struct!(Sobelow.Request, options))
      Sobelow.Scan.bind_project(%{app_name: app_name, templates: %{}})
      fun.()
    end)
  end
end
