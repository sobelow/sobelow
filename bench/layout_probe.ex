defmodule Sobelow.XSS.LayoutProbe do
  @moduledoc "Count definition and template inputs in the disposable corpus build."
  @uid 995
  @finding_type "XSS.LayoutProbe: Input observation"
  use Sobelow.Finding

  def run(fun, meta, root, controller),
    do: findings(fun, meta, root, controller) |> Print.add_findings(__MODULE__)

  def run(meta), do: findings(meta) |> Print.add_findings(__MODULE__)

  def findings({kind, location, _} = fun, meta, _root, controller) do
    row(meta, location, {kind, fun, controller, meta.controller?})
  end

  def findings(meta), do: row(meta, [line: 1, column: 1], {:template, meta.ast})

  defp row(meta, location, input) do
    digest = :crypto.hash(:sha256, :erlang.term_to_binary(input)) |> Base.encode16()
    finding = Finding.init(@finding_type, meta.filename, :low)

    [
      %{
        finding
        | vuln_variable: digest,
          vuln_source: digest,
          vuln_line_no: location[:line],
          vuln_col_no: location[:column]
      }
    ]
  end
end
