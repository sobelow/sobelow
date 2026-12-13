defmodule Sobelow.XSS.LayoutProbe do
  @moduledoc "Count definition and template inputs in the disposable corpus build."
  @uid 995
  @finding_type "XSS.LayoutProbe: Input observation"
  use Sobelow.Finding

  def run(fun, meta, root, controller),
    do: findings(fun, meta, root, controller) |> Print.add_findings(__MODULE__)

  def run(meta), do: findings(meta) |> Print.add_findings(__MODULE__)

  def findings(_fun, %{script: body} = meta, _root, _controller) do
    row(meta, [line: 0, column: 0], {:script, body})
  end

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

defmodule Sobelow.Config.FileProbe do
  @moduledoc "Count configuration inputs in the disposable corpus build."
  @uid 996
  @finding_type "Config.FileProbe: Input observation"
  use Sobelow.Finding

  def run(dir, names), do: findings(dir, names) |> Print.add_findings(__MODULE__)

  def findings(dir, names) do
    for name <- names do
      path = Path.join(dir, name)
      digest = :crypto.hash(:sha256, :erlang.term_to_binary(Parse.ast(path))) |> Base.encode16()
      finding = Finding.init(@finding_type, Utils.normalize_path(path), :low)
      %{finding | vuln_variable: digest, vuln_source: digest, vuln_line_no: 1, vuln_col_no: 1}
    end
  end
end
