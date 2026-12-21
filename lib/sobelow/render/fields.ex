defmodule Sobelow.Render.Fields do
  @moduledoc false

  alias Sobelow.Config
  alias Sobelow.Print

  # The original JSON formats have different field sets for different kinds
  # of evidence. Keep those external contracts out of the checks themselves.
  @doc "Select the historical JSON fields for this rule's evidence."
  @spec json(Sobelow.Finding.t()) :: keyword()
  def json(finding) do
    base = [type: finding.type, file: finding.filename]
    line = [line: finding.vuln_line_no]

    case finding.attributes do
      %{pipeline: name} ->
        base ++ [pipeline: name] ++ line

      %{route: action} ->
        base ++ [route: action] ++ line

      %{key: key} ->
        base ++ line ++ [key: key]

      %{template: path} ->
        base ++ [variable: finding.vuln_variable, template: path] ++ line

      %{details: details, cve: cve} ->
        [type: finding.type, details: details, file: finding.filename, cve: cve] ++ line

      _ when finding.rule in [Config.HSTS, Config.HTTPS, Config.CSWH] ->
        base ++ line

      _ ->
        base ++ line ++ [variable: finding.vuln_variable]
    end
  end

  @doc "Return custom text headers, an empty list to omit them or nil for defaults."
  @spec headers(Sobelow.Finding.t()) :: [String.t()] | nil
  def headers(finding) do
    file = Print.finding_file_name(finding.filename)
    line = Print.finding_line(finding.vuln_line_no)

    case finding.attributes do
      %{pipeline: name} ->
        [file, "Pipeline: #{label(name)}", line]

      %{route: action} ->
        [file, "Action: #{label(action)}", line]

      %{key: key} ->
        [file, line, "Key: #{label(key)}"]

      %{template: path} ->
        [
          file,
          line,
          Print.finding_fun_metadata(label(finding.fun_name), finding.fun_line_no),
          "Template: #{path} - #{finding.vuln_variable}"
        ]

      %{details: details, cve: cve} ->
        ["Details: #{details}", file, "CVE: #{cve}"]

      _ when finding.rule == Config.HTTPS ->
        [file]

      _ when finding.rule == Config.HSTS ->
        []

      _ when finding.rule == Config.CSWH ->
        [file, line]

      _ ->
        nil
    end
  end

  defp label(value) when is_tuple(value), do: Macro.to_string(value)
  defp label(value), do: value
end
