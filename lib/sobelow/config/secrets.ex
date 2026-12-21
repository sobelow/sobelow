defmodule Sobelow.Config.Secrets do
  @moduledoc """
  # Hard-coded Secrets

  In the event of a source-code disclosure via file read
  vulnerability, accidental commit, etc, hard-coded secrets
  may be exposed to an attacker. This may result in
  database access, cookie forgery, and other issues.

  Sobelow detects missing hard-coded secrets by checking the prod
  configuration.

  Hard-coded secrets checks can be ignored with the following command:

      $ mix sobelow -i Config.Secrets
  """
  alias Sobelow.Config
  alias Sobelow.Parse.Source

  @uid 10
  @finding_type "Config.Secrets: Hardcoded Secret"

  use Sobelow.Finding.Definition

  @doc "Report hardcoded settings with secret or password keys."
  @spec run(Path.t(), [String.t()]) :: :ok
  def run(dir_path, configs), do: findings(dir_path, configs) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Path.t(), [String.t()]) :: [Sobelow.Finding.t()]
  def findings(dir_path, configs) do
    Enum.flat_map(configs, fn conf ->
      path = dir_path <> conf

      exact =
        if conf == "config.exs", do: [], else: Config.get_configs_by_file(:secret_key_base, path)

      fuzzy =
        for pattern <- ["password", "secret"],
            {fun, values} <- Config.get_fuzzy_configs(pattern, path),
            {key, value} <- values,
            do: {fun, key, value}

      locations = Source.literals(path)

      for {fun, key, value} <- exact ++ fuzzy,
          is_binary(value) and value != "" and not env_var?(value) do
        secret_finding(path, Parse.get_fun_line(fun), key, Map.get(locations, value, []))
      end
    end)
  end

  @doc "Recognize a string wrapped in the dollar-brace environment placeholder syntax."
  @spec env_var?(term()) :: boolean()
  def env_var?("${" <> rest) do
    String.ends_with?(rest, "}")
  end

  def env_var?(_), do: false

  defp secret_finding(file, line_no, key, positions) do
    {vuln_line_no, vuln_line_col} =
      Enum.find(positions, {line_no, 0}, fn {line, _} -> line >= line_no end)

    %Finding{
      type: @finding_type,
      attributes: %{key: key},
      filename: Utils.normalize_path(file),
      # The whole config statement can also contain neighboring secrets.
      # Keep the old fingerprint input but never retain the statement.
      fun_source: nil,
      vuln_source: :highlight_all,
      vuln_line_no: vuln_line_no,
      vuln_col_no: vuln_line_col,
      confidence: :high
    }
  end
end
