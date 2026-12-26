defmodule Sobelow.Config.Secrets do
  @moduledoc """
  # Hard-coded Secrets

  In the event of a source-code disclosure via file read
  vulnerability, accidental commit, etc, hard-coded secrets
  may be exposed to an attacker. This may result in
  database access, cookie forgery, and other issues.

  Sobelow reports non-empty literal strings in configuration keys containing
  `password` or `secret`, excluding environment placeholders. The exact key
  `secret_key_base` is skipped in `config.exs`.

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
      {ast, positions} = Source.config_ast(path)

      for {{:config, meta, _}, options} <- Config.config_options(ast),
          {{key, value}, index} <- Enum.with_index(options),
          is_binary(value) and value != "" and not env_var?(value),
          secret_key?(key, conf) do
        secret_finding(path, key, Map.get(positions, {meta, index}, {meta[:line], 0}))
      end
    end)
  end

  defp secret_key?(:secret_key_base, file), do: file != "config.exs"
  defp secret_key?(key, _file), do: Config.fuzzy_key?(key, ["password", "secret"])

  @doc "Recognize a string wrapped in the dollar-brace environment placeholder syntax."
  @spec env_var?(term()) :: boolean()
  def env_var?("${" <> rest) do
    String.ends_with?(rest, "}")
  end

  def env_var?(_), do: false

  defp secret_finding(file, key, {vuln_line_no, vuln_line_col}) do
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
