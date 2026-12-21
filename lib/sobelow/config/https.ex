defmodule Sobelow.Config.HTTPS do
  @moduledoc """
  # HTTPS

  Without HTTPS, attackers in a privileged network position can
  intercept and modify traffic.

  Sobelow detects missing HTTPS by checking the prod
  configuration.

  HTTPS checks can be ignored with the following command:

      $ mix sobelow -i Config.HTTPS
  """
  alias Sobelow.Config
  alias Sobelow.Scan.Inputs

  @uid 9
  @finding_type "Config.HTTPS: HTTPS Not Enabled"

  use Sobelow.Finding.Definition

  @doc "Report projects whose effective endpoint settings may allow unencrypted HTTP."
  @spec run(Path.t(), [String.t()]) :: :ok
  def run(dir_path, configs), do: findings(dir_path, configs) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Path.t(), [String.t()]) :: [Sobelow.Finding.t()]
  def findings(dir_path, configs) do
    path = dir_path <> "prod.exs"

    if "prod.exs" in configs and Inputs.exists?(path) and Parse.ast(path) != {} do
      statuses =
        Config.effective_app_configs(path)
        |> Enum.map(fn options ->
          states =
            Enum.map([:https, :force_ssl], &Config.setting_status(Keyword.get(options, &1)))

          cond do
            :enabled in states -> :enabled
            :unknown in states -> :unknown
            true -> :disabled
          end
        end)

      cond do
        statuses == [] or :disabled in statuses -> [finding(path, :high)]
        :unknown in statuses -> [finding(path, :low)]
        true -> []
      end
    else
      []
    end
  end

  defp finding(file, confidence) do
    reason = "HTTPS configuration details could not be found in `prod.exs`."

    %Finding{
      type: @finding_type,
      filename: Utils.normalize_path(file),
      fun_source: nil,
      vuln_source: reason,
      vuln_line_no: 0,
      vuln_col_no: 0,
      confidence: confidence
    }
  end
end
