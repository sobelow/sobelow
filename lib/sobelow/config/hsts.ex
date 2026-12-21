defmodule Sobelow.Config.HSTS do
  @moduledoc """
  # HSTS

  The HTTP Strict Transport Security (HSTS) header helps
  defend against man-in-the-middle attacks by preventing
  unencrypted connections.

  HSTS checks can be ignored with the following command:

      $ mix sobelow -i Config.HSTS
  """
  alias Sobelow.Config

  @uid 8
  @finding_type "Config.HSTS: HSTS Not Enabled"
  @ignored_files ["runtime.exs"]

  use Sobelow.Finding.Definition

  @doc "Report transport settings that leave strict transport security disabled or uncertain."
  @spec run(Path.t(), [String.t()]) :: :ok
  def run(dir_path, configs), do: findings(dir_path, configs) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Path.t(), [String.t()]) :: [Sobelow.Finding.t()]
  def findings(dir_path, configs) do
    Enum.flat_map(configs -- @ignored_files, fn conf ->
      path = dir_path <> conf

      statuses =
        Config.effective_app_configs(path)
        |> Enum.map(fn options ->
          https = Config.setting_status(Keyword.get(options, :https))
          hsts = Config.hsts_status(Keyword.get(options, :force_ssl))

          cond do
            https == :disabled or hsts == :enabled -> :enabled
            https == :unknown or hsts == :unknown -> :unknown
            true -> :disabled
          end
        end)

      cond do
        :disabled in statuses -> [finding(path, :medium)]
        :unknown in statuses -> [finding(path, :low)]
        true -> []
      end
    end)
  end

  defp finding(file, confidence) do
    reason = "HSTS configuration details could not be found in `#{Path.basename(file)}`."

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
