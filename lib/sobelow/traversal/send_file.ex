defmodule Sobelow.Traversal.SendFile do
  @moduledoc """
  # Directory Traversal in `send_file`

  This submodule checks for directory traversal vulnerabilities in the
  `send_file` function.

  Ensure that the path passed to `send_file` is not user-controlled.

  Send File checks can be ignored with the following command:

      $ mix sobelow -i Traversal.SendFile
  """
  @uid 21
  @finding_type "Traversal.SendFile: Directory Traversal in `send_file`"

  use Sobelow.Finding.Definition

  alias Sobelow.Parse.Flow

  @doc "Send findings about file responses to the legacy collector."
  @spec run(Macro.t(), map()) :: :ok
  def run(fun, meta_file), do: findings(fun, meta_file) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Macro.t(), map()) :: [Sobelow.Finding.t()]
  def findings(fun, meta_file) do
    confidence = if !meta_file.controller?, do: :low

    Finding.init(@finding_type, meta_file.filename, confidence)
    |> Finding.multi_from_def(fun, parse_def(fun), Flow.for_argument(meta_file, 2))
  end

  ## send_file(conn, status, file, offset \\ 0, length \\ :all)
  @doc "Find dynamic file paths in the third argument of `send_file`."
  @spec parse_def(Macro.t()) :: Sobelow.Finding.definition()
  def parse_def(fun) do
    Parse.get_fun_vars_and_meta(fun, 2, :send_file, :Conn)
  end
end
