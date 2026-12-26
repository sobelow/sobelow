defmodule Sobelow.CoverageCase do
  @moduledoc false
  use ExUnit.CaseTemplate

  alias Sobelow.TestEnv

  @processes [Sobelow.FindingLog, Sobelow.Fingerprint, Sobelow.MetaLog]

  using do
    quote do
      import ExUnit.CaptureIO
      import Sobelow.CoverageCase
      alias Sobelow.{Finding, FindingLog, Parse, Print}
    end
  end

  setup do
    original = Application.get_all_env(:sobelow)
    TestEnv.reset_env([])

    for {key, value} <- [
          root: ".",
          app_name: "basic",
          format: "json",
          threshold: :low,
          skip: false,
          strict: false,
          verbose: false,
          ignored: [],
          ignored_files: [],
          private: true
        ],
        do: Application.put_env(:sobelow, key, value)

    reset_logs()

    ExUnit.Callbacks.on_exit(fn ->
      TestEnv.stop_collectors(@processes, :infinity)
      TestEnv.reset_env(original)
    end)

    :ok
  end

  @doc false
  @spec map_access_ast() :: Macro.t()
  def map_access_ast do
    Code.string_to_quoted!("""
    def call(conn, _opts) do
      Code.eval_string(conn.body_params["code"])
    end
    """)
  end

  def quoted(source), do: Code.string_to_quoted!(source, columns: true)

  @doc false
  @spec print_code_finding(Macro.t()) :: :ok
  def print_code_finding(ast) do
    Application.put_env(:sobelow, :format, "txt")
    Sobelow.RCE.CodeModule.run(ast, %{filename: "test.ex", controller?: true})
    # The collector sorts and prints findings after the scan finishes.
    Sobelow.FindingLog.print_txt()
  end

  def logged_findings do
    Sobelow.FindingLog.log()
    |> Map.values()
    |> List.flatten()
    |> Enum.map(&elem(&1, 1))
  end

  def reset_logs do
    TestEnv.stop_collectors(@processes, :infinity)
    for module <- @processes, do: module.start_link()
    :ok
  end
end
