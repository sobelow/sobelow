defmodule Sobelow.SendRespFixture do
  @moduledoc false

  alias Sobelow.{Finding, Lexical}
  alias Sobelow.XSS.SendResp

  # Parse source with columns and preserve the metadata of already parsed modules.
  @doc false
  @spec findings(String.t() | Macro.t()) :: [Finding.t()]
  def findings(source) when is_binary(source) do
    source |> Code.string_to_quoted!(columns: true) |> findings()
  end

  def findings(ast) do
    Enum.flat_map(Lexical.functions(ast), fn {fun, context} ->
      Lexical.with_context(context, fn -> SendResp.findings(fun, %{filename: "test.ex"}) end)
    end)
  end
end
