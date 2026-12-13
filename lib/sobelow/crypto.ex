defmodule Sobelow.Crypto do
  @moduledoc """
  # Cryptography

  Checks literal hash and cipher algorithm choices. These checks do not
  prove that a cryptographic construction is secure.

      $ mix sobelow -d Crypto.WeakHash
      $ mix sobelow -d Crypto.WeakCipher
      $ mix sobelow -d Crypto.WeakSignature

  Ignore the category with:

      $ mix sobelow -i Crypto
  """
  @submodules Sobelow.Registry.checks(__MODULE__)
  use Sobelow.FindingType

  @doc false
  def findings(results, fun, meta_file, finding_type) do
    {params, declaration} = Sobelow.Parse.get_fun_declaration(fun)

    Enum.flat_map(results, fn {call, label, confidence} ->
      Sobelow.Finding.init(finding_type, meta_file.filename, confidence)
      |> Sobelow.Finding.multi_from_def(fun, {[{call, label}], params, declaration})
    end)
  end

  def details, do: @moduledoc
end
