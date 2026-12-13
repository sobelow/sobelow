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

  def get_vulns(fun, meta_file, _web_root, skip_mods \\ []) do
    __MODULE__
    |> Sobelow.allowed_checks(@submodules, skip_mods)
    |> Enum.each(& &1.run(fun, meta_file))
  end

  @doc false
  # Report each `{call, label, confidence}` from a check's `parse_def`.
  def add_findings(results, fun, meta_file, finding_type) do
    findings(results, fun, meta_file, finding_type) |> Sobelow.Print.add_findings()
  end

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
