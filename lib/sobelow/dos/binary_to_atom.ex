defmodule Sobelow.DOS.BinToAtom do
  @moduledoc """
  # Denial of Service via Unsafe Atom Interpolation

  In Elixir, atoms are not garbage collected. As such, if user input
  is used to create atoms (as in `:"foo\#{bar}"`, or in `:erlang.binary_to_atom`),
  it may result in memory exhaustion. Prefer the `String.to_existing_atom`
  function for untrusted user input.

  This also reports interpolated atom word sigils such as `~w(foo\#{bar})a`.
  Qualified `Kernel.sigil_w` calls and aliases have the same atom semantics.
  Literal word lists, uppercase `~W` sigils, and string/charlist word sigils
  are omitted. Interpolated values are not evaluated or resolved.

  Atom interpolation checks can be ignored with the following command:

      $ mix sobelow -i DOS.BinToAtom
  """
  @uid 11
  @finding_type "DOS.BinToAtom: Unsafe atom interpolation"

  use Sobelow.Finding.Definition

  @doc "Send findings about binary-to-atom conversions to the legacy collector."
  @spec run(Macro.t(), map()) :: :ok
  def run(fun, meta_file), do: findings(fun, meta_file) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Macro.t(), map()) :: [Sobelow.Finding.t()]
  def findings(fun, meta_file) do
    confidence = if !meta_file.controller?, do: :low

    Finding.init(@finding_type, meta_file.filename, confidence)
    |> Finding.multi_from_def(fun, parse_def(fun))
  end

  @doc "Collect dynamic atom creation through Erlang calls and atom-producing sigils."
  @spec parse_def(Macro.t()) :: Sobelow.Finding.definition()
  def parse_def(fun) do
    {calls, params, declaration} =
      Parse.get_erlang_fun_vars_and_meta(fun, 0, :binary_to_atom, :erlang)

    {calls ++ Parse.atom_sigil_findings(fun), params, declaration}
  end
end
