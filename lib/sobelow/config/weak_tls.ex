defmodule Sobelow.Config.WeakTLS do
  @moduledoc """
  # Legacy TLS and SSL protocol versions

  Explicit SSL 2/3, TLS 1.0/1.1 and DTLS 1.0 selections in TLS `versions`
  options receive high confidence. These legacy protocols should be removed
  from both client and server configurations; use TLS 1.2 or 1.3 as required
  by the protocol. DTLS 1.2 is not flagged.

  Scans the same source files and production configuration as
  `Config.TLSVerify`, including nested TLS option lists and Gun maps.
  Development/test config files are excluded. Source files are scanned
  regardless of runtime environment. Explicit SSL imports retain their scope.
  Literal weak entries in cons lists and concatenations are retained even
  when other list elements are computed. Dynamic versions, runtime overrides,
  cipher suites and protocol negotiation are not resolved.

  https://www.rfc-editor.org/rfc/rfc8996.html

      $ mix sobelow -i Config.WeakTLS
  """
  @uid 45
  @finding_type "Config.WeakTLS: Legacy TLS or SSL Protocol Version"
  @legacy [:sslv2, :sslv3, :tlsv1, :"tlsv1.1", :dtlsv1]
  use Sobelow.Finding.Definition
  alias Sobelow.Config.TLSOptions

  @doc "Report calls selecting obsolete TLS protocol versions."
  @spec run(Path.t(), [String.t()], [map()]) :: :ok
  def run(dir_path, configs, files),
    do: findings(dir_path, configs, files) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Path.t(), [String.t()], [map()]) :: [Sobelow.Finding.t()]
  def findings(dir_path, configs, files) do
    TLSOptions.findings(__MODULE__, @finding_type, dir_path, configs, files)
  end

  @doc false
  @spec parse_def(Macro.t(), MapSet.t()) :: [{Macro.t(), :high}]
  def parse_def(ast, skipped_functions \\ MapSet.new()) do
    ast
    |> Parse.tls_option_calls(&weak_versions?/2, skipped_functions)
    |> Enum.map(&{&1, :high})
  end

  defp weak_versions?({:versions, versions}, %{tls?: true}) when is_list(versions),
    do: legacy_version?(versions)

  defp weak_versions?({:versions, {:++, _, _} = versions}, %{tls?: true}),
    do: legacy_version?(versions)

  defp weak_versions?(_, _), do: false

  defp legacy_version?(versions) when is_list(versions),
    do: Enum.any?(versions, &legacy_version?/1)

  # A literal head is present regardless of the computed tail's contents.
  defp legacy_version?({:|, _, [head, tail]}),
    do: legacy_version?(head) or legacy_version?(tail)

  defp legacy_version?({:++, _, [left, right]}),
    do: legacy_version?(left) or legacy_version?(right)

  defp legacy_version?(version), do: version in @legacy
end
