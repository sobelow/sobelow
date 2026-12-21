if Version.match?(System.version(), "~> 1.20") do
  defmodule Plumbline.Api.Sobelow.ReportTest do
    use Plumbline.APICase, async: true

    public_api Sobelow.Report do
      @struct [
        baseline: :optional,
        comparison: :optional,
        counts: :optional,
        custom_rule_descriptors: :optional,
        diagnostics: :optional,
        exit: :optional,
        exit_status: :optional,
        findings: :optional,
        incremental: :optional,
        inputs: :optional,
        projects: :optional,
        root: :optional,
        rule_ids: :optional,
        rules: :optional,
        snapshot: :optional,
        stats: :optional,
        status: :optional,
        strict: :optional,
        suppressed: :optional,
        threshold: :optional
      ]
      @type status() :: :complete | :partial | :empty | :failed
      @type t() :: %Sobelow.Report{
              baseline: map(),
              comparison: map(),
              counts: %{optional(atom()) => non_neg_integer()},
              custom_rule_descriptors: [map()],
              diagnostics: [map()],
              exit: false | Sobelow.Request.level(),
              exit_status: 0 | 1 | 2,
              findings: [Sobelow.Finding.t()],
              incremental: Sobelow.Incremental.t() | nil,
              inputs: map(),
              projects: [map()],
              root: Path.t(),
              rule_ids: [String.t()],
              rules: [module()],
              snapshot: Sobelow.Snapshot.t() | nil,
              stats: %{optional(atom()) => non_neg_integer()},
              status: status(),
              strict: boolean(),
              suppressed: [
                %{
                  finding: Sobelow.Finding.t(),
                  reason: :baseline | :inline | :fingerprint | :legacy_fingerprint,
                  review: map() | nil
                }
              ],
              threshold: Sobelow.Request.level()
            }
      @spec compare(t(), t()) :: {:ok, map()} | {:error, atom()}
      @spec render(t(), String.t()) :: String.t() | nil
      @spec render(t(), String.t(), keyword()) :: String.t() | nil
      @spec visible(t()) :: [Sobelow.Finding.t()]
    end
  end
end
