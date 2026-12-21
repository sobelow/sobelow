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
      @type t() :: %Sobelow.Report{
              baseline: term(),
              comparison: term(),
              counts: term(),
              custom_rule_descriptors: term(),
              diagnostics: term(),
              exit: term(),
              exit_status: term(),
              findings: term(),
              incremental: term(),
              inputs: term(),
              projects: term(),
              root: term(),
              rule_ids: term(),
              rules: term(),
              snapshot: term(),
              stats: term(),
              status: term(),
              strict: term(),
              suppressed: term(),
              threshold: term()
            }
      @function compare: 2
      @function render: 2
      @function render: 3
      @function visible: 1
    end
  end
end
