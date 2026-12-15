# Sobelow for coding agents

Use Sobelow from a trusted host to check a task even if the agent never
calls a tool. The host supplies the scan settings and owns completion. The
developer reviews changes and decides which findings to accept.

## Automatic verification

Install Sobelow in the host. Pin its build, dependencies and any trusted
precompiled [rule packs](RULE_PACKS.md). Run the host outside the target.
Never start Mix in a project merely to inspect it. Sobelow reads the
project's files as data and ignores its `.sobelow-conf`.

```elixir
opts = [root: root, strict: true, exit: :high, timeout_ms: 30_000]

case Sobelow.Verification.run(opts, fn -> run_task.() end) do
  {:ok, value, %{decision: :pass}} -> {:completed, value}
  {:ok, _, result} -> {:blocked, Sobelow.Verification.summary(result)}
  {:error, result} -> {:blocked, Sobelow.Verification.summary(result)}
end
```

A failed start prevents the callback from running. A raised exception still
triggers a final scan and then propagates. Handle a failed task or host
process independently. Require a valid decision before completing a task.
No network, model or server is required.

| Decision | Host action |
| --- | --- |
| `pass` | The configured regression check passed. Apply any separate test and CI requirements. |
| `needs_review` | Inspect the changes. A new path, a lower grade, a lost trace, a new suppression or a missing ID all need judgment. |
| `inconclusive` | Check coverage and the reason. Correct bad inputs or restore the original policy and scanner. Retry from the same starting state. |

`ci_exit` retains the scanner's independent decision. An unchanged high
finding can produce `pass` with CI exit 1. A new low finding can require
review even with CI exit 0. Confidence describes evidence for the checked
argument. It does not measure impact.

For separate lifecycle events, call `Sobelow.Verification.start(opts)` before
edits. Keep the returned task in private host memory. Even uncommitted
edits and untracked files in scope participate. Call `finish(task)` after
the writer stops. If any time passes before handoff, call
`confirm(task, result)` and use that decision. A stale result requires
another `finish`. If the starting state is lost or invalid, recover it or
escalate. Starting over on the edited tree loses the comparison.

## Scope and trust

- Supply an explicit `root`. Use `workspace: true` for conventional umbrellas.
  Select rules, scripts, Mix tasks and the router in the trusted host. For
  automatic verification keep the display threshold at low and omit explicit
  file exclusions. Sobelow's usual [discovery limits](usage-rules.md) apply.
- The reference policy defaults to strict coverage and `skip: true` so it
  can audit inline directives and historical skip files. With `skip: false`
  those mechanisms are inactive. Supply an absolute `baseline` outside the
  workspace for approved reviews. Never export the task start as a baseline.
  Unexamined reviews block verification. A newly expired review needs review.
- The host may set `new_finding_threshold: :medium` or `:high` to change the
  default of `:low` for new untraced, unsuppressed findings. Observed paths,
  evidence changes and skip-file edits still need review.
- Each boundary scan is fresh. Sobelow checks the build, policy, selection,
  baseline bytes, review date, directory entries, missing inputs and hashes
  of file contents. Changes between the two scans are expected. Changes
  during a scan or after the final scan invalidate the affected result.
  Verification rejects linked inputs and paths outside the authorized root.
  Ordinary library and CLI scans keep their existing linked-source behavior.
- Only files and directories consulted for this scan are covered. Freeze
  writes during each check and at handoff. Filesystem checks cannot provide
  an atomic snapshot against a concurrent writer. For untrusted tasks isolate
  the host process and mount an immutable tree at the same authorized path.
  Protect the host's settings, review file and executable from the agent.

## Compare library reports

`Sobelow.Report.compare(before, current)` accepts complete library reports
from compatible scopes, including separate checkouts. It returns
`{:ok, comparison}` or `{:error, reason}`. This pure comparison can also
be used independently of verification. It does not bind the reports to
a task or establish their freshness.

The JSON-encodable schema version 1 result includes coverage, CI exits,
review groups, counts and a deterministic list of changes. Each occurrence
has a semantic ID, rule ID, checked argument, kind, reasons and before/after
observations. Kinds are `new`, `unchanged`, `changed`, `newly_suppressed` and
`no_longer_reported`. Multiple reasons can apply to the same occurrence.
A new suppressed occurrence counts once as new and carries both reasons.

Comparison includes suppressed findings and resolves historical event review
aliases. Path digests ignore line and column shifts. Renaming a file, editing
the checked expression or changing the number of identical calls can change
IDs. A missing ID alone cannot establish a fix. The
[local PR summary](https://github.com/sobelow/sobelow/blob/main/guides/REVIEW.md)
uses the same evidence comparison for exported JSON v2 reports, which have
less information about suppressions and retain their own validation rules.

Keep full reports, review notes, source, cache state and comparison data
local. Use `Sobelow.Verification.summary/1` for a bounded decision without
paths or trace messages.
