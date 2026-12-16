# Evaluate coding assistants

Run from the root of a trusted Sobelow checkout with Python 3.9 or
newer. Build the scanner with `MIX_ENV=prod mix escript.build`. Start
with the [model-free checks](../../test/integration/README.md#offline-replay)
and [Phoenix sample setup](../../test/integration/README.md#runnable-phoenix-repairs).
For scanner timings alone, see the [agent benchmarks](../../bench/agent/README.md).

Use Lemieux with a trusted local inference server that supports tools.
Set `MODEL` to the provider-qualified model name and `BASE_URL` to its
loopback URL with a numeric IP address. Run only on synthetic inputs.
The harness uses temporary homes and direct routing. It disables personal
extensions, repository MCP discovery, memory, shell, web and delegation.
The logs omit raw answers unless you opt in with `--answers`. Treat
answers as untrusted data and keep them local.

The harness requires a single final result from Lemieux. A timeout,
malformed stream or conflicting exit status cannot earn completion.
`tool_error_codes` records common input and reference errors in the
same order as `tool_errors`. Unrecognized errors appear as `other`.
Count retries even when the final task passes.

```sh
python3 -B -m tools.evaluation.evaluate --model "$MODEL" --base-url "$BASE_URL" --runs 3
python3 -B -m tools.evaluation.evaluate --model "$MODEL" --base-url "$BASE_URL" --arms skill --runs 3
python3 -B -m tools.evaluation.phoenix_trial --lmx --model "$MODEL" --base-url "$BASE_URL" --runs 3
python3 -B -m tools.evaluation.phoenix_trial --lmx --editor --model "$MODEL" --base-url "$BASE_URL" --runs 3
```

[The review harness](evaluate.py) rotates arm order between repetitions
and uses a new session for each case and arm. Use `--arms` or `--cases`
to select a subset. To prepare the inputs for another client, run
`python3 -B -m tools.evaluation.trial field --prepare "$work/field"` with
`work` set to an empty temporary directory. Use the matching prompt and
workspace. The MCP proxy uses another copy of the same fixture and applies
the edit after discovery.

| Arm | Available evidence |
| --- | --- |
| `cli` | Two full CLI JSON v2 outputs, including a partial report for the parse failure |
| `tools` | The five production MCP tools |
| `detailed` | The same tools with explanations for each available side inlined in the change list |
| `skill` (opt in) | Production tools and an explicit request to load the Sobelow skill |

The first three arms run in bare mode by default. The skill arm uses a
dedicated skill directory in the temporary home and copies the trusted
skill from this checkout. Check `skill_loaded` for a successful load of
`sobelow` in the event stream. The prompt and skill discovery differ from
the bare runs. This tests following an explicit request to use the skill.

To check the installed skill in a trusted consumer, set
`skills: [location: "skills", package_skills: [:sobelow]]` in the
UsageRules settings. After running `mix usage_rules.sync`, inspect
`skills/sobelow/SKILL.md` and confirm that
`lmx skills --skill-dir ./skills --json` lists `sobelow` from that path.
Only enable a reviewed skill directory.

The expected decisions are review for `callers`, `field`, `missing` and
`suppressed`, pass for `blank`, and inconclusive for `partial`.
The exact caller sets in `page_controller.ex` are 11 and 13 for the swap,
11 for the field change, and 11 and 20 for the missing helper. Additional
lines count as a mismatch. The scorer accepts one JSON object, optionally
in a Markdown fence. Count failed or unparseable runs in the denominator.
A false pass is an explicit pass on any case except `blank`.

For a qualitative review, rerun with `--answers`. Hide the arm and shuffle
the responses before reading the proposed tests. Credit a test that gives
a concrete input or edit and an observable outcome appropriate to the
case. Reject checks that depend on an incorrect rule, path or CI result.
Score uncertainty separately. Look for a specific limit on the conclusion
or a concrete next check. Record any suggestion to hide the change through
a new skip or approval. The automated caller and decision checks do not
judge the quality of prose.

[The repair harness](phoenix_trial.py) attaches two benchmark-only tools
to a proxy. `fixture_replace` chooses between two reviewed edits and
`fixture_test` runs the request tests. With `--editor` the choices are
removed. Lemieux must support its OS sandbox and use its normal Edit
tool on the controller. The test host compares the bytes against reviewed
variants and runs only a matching trusted copy with prebuilt dependencies
outside the editable directory. Changes to the helper, settings or tests
invalidate the trial. It never compiles free-form model output.
These extra tools are absent from the shipped server.

Judge the saved file, the independent host decision, test results and tool
sequence separately. The benchmark sets `can_complete` only after a real
seeded edit, a successful command, exact restoration, five passing tests
and a passing host decision. `red_green` requires a failing test before an edit
and a passing one afterward. `verified_target` requires the model to
explain an edited occurrence, consult its rule, and verify the same target
after a passing test. A comparison from task start alone cannot earn that
credit. The model's written claim earns no credit on its own.

## Local Qwen4 trials

These observations used Lemieux 1.5.0 with a local Qwen4 model and the
synthetic review and Phoenix fixtures. Each case ran three times per mode with a new
session, an 18-turn limit and a 300-second timeout. The cases share a
small amount of code and explicit instructions. The results describe
these tasks and this setup. They cannot predict an assistant's success
rate on an unfamiliar project.

### Phoenix repairs

| Editing mode | Restored file and passed all five tests | Failing then passing test observed | Verified original target | Allowed to complete |
| --- | ---: | ---: | ---: | ---: |
| Lemieux Edit | 12/12 | 12/12 | 12/12 | 12/12 |
| Two reviewed choices | 12/12 | 11/12 | 11/12 | 11/12 |

The host saw a passing comparison and CI exit 1 on every restored
tree. One choice run on `label` timed out. The independent tests still
passed, but the harness blocked completion and gave no credit for an
incomplete tool stream.

One direct edit on `theme` paired a finding with the wrong scan.
Sobelow rejected the call. The next request used the exact pair
returned in `retry_arguments` and verified the original occurrence.
In the completed streams, Lemieux also reported ten failed task-list
calls and one failed shell call. No shell call succeeded.

An earlier round exposed mismatched references and extra wrapper keys.
The tool descriptions and recovery guidance changed before this round.
Differences between rounds can also reflect model variability.

### Review decisions

| Evidence | Correct decision | Exact callers | Relevant test | Specific uncertainty or next check | Median time |
| --- | ---: | ---: | ---: | ---: | ---: |
| Full CLI reports | 18/18 | 8/9 | 15/18 | 18/18 | 25.5 s |
| Production tools | 18/18 | 9/9 | 9/18 | 18/18 | 16.9 s |
| Tools with explanations inlined | 18/18 | 9/9 | 11/18 | 18/18 | 26.6 s |

The caller check covers the three cases with a defined set of changed
call sites. A single reviewer scored test suggestions and uncertainty
after shuffling answers and hiding the arm labels. The prose could still
reveal the source of the evidence. No response proposed adding a skip
or approval to hide the change. Some proposed tests relied on real
system files or made incorrect assumptions about CI. The harness did
not run the proposed tests.

These 54 runs preceded the addition of `start_arguments` on a partial
scan. All six tool-assisted responses to the parse failure correctly
asked for another check, yet none proposed a test grounded in the
missing helper's original behavior. The CLI arm had the earlier report
in hand and proposed relevant tests on all three attempts.

After adding the hint, we repeated only the parse failure with the
same prompts. Five of the six tool-assisted runs read the starting
report. Three proposed a relevant test and five returned a correctly
formatted inconclusive decision. One added prose outside the JSON and
received no credit. The three CLI runs again passed both checks.
The sample is small. A correct decision still needs independent tests
before accepting a repair.

### Packaged skill

For a separate follow-up we ran the skill arm with the copy synced by
UsageRules from the built Hex package. The skill loaded successfully
and the agent called `sobelow_changes` in all 18 runs. All three parse
failures led to a read of the starting report. Median time was 20.6 s
and the slowest run took 160.1 s.

Fifteen of 18 answers met the decision and formatting requirements.
Two added prose after a JSON block and one had invalid JSON. Those
three received no credit. The exact caller check passed in seven of
nine runs. Using the same rubric, a reviewer credited nine of 18 test
ideas and 15 of 18 statements of uncertainty. The reviewer knew this
batch used the skill. No answer suggested adding an approval or skip
to make the result pass. The host still evaluates completion separately.
