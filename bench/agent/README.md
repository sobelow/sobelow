# Agent performance

Measure feedback latency, response size and memory use in a trusted
source checkout. The timing scripts use copies of
[the public quality fixture](../../test/fixtures/apps/quality). Run the
commands from the repository root with Python 3.9 or newer. Both scripts
require assertions for response and cache checks. Leave `PYTHONOPTIMIZE`
unset and run without `-O`.

```sh
MIX_ENV=prod mix escript.build
python3 -B -m bench.agent.measure --copies 40 200 --runs 11
```

For a [local qualification run](../../tools/compatibility/README.md#qualify-a-project),
compare feedback and fresh verification on a project of your choice.
For [model trials](../../tools/evaluation/README.md), use the synthetic fixtures.

## Separate edits from repeated requests

Run `python3 -B -m bench.agent.paired --files 1800 --runs 6` for a synthetic
project with 1,800 extra modules under nested directories. Two native
sessions share the same disposable input. After warm-up each pair receives
the same caller edit and a repeat request. The script swaps the order of
the fresh and cached sessions between pairs, compares every response and
reports medians separately. The default cache budget is 16 MiB. A row with
`unchanged_inputs: 1` has rechecked the observed inputs and reused the
whole result. A real edit must invalidate that result. Both hosts finish
with fresh verification on the restored tree.

Repeat with `--budget 1048576` to exercise a smaller cache. When
`checks_only_files` is positive, the last cache retained check results
for files whose syntax did not fit. Sobelow still parses those files
on the next edit. It avoids preparing another copy for storage.

## Measurements

The [measurement script](measure.py) runs a new CLI process for each
JSON v2 report. Each persistent adapter captures one start and warms up
once. It alternates the two-caller and field-only edits, includes JSON
encoding, pipe I/O and decoding in the timing, and checks all replies
for equality across modes. A separate fresh verification follows each
feedback call. The host restores the starting tree before closing.
The larger inputs repeat the same two files under distinct namespaces.

The native timings include a local JSON test pipe for parity. The table
uses median response time for the eleven requests. Startup includes the
initial scan and, for MCP, the handshake and tool list. Only one startup
and resident memory sample are taken per persistent process. Memory is
the process RSS after the last edit. It includes the VM and transient
allocations. Cache bytes are the term size reported by Sobelow. None of
these figures is a limit on peak memory.

In this local run on Elixir 1.20.5 and OTP 29, each pair below shows
the result with reuse disabled followed by a 16 MiB cache budget.
Both timing scripts used `ERL_FLAGS="+S 5:5"`. Other work on the
machine could affect these sequential measurements.

| Files | Adapter | Startup (ms) | Changes (ms) | Verify (ms) | RSS (MiB) |
| ---: | --- | ---: | ---: | ---: | ---: |
| 2 | Native | 285 / 331 | 4.3 / 4.9 | 4.2 / 4.1 | 89 / 91 |
| 2 | CLI host | 252 / 261 | 4.1 / 4.8 | 4.2 / 4.0 | 93 / 90 |
| 2 | MCP | 262 / 271 | 4.4 / 5.5 | 4.5 / 4.5 | 92 / 95 |
| 80 | Native | 352 / 375 | 55.5 / 47.4 | 56.4 / 55.9 | 136 / 160 |
| 80 | CLI host | 352 / 370 | 54.9 / 47.1 | 54.9 / 56.8 | 138 / 154 |
| 80 | MCP | 362 / 354 | 55.2 / 49.7 | 53.3 / 55.3 | 139 / 153 |
| 400 | Native | 634 / 610 | 289.8 / 219.7 | 289.8 / 290.4 | 232 / 360 |
| 400 | CLI host | 713 / 693 | 296.6 / 225.6 | 299.5 / 285.9 | 291 / 307 |
| 400 | MCP | 697 / 720 | 290.8 / 219.6 | 293.3 / 295.6 | 296 / 294 |

The native cache retained 55,762, 1,871,339 and 9,357,478 bytes respectively.
On 400 files the native host reused 398 files. All three adapters had
lower median feedback time with reuse. The native host's resident memory
rose from 232 to 360 MiB. The other two adapters showed smaller differences.
On two files each adapter took longer with reuse. Verification always
ran afresh.

In the separate [paired experiment](paired.py) on 1,802 nested files,
the sessions agreed on all six edits and six repeated requests. The
cache retained at most 15,131,977 bytes.

| Request | Fresh median (ms) | Cached median (ms) | Pairs faster with reuse |
| --- | ---: | ---: | ---: |
| Caller or request field edit | 696.15 | 647.90 | 3 of 6 |
| Same inputs as the last request | 694.25 | 191.95 | 6 of 6 |

With a 1 MiB budget on the same fixture, 1,759 files retained checks
without their syntax. All replies still matched. Median edit times
were 703.05 ms fresh and 676.85 ms cached. Repeated requests took
713.15 ms fresh and 190.45 ms cached. This was a separate run, so
compare the paired measurements within each run.

Repeated requests benefited more than edits. Start with reuse disabled
and measure both workloads before selecting a budget.

The one-shot CLI scans and returns the whole report. The persistent
processes also compare with the task start and return only the changes.
Byte counts use the first two-caller edit. Changes bytes count the compact
tool response. The MCP wire size includes both structured and text copies.

| Files | Findings | One-shot CLI (ms) | Full JSON v2 bytes | Compact v2 bytes | Changes bytes | MCP wire bytes |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 15 | 244.6 | 22,473 | 14,194 | 1,569 | 3,489 |
| 80 | 600 | 353.5 | 831,413 | 525,096 | 1,570 | 3,491 |
| 400 | 3,000 | 904.5 | 4,158,558 | 2,629,521 | 1,571 | 3,493 |
