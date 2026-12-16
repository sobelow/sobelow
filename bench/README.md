# Performance benchmarks

Run each benchmark from the root of a trusted Sobelow checkout. Start
with `mix deps.get`. Each guide describes its workload, command and
the checks that keep measurements comparable.

| What to measure | Guide |
| --- | --- |
| End-to-end scans, rendering, memory and reductions | [Scanner](scanner/README.md) |
| Fresh scans, snapshots, edited files and retained cache size | [Incremental](incremental/README.md) |
| Time from a saved edit to a diagnostic in ElixirLS or the language server | [Editor](editor/README.md) |
| Feedback latency, response size and memory across the native, CLI and MCP interfaces | [Agents](agent/README.md) |

[Recorded results](results/) include published measurements and the
reference files used to check output. Keep raw runs in a temporary
directory. When updating a reference, document the workload, toolchain
and reason for the change. Keep private project data out of the repository.

For other work, start with the [contributor guide](../guides/README.md).
It covers compatibility checks, integration tests and local review tools.
