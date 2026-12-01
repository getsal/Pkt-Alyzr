# ADR 0003: Full-screen TUI with Textual (Pkt-Alyzr)

Status: accepted (2026-12-01)

## Context

The CLI report is long; analysts want to browse, filter and compare it without leaving the terminal.
Captures can be large (200 MB, about 5 GB of memory), and the report must keep facts and guesses apart.

## Decision

- **Textual** for a resident full-screen application. `pkt-alz` (no arguments) and `tui [file]`
  start it; `analyze` keeps its behaviour and output. Textual is imported only when the TUI starts.
- The TUI is a **view of the same report** as `analyze` (default flow/group caps), so export is identical.
- Analysis runs in a **thread worker**. `analyze_file` and `build_report` take optional `progress` / `cancel`
  hooks. The UI polls the latest progress; the worker never waits for the UI while analysing.
- The cancel flag **yields the GIL** (5 ms every 50 ms). Without it the event loop stalled for about 2 s;
  with it the measured maximum on a 25 MB capture was below 100 ms, at roughly 25-30 % lower throughput.
  A subprocess was rejected: the report would have to be serialised back to the UI process.
- Tables show **at most 500 rows** of the current filter/sort over all rows in the report.
- Every column and detail section is labelled **observed / derived / inference** (tag, colour, `≈`);
  inferences are printed with confidence and evidence.
- Capture-derived strings are sanitised and rendered as literal `Text` (no markup, no escape sequences).
- ASCII art lives in `tui/assets/` and is read at run time (`docs/tui_assets.md`).

## Consequences

- New runtime dependency: `textual`.
- One more thing to keep in sync: a new report field is invisible in the TUI until `tui/data.py` shows it.
- Very large captures stay slow and memory-hungry; the TUI does not change the analysis engine.
