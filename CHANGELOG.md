# Changelog

## 2026-10-24 — Hex-Rays IDA MCP migration

**Breaking:** targets the official Hex-Rays IDA MCP (`HexRaysSA/ida-mcp`, IDA 9.4+) instead of
`mrexodia/ida-pro-mcp`. The new server exposes six tools (`open_database`, `execute_python`,
`reference`, `list_databases`, `save_database`, `close_database`); all analysis and writes are
Python against IDAPython / ida-domain.

- New `scripts/re_helpers.py`: restores batch writes with per-item errors, number conversion,
  one-call function orientation, ground-truth reads, and a per-function definition-of-done check
  (`RE.check`) that detects leftover default names and residual pointer-offset arithmetic.
- SKILL.md rewritten around the code-execution model: lease-scoped persistent globals, `reference()`
  before API use, compact returns, no server-side retry of mutating calls, timeouts, DEFINITE vs
  GUESSED types, `save_database` checkpoints, multi-database `instance_id` handling, multi-agent
  multiplexing.
- Dynamic analysis section rewritten: no debugger tools — re-implement/emulate first, `ida_dbg` only
  on GUI-backed databases, external debuggers otherwise.
- Best-practice updates from IDA 9.4/9.5: FLIRT 2.0 and IDA Feeds, recursive bottom-up
  decompilation, decompiler timeout for headless runs, bitfields, scattered register pairs, improved
  switch recovery, Rust `__rust` ABI and verbatim names, Go pclntab/garble recovery, Swift, gooMBA,
  UEFI/kernelcache/WebAssembly loaders, `OVERSIZED_FUNC_SIZE`/`JUMPTABLE_MAX_INSNS`, patch diffing.
- `references/tool_reference.md` replaced: schemas, setup, env vars, dashboard/logs, execution
  model, `re_helpers` API, ida-domain cheat-sheet, raw IDAPython equivalents, mrexodia→Hex-Rays
  migration table, troubleshooting.
- All script headers and references updated from `py_eval`/`int_convert`/`?ext=dbg` to the new
  workflow.
- Fixed the worked example: `0x6C616D66` is ASCII `"fmal"` (LE) / `"lamf"` (BE), not `"flam"` — the
  old example was itself a mental-conversion error.
