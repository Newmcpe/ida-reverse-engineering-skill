# ida-reverse-engineering

A [Claude Code](https://claude.com/claude-code) skill that drives IDA Pro through the official
[Hex-Rays IDA MCP](https://github.com/HexRaysSA/ida-mcp) like a senior reverse engineer: instead of
narrating raw decompiler output, it transforms the database — renaming functions and variables,
recovering structs, fixing prototypes, and adding comments — and verifies every write.

## What's inside

- **SKILL.md** — the skill: the six-tool / `execute_python` workflow, code-execution discipline,
  iterative cleanup loop, anti-hallucination rules, triage / deobfuscation / FLIRT 2.0 / Lumina
  pre-pass, bottom-up decompilation, Rust/Go/Swift notes, multi-database and multi-agent work, a
  definition-of-done, a goal-directed deep mode, and game-binary reversing
- **scripts/re_helpers.py** — batch helper layer loaded into `execute_python`: `RE.rename`,
  `RE.set_types`, `RE.declare`, `RE.comments` with per-item errors, `RE.conv` number conversion,
  `RE.analyze` orientation bundle, `RE.read` ground-truth reads, `RE.check` done-ness verification
- **scripts/** — IDAPython helpers: triage, capability ranking, string/xref mapping, crypto
  constants, stack strings, struct recovery, MSVC RTTI and vtable recovery, allocation sizes,
  fingerprinting, region dumps, a persistent deep-dive worklist (`re_frontier.py`), progress and
  report export
- **references/** — tool reference (incl. mrexodia → Hex-Rays migration table), methodology,
  deep-mode playbook, game RE notes, reading list

## Install

```
git clone https://github.com/Newmcpe/ida-reverse-engineering-skill "$HOME/.claude/skills/ida-reverse-engineering"
```

The skill triggers automatically when you reverse a binary with IDA over MCP — e.g. "reverse
engineer this binary", "open this in IDA", "clean up this IDB", or "make this pseudocode readable".

## Requirements

- IDA 9.4+ (Home, Pro, or Classroom) with idalib, Python 3.11+, `uv` and `git` on PATH
- The Hex-Rays IDA MCP:
  ```
  uvx ida-hcli mcp install
  # or, Claude Code only:
  claude plugin marketplace add HexRaysSA/claude-marketplace
  claude plugin install ida-mcp@HexRaysSA
  ```
- Disable other IDA MCP servers (e.g. mrexodia/ida-pro-mcp) to avoid confusing the agent

## License

[WTFPL](LICENSE)
