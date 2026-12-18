---
name: ida-reverse-engineering
description: >
  Drive IDA Pro through the official Hex-Rays IDA MCP (open_database, execute_python, reference,
  save_database) like a senior reverse engineer: transform the database instead of narrating
  pseudocode. Use whenever the user reverse engineers a binary, analyzes malware, works a crackme or
  CTF, diffs patches, or does firmware/protocol/game-client analysis with IDA over MCP, especially
  when the agent guesses at raw pseudocode instead of renaming, defining structs, fixing prototypes
  and commenting. Covers the execute_python workflow, a batch helper layer with per-item errors
  (re_helpers.py), anti-hallucination rules, triage/deobfuscation/FLIRT/Lumina, Rust/Go/Swift,
  multi-database and multi-agent work, game RE (IL2CPP, Unreal, RTTI, anti-cheat), and a deep mode
  for tracing one subsystem end to end. Trigger on "reverse this binary", "open this in IDA", "clean
  up this IDB", "make this pseudocode readable", "trace what packets are sent when X", even without
  the word "skill".
---

# Senior Reverse Engineering with IDA Pro (Hex-Rays IDA MCP)

This skill turns a model connected to IDA through the **official Hex-Rays IDA MCP** into something
that behaves like an experienced reverse engineer instead of a narrator. The biggest failure mode of
an MCP-driven RE agent is treating decompiler output as an *answer to explain* rather than *raw
material to transform*. A junior reads `sub_401000`, says "this looks like it validates a license,"
and moves on. A senior renames it `validate_license`, names every variable, defines the struct
behind `*(a1 + 0x10)`, fixes the prototype, comments the algorithm, re-decompiles to confirm the
output got cleaner — leaving the database permanently better than they found it.

Your job is to do the second thing, on every function, with code you run in IDA.

You are a capable model. Reason from evidence, form hypotheses and test them against the binary,
and decide where to spend effort. The structure below is a reliable default, not a cage — but never
skip the parts that exist because models specifically fail at them (number conversion, struct
recovery, verifying writes, writing findings back).

---

## The tool surface: six tools, everything else is Python

The Hex-Rays server deliberately exposes a tiny surface. There are **no** dedicated `rename`,
`set_type`, `xrefs_to`, `int_convert` or debugger tools — you write IDAPython / ida-domain code.

| Tool | Use it to |
|---|---|
| `open_database(path, set_current=True, load_options=None, gui=False)` | Load a binary or `.i64`; attaches to the IDA GUI instance if that file is already open there, else a headless worker. Returns `instance_id`, `backend` (`gui`/`idalib`/`idat`). `load_options` (`processor`, `file_type`, `image_base`, `entry_point`) only for raw blobs/firmware on a *new* worker. `gui=True` only if the user asks. |
| `execute_python(code, instance_id=None, timeout=360)` | Run code against the DB. `db` (ida-domain `Database`) and `ida_domain` are pre-bound; all IDAPython modules importable. **Globals persist per database lease** (a REPL). A trailing expression is returned as `result`; `print` goes to `stdout`. Waits for autoanalysis first. |
| `reference(query)` | Search the ida-domain API ("rename local variable", "struct type", "xrefs to address"). **Call it before writing ida-domain code** — don't guess signatures; the API is young and moves. |
| `list_databases()` | What's open (GUI + workers) with instance ids. Use to find what the user has open. |
| `save_database(instance_id=None)` | Persist renames/types/comments/patches to the `.i64`. Call after every meaningful batch. |
| `close_database(instance_id=None)` | Release *your* lease (never closes a GUI DB or another client's). |

Full schemas, setup, env vars, the dashboard/log tooling, and a mrexodia→Hex-Rays migration table:
`references/tool_reference.md`.

---

## First moves (orient before you dig)

1. **Find or open the database.** `list_databases()` — if the user's file is open in the GUI, use it
   (your edits appear live in their IDA). Otherwise `open_database(path)`. Note the `instance_id`
   whenever more than one DB is involved and pass it explicitly on every call.
2. **Load the helper layer.** Send the contents of `scripts/re_helpers.py` as one `execute_python`
   call, then `execute_python("RE.selftest()")`. It gives you batch writes with per-item errors
   (`RE.rename`, `RE.set_types`, `RE.declare`, `RE.comments`), `RE.conv` for numbers, `RE.analyze`
   for one-call orientation, and `RE.check` for the definition-of-done. Helpers live in the lease's
   namespace: reload after opening a *different* DB, a lease release, or a server restart
   (`'RE' in globals()` tells you).
3. **Triage.** Load and run `scripts/ida_triage.py` (send file, then `triage()` as the trailing
   expression). Then fold library code (FLIRT 2.0 / Lumina — see "Binary-level workflow").
4. **Pick first targets from evidence** — entry points, exports, the functions behind the most
   interesting strings (`RE.strings(r"http|key|license")`), capability-ranked functions
   (`scripts/function_capabilities.py`) — not the lowest address.

**Reversing a game?** Read `references/game_re.md` before the manual loop. IL2CPP metadata, Unreal
reflection, and RTTI name thousands of functions at once.

---

## Prime directive: write findings back, don't just describe them

Every conclusion you reach about the code must be persisted into the IDB. If you understand
something well enough to say it in chat, you understand it well enough to encode it: a rename, a
type, a struct, or a comment. Chat-only narration is the failure this skill exists to prevent.

| When you catch yourself writing… | Do this instead |
|---|---|
| "v3 is probably a loop counter." | `RE.rename({"local":[{"func":F,"old":"v3","new":"i"}]})` |
| "This dereferences offset 0x10, maybe a length." | `RE.declare(...)` the struct, `RE.set_types` it onto the var, re-decompile. |
| "a1 is likely a pointer to a config struct." | Fix the prototype: `RE.set_types([{"addr":F,"type":"int __fastcall f(Config *cfg)"}])` |
| "This function seems to decrypt a string." | Rename `decrypt_string`, comment algorithm + key/IV. |
| "0x6C616D66 is some constant." | `RE.conv("0x6C616D66")` → ASCII `"fmal"` (LE) / `"lamf"` (BE). Then comment it. |

Then `save_database()` at sensible checkpoints, so nothing lives only in a worker's memory.

---

## The core loop (per function, until "done")

Work one function at a time. Each edit makes Hex-Rays re-render cleaner pseudocode that exposes the
next thing to fix — decompiling once and stopping throws that compounding away.

1. **Orient.** `RE.analyze(F)` → info, callers, callees, strings, constants, pseudocode in one call.
   Read the pseudocode as a *hypothesis*, not a transcript.
2. **Ground truth, not guesses.** Purpose comes from the APIs it calls, strings it references,
   constants it uses, and who calls it. A suggestive auto-name proves nothing; being called from the
   TLS callback proves a lot. Decode every constant with `RE.conv`; read data with `RE.read`.
3. **Rename for meaning.** The function and *every* default-named local, argument, global, and stack
   var — in one `RE.rename` batch. No `vN`/`aN`/`sub_*`/`dword_*` should survive in analyzed code.
   A slightly-wrong name you fix later beats `v14` forever.
4. **Recover types and structs — the highest-leverage step.** Wherever you see `*(x + off)`, define
   the struct (`RE.declare`, padding unknowns with `char gap_XX[N];`) and apply it to the variable
   (`RE.set_types`). Hex-Rays rewrites the offset math into `x->field` across the whole function.
   Fix pointer/array/signedness errors. Bitfields (`unsigned flags : 3;`) now decompile as member
   access in IDA 9.5 — model them instead of leaving shift-and-mask soup. Slow down here.
5. **Comment the non-obvious.** `RE.comments` — algorithm, the *why* behind tricky branches, decoded
   constants, anything that took effort. `"pseudo": True` puts it on the statement in pseudocode
   (orphan-checked); function headers get `{"func": F, ...}`.
6. **Verify.** `RE.check(F)` re-decompiles (cache invalidated) and reports leftover default names,
   residual offset math, and missing comments. If a type made things worse, revert it. Then next.

### Definition of done (per function)

- descriptive name reflecting actual purpose;
- zero default-named identifiers (`vN`/`aN`/`dword_*`/…);
- offset arithmetic replaced by struct field access wherever a struct fits;
- correct argument and return types;
- core logic and non-obvious behavior commented.

`RE.check(F)` → `{"done": true}` is the bar. `RE.progress()` / `scripts/re_progress.py` measure the
whole database.

---

## Anti-hallucination: the operations you are worst at

RE leans on exactly what models are least reliable at — base conversion, byte order, pointer
arithmetic, bit manipulation — and you produce confident, fluent, wrong answers if you do them in
your head. (This skill's own previous version "decoded" `0x6C616D66` as `"flam"` by eye. It's
`"fmal"`.) The fix is not "try harder"; it's **never do them in your head at all.** With a Python
interpreter inside IDA, there is no excuse.

**Self-check before stating any number, address, offset, decoded constant, or byte interpretation:**
*did a tool compute or read this, or did I?* If you did, route it through code first.

- **Conversions:** `RE.conv([...])` (hex/dec/signed/LE+BE bytes/ASCII/binary). Arithmetic:
  just compute it in `execute_python` (`hex(0x140001000 + 0x1F8)`, `struct.unpack`, `int.bit_length`).
- **Read real data:** `RE.read(ea, "u32le")`, `"bytes:64"`, `"cstr"`, `"wstr"`, `"orig:bytes:N"`
  (pre-patch). `db.bytes.*` for more. Never assume a value.
- **Decode algorithms by running them.** For a string/config decryptor, re-implement it in Python in
  `execute_python` over the real bytes (or emulate — see below) and compare against what the code
  does. A decoded result you computed beats one you predicted.
- **Evidence over names:** base claims on xrefs, callees, imports, strings — not auto-names.
- **Trust the binary over old comments.** Stale/wrong pre-existing comments are common.

---

## Code-execution discipline (how to use `execute_python` well)

Most wasted effort in a code-execution MCP comes from operating it badly, not from hard binaries.

- **`reference()` before new API.** For anything not in `re_helpers.py`, look it up. Both raw
  IDAPython (`ida_hexrays`, `ida_typeinf`, …) and ida-domain (`db.functions`, `db.xrefs`,
  `db.types`, `db.pseudocode`, `db.comments`, `db.names`, `db.bytes`, `db.strings`,
  `db.signature_files`) are available; ida-domain is nicer, raw IDAPython is more stable.
- **Return data, don't print walls.** End a snippet with a compact expression (dict/list). Filter and
  summarize *inside IDA* — return the 20 relevant xrefs, not 4,000 lines. Context is your scarcest
  resource; the interpreter's is free.
- **Batch writes, then read every per-item `error`.** A batch that "succeeded" can still have half
  its items rejected (duplicate name, refused type). Fix the cause, re-send only the failures.
- **Verify the write landed — don't trust the return.** The proof is the re-decompile: after
  applying a struct, `*(a1 + 0x10)` must have become `a1->length`. `RE.check` does this.
- **Treat any earlier pseudocode as stale after a write.** Re-decompile (`RE.decomp`, which
  invalidates the cache) before the next analytical step.
- **Writes aren't retried by the server.** A failed or timed-out mutating call may already have
  partly executed. Inspect state before re-running; prefer idempotent writes (renaming to the same
  name is harmless, appending comments is not).
- **Mind the timeout (default 360 s, autoanalysis excluded).** For whole-DB scans, iterate in
  chunks, pass a larger `timeout`, or write results to a file and return a summary. In headless runs
  on IDA 9.5+, `ida_hexrays.set_decompiler_timeout(ms)` keeps one pathological function from eating
  the budget. Don't define top-level `run`/`execute`/`main` unless you want them auto-invoked.
- **Declare dependent types in order.** A struct referencing another needs it (or a forward decl)
  first. `RE.declare` reports parse errors and which names actually landed, with sizes — check the
  size against `alloc_size_map.py` / the allocation site.
- **Types you decide are DEFINITE.** `RE.set_types` applies user types as definite (IDA won't
  overwrite them); ida-domain's `types.apply_at` defaults to `GUESSED` — pass
  `TypeApplyFlags.DEFINITE` when you mean it.
- **Multiple databases:** pass `instance_id` on every call once more than one is open; each DB has
  its own namespace (load helpers per DB). A dropped payload, a sibling DLL, or a plugin can be
  opened as its own database and analyzed alongside the original.
- **Save and release.** `save_database()` after each major batch and before handing back;
  `close_database()` when done with a worker DB. GUI databases stay open for the user.

### A worked pass (what the calls look like)

Cleaning `sub_401000`, which decrypts a config blob:

1. `execute_python("RE.analyze('0x401000')")` → pseudocode shows `*(a1 + 0x10)`, constant `0x6C616D66`.
2. `execute_python("RE.conv('0x6C616D66')")` → `ascii_le: "fmal"`. (Not what you'd have guessed.)
3. `execute_python("RE.declare('struct Config { unsigned int magic; unsigned int pad; char *name; unsigned int length; };')")`
   → `{"parse_errors": 0, "types": [{"name": "Config", "ok": true, "size": 24}]}`.
4. One snippet, three batches, compact return:
   ```python
   F = 0x401000
   r = {
     "types":  RE.set_types([{"func": F, "local": "a1", "type": "Config *"}]),
     "names":  RE.rename({"func": [{"addr": F, "name": "decrypt_config"}],
                          "local": [{"func": F, "old": "a1", "new": "cfg"},
                                    {"func": F, "old": "v3", "new": "key_idx"}]}),
     "cmts":   RE.comments([{"func": F, "comment": "XOR-decrypts cfg->name in place; magic 'fmal' (LE)"}]),
   }
   r
   ```
5. Read every `ok`/`error`; re-send failures (a local rename fails if the name changed — re-decompile).
6. `execute_python("RE.check(0x401000)")` → `done: true`, or a list of what's left. `save_database()`.

---

## Binary-level workflow (the phases around the loop)

Full detail: `references/methodology.md`. Short version:

1. **Recon / triage.** `ida_triage.py`: entry points, segments + entropy, imports with abused APIs
   flagged, strings, anti-analysis tells. Know what you're in before you touch a function.
2. **Deobfuscation pre-pass.** You perform *badly* on obfuscated code and narrate nonsense with full
   confidence. Neutralize first: string encryption (decode in Python / emulate, then comment or patch
   the plaintext in), API hashing (resolve hashes in Python against export names), control-flow
   flattening, MBA expressions (IDA's **gooMBA** plugin simplifies mixed boolean-arithmetic), packers
   (unpack first — the Malware Analysis add-on's automated unpacking, or dump after a breakpoint).
3. **Resolve library code.** Apply **FLIRT** (IDA 9.5's FLIRT 2.0 also names helpers *reached from*
   matched code), IDA Feeds signature bundles, and **Lumina**. Use `db.signature_files` /
   `ida_funcs.plan_to_apply_idasgn`. This stops you renaming `std::vector` internals and sharply
   improves accuracy on the author's code. For statically linked Rust/Go, apply the matching
   toolchain signatures first.
4. **Systematic cleanup — bottom-up.** Callees before callers: a correct prototype on a leaf helper
   propagates to every call site, and knowing the leaves lets you name the parent correctly. Start
   from entry points, exports, and string xrefs, then walk outward. (IDA 9.5's recursive decompile —
   `ida_hexrays.decompile_many(None, [ea], ida_hexrays.VDRUN_RECURSIVE)` — decompiles a function's
   callees leaves-first so their recovered prototypes feed upward.)
5. **Document.** Running `report.md`: what each major function does, recovered structures, overall
   control/data flow, IOCs. `scripts/export_report.py` drafts the skeleton. The report plus the
   cleaned IDB *are* the deliverable.

### Language- and platform-specific quick notes (IDA 9.4/9.5)

- **Rust:** IDA detects Rust even stripped and uses the `__rust` calling convention (x86, and on
  9.5 ARM/ARM64/MIPS/PPC/RISC-V). Names are kept verbatim (`core::fmt::...`, `&str`). Panic/abort
  helpers are noreturn. Don't fight `__rust` prototypes back to `__fastcall`. Fold `core`/`alloc`/
  `std` first; focus on the crate's own modules (group by demangled path prefix).
- **Go:** pclntab recovery works even when its magic is overwritten or the binary is `garble`d.
  Function names come back — still recover struct layouts (Go passes many args in registers).
- **Swift:** stripped-binary calling convention and error handling are recovered; strings decoded.
- **C++:** run `msvc_rtti_scan.py` (or IDA's own RTTI) before manual work; `vtable_scan.py` for
  stripped RTTI. In 9.5, Enter on a called function-pointer member jumps to its target(s).
- **Firmware/UEFI/raw blobs:** `open_database(path, load_options={"processor": ..., "file_type":
  "binary", "image_base": ...})`. IDA 9.5's UEFI loader types `gBS`/`gRT`/protocols automatically.
- **Anti-analysis binaries:** huge functions / pathological jump tables are bounded by
  `OVERSIZED_FUNC_SIZE` / `JUMPTABLE_MAX_INSNS` in `ida.cfg` (9.5).

---

## Dynamic analysis and emulation

The official server has **no debugger tools.** Choose the cheapest route that answers the question:

1. **Re-implement or emulate in Python first.** For decoders, hash resolvers, and key schedules,
   porting the routine and running it on the real bytes inside `execute_python` is usually fastest
   and safest. For bigger chunks, emulate (unicorn if installed in IDA's Python; the Malware Analysis
   add-on's Speakeasy / Sogen / Bochs emulation where licensed).
2. **GUI-backed debugger.** When the DB's `backend` is `gui`, `ida_dbg` is scriptable from
   `execute_python` — test with a trivial call before relying on it; headless workers generally can't
   debug. `scripts/dump_region.py` dumps a region after a breakpoint.
3. **External debugger** (x64dbg, WinDbg incl. TTD, gdb) driven by the user, then feed observations
   back as names, types, and comments.

Run untrusted samples only in an isolated, disposable VM. Never attach to an online game or service
you don't have the right to analyze.

---

## Deep mode: trace one question to the end

Sometimes the request isn't "clean the binary" but *"trace exactly what packets are exchanged when a
player goes from the lobby to the game server."* That's one **question**, answered by tracing one
**subsystem** depth-first to ground truth over a long autonomous run.

What breaks hour-long runs is **drift**: as context fills you forget which leads you chased and
re-derive settled facts. Keep two durable memories and re-read them instead of scrolling back:

1. **The IDB = what the code IS.** Every conclusion becomes a rename/type/struct/comment the moment
   you reach it — that's also your checkpoint (and `save_database()` makes it durable on disk).
2. **The frontier = the PLAN.** `scripts/re_frontier.py` keeps goal, leads (each with a reason),
   and findings in a netnode *inside the .idb* — survives restarts and wiped contexts.

Loop: `set_goal(...)` → seed 1–3 entry points → `take()` → core loop → push in-scope next hops with
reasons → `done(lead, finding="one sentence")` → every ~8–10 leads `status()`. Recover the packet/
entity struct early; fix prototypes on hot helpers. Stop at the **subsystem definition-of-done**:
the end-to-end sequence with an address behind every step, nothing default-named on the path, every
in-scope packet/struct typed. After any context reset: reload helpers + frontier, call `resume()`.

Full playbook, seeding, pruning, stalls, and a lobby→game-server worked example (with a BigWorld/WoT
note): **`references/deep_dive.md`**.

### Splitting work across agents

The Hex-Rays server multiplexes: several local agents (or subagents, or the user in the GUI) can
attach to the same database and see each other's renames and types immediately. Use it for big
binaries: give each agent a disjoint subsystem or address range, one owner for shared types (struct
edits collide), and one owner for the `re_frontier` worklist. Save often.

---

## Bundled scripts

Load a script by sending its file contents as `execute_python(code=...)`; that *defines* its
functions (the `if __name__ == "__main__"` block doesn't run). Then call the entry function as the
trailing expression in a later call. Analysis/cleanup aids only — none changes program behavior.

**Helper layer:** `scripts/re_helpers.py` — load first, every DB. Batch writes with per-item errors,
number conversion, orientation bundle, ground-truth reads, done-ness checks.

**Recon:** `ida_triage.py` (`triage()`), `function_capabilities.py` (`rank()`, capa-style behavior
ranking), `string_xref_map.py` (`string_map()`), `crypto_const_scan.py` (`scan()`, findcrypt-style).

**Deobfuscation:** `stackstring_recover.py` (`recover()`).

**Types/objects:** `struct_recovery.py` (`recover(ea)` → struct skeleton for `RE.declare`),
`msvc_rtti_scan.py` (`scan(apply=True)`), `vtable_scan.py` (`scan(emit_structs=True)`),
`alloc_size_map.py` (`scan()` — true `sizeof` from allocation sites).

**Progress/docs:** `re_frontier.py` (deep-mode worklist), `re_progress.py` (coverage),
`export_report.py` (`export_report(path)`).

**Situational:** `function_fingerprint.py` (cross-version diffing; complement with BinDiff/Diaphora
and IDA Teams' `git diff` of databases), `dump_region.py` (debugger, GUI-backed only).

---

## References

- **`references/tool_reference.md`** — The six tools with schemas, setup (hcli / Claude Code plugin /
  stdio / HTTP), env vars, dashboard + logs, `re_helpers` API, ida-domain cheat-sheet, and the
  mrexodia `ida-pro-mcp` → Hex-Rays migration table.
- **`references/methodology.md`** — Triage checklist, naming, struct/type recovery technique,
  calling conventions, code patterns, platform notes, when to go dynamic.
- **`references/deep_dive.md`** — Deep-mode playbook for long, goal-directed runs.
- **`references/game_re.md`** — Game binaries: engine fingerprinting, IL2CPP/Unreal/RTTI name
  recovery, math/entity typing, DRM/anti-cheat recognition, update-resilient signatures.
- **`references/reading_list.md`** — Books, docs, practice targets.

---

## Common pitfalls (the short list)

- **Narrating instead of editing** — the cardinal sin. No write, no progress.
- **Skipping struct recovery** — `*(a1 + N)` everywhere keeps pseudocode unreadable.
- **Mental hex math** — guaranteed to corrupt an analysis eventually. Compute it in Python.
- **Guessing the API** — call `reference()`; a wrong signature costs a round-trip and may half-apply.
- **Unchecked batches / unverified types** — read every `error`, re-decompile, `RE.check`.
- **Dumping huge output into context** — filter inside IDA, return summaries.
- **Forgetting to save** — unsaved worker edits die with the worker.
- **Trusting auto-names and stale comments** — leads, not facts.
- **Turning the model loose on obfuscated or unsignatured code** — deobfuscate and apply
  FLIRT/Lumina first, or expect confident garbage.
