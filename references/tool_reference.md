# Hex-Rays IDA MCP — Tool Reference

The official, first-party server: **github.com/HexRaysSA/ida-mcp** (PyPI `ida-mcp`, built on the
`ida-nexus` library). Requires IDA 9.4+ (Home, Pro, or Classroom) with idalib, Python 3.11+, `uv`
and `git` on PATH. Docs: docs.hex-rays.com → Add-ons → IDA MCP.

Schemas below were taken from the server's packaged `mcp_metadata.json` (release 2026-10). Tool
names are stable, but **always trust the live `tools/list` your client shows** over this file, and
use `reference(query)` for the ida-domain API rather than memory.

## Contents
- [Setup](#setup)
- [The six tools](#the-six-tools)
- [Execution model](#execution-model)
- [re_helpers API](#re_helpers-api)
- [ida-domain cheat-sheet](#ida-domain-cheat-sheet)
- [Raw IDAPython equivalents](#raw-idapython-equivalents)
- [Migrating from mrexodia/ida-pro-mcp](#migrating-from-mrexodiaida-pro-mcp)
- [Debugging](#debugging)
- [Troubleshooting](#troubleshooting)

---

## Setup

Recommended (installs the GUI plugin and offers agent plugins interactively):
```bash
uvx ida-hcli mcp install          # or: hcli mcp install
```

Claude Code only:
```bash
claude plugin marketplace add HexRaysSA/claude-marketplace
claude plugin install ida-mcp@HexRaysSA
claude plugin update  ida-mcp@HexRaysSA
```
(The plugin also installs a PreToolUse hook that links your transcript to the server's trace.)

Any other MCP client (stdio):
```json
{ "mcpServers": { "ida": { "command": "uvx",
  "args": ["--exclude-newer=1s", "ida-mcp", "stdio", "--agent=my-agent"] } } }
```
Streamable HTTP: `uvx ida-mcp http --host 127.0.0.1 --port 8737`.

GUI plugin alone (lets the server see databases open in the IDA GUI, and run headless workers in
`idat` with IDA's own Python so your IDA plugins/packages are available):
```bash
uvx ida-hcli plugin install ida-mcp@https://github.com/HexRaysSA/ida-mcp
```

**Disable other IDA MCP servers** (e.g. mrexodia's) while using this one — two servers with
overlapping tools confuse agents.

Useful environment variables (forwarded by the agent plugins): `IDAUSR`,
`IDAPYTHON_VENV_EXECUTABLE` (IDA's venv for workers), `IDA_NEXUS_IDALIB_ONLY=1` (keep workers in
the server's Python), `IDA_MCP_STATE_DIR` (trace location), `IDA_MCP_IDLE_TIMEOUT`, `IDA_MCP_ID`.

Operator tools: `uvx ida-mcp dashboard --open` (session traces, Python executed, errors, linked
agent transcripts, cost/task time) and `uvx ida-mcp logs` (support ZIP).

---

## The six tools

### `open_database`
```
path: str                      # executable, library, firmware, or .i64/.idb
set_current: bool = true       # make it the default target for execute_python
load_options: {processor?, file_type?, image_base?, entry_point?} | null
                               # only for a NEWLY spawned worker (raw blobs, firmware)
gui: bool = false              # open in IDA GUI — only when the user asks
→ {instance_id, backend: "gui"|"idalib"|"idat", status, recovery: "none"|"repaired"|"restored",
   log_path, mcp_id, hint}
```
If the file is already open in the IDA GUI, the server attaches to that instance. A `recovery` other
than `none` means the IDB was repaired after a crash — re-verify recent work.

### `execute_python`
```
code: str                      # runs against an already-open DB
instance_id: str | null        # default: current target
timeout: number = 360          # seconds; excludes the initial autoanalysis wait
→ {result, stdout, stderr}
```
### `reference`
```
query: str                     # "decompile function", "rename local variable", "struct type", ...
→ API signatures + usage examples for ida-domain
```
### `list_databases`
```
→ {instances: [{path, backend, status: available|attached|current|unavailable, instance_id, error}], hint?}
```
### `save_database`
```
instance_id: str | null → {path}
```
### `close_database`
```
instance_id: str | null → {closed, final_lease, idb_path}
```
Releases only *your* lease. On the final lease of a managed worker the IDB is saved and the worker
shuts down. GUI databases stay open. To move a headless DB into the GUI: close it, and when
`final_lease` is true, `open_database(idb_path, gui=True)`.

---

## Execution model

- **Pre-bound globals:** `db` (ida-domain `Database` for the target) and `ida_domain`. Every
  IDAPython module (`ida_hexrays`, `ida_typeinf`, `idautils`, `idc`, …) is importable.
- **Persistent namespace per database lease.** Imports, variables, and function definitions survive
  between calls on the same DB — load `re_helpers.py` once per DB. Different DBs have different
  namespaces. A lease release or server restart wipes it.
- **Return value:** a single or trailing expression is returned as `result`. If there's no trailing
  expression and you defined `run(db)`, `execute(db)`, or `main(db)`, it is invoked automatically —
  avoid those names for helpers you don't want auto-called.
- `__name__` is `"__ida_nexus_execute__"`, so `if __name__ == "__main__":` blocks don't fire.
- **Autoanalysis** completes before your code runs (separate from `timeout`).
- **Cancellation** is propagated into IDA; a **failed mutating call is never retried** by the server
  (it may have partly executed). Check state before re-running writes.
- The database is flushed after each call; still `save_database()` to persist to the `.i64`.
- Multi-client: other agents/the GUI may edit the same DB concurrently. Re-read before you assume.

---

## re_helpers API

`scripts/re_helpers.py` restores the batch-first, per-item-error semantics a dedicated tool surface
gives you. Load once per DB; everything is under `RE`. All results are JSON-serializable; addresses
as `"0x..."` strings; addresses accepted as int, `"0x..."` hex string, decimal string, or a name.

| Need | Call | Returns |
|---|---|---|
| Environment check | `RE.selftest()` | hexrays available, processor, bits, #functions, timeout API |
| Convert numbers | `RE.conv(["0x6C616D66", -1])` | dec/hex/i8–i64/LE+BE bytes/ASCII LE+BE/bin per input |
| Resolve | `RE.ea(x)` / `RE.func(q)` | int / function info (start, end, size, prototype, flags, comment) |
| Orient on a function | `RE.analyze(F, pseudocode=True, max_lines=400)` | info + callers + callees + strings + constants + pseudocode |
| Fresh pseudocode | `RE.decomp(F, max_lines=None)` | text (cache invalidated first) |
| Xrefs | `RE.xrefs_to(ea, limit=None)` | **all** xrefs with total (no pagination) |
| Call edges | `RE.callers(F)` / `RE.callees(F)` | unique functions + a call site each |
| Strings | `RE.strings(regex=None, limit=200)` | matches + referencing functions |
| Ground truth | `RE.read(ea, kind)` | `u8 i8 u16le u16be i16le … u64be i64le f32 f64[be] bytes:N cstr wstr`, prefix `orig:` for pre-patch |
| Rename (batch) | `RE.rename({"func":[…],"data":[…],"local":[…],"stack":[…]})` | per-item ok/error |
| Declare types | `RE.declare("struct A {...}; enum B {...};")` | parse error count + which names landed + sizes |
| Apply types (batch) | `RE.set_types([{"addr":F,"type":"proto"}, {"func":F,"local":"a1","type":"A *"}])` | per-item ok/error (DEFINITE) |
| Comments (batch) | `RE.comments([{"addr":ea,"comment":..}, {…,"pseudo":True}, {"func":F,"comment":..}])` | per-item ok/error, orphan-checked |
| Done? | `RE.check(F)` | done flag + leftover default ids + residual offset math + missing comments |
| Coverage | `RE.progress(limit=15)` | named %, largest unnamed functions |

Rename payload shapes:
```python
RE.rename({
  "func":  [{"addr": "0x401000", "name": "validate_license"}],
  "data":  [{"addr": "0x4050A0", "name": "g_config"}],
  "local": [{"func": "0x401000", "old": "v3", "new": "key_index"}],
  "stack": [{"func": "0x401000", "old": "var_18", "new": "decrypted_buf"}],
})
```
Typical type-recovery sequence: `RE.decomp(F)` → `struct_recovery.py: recover(F)` → `RE.declare(...)`
→ `RE.set_types([{"func":F,"local":"a1","type":"MyStruct *"}])` → `RE.check(F)` to confirm the
offset math became field access.

---

## ida-domain cheat-sheet

The `db` object's main handlers (verify exact signatures with `reference()` — the package is
versioned independently and evolves):

| Handler | Typical use |
|---|---|
| `db.functions` | iterate; `get_at(ea)`, `get_by_name(n)`, `set_name(f, n)`, `get_callers/get_callees(f)`, `get_pseudocode(f)`, `get_disassembly(f)`, `apply_declaration(f, "int __fastcall f(int)")`, `set_comment(f, txt)`, `get_local_variables(f)` |
| `db.pseudocode` | `decompile(ea)` → `PseudocodeFunction` (`to_text()`, `local_variables`, `find_local_variable(name)`, `save_local_variable_info(var, save_name=, save_type=, save_comment=)`, `add_comment(ea, txt)`, `find_calls()`, `find_strings()`, `walk_expressions()`); `get_text(ea)` |
| `db.xrefs` | `to_ea(ea)`, `from_ea(ea)`, `calls_to_ea`, `calls_from_ea`, `reads_of_ea`, `writes_to_ea`, `get_callers(func_ea)` |
| `db.types` | `parse_declarations(None, decls)`, `parse_one_declaration(None, decl, name=None)`, `get_by_name(n)`, `apply_at(tif, ea, flags)` (default **GUESSED**), `apply_declaration_at(ea, decl)`, `create_struct(name).add_member(...).build_and_save()`, `get_udt_members(t)` |
| `db.names` | `set_name(ea, n)`, `force_name`, `get_at(ea)`, `demangle_name(n)` |
| `db.comments` | `set_at(ea, txt, CommentKind.REGULAR\|REPEATABLE)`, `get_at`, extra (anterior/posterior) lines |
| `db.bytes` | `get_dword_at`, `get_bytes_at(ea, n)`, `get_cstring_at`, `find_bytes_between`, `find_immediate_between`, `patch_bytes_at`, `get_original_bytes_at` |
| `db.strings` | `get_all()`, `get_between()`, `rebuild()` |
| `db.imports` / `db.entries` / `db.segments` | imports by module; exports/entry points; segments & permissions |
| `db.signature_files` | `get_files()`, `apply(path, probe_only=False)` — FLIRT |
| `db.microcode` | microcode access for deobfuscation work |

Local-variable edit with ida-domain (equivalent of `RE.set_types`/`RE.rename` for one lvar):
```python
pf = db.pseudocode.decompile(F)
lv = pf.find_local_variable("v3")
lv.set_user_name("key_index")
lv.set_type(db.types.parse_one_declaration(None, "unsigned int"))
pf.save_local_variable_info(lv, save_name=True, save_type=True)
```

---

## Raw IDAPython equivalents

Stable since IDA 7.x and still valid on 9.x (what `re_helpers` uses):

| Action | IDAPython |
|---|---|
| Decompile fresh | `ida_hexrays.mark_cfunc_dirty(ea); cf = ida_hexrays.decompile(ea)` |
| Rename func/global | `ida_name.set_name(ea, name, ida_name.SN_NOWARN \| ida_name.SN_CHECK)` |
| Rename lvar | `ida_hexrays.rename_lvar(func_ea, old, new)` |
| Retype lvar | `lvar_saved_info_t` + `ida_hexrays.modify_user_lvar_info(func_ea, MLI_TYPE, lsi)` |
| Declare C types | `ida_typeinf.parse_decls(ida_typeinf.get_idati(), decls, None, HTI_DCL\|HTI_PAKDEF)` |
| Apply prototype/global type | `idc.SetType(ea, decl)` (definite) |
| Disasm comment | `idc.set_cmt(ea, txt, repeatable)` |
| Pseudocode comment | `treeloc_t` + `cf.set_user_cmt(tl, txt); cf.save_user_cmts()` |
| Function comment | `ida_funcs.set_func_cmt(pfn, txt, repeatable)` |
| Xrefs | `idautils.XrefsTo(ea)`, `idautils.CodeRefsTo(ea, 0)`, `idautils.DataRefsFrom(ea)` |
| Apply FLIRT | `ida_funcs.plan_to_apply_idasgn("name.sig")` |
| Recursive decompile (9.5) | `ida_hexrays.decompile_many(None, [ea], ida_hexrays.VDRUN_RECURSIVE)` |
| Decompiler timeout (9.5) | `ida_hexrays.set_decompiler_timeout(ms)` |
| Export listing (9.5) | `export_listing` (text/HTML of disasm, pseudocode, types) — see `reference("export listing")` |

---

## Migrating from mrexodia/ida-pro-mcp

The community server exposed dozens of granular tools; the Hex-Rays server exposes six and runs code.
Map each old call to the helper (or the raw API) and send it through `execute_python`.

| mrexodia tool | Hex-Rays equivalent |
|---|---|
| `idalib_open` / `idalib_switch` / `idalib_close` | `open_database` / `instance_id` arg / `close_database` |
| `database=` parameter | `instance_id=` parameter |
| `decompile` | `RE.decomp(F)` |
| `disasm` | `db.functions.get_disassembly(f)` or `db.bytes.get_disassembly_at(ea)` |
| `analyze_funcs` | `RE.analyze(F)` |
| `lookup_funcs`, `list_funcs` | `RE.func(q)`; iterate `db.functions` with a filter |
| `list_globals`, `get_global_value` | `db.names.get_all()`; `RE.read(ea, kind)` |
| `imports` | `db.imports.get_all_imports()` |
| `xrefs_to`, `xrefs_to_field` | `RE.xrefs_to(ea)`; `db.types.get_member_xrefs_to(...)` |
| `callees`, `callgraph` | `RE.callees(F)`, `RE.callers(F)`; build graphs in Python |
| `basic_blocks` | `db.functions.get_flowchart(f)` |
| `find_regex`, `find_bytes`, `find_insns`, `find` | `RE.strings(regex)`; `db.bytes.find_bytes_between`, `find_binary_sequence`, `find_immediate_between` |
| `search_structs` | `db.types.get_all()` filtered |
| `get_bytes`, `get_int`, `get_string`, `read_struct` | `RE.read(ea, "bytes:N"\|"u32le"\|"cstr")`; `db.types.parse_object_at` |
| `int_convert` / `convert_number` | `RE.conv(...)` |
| `rename` (func/data/local/stack) | `RE.rename({...})` — same shape |
| `set_type`, `set_function_prototype`, `set_local_variable_type` | `RE.set_types([...])` |
| `declare_type` / `declare_c_type` | `RE.declare("...")` |
| `infer_types` | re-decompile after fixing callee prototypes; `ida_typeinf.guess_tinfo` |
| `set_comments` / `set_comment` / `set_decompiler_comment` | `RE.comments([...])` |
| `define_func`, `define_code`, `undefine` | `db.functions.create(ea)`; `ida_ua.create_insn(ea)`; `ida_bytes.del_items(ea)` |
| `declare_stack` / `delete_stack` / `stack_frame` | `ida_frame` / `db.functions.get_local_variables(f)` |
| `patch_asm`, `patch`, `put_int` | `db.bytes.patch_bytes_at`, `patch_dword_at`; `idautils.Assemble` |
| `export_funcs` | `ida_hexrays.decompile_many(path, [...], flags)` or `export_listing` (9.5) |
| `py_eval` | `execute_python` (persistent globals per lease) |
| `dbg_*` (with `?ext=dbg`) | no tool — see [Debugging](#debugging) |
| MCP resources `ida://...` | not exposed — query state in Python (`db.segments`, `db.entries`, `db.types`) |

---

## Debugging

No debugger tools ship with the server. Options, cheapest first:

1. **Emulate / re-implement** in `execute_python` (unicorn if available in IDA's Python; Malware
   Analysis add-on: Speakeasy, Sogen, Bochs, automated unpacking — check its docs/licensing).
2. **GUI-backed DB** (`backend: "gui"`): `ida_dbg` (`start_process`, `add_bpt`, `run_to`,
   `wait_for_next_event`, `get_reg_val`, `read_dbg_memory`) can be scripted from `execute_python`.
   Probe with a harmless call first; expect headless `idalib`/`idat` workers not to support it.
   Event waits block — keep timeouts tight.
3. **External debugger** run by the user; ingest dumps/observations back into names/types/comments.

Untrusted samples: isolated disposable VM only.

---

## Troubleshooting

- **Agent can't see the GUI DB** — install the GUI plugin; `list_databases()` returns a `hint` when
  it's missing.
- **"autoanalysis" seems to hang the first call** — it's waiting for initial analysis on a big
  binary; that wait doesn't count against `timeout`.
- **Helpers vanished (`NameError: RE`)** — new lease/DB/server; reload `re_helpers.py`.
- **A rename "worked" but pseudocode didn't change** — you read a stale listing. `RE.decomp`.
- **Type rejected** — undeclared dependency, wrong size for the variable's location, or a typo.
  `RE.declare` first; `RE.set_types` reports `accepts_type` refusals.
- **Everything is slow / timeouts** — chunk scans, return summaries, raise `timeout`, and on 9.5 set
  a decompiler timeout.
- **Something odd happened** — `uvx ida-mcp dashboard --open` shows exactly what code ran and what
  it returned.
