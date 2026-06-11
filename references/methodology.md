# Reverse Engineering Methodology (the deeper playbook)

How an experienced reverse engineer actually works a binary, beyond the core loop in SKILL.md.
Read the section you need; you don't have to read it all at once.

## Contents
- [Triage checklist](#triage-checklist)
- [Naming conventions](#naming-conventions)
- [Type and struct recovery](#type-and-struct-recovery)
- [Calling conventions cheat sheet](#calling-conventions-cheat-sheet)
- [Common code patterns](#common-code-patterns)
- [Platform notes](#platform-notes)
- [Static vs dynamic — when to switch](#static-vs-dynamic--when-to-switch)
- [Documentation structure](#documentation-structure)

---

## Triage checklist

Before deep analysis, build a mental map. (`scripts/ida_triage.py` automates most of this.)

- **File facts:** format (PE/ELF/Mach-O/raw), architecture, bitness, endianness, image base, compiler/toolchain hints, entry point(s) and TLS callbacks.
- **Segments & entropy:** high-entropy (>~7.0) sections suggest packing/encryption/compression. A tiny `.text` with a huge high-entropy blob is a packer tell.
- **Imports:** what capabilities does the binary even have? Networking, crypto, process/thread manipulation, file/registry, service/persistence, debugging/anti-debugging. A binary with no networking imports probably isn't a C2 client (unless it resolves APIs dynamically — see patterns).
- **Exports:** for DLLs/shared objects, exports are your entry points into the interesting logic.
- **Strings:** URLs, IPs, domains, file paths, registry keys, mutex names, format strings, error messages, command-line flags, embedded scripts. Strings are the single fastest route to "what does this do."
- **Anti-analysis tells:** `IsDebuggerPresent`/`CheckRemoteDebuggerPresent`/`NtQueryInformationProcess`, timing checks (`GetTickCount`, `rdtsc`), `PEB.BeingDebugged` reads, exception-based tricks, suspiciously few imports (dynamic resolution), section names like `UPX0`.
- **Known code:** run FLIRT/Lumina to fold away the runtime and libraries so you focus on author code.

From the triage, pick your first targets: usually `main`/`WinMain`/`DllMain`, the code around the most interesting strings, and exported functions.

---

## Naming conventions

Consistent names make the database self-documenting and make later passes faster. Suggested scheme:

- **Functions:** `verb_noun`, purpose-first: `decrypt_config`, `resolve_imports`, `send_beacon`, `is_vm_present`. Prefix families: `crypt_*`, `net_*`, `anti_*`, `parse_*`. Use `sub_*` only for genuinely-unanalyzed code.
- **Globals:** `g_` prefix: `g_config`, `g_aes_key`, `g_socket`. Tables/arrays get plural or `_table`: `g_api_table`.
- **Locals:** semantic, short: `i`/`j`/`n` for indices/counts, `len`, `buf`, `key`, `ctx`, `hfile`, `pProc`. Loop bound becomes the thing it bounds (`num_entries`, not `v7`).
- **Structures:** `PascalCase` type names (`Config`, `BeaconPacket`); field names describe content (`magic`, `length`, `payload`, `next`). When you don't yet know a field, name it by offset (`field_10`) so the slot is reserved.
- **Constants/enums:** decode magic numbers into named enums (`enum MsgType { MSG_HELLO = 1, ... }`) and apply them; the decompiler will then show the symbol.

Rename as soon as you're reasonably sure — a slightly-wrong name you fix later beats `v14` forever. Re-decompiling after a batch of renames often reveals the next layer.

---

## Type and struct recovery

This is the highest-leverage skill and the thing LLM agents most often skip. Raw decompiler
output is full of `*(_DWORD *)(a1 + 0x10)` because IDA doesn't know the layout. Give it the
layout and the math collapses into readable field access everywhere at once.

**Technique:**
1. Spot a candidate object: a pointer that's repeatedly dereferenced at fixed offsets, or that's passed around together. `xrefs_to_field` and the access pattern reveal the offsets in use.
2. Infer field widths from the access size (`BYTE`/`WORD`/`DWORD`/`QWORD` in the pseudocode, or operand size in disasm). `scripts/struct_recovery.py` collects these and drafts a skeleton.
3. `declare_type` the struct (pad gaps you don't understand yet with `char fieldN[size];` or unknown fields).
4. `set_type` it onto the variable/argument as `MyStruct*`.
5. Re-decompile. `*(a1 + 0x10)` becomes `a1->length`. Iterate: the cleaner view often exposes more fields, nested structs, or function-pointer table entries.

**Function pointers & vtables:** C++ objects start with a vtable pointer; recover the vtable as a struct of function pointers and the call sites become named virtual calls. Set accurate prototypes on the targets so arguments are typed through the call.

**Prototypes matter transitively:** fixing one function's prototype (argument count/types, calling convention, return type) improves the decompilation of *every caller*, because types propagate across calls. Fix prototypes early on heavily-called helpers.

---

## Calling conventions cheat sheet

Knowing where arguments live lets you sanity-check the decompiler and read disassembly directly.

**x86-64 — Windows x64:** integer/pointer args in `RCX, RDX, R8, R9`, then stack; floats in `XMM0–3`; return in `RAX`. 32-byte "shadow space" reserved by caller. Callee-saved: `RBX, RBP, RDI, RSI, R12–R15`.

**x86-64 — System V (Linux/macOS):** integer/pointer args in `RDI, RSI, RDX, RCX, R8, R9`, then stack; floats in `XMM0–7`; return in `RAX`(/`RDX`). No shadow space; 128-byte red zone below `RSP`. Callee-saved: `RBX, RBP, R12–R15`.

**x86 (32-bit):**
- `cdecl` — args on stack right-to-left, **caller** cleans up (varargs use this). Return in `EAX`.
- `stdcall` — args on stack right-to-left, **callee** cleans up (`ret N`). Common in Win32 API.
- `fastcall` — first two args in `ECX, EDX`, rest on stack.
- `thiscall` — C++ member fns: `this` in `ECX` (MSVC), args on stack.

**ARM (AArch32):** args in `R0–R3`, then stack; return in `R0`(/`R1`). **ARM64 (AArch64):** args in `X0–X7`, then stack; return in `X0`; `X8` is the indirect-result register.

If the decompiler's argument list looks wrong (too few/many, wrong types), set the correct prototype/convention with `set_type` and re-decompile.

---

## Common code patterns

Recognizing these speeds everything up:

- **Loops:** an induction variable compared against a bound, incremented each pass. Name the variable `i`, the bound `count`/`len`. `memcpy`/`memset`-style loops often get folded by the decompiler — if not, recognize the shape.
- **Switch / jump tables:** a bounded index into a table of targets. IDA usually recovers these; if it shows raw indirect jumps, you may need to mark the jump table. Decode the cases into an enum.
- **String operations:** length scans (`while (*p) p++` → `strlen`), copies, comparisons. Watch for inlined CRT.
- **Stack strings / string building:** characters or dword chunks written to a local buffer one at a time — a common obfuscation to hide strings from `strings`. Reconstruct the literal (use `int_convert` to turn the dwords into ASCII) and comment it.
- **Dynamic API resolution:** `LoadLibrary`/`GetProcAddress` (or hash-based resolution walking the export table) instead of static imports. Recover the resolver, then label each resolved pointer with its real API. Hashing loops compare a computed hash against a constant — identify the algorithm (often a simple rotate-add) and map hashes to names.
- **Crypto:** look for fixed S-boxes/constants. RC4 = 256-byte identity-permutation init then a swap loop. AES = T-tables or `aesenc` intrinsics and round constants. SHA/MD5 = recognizable round constants. XOR loops are the simplest "encryption." Don't reimplement — identify, name, and note key/IV/mode.
- **C++ objects:** vtable pointer at offset 0, constructors that populate it, virtual calls as `(*(ptr + 8*idx))(this, ...)`. Recover the vtable struct (see type recovery).
- **Error/return-code ladders:** chains of comparisons returning small ints — often map cleanly to a status enum.

---

## Platform notes

- **Windows (PE):** PEB/TEB access via `FS:[...]` (x86) or `GS:[...]` (x64) is common for anti-debug and API-less library location. Know the Win32/Native API split (`kernel32` vs `ntdll`); SSDT/syscall stubs in `ntdll`. Reference *Windows Internals* for structures.
- **Linux (ELF):** PLT/GOT for dynamic calls; `syscall` instruction with the number in `RAX` (and the System V arg registers). Static binaries inline libc — FLIRT helps a lot.
- **macOS (Mach-O):** Objective-C uses `objc_msgSend(receiver, selector, ...)`; the selector (a string) tells you the method. Swift demangling helps for Swift binaries. `__TEXT`/`__DATA` segments; LC_ load commands.
- **Embedded / firmware:** often raw binary (no headers) — you must set the correct processor, load address, and entry by hand, and locate the vector table. Memory-mapped I/O appears as fixed-address reads/writes; datasheets turn those addresses into peripheral registers. Watch for ARM Thumb vs ARM mode.

---

## Static vs dynamic — when to switch

Static analysis is the default. Switch to (or supplement with) dynamic analysis via the
debugger extension when:
- code is packed/self-modifying and the real payload only exists after unpacking in memory;
- strings/config are decrypted at runtime (breakpoint after the decrypt call and dump);
- a value is computed at runtime in a way that's painful to follow statically;
- you want to confirm a hypothesis cheaply by watching execution.

Always feed dynamic findings back into the static database: name the decrypted buffer, comment
the recovered key, set the struct you saw populated. Run untrusted samples only in an isolated,
disposable VM.

---

## Documentation structure

Keep a living report so the analysis is reusable and shareable. A workable template:

```
# <Sample> Reverse Engineering Notes

## Summary
One paragraph: what it is, what it does, key findings.

## File identification
Hashes, format, arch, compiler, packer, signatures.

## Capabilities
Bulleted, evidence-backed (function + address per claim).

## Key functions
| Address | Name | Purpose |
Per major function: what it does, how, notable details.

## Recovered structures
The structs/enums you declared and what each field means.

## Control / data flow
How the pieces fit (entry → main logic → exit). A call-graph sketch helps.

## Indicators / artifacts (if malware analysis)
IOCs, C2, mutexes, file paths, registry keys, persistence.

## Open questions
What's still unresolved and where to look next.
```

Update it as you go, not at the end — and let the cleaned IDB and this report be the deliverable.
