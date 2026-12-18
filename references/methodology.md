# Reverse Engineering Methodology (the deeper playbook)

How an experienced reverse engineer actually works a binary, beyond the core loop in SKILL.md.
Read the section you need; you don't have to read it all at once.

## Contents
- [Triage checklist](#triage-checklist)
- [Naming conventions](#naming-conventions)
- [Type and struct recovery](#type-and-struct-recovery)
- [Calling conventions cheat sheet](#calling-conventions-cheat-sheet)
- [Common code patterns](#common-code-patterns)
- [Compiler idioms & decompiler artifacts](#compiler-idioms--decompiler-artifacts)
- [C++ object recovery (games & launchers)](#c-object-recovery-games--launchers)
- [Platform notes](#platform-notes)
- [Modern toolchains and IDA 9.4/9.5 features](#modern-toolchains-and-ida-9495-features)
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
1. Spot a candidate object: a pointer that's repeatedly dereferenced at fixed offsets, or that's passed around together. The access pattern (`scripts/struct_recovery.py`) and the allocation size (`scripts/alloc_size_map.py`) reveal the offsets in use and the true `sizeof`.
2. Infer field widths from the access size (`BYTE`/`WORD`/`DWORD`/`QWORD` in the pseudocode, or operand size in disasm). `scripts/struct_recovery.py` collects these and drafts a skeleton.
3. `RE.declare` the struct (pad gaps you don't understand yet with `char fieldN[size];` or unknown fields).
4. `RE.set_types` it onto the variable/argument as `MyStruct *` (or fix the prototype so it propagates).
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

If the decompiler's argument list looks wrong (too few/many, wrong types), set the correct prototype/convention with `RE.set_types([{"addr": F, "type": "..."}])` and re-decompile.

**Recovering argument count from register use (the reliable rule).** Inside a single module — especially in optimized or hand-written helpers — functions use *custom* conventions IDA won't infer. The deterministic test (IDA Pro Book, ch. 20): if a function reads a register *before initializing it*, the caller must have set it, so that register is an argument. IDA may show one stack arg while the body also consumes `eax`/`ecx`/`esi` uninitialized — that's a three-arg function. Fix it with IDA's `__usercall`, naming the return and each register parameter: `int __usercall f<eax>(struc_1 *<eax>, unsigned __int8 idx<cl>, int)`. Once set, IDA propagates the arg shapes into every call site. Game engines lean on this heavily.

---

## Common code patterns

Recognizing these speeds everything up:

- **Loops:** an induction variable compared against a bound, incremented each pass. Name the variable `i`, the bound `count`/`len`. `memcpy`/`memset`-style loops often get folded by the decompiler — if not, recognize the shape.
- **Switch / jump tables:** a bounded index into a table of targets. IDA usually recovers these; if it shows raw indirect jumps, you may need to mark the jump table. Decode the cases into an enum.
- **String operations:** length scans (`while (*p) p++` → `strlen`), copies, comparisons. Watch for inlined CRT.
- **Stack strings / string building:** characters or dword chunks written to a local buffer one at a time — a common obfuscation to hide strings from `strings`. Reconstruct the literal (use `RE.conv` or `struct.pack` in `execute_python` to turn the dwords into ASCII — never by eye) and comment it.
- **Dynamic API resolution:** `LoadLibrary`/`GetProcAddress` (or hash-based resolution walking the export table) instead of static imports. Recover the resolver, then label each resolved pointer with its real API. Hashing loops compare a computed hash against a constant — identify the algorithm (often a simple rotate-add) and map hashes to names.
- **Crypto:** look for fixed S-boxes/constants. RC4 = 256-byte identity-permutation init then a swap loop. AES = T-tables or `aesenc` intrinsics and round constants. SHA/MD5 = recognizable round constants. XOR loops are the simplest "encryption." Don't reimplement — identify, name, and note key/IV/mode.
- **C++ objects:** vtable pointer at offset 0, constructors that populate it, virtual calls as `(*(ptr + 8*idx))(this, ...)`. Recover the vtable struct (see type recovery).
- **Error/return-code ladders:** chains of comparisons returning small ints — often map cleanly to a status enum.

---

## Compiler idioms & decompiler artifacts

The single biggest source of confident-but-wrong output is reading compiler-generated and
decompiler-internal constructs literally. These are not the programmer's logic — they're the
toolchain's fingerprints. Recognize them and translate back to intent; never compute them in
your head (compute every number in `execute_python` / `RE.conv`).

| You see… | It means… | What to do |
|---|---|---|
| `(x * 0x66666667) >> 0x22` (or any `imul` by a big magic constant, then shift) | division by a constant — the magic number is the reciprocal; here `/ 10` | comment it as the real division; don't describe the multiply |
| `a - (a / n) * n` | `a % n` (modulo) | name/comment as remainder |
| `x & (x - 1)` / `x & -x` | clears / isolates the lowest set bit | comment; common in allocators, bitsets |
| `lea` used for arithmetic (`lea eax,[rax+rax*2]`) | multiply/add, *not* an address (`x*3`) | read as math; don't invent a pointer |
| `xor reg, reg` | sets reg to 0 | trivial; don't over-explain |
| `sbb`/sign-shift tricks with no obvious branch | branchless `abs`/`min`/`max`/sign | recognize the idiom |
| `__ROL4__`/`__ROR4__`, `__PAIR__`, `HIBYTE`/`LOBYTE`/`HIWORD`, `__OWORD` | Hex-Rays intrinsics: rotate, a 64-bit value split across two regs, byte/word extraction, 128-bit | read literally as those ops — they are *correct*, just unfamiliar |
| an extra leading pointer arg the source clearly doesn't have | hidden struct-return (`sret`): caller passes a buffer for a returned-by-value struct | type that arg as the return struct\* and fix the prototype |
| `mov ecx, <addr>` right before a `call` | MSVC `thiscall`: `ecx` is `this` | the callee is a non-static member function (see C++ recovery) |
| inlined `rep movs`/`rep stos` or an unrolled SSE/AVX block over a buffer | inlined `memcpy`/`memset`/`memmove` | recognize and label; don't analyze byte-by-byte |
| a `jmp` to another function at a tail position (no `call`) | tail-call optimization — it *is* a call+return | follow it as an edge in the call graph |

**Switch statements (IDA Pro Book, ch. 20).** Compilers lower `switch` two ways: a **jump table**
(densely/sequentially clustered cases → `cmp` against the count, then `jmp ds:table[idx*4]`) or a
**binary search** of comparisons (sparse cases). IDA usually annotates jump tables and the case
values automatically; the index is often biased (`sub`/`dec` before the table, or a dummy slot
for case 0) — read the bias before mapping indices to cases. The default case is the target
stored in any out-of-range slot. When IDA shows a raw indirect jump it didn't resolve, the table
is right after the function (MSVC/gcc) or embedded in it (Borland); mark it so cases recover.

---

## C++ object recovery (games & launchers)

Game launchers, engines, and the games themselves are overwhelmingly MSVC-compiled C++. The
object model is recoverable *deterministically* — the compiler wrote class names, vtables, and
sizes into the binary. Read them instead of guessing. The bundled scripts automate this; the
concepts (IDA Pro Book, ch. 8) are:

**`this` and member functions.** MSVC passes `this` in `ECX` (`thiscall`); a `mov ecx, <addr>`
immediately before a `call` is a strong tell that (a) the build is Visual C++ and (b) the callee
is a non-static member function. The same address flowing into several functions means they
belong to the same class. (g++ passes `this` as the explicit first stack/`rdi` argument, so any
function whose first arg isn't a pointer can be ruled out as a member.)

**Vtables.** A class with virtual functions gets a vtable (array of function pointers) and stores
a pointer to it as the **first member (offset 0)** of every instance. A virtual call decompiles
as `mov edx,[obj]; ... ; call [edx + 8*idx]` — i.e. it looks exactly like a struct field access,
because it is. Recover the vtable as a struct of function pointers and `RE.declare` it, then
the calls render as `obj->vtbl->func3`. `scripts/vtable_scan.py` finds vtables structurally and,
crucially, lists the functions that *install* each one — those are the **constructors/destructors**
(the vtable write at offset 0 is the ground-truth class↔ctor link).

**RTTI → real class names (the big win).** With RTTI enabled (the common default for games),
MSVC stores, in the slot *just before* each vtable, a pointer to a `CompleteObjectLocator` →
`TypeDescriptor` whose name is the decorated class name (`.?AVClassName@@`), plus a hierarchy
descriptor listing base classes. This is exact, not heuristic: `scripts/msvc_rtti_scan.py` reads
it and can name thousands of vtables and recover inheritance in one pass. Run it first on any C++
target; fall back to `vtable_scan.py` only where RTTI is stripped.

**Inheritance without RTTI.** Compare vtables: if X's vtable contains all of Y's entries plus
more, X is likely a subclass of Y; a `purecall` slot in X not present in Y means Y derives from
X. Or follow the constructor chain — a ctor that calls another ctor on the same `this` first is
invoking its superclass ctor (watch for inlining, which hides this).

**Object size from allocation (deterministic struct sizing).** The size passed to `new`/`malloc`
*is* `sizeof(the object)`, vtable pointer included. `scripts/alloc_size_map.py` reads those
immediates so you can check a recovered struct against the true size — if `new` allocates 0x20
but your struct is 0x18, you're missing 8 bytes (often the vtable pointer or a trailing field).

**Constructor action order** (useful for untangling nested objects): superclass ctor → install
this class's vtable pointer → construct member objects → run the body. Destructors run in reverse.
MSVC ctors return `this` in `EAX`.

---


- **Windows (PE):** PEB/TEB access via `FS:[...]` (x86) or `GS:[...]` (x64) is common for anti-debug and API-less library location. Know the Win32/Native API split (`kernel32` vs `ntdll`); SSDT/syscall stubs in `ntdll`. Reference *Windows Internals* for structures.
- **Linux (ELF):** PLT/GOT for dynamic calls; `syscall` instruction with the number in `RAX` (and the System V arg registers). Static binaries inline libc — FLIRT helps a lot.
- **macOS (Mach-O):** Objective-C uses `objc_msgSend(receiver, selector, ...)`; the selector (a string) tells you the method. Swift demangling helps for Swift binaries. `__TEXT`/`__DATA` segments; LC_ load commands.
- **Embedded / firmware:** often raw binary (no headers) — you must set the correct processor, load address, and entry by hand, and locate the vector table. Memory-mapped I/O appears as fixed-address reads/writes; datasheets turn those addresses into peripheral registers. Watch for ARM Thumb vs ARM mode.

---

## Modern toolchains and IDA 9.4/9.5 features

What changed recently that alters *how much you do by hand*:

- **FLIRT 2.0 (9.5).** Signatures record what each library module references, so helpers reached
  from matched code get named too, and `main`/`wmain` are told apart. Apply signatures *before* the
  manual loop; re-run after you identify a toolchain/version. Lumina fills in much of the rest.
- **Rust.** Detected even when stripped; `__rust` calling convention on x86 and (9.5) ARM/ARM64/
  MIPS/PPC/RISC-V; `&str` literals shown; panic/abort noreturn; names kept verbatim
  (`core::fmt::Write`). Workflow: fold `core`/`alloc`/`std`/popular crates, group the remaining
  functions by demangled module path, start at `main` → `<crate>::main`, recover enums/`Result`
  layouts as tagged unions, and don't "fix" `__rust` prototypes back to `__fastcall`.
- **Go.** pclntab is found even when the magic is wiped, the section is renamed, or the binary is
  `garble`-obfuscated; Go version recovered without a build string. Names come back for free —
  spend effort on struct layouts and interface tables.
- **Swift.** Stripped-binary calling convention and error handling recovered; Swift string immediates
  decoded and listed as strings.
- **Decompiler output.** Bitfields decompile as member accesses once declared; scattered 64-bit
  register pairs merge on 32-bit targets; register variables can be split; switch recovery handles
  binary-search dispatch and pivot-subtracted jump tables; AVX/AVX-512 lifted to C or intrinsics.
  Re-decompile old databases after upgrading — some "obfuscation" was decompiler artifacts.
- **Bottom-up decompilation.** `decompile_many(None, [root], VDRUN_RECURSIVE)` (9.5) decompiles
  callees leaves-first so recovered prototypes improve their callers; mirror that order in your own
  cleanup.
- **MBA / opaque predicates.** gooMBA (shipped plugin) simplifies mixed boolean-arithmetic
  expressions in the decompiler; enable it on suspected MBA-obfuscated functions before reading them.
- **Hostile binaries.** `OVERSIZED_FUNC_SIZE` and `JUMPTABLE_MAX_INSNS` in `ida.cfg` (9.5) cap the
  analysis cost of functions/jump tables built to stall IDA.
- **Formats.** UEFI firmware images (protocol typing, `gBS`/`gRT`), Apple kernelcaches and dyld
  shared caches (load images on demand), WebAssembly 3.0, Dalvik decompiler (9.5).

## Static vs dynamic — when to switch

Static analysis is the default. Switch to (or supplement with) dynamic analysis or emulation when:
- code is packed/self-modifying and the real payload only exists after unpacking in memory;
- strings/config are decrypted at runtime;
- a value is computed at runtime in a way that's painful to follow statically;
- you want to confirm a hypothesis cheaply by watching execution.

With the Hex-Rays IDA MCP there are no debugger tools, so pick in this order:
1. **Re-implement in Python** inside `execute_python` over the real bytes (decoders, hash
   resolvers, key schedules). Deterministic, safe, and the result can be written straight back as
   comments or patched plaintext.
2. **Emulate** larger routines (unicorn in IDA's Python if installed; the Malware Analysis add-on's
   Speakeasy / Sogen / Bochs emulation and automated unpacking where licensed).
3. **Debug** — scripted `ida_dbg` on a GUI-backed database, or an external debugger driven by the
   user (x64dbg, WinDbg/TTD, gdb), then ingest the dump/observations.

Always feed dynamic findings back into the static database: name the decrypted buffer, comment the
recovered key, set the struct you saw populated. Run untrusted samples only in an isolated,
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
