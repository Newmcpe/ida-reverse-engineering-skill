"""
alloc_size_map.py — Read object sizes straight from allocation sites.

When you recover a struct you have to guess its total size — unless the binary tells you. Every
`new`/`malloc` call passes the exact byte count the compiler computed for that type (The IDA Pro
Book, ch. 8: the size handed to `new` is the full object size, vtable pointer included). Reading
that immediate is deterministic: no inference, no off-by-one from miscounting fields.

WHAT IT DOES
  - Finds calls to allocators: operator new/new[] (`??2@`, `??_U@`), malloc/calloc/realloc,
    HeapAlloc/GlobalAlloc/LocalAlloc/VirtualAlloc, and the C++ aligned variants.
  - For each call, walks backward a few instructions to recover the size argument when it is a
    literal immediate (the common case for fixed-size objects), respecting the platform calling
    convention (RCX/RDX on x64, stack push on x86 cdecl/thiscall).
  - Reports `caller @ ea : new(0xNN) = NN bytes`, grouped, so you get a table of concrete object
    sizes to validate your recovered structs against.

WHY IT REDUCES GUESSING
  A struct you sized at 0x18 but whose `new` allocates 0x20 is missing 8 bytes — usually a field
  or the vtable pointer. This catches that immediately, deterministically.

LIMITS
  - Only literal immediate sizes are reported as exact. Computed sizes (count * elemsize, sizes
    in a register from elsewhere) are flagged as "dynamic" rather than guessed.
  - Allocator detection is by imported/known name; statically-linked, inlined, or custom
    allocators (common in game engines with pool allocators) won't be caught by name — note the
    engine's own allocator once you find it and extend ALLOC_NAMES.

HOW TO RUN
  In IDA:   File > Script file... > alloc_size_map.py
  Via MCP:   send this file as execute_python(code=<file contents>) once per database, then call
             scan() as the trailing expression of a later execute_python call.
"""

try:
    import idautils
    import idc
    import ida_funcs
    import ida_ua
    import ida_xref
    import ida_name
except ImportError:
    raise SystemExit("This script must be run inside IDA Pro (IDAPython).")

# Substrings (case-insensitive) that mark an allocator. Mangled operator new included.
ALLOC_NAMES = (
    "??2@", "??_u@",            # operator new / operator new[]
    "malloc", "calloc", "realloc",
    "heapalloc", "globalalloc", "localalloc", "virtualalloc",
    "_aligned_malloc", "??2@yapeax", "??2@yapax",
)

# How many bytes is the size argument for each allocator, and which arg index holds it.
# (Mostly arg 0; calloc is count*size; HeapAlloc size is arg 2.)
SIZE_ARGINDEX = {"heapalloc": 2, "calloc": 1, "virtualalloc": 1}


def _is64():
    try:
        return idc.__EA64__
    except Exception:
        return False


def _walk_back_imm(call_ea, argidx):
    """Find the immediate that fills argument `argidx` just before a call. None if not literal."""
    # x64: args in rcx, rdx, r8, r9. x86: pushed right-to-left on the stack.
    ea = idc.prev_head(call_ea)
    steps = 0
    if _is64():
        target_regs = ("rcx", "rdx", "r8", "r9")
        if argidx >= len(target_regs):
            return None
        want = target_regs[argidx]
        while ea != idc.BADADDR and steps < 12:
            mnem = idc.print_insn_mnem(ea).lower()
            dst = idc.print_operand(ea, 0).lower()
            if mnem in ("mov", "lea") and dst in (want, want.replace("r", "e"), want[-2:] + ""):
                if idc.get_operand_type(ea, 1) == ida_ua.o_imm:
                    return idc.get_operand_value(ea, 1)
                return None  # filled from a register/memory -> dynamic
            ea = idc.prev_head(ea)
            steps += 1
        return None
    else:
        # x86: count `push` instructions; the argidx-th push back from the call holds the arg.
        pushes = 0
        while ea != idc.BADADDR and steps < 16:
            mnem = idc.print_insn_mnem(ea).lower()
            if mnem == "push":
                if pushes == argidx:
                    if idc.get_operand_type(ea, 0) == ida_ua.o_imm:
                        return idc.get_operand_value(ea, 0)
                    return None
                pushes += 1
            elif mnem == "call":
                break
            ea = idc.prev_head(ea)
            steps += 1
        return None


def _alloc_callees():
    """Yield (name, func_ea) for every function whose name marks it an allocator."""
    for ea in idautils.Functions():
        name = (ida_funcs.get_func_name(ea) or "").lower()
        if any(tag in name for tag in ALLOC_NAMES):
            yield name, ea
    # imports too (thunks may not be "functions")
    for ea in idautils.Names():
        addr, name = ea
        if any(tag in name.lower() for tag in ALLOC_NAMES):
            yield name.lower(), addr


def scan(limit=None):
    """Map allocation call sites to object sizes."""
    sites = []
    seen = set()
    for name, fea in _alloc_callees():
        if fea in seen:
            continue
        seen.add(fea)
        argidx = 0
        for key, idx in SIZE_ARGINDEX.items():
            if key in name:
                argidx = idx
                break
        for ref in idautils.CodeRefsTo(fea, 0):
            mnem = idc.print_insn_mnem(ref).lower()
            if not mnem.startswith("call") and "jmp" not in mnem:
                continue
            caller = ida_funcs.get_func(ref)
            caller_name = ida_funcs.get_func_name(caller.start_ea) if caller else "?"
            size = _walk_back_imm(ref, argidx)
            sites.append((caller_name, ref, name, size))

    # group by (caller, size) for a readable object-size table
    sites.sort(key=lambda s: (s[0], s[1]))
    print("=" * 72)
    print("allocation size map: %d call sites" % len(sites))
    print("=" * 72)
    shown = sites if limit is None else sites[:limit]
    for caller_name, ref, alloc, size in shown:
        short = alloc.split("@")[0]
        if size is not None:
            print("0x%-10X %-30s %s(0x%X) = %d bytes" % (ref, caller_name, short, size, size))
        else:
            print("0x%-10X %-30s %s(<dynamic>)" % (ref, caller_name, short))
    if limit is not None and len(sites) > limit:
        print("... %d more (call scan(limit=None))" % (len(sites) - limit))
    fixed = [s for s in sites if s[3] is not None]
    print("\n%d of %d sites have a literal (exact) size." % (len(fixed), len(sites)))
    return sites


if __name__ == "__main__":
    scan()
