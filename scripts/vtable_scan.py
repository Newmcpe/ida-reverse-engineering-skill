"""
vtable_scan.py — Find C++ vtables structurally and tie each to the functions that install it.

The RTTI scanner is exact but needs RTTI present. When it's stripped — or the binary is g++ —
you can still recover the object model *deterministically* from structure alone: a vtable is a
run of consecutive pointers into code, and a constructor is whatever function writes that
vtable's address into an object (`mov [reg], offset vtbl`). That write is the ground-truth link
between a class and its constructor (The IDA Pro Book, ch. 8: the vtable pointer is installed at
offset 0 during construction).

WHAT IT DOES
  - Scans read-only data for runs of >= MIN_METHODS consecutive code pointers (candidate vtables).
  - For each candidate, finds the code locations that reference its address (the constructors /
    assignment sites) via IDA's xrefs — drained fully, not just page one.
  - Reports: vtable ea, method count, and the referencing functions (likely ctors/dtors).
  - With emit_structs=True, prints a C `struct <name>_vtbl { ... };` of typed function-pointer
    slots ready to hand to RE.declare (re_helpers.py), so virtual calls render as `obj->vtbl->func3`
    instead of `(*(ptr + 24))(...)`.

WHY IT REDUCES GUESSING
  Method count, member function addresses, and the set of constructors are all read off the
  binary's structure — not inferred from names. Run msvc_rtti_scan.py first if RTTI exists (it
  gives real class names); use this to fill in the unnamed remainder and to locate constructors.

LIMITS
  - A run of code pointers in .rdata is *usually* a vtable but can be a hand-rolled dispatch /
    callback table. Treat single-entry runs as noise (hence MIN_METHODS).
  - Does not distinguish constructor from destructor or copy-ctor; all install the vtable. Read
    the surrounding code to tell them apart.

HOW TO RUN
  In IDA:   File > Script file... > vtable_scan.py
  Via MCP:   send this file as execute_python(code=<file contents>) once per database, then call
             scan(), or scan(emit_structs=True).
"""

try:
    import idautils
    import idc
    import ida_bytes
    import ida_segment
    import ida_funcs
    import ida_name
except ImportError:
    raise SystemExit("This script must be run inside IDA Pro (IDAPython).")

MIN_METHODS = 2  # runs shorter than this are too noisy to call a vtable


def _is64():
    try:
        return idc.__EA64__
    except Exception:
        return False


def _ptr_size():
    return 8 if _is64() else 4


def _get_ptr(ea):
    return ida_bytes.get_qword(ea) if _is64() else ida_bytes.get_dword(ea)


def _exec_ranges():
    out = []
    for ea in idautils.Segments():
        s = ida_segment.getseg(ea)
        if s and (s.perm & ida_segment.SEGPERM_EXEC):
            out.append((s.start_ea, s.end_ea))
    return out


def _ro_ranges():
    out = []
    for ea in idautils.Segments():
        s = ida_segment.getseg(ea)
        if not s:
            continue
        if not (s.perm & ida_segment.SEGPERM_EXEC):
            out.append((s.start_ea, s.end_ea))
    return out


def _in_exec(ea):
    for a, b in _EXEC:
        if a <= ea < b:
            return True
    return False


def _func_name(ea):
    f = ida_funcs.get_func(ea)
    if not f:
        return None
    return ida_funcs.get_func_name(f.start_ea), f.start_ea


def _installers(vtbl_ea):
    """Functions whose code references this vtable's address (constructors/destructors)."""
    out = []
    seen = set()
    for ref in idautils.DataRefsTo(vtbl_ea):  # idautils drains the xref list for us
        if not _in_exec(ref):
            continue
        fn = ida_funcs.get_func(ref)
        if fn and fn.start_ea not in seen:
            seen.add(fn.start_ea)
            out.append((ida_funcs.get_func_name(fn.start_ea), fn.start_ea, ref))
    return out


def scan(emit_structs=False, limit=None):
    """Locate vtables and the functions that install them."""
    global _EXEC
    _EXEC = _exec_ranges()
    ps = _ptr_size()
    vtables = []

    for seg_start, seg_end in _ro_ranges():
        ea = seg_start
        while ea < seg_end - ps:
            target = _get_ptr(ea)
            if _in_exec(target):
                # start of a possible run; extend it
                run_start = ea
                methods = []
                while ea < seg_end - ps:
                    t = _get_ptr(ea)
                    if not _in_exec(t):
                        break
                    # a fresh inbound data xref (other than the very first slot) marks a new vtable
                    if ea != run_start and len(list(idautils.DataRefsTo(ea))) > 0:
                        break
                    methods.append(t)
                    ea += ps
                if len(methods) >= MIN_METHODS:
                    vtables.append((run_start, methods))
                continue
            ea += ps

    # annotate with installers
    enriched = []
    for vt, methods in vtables:
        enriched.append((vt, methods, _installers(vt)))

    print("=" * 72)
    print("vtable scan: %d candidate vtables (>= %d methods)" % (len(enriched), MIN_METHODS))
    print("=" * 72)
    shown = enriched if limit is None else enriched[:limit]
    for vt, methods, inst in shown:
        sym = ida_name.get_name(vt) or ""
        head = "0x%X  %d methods" % (vt, len(methods))
        if sym and not sym.startswith(("off_", "unk_", "dword_", "qword_")):
            head += "  [%s]" % sym
        print(head)
        if inst:
            for name, fstart, ref in inst[:8]:
                print("    installed by %s @ 0x%X" % (name, ref))
            if len(inst) > 8:
                print("    ... +%d more installers" % (len(inst) - 8))
        else:
            print("    (no in-code installer found — may be a callback/dispatch table)")
        if emit_structs:
            print(_emit_struct(vt, methods))
    if limit is not None and len(enriched) > limit:
        print("... %d more (call scan(limit=None))" % (len(enriched) - limit))
    return enriched


def _emit_struct(vt, methods):
    sym = ida_name.get_name(vt) or ("vtbl_%X" % vt)
    sname = "".join(c if c.isalnum() else "_" for c in sym).strip("_") + "_vtbl"
    lines = ["    struct %s {" % sname]
    for i, m in enumerate(methods):
        fn = ida_funcs.get_func(m)
        fname = ida_funcs.get_func_name(m) if fn else ("fn_%X" % m)
        lines.append("        void (*%s)();  // 0x%X" % (fname if fname.isidentifier() else "f%d" % i, m))
    lines.append("    };")
    return "\n".join(lines)


if __name__ == "__main__":
    scan()
