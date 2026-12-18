"""
msvc_rtti_scan.py — Recover C++ class names, vtables and inheritance from MSVC RTTI.

The single highest-leverage *deterministic* pass on a native C++ binary (game, launcher,
engine DLL) built with Microsoft Visual C++ and RTTI left enabled — which is the common case.
Instead of guessing what `sub_*` does, this reads the names the compiler already wrote down.

How MSVC RTTI is laid out (The IDA Pro Book, ch. 8): every polymorphic class has a vtable, and
the compiler stores a pointer to a `_RTTICompleteObjectLocator` (COL) in the slot *immediately
before* the vtable. The COL points to a `TypeDescriptor` whose `name` field is the decorated
class name (`.?AVClassName@@` for a class, `.?AUName@@` for a struct), and to a
`_RTTIClassHierarchyDescriptor` (CHD) whose base-class array spells out the inheritance chain.
None of this is a heuristic — it is data the compiler emitted, so reading it back is exact.

WHAT IT DOES
  - Walks the read-only data segments, validates COL candidates by signature + a resolvable
    `.?A`-prefixed TypeDescriptor name (a strong, low-false-positive filter).
  - For each hit: demangles the class name, locates the vtable that follows, counts its methods,
    and reads the base-class list from the class-hierarchy descriptor.
  - Reports `class -> vtable @ ea (N methods), bases: A, B, C`.
  - With apply=True it writes findings back: renames the vtable location to
    `??_7Class@@6B@` (so IDA demangles it to ``Class::`vftable'``) and sets a repeatable comment.

SCOPE / LIMITS
  - MSVC only. g++/Itanium RTTI is laid out differently (type_info before the vtable, names
    starting with a length prefix) — not parsed here.
  - Needs RTTI present. Compilers can strip it (`/GR-`); if a binary uses neither typeid nor
    dynamic_cast the data may be absent. No RTTI -> use vtable_scan.py instead.
  - Handles 32-bit (absolute pointers) and 64-bit (image-relative RVAs) PEs.

HOW TO RUN
  In IDA:   File > Script file... > msvc_rtti_scan.py    (reports; does not modify by default)
  Via MCP:   send this file as execute_python(code=<file contents>) once per database, then call
             scan() to report, or scan(apply=True) to also rename vtables and comment them.
             On huge C++ binaries pass a larger execute_python timeout.
"""

try:
    import idautils
    import idc
    import ida_bytes
    import ida_segment
    import ida_nalt
    import ida_name
    import ida_funcs
except ImportError:
    raise SystemExit("This script must be run inside IDA Pro (IDAPython).")


def _is64():
    try:
        return bool(idc.__EA64__)
    except Exception:
        import ida_ida
        return ida_ida.inf_is_64bit()


def _ptr_size():
    return 8 if _is64() else 4


def _get_ptr(ea):
    return ida_bytes.get_qword(ea) if _is64() else ida_bytes.get_dword(ea)


def _imagebase():
    return ida_nalt.get_imagebase()


def _rva(ea):
    """An RTTI cross-reference: a 32-bit image-relative RVA on x64, an absolute pointer on x86."""
    if _is64():
        v = ida_bytes.get_dword(ea)
        return (_imagebase() + v) if v else 0
    return _get_ptr(ea)


def _ro_segments():
    segs = []
    for ea in idautils.Segments():
        s = ida_segment.getseg(ea)
        if not s:
            continue
        name = ida_segment.get_segm_name(s) or ""
        # .rdata / .data.rel.ro / read-only data is where COLs, vtables and descriptors live.
        if name.lower().lstrip(".") in ("rdata", "data", "const") or not (s.perm & ida_segment.SEGPERM_EXEC):
            segs.append((s.start_ea, s.end_ea))
    return segs


def _exec_segments():
    out = []
    for ea in idautils.Segments():
        s = ida_segment.getseg(ea)
        if s and (s.perm & ida_segment.SEGPERM_EXEC):
            out.append((s.start_ea, s.end_ea))
    return out


def _in_exec(ea):
    for a, b in _EXEC:
        if a <= ea < b:
            return True
    return False


def _read_cstr(ea, limit=512):
    out = bytearray()
    for i in range(limit):
        b = ida_bytes.get_byte(ea + i)
        if b == 0:
            break
        out.append(b)
    return bytes(out).decode("latin-1", "replace")


def _demangle_type_descriptor_name(raw):
    """raw looks like '.?AVFoo@Bar@@'. Return a readable 'Bar::Foo' (best effort)."""
    if not raw or raw[0] != ".":
        return raw
    # Preferred: let IDA's demangler do it via the type-descriptor mangling form.
    try:
        dem = ida_name.demangle_name("??_R0" + raw[1:] + "@8", 0)
        if dem:
            return dem.split("`")[0].strip().rstrip(" ")
    except Exception:
        pass
    # Manual fallback for '.?AV' (class) / '.?AU' (struct).
    body = raw
    for pre in (".?AV", ".?AU", ".?AW", ".?AT"):
        if body.startswith(pre):
            body = body[len(pre):]
            break
    else:
        return raw
    body = body.rstrip("@")
    parts = [p for p in body.split("@") if p]
    return "::".join(reversed(parts)) if parts else raw


def _valid_type_descriptor(td_ea):
    """A TypeDescriptor is {void* pVFTable; void* spare; char name[]}. Return name or None."""
    if td_ea == 0 or not ida_bytes.is_loaded(td_ea):
        return None
    name_ea = td_ea + 2 * _ptr_size()
    name = _read_cstr(name_ea)
    return name if name.startswith(".?A") else None


def _parse_col(col_ea):
    """Validate a Complete Object Locator and return (class_name, chd_ea) or None."""
    if col_ea == 0 or not ida_bytes.is_loaded(col_ea):
        return None
    sig = ida_bytes.get_dword(col_ea)
    expected = 1 if _is64() else 0
    if sig != expected:
        return None
    # x86 COL: sig, offset, cdOffset, pTypeDescriptor, pClassHierarchyDescriptor
    # x64 COL: sig, offset, cdOffset, pTypeDescriptor(RVA), pClassHierarchyDescriptor(RVA), pSelf(RVA)
    td = _rva(col_ea + 12)
    chd = _rva(col_ea + 16)
    name = _valid_type_descriptor(td)
    if not name:
        return None
    return (_demangle_type_descriptor_name(name), chd)


def _base_class_names(chd_ea):
    """Read the class-hierarchy descriptor's base-class array -> list of base names."""
    names = []
    if not chd_ea or not ida_bytes.is_loaded(chd_ea):
        return names
    # CHD: signature, attributes, numBaseClasses, pBaseClassArray(RVA/ptr)
    try:
        num = ida_bytes.get_dword(chd_ea + 8)
        arr = _rva(chd_ea + 12)
        if not arr or num <= 0 or num > 256:
            return names
        for i in range(num):
            # pBaseClassArray -> array of RVAs/ptrs to _RTTIBaseClassDescriptor
            bcd = _rva(arr + i * 4) if _is64() else _get_ptr(arr + i * 4)
            if not bcd:
                continue
            td = _rva(bcd)  # first field of BCD is pTypeDescriptor
            nm = _valid_type_descriptor(td)
            if nm:
                names.append(_demangle_type_descriptor_name(nm))
    except Exception:
        pass
    return names


def _vtable_len(vtbl_ea):
    """Count consecutive entries that point into executable code."""
    n = 0
    ea = vtbl_ea
    ps = _ptr_size()
    while True:
        # stop if another COL/symbol starts a new vtable here (has its own xref) after entry 0
        if n > 0 and len(list(idautils.DataRefsTo(ea))) > 0:
            break
        target = _get_ptr(ea)
        if not _in_exec(target):
            break
        n += 1
        ea += ps
        if n > 4096:
            break
    return n


def scan(apply=False, limit=None):
    """Find MSVC RTTI, recover class names + vtables. Set apply=True to write findings back."""
    global _EXEC
    _EXEC = _exec_segments()
    ps = _ptr_size()
    results = []
    seen_cols = set()

    for seg_start, seg_end in _ro_segments():
        ea = seg_start
        while ea < seg_end - ps:
            slot = _get_ptr(ea)  # candidate: a pointer to a COL, sitting just before a vtable
            if slot and slot not in seen_cols:
                parsed = _parse_col(slot)
                if parsed:
                    vtbl = ea + ps
                    # the vtable must begin with a code pointer to be real
                    if _in_exec(_get_ptr(vtbl)):
                        seen_cols.add(slot)
                        cls, chd = parsed
                        bases = _base_class_names(chd)
                        vlen = _vtable_len(vtbl)
                        results.append((cls, vtbl, vlen, bases))
                        if apply:
                            mangled = "??_7" + cls.split("::")[-1] + "@@6B@"
                            try:
                                ida_name.set_name(vtbl, mangled, ida_name.SN_NOWARN)
                            except Exception:
                                ida_name.set_name(vtbl, (cls.replace("::", "_") + "_vftable"), ida_name.SN_NOWARN)
                            cmt = "vtable for %s (%d methods)" % (cls, vlen)
                            if bases:
                                cmt += " : " + ", ".join(bases)
                            idc.set_cmt(vtbl, cmt, 1)
            ea += ps

    results.sort(key=lambda r: r[0].lower())
    print("=" * 72)
    print("MSVC RTTI scan: %d classes recovered%s" % (len(results), "  (applied)" if apply else ""))
    print("=" * 72)
    shown = results if limit is None else results[:limit]
    for cls, vtbl, vlen, bases in shown:
        line = "%-44s vtable @ 0x%X  (%d methods)" % (cls, vtbl, vlen)
        if bases and len(bases) > 1:
            line += "\n    inherits: " + " <- ".join(bases[1:])
        print(line)
    if limit is not None and len(results) > limit:
        print("... %d more (call scan(limit=None))" % (len(results) - limit))
    if not apply and results:
        print("\nRe-run scan(apply=True) to rename vtables and comment them in the IDB.")
    return results


if __name__ == "__main__":
    scan()
