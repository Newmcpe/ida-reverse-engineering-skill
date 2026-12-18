"""
re_helpers.py — Batch-first, error-reporting RE helpers for the Hex-Rays IDA MCP.

The official Hex-Rays IDA MCP (github.com/HexRaysSA/ida-mcp) exposes six tools and does all real
work through `execute_python`. That is powerful, but it removes the guard rails a dedicated tool
surface gave you: per-item error reporting on batch writes, explicit integer conversion, and a
cheap "orient on this function" bundle. This module puts them back, as plain Python you load once
per database lease.

Every function returns JSON-serializable data (dicts/lists of str/int/bool). Addresses come back as
"0x..." strings. Every write returns one result per item: {"...": ..., "ok": bool, "error": str|None}.
Nothing raises for a single bad item — read the per-item errors and re-send the failures.

Load (once per database lease; globals persist between execute_python calls on the same DB):
    execute_python(code=<contents of this file>)
    execute_python(code="RE.selftest()")          # -> {"hexrays": True, "functions": N, ...}

If `RE` is missing later (new DB, lease released, server restarted), load it again. Check with:
    execute_python(code="'RE' in globals()")

Uses only long-stable IDAPython modules (ida_hexrays, ida_typeinf, ida_name, ida_bytes, ...) so it
works on IDA 9.4+ regardless of ida-domain version churn. Use `db` (ida-domain) alongside it freely.

API (all reachable as RE.<name>):
    conv(values)                         int_convert replacement: hex/dec/signed/bytes/ASCII/binary
    ea(x)                                resolve "0x401000" | 4198400 | "name" -> int (raises)
    func(q)                              resolve function by addr-inside or name -> info dict
    decomp(addr, max_lines=None)         fresh (non-cached) pseudocode text
    analyze(addr, ...)                   one-shot orientation bundle for a function
    xrefs_to(addr, limit=None)           ALL xrefs (no pagination), with total count
    callers(addr) / callees(addr)        unique function-level call edges
    strings(regex=None, limit=200)       strings (optionally filtered) + referencing functions
    read(addr, kind)                     ground-truth reads: u8/u16le/u32be/i64le/f32/bytes:N/cstr/wstr
    rename({...})                        batch: func / data / local / stack
    declare(decls)                       parse C declarations into Local Types, verify names exist
    set_types([...])                     batch: prototypes, globals, decompiler locals
    comments([...])                      batch: disasm, pseudocode (orphan-checked), function header
    check(addr)                          per-function definition-of-done report
    progress(limit=15)                   database-wide coverage snapshot
    selftest()                           confirm the environment
"""

import re as _re
import struct as _struct
import types as _types

import ida_bytes
import ida_funcs
import ida_hexrays
import ida_idaapi
import ida_ida
import ida_lines
import ida_nalt
import ida_name
import ida_typeinf
import ida_ua
import ida_xref
import idautils
import idc

_BAD = ida_idaapi.BADADDR
_DEFAULT_ID = _re.compile(
    r"\b(?:v\d+|a\d+|sub_[0-9A-Fa-f]+|dword_[0-9A-Fa-f]+|qword_[0-9A-Fa-f]+|word_[0-9A-Fa-f]+|"
    r"byte_[0-9A-Fa-f]+|unk_[0-9A-Fa-f]+|off_[0-9A-Fa-f]+|loc_[0-9A-Fa-f]+|var_[0-9A-Fa-f]+|"
    r"arg_[0-9A-Fa-f]+|stru_[0-9A-Fa-f]+|flt_[0-9A-Fa-f]+|dbl_[0-9A-Fa-f]+)\b"
)
_OFFSET_MATH = _re.compile(
    r"\*\s*\(\s*\([\w\s]+\*+\s*\)\s*\w+\s*\+\s*(?:0x)?[0-9A-Fa-f]+[uLl]*\s*\)"      # *((T *)a1 + 4)
    r"|\*\s*\(\s*[\w\s]+\*+\s*\)\s*\(\s*\w+\s*\+\s*(?:0x)?[0-9A-Fa-f]+[uLl]*\s*\)"  # *(T *)(a1 + 16)
    r"|\*\s*\(\s*\w+\s*\+\s*(?:0x)?[0-9A-Fa-f]+[uLl]*\s*\)"                            # *(a1 + 8)
)


def _hx(v):
    return "0x%X" % v


def _err(e):
    return "%s: %s" % (type(e).__name__, e)


def _hexrays():
    try:
        return bool(ida_hexrays.init_hexrays_plugin())
    except Exception:
        return False


# --------------------------------------------------------------------------- resolution

def _re_ea(x):
    """Resolve an address or name to an int EA. Raises ValueError if it can't."""
    if isinstance(x, int):
        return x
    s = str(x).strip()
    if s.lower().startswith("0x"):
        return int(s, 16)
    if s.isdigit():
        return int(s, 10)
    v = ida_name.get_name_ea(_BAD, s)
    if v == _BAD:
        raise ValueError("cannot resolve %r (use 0x-prefixed hex for addresses)" % s)
    return v


def _func_start(x):
    f = ida_funcs.get_func(_re_ea(x))
    if f is None:
        raise ValueError("no function contains %s" % (x if isinstance(x, str) else _hx(x)))
    return f.start_ea


def _re_func(q):
    """Function info for an address inside it, or its name."""
    try:
        start = _func_start(q)
        f = ida_funcs.get_func(start)
        return {
            "start": _hx(start),
            "end": _hx(f.end_ea),
            "size": f.end_ea - start,
            "name": ida_funcs.get_func_name(start),
            "prototype": idc.get_type(start),
            "auto_named": ida_bytes.has_dummy_name(ida_bytes.get_flags(start)),
            "library": bool(f.flags & ida_funcs.FUNC_LIB),
            "thunk": bool(f.flags & ida_funcs.FUNC_THUNK),
            "comment": ida_funcs.get_func_cmt(f, False) or ida_funcs.get_func_cmt(f, True) or "",
        }
    except Exception as e:
        return {"query": str(q), "error": _err(e)}


# --------------------------------------------------------------------------- numbers

def _re_conv(values):
    """Never convert bases in your head. Accepts ints or strings ("0x6C616D66", "1819042150",
    "-1", "0b1010"). Returns per-input decimal/hex/signed views, LE/BE bytes at the natural
    width, printable ASCII in both byte orders, and binary."""
    if not isinstance(values, (list, tuple)):
        values = [values]
    out = []
    for raw in values:
        try:
            v = raw if isinstance(raw, int) else int(str(raw).strip(), 0)
            u = v & 0xFFFFFFFFFFFFFFFF
            width = 1 if u <= 0xFF else 2 if u <= 0xFFFF else 4 if u <= 0xFFFFFFFF else 8
            le = u.to_bytes(width, "little")
            be = u.to_bytes(width, "big")

            def _ascii(b):
                return b.decode("latin-1") if all(0x20 <= c < 0x7F for c in b) else None

            def _signed(bits):
                m = u & ((1 << bits) - 1)
                return m - (1 << bits) if m >> (bits - 1) else m

            out.append({
                "input": str(raw), "dec": v, "hex": _hx(u), "width": width,
                "i8": _signed(8), "i16": _signed(16), "i32": _signed(32), "i64": _signed(64),
                "bytes_le": le.hex(" "), "bytes_be": be.hex(" "),
                "ascii_le": _ascii(le), "ascii_be": _ascii(be),
                "bin": bin(u), "error": None,
            })
        except Exception as e:
            out.append({"input": str(raw), "error": _err(e)})
    return out


_READ_FMT = {
    "u8": ("<B", 1), "i8": ("<b", 1),
    "u16le": ("<H", 2), "u16be": (">H", 2), "i16le": ("<h", 2), "i16be": (">h", 2),
    "u32le": ("<I", 4), "u32be": (">I", 4), "i32le": ("<i", 4), "i32be": (">i", 4),
    "u64le": ("<Q", 8), "u64be": (">Q", 8), "i64le": ("<q", 8), "i64be": (">q", 8),
    "f32": ("<f", 4), "f64": ("<d", 8), "f32be": (">f", 4), "f64be": (">d", 8),
}


def _re_read(addr, kind="u32le"):
    """Ground-truth read. kind: u8/i8, {u,i}{16,32,64}{le,be}, f32/f64[be], bytes:N, cstr, wstr.
    Reads the *current* (possibly patched) bytes; pass kind='orig:bytes:N' for original bytes."""
    try:
        a = _re_ea(addr)
        orig = kind.startswith("orig:")
        k = kind[5:] if orig else kind
        get = ida_bytes.get_original_bytes if orig else ida_bytes.get_bytes
        if k in _READ_FMT:
            fmt, n = _READ_FMT[k]
            b = get(a, n)
            if b is None or len(b) != n:
                return {"addr": _hx(a), "kind": kind, "error": "unreadable"}
            v = _struct.unpack(fmt, b)[0]
            res = {"addr": _hx(a), "kind": kind, "value": v, "bytes": b.hex(" "), "error": None}
            if isinstance(v, int):
                res["hex"] = _hx(v & ((1 << (8 * n)) - 1))
            return res
        if k.startswith("bytes:"):
            n = int(k.split(":", 1)[1], 0)
            b = get(a, n)
            return {"addr": _hx(a), "kind": kind, "hex": b.hex(" ") if b else None,
                    "error": None if b else "unreadable"}
        if k in ("cstr", "wstr"):
            st = ida_nalt.STRTYPE_C if k == "cstr" else ida_nalt.STRTYPE_C_16
            s = ida_bytes.get_strlit_contents(a, -1, st)
            txt = s.decode("utf-8", "replace") if s else None
            return {"addr": _hx(a), "kind": kind, "value": txt, "error": None if s else "no string"}
        return {"addr": str(addr), "kind": kind, "error": "unknown kind"}
    except Exception as e:
        return {"addr": str(addr), "kind": kind, "error": _err(e)}


# --------------------------------------------------------------------------- code views

def _cfunc(start):
    if not _hexrays():
        raise RuntimeError("Hex-Rays decompiler unavailable for this processor/license")
    try:
        ida_hexrays.mark_cfunc_dirty(start)
    except Exception:
        pass
    hf = ida_hexrays.hexrays_failure_t()
    cf = ida_hexrays.decompile(start, hf)
    if cf is None:
        raise RuntimeError("decompile failed at %s: %s" % (_hx(hf.errea), hf.str))
    return cf


def _pseudo_lines(cf):
    return [ida_lines.tag_remove(sl.line) for sl in cf.get_pseudocode()]


def _re_decomp(addr, max_lines=None):
    """Fresh pseudocode (cache invalidated first, so it reflects every write so far)."""
    try:
        start = _func_start(addr)
        lines = _pseudo_lines(_cfunc(start))
        truncated = max_lines is not None and len(lines) > max_lines
        return {"func": _hx(start), "name": ida_funcs.get_func_name(start),
                "lines": len(lines), "truncated": truncated,
                "text": "\n".join(lines[:max_lines] if truncated else lines), "error": None}
    except Exception as e:
        return {"func": str(addr), "error": _err(e)}


def _re_xrefs_to(addr, limit=None):
    """Every xref to addr. Returns the full total even if `limit` trims the list."""
    try:
        a = _re_ea(addr)
        rows = []
        for x in idautils.XrefsTo(a, 0):
            f = ida_funcs.get_func(x.frm)
            rows.append({"from": _hx(x.frm), "type": idautils.XrefTypeName(x.type),
                         "code": bool(x.iscode),
                         "func": ida_funcs.get_func_name(f.start_ea) if f else None})
        return {"to": _hx(a), "total": len(rows), "xrefs": rows[:limit] if limit else rows,
                "error": None}
    except Exception as e:
        return {"to": str(addr), "error": _err(e)}


def _re_callers(addr):
    """Unique calling functions (from code xrefs to the function start)."""
    try:
        start = _func_start(addr)
        seen = {}
        for x in idautils.XrefsTo(start, 0):
            if not x.iscode:
                continue
            f = ida_funcs.get_func(x.frm)
            if f and f.start_ea not in seen:
                seen[f.start_ea] = {"func": _hx(f.start_ea), "name": ida_funcs.get_func_name(f.start_ea),
                                    "site": _hx(x.frm)}
        return list(seen.values())
    except Exception as e:
        return [{"error": _err(e)}]


def _re_callees(addr):
    """Unique functions called by this function (direct calls/jumps out of it)."""
    try:
        start = _func_start(addr)
        f = ida_funcs.get_func(start)
        seen = {}
        for h in idautils.FuncItems(start):
            for x in idautils.XrefsFrom(h, 0):
                if x.type not in (ida_xref.fl_CN, ida_xref.fl_CF, ida_xref.fl_JN, ida_xref.fl_JF):
                    continue
                if f.contains(x.to):
                    continue
                g = ida_funcs.get_func(x.to)
                tgt = g.start_ea if g else x.to
                if tgt not in seen:
                    seen[tgt] = {"func": _hx(tgt), "name": ida_name.get_name(tgt) or "",
                                 "site": _hx(h)}
        return list(seen.values())
    except Exception as e:
        return [{"error": _err(e)}]


def _func_strings(start):
    out = []
    for h in idautils.FuncItems(start):
        for d in idautils.DataRefsFrom(h):
            if ida_bytes.is_strlit(ida_bytes.get_flags(d)):
                s = ida_bytes.get_strlit_contents(d, -1, ida_nalt.get_str_type(d))
                if s:
                    out.append({"site": _hx(h), "addr": _hx(d), "text": s.decode("utf-8", "replace")[:200]})
    return out


def _func_consts(start, min_value=0x100):
    seen = set()
    for h in idautils.FuncItems(start):
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, h):
            continue
        for op in insn.ops:
            if op.type == ida_ua.o_void:
                break
            if op.type == ida_ua.o_imm and op.value >= min_value:
                seen.add(op.value & 0xFFFFFFFFFFFFFFFF)
    return [_hx(v) for v in sorted(seen)]


def _re_analyze(addr, pseudocode=True, max_lines=400):
    """One call to orient on a function: info, callers, callees, strings, constants, pseudocode.
    Decode the constants with conv() before reasoning about them."""
    info = _re_func(addr)
    if info.get("error"):
        return info
    start = _re_ea(info["start"])
    info["callers"] = _re_callers(start)
    info["callees"] = _re_callees(start)
    info["strings"] = _func_strings(start)
    info["constants"] = _func_consts(start)
    if pseudocode:
        d = _re_decomp(start, max_lines=max_lines)
        info["pseudocode"] = d.get("text")
        info["pseudocode_error"] = d.get("error")
        info["pseudocode_truncated"] = d.get("truncated")
    return info


def _re_strings(regex=None, limit=200):
    """Strings in the DB (optionally regex-filtered, case-insensitive) with referencing funcs."""
    pat = _re.compile(regex, _re.I) if regex else None
    out, total = [], 0
    for s in idautils.Strings():
        txt = str(s)
        if pat and not pat.search(txt):
            continue
        total += 1
        if len(out) >= limit:
            continue
        refs = sorted({ida_funcs.get_func_name(f.start_ea) for f in
                       (ida_funcs.get_func(x.frm) for x in idautils.XrefsTo(s.ea, 0)) if f})
        out.append({"addr": _hx(s.ea), "text": txt[:200], "funcs": refs})
    return {"total": total, "shown": len(out), "strings": out}


# --------------------------------------------------------------------------- writes

def _name_flags():
    return ida_name.SN_NOWARN | ida_name.SN_CHECK


def _rename_stack(fstart, old, new):
    # 1) Most stack vars you see in pseudocode are decompiler lvars.
    if ida_hexrays.rename_lvar(fstart, old, new):
        return None
    # 2) Fall back to the disassembly frame (IDA 9 frame = tinfo UDT).
    import ida_frame
    pfn = ida_funcs.get_func(fstart)
    frame = ida_typeinf.tinfo_t()
    if not ida_frame.get_func_frame(frame, pfn):
        return "no frame and no decompiler lvar named %r" % old
    idx = frame.find_udm(old)
    if idx is None or idx < 0:
        return "no lvar or frame member named %r" % old
    code = frame.rename_udm(idx, new)
    return None if code == ida_typeinf.TERR_OK else "rename_udm failed: %s" % ida_typeinf.tinfo_errstr(code)


def _re_rename(batch):
    """Batch rename across namespaces. Shape:
        {"func":  [{"addr": "0x401000", "name": "validate_license"}],
         "data":  [{"addr": "0x4050A0", "name": "g_config"}],
         "local": [{"func": "0x401000", "old": "v3", "new": "key_index"}],
         "stack": [{"func": "0x401000", "old": "var_18", "new": "decrypted_buf"}]}
    Returns {"func": [...], "data": [...], ...} with ok/error per item."""
    res = {}
    for key in ("func", "data"):
        rows = []
        for it in batch.get(key, []) or []:
            try:
                a = _func_start(it["addr"]) if key == "func" else _re_ea(it["addr"])
                ok = bool(ida_name.set_name(a, it["name"], _name_flags()))
                rows.append({"addr": _hx(a), "name": it["name"], "ok": ok,
                             "error": None if ok else "set_name rejected (invalid or duplicate name?)"})
            except Exception as e:
                rows.append({**it, "ok": False, "error": _err(e)})
        if rows:
            res[key] = rows
    rows = []
    for it in batch.get("local", []) or []:
        try:
            fs = _func_start(it["func"])
            ok = bool(ida_hexrays.rename_lvar(fs, it["old"], it["new"]))
            rows.append({"func": _hx(fs), "old": it["old"], "new": it["new"], "ok": ok,
                         "error": None if ok else "rename_lvar failed (stale name? decompile again)"})
        except Exception as e:
            rows.append({**it, "ok": False, "error": _err(e)})
    if rows:
        res["local"] = rows
    rows = []
    for it in batch.get("stack", []) or []:
        try:
            fs = _func_start(it["func"])
            err = _rename_stack(fs, it["old"], it["new"])
            rows.append({"func": _hx(fs), "old": it["old"], "new": it["new"], "ok": err is None, "error": err})
        except Exception as e:
            rows.append({**it, "ok": False, "error": _err(e)})
    if rows:
        res["stack"] = rows
    return res


_DECL_NAME = _re.compile(r"\b(?:struct|union|enum)\s+(?:__\w+\s+)*([A-Za-z_]\w*)\s*(?::[^{]*)?\{")
_TYPEDEF_NAME = _re.compile(r"\btypedef\b[^;{]*?\b([A-Za-z_]\w*)\s*;")


def _re_declare(decls):
    """Parse C declarations into Local Types. Declare dependencies first (or forward-declare);
    pad unknown regions with `char gap_XX[N];` so offsets stay exact. Verifies every
    struct/union/enum/typedef name it can see actually landed, and reports sizes."""
    try:
        til = ida_typeinf.get_idati()
        nerr = ida_typeinf.parse_decls(til, decls, None, ida_typeinf.HTI_DCL | ida_typeinf.HTI_PAKDEF)
        names = list(dict.fromkeys(_DECL_NAME.findall(decls) + _TYPEDEF_NAME.findall(decls)))
        landed = []
        for n in names:
            t = ida_typeinf.tinfo_t()
            ok = t.get_named_type(til, n)
            landed.append({"name": n, "ok": bool(ok), "size": t.get_size() if ok else None})
        return {"parse_errors": nerr, "types": landed,
                "error": None if nerr == 0 else "%d parse error(s); check order/dependencies" % nerr}
    except Exception as e:
        return {"error": _err(e)}


def _parse_type(s):
    tif = ida_typeinf.tinfo_t()
    decl = s.strip().rstrip(";") + ";"
    if ida_typeinf.parse_decl(tif, ida_typeinf.get_idati(), decl, ida_typeinf.PT_SIL) is None or tif.empty():
        raise ValueError("cannot parse type %r" % s)
    return tif


def _re_set_types(edits):
    """Batch typing. Each item is one of:
        {"addr": "0x401000", "type": "int __fastcall decrypt_config(Config *cfg, size_t len)"}
            -> function prototype or global/data type (applied as DEFINITE, i.e. user-set)
        {"func": "0x401000", "local": "a1", "type": "Config *"}
            -> decompiler local/argument type (persisted as user lvar info)
    Re-run decomp() afterwards and confirm the offset math became field access."""
    out = []
    for it in edits if isinstance(edits, (list, tuple)) else [edits]:
        try:
            if "local" in it:
                fs = _func_start(it["func"])
                tif = _parse_type(it["type"])
                cf = _cfunc(fs)
                target = next((lv for lv in cf.get_lvars() if lv.name == it["local"]), None)
                if target is None:
                    raise ValueError("no local named %r (names change after renames; decompile again)" % it["local"])
                if not target.accepts_type(tif):
                    raise ValueError("decompiler refuses type %r for %r (size/location mismatch)" % (it["type"], it["local"]))
                lsi = ida_hexrays.lvar_saved_info_t()
                lsi.ll = target
                lsi.type = tif
                ok = bool(ida_hexrays.modify_user_lvar_info(fs, ida_hexrays.MLI_TYPE, lsi))
                out.append({"func": _hx(fs), "local": it["local"], "type": it["type"], "ok": ok,
                            "error": None if ok else "modify_user_lvar_info failed"})
            else:
                a = _re_ea(it["addr"])
                ok = bool(idc.SetType(a, it["type"]))
                out.append({"addr": _hx(a), "type": it["type"], "ok": ok,
                            "error": None if ok else "SetType rejected (unknown type name? declare() it first)"})
        except Exception as e:
            out.append({**it, "ok": False, "error": _err(e)})
    return out


def _re_comments(items):
    """Batch comments. Each item:
        {"addr": ea, "comment": text}                       disassembly comment
        {"addr": ea, "comment": text, "repeatable": True}   repeatable disasm comment
        {"addr": ea, "comment": text, "pseudo": True}       pseudocode comment at that statement
        {"func": ea, "comment": text}                       function header comment
    Pseudocode comments are checked for 'orphan' placement (address not a statement); orphans are
    removed and the comment is placed in the disassembly instead, with a warning."""
    out = []
    for it in items if isinstance(items, (list, tuple)) else [items]:
        try:
            text = it["comment"]
            if "func" in it and "addr" not in it:
                f = ida_funcs.get_func(_func_start(it["func"]))
                ok = bool(ida_funcs.set_func_cmt(f, text, bool(it.get("repeatable", False))))
                out.append({"func": _hx(f.start_ea), "ok": ok, "error": None if ok else "set_func_cmt failed"})
                continue
            a = _re_ea(it["addr"])
            if it.get("pseudo"):
                fs = _func_start(a)
                cf = _cfunc(fs)
                tl = ida_hexrays.treeloc_t()
                tl.ea = a
                tl.itp = ida_hexrays.ITP_SEMI
                cf.set_user_cmt(tl, text)
                cf.save_user_cmts()
                cf2 = _cfunc(fs)
                if cf2.has_orphan_cmts():
                    cf2.del_orphan_cmts()
                    cf2.save_user_cmts()
                    idc.set_cmt(a, text, 0)
                    out.append({"addr": _hx(a), "ok": True, "placed": "disasm",
                                "error": None, "warning": "not a statement address; put in disassembly"})
                else:
                    out.append({"addr": _hx(a), "ok": True, "placed": "pseudocode", "error": None})
            else:
                ok = bool(idc.set_cmt(a, text, 1 if it.get("repeatable") else 0))
                out.append({"addr": _hx(a), "ok": ok, "placed": "disasm", "error": None if ok else "set_cmt failed"})
        except Exception as e:
            out.append({**it, "ok": False, "error": _err(e)})
    return out


# --------------------------------------------------------------------------- done-ness

def _re_check(addr):
    """Per-function definition-of-done: descriptive name, no default identifiers, no residual
    pointer-offset arithmetic, has a comment. Use after every function's loop."""
    info = _re_func(addr)
    if info.get("error"):
        return info
    start = _re_ea(info["start"])
    d = _re_decomp(start)
    text = d.get("text") or ""
    body = "\n".join(text.splitlines()[1:])  # skip prototype line for name noise
    defaults = sorted(set(_DEFAULT_ID.findall(body)))
    offs = _OFFSET_MATH.findall(body)
    has_cmt = bool(info["comment"]) or any(
        idc.get_cmt(h, 0) or idc.get_cmt(h, 1) for h in idautils.FuncItems(start))
    issues = []
    if info["auto_named"]:
        issues.append("function still auto-named")
    if defaults:
        issues.append("%d default identifier(s) remain" % len(defaults))
    if offs:
        issues.append("%d pointer-offset expression(s) remain (struct not applied?)" % len(offs))
    if not has_cmt:
        issues.append("no comments")
    if d.get("error"):
        issues.append("decompile error: %s" % d["error"])
    return {"func": _hx(start), "name": info["name"], "done": not issues, "issues": issues,
            "default_identifiers": defaults[:40], "offset_math_samples": offs[:10]}


def _re_progress(limit=15):
    """Coverage snapshot: auto-named vs named (non-library, non-thunk) functions, and the
    largest still-unnamed functions to tackle next."""
    total = named = 0
    todo = []
    for s in idautils.Functions():
        f = ida_funcs.get_func(s)
        if f is None or f.flags & (ida_funcs.FUNC_LIB | ida_funcs.FUNC_THUNK):
            continue
        total += 1
        if ida_bytes.has_dummy_name(ida_bytes.get_flags(s)):
            todo.append((f.end_ea - s, s))
        else:
            named += 1
    todo.sort(reverse=True)
    return {"functions": total, "named": named, "auto_named": total - named,
            "named_pct": round(100.0 * named / total, 1) if total else 0.0,
            "largest_unnamed": [{"func": _hx(s), "size": sz} for sz, s in todo[:limit]]}


def _re_selftest():
    try:
        proc = ida_ida.inf_get_procname()
        bits = 64 if ida_ida.inf_is_64bit() else 32
    except Exception:
        proc, bits = "?", None
    if hasattr(ida_hexrays, "set_decompiler_timeout"):
        timeout_api = True
    else:
        timeout_api = False
    return {"hexrays": _hexrays(), "processor": proc, "bits": bits,
            "functions": sum(1 for _ in idautils.Functions()),
            "decompiler_timeout_api": timeout_api,
            "input": ida_nalt.get_input_file_path()}


RE = _types.SimpleNamespace(
    ea=_re_ea, func=_re_func, conv=_re_conv, read=_re_read, decomp=_re_decomp, analyze=_re_analyze,
    xrefs_to=_re_xrefs_to, callers=_re_callers, callees=_re_callees, strings=_re_strings,
    rename=_re_rename, declare=_re_declare, set_types=_re_set_types, comments=_re_comments,
    check=_re_check, progress=_re_progress, selftest=_re_selftest,
)
