"""
re_frontier.py — A persistent worklist ("frontier") + findings log stored inside the IDB.

This is the agenda memory for the deep, goal-directed mode (see references/deep_dive.md). A long
autonomous investigation drifts and the model's context window fills; the cure is to keep the
*plan* and the *findings* somewhere outside the context that you can re-read at any time. The IDB
itself (your renames/types/comments) is the durable record of what the code IS; this frontier is
the durable record of what you set out to answer, what you've already understood, and what's still
worth chasing. Together they let you stop, get compacted, and resume without losing the thread.

State is kept in a private netnode ("$ re-deepdive"), so it persists in the .idb across restarts
and rides along if you copy the database. One frontier per database (exactly what you want on
headless idalib with several DBs open).

WHAT IT STORES
  - goal       : the one question this run is tracing to completion.
  - leads      : the worklist. Each lead = {id, addr, label, reason, status, priority, order,
                 finding}. status in {open, active, done, deferred, dropped}.
  - findings   : an ordered log of one-line conclusions (the raw material for the flow report).

HOW TO RUN  (via MCP, this is the normal path)
  Send this whole file as execute_python(code=<file contents>) once per database lease. Then call
  the functions from later execute_python calls (the Hex-Rays MCP keeps globals per lease):
      set_goal("Trace lobby -> game-server handoff and the packets exchanged")
      add("0x1400A1C20", label="enter_battle_click", reason="UI action that starts the handoff", priority=5)
      take()                       # -> next open lead (and marks it active)
      done(1, finding="enter_battle_click builds a JOIN request and calls net_send @0x14033F0")
      add_leads([{"addr":"0x14033F00","label":"net_send","reason":"transport send","priority":4}])
      status()                     # full dump: goal, counts, open frontier (what's next + why), findings
      resume()                     # same dump, framed as "start here" after a context reset
  In IDA: File > Script file... > re_frontier.py  (prints status()).

NOTES
  - Renames/types/comments remain your PRIMARY memory; mirror every real conclusion into the IDB
    with a tool call. The frontier is the agenda, not a substitute for writing findings back.
  - Leads are addressable by integer id or by address string ("0x1400A1C20"); addr+label is
    de-duplicated so re-adding the same lead won't pile up.
  - Every mutation is written straight back to the netnode, so correctness does not depend on
    execute_python retaining globals between calls (true for the Hex-Rays IDA MCP, per database
    lease). After a restart or lease release, re-send the file; the frontier data itself lives in
    the IDB netnode and is not lost.
"""

import json

try:
    import ida_netnode
except ImportError:
    raise SystemExit("This script must be run inside IDA Pro (IDAPython).")

# --- configuration -----------------------------------------------------------
_NODE_NAME = "$ re-deepdive"   # private (hidden) netnode; persists in the .idb
_BLOB_TAG = "D"
_BLOB_IDX = 0
_VERSION = 1
_PEEK_DEFAULT = 5              # how many open leads `peek`/`status` show by default

_OPEN, _ACTIVE, _DONE, _DEFERRED, _DROPPED = "open", "active", "done", "deferred", "dropped"
_STATUSES = (_OPEN, _ACTIVE, _DONE, _DEFERRED, _DROPPED)


# --- persistence -------------------------------------------------------------
def _node():
    # do_create=True: open if present, create if not.
    return ida_netnode.netnode(_NODE_NAME, 0, True)


def _empty():
    return {"version": _VERSION, "goal": "", "leads": [], "findings": [], "counter": 0, "events": 0}


def _load():
    raw = _node().getblob(_BLOB_IDX, _BLOB_TAG)
    if not raw:
        return _empty()
    try:
        if isinstance(raw, (bytes, bytearray)):
            raw = bytes(raw).decode("utf-8", "replace")
        store = json.loads(raw)
    except Exception:
        # Corrupt/legacy blob: don't crash a long run — start clean but keep the old blob around.
        print("re_frontier: stored state unreadable; starting a fresh frontier.")
        return _empty()
    # tolerate older shapes
    for k, v in _empty().items():
        store.setdefault(k, v)
    return store


def _save(store):
    store["events"] = store.get("events", 0) + 1
    data = json.dumps(store, ensure_ascii=False).encode("utf-8")
    _node().setblob(data, _BLOB_IDX, _BLOB_TAG)
    return store


# --- helpers -----------------------------------------------------------------
def _norm_addr(addr):
    """Normalize an address to a canonical lowercase 0x string, or None."""
    if addr is None or addr == "":
        return None
    if isinstance(addr, int):
        return "0x%x" % addr
    s = str(addr).strip()
    try:
        return "0x%x" % int(s, 16) if s.lower().startswith("0x") else "0x%x" % int(s, 0)
    except Exception:
        return s  # leave non-numeric labels (rare) as-is


def _find_lead(store, key):
    """Resolve a lead by integer id or by address string. Returns the lead dict or None."""
    if isinstance(key, int):
        for ld in store["leads"]:
            if ld["id"] == key:
                return ld
        return None
    want = _norm_addr(key)
    for ld in store["leads"]:
        if ld.get("addr") == want:
            return ld
    return None


def _open_sorted(store):
    """Open + active leads, highest priority first, then insertion order (FIFO)."""
    live = [ld for ld in store["leads"] if ld["status"] in (_OPEN, _ACTIVE)]
    live.sort(key=lambda ld: (-int(ld.get("priority", 0)), ld.get("order", 0)))
    return live


def _counts(store):
    c = {s: 0 for s in _STATUSES}
    for ld in store["leads"]:
        c[ld["status"]] = c.get(ld["status"], 0) + 1
    return c


def _fmt_lead(ld):
    a = ld.get("addr") or "—"
    base = "[#%d] %-10s p%d  %s  (%s)" % (
        ld["id"], a, int(ld.get("priority", 0)), ld.get("label") or "?", ld["status"])
    if ld.get("reason"):
        base += "\n          why: " + ld["reason"]
    if ld.get("finding"):
        base += "\n          ->  " + ld["finding"]
    return base


# --- public API --------------------------------------------------------------
def set_goal(text):
    """Set (or replace) the single question this deep-dive run is tracing to completion."""
    store = _load()
    store["goal"] = str(text).strip()
    _save(store)
    print("Goal set: " + store["goal"])
    return store["goal"]


def goal():
    """Print the current goal."""
    g = _load().get("goal") or "(no goal set — call set_goal first)"
    print("Goal: " + g)
    return g


def add(addr=None, label="", reason="", priority=0):
    """Add one lead to the frontier. De-duplicated on (addr,label). Returns the lead dict."""
    store = _load()
    a = _norm_addr(addr)
    for ld in store["leads"]:  # de-dupe
        if ld.get("addr") == a and (ld.get("label") or "") == (label or ""):
            # refresh priority/reason if the caller bumped them; keep status/finding/id
            ld["priority"] = max(int(ld.get("priority", 0)), int(priority))
            if reason and not ld.get("reason"):
                ld["reason"] = reason
            _save(store)
            print("Lead exists, refreshed: " + _fmt_lead(ld))
            return ld
    store["counter"] += 1
    lead = {"id": store["counter"], "addr": a, "label": label or "", "reason": reason or "",
            "status": _OPEN, "priority": int(priority), "order": store["counter"], "finding": None}
    store["leads"].append(lead)
    _save(store)
    print("Added: " + _fmt_lead(lead))
    return lead


def add_leads(items):
    """Batch-add leads. `items` is a list of dicts: {addr,label,reason,priority}. Returns list."""
    out = []
    for it in (items or []):
        out.append(add(addr=it.get("addr"), label=it.get("label", ""),
                       reason=it.get("reason", ""), priority=it.get("priority", 0)))
    return out


def peek(n=_PEEK_DEFAULT):
    """Show the next n open/active leads (highest priority first) WITHOUT changing status."""
    live = _open_sorted(_load())
    if not live:
        print("Frontier empty — nothing open. (Check status() / the subsystem definition-of-done.)")
        return []
    print("Next %d of %d open lead(s):" % (min(n, len(live)), len(live)))
    for ld in live[:n]:
        print("  " + _fmt_lead(ld))
    return live[:n]


def take():
    """Return the single highest-priority open lead and mark it active. None if frontier is empty."""
    store = _load()
    live = _open_sorted(store)
    if not live:
        print("Frontier empty — nothing to take.")
        return None
    lead = live[0]
    if lead["status"] == _OPEN:
        lead["status"] = _ACTIVE
        _save(store)
    print("Now working: " + _fmt_lead(lead))
    return lead


def done(key, finding=""):
    """Mark a lead understood and (strongly recommended) record a one-line finding.

    `key` = lead id (int) or address string. The finding is appended to the findings log; that log
    is the raw material for the end-to-end flow report, so write a real sentence.
    """
    store = _load()
    ld = _find_lead(store, key)
    if ld is None:
        print("No lead matches %r. Use status() to list ids." % (key,))
        return None
    ld["status"] = _DONE
    if finding:
        ld["finding"] = finding.strip()
        store["findings"].append({"order": len(store["findings"]) + 1,
                                   "addr": ld.get("addr"), "text": finding.strip()})
    _save(store)
    print("Done: " + _fmt_lead(ld))
    print("  (reminder: this conclusion should already be a rename/type/comment in the IDB.)")
    return ld


def note(text, addr=None):
    """Record a finding WITHOUT closing a lead (an observation that doesn't map to one node)."""
    store = _load()
    store["findings"].append({"order": len(store["findings"]) + 1,
                              "addr": _norm_addr(addr), "text": str(text).strip()})
    _save(store)
    print("Noted.")
    return len(store["findings"])


def defer(key, reason=""):
    """Park a lead (e.g. blocked on dynamic analysis) so it stops cluttering the open frontier."""
    return _set_status(key, _DEFERRED, reason)


def drop(key, reason=""):
    """Mark a lead out of scope for this goal (engine/middleware/CRT noise, dead end)."""
    return _set_status(key, _DROPPED, reason)


def reopen(key):
    """Move a deferred/dropped/done lead back to open."""
    return _set_status(key, _OPEN, "")


def _set_status(key, status, reason):
    store = _load()
    ld = _find_lead(store, key)
    if ld is None:
        print("No lead matches %r." % (key,))
        return None
    ld["status"] = status
    if reason:
        ld["reason"] = (ld.get("reason") or "") + (" | " if ld.get("reason") else "") + reason
    _save(store)
    print("%s: %s" % (status, _fmt_lead(ld)))
    return ld


def _render(store, banner):
    bar = "=" * 64
    g = store.get("goal") or "(no goal set)"
    c = _counts(store)
    print(bar)
    print(banner)
    print(bar)
    print("Goal: " + g)
    print("Leads: open %d | active %d | done %d | deferred %d | dropped %d"
          % (c[_OPEN], c[_ACTIVE], c[_DONE], c[_DEFERRED], c[_DROPPED]))

    live = _open_sorted(store)
    if live:
        print("\nNext up (priority desc) — what's left to trace:")
        for ld in live[:_PEEK_DEFAULT]:
            print("  " + _fmt_lead(ld))
        if len(live) > _PEEK_DEFAULT:
            print("  ... and %d more open lead(s)." % (len(live) - _PEEK_DEFAULT))
    else:
        print("\nNo open leads. Either the subsystem is mapped (verify against the definition-of-done")
        print("in references/deep_dive.md) or you closed leads too early — re-read the findings.")

    deferred = [ld for ld in store["leads"] if ld["status"] == _DEFERRED]
    if deferred:
        print("\nParked (deferred), e.g. blocked on dynamic analysis:")
        for ld in deferred[:_PEEK_DEFAULT]:
            print("  " + _fmt_lead(ld))

    fnd = store.get("findings", [])
    if fnd:
        print("\nFindings so far (the flow, in order) — %d:" % len(fnd))
        for f in fnd:
            a = f.get("addr") or "—"
            print("  %2d. [%s] %s" % (f["order"], a, f["text"]))
    print(bar)
    return store


def status():
    """Full dump: goal, counts, the open frontier (what's next + why), parked leads, findings."""
    return _render(_load(), "DEEP-DIVE FRONTIER — STATUS")


def resume():
    """Re-orientation primitive. Call this first after a context reset to recover the thread
    from the IDB instead of the chat scrollback."""
    return _render(_load(), "DEEP-DIVE FRONTIER — RESUME HERE")


def export_findings(out_path=None):
    """Write the goal + findings log to a Markdown file (a seed for the flow report)."""
    store = _load()
    lines = ["# Deep-dive: %s\n" % (store.get("goal") or "(no goal set)"),
             "_Findings in order — turn each into prose + a call-graph sketch for the report._\n"]
    for f in store.get("findings", []):
        lines.append("%d. **%s** — %s" % (f["order"], f.get("addr") or "—", f["text"]))
    text = "\n".join(lines) + "\n"
    if out_path is None:
        try:
            import idc, os
            d = os.path.dirname(idc.get_idb_path() or "") or os.getcwd()
            out_path = os.path.join(d, "deep_dive_findings.md")
        except Exception:
            out_path = "deep_dive_findings.md"
    try:
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("Wrote findings: " + out_path)
    except Exception as e:
        print("Could not write %s: %s\n--- findings below ---\n%s" % (out_path, e, text))
    return out_path


def reset(confirm=False):
    """Wipe the frontier for this database. Pass confirm=True (this cannot be undone)."""
    if not confirm:
        print("reset() will erase the goal, all leads, and all findings for THIS database.")
        print("Call reset(confirm=True) if you really mean it.")
        return False
    _node().delblob(_BLOB_IDX, _BLOB_TAG)
    print("Frontier wiped.")
    return True


if __name__ == "__main__":
    status()
