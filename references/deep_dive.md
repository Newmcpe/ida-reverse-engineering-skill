# Deep Mode — Goal-Directed, Long-Horizon Investigation (the playbook)

Most of this skill is about cleaning a binary *breadth-first*: triage, fold away libraries, then
sweep the per-function loop across everything. **Deep mode is the opposite shape.** You anchor on
one concrete question — *"exactly what packets are exchanged when a player goes from the lobby to
the game server, and what's in them?"* — and trace that one subsystem **depth-first to
completion**, following the real control/data flow across however many functions it touches,
writing real names, structs, types, and comments back to the IDB the entire way. You stop when the
question is answered to ground truth, not when a timer runs out.

This is the mode for a long, autonomous run (think an hour of uninterrupted digging). The RE
techniques are the same ones in `SKILL.md` and `references/methodology.md`; what's different is the
*orchestration* — how you pick what to look at next, how you avoid drifting, and above all how you
keep from losing the thread as your context window fills.

> **Scope.** Deep mode is for *understanding and documenting* a subsystem — a network protocol, a
> replication path, a serializer, a state machine — for interoperability, security research,
> preservation, or learning. The skill's general ethics frame and the games note in
> `references/game_re.md` apply unchanged: analyze freely; don't weaponize the result against other
> players or a publisher's rights. Tracing a lobby→server handoff to understand the protocol is
> squarely legitimate; the line is building a multiplayer cheat out of it.

## Contents
- [When to switch into deep mode](#when-to-switch-into-deep-mode)
- [The two memories that make an hour-long run work](#the-two-memories-that-make-an-hour-long-run-work)
- [The deep loop](#the-deep-loop)
- [Seeding: find the entry point for the question](#seeding-find-the-entry-point-for-the-question)
- [Growing the tree without exploding it](#growing-the-tree-without-exploding-it)
- [Budget, stalls, and dropping to dynamic](#budget-stalls-and-dropping-to-dynamic)
- [Subsystem definition-of-done (the honest stop)](#subsystem-definition-of-done-the-honest-stop)
- [Checkpointing and context discipline](#checkpointing-and-context-discipline)
- [Worked example: lobby → game-server packet flow](#worked-example-lobby--game-server-packet-flow)
- [Pitfalls specific to deep mode](#pitfalls-specific-to-deep-mode)

---

## When to switch into deep mode

Use deep mode when the user's request is a *traceable question about one path*, not "clean up this
binary." The tells:

- "Trace / follow / map exactly what happens when **X**" — a login, a match start, a save, an
  in-app purchase, a specific RPC.
- "What packets are sent/received during **X**, and what's in them" — protocol/replication work.
- "How does **X** get from A to B" — a data-flow question through a serializer, a state machine, an
  encryption layer.
- "Reverse the **X** subsystem until you actually understand it" — depth and completeness over
  coverage.

If instead the goal is "name everything" / "raise the overall percentage of analyzed functions,"
that's the breadth-first workflow in `SKILL.md`; use `scripts/re_progress.py` to drive it. The two
compose: deep-dive the subsystem the user cares about, then sweep breadth-first if they want the
rest.

---

## The two memories that make an hour-long run work

The reverse engineering is rarely the hard part of a long autonomous run. **Drift is.** Your
context window fills with stale decompiler listings, you forget which of forty leads you've already
chased, and you start re-deriving things you settled twenty minutes ago. The fix is to keep two
durable memories *outside* your context and re-read them instead of scrolling back:

1. **The IDB is the record of what the code IS.** This is the skill's prime directive, and deep
   mode leans on it hard: every conclusion becomes an `RE.rename`, an `RE.declare`/`RE.set_types`,
   or an `RE.comments` *the moment you reach it* — and `save_database()` every few leads makes it
   durable on disk, not just in the worker. A renamed function you revisit in an hour explains
   itself; a sentence you wrote in chat is gone after compaction. Write findings back continuously,
   not in a batch at the end — that is also your checkpoint mechanism (below).

2. **The frontier is the record of the PLAN** — the one question, the leads still worth chasing
   (each with *why*), what you've already understood, and the findings in order. Keep it in
   `scripts/re_frontier.py`, which stores it in a netnode *inside the .idb*, so it survives
   restarts and a wiped context. Load it once per lease (send the file via `execute_python`), then
   call its functions from later `execute_python` calls — the namespace persists. The workflow:

   ```
   set_goal("Trace lobby -> game-server handoff and the packets exchanged, end to end")
   add("0x1400A1C20", label="enter_battle_click", reason="UI action that starts the handoff", priority=5)
   take()                         # next open lead, highest priority — marks it active
   done(1, finding="builds JOIN_REQUEST {u16 op=0x12, u32 acct, u8 region}; calls net_send @0x14033F00")
   add_leads([{ "addr":"0x14033F00", "label":"net_send", "reason":"transport send", "priority":4 }])
   status()                       # goal + counts + open frontier (what's next & why) + findings
   resume()                       # call this FIRST after any context reset to recover the thread
   ```

The discipline that ties them together: **the frontier holds leads; the IDB holds findings.** When
you close a lead with `done(..., finding=...)`, that one-liner should already be a comment/rename in
the database too. If you ever feel lost, you are not lost — call `resume()` and read the goal, the
open leads, and the findings; re-decompile the active lead's function; continue. (After a server
restart or lease release, reload `re_helpers.py` and `re_frontier.py` first — the netnode data is
still in the IDB; only the Python definitions are gone.)

---

## The deep loop

```
  set_goal(the one question)
  seed the frontier with 1–3 entry points (see "Seeding")
  while  frontier has open leads  AND  budget remains  AND  the subsystem DoD is not met:
      lead = take()                         # highest-priority open lead, now active
      run the SKILL.md core loop on lead.addr:
          RE.analyze -> orient from xrefs/callees/strings/constants (RE.conv every number)
          RE.rename func + every default var; RE.declare/RE.set_types the struct(s) + prototype
          RE.comments the non-obvious; RE.check (re-decompiles) to verify the writes landed
      from what you just learned, push the in-scope next hops as new leads, each WITH A REASON:
          - the callee that does the real work (the serializer, the encryptor, the socket call)
          - the caller that supplies context (who triggers this; what state it's in)
          - the data target (the global table, the opcode handler array, the entity struct)
      done(lead, finding="one sentence: what this node contributes to the flow")
      checkpoint: writes already landed in the IDB; the frontier is updated; save_database();
                  every ~8–10 leads call status() (or RE.progress()) to re-orient from the DB
  end
  reconcile findings into the end-to-end flow; write/extend the report (export_findings + export_report.py)
```

The loop is the per-function core loop from `SKILL.md` wrapped in a **frontier-driven traversal**.
Each function you finish *reveals* the next hops; you push them as leads and let priority order pull
you down the hot path first. That is the "tree" — a goal-rooted call/data-flow tree you expand
depth-first, with the frontier guaranteeing you never drop a branch.

---

## Seeding: find the entry point for the question

Don't start at the lowest address; start at the code that *names the question*. Pick 1–3 seeds:

- **Strings are the fastest oracle.** `RE.strings(regex)` for log lines, asserts, console-command
  registrations, error messages, or opcode/state names tied to your subsystem ("EnterBattle",
  "JoinServer", "connect to", "session", "handshake"). `scripts/string_xref_map.py` maps notable
  strings straight to the functions that use them — exactly the pivot you want.
- **Imports/exports bound the transport.** For a packet question, find `send`/`sendto`/
  `WSASend`/`recv`/`connect`/`SSL_write` (or the engine's net wrapper) in `db.imports` and
  `RE.xrefs_to` them: every
  packet in the binary funnels through a few send/recv sites. For a crypto-on-the-wire question,
  also seed on the cipher init (see `scripts/crypto_const_scan.py`).
- **The dispatch table is the recv-side spine.** A big `switch` over a message id, or an array of
  `{opcode, handler}` pairs, is where inbound packets are routed. Find it (scan for the indirect jump
  in Python, or the handler array via its data xrefs) and each case is a lead. IDA 9.5 recovers
  far more switches — including binary-search dispatch trees — so check the decompiled `switch` first.
- **The serializer/deserializer is the send-side spine.** The function that writes fields into a
  buffer (or a `ByteStream`/`BitWriter` class) sits between your logic and the socket; typing its
  buffer struct types every packet that flows through it.
- **`function_capabilities.py` ranks by behavior.** Run it to surface the functions that touch the
  `net`/`crypto` categories most — good seeds when strings are sparse.

Add each seed with `add(..., reason=..., priority=...)`. Give the most central seed (usually the
trigger action or the send site) the highest priority so `take()` starts there.

---

## Growing the tree without exploding it

The frontier will grow faster than you can drain it unless you're disciplined about what's *in
scope for the goal*:

- **In scope = on the path to the answer.** Push a callee/caller/data target only if it plausibly
  carries the flow you're tracing. The function that formats a log message off to the side is not on
  the lobby→server path — note it and move on; don't add it.
- **Prune engine/middleware/CRT aggressively.** PhysX, Wwise, the STL, the allocator — these are
  "known library," not your subsystem. Fold them away with FLIRT/Lumina and `drop()` the lead. (See
  the middleware list in `references/game_re.md`.) Burning the budget renaming `std::vector`
  internals is the classic deep-mode failure.
- **Recover the packet/entity struct EARLY — it's the highest-leverage move.** One struct
  (`JoinRequest`, the `ByteStream`, the player/`Avatar` object) typed with `RE.declare` +
  `RE.set_types` turns `*(buf + 0x8)` into `pkt->account_id` across *every* function on the path at
  once, collapsing several future leads into "already readable." Use `scripts/struct_recovery.py`.
- **Fix prototypes on hot helpers before fanning out.** Types propagate to all callers, so setting
  the right prototype on the send wrapper or the serializer makes a dozen call sites decode
  correctly for free (see the `__usercall` argument-recovery rule in `references/methodology.md` —
  game engines lean on custom conventions IDA won't infer).
- **Handle cycles.** A `done` or `dropped` lead is visited; don't re-expand it. Recursion and
  mutually-recursive handlers are common — the frontier's de-dup (on addr+label) stops you from
  re-adding a node you've already closed.
- **Count before concluding.** "Called from one place" when it's actually forty sends you down a
  wrong branch. `RE.xrefs_to` returns the full `total` even when you trim the list — read it. When
  you filter in Python, return the count alongside the sample.
- **Ask "how does A reach B?" with code, not eyeballs.** A BFS over call edges in
  `execute_python` (or IDA 9.5's Pathfinder in the GUI) answers path questions between a trigger
  and a send site exactly.

---

## Budget, stalls, and dropping to dynamic

An hour is a budget, not a guarantee of progress. Spend it where it moves the answer:

- **Cap effort per stubborn node.** If a single function resists for several focused attempts —
  virtualized by a protector, hopelessly inlined, decompiler emitting nonsense — `defer()` it with a
  reason and keep moving. The subsystem is usually understandable around one opaque node.
- **Recognize statically-impossible and stop digging it.** VM-protected/obfuscated dispatch
  (Denuvo/VMProtect/anti-cheat — see `references/game_re.md`) is not worth static grinding. Don't
  produce confident sludge; mark it and pivot.
- **Go dynamic (or emulate) to break a static stall.** Often *faster* than more static work for a
  packet flow. The Hex-Rays server has no debugger tools: emulate or re-implement the routine in
  `execute_python`; if the DB is GUI-backed, script `ida_dbg` (breakpoint at the send/recv site or
  serializer, read the live buffer); otherwise have the user capture it with an external debugger or
  a packet capture. Feed the real bytes back into the struct, names, and comments. Runtime-decrypted
  opcode tables, encrypted fields, and computed dispatch all yield this way.
  `scripts/dump_region.py` dumps a buffer/region after a breakpoint (GUI-backed only). **Only ever attach to a game
  you have the right to analyze, and run untrusted samples in a disposable VM** — never attach a
  debugger to an online game you don't own the right to touch.
- **Diminishing returns is a real stop signal.** When new leads stop changing your answer — every
  next hop is "more of the same, already-understood marshalling" — you've mapped the subsystem. Stop
  expanding and reconcile, rather than chasing the frontier to zero out of completionism.

---

## Subsystem definition-of-done (the honest stop)

The per-function definition-of-done (`SKILL.md`) tells you when *one function* is clean. Deep mode
needs a *subsystem* bar. The question is answered when **all** of these hold:

- You can state the **end-to-end sequence with addresses** — trigger → build/serialize → encrypt (if
  any) → transport send → server handoff → the inbound path and its dispatch → game-server session —
  and point to the function behind each step.
- **No `sub_*` / `vN` / `dword_*` survives on the path.** Off-path neighbors can stay dirty; the
  traced flow cannot.
- **Every packet and on-the-wire struct in scope is typed and labeled** — opcodes decoded
  (`RE.conv`, then an enum via `RE.declare`), field offsets resolved to named struct members, endianness noted.
- **The report reconstructs the flow** — `export_findings()` for the ordered findings, then
  `export_report.py` for the function table and recovered structures; you turn the one-liners into a
  short narrative + a call-graph sketch.

Then the anti-self-deception check: *can I narrate each step and cite the code, or am I just tired?*
If a step is still "and then it somehow ends up at the server," you are not done — that gap is your
next lead. Conversely, if the frontier still has open leads but they're all off-path noise, you ARE
done; `drop()` them and write up.

---

## Checkpointing and context discipline

Long runs fail at the seams between context windows. Make the seams safe:

- **Treat every write as a checkpoint.** Because findings land in the IDB as you go, an interrupted
  run loses nothing — the database is already better. Never hold a pile of conclusions "to write at
  the end."
- **Re-orient from the DB, not the scrollback.** Periodically (and always after a reset) call
  `resume()` for the goal + open leads + findings, and `re_progress.py` for the analyzed-percentage
  view. These read the durable state; the chat history is the unreliable copy.
- **Prior decompiles are stale after any write.** A rename/retype re-renders the pseudocode;
  `RE.decomp` again before reasoning further or you'll reference names that no longer exist. This bites
  hardest in long runs where an old listing lingers in context.
- **Keep findings as one-liners.** Both in `done(finding=...)` and as IDB comments. Terse, addressed,
  factual ("@0x14052220 writes opcode u16 LE then acct u32 LE"). They compress well and reconstruct
  the flow without re-reading code.
- **If you must compact, you're covered.** Goal, plan, and findings are in the netnode; what the code
  is, is in the renames/types/comments. A fresh context resumes from reloading the helpers,
  `resume()`, and a re-decompile of the active lead.
- **Keep tool output small.** Return summaries from `execute_python`, not full listings of every
  callee. A long run dies of context bloat faster than of hard code.

---

## Worked example: lobby → game-server packet flow

The user's question: *"what packets are sent and received when a player is moved from the lobby to
the game server, until you fully understand it."* Engine-agnostic shape (a BigWorld-specific note
follows):

1. **Goal + seeds.** `set_goal("lobby -> game-server handoff + packets, end to end")`. Mine strings
   with `string_xref_map.py` for "EnterBattle"/"JoinServer"/"session"; `db.imports` + `RE.xrefs_to`
   on the net send/recv wrapper; locate the inbound `opcode_dispatch` switch. Seed the click/trigger action
   (priority 5), the send wrapper (4), the dispatch (4).
2. **Trigger.** `take()` the trigger. Core loop: it gathers the target server endpoint and a session
   token, builds a request, calls the send wrapper. Rename `enter_battle`, type the local request
   struct, comment the fields. `done(finding="builds JOIN_REQUEST{op=0x12,acct,region,token}; sends @send_wrapper")`.
   Push `JoinRequest_serialize` (priority 6) and confirm the send wrapper lead.
3. **Serializer = highest leverage.** Recover the `ByteStream`/packet struct with
   `struct_recovery.py`; `RE.declare` + `RE.set_types` it. Now every `*(buf+N)` on the path reads as
   a named field, and several would-be leads are already legible. Decode the opcode with `RE.conv`
   and make a `MsgType` enum.
4. **Transport.** The send wrapper: confirm endianness, header framing, any length/seq fields, and
   whether the payload is encrypted (if a cipher init shows up, seed `crypto_const_scan.py` and a
   `defer()` to a breakpoint if it's keyed at runtime). Type its buffer arg with the struct from
   step 3 so it decodes for free.
5. **Inbound dispatch.** Walk the `opcode_dispatch` cases (drain the table — don't stop at case one).
   Each handler that belongs to the handoff (accept, redirect-to-game-server, session-established) is
   a lead; name and type each. The "redirect" handler is the actual lobby→game-server pivot — type
   its packet and comment the transition.
6. **Stall? Go dynamic.** If opcodes are runtime-decrypted or fields are encrypted, emulate the
   decryptor in Python, or (GUI-backed DB) breakpoint the send/recv site via `ida_dbg` and dump with
   `dump_region.py`, or ingest a user-provided capture; feed the real bytes back into the
   struct/enum/comments.
7. **Reconcile.** When new handlers are just more of the same marshalling, the DoD is met:
   `export_findings()` → the ordered packet sequence; `export_report.py` → the function table and the
   `JoinRequest`/`ByteStream`/`MsgType` structures; write the end-to-end narrative.

**BigWorld (World of Tanks / World of Warships, incl. Lesta forks) — read `references/game_re.md`
first.** Most gameplay logic is Python (`res/scripts/client/…`), not the native binary — but the
**network entity-method dispatch and replication layer is exactly the native part worth this
deep-dive.** Seed on the `BigWorld` module's C functions exposed to Python (entity property sync,
`BWPersonality` callbacks) and the native↔Python marshalling at the packet boundary; the Python side
(`Avatar`/`PlayerAvatar`/`Account` methods) describes *what* is sent, the native side *how*. The
community in-process Python REPL (`wot-debugserver`-class mods) is a fast dynamic option to confirm
entity offsets and which method maps to which message id at runtime. Stay on the analysis side of
the games-ethics line.

---

## Pitfalls specific to deep mode

The general pitfalls in `SKILL.md` still apply; these bite *long, goal-directed* runs in particular:

- **Drifting off the goal.** Renaming whatever's interesting instead of what's on the path. Before
  expanding a lead, ask "is this on the lobby→server path?" If not, note and skip. `status()`'s
  goal line is the anchor.
- **Hoarding findings for an end-of-run write-up.** The one habit that turns a context reset into
  lost work. Write each conclusion back the instant you reach it.
- **Reasoning over a stale listing.** The single most common long-run error after a rename/type.
  Re-decompile first.
- **Frontier completionism.** Draining every lead to zero, including engine/CRT noise, instead of
  stopping at the subsystem DoD. `drop()` off-path leads without guilt.
- **Compounding mental hex math over a long chain.** Errors that would be caught in a short session
  silently propagate through an hour of analysis. Compute *every* number in `execute_python`
  (`RE.conv`, plain Python arithmetic); read real bytes with `RE.read`.
- **Calling it done with a narrative gap.** "It somehow reaches the server" is an open lead, not a
  conclusion. The DoD requires an address behind every step.
