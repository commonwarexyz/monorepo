import Commonware.Differential.Check
import Commonware.Differential.Trace

/-!
# Replaying a trace through the model

Each operation line is the matching `Commonware.Runtime.Request`, completed by
`Disk.complete`. That is the completion the named operations (`Blob.write_at`,
`Storage.open`, ...) issue and await. The driver is sequential, so a request is issued and
completed before the next one. Only a started sync, and the mutations of a pending window,
stay in flight across lines.

A pending window issues writes and resizes of one blob whose futures the driver polls once and
drops, reads that blob, and ends in a settle after which every one has taken effect:

```text
 pwrite / presize      issued, in flight until the settle (also when the first poll returned)
 read                  readView over the mutations in flight: an order and a cut of each,
                       read off the result (pendingReadAnswers)
 settle, vis           the mutations complete in an order read off the vis line and the dur
                       lines after it (settle)
```

Keeping each one in flight until the settle covers every schedule of the runtime: a mutation
that took effect earlier is one the read view applies whole, in the order it took effect.

```text
 recorded result           fate        choices
 an injected runtime fault some 0      read off the observation that follows
 anything else             none        read off the result and the observation
```

The choices cover what the model leaves open: the bytes a failed write left, where a failed
resize stopped, how a reopen cut each unsynced mutation, the scan order, whether a sync or a
SYNC write on a removed blob replies Ok or `BlobMissing`, which the Storage docs leave to the
backend (an empty SYNC write there at an offset no blob can have may also reply
`OffsetOverflow`), and whether a nonempty read past the end whose physical end passes `i64::MAX`
replies `BlobInsufficientLength` or `OffsetOverflow`, which the Blob docs leave open. A wrong guess cannot hide a mismatch: the replay then compares the model's reply
and state with the runtime's and fails.
-/

namespace Commonware.Differential

open Commonware.Runtime

/-- A started sync that the replay has not completed. `hid` is the driver's id for its handle. -/
structure Pending where
  hid : Nat
  id : Nat
  mark : Nat

/-- A write or resize of a pending window. `res` is the result the first poll returned, if it
returned one. -/
structure Issued where
  req : Request
  res : Option (List String)

/-- Replay state. `slots` maps a driver slot to a model handle. `done` keeps the replies of
started syncs that an open completed before their handle was awaited. `muts` holds the
mutations of a pending window in issue order. -/
structure St where
  d : Disk
  slots : Array (Option Nat)
  syncs : List Pending
  done : List (Nat × Reply)
  muts : List Issued
  ops : Nat
  checks : Nat
  /-- How often each model behaviour occurred, to report what the runtime exercises. -/
  stats : List (String × Nat)

/-- Count one occurrence of a behaviour. -/
def St.bump (st : St) (key : String) (cond : Bool := true) : St :=
  if !cond then st
  else match st.stats.find? (·.1 = key) with
    | some (_, n) => { st with stats := (key, n + 1) :: st.stats.filter (·.1 ≠ key) }
    | none => { st with stats := (key, 1) :: st.stats }

/-- The requests in flight while another one completes: the started syncs and the mutations of
a pending window. -/
def St.inflight (st : St) : List Request :=
  st.syncs.map (fun p => .sync p.id) ++ st.muts.map (·.req)

/-- Complete one request on the model disk. -/
def St.complete (st : St) (req : Request) (mark : Nat) (fate : Option Nat)
    (choices : List Nat) : Reply × Disk :=
  let (r, d, _) := st.d.complete req mark fate st.inflight fun i => choices.getD i 0
  (r, d)

/-- A mismatch or a malformed trace, with the line it was found on. -/
abbrev Check := Except String

/-- Fail unless the recorded and model tokens agree. -/
def expectToks (what : String) (rec model : List String) : Check Unit :=
  if rec = model then .ok ()
  else .error s!"{what}: runtime {" ".intercalate rec}, model {" ".intercalate model}"

/-- A natural number token. -/
def nat (t : String) : Check Nat :=
  match t.toNat? with
  | some n => .ok n
  | none => .error s!"bad number {t}"

/-- A byte string token. -/
def bytes (t : String) : Check Bytes :=
  match parseBytes t with
  | some b => .ok b
  | none => .error s!"bad bytes {t}"

/-- The model handle of a driver slot. -/
def handle (st : St) (s : Nat) : Check Nat :=
  match st.slots[s]? with
  | some (some id) => .ok id
  | _ => .error s!"slot {s} holds no handle"

/-- The model file behind a handle. -/
def file (st : St) (id : Nat) : Check File :=
  match st.d.files[id]? with
  | some f => .ok f
  | none => .error s!"model has no file {id}"

/-- Shorten a token for a message. -/
def short (t : String) : String := if t.length ≤ 80 then t else (t.take 80).toString ++ "..."

/-- Prefix an error with the line it was found on. -/
def atLine {α : Type} (l : Line) : Check α → Check α
  | .error e => .error s!"line {l.no}: {e}"
  | .ok a => .ok a

/-! ## Choices read off observations -/

/-- The mask whose bit `j` is `keep j`, for `j < n`. -/
def maskOf (keep : Nat → Bool) (n : Nat) : Nat :=
  (List.range n).foldl (fun m j => if keep j then m + 2 ^ j else m) 0

/-- Oracle answers that `choiceCuts` reads back as the given cuts of a log, two per entry. -/
def cutAnswers : List Mutation → List Cut → List Nat
  | .write _ b _ :: ms, c :: cs => maskOf c.keep b.size :: c.tail :: cutAnswers ms cs
  | .resize _ :: ms, c :: cs => (if c.keep 0 then 1 else 0) :: c.tail :: cutAnswers ms cs
  | _, _ => []

/--
Answers for a reopen that leaves the observed bytes, if the guesses find them. A reopen cuts
the log like a crash, so the guesses are those of the crash checker, then everything kept.
-/
def reopenAnswers (f : File) (obs : Bytes) : Option (List Nat) :=
  let guesses := (resizeChoices (resizeCount f.log)).map fun ch =>
    cutAnswers f.log (guessCuts obs ch 0 f.durable f.log)
  let all := cutAnswers f.log (f.log.map fun _ => Cut.all)
  (guesses ++ [all]).find? fun a =>
    decide ((f.reopen (choiceCuts (fun i => a.getD i 0) 0)).durable = obs)

/-- The two answers of a failed write that leave the observed bytes: landed mask and tail. -/
def failedWriteDraws (post : Bytes) (off : Nat) (b : Bytes) : List Nat :=
  let mask := (List.range b.size).foldl (fun m j =>
    if off + j < post.size ∧ post.getD (off + j) 0 = b.getD j 0 then m + 2 ^ j else m) 0
  [mask, post.size]

/-- The answer of a failed resize that stops at the observed length. -/
def failedResizeDraw (cur len reached : Nat) : Nat := reached - min cur len

/-- `n!`: the codes below it reach every order of `n` entries through `permute`. -/
def orders (n : Nat) : Nat := (List.range n).foldl (fun a k => a * (k + 1)) 1

/-- One element of each list, in every combination, joined. -/
def combos : List (List (List Nat)) → List (List Nat)
  | [] => [[]]
  | c :: cs => c.flatMap fun a => (combos cs).map (a ++ ·)

/--
The two answers of each stage in which a read of the runtime sees a pending mutation
(`faulty.rs` read_stages): a prefix of a write, of any length, or a resize before or after.
-/
def stageAnswers : Mutation → List (List Nat)
  | .write _ b _ => (List.range (b.size + 1)).map fun j => [2 ^ j - 1, 0]
  | .resize _ => [[0, 0], [1, 0]]

/--
Answers for a read of blob `id` while mutations of a pending window are in flight on it, if
the guesses find the recorded result. Answer 0 orders the mutations, two answers each cut them
(`readView`), and the last one picks the error of a range past the end. The guesses are every
order and the stages of `stageAnswers`.
-/
def pendingReadAnswers (st : St) (id off len : Nat) (res : List String) : Option (List Nat) :=
  let ms := st.inflight.filterMap (Request.mutationOn id)
  let last := if res == ["err", "overflow"] then 1 else 0
  let guesses := (List.range (orders ms.length)).flatMap fun code =>
    (combos ((permute code ms).map stageAnswers)).map fun cuts => code :: cuts ++ [last]
  guesses.find? fun a => renderReply (st.complete (.read id off len) 0 (fateOf res) a).1 = res

/-- Count what a read of pending mutations saw, from the answers that `pendingReadAnswers`
found. -/
def pendingReadStats (st : St) (ms : List Mutation) (a : List Nat) : St :=
  let code := a.headD 0
  let cuts := (permute code ms).zipIdx.map fun (m, i) => (m, a.getD (1 + 2 * i) 0)
  let partway := cuts.any fun
    | (.write _ b _, mask) => decide (0 < mask ∧ mask + 1 < 2 ^ b.size)
    | _ => false
  let unseen := cuts.any fun (_, mask) => mask == 0
  ((st.bump "pending read: a write seen partway" partway).bump
    "pending read: a mutation not seen" unseen).bump
    "pending read: seen in another order than issued" (code != 0)

/-- Scan order codes to try: enough to reach every permutation of `n` names. -/
def scanDraws (n : Nat) : List Nat :=
  List.range (orders n + 1)

/-- The answer that selects `BlobMissing` on a removed blob, where backends differ. -/
def missingDraw (res : List String) : Nat := if res = ["err", "blobmissing"] then 1 else 0

/-- The result of the await of a started sync, looked up later in the trace. A handle dies with
its run, so the search stops at a crash. -/
def awaitResult (lines : Array Line) (i hid : Nat) : Option (List String) :=
  let rest := (lines.extract (i + 1) lines.size).toList.map (·.toks)
  let run := rest.takeWhile (· ≠ ["crash"])
  (run.find? fun t => t.take 2 = ["await", toString hid]).map (·.drop 2)

/-! ## Observations -/

/-- The observed visible bytes of a slot, from a `vis` line. -/
structure Vis where
  slot : Nat
  bytes : Bytes

/-- Parse a `vis <slot> <bytes>` line. -/
def parseVis (l : Line) : Check (Option Vis) :=
  match l.toks with
  | ["vis", s, b] => do pure (some ⟨← nat s, ← bytes b⟩)
  | _ => pure none

/-- Fail unless the model reads exactly the observed bytes through the slot's handle. -/
def checkVis (st : St) (v : Vis) : Check St := do
  let f ← file st (← handle st v.slot)
  if f.visible = v.bytes then pure { st with checks := st.checks + 1 }
  else .error s!"visible bytes of slot {v.slot}: runtime {short (hexOf v.bytes)}, model {short (hexOf f.visible)}"

/-- The observed post-state on the next line, required after some operations. -/
def needVis (v : Option Vis) (s : Nat) : Check Bytes :=
  match v with
  | some v => if v.slot = s then pure v.bytes else .error "vis line names another slot"
  | none => .error "missing vis line"

/--
Fail unless the durable bytes the runtime holds under a name are a crash state of the model's
file with that name. Checked after every mutating operation.
-/
def checkDur (st : St) (p name obs : String) : Check St := do
  let n : BlobName := ⟨p, ← bytes name⟩
  let o ← match parseOptBytes obs with
    | some o => pure o
    | none => .error s!"bad durable bytes {obs}"
  match st.d.lookup n, o with
  | none, none => pure { st with checks := st.checks + 1 }
  | some id, some c => do
    let f ← file st id
    let st := st.bump "durable check: more resizes than the checker enumerates"
      (decide (maxResizes < resizeCount f.log))
    if crashCheck f.durable f.log c then pure { st with checks := st.checks + 1 }
    else .error s!"durable bytes of {p}/{name} not recognised as a crash state: runtime {short (hexOf c)}, model durable {short (hexOf f.durable)}, log length {f.log.length}, resizes {resizeCount f.log}"
  | none, some _ => .error s!"runtime holds {p}/{name}, the model has no such blob"
  | some _, none => .error s!"model holds {p}/{name}, the runtime has no such blob"

/-- Check the `dur` lines from index `i` on. -/
partial def durLoop (lines : Array Line) (i : Nat) (st : St) : Check (St × Nat) :=
  match lines[i]? with
  | some l@⟨_, ["dur", p, nm, obs]⟩ => do durLoop lines (i + 1) (← atLine l (checkDur st p nm obs))
  | _ => pure (st, i)

/-! ## The settle of a pending window -/

/-- The answers to try for the completion of one pending mutation: the reply its first poll
showed, or else either reply of a SYNC write, which a removed blob leaves open. -/
def settleDraws (i : Issued) : List (List Nat) :=
  match i.res, i.req with
  | some r, _ => [[missingDraw r]]
  | none, .write _ _ _ true => [[0], [1]]
  | none, _ => [[0]]

/-- Complete the pending mutations that `order` names by their index in `pend`, each with its
answer. The later ones stay in flight. A result that a first poll showed must be the reply. -/
def settleIn (pend : List Issued) (st : St) : List (Nat × Nat) → Check St
  | [] => pure st
  | (j, a) :: rest => do
    let some i := pend[j]? | .error s!"no pending mutation {j}"
    let st := { st with muts := rest.filterMap fun (p : Nat × Nat) => pend[p.1]? }
    let (r, d) := st.complete i.req 0 none [a]
    match i.res with
    | some res => expectToks "settle" res (renderReply r)
    | none => pure ()
    settleIn pend { st with d, ops := st.ops + 1, checks := st.checks + 1 } rest

/--
The settle of a pending window on slot `s`: the mutations in flight complete in the first
order, issue order first, and with the first replies after which the slot reads `post` and the
`dur` lines from index `i` on pass.
-/
def settle (lines : Array Line) (i : Nat) (st : St) (s : Nat) (post : Bytes) : Check St := do
  let id ← handle st s
  let pend := st.muts
  let tries := (List.range (orders pend.length)).flatMap fun code =>
    (combos (pend.map settleDraws)).map fun draws =>
      (code, (permute code (List.range pend.length)).map fun j => (j, draws.getD j 0))
  let fits (st' : St) : Bool :=
    (match file st' id with
     | .ok f => decide (f.visible = post)
     | .error _ => false) &&
    (match durLoop lines i st' with
     | .ok _ => true
     | .error _ => false)
  let found := tries.findSome? fun (code, order) =>
    match settleIn pend st order with
    | .ok st' => if fits st' then some (code, st') else none
    | .error _ => none
  match found with
  | some (code, st') =>
    let st' := st'.bump "settle: took effect in another order than issued" (code != 0)
    pure <| pend.foldl (fun st m =>
      (st.bump "pending: took effect at its first poll" m.res.isSome).bump
        "pending: still pending when its future was dropped" m.res.isNone) st'
  | none =>
    let f ← file st id
    .error (s!"settle: no order of the {pend.length} pending mutations gives the observed " ++
      s!"bytes: runtime {short (hexOf post)}, model before the settle {short (hexOf f.visible)}")


/-! ## Operations -/

/-- Complete a request, compare its reply with the recorded result and count it. -/
def runOpFate (st : St) (what : String) (req : Request) (mark : Nat) (res : List String)
    (fate : Option Nat) (choices : List Nat) : Check (Reply × St) := do
  let (r, d) := st.complete req mark fate choices
  expectToks what res (renderReply r)
  let key := what ++ " " ++ " ".intercalate (res.take (if res.head? = some "err" then 2 else 1))
  pure (r, ({ st with d, ops := st.ops + 1, checks := st.checks + 1 } : St).bump key)

/-- Complete a request with the fate that matches its recorded result. -/
def runOp (st : St) (what : String) (req : Request) (mark : Nat) (res : List String)
    (choices : List Nat) : Check (Reply × St) :=
  runOpFate st what req mark res (fateOf res) choices

/--
Complete the started syncs on blob `id` before an open of it, as `Disk.drains` asks. Each takes
the result of its later await. A sync whose handle is never awaited fails, which leaves its log
entries for the reopen to cut, so it covers both outcomes of the runtime.
-/
def drain (lines : Array Line) (i : Nat) (st : St) (id : Nat) : St :=
  st.syncs.foldl (fun st p =>
    if p.id ≠ id then st
    else
      let st' := { st with syncs := st.syncs.filter (·.hid ≠ p.hid) }
      let res := (awaitResult lines i p.hid).getD ["err", "injected"]
      let (r, d) := st'.complete (.sync id) p.mark (fateOf res) [missingDraw res]
      ({ st' with d, done := (p.hid, r) :: st'.done } : St).bump "open: drained a started sync")
    st

/-- Replay one operation line. `vis` is the observation on the next line, if any. -/
def opStep (lines : Array Line) (i : Nat) (st : St) (l : Line) (vis : Option Vis) : Check St :=
  match l.toks with
  | "open" :: s :: p :: nm :: res => do
    let s ← nat s
    let name ← bytes nm
    let key : BlobName := ⟨p, name⟩
    let st := match st.d.lookup key with
      | some id => drain lines i st id
      | none => st
    let choices ← match fateOf res, st.d.find key with
      | some _, _ => pure [0, 0]
      | none, none => pure [0]
      | none, some (_, f) =>
        if res.head? ≠ some "ok" then pure []
        else do
          let obs ← needVis vis s
          match reopenAnswers f obs with
          | some a => pure a
          | none => .error s!"reopen state not recognised: runtime {short (hexOf obs)}, model durable {short (hexOf f.durable)}, log length {f.log.length}"
    let before := st.d.find key
    let (r, st') ← runOp st "open" (.open p name 0 0) 0 res choices
    let st' := match r with
      | .opened (.Ok (b, _, _)) => { st' with slots := st'.slots.set! s (some b.id) }
      | _ => st'
    match before, r with
    | some (_, f), .opened (.Ok (b, _, _)) => do
      let g ← file st' b.id
      pure <| ((st'.bump "reopen: unsynced log present" (!f.log.isEmpty)).bump
        "reopen: kept an unsynced change" (decide (g.durable ≠ f.durable))).bump
        "reopen: lost an unsynced change" (decide (g.durable ≠ f.visible))
    | _, _ => pure st'
  | "write" :: s :: off :: b :: sy :: res => do
    let s ← nat s
    let off ← nat off
    let b ← bytes b
    let id ← handle st s
    let f ← file st id
    let post ← needVis vis s
    -- Bit 0 of the options field is SYNC, bit 1 DONT_CACHE, which the model has no parameter for.
    let sync := sy == "1" || sy == "3"
    let req := Request.write id off b sync
    let fate := fateOf res
    let choices := match fate with
      | some _ => if b.size = 0 then [] else failedWriteDraws post off b
      | none => [missingDraw res]
    let (_, st') ← runOpFate st "write" req 0 res fate choices
    let failed := fate.isSome
    let removed := f.name.isNone
    let st' := ((st'.bump "write failed: some bytes landed" (failed && b.size != 0 &&
      choices.head? != some 0)).bump "write failed: blob extended"
      (failed && decide (f.visible.size < post.size))).bump
      s!"write failed: removed blob, sync {sy}" (failed && removed && b.size != 0)
    pure <| ((st'.bump "write empty SYNC: removed blob" (removed && b.size == 0 && sync)).bump
      "write empty: start past fileMax" (b.size == 0 && decide (fileMax < off + dataOffset))).bump
      "write DONT_CACHE" (sy == "2" || sy == "3")
  | "resize" :: s :: len :: res => do
    let s ← nat s
    let len ← nat len
    let id ← handle st s
    let f ← file st id
    let choices ← match fateOf res with
      | some _ => do
        let reached := (← needVis vis s).size
        pure [failedResizeDraw f.visible.size len reached]
      | none => pure []
    let (_, st') ← runOp st "resize" (.resize id len) 0 res choices
    let g ← file st' id
    let failed := (fateOf res).isSome
    pure <| ((st'.bump "resize failed: length changed"
      (failed && decide (f.visible.size ≠ g.visible.size))).bump
      "resize failed: removed blob" (failed && f.name.isNone)).bump
      "resize failed: removed blob, length changed"
      (failed && f.name.isNone && decide (f.visible.size ≠ g.visible.size))
  | "sync" :: s :: res => do
    let id ← handle st (← nat s)
    let (_, st') ← runOp st "sync" (.sync id) (Disk.mark (.sync id) st.d) res [missingDraw res]
    pure st'
  | ["ssync", s, hid] => do
    let id ← handle st (← nat s)
    let p : Pending := ⟨← nat hid, id, Disk.mark (.sync id) st.d⟩
    pure { st with syncs := p :: st.syncs, ops := st.ops + 1 }
  | "await" :: hid :: res => do
    let hid ← nat hid
    match st.done.find? (·.1 = hid), st.syncs.find? (·.hid = hid) with
    | some (_, r), _ => do
      expectToks "await" res (renderReply r)
      pure { st with done := st.done.filter (·.1 ≠ hid), ops := st.ops + 1,
                     checks := st.checks + 1 }
    | none, some p => do
      let st := { st with syncs := st.syncs.filter (·.hid ≠ hid) }
      let (_, st') ← runOp st "await" (.sync p.id) p.mark res [missingDraw res]
      pure st'
    | none, none => .error s!"no started sync {hid}"
  | ["dsync", _] => pure { st with ops := st.ops + 1 }
  | "read" :: s :: off :: len :: res | "readdc" :: s :: off :: len :: res => do
    let id ← handle st (← nat s)
    let off ← nat off
    let len ← nat len
    let ms := st.inflight.filterMap (Request.mutationOn id)
    let choices ← if ms.isEmpty then pure [if res == ["err", "overflow"] then 1 else 0]
      else match pendingReadAnswers st id off len res with
        | some a => pure a
        | none => do
          let f ← file st id
          .error (s!"read with {ms.length} mutations in flight not recognised: runtime " ++
            s!"{short (" ".intercalate res)}, model visible {short (hexOf f.visible)}")
    let (_, st') ← runOp st "read" (.read id off len) 0 res choices
    let st' := if ms.isEmpty || (fateOf res).isSome then st' else pendingReadStats st' ms choices
    -- `readdc` is a read with ReadOptions::DONT_CACHE, which the model has no parameter for.
    pure (st'.bump "read DONT_CACHE" (l.toks.head? == some "readdc"))
  | "pwrite" :: s :: off :: b :: sy :: res => do
    let id ← handle st (← nat s)
    let req := Request.write id (← nat off) (← bytes b) (sy == "1")
    let r := if res = ["pending"] then none else some res
    pure { st with muts := st.muts ++ [⟨req, r⟩], ops := st.ops + 1 }
  | "presize" :: s :: len :: res => do
    let id ← handle st (← nat s)
    let r := if res = ["pending"] then none else some res
    pure { st with muts := st.muts ++ [⟨.resize id (← nat len), r⟩], ops := st.ops + 1 }
  | ["settle", s] => do
    let s ← nat s
    settle lines (i + 2) st s (← needVis vis s)
  | ["drop", s] => do
    let s ← nat s
    let (_, st') ← runOp st "drop" (.close (← handle st s)) 0 ["ok"] []
    pure { st' with slots := st'.slots.set! s none }
  | "remove" :: p :: nm :: res => do
    let name ← if nm = "*" then pure none else do pure (some (← bytes nm))
    let choices := match fateOf res, name with
      | some _, some _ => [0]
      | some _, none => [0, 0]
      | none, _ => []
    let (_, st') ← runOp st "remove" (.remove p name) 0 res choices
    pure st'
  | "scan" :: p :: res => do
    let codes := match fateOf res with
      | some _ => [0]
      | none => scanDraws (st.d.names p).length
    let code := (codes.find? fun c =>
      renderReply (st.complete (.scan p) 0 (fateOf res) [c]).1 = res).getD 0
    let (_, st') ← runOp st "scan" (.scan p) 0 res [code]
    pure st'
  | _ => .error s!"unknown line {" ".intercalate l.toks}"


/-! ## Runs and crashes -/

/-- What a run starts from: the durable bytes under each name and the partitions present. -/
structure RunObs where
  disk : List (BlobName × Option Bytes)
  parts : List String

/-- The `disk` and `part` lines from index `i` on, and the index after them. -/
partial def runObs (lines : Array Line) (i : Nat) (acc : RunObs) : Check (RunObs × Nat) :=
  match lines[i]? with
  | some ⟨_, ["disk", p, nm, obs]⟩ => do
    let o ← match parseOptBytes obs with
      | some o => pure o
      | none => .error s!"bad disk bytes {obs}"
    runObs lines (i + 1) { acc with disk := (⟨p, ← bytes nm⟩, o) :: acc.disk }
  | some ⟨_, ["part", p, "present"]⟩ => runObs lines (i + 1) { acc with parts := p :: acc.parts }
  | some ⟨_, ["part", _, "missing"]⟩ => runObs lines (i + 1) acc
  | _ => pure (acc, i)

/-- Why the crash checker rejects a disk, for the message. -/
def explainCrash (look : BlobName → Option Bytes) (d : Disk) : String :=
  let bad := d.files.filterMap fun f => match f.name with
    | some n => if (fileAfterCrash f (look n)).isNone then
        some s!"{n.partition}/{hexOf n.name}: runtime {(look n).map (short ∘ hexOf)}, model durable {short (hexOf f.durable)}, log length {f.log.length}, resizes {resizeCount f.log}"
      else none
    | none => if f.link ≠ .settled then some "an unsettled directory entry" else none
  "; ".intercalate bad

/-- Count what a crash did to one file: whether unsynced changes were present, kept or lost. -/
def crashStats (st : St) (f : File) (obs : Option Bytes) : St :=
  match obs with
  | some c =>
    if f.log.isEmpty then st
    else
      let none := crashLog (fun _ => Cut.none) f.durable f.log
      let all := applyLog f.durable f.log
      let st := st.bump "crash: unsynced log present"
      let st := st.bump "crash check: more resizes than the checker enumerates"
        (decide (maxResizes < resizeCount f.log))
      let st := st.bump "crash: kept an unsynced change" (decide (c ≠ none))
      let st := st.bump "crash: lost an unsynced change" (decide (c ≠ all))
      st.bump "crash: kept some and lost some" (decide (c ≠ none ∧ c ≠ all))
  | none => st

/--
Start run `k` from what the runtime holds. Run 0 starts on the empty disk. A later run starts
after a crash: the observed disk must be a crash state of the model's disk with the started
syncs in flight, which `diskAfterCrash_sound_inflight` guarantees when the checker accepts it.
-/
def startRun (st : St) (k : Nat) (obs : RunObs) : Check St := do
  let d := if k = 0 then Disk.empty else st.d
  let look (n : BlobName) : Option Bytes := (obs.disk.find? (·.1 = n)).bind (·.2)
  match diskAfterCrash look obs.parts d with
  | none => .error s!"disk after crash not recognised: {explainCrash look d}"
  | some d' => do
    for (n, o) in obs.disk do
      if o.isSome ∧ (d'.lookup n).isNone then
        .error s!"runtime holds {n.partition}/{hexOf n.name} after the crash, the model does not"
    let st' : St := { st with d := Disk.reboot d', slots := #[none, none, none], syncs := [],
                              done := [], checks := st.checks + obs.disk.length }
    pure <| d.files.foldl (fun st f => crashStats st f (f.name.bind look)) st'

/-- Replay the lines from index `i` on. -/
partial def replayFrom (lines : Array Line) (i : Nat) (st : St) : Check St :=
  match lines[i]? with
  | none => .error "trace has no end line"
  | some l =>
    -- A pending window holds only its own lines: the driver settles it before anything else.
    let head := l.toks.headD ""
    if !st.muts.isEmpty && !["pwrite", "presize", "read", "settle"].contains head then
      .error s!"line {l.no}: {head} while mutations of a pending window are in flight"
    else
    match l.toks with
    | ["run", k] => do
      let k ← atLine l (nat k)
      let (obs, j) ← atLine l (runObs lines (i + 1) ⟨[], []⟩)
      replayFrom lines j (← atLine l (startRun st k obs))
    | ["crash"] => replayFrom lines (i + 1) st
    | ["end"] => pure st
    | _ => do
      let vis ← match lines[i + 1]? with
        | some n => atLine n (parseVis n)
        | none => pure none
      let st ← atLine l (opStep lines i st l vis)
      let st ← match vis, lines[i + 1]? with
        | some v, some n => atLine n (checkVis st v)
        | _, _ => pure st
      let (st, j) ← durLoop lines (i + 1 + (if vis.isSome then 1 else 0)) st
      replayFrom lines j st

/-- Replay a whole trace. -/
def replay (s : String) : Check St :=
  replayFrom (parseLines s) 0 ⟨Disk.empty, #[none, none, none], [], [], [], 0, 0, []⟩

end Commonware.Differential

