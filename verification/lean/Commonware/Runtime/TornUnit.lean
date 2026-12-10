import Commonware.Runtime.CrashRun

/-!
# Torn units

A reopen trusts bytes that pass a check: a blob that ends in the CRC-32C of the bytes before
it, or a CRC slot of a page together with the bytes that slot covers. Such a unit is torn in a
crash state `d` of a world `v` when no whole crash of `v` leaves on the unit the bytes that
`d` holds there.

```text
 world v        blob b: durable c, a write W pending (no completed sync covers it)
 whole crashes  W lands entirely or not at all:  b holds c, or W over c
 crash state d  any subset of the bytes of W over c, the length anywhere in between
 TornAt v u d   the bytes of d on unit u are none of those the whole crashes leave
```

A whole crash of `v` for unit `u` (`wholeCrashes`):

- every pending write and resize lands entirely or not at all. A resize in flight counts as
  pending toward its target length (`Disk.interruptWhole`).
- every pending write without the SYNC option that lands and shares a byte with the unit covers
  all of it. So a write over part of a longer blob, or the pieces a failed write landed
  (`Disk.failedWrite`), leave a torn unit. A completed SYNC write is not pending.
- every pending resize that lands and reaches the unit (`Reaches`) comes with a landed write of
  the same blob that covers all of it: one logged after the resize, or the last write logged
  before it that shares a byte with the unit, or an older landed write that ends at or before
  the length of the resize when every later write before the resize that shares a byte with the
  unit was dropped. The blob then shows that older write whole. So a shrinking rewrite whose
  resize landed and whose write did not, which leaves the old bytes cut short, leaves a torn
  unit: an older write that covers the unit ends past the cut. A SYNC write of a 12-byte copy
  over 20 bytes, an unsynced write of the next copy dropped, a resize to 12 landed, leaves the
  12-byte copy whole (`JournalTornScope.state1_refused`). A reset to length zero leaves an
  empty blob and needs no write. A resize with no write logged before it needs one as well. The
  model logs a failed resize as a resize to the length it reached (`Disk.completeResize`), so
  such a log may be a reset that stopped part way. A completed resize counts as torn with it: 13
  bytes, a resize to 12 landed, nothing else logged (`JournalTornScope.state5_tornAt`).
- every other choice (the order of the requests in flight, the names a crash settles, the
  partitions it keeps) is as free as in any crash.

The unit is what the check reads, not the page or blob around it. A rewrite of a partial page
resubmits the durable prefix and its checksum byte for byte (`paged/mod.rs`), so a torn rewrite
leaves a page that verifies through its old slot with nothing torn under that slot.

A unit that one update writes in several pieces, each covering part of it, counts as torn even
when every piece landed, and so does a unit that one landed write updates in part: the in-place
rewrite of the version byte and the CRC of a copy leaves a copy that verifies and counts as
torn. No unit of the journal or of a store that fits one blob page is written that way. A crash
statement pinned by `TornAt` excuses these crash states too (`Proofs/JournalTornScope.lean`).

`TornAt` names one world. A statement that excuses a crash state by it must name a world that
the call in flight passes through: for every disk of crash shape and every unit some world
tears it, one with a single pending write chosen to land as that disk shows.
-/

namespace Commonware.Runtime

open Commonware

/-- A unit that a reopen checks: byte ranges `[lo, hi)` of the blob `name`, or the whole blob
(`ranges = none`). -/
structure CheckedUnit where
  name : BlobName
  ranges : Option (List (Nat × Nat))

/-- The bytes disk `d` shows under `n`. A missing blob reads empty. -/
def Disk.bytesOf (d : Disk) (n : BlobName) : Bytes :=
  match d.find n with
  | some (_, f) => f.visible
  | none => #[]

/-- The bytes disk `d` holds on unit `u`: the whole blob, or each range cut to the blob. -/
def CheckedUnit.bytes (u : CheckedUnit) (d : Disk) : List Bytes :=
  match u.ranges with
  | none => [d.bytesOf u.name]
  | some rs => rs.map fun r => (d.bytesOf u.name).extract r.1 r.2

/-- The ranges of unit `u` on disk `e`: its ranges, or the whole blob as `e` shows it. -/
def CheckedUnit.spans (u : CheckedUnit) (e : Disk) : List (Nat × Nat) :=
  match u.ranges with
  | none => [(0, (e.bytesOf u.name).size)]
  | some rs => rs

/-- A write of `n` bytes at `off` shares a byte with a nonempty range of `spans`. -/
def Overlaps (off n : Nat) (spans : List (Nat × Nat)) : Prop :=
  ∃ r ∈ spans, r.1 < r.2 ∧ off < r.2 ∧ r.1 < off + n

/-- A write of `n` bytes at `off` covers every nonempty range of `spans`. -/
def Covers (off n : Nat) (spans : List (Nat × Nat)) : Prop :=
  ∀ r ∈ spans, r.1 < r.2 → off ≤ r.1 ∧ r.2 ≤ off + n

/-- `Disk.interrupt`, except that a resize in flight is logged with its target length. The cut
of the crash then decides how far it got. -/
def Disk.interruptWhole (req : Request) (choice : Nat → Nat) (d : Disk) : Disk :=
  match req with
  | .resize id len =>
    match d.handle? id with
    | none => d
    | some f =>
      if len ≠ f.visible.size ∧ len + dataOffset ≤ fileMax then d.logMuts id [.resize len] else d
  | _ => d.interrupt req choice

/-- `Disk.interruptWhole` for a list of requests, in list order. `choices i` serves request
`i`. -/
def Disk.interruptAllWhole : List Request → (Nat → Nat → Nat) → Disk → Disk
  | [], _, d => d
  | req :: rest, choices, d =>
    Disk.interruptAllWhole rest (fun i => choices (i + 1)) (d.interruptWhole req (choices 0))

/-- Mutation `k` of the log of file `i` of disk `d`. -/
def Disk.logAt (d : Disk) (i k : Nat) : Option Mutation :=
  d.files[i]?.bind fun f => f.log[k]?

/-- A cut that keeps a mutation entirely or drops it entirely. -/
def Cut.Whole (c : Cut) : Prop := c = Cut.all ∨ c = Cut.none

/-- A resize to length `len` that lands reaches unit `u` on disk `e`: the whole blob is not
empty, or `len` ends before the end of a nonempty range of the unit. -/
def Reaches (len : Nat) (u : CheckedUnit) (e : Disk) : Prop :=
  match u.ranges with
  | none => (e.bytesOf u.name).size ≠ 0
  | some rs => ∃ r ∈ rs, r.1 < r.2 ∧ len < r.2

/-- The disks a crash at world `w` can leave when every pending write and resize lands entirely
or not at all, every landed write without the SYNC option that shares a byte with unit `u`
covers it, and every landed resize that reaches `u` comes with a landed write that covers it:
one logged after the resize, or one logged before it such that every write in between that
shares a byte with `u` was dropped, and then the cover ends at or before the length of the
resize. -/
def wholeCrashes (w : World) (u : CheckedUnit) (e : Disk) : Prop :=
  ∃ order choices cuts pick bare parts, order.Perm ((inflight w).map (·.1)) ∧
    (∀ i j, (cuts i j).Whole) ∧
    e = (Disk.interruptAllWhole order choices w.disk).crash cuts pick bare parts ∧
    (∀ i k off b, e.lookup u.name = some i →
      (Disk.interruptAllWhole order choices w.disk).logAt i k = some (.write off b false) →
      cuts i k = Cut.all → Overlaps off b.size (u.spans e) → Covers off b.size (u.spans e)) ∧
    ∀ i k len, e.lookup u.name = some i →
      (Disk.interruptAllWhole order choices w.disk).logAt i k = some (.resize len) →
      cuts i k = Cut.all → Reaches len u e →
      ∃ k' off b sy,
        (Disk.interruptAllWhole order choices w.disk).logAt i k' = some (.write off b sy) ∧
        (sy = true ∨ cuts i k' = Cut.all) ∧ Covers off b.size (u.spans e) ∧
        (k < k' ∨ ∀ k'' off' b' sy', k' < k'' → k'' < k →
          (Disk.interruptAllWhole order choices w.disk).logAt i k'' = some (.write off' b' sy') →
          Overlaps off' b'.size (u.spans e) →
          sy' = false ∧ cuts i k'' ≠ Cut.all ∧ off + b.size ≤ len)

/-- Disk `d`, a crash state of world `w`, holds on unit `u` bytes that are a partial
application of a write or resize pending in `w`: no whole crash of `w` leaves them. -/
def TornAt (w : World) (u : CheckedUnit) (d : Disk) : Prop :=
  crashStates w d ∧ ∀ e, wholeCrashes w u e → u.bytes e ≠ u.bytes d

theorem TornAt.crashStates {w : World} {u : CheckedUnit} {d : Disk} (h : TornAt w u d) :
    Runtime.crashStates w d :=
  h.1

/-- Every logged mutation of the disk has the SYNC option: every crash keeps it whole. -/
def Disk.Settled (d : Disk) : Prop := ∀ f ∈ d.files, ∀ m ∈ f.log, m.pinned = true

/-- A crash keeps a log of SYNC writes whole, whatever its cuts. -/
theorem crashLog_pinned (cuts cuts' : Nat → Cut) (c : Bytes) (log : List Mutation)
    (h : ∀ m ∈ log, m.pinned = true) : crashLog cuts c log = crashLog cuts' c log := by
  induction log generalizing cuts cuts' c with
  | nil => rfl
  | cons m rest ih =>
    rw [crashLog_cons, crashLog_cons]
    have hm := h m (List.mem_cons_self ..)
    have hc : m.crash (cuts 0) c = m.crash (cuts' 0) c := by
      cases m with
      | write off bytes synced =>
        cases synced
        · simp [Mutation.pinned] at hm
        · rfl
      | resize len => simp [Mutation.pinned] at hm
    rw [hc]
    exact ih _ _ _ fun m' hm' => h m' (List.mem_cons_of_mem _ hm')

/-- Settling the directory entry of a file keeps its log or drops it. -/
theorem File.resolve_log (keep bare : Bool) (f : File) :
    (f.resolve keep bare).log = if (f.tentative && bare) = true then [] else f.log := by
  unfold File.resolve
  by_cases h : (f.tentative && bare) = true
  · rcases hl : f.link with _ | n <;> cases keep <;> simp [h, File.bare]
  · rcases hl : f.link with _ | n <;> cases keep <;> simp [h]

theorem File.mem_log_of_resolve {keep bare : Bool} {f : File} {m : Mutation}
    (hm : m ∈ (f.resolve keep bare).log) : m ∈ f.log := by
  rw [File.resolve_log] at hm
  by_cases ht : (f.tentative && bare) = true
  · simp [ht] at hm
  · simpa [ht] using hm

/-- A crash of a file whose logged mutations all have the SYNC option does not depend on the
cuts. -/
theorem File.crash_pinned {f : File} (h : ∀ m ∈ f.log, m.pinned = true) (cuts cuts' : Nat → Cut) :
    f.crash cuts = f.crash cuts' := by
  unfold File.crash
  split
  · rw [crashLog_pinned cuts cuts' f.durable f.log h]
  · rfl

/-- A crash of a disk whose logged mutations all have the SYNC option does not depend on the
cuts. -/
theorem Disk.crash_settled {d : Disk} (h : d.Settled) (cuts cuts' : Nat → Nat → Cut)
    (pick : BlobName → Nat) (bare : BlobName → Bool) (parts : List String) :
    d.crash cuts pick bare parts = d.crash cuts' pick bare parts := by
  unfold Disk.crash
  congr 1
  apply List.ext_getElem (by simp)
  intro i h1 h2
  simp only [List.getElem_mapIdx]
  apply File.crash_pinned
  intro m hm
  exact h _ (List.getElem_mem _) m (File.mem_log_of_resolve hm)

/-- A settled disk logs only mutations with the SYNC option. -/
theorem Disk.Settled.pinned {d : Disk} (h : d.Settled) {i k : Nat} {m : Mutation}
    (hk : d.logAt i k = some m) : m.pinned = true := by
  simp only [Disk.logAt, Option.bind_eq_some_iff] at hk
  obtain ⟨f, hf, hk⟩ := hk
  exact h f (List.mem_of_getElem? hf) _ (List.mem_of_getElem? hk)

/-- A world with no request in flight and only SYNC writes logged has no torn unit: each of its
crash states is a whole crash. -/
theorem not_tornAt_settled {w : World} (hp : inflight w = []) (hs : w.disk.Settled)
    (u : CheckedUnit) (d : Disk) : ¬ TornAt w u d := by
  rintro ⟨⟨order, choices, cuts, pick, bare, parts, hperm, rfl⟩, hne⟩
  rw [hp] at hperm
  have ho : order = [] := by simpa using hperm
  subst ho
  refine hne _ ⟨[], choices, fun _ _ => Cut.all, pick, bare, parts, by simp [hp],
    fun _ _ => .inl rfl, rfl, ?_, ?_⟩ ?_
  · intro i k off b _ hk
    simpa [Mutation.pinned] using hs.pinned hk
  · intro i k len _ hk
    simpa [Mutation.pinned] using hs.pinned hk
  · show u.bytes (w.disk.crash _ pick bare parts) = u.bytes (w.disk.crash _ pick bare parts)
    rw [Disk.crash_settled hs cuts (fun _ _ => Cut.all)]

end Commonware.Runtime
