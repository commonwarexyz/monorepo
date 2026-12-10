import Commonware.Proofs.MetadataRealSyncAlways

/-!
# The worlds a commit passes through, with their shape

`MetadataRealSyncAlways.lean` proves a crash invariant in every world `sync` and `start_sync`
pass through, and sees each world through its crash states only (`CrashOf`). A statement whose
exception is read from the world itself, such as a unit that no whole crash of that world
leaves, needs the world. The theorems here prove a predicate `V` of worlds that is blind to
cells in every world the commit of an idle handle passes through, from `V` in each world of
the shape of the commit (`CommitW`), in the world where it lands, and across the closes after
an error.

```text
 world                      shape
 between two requests       the disk of w with a commit log on the target, nothing in flight
 a request in flight        the same, and one request of the commit in flight
 the commit landed          the target shows the new copy in every crash state (Landed)
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Buf (CellBlind)
open commonware_storage.metadata.storage (Inner Metadata)

variable {α : Type} {V : World → Prop}

/-! ## A request issued and awaited at once -/

/-- The world an issue returns on an idle world and the cut world of the request differ in the
oracle position only: a predicate blind to cells holds in both or in neither. -/
theorem cellBlind_issue_cutAt (hV : CellBlind V) {w v : World} (hi : w.pending = [])
    {r : Request} {t : Nat} (hx : w.exec (.issue r) = .next t v)
    (hr : r.instant = false := by rfl) : V v ↔ V (w.cutAt r) := by
  rw [World.exec_issue_idle hi r hr] at hx
  cases hx
  constructor
  · exact hV _ _ rfl (by simp [World.cutAt, hi]) rfl rfl rfl rfl
  · exact hV _ _ rfl (by simp [World.cutAt, hi]) rfl rfl rfl rfl

/-- The worlds of a request issued and awaited at once on an idle world, then `f` on its reply:
the start, the cut world of the request, and the worlds of `f` from the world the reply arrives
in, when the process does not die at the wait. -/
theorem always_issue_wait_bindV (hV : CellBlind V) {w : World} (hi : w.pending = [])
    (hf : w.Fresh) (r : Request) (f : Reply → M α) (hr : r.instant = false := by rfl) :
    (do let t ← M.issue r; let reply ← M.wait t; f reply).Always V w ↔
      V w ∧ V (w.cutAt r) ∧
        (w.tape w.pos ≠ 1 → (f (w.completion r).1).Always V (w.after r)) := by
  obtain ⟨v, h1, h2⟩ := World.exec_issue_then_wait hi hf r hr
  have hv := cellBlind_issue_cutAt hV hi h1 hr
  have hres : ∀ a w1, (M.lift (.op (.issue r) .ret) : M Nat).result w = .ok a w1 →
      a = w.next ∧ w1 = v := by
    intro a w1 h
    rw [M.result_op_ok, h1] at h
    simp only [Exec.next.injEq] at h
    exact ⟨h.1.symm, h.2.symm⟩
  have hres' : (M.lift (.op (.issue r) .ret) : M Nat).result w = .ok w.next v := by
    rw [M.result_op_ok, h1]
  have hwait : ∀ x w2, (M.lift (.op (.wait w.next) .ret) : M Reply).result v = .ok x w2 →
      w.tape w.pos ≠ 1 ∧ x = (w.completion r).1 ∧ w2 = w.after r := by
    intro x w2 h
    rw [M.result_op_ok, h2] at h
    by_cases ht : w.tape w.pos = 1
    · simp only [ht, ite_true] at h; exact nomatch h
    · simp only [ht, ite_false, Exec.next.injEq] at h
      exact ⟨ht, h.1.symm, h.2.symm⟩
  rw [M.always_bind]
  change ((M.lift (.op (.issue r) .ret) : M Nat).Always V w ∧
      ∀ a w1, (M.lift (.op (.issue r) .ret) : M Nat).result w = .ok a w1 →
        (M.wait a >>= f).Always V w1) ↔ _
  rw [M.always_op, h1]
  constructor
  · rintro ⟨⟨h0, hc⟩, hk⟩
    have hk' := hk _ _ hres'
    rw [M.always_bind] at hk'
    obtain ⟨-, hcont⟩ := hk'
    refine ⟨h0, hv.mp hc, fun ht => hcont _ _ ?_⟩
    change (M.lift (.op (.wait w.next) .ret) : M Reply).result _ = _
    rw [M.result_op_ok, h2]
    simp [ht]
  · rintro ⟨h0, hc, hk⟩
    refine ⟨⟨h0, hv.mpr hc⟩, fun a w1 ha => ?_⟩
    obtain ⟨rfl, rfl⟩ := hres a w1 ha
    rw [M.always_bind]
    refine ⟨?_, fun x w2 hx => ?_⟩
    · change (M.lift (.op (.wait w.next) .ret) : M Reply).Always V _
      rw [M.always_op, h2]
      refine ⟨hv.mpr hc, ?_⟩
      by_cases ht : w.tape w.pos = 1
      · simp only [ht, ite_true]; exact hc
      · simp only [ht, ite_false]; exact (hk ht).start
    · obtain ⟨ht, rfl, rfl⟩ := hwait x w2 hx
      exact hk ht

/-- Code without effects visits the worlds of its start only, as far as `V` sees. -/
theorem always_within_iff {β : Type} {m : M β} (hm : m.Within Buf.BufEff) (hV : CellBlind V)
    {w : World} : m.Always V w ↔ V w :=
  ⟨M.Always.start, fun h => Buf.always_of_within hm hV h⟩

/-- A request with a unit reply, issued and awaited at once on an idle world, then a pure
function of the reply: the start, the cut world, and the world the reply arrives in. -/
theorem always_unitFut_V {β : Type} (hV : CellBlind V) {w : World} (hi : w.pending = [])
    (hf : w.Fresh) (r : Request) (k : Res Unit → β) (hr : r.instant = false := by rfl) :
    (do let x ← awaitUnit (← M.issue r); pure (k x)).Always V w ↔
      V w ∧ V (w.cutAt r) ∧ (w.tape w.pos ≠ 1 → V (w.after r)) := by
  simp only [awaitUnit, awaitReply, bind_assoc]
  rw [always_issue_wait_bindV hV hi hf r _ hr]
  refine and_congr Iff.rfl (and_congr Iff.rfl (imp_congr_right fun _ => always_within_iff ?_ hV))
  refine M.Within.bind (M.within_ite _ M.within_unreachable (M.within_pure _)) fun y => ?_
  refine M.Within.bind ?_ fun _ => M.within_pure _
  cases y <;> first | exact M.within_pure _ | exact M.within_unreachable

/-- `writeFut` on an idle world: the start, the cut world of the write, and the world the reply
arrives in. -/
theorem always_writeFut_V (hV : CellBlind V) {w : World} (hi : w.pending = []) (hf : w.Fresh)
    (b : Blob) (off : U64) (bytes : Array U8) (sync : Bool) :
    (writeFut b off bytes sync).Always V w ↔
      V w ∧ V (w.cutAt (.write b.id off.toNat bytes sync)) ∧
        (w.tape w.pos ≠ 1 → V (w.after (.write b.id off.toNat bytes sync))) :=
  always_unitFut_V hV hi hf _ (resOf id)

/-- `resizeFut` on an idle world: the start, the cut world of the resize, and the world the
reply arrives in. -/
theorem always_resizeFut_V (hV : CellBlind V) {w : World} (hi : w.pending = []) (hf : w.Fresh)
    (b : Blob) (len : U64) :
    (resizeFut b len).Always V w ↔
      V w ∧ V (w.cutAt (.resize b.id len.toNat)) ∧
        (w.tape w.pos ≠ 1 → V (w.after (.resize b.id len.toNat))) :=
  always_unitFut_V hV hi hf _ (resOf id)

/-- `syncFut` on an idle world: the start, the cut world of the sync, and the world the reply
arrives in. -/
theorem always_syncFut_V (hV : CellBlind V) {w : World} (hi : w.pending = []) (hf : w.Fresh)
    (b : Blob) :
    (syncFut b).Always V w ↔
      V w ∧ V (w.cutAt (.sync b.id)) ∧ (w.tape w.pos ≠ 1 → V (w.after (.sync b.id))) :=
  always_unitFut_V hV hi hf _ (resOf id)

/-- `startSyncFut` on an idle world: the start and the world right after the issue of the
sync, which stays in flight. -/
theorem always_startSyncFut_V (hV : CellBlind V) {w : World} (hi : w.pending = []) (b : Blob) :
    (startSyncFut b).Always V w ↔ V w ∧ V (w.cutAt (.sync b.id)) := by
  have hx := World.exec_issue_idle hi (.sync b.id) rfl
  have hv := cellBlind_issue_cutAt hV hi hx rfl
  simp only [startSyncFut, Blob.start_sync, Blob.startSyncTicket, bind_assoc, pure_bind]
  rw [M.always_bind]
  change ((M.lift (.op (.issue (.sync b.id)) .ret) : M Nat).Always V w ∧ _) ↔ _
  rw [M.always_op, hx]
  constructor
  · rintro ⟨⟨h0, h1⟩, -⟩
    exact ⟨h0, hv.mp h1⟩
  · rintro ⟨h0, h1⟩
    refine ⟨⟨h0, hv.mpr h1⟩, fun a w1 ha => ?_⟩
    have ha' : (M.lift (.op (.issue (.sync b.id)) .ret) : M Nat).result w = .ok a w1 := ha
    rw [M.result_op_ok, hx, Exec.next.injEq] at ha'
    obtain ⟨rfl, rfl⟩ := ha'
    exact M.always_pure.mpr (hv.mpr h1)

/-- A close: the start and the world its issue returns. -/
theorem always_close_V {b : Blob} {w : World} (hs : V w)
    (hc : ∀ t w', w.exec (.issue (.close b.id)) = .next t w' → V w') : b.close.Always V w := by
  have hm : b.close = (do let _ ← M.issue (.close b.id); pure ()) := by simp only [Blob.close]
  rw [hm, M.always_bind]
  refine ⟨?_, fun a w1 h1 => M.always_pure.mpr ?_⟩
  · change (M.lift (.op (.issue (.close b.id)) .ret) : M Nat).Always V w
    rw [M.always_op]
    refine ⟨hs, ?_⟩
    cases hx : w.exec (.issue (.close b.id)) with
    | next t w' => exact hc t w' hx
    | crash w' => rw [exec_issue_eq] at hx; exact nomatch hx
    | hang => trivial
  · have h1' : (M.lift (.op (.issue (.close b.id)) .ret) : M Nat).result w = .ok a w1 := h1
    rw [M.result_op_ok] at h1'
    exact hc a w1 h1'

/-! ## The shape of the worlds of a commit -/

variable {s : Store} {w v : World}

/-- A log the commit of `s` from `w` leaves on the target blob between two of its requests:
nothing, the write of the new copy (with the SYNC option over a copy that is not longer only),
the bytes a failed write landed, or the write without the SYNC option and a resize that went at
least as far as the length of the new copy. -/
def CommitLog (s : Store) (w : World) (ms : List Mutation) : Prop :=
  ms = [] ∨
    (∃ sync, ms = [.write 0 (newBytes s._0) sync] ∧
      (sync = true → (oldBytes w s._0).size ≤ (newBytes s._0).size)) ∨
    (∃ m t, ms = failedWrite (oldBytes w s._0) 0 (newBytes s._0) m t) ∨
    ∃ q, ms = [.write 0 (newBytes s._0) false, .resize q] ∧
      min (applyLog (oldBytes w s._0) [.write 0 (newBytes s._0) false]).size
        (newBytes s._0).size ≤ q

/-- A request the commit of `s` issues after the log `ms`: the write of the new copy on an empty
log, the resize to the length of the new copy after its write without the SYNC option, or a
sync. -/
def CommitReq (s : Store) (ms : List Mutation) (r : Request) : Prop :=
  (ms = [] ∧ ∃ sync, r = .write (tid s._0) 0 (newBytes s._0) sync) ∨
    (ms = [.write 0 (newBytes s._0) false] ∧ r = .resize (tid s._0) (newBytes s._0).size) ∨
    r = .sync (tid s._0)

/-- World `v` has the shape of the commit of `s` from `w`: its disk is the disk of `w` with a
commit log on the target blob, and no request or one request of the commit is in flight. -/
def CommitW (s : Store) (w v : World) : Prop :=
  ∃ ms, CommitLog s w ms ∧ v.disk = w.disk.logMuts (tid s._0) ms ∧
    (inflight v = [] ∨ ∃ r, inflight v = [(r, v.disk.mark r)] ∧ CommitReq s ms r)

theorem CommitW.of_commit {ms : List Mutation} (hc : Commit s w v ms) (hm : CommitLog s w ms) :
    CommitW s w v :=
  ⟨ms, hm, hc.disk, .inl (by simp [inflight, hc.idle])⟩

theorem CommitW.cut {ms : List Mutation} (hc : Commit s w v ms) (hm : CommitLog s w ms)
    {r : Request} (hr : CommitReq s ms r) : CommitW s w (v.cutAt r) :=
  ⟨ms, hm, hc.disk, .inr ⟨r, by simp [inflight, World.cutAt, hc.idle], hr⟩⟩

/-- What a request of a commit leaves when it returns: a world of the shape of the commit, and
after Ok the commit with the log `ok`. -/
abbrev shapePost (s : Store) (w : World) (ok : List Mutation) : Post (RRes Unit) where
  ok r v := CommitW s w v ∧ match r with
    | .Ok _ => Commit s w v ok
    | .Err _ => True
  panic := True
  crash _ := True
  div := True

/-! ## The requests of a plan -/

section ops

variable (hl : LiveIdle s w) (hV : CellBlind V) (hW : ∀ v, CommitW s w v → V v)
include hl hV hW

/-- The write of the new copy from a world of the commit with an empty log. -/
theorem write_alwaysW (hc : Commit s w v []) (sync : Bool)
    (hsz : sync = true → (oldBytes w s._0).size ≤ (newBytes s._0).size) :
    (writeFut (copy s._0 (tgt s._0)).blob 0 (newBytes s._0) sync).Always V v ∧
      wp (writeFut (copy s._0 (tgt s._0)).blob 0 (newBytes s._0) sync)
        (shapePost s w [.write 0 (newBytes s._0) sync]) v := by
  have hwp : wp (writeFut (copy s._0 (tgt s._0)).blob 0 (newBytes s._0) sync)
      (shapePost s w [.write 0 (newBytes s._0) sync]) v := by
    refine hc.write hl _ (newBytes_ne _) sync _ (fun _ _ => trivial) ?_ ?_
    · intro e v' l hc' hl'
      refine ⟨.of_commit hc' ?_, trivial⟩
      rcases hl' with rfl | ⟨m, t, rfl⟩
      · exact .inl rfl
      · exact .inr (.inr (.inl ⟨m, t, by simp [applyLog]⟩))
    · intro v' hc'
      exact ⟨.of_commit hc' (.inr (.inl ⟨sync, by simp, hsz⟩)), by simpa using hc'⟩
  refine ⟨?_, hwp⟩
  obtain ⟨f, n, hf, hn, hvis, hh⟩ := hc.target hl
  have hh' : v.disk.handle? (copy s._0 (tgt s._0)).blob.id ≠ none := by
    rw [hh]; exact fun h => nomatch h
  rw [always_writeFut_V hV hc.idle hc.fresh]
  refine ⟨hW _ (.of_commit hc (.inl rfl)),
    hW _ (.cut hc (.inl rfl) (.inl ⟨rfl, sync, by simp⟩)), fun ht => ?_⟩
  rw [wp_writeFut hc.idle hc.fresh hh'] at hwp
  simp only [ht, ite_false] at hwp
  obtain ⟨r, hr⟩ := complete_write_shape v.disk (copy s._0 (tgt s._0)).blob.id
    (0 : U64).toNat (newBytes s._0) sync
    (v.disk.mark (.write (copy s._0 (tgt s._0)).blob.id (0 : U64).toNat (newBytes s._0) sync))
    (World.fateOf (v.tape v.pos)) [] fun j => v.tape (v.pos + 1 + j)
  exact hW _ (hwp r hr).1

/-- The resize to the length of the new copy after its write. -/
theorem resize_alwaysW (hc : Commit s w v [.write 0 (newBytes s._0) false])
    (hlen : (newBytes s._0).size.toUInt64.toNat = (newBytes s._0).size) :
    (resizeFut (copy s._0 (tgt s._0)).blob (newBytes s._0).size.toUInt64).Always V v ∧
      wp (resizeFut (copy s._0 (tgt s._0)).blob (newBytes s._0).size.toUInt64)
        (shapePost s w [.write 0 (newBytes s._0) false, .resize (newBytes s._0).size]) v := by
  have hlog : CommitLog s w [.write 0 (newBytes s._0) false] :=
    .inr (.inl ⟨false, rfl, fun h => nomatch h⟩)
  have hwp : wp (resizeFut (copy s._0 (tgt s._0)).blob (newBytes s._0).size.toUInt64)
      (shapePost s w [.write 0 (newBytes s._0) false, .resize (newBytes s._0).size]) v := by
    refine hc.resize hl _ _ (fun _ _ => trivial) ?_ ?_
    · intro e v' l hc' hl'
      refine ⟨.of_commit hc' ?_, trivial⟩
      rcases hl' with rfl | ⟨q, rfl, h1, -⟩
      · exact hlog
      · rw [hlen] at h1
        exact .inr (.inr (.inr ⟨q, rfl, h1⟩))
    · intro v' hc'
      rw [hlen] at hc'
      exact ⟨.of_commit hc' (.inr (.inr (.inr ⟨_, rfl, Nat.min_le_right _ _⟩))), hc'⟩
  refine ⟨?_, hwp⟩
  obtain ⟨f, n, hf, hn, hvis, hh⟩ := hc.target hl
  have hh' : v.disk.handle? (copy s._0 (tgt s._0)).blob.id ≠ none := by
    rw [hh]; exact fun h => nomatch h
  rw [always_resizeFut_V hV hc.idle hc.fresh]
  refine ⟨hW _ (.of_commit hc hlog),
    hW _ (.cut hc hlog (.inr (.inl ⟨rfl, by rw [hlen]⟩))), fun ht => ?_⟩
  rw [wp_resizeFut hc.idle hc.fresh hh'] at hwp
  simp only [ht, ite_false] at hwp
  obtain ⟨r, hr⟩ := complete_resize_shape v.disk (copy s._0 (tgt s._0)).blob.id
    (newBytes s._0).size.toUInt64.toNat
    (v.disk.mark (.resize (copy s._0 (tgt s._0)).blob.id (newBytes s._0).size.toUInt64.toNat))
    (World.fateOf (v.tape v.pos)) [] fun j => v.tape (v.pos + 1 + j)
  exact hW _ (hwp r hr).1

/-- The sync of the target blob after a commit log. -/
theorem sync_alwaysW {ms : List Mutation} (hc : Commit s w v ms) (hm : CommitLog s w ms)
    (hL : ∀ v', Landed s w v' (applyLog (oldBytes w s._0) ms) → V v') :
    (syncFut (copy s._0 (tgt s._0)).blob).Always V v := by
  have hwp : wp (syncFut (copy s._0 (tgt s._0)).blob)
      { ok := fun _ v' => V v', panic := True, crash := fun _ => True, div := True } v :=
    hc.sync hl _ (fun _ _ => trivial) (fun _ v' hc' => hW _ (.of_commit hc' hm)) hL
  obtain ⟨f, n, hf, hn, hvis, hh⟩ := hc.target hl
  have hh' : v.disk.handle? (copy s._0 (tgt s._0)).blob.id ≠ none := by
    rw [hh]; exact fun h => nomatch h
  rw [always_syncFut_V hV hc.idle hc.fresh]
  refine ⟨hW _ (.of_commit hc hm), hW _ (.cut hc hm (.inr (.inr rfl))), fun ht => ?_⟩
  rw [wp_syncFut hc.idle hc.fresh hh'] at hwp
  simp only [ht, ite_false] at hwp
  obtain ⟨r, hr⟩ := complete_sync_shape v.disk (copy s._0 (tgt s._0)).blob.id
    (v.disk.mark (.sync (copy s._0 (tgt s._0)).blob.id))
    (World.fateOf (v.tape v.pos)) [] fun j => v.tape (v.pos + 1 + j)
  exact hwp r hr

/-- `Plan.whole` from a world of the commit with an empty log: every world of the write and of
the sync after it has the shape of the commit. -/
theorem wholeOps_alwaysW (hc : Commit s w v []) (pipelined : Bool)
    (hsz : (oldBytes w s._0).size ≤ (newBytes s._0).size) :
    (wholeOps (copy s._0 (tgt s._0)).blob (newBytes s._0) pipelined).Always V v := by
  obtain ⟨hw, hwp⟩ := write_alwaysW hl hV hW hc (!pipelined) fun _ => hsz
  unfold wholeOps
  refine M.always_bind.mpr ⟨hw, fun r w1 hr => ?_⟩
  have h1 := hw.result_ok hr
  have hq := wp_ok_of_result hwp hr
  cases r with
  | Err e => exact M.always_pure.mpr h1
  | Ok _ =>
    unfold syncOps
    cases pipelined with
    | false => exact M.always_pure.mpr h1
    | true =>
      have hc1 : Commit s w w1 [.write 0 (newBytes s._0) false] := hq.2
      exact M.always_bind_pure.mpr ((always_startSyncFut_V hV hc1.idle _).mpr
        ⟨h1, hW _ (.cut hc1 (.inr (.inl ⟨false, rfl, fun h => nomatch h⟩))
          (.inr (.inr rfl)))⟩)

/-- `Plan.shrink` from a world of the commit with an empty log: every world of the write, the
resize and the sync after them has the shape of the commit, or is the world where it landed. -/
theorem shrinkOps_alwaysW (hc : Commit s w v []) (pipelined : Bool)
    (hlt : (newBytes s._0).size < (oldBytes w s._0).size)
    (hL : ∀ v', Landed s w v' (newBytes s._0) → V v') :
    (shrinkOps (copy s._0 (tgt s._0)).blob (newBytes s._0) pipelined).Always V v := by
  have hlen : (newBytes s._0).size.toUInt64.toNat = (newBytes s._0).size := by
    have := hl.valid.old_size_lt
    simp only [Nat.toUInt64_eq, UInt64.toNat_ofNat']
    omega
  obtain ⟨hw, hwp⟩ := write_alwaysW hl hV hW hc false fun h => nomatch h
  unfold shrinkOps
  refine M.always_bind.mpr ⟨hw, fun r w1 hr => ?_⟩
  have h1 := hw.result_ok hr
  have hq := wp_ok_of_result hwp hr
  cases r with
  | Err e => exact M.always_pure.mpr h1
  | Ok _ =>
    have hc1 : Commit s w w1 [.write 0 (newBytes s._0) false] := hq.2
    obtain ⟨hr2, hrwp⟩ := resize_alwaysW hl hV hW hc1 hlen
    refine M.always_bind.mpr ⟨hr2, fun r w2 hr' => ?_⟩
    have h2 := hr2.result_ok hr'
    have hq2 := wp_ok_of_result hrwp hr'
    cases r with
    | Err e => exact M.always_pure.mpr h2
    | Ok _ =>
      have hc2 : Commit s w w2 [.write 0 (newBytes s._0) false, .resize (newBytes s._0).size] :=
        hq2.2
      have hlog2 : CommitLog s w
          [.write 0 (newBytes s._0) false, .resize (newBytes s._0).size] :=
        .inr (.inr (.inr ⟨_, rfl, Nat.min_le_right _ _⟩))
      cases pipelined with
      | true =>
        unfold syncOps
        exact M.always_bind_pure.mpr ((always_startSyncFut_V hV hc2.idle _).mpr
          ⟨h2, hW _ (.cut hc2 hlog2 (.inr (.inr rfl)))⟩)
      | false =>
        have hb : applyLog (oldBytes w s._0)
            [.write 0 (newBytes s._0) false, .resize (newBytes s._0).size] = newBytes s._0 :=
          applyResize_applyWrite _ _
        have hs3 := sync_alwaysW hl hV hW hc2 hlog2 fun v' hd => hL v' (hb ▸ hd)
        simp only [Bool.false_eq_true, ite_false]
        refine M.always_bind.mpr ⟨hs3, fun r w3 hr3 => ?_⟩
        have h3 := hs3.result_ok hr3
        cases r <;> exact M.always_pure.mpr h3

end ops

/-! ## What follows the commit -/

section after

variable (hV : CellBlind V)
  (hC : ∀ (v : World) t v' (id : Nat), v.exec (.issue (.close id)) = .next t v' → V v → V v')
include hV hC

/-- The drop of a wrapper whose buffer is valid: one close and the release of its buffer. -/
theorem drop_wrap_alwaysW (x : Wrap) {w : World} {hs : List Buf.Handle}
    (hb : Buf.Bufs w (.mut x.data :: hs)) (hsafe : V w) :
    (core.mem.drop_glue x).Always V w := by
  rw [drop_glue_wrapper]
  have hc := always_close_V (b := x.blob) hsafe fun t w' hx => hC _ _ _ _ hx hsafe
  refine M.always_bind.mpr ⟨hc, fun _ w1 hr => ?_⟩
  obtain ⟨hb1, -⟩ := Buf.frame hb (Buf.keeps_of_cells (close_result_cells x.blob hr))
  exact M.always_erase.mpr ((Buf.drop_mut_always x.data hb1).mono fun _ hst =>
    Buf.staysStable_of_cellBlind hV _ _ hst (hc.result_ok hr))

/-- Dropping wrappers whose buffers are valid: closes only. -/
theorem dropWraps_alwaysW (l : List Wrap) {w : World}
    (hb : Buf.Bufs w (dataOf l)) (hs : V w) : (dropWraps l).Always V w := by
  refine Commonware.Std.always_dropSlice_of_noPanic ?_
    (dropAll_wraps_ne_panic l (hs := []) (by rw [List.append_nil]; exact hb))
  induction l generalizing w with
  | nil => exact M.always_pure.mpr hs
  | cons wr rest ih =>
    have hb0 : Buf.Bufs w (.mut wr.data :: dataOf rest) := hb
    have h := drop_wrap_alwaysW hV hC wr hb0 hs
    exact M.always_bind.mpr ⟨h, fun _ w1 hr =>
      ih (wp_ok_of_result (wp_drop_wrap_bufs wr hb0) hr) (h.result_ok hr)⟩

/-- The drop of a store with two copies whose buffers are valid, then a return. -/
theorem drop_err_alwaysW {β : Type} (s : Store) (x : β) {w : World}
    (h2 : s._0.state.blobs.size = 2) (hb : Buf.Bufs w (bufsOf s._0 ++ [])) (hs : V w) :
    (core.mem.drop_glue s >>= fun _ => pure x).Always V w := by
  rw [drop_glue_store_wraps]
  have hb' : Buf.Bufs w (dataOf s._0.state.blobs.toList) := by
    rw [dataOf_blobs h2]
    simpa only [List.append_nil] using hb
  have h2' := M.always_erase.mpr (dropWraps_alwaysW hV hC s._0.state.blobs.toList hb' hs)
  exact M.always_bind.mpr ⟨h2', fun _ w2 hr2 => M.always_pure.mpr (h2'.result_ok hr2)⟩

/-- `afterCommit` of a store with two copies whose buffers are valid issues closes only. -/
theorem afterCommit_alwaysW (x : RRes SyncHandle × InnerS) {w : World}
    (h2 : x.2.state.blobs.size = 2) (hb : Buf.Bufs w (bufsOf x.2 ++ [])) (hs : V w) :
    (afterCommit x).Always V w := by
  unfold afterCommit
  split
  · exact M.always_pure.mpr hs
  · exact drop_err_alwaysW hV hC _ _ h2 hb hs

/-- `afterStart` issues closes only. -/
theorem afterStart_alwaysW (x : RRes SyncHandle × InnerS) {w : World}
    (h2 : x.2.state.blobs.size = 2) (hb : Buf.Bufs w (bufsOf x.2 ++ [])) (hs : V w) :
    (afterStart x).Always V w := by
  unfold afterStart
  split
  · exact M.always_pure.mpr hs
  · exact drop_err_alwaysW hV hC _ _ h2 hb hs

end after

/-! ## After an error nothing is in flight -/

/-- The post of a plan that asks, after an error, for nothing in flight. -/
abbrev errIdleW {α : Type} : Post (RRes α) where
  ok r v := match r with
    | .Err _ => v.pending = []
    | .Ok _ => True
  panic := True
  crash _ := True
  div := True

/-- `Plan.whole` returns an error only in a world where nothing is in flight. -/
theorem wholeOps_errIdle (hl : LiveIdle s w) (hc : Commit s w v []) (pipelined : Bool) :
    wp (wholeOps (copy s._0 (tgt s._0)).blob (newBytes s._0) pipelined) errIdleW v := by
  unfold wholeOps
  rw [wp_bind]
  refine hc.write hl _ (newBytes_ne _) _ _ (fun _ _ => trivial) ?_ ?_
  · intro e v' l hc' _
    simp only [Post.bind_ok, wp_pure]
    exact hc'.idle
  · intro v' hc'
    simp only [Post.bind_ok]
    unfold syncOps
    cases pipelined with
    | false => simp only [Bool.false_eq_true, ite_false, wp_pure]
    | true =>
      simp only [ite_true]
      rw [wp_bind, wp_startSyncFut_idle hc'.idle]
      simp only [Post.bind_ok, wp_pure]

/-- `Plan.shrink` returns an error only in a world where nothing is in flight. -/
theorem shrinkOps_errIdle (hl : LiveIdle s w) (hc : Commit s w v []) (pipelined : Bool) :
    wp (shrinkOps (copy s._0 (tgt s._0)).blob (newBytes s._0) pipelined) errIdleW v := by
  unfold shrinkOps
  rw [wp_bind]
  refine hc.write hl _ (newBytes_ne _) false _ (fun _ _ => trivial) ?_ ?_
  · intro e v' l hc' _
    simp only [Post.bind_ok, wp_pure]
    exact hc'.idle
  · intro v1 hc1
    simp only [Post.bind_ok]
    rw [wp_bind]
    refine hc1.resize hl _ _ (fun _ _ => trivial) ?_ ?_
    · intro e v' l hc' _
      simp only [Post.bind_ok, wp_pure]
      exact hc'.idle
    · intro v2 hc2
      simp only [Post.bind_ok]
      cases pipelined with
      | true =>
        simp only [ite_true]
        unfold syncOps
        simp only [ite_true]
        rw [wp_bind, wp_startSyncFut_idle hc2.idle]
        simp only [Post.bind_ok, wp_pure]
      | false =>
        simp only [Bool.false_eq_true, ite_false]
        rw [wp_bind]
        refine hc2.sync hl _ (fun _ _ => trivial) ?_ ?_
        · intro e v' hc'
          simp only [Post.bind_ok, wp_pure]
          exact hc'.idle
        · intro v' _
          simp only [Post.bind_ok, wp_pure]

/-- A predicate that a close in an idle world keeps, together with idleness: what the drop of
a store after an error needs. -/
theorem idleClose {V : World → Prop}
    (hC : ∀ (v : World) t v' (id : Nat), v.pending = [] →
      v.exec (.issue (.close id)) = .next t v' → V v → V v') :
    ∀ (v : World) t v' (id : Nat), v.exec (.issue (.close id)) = .next t v' →
      (V v ∧ v.pending = []) → (V v' ∧ v'.pending = []) := by
  intro v t v' id hx ⟨hv, hi⟩
  refine ⟨hC v t v' id hi hx hv, ?_⟩
  rw [World.exec_close_idle hi id] at hx
  cases hx
  exact hi

theorem cellBlind_idle {V : World → Prop} (hV : CellBlind V) :
    CellBlind (fun v => V v ∧ v.pending = []) :=
  fun _ _ hd hp hdo hn ht htr h => ⟨hV _ _ hd hp hdo hn ht htr h.1, hp ▸ h.2⟩

/-! ## `sync` and `start_sync` -/

/--
`sync` on an idle handle keeps `V` in every world it passes through, when `V` is blind to
cells, a close in an idle world keeps it, and it holds in every world of the shape of the commit
and in every world where the commit landed. `Q` is any post that accepts the ends of the
commit.
-/
theorem sync_idle_vW
    {Q : Post (core.result.Result Store MError)} (s : Store) (w : World)
    (hl : LiveIdle s w) (hroom : 0 < (absOf s).headroom) (hs : Small s._0)
    (hQ : SyncEnds s w Q) (hV : CellBlind V)
    (hC : ∀ (v : World) t v' (id : Nat), v.pending = [] →
      v.exec (.issue (.close id)) = .next t v' → V v → V v')
    (hW : ∀ v, CommitW s w v → V v) (hL : ∀ v, Landed s w v (newBytes s._0) → V v) :
    wpv V (Metadata.sync.closure_0 s) Q w := by
  have hsafe : V w := hW w (.of_commit (Commit.start hl) (.inl rfl))
  refine sync_reduce_v s hl.quiet w _ Q ?_
  refine writeRuleV _ s._0 false w _ hl.valid hl.shows hs hl.quiet ?_
    (fun _ _ => Buf.staysStable_of_cellBlind hV) hsafe ?_
  · simp only [absOf] at hroom
    omega
  · have lift : ∀ r w', (opsPostOf s w Q).ok r w' → errIdleW.ok r w' → V w' →
        (commitPost [] w s._0 (Q.bindV V afterCommit)).ok r w' := by
      intro r w' h hi hv
      cases r with
      | Ok sy =>
        rintro s' w'' ⟨hs', hst⟩ hc hb hk hu ho hfo
        refine ⟨h s' w'' ⟨hs', hst⟩ hc hb hk hu ho hfo, ?_⟩
        simp only [afterCommit]
        exact M.always_pure.mpr (Buf.staysStable_of_cellBlind hV _ _ hst hv)
      | Err e =>
        rintro s' w'' ⟨hs', hst⟩ hc hb hk hu ho hfo
        refine ⟨h s' w'' ⟨hs', hst⟩ hc hb hk hu ho hfo, ?_⟩
        have hi' : w''.pending = [] := hst.2.1.trans hi
        exact (afterCommit_alwaysW (cellBlind_idle hV) (idleClose hC) _ (hc.two hl.valid.two) hb
          ⟨Buf.staysStable_of_cellBlind hV _ _ hst hv, hi'⟩).mono fun _ h => h.1
    cases hp : planOf s._0 with
    | skip =>
      simp only [Post.bindV_ok, afterSync_ready, afterCommit, wpv_pure]
      exact ⟨hQ.skip hp, hsafe⟩
    | whole bytes =>
      obtain ⟨rfl, hsz⟩ := hl.valid.plan_whole hl.shows hp
      refine ⟨fun w1 hst => hQ.crash_stays hl hst, fun w1 ha _ => ?_⟩
      have hc := Commit.of_aside hl ha
      exact wpv_commitPost_bindV (wholeOps_noSync _ _ _) (wpv_mono_v
        ⟨Buf.wp_and (whole_ops_of hl hQ hsz hc) (wholeOps_errIdle hl hc false),
          wholeOps_alwaysW hl hV hW hc false hsz⟩
        (fun r w' h hv => lift r w' h.1 h.2 hv) (fun h => h.1) (fun _ h => h.1) (fun h => h.1))
        afterSync_ready afterSync_err
    | shrink bytes =>
      obtain ⟨rfl, hlt⟩ := hl.shows.plan_shrink hp
      refine ⟨fun w1 hst => hQ.crash_stays hl hst, fun w1 ha _ => ?_⟩
      have hc := Commit.of_aside hl ha
      exact wpv_commitPost_bindV (shrinkOps_noSync _ _ _) (wpv_mono_v
        ⟨Buf.wp_and (shrink_ops_of hl hQ hlt hc) (shrinkOps_errIdle hl hc false),
          shrinkOps_alwaysW hl hV hW hc false hlt hL⟩
        (fun r w' h hv => lift r w' h.1 h.2 hv) (fun h => h.1) (fun _ h => h.1) (fun h => h.1))
        afterSync_ready afterSync_err

/-- A post that accepts every outcome. -/
abbrev anyPostW (α : Type) : Post α where
  ok _ _ := True
  panic := True
  crash _ := True
  div := True

/-- `start_sync` on an idle handle keeps `V` in every world it passes through. The premises are
those of `sync_idle_vW`. -/
theorem start_idle_alwaysW
    (s : Store) (w : World) (hl : LiveIdle s w)
    (hroom : 0 < (absOf s).headroom) (hs : Small s._0) (hV : CellBlind V)
    (hC : ∀ (v : World) t v' (id : Nat), v.pending = [] →
      v.exec (.issue (.close id)) = .next t v' → V v → V v')
    (hW : ∀ v, CommitW s w v → V v) (hL : ∀ v, Landed s w v (newBytes s._0) → V v) :
    (Metadata.start_sync.closure_0 s).Always V w := by
  have hsafe : V w := hW w (.of_commit (Commit.start hl) (.inl rfl))
  refine (start_reduce_v s hl.quiet w _ (anyPostW _) ?_).always
  refine writeRuleV _ s._0 true w _ hl.valid hl.shows hs hl.quiet ?_
    (fun _ _ => Buf.staysStable_of_cellBlind hV) hsafe ?_
  · simp only [absOf] at hroom
    omega
  · have lift : ∀ r w', (startOpsPost s w).ok r w' → errIdleW.ok r w' → V w' →
        (commitPost [] w s._0 ((anyPostW _).bindV V afterStart)).ok r w' := by
      intro r w' h hi hv
      cases r with
      | Ok sy =>
        rintro s' w'' ⟨hs', hst⟩ hc hb hk hu ho hfo
        refine ⟨wp_mono (h s' w'' ⟨hs', hst⟩ hc hb hk hu ho hfo) (fun _ _ _ => trivial)
          (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial), ?_⟩
        simp only [afterStart]
        exact M.always_pure.mpr (Buf.staysStable_of_cellBlind hV _ _ hst hv)
      | Err e =>
        rintro s' w'' ⟨hs', hst⟩ hc hb hk hu ho hfo
        refine ⟨wp_mono (h s' w'' ⟨hs', hst⟩ hc hb hk hu ho hfo) (fun _ _ _ => trivial)
          (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial), ?_⟩
        have hi' : w''.pending = [] := hst.2.1.trans hi
        exact (afterStart_alwaysW (cellBlind_idle hV) (idleClose hC) _ (hc.two hl.valid.two) hb
          ⟨Buf.staysStable_of_cellBlind hV _ _ hst hv, hi'⟩).mono fun _ h => h.1
    cases hp : planOf s._0 with
    | skip =>
      simp only [Post.bindV_ok, afterStart, wpv_pure]
      exact ⟨trivial, hsafe⟩
    | whole bytes =>
      obtain ⟨rfl, hsz⟩ := hl.valid.plan_whole hl.shows hp
      refine ⟨fun w1 hst => trivial, fun w1 ha _ => ?_⟩
      have hc := Commit.of_aside hl ha
      exact wpv_mono_v
        ⟨Buf.wp_and (start_whole_ops hl hsz hc) (wholeOps_errIdle hl hc true),
          wholeOps_alwaysW hl hV hW hc true hsz⟩
        (fun r w' h hv => lift r w' h.1 h.2 hv) (fun _ => trivial) (fun _ _ => trivial)
        (fun _ => trivial)
    | shrink bytes =>
      obtain ⟨rfl, hlt⟩ := hl.shows.plan_shrink hp
      refine ⟨fun w1 hst => trivial, fun w1 ha _ => ?_⟩
      have hc := Commit.of_aside hl ha
      exact wpv_mono_v
        ⟨Buf.wp_and (start_shrink_ops hl hlt hc) (shrinkOps_errIdle hl hc true),
          shrinkOps_alwaysW hl hV hW hc true hlt hL⟩
        (fun r w' h hv => lift r w' h.1 h.2 hv) (fun _ => trivial) (fun _ _ => trivial)
        (fun _ => trivial)

/-- What the await of the kept completion leaves. -/
abbrev waitedPostW (s : Store) (w : World) : Post (RRes Unit) where
  ok r w' := match r with
    | .Ok _ => LiveIdle (quietS s) w' ∧ Shrinks w w' ∧
        (∀ d, CollisionOn w' s._0 d ↔ CollisionOn w s._0 d) ∧
        ∀ i, i < 2 → copiesOf w' s._0 i = copiesOf w s._0 i
    | .Err _ => LiveFailed s w'
  panic := True
  crash _ := True
  div := True

/-- The await of the completion a live handle keeps. Its worlds have crash states of `w` only.
After Ok the handle without its completion is idle in a world whose crash states are crash
states of `w`, and its buffers show the copies they show in `w`. -/
theorem live_wait_alwaysW {α : Type} (s : Store) (w : World) (hl : Live s w) {c : Completion}
    (hp : s._0.state.pending = some c) (k : RRes Unit → M α) (ht : Tame w)
    (hPre : ∀ v, Tame v → (∀ d, crashStates v d → crashStates w d) → V v)
    (hok : ∀ w1, LiveIdle (quietS s) w1 → Shrinks w w1 →
      (∀ d, CollisionOn w1 s._0 d ↔ CollisionOn w s._0 d) →
      (∀ i, i < 2 → copiesOf w1 s._0 i = copiesOf w s._0 i) → (k (.Ok ())).Always V w1)
    (herr : ∀ e w1, LiveFailed s w1 → V w1 → (k (.Err e)).Always V w1) :
    (c.fut >>= k).Always V w := by
  obtain ⟨t, hc⟩ : ∃ t, c = completionOf t := by
    rcases hl with hi | ⟨t, f, hb⟩ | ⟨t, f, e, hx⟩
    · rw [hi.quiet] at hp
      cases hp
    · exact ⟨t, Option.some.inj (hp.symm.trans hb.started.stored)⟩
    · exact ⟨t, Option.some.inj (hp.symm.trans hx.started.stored)⟩
  subst hc
  have hw : wp (completionOf t).fut (waitedPostW s w) w := by
    have h := hl.wp_completion hp pure (waitedPostW s w)
      (fun w' hi hsh hk hkeep => by
        simp only [wp_pure]
        refine ⟨hi, hsh, hk, fun i hi2 => ?_⟩
        rw [← List.append_nil (bufsOf s._0)] at hkeep
        exact ((Live.shows hl).frame hkeep).copiesOf hi2)
      (fun _ _ hf _ _ => by simp only [wp_pure]; exact hf) (fun _ _ => trivial)
    simpa only [bind_pure] using h
  have ha : (completionOf t).fut.Always (SafeAt fun d => crashStates w d) w :=
    (noIssue_syncHandle_fut t).always ⟨ht, fun d hd => hd⟩
  refine M.always_bind.mpr ⟨ha.mono fun v hv => hPre v hv.1 hv.2, fun r w1 hr => ?_⟩
  have h1 := ha.result_ok hr
  have hq := wp_ok_of_result hw hr
  cases r with
  | Ok _ => exact hok w1 hq.1 hq.2.1 hq.2.2.1 hq.2.2.2
  | Err e => exact herr e w1 hq (hPre w1 h1.1 h1.2)

/-- What `V` needs of the commit that a call on a live handle starts: from the world in which
the commit starts (`w` itself, or a world after the await of the kept completion that keeps the
collision of the commit and the bytes of the copies), every world of its shape and every world
where it landed. -/
def CommitsV (V : World → Prop) (s : Store) (w : World) : Prop :=
  ∀ s1 w1, (s1 = s ∨ s1 = quietS s) → LiveIdle s1 w1 → Shrinks w w1 →
    (∀ d, CollisionOn w1 s1._0 d ↔ CollisionOn w s._0 d) →
    (∀ i, i < 2 → copiesOf w1 s1._0 i = copiesOf w s._0 i) →
    (∀ v, CommitW s1 w1 v → V v) ∧ ∀ v, Landed s1 w1 v (newBytes s1._0) → V v

/-- The drop of the store of a handle whose started sync failed. -/
theorem failed_drop_alwaysW {β : Type} (s : Store) (x : β) {w1 : World} (hV : CellBlind V)
    (hC : ∀ (v : World) t v' (id : Nat), v.pending = [] →
      v.exec (.issue (.close id)) = .next t v' → V v → V v')
    (hl : Live s w1) (hf : LiveFailed s w1) (h1 : V w1) :
    (core.mem.drop_glue s >>= fun _ => pure x).Always V w1 := by
  obtain ⟨t, f, e, hx⟩ := hf
  exact (drop_err_alwaysW (cellBlind_idle hV) (idleClose hC) s _ hl.valid.two
    (Live.shows (.inr (.inr ⟨t, f, e, hx⟩))).bufs ⟨h1, hx.idle⟩).mono fun _ h => h.1

/--
`sync` on a live handle (idle, busy or failed) keeps `V` in every world it passes through.
Premises: room for one more version, a store that fits one blob page, a tame start world, `V`
blind to cells and kept by a close in an idle world, `V` in every world whose crash states are
crash states of `w`, and `V` in the worlds of the commit (`CommitsV`).
-/
theorem sync_live_alwaysW
    (s : Store) (w : World) (hl : Live s w)
    (hroom : 0 < (absOf s).headroom) (hs : Small s._0) (ht : Tame w) (hV : CellBlind V)
    (hC : ∀ (v : World) t v' (id : Nat), v.pending = [] →
      v.exec (.issue (.close id)) = .next t v' → V v → V v')
    (hPre : ∀ v, Tame v → (∀ d, crashStates v d → crashStates w d) → V v)
    (hW : CommitsV V s w) :
    (Metadata.sync.closure_0 s).Always V w := by
  cases hp : s._0.state.pending with
  | none =>
    have hi := hl.idle_of_none hp
    obtain ⟨hW1, hL1⟩ := hW s w (.inl rfl) hi (Shrinks.refl w) (fun _ => Iff.rfl) fun _ _ => rfl
    exact (sync_idle_vW s w hi hroom hs (syncEnds_u hi) hV hC hW1 hL1).2
  | some c =>
    rw [always_sync_some hp]
    refine live_wait_alwaysW s w hl hp _ ht hPre (fun w1 hi hsh hk hcp => ?_)
      (fun e w1 hf h1 => failed_drop_alwaysW s _ hV hC (.inr (.inr hf)) hf h1)
    obtain ⟨hW1, hL1⟩ := hW _ w1 (.inr rfl) hi hsh hk hcp
    exact (sync_idle_vW (quietS s) w1 hi hroom hs (syncEnds_u hi) hV hC hW1 hL1).2

/-- `start_sync` on a live handle keeps `V` in every world it passes through. The premises are
those of `sync_live_alwaysW`. -/
theorem start_live_alwaysW
    (s : Store) (w : World) (hl : Live s w)
    (hroom : 0 < (absOf s).headroom) (hs : Small s._0) (ht : Tame w) (hV : CellBlind V)
    (hC : ∀ (v : World) t v' (id : Nat), v.pending = [] →
      v.exec (.issue (.close id)) = .next t v' → V v → V v')
    (hPre : ∀ v, Tame v → (∀ d, crashStates v d → crashStates w d) → V v)
    (hW : CommitsV V s w) :
    (Metadata.start_sync.closure_0 s).Always V w := by
  cases hp : s._0.state.pending with
  | none =>
    have hi := hl.idle_of_none hp
    obtain ⟨hW1, hL1⟩ := hW s w (.inl rfl) hi (Shrinks.refl w) (fun _ => Iff.rfl) fun _ _ => rfl
    exact start_idle_alwaysW s w hi hroom hs hV hC hW1 hL1
  | some c =>
    rw [always_start_sync_some hp]
    refine live_wait_alwaysW s w hl hp _ ht hPre (fun w1 hi hsh hk hcp => ?_)
      (fun e w1 hf h1 => failed_drop_alwaysW s _ hV hC (.inr (.inr hf)) hf h1)
    obtain ⟨hW1, hL1⟩ := hW _ w1 (.inr rfl) hi hsh hk hcp
    exact start_idle_alwaysW (quietS s) w1 hi hroom hs hV hC hW1 hL1

end Commonware.Proofs.Metadata.Real
