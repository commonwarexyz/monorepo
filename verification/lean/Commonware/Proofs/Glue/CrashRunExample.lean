import Commonware.Proofs.PagedWriterSyncLaws
import Commonware.Glue.CrashRunOps

/-!
# Worked example: every visited world of the generated `SyncState::write_at`

`SyncState::write_at` (runtime/src/utils/buffer/mod.rs) is the function through which every
write of the paged writer reaches its blob. The generated `SyncState.write_at.closure_0` is
`writeAt` (`write_at_eq`, no hypotheses), and `PagedSync.Laws.wp_writeAt` is its `wp` rule.

```text
 writeAt s b off bufs o from w:

   w --await a stored sync--> w1 --issue write--> w2 --wait--> w3 [--issue sync--> w4 --wait--> w5]

   every one of these worlds, and the world of a crash at a wait, satisfies
   SafeAt (FileIn b.id nm (Torn f off bytes)):  after a crash the blob is still linked under
   its name and holds a crash content of before with any subset of the new bytes landed

 step                      why it holds                                   lemma
 start w                   Held and SyncRel                               safeAt_of_rel
 await of the stored sync  issues nothing                                 noIssue_waitPending
 state after the wait      wp_waitPending, the existing rule              M.always_bind_of_wp
 the write                 one issue on an idle world                     crashSafe_cut_write
 the sync after it         a sync leaves nothing                          always_syncFut
```

The only proof obligation next to the existing `wp` proof is the crash invariant with the
write in flight, and `crashSafe_cut_write` already had it. `Laws.writeAt_always` takes the
buffer argument as a handle in buffer memory, whose conversion issues no request, and
`Laws.writeAt_vec_always` is its instance for a new `Vec<u8>`. `wpv_writeAt` is the transfer:
`PagedSync.Laws.wp_writeAt` and `Laws.writeAt_always` side by side.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedSync

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState Completion)
open Commonware.Proofs.Paged (Plain)

variable {w : World} {id : Nat} {f : File} {nm : BlobName} {off : Nat} {bytes : Bytes}

/-- A world in which a writer holds its blob is safe for every property of its crash contents. -/
theorem safeAt_of_rel {s : SyncState} (hh : Held id f nm w) (hrel : SyncRel id f w s)
    {P : Bytes → Prop} (hP : ∀ c, Cuts f c → P c) : SafeAt (FileIn id nm P) w := by
  refine ⟨?_, (hrel.crashSafe_iff hh.plain).mpr hP⟩
  cases hrel with
  | clean hi _ => exact Tame.of_pending_nil hh.wf hi
  | dirty hi => exact Tame.of_pending_nil hh.wf hi
  | busy t hb _ =>
    refine ⟨hh.wf, fun p hp i hl => ?_⟩
    rw [hb, List.mem_singleton] at hp
    subst hp
    simp [Request.logs?] at hl
  | done t r hi _ _ _ => exact Tame.of_pending_nil hh.wf hi

/-- The await of a stored sync issues nothing. -/
theorem noIssue_waitPending {s : SyncState} (hrel : SyncRel id f w s) :
    (waitPending s).NoIssue := by
  have hp : ∀ t, (waitPending (.Pending (completionOf t))).NoIssue := fun t => by
    unfold waitPending
    simp only [List.map_nil, M.unwinding_nil]
    exact M.noIssue_onDrops_nil ((M.noIssue_onDrops_nil (noIssue_syncHandle_fut t)).bind
      fun r => by cases r <;> exact M.noIssue_pure _)
  cases hrel with
  | clean _ _ => exact M.noIssue_onDrops_nil (M.noIssue_pure _)
  | dirty _ => exact M.noIssue_onDrops_nil (M.noIssue_pure _)
  | busy t _ _ => exact hp t
  | done t r _ _ _ _ => exact hp t

/-- One sync of the extracted class, then code that issues nothing: no debt. -/
theorem always_blob_sync_then {β : Type} {b : Blob} {I : Disk → Prop} (hs : SafeAt I w)
    {k : RRes Unit → M β} (hk : ∀ r, (k r).NoIssue) :
    (do
      let r ← (← commonware_runtime.Blob.sync b)
      k r).Always (SafeAt I) w := by
  rw [blob_sync, pure_bind]
  exact (M.always_safeAt_bind_noIssue hk).mpr (always_syncFut b hs)

/-! ## The write through buffer memory

The rules below take the buffer argument as a handle in memory, as `PagedSync.Laws.wp_writeAt`
does: the conversion returns a handle valid with `hs` that shows the bytes, the write sends the
bytes it shows (`Glue.writeAtFut`), and the conversion and the destructor issue no request.
-/

namespace Laws

open Commonware.Buf (Handle Bufs Keeps foot view)
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.PagedTip.Laws (Rest)
open Commonware.Proofs.PagedInv (held_rest)
open Commonware.Proofs.PagedFoot (wp_cells within_waitPending_io tkOk_of_rel)

/-- One write of the extracted class for a buffer handle `io` on an idle world, then a
continuation that keeps safety. The bytes written are those `io` shows in `w`. -/
theorem always_blob_write_then {β : Type} {b : Blob} {io : IoBufs} {hs : List Handle}
    (hi : w.pending = []) (hh : Held b.id f nm w) (hio : Bufs w (.bufs io :: hs))
    (hv : view w (.bufs io) = some bytes) (hb : bytes.size ≠ 0) (offset : U64)
    (hr : offset.toNat + dataOffset + bytes.size ≤ fileMax)
    (o : commonware_runtime.WriteOptions) {P : Bytes → Prop}
    (hP : ∀ c, Torn f offset.toNat bytes c → P c) {k : RRes Unit → M β}
    (hk : ∀ r w', SafeAt (FileIn b.id nm P) w' → (k r).Always (SafeAt (FileIn b.id nm P)) w') :
    (do
      let r ← (← commonware_runtime.Blob.write_at b offset io o)
      k r).Always (SafeAt (FileIn b.id nm P)) w := by
  have hs : SafeAt (FileIn b.id nm P) w :=
    ⟨Tame.of_pending_nil hh.wf hi,
      (crashSafe_idle_iff hi hh.plain).mpr fun c hc => hP c (Torn.of_cuts hc _ _)⟩
  have hw : (writeFut b offset bytes (syncBit o)).Always (SafeAt (FileIn b.id nm P)) w :=
    (always_writeFut_idle hi).mpr ⟨hs, safeAt_cutAt hs
      (issuable_write (by rw [hh.plain.handle]; rfl) _ _ _)
      (CrashSafe.file_mono hP (crashSafe_cut_write hi hh.plain hb hr _))⟩
  rw [blob_write_at_world, pure_bind]
  show ((do let a ← Buf.ioBytes io; writeFut b offset a (syncBit o)) >>= k).Always _ w
  rw [bind_assoc]
  refine M.always_bind_of_wp ((Buf.noIssue_of_within (Buf.ioBytes_within io)).always hs)
    (Buf.ioBytes_spec hio) ?_
  rintro a w1 ⟨rfl, hv'⟩
  rw [hv, Option.some.injEq] at hv'
  subst hv'
  exact M.always_bind.mpr ⟨hw, fun r w' hres => hk r w' (hw.result_ok hres)⟩

/--
Every world `SyncState::write_at` passes through on the model blob, for every fuel, for a
buffer argument in memory: a crash leaves the blob linked under its name with a crash content
of before and any subset of the new bytes landed. This holds while a stored sync is awaited,
during the conversion, with the write in flight, after the write, with the sync of a `Dirty`
state in flight, and at every crash.

Premises: `Held` and `SyncRel` (the invariant of the blob), a nonempty write inside the file
limit. `hinto`: in a world with the cells of the start, the conversion returns a handle valid
with `hs` that shows `bytes` and changes nothing outside buffer memory. `hni`, `hdni`: the
conversion and the destructor of the argument issue no request.
-/
theorem writeAt_always {Impl1 : Type} [core.marker.Destruct Impl1]
    [core.convert.Into Impl1 IoBufs] {b : Blob} {s : SyncState} {hs : List Handle}
    (hh : Held b.id f nm w) (hrel : SyncRel b.id f w s) (bufs : Impl1)
    (hinto : ∀ w₁ : World, w₁.cells = w.cells →
      wp (core.convert.Into.into (T := IoBufs) bufs)
        { ok := fun io w₂ => Bufs w₂ (.bufs io :: hs) ∧ view w₂ (.bufs io) = some bytes
            ∧ Rest w₁ w₂ } w₁)
    (hni : (core.convert.Into.into (T := IoBufs) bufs).NoIssue)
    (hdni : (core.mem.drop_glue bufs).NoIssue) (hb : bytes.size ≠ 0) (offset : U64)
    (hr : offset.toNat + dataOffset + bytes.size ≤ fileMax)
    (o : commonware_runtime.WriteOptions) :
    (writeAt s b offset bufs o).Always
      (SafeAt (FileIn b.id nm (Torn f offset.toNat bytes))) w := by
  have hs : SafeAt (FileIn b.id nm (Torn f offset.toNat bytes)) w :=
    safeAt_of_rel hh hrel fun c hc => Torn.of_cuts hc _ _
  unfold writeAt
  simp only [List.map_nil, M.unwinding_nil]
  rw [M.always_onDrops]
  refine M.UnwLe.always_bind (waitPending_unwLe_nil _ _) (waitPending_noPanic hh hrel) ?_
  -- The await of a stored sync issues nothing and changes no cell.
  refine M.always_bind_of_wp ((noIssue_waitPending hrel).always hs)
    (wp_cells (within_waitPending_io (id := b.id) (tkOk_of_rel hrel))
      (Q := {
        ok := fun x w' =>
          (∃ e, x = (.Err e, s) ∧ SafeAt (FileIn b.id nm (Torn f offset.toNat bytes)) w') ∨
          (∃ f', x = (.Ok (), waited s) ∧ Held b.id f' nm w' ∧ SyncRel b.id f' w' (waited s) ∧
            Settled f f' ∧ w'.cells = w.cells)
        panic := True, crash := fun _ => True, div := True })
      (wp_waitPending hh hrel _ (fun _ _ _ => trivial)
        (fun e w' _ hh' hrel' _ =>
          .inl ⟨e, rfl, safeAt_of_rel hh' hrel' fun c hc => Torn.of_cuts hc _ _⟩)
        (fun w' f' hh' hrel' hset hc => .inr ⟨f', rfl, hh', hrel', hset, hc⟩))) ?_
  rintro x w1 hx
  rcases hx with ⟨e, rfl, hs1⟩ | ⟨f1, rfl, hh1, hrel1, hset, hc1⟩
  · -- The wait failed: the argument is dropped and the error returned.
    exact M.always_bind.mpr ⟨hdni.always hs1, fun _ w' hres =>
      M.always_pure.mpr ((hdni.always hs1).result_ok hres)⟩
  · -- The wait returned Ok: the conversion, then the write in an idle world.
    have hP : ∀ c, Torn f1 offset.toNat bytes c → Torn f offset.toNat bytes c :=
      fun c hc => hc.settled hset
    have hs1 : SafeAt (FileIn b.id nm (Torn f offset.toNat bytes)) w1 :=
      safeAt_of_rel hh1 hrel1 fun c hc => hP c (Torn.of_cuts hc _ _)
    refine M.always_bind_of_wp (hni.always hs1) (hinto w1 hc1) ?_
    rintro io w2 ⟨hio, hv, hr2⟩
    have hh2 := held_rest hh1 hr2
    have hi2 : w2.pending = [] := by rw [hr2.2.1]; exact hrel1.idle_waited
    cases hsb : syncBit o with
    | false =>
      simp only [Bool.false_eq_true, ite_false]
      rw [M.always_bind_withDrops]
      refine always_blob_write_then hi2 hh2 hio hv hb offset hr o hP fun r w' h => ?_
      cases r <;> exact M.always_pure.mpr h
    | true =>
      simp only [ite_true]
      have hclean : (do
          let r ← M.withDrops [pure ()] (← commonware_runtime.Blob.write_at b offset io o)
          pure (r, SyncState.Clean) : M (RRes Unit × SyncState)).Always
            (SafeAt (FileIn b.id nm (Torn f offset.toNat bytes))) w2 :=
        M.always_bind_withDrops.mpr
          (always_blob_write_then hi2 hh2 hio hv hb offset hr o hP fun r w' h =>
            M.always_pure.mpr h)
      cases s with
      | Clean => exact hclean
      | Pending c => exact hclean
      | Dirty =>
        -- A SYNC write on a Dirty state: a plain write, then a blob sync, which leaves nothing.
        dsimp only [waited]
        rw [M.always_bind_withDrops]
        refine always_blob_write_then hi2 hh2 hio hv hb offset hr (withoutSync o) hP
          fun r w' h => ?_
        cases r with
        | Err e => exact M.always_pure.mpr h
        | Ok u =>
          rw [M.always_bind_withDrops]
          exact always_blob_sync_then h fun r2 => by cases r2 <;> exact M.noIssue_pure _

/-- `writeAt_always` for a new `Vec<u8>` argument, whose conversion and drop are the vector
laws (`vec_into_spec`, `bufs_from_vec_noIssue`, the drop of a vector does nothing). Premises:
`Held` and `SyncRel` (the invariant of the blob), a nonempty write inside the file limit. -/
theorem writeAt_vec_always [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {b : Blob} {s : SyncState} (hh : Held b.id f nm w)
    (hrel : SyncRel b.id f w s) (v : alloc.vec.Vec U8 alloc.alloc.Global) (hb : v.size ≠ 0)
    (offset : U64) (hr : offset.toNat + dataOffset + v.size ≤ fileMax)
    (o : commonware_runtime.WriteOptions) :
    (writeAt s b offset v o).Always (SafeAt (FileIn b.id nm (Torn f offset.toNat v))) w :=
  writeAt_always (hs := []) hh hrel v
    (fun w₁ hc => wp_mono (vec_into_spec (ks := []) v (Buf.bufs_nil w)
      (by unfold fileMax at hr; omega) (fun _ h => nomatch h) w₁ hc)
      (fun _ _ h => ⟨h.1, h.2.1, h.2.2.2.2⟩) id (fun _ => id) id)
    (Buf.bufs_from_vec_noIssue v)
    (by
      rw [show core.mem.drop_glue v = pure () from
        Commonware.Std.dropSlice_pure (fun _ => rfl) v.toList]
      exact M.noIssue_pure _)
    hb offset hr o

end Laws

/-- `Laws.writeAt_always` for the generated function. -/
theorem write_at_always {Impl1 : Type} [core.marker.Destruct Impl1]
    [core.convert.Into Impl1 commonware_runtime.iobuf.bufs.IoBufs] {b : Blob} {s : SyncState}
    {hs : List Buf.Handle} (hh : Held b.id f nm w) (hrel : SyncRel b.id f w s) (bufs : Impl1)
    (hinto : ∀ w₁ : World, w₁.cells = w.cells →
      wp (core.convert.Into.into (T := commonware_runtime.iobuf.bufs.IoBufs) bufs)
        { ok := fun io w₂ => Buf.Bufs w₂ (.bufs io :: hs) ∧ Buf.view w₂ (.bufs io) = some bytes
            ∧ PagedTip.Laws.Rest w₁ w₂ } w₁)
    (hni : (core.convert.Into.into (T := commonware_runtime.iobuf.bufs.IoBufs) bufs).NoIssue)
    (hdni : (core.mem.drop_glue bufs).NoIssue) (hb : bytes.size ≠ 0) (offset : U64)
    (hr : offset.toNat + dataOffset + bytes.size ≤ fileMax)
    (o : commonware_runtime.WriteOptions) :
    (SyncState.write_at.closure_0 s b offset bufs o).Always
      (SafeAt (FileIn b.id nm (Torn f offset.toNat bytes))) w := by
  rw [write_at_eq]
  exact Laws.writeAt_always hh hrel bufs hinto hni hdni hb offset hr o

/--
Transfer. `PagedSync.Laws.wp_writeAt`, with its three continuations unchanged, and the
statement about every visited world, as one judgment. Premises: those of
`PagedSync.Laws.wp_writeAt`, and the conversion and the destructor of the argument issue no
request (`hni`, `hdni`).
-/
theorem wpv_writeAt {Impl1 : Type} [core.marker.Destruct Impl1]
    [core.convert.Into Impl1 commonware_runtime.iobuf.bufs.IoBufs] {b : Blob} {s : SyncState}
    {hs : List Buf.Handle} {ks : List Nat}
    (hh : Held b.id f nm w) (hrel : SyncRel b.id f w s) (bufs : Impl1)
    (hinto : ∀ w₁ : World, w₁.cells = w.cells →
      wp (core.convert.Into.into (T := commonware_runtime.iobuf.bufs.IoBufs) bufs)
        { ok := fun io w₂ => Buf.Bufs w₂ (.bufs io :: hs) ∧ Buf.view w₂ (.bufs io) = some bytes
            ∧ Buf.Keeps (Buf.foot w hs) w w₂ ∧ Buf.Keeps ks w w₂ ∧ PagedTip.Laws.Rest w₁ w₂ } w₁)
    (hdrop : ∀ w₁ : World, w₁.cells = w.cells →
      wp (core.mem.drop_glue bufs)
        { ok := fun _ w₂ => Buf.Bufs w₂ hs ∧ Buf.Keeps (Buf.foot w hs) w w₂ ∧ Buf.Keeps ks w w₂
            ∧ PagedTip.Laws.Rest w₁ w₂ } w₁)
    (hni : (core.convert.Into.into (T := commonware_runtime.iobuf.bufs.IoBufs) bufs).NoIssue)
    (hdni : (core.mem.drop_glue bufs).NoIssue) (hb : bytes.size ≠ 0) (offset : U64)
    (hr : offset.toNat + dataOffset + bytes.size ≤ fileMax)
    (o : commonware_runtime.WriteOptions) (Q : Post (RRes Unit × SyncState))
    (hcrash : ∀ w', CrashSafe (FileIn b.id nm (Torn f offset.toNat bytes)) w' → Q.crash w')
    (herr : ∀ e s' w', Buf.Bufs w' hs → Buf.Keeps (Buf.foot w hs) w w' → Buf.Keeps ks w w' →
      w'.pending = [] → w'.Fresh →
      CrashSafe (FileIn b.id nm (Torn f offset.toNat bytes)) w' → Q.ok (.Err e, s') w')
    (hok : ∀ w' f', Buf.Bufs w' hs → Buf.Keeps (Buf.foot w hs) w w' → Buf.Keeps ks w w' →
      Held b.id f' nm w' → SyncRel b.id f' w' (written o) →
      f'.visible = applyWrite f.visible offset.toNat bytes →
      (∀ c, Cuts f' c →
        if syncBit o then Landed f offset.toNat bytes c else Torn f offset.toNat bytes c) →
      Q.ok (.Ok (), written o) w') :
    wpv (SafeAt (FileIn b.id nm (Torn f offset.toNat bytes))) (writeAt s b offset bufs o) Q w :=
  wpv_of_wp (Laws.wp_writeAt (E := fun w' => Buf.Keeps (Buf.foot w hs) w w') hh hrel bufs hinto
    hdrop (fun _ h => h) hb offset hr o Q hcrash herr hok)
    (Laws.writeAt_always hh hrel bufs
      (fun w₁ hc => wp_mono (hinto w₁ hc) (fun _ _ h => ⟨h.1, h.2.1, h.2.2.2.2⟩) id
        (fun _ => id) id)
      hni hdni hb offset hr o)

end Commonware.Proofs.PagedSync
