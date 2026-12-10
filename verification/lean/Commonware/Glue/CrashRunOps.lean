import Commonware.Glue.Closure
import Commonware.Glue.Instances
import Commonware.Glue.SyncHandle
import Commonware.Runtime.CrashRunOps
import Commonware.Std.BufferLawsAlways

/-!
# Every visited world of a storage call of extracted code

The futures of `Glue/Model.lean` issue one request each. On an idle world the world right
after the issue has the disk and the pending request of `w.cutAt req`, the world of the crash
clause of the `wp` rules (`Glue/OpLaws.lean`, `Glue/Transport.lean`).

```text
 idle w --issue req--> w1 --wait--> crash: w.cutAt req          SafeAt I w1 <-> SafeAt I (w.cutAt req)
                                    else : w.after req           (safeAt_issue_idle_iff)

 future                              m.Always (SafeAt I) w on an idle world
 readAtFut, syncFut, startSyncFut,   SafeAt I w
 scanFut
 writeFut, resizeFut, removeFut,     SafeAt I w  and  SafeAt I (w.cutAt req)
 openFut, openVersionedFut
```

So a proof that already shows the crash clause of a write for `w.cutAt req`, whatever the
oracle answers, has the fact that `M.Always` asks for. The world after the completion is
covered by the closure law (`CrashSafe.after_of_cut`) or by the step lemmas of `SafeAt`.
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

variable {α : Type} {I : Disk → Prop} {w : World}

/-- On an idle world the world right after an issue of a request that is not instant is safe
exactly when the cut world is. -/
theorem safeAt_issue_idle_iff (hi : w.pending = []) {r : Request} {t : Nat} {w' : World}
    (hx : w.exec (.issue r) = .next t w') (hr : r.instant = false := by rfl) :
    SafeAt I w' ↔ SafeAt I (w.cutAt r) := by
  rw [World.exec_issue_idle hi r hr] at hx
  simp only [Exec.next.injEq] at hx
  obtain ⟨-, rfl⟩ := hx
  exact ⟨SafeAt.congr rfl (by simp [World.cutAt, hi]), SafeAt.congr rfl (by simp [World.cutAt, hi])⟩

/-- The cut world of an issuable request is tame. Its crash invariant is the proof obligation. -/
theorem safeAt_cutAt (hs : SafeAt I w) {r : Request} (hiss : Issuable w r)
    (hc : CrashSafe I (w.cutAt r)) : SafeAt I (w.cutAt r) :=
  ⟨hs.1.issue hiss rfl rfl, hc⟩

/-- A request that leaves nothing has a safe cut world. -/
theorem safeAt_cutAt_of_leavesNothing (hs : SafeAt I w) (_hi : w.pending = []) {r : Request}
    (hr : r.leavesNothing = true) : SafeAt I (w.cutAt r) :=
  safeAt_cutAt hs (issuable_of_leavesNothing _ hr) fun d hd =>
    hs.2 d ((crashStates_issue_leavesNothing (w1 := w) (w' := w.cutAt r) hr rfl rfl d).mp hd)

/-- One request issued on an idle world, then nothing but waits. -/
theorem always_issue_idle {r : Request} {k : Nat → M α} (hk : ∀ t, (k t).NoIssue)
    (hi : w.pending = []) (hr : r.instant = false := by rfl) :
    (M.issue r >>= k).Always (SafeAt I) w ↔ SafeAt I w ∧ SafeAt I (w.cutAt r) := by
  rw [M.always_safeAt_issue_bind hk]
  constructor
  · rintro ⟨hs, h⟩
    obtain ⟨w1, hx, -, -⟩ := exec_issue_of_pending_nil hi r hr
    exact ⟨hs, (safeAt_issue_idle_iff hi hx hr).mp (h _ _ hx)⟩
  · rintro ⟨hs, h⟩
    exact ⟨hs, fun _ _ hx => (safeAt_issue_idle_iff hi hx hr).mpr h⟩

/-! ## The futures of the model -/

/-- The read, then its reply as a new buffer: making the buffer issues nothing. -/
theorem always_readAtFut (b : Blob) (off : U64) (len : Usize) (hs : SafeAt I w) :
    (readAtFut b off len).Always (SafeAt I) w := by
  unfold readAtFut
  refine M.always_bind.mpr ⟨b.always_read_at _ _ hs, fun r w1 hres => ?_⟩
  have hs1 := (b.always_read_at _ _ hs).result_ok hres
  cases r with
  | Ok bytes =>
    exact (Buf.noIssue_of_within ((Buf.readOut_within _ _).bind fun _ => M.within_pure _)).always
      hs1
  | Err e => exact M.always_pure.mpr hs1

theorem always_syncFut (b : Blob) (hs : SafeAt I w) : (syncFut b).Always (SafeAt I) w :=
  M.always_bind_pure.mpr (b.always_sync hs)

theorem always_startSyncFut (b : Blob) (hs : SafeAt I w) :
    (startSyncFut b).Always (SafeAt I) w :=
  M.always_bind_pure.mpr (b.always_start_sync hs)

theorem always_scanFut (s : Storage) (p : String) (hs : SafeAt I w) :
    (scanFut s p).Always (SafeAt I) w :=
  M.always_bind_pure.mpr (s.always_scan p hs)

/-- A write in any world: a safe start and a safe world right after its issue. -/
theorem always_writeFut {b : Blob} {off : U64} {bytes : Array U8} {sync : Bool} :
    (writeFut b off bytes sync).Always (SafeAt I) w ↔
      SafeAt I w ∧ ∀ t w', w.exec (.issue (.write b.id off.toNat bytes sync)) = .next t w' →
        SafeAt I w' :=
  M.always_bind_pure.trans Blob.always_write_at

/-- A write on an idle world: a safe start and a safe cut world. -/
theorem always_writeFut_idle (hi : w.pending = []) {b : Blob} {off : U64} {bytes : Array U8}
    {sync : Bool} :
    (writeFut b off bytes sync).Always (SafeAt I) w ↔
      SafeAt I w ∧ SafeAt I (w.cutAt (.write b.id off.toNat bytes sync)) :=
  M.always_bind_pure.trans (always_issue_idle noIssue_awaitUnit hi)

/-- A resize in any world. -/
theorem always_resizeFut {b : Blob} {len : U64} :
    (resizeFut b len).Always (SafeAt I) w ↔
      SafeAt I w ∧ ∀ t w', w.exec (.issue (.resize b.id len.toNat)) = .next t w' → SafeAt I w' :=
  M.always_bind_pure.trans Blob.always_resize

/-- A resize on an idle world. -/
theorem always_resizeFut_idle (hi : w.pending = []) {b : Blob} {len : U64} :
    (resizeFut b len).Always (SafeAt I) w ↔
      SafeAt I w ∧ SafeAt I (w.cutAt (.resize b.id len.toNat)) :=
  M.always_bind_pure.trans (always_issue_idle noIssue_awaitUnit hi)

/-- A remove in any world. -/
theorem always_removeFut {s : Storage} {p : String} {name : Option (Array U8)} :
    (removeFut s p name).Always (SafeAt I) w ↔
      SafeAt I w ∧ ∀ t w', w.exec (.issue (.remove p name)) = .next t w' → SafeAt I w' :=
  M.always_bind_pure.trans Storage.always_remove

/-- A remove on an idle world. -/
theorem always_removeFut_idle (hi : w.pending = []) {s : Storage} {p : String}
    {name : Option (Array U8)} :
    (removeFut s p name).Always (SafeAt I) w ↔
      SafeAt I w ∧ SafeAt I (w.cutAt (.remove p name)) :=
  M.always_bind_pure.trans (always_issue_idle noIssue_awaitUnit hi)

/-- An open in any world. -/
theorem always_openFut {s : Storage} {p : String} {name : Array U8} (hs : SafeAt I w)
    (h : ∀ t w', w.exec (.issue (.open p name 0 0)) = .next t w' → SafeAt I w') :
    (openFut s p name).Always (SafeAt I) w :=
  M.always_bind_pure.mpr (Storage.always_open hs h)

/-- An open on an idle world. -/
theorem always_openFut_idle (hi : w.pending = []) {s : Storage} {p : String} {name : Array U8}
    (hs : SafeAt I w) (h : SafeAt I (w.cutAt (.open p name 0 0))) :
    (openFut s p name).Always (SafeAt I) w :=
  always_openFut hs fun _ _ hx => (safeAt_issue_idle_iff hi hx).mpr h

/-- An open of a version range in any world. -/
theorem always_openVersionedFut {s : Storage} {p : String} {name : Array U8}
    {versions : core.ops.range.RangeInclusive commonware_runtime.BlobVersion} (hs : SafeAt I w)
    (h : ∀ t w', w.exec (.issue (.open p name versions.start._0.toNat versions.end._0.toNat)) =
      .next t w' → SafeAt I w') :
    (openVersionedFut s p name versions).Always (SafeAt I) w := by
  unfold openVersionedFut
  by_cases hex : versions.exhausted = true
  · simpa [hex] using hs
  · simp only [hex, Bool.false_eq_true, ite_false]
    exact M.always_bind_pure.mpr (Storage.always_open_versioned hs h)

/-! ## Handles of started syncs issue nothing -/

theorem noIssue_syncHandleFut {ticket : Future (Res Unit)} (h : M.NoIssue ticket) :
    (syncHandleFut ticket).NoIssue :=
  h.bind fun _ => M.noIssue_pure _

theorem noIssue_syncHandle_fut (t : Nat) : (syncHandle t).fut.NoIssue :=
  noIssue_syncHandleFut (noIssue_awaitUnit t)

end Commonware.Glue
