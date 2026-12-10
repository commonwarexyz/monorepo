import Commonware.Glue.Destructors
import Commonware.Proofs.PagedWriterFootOpsTrunc
import Commonware.Proofs.PagedWriterPathTruncateSync
import Commonware.Proofs.FixedJournalR3WriterSync

/-!
# `R3W.PagedLocal` and calm error returns for `sync`, `truncate` and `open`

Every storage request issued by `Writer::sync`, `Recovery::truncate` (with less than one page
buffered and no sync in flight) and `Recovery::open` stays on the blob handle and is awaited
before the call returns, on both `Ok` and `Err` paths. These facts hold where the call has a
meaning (`CalmD`): a footprint says nothing about undefined behaviour, and the walks of the
writer proofs (`sync_spec`, `truncate_sync_spec`, `open_spec`) rule it out.

```text
 onBlob_of_ownBlob        OwnBlob id e -> OnBlob id e
 calm_of_within_noIo      pure and cell-only computations keep pending = [] and Fresh
 calm_sync                Writer::sync returns calm (Ok and Err) at Blob.close
 calm_truncate            Recovery::truncate returns calm (Ok and Err) at Blob.close
 calm_open                Recovery::open returns calm (Ok and Err) at Blob.close
 sync_spec_calm           sync_spec with pending = [] and Fresh on both Ok and Err
 truncate_spec_calm       truncate_sync_spec with pending = [] and Fresh on both Ok and Err
 pagedLocal               proves Commonware.Proofs.FixedJournal.R3W.PagedLocal
```
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedLocal

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Paged Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedOpen Commonware.Proofs.PagedShrink
open Commonware.Proofs.PagedFoot (OwnBlob)
open Commonware.Proofs.PagedFootOps
open Commonware.Proofs.FixedJournal.RealOps (Calm calmPost KeptByBlobOps keptByBlobOps_true)
open Commonware.Proofs.FixedJournal.R3W (OnBlob Local PagedLocal CalmD calmD_of_calm)

/-! ## Bridging `OwnBlob` to `OnBlob` -/

/-- Every effect of `OwnBlob id` stays on handle `id` in the sense of `R3W.OnBlob`. -/
theorem onBlob_of_ownBlob {id : Nat} {e : Eff} (h : OwnBlob id e) : OnBlob id e := by
  cases e with
  | issue r =>
    cases r with
    | read i _ _ | write i _ _ _ | resize i _ | sync i | close i =>
      exact congrArg some h
    | «open» _ _ _ _ | remove _ _ | scan _ => exact h.elim
  | _ => trivial

/-- `Recovery::open` stays within `OnBlob id`: the access to the counter is not a storage
issue. -/
theorem onBlob_of_openFoot {id a : Nat} {e : Eff} (h : OwnBlob id e ∨ CounterOp a e) :
    OnBlob id e := by
  rcases h with h | ⟨_, rfl⟩
  · exact onBlob_of_ownBlob h
  · trivial

/-! ## Calmness combinators (no disk predicate) -/

/-- `CalmD` without a disk invariant: idle and fresh tickets at start imply idle and fresh at
every normal return, where the computation has a meaning. -/
abbrev Calm0 {α : Type} (m : M α) : Prop := CalmD (fun _ => True) m

/-- A run does not see scope marks: two programs with the same erasure are calm together. -/
theorem calmD_congr_erase {α : Type} {I : Disk → Prop} {m m' : M α} (h : m.erase = m'.erase) :
    CalmD I m ↔ CalmD I m' :=
  forall_congr' fun w => imp_congr_right fun _ => imp_congr_right fun _ =>
    imp_congr_right fun _ => wpd_congr_erase h _ w

theorem calm_onDrop_iff {α : Type} {c : M Unit} {m : M α} : Calm0 (M.onDrop c m) ↔ Calm0 m :=
  calmD_congr_erase (M.erase_onDrop c m)

theorem calm_withDrop_iff {α : Type} {c : M Unit} {m : M α} : Calm0 (M.withDrop c m) ↔ Calm0 m :=
  calmD_congr_erase (M.erase_withDrop c m)

theorem calm_withDrop_bind_iff {α β : Type} {c : M Unit} {m : M α} {k : α → M β} :
    Calm0 (M.withDrop c m >>= k) ↔ Calm0 (m >>= k) :=
  calmD_congr_erase (by simp only [M.erase_bind, M.erase_withDrop])

/-- `calmD_congr_erase` at the trivial disk predicate. -/
theorem calm0_congr_erase {α : Type} {m m' : M α} (h : m.erase = m'.erase) :
    Calm0 m ↔ Calm0 m' :=
  calmD_congr_erase h

/-- A calm computation stays calm with cleanups on its unwind paths: where it does not panic
they never run, and where it panics they end without returning, in that panic, an abort, a hang
or undefined behaviour, which `CalmD` sets aside. -/
theorem calmD_of_unwLe {α : Type} {I : Disk → Prop} {m m' : M α} (h : M.UnwLe m m')
    (hm : CalmD I m) : CalmD I m' := by
  intro w hi hf hd hub
  by_cases hp : m.result w = .panic
  · revert hub
    cases hr : m'.result w with
    | ok a w' => exact absurd hr (h.noRet w hp a w')
    | ub => exact fun hub => absurd rfl hub
    | _ => exact fun _ => trivial
  · rw [(h.same w hp).1] at hub ⊢
    exact hm w hi hf hd hub

/-- `calmD_of_unwLe` for one step under the cleanups of its unwind edge. -/
theorem calm_unw {α : Type} {I : Disk → Prop} {cs : List (M Unit)} {m : M α} (h : CalmD I m) :
    CalmD I (M.unwinding cs m) :=
  calmD_of_unwLe (M.UnwLe.unwinding cs m) h

theorem calm_onDrops_iff {α : Type} {cs : List (M Unit)} {m : M α} :
    Calm0 (M.onDrops cs m) ↔ Calm0 m :=
  calmD_congr_erase (M.erase_onDrops cs m)

theorem calm_withDrops_iff {α : Type} {cs : List (M Unit)} {m : M α} :
    Calm0 (M.withDrops cs m) ↔ Calm0 m :=
  calmD_congr_erase (M.erase_withDrops cs m)

theorem calm_withDrops_bind_iff {α β : Type} {cs : List (M Unit)} {m : M α} {k : α → M β} :
    Calm0 (M.withDrops cs m >>= k) ↔ Calm0 (m >>= k) :=
  calmD_congr_erase (by simp only [M.erase_bind, M.erase_withDrops])

theorem calm_pure {α : Type} (a : α) : Calm0 (pure a : M α) :=
  calmD_of_calm (FixedJournal.RealOps.calm_pure a)

theorem calm_close (hI : KeptByBlobOps fun _ => True) (b : Blob) : Calm0 b.close :=
  calmD_of_calm (FixedJournal.RealOps.calm_close hI b)

theorem calm_writeFut (hI : KeptByBlobOps fun _ => True) (b : Blob) (off : U64)
    (bytes : Bytes) (sync : Bool) : Calm0 (writeFut b off bytes sync) :=
  calmD_of_calm (FixedJournal.RealOps.calm_writeFut hI b off bytes sync)

theorem calm_resizeFut (hI : KeptByBlobOps fun _ => True) (b : Blob) (len : U64) :
    Calm0 (resizeFut b len) :=
  calmD_of_calm (FixedJournal.RealOps.calm_resizeFut hI b len)

theorem calm_syncFut (hI : KeptByBlobOps fun _ => True) (b : Blob) :
    Calm0 (syncFut b) :=
  calmD_of_calm (FixedJournal.RealOps.calm_syncFut hI b)

/-- Effects that never touch pending storage requests: draws, trace events and cell steps. -/
def NoIo : Eff → Prop
  | .issue _ => False
  | .wait _ => False
  | .poll _ => False
  | _ => True

/-- Every effect of buffer code is a non-I/O effect. -/
theorem noIo_of_bufEff {e : Eff} (h : Buf.BufEff e) : NoIo e := by
  cases e <;> first | trivial | exact h.elim

macro_rules | `(tactic| bufeff_leaf) => `(tactic|
  with_reducible exact fun _ h => Commonware.Proofs.PagedLocal.noIo_of_bufEff h)

/-- Every non-I/O effect keeps an idle world with fresh tickets. -/
theorem stable_calm_noIo : World.Stable NoIo (fun w => w.pending = [] ∧ w.Fresh) where
  next := by
    intro e he w r w' hw hx
    cases e with
    | issue _ | wait _ | poll _ => exact he.elim
    | draw =>
      simp only [World.exec, Exec.next.injEq] at hx
      obtain ⟨-, rfl⟩ := hx
      exact ⟨hw.1, ⟨hw.2.done, hw.2.pending⟩⟩
    | emit ev =>
      simp only [World.exec, Exec.next.injEq] at hx
      obtain ⟨-, rfl⟩ := hx
      exact ⟨hw.1, ⟨hw.2.done, hw.2.pending⟩⟩
    | cell op =>
      simp only [World.exec] at hx
      cases hs : op.step w.cells with
      | none => simp [hs] at hx
      | some p =>
        simp only [hs, Exec.next.injEq] at hx
        obtain ⟨-, rfl⟩ := hx
        exact ⟨hw.1, ⟨hw.2.done, hw.2.pending⟩⟩
    | yield =>
      rw [World.exec_yield_next hx]
      exact ⟨hw.1, ⟨hw.2.done, hw.2.pending⟩⟩
    | task op =>
      rcases World.exec_task_next hx with rfl | rfl
      · exact ⟨hw.1, ⟨hw.2.done, hw.2.pending⟩⟩
      · exact hw
    | weak q o =>
      obtain ⟨_, _, rfl⟩ := World.exec_weak_next hx
      exact ⟨hw.1, ⟨hw.2.done, hw.2.pending⟩⟩
    | tls key put =>
      obtain ⟨_, rfl⟩ := World.exec_tls_next hx
      exact ⟨hw.1, ⟨hw.2.done, hw.2.pending⟩⟩
  crash := by
    intro e he w _ hw hx
    cases e with
    | issue _ | wait _ | poll _ => exact he.elim
    | draw => simp [World.exec] at hx
    | emit ev => simp [World.exec] at hx
    | yield =>
      rw [World.exec_yield_crash hx]
      exact ⟨hw.1, ⟨hw.2.done, hw.2.pending⟩⟩
    | task op =>
      rw [World.exec_task_crash hx]
      exact ⟨hw.1, ⟨hw.2.done, hw.2.pending⟩⟩
    | weak q o => exact absurd hx (World.exec_weak_ne_crash _ _ q o)
    | tls key put => exact absurd hx (World.exec_tls_ne_crash _ _ key put)
    | cell op =>
      simp only [World.exec] at hx
      cases hs : op.step w.cells <;> rw [hs] at hx <;> cases hx

/-- Any computation within `NoIo` returns calm. -/
theorem calm_of_within_noIo {α : Type} {m : M α} (hm : m.Within NoIo) : Calm0 m :=
  fun _ hi hf _ => wpd_mono (wpd_within stable_calm_noIo hm ⟨hi, hf⟩)
    (fun _ _ h => ⟨h.1, h.2, trivial⟩) id (fun _ _ => trivial) id

theorem calm_panic {α : Type} : Calm0 (M.panic : M α) :=
  fun _ _ _ _ => wpd_of_wp (by rw [wp_panic]; trivial)

/-- A panic under the cleanups of its unwind edge, then any code: calm, as the panic is. -/
theorem calm_unw_panic_bind {α β : Type} {cs : List (M Unit)} {k : α → M β} :
    Calm0 (M.unwinding cs (M.panic : M α) >>= k) :=
  calmD_of_unwLe (M.UnwLe.bind (M.UnwLe.unwinding cs _) fun _ => .refl _)
    (by simp only [M.panic_bind]; exact calm_panic)

theorem calm_ite {α : Type} (c : Prop) [Decidable c] {t e : M α} (ht : c → Calm0 t)
    (he : ¬ c → Calm0 e) : Calm0 (if c then t else e) := by
  split
  · exact ht ‹_›
  · exact he ‹_›

theorem calm_rustLoop {S R : Type} {body : S → M (S ⊕ R)} (h : ∀ s, Calm0 (body s))
    (init : S) : Calm0 (rustLoop body init) := by
  intro w hi hf _
  refine wpd_rustLoop (fun _ w' => w'.pending = [] ∧ w'.Fresh ∧ True) trivial
    (fun s w' hw => ?_) ⟨hi, hf, trivial⟩
  refine wpd_mono (h s w' hw.1 hw.2.1 trivial) ?_ id (fun _ _ => trivial) id
  intro x w'' hx
  cases x <;> exact hx

/--
A computation with `Until A False P` returns only values that satisfy `P`, where it has a
meaning: a `wp` fact of the same computation rules undefined behaviour out (`wp_and_wpd`).
-/
theorem wpd_of_until {α : Type} {A : Eff → Prop} {P : α → Prop} {m : M α}
    (h : m.Until A (fun _ => False) P) (w : World) :
    wpd m { ok := fun a _ => P a, panic := True, crash := fun _ => True, div := True } w :=
  wpd_mono (wpd_until (S := fun _ => True)
      ⟨fun _ _ _ _ _ _ _ => trivial, fun _ _ _ _ _ _ => trivial⟩ (fun _ h => h.elim) h trivial)
    (fun _ _ h => h.1) id (fun _ _ => trivial) id

/-- Bind a calm computation whose `Until` claim delivers the premise of the continuation. -/
theorem calm_bind_until {α β : Type} {A : Eff → Prop} {P : α → Prop} {m : M α} {k : α → M β}
    (hc : Calm0 m) (hu : m.Until A (fun _ => False) P) (hk : ∀ a, P a → Calm0 (k a)) :
    Calm0 (m >>= k) := by
  intro w hi hf _
  rw [wpd_bind]
  refine wpd_mono (wpd_and (hc w hi hf trivial) (wpd_of_until hu w)) ?_ (fun _ => trivial)
    (fun _ _ => trivial) (fun _ => trivial)
  rintro a w' ⟨⟨hi', hf', _⟩, ha⟩
  exact hk a ha w' hi' hf' trivial

/-- `readAtFut` awaits the read it issues and builds its reply in buffer memory, so it
returns calm. -/
theorem calm_readAtFut (b : Blob) (off : U64) (len : Usize) : Calm0 (readAtFut b off len) := by
  refine FixedJournal.R3W.CalmD.bind (fun w hi hf _ => wpd_of_wp ?_) fun r =>
    calm_of_within_noIo (PagedFoot.within_readRes (fun _ h => noIo_of_bufEff h) r)
  rw [Blob.read_at, wp_issue_awaitBytes hi hf (.read b.id off.toNat len.val.toNat) _ rfl]
  split
  · trivial
  · split
    · trivial
    · split
      · exact ⟨hi, hf.after _, trivial⟩
      · trivial

/-- `writeAtFut` returns calm when the conversion of its argument performs buffer effects
only. -/
theorem calm_writeAtFut {Impl1 : Type} [core.convert.Into Impl1 IoBufs] (b : Blob) (off : U64)
    (bufs : Impl1) (hinto : (core.convert.Into.into (T := IoBufs) bufs).Within Buf.BufEff)
    (o : commonware_runtime.WriteOptions) : Calm0 (writeAtFut b off bufs o) := by
  unfold writeAtFut
  exact (calm_of_within_noIo (hinto.mono fun _ h => noIo_of_bufEff h)).bind fun io =>
    (calm_of_within_noIo ((Buf.ioBytes_within io).mono fun _ h => noIo_of_bufEff h)).bind
      fun bytes => calm_writeFut keptByBlobOps_true b off bytes (syncBit o)

/-- Dropping a counted `Arc` of a blob handle at `Blob.close` releases a reference, a step on
the count cell, and closes the blob at the release of the last reference. It returns calm. -/
theorem calm_arc_drop (a : Std.Arc Blob) : Calm0 (core.mem.drop_glue a) := by
  rw [Std.Arc.drop_glue_eq]
  refine (calm_of_within_noIo (Std.Arc.within_release a.strong fun _ => trivial)).bind
    fun last => ?_
  cases last
  · exact calm_pure ()
  · exact calm_close keptByBlobOps_true a.val

/-- The drop of a value with parts returns calm when each part does: where it returns, each
part returned in sequence (`M.result_dropParts_ok`), and calm accepts every other outcome. -/
theorem calmD_dropParts {I : Disk → Prop} :
    ∀ {cs : List (M Unit)}, (∀ c ∈ cs, CalmD I c) → CalmD I (M.dropParts cs)
  | [], _ => fun w hi hf hd _ => by
    rw [M.dropParts_nil, M.result_pure]
    exact ⟨hi, hf, hd⟩
  | c :: cs, h => fun w hi hf hd hne => by
    cases hr : (M.dropParts (c :: cs)).result w with
    | ok a w' =>
      obtain ⟨w₁, h1, h2⟩ := M.result_dropParts_ok hr
      have hc := h c List.mem_cons_self w hi hf hd (by rw [h1]; exact fun e => nomatch e)
      rw [h1] at hc
      have hcs := calmD_dropParts (fun d hd => h d (List.mem_cons_of_mem c hd)) w₁ hc.1 hc.2.1
        hc.2.2 (by rw [h2]; exact fun e => nomatch e)
      rw [h2] at hcs
      exact hcs
    | panic => trivial
    | ub => exact absurd hr hne
    | crash _ => trivial
    | div => trivial

/-- Dropping a writer at `Blob.close` drops the counted `Arc` of its blob handle
(`calm_arc_drop`), then its tip buffer, which works on buffer memory only, one stack entry
each. It returns calm. -/
theorem calm_drop_writer [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {Phase : Type} (x : Writer Blob Phase) :
    Calm0 (core.mem.drop_glue x) := by
  rw [PagedInv.drop_writer_eq]
  refine calmD_dropParts fun c hc => ?_
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl
  · exact calm_arc_drop x.blob
  · exact calm_of_within_noIo ((PagedTip.Laws.within_drop _).mono fun _ h => noIo_of_bufEff h)

theorem calm_drop_err [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {Phase β : Type} (x : Writer Blob Phase) (v : β) :
    Calm0 (do core.mem.drop_glue x; pure v : M β) :=
  (calm_drop_writer x).bind fun _ => calm_pure v

/-! ## Calmness of `SyncState` operations from a quiet state -/

/-- `SyncState::write_at` from a quiet state returns calm, for every `lent`. Premise: the
conversion of the argument performs buffer effects only. -/
theorem calm_writeAt_quiet_nil {Impl1 : Type} [core.marker.Destruct Impl1]
    [core.convert.Into Impl1 IoBufs] {st : SyncState}
    (hst : Quiet st) (b : Blob) (off : U64)
    (bufs : Impl1) (hinto : (core.convert.Into.into (T := IoBufs) bufs).Within Buf.BufEff)
    (o : commonware_runtime.WriteOptions) : Calm0 (writeAt st b off bufs o) := by
  have hio : Calm0 (core.convert.Into.into (T := IoBufs) bufs) :=
    calm_of_within_noIo (hinto.mono fun _ h => noIo_of_bufEff h)
  have hw : ∀ (io : IoBufs) o', Calm0 (writeAtFut b off io o') :=
    fun io o' => calm_writeAtFut b off io (PagedFoot.within_into_self io) o'
  unfold writeAt
  rw [calm_onDrops_iff]
  simp only [List.map_nil, M.unwinding_nil]
  rcases hst with rfl | rfl
  · simp only [waitPending, M.onDrops_bind, calm_onDrops_iff, pure_bind, blob_write_at_world,
      blob_sync]
    refine hio.bind fun io => ?_
    cases syncBit o
    · simp only [Bool.false_eq_true, ite_false]
      exact (calm_withDrops_iff.mpr (hw io o)).bind fun r => by cases r <;> exact calm_pure _
    · simp only [ite_true]
      exact (calm_withDrops_iff.mpr (hw io o)).bind fun _ => calm_pure _
  · simp only [waitPending, M.onDrops_bind, calm_onDrops_iff, pure_bind, blob_write_at_world,
      blob_sync]
    refine hio.bind fun io => ?_
    cases syncBit o
    · simp only [Bool.false_eq_true, ite_false]
      exact (calm_withDrops_iff.mpr (hw io o)).bind fun r => by cases r <;> exact calm_pure _
    · simp only [ite_true]
      refine (calm_withDrops_iff.mpr (hw io (withoutSync o))).bind fun r => ?_
      cases r with
      | Err e => exact calm_pure _
      | Ok _ =>
        exact (calm_withDrops_iff.mpr (calm_syncFut keptByBlobOps_true b)).bind fun r2 => by
          cases r2 <;> exact calm_pure _

/-- `calm_writeAt_quiet_nil` at every `lent`. -/
theorem calm_writeAt_quiet {Impl1 : Type} [core.marker.Destruct Impl1]
    [core.convert.Into Impl1 IoBufs] {st : SyncState} {lent : List (SyncState → M Unit)}
    (hst : Quiet st) (b : Blob) (off : U64)
    (bufs : Impl1) (hinto : (core.convert.Into.into (T := IoBufs) bufs).Within Buf.BufEff)
    (o : commonware_runtime.WriteOptions) : Calm0 (writeAt st b off bufs o lent) :=
  calmD_of_unwLe (writeAt_unwLe st b off bufs o lent)
    (calm_writeAt_quiet_nil hst b off bufs hinto o)

theorem calm_syncSt_quiet {st : SyncState} {lent : List (SyncState → M Unit)} (hst : Quiet st)
    (b : Blob) : Calm0 (syncSt st b lent) := by
  refine calmD_of_unwLe (syncSt_unwLe st b lent) ?_
  show Calm0 _
  unfold syncSt
  rw [calm_onDrops_iff]
  rcases hst with rfl | rfl
  · simp [waitPending, cleanB, M.onDrops_bind, calm_onDrops_iff]; exact calm_pure _
  · simp only [waitPending, M.onDrops_bind, calm_onDrops_iff, pure_bind, cleanB,
      Bool.false_eq_true, ite_false, blob_sync, List.map_nil, M.withDrops_nil, M.unwinding_nil]
    exact (calm_syncFut keptByBlobOps_true b).bind fun r => by
      cases r <;> exact calm_pure _

theorem calm_resizeSt_quiet {st : SyncState} {lent : List (SyncState → M Unit)} (hst : Quiet st)
    (b : Blob) (len : U64) : Calm0 (resizeSt st b len lent) := by
  refine calmD_of_unwLe (resizeSt_unwLe st b len lent) ?_
  show Calm0 _
  unfold resizeSt
  rw [calm_onDrops_iff]
  rcases hst with rfl | rfl <;>
  · simp only [waitPending, M.onDrops_bind, calm_onDrops_iff, pure_bind, blob_resize,
      List.map_nil, M.withDrops_nil, M.unwinding_nil]
    exact (calm_resizeFut keptByBlobOps_true b len).bind fun r => by
      cases r <;> exact calm_pure _

/-! ## Calmness of `sync`, `truncate` and `open` -/

open Commonware.Proofs.PagedBuild in
open Commonware.Proofs.PagedTip (un) in
/--
`Writer::sync` returns in an idle world with fresh tickets (on both `Ok` and `Err`) when started
with less than one page buffered and no sync in flight.

Premises: `Fields`, `SmallTip`, `Quiet` (no sync in flight).
Outcomes: Ok and Err leave `pending = []` and `Fresh`. Panic, crash, divergence and undefined
behaviour are not constrained here (`sync_spec` rules out panic, divergence and undefined
behaviour).
-/
theorem calm_sync [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {Phase : Type} (s : Writer Blob Phase) (hs : Fields s)
    (hsm : SmallTip s) (hq : Quiet s.sync_state) :
    Calm0 (Writer.sync.closure_0 s) := by
  have hlt : un s.buffer.len < psOf s := hsm
  have hpsU : (⟨(WriterEnv.pageSizeOf s.cache_ref).val.toUInt64⟩ : Usize) = psU s := rfl
  have hne := psU_ne_zero s hs.ps_pos
  have hdiv : Usize.div s.buffer.len (psU s) = pure (0 : Usize) := by
    rw [PagedTip.udiv _ _ (by rw [un_psU]; exact Nat.ne_of_gt hs.ps_pos), un_psU,
      Nat.div_eq_of_lt hlt]
    rfl
  have hgt0 : Usize.gt (0 : Usize) 0 = false := by decide
  have hps' : un s.buffer.page_size ≠ 0 := by rw [hs.tip_ps]; exact Nat.ne_of_gt hs.ps_pos
  have hlt' : un s.buffer.len < un s.buffer.page_size := by rw [hs.tip_ps]; exact hlt
  have hwp : ∀ lent : List (SyncState → M Unit),
      waitPending s.sync_state lent = M.onDrops [] (pure (.Ok (), s.sync_state)) := by
    intro lent
    rcases hq with h | h <;> simp [waitPending, h]
  have hno : ∀ e, Buf.BufEff e → NoIo e := fun _ h => noIo_of_bufEff h
  rw [sync_writer_eq]
  unfold syncW
  rw [calm_onDrop_iff]
  unfold Writer.flush_internal.closure_0
  simp only [M.onDrops_pure_bind, has_flush_work_eq s true hs.ps_pos, pure_bind, M.onDrops_bind,
    calm_onDrops_iff, M.unwinding_pure]
  cases hw : workB s true
  · simp only [Bool.false_eq_true, ite_false, pure_bind]
    refine (calm_syncSt_quiet hq s.blob.val).bind fun y => ?_
    obtain ⟨r2, st2⟩ := y
    cases r2 with
    | Err e => exact calm_drop_err _ _
    | Ok _ => exact calm_pure _
  · simp only [ite_true, bind_assoc, SyncState.wait_for_pending, pure_bind, wait_for_pending_eq,
      Future.await, hwp, M.onDrops_bind, calm_onDrops_iff, core.ops.try_trait.Try.branch,
      is_clean_eq, M.unwinding_pure]
    cases hc : cleanB s.sync_state <;>
      simp only [Bool.false_eq_true, ite_false, ite_true, WriterEnv.page_size, widen_usize_eq,
        pure_bind, bind_assoc, PagedTip.len_eq, hpsU, hne, massert, Bool.not_false, hdiv,
        PathEnv.as_ref, hgt0, step_cp, M.unwinding_pure, core.option.Option.as_ref]
    all_goals (
      refine calmD_of_unwLe (M.UnwLe.bind (drain_small_unwLe s.buffer hps' hlt' _)
        fun _ => .refl _) ?_
      have hdr := drain_small s.buffer hps' hlt' (A := NoIo) (B := fun _ => False) hno
      refine calm_bind_until (calm_of_within_noIo (within_of_until hdr)) hdr fun y hy => ?_
      obtain ⟨d, b'⟩ := y
      obtain ⟨hb', hd⟩ := hy
      dsimp only at hb' hd
      subst hb'
      refine (calm_unw (calm_of_within_noIo (within_partial _ hno))).bind fun t => ?_
      refine (calm_unw (calm_of_within_noIo
        (within_to_physical_pages_empty _ d hd _ _ _ _ hno))).bind fun z => ?_
      refine (calm_unw (calm_of_within_noIo ((Buf.bufs_is_empty_within _).mono hno))).bind
        fun e => ?_
      split
      · first
          | exact calm_unw calm_panic
          | exact calm_unw_panic_bind
          | (simp only [M.panic_bind]; exact calm_panic)
      simp only [bind_assoc]
      refine (calm_unw (calm_of_within_noIo (within_add _ _))).bind fun _ => ?_
      refine (calm_unw (calm_of_within_noIo (within_mul _ _))).bind fun _ => ?_
      simp only [widen_u64_eq, pure_bind, M.unwinding_pure]
      refine (calm_unw (calm_of_within_noIo (within_mul _ _))).bind fun _ => ?_
      split
      case isFalse =>
        first
          | exact calm_unw calm_panic
          | exact calm_unw_panic_bind
          | (simp only [M.panic_bind]; exact calm_panic)
      simp only [sync_eq, dont_cache_eq, sync_or_dont_cache, SyncState.write_at, write_at_eq,
        pure_bind, bind_assoc, ite_true, M.unwinding_pure]
      refine (calm_writeAt_quiet hq s.blob.val _ _ (PagedFoot.within_into_self _) _).bind
        fun y => ?_
      obtain ⟨r2, st2⟩ := y
      cases r2 <;>
        simp only [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
          pure_bind, bind_assoc, core.ops.try_trait.Try.branch, M.unwinding_pure]
      all_goals (
        refine (calm_unw (calm_of_within_noIo ((Buf.drop_bufs_within _).mono hno))).bind
          fun _ => ?_
        first | exact calm_pure _ | exact calm_drop_err _ _))

/-- Push a `Calm0` goal through lets, binds, branches, pure leaves and `readAtFut`. -/
macro "cauto" : tactic => `(tactic| repeat' (first
  | (with_reducible refine calm_of_within_noIo ?_; wleaf)
  | with_reducible exact calm_readAtFut _ _ _
  | (dsimp only)
  | with_reducible refine FixedJournal.R3W.CalmD.bind ?_ fun _ => ?_
  | split))

theorem calm_get_page [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : Blob) (q ps : U64) (o : commonware_runtime.ReadOptions) :
    Calm0 (get_page_with_checksum_from_blob.closure_0 b q ps o) := by
  unfold get_page_with_checksum_from_blob.closure_0
  simp only [M.onDrops_pure_bind, calm_onDrops_iff, blob_read_at_world, pure_bind]
  cauto
  all_goals first | exact M.within_pure _ | wauto

theorem calm_shrunkPage [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) (hq : Quiet s.sync_state)
    (page ps : U64) (newLen : U16) (newCrc : U32) (old : ActiveChecksum)
    {lent : List (Writer Blob Recovering → M Unit)} :
    Calm0 (shrunkPage s page ps newLen newCrc old lent) := by
  refine calmD_of_unwLe (shrunkPage_unwLe s page ps newLen newCrc old lent) ?_
  show Calm0 _
  unfold shrunkPage
  rw [calm_onDrops_iff]
  simp only [List.map_nil]
  split
  · exact calm_pure _
  · split
    · exact calm_pure _
    · refine calm_bind_until
        (calm_writeAt_quiet hq s.blob.val _ _ (PagedFoot.within_into_vec _) _)
        (until_writeAt_quiet (B := fun _ => False) (lent := []) (tkOk_of_quiet hq) s.blob.val _ _
          (PagedFoot.within_into_vec _) (within_drop_vec _) (fun _ h => nomatch h) _)
          fun x1 h1 => ?_
      obtain ⟨r1, st1⟩ := x1
      cases r1 with
      | Err e => exact calm_pure _
      | Ok _ =>
        have hq1 : Quiet st1 := (h1.2 rfl).1
        refine calm_bind_until
          (calm_writeAt_quiet hq1 s.blob.val _ _ (PagedFoot.within_into_vec _) _)
          (until_writeAt_quiet (B := fun _ => False) (lent := []) h1.1 s.blob.val _ _
            (PagedFoot.within_into_vec _) (within_drop_vec _) (fun _ h => nomatch h) _)
            fun x2 h2 => ?_
        obtain ⟨r2, st2⟩ := x2
        cases r2 with
        | Err e => exact calm_pure _
        | Ok _ =>
          have hq2 : Quiet st2 := (h2.2 rfl).1
          dsimp only
          split
          · exact calm_pure _
          · exact (calm_writeAt_quiet hq2 s.blob.val _ _ (PagedFoot.within_into_vec _) _).bind
              fun x3 => by
                obtain ⟨r3, st3⟩ := x3
                cases r3 <;> exact calm_pure _

theorem calm_shrinkFinish [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) (hq : Quiet s.sync_state)
    (q r ps tail : U64) : Calm0 (shrinkFinish s q r ps tail) := by
  unfold shrinkFinish
  refine calm_ite _ (fun _ => ?_) (fun _ =>
    (calm_of_within_noIo (within_replace _ _ _)).bind fun _ => calm_pure _)
  unfold shrinkToPartial
  rw [M.onDrops_bind, calm_onDrops_iff]
  simp only [get_page_with_checksum_from_blob, ArcBlob.get_page_eq, pure_bind, bind_assoc]
  refine (calm_withDrops_iff.mpr (calm_get_page s.blob.val q ps _)).bind fun res => ?_
  cases res with
  | Err e => simp only [pure_bind]; exact calm_drop_err _ _
  | Ok p =>
    obtain ⟨buf, old⟩ := p
    have hbuf : Calm0 (core.mem.drop_glue buf) :=
      calm_of_within_noIo ((Buf.drop_buf_within buf).mono fun _ h => noIo_of_bufEff h)
    simp only [Buf.buf_len'_eq, pure_bind]
    by_cases hltb : U64.lt (Usize.toU64 ⟨(Buf.blen buf).toUInt64⟩) r = true
    · simp only [hltb, ite_true, pure_bind, bind_assoc]
      exact hbuf.bind fun _ => calm_drop_err _ _
    · simp only [hltb, Bool.false_eq_true, ite_false, bind_assoc]
      refine (calm_of_within_noIo (within_as_ref buf)).bind fun page => ?_
      refine (calm_of_within_noIo (within_index_to _ _)).bind fun data => ?_
      refine (calm_of_within_noIo (within_replace _ _ _)).bind fun x => ?_
      refine (calm_shrunkPage (s.withPageBuf q x.2) hq q ps _ _ old).bind
        fun y => ?_
      obtain ⟨ry, sy⟩ := y
      cases ry with
      | Err e => simp only [pure_bind, bind_assoc]; exact hbuf.bind fun _ => calm_drop_err _ _
      | Ok a => simp only [pure_bind, bind_assoc]; exact hbuf.bind fun _ => calm_pure _

theorem calm_shrinkResize [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) (hq : Quiet s.sync_state)
    (q r ps tail newSize cur : U64) : Calm0 (shrinkResize s q r ps tail newSize cur) := by
  unfold shrinkResize
  refine calm_ite _ (fun _ => ?_) (fun _ => calm_shrinkFinish s hq q r ps tail)
  refine calm_bind_until (calm_resizeSt_quiet hq s.blob.val newSize)
    (until_resizeSt_quiet (B := fun _ => False) (tkOk_of_quiet hq) s.blob.val newSize
      fun e he st => by
        rw [List.mem_singleton] at he
        subst he
        exact within_drop_writer within_drop_close { s with sync_state := st })
    fun x hx => ?_
  obtain ⟨rx, sx⟩ := x
  cases rx with
  | Err e => exact calm_drop_err _ _
  | Ok _ => exact calm_shrinkFinish { s with sync_state := sx } (Or.inr (hx.2 rfl)) q r ps tail

theorem calm_shrink [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) {w0 : World} (hs : Shape s w0) (hsm : SmallTip s)
    (hfit : Fits s) (hq : Quiet s.sync_state) (target : U64) :
    Calm0 (Writer_Recovering.shrink.closure_0 s target) := by
  rw [shrink_eq]
  unfold shrinkM
  rw [calm_onDrop_iff]
  dsimp only
  split
  · exact calm_drop_err s _
  · refine calm_bind_until (calm_withDrops_iff.mpr (calm_sync s hs.fields hsm hq))
      (M.until_withDrops (M.forall_within_cons (M.within_pure _) M.forall_within_nil)
        (until_sync_shape (B := fun _ => False) within_drop_close s hs.fields hsm hfit
          (tkOk_of_quiet hq)))
      fun r1 h1 => ?_
    cases r1 with
    | Err e => exact calm_pure _
    | Ok s1 =>
      obtain ⟨_, _, _, _, _, hcl1, _, _⟩ := h1 s1 rfl
      unfold shrinkSynced
      dsimp only
      repeat' (first
        | exact calm_panic
        | exact calm_drop_err s1 _
        | exact calm_shrinkResize s1 (Or.inl hcl1) _ _ _ _ _ _
        | split)

/--
`Recovery::truncate` returns in an idle world with fresh tickets (on both `Ok` and `Err`) when
started with less than one page buffered and no sync in flight.

Premises: `Shape`, `SmallTip`, `Fits`, `Quiet` (no sync in flight).
Outcomes: Ok and Err leave `pending = []` and `Fresh`. Panic, crash, divergence and undefined
behaviour are not constrained here (`truncate_sync_spec` rules out panic, divergence and undefined
behaviour).
-/
theorem calm_truncate [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) (size : U64) {w0 : World} (hs : Shape s w0)
    (hsm : SmallTip s)
    (hfit : Fits s) (hq : Quiet s.sync_state) :
    Calm0 (Writer_Recovering.truncate.closure_0 s size) := by
  obtain ⟨v, hv, hvn⟩ := size_eq_sizeOf hs hsm hfit
  rw [truncate_eq]
  unfold truncateM
  rw [calm_onDrop_iff, hv, pure_bind, u64_lt, hvn]
  by_cases hlt : size.toNat < PagedInv.sizeOf s
  · simp only [hlt, decide_true, ite_true]
    refine calm_bind_until (calm_shrink s hs hsm hfit hq size)
      (until_shrink_shape (B := fun _ => False) within_drop_close s hs.fields hsm hfit
        (tkOk_of_quiet hq) size hlt) fun r hr => ?_
    cases r with
    | Err e => exact calm_pure _
    | Ok s1 =>
      obtain ⟨_, hs1, hsm1, hfit1, hq1⟩ := hr s1 rfl
      exact calm_sync s1 hs1 hsm1 hq1
  · simp only [hlt, decide_false, Bool.false_eq_true, ite_false]
    exact calm_sync s hs.fields hsm hq

/-- `read_last_valid_page` awaits every read it issues, so it returns calm. -/
theorem calm_read_last_valid_page [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : Blob) (size ps : U64) :
    Calm0 (Writer_Append.read_last_valid_page.closure_0 b size ps) := by
  unfold Writer_Append.read_last_valid_page.closure_0
  simp only [M.onDrops_pure_bind, calm_onDrops_iff, blob_read_at_world, pure_bind]
  cauto
  refine calm_rustLoop (fun st => ?_) _
  obtain ⟨b', ps', pps', lpe, inv⟩ := st
  cauto
  all_goals first | exact M.within_pure _ | wauto

/-- The drop of the partial page that the scan of `open` returned works on buffer memory only,
so it returns calm. -/
theorem calm_drop_part [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (part : Option (commonware_runtime.iobuf.buf.IoBuf × ActiveChecksum × Bool)) :
    Calm0 (core.mem.drop_glue part) := by
  cases part with
  | none => exact calm_pure ()
  | some x =>
    obtain ⟨buf, a, i⟩ := x
    show Calm0 (M.dropParts [core.mem.drop_glue buf,
      M.dropParts [core.mem.drop_glue a, core.mem.drop_glue i]])
    refine calmD_dropParts fun c hc => ?_
    simp only [List.mem_cons, List.mem_nil_iff, or_false] at hc
    rcases hc with rfl | rfl
    · exact calm_of_within_noIo ((Buf.drop_buf_within buf).mono fun _ h => noIo_of_bufEff h)
    · refine calmD_dropParts fun c hc => ?_
      simp only [List.mem_cons, List.mem_nil_iff, or_false] at hc
      rcases hc with rfl | rfl <;> exact calm_pure ()

/--
`Recovery::open` returns in an idle world with fresh tickets (on both `Ok` and `Err`), for every
blob, size, capacity and cache.

Premises: none.
Outcomes: Ok and Err leave `pending = []` and `Fresh`. Panic, crash, divergence and undefined
behaviour are not constrained here (`open_spec` rules out panic, divergence and undefined
behaviour).
-/
theorem calm_open [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef) :
    Calm0 (Writer_Recovering.«open».closure_0 b size cap cr) := by
  rw [open_eq, calm_onDrop_iff]
  refine (calm_of_within_noIo (Std.Arc.within_new b fun _ => trivial)).bind fun a => ?_
  have hfail : ∀ e, Calm0 (failOpen a e) := fun e =>
    (calm_arc_drop a).bind fun _ => calm_pure _
  unfold openM
  refine calm_withDrop_bind_iff.mpr ?_
  refine (calm_read_last_valid_page a.val size _).bind fun r => ?_
  cases r with
  | Err e => exact hfail e
  | Ok x =>
    let ps : U64 := (PagedBuild.WriterEnv.pageSizeOf cr).val.toUInt64
    have hfailP : ∀ e, Calm0 (failPart a x.1 e) := fun e => by
      unfold failPart
      exact (calm_drop_part x.1).bind fun _ => hfail e
    have htrim : Calm0 (if x.2.2 = true then
        trim [core.mem.drop_glue x.1, core.mem.drop_glue a] a.val ps x.2.1
        else pure (.Ok ())) := by
      refine calm_ite _ (fun _ => ?_) (fun _ => calm_pure _)
      unfold trim
      simp only [blob_resize, blob_sync, pure_bind]
      refine (calm_of_within_noIo (within_add (T := U64) _ _)).bind fun _ => ?_
      refine (calm_of_within_noIo (within_mul (T := U64) _ _)).bind fun _ => ?_
      refine calm_withDrops_bind_iff.mpr ?_
      exact (calm_resizeFut keptByBlobOps_true a.val _).bind fun r2 => by
        cases r2
        · exact calm_withDrops_iff.mpr (calm_syncFut keptByBlobOps_true a.val)
        · exact calm_pure _
    refine htrim.bind fun t => ?_
    cases t with
    | Err e => exact hfailP e
    | Ok _ =>
      unfold openTail
      refine (calm_of_within_noIo (within_adjusted_capacity _ _)).bind fun _ => ?_
      have hq0 : Quiet (if x.2.2 = true then SyncState.Clean else SyncState.Dirty) := by
        cases x.2.2 <;> simp [Quiet]
      have hzero : Calm0 (match x.1 with
          | some (_, c, false) =>
            zeroSlot [core.mem.drop_glue x.1, core.mem.drop_glue a]
              (if x.2.2 = true then .Clean else .Dirty) a.val ps x.2.1 c
          | _ => pure (.Ok (), if x.2.2 = true then .Clean else .Dirty)) := by
        split
        · unfold zeroSlot
          simp only [write_at_eq, calm_withDrops_iff]
          refine (calm_of_within_noIo (within_add (T := U64) _ _)).bind fun _ => ?_
          refine (calm_of_within_noIo (within_mul (T := U64) _ _)).bind fun _ => ?_
          refine (calm_of_within_noIo (within_sub (T := U64) _ _)).bind fun _ => ?_
          refine (calm_of_within_noIo (within_add (T := U64) _ _)).bind fun _ => ?_
          exact calm_withDrops_iff.mpr
            (calm_writeAt_quiet hq0 a.val _ _ (PagedFoot.within_into_vec _) _)
        · exact calm_pure _
      refine hzero.bind fun z => ?_
      obtain ⟨rz, stz⟩ := z
      cases rz with
      | Err e => exact hfailP e
      | Ok _ =>
        exact calm_of_within_noIo (within_of_until
          (until_finish (A := NoIo) (B := fun _ => False) a cr _ _ _ _ _
            (fun _ h => noIo_of_bufEff h) (Or.inl fun _ ⟨_, h⟩ => h ▸ trivial)))

/-! ## Strengthened contracts with calm error returns -/

/--
`Writer::sync` at `Blob.close` with calm returns: `syncPost` plus `pending = []` and `Fresh`
on both `Ok` and `Err` returns (when started with no sync in flight).

Premises: `Inv`, `Fits`, `SmallTip`, `Quiet` (no sync in flight).
Outcomes.
- Ok: `syncPost`, nothing pending and fresh tickets.
- Err: `crashOk`, nothing pending and fresh tickets.
- Panic: never. Crash: `crashOk`. Divergence: never.
-/
theorem sync_spec_calm [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {Phase : Type} (s : Writer Blob Phase) (w : World) (g : Ghost)
    (hinv : Inv s w g) (hfit : Fits s) (hsm : SmallTip s) (hq : Quiet s.sync_state) :
    wp (Writer.sync.closure_0 s)
      { ok := fun r w' => (syncPost w s g).ok r w' ∧ w'.pending = [] ∧ w'.Fresh
        panic := False
        crash := (syncPost w s g).crash
        div := False } w := by
  have hi : w.pending = [] := by
    rcases hq with h | h <;> (have hr := hinv.rel; rw [h] at hr; cases hr; assumption)
  have h1 := sync_spec blobDropSafe_close s w g hinv hfit hsm
  have h2 := calm_sync s hinv.shape.fields hsm hq w hi hinv.held.fresh trivial
  exact wp_mono (wp_and_wpd h1 h2) (fun _ _ h => ⟨h.1, h.2.1, h.2.2.1⟩) (fun h => h.1)
    (fun _ h => h.1) (fun h => h.1)

/--
`Recovery::truncate` at `Blob.close` with calm returns: `truncatePost` plus `pending = []` and
`Fresh` on both `Ok` and `Err` returns (when started with no sync in flight).

Premises: `Inv`, `SmallTip`, `Fits`, `Quiet` (no sync in flight).
Outcomes.
- Ok: `truncatePost`, nothing pending and fresh tickets.
- Err: every crash state holds `TruncCut`, nothing pending and fresh tickets.
- Panic: never. Crash: every crash state holds `TruncCut`. Divergence: never.
-/
theorem truncate_spec_calm [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) (w : World) (g : Ghost) (size : U64)
    (hinv : Inv s w g) (hsm : SmallTip s) (hfit : Fits s) (hq : Quiet s.sync_state) :
    wp (Writer_Recovering.truncate.closure_0 s size)
      { ok := fun r w' => (truncatePost w s g size).ok r w' ∧ w'.pending = [] ∧ w'.Fresh
        panic := False
        crash := (truncatePost w s g size).crash
        div := False } w := by
  have hi : w.pending = [] := by
    rcases hq with h | h <;> (have hr := hinv.rel; rw [h] at hr; cases hr; assumption)
  have h1 := truncate_sync_spec blobDropSafe_close size hinv hsm hfit
  have h2 := calm_truncate s size hinv.shape hsm hfit hq w hi hinv.held.fresh trivial
  exact wp_mono (wp_and_wpd h1 h2) (fun _ _ h => ⟨h.1, h.2.1, h.2.2.1⟩) (fun h => h.1)
    (fun _ h => h.1) (fun h => h.1)

/-! ## Discharge of `R3W.PagedLocal` -/

/--
`R3W.PagedLocal` holds for the generated `Writer::sync`, `Recovery::truncate` and
`Recovery::open` at the model storage and real destructor `Blob.close`: each stays on its blob
handle (`OnBlob`) and awaits every request it issues, where it has a meaning (`CalmD`).

Premises: none.
Outcomes: per `R3W.Local`, every effect is within `OnBlob` and every normal return from an idle
fresh world leaves an idle fresh world.
-/
theorem pagedLocal [LawProof.OwnerDropsRun RawBytes.callerOwners] : PagedLocal :=
  ⟨fun s _ hs hsm _ hq =>
    ⟨(within_of_until (until_sync (B := fun _ => False) within_drop_close s hs.fields hsm
        (tkOk_of_quiet hq))).mono (fun _ => onBlob_of_ownBlob),
      calm_sync s hs.fields hsm hq⟩,
   fun s size _ hs hsm hfit hq =>
    ⟨(within_truncate_close s hs hsm hfit (tkOk_of_quiet hq) size).mono
        (fun _ => onBlob_of_ownBlob),
      calm_truncate s size hs hsm hfit hq⟩,
   fun b size cap cr =>
    ⟨(within_open_close b size cap cr).mono (fun _ => onBlob_of_openFoot),
      calm_open b size cap cr⟩⟩

end Commonware.Proofs.PagedLocal
