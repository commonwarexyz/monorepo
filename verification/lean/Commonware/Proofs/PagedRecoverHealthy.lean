import Commonware.Proofs.PagedWriterHealthy
import Commonware.Proofs.PagedWriterOpen

/-!
# Healthy runs of the recovery calls of the paged writer

On a healthy run (`M.Healthy`, `Runtime/Healthy.lean`) no storage request fails, the process is
not killed and every sleeping task is woken. The safety lemmas of `Recovery::open`, the forward
scan and `Recovery::truncate` allow an error at every request. The lemmas here are their
healthy twins: on a healthy run each call returns Ok. A twin states only that, and the safety lemma
says with what (`wph_and_wp`).

```text
 lemma                  program                          on a healthy run
 wph_rustLoop_variant   a loop with a variant            every body run keeps the invariant
 wph_readAtFut          Blob::read_at, awaited           Ok with the bytes of a range in the file
 wph_readLast           the backward scan of open        Ok: every read is a page in the file
 wph_blob_resize        Blob::resize, awaited            Ok, the resize logged
 wph_trim               the trim of an invalid tail      Ok: a resize inside the file, a sync
 wph_zero               the zeroing of a checksum slot   Ok: one SYNC write inside the file
 wph_open               Recovery::open                   Ok
```

`wph_scan` (`PagedRecoverHealthyScan.lean`) is the twin of the forward scan. A twin of
`Recovery::truncate` needs the shrink path: a page read whose checksum must cover the target,
the three SYNC writes of `sync_shrunk_page`, a resize and two syncs.
-/

namespace Commonware.Proofs.PagedRecover

open Commonware Commonware.Runtime Commonware.Glue

variable {α : Type}

/-! ## Loops -/

/-- Every unfolding of `p` lies below some unfolding of `q`: a healthy run of `q` is a healthy
run of `p`. -/
theorem healthy_of_le {p q : M α} {w : World} (hle : ∀ n, ∃ k, (p.tree n).le (q.tree k))
    (h : q.Healthy w) : p.Healthy w := by
  obtain ⟨hs, B, hb⟩ := h
  refine ⟨fun n => ?_, B, fun n => ?_⟩
  · obtain ⟨k, hk⟩ := hle n
    exact Prog.StepsOk.of_le hk (hs k)
  · obtain ⟨k, hk⟩ := hle n
    exact Nat.le_trans (Prog.misses_le_of_le hk w) (hb k)

/-- One iteration of a loop: a healthy run of the loop is a healthy run of its body followed by
the rest of the loop. -/
theorem healthy_unfold {S R : Type} {body : S → M (S ⊕ R)} {init : S} {w : World}
    (h : (rustLoop body init).Healthy w) :
    (do
      match ← body init with
      | .inl s => rustLoop body s
      | .inr r => pure r : M R).Healthy w :=
  healthy_of_le (q := rustLoop body init) (fun n => ⟨n + 1, by
    refine Prog.bind_le ((body init).mono n) fun x => ?_
    cases x with
    | inl s' => exact rustLoop.go_le_fuel body n n s'
    | inr r => exact Prog.le_refl _⟩) h

/-- Invariant rule with a variant for a loop on healthy runs: a measure that drops on every back
edge. The loop ends, so the post owes divergence only where the body itself diverges. -/
theorem wph_rustLoop_variant {S R : Type} {body : S → M (S ⊕ R)} {Q : Post R}
    (Inv : S → World → Prop) (measure : S → World → Nat)
    (hstep : ∀ s w, Inv s w →
      wph (body s) (Q.loop fun s' w' => Inv s' w' ∧ measure s' w' < measure s w) w)
    {init : S} {w : World} (h0 : Inv init w) : wph (rustLoop body init) Q w := by
  intro hH
  refine wp_rustLoop_variant (fun s w => Inv s w ∧ (rustLoop body s).Healthy w) measure ?_
    ⟨h0, hH⟩
  rintro s w ⟨hs, hh⟩
  have hu := healthy_unfold hh
  refine wp_mono (wp_result (hstep s w hs hu.left)) ?_ id (fun _ => id) id
  rintro x w' ⟨hx, hr⟩
  cases x with
  | inl s' => exact ⟨⟨hx.1, hu.right hr⟩, hx.2⟩
  | inr r => exact hx

/-! ## A read -/

/-- On a healthy run a read issued in an idle world and then awaited is answered 0: no injected
failure, and the process does not die there. -/
theorem tape_zero_awaitBytes {w : World} (hi : w.pending = []) (req : Request)
    (hr : req.instant = false) (hH : (M.issue req >>= fun t => awaitBytes t).Healthy w) :
    w.tape w.pos = 0 := by
  have h2 := M.Healthy.right hH (M.result_op_ok.mpr (World.exec_issue_idle hi req hr))
  unfold awaitBytes awaitReply at h2
  exact (World.execOk_wait_single (w := { w with
      pending := [⟨w.next, req, w.disk.mark req⟩]
      next := w.next + 1
      trace := w.trace ++ [.issued w.next req] }) rfl).mp (M.Healthy.op_bind h2.left)

/--
`Blob::read_at` on a healthy run (`wp_readAtFut`): Ok with the bytes of the range.

Premises: nothing in flight, a fresh world, the handle open on the file `f`, the handles `hs`
valid, and a range inside the visible bytes whose length a buffer can have and whose physical
end is a `u64`. `hok`: as the Ok case of `wp_readAtFut`, the bytes those of the range.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_readAtFut {w : World} (hi : w.pending = []) (hf : w.Fresh) {b : Blob} {f : File}
    (hh : w.disk.handle? b.id = some f) (off : U64) (len : Usize) {hs : List Buf.Handle}
    (hb : Buf.Bufs w hs) (hin : off.toNat + len.val.toNat ≤ f.visible.size)
    (hlen : len.val.toNat ≤ bufMax) (hend : off.toNat + dataOffset + len.val.toNat ≤ u64Max)
    {Q : Post (RRes commonware_runtime.iobuf.bufs.IoBufsMut)}
    (hok : ∀ y w', Buf.Bufs w' (.muts y :: hs) →
      Buf.view w' (.muts y) = some (f.visible.extract off.toNat (off.toNat + len.val.toNat)) →
      Buf.Stays [] (w.after (.read b.id off.toNat len.val.toNat)) w' →
      Buf.FootFrom [] (w.after (.read b.id off.toNat len.val.toNat)) w' [.muts y] →
      Buf.Keeps (Buf.foot (w.after (.read b.id off.toNat len.val.toNat)) hs)
        (w.after (.read b.id off.toNat len.val.toNat)) w' →
      Buf.Unmoved hs (w.after (.read b.id off.toNat len.val.toNat)) w' →
      Q.ok (.Ok y) w') :
    wph (readAtFut b off len) Q w := by
  intro hH
  have h0 : w.tape w.pos = 0 :=
    tape_zero_awaitBytes hi (.read b.id off.toNat len.val.toNat) rfl hH.left
  refine wp_readAtFut hi hf (by rw [hh]; exact fun h => nomatch h) off len hb
    (fun h1 => absurd (h0.symm.trans h1) (by decide)) (fun _ e he => ?_)
    (fun _ data hr y w' hb' hv hs' hff hk hu => ?_)
  · exfalso
    rcases completion_read_err hh he with ⟨c, hc, -⟩ | ⟨-, hc⟩ | ⟨-, hc⟩
    · rw [h0] at hc
      cases hc
    · omega
    · omega
  · obtain ⟨rfl, -⟩ := completion_read_ok hh hr
    exact hok y w' hb' hv hs' hff hk hu


/-! ## The backward scan of `Recovery::open` -/

section readLast

open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf IoBufMut)
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedRead
open Commonware.Proofs.Glue.Laws (keeps_all_of_stays stays_fresh_trans footFrom_trans)
open Commonware.Proofs.PagedOpen

/--
`read_last_valid_page` on a healthy run (`wp_readLast`): Ok.

Premises: as `wp_readLast`, and `blob_size` is at most the visible bytes and inside the file
limit: every page it reads lies in the file.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_readLast {w : World} {b : Blob} {f : File} (hi : w.pending = []) (hf : w.Fresh)
    (hh : w.disk.handle? b.id = some f) (size ps : U64) (hps : ps.toNat + 12 < 2 ^ 64)
    (hsz : size.toNat ≤ f.visible.size) (hfit : size.toNat + dataOffset ≤ fileMax)
    {hs : List Buf.Handle} (hb0 : Buf.Bufs w hs) :
    wph (Writer_Append.read_last_valid_page.closure_0 b size ps)
      { ok := fun r _ => ∃ o, r = .Ok o } w := by
  have hpps : (ps.toNat + 12).toUInt64.toNat = ps.toNat + 12 := toNat_toUInt64 hps
  have h12 : (12 : U64).toNat = 12 := rfl
  have hne : ((ps.toNat + 12).toUInt64 == (0 : U64)) = false := by
    rw [u64_beq_eq, hpps]; simp
  have hmod : (size.toNat % (ps.toNat + 12)).toUInt64.toNat = size.toNat % (ps.toNat + 12) :=
    toNat_toUInt64 (Nat.lt_of_le_of_lt (Nat.mod_le _ _) size.toNat_lt)
  have hsub : size.toNat - size.toNat % (ps.toNat + 12) < 2 ^ 64 :=
    Nat.lt_of_le_of_lt (Nat.sub_le _ _) size.toNat_lt
  unfold Writer_Append.read_last_valid_page.closure_0
  simp only [pure_bind, u64_add_eq (x := ps) (y := 12) (by rw [h12]; exact hps), h12, hne,
    Bool.not_false, massert, ite_true, u64_rem_eq (x := size) (y := (ps.toNat + 12).toUInt64)
      (by rw [hpps]; omega), hpps,
    u64_sub_eq (x := size) (y := (size.toNat % (ps.toNat + 12)).toUInt64)
      (by rw [hmod]; exact Nat.mod_le _ _), hmod]
  refine wph_rustLoop_variant
    (fun s w' => s.1 = b ∧ s.2.1 = ps ∧ s.2.2.1 = (ps.toNat + 12).toUInt64 ∧ ScanKept w w' hs ∧
      ∃ k, s.2.2.2.1.toNat = k * (ps.toNat + 12) ∧ k * (ps.toNat + 12) ≤ size.toNat)
    (fun s _ => s.2.2.2.1.toNat) ?_ ?_
  · rintro ⟨b', ps', pps', lpe, inv⟩ w1 ⟨hb, hps', hpps', hro, k, hk, hkle⟩
    simp only at hb hps' hpps' hk
    subst hb hps' hpps'
    by_cases h0 : lpe = 0
    · subst h0
      simp only [bne_self_eq_false, Bool.false_eq_true, ite_false]
      exact wph_pure ⟨_, rfl⟩
    · have hk1 : 1 ≤ k := by
        rcases Nat.eq_zero_or_pos k with h | h
        · subst h
          exact absurd (u64_ext (by rw [hk]; simp)) h0
        · exact h
      have hle : ps'.toNat + 12 ≤ lpe.toNat := by
        rw [hk]; exact Nat.le_mul_of_pos_left _ hk1
      have hne0 : (lpe != 0) = true := by simp [h0]
      simp only [hne0, ite_true, u64_sub_eq (x := lpe) (y := (ps'.toNat + 12).toUInt64)
        (by rw [hpps]; exact hle), hpps, pure_bind, blob_read_at_world, u64_toUsize]
      have hdef : core.default.Default.default (Self := commonware_runtime.ReadOptions) =
          pure ⟨⟨0⟩⟩ := rfl
      have hoff : (lpe.toNat - (ps'.toNat + 12)).toUInt64.toNat = (k - 1) * (ps'.toNat + 12) := by
        rw [toNat_toUInt64 (Nat.lt_of_le_of_lt (Nat.sub_le _ _) lpe.toNat_lt), hk,
          Nat.sub_mul, Nat.one_mul]
      rw [hdef, pure_bind]
      have hh1 : w1.disk.handle? b'.id = some f := by rw [hro.disk]; exact hh
      have hkk : (k - 1) * (ps'.toNat + 12) + (ps'.toNat + 12) = k * (ps'.toNat + 12) := by
        rw [← Nat.succ_mul, Nat.succ_eq_add_one, Nat.sub_add_cancel hk1]
      refine wph_bind (wph_readAtFut hro.idle hro.fresh hh1 _ _ hro.bufs ?_ ?_ ?_
        fun y w2 hb2 hv2 hs2 hf2 _ hu2 => ?_)
      · show (lpe.toNat - (ps'.toNat + 12)).toUInt64.toNat + (ps'.toNat + 12).toUInt64.toNat ≤ _
        rw [hoff, hpps, hkk]; omega
      · show (ps'.toNat + 12).toUInt64.toNat ≤ bufMax
        rw [hpps]; unfold bufMax; unfold fileMax at hfit; omega
      · show (lpe.toNat - (ps'.toNat + 12)).toUInt64.toNat + dataOffset +
          (ps'.toNat + 12).toUInt64.toNat ≤ u64Max
        rw [hoff, hpps]; unfold u64Max; unfold fileMax at hfit; omega
      have hsize : (f.visible.extract ((lpe.toNat - (ps'.toNat + 12)).toUInt64.toNat)
          ((lpe.toNat - (ps'.toNat + 12)).toUInt64.toNat +
            (ps'.toNat + 12).toUInt64.toNat)).size = ps'.toNat + 12 := by
        rw [Array.size_extract, hoff, hpps, hkk]; omega
      generalize f.visible.extract _ _ = data at hv2 hsize
      dsimp only [Post.bindH]
      simp only [core.ops.try_trait.Try.branch, pure_bind]
      -- The page as a buffer: coalesce, freeze, then its bytes.
      have hn : ∀ v, Buf.view w2 (.muts y) = some v → v.size < 2 ^ 63 := fun _ hv => by
        rw [hv2] at hv; cases hv; unfold fileMax dataOffset at hfit; omega
      refine wph_bind_wp (Buf.wp_and (Buf.wp_and (Buf.coalesce hb2 hn)
        (Buf.coalesce_stays y w2 hb2)) (Buf.coalesce_fresh y w2 hb2)) ?_ (fun h => h.1.1.elim)
        (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
      rintro m w3 ⟨⟨⟨hb3, hv3, -, hu3⟩, hs3⟩, hf3⟩
      refine wph_bind_wp (Buf.wp_and (Buf.wp_and (Buf.wp_and (Buf.freeze hb3)
        (Buf.freeze_stays m w3 hb3)) (Buf.freeze_fresh m w3 hb3)) (Buf.freeze_lone hb3)) ?_
        (fun h => h.1.1.1.elim) (fun _ h => h.1.1.1.elim) (fun h => h.1.1.1.elim)
      rintro buf w4 ⟨⟨⟨⟨hb4, hv4, -, hu4⟩, hs4⟩, hf4⟩, hl4⟩
      have hs13 := stays_fresh_trans hs2 hf2 hs3
      have hf13 := footFrom_trans hf2 hf3 hs2.2.2.2.2.2.2.2.2.2.1
      have hs14 := stays_fresh_trans hs13 hf13 hs4
      have hf14 := footFrom_trans hf13 hf4 hs13.2.2.2.2.2.2.2.2.2.1
      have hu14 : Buf.Unmoved hs _ w4 := fun x hx => (hu4 x hx).trans ((hu3 x hx).trans (hu2 x hx))
      have hvb : Buf.view w4 (.buf buf) = some data := hv4.trans (hv3.trans hv2)
      refine wph_bind_wp (M.wp_unwinding _ _ _ _ (fun h => h) (Buf.buf_as_ref hb4)) ?_
        False.elim (fun _ => False.elim) False.elim
      rintro a0 w5 ⟨hw5, ha0⟩
      subst w5
      rw [hvb, Option.some.injEq] at ha0
      subst ha0
      simp only [Checksum.validate_page_eq data (by rw [hsize]; exact hps), pure_bind,
        M.unwinding_pure]
      cases hres : pageResult data with
      | none =>
        -- An invalid page is dropped.
        dsimp only
        refine wph_bind_wp (Buf.wp_and (Buf.drop_buf hb4) (Buf.drop_buf_stays buf w4 hb4))
          (fun _ w5 h => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
        obtain ⟨⟨hb5, -, hu5⟩, hs5⟩ := h
        refine wph_pure ?_
        simp only [Post.loop_ok_inl, true_and]
        refine ⟨⟨hro.step (stays_fresh_trans hs14 hf14 hs5) hb5
          (fun x hx => (hu5 x hx).trans (hu14 x hx)), k - 1, hoff,
          Nat.le_trans (Nat.mul_le_mul_right _ (Nat.sub_le k 1)) hkle⟩, ?_⟩
        rw [hoff, hk]; exact Nat.mul_lt_mul_of_pos_right (by omega) (by omega)
      | some a =>
        have hn' : (a.len.toU64).toNat = a.len.toNat := PagedOpen.u16_toU64_n a.len
        have hbne : (a.len.toU64 != ps') = decide (a.len.toNat ≠ ps'.toNat) := by
          rw [bne, u64_beq_eq, hn']; simp
        have hdiv : lpe.toNat / (ps'.toNat + 12) = k := by
          rw [hk]; exact Nat.mul_div_cancel _ (by omega)
        by_cases hfull : a.len.toNat = ps'.toNat
        · simp only [hbne, hfull, ne_eq, not_true_eq_false, decide_false, Bool.false_eq_true,
            ite_false, pure_bind, hne, Bool.not_false, ite_true,
            u64_div_eq (x := lpe) (y := (ps'.toNat + 12).toUInt64)
              (by rw [hpps]; omega), hpps, hdiv]
          -- The full page is dropped.
          simp only [bind_assoc, M.unwinding_pure, pure_bind]
          refine wph_bind_wp (Buf.wp_and (Buf.drop_buf hb4) (Buf.drop_buf_stays buf w4 hb4))
            (fun _ w5 _ => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
          exact wph_pure ⟨_, rfl⟩
        · simp only [hbne, hfull, ne_eq, not_false_eq_true, decide_true, ite_true]
          refine wph_bind_wp (M.wp_unwinding _ _ _ _ (fun h => h) (Buf.buf_as_ref hb4)) ?_
            False.elim (fun _ => False.elim) False.elim
          rintro a1 w6 ⟨hw6, ha1⟩
          subst w6
          rw [hvb, Option.some.injEq] at ha1
          subst ha1
          simp only [Checksum.other_slot_is_inert_eq data a (by rw [hsize]; exact hps)
            (by rw [hsize]; omega), M.unwinding_pure, pure_bind]
          have hr0 := core.ops.range.RangeTo.start_bound_eq (T := Usize)
          have he0 := core.ops.range.RangeTo.end_bound_eq (T := Usize)
          -- The slice does not panic: the page length is within the buffer. So the drops on its
          -- unwind edge never run.
          refine wph_bind_wp (M.wp_unwinding _ _ _ _ ?hQ (Buf.wp_and (Buf.wp_and (Buf.wp_and
            (Buf.slice_to _ hb4)
            (Buf.slice_stays buf _ w4 (hr0 _) (he0 _) rfl hb4))
            (Buf.slice_fresh buf _ w4 (hr0 _) (he0 _) rfl hb4))
            (Buf.slice_foot buf _ w4 (hr0 _) (he0 _) rfl hb4))) ?_ (fun h => ?_)
            (fun _ h => absurd hl4 h.1.1.1.2.1) (fun h => h.1.1.1.elim)
          case hQ =>
            intro h
            obtain ⟨a2, ha2, hsa⟩ := Buf.buf_view hb4
            rw [hvb] at ha2
            cases ha2
            have hp := h.1.1.1
            change ¬ (a.len.toU64).toNat ≤ _ at hp
            rw [hn'] at hp
            have hlen := Commonware.Proofs.Glue.pageResult_len_le hres
            omega
          · rintro c w7 ⟨⟨⟨⟨-, hb7, -, -, -⟩, -⟩, -⟩, -⟩
            simp only [pure_bind, hne, Bool.not_false, ite_true,
              u64_div_eq (x := lpe) (y := (ps'.toNat + 12).toUInt64)
                (by rw [hpps]; omega), hpps, hdiv]
            -- The page is dropped: the slice keeps its bytes.
            have hb7' : Buf.Bufs w7 (.buf buf :: .buf c :: hs) :=
              Buf.perm hb7 (List.Perm.swap _ _ _)
            simp only [bind_assoc, M.unwinding_pure, pure_bind]
            refine wph_bind_wp (Buf.wp_and (Buf.drop_buf hb7') (Buf.drop_buf_stays buf w7 hb7'))
              (fun _ w8 _ => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
            exact wph_pure ⟨_, rfl⟩
          · obtain ⟨a2, ha2, hsa⟩ := Buf.buf_view hb4
            rw [hvb] at ha2
            cases ha2
            have hp := h.1.1.1
            change ¬ (a.len.toU64).toNat ≤ _ at hp
            rw [hn'] at hp
            have hlen := Commonware.Proofs.Glue.pageResult_len_le hres
            omega
  · have hdm := Nat.div_add_mod size.toNat (ps.toNat + 12)
    have hkm : size.toNat / (ps.toNat + 12) * (ps.toNat + 12) =
        size.toNat - size.toNat % (ps.toNat + 12) := by
      rw [Nat.mul_comm]; omega
    refine ⟨rfl, rfl, rfl, ScanKept.refl hi hf hb0, size.toNat / (ps.toNat + 12), ?_, ?_⟩
    · show (size.toNat - size.toNat % (ps.toNat + 12)).toUInt64.toNat = _
      rw [toNat_toUInt64 hsub, hkm]
    · rw [hkm]; exact Nat.sub_le _ _

end readLast


/-! ## `Recovery::open` -/

section openTwin

open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf IoBufMut)
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedRead
open Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedTip (un uz nextMul)
open Commonware.Proofs.PagedOpen

variable {w : World} {f : File} {nm : BlobName}

/-- A weak counter that a run reaches with no weak effect holds where a healthy run returns. -/
theorem wph_weakCounter {β T : Type} [Cell T] {A : Eff → Prop} (hA : ∀ e, A e → ¬ e.IsWeak)
    {m : M β} (hm : m.Within A) {id : Nat} {x : T} (hw : w.WeakCounter id x) {Q : Post β}
    (h : wph m (Q.withOk fun a w' => w'.WeakCounter id x → Q.ok a w') w) :
    wph m Q w :=
  fun hH => World.wp_weakCounter hA hm hw (h hH)

/-- The cleanup an unstarted scan owes is a mark: it changes no healthy run. -/
theorem wph_withDrop_bind {β γ : Type} (c : M Unit) (m : M β) (k : β → M γ) (Q : Post γ) :
    wph (M.withDrop c m >>= k) Q w ↔ wph (m >>= k) Q w :=
  wph_congr_erase (by simp only [M.erase_bind, M.erase_withDrop]) Q w

/-- A healthy run of `trim` does not see its cleanups. -/
theorem wph_trim_cleanup [core.marker.Destruct Blob] (cs : List (M Unit)) (b : Blob)
    (ps pages : U64) (Q : Post (RRes Unit)) :
    wph (trim cs b ps pages) Q w ↔ wph (trim [] b ps pages) Q w := by
  refine wph_congr_erase ?_ Q w
  unfold trim
  simp only [M.erase_bind, M.erase_withDrops]
  congr 1; funext pps; congr 1; funext len; congr 1; funext fut; congr 1; funext r
  cases r <;> simp only [M.erase_bind, M.erase_withDrops]

/-- A healthy run of `zeroSlot` does not see its cleanups. -/
theorem wph_zeroSlot_cleanup [core.marker.Destruct Blob] (cs : List (M Unit)) (st : SyncState)
    (b : Blob) (ps pages : U64) (a : ActiveChecksum) (Q : Post (RRes Unit × SyncState)) :
    wph (zeroSlot cs st b ps pages a) Q w ↔ wph (zeroSlot [] st b ps pages a) Q w := by
  refine wph_congr_erase ?_ Q w
  unfold zeroSlot
  simp only [M.erase_bind, M.erase_withDrops]

/--
`Blob::resize` on a healthy run (`wp_blob_resize`): Ok, the resize logged.

Premises: nothing in flight, `Held`, a length inside the file limit. `hok`: an idle world in
which the resize is logged, with the cells of the start.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_blob_resize {b : Blob} (hi : w.pending = []) (hh : Held b.id f nm w) (len : U64)
    (hr : len.toNat + dataOffset ≤ fileMax) (Q : Post (RRes Unit))
    (hok : ∀ w', w'.pending = [] →
      Held b.id { f with log := f.log ++ [.resize len.toNat] } nm w' → w'.cells = w.cells →
      Q.ok (.Ok ()) w') :
    wph (do let fut ← commonware_runtime.Blob.resize b len; Future.await fut) Q w := by
  rw [blob_resize, pure_bind]
  intro hH
  have h0 : w.tape w.pos = 0 := tape_zero_awaitUnit hi (.resize b.id len.toNat) rfl hH.left
  show wp (resizeFut b len) Q w
  rw [wp_resizeFut hi hh.fresh hh.handle_ne]
  simp only [h0, Nat.zero_ne_one, ↓reduceIte]
  intro r hr'
  have hc : w.completion (.resize b.id len.toNat) =
      (.unit (.Ok ()), w.disk.logMuts b.id [.resize len.toNat], 0) := by
    unfold World.completion
    rw [h0]
    exact complete_resize_ok hh.plain.handle hr
  rw [hc] at hr'
  cases hr'
  refine hok _ hi ⟨hh.fresh.after _, diskStable_wellFormed _ _ _ _ _ _ hh.wf, ?_⟩ rfl
  rw [World.after_disk, hc]
  exact hh.plain.logMuts _

/--
The trim of `open` on a healthy run (`wp_trim`): Ok, the kept pages durable.

Premises: as `wp_trim`. `hok`: as its Ok case.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_trim {b : Blob} (hi : w.pending = []) (hh : Held b.id f nm w) (hlog : f.log = [])
    (ps : U64) (hps : ps.toNat + 12 < 2 ^ 64) (hfit : f.durable.size + dataOffset ≤ fileMax)
    (Q : Post (RRes Unit))
    (hok : ∀ w' f', w'.pending = [] → Held b.id f' nm w' → f'.log = [] →
      f'.durable = trimmed ps.toNat f.durable → w'.cells = w.cells → Q.ok (.Ok ()) w') :
    wph (trim [] b ps (keptPages ps.toNat f.durable).toUInt64) Q w := by
  have hkle := keptPages_mul_le ps.toNat f.durable
  have hmax : f.durable.size < 2 ^ 63 := by unfold fileMax dataOffset at hfit; omega
  have hn : (keptPages ps.toNat f.durable).toUInt64.toNat = keptPages ps.toNat f.durable :=
    toNat_toUInt64 (by
      have := Nat.le_mul_of_pos_right (keptPages ps.toNat f.durable)
        (show 0 < ps.toNat + 12 by omega)
      omega)
  have hpps : (ps.toNat + 12).toUInt64.toNat = ps.toNat + 12 := toNat_toUInt64 hps
  have hlen : (keptPages ps.toNat f.durable * (ps.toNat + 12)).toUInt64.toNat =
      keptPages ps.toNat f.durable * (ps.toNat + 12) := toNat_toUInt64 (by omega)
  have hvis := visible_of_log_nil hlog
  have h12 : (12 : U64).toNat = 12 := rfl
  unfold trim
  simp only [u64_add_eq (x := ps) (y := 12) (by rw [h12]; exact hps), h12, pure_bind,
    u64_mul_eq (x := (keptPages ps.toNat f.durable).toUInt64) (y := (ps.toNat + 12).toUInt64)
      (by rw [hn, hpps]; omega), hn, hpps]
  rw [wph_call_await_drops]
  refine wph_bind (wph_blob_resize hi hh _ (by rw [hlen]; omega) _ fun w1 hi1 hh1 hc1 => ?_)
  rw [hlen] at hh1
  dsimp only [Post.bindH]
  show wph (do let fut ← commonware_runtime.Blob.sync b; Future.await fut) Q w1
  refine Laws.wph_blob_sync hi1 hh1 _ fun w2 hi2 hh2 hc2 => ?_
  refine hok w2 _ hi2 hh2 (settle_all _).1 ?_ (hc2.trans hc1)
  rw [(settle_all _).2, visible_log_resize, hvis]
  rfl

/--
The zeroing of `open` on a healthy run (`wp_zero`): Ok, the state `Clean`.

Premises: as `wp_zero`, and the state is not `Pending`: no sync failure is stored. `hok`: as its
Ok case.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_zero {b : Blob} {st : SyncState} {c0 : Bytes} {buf : Bytes} {a : ActiveChecksum}
    (ps : U64) (hh : Held b.id f nm w) (hrel : SyncRel b.id f w st)
    (hst : ∀ c, st ≠ .Pending c) (hlog : f.log = []) (hdur : f.durable = trimmed ps.toNat c0)
    (hpart : partScan ps.toNat c0 = some (buf, a, false)) (hps : ps.toNat + 12 < 2 ^ 64)
    (hfit : c0.size + dataOffset ≤ fileMax) (Q : Post (RRes Unit × SyncState))
    (hok : ∀ w' f', Held b.id f' nm w' → SyncRel b.id f' w' .Clean →
      f'.visible = openImage ps.toNat c0 → (∀ c, Cuts f' c → c = f'.visible) →
      Buf.Keeps (List.range w.cells.length) w w' → Q.ok (.Ok (), .Clean) w') :
    wph (zeroSlot [] st b ps (keptPages ps.toNat c0).toUInt64 a) Q w := by
  obtain ⟨hn, -⟩ := partScan_some hpart
  have hkle := keptPages_mul_le ps.toNat c0
  have hb := slotOff_bounds ps.toNat (keptPages ps.toNat c0) a hn
  have h6 := slotIndex_le (otherSlot a.slot)
  have hmax : c0.size < 2 ^ 63 := by unfold fileMax dataOffset at hfit; omega
  have hn64 : (keptPages ps.toNat c0).toUInt64.toNat = keptPages ps.toNat c0 :=
    toNat_toUInt64 (by
      have := Nat.le_mul_of_pos_right (keptPages ps.toNat c0) (show 0 < ps.toNat + 12 by omega)
      omega)
  have hpps : (ps.toNat + 12).toUInt64.toNat = ps.toNat + 12 := toNat_toUInt64 hps
  have h12 : (12 : U64).toNat = 12 := rfl
  have hlen : (keptPages ps.toNat c0 * (ps.toNat + 12)).toUInt64.toNat =
      keptPages ps.toNat c0 * (ps.toNat + 12) := toNat_toUInt64 (by omega)
  have hsub : (keptPages ps.toNat c0 * (ps.toNat + 12) - 12).toUInt64.toNat =
      keptPages ps.toNat c0 * (ps.toNat + 12) - 12 := toNat_toUInt64 (by omega)
  have hidx : (6 * slotIndex (otherSlot a.slot)).toUInt64.toNat =
      6 * slotIndex (otherSlot a.slot) := toNat_toUInt64 (by omega)
  have hoff : (keptPages ps.toNat c0 * (ps.toNat + 12) - 12 +
      6 * slotIndex (otherSlot a.slot)).toUInt64.toNat =
      slotOff ps.toNat (keptPages ps.toNat c0) a := toNat_toUInt64 (by omega)
  have hcuts : ∀ c1, Cuts f c1 → c1 = trimmed ps.toNat c0 := fun c1 h => by
    rw [(cuts_of_log_nil hlog c1).mp h, hdur]
  unfold zeroSlot
  simp only [u64_add_eq (x := ps) (y := 12) (by rw [h12]; exact hps), h12, pure_bind,
    u64_mul_eq (x := (keptPages ps.toNat c0).toUInt64) (y := (ps.toNat + 12).toUInt64)
      (by rw [hn64, hpps]; omega), hn64, hpps,
    u64_sub_eq (x := (keptPages ps.toNat c0 * (ps.toNat + 12)).toUInt64) (y := 12)
      (by rw [hlen, h12]; omega), hlen,
    u64_add_eq (x := (keptPages ps.toNat c0 * (ps.toNat + 12) - 12).toUInt64)
      (y := (6 * slotIndex (otherSlot a.slot)).toUInt64) (by rw [hsub, hidx]; omega), hsub,
    hidx, write_at_eq, M.withDrops_nil]
  -- The slot bytes are a new vector: no handle is held, every cell of the start is kept.
  have hks : ∀ c ∈ List.range w.cells.length, c < w.cells.length ∧ c ∉ Buf.foot w [] :=
    fun c hc => ⟨List.mem_range.mp hc, by rw [Buf.foot_nil]; exact List.not_mem_nil⟩
  refine Laws.wph_writeAt (hs := []) hh hrel (noFailSt_of_ne hst w) _
    (Laws.vec_into_spec _ (Buf.bufs_nil w) (by simp) hks) (by simp) _
    (by rw [hoff, slotBytes_size]; omega) ⟨3⟩ _ (fun w' f' _ _ hcells hh' hrel' hvis hc => ?_)
  have hw : written ⟨3⟩ = .Clean := by simp [written, syncBit_three]
  rw [hw] at hrel' ⊢
  rw [hoff, visible_of_log_nil hlog, hdur, ← openImage_zeroed hpart] at hvis
  refine hok w' f' hh' hrel' hvis (fun c hc' => ?_) hcells
  have := hc c hc'
  rw [syncBit_three, ite_eq_left rfl] at this
  obtain ⟨c1, hc1, rfl⟩ := this
  rw [hcuts c1 hc1, hoff, ← openImage_zeroed hpart, hvis]

/--
`openM`, `open` after it made the counted `Arc` `b` of the blob handle, on a healthy run
(`openM_spec`): Ok.

Premises: those of `openM_spec` but the count of `b`, which no step reads on the Ok path.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there. Every request of
  `open` is valid: the reads lie in the blob, the trim and the zeroing in the file limit.
-/
theorem wph_openM
    [core.marker.Destruct Blob] {b : Std.Arc Blob} (hi : w.pending = [])
    (hh : Held b.val.id f nm w) (hlog : f.log = []) (size : U64)
    (hsize : size.toNat = f.durable.size) (cap : Usize)
    (cr : cache.CacheRef) (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0)
    (hcap : nextMul (un cap) (WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    (hfit : f.durable.size + dataOffset ≤ fileMax) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) :
    wph (openM b size cap cr) { ok := fun r _ => ∃ s, r = .Ok s } w := by
  obtain ⟨ps, hpsdef⟩ : ∃ ps : U64, ps = (WriterEnv.pageSizeOf cr).val.toUInt64 :=
    ⟨_, rfl⟩
  have hpsN : ps.toNat = (WriterEnv.pageSizeOf cr).val.toNat := by rw [hpsdef]; simp
  have h16 : ps.toNat < 2 ^ 16 := by
    rw [hpsN]; exact (WriterEnv.pageSizeOf cr).val.toNat_lt
  have hpos : 0 < ps.toNat := by
    rw [hpsN]
    exact Nat.pos_of_ne_zero fun h => hps0 (UInt16.toNat_inj.mp h)
  have hps12 : ps.toNat + 12 < 2 ^ 64 := by omega
  have hmax : f.durable.size < 2 ^ 63 := by unfold fileMax dataOffset at hfit; omega
  have hvis0 := visible_of_log_nil hlog
  have hadj : adjCap (un cap) ps.toNat < 2 ^ 64 := by
    unfold adjCap; rw [← hpsN] at hcap; omega
  have hcapm : un (uz (adjCap (un cap) ps.toNat)) % ps.toNat = 0 := by
    rw [Commonware.Proofs.PagedTip.un_uz _ hadj]; exact adjCap_mod _ _ hpos
  have hcapp : ps.toNat ≤ un (uz (adjCap (un cap) ps.toNat)) := by
    rw [Commonware.Proofs.PagedTip.un_uz _ hadj]; unfold adjCap; omega
  -- The end of `open` runs no request.
  have fin : ∀ (w3 : World) (st : SyncState) (part : Option (IoBuf × ActiveChecksum × Bool)),
      w3.WeakCounter (OpenEnv.counter cr).id x → PartIn w3 (partScan ps.toNat f.durable) part →
      Buf.Bufs w3 (partHandles part) →
      wph (finish b cr ps (keptPages ps.toNat f.durable).toUInt64
        (uz (adjCap (un cap) ps.toNat)) st part) { ok := fun r _ => ∃ s, r = .Ok s } w3 :=
    fun w3 st part hid3 hpart3 hb3 => wph_of_wp (wp_mono (finish_spec b cr ps f.durable
      (uz (adjCap (un cap) ps.toNat)) st hpos h16 hmax hcapm hcapp hid3 hpart3 (hs := [])
      (by rw [List.append_nil]; exact hb3)) (fun _ _ ⟨_, hr, _⟩ => ⟨_, hr⟩) False.elim
      (fun _ => False.elim) False.elim)
  -- The capacity, the zeroing of a slot that is not inert, the end.
  have key : ∀ (w2 : World) (f2 : File) (st0 : SyncState) (inv : Bool)
      (part : Option (IoBuf × ActiveChecksum × Bool)), Held b.val.id f2 nm w2 →
      f2.log = [] → f2.durable = trimmed ps.toNat f.durable → SyncRel b.val.id f2 w2 st0 →
      (st0 = .Clean ∨ st0 = .Dirty) → w2.WeakCounter (OpenEnv.counter cr).id x →
      PartIn w2 (partScan ps.toNat f.durable) part → Buf.Bufs w2 (partHandles part) →
      wph (openTail b cr ps cap (part, (keptPages ps.toNat f.durable).toUInt64, inv) st0)
        { ok := fun r _ => ∃ s, r = .Ok s } w2 := by
    intro w2 f2 st0 inv part hh2 hlog2 hdur2 hrel2 hst0 hid2 hpart2 hb2
    have hvis2 := visible_of_log_nil hlog2
    have hne0 : ∀ c, st0 ≠ .Pending c := fun c h => by rcases hst0 with h' | h' <;> simp_all
    unfold openTail
    simp only []
    rw [adjusted_capacity_eq cap ps (by omega) (by omega) (by rw [hpsN]; exact hcap), pure_bind]
    refine wph_bind ?_
    split
    · rename_i _ buf a
      obtain ⟨xp, hxp, -⟩ := partIn_some hpart2
      rw [wph_zeroSlot_cleanup]
      -- The zeroing has effects on the blob only and drops only the chunk it makes, so it keeps
      -- the counter.
      refine PagedAlways.wph_of_always (PagedAlways.zeroSlot_always_of ps _ a hh2 hrel2
        (World.stable_weakCounter (fun _ h => PagedFoot.noWeak_of_ownBlob h) _ x)
        (fun fp => PagedAlways.weakCounter_staysStable fp _ x) hid2) ?_
      refine wph_zero ps hh2 hrel2 hne0 hlog2 hdur2 hxp hps12 hfit _
        (fun w' f' _ _ _ _ hcz hid3 => ?_)
      dsimp only [Post.bindH]
      have hk' := Buf.keeps_mono hcz fun c hc => List.mem_range.mpr (Buf.foot_lt hb2 c hc)
      have hfr := Buf.frame hb2 hk'
      refine fin w' .Clean _ hid3 ?_ hfr.1
      obtain ⟨xq, hxq, hv⟩ := partIn_some hpart2
      rw [hxq]
      exact ⟨(hfr.2 _ (List.mem_singleton_self _)).trans hv, rfl, rfl⟩
    · refine wph_pure ?_
      dsimp only [Post.bindH]
      exact fin w2 st0 _ hid2 hpart2 hb2
  unfold openM
  rw [← hpsdef, wph_withDrop_bind]
  -- The scan reads the blob only and drops only the pages it reads, so it keeps the counter.
  refine wph_bind (PagedAlways.wph_of_always (PagedAlways.read_last_valid_page_always_of hi
    hh.fresh hh.plain.handle size ps hps12
    (World.stable_weakCounter (fun _ h => PagedFoot.noWeak_of_readOwn h) _ x)
    (fun fp => PagedAlways.weakCounter_staysStable fp _ x) hid) ?_)
  refine wph_mono (wph_and_wp
    (read_last_valid_page_spec hi hh.fresh hh.plain.handle size ps hps12 (Buf.bufs_nil w))
    (wph_readLast hi hh.fresh hh.plain.handle size ps hps12
      (by rw [hsize, hvis0]; exact Nat.le_refl _) (by rw [hsize]; exact hfit) (Buf.bufs_nil w)))
    (fun r w1 h hid1 => ?_) (fun h => h.1.elim) (fun _ h => h.2.elim) (fun h => h.1.elim)
  obtain ⟨⟨hro, hin⟩, o, rfl⟩ := h
  have hh1 : Held b.val.id f nm w1 :=
    ⟨hro.fresh, by rw [hro.disk]; exact hh.wf, by rw [hro.disk]; exact hh.plain⟩
  obtain ⟨part, pages, inv0⟩ := o
  obtain ⟨hn2, hpart1, hb1⟩ := hin _ rfl
  rw [hvis0, hsize] at hn2 hpart1
  rw [scanOut_part] at hpart1
  have hn2' : (pages, inv0) = ((keptPages ps.toNat f.durable).toUInt64,
      decide (keptPages ps.toNat f.durable * (ps.toNat + 12) ≠ f.durable.size)) := hn2
  obtain ⟨rfl, rfl⟩ := Prod.mk.inj hn2'
  rw [List.append_nil] at hb1
  dsimp only [Post.bindH]
  by_cases hinv : keptPages ps.toNat f.durable * (ps.toNat + 12) = f.durable.size
  · simp only [hinv, ne_eq, not_true_eq_false, decide_false, Bool.false_eq_true, ite_false,
      pure_bind]
    exact key w1 f .Dirty false part hh1 hlog (trimmed_self hinv).symm (.dirty hro.idle)
      (Or.inr rfl) hid1 hpart1 hb1
  · simp only [hinv, ne_eq, not_false_eq_true, decide_true, ite_true]
    refine wph_bind ?_
    rw [wph_trim_cleanup]
    -- The trim resizes and syncs the blob only, so it keeps the counter.
    refine wph_weakCounter (fun _ h => PagedFoot.noWeak_of_ownBlob h)
      (PagedFootOps.within_trim M.forall_within_nil ps _) hid1 ?_
    refine wph_trim hro.idle hh1 hlog ps hps12 hfit _
      (fun w2 f2 hi2 hh2 hlog2 hdur2 hc2 hid2 => ?_)
    dsimp only [Post.bindH]
    have hfr := Buf.frame hb1 (Buf.keeps_of_cells (w' := w2) hc2)
    refine key w2 f2 .Clean true part hh2 hlog2 hdur2 (.clean hi2 (by simp [hlog2]))
      (Or.inl rfl) hid2 ?_ hfr.1
    cases part with
    | none =>
      revert hpart1
      cases partScan ps.toNat f.durable <;> exact id
    | some z =>
      obtain ⟨buf, a', i'⟩ := z
      obtain ⟨xp, hxp, hv⟩ := partIn_some hpart1
      rw [hxp]
      exact ⟨(hfr.2 _ (List.mem_singleton_self _)).trans hv, rfl, rfl⟩

/--
`Recovery::open` on a healthy run (`open_cells_spec`): Ok.

Premises: those of `open_spec`: an idle world, a plain handle of a fresh, well formed world
with nothing logged, the size argument the length of the durable bytes, a nonzero page size, a
capacity that fits, the blob inside the file limit, and the id counter of the cache a weak counter.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem wph_open
    [core.marker.Destruct Blob] {b : Blob} (hi : w.pending = [])
    (hh : Held b.id f nm w) (hlog : f.log = []) (size : U64)
    (hsize : size.toNat = f.durable.size) (cap : Usize) (cr : cache.CacheRef)
    (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0)
    (hcap : nextMul (un cap) (WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    (hfit : f.durable.size + dataOffset ≤ fileMax) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) :
    wph (Writer_Recovering.«open».closure_0 b size cap cr)
      { ok := fun r _ => ∃ s, r = .Ok s } w := by
  rw [open_eq, wph_onDrop]
  -- `Arc::new` adds the count cell: no fact about storage or the weak memory changes.
  have hh0 : Held b.id f nm (w.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩) :=
    ⟨⟨hh.fresh.done, hh.fresh.pending⟩, hh.wf, hh.plain⟩
  have hnew : wp (Std.Arc.new b)
      { ok := fun a w' => a = ⟨b, ⟨w.cells.length⟩⟩ ∧
          w' = w.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩ } w := by
    rw [Std.Arc.wp_new]
    exact ⟨rfl, rfl⟩
  refine wph_bind_wp hnew (fun a w' ⟨ha, hw⟩ => ?_) False.elim (fun _ h => h.elim) False.elim
  subst ha hw
  exact wph_openM (b := ⟨b, ⟨w.cells.length⟩⟩) (by simpa using hi) hh0 hlog size hsize cap cr
    hps0 hcap hfit (hid.congr rfl rfl)

end openTwin

end Commonware.Proofs.PagedRecover
