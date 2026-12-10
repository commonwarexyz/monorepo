import Commonware.Proofs.PagedBufsAlways

/-!
# The scan of `Recovery::open`, in every visited world

`read_last_valid_page` reads the pages of a blob from its end until one validates
(`PagedOpen.wp_readLast`). Each page buffer it drops is one it made, valid where it drops
(`Buf.Bufs`): such a drop reaches no destructor of a foreign owner. So the form below needs no
premise on the owners.

```text
 step of the loop              every visited world keeps S
 read of one page              S is kept by the reads of the blob
 coalesce, freeze, as_ref      S is kept by Stays of the buffers' cells
 drop of the page buffer       Bufs of the buffer where it drops
 back edge                     S, an idle fresh world, the blob open
```
-/

namespace Commonware.Proofs.PagedAlways

open Commonware Commonware.Runtime Commonware.Glue Commonware.Buf
open Commonware.Proofs.Paged Commonware.Proofs.Glue Commonware.Proofs.Glue.Laws
open Commonware.Proofs.PagedOpen Commonware.Proofs.PagedRead Commonware.Proofs.PagedInv
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf IoBufMut)

/-- A `wpv` fact gives its post together with `V` in each world it returns in. -/
theorem wpv_okV {α : Type} {m : M α} {V : World → Prop} {Q : Post α} {w : World}
    (h : wpv V m Q w) :
    wpv V m {
      ok := fun a w' => Q.ok a w' ∧ V w'
      panic := Q.panic
      crash := Q.crash
      div := Q.div } w := by
  refine ⟨?_, h.2⟩
  have hw := h.1
  unfold wp at hw ⊢
  cases hr : m.result w with
  | ok a w' => rw [hr] at hw; exact ⟨hw, h.2.result_ok hr⟩
  | _ => rw [hr] at hw; exact hw

/-- `wpv_bind_of` with `V` in the world the first part returns in. -/
theorem wpv_bind_safe {α β : Type} {m : M α} {f : α → M β} {V : World → Prop} {Q' : Post α}
    {Q : Post β} {w : World} (hm : wpv V m Q' w)
    (hok : ∀ a w', V w' → Q'.ok a w' → wpv V (f a) Q w')
    (hpanic : Q'.panic → Q.panic) (hcrash : ∀ w', Q'.crash w' → Q.crash w')
    (hdiv : Q'.div → Q.div) : wpv V (m >>= f) Q w :=
  wpv_bind_of (wpv_okV hm) (fun a w' h => hok a w' h.2 h.1) hpanic hcrash hdiv

/-- `wpv_buf` for a buffer call under the cleanups of its unwind edge, with a `wp` fact that
allows no panic: the cleanups never run. -/
theorem wpv_buf_unw {α β : Type} {cs : List (M Unit)} {m : M α} {f : α → M β}
    {V : World → Prop} {fp : List Nat} {w : World} {Q' : Post α} {Q : Post β} (hw : wp m Q' w)
    (hQ : ¬ Q'.panic) (ha : m.Always (Stays fp w) w) (hV : StaysStable fp V) (hv : V w)
    (hok : ∀ a w', Q'.ok a w' → Stays fp w w' → V w' → wpv V (f a) Q w')
    (hcrash : ∀ w', Q'.crash w' → Q.crash w') (hdiv : Q'.div → Q.div) :
    wpv V (M.unwinding cs m >>= f) Q w :=
  wpv_buf (M.wp_unwinding cs m Q' w hQ hw) (LawProof.always_unwinding_of_wp hQ hw ha) hV hv hok
    (fun h => absurd h hQ) hcrash hdiv

/-- A world with nothing in flight, fresh, and blob `id` open on `f` keeps all three through
every change `Stays` allows. -/
theorem idle_stays {fp : List Nat} {v v' : World} {id : Nat} {f : File} (h : Stays fp v v')
    (hi : v.pending = [] ∧ v.Fresh ∧ v.disk.handle? id = some f) :
    v'.pending = [] ∧ v'.Fresh ∧ v'.disk.handle? id = some f := by
  obtain ⟨hd, hp, hdn, hnx, -⟩ := h
  obtain ⟨hi, hf, hh⟩ := hi
  exact ⟨by rw [hp]; exact hi, ⟨by rw [hdn, hnx]; exact hf.done, by rw [hp, hnx]; exact hf.pending⟩,
    by rw [hd]; exact hh⟩

/--
`read_last_valid_page` on the model blob: every world it passes through keeps each predicate
that the reads of the blob and `Stays` keep. The form of `within_read_last_valid_page_world`
for one world.
Premises: nothing in flight, the world is fresh, the blob is open, `page_size + 12` fits a
`u64`, and `S` is kept by the effects of a read of the blob and by every change `Stays` allows,
and holds at the start.
Outcomes: the claim covers every visited world of every outcome and every fuel, a crash at a
read included. `PagedOpen.wp_readLast` says which: never a panic or divergence.
-/
theorem read_last_valid_page_always_of {w : World} {b : Blob} {f : File}
    (hi : w.pending = []) (hf : w.Fresh) (hh : w.disk.handle? b.id = some f) (size ps : U64)
    (hps : ps.toNat + 12 < 2 ^ 64) {S : World → Prop}
    (hR : World.Stable (PagedFoot.ReadOwn b.id) S) (hS : ∀ fp, StaysStable fp S) (hw : S w) :
    (Writer_Append.read_last_valid_page.closure_0 b size ps).Always S w := by
  have hpps : (ps.toNat + 12).toUInt64.toNat = ps.toNat + 12 := toNat_toUInt64 hps
  have h12 : (12 : U64).toNat = 12 := rfl
  have hne : ((ps.toNat + 12).toUInt64 == (0 : U64)) = false := by
    rw [u64_beq_eq, hpps]; simp
  have hmod : (size.toNat % (ps.toNat + 12)).toUInt64.toNat = size.toNat % (ps.toNat + 12) :=
    toNat_toUInt64 (Nat.lt_of_le_of_lt (Nat.mod_le _ _) size.toNat_lt)
  unfold Writer_Append.read_last_valid_page.closure_0
  rw [M.onDrops_pure_bind, M.always_onDrops]
  simp only [pure_bind, u64_add_eq (x := ps) (y := 12) (by rw [h12]; exact hps), h12, hne,
    Bool.not_false, massert, ite_true, u64_rem_eq (x := size) (y := (ps.toNat + 12).toUInt64)
      (by rw [hpps]; omega), hpps,
    u64_sub_eq (x := size) (y := (size.toNat % (ps.toNat + 12)).toUInt64)
      (by rw [hmod]; exact Nat.mod_le _ _), hmod]
  refine (wpv_rustLoop (V := S)
    (Q := { ok := fun _ _ => True, panic := True, crash := fun _ => True, div := True })
    (fun (s : Blob × U64 × U64 × U64 × Bool) v => s.1 = b ∧ s.2.1 = ps ∧
      s.2.2.1 = (ps.toNat + 12).toUInt64 ∧ S v ∧
      (v.pending = [] ∧ v.Fresh ∧ v.disk.handle? b.id = some f))
    trivial ?_ ?_).2
  rotate_left
  · exact ⟨rfl, rfl, rfl, hw, hi, hf, hh⟩
  rintro ⟨b', ps', pps', lpe, inv⟩ v ⟨hb, hps', hpps', hv, hidle⟩
  simp only at hb hps' hpps'
  subst b' ps' pps'
  by_cases h0 : lpe = 0
  · subst h0
    simp only [bne_self_eq_false, Bool.false_eq_true, ite_false, wpv_pure, Post.loop_ok_inr]
    exact ⟨trivial, hv⟩
  have hne0 : (lpe != 0) = true := by simp [h0]
  by_cases hlt : lpe.toNat < ps.toNat + 12
  · simp only [hne0, ite_true, u64_sub_panic (x := lpe) (y := (ps.toNat + 12).toUInt64)
      (by rw [hpps]; omega), M.panic_bind, wpv_panic]
    exact ⟨trivial, hv⟩
  have hle : ps.toNat + 12 ≤ lpe.toNat := Nat.le_of_not_lt hlt
  simp only [hne0, ite_true, u64_sub_eq (x := lpe) (y := (ps.toNat + 12).toUInt64)
    (by rw [hpps]; exact hle), hpps, pure_bind, blob_read_at_world, u64_toUsize]
  have hdef : core.default.Default.default (Self := commonware_runtime.ReadOptions) =
      pure ⟨⟨0⟩⟩ := rfl
  rw [hdef, pure_bind]
  obtain ⟨hiv, hfv, hhv⟩ := hidle
  have hne' : v.disk.handle? b.id ≠ none := by rw [hhv]; exact fun h => nomatch h
  -- The read of the page: it only reads the blob, and its reply is a new valid buffer.
  refine wpv_bind_safe (wpv_of_wp (wp_readAtFut (Q := {
      ok := fun r w2 => (w2.pending = [] ∧ w2.Fresh ∧ w2.disk.handle? b.id = some f) ∧
        ∀ y, r = .Ok y → Bufs w2 [.muts y] ∧ ∃ d, view w2 (.muts y) = some d ∧ d.size < 2 ^ 63
      panic := False
      crash := fun _ => True
      div := False }) hiv hfv hne' _ _ (Buf.bufs_nil _) (fun _ => trivial)
      (fun _ e _ => ⟨⟨hiv, hfv.after _, by simp [completion_read_disk, hhv]⟩,
        fun _ h => nomatch h⟩)
      (fun _ d hrb y w2 hb2 hv2 hs2 _ _ _ =>
        ⟨idle_stays hs2 ⟨hiv, hfv.after _, by simp [completion_read_disk, hhv]⟩,
          fun y' hy => by cases hy; exact ⟨hb2, d, hv2, completion_read_size_lt hrb⟩⟩))
    ((PagedFoot.within_readAtFut_ro _ _).always hR hv)) ?_ (fun h => h.elim) (fun _ _ => trivial)
    (fun h => h.elim)
  rintro r w2 hv2 ⟨hid2, hr2⟩
  cases r with
  | Err e =>
    simp only [core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, wpv_pure,
      Post.loop_ok_inr]
    exact ⟨trivial, hv2⟩
  | Ok y =>
    obtain ⟨hb2, d, hd2, hd63⟩ := hr2 y rfl
    simp only [core.ops.try_trait.Try.branch, pure_bind]
    -- The reply as one buffer, frozen, then its bytes in place.
    refine wpv_buf (Buf.coalesce hb2 fun d' hd' => by rw [hd2] at hd'; cases hd'; exact hd63)
      (coalesce_always y hb2) (hS _) hv2 (fun m w3 hm hst3 hv3 => ?_) (fun h => h.elim)
      (fun _ h => h.elim) (fun h => h.elim)
    obtain ⟨hb3, hvm3, -, -⟩ := hm
    have hid3 := idle_stays hst3 hid2
    refine wpv_buf (Buf.freeze hb3) (freeze_always m hb3) (hS _) hv3
      (fun buf w4 hfz hst4 hv4 => ?_) (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
    obtain ⟨hb4, hvb4, -, -⟩ := hfz
    have hid4 := idle_stays hst4 hid3
    have hvb : view w4 (.buf buf) = some d := hvb4.trans (hvm3.trans hd2)
    refine wpv_buf_unw (Buf.buf_as_ref hb4) id (buf_as_ref_always buf hb4) (hS _) hv4
      (fun a w5 ha _ _ => ?_) (fun _ h => h.elim) (fun h => h.elim)
    obtain ⟨rfl, ha⟩ := ha
    rw [hvb, Option.some.injEq] at ha
    subst ha
    simp only [Checksum.validate_page_eq d (by omega), M.unwinding_pure, pure_bind]
    cases hres : pageResult d with
    | none =>
      -- An invalid page is dropped, valid where it drops: the back edge.
      refine wpv_buf (Buf.drop_buf hb4) (drop_buf_always buf hb4) (hS _) hv4
        (fun _ w6 _ hst6 hv6 => ?_) (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
      rw [wpv_pure]
      exact ⟨⟨rfl, rfl, rfl, hv6, idle_stays hst6 hid4⟩, hv6⟩
    | some a =>
      have hlen := pageResult_len_le hres
      obtain ⟨⟨h12d, -⟩, -⟩ := pageResult_sound d a hres
      have hn : (a.len.toU64).toNat = a.len.toNat := u16_toU64_n a.len
      have hdiv := u64_div_eq (x := lpe) (y := (ps.toNat + 12).toUInt64) (by rw [hpps]; omega)
      by_cases hfull : (a.len.toU64 != ps) = true
      · simp only [hfull, ite_true]
        -- A partial page: its bytes again, the inert check, then the slice it returns.
        refine wpv_buf_unw (Buf.buf_as_ref hb4) id (buf_as_ref_always buf hb4) (hS _) hv4
          (fun a1 w7 ha1 _ _ => ?_) (fun _ h => h.elim) (fun h => h.elim)
        obtain ⟨rfl, ha1⟩ := ha1
        rw [hvb, Option.some.injEq] at ha1
        subst ha1
        simp only [Checksum.other_slot_is_inert_eq d a (by omega) h12d, M.unwinding_pure,
          pure_bind]
        have hr0 := core.ops.range.RangeTo.start_bound_eq (T := Usize)
        have he0 := core.ops.range.RangeTo.end_bound_eq (T := Usize)
        have hin : (a.len.toU64).toNat ≤ blen buf := by
          obtain ⟨a2, ha2, hsa⟩ := Buf.buf_view hb4
          rw [hvb] at ha2
          cases ha2
          omega
        refine wpv_buf_unw (Buf.slice_to _ hb4) (fun h => h hin)
          (slice_always buf _ (hr0 _) (he0 _) rfl hb4) (hS _) hv4
          (fun c w8 hc _ hv8 => ?_) (fun _ _ => trivial) (fun h => h.elim)
        obtain ⟨-, hb8, -, -, -⟩ := hc
        have hb8' : Bufs w8 (.buf buf :: .buf c :: []) := Buf.perm hb8 (List.Perm.swap _ _ _)
        simp only [hne, Bool.not_false, ite_true, M.unwinding_pure, pure_bind, hdiv, bind_assoc]
        -- The page is dropped: the slice keeps its bytes.
        refine wpv_buf (Buf.drop_buf hb8') (drop_buf_always buf hb8') (hS _) hv8
          (fun _ w9 _ _ hv9 => ?_) (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
        simp only [wpv_pure, Post.loop_ok_inr]
        exact ⟨trivial, hv9⟩
      · simp only [hfull, Bool.false_eq_true, ite_false, hne, Bool.not_false, ite_true,
          M.unwinding_pure, pure_bind, hdiv, bind_assoc]
        -- A full page: it is dropped.
        refine wpv_buf (Buf.drop_buf hb4) (drop_buf_always buf hb4) (hS _) hv4
          (fun _ w9 _ _ hv9 => ?_) (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
        simp only [wpv_pure, Post.loop_ok_inr]
        exact ⟨trivial, hv9⟩

end Commonware.Proofs.PagedAlways
