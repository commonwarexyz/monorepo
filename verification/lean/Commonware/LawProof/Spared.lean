import Commonware.LawProof.DropBuf
import Commonware.LawProof.CountFrame

/-!
# The drop of one of two handles of a record spares the other, and keeps not its footprint

A call on one handle writes a cell of another handle's footprint when both name one record:
the drop of `b` takes one from the record's count, and the count is a cell of the footprint
of every handle of the record. So `Keeps (foot w hs) w w'` is false for such `hs`, and the
laws say `Spared hs w w'` instead: no cell is lost and every cell that changed holds a count.
This file proves that over the generated `IoBuf::drop`.

```text
 b, h : IoBuf     owner cells of both hold one word, a native record r, raw count u >= 2
 drop b           writes the count cell refs of r: u -> u - 1, no other cell
 foot w [h]       holds refs                      -> Keeps (foot w [h]) w w' is false
 Spared hs        refs holds a usize before/after -> true for every hs, and no view moves
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- Taking one from a positive count lowers its value by one. -/
theorem wrapSub_one_toNat {u : Usize} (hu : 1 ≤ u.val.toNat) :
    (Atomic.wrapSub u 1).val.toNat = u.val.toNat - 1 := by
  unfold Atomic.wrapSub
  rw [toInt_usize, show RInt.toInt (1 : Usize) = 1 from rfl]
  have he : (u.val.toNat : Int) + -1 = ((u.val.toNat - 1 : Nat) : Int) := by omega
  rw [he, ofInt_usize]
  show (UInt64.ofNat (u.val.toNat - 1)).toNat = u.val.toNat - 1
  rw [← ofInt_u64, toNat_ofInt_nat]
  have hlt : u.val.toNat < 2 ^ 64 := u.val.toBitVec.isLt
  exact Nat.mod_eq_of_lt (by omega)

/--
The drop of one of two valid handles of one native record writes the record's count, which
lies in the other's footprint: that footprint is not kept, while every list of handles is
spared and no view moves.
Premises: `b`, `h` and `hs` are valid together, and the owner cells of `b` and `h` hold
one word, which names a native record.
Outcomes: ok only, in the world with the count one lower: no panic, no UB, no crash, no
divergence.
-/
theorem drop_shared_spared {w : World} {b h : IoBuf} {hs : List Handle} {word : Ptr} {r : Nat}
    {refs : Atomic Usize} {base : Ptr} {lay : Layout}
    (hb : Bufs w (.buf b :: .buf h :: hs))
    (hcb : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hch : cellAs (T := Ptr) w h.owner._0.id = some word)
    (hrec : recordAt D w word = some (r, ⟨refs, .native base lay⟩)) :
    wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => ¬ Keeps (foot w [.buf h]) w w' ∧
          ∀ hs' : List Handle, Spared hs' w w' ∧ Unmoved hs' w w' } w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hR := raisedTo_lessOf w g
  have hrecL : recordAt D (lessOf w g) word = some (r, ⟨refs, .native base lay⟩) := by
    rw [← recordAt_shape hR.1]; exact hrec
  have hcbL : cellAs (T := Ptr) (lessOf w g) b.owner._0.id = some word := by
    unfold lessOf; rw [cellAs_ptr_cellsLess]; exact hcb
  have hchL : cellAs (T := Ptr) (lessOf w g) h.owner._0.id = some word := by
    unfold lessOf; rw [cellAs_ptr_cellsLess]; exact hch
  obtain ⟨⟨b0, s0, rfl⟩, -, -⟩ := recordAt_spec hrec

  -- The view of b lies under its native record: the external branch of Rep is off.
  have hrep : repH D (lessOf w g) (Handle.buf b).h = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  have hcore : repBufCore D (lessOf w g) b.ptr b.len.val.toNat (.into r b0 s0 0) = true := by
    simp only [Handle.h, repH, hcbL, Option.any_some] at hrep
    unfold repBuf at hrep
    rw [hrecL] at hrep
    simpa using hrep

  -- In the raw world the record's count holds some u and its block is live.
  rcases (repBufCore_facts hcore).raise hR with h0 | ⟨d, -, -, -, -, -, -, hw, -⟩ |
    ⟨r', refs', a, bb, l, xa, u, bl, hrec', hu, hxa, hla, hha, hba, hya, hza, hne, -⟩
  · cases h0
  · cases hw
  rw [hrec] at hrec'
  simp only [Option.some.injEq, Prod.mk.injEq, RecordV.mk.injEq, StorageV.native.injEq] at hrec'
  obtain ⟨rfl, rfl, rfl, rfl⟩ := hrec'

  -- b and h are two tokens of r, so the raw count is at least 2.
  have hco : countsOk D (lessOf w g) g.handles = true := (inv_parts hbg.1.1).2.1
  have hwb : (Ptr.into r b0 s0 0) ∈ g.handles.filterMap (wordOf (lessOf w g)) :=
    List.mem_filterMap.mpr ⟨(Handle.buf b).h,
      List.mem_map.mpr ⟨_, held_of_bufsAt hbg (List.mem_cons_self ..), rfl⟩, hcbL⟩
  have hcnt := countsOk_word hco hwb hrecL
  have h2 : 2 ≤ tokens D (lessOf w g) g.handles r := by
    obtain ⟨-, -, rest, hp⟩ := hbg
    have hperm : g.handles.Perm
        ((Handle.buf b).h :: (Handle.buf h).h :: (entries i hs ++ rest).map (·.2)) := by
      have := (hp.map (·.2)).symm
      simpa [Ghost.handles, entries, Handle.parts] using this
    have hf :
        2 ≤ (g.handles.filter fun y => recordId (wordOf (lessOf w g) y) == some r).length := by
      rw [(hperm.filter _).length_eq]
      simp [Handle.h, wordOf, hcbL, hchL, recordId]
    unfold tokens
    omega
  obtain ⟨k', hk', hle⟩ := hR.2 refs _ hcnt
  have hu' : u.val.toNat = k' := by
    unfold countAt at hk'; rw [hu] at hk'; simpa using hk'
  obtain ⟨lk, hlk⟩ := usize_holds hu
  have hne1 : u ≠ 1 := by
    rintro rfl
    have : (1 : Usize).val.toNat = 1 := rfl
    omega
  have hne' : Atomic.wrapSub u 1 ≠ u := by
    intro e
    have := wrapSub_one_toNat (u := u) (by omega)
    rw [e] at this
    omega

  -- The drop takes one from the count and writes no other cell.
  rw [wp_drop_glue_buf_view b hcb]
  unfold Owner.release_view
  simp only [drop_view_record hrec]
  rw [wp_bind, wp_drop_unless_unique hrec hlk]
  simp only [hne1, ite_false, Post.bind_ok, Bool.false_eq_true, wp_pure]
  refine ⟨not_keeps_count hlk hne' ?_, fun hs' => ⟨spared_count hlk hs', unmoved_count hlk hs'⟩⟩
  show refs.id ∈ footH D w (Handle.buf h).h ++ []
  exact List.mem_append_left _
    (count_in_footH (x := (Handle.buf h).h) hch hrec fun _ e => by cases e)

end Commonware.LawProof
