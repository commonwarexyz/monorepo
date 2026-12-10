import Commonware.Proofs.MetadataRealWriteState

/-!
# Sealing the target copy gives a committed handle

```text
 Valid w0 s, Mid s s2         the handle before and in the middle of the commit
 L                            lengths with Info(16 + 17 i, 9) for the key of entry i
 m                            the buffer IoBufMut::from made of the written copy
 sealed s2 next_version (tgt s) L m sy     is Committed w s _ kb sy
```

The new copy is fresh for the map by construction. The other copy is untouched, so every
fact `Valid` states about it carries over. In `w` the buffer `m` shows the new copy, the buffer
of the kept copy shows `kb`, the bytes it showed in `w0`, and the two are valid together.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue Commonware.Buf
open commonware_storage.metadata.storage (Inner Wrapper Info)
open commonware_runtime.iobuf.buf (IoBufMut IoBuf)
open Commonware.Std.Collections (find)

/-- The two buffers of a handle in the order of its copies, from the target one first. -/
theorem bufs_of_tgt {s S : InnerS} {w : World} {fr : List Handle} (hc : cur s < 2)
    (hb : Bufs w (.mut (copy S (tgt s)).data :: .mut (copy S (cur s)).data :: fr)) :
    Bufs w (bufsOf S ++ fr) := by
  rcases (by unfold tgt; omega :
      (cur s = 0 ∧ tgt s = 1) ∨ (cur s = 1 ∧ tgt s = 0)) with ⟨h0, h1⟩ | ⟨h1, h0⟩
  · rw [h0, h1] at hb
    exact Buf.perm hb (List.Perm.swap _ _ _)
  · rw [h0, h1] at hb
    exact hb

/-- A handle with the fields of a finished commit is `Committed` in `w`. -/
theorem committed_of {s S : InnerS} {w0 w : World} (hv : Valid w0 s) (hsm : Small s)
    {L : Lengths}
    (hL : ∀ (i : Nat) (e : KV), s.map.entries[i]? = some e →
      find e.1 L.entries = some ⟨⟨(16 + 17 * i).toUInt64⟩, ⟨9⟩⟩)
    {sy : Option SyncHandle} (hmap : S.map = s.map) (hpart : S.partition = s.partition)
    (hcur : cur S = tgt s)
    (hnx : S.state.next_version.toNat = s.state.next_version.toNat + 1)
    (hkoc : S.state.key_order_changed = s.state.key_order_changed)
    (htwo : S.state.blobs.size = 2) (hK : copy S (cur s) = copy s (cur s)) {m : IoBufMut}
    (hT : copy S (tgt s) = ⟨(copy s (tgt s)).blob, s.state.next_version, L, ⟨[]⟩, m⟩)
    (hpend : S.state.pending = sy.map fun h => ⟨h.fut⟩)
    (hb : Bufs w [.mut m, .mut (copy s (cur s)).data])
    (hm : view w (.mut m) = some (newBytes s))
    (hk : view w (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s))) :
    Committed w s S (copiesOf w0 s (cur s)) sy := by
  have hc := hv.cursor
  have ht := tgt_lt hc
  have htgt : tgt S = cur s := by unfold tgt at hcur ⊢; omega
  have hnext := hv.next
  have hsize : (newBytes s).size < 2 ^ 63 := by
    unfold newBytes; rw [encCopy_size]; unfold Small at hsm; omega
  have hcases : ∀ i, i < 2 → i = cur s ∨ i = tgt s := by intro i hi; unfold tgt; omega
  have hTd : (copy S (tgt s)).data = m := by rw [hT]
  have hcm : copiesOf w S (tgt s) = newBytes s := by
    show (view w (.mut (copy S (tgt s)).data)).getD #[] = _
    rw [hTd, hm]; rfl
  have hck : copiesOf w S (cur s) = copiesOf w0 s (cur s) := by
    show (view w (.mut (copy S (cur s)).data)).getD #[] = _
    rw [hK, hk]; rfl
  have hbS : Bufs w [.mut (copy S (tgt s)).data, .mut (copy S (cur s)).data] := by
    rw [hTd, hK]; exact hb
  refine ⟨?_, hmap, hpart, hcur, hnx, hK, by rw [hT], hcm, hpend,
    bufShows_of_bufs (bufs_of_tgt hc hbS), hck⟩
  refine ⟨htwo, by rw [hcur]; exact ht, hmap ▸ hv.sorted, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [hcur, hT]; exact hnx
  · rcases (by omega : cur s = 0 ∨ cur s = 1) with h0 | h1
    · have ht1 : tgt s = 1 := by unfold tgt; omega
      rw [h0] at hK hnext; rw [ht1] at hT hcur
      rw [hcur, ite_eq_right (by decide), hK, hT, UInt64.lt_iff_toNat_lt]
      show (copy s 0).version.toNat < s.state.next_version.toNat
      omega
    · have ht0 : tgt s = 0 := by unfold tgt; omega
      rw [h1] at hK hnext; rw [ht0] at hT hcur
      rw [hcur, ite_eq_left rfl, hK, hT, UInt64.le_iff_toNat_le]
      show (copy s 1).version.toNat ≤ s.state.next_version.toNat
      omega
  · left; simp only [htgt, hcur, hK, hT]; omega
  · have h1 := UInt64.le_iff_toNat_le.mp hv.koc
    refine UInt64.le_iff_toNat_le.mpr ?_
    rw [hkoc]; omega
  · intro k hk
    rw [hcur, hT] at hk
    cases hk
  · intro i hi
    rcases hcases i hi with rfl | rfl
    · rw [hck]; exact hv.size _ hc
    · rw [hcm]; exact hsize
  · intro i hi
    rcases hcases i hi with rfl | rfl
    · rw [hck, hK]; exact hv.ver _ hc
    · rw [hcm, hT]; unfold newBytes
      rw [copyOf_encCopy _ _ hv.sorted]
  · intro i hi hko
    rw [hkoc] at hko
    rw [hmap]
    rcases hcases i hi with rfl | rfl
    · rw [hK] at hko ⊢; rw [hck]; exact hv.fresh _ hc hko
    · rw [hcm, hT]
      exact ⟨s.map.entries, rfl, rfl, fun _ _ h _ => h, fun _ hk => (nomatch hk), hL⟩
  · intro i hi
    rcases hcases i hi with rfl | rfl
    · rw [hck]; exact hv.loads _ hc
    · rw [hcm]; exact ⟨_, _, image_encCopy _ _⟩

/-- The handle a commit leaves is `Committed`: valid again, with the target copy as cursor.
Premises: in `w` the buffer `m` shows the new copy and is valid with the buffer of the kept
copy, which shows the bytes it showed in `w0`. -/
theorem committed_sealed {s s2 : InnerS} {w0 w : World} (hv : Valid w0 s) (hsm : Small s)
    (hq : s.state.pending = none) (hm : Mid s s2) {L : Lengths}
    (hL : ∀ (i : Nat) (e : KV), s.map.entries[i]? = some e →
      find e.1 L.entries = some ⟨⟨(16 + 17 * i).toUInt64⟩, ⟨9⟩⟩)
    (sy : Option SyncHandle) {m : IoBufMut}
    (hb : Bufs w [.mut m, .mut (copy s (cur s)).data])
    (hmv : view w (.mut m) = some (newBytes s))
    (hk : view w (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s))) :
    Committed w s (sealed s2 s.state.next_version (tgt s) L m sy) (copiesOf w0 s (cur s)) sy := by
  have hc := hv.cursor
  refine committed_of (S := sealed s2 s.state.next_version (tgt s) L m sy) (sy := sy)
    hv hsm hL hm.map hm.partition hm.cursor hm.next hm.koc ?_ ?_ ?_ ?_ hb hmv hk
  · simp only [sealed, Array.size_setIfInBounds, hm.two]
  · simp only [copy_eq_wat, sealed, wat_set_ne (tgt_ne hc)]
    exact hm.kept
  · simp only [copy_eq_wat, sealed, wat_set_self (hm.two ▸ tgt_lt hc)]
    rw [hm.blob]; rfl
  · cases sy with
    | none => exact hm.pending.trans hq
    | some h => rfl

/-- The buffers of the sealed handle with the handles `fr` held besides, from the written buffer
`m` and the buffer of the kept copy. -/
theorem sealed_bufs {s s2 : InnerS} {w : World} {fr : List Handle} (hc : cur s < 2)
    (hm : Mid s s2) {L : Lengths} {m : IoBufMut} (sy : Option SyncHandle)
    (hb : Bufs w (.mut m :: .mut (copy s (cur s)).data :: fr)) :
    Bufs w (bufsOf (sealed s2 s.state.next_version (tgt s) L m sy) ++ fr) := by
  refine bufs_of_tgt hc ?_
  have hT : (copy (sealed s2 s.state.next_version (tgt s) L m sy) (tgt s)).data = m := by
    simp only [copy_eq_wat, sealed, wat_set_self (hm.two ▸ tgt_lt hc)]
  have hK : copy (sealed s2 s.state.next_version (tgt s) L m sy) (cur s) = copy s (cur s) := by
    simp only [copy_eq_wat, sealed, wat_set_ne (tgt_ne hc)]
    exact hm.kept
  rw [hT, hK]
  exact hb

/-- The buffers of the sealed handle reach the cells that the written buffer `m` and the buffer
of the kept copy reach. -/
theorem sealed_footFrom {s s2 : InnerS} {fp : List Nat} {w0 w : World} (hc : cur s < 2)
    (hm : Mid s s2) {L : Lengths} {m : IoBufMut} (sy : Option SyncHandle)
    (h : FootFrom fp w0 w ([.mut m] ++ [.mut (copy s (cur s)).data])) :
    FootFrom fp w0 w (bufsOf (sealed s2 s.state.next_version (tgt s) L m sy)) := by
  have hT : (copy (sealed s2 s.state.next_version (tgt s) L m sy) (tgt s)).data = m := by
    simp only [copy_eq_wat, sealed, wat_set_self (hm.two ▸ tgt_lt hc)]
  have hK : copy (sealed s2 s.state.next_version (tgt s) L m sy) (cur s) = copy s (cur s) := by
    simp only [copy_eq_wat, sealed, wat_set_ne (tgt_ne hc)]
    exact hm.kept
  refine h.mono fun x hx => ?_
  have hx' : ∀ i, i < 2 → x = .mut (copy (sealed s2 s.state.next_version (tgt s) L m sy) i).data →
      x ∈ ([.mut m] ++ [.mut (copy s (cur s)).data] : List Handle) := by
    intro i hi hxi
    rcases (by unfold tgt; omega : i = tgt s ∨ i = cur s) with rfl | rfl
    · rw [hxi, hT]; exact List.mem_cons_self ..
    · rw [hxi, hK]; exact List.mem_append_right _ (List.mem_cons_self ..)
  simp only [bufsOf, List.mem_cons, List.not_mem_nil, or_false] at hx
  rcases hx with rfl | rfl
  · exact hx' 0 (by decide) rfl
  · exact hx' 1 (by decide) rfl

end Commonware.Proofs.Metadata.Real
