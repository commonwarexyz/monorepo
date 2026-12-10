import Commonware.LawProof.BytesDrop

/-!
# A claimed heap block lies only in the footprints that reach its holder

`view_reach` and `token_reach` (`BytesDrop.lean`) find, for a view and for a token, the holder
of a claimed heap block of bytes that the handle reaches. This file does the same for every cell
of the footprint of an `IoBuf`, `IoBufMut` or `Bytes` (`foot_reach`). A release that frees a
block whose holder no other handle reaches therefore leaves every other footprint.

```text
 cell of footH                  why it is the block only of a holder the handle reaches
 owner cell, count cell         a word or a usize is no allocation
 view allocation                view_reach
 record                         a record holds a typed value, no bytes
 native block of its record     the record, which the handle's word names
 cells of a Bytes it holds      its share, or its owner's descriptor block or record
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

section Reach

variable {v : World} {l : List H}

/-- A cell of a `Bytes` that a handle holds, when it is a claimed heap block of bytes: the
handle reaches the claim's holder. -/
theorem bytesCells_reach (hinv : Rep.Inv D v l = true) {h0 : Holder} {a : Nat}
    (hcl : (h0, a) ∈ claims D v l)
    (hblk : ∃ xa bl, allocOf v a = some xa ∧ xa.heap = true ∧ xa.content = .bytes bl)
    {y : H} (hy : y ∈ l) {b : Bytes} (hby : b ∈ allBytes D v [y]) (hm : a ∈ bytesCells D v b) :
    Reaches v y h0 := by
  obtain ⟨hreps, -, -, -, hsep⟩ := inv_parts hinv
  obtain ⟨hnd, -⟩ := separate_parts hsep
  obtain ⟨xa, bl, hxa, hha, hca⟩ := hblk
  have hheap : ∃ xa, allocOf v a = some xa ∧ xa.heap = true := ⟨xa, hxa, hha⟩
  obtain ⟨notRec, notCnt⟩ := block_ne_cells (v := v) ⟨xa, bl, hxa, hca⟩
  have hb : b ∈ allBytes D v l := allBytes_sub hy hby
  have hrb : repBytes D v b = true := repBytes_of_allBytes hreps hb
  obtain ⟨ptr, len, kind⟩ := b
  unfold bytesCells at hm
  rcases List.mem_append.mp hm with hm | hm
  · exact bytes_reach hnd hcl hheap hreps hy hby (by simpa using hm)
  · cases kind with
    | static => cases hm
    | heap base lay c =>
      rcases List.mem_cons.mp hm with he | hm
      · have hc := ((Bool.and_eq_true _ _).mp ((Bool.and_eq_true _ _).mp
          (show repBytes D v ⟨ptr, len, .heap base lay c⟩ = true from hrb)).2).1
        exact absurd he.symm (notCnt c (by obtain ⟨k, hk, -⟩ := any_some_of hc; simp [hk]))
      · have ha : allocId base = some a := by
          cases hb' : allocId base with
          | none => rw [hb'] at hm; cases hm
          | some a' => rw [hb'] at hm; simp at hm; rw [hm]
        rw [← claim_unique hnd hcl (mem_claims_share hb rfl ha)]
        exact ⟨_, hby, c, rfl, rfl⟩
    | owner tag val c =>
      unfold repBytes at hrb
      simp only [Bool.and_eq_true] at hrb
      obtain ⟨-, hc, hrb⟩ := hrb
      rcases List.mem_cons.mp hm with he | hm
      · exact absurd he.symm (notCnt c (by obtain ⟨k, hk, -⟩ := any_some_of hc; simp [hk]))
      · cases ho : D.owner tag val with
        | none => rw [ho] at hm; cases hm
        | some o =>
          rw [ho] at hm hrb
          simp only [Bool.and_eq_true] at hrb
          obtain ⟨⟨hcore, -⟩, -⟩ := hrb
          rcases List.mem_append.mp hm with hm | hm
          · exact owner_reach hnd hcl hheap hy hby rfl ho hcore (by simpa using hm)
          · obtain ⟨r', hr', hm⟩ := List.mem_flatMap.mp hm
            have hid : recordId (some o.word) = some r' := by simpa using hr'
            obtain ⟨refs', base', lay', hro'⟩ := repBufCore_recordAt hcore hid
            obtain ⟨-, hrof, -⟩ := recordAt_spec hro'
            unfold recordCells at hm
            rw [hrof] at hm
            have hs := mem_ownerShares hb rfl ho
            have hmr' := mem_records (List.mem_append_right _
              (List.mem_map.mpr ⟨_, hs, rfl⟩)) hro'
            rcases List.mem_cons.mp hm with he | hm
            · exact absurd he.symm (notRec r' _ hrof)
            rcases List.mem_cons.mp hm with he | hm
            · have hcore' := hcore
              unfold repBufCore at hcore'
              obtain ⟨-, hcore'⟩ := (Bool.and_eq_true _ _).mp hcore'
              obtain ⟨⟨b1, s1, hw1⟩, -, -⟩ := recordAt_spec hro'
              rw [hw1] at hcore'
              dsimp only at hcore'
              rw [← hw1, hro'] at hcore'
              obtain ⟨hcc, -⟩ := (Bool.and_eq_true _ _).mp hcore'
              exact absurd he.symm
                (notCnt refs' (by obtain ⟨k, hk, -⟩ := any_some_of hcc; simp [hk]))
            · have ha : allocId base' = some a := by
                dsimp only at hm
                cases hb' : allocId base' with
                | none => rw [hb'] at hm; cases hm
                | some a' => rw [hb'] at hm; simp at hm; rw [hm]
              rw [← claim_unique hnd hcl (mem_claims_record hmr' rfl ha)]
              exact .inr ⟨_, hby, tag, val, c, o, rfl, ho, hid⟩

/-- A cell of the record that a handle's word names, when it is a claimed heap block of bytes:
the handle reaches the claim's holder. -/
theorem recordFoot_reach (hinv : Rep.Inv D v l = true) {h0 : Holder} {a : Nat}
    (hcl : (h0, a) ∈ claims D v l)
    (hblk : ∃ xa bl, allocOf v a = some xa ∧ xa.heap = true ∧ xa.content = .bytes bl)
    {y : H} (hy : y ∈ l) {word : Ptr} (hyw : wordOf v y = some word) {r : Nat}
    (hid : recordId (some word) = some r) (hm : a ∈ recordFoot D v r) : Reaches v y h0 := by
  obtain ⟨-, hco, -, -, hsep⟩ := inv_parts hinv
  obtain ⟨hnd, -⟩ := separate_parts hsep
  obtain ⟨xa, bl, hxa, hha, hca⟩ := hblk
  obtain ⟨notRec, notCnt⟩ := block_ne_cells (v := v) ⟨xa, bl, hxa, hca⟩
  have hwy : word ∈ l.filterMap (wordOf v) := List.mem_filterMap.mpr ⟨_, hy, hyw⟩
  obtain ⟨⟨r', rec⟩, hrec⟩ := recordAt_of_countsOk hco (List.mem_append_left _ hwy) hid
  obtain ⟨⟨b0, s0, hw⟩, hro, -⟩ := recordAt_spec hrec
  have hr' : r' = r := by rw [hw] at hid; simpa [recordId] using hid
  subst hr'
  have hcnt := countsOk_word hco hwy hrec
  have hmr := mem_records (List.mem_append_left _ hwy) hrec
  unfold recordFoot recordCells at hm
  rw [hro] at hm
  obtain ⟨refs, st⟩ := rec
  rcases List.mem_append.mp hm with hm | hm
  · rcases List.mem_cons.mp hm with he | hm
    · exact absurd he.symm (notRec r' _ hro)
    rcases List.mem_cons.mp hm with he | hm
    · exact absurd he.symm (notCnt refs (by simp [hcnt]))
    cases st with
    | native base lay =>
      have ha : allocId base = some a := by
        dsimp only at hm
        cases hb : allocId base with
        | none => rw [hb] at hm; cases hm
        | some a' => rw [hb] at hm; simp at hm; rw [hm]
      rw [← claim_unique hnd hcl (mem_claims_record hmr rfl ha)]
      exact .inl (by simp [hyw, hw, recordId])
    | external _ => cases hm
  · cases st with
    | native _ _ => cases hm
    | external b =>
      have hby : b ∈ allBytes D v [y] :=
        mem_allBytes_inner (r := r') (refs := refs) (List.mem_singleton_self _)
          (by simp [hyw, hrec])
      exact bytesCells_reach hinv hcl ⟨xa, bl, hxa, hha, hca⟩ hy hby hm

/-- A cell of the footprint of a valid `IoBuf`, `IoBufMut` or `Bytes` of the list, when it is a
claimed heap block of bytes: the handle reaches the claim's holder. -/
theorem foot_reach (hinv : Rep.Inv D v l = true) {h0 : Holder} {a : Nat}
    (hcl : (h0, a) ∈ claims D v l)
    (hblk : ∃ xa bl, allocOf v a = some xa ∧ xa.heap = true ∧ xa.content = .bytes bl)
    {x : Handle} (hx : x.h ∈ l) (hm : a ∈ footH D v x.h) (hsx : x.Single := by trivial) :
    Reaches v x.h h0 := by
  obtain ⟨hreps, -, -, -, hsep⟩ := inv_parts hinv
  obtain ⟨hnd, -⟩ := separate_parts hsep
  obtain ⟨xa, bl, hxa, hha, hca⟩ := hblk
  have hheap : ∃ xa, allocOf v a = some xa ∧ xa.heap = true := ⟨xa, hxa, hha⟩
  have hblk : ∃ xa bl, allocOf v a = some xa ∧ xa.heap = true ∧ xa.content = .bytes bl :=
    ⟨xa, bl, hxa, hha, hca⟩
  cases x with
  | bufs _ => exact hsx.elim
  | muts _ => exact hsx.elim
  | «mut» b =>
    simp only [Handle.h, footH] at hm
    rcases List.mem_append.mp hm with hm | hm
    · exact view_reach hnd hcl hheap hreps hx
        (mem_viewAllocs_own (viewAlloc_of_allocId (x := .mut b) (by simpa using hm)))
    · obtain ⟨r, hr, hm⟩ := List.mem_flatMap.mp hm
      exact recordFoot_reach hinv hcl hblk hx rfl (by simpa using hr) hm
  | buf b =>
    simp only [Handle.h, footH] at hm
    rcases List.mem_cons.mp hm with he | hm
    · -- The owner cell holds a word, which decodes as no allocation.
      exfalso
      have hrep := hreps _ hx
      simp only [Handle.h, repH] at hrep
      obtain ⟨wd, hcw, -⟩ := any_some_of hrep
      unfold allocOf cellAs at hxa
      unfold cellAs at hcw
      rw [he] at hxa
      cases hs : v.cells[b.owner._0.id]? with
      | none => rw [hs] at hxa; cases hxa
      | some slot =>
        rw [hs] at hxa hcw
        simp only [Option.bind_some] at hxa hcw
        rw [alloc_dec_none_of_ptr hcw] at hxa
        cases hxa
    rcases List.mem_append.mp hm with hm | hm
    · exact view_reach hnd hcl hheap hreps hx
        (mem_viewAllocs_own (viewAlloc_of_allocId (x := .buf b) (by simpa using hm)))
    · obtain ⟨r, hr, hm⟩ := List.mem_flatMap.mp hm
      cases hcw : cellAs (T := Ptr) v b.owner._0.id with
      | none => rw [hcw] at hr; cases hr
      | some wd =>
        rw [hcw] at hr
        exact recordFoot_reach hinv hcl hblk hx hcw (by simpa using hr) hm
  | bytes b =>
    exact bytesCells_reach hinv hcl hblk hx (mem_allBytes_named (List.mem_singleton_self _)) hm

end Reach

end Commonware.LawProof
