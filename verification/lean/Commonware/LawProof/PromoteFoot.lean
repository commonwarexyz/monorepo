import Commonware.LawProof.PromoteLive

/-!
# The owner cell of an `IoBuf` lies in no other footprint

The generated `OwnerCell::promote` writes the owner cell of the handle it shares. Every other
cell that a valid handle reaches holds an allocation or a count (`footH_held`), and an owner cell
holds a word, so a handle reaches no owner cell but its own. Owner cells of two named handles are
distinct (`Separate`). So the write spares every other handle (`owner_not_mem_foot`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- Cell `c` holds an allocation or a count. -/
def Held (w : World) (c : Nat) : Prop :=
  (allocOf w c).isSome = true ∨ (Rep.cellAs (T := Usize) w c).isSome = true

theorem held_of_alloc {w : World} {a : Nat} {x : Alloc} (h : allocOf w a = some x) : Held w a :=
  .inl (by rw [h]; rfl)

/-- A cell that holds a word holds no allocation and no count. -/
theorem not_held_of_ptr {w : World} {c : Nat} {p : Ptr} (h : Rep.cellAs (T := Ptr) w c = some p) :
    ¬ Held w c := by
  unfold Rep.cellAs at h
  cases hs : w.cells[c]? with
  | none => rw [hs] at h; cases h
  | some s =>
    rw [hs, Option.bind_some] at h
    intro hh
    rcases hh with hh | hh
    · unfold allocOf Rep.cellAs at hh
      rw [hs, Option.bind_some, alloc_dec_none_of_ptr h] at hh
      cases hh
    · unfold Rep.cellAs at hh
      rw [hs, Option.bind_some, usize_dec_none_of_ptr h] at hh
      cases hh

theorem provOk_held {w : World} {p : Ptr} (h : provOk w p = true) :
    ∀ a ∈ (allocId p).toList, Held w a := by
  intro a ha
  cases p with
  | addr _ => simp [allocId] at ha
  | into a' b s o =>
    simp only [allocId, Option.toList_some, List.mem_singleton] at ha
    subst ha
    simp only [provOk] at h
    cases hx : allocOf w a with
    | none => rw [hx] at h; cases h
    | some x => exact held_of_alloc hx

theorem countAt_held {w : World} {c : Atomic Usize} {f : Nat → Bool}
    (h : (countAt w c).any f = true) : Held w c.id := by
  unfold countAt at h
  cases hc : Rep.cellAs (T := Usize) w c.id with
  | none => rw [hc] at h; cases h
  | some u => exact .inr (by rw [hc]; rfl)

theorem countAt_held_of_eq {w : World} {c : Atomic Usize} {k : Nat} (h : countAt w c = some k) :
    Held w c.id :=
  countAt_held (f := fun _ => true) (by rw [h]; rfl)

theorem recordCells_held {D' : Decoders} {w : World} {r : Nat} {rec : RecordV}
    (hr : recordOf D' w r = some rec) (hc : Held w rec.refs.id)
    (hb : ∀ base l, rec.storage = .native base l → ∀ a ∈ (allocId base).toList, Held w a) :
    ∀ c ∈ recordCells D' w r, Held w c := by
  intro c hcm
  unfold recordCells at hcm
  rw [hr] at hcm
  simp only [List.mem_cons] at hcm
  rcases hcm with rfl | rfl | hm
  · obtain ⟨x, ty, val, hx, -⟩ := recordOf_typed hr
    exact held_of_alloc hx
  · exact hc
  · cases hs : rec.storage with
    | native base l => rw [hs] at hm; exact hb base l hs c hm
    | external _ => rw [hs] at hm; cases hm

theorem nativeView_base_held {w : World} {base : Ptr} {l : Layout} {p : Ptr} {n : Nat}
    {e : Option Nat} (h : nativeView w base l p n e = true) :
    ∀ a ∈ (allocId base).toList, Held w a := by
  match base, p, h with
  | .into a b s 0, .into a' b' s' o, h =>
    simp only [nativeView, Bool.and_eq_true] at h
    obtain ⟨⟨⟨⟨⟨⟨⟨hb, -⟩, -⟩, -⟩, -⟩, -⟩, -⟩, -⟩ := h
    obtain ⟨x, -, hx, -⟩ := heapBlock_spec hb
    intro c hc
    simp only [allocId, Option.toList_some, List.mem_singleton] at hc
    subst hc
    exact held_of_alloc hx
  | .into _ _ _ (_ + 1), _, h => simp [nativeView] at h
  | .addr _, _, h => simp [nativeView] at h
  | .into _ _ _ 0, .addr _, h => simp [nativeView] at h

theorem native_cells_held {D' : Decoders} {w : World} {word : Ptr} {r' : Nat}
    {refs : Atomic Usize} {base : Ptr} {l : Layout} {p : Ptr} {n : Nat} {e : Option Nat}
    (h : recordAt D' w word = some (r', ⟨refs, .native base l⟩))
    (hc : Held w refs.id) (hv : nativeView w base l p n e = true) :
    ∀ c ∈ (recordId (some word)).toList.flatMap (recordFoot D' w), Held w c := by
  obtain ⟨⟨b, s, rfl⟩, hr, -⟩ := recordAt_spec h
  intro c hcm
  simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
    List.append_nil] at hcm
  unfold recordFoot at hcm
  rw [hr] at hcm
  simp only [List.append_nil] at hcm
  exact recordCells_held hr hc (fun base' l' hs => by
    simp only [StorageV.native.injEq] at hs
    obtain ⟨rfl, rfl⟩ := hs
    exact nativeView_base_held hv) c hcm

theorem repBufCore_cells_held {D' : Decoders} {w : World} {p : Ptr} {n : Nat} {word : Ptr}
    (h : repBufCore D' w p n word = true) :
    ∀ c ∈ (allocId p).toList ++ (recordId (some word)).toList.flatMap (recordFoot D' w),
      Held w c := by
  have hprov := (repBufCore_fits h).2.2
  intro c hcm
  rcases List.mem_append.mp hcm with hm | hm
  · exact provOk_held hprov c hm
  · unfold repBufCore at h
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    match word, h with
    | .addr _, _ => simp [recordId] at hm
    | .into r b s o, h =>
      simp only at h
      split at h
      · rename_i r' refs base l hrec
        simp only [Bool.and_eq_true] at h
        exact native_cells_held hrec (countAt_held h.1) h.2 c hm
      · cases h

theorem bytesCells_held {D' : Decoders} {w : World} {b : Bytes} (h : repBytes D' w b = true) :
    ∀ c ∈ bytesCells D' w b, Held w c := by
  have hprov := (repBytes_fits h).2
  intro c hcm
  unfold bytesCells at hcm
  rcases List.mem_append.mp hcm with hm | hm
  · exact provOk_held hprov c hm
  · unfold repBytes at h
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    split at hm
    · cases hm
    · rename_i base l cnt hk
      rw [hk] at h
      simp only [Bool.and_eq_true] at h
      simp only [List.mem_cons] at hm
      rcases hm with rfl | hm
      · exact countAt_held h.1
      · exact nativeView_base_held h.2 c hm
    · rename_i tag v cnt hk
      rw [hk] at h
      simp only [Bool.and_eq_true] at h
      obtain ⟨hcnt, h⟩ := h
      simp only [List.mem_cons] at hm
      rcases hm with rfl | hm
      · exact countAt_held hcnt
      · split at hm
        · rename_i o ho
          rw [ho] at h
          simp only [Bool.and_eq_true] at h
          obtain ⟨⟨hcore, -⟩, -⟩ := h
          have := repBufCore_cells_held hcore c
          rcases List.mem_append.mp hm with hm' | hm'
          · exact this (List.mem_append_left _ hm')
          · apply this (List.mem_append_right _ _)
            simp only [List.mem_flatMap] at hm' ⊢
            obtain ⟨r, hr, hc⟩ := hm'
            exact ⟨r, hr, mem_recordFoot_of_cells hc⟩
        · cases hm

theorem repBuf_cells_held {D' : Decoders} {w : World} {p : Ptr} {n : Nat} {word : Ptr}
    (h : repBuf D' w p n word = true) :
    ∀ c ∈ (allocId p).toList ++ (recordId (some word)).toList.flatMap (recordFoot D' w),
      Held w c := by
  unfold repBuf at h
  simp only [Bool.or_eq_true] at h
  rcases h with h | h
  · exact repBufCore_cells_held h
  · split at h
    · rename_i r' refs bs hrec
      simp only [Bool.and_eq_true] at h
      obtain ⟨⟨⟨⟨hprov, hcnt⟩, -⟩, hrb⟩, -⟩ := h
      intro c hcm
      rcases List.mem_append.mp hcm with hm | hm
      · exact provOk_held hprov c hm
      · obtain ⟨⟨b, s, rfl⟩, hr, -⟩ := recordAt_spec hrec
        simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
          List.append_nil] at hm
        unfold recordFoot at hm
        rw [hr] at hm
        simp only at hm
        rcases List.mem_append.mp hm with hm | hm
        · exact recordCells_held hr (countAt_held hcnt) (fun _ _ hs => by cases hs) c hm
        · exact bytesCells_held hrb c hm
    · cases h

theorem repMut_cells_held {D' : Decoders} {w : World} {p : Ptr} {n cap : Nat} {word : Ptr}
    (h : repMut D' w p n cap word = true) :
    ∀ c ∈ (allocId p).toList ++ (recordId (some word)).toList.flatMap (recordFoot D' w),
      Held w c := by
  have hprov := (repMut_fits h).2.2.1
  intro c hcm
  rcases List.mem_append.mp hcm with hm | hm
  · exact provOk_held hprov c hm
  · unfold repMut at h
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    match word, h with
    | .addr _, _ => simp [recordId] at hm
    | .into r b s o, h =>
      simp only at h
      split at h
      · rename_i r' refs base l hrec
        simp only [Bool.and_eq_true, beq_iff_eq] at h
        exact native_cells_held hrec (countAt_held_of_eq h.1) h.2 c hm
      · cases h

/-- Every cell that a valid buffer handle reaches holds an allocation or a count, but the owner
cell of an `IoBuf`. -/
theorem footH_held {w : World} {x : Handle} (hr : repH D w x.h = true) {c : Nat}
    (hc : c ∈ footH D w x.h) (hsx : x.Single := by trivial) :
    Held w c ∨ ∃ b, x = .buf b ∧ c = b.owner._0.id := by
  cases x with
  | bufs _ => exact hsx.elim
  | muts _ => exact hsx.elim
  | «mut» b => exact .inl (repMut_cells_held hr c hc)
  | buf b =>
    simp only [Handle.h, repH, Option.any_eq_true] at hr
    obtain ⟨word, hword, hrep⟩ := hr
    simp only [Handle.h, footH] at hc
    rcases List.mem_cons.mp hc with rfl | hc
    · exact .inr ⟨b, rfl, rfl⟩
    · rw [hword] at hc
      exact .inl (repBuf_cells_held hrep c hc)
  | bytes b => exact .inl (bytesCells_held hr c hc)

/-- (S) The owner cell of a held `IoBuf` lies in the footprint of none of the other handles. -/
theorem owner_not_mem_foot {w : World} {b : IoBuf} {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) : b.owner._0.id ∉ foot w hs := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrepb := rep_of_bufsAt hbg (List.mem_cons_self ..)
  obtain ⟨word, hword, -⟩ := any_some_of (show (Rep.cellAs (T := Ptr) (lessOf w g)
    b.owner._0.id).any (repBuf D (lessOf w g) b.ptr b.len.val.toNat) = true from hrepb)
  obtain ⟨hl, ho, rest, hp⟩ := hbg
  have hsep := (inv_parts hl.1).2.2.2.2
  have hnd := ownerCells_nodup hsep
  have hperm :
      g.handles.Perm ((Handle.buf b).h :: (hs.flatMap Handle.parts ++ rest.map (·.2))) := by
    have := (hp.map (·.2)).symm
    rw [List.map_append, entries_cons_buf, List.map_cons, entries_snd] at this
    exact this
  rw [show ownerCells g.handles = g.handles.filterMap _ from rfl,
    (hperm.filterMap _).nodup_iff] at hnd
  simp only [Handle.h, List.filterMap_cons, List.nodup_cons] at hnd
  intro hm
  obtain ⟨y, hy, e, hpe, hc⟩ := mem_foot.mp hm
  obtain ⟨z, hz, rfl⟩ := Handle.mem_parts hpe
  have hrepy := rep_part ⟨hl, ho, rest, hp⟩ (List.mem_cons_of_mem _ hy) hpe
  rw [← footH_lessOf w g] at hc
  rcases footH_held hrepy hc hz with hh | ⟨b', rfl, he⟩
  · exact not_held_of_ptr hword hh
  · apply hnd.1
    rw [he]
    apply List.mem_filterMap.mpr
    exact ⟨H.buf b'.ptr b'.len.val.toNat b'.owner._0,
      List.mem_append_left _ (List.mem_flatMap.mpr ⟨_, hy, hpe⟩), rfl⟩

end Commonware.LawProof
