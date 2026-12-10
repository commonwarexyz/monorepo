import Commonware.LawProof.IntoMut
import Commonware.LawProof.AsMut
import Commonware.LawProof.AlwaysLaws

/-!
# `AsMut<[u8]>` and `copy_from_slice`: the companion laws over the generated code

`IoBufMut::as_mut` makes the slice with `slice::from_raw_parts_mut` and returns, with it, the end
of the borrow: a write of the new bytes over the view, then the handle itself. So the call writes
nothing, and the end of the borrow writes only the block of the view (`as_mut_shape`). The block
is no record cell, so the handle reaches the same cells afterwards (`foot_mut_stays`).

`as_mut_end` of the law files has no premise. At an invalid handle the generated call is
undefined behaviour, so the law is false there (`as_mut_end_false`) and holds with `Bufs`
(`as_mut_end'`). `copy_from_slice_stays` and `copy_from_slice_fresh` take the premises of
`copy_from_slice`: the handles are valid and the slice has fewer than `2 ^ 63` bytes.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- A run that ends in `pure y` returns `y`. -/
theorem bind_pure_result {α β : Type} {m : M α} {y : β} {w w2 : World} {y' : β}
    (h : (m >>= fun _ => pure y).result w = .ok y' w2) : y' = y := by
  obtain ⟨_, _, -, h2⟩ := result_bind_ok h
  simp only [M.result_pure, Outcome.ok.injEq] at h2
  exact h2.1.symm

/-- What `AsMut<[u8]>` of a valid `IoBufMut` returns, besides its law `as_mut`: the world is
unchanged, and the end of the borrow writes only the block of the view and returns the handle
itself. Premise: the handle is valid with `hs`. Outcomes: ok only. -/
theorem as_mut_shape {w : World} {b : IoBufMut} {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.AsMut.as_mut (T := Array U8) b)
      { ok := fun r w' => w' = w ∧ ∀ v, (r.2 v).Within (BufIn (allocId b.ptr).toList) ∧
          ∀ w₁ b' w₂, (r.2 v).result w₁ = .ok b' w₂ → b' = b } w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH] at hrep
  obtain ⟨hf, hbs, -, -⟩ := repMut_fits hrep
  obtain ⟨hnn, hn⟩ := hf.nonnull
  rw [lessOf, bytesAt_cellsLess] at hbs
  obtain ⟨bs, hbs⟩ := Option.isSome_iff_exists.mp hbs
  show wp (do let (r, wb, _) ← IoBufMut.AsMut_Slice.as_mut b; pure (r, wb)) _ w
  unfold IoBufMut.AsMut_Slice.as_mut fromRawPartsMut
  simp only [wp_bind, wp_pure, Post.bind_ok]
  rw [wp_fromRawParts_of_bytesAt hbs (fun _ => hnn) hn]
  simp only [Post.bind_ok]
  by_cases h0 : b.len.val.toNat = 0
  · simp only [h0, ite_true, wp_pure, Post.bind_ok]
    refine ⟨trivial, fun v => ⟨?_, fun w₁ b' w₂ hr => bind_pure_result hr⟩⟩
    within_walk
  · simp only [h0, ite_false]
    have hcap0 : 0 < b.cap.val.toNat := by
      obtain ⟨-, -, hncap, -⟩ := repMut_facts hrep; omega
    obtain ⟨a, base, s, o, x, bl, hp, hx, hl, hw, hc, hbl, hos⟩ := repMut_block hrep hcap0
    rw [lessOf, allocOf_cellsLess] at hx
    rw [hp]
    simp only [load, wp_bind, wp_readCell]
    have hcx : (w.cells[a]?.bind fun s => (Cell.dec s.value : Option Alloc)) = some x := hx
    rw [hcx]
    simp only [Post.bind_ok, hw, Bool.not_true, Bool.false_eq_true, ite_false, wp_pure]
    refine ⟨trivial, fun v => ⟨?_, fun w₁ b' w₂ hr => bind_pure_result hr⟩⟩
    simp only [allocId, Option.toList]
    within_walk


/-- The block of an `IoBufMut`'s view is in its footprint. -/
theorem mut_block_in_foot (w : World) (b : IoBufMut) {c : Nat} (hc : c ∈ (allocId b.ptr).toList) :
    c ∈ foot w [.mut b] := by
  rw [foot_mut_eq]
  exact List.mem_append_left _ hc

/-- `AsMut<[u8]>` of an `IoBufMut` with a null pointer is undefined behaviour
(`slice::from_raw_parts_mut` needs a non-null pointer, also for no bytes). No `wp` fact holds. -/
theorem as_mut_null_ub (Q : Post (Array U8 × (Array U8 → M IoBufMut))) (w : World) :
    ¬ wp (core.convert.AsMut.as_mut (T := Array U8) (⟨Ptr.null, 0, 0, ⟨Ptr.null⟩⟩ : IoBufMut))
      Q w := by
  show ¬ wp (do let (r, wb, _) ← IoBufMut.AsMut_Slice.as_mut _; pure (r, wb)) _ _
  unfold IoBufMut.AsMut_Slice.as_mut fromRawPartsMut fromRawParts readRegion
  simp [wp_bind, Ptr.isNull, Ptr.null, Ptr.address]

/-- `as_mut_end` of `Std/BufferLawsAlways.lean` is false over the generated code: it has no
premise, and at an `IoBufMut` with a null pointer the call is undefined behaviour, which `wp`
admits in no outcome. `as_mut_end'` is the law with the premise `Bufs`. -/
theorem as_mut_end_false :
    ¬ ∀ (b : IoBufMut) (w : World), wp (core.convert.AsMut.as_mut (T := Array U8) b)
      { ok := fun r _ => ∀ v, (r.2 v).Within BufEff ∧
          ∀ (w₁ : World) (hs' : List Handle), Bufs w₁ (.mut b :: hs') →
            (r.2 v).Always (Stays (foot w₁ [.mut b]) w₁) w₁
        panic := True
        crash := fun _ => True
        div := True } w :=
  fun h => as_mut_null_ub _ World.init (h _ World.init)

/--
`as_mut_end` with the premise it needs, over the generated `AsMut<[u8]>`: the end of the borrow
performs cell operations and draws only, and in any later world where the handle is valid it
changes only the cells of the handle.
Premise: the handle is valid with `hs`.
Outcomes: ok only (`as_mut`). The post allows the others.
-/
theorem as_mut_end' {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.AsMut.as_mut (T := Array U8) b)
      { ok := fun r _ => ∀ v, (r.2 v).Within BufEff ∧
          ∀ (w₁ : World) (hs' : List Handle), Bufs w₁ (.mut b :: hs') →
            (r.2 v).Always (Stays (foot w₁ [.mut b]) w₁) w₁
        panic := True
        crash := fun _ => True
        div := True } w :=
  wp_mono (as_mut_shape hb) (fun _ _ h v => ⟨(h.2 v).1.mono fun _ he => bufIn_bufEff he,
      fun w₁ _ _ => always_stays_of_within ((h.2 v).1.mono fun _ he =>
        bufIn_mono (fun _ hc => mut_block_in_foot w₁ b hc) he) (stays_refl _ w₁)⟩)
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)

/--
`as_mut_stays` of `Std/BufferLawsGuar.lean` over the generated `AsMut<[u8]>`: the call changes
nothing, and the end of the borrow, in any later world where the handle is valid, changes no cell
outside the handle's footprint.
Premise: the handle is valid with `hs`.
Outcomes: ok only (`as_mut`), and the end of the borrow returns only (`as_mut_write`). The post
allows the others.
-/
theorem as_mut_stays (b : IoBufMut) (w : World) {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.AsMut.as_mut (T := Array U8) b)
      { ok := fun r w' => Stays (foot w [.mut b]) w w'
          ∧ ∀ (w₁ : World) (hs₁ : List Handle) (v : Array U8), Bufs w₁ (.mut b :: hs₁) →
            v.size = len b → wp (r.2 v) (staysPost (foot w₁ [.mut b]) w₁) w₁
        panic := True
        crash := fun _ => True
        div := True } w := by
  refine wp_mono (wp_and (as_mut hb) (as_mut_shape hb)) ?_ (fun _ => trivial)
    (fun _ _ => trivial) (fun _ => trivial)
  rintro r w' ⟨⟨hww, -, hend⟩, -, hsh⟩
  subst hww
  refine ⟨stays_refl _ _, fun w₁ hs₁ v hb₁ hv => ?_⟩
  have hw := hend w₁ hs₁ v hb₁ hv
  have ha : (r.2 v).Always (Stays (foot w₁ [.mut b]) w₁) w₁ :=
    always_stays_of_within ((hsh v).1.mono fun _ he =>
      bufIn_mono (fun _ hc => mut_block_in_foot w₁ b hc) he) (stays_refl _ w₁)
  unfold wp at hw ⊢
  cases hr : (r.2 v).result w₁ with
  | ok b' w₂ => exact ha.result_ok hr
  | panic => trivial
  | ub => rw [hr] at hw; exact hw.elim
  | crash _ => trivial
  | div => trivial


/-- A step that changes only the block of a valid `IoBufMut`'s view leaves its footprint: the
record of its word is another cell. -/
theorem foot_mut_stays {w₁ w₂ : World} {b : IoBufMut} {hs : List Handle}
    (hb : Bufs w₁ (.mut b :: hs)) (hst : Stays (allocId b.ptr).toList w₁ w₂) :
    foot w₂ [.mut b] = foot w₁ [.mut b] := by
  rw [foot_mut_eq, foot_mut_eq]
  congr 1
  cases hid : recordId (some b.owner._0) with
  | none => rfl
  | some r0 =>
    simp only [Option.toList_some, List.flatMap_cons, List.flatMap_nil, List.append_nil]
    obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
    have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
    simp only [Handle.h, repH] at hrep
    obtain ⟨rec, hrec⟩ := repMut_recordAt hrep hid
    obtain ⟨-, hro, hlt⟩ := recordAt_spec hrec
    obtain ⟨xr, ty, val, hxr, hcr⟩ := recordOf_typed hro
    rw [lessOf, allocOf_cellsLess] at hxr
    rw [lessOf_length] at hlt
    have hro1 : recordOf D w₁ r0 = some rec := by
      rw [← recordOf_congr (allocOf_cellsLess D w₁ g.over)]; exact hro
    obtain ⟨-, base, l, hst', hnv⟩ := repMut_count hrep hrec
    have hna : r0 ∉ (allocId b.ptr).toList := by
      intro hm
      match hp : b.ptr, base, hnv with
      | .into a bb s o, .into a1 b1 s1 0, hnv =>
        rw [hp] at hm
        simp only [allocId, Option.toList_some, List.mem_singleton] at hm
        rw [nativeView_into] at hnv
        simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hnv
        obtain ⟨⟨⟨⟨⟨⟨⟨hhb, -⟩, ha⟩, -⟩, -⟩, -⟩, -⟩, -⟩ := hnv
        obtain ⟨x, bl, hx, -, -, -, -, -, -, -, hcx, -⟩ := heapBlock_spec hhb
        rw [lessOf, allocOf_cellsLess] at hx
        subst hm ha
        rw [hx] at hxr
        cases hxr
        rw [hcx] at hcr
        cases hcr
      | .addr _, _, _ => rw [hp] at hm; cases hm
      | .into _ _ _ _, .addr _, hnv => unfold nativeView at hnv; simp only at hnv; cases hnv
      | .into _ _ _ _, .into _ _ _ (_ + 1), hnv =>
        unfold nativeView at hnv; simp only at hnv; cases hnv
    have hcell : w₂.cells[r0]? = w₁.cells[r0]? := hst.2.2.2.2.2.2.2.2.2.2 r0 hlt hna
    have hro' : ∀ D' : Decoders, recordOf D' w₂ r0 = recordOf D' w₁ r0 := fun D' => by
      unfold recordOf allocOf cellAs
      rw [hcell]
    have hrc : recordCells D w₂ r0 = recordCells D w₁ r0 := by
      unfold recordCells
      rw [hro']
    unfold recordFoot
    rw [hrc, hro', hro1]
    obtain ⟨refs, st⟩ := rec
    simp only at hst'
    subst hst'
    rfl


/--
`as_mut_fresh` of `Std/BufferLawsGuar.lean` over the generated code: the end of the borrow
returns the borrowed handle, which reaches the same cells as before.
Premise: the handle is valid with `hs`.
Outcomes: ok only (`as_mut`). The post allows the others.
-/
theorem as_mut_fresh (b : IoBufMut) (w : World) {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.AsMut.as_mut (T := Array U8) b)
      { ok := fun r _ => ∀ (w₁ : World) (hs₁ : List Handle) (v : Array U8),
          Bufs w₁ (.mut b :: hs₁) → v.size = len b →
          wp (r.2 v) (freshPost (foot w₁ [.mut b]) w₁ fun y => [.mut y]) w₁
        panic := True
        crash := fun _ => True
        div := True } w := by
  refine wp_mono (wp_and (as_mut hb) (as_mut_shape hb)) ?_ (fun _ => trivial)
    (fun _ _ => trivial) (fun _ => trivial)
  rintro r w' ⟨⟨-, -, hend⟩, -, hsh⟩ w₁ hs₁ v hb₁ hv
  have hw := hend w₁ hs₁ v hb₁ hv
  have ha : (r.2 v).Always (Stays (allocId b.ptr).toList w₁) w₁ :=
    always_stays_of_within (hsh v).1 (stays_refl _ w₁)
  unfold wp at hw ⊢
  cases hr : (r.2 v).result w₁ with
  | ok b' w₂ =>
    have hbb := (hsh v).2 w₁ b' w₂ hr
    subst hbb
    intro c hc
    rw [foot_mut_stays hb₁ (ha.result_ok hr)] at hc
    exact .inl hc
  | panic => trivial
  | ub => rw [hr] at hw; exact hw.elim
  | crash _ => trivial
  | div => trivial

/--
`copy_from_slice_stays` over the generated `IoBuf::copy_from_slice`, with the premises of its
`wp` law `copy_from_slice`: a return changes no cell that existed.
Premises: the handles `hs` are valid together, `data` has fewer than `2 ^ 63` bytes.
Outcomes: ok only (`copy_from_slice`). The post allows the others.
-/
theorem copy_from_slice_stays {w : World} {hs : List Handle} (data : Array U8)
    (hb : Bufs w hs) (hdata : data.size < 2 ^ 63) :
    wp (IoBuf.copy_from_slice data) (staysPost (foot w []) w) w := by
  have hw := copy_from_slice data hb hdata
  have ha := copy_from_slice_always data hb hdata
  unfold wp at hw ⊢
  cases hr : (IoBuf.copy_from_slice data).result w with
  | ok y w' => exact ha.result_ok hr
  | panic => trivial
  | ub => rw [hr] at hw; exact hw.elim
  | crash _ => trivial
  | div => trivial

/--
`copy_from_slice_fresh` over the generated code, with the premises of `copy_from_slice`: the
new `IoBuf` reaches new cells only.
Premises: the handles `hs` are valid together, `data` has fewer than `2 ^ 63` bytes.
Outcomes: ok only (`copy_from_slice`). The post allows the others.
-/
theorem copy_from_slice_fresh {w : World} {hs : List Handle} (data : Array U8)
    (hb : Bufs w hs) (hdata : data.size < 2 ^ 63) :
    wp (IoBuf.copy_from_slice data) (freshPost (foot w []) w fun b => [.buf b]) w := by
  unfold IoBuf.copy_from_slice
  dsimp only
  show wp (IoBufMut.From_RefSlice.«from» data >>= fun t2 => IoBufMut.freeze t2) _ w
  rw [wp_bind]
  refine wp_mono (from_slice_wp data hb hdata) ?_ (fun h => h.elim) (fun _ h => h.elim)
    (fun h => h.elim)
  rintro m w1 ⟨hb1, -, -, hk1, -, hf1⟩
  simp only [Post.bind_ok]
  exact wp_mono (freeze_fresh m w1 hb1) (fun _ _ h => FootFrom.trans hf1 hk1.1 h)
    (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)

end Commonware.LawProof
