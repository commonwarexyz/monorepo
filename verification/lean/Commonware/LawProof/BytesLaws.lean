import Commonware.LawProof.Reads

/-!
# The reads of `Bytes` over raw memory

`bytes::Bytes` is an external crate. `Std/BytesRaw.lean` models it over raw memory after its
source: a pointer, a length and what keeps the memory alive. `Bytes::len` returns the length
field and `AsRef<[u8]>` reads `len` bytes from the pointer in place. A valid `Bytes`
(`repBytes`) has those bytes written, so the read returns its view and changes nothing.

The laws here are about that model. They hold for the real crate as far as the model follows
its source: the fields of `Bytes` and `slice::from_raw_parts` of them.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-- A valid `Bytes` has its readable bytes written. -/
theorem repBytes_bytesAt {D' : Decoders} {w : World} {b : Bytes} (h : repBytes D' w b = true) :
    (bytesAt w b.ptr b.len).isSome = true := by
  unfold Rep.repBytes at h
  rw [Bool.and_eq_true] at h
  obtain ⟨-, h⟩ := h
  cases hk : b.kind with
  | static =>
    rw [hk] at h
    simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at h
    rcases h with ⟨⟨h0, -⟩, -⟩ | h
    · rw [h0]; rfl
    · unfold Rep.staticView at h
      split at h
      · split at h
        · simp only [Bool.and_eq_true] at h
          exact h.1.1.1.1.1.1.2
        · cases h
      · cases h
  | heap base l c =>
    rw [hk] at h
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    unfold Rep.nativeView at h
    split at h
    · simp only [Bool.and_eq_true] at h
      exact h.2
    · cases h
  | owner tag v c =>
    rw [hk] at h
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    split at h
    · simp only [Bool.and_eq_true] at h
      exact h.2
    · cases h

/-- `bytes_len_eq` of `Std/BufferLawsBytes.lean` over the model: `Bytes::len` is the length
field, the number of bytes the view shows. Outcomes: a value, no effect. -/
theorem bytes_len_eq (b : Bytes) : Bytes.length b = usize b.len := rfl

/--
`bytes_as_ref` of `Std/BufferLawsBytes.lean` over the model: `AsRef<[u8]>` of a valid `Bytes`
reads its view in place and changes nothing.
Premise: `b` is valid with the handles `hs`.
Outcomes: ok only. No panic, undefined behaviour, crash or divergence.
-/
theorem bytes_as_ref {w : World} {b : Bytes} {hs : List Handle} (hb : Bufs w (.bytes b :: hs)) :
    wp (Bytes.asRef b) { ok := fun a w' => w' = w ∧ view w (.bytes b) = some a } w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  change repBytes D (lessOf w g) b = true at hrep
  obtain ⟨hf, -⟩ := repBytes_fits hrep
  obtain ⟨hnn, hn⟩ := hf.nonnull
  have hbs := repBytes_bytesAt hrep
  rw [lessOf, bytesAt_cellsLess] at hbs
  obtain ⟨bs, hbs⟩ := Option.isSome_iff_exists.mp hbs
  unfold Bytes.asRef
  rw [wp_fromRawParts_of_bytesAt hbs (fun _ => hnn) hn]
  refine ⟨rfl, ?_⟩
  show (bytesAt w b.ptr b.len).map List.toArray = _
  rw [hbs]
  rfl


/-! ## The size of a view -/

/-- `allInit` keeps the length. -/
theorem allInit_length {l : List (Option U8)} {bs : List U8} (h : allInit l = some bs) :
    bs.length = l.length := by
  induction l generalizing bs with
  | nil =>
    unfold allInit at h
    cases h
    rfl
  | cons x l ih =>
    unfold allInit at h
    cases hx : x with
    | none => rw [hx] at h; cases h
    | some y =>
      cases hl : allInit l with
      | none => rw [hx, hl] at h; cases h
      | some ys =>
        rw [hx, hl] at h
        cases h
        simp [ih hl]

/-- The written bytes of `[p, p + n)` are `n` bytes. -/
theorem bytesAt_length {w : World} {p : Ptr} {n : Nat} {bs : List U8}
    (h : bytesAt w p n = some bs) : bs.length = n := by
  unfold bytesAt at h
  by_cases hn : n = 0
  · rw [if_pos hn] at h
    cases h
    simp [hn]
  · rw [if_neg hn] at h
    cases p with
    | addr _ => cases h
    | into a b s o =>
      simp only at h
      cases hx : allocOf w a with
      | none => rw [hx] at h; cases h
      | some x =>
        rw [hx, Option.bind_some] at h
        cases hr : x.region o n with
        | none => rw [hr] at h; cases h
        | some l =>
          rw [hr, Option.bind_some] at h
          rw [allInit_length h]
          unfold Alloc.region at hr
          split at hr
          · split at hr
            · rename_i hb
              cases hr
              simp only [Bool.and_eq_true, decide_eq_true_eq] at hb
              simp only [List.length_take, List.length_drop]
              omega
            · cases hr
          · cases hr

/--
`bytes_view_size` of `Std/BufferLawsBytes.lean` over the model of `bytes` over raw memory: a
valid `Bytes` shows `len` bytes, the field `Bytes::len` returns (`bytes_len_eq`). Main states it
with `bytesLen b`, which over the model is `b.len`.
Premise: `b` is valid with the handles `hs`.
Outcomes: a statement about one world.
-/
theorem bytes_view_size {w : World} {b : Bytes} {hs : List Handle}
    (hb : Bufs w (.bytes b :: hs)) : ∃ a, view w (.bytes b) = some a ∧ a.size = b.len := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  change repBytes D (lessOf w g) b = true at hrep
  have hbs := repBytes_bytesAt hrep
  rw [lessOf, bytesAt_cellsLess] at hbs
  obtain ⟨bs, hbs⟩ := Option.isSome_iff_exists.mp hbs
  refine ⟨bs.toArray, ?_, ?_⟩
  · simp only [view]
    simp only [Handle.h, viewBytes, hbs, Option.map_some]
  · simp [bytesAt_length hbs]

/-- The bytes a `Bytes` shows in `w`, empty when it shows none (`bytesIn` of
`Std/BufferLawsBytes.lean` over the model of `bytes` over raw memory). -/
def bytesIn (w : World) (b : Bytes) : Array U8 := (view w (.bytes b)).getD #[]

/-- `view_bytesIn` of `Std/BufferLawsBytes.lean` over the model: a valid `Bytes` shows
`bytesIn`. Premise: `b` is valid with the handles `hs`. Outcomes: a statement about one
world. -/
theorem view_bytesIn {w : World} {b : Bytes} {hs : List Handle}
    (hb : Bufs w (.bytes b :: hs)) : view w (.bytes b) = some (bytesIn w b) := by
  obtain ⟨a, ha, -⟩ := bytes_view_size hb
  unfold bytesIn
  rw [ha]
  rfl

/-- `bytesIn_unmoved` of `Std/BufferLawsBytes.lean` over the model: a `Bytes` among handles
that keep their bytes keeps `bytesIn`. Premises: `Unmoved hs w w'` and `b` among `hs`.
Outcomes: a statement about two worlds. -/
theorem bytesIn_unmoved {w w' : World} {b : Bytes} {hs : List Handle}
    (hu : Unmoved hs w w') (hm : Handle.bytes b ∈ hs) : bytesIn w' b = bytesIn w b := by
  unfold bytesIn
  rw [hu _ hm]

end Commonware.LawProof
