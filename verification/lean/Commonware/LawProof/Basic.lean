import Commonware.LawProof.Vocab

/-!
# What `Bufs` gives a proof about one handle

The counting layer is read at the cells with every reference past the limit taken back
(`cellsLess`). Taking a reference back rewrites a count cell, which holds an integer, and
never an allocation, which holds a tuple. So every allocation, and with it every view, reads
the same there as in the world itself. This is how a law reads the bytes of a handle from
`Bufs`.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-- A value that decodes as a count does not decode as an allocation. -/
theorem alloc_dec_none_of_usize {v : Val} {u : Usize} (h : (Cell.dec v : Option Usize) = some u) :
    (Cell.dec v : Option Alloc) = none := by
  cases v with
  | unit => simp [Cell.dec] at h
  | int i => rfl
  | pair a b => simp [Cell.dec] at h

/-- A count does not encode an allocation. -/
theorem alloc_dec_enc_usize (u : Usize) : (Cell.dec (Cell.enc u) : Option Alloc) = none := rfl

theorem allocOf_lowerCount (v : World) (c a : Nat) :
    allocOf (lowerCount v c) a = allocOf v a := by
  unfold lowerCount
  split
  · rename_i slot u hs hu
    unfold allocOf cellAs
    by_cases hac : a = c
    · subst hac
      have hsome : v.cells[a]? = some slot := hs
      have hlt : a < v.cells.length := by
        rcases List.getElem?_eq_some_iff.mp hsome with ⟨h, -⟩
        exact h
      rw [List.getElem?_set_self hlt, hsome]
      unfold cellAs at hu
      rw [hsome] at hu
      simp only [Option.bind_some] at hu ⊢
      rw [alloc_dec_none_of_usize hu]
      exact alloc_dec_enc_usize _
    · rw [List.getElem?_set_ne (Ne.symm hac)]
  · rfl

theorem allocOf_foldl_lowerCount (D' : Decoders) (w0 : World) (over : List (Nat × H)) :
    ∀ (v : World) (a : Nat), allocOf (over.foldl (fun v e => match overCell D' w0 e.2 with
      | some c => lowerCount v c
      | none => v) v) a = allocOf v a := by
  induction over with
  | nil => intro v a; rfl
  | cons e es ih =>
    intro v a
    simp only [List.foldl_cons]
    rw [ih]
    split
    · exact allocOf_lowerCount v _ a
    · rfl

/-- Taking references back changes no allocation. -/
theorem allocOf_cellsLess (D' : Decoders) (w : World) (over : List (Nat × H)) (a : Nat) :
    allocOf (cellsLess D' (cellsOf w) over) a = allocOf w a :=
  allocOf_foldl_lowerCount D' (cellsOf w) over (cellsOf w) a

/-- `bytesAt` reads only allocations. -/
theorem bytesAt_congr {w w' : World} (h : ∀ a, allocOf w' a = allocOf w a) (p : Ptr) (n : Nat) :
    bytesAt w' p n = bytesAt w p n := by
  unfold bytesAt
  split
  · rfl
  · cases p with
    | addr _ => rfl
    | into a _ _ _ => simp only [h]

theorem bytesAt_cellsLess (D' : Decoders) (w : World) (over : List (Nat × H)) (p : Ptr)
    (n : Nat) : bytesAt (cellsLess D' (cellsOf w) over) p n = bytesAt w p n :=
  bytesAt_congr (allocOf_cellsLess D' w over) p n

/-- The world at which `Live` reads the counting layer. -/
def lessOf (w : World) (g : Ghost) : World := cellsLess D (cellsOf w) g.over

/-- A part of a handle of `hs` is held. -/
theorem held_part {w : World} {hs : List Handle} {i : Nat} {g : Ghost}
    (hb : BufsAt w hs i g) {h : Handle} (hh : h ∈ hs) {e : H} (he : e ∈ h.parts) :
    (i, e) ∈ g.held := by
  obtain ⟨-, -, rest, hp⟩ := hb
  exact hp.subset (List.mem_append_left _ (mem_entries hh he))

/-- A handle of one buffer of `hs` is held. -/
theorem held_of_bufsAt {w : World} {hs : List Handle} {i : Nat} {g : Ghost}
    (hb : BufsAt w hs i g) {h : Handle} (hh : h ∈ hs) (hx : h.Single := by trivial) :
    (i, h.h) ∈ g.held :=
  held_part hb hh (by rw [Handle.parts_single hx]; exact List.mem_singleton_self _)

/-- Each part of a named handle satisfies `Rep` where `Live` reads it. -/
theorem rep_part {w : World} {hs : List Handle} {i : Nat} {g : Ghost}
    (hb : BufsAt w hs i g) {h : Handle} (hh : h ∈ hs) {e : H} (he : e ∈ h.parts) :
    repH D (lessOf w g) e = true := by
  have hinv := hb.1.1
  unfold Rep.Inv at hinv
  simp only [Bool.and_eq_true] at hinv
  have hall := hinv.1.1.1.1
  rw [List.all_eq_true] at hall
  exact hall _ (List.mem_map.mpr ⟨_, held_part hb hh he, rfl⟩)

/-- Each named handle of one buffer satisfies `Rep` where `Live` reads it. -/
theorem rep_of_bufsAt {w : World} {hs : List Handle} {i : Nat} {g : Ghost}
    (hb : BufsAt w hs i g) {h : Handle} (hh : h ∈ hs) (hx : h.Single := by trivial) :
    repH D (lessOf w g) h.h = true :=
  rep_part hb hh (by rw [Handle.parts_single hx]; exact List.mem_singleton_self _)

/-- The bytes that `slice::from_raw_parts` reads when they are written. -/
theorem wp_fromRawParts_of_bytesAt {w : World} {p : Ptr} {n : Nat} {bs : List U8}
    (hb : bytesAt w p n = some bs) (hnull : n = 0 → p.isNull = false) (hn : n ≤ isizeMax)
    (Q : Post (Array U8)) : wp (fromRawParts p n) Q w = Q.ok bs.toArray w := by
  unfold fromRawParts
  have hgt : ¬ n > isizeMax := by omega
  simp only [hgt, ite_false]
  rw [wp_bind]
  unfold readRegion
  by_cases h0 : n = 0
  · subst h0
    simp only [bytesAt, ite_true, Option.some.injEq] at hb
    subst hb
    simp only [ite_true, hnull rfl, Bool.false_eq_true, ite_false, wp_pure, Post.bind_ok,
      allInit]
  · simp only [h0, ite_false]
    cases p with
    | addr _ => simp [bytesAt, h0] at hb
    | into a b s o =>
      simp only [bytesAt, h0, ite_false] at hb
      cases hx : allocOf w a with
      | none => rw [hx] at hb; cases hb
      | some x =>
        rw [hx] at hb
        simp only [Option.bind_some] at hb
        cases hr : x.region o n with
        | none => rw [hr] at hb; cases hb
        | some r =>
          rw [hr] at hb
          simp only [Option.bind_some] at hb
          simp only [load, wp_bind, wp_readCell]
          have hc : (w.cells[a]?.bind fun s => (Cell.dec s.value : Option Alloc)) = some x := hx
          rw [hc]
          simp only [Post.bind_ok, hr, wp_pure, hb]

/-- What `heapBlock` asks, one fact at a time. -/
theorem heapBlock_spec {w : World} {a b : Nat} {l : Layout} (h : heapBlock w a b l = true) :
    ∃ x bl, allocOf w a = some x ∧ x.live = true ∧ x.heap = true ∧ x.writable = true ∧
      x.base = b ∧ x.layout = l ∧ 0 < l.size ∧ l.valid = true ∧ x.content = .bytes bl ∧
      bl.length = l.size ∧ 0 < b := by
  unfold heapBlock at h
  split at h
  · rename_i x hx
    simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hl, hh⟩, hw⟩, hb⟩, hlay⟩, hs⟩, hv⟩, hc⟩, h0⟩, -⟩, -⟩ := h
    cases hcx : x.content with
    | bytes bl =>
      rw [hcx] at hc
      simp only [beq_iff_eq] at hc
      exact ⟨x, bl, hx, hl, hh, hw, hb, hlay, hs, hv, hcx, hc, h0⟩
    | typed _ _ => rw [hcx] at hc; cases hc
  · cases h

/-- A heap block's layout is valid, so its size is at most `isize::MAX`. -/
theorem heapBlock_size {w : World} {a b : Nat} {l : Layout} (h : heapBlock w a b l = true) :
    l.size ≤ isizeMax := by
  obtain ⟨-, -, -, -, -, -, -, -, -, hv, -⟩ := heapBlock_spec h
  simp only [Layout.valid, Bool.and_eq_true, decide_eq_true_eq] at hv
  have := hv.2
  omega

/-- A heap block's base is a multiple of its alignment, and the block ends at or below
`usize::MAX`. -/
theorem heapBlock_bounds {w : World} {a b : Nat} {l : Layout} (h : heapBlock w a b l = true) :
    b % l.align = 0 ∧ b + l.size ≤ usizeMax := by
  unfold heapBlock at h
  split at h
  · simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    exact ⟨h.1.2, h.2⟩
  · cases h

/-- A native view is written and inside a valid block. -/
theorem nativeView_facts {w : World} {base : Ptr} {l : Layout} {p : Ptr} {n : Nat}
    {e : Option Nat} (h : nativeView w base l p n e = true) :
    (bytesAt w p n).isSome = true ∧ n ≤ isizeMax := by
  unfold nativeView at h
  split at h
  · simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    obtain ⟨⟨⟨⟨⟨⟨⟨hb, hs⟩, -⟩, -⟩, hs'⟩, hon⟩, -⟩, hw⟩ := h
    have := heapBlock_size hb
    exact ⟨hw, by omega⟩
  · cases h

/-! ## The storage a record keeps -/

theorem storageOk_native {D' : Decoders} {w : World} {c b s : Nat} {l : Layout} :
    storageOk D' w (.native (.into c b s 0) l) = (heapBlock w c b l && s == l.size) := rfl

theorem storageOk_external {D' : Decoders} {w : World} {bs : Bytes} :
    storageOk D' w (.external bs) = repBytes D' w bs := rfl

/-- The block a native view lies in is valid storage for its record. -/
theorem storageOk_of_nativeView {D' : Decoders} {w : World} {base : Ptr} {l : Layout}
    {p : Ptr} {n : Nat} {e : Option Nat} (h : nativeView w base l p n e = true) :
    storageOk D' w (.native base l) = true := by
  unfold nativeView at h
  split at h
  · simp only [Bool.and_eq_true] at h
    rw [storageOk_native, Bool.and_eq_true]
    exact ⟨h.1.1.1.1.1.1.1, h.1.1.1.1.1.1.2⟩
  · cases h

/-- What `Rep` of an `IoBufMut` gives its view: its bytes are written, at most `isize::MAX`
of them, and an empty word comes with a non-null pointer. -/
theorem repMut_facts {D' : Decoders} {w : World} {p : Ptr} {n cap : Nat} {word : Ptr}
    (h : repMut D' w p n cap word = true) :
    (bytesAt w p n).isSome = true ∧ n ≤ isizeMax ∧ n ≤ cap ∧
      (word = .addr 0 → p.isNull = false) := by
  unfold repMut at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  obtain ⟨⟨hn, -⟩, h⟩ := h
  refine ⟨?_, ?_, hn, ?_⟩
  · split at h
    · simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at h
      have : n = 0 := by omega
      subst this; rfl
    · split at h
      · simp only [Bool.and_eq_true] at h
        exact h.2
      · cases h
    · split at h
      · simp only [Bool.and_eq_true] at h
        exact (nativeView_facts h.2).1
      · cases h
  · split at h
    · simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at h
      have : n = 0 := by omega
      subst this; unfold isizeMax; omega
    · split at h
      · simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
        obtain ⟨⟨⟨⟨⟨⟨-, -⟩, -⟩, hb⟩, -⟩, ho⟩, -⟩ := h
        have := heapBlock_size hb
        simp only at this ho
        omega
      · cases h
    · split at h
      · simp only [Bool.and_eq_true] at h
        exact (nativeView_facts h.2).2
      · cases h
  · intro hw
    subst hw
    simp only [Bool.and_eq_true, Bool.not_eq_true'] at h
    exact h.1.1

/-! ## Where a view lies -/

/-- A view of `n` bytes at `p` lies in an allocation of at most `isize::MAX` bytes at a positive
base, or is empty at a non-null pointer: what `slice::from_raw_parts` needs. -/
def Fits (p : Ptr) (n : Nat) : Prop :=
  (∃ a b s o, p = .into a b s o ∧ 0 < b ∧ o + n ≤ s ∧ s ≤ isizeMax) ∨ (n = 0 ∧ p.isNull = false)

theorem Fits.nonnull {p : Ptr} {n : Nat} (h : Fits p n) : p.isNull = false ∧ n ≤ isizeMax := by
  rcases h with ⟨a, b, s, o, rfl, h0, hn, hs⟩ | ⟨rfl, hp⟩
  · refine ⟨?_, by omega⟩
    show (b + o == 0) = false
    rw [beq_eq_false_iff_ne]
    omega
  · exact ⟨hp, by unfold isizeMax; omega⟩

theorem staticView_fits {w : World} {p : Ptr} {n : Nat} (h : staticView w p n = true) :
    Fits p n ∧ (bytesAt w p n).isSome = true := by
  cases p with
  | addr _ => simp [staticView] at h
  | into a b s o =>
    simp only [staticView] at h
    cases hx : allocOf w a with
    | none => rw [hx] at h; cases h
    | some x =>
      rw [hx] at h
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      obtain ⟨⟨⟨⟨⟨⟨⟨⟨-, hn⟩, hb⟩, hs⟩, h0⟩, -⟩, -⟩, -⟩, -⟩ := h
      exact ⟨.inl ⟨a, b, s, o, rfl, h0, hn, hs⟩, hb⟩

theorem nativeView_fits {w : World} {base : Ptr} {l : Layout} {p : Ptr} {n : Nat}
    {e : Option Nat} (h : nativeView w base l p n e = true) :
    Fits p n ∧ (bytesAt w p n).isSome = true := by
  match base, p, h with
  | .into a b s 0, .into a' b' s' o, h =>
    simp only [nativeView, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    obtain ⟨⟨⟨⟨⟨⟨⟨hb, hs⟩, ha⟩, hb'⟩, hs'⟩, hon⟩, -⟩, hw⟩ := h
    obtain ⟨-, -, -, -, -, -, -, -, -, -, -, -, h0⟩ := heapBlock_spec hb
    have hsz := heapBlock_size hb
    subst ha hb' hs'
    exact ⟨.inl ⟨_, _, _, o, rfl, h0, hon, by omega⟩, hw⟩
  | .into _ _ _ (_ + 1), _, h => simp [nativeView] at h
  | .addr _, _, h => simp [nativeView] at h
  | .into _ _ _ 0, .addr _, h => simp [nativeView] at h

theorem within_fits {q p : Ptr} {m n : Nat} (hq : Fits q m) (h : within q m p n = true) :
    Fits p n := by
  match q, p, h with
  | .into a b s oq, .into a' b' s' o, h =>
    simp only [within, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    obtain ⟨⟨⟨⟨ha, hb⟩, hs⟩, hle⟩, hn⟩ := h
    subst ha hb hs
    rcases hq with ⟨a1, b1, s1, o1, heq, h0, hm, hsz⟩ | ⟨rfl, hnn⟩
    · simp only [Ptr.into.injEq] at heq
      obtain ⟨rfl, rfl, rfl, rfl⟩ := heq
      exact .inl ⟨_, _, _, o, rfl, h0, by omega, hsz⟩
    · refine .inr ⟨by omega, ?_⟩
      have h1 : (b' + oq == 0) = false := hnn
      show (b' + o == 0) = false
      rw [beq_eq_false_iff_ne] at h1 ⊢
      omega
  | .into _ _ _ _, .addr _, h => simp [within, noProv] at h
  | .addr _, _, h =>
    simp only [within, Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true'] at h
    exact .inr h.1.1.1

theorem repBufCore_fits {D' : Decoders} {w : World} {p : Ptr} {n : Nat} {word : Ptr}
    (h : repBufCore D' w p n word = true) :
    Fits p n ∧ (bytesAt w p n).isSome = true ∧ provOk w p = true := by
  unfold repBufCore at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨hprov, h⟩ := h
  match word, p, h with
  | .addr 0, p, h =>
    simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, Bool.not_eq_true'] at h
    obtain ⟨hnn, ⟨h0, -⟩ | hs⟩ := h
    · exact ⟨.inr ⟨h0, hnn⟩, by simp [bytesAt, h0], hprov⟩
    · obtain ⟨hf, hb⟩ := staticView_fits hs
      exact ⟨hf, hb, hprov⟩
  | .addr (d + 1), .into a b s o, h =>
    simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    obtain ⟨⟨⟨⟨⟨-, -⟩, hb⟩, hs⟩, ho⟩, hw⟩ := h
    obtain ⟨-, -, -, -, -, -, -, -, -, -, -, -, h0⟩ := heapBlock_spec hb
    have hsz := heapBlock_size hb
    simp only at hsz
    exact ⟨.inl ⟨a, b, s, o, rfl, h0, by omega, by omega⟩, hw, hprov⟩
  | .addr (d + 1), .addr _, h => simp at h
  | .into r b s o, p, h =>
    simp only at h
    split at h
    · simp only [Bool.and_eq_true] at h
      obtain ⟨hf, hb⟩ := nativeView_fits h.2
      exact ⟨hf, hb, hprov⟩
    · cases h

theorem repBytes_fits {D' : Decoders} {w : World} {b : Bytes} (h : repBytes D' w b = true) :
    Fits b.ptr b.len ∧ provOk w b.ptr = true := by
  unfold repBytes at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨hprov, h⟩ := h
  refine ⟨?_, hprov⟩
  split at h
  · simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true'] at h
    rcases h with ⟨⟨h0, hnn⟩, -⟩ | hs
    · exact .inr ⟨h0, hnn⟩
    · exact (staticView_fits hs).1
  · simp only [Bool.and_eq_true] at h
    exact (nativeView_fits h.2).1
  · simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    split at h
    · simp only [Bool.and_eq_true] at h
      obtain ⟨⟨hcore, hwithin⟩, -⟩ := h
      exact within_fits (repBufCore_fits hcore).1 hwithin
    · cases h

/-- What `Rep` of an `IoBuf` gives its view: it fits, its bytes are written, and its allocation
exists. -/
theorem repBuf_fits {D' : Decoders} {w : World} {p : Ptr} {n : Nat} {word : Ptr}
    (h : repBuf D' w p n word = true) :
    Fits p n ∧ (bytesAt w p n).isSome = true ∧ provOk w p = true := by
  unfold repBuf at h
  simp only [Bool.or_eq_true] at h
  rcases h with h | h
  · exact repBufCore_fits h
  · split at h
    · simp only [Bool.and_eq_true] at h
      obtain ⟨⟨⟨⟨hprov, -⟩, hwithin⟩, hrb⟩, hw⟩ := h
      exact ⟨within_fits (repBytes_fits hrb).1 hwithin, hw, hprov⟩
    · cases h

/-- What `Rep` of an `IoBufMut` gives its view: it fits, its bytes are written, its allocation
exists, and it is within the capacity. -/
theorem repMut_fits {D' : Decoders} {w : World} {p : Ptr} {n cap : Nat} {word : Ptr}
    (h : repMut D' w p n cap word = true) :
    Fits p n ∧ (bytesAt w p n).isSome = true ∧ provOk w p = true ∧ n ≤ cap := by
  unfold repMut at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  obtain ⟨⟨hn, hprov⟩, h⟩ := h
  match word, p, h with
  | .addr 0, p, h =>
    simp only [Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true'] at h
    have h0 : n = 0 := by omega
    exact ⟨.inr ⟨h0, h.1.1⟩, by simp [bytesAt, h0], hprov, hn⟩
  | .addr (d + 1), .into a b s o, h =>
    simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    obtain ⟨⟨⟨⟨⟨⟨-, -⟩, -⟩, hb⟩, hs⟩, ho⟩, hw⟩ := h
    obtain ⟨-, -, -, -, -, -, -, -, -, -, -, -, h0⟩ := heapBlock_spec hb
    have hsz := heapBlock_size hb
    simp only at hsz
    exact ⟨.inl ⟨a, b, s, o, rfl, h0, by omega, by omega⟩, hw, hprov, hn⟩
  | .addr (d + 1), .addr _, h => simp at h
  | .into r b s o, p, h =>
    simp only at h
    split at h
    · simp only [Bool.and_eq_true] at h
      obtain ⟨hf, hb⟩ := nativeView_fits h.2
      exact ⟨hf, hb, hprov, hn⟩
    · cases h

end Commonware.LawProof
