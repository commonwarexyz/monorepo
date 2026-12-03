module

public import CommonwareMerkle.Gen.Funs

/-! # What the extracted functions compute

Specs of the extracted Rust: `subtree` and `siblings` return within their bounds, production's
`element.reconstruct` rebuilds the honest digest from the honest siblings (completeness).
Everything here is checked; nothing is trusted.
-/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

variable {N D : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

/-- The operations of `nodes` and `as_ref` on digests return. The proofs work from this; the
hypotheses of `claim%` are its fields, in this order (`Holds.lean`). -/
structure Lawful (H : element.Nodes N D) (A : core.convert.AsRef D (Slice Std.U8)) (nodes : N) :
    Prop where
  /-- `children` returns. -/
  children_ok : ∀ p h, ∃ c, H.children nodes p h = ok c
  /-- `leaf_digest` returns. -/
  leaf_ok : ∀ p e, ∃ d, H.leaf_digest nodes p e = ok d
  /-- `node_digest` returns. -/
  node_ok : ∀ p a b, ∃ d, H.node_digest nodes p a b = ok d
  /-- `layout` returns. -/
  layout_ok : ∀ n i l, ∃ o, H.layout nodes n i l = ok o
  /-- `fold` returns. -/
  fold_ok : ∀ a b, ∃ d, H.fold nodes a b = ok d
  /-- `commit` returns. -/
  commit_ok : ∀ n i f, ∃ d, H.commit nodes n i f = ok d
  /-- `backward` returns. -/
  backward_ok : ∃ o, H.backward nodes = ok o
  /-- `peaks` returns. -/
  peaks_ok : ∀ n, ∃ o, H.peaks nodes n = ok o
  /-- `as_ref` returns. -/
  as_ref_ok : ∀ d, ∃ s, A.as_ref d = ok s

/-! ## The lawful operations as pure functions -/

/-- `children` as a pure function. -/
noncomputable def childrenF (law : Lawful H A nodes) (p : Std.U64) (h : Std.U32) :
    Std.U64 × Std.U64 :=
  Classical.choose (law.children_ok p h)

/-- `leaf_digest` as a pure function. -/
noncomputable def leafF (law : Lawful H A nodes) (p : Std.U64) (e : Slice Std.U8) : D :=
  Classical.choose (law.leaf_ok p e)

/-- `node_digest` as a pure function. -/
noncomputable def nodeF (law : Lawful H A nodes) (p : Std.U64) (a b : D) : D :=
  Classical.choose (law.node_ok p a b)

/-- `fold` as a pure function. -/
noncomputable def foldF (law : Lawful H A nodes) (a b : D) : D :=
  Classical.choose (law.fold_ok a b)

/-- `commit` as a pure function. -/
noncomputable def commitF (law : Lawful H A nodes) (n : Std.U64) (i : Std.Usize) (f : D) : D :=
  Classical.choose (law.commit_ok n i f)

/-- `layout` as a pure function. -/
noncomputable def layoutF (law : Lawful H A nodes) (n : Std.U64) (i : Std.Usize) (l : Std.U64) :
    Option element.Layout :=
  Classical.choose (law.layout_ok n i l)

/-- `backward` as a pure value. -/
noncomputable def backwardF (law : Lawful H A nodes) : Bool :=
  Classical.choose law.backward_ok

/-- The bytes of a digest, as `as_ref` returns them. -/
noncomputable def viewF (law : Lawful H A nodes) (d : D) : Slice Std.U8 :=
  Classical.choose (law.as_ref_ok d)

theorem view_eq (law : Lawful H A nodes) (d : D) : A.as_ref d = ok (viewF law d) :=
  Classical.choose_spec (law.as_ref_ok d)

theorem children_eq (law : Lawful H A nodes) (p : Std.U64) (h : Std.U32) :
    H.children nodes p h = ok (childrenF law p h) :=
  Classical.choose_spec (law.children_ok p h)

theorem leaf_eq (law : Lawful H A nodes) (p : Std.U64) (e : Slice Std.U8) :
    H.leaf_digest nodes p e = ok (leafF law p e) :=
  Classical.choose_spec (law.leaf_ok p e)

theorem node_eq (law : Lawful H A nodes) (p : Std.U64) (a b : D) :
    H.node_digest nodes p a b = ok (nodeF law p a b) :=
  Classical.choose_spec (law.node_ok p a b)

/-- `1 << h` is `2 ^ h` below 64. -/
theorem one_shl_eq (h : Std.U32) (bound : h.val < 64) :
    ∃ z : Std.U64, (1#u64 <<< h) = ok z ∧ z.val = 2 ^ h.val := by
  have := Std.U64.ShiftLeft_spec 1#u64 h (by simpa using bound)
  cases e : (1#u64 <<< h) with
  | ret z =>
    rw [e] at this
    refine ⟨z, rfl, ?_⟩
    simp only [Std.WP.spec_ok] at this
    rw [this.1]
    have : 2 ^ h.val < Std.U64.size := by
      have : 2 ^ h.val < 2 ^ 64 := Nat.pow_lt_pow_right (by omega) bound
      simpa [Std.U64.size, Std.U64.numBits] using this
    simp [Nat.one_shiftLeft, Nat.mod_eq_of_lt this]
  | _ => rw [e] at this; simp at this

section Specs

variable (law : Lawful H A nodes)
include law

@[step] theorem fold.spec (a b : D) : H.fold nodes a b ⦃ d => d = foldF law a b ⦄ := by
  rw [Classical.choose_spec (law.fold_ok a b)]; simp [foldF]

@[step] theorem commit.spec (n : Std.U64) (i : Std.Usize) (f : D) :
    H.commit nodes n i f ⦃ d => d = commitF law n i f ⦄ := by
  rw [Classical.choose_spec (law.commit_ok n i f)]; simp [commitF]

@[step] theorem layout.spec (n : Std.U64) (i : Std.Usize) (l : Std.U64) :
    H.layout nodes n i l ⦃ o => o = layoutF law n i l ⦄ := by
  rw [Classical.choose_spec (law.layout_ok n i l)]; simp [layoutF]

@[step] theorem backward.spec : H.backward nodes ⦃ o => o = backwardF law ⦄ := by
  rw [Classical.choose_spec law.backward_ok]; simp [backwardF]

@[step] theorem children.spec (p : Std.U64) (h : Std.U32) :
    H.children nodes p h ⦃ c => c = childrenF law p h ⦄ := by
  rw [children_eq law]; simp

@[step] theorem leaf.spec (p : Std.U64) (e : Slice Std.U8) :
    H.leaf_digest nodes p e ⦃ d => d = leafF law p e ⦄ := by
  rw [leaf_eq law]; simp

@[step] theorem node.spec (p : Std.U64) (a b : D) :
    H.node_digest nodes p a b ⦃ d => d = nodeF law p a b ⦄ := by
  rw [node_eq law]; simp

omit law in
/-- `2 ^ (h - 1) + 2 ^ (h - 1) = 2 ^ h` for a positive `h`. -/
theorem pow_halves {h i : Nat} (pos : 1 ≤ h) (pred : i = h - 1) : 2 ^ h = 2 ^ i + 2 ^ i := by
  subst pred
  obtain ⟨k, rfl⟩ : ∃ k, h = k + 1 := ⟨h - 1, by omega⟩
  simp [Nat.pow_succ]; omega

omit law in
/-- A `u64` below a slice's length casts to the same `usize`. -/
theorem cast_usize_val {α : Type _} (s : Slice α) (x : Std.U64) (lt : x.val < s.length) :
    (UScalar.cast UScalarTy.Usize x).val = x.val := by
  rw [UScalar.cast_val_eq]
  apply Nat.mod_eq_of_lt
  have := s.property
  simp only [Usize.max_def] at this
  have : 0 < 2 ^ Usize.numBits := Nat.two_pow_pos _
  have : UScalarTy.Usize.numBits = Usize.numBits := by simp [Usize.numBits_def]
  simp only [this]
  simp at lt
  omega

omit law in
/-- A slice's length fits in a `u64`. -/
theorem slice_length_le_u64 {α : Type _} (s : Slice α) : s.length ≤ U64.max := by
  have := s.property
  simp only [Usize.max_def] at this
  have : Usize.numBits ≤ 64 := by simp [Usize.numBits_def]
  have : 2 ^ Usize.numBits ≤ 2 ^ 64 := Nat.pow_le_pow_right (by omega) this
  have : U64.max = 2 ^ 64 - 1 := by simp [U64.max, U64.numBits]
  simp at this ⊢
  omega

omit law in
/-- A slice's length casts to the same `u64`. -/
theorem cast_len_u64 {α : Type _} (s : Slice α) :
    (UScalar.cast UScalarTy.U64 s.len).val = s.length := by
  rw [UScalar.cast_val_eq]
  apply Nat.mod_eq_of_lt
  have := slice_length_le_u64 s
  have : U64.max = 2 ^ 64 - 1 := by simp [U64.max, U64.numBits]
  simp at *
  omega

omit law in
@[step] theorem one_shl.spec (h : Std.U32) (bound : h.val < 64) :
    (1#u64 <<< h) ⦃ z => z.val = 2 ^ h.val ⦄ := by
  obtain ⟨z, e, v⟩ := one_shl_eq h bound
  rw [e]; simpa using v

/-! ## Pure models of `subtree`, `siblings` and `element.reconstruct` -/

/-- `children` at a height given as a natural number. -/
noncomputable def childrenN (p : Std.U64) (n : Nat) : Std.U64 × Std.U64 :=
  if h : n < 2 ^ 32 then childrenF law p (UScalar.ofNatCore n (by simpa using h)) else (p, p)

theorem childrenN_eq (p : Std.U64) (h : Std.U32) : childrenN law p h.val = childrenF law p h := by
  unfold childrenN
  rw [dite_eq_left_of_eq_true (eq_true (by scalar_tac))]
  congr

omit law in
/-- The element at index `i` of `els`, or the empty slice past its end. -/
def elemAt (els : List (alloc.vec.Vec Std.U8)) (i : Nat) : Slice Std.U8 :=
  alloc.vec.Vec.deref (els.getD i (alloc.vec.Vec.new Std.U8))

/-- The honest digest of the subtree at `p` with `2 ^ n` leaves, the first at index `f`. -/
noncomputable def treeN (els : List (alloc.vec.Vec Std.U8)) : Std.U64 → Nat → Nat → D
  | p, 0, f => leafF law p (elemAt els f)
  | p, n + 1, f =>
    nodeF law p (treeN els (childrenN law p (n + 1)).1 n f)
      (treeN els (childrenN law p (n + 1)).2 n (f + 2 ^ n))

/-- The honest siblings, in left-first order, of the leaf at offset `o` in that subtree. -/
noncomputable def pathN (els : List (alloc.vec.Vec Std.U8)) :
    Std.U64 → Nat → Nat → Nat → List D
  | _, 0, _, _ => []
  | p, n + 1, f, o =>
    if o < 2 ^ n then
      pathN els (childrenN law p (n + 1)).1 n f o ++
        [treeN law els (childrenN law p (n + 1)).2 n (f + 2 ^ n)]
    else
      treeN law els (childrenN law p (n + 1)).1 n f ::
        pathN els (childrenN law p (n + 1)).2 n (f + 2 ^ n) (o - 2 ^ n)

/-- What `element.reconstruct` computes, with the cursor as a natural number. -/
noncomputable def reconN (e : Slice Std.U8) (s : List D) :
    Std.U64 → Nat → Nat → Nat → Option (D × Nat)
  | p, 0, _, c => some (leafF law p e, c)
  | p, n + 1, o, c =>
    if o < 2 ^ n then
      match reconN e s (childrenN law p (n + 1)).1 n o c with
      | none => none
      | some (d, c1) => if h : c1 < s.length then some (nodeF law p d s[c1], c1 + 1) else none
    else if h : c < s.length then
      match reconN e s (childrenN law p (n + 1)).2 n (o - 2 ^ n) (c + 1) with
      | none => none
      | some (d, c1) => some (nodeF law p s[c] d, c1)
    else none

theorem pathN_length (els : List (alloc.vec.Vec Std.U8)) (p : Std.U64) (n f o : Nat) :
    (pathN law els p n f o).length = n := by
  induction n generalizing p f o with
  | zero => simp [pathN]
  | succ n ih => unfold pathN; split <;> simp [ih]

/-! ## The extracted functions compute their models -/

/-- `subtree` returns `treeN` when its leaves lie inside `elements`. -/
@[step] theorem subtree.spec (elements : Slice (alloc.vec.Vec Std.U8)) (p : Std.U64)
    (height : Std.U32) (first : Std.U64) (bound : height.val < 64)
    (inside : first.val + 2 ^ height.val ≤ elements.length) :
    subtree H nodes p height elements first ⦃ d =>
      d = treeN law elements.val p height.val first.val ⦄ := by
  unfold subtree
  step*
  all_goals first
    | (rw [i_post, cast_usize_val elements first ?_] <;> simp_all)
    | (have := pow_halves ‹1 ≤ _› ‹_ = _ - 1›; have := slice_length_le_u64 elements; scalar_tac)
    | skip
  · have lt : first.val < elements.length := by
      have h0 : height.val = 0 := by scalar_tac
      simp [h0] at inside; omega
    have hi : i.val = first.val := by rw [i_post]; exact cast_usize_val elements first lt
    rw [d_post, v_post]
    simp only [hi]
    simp [treeN, elemAt, List.getD_eq_getElem?_getD, lt]
  · have hh : height.val = i.val + 1 := by omega
    have hc : childrenN law p (i.val + 1) = (left, right) := by
      rw [← hh, childrenN_eq, left_post]
    rw [d_post, left1_post, right1_post, hh, treeN, hc, i1_post, half_post]
termination_by height.val
decreasing_by all_goals scalar_decr_tac

/-- `siblings` appends `pathN` to `out`. -/
@[step] theorem siblings.spec (elements : Slice (alloc.vec.Vec Std.U8)) (p : Std.U64)
    (height : Std.U32) (first offset : Std.U64) (out : alloc.vec.Vec D)
    (bound : height.val < 64) (inside : first.val + 2 ^ height.val ≤ elements.length)
    (offb : offset.val < 2 ^ height.val) (room : out.length + height.val ≤ 64) :
    siblings H nodes p height elements first offset out ⦃ out' =>
      out'.val = out.val ++ pathN law elements.val p height.val first.val offset.val ⦄ := by
  unfold siblings
  step*
  all_goals first
    | (have := pow_halves ‹1 ≤ _› ‹_ = _ - 1›; have := slice_length_le_u64 elements
       scalar_tac)
    | (simp only [out1_post, List.length_append, pathN_length]
       have := pow_halves ‹1 ≤ _› ‹_ = _ - 1›; scalar_tac)
    | skip
  · simp [pathN]
  all_goals
    have hh : height.val = i.val + 1 := by omega
    have hc : childrenN law p (i.val + 1) = (left, right) := by
      rw [← hh, childrenN_eq, left_post]
    rw [out'_post, out1_post, hh, pathN, hc]
  · rw [if_pos (by rw [← half_post]; exact ‹offset < half›)]
    simp [t_post, i1_post, half_post]
  · rw [if_neg (by rw [← half_post]; exact ‹¬offset < half›)]
    simp [t_post, i1_post, i2_post, half_post]
termination_by height.val
decreasing_by all_goals scalar_decr_tac

/-- Production's `element.reconstruct` computes `reconN`, on every input. -/
@[step] theorem reconstruct.spec (p : Std.U64) (height : Std.U32) (offset : Std.U64)
    (e : Slice Std.U8) (s : Slice D) (cursor : Std.Usize) (bound : height.val < 64)
    (offb : offset.val < 2 ^ height.val) :
    element.reconstruct H nodes p height offset e s cursor ⦃ r =>
      r.map (fun x => (x.1, x.2.val)) = reconN law e s.val p height.val offset.val cursor.val ⦄ := by
  unfold element.reconstruct
  step*
  all_goals first
    | (have := pow_halves ‹1 ≤ _› ‹_ = _ - 1›; scalar_tac)
    | skip
  all_goals try rcases result with ⟨d, c1⟩
  all_goals try step*
  · simp [reconN, t_post]
  all_goals
    have hh : height.val = i.val + 1 := by omega
    have hc : childrenN law p (i.val + 1) = (left, right) := by
      rw [← hh, childrenN_eq, left_post]
    clear i_post
    rw [hh, reconN, hc]
    simp only
    first
      | rw [if_pos (by rw [← half_post]; assumption)]
      | rw [if_neg (by rw [← half_post]; assumption)]
    subst_vars
    try simp only [Option.map_some, Option.map_none, i2_post, i3_post, half_post] at o_post
    try replace o_post := o_post.symm
    simp_all
  all_goals scalar_tac
termination_by height.val
decreasing_by all_goals scalar_decr_tac

omit law in
/-- `fills` decides its three conditions. -/
@[step] theorem fills.spec (height : Std.U32) (start : Std.U64)
    (elements : Slice (alloc.vec.Vec Std.U8)) :
    fills height start elements ⦃ b =>
      (b = true ↔ height.val < 64 ∧ start.val + 2 ^ height.val ≤ elements.length) ⦄ := by
  unfold fills
  step*
  all_goals
    have hl := cast_len_u64 elements
    subst_vars
  all_goals first
    | (simp only [decide_eq_true_eq]; constructor <;> intro <;> scalar_tac)
    | (simp only [Bool.false_eq_true, false_iff, not_and]; intro; rename_i outside _
       have : ¬start.val ≤ (UScalar.cast UScalarTy.U64 elements.len).val := outside
       have := Nat.one_le_two_pow (n := height.val)
       omega)

/-- `peak_digest` accepts exactly when its checks pass and `reconN` reads every sibling. -/
@[step] theorem peak_digest.spec (p : Std.U64) (height : Std.U32) (start location : Std.U64)
    (e : Slice Std.U8) (s : Slice D) :
    peak_digest H nodes p height start location e s ⦃ r => ∀ d,
      (r = .Ok d ↔ height.val < 64 ∧ start.val ≤ location.val ∧
        location.val - start.val < 2 ^ height.val ∧
        reconN law e s.val p height.val (location.val - start.val) 0 = some (d, s.length)) ⦄ := by
  unfold peak_digest
  step*
  · intro d
    rw [i_post] at o_post
    subst_vars
    simp only [Option.map_none] at o_post
    simp [← o_post]
  · rcases p with ⟨digest, cursor⟩
    rw [i_post] at o_post
    subst_vars
    simp only [Option.map_some] at o_post
    have bounds : height.val < 64 ∧ start.val ≤ location.val ∧
        location.val - start.val < 2 ^ height.val := ⟨by scalar_tac, i_post1, by scalar_tac⟩
    simp only [bounds, ← o_post, true_and, Option.some.injEq, Prod.mk.injEq]
    by_cases same : cursor = s.len
    · have : cursor.val = s.length := by rw [same]; simp
      simp [same, this, eq_comm]
    · have : cursor.val ≠ s.length := fun e => same (UScalar.eq_of_val_eq (by simpa using e))
      simp [same, this]

omit law in
/-- `bytes_eq` accepts equal slices. -/
theorem bytes_eq_loop_refl (a : Slice Std.U8) (i : Std.Usize) (le : i.val ≤ a.length) :
    bytes_eq_loop a a i ⦃ r => r = true ⦄ := by
  unfold bytes_eq_loop
  step*
termination_by a.length - i.val
decreasing_by scalar_decr_tac

omit law in
theorem bytes_eq_refl (a : Slice Std.U8) : bytes_eq a a ⦃ r => r = true ⦄ := by
  unfold bytes_eq
  step*
  exact bytes_eq_loop_refl a 0#usize (by simp)

end Specs

/-! ## Completeness of the models -/

section Models

variable (law : Lawful H A nodes)

/-- From the honest siblings of the leaf at offset `o`, `reconN` rebuilds the honest digest
and reads exactly those siblings. -/
theorem reconN_honest (els : List (alloc.vec.Vec Std.U8)) :
    ∀ (n : Nat) (p : Std.U64) (f o : Nat) (pre post : List D), o < 2 ^ n →
      reconN law (elemAt els (f + o)) (pre ++ pathN law els p n f o ++ post) p n o pre.length =
        some (treeN law els p n f, pre.length + n) := by
  intro n
  induction n with
  | zero => intro p f o pre post lt; simp at lt; subst lt; simp [reconN, treeN, pathN]
  | succ n ih =>
    intro p f o pre post lt
    by_cases half : o < 2 ^ n
    · have := ih (childrenN law p (n + 1)).1 f o pre
        (treeN law els (childrenN law p (n + 1)).2 n (f + 2 ^ n) :: post) half
      simp only [List.append_assoc, List.cons_append] at this
      simp only [reconN, pathN, treeN, half, ↓reduceIte, List.append_assoc,
        List.cons_append, List.nil_append, this]
      simp [pathN_length]
      omega
    · have := ih (childrenN law p (n + 1)).2 (f + 2 ^ n) (o - 2 ^ n)
        (pre ++ [treeN law els (childrenN law p (n + 1)).1 n f]) post (by omega)
      have shift : f + o = (f + 2 ^ n) + (o - 2 ^ n) := by omega
      simp only [List.append_assoc, List.length_append, List.length_singleton,
        List.cons_append, List.nil_append] at this
      rw [shift]
      simp only [reconN, pathN, treeN, half, ↓reduceIte, List.append_assoc,
        List.cons_append, List.nil_append, this]
      simp
      omega

end Models

end commonware_verification_merkle.spec
