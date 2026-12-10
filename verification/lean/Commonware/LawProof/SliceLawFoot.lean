import Commonware.LawProof.SliceLaw

/-!
# The companions of `IoBuf::slice` over the generated code

The generated slice resolves the range (reads only), then makes a new empty handle for an empty
range, or takes a reference as `clone` does and puts the word in a new owner cell:

```text
 range      word         world after the call                        new handle reaches
 empty      any          one new cell (the empty word)               the new cell
 nonempty   empty        one new cell                                the new cell, block of b
 nonempty   record       count of the record + 1, one new cell       the new cell, cells of b
 nonempty   descriptor   promotion (cell of b, new count, record),   the new cells, block of b
                         one new cell
```

`slice_feet` checks every ok world once: it keeps the cells outside the foot of `b`, and both
handles reach cells of `b` and new ones. The crash is the abort after the increment of a full
count, the panic a bound out of order or out of range.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- A handle over a view in the allocation of `b`, whose owner cell is new and holds the word of
`b`, reaches the cells of `b` and new ones. -/
theorem footFrom_part {w w' : World} {b : IoBuf} {word q : Ptr} {m : Usize} {N : Nat}
    (ha : ∀ a, allocOf w' a = allocOf w a)
    (hc : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hN : cellAs (T := Ptr) w' N = some word) (hNf : w.cells.length ≤ N)
    (hq : allocId q = allocId b.ptr) :
    FootFrom (foot w [.buf b]) w w' [.buf ⟨q, m, ⟨⟨N⟩⟩⟩] := by
  have hrf := recordFoot_congr (D' := D) ha
  intro x hx
  rw [foot_buf_eq] at hx
  change x ∈ N :: (allocId q).toList ++
    (recordId (cellAs (T := Ptr) w' N)).toList.flatMap (recordFoot D w') at hx
  rw [hN, hrf, hq] at hx
  rcases List.mem_cons.mp hx with rfl | hx
  · exact .inr hNf
  · left; rw [foot_buf_eq, hc]; exact List.mem_cons_of_mem _ hx

/-- After the promotion of the descriptor of `b`, a handle over a view in its block whose owner
cell holds the record word reaches the cells of `b` and new ones. -/
theorem footFrom_partDesc {w : World} {b : IoBuf} {c a bb s o o' N : Nat} {m : Usize}
    (slot : CellSlot) (l : Layout) (hp : b.ptr = .into a bb s o) (hc : c < w.cells.length)
    (hN : cellAs (T := Ptr) (cloneDescW w c slot (.into a bb s 0) l) N = some (refsP w 2))
    (hNf : w.cells.length ≤ N) :
    FootFrom (foot w [.buf b]) w (cloneDescW w c slot (.into a bb s 0) l)
      [.buf ⟨.into a bb s o', m, ⟨⟨N⟩⟩⟩] := by
  intro x hx
  rw [foot_buf_eq] at hx
  change x ∈ N :: (allocId (.into a bb s o')).toList ++ (recordId (cellAs (T := Ptr)
    (cloneDescW w c slot (.into a bb s 0) l) N)).toList.flatMap (recordFoot D _) at hx
  rw [hN, refsP_eq] at hx
  simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
    List.append_nil] at hx
  rw [recordFoot_cloneDesc slot l hc] at hx
  have ha : allocId b.ptr = some a := by rw [hp]; rfl
  simp only [allocId, Option.toList_some, List.cons_append, List.nil_append, List.mem_cons,
    List.not_mem_nil, or_false] at hx
  rcases hx with rfl | rfl | rfl | rfl | rfl
  · exact .inr hNf
  · exact .inl (alloc_mem_foot ha)
  · exact .inr (by omega)
  · exact .inr (Nat.le_refl _)
  · exact .inl (alloc_mem_foot ha)

/-- A new cell after `w` keeps what `b` reaches. -/
theorem footFrom_grow {w : World} {b : IoBuf} {word : Ptr} {s : CellSlot}
    (hc : cellAs (T := Ptr) w b.owner._0.id = some word) (hs : Grows w (w.addCell s)) :
    FootFrom (foot w [.buf b]) w (w.addCell s) [.buf b] := by
  intro x hx
  rw [foot_buf_eq, hs.ptr_lt (lt_of_cellAs hc), recordFoot_congr (D' := D) hs.alloc] at hx
  left
  rw [foot_buf_eq]
  exact hx

/-- Every outcome of the generated `IoBuf::slice` over a range with plain bounds, for a valid
handle: an ok world keeps the cells outside the foot of `b`, and both handles reach cells of `b`
and new ones. The panic is a bound out of order or out of range, the crash the abort after the
increment of a full count. -/
theorem slice_feet {R : Type} [core.marker.Destruct R] [core.ops.range.RangeBounds R Usize]
    {s e : core.ops.range.Bound Usize} (b : IoBuf) (r : R) (w : World) {hs : List Handle}
    (hs1 : core.ops.range.RangeBounds.start_bound r = pure s)
    (he1 : core.ops.range.RangeBounds.end_bound r = pure e)
    (hd : core.marker.Destruct.drop_glue r = pure ()) (hb : Bufs w (.buf b :: hs))
    (Q : Post IoBuf)
    (hok : ∀ y w', Stays (foot w [.buf b]) w w' → FootFrom (foot w [.buf b]) w w' [.buf y] →
      FootFrom (foot w [.buf b]) w w' [.buf b] → Q.ok y w')
    (hpa : Q.panic) (hcr : ∀ w', Q.crash w') : wp (IoBuf.slice b r) Q w := by
  obtain ⟨⟨t, g, hbg⟩, hcn⟩ := hb
  unfold IoBuf.slice
  rw [wp_bind]
  refine wp_resolve_range b.len r hs1 he1 hd (fun i j hi hj hij hjl => ?_) (fun _ => hpa)
  simp only [Post.bind_ok]
  obtain ⟨word, hcw, hcases⟩ := clone_word_cases hbg
  by_cases hij' : i = j
  · -- An empty range: a new empty handle.
    subst hij'
    simp only [beq_self_eq_true, ↓reduceIte]
    rw [wp_bind, wp_default_buf]
    simp only [Post.bind_ok, wp_pure]
    have hg := grows_addCell w Ptr.null .free
    refine hok _ _ (stays_addCell _ _ _) ?_ (footFrom_grow hcw hg)
    intro c hc
    have hr : recordId (cellAs (T := Ptr) (w.addCell ⟨Cell.enc Ptr.null, .free⟩)
        w.cells.length) = none := by
      rw [cellAs_addCell]; rfl
    have hf : foot (w.addCell ⟨Cell.enc Ptr.null, .free⟩)
        [Handle.buf ⟨Ptr.dangling 1, 0, ⟨⟨w.cells.length⟩⟩⟩] = [w.cells.length] := by
      simp [foot, footOf, Handle.h, footH, hr, allocId, Ptr.dangling]
    rw [hf, List.mem_singleton] at hc
    exact .inr (Nat.le_of_eq hc.symm)
  · -- A nonempty range: the reference of the part.
    have hne : (i == j) = false := by simp [hij']
    simp only [hne, Bool.false_eq_true, ↓reduceIte]
    have hlt : i.val.toNat < j.val.toNat := by
      have : i.val.toNat ≠ j.val.toNat := fun h => hij' (usize_ext h)
      omega
    show wp (slicePart b i j) Q w
    obtain ⟨a, bb, s', o, x, bl, hp, hfit, hx, hl, hbl⟩ := buf_view_into hbg (by unfold blen; omega)
    have hq : ∀ o', allocId (.into a bb s' o') = allocId b.ptr := fun o' => by rw [hp]; rfl
    rcases hcases with h0 |
      ⟨d, a', bb', s0, o0, x', slot, rfl, hp', hd', hd64, hx', hl', hoe, hv, hsl, hdec⟩ |
      ⟨rr, rv, u, lk, hrec, hk⟩
    · subst h0
      unfold slicePart
      rw [wp_bind, wp_retain_null hcw]
      simp only [Post.bind_ok]
      rw [hp, wp_bind, wp_add_in hx hl (by unfold blen at hfit; omega)]
      simp only [Post.bind_ok]
      rw [wp_bind]
      refine wp_usize_sub_of (Nat.le_of_lt hlt) (fun z hz => ?_)
      simp only [Post.bind_ok]
      rw [wp_bind, wp_owner_new]
      simp only [Post.bind_ok, wp_pure]
      have hg := grows_addCell w (.addr 0) .free
      exact hok _ _ (stays_addCell _ _ _)
        (footFrom_part hg.alloc hcw (cellAs_addCell w _ _) (Nat.le_refl _) (hq _))
        (footFrom_grow hcw hg)
    · rw [hp] at hp'
      cases hp'
      have hlt' : b.owner._0.id < w.cells.length := (List.getElem?_eq_some_iff.mp hsl).1
      unfold slicePart
      rw [wp_bind, wp_retain_desc hp hd' hd64 hx' hl' hoe hv hsl hdec]
      simp only [Post.bind_ok]
      have hxP : allocOf (promW w b.owner._0.id slot (.into a bb s' 0)
          ⟨(unpack64 d).size, (unpack64 d).align⟩) a = some x' := by
        rw [promW_eq, (setWord_promU 2 _ _ hsl hdec).alloc]
        exact (ext_refsW w 2 _ _).alloc hx'
      rw [hp, wp_bind, wp_add_in hxP hl' (by unfold blen at hfit; omega)]
      simp only [Post.bind_ok]
      rw [wp_bind]
      refine wp_usize_sub_of (Nat.le_of_lt hlt) (fun z hz => ?_)
      simp only [Post.bind_ok]
      rw [wp_bind, wp_owner_new]
      simp only [Post.bind_ok, wp_pure]
      have hlen : (promW w b.owner._0.id slot (.into a bb s' 0)
          ⟨(unpack64 d).size, (unpack64 d).align⟩).cells.length = w.cells.length + 2 := by
        simp [promW, World.setCell, refsW_length]
      rw [hlen]
      exact hok _ _ (stays_cloneDesc _ _ _ _ (owner_mem_foot w b))
        (footFrom_partDesc slot _ hp hlt' (cellAs_cloneDesc_new slot _ _) (by omega))
        (footFrom_cloneDesc (N := b.owner._0.id) slot _ hp hlt' (cellAs_cloneDesc_c slot _ _ hlt')
          (.inl (owner_mem_foot w b)))
    · unfold slicePart
      rw [wp_bind, wp_retain_record hcw hrec hk]
      split
      · exact hcr _
      · have ha1 : ∀ a', allocOf (upAt w rv.refs.id u lk) a' = allocOf w a' := fun a' => by
          unfold upAt; exact allocOf_count hk a'
        simp only [Post.bind_ok]
        rw [hp, wp_bind, wp_add_in (by rw [ha1]; exact hx) hl (by unfold blen at hfit; omega)]
        simp only [Post.bind_ok]
        rw [wp_bind]
        refine wp_usize_sub_of (Nat.le_of_lt hlt) (fun z hz => ?_)
        simp only [Post.bind_ok]
        rw [wp_bind, wp_owner_new]
        simp only [Post.bind_ok, wp_pure]
        have hg := grows_addCell (upAt w rv.refs.id u lk) word .free
        have hlen := upAt_length w rv.refs.id u lk
        have ha : ∀ a, allocOf ((upAt w rv.refs.id u lk).addCell ⟨Cell.enc word, .free⟩) a =
            allocOf w a := fun a => by rw [hg.alloc]; exact ha1 a
        have hN := cellAs_addCell (upAt w rv.refs.id u lk) word .free
        rw [hlen] at hN
        rw [hlen]
        have hcw' : cellAs (T := Ptr) ((upAt w rv.refs.id u lk).addCell ⟨Cell.enc word, .free⟩)
            b.owner._0.id = some word := by
          rw [hg.ptr_lt (by rw [hlen]; exact lt_of_cellAs hcw)]
          unfold upAt; rw [ptr_count hk]; exact hcw
        refine hok _ _ ((stays_count _ (refs_mem_foot hcw hrec)).trans (stays_addCell _ _ _))
          (footFrom_part ha hcw hN (Nat.le_refl _) (hq _)) ?_
        intro c hc
        rw [foot_buf_eq, hcw', recordFoot_congr (D' := D) ha] at hc
        left
        rw [foot_buf_eq, hcw]
        exact hc

/--
`slice_stays` of `Std/BufferLawsGuar.lean` over the generated `IoBuf::slice`: a return changes
no cell that existed outside the foot of `b`.
Premises: the handle is valid with `hs`, and the bounds and the drop of `r` are plain values.
Outcomes: ok (a count step on a record word, a promotion on a descriptor, new cells), the panic
of a bad range, or the abort after the increment of a full count (the post accepts both).
-/
theorem slice_stays {R : Type} [core.marker.Destruct R] [core.ops.range.RangeBounds R Usize]
    {s e : core.ops.range.Bound Usize} (b : IoBuf) (r : R) (w : World) {hs : List Handle}
    (hs1 : core.ops.range.RangeBounds.start_bound r = pure s)
    (he1 : core.ops.range.RangeBounds.end_bound r = pure e)
    (hd : core.marker.Destruct.drop_glue r = pure ()) (hb : Bufs w (.buf b :: hs)) :
    wp (IoBuf.slice b r) (staysPost (foot w [.buf b]) w) w :=
  slice_feet b r w hs1 he1 hd hb _ (fun _ _ h _ _ => h) trivial (fun _ => trivial)

/--
`slice_fresh` of `Std/BufferLawsGuar.lean` over the generated `IoBuf::slice`: the new handle
reaches the cells of `b` and new ones.
Premise and outcomes: as `slice_stays`.
-/
theorem slice_fresh {R : Type} [core.marker.Destruct R] [core.ops.range.RangeBounds R Usize]
    {s e : core.ops.range.Bound Usize} (b : IoBuf) (r : R) (w : World) {hs : List Handle}
    (hs1 : core.ops.range.RangeBounds.start_bound r = pure s)
    (he1 : core.ops.range.RangeBounds.end_bound r = pure e)
    (hd : core.marker.Destruct.drop_glue r = pure ()) (hb : Bufs w (.buf b :: hs)) :
    wp (IoBuf.slice b r) (freshPost (foot w [.buf b]) w fun y => [.buf y]) w :=
  slice_feet b r w hs1 he1 hd hb _ (fun _ _ _ h _ => h) trivial (fun _ => trivial)

/--
`slice_foot` of `Std/BufferLawsGuar.lean` over the generated `IoBuf::slice`: afterwards `b`
reaches its own cells and new ones (on a promotion its cell names the new record).
Premise and outcomes: as `slice_stays`.
-/
theorem slice_foot {R : Type} [core.marker.Destruct R] [core.ops.range.RangeBounds R Usize]
    {s e : core.ops.range.Bound Usize} (b : IoBuf) (r : R) (w : World) {hs : List Handle}
    (hs1 : core.ops.range.RangeBounds.start_bound r = pure s)
    (he1 : core.ops.range.RangeBounds.end_bound r = pure e)
    (hd : core.marker.Destruct.drop_glue r = pure ()) (hb : Bufs w (.buf b :: hs)) :
    wp (IoBuf.slice b r) (freshPost (foot w [.buf b]) w fun _ => [.buf b]) w :=
  slice_feet b r w hs1 he1 hd hb _ (fun _ _ _ _ h => h) trivial (fun _ => trivial)

/-- `slice_to` of `Std/BufferLawsOps.lean` over the generated `IoBuf::slice` at a `RangeTo`:
the bytes `[0, n)` of `b` in a new handle. Premise: `b` valid with `hs`. Outcomes: ok with
`n <= blen b` as `slice`. A panic exactly when `n > blen b`. A crash only when `n` is not 0
and `b` is not `Lone`: the abort after the increment of a full count. No UB, no divergence. -/
theorem slice_to {w : World} {b : IoBuf} {hs : List Handle} (n : Usize)
    (hb : Bufs w (.buf b :: hs)) :
    wp (IoBuf.slice b (core.ops.range.RangeTo.mk n))
      { ok := fun c w' => n.val.toNat ≤ blen b ∧ Bufs w' (.buf c :: .buf b :: hs)
          ∧ view w' (.buf c) = (view w (.buf b)).map (·.extract 0 n.val.toNat)
          ∧ Spared hs w w' ∧ Unmoved (.buf b :: hs) w w'
        panic := ¬ n.val.toNat ≤ blen b
        crash := fun w' => n.val.toNat ≠ 0 ∧ ¬ Lone w b ∧ Stays (foot w [.buf b]) w w' } w := by
  refine wp_mono (slice (core.ops.range.RangeTo.mk n) (core.ops.range.RangeTo.start_bound_eq _)
    (core.ops.range.RangeTo.end_bound_eq _) rfl hb) ?_ ?_ ?_ id
  · rintro c w' ⟨i, j, hi, hj, -, h2, rest⟩
    simp only [startOf, endOf, Option.some.injEq] at hi hj
    subst hi hj
    exact ⟨h2, rest⟩
  · intro h hn
    exact h ⟨0, n.val.toNat, rfl, rfl, Nat.zero_le _, hn⟩
  · rintro w' ⟨i, j, hi, hj, hne, rest⟩
    simp only [startOf, endOf, Option.some.injEq] at hi hj
    subst hi hj
    exact ⟨fun h => hne h.symm, rest⟩

end Commonware.LawProof
