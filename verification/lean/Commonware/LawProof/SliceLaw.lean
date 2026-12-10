import Commonware.LawProof.CloneLawDesc
import Commonware.LawProof.Trunc

/-!
# `IoBuf::slice` over the generated code

The generated `IoBuf::slice` resolves the range (`resolve_range`, buf.rs:1199-1209), returns a
new empty `IoBuf` for an empty range, and otherwise takes a reference for the new handle
(`IoBuf::retain`, as `clone`) and stores it in a new owner cell over the part `[i, j)` of the
view.

```text
 range        steps                                          outcome
 no i, j      a bound overflows (expect), i > j, j > len     panic
 i = j        IoBuf::default: a new owner cell, empty word   ok
 i < j        retain (empty, descriptor, record), ptr.add,   ok, or the abort after the
              OwnerCell::new                                 increment of a full count
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The start index `resolve_range` makes of a start bound (buf.rs:1200-1204). An excluded
`usize::MAX` has none: its `checked_add` panics. -/
def startOf : core.ops.range.Bound Usize → Option Nat
  | .Included n => some n.val.toNat
  | .Excluded n => if n.val.toNat + 1 < 2 ^ 64 then some (n.val.toNat + 1) else none
  | .Unbounded => some 0

/-- The end index `resolve_range` makes of an end bound over `len` readable bytes
(buf.rs:1201-1205). An included `usize::MAX` has none: its `checked_add` panics. -/
def endOf (len : Nat) : core.ops.range.Bound Usize → Option Nat
  | .Included n => if n.val.toNat + 1 < 2 ^ 64 then some (n.val.toNat + 1) else none
  | .Excluded n => some n.val.toNat
  | .Unbounded => some len

theorem usize_le (x y : Usize) : Usize.le x y = decide (x.val.toNat ≤ y.val.toNat) := by
  show decide (RInt.toInt x ≤ RInt.toInt y) = _
  rw [toInt_usize', toInt_usize']
  simp only [Int.ofNat_le]

theorem toNat_ofNat_usize {n : Nat} (h : n < 2 ^ 64) :
    (⟨n.toUInt64⟩ : Usize).val.toNat = n := UInt64.toNat_ofNat_of_lt' h

/-- The generated `resolve_range` over a range whose bounds and drop are plain values: the
indices of `startOf` and `endOf`, or a panic when one has none or they do not lie in order
inside the length. -/
theorem wp_resolve_range {R : Type} [core.marker.Destruct R] [core.ops.range.RangeBounds R Usize]
    {s e : core.ops.range.Bound Usize} (len : Usize) (r : R)
    (hs1 : core.ops.range.RangeBounds.start_bound r = pure s)
    (he1 : core.ops.range.RangeBounds.end_bound r = pure e)
    (hd : core.marker.Destruct.drop_glue r = pure ()) {Q : Post (Usize × Usize)} {w : World}
    (hok : ∀ i j : Usize, startOf s = some i.val.toNat → endOf len.val.toNat e = some j.val.toNat →
      i.val.toNat ≤ j.val.toNat → j.val.toNat ≤ len.val.toNat → Q.ok (i, j) w)
    (hp : (¬ ∃ i j, startOf s = some i ∧ endOf len.val.toNat e = some j ∧ i ≤ j ∧
      j ≤ len.val.toNat) → Q.panic) :
    wp (resolve_range len r) Q w := by
  have h1 : (Usize.val 1).toNat = 1 := rfl
  have h0 : (Usize.val 0).toNat = 0 := rfl
  have hpb : ∀ {α β : Type} (k : α → M β), (M.panic : M α) >>= k = M.panic :=
    fun _ => M.ext fun _ => rfl
  have hex : ∀ {α : Type} (c : Prop) [Decidable c] (x : α) (msg : String),
      core.option.Option.expect (if c then some x else none) msg =
        if c then pure x else M.panic := by
    intro α c _ x msg
    split <;> rfl
  have hib : ∀ {α β : Type} (c : Prop) [Decidable c] (a b : M α) (k : α → M β),
      (if c then a else b) >>= k = if c then a >>= k else b >>= k := by
    intro α β c _ a b k
    split <;> rfl
  have htn : ∀ n : Nat, n < 2 ^ 64 → n.toUInt64.toNat = n := fun _ h =>
    UInt64.toNat_ofNat_of_lt' h
  unfold resolve_range
  simp only [hs1, he1, pure_bind, core.mem.drop_glue, hd, usize_le,
    core.num.Usize.checked_add_eq, M.unwinding_cons_pure, M.unwinding_nil]
  cases s <;> cases e <;> simp only [h1, h0, hex, hib, pure_bind, hpb] <;> (repeat' split) <;>
    (try simp only [wp_pure, wp_panic] at *) <;>
    first
    | (apply hp
       clear hp hok hex hib hpb
       rintro ⟨i, j, hi, hj, h3, h4⟩
       simp_all only [startOf, endOf, Option.some.injEq, decide_eq_true_eq, reduceCtorEq,
         Nat.not_le, ite_true, ite_false] <;> omega)
    | (apply hok <;> clear hp hok hex hib hpb <;> simp_all only [startOf, endOf,
         decide_eq_true_eq, ite_true] <;> omega)
    | skip

/-! ## A part of a view -/

theorem allInit_drop : ∀ {l : List (Option U8)} {bs : List U8} (n : Nat), allInit l = some bs →
    allInit (l.drop n) = some (bs.drop n)
  | [], bs, n, h => by simp [allInit] at h; subst h; simp [allInit]
  | b :: l, bs, n, h => by
    cases n with
    | zero => simpa using h
    | succ n =>
      cases b with
      | none => simp [allInit] at h
      | some u =>
        cases hl : allInit l with
        | none => simp [allInit, hl] at h
        | some xs =>
          simp [allInit, hl] at h
          subst h
          simp [allInit_drop n hl]

/-- The bytes `[i, j)` of a written view are written. -/
theorem bytesAt_part {w : World} {a b s o n i j : Nat} {l : List U8}
    (h : bytesAt w (.into a b s o) n = some l) (hij : i ≤ j) (hjn : j ≤ n) :
    bytesAt w (.into a b s (o + i)) (j - i) = some ((l.drop i).take (j - i)) := by
  by_cases h0 : j - i = 0
  · rw [h0]
    simp [bytesAt]
  · have hn0 : n ≠ 0 := by omega
    unfold bytesAt at h ⊢
    simp only [hn0, h0, ite_false] at h ⊢
    cases hx : allocOf w a with
    | none => rw [hx] at h; simp at h
    | some x =>
      simp only [hx, Option.bind_some] at h ⊢
      unfold Alloc.region at h ⊢
      cases hc : x.content with
      | typed _ _ => rw [hc] at h; simp at h
      | bytes cs =>
        rw [hc] at h
        simp only at h ⊢
        by_cases hlv : (x.live && decide (o + n ≤ cs.length)) = true
        · simp only [hlv, ↓reduceIte, Option.bind_some] at h
          have hlv' : (x.live && decide (o + i + (j - i) ≤ cs.length)) = true := by
            simp only [Bool.and_eq_true, decide_eq_true_eq] at hlv ⊢
            exact ⟨hlv.1, by omega⟩
          simp only [hlv', ↓reduceIte, Option.bind_some]
          have e : (cs.drop (o + i)).take (j - i) =
              (((cs.drop o).take n).drop i).take (j - i) := by
            rw [List.drop_take, List.drop_drop, List.take_take, Nat.min_eq_left (by omega)]
          rw [e]
          exact allInit_take _ (allInit_drop _ h)
        · simp [hlv] at h

theorem isSome_part {w : World} {a b s o n i j : Nat} (hij : i ≤ j) (hjn : j ≤ n)
    (h : (bytesAt w (.into a b s o) n).isSome = true) :
    (bytesAt w (.into a b s (o + i)) (j - i)).isSome = true := by
  obtain ⟨l, hl⟩ := Option.isSome_iff_exists.mp h
  rw [bytesAt_part hl hij hjn]
  rfl

/-- A part `[i, j)` of a valid nonempty view under the empty word or a record word is a valid
view under the same word. -/
theorem repBuf_part {D' : Decoders} {v : World} {a b s o n i j : Nat} {word : Ptr}
    (hw : word = .addr 0 ∨ ∃ r b' s', word = .into r b' s' 0)
    (h : repBuf D' v (.into a b s o) n word = true) (hij : i < j) (hjn : j ≤ n) :
    repBuf D' v (.into a b s (o + i)) (j - i) word = true := by
  have hpv : provOk v (.into a b s (o + i)) = provOk v (.into a b s o) := rfl
  unfold repBuf at h ⊢
  rw [Bool.or_eq_true] at h ⊢
  rcases h with h | h
  · left
    unfold repBufCore at h ⊢
    rw [Bool.and_eq_true] at h ⊢
    refine ⟨by rw [hpv]; exact h.1, ?_⟩
    have h2 := h.2
    rcases hw with rfl | ⟨r, b', s', rfl⟩
    · simp only [noProv, Bool.and_false, Bool.false_or, staticView] at h2 ⊢
      cases hx : allocOf v a with
      | none => rw [hx] at h2; simp at h2
      | some x =>
        rw [hx] at h2
        simp only [Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true', Ptr.isNull,
          Ptr.address, beq_eq_false_iff_ne, ne_eq] at h2 ⊢
        obtain ⟨-, ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨h1, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩, h8⟩, h9⟩, h10⟩, h11⟩, h12⟩, h13⟩,
          h14⟩⟩ := h2
        have h8' := isSome_part (Nat.le_of_lt hij) hjn h8
        exact ⟨by omega, ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨h1, h3⟩, h4⟩, h5⟩, h6⟩, by omega⟩, h8'⟩, h9⟩, h10⟩, h11⟩, h12⟩,
          h13⟩, h14⟩⟩
    · simp only at h2 ⊢
      split at h2
      · rename_i r' refs base l hrec
        simp only [Bool.and_eq_true] at h2 ⊢
        refine ⟨h2.1, ?_⟩
        have h3 := h2.2
        match base, h3 with
        | .into a0 b0 s0 0, h3 =>
          rw [nativeView_into] at h3 ⊢
          simp only [Bool.and_eq_true, decide_eq_true_eq] at h3 ⊢
          obtain ⟨⟨⟨⟨⟨⟨⟨h1, h4⟩, h5⟩, h6⟩, h7⟩, h8⟩, h9⟩, h10⟩ := h3
          have h10' := isSome_part (Nat.le_of_lt hij) hjn h10
          exact ⟨⟨⟨⟨⟨⟨⟨h1, h4⟩, h5⟩, h6⟩, h7⟩, by omega⟩, h9⟩, h10'⟩
        | .into _ _ _ (_ + 1), h3 => simp [nativeView] at h3
        | .addr _, h3 => simp [nativeView] at h3
      · cases h2
  · right
    split at h
    · rename_i r' refs bs hrec
      simp only [Bool.and_eq_true] at h ⊢
      obtain ⟨⟨⟨⟨h1, h3⟩, h4⟩, h5⟩, h6⟩ := h
      refine ⟨⟨⟨⟨by rw [hpv]; exact h1, h3⟩, ?_⟩, h5⟩, isSome_part (Nat.le_of_lt hij) hjn h6⟩
      unfold within at h4 ⊢
      match hq : bs.ptr, h4 with
      | .into a2 b2 s2 o2, h4 =>
        simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h4 ⊢
        obtain ⟨⟨⟨⟨h41, h42⟩, h43⟩, h44⟩, h45⟩ := h4
        exact ⟨⟨⟨⟨h41, h42⟩, h43⟩, by omega⟩, by omega⟩
      | .addr _, h4 =>
        simp only [Bool.and_eq_true, beq_iff_eq] at h4
        omega
    · cases h

/-! ## The law -/

/-- The post of `slice` in `Std/BufferLawsOps.lean`. -/
def slicePost (s e : core.ops.range.Bound Usize) (w : World) (b : IoBuf) (hs : List Handle) :
    Post IoBuf where
  ok c w' := ∃ i j, startOf s = some i ∧ endOf (blen b) e = some j
    ∧ i ≤ j ∧ j ≤ blen b ∧ Bufs w' (.buf c :: .buf b :: hs)
    ∧ view w' (.buf c) = (view w (.buf b)).map (·.extract i j)
    ∧ Spared hs w w' ∧ Unmoved (.buf b :: hs) w w'
  panic := ¬ ∃ i j, startOf s = some i ∧ endOf (blen b) e = some j ∧ i ≤ j ∧ j ≤ blen b
  crash w' := ∃ i j, startOf s = some i ∧ endOf (blen b) e = some j ∧ i ≠ j
    ∧ ¬ Lone w b ∧ Stays (foot w [.buf b]) w w'

/-- A valid nonempty `IoBuf` view: its pointer lies in a live allocation, in bounds, and its
bytes are written. -/
theorem buf_view_into {w : World} {b : IoBuf} {hs : List Handle} {t : Nat} {g : Ghost}
    (hb : BufsAt w (.buf b :: hs) t g) (hn : 0 < blen b) :
    ∃ a bb s o x bl, b.ptr = .into a bb s o ∧ o + blen b ≤ s ∧ allocOf w a = some x ∧
      x.live = true ∧ bytesAt w b.ptr (blen b) = some bl := by
  have hrep := rep_of_bufsAt hb (List.mem_cons_self ..)
  obtain ⟨word, -, hrb⟩ := any_some_of (show (Rep.cellAs (T := Ptr) (lessOf w g)
    b.owner._0.id).any (repBuf D (lessOf w g) b.ptr b.len.val.toNat) = true from hrep)
  obtain ⟨hfits, hbs, -⟩ := repBuf_fits hrb
  rw [show lessOf w g = cellsLess D (cellsOf w) g.over from rfl, bytesAt_cellsLess] at hbs
  obtain ⟨bl, hbl⟩ := Option.isSome_iff_exists.mp hbs
  rcases hfits with ⟨a, bb, s, o, hp, -, hfit, -⟩ | ⟨h0, -⟩
  · have hn0 : b.len.val.toNat ≠ 0 := by unfold blen at hn; omega
    have hbl' := hbl
    rw [hp] at hbl'
    unfold bytesAt at hbl'
    simp only [hn0, ite_false] at hbl'
    cases hx : allocOf w a with
    | none => rw [hx] at hbl'; simp at hbl'
    | some x =>
      rw [hx, Option.bind_some] at hbl'
      unfold Alloc.region at hbl'
      cases hc : x.content with
      | typed _ _ => rw [hc] at hbl'; simp at hbl'
      | bytes cs =>
        rw [hc] at hbl'
        by_cases hlv : x.live = true
        · exact ⟨a, bb, s, o, x, bl, hp, hfit, hx, hlv, hbl⟩
        · simp [hlv] at hbl'
  · unfold blen at hn
    omega

/-- The path of the generated `IoBuf::slice` for a nonempty range `[i, j)`. -/
def slicePart (b : IoBuf) (i j : Usize) : M IoBuf := do
  let owner ← b.retain
  let t15 ← add b.ptr i.val.toNat
  let t24 ← j.sub i
  let t22 ← OwnerCell.new owner
  pure { ptr := t15, len := t24, owner := t22 }

/-- `slice` of a nonempty range when the cell of `b` holds a record word. -/
theorem slice_part_record {w : World} {b : IoBuf} {hs : List Handle} {g0 : Ghost} {t : Nat}
    {s e : core.ops.range.Bound Usize} (hb : BufsAt w (.buf b :: hs) t g0) {i j : Usize}
    (hi : startOf s = some i.val.toNat) (hj : endOf (blen b) e = some j.val.toNat)
    (hlt : i.val.toNat < j.val.toNat) (hjl : j.val.toNat ≤ blen b)
    {word : Ptr} {r : Nat} {rv : RecordV} {u : Usize} {lk : LockState}
    (hc : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hrec : recordAt D w word = some (r, rv)) (hk : w.cells[rv.refs.id]? = some ⟨Cell.enc u, lk⟩)
    (hcs : Canons hs := by canons) :
    wp (slicePart b i j) (slicePost s e w b hs) w := by
  obtain ⟨a, bb, s', o, x, bl, hp, hfit, hx, hl, hbl⟩ := buf_view_into hb (by omega)
  have hbufs : Bufs w (.buf b :: hs) := ⟨⟨t, g0, hb⟩, by canons⟩
  have hx' : (t, (Handle.buf b).h) ∈ g0.held := held_of_bufsAt hb (List.mem_cons_self ..)
  have hlt0 : ∀ c ∈ foot w hs, c < w.cells.length := foot_lt (forget hbufs)
  obtain ⟨⟨b0, s0, hword⟩, -, -⟩ := recordAt_spec hrec
  obtain ⟨hlive, ho, rest, hperm⟩ := hb
  unfold slicePart
  rw [wp_bind, wp_retain_record hc hrec hk]
  split
  · -- The abort after the increment of a full count.
    rename_i hgt
    refine ⟨i.val.toNat, j.val.toNat, hi, hj, by omega, ?_, stays_count _ (by
      simp only [foot, footOf, List.flatMap_cons, List.flatMap_nil, List.append_nil]
      exact count_in_footH hc hrec (fun _ e => nomatch e))⟩
    unfold Lone
    rw [hc, hword]
    rintro ⟨r', rec', hr', hc1⟩
    rw [← hword, hrec] at hr'
    cases hr'
    unfold countAt Rep.cellAs at hc1
    rw [hk] at hc1
    simp only [Option.bind_some, Cell.dec_enc, Option.map_some, Option.some.injEq] at hc1
    unfold isizeMax at hgt
    omega
  · rename_i hle
    have hu : u.val.toNat + 1 < 2 ^ 64 := by
      have : u.val.toNat ≤ isizeMax := Nat.le_of_not_lt hle
      unfold isizeMax at this
      omega
    have ha1 : ∀ a', allocOf (upAt w rv.refs.id u lk) a' = allocOf w a' := fun a' => by
      unfold upAt; exact allocOf_count hk a'
    simp only [Post.bind_ok]
    rw [hp, wp_bind, wp_add_in (by rw [ha1]; exact hx) hl (by unfold blen at hjl hfit; omega)]
    simp only [Post.bind_ok]
    rw [wp_bind]
    refine wp_usize_sub_of (Nat.le_of_lt hlt) (fun z hz => ?_)
    simp only [Post.bind_ok]
    rw [wp_bind, wp_owner_new]
    simp only [Post.bind_ok, wp_pure]
    have hup := countUp_fetch_add hk hu
    have hl1 := live_count_up hlive hx' hc (fun _ _ _ _ e => nomatch e) hrec hup
      (Nat.le_of_not_lt hle)
    have hcw : cellAs (T := Ptr) (upAt w rv.refs.id u lk) b.owner._0.id = some word := by
      unfold upAt; rw [ptr_count hk]; exact hc
    have hd : isDesc (some word) = false := by rw [hword]; rfl
    have hl2 := live_new_owner (g' := ⟨g0.held ++ [(t, .buf (.into a bb s' (o + i.val.toNat))
        z.val.toNat ⟨(upAt w rv.refs.id u lk).cells.length⟩)], g0.over⟩) (held := g0.held)
      (lk := .free) hl1 rfl rfl rfl (List.mem_map.mpr ⟨_, hx', rfl⟩) hcw hd
      (fun v h => by
        rw [hp] at h
        rw [hz]
        exact repBuf_part (.inr ⟨_, _, _, hword⟩) h hlt hjl)
      (by rw [hp]; rfl)
    have ha : ∀ a', allocOf ((upAt w rv.refs.id u lk).addCell ⟨Cell.enc word, .free⟩) a' =
        allocOf w a' := fun a' => by
      rw [(grows_addCell _ word .free).alloc]; exact ha1 a'
    refine ⟨i.val.toNat, j.val.toNat, hi, hj, Nat.le_of_lt hlt, hjl,
      ⟨⟨t, _, hl2, ho, rest, clone_perm hperm⟩, by canons⟩, ?_,
      spared_grow (spared_count hk hs) (grows_addCell _ word .free) hlt0,
      unmoved_of_alloc ha⟩
    simp only [view]
    rw [viewBytes_shape ha]
    show (bytesAt w (.into a bb s' (o + i.val.toNat)) z.val.toNat).map List.toArray =
      ((bytesAt w b.ptr b.len.val.toNat).map List.toArray).map (·.extract i.val.toNat j.val.toNat)
    have hbl' : bytesAt w (.into a bb s' o) b.len.val.toNat = some bl := by rw [← hp]; exact hbl
    rw [hz, bytesAt_part hbl' (Nat.le_of_lt hlt) hjl, hp, hbl']
    simp

/-- `slice` of a nonempty range when the cell of `b` holds the empty word. -/
theorem slice_part_null {w : World} {b : IoBuf} {hs : List Handle} {g0 : Ghost} {t : Nat}
    {s e : core.ops.range.Bound Usize} (hb : BufsAt w (.buf b :: hs) t g0) {i j : Usize}
    (hi : startOf s = some i.val.toNat) (hj : endOf (blen b) e = some j.val.toNat)
    (hlt : i.val.toNat < j.val.toNat) (hjl : j.val.toNat ≤ blen b)
    (hc : cellAs (T := Ptr) w b.owner._0.id = some (.addr 0)) (hcs : Canons hs := by canons) :
    wp (slicePart b i j) (slicePost s e w b hs) w := by
  obtain ⟨a, bb, s', o, x, bl, hp, hfit, hx, hl, hbl⟩ := buf_view_into hb (by omega)
  have hbufs : Bufs w (.buf b :: hs) := ⟨⟨t, g0, hb⟩, by canons⟩
  have hx' : (t, (Handle.buf b).h) ∈ g0.held := held_of_bufsAt hb (List.mem_cons_self ..)
  have hxl : (Handle.buf b).h ∈ g0.handles := List.mem_map.mpr ⟨_, hx', rfl⟩
  have hlt0 : ∀ c ∈ foot w hs, c < w.cells.length := foot_lt (forget hbufs)
  obtain ⟨hlive, ho, rest, hperm⟩ := hb
  unfold slicePart
  rw [wp_bind, wp_retain_null hc]
  simp only [Post.bind_ok]
  rw [hp, wp_bind, wp_add_in hx hl (by unfold blen at hjl hfit; omega)]
  simp only [Post.bind_ok]
  rw [wp_bind]
  refine wp_usize_sub_of (Nat.le_of_lt hlt) (fun z hz => ?_)
  simp only [Post.bind_ok]
  rw [wp_bind, wp_owner_new]
  simp only [Post.bind_ok, wp_pure]
  have hl2 := live_new_null (g' := ⟨g0.held ++ [(t, .buf (.into a bb s' (o + i.val.toNat))
      z.val.toNat ⟨w.cells.length⟩)], g0.over⟩) (lk := .free) hlive rfl rfl hxl hc
    (fun v h => by
      rw [hp] at h
      rw [hz]
      exact repBuf_part (.inl rfl) h hlt hjl)
    (by rw [hp]; rfl)
  have hg := grows_addCell w (.addr 0) .free
  refine ⟨i.val.toNat, j.val.toNat, hi, hj, Nat.le_of_lt hlt, hjl,
    ⟨⟨t, _, hl2, ho, rest, clone_perm hperm⟩, by canons⟩, ?_,
    spared_grow ⟨Nat.le_refl _, fun _ _ => .inl rfl⟩ hg hlt0, unmoved_of_alloc hg.alloc⟩
  simp only [view]
  rw [viewBytes_shape hg.alloc]
  show (bytesAt w (.into a bb s' (o + i.val.toNat)) z.val.toNat).map List.toArray =
    ((bytesAt w b.ptr b.len.val.toNat).map List.toArray).map (·.extract i.val.toNat j.val.toNat)
  have hbl' : bytesAt w (.into a bb s' o) b.len.val.toNat = some bl := by rw [← hp]; exact hbl
  rw [hz, bytesAt_part hbl' (Nat.le_of_lt hlt) hjl, hp, hbl']
  simp

/-- `slice` of a nonempty range when the cell of `b` holds a descriptor: the promotion, then a
new owner cell over the part. -/
theorem slice_part_desc {w : World} {b : IoBuf} {hs : List Handle} {g : Ghost} {t : Nat}
    {s e : core.ops.range.Bound Usize} (hb : BufsAt w (.buf b :: hs) t g) {i j : Usize}
    (hi : startOf s = some i.val.toNat) (hj : endOf (blen b) e = some j.val.toNat)
    (hlt : i.val.toNat < j.val.toNat) (hjl : j.val.toNat ≤ blen b)
    {slot : CellSlot} {d a bb s0 o : Nat} {x : Alloc}
    (hp : b.ptr = .into a bb s0 o) (hd : d % 2 = 1) (hd64 : d < 2 ^ 64)
    (hx : allocOf w a = some x) (hl : x.live = true)
    (hoe : o + b.len.val.toNat + (unpack64 d).tail = (unpack64 d).size)
    (hv : (Layout.mk (unpack64 d).size (unpack64 d).align).valid = true)
    (hsl : w.cells[b.owner._0.id]? = some slot)
    (hdec : (Cell.dec slot.value : Option Ptr) = some (.addr d)) (hcs : Canons hs := by canons) :
    wp (slicePart b i j) (slicePost s e w b hs) w := by
  obtain ⟨a', bb', s', o', x', bl, hp', hfit, -, -, hbl⟩ := buf_view_into hb (by omega)
  rw [hp] at hp'
  cases hp'
  have hxh : (t, (Handle.buf b).h) ∈ g.held := held_of_bufsAt hb (List.mem_cons_self ..)
  have hbufs : Bufs w (.buf b :: hs) := ⟨⟨t, g, hb⟩, by canons⟩
  have hlt' : b.owner._0.id < w.cells.length := (List.getElem?_eq_some_iff.mp hsl).1
  have hlt0 : ∀ c ∈ foot w hs, c < w.cells.length := foot_lt (forget hbufs)
  unfold slicePart
  rw [wp_bind, wp_retain_desc hp hd hd64 hx hl hoe hv hsl hdec]
  simp only [Post.bind_ok]
  have hxP : allocOf (promW w b.owner._0.id slot (.into a bb s0 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩) a = some x := by
    rw [promW_eq, (setWord_promU 2 _ _ hsl hdec).alloc]
    exact (ext_refsW w 2 _ _).alloc hx
  rw [hp, wp_bind, wp_add_in hxP hl (by unfold blen at hjl hfit; omega)]
  simp only [Post.bind_ok]
  rw [wp_bind]
  refine wp_usize_sub_of (Nat.le_of_lt hlt) (fun z hz => ?_)
  simp only [Post.bind_ok]
  rw [wp_bind, wp_owner_new]
  simp only [Post.bind_ok, wp_pure]
  rw [promW_eq, ← refsP_one_two]
  obtain ⟨hlive, ho, rest, hperm⟩ := hb
  -- The reference of `b`: the record with count 1.
  have hl1 := live_desc_record (base := .into a bb s0 0)
    (lay := ⟨(unpack64 d).size, (unpack64 d).align⟩) hlive hxh hp hd hsl hdec rfl rfl
  generalize hg1 : (⟨g.held, g.over.filter (keepOver D (cellsOf w) (cellsOf (refsW w 1
    (.into a bb s0 0) ⟨(unpack64 d).size, (unpack64 d).align⟩)))⟩ : Ghost) = g1 at hl1
  have hg1h : g1.held = g.held := by rw [← hg1]
  have hg1o : ∀ e ∈ g1.over, e ∈ g.over := by
    rw [← hg1]
    exact fun e he => (List.mem_filter.mp he).1
  -- The token of the slice: the count step to 2.
  have hlt1 : b.owner._0.id <
      (refsW w 1 (.into a bb s0 0) ⟨(unpack64 d).size, (unpack64 d).align⟩).cells.length := by
    rw [refsW_length]; omega
  have hk : (promU w 1 b.owner._0.id slot (.into a bb s0 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩).cells[w.cells.length]? =
      some ⟨Cell.enc (1 : Usize), .free⟩ := by
    unfold promU World.setCell
    rw [List.getElem?_set_ne (by omega), refsW_count]
  have hup := countUp_fetch_add hk (by decide)
  have hrec1 : Rep.recordAt D (promU w 1 b.owner._0.id slot (.into a bb s0 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩) (refsP w 1) =
      some (w.cells.length + 1, ⟨⟨w.cells.length⟩,
        .native (.into a bb s0 0) ⟨(unpack64 d).size, (unpack64 d).align⟩⟩) := by
    rw [recordAt_shape (setWord_promU 1 _ _ hsl hdec).alloc]
    exact recordAt_refsW w 1 _ _
  have hxw1 : wordOf (promU w 1 b.owner._0.id slot (.into a bb s0 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩) (Handle.buf b).h = some (refsP w 1) := by
    show Rep.cellAs (promU w 1 b.owner._0.id slot _ _) b.owner._0.id = some (refsP w 1)
    unfold Rep.cellAs promU World.setCell
    rw [List.getElem?_set_self hlt1, Option.bind_some, Cell.dec_enc]
  have hl2 := live_count_up hl1 (by rw [hg1h]; exact hxh) hxw1 (fun _ _ _ _ e => nomatch e) hrec1
    hup (by decide)
  change Live D (upAt (promU w 1 b.owner._0.id slot (.into a bb s0 0)
    ⟨(unpack64 d).size, (unpack64 d).align⟩) w.cells.length 1 .free,
    upGhost g1 t (refsP w 1)) at hl2
  -- The new owner cell turns the token into the part.
  have hcw2 : Rep.cellAs (T := Ptr) (upAt (promU w 1 b.owner._0.id slot (.into a bb s0 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩) w.cells.length 1 .free) b.owner._0.id =
      some (refsP w 1) := by
    unfold upAt
    rw [ptr_count hk]
    exact hxw1
  have hl3 := live_new_owner (g' := ⟨g1.held ++ [(t, .buf (.into a bb s0 (o + i.val.toNat))
      z.val.toNat ⟨(upAt (promU w 1 b.owner._0.id slot (.into a bb s0 0)
        ⟨(unpack64 d).size, (unpack64 d).align⟩) w.cells.length 1 .free).cells.length⟩)],
      g1.over⟩) (held := g1.held) (lk := .free) hl2 rfl rfl rfl
    (List.mem_map.mpr ⟨_, by rw [hg1h]; exact hxh, rfl⟩) hcw2 (by rw [refsP_into]; rfl)
    (fun v h => by
      rw [hp] at h
      rw [hz]
      exact repBuf_part (.inr ⟨_, _, _, refsP_into w 1⟩) h hlt hjl)
    (by rw [hp]; rfl)
  rw [← promU_two w slot _ _ hlt'] at hl3
  -- What the slice leaves of the world.
  have hE2 := ext_refsW w 2 (.into a bb s0 0) ⟨(unpack64 d).size, (unpack64 d).align⟩
  have hsw2 := setWord_promU 2 (.into a bb s0 0) ⟨(unpack64 d).size, (unpack64 d).align⟩ hsl hdec
  have hg3 := grows_addCell (promU w 2 b.owner._0.id slot (.into a bb s0 0)
    ⟨(unpack64 d).size, (unpack64 d).align⟩) (refsP w 1) .free
  have hU1 := (keeps_unmoved_ext hbufs ⟨_, show ((w.cells ++ [_]) ++ [_]) = w.cells ++ _ by
    rw [List.append_assoc]⟩ : Keeps _ w (refsW w 2 (.into a bb s0 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩) ∧ _).2
  have hU : Unmoved (.buf b :: hs) w ((promU w 2 b.owner._0.id slot (.into a bb s0 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩).addCell ⟨Cell.enc (refsP w 1), .free⟩) :=
    fun h hh => ((unmoved_of_alloc hg3.alloc) h hh).trans
      (((unmoved_of_alloc hsw2.alloc) h hh).trans (hU1 h hh))
  have hst := stays_cloneDesc (fp := [b.owner._0.id]) (w := w) slot (.into a bb s0 0)
    ⟨(unpack64 d).size, (unpack64 d).align⟩ ⟨Cell.enc (refsP w 1), .free⟩
    (List.mem_singleton_self _)
  have hown := owner_not_mem_foot hbufs
  refine ⟨i.val.toNat, j.val.toNat, hi, hj, Nat.le_of_lt hlt, hjl,
    ⟨⟨t, _, hl3, fun ⟨y, hy⟩ => ho ⟨y, hg1o _ hy⟩, rest, ?_⟩, by canons⟩, ?_, ?_, hU⟩
  · rw [← hg1h] at hperm
    exact clone_perm hperm
  · have hbl' : bytesAt w (.into a bb s0 o) b.len.val.toNat = some bl := by rw [← hp]; exact hbl
    have hpart := bytesAt_part hbl' (Nat.le_of_lt hlt) hjl
    have h1 := hE2.bytesAt (p := .into a bb s0 (o + i.val.toNat))
      (n := j.val.toNat - i.val.toNat) (show bytesAt (cellsOf w) _ _ = _ from hpart)
    simp only [view]
    show (bytesAt _ (.into a bb s0 (o + i.val.toNat)) z.val.toNat).map List.toArray =
      ((bytesAt w b.ptr b.len.val.toNat).map List.toArray).map (·.extract i.val.toNat j.val.toNat)
    rw [bytesAt_shape hg3.alloc, bytesAt_shape hsw2.alloc, hz]
    rw [show bytesAt (refsW w 2 (.into a bb s0 0) ⟨(unpack64 d).size, (unpack64 d).align⟩) =
      bytesAt (cellsOf (refsW w 2 (.into a bb s0 0) ⟨(unpack64 d).size, (unpack64 d).align⟩))
      from rfl, h1, hp, hbl']
    simp
  · refine ⟨hst.2.2.2.2.2.2.2.2.2.1, fun c hc => .inl ?_⟩
    apply hst.2.2.2.2.2.2.2.2.2.2 c (hlt0 c hc)
    intro hm
    rw [List.mem_singleton] at hm
    exact hown (hm ▸ hc)

/--
`slice` of `Std/BufferLawsOps.lean` over the generated `IoBuf::slice`: a new handle of the bytes
`[i, j)`, `i` and `j` the indices `resolve_range` makes of the bounds `s` and `e`.
Premises: `b` valid with `hs`, the bounds and the drop of the range are plain values.
Outcomes: ok with `i <= j <= blen b`, the new handle valid beside `b` and `hs`, `hs` spared and
every view unmoved, for every owner word (an empty range makes an empty handle); a panic exactly
when a bound overflows, `i > j` or `j > blen b`; a crash only for a nonempty range on a record
word whose count is above `MAX_REFCOUNT` (the abort after the increment), so `b` is not `Lone`,
in a world that `Stays` outside the cells of `b`. No undefined behaviour, no divergence.
-/
theorem slice {R : Type} [core.marker.Destruct R] [core.ops.range.RangeBounds R Usize]
    {w : World} {b : IoBuf} {hs : List Handle} {s e : core.ops.range.Bound Usize} (r : R)
    (hs1 : core.ops.range.RangeBounds.start_bound r = pure s)
    (he1 : core.ops.range.RangeBounds.end_bound r = pure e)
    (hd : core.marker.Destruct.drop_glue r = pure ()) (hb : Bufs w (.buf b :: hs)) :
    wp (IoBuf.slice b r)
      { ok := fun c w' => ∃ i j, startOf s = some i ∧ endOf (blen b) e = some j
          ∧ i ≤ j ∧ j ≤ blen b ∧ Bufs w' (.buf c :: .buf b :: hs)
          ∧ view w' (.buf c) = (view w (.buf b)).map (·.extract i j)
          ∧ Spared hs w w' ∧ Unmoved (.buf b :: hs) w w'
        panic := ¬ ∃ i j, startOf s = some i ∧ endOf (blen b) e = some j ∧ i ≤ j ∧ j ≤ blen b
        crash := fun w' => ∃ i j, startOf s = some i ∧ endOf (blen b) e = some j ∧ i ≠ j
          ∧ ¬ Lone w b ∧ Stays (foot w [.buf b]) w w' } w := by
  show wp _ (slicePost s e w b hs) w
  have hbufs := hb
  obtain ⟨⟨t, g, hbg⟩, hcn⟩ := hb
  unfold IoBuf.slice
  rw [wp_bind]
  refine wp_resolve_range b.len r hs1 he1 hd (fun i j hi hj hij hjl => ?_) id
  simp only [Post.bind_ok]
  by_cases hij' : i = j
  · -- An empty range: a new empty handle.
    subst hij'
    simp only [beq_self_eq_true, ↓reduceIte]
    rw [wp_bind]
    refine wp_mono (default_buf hbufs) (fun c w' ⟨hbc, hvc, hkeep, hunm⟩ => ?_)
      (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
    simp only [Post.bind_ok, wp_pure]
    refine ⟨i.val.toNat, i.val.toNat, hi, hj, Nat.le_refl _, hjl, hbc, ?_,
      spared_of_keeps (keeps_tail hkeep), hunm⟩
    have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
    obtain ⟨word, -, hrb⟩ := any_some_of (show (Rep.cellAs (T := Ptr) (lessOf w g)
      b.owner._0.id).any (repBuf D (lessOf w g) b.ptr b.len.val.toNat) = true from hrep)
    obtain ⟨-, hbs, -⟩ := repBuf_fits hrb
    rw [show lessOf w g = cellsLess D (cellsOf w) g.over from rfl, bytesAt_cellsLess] at hbs
    obtain ⟨bl, hbl⟩ := Option.isSome_iff_exists.mp hbs
    rw [hvc]
    simp only [view]
    show some #[] = ((bytesAt w b.ptr b.len.val.toNat).map List.toArray).map _
    rw [hbl]
    simp
  · -- A nonempty range: the reference of the part.
    have hne : (i == j) = false := by simp [hij']
    simp only [hne, Bool.false_eq_true, ↓reduceIte]
    have hlt : i.val.toNat < j.val.toNat := by
      have : i.val.toNat ≠ j.val.toNat := fun h => hij' (usize_ext h)
      omega
    show wp (slicePart b i j) _ w
    obtain ⟨word, hcw, h0 |
      ⟨d, a, bb, s', o, x, slot, rfl, hp, hd', hd64, hx, hl, hoe, hv, hsl, hdec⟩ |
      ⟨rr, rv, u, lk, hrec, hk⟩⟩ := clone_word_cases hbg
    · subst h0
      exact slice_part_null hbg hi hj hlt hjl hcw
    · exact slice_part_desc hbg hi hj hlt hjl hp hd' hd64 hx hl hoe hv hsl hdec
    · exact slice_part_record hbg hi hj hlt hjl hcw hrec hk

end Commonware.LawProof
