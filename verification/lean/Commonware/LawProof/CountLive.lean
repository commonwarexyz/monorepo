import Commonware.LawProof.CountStep

/-!
# The count step in the counting layer (K, `Live`)

`Live` (`Core/RawConcRep.lean`) checks `Inv` at the world with every reference past the limit
taken back (`cellsLess`): each such reference lowers its count cell by one. A `fetch_add` of one
count commutes with that lowering, so the step of `CountStep.lean` is a step of the lowered
worlds too.

```text
 raw world w           cell k = v         fetch_add       cell k = v + 1
 lowered (cellsLess)   cell k = v - m     the same step   cell k = v - m + 1   (m <= v)
```

`m` is the number of references past the limit that count in `k`.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-! ## Lowering a count -/

theorem usize_toNat {m : Nat} (h : m < 2 ^ 64) : (usize m).val.toNat = m := by
  unfold usize
  simp [Nat.mod_eq_of_lt h]

theorem countAt_lowerCount (v : World) (c : Nat) (d : Atomic Usize) :
    countAt (lowerCount v c) d = if d.id = c then (countAt v d).map (· - 1) else countAt v d := by
  unfold lowerCount
  split
  · rename_i slot u hs hu
    by_cases hdc : d.id = c
    · rw [ite_eq_left_of_eq_true _ _ (eq_true hdc)]
      have hlt : c < v.cells.length := (List.getElem?_eq_some_iff.mp hs).1
      have hcu : countAt v d = some u.val.toNat := by
        unfold countAt; rw [hdc, hu]; rfl
      rw [hcu]
      unfold countAt cellAs
      simp only [hdc, List.getElem?_set_self hlt, Option.bind_some, Cell.dec_enc, Option.map_some]
      rw [usize_toNat (by have := u.val.toNat_lt; omega)]
    · rw [ite_eq_right_of_eq_false _ _ (eq_false hdc)]
      unfold countAt cellAs
      simp only [List.getElem?_set_ne (Ne.symm hdc)]
  · rename_i hn
    by_cases hdc : d.id = c
    · rw [ite_eq_left_of_eq_true _ _ (eq_true hdc)]
      have : countAt v d = none := by
        unfold countAt
        rw [hdc]
        cases hc : cellAs (T := Usize) v c with
        | none => rfl
        | some u =>
          exfalso
          cases hs : v.cells[c]? with
          | none => unfold cellAs at hc; rw [hs] at hc; cases hc
          | some slot => exact hn slot u hs hc
      rw [this]
      rfl
    · rw [ite_eq_right_of_eq_false _ _ (eq_false hdc)]

/-- The number of references past the limit that count in cell `c`. -/
def overIn (D' : Decoders) (w0 : World) (over : List (Nat × H)) (c : Nat) : Nat :=
  (over.filter fun e => overCell D' w0 e.2 == some c).length

theorem countAt_foldl_lower (D' : Decoders) (w0 : World) (d : Atomic Usize) :
    ∀ (over : List (Nat × H)) (v : World),
      countAt (over.foldl (fun v e => match overCell D' w0 e.2 with
        | some c => lowerCount v c
        | none => v) v) d = (countAt v d).map (· - overIn D' w0 over d.id)
  | [], v => by
    simp only [List.foldl_nil, overIn, List.filter_nil, List.length_nil, Nat.sub_zero]
    cases countAt v d <;> rfl
  | e :: es, v => by
    rw [List.foldl_cons, countAt_foldl_lower D' w0 d es]
    have hm : overIn D' w0 (e :: es) d.id =
        overIn D' w0 es d.id + (if overCell D' w0 e.2 = some d.id then 1 else 0) := by
      unfold overIn
      by_cases he : overCell D' w0 e.2 = some d.id
      · simp [he]
      · simp [he]
    rw [hm]
    cases ho : overCell D' w0 e.2 with
    | none =>
      simp only [reduceCtorEq, ite_false, Nat.add_zero]
    | some c =>
      simp only [countAt_lowerCount]
      by_cases hdc : d.id = c
      · subst hdc
        simp only [ite_true]
        cases countAt v d with
        | none => rfl
        | some x => simp only [Option.map_some, Option.some.injEq]; omega
      · have : ¬ (some c = some d.id) := fun e => hdc (Option.some.inj e).symm
        simp only [hdc, this, ite_false, Nat.add_zero]

theorem countAt_cellsLess (D' : Decoders) (w : World) (over : List (Nat × H)) (d : Atomic Usize) :
    countAt (cellsLess D' (cellsOf w) over) d =
      (countAt w d).map (· - overIn D' (cellsOf w) over d.id) :=
  countAt_foldl_lower D' (cellsOf w) d over (cellsOf w)

/-! ## The raw step and the lowered step -/

/-- `fetch_add(1)` on a count cell that holds `u`, below `usize::MAX`, is a count step. -/
theorem countUp_fetch_add {w : World} {k : Nat} {u : Usize} {lk : LockState}
    (hk : w.cells[k]? = some ⟨Cell.enc u, lk⟩) (hu : u.val.toNat + 1 < 2 ^ 64) :
    CountUp w (w.setCell k ⟨Cell.enc (Atomic.wrapAdd u (1 : Usize)), lk⟩) k u.val.toNat := by
  have hlt : k < w.cells.length := (List.getElem?_eq_some_iff.mp hk).1
  have hval : (Atomic.wrapAdd u (1 : Usize)).val.toNat = u.val.toNat + 1 := by
    have e := Atomic.toInt_wrapAdd u (1 : Usize) (by
      unfold RInt.InRange
      have h1 : RInt.toInt u = (u.val.toNat : Int) := rfl
      have h2 : RInt.toInt (1 : Usize) = 1 := rfl
      rw [h1, h2]
      simp only [RInt.minVal, RInt.maxVal, RInt.lo, RInt.hi, RInt.signed, RInt.bits,
        Bool.false_eq_true, ↓reduceIte]
      constructor <;> omega)
    have e2 : ((Atomic.wrapAdd u (1 : Usize)).val.toNat : Int) = (u.val.toNat : Int) + 1 := e
    omega
  refine ⟨fun a => ?_, fun a => ?_, by simp [World.setCell], fun c hc => ?_, ?_, ?_⟩
  · unfold allocOf cellAs
    by_cases hak : a = k
    · subst hak
      simp only [World.setCell, List.getElem?_set_self hlt, hk, Option.bind_some]
      rw [alloc_dec_enc_usize, alloc_dec_enc_usize]
    · simp only [World.setCell, List.getElem?_set_ne (Ne.symm hak)]
  · unfold cellAs
    by_cases hak : a = k
    · subst hak
      simp only [World.setCell, List.getElem?_set_self hlt, hk, Option.bind_some]
      rw [ptr_dec_enc_usize, ptr_dec_enc_usize]
    · simp only [World.setCell, List.getElem?_set_ne (Ne.symm hak)]
  · unfold countAt cellAs
    simp only [World.setCell, List.getElem?_set_ne (Ne.symm hc)]
  · unfold countAt cellAs
    simp [hk]
  · unfold countAt cellAs
    simp only [World.setCell, List.getElem?_set_self hlt, Option.bind_some, Cell.dec_enc,
      Option.map_some, hval]

theorem overCell_shape {D' : Decoders} {w w' : World} (ha : ∀ a, allocOf w' a = allocOf w a) :
    overCell D' w' = overCell D' w := by
  funext h
  cases h <;> simp only [overCell, recordAt_shape ha]

/-- A count step of the raw cells is a count step of the cells with the references past the limit
taken back, when those references do not outnumber the count. -/
theorem countUp_lower {D' : Decoders} {w w' : World} {k v : Nat} (hu : CountUp w w' k v)
    (over : List (Nat × H)) (hm : overIn D' (cellsOf w) over k ≤ v) :
    CountUp (cellsLess D' (cellsOf w) over) (cellsLess D' (cellsOf w') over) k
      (v - overIn D' (cellsOf w) over k) := by
  have ha : ∀ a, allocOf (cellsOf w') a = allocOf (cellsOf w) a := hu.alloc
  have hin : ∀ c, overIn D' (cellsOf w') over c = overIn D' (cellsOf w) over c := by
    intro c
    unfold overIn
    rw [overCell_shape ha]
  refine ⟨fun a => ?_, fun a => ?_, ?_, fun c hc => ?_, ?_, ?_⟩
  · rw [allocOf_cellsLess, allocOf_cellsLess]
    exact hu.alloc a
  · rw [cellAs_ptr_cellsLess, cellAs_ptr_cellsLess]
    exact hu.ptr a
  · have e1 : (cellsLess D' (cellsOf w') over).cells.length = w'.cells.length :=
      (foldl_lowerCount D' (cellsOf w') over (cellsOf w')).2
    have e2 : (cellsLess D' (cellsOf w) over).cells.length = w.cells.length :=
      (foldl_lowerCount D' (cellsOf w) over (cellsOf w)).2
    rw [e1, e2]
    exact hu.len
  · rw [countAt_cellsLess, countAt_cellsLess, hin]
    exact congrArg _ (hu.other c hc)
  · rw [countAt_cellsLess]
    show (countAt w ⟨k⟩).map _ = _
    rw [hu.old]
    rfl
  · rw [countAt_cellsLess, hin]
    show (countAt w' ⟨k⟩).map _ = _
    rw [hu.new]
    simp only [Option.map_some, Option.some.injEq]
    omega

/-! ## The counting layer -/

/-- Dropping references that take no count back leaves the lowered cells unchanged. -/
theorem foldl_lower_filter {D' : Decoders} (w0 : World) (p : Nat × H → Bool) :
    ∀ (over : List (Nat × H)) (v : World),
      (∀ e ∈ over, p e = false → overCell D' w0 e.2 = none) →
      (over.filter p).foldl (fun v e => match overCell D' w0 e.2 with
        | some c => lowerCount v c
        | none => v) v =
      over.foldl (fun v e => match overCell D' w0 e.2 with
        | some c => lowerCount v c
        | none => v) v
  | [], _, _ => rfl
  | e :: es, v, h => by
    by_cases hp : p e = true
    · rw [List.filter_cons_of_pos hp, List.foldl_cons, List.foldl_cons]
      exact foldl_lower_filter w0 p es _ fun e' he' => h e' (List.mem_cons_of_mem _ he')
    · have hn := h e (List.mem_cons_self ..) (by simpa using hp)
      rw [List.filter_cons_of_neg hp, List.foldl_cons]
      simp only [hn]
      exact foldl_lower_filter w0 p es _ fun e' he' => h e' (List.mem_cons_of_mem _ he')

/-- An `Arc` or `Weak` that a handle names counts in no cell that a record counts in. -/
theorem arc_ne_count {D' : Decoders} {w : World} {l : List H} (hs : Separate D' w l = true)
    {r : Nat} {rec : RecordV} (hrr : (r, rec) ∈ records D' w l) {h : H} (hh : h ∈ l) {c : Nat}
    (hc : arcCell h = some c) : c ≠ rec.refs.id := by
  unfold Separate at hs
  simp only [Bool.and_eq_true, List.all_eq_true] at hs
  have hd := allDistinct_nodup hs.1.1.1.2
  rw [List.nodup_append] at hd
  intro he
  have hk : rec.refs.id ∈ ownerCells l ++ dedup ((countCells D' w l).map (·.1)) :=
    List.mem_append_right _ (mem_dedup.mpr (mem_countCells_record hrr))
  have hcz : c ∈ dedup (arcCells l) := mem_dedup.mpr (List.mem_filterMap.mpr ⟨h, hh, hc⟩)
  exact hd.2.2 _ hk _ hcz he.symm

/-- The `Arc` references among entries: a token adds none, and dropping entries that are no
reference of `c` removes none. -/
theorem arcRefs_step (held over : List (Nat × H)) (extra : Nat × H) (hex : arcCell extra.2 = none)
    (p : Nat × H → Bool) (c : Atomic Usize)
    (hp : ∀ e ∈ over, (e.2 == H.arc c) = true → p e = true) :
    arcRefs (held ++ [extra] ++ over.filter p) c = arcRefs (held ++ over) c := by
  unfold arcRefs
  have hx : (extra.2 == H.arc c) = false := by
    rcases extra with ⟨_, e2⟩
    cases e2 <;> simp_all [arcCell]
  have hf : (over.filter p).filter (fun e => e.2 == H.arc c) =
      over.filter (fun e => e.2 == H.arc c) := by
    rw [List.filter_filter]
    apply List.filter_congr
    intro e he
    by_cases hq : (e.2 == H.arc c) = true
    · rw [hq, hp e he hq]; rfl
    · simp only [Bool.not_eq_true] at hq
      rw [hq]; rfl
  simp only [List.filter_append, List.length_append, List.filter_cons, hx, List.filter_nil,
    hf]
  simp

theorem arcRefs_token (held : List (Nat × H)) (extra : Nat × H) (hex : arcCell extra.2 = none)
    (c : Atomic Usize) : arcRefs (held ++ [extra]) c = arcRefs held c := by
  have := arcRefs_step held [] extra hex (fun _ => true) c (fun _ he => nomatch he)
  simpa using this

theorem countAt_cellsOf (w : World) (c : Atomic Usize) : countAt (cellsOf w) c = countAt w c :=
  rfl

/-- The ghost after a count step by task `i`: one more token of the record, held by `i`. -/
def upGhost (g : Ghost) (i : Nat) (word : Ptr) : Ghost :=
  ⟨g.held ++ [(i, .token word)], g.over⟩

/-- (K) `fetch_add(1)` on the count of a record that task `i` names through a held handle `x`
(not an `IoBufMut`), when the old count is at most `MAX_REFCOUNT` (`clone_shared` does not
abort): the counting layer holds with one more token of the record held by `i`. -/
theorem live_count_up {w w' : World} {g : Ghost} {i : Nat} {x : H} {word : Ptr} {r : Nat}
    {rec : RecordV} {v : Nat} (hl : Live D (w, g)) (hx : (i, x) ∈ g.held)
    (hxw : wordOf w x = some word) (hxm : ∀ p n cap wd, x ≠ .bufMut p n cap wd)
    (hrec : recordAt D w word = some (r, rec)) (hu : CountUp w w' rec.refs.id v)
    (hv : v ≤ isizeMax) : Live D (w', upGhost g i word) := by
  obtain ⟨hinv, harc, hok⟩ := hl
  change Rep.Inv D (cellsLess D (cellsOf w) g.over) g.handles = true at hinv
  change arcsOk D (cellsOf w) g = true at harc
  have haW : ∀ a, allocOf (cellsLess D (cellsOf w) g.over) a = allocOf w a :=
    allocOf_cellsLess D w g.over
  have hwW : ∀ h, wordOf (cellsLess D (cellsOf w) g.over) h = wordOf w h := fun h => by
    cases h <;> simp only [wordOf, cellAs_ptr_cellsLess]
  have hxl : x ∈ (w, g).2.handles := List.mem_map.mpr ⟨(i, x), hx, rfl⟩
  have hxw' : wordOf (cellsLess D (cellsOf w) g.over) x = some word := (hwW x).trans hxw
  have hrec' : recordAt D (cellsLess D (cellsOf w) g.over) word = some (r, rec) := by
    rw [recordAt_shape haW]; exact hrec
  obtain ⟨-, hco, -, -, hsep⟩ := inv_parts hinv
  have hwords : word ∈ g.handles.filterMap (wordOf (cellsLess D (cellsOf w) g.over)) :=
    List.mem_filterMap.mpr ⟨x, hxl, hxw'⟩
  have hcnt := countsOk_word hco hwords hrec'
  have hlow : countAt (cellsLess D (cellsOf w) g.over) rec.refs =
      some (v - overIn D (cellsOf w) g.over rec.refs.id) := by
    rw [countAt_cellsLess, (countAt_id rfl).trans hu.old]
    rfl
  have hpos : 1 ≤ tokens D (cellsLess D (cellsOf w) g.over) g.handles r := by
    unfold tokens
    obtain ⟨⟨b0, s0, hw0⟩, -, -⟩ := recordAt_spec hrec
    have : 0 < (g.handles.filter fun h =>
        recordId (wordOf (cellsLess D (cellsOf w) g.over) h) == some r).length :=
      List.length_filter_pos_iff.mpr ⟨x, hxl, by simp [hxw', hw0, recordId]⟩
    omega
  have hm : overIn D (cellsOf w) g.over rec.refs.id ≤ v := by
    rw [hlow] at hcnt
    have := Option.some.inj hcnt
    omega
  have hu' := countUp_lower (D' := D) hu g.over hm
  have hinv' := inv_count_up hinv hu' hxl hxw' hxm hrec' (by simp only [maxRefcount]; omega)
  have hrr : (r, rec) ∈ records D (cellsLess D (cellsOf w) g.over) g.handles :=
    mem_records (List.mem_append_left _ hwords) hrec'
  have hsh : countCells D (cellsLess D (cellsOf w) g.over) g.handles =
      countCells D (cellsOf w) g.handles :=
    countCells_shape (fun a => allocOf_cellsLess D w g.over a) (fun h _ => hwW h)
  have hkc : rec.refs.id ∈ (countCells D (cellsOf w) g.handles).map (·.1) := by
    have h1 := mem_countCells_record hrr
    rwa [hsh] at h1
  have hcc : countCells D (cellsOf w') (upGhost g i word).handles =
      countCells D (cellsOf w) g.handles := by
    have hl1 : (upGhost g i word).handles = g.handles ++ [.token word] := by
      simp [upGhost, Ghost.handles]
    have hw1 : ∀ h ∈ g.handles ++ [.token word], wordOf (cellsOf w') h = wordOf (cellsOf w) h :=
      fun h _ => hu.word h
    have ha1 : ∀ a, allocOf (cellsOf w') a = allocOf (cellsOf w) a := fun a => hu.alloc a
    rw [hl1, countCells_shape ha1 hw1]
    exact countCells_dup hxl (by simp only [wordOf]; exact hxw.symm) (fun _ h => nomatch h)
  have e1 : ∀ c : Atomic Usize,
      arcRefs (g.held ++ [(i, .token word)] ++ g.over) c = arcRefs (g.held ++ g.over) c :=
    fun c => by
      have := arcRefs_step g.held g.over (i, .token word) rfl (fun _ => true) c
        (fun _ _ _ => rfl)
      rwa [List.filter_eq_self.mpr (fun _ _ => rfl)] at this
  have e2 : ∀ c, arcRefs (g.held ++ [(i, .token word)]) c = arcRefs g.held c :=
    fun c => arcRefs_token _ _ rfl c
  refine ⟨?_, ?_, hok⟩
  · show Rep.Inv D (cellsLess D (cellsOf w') g.over)
      ((g.held ++ [((i, .token word) : Nat × H)]).map (·.2)) = true
    rw [List.map_append]
    exact hinv'
  · have hl1 : (upGhost g i word).handles = g.handles ++ [.token word] := by
      simp [upGhost, Ghost.handles]
    have hov : overApart D (cellsOf w') (upGhost g i word) = overApart D (cellsOf w) g := by
      refine overApart_congr (fun y => ?_) rfl (fun a => hu.alloc a) (fun a => hu.ptr a) hu.len
      rw [hl1, heldClaims_append, List.mem_append]
      refine ⟨fun hy => hy.elim id fun hy => ?_, .inl⟩
      rw [heldClaims_cons, claimsH_token (w := cellsOf w) hrec] at hy
      rcases List.mem_append.mp hy with hy | hy
      · exact mem_heldClaims.mpr
          ⟨x, hxl, recordClaims_sub_of_word (w := cellsOf w) hxw hrec hxm hy⟩
      · cases hy
    unfold arcsOk at harc ⊢
    rw [Bool.and_eq_true] at harc ⊢
    obtain ⟨harc, hapart⟩ := harc
    refine ⟨?_, hov.trans hapart⟩
    have hap : ∀ e ∈ g.over, ((arcCell e.2).all fun c =>
        !((countCells D (cellsOf w) g.handles).map (·.1)).contains c) = true := by
      intro e he
      exact (overApart_mem hapart he).1
    rw [List.all_eq_true] at harc ⊢
    have hne : ∀ (j : Nat) (h : H) (c : Atomic Usize), arcCell h = some c.id →
        (j, h) ∈ g.held ++ g.over → c.id ≠ rec.refs.id := by
      intro j h c hc hm
      rcases List.mem_append.mp hm with hm | hm
      · exact arc_ne_count hsep hrr (List.mem_map.mpr ⟨_, hm, rfl⟩) hc
      · have h1 := hap (j, h) hm
        simp only [hc, Option.all_some] at h1
        intro heq
        rw [heq] at h1
        simp [hkc] at h1
    intro e he
    simp only [upGhost, List.mem_append, List.mem_singleton] at he
    rcases e with ⟨j, h⟩
    rcases he with (he | he) | he
    · have h0 := harc (j, h) (List.mem_append_left _ he)
      have hm : (j, h) ∈ g.held ++ g.over := List.mem_append_left _ he
      cases h with
      | arc c =>
        have hc := hne j _ c rfl hm
        simp only at h0
        simp only [upGhost, e1 c, e2 c, countAt_cellsOf, hu.other c hc]
        exact h0
      | weak c =>
        have hc := hne j _ c rfl hm
        simp only at h0
        simp only [upGhost, e1 c, countAt_cellsOf, hu.other c hc]
        exact h0
      | _ => rfl
    · cases he
      rfl
    · have h0 := harc (j, h) (List.mem_append_right _ he)
      have hm : (j, h) ∈ g.held ++ g.over := List.mem_append_right _ he
      cases h with
      | arc c =>
        have hc := hne j _ c rfl hm
        simp only at h0
        simp only [upGhost, e1 c, e2 c, countAt_cellsOf, hu.other c hc]
        exact h0
      | weak c =>
        have hc := hne j _ c rfl hm
        simp only at h0
        simp only [upGhost, e1 c, countAt_cellsOf, hu.other c hc]
        exact h0
      | _ => rfl

/-- A held entry that is no `Arc` reference or `Weak` counts no reference. -/
theorem arcRefs_snoc {held over : List (Nat × H)} {e : Nat × H} (he : arcCell e.2 = none)
    (c : Atomic Usize) : arcRefs (held ++ [e] ++ over) c = arcRefs (held ++ over) c := by
  have hne : e.2 ≠ .arc c := fun h => by rw [h] at he; simp [arcCell] at he
  unfold arcRefs
  simp only [List.filter_append, List.length_append, List.filter_cons, List.filter_nil]
  have : (e.2 == H.arc c) = false := by simpa using hne
  simp [this]

/-- Dropping a held entry that is no `Arc` reference or `Weak` keeps `arcsOk`. -/
theorem arcsOk_drop {D' : Decoders} {v : World} {held over : List (Nat × H)} {e : Nat × H}
    (he : arcCell e.2 = none) (h : arcsOk D' v ⟨held ++ [e], over⟩ = true) :
    arcsOk D' v ⟨held, over⟩ = true := by
  have hr2 : ∀ c, arcRefs (held ++ [e]) c = arcRefs held c := fun c => arcRefs_token held e he c
  unfold arcsOk at h ⊢
  dsimp only at h ⊢
  rw [Bool.and_eq_true] at h ⊢
  refine ⟨?_, ?_⟩
  · rw [List.all_eq_true] at h ⊢
    intro x hx
    have h0 := h.1 x (by
      rcases List.mem_append.mp hx with hx | hx
      · exact List.mem_append_left _ (List.mem_append_left _ hx)
      · exact List.mem_append_right _ hx)
    rcases x with ⟨j, y⟩
    cases y with
    | arc c => simp only [arcRefs_snoc he, hr2] at h0 ⊢; exact h0
    | weak c => simp only [arcRefs_snoc he] at h0 ⊢; exact h0
    | _ => rfl
  · refine overApart_mono h.2 (fun _ he => he)
      (fun e he => overStays_same ((overApart_iff.mp h.2).2 e he)) (Nat.le_refl _) fun y hy => ?_
    obtain ⟨z, hz, hyz⟩ := mem_heldClaims.mp hy
    refine .inl (mem_heldClaims.mpr ⟨z, ?_, hyz⟩)
    unfold Ghost.handles at hz ⊢
    rw [List.map_append]
    exact List.mem_append_left _ hz

/-- Adding a held entry that is no `Arc` reference or `Weak` keeps `arcsOk` when each of its
claims is a held claim or shares its cell with every claim there of a reference past the limit. -/
theorem arcsOk_add {D' : Decoders} {v : World} {held over : List (Nat × H)} {e : Nat × H}
    (he : arcCell e.2 = none) (h : arcsOk D' v ⟨held, over⟩ = true)
    (hcl : ∀ y ∈ claimsH D' v e.2, y ∈ heldClaims D' v (held.map (·.2)) ∨
      ∀ x ∈ overClaimsOf D' v over, y.1 = x.1 → x.2.Shares y.2 = true) :
    arcsOk D' v ⟨held ++ [e], over⟩ = true := by
  have hr2 : ∀ c, arcRefs (held ++ [e]) c = arcRefs held c := fun c => arcRefs_token held e he c
  unfold arcsOk at h ⊢
  dsimp only at h ⊢
  rw [Bool.and_eq_true] at h ⊢
  refine ⟨?_, ?_⟩
  · rw [List.all_eq_true] at h ⊢
    intro x hx
    have hx' : x = e ∨ x ∈ held ++ over := by
      rcases List.mem_append.mp hx with hx | hx
      · rcases List.mem_append.mp hx with hx | hx
        · exact .inr (List.mem_append_left _ hx)
        · exact .inl (List.mem_singleton.mp hx)
      · exact .inr (List.mem_append_right _ hx)
    rcases hx' with rfl | hx'
    · rcases x with ⟨j, y⟩
      cases y with
      | arc c => simp [arcCell] at he
      | weak c => simp [arcCell] at he
      | _ => rfl
    · have h0 := h.1 x hx'
      rcases x with ⟨j, y⟩
      cases y with
      | arc c => simp only [arcRefs_snoc he, hr2] at h0 ⊢; exact h0
      | weak c => simp only [arcRefs_snoc he] at h0 ⊢; exact h0
      | _ => rfl
  · refine overApart_mono_shares h.2 (fun _ he => he)
      (fun e he => overStays_same ((overApart_iff.mp h.2).2 e he)) (Nat.le_refl _) fun y hy => ?_
    obtain ⟨z, hz, hyz⟩ := mem_heldClaims.mp hy
    unfold Ghost.handles at hz
    rw [List.map_append, List.mem_append] at hz
    rcases hz with hz | hz
    · exact .inl (mem_heldClaims.mpr ⟨z, hz, hyz⟩)
    · rw [List.map_cons, List.map_nil, List.mem_singleton] at hz
      subst hz
      exact hcl y hyz

end Commonware.LawProof
