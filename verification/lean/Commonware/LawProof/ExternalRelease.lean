import Commonware.LawProof.BytesDropLive

/-!
# The release of an external record: `IoBuf::drop` of the last token

An external record keeps a `Bytes`. The last token's release empties the record in place
(`drop_in_place`), drops the `Bytes`, then frees the record (`DropBuf.wp_release_external`).
The counting layer follows the same three steps: the `IoBuf` gives its place in the held list
to the `Bytes` (no other handle reaches the record), the record is emptied and later freed (no
handle reads it), and the `Bytes` drop is `bytes_drop_out`.

```text
 world   step                         ghost of task i
 w       the record r keeps bs        held = H1 ++ (i, buf b) :: H2
 w       (no step)                    held = H1 ++ (i, bytes bs) :: H2     inv_unbox
 w1      r emptied in place           the same                            live_blank
 w2      the Bytes drop               as bytes_drop_out leaves it
 w3      r freed                      the same                            live_free0
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## A record emptied in place, read through the lowered counts -/

/-- `v'` is `v` with the typed allocation of cell `r` emptied of its value: every other cell is
the same. -/
def Blanked (r : Nat) (v v' : World) : Prop :=
  v'.cells.length = v.cells.length ∧ (∀ c, c ≠ r → v'.cells[c]? = v.cells[c]?) ∧
    ∃ x ty val, allocOf v r = some x ∧ x.content = .typed ty val ∧
      allocOf v' r = some { x with content := .typed ty none }

section Blanked

variable {r : Nat}

theorem usize_none_of_alloc {v : World} {a : Nat} {x : Alloc} (hx : allocOf v a = some x) :
    cellAs (T := Usize) v a = none := by
  unfold allocOf cellAs at hx
  unfold cellAs
  cases hs : v.cells[a]? with
  | none => rfl
  | some s =>
    rw [hs] at hx
    simp only [Option.bind_some] at hx ⊢
    exact usize_dec_none_of_alloc hx

theorem ptr_none_of_alloc {v : World} {a : Nat} {x : Alloc} (hx : allocOf v a = some x) :
    cellAs (T := Ptr) v a = none := by
  unfold allocOf cellAs at hx
  unfold cellAs
  cases hs : v.cells[a]? with
  | none => rfl
  | some s =>
    rw [hs] at hx
    simp only [Option.bind_some] at hx ⊢
    exact ptr_dec_none_of_alloc hx

theorem Blanked.alloc_ne {v v' : World} (h : Blanked r v v') {a : Nat} (ha : a ≠ r) :
    allocOf v' a = allocOf v a := by
  unfold allocOf cellAs; rw [h.2.1 a ha]

theorem Blanked.emptied {v v' : World} (h : Blanked r v v') : Emptied v v' r := by
  obtain ⟨-, hother, x, ty, val, hx, hcx, hx'⟩ := h
  refine ⟨fun a ha => by unfold allocOf cellAs; rw [hother a ha], ⟨x, ty, val, hx, hcx, hx'⟩,
    fun c => ?_⟩
  by_cases hc : c = r
  · subst hc; rw [usize_none_of_alloc hx, usize_none_of_alloc hx']
  · unfold cellAs; rw [hother c hc]

theorem Blanked.ptr {v v' : World} (h : Blanked r v v') (c : Nat) :
    cellAs (T := Ptr) v' c = cellAs (T := Ptr) v c := by
  obtain ⟨-, hother, x, ty, val, hx, -, hx'⟩ := h
  by_cases hc : c = r
  · subst hc; rw [ptr_none_of_alloc hx, ptr_none_of_alloc hx']
  · unfold cellAs; rw [hother c hc]

theorem Blanked.lowerCount {v v' : World} (h : Blanked r v v') (c : Nat) :
    Blanked r (lowerCount v c) (lowerCount v' c) := by
  obtain ⟨hlen, hother, x, ty, val, hx, hcx, hx'⟩ := h
  by_cases hc : c = r
  · subst hc
    have e1 : Rep.lowerCount v c = v := by
      unfold Rep.lowerCount; rw [usize_none_of_alloc hx]; cases v.cells[c]? <;> rfl
    have e2 : Rep.lowerCount v' c = v' := by
      unfold Rep.lowerCount; rw [usize_none_of_alloc hx']; cases v'.cells[c]? <;> rfl
    rw [e1, e2]
    exact ⟨hlen, hother, x, ty, val, hx, hcx, hx'⟩
  · have hcc : v'.cells[c]? = v.cells[c]? := hother c hc
    have hcu : cellAs (T := Usize) v' c = cellAs (T := Usize) v c := by unfold cellAs; rw [hcc]
    unfold Rep.lowerCount
    rw [hcc, hcu]
    split
    · refine ⟨by simp [hlen], fun c' hc' => ?_, x, ty, val, ?_, hcx, ?_⟩
      · simp only [List.getElem?_set, hlen]
        split
        · rfl
        · exact hother c' hc'
      · unfold allocOf cellAs at hx ⊢
        simp only [List.getElem?_set, if_neg hc]
        exact hx
      · unfold allocOf cellAs at hx' ⊢
        simp only [List.getElem?_set, if_neg hc, hlen]
        exact hx'
    · exact ⟨hlen, hother, x, ty, val, hx, hcx, hx'⟩

theorem Blanked.cellsLess {w w' : World} (h : Blanked r (cellsOf w) (cellsOf w'))
    {over : List (Nat × H)}
    (ho : ∀ e ∈ over, overCell D (cellsOf w') e.2 = overCell D (cellsOf w) e.2) :
    Blanked r (Rep.cellsLess D (cellsOf w) over) (Rep.cellsLess D (cellsOf w') over) := by
  unfold Rep.cellsLess
  suffices hgen : ∀ l : List (Nat × H),
      (∀ e ∈ l, overCell D (cellsOf w') e.2 = overCell D (cellsOf w) e.2) →
      ∀ v v', Blanked r v v' →
      Blanked r (l.foldl (fun v e => match overCell D (cellsOf w) e.2 with
        | some c => Rep.lowerCount v c
        | none => v) v)
        (l.foldl (fun v e => match overCell D (cellsOf w') e.2 with
        | some c => Rep.lowerCount v c
        | none => v) v') from hgen over ho _ _ h
  intro l
  induction l with
  | nil => intro _ v v' hv; exact hv
  | cons e es ih =>
    intro hl v v' hv
    simp only [List.foldl_cons]
    apply ih fun e' he' => hl e' (List.mem_cons_of_mem _ he')
    rw [hl e (List.mem_cons_self ..)]
    split
    · exact hv.lowerCount _
    · exact hv

end Blanked


/-! ## What reads no emptied record keeps its value -/

section Emptied

variable {r : Nat} {v v' : World}

theorem repBuf_emptied (h : Emptied v v' r) {p : Ptr} {n : Nat} {word : Ptr}
    (hw : recordId (some word) ≠ some r)
    (hb : ∀ r' refs b, recordAt D v word = some (r', ⟨refs, .external b⟩) →
      ∀ tag val c o, b.kind = .owner tag val c → D.owner tag val = some o →
        recordId (some o.word) ≠ some r) :
    repBuf D v' p n word = repBuf D v p n word := by
  unfold repBuf
  rw [repBufCore_emptied h hw, recordAt_emptied h hw]
  cases hra : recordAt D v word with
  | none => rfl
  | some e =>
    obtain ⟨r', refs, st⟩ := e
    cases st with
    | native _ _ => rfl
    | external b =>
      simp only
      rw [provOk_emptied h, countAt_emptied h, repBytes_emptied h (hb r' refs b hra),
        bytesAt_emptied h]

theorem repMut_emptied (h : Emptied v v' r) {p : Ptr} {n cap : Nat} {word : Ptr}
    (hw : recordId (some word) ≠ some r) :
    repMut D v' p n cap word = repMut D v p n cap word := by
  unfold repMut
  simp only [provOk_emptied h, heapBlock_emptied h, bytesAt_emptied h, recordAt_emptied h hw,
    countAt_emptied h, nativeView_emptied h]

/-- The share word of a `Bytes` that a handle reaches is one of the words its `Rep` decodes. -/
theorem shareWord_repWords {y : H} {b : Bytes} (hb : b ∈ allBytes D v [y]) {tag : Nat}
    {val : Val} {c : Atomic Usize} {o : OwnerV} (hk : b.kind = .owner tag val c)
    (ho : D.owner tag val = some o) : o.word ∈ repWords D v y := by
  unfold repWords
  refine List.mem_append_right _ (List.mem_filterMap.mpr ⟨b, hb, ?_⟩)
  unfold shareWord
  rw [hk]
  simp [ho]

/-- A `Rep` that decodes no word of the emptied record keeps its value. -/
theorem repH_emptied (h : Emptied v v' r) (hlen : v'.cells.length = v.cells.length)
    (hp : ∀ c, cellAs (T := Ptr) v' c = cellAs (T := Ptr) v c) {y : H}
    (hw : ∀ word ∈ repWords D v y, recordId (some word) ≠ some r) (hrv : repH D v y = true) :
    repH D v' y = repH D v y := by
  have hbw : ∀ b ∈ allBytes D v [y], ∀ tag val c o, b.kind = .owner tag val c →
      D.owner tag val = some o → recordId (some o.word) ≠ some r :=
    fun b hb tag val c o hk ho => hw _ (shareWord_repWords hb hk ho)
  cases y with
  | buf p n c =>
    simp only [repH]
    rw [hp]
    cases hcw : cellAs (T := Ptr) v c.id with
    | none => rfl
    | some word =>
      simp only [Option.any_some]
      have hword : word ∈ repWords D v (.buf p n c) := by
        unfold repWords; simp [wordOf, hcw]
      refine repBuf_emptied h (hw word hword) fun r' refs b hra => hbw b ?_
      exact mem_allBytes_inner (r := r') (refs := refs) (List.mem_singleton_self _)
        (by simp [wordOf, hcw, hra])
  | bufMut p n cap word =>
    simp only [repH]
    exact repMut_emptied h (hw word (by unfold repWords; simp [wordOf]))
  | bytes b =>
    simp only [repH]
    exact repBytes_emptied h fun tag val c o hk ho =>
      hbw b (mem_allBytes_named (List.mem_singleton_self _)) tag val c o hk ho
  | token word =>
    have hw0 := hw word (by unfold repWords; simp [wordOf])
    simp only [repH]
    rw [recordAt_emptied h hw0]
    cases hra : recordAt D v word with
    | none => rfl
    | some e =>
      obtain ⟨r', refs, st⟩ := e
      simp only
      rw [countAt_emptied h]
      cases st with
      | native base l =>
        cases base with
        | addr _ => rfl
        | into a b s o => cases o <;> simp [storageOk, heapBlock_emptied h]
      | external b =>
        simp only [storageOk]
        rw [repBytes_emptied h fun tag val c o hk ho => hbw b
          (mem_allBytes_inner (r := r') (refs := refs) (List.mem_singleton_self _)
            (by simp [wordOf, hra])) tag val c o hk ho]
  | own c =>
    by_cases hc : c = r
    · subst hc
      obtain ⟨-, ⟨x, ty, val, hx, -, hx'⟩, -⟩ := h
      rw [hrv]
      rw [repH_own_iff] at hrv ⊢
      have hc' : c < v'.cells.length := by rw [hlen]; exact hrv.1.1
      refine ⟨⟨hc', ?_⟩, looks_own_of hc' fun refs b hro => ?_⟩
      · have := hrv.1.2
        rw [hx] at this
        rw [hx']
        exact this
      · simp [Rep.recordOf, hx'] at hro
    · simp only [repH, hlen, h.1 c hc, recordLooks_congr (recordOf_local (D' := D) (h.1 c hc))]
  | arc _ => rfl
  | weak _ => rfl

/-- `Inv` survives the emptying of a record that no word of the handles or their shares names. -/
theorem inv_blank (h : Emptied v v' r) (hlen : v'.cells.length = v.cells.length)
    (hp : ∀ c, cellAs (T := Ptr) v' c = cellAs (T := Ptr) v c) {l : List H}
    (hinv : Rep.Inv D v l = true) (hw : ∀ word ∈ partWords D v l, recordId (some word) ≠ some r) :
    Rep.Inv D v' l = true := by
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have hwo : ∀ y ∈ l, wordOf v' y = wordOf v y := fun y _ => by
    cases y <;> simp [wordOf, hp]
  have hR : ∀ y ∈ l, ∀ word, wordOf v y = some word →
      Rep.recordAt D v' word = Rep.recordAt D v word := fun y hy word hwd =>
    recordAt_emptied h (hw word (List.mem_append_left _ (List.mem_filterMap.mpr ⟨y, hy, hwd⟩)))
  have hS : ∀ s ∈ ownerShares D v l, Rep.recordAt D v' s.2 = Rep.recordAt D v s.2 := fun s hs =>
    recordAt_emptied h (hw s.2 (List.mem_append_right _ (List.mem_map.mpr ⟨s, hs, rfl⟩)))
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  refine ⟨⟨⟨⟨fun y hy => ?_, ?_⟩, ?_⟩, ?_⟩, ?_⟩
  · rw [repH_emptied h hlen hp (fun word hword => hw word (repWords_partWords hy hword))
      (hreps y hy)]
    exact hreps y hy
  · unfold countsOk at hco ⊢
    rw [words_shape hwo, ownerShares_loc hwo hR]
    rw [List.all_eq_true] at hco ⊢
    intro word hm
    have h0 := hco word hm
    rw [recordAt_emptied h (hw word hm)]
    cases hid : recordId (some word) with
    | none => rfl
    | some r0 =>
      rw [hid] at h0
      cases hq : Rep.recordAt D v word with
      | none => rw [hq] at h0; cases h0
      | some q =>
        rw [hq] at h0
        simp only [beq_iff_eq] at h0 ⊢
        rw [tokens_loc hwo hR, countAt_emptied h, h0]
  · unfold sharesOk at hsh ⊢
    rw [allBytes_loc hwo hR]
    rw [List.all_eq_true] at hsh ⊢
    intro b hb
    have h0 := hsh b hb
    split
    · rename_i c hc
      rw [hc] at h0
      simp only [beq_iff_eq] at h0 ⊢
      rw [countAt_emptied h, h0]
    · rfl
  · rw [disjoint_loc hwo hR]; exact hdis
  · rw [separate_loc hwo hR hS]; exact hsep

end Emptied


/-- The words the parts of `Inv` decode are the same in the lowered world. -/
theorem partWords_less (w : World) (g : Ghost) (l : List H) :
    partWords D (lessOf w g) l = partWords D (cellsOf w) l := by
  have hwo : ∀ y ∈ l, wordOf (lessOf w g) y = wordOf (cellsOf w) y := fun y _ => by
    cases y <;> simp only [wordOf, lessOf, cellAs_ptr_cellsLess] <;> rfl
  have ha : ∀ a, allocOf (lessOf w g) a = allocOf (cellsOf w) a := fun a => by
    unfold lessOf; rw [allocOf_cellsLess]; rfl
  unfold partWords ownerShares
  rw [words_shape hwo, allBytes_shape ha hwo]

/-- A word that names an emptied record decodes no record. -/
theorem recordAt_none_of_empty {v : World} {r : Nat} {x : Alloc} {ty : Nat}
    (hx : allocOf v r = some x) (hc : x.content = .typed ty none) {word : Ptr}
    (hw : recordId (some word) = some r) : recordAt D v word = none := by
  match word, hw with
  | .into r' b s 0, hw =>
    simp only [recordId, Option.some.injEq] at hw
    subst hw
    simp only [recordAt, hx]
    split
    · rw [hc]
    · rfl

/-- The counting layer survives the emptying of a record that no word of the held handles or of
their shares names, when every reference past the limit names the same count cell after. -/
theorem live_blank {w w' : World} {g : Ghost} {r : Nat} (hl : Live D (w, g))
    (hB : Blanked r (cellsOf w) (cellsOf w'))
    (hw : ∀ word ∈ partWords D (lessOf w g) g.handles, recordId (some word) ≠ some r)
    (hoc : ∀ o ∈ g.over, overCell D (cellsOf w') o.2 = overCell D (cellsOf w) o.2) :
    Live D (w', g) := by
  have hE := hB.emptied
  have hBL := hB.cellsLess hoc
  have hinv : Rep.Inv D (Rep.cellsLess D (cellsOf w') g.over) g.handles = true :=
    inv_blank hBL.emptied hBL.1 hBL.ptr hl.1 hw
  rw [partWords_less] at hw
  have hwo : ∀ y ∈ g.handles, wordOf (cellsOf w') y = wordOf (cellsOf w) y := fun y _ => by
    cases y <;> simp [wordOf, hB.ptr]
  have hap : overApart D (cellsOf w) g = true := ((Bool.and_eq_true _ _).mp hl.2.1).2
  have hgone : RecGone D (cellsOf w) (cellsOf w') := by
    intro r0
    by_cases h0 : r0 = r
    · subst h0
      obtain ⟨-, ⟨x, ty, val, -, -, hx'⟩, -⟩ := hE
      right
      simp [Rep.recordOf, hx']
    · exact .inl (recordOf_local (hE.1 r0 h0))
  have hat : ∀ o ∈ g.over, ∀ word, o.2 = .token word →
      Rep.recordAt D (cellsOf w') word = Rep.recordAt D (cellsOf w) word := by
    intro o ho word hwd
    by_cases hid : recordId (some word) = some r
    · obtain ⟨-, ⟨x, ty, val, -, -, hx'⟩, -⟩ := hE
      have hn : Rep.recordAt D (cellsOf w') word = none := recordAt_none_of_empty hx' rfl hid
      have h1 := hoc o ho
      rw [hwd] at h1
      change (Rep.recordAt D (cellsOf w') word).map _ =
        (Rep.recordAt D (cellsOf w) word).map _ at h1
      rw [hn] at h1 ⊢
      cases hq : Rep.recordAt D (cellsOf w) word with
      | none => rfl
      | some q => rw [hq] at h1; cases h1
    · exact recordAt_emptied hE hid
  have hl' := live_of (held' := g.held) hl hinv (fun e he _ => he) (fun _ => rfl)
    (fun _ _ c _ => countAt_emptied hE c)
    (fun o ho => overStays_rec ((overApart_iff.mp hap).2 o ho) (fun r0 _ => hgone r0)
      (fun word hwd => hat o ho word hwd) (Nat.le_of_eq hB.1.symm))
    (Nat.le_of_eq hB.1.symm) fun y hy => .inl (by
      obtain ⟨x, hx, hyx⟩ := mem_heldClaims.mp hy
      exact mem_heldClaims.mpr ⟨x, hx, claimsH_stays hgone (fun c => by
        show cellAs (T := Ptr) w' c = cellAs (T := Ptr) w c
        exact hB.ptr c) hyx⟩)
  exact hl'


/-! ## An `IoBuf` gives its place to the `Bytes` its record keeps -/

section Unbox

variable {D' : Decoders} {v : World} {l1 l2 : List H}

theorem dedup_cons_perm {α : Type} [BEq α] [LawfulBEq α] {A B : List α} {y : α}
    (hy : y ∉ A ++ B) : (dedup (A ++ y :: B)).Perm (y :: dedup (A ++ B)) := by
  have hn : (y :: dedup (A ++ B)).Nodup :=
    List.nodup_cons.mpr ⟨fun h => hy (mem_dedup.mp h), dedup_nodup _⟩
  refine (List.perm_ext_iff_of_nodup (dedup_nodup _) hn).mpr fun a => ?_
  rw [mem_dedup, List.mem_cons, mem_dedup]
  simp only [List.mem_append, List.mem_cons]
  constructor
  · rintro (h | h | h)
    · exact .inr (.inl h)
    · exact .inl h
    · exact .inr (.inr h)
  · rintro (h | h | h)
    · exact .inr (.inl h)
    · exact .inl h
    · exact .inr (.inr h)

/-- The `Bytes` of a handle's external record, which no other handle's record keeps, counts once
among all the `Bytes`. -/
theorem allBytes_inner_remove {x : H} {r : Nat} {b : Bytes} (hxb : namedOf x = none)
    (hxi : innerOf D' v x = some (r, b)) (hni : (r, b) ∉ (l1 ++ l2).filterMap (innerOf D' v)) :
    (allBytes D' v (l1 ++ x :: l2)).Perm (b :: allBytes D' v (l1 ++ l2)) := by
  rw [allBytes_eq, allBytes_eq, innerBytes_eq, innerBytes_eq,
    ← filterMap_remove (f := namedOf) (x := x) hxb]
  simp only [List.filterMap_append, List.filterMap_cons, hxi] at hni ⊢
  have hp := (dedup_cons_perm hni).map (·.2)
  simp only [List.map_cons] at hp
  exact (hp.append_left _).trans List.perm_middle

/-- A cell that a count of the handles holds decodes as a `usize`. -/
theorem countCells_usize (hinv : Rep.Inv D' v l = true) {c : Nat}
    (hc : c ∈ (countCells D' v l).map (·.1)) : (cellAs (T := Usize) v c).isSome := by
  obtain ⟨-, hco, hsh, -, -⟩ := inv_parts hinv
  have hsome : ∀ {cnt : Atomic Usize} {k : Nat}, countAt v cnt = some k →
      (cellAs (T := Usize) v cnt.id).isSome := fun h => by
    unfold countAt at h
    cases hu : cellAs (T := Usize) v _ with
    | none => rw [hu] at h; cases h
    | some _ => rfl
  unfold countCells at hc
  rw [List.map_append, List.mem_append] at hc
  rcases hc with hc | hc
  · obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hc
    obtain ⟨⟨r, rec⟩, hm, rfl⟩ := List.mem_map.mp hk
    unfold records at hm
    rw [mem_dedup, List.mem_filterMap] at hm
    obtain ⟨word, hw, hrec⟩ := hm
    unfold countsOk at hco
    simp only [List.all_eq_true] at hco
    have h1 := hco word hw
    obtain ⟨⟨b, s, rfl⟩, -, -⟩ := recordAt_spec hrec
    simp only [recordId, hrec, beq_iff_eq] at h1
    exact hsome h1
  · obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hc
    obtain ⟨b, hb, hbk⟩ := List.mem_filterMap.mp hk
    cases hcnt : b.kind.count? with
    | none => rw [hcnt] at hbk; cases hbk
    | some cnt =>
      rw [hcnt] at hbk
      simp only [Option.map_some, Option.some.injEq] at hbk
      subst hbk
      unfold sharesOk at hsh
      simp only [List.all_eq_true] at hsh
      have h1 := hsh b hb
      rw [hcnt] at h1
      simp only [beq_iff_eq] at h1
      exact hsome h1

/-- The views a named `Bytes` reaches are among those of a handle whose record keeps it. -/
theorem viewAllocs_inner {x : H} {r : Nat} {b : Bytes} (hxb : namedOf x = none)
    (hxi : innerOf D' v x = some (r, b)) {a : Nat} (ha : a ∈ viewAllocs D' v (.bytes b)) :
    a ∈ viewAllocs D' v x := by
  have hx : allBytes D' v [x] = [b] := by
    rw [allBytes_eq, innerBytes_eq]
    simp [hxb, hxi, dedup]
  have hz : allBytes D' v [.bytes b] = [b] := by
    have hi : innerOf D' v (.bytes b) = none := rfl
    rw [allBytes_eq, innerBytes_eq]
    simp [namedOf, hi, dedup]
  unfold viewAllocs at ha ⊢
  rw [hz] at ha
  rw [hx]
  simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil, List.mem_append] at ha ⊢
  rcases ha with ha | ha
  · refine .inr (.inl ?_)
    obtain ⟨ptr, len, kind⟩ := b
    cases ptr <;> simp_all [viewAlloc, allocId]
  · exact .inr ha


/--
`Inv` after an `IoBuf` over an external record gives its place in the list to the `Bytes` that
the record keeps, in the same world. The `IoBuf` is the record's only token, so afterwards no
handle and no share names the record.
Premises: `Inv` of the list with the `IoBuf`, its owner cell holds the record word, the record
counts it alone, and every `Arc` cell of the other handles holds a count.
It also gives what the counting of references past the limit reads: the counts of the new list
are counts of the old one, and no word of the new list names the record.
Outcomes: a statement about one world.
-/
theorem inv_unbox {v : World} {l1 l2 : List H} {p : Ptr} {n : Nat} {cb : Atomic Ptr}
    {word : Ptr} {r : Nat} {refs : Atomic Usize} {bs : Bytes}
    (hinv : Rep.Inv D v (l1 ++ .buf p n cb :: l2) = true)
    (hcw : cellAs (T := Ptr) v cb.id = some word)
    (hrec : recordAt D v word = some (r, ⟨refs, .external bs⟩))
    (h1 : tokens D v (l1 ++ .buf p n cb :: l2) r = 1)
    (harc : ∀ c ∈ arcCells (l1 ++ l2), (cellAs (T := Usize) v c).isSome) :
    Rep.Inv D v (l1 ++ .bytes bs :: l2) = true ∧
      (∀ k ∈ countCells D v (l1 ++ .bytes bs :: l2),
        k ∈ countCells D v (l1 ++ H.buf p n cb :: l2)) ∧
      ∀ w0 ∈ partWords D v (l1 ++ .bytes bs :: l2), recordId (some w0) ≠ some r := by
  have hsep0 := (inv_parts hinv).2.2.2.2
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have hxw : wordOf v (H.buf p n cb) = some word := hcw
  obtain ⟨⟨b0, s0, hword⟩, -, -⟩ := recordAt_spec hrec
  have hid : recordId (some word) = some r := by rw [hword]; rfl
  have hxr : recordId (wordOf v (H.buf p n cb)) = some r := by rw [hxw]; exact hid
  have hxi : innerOf D v (H.buf p n cb) = some (r, bs) := by
    unfold innerOf; rw [hxw]; simp [hrec]
  have hkx : (l1 ++ H.buf p n cb :: l2)[l1.length]? = some (H.buf p n cb) := by simp

  -- No other handle and no share names the record.
  have hpos : ∀ y ∈ l1 ++ l2, ∃ j, (l1 ++ H.buf p n cb :: l2)[j]? = some y ∧ j ≠ l1.length := by
    intro y hy
    obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hy
    exact ⟨_, getElem?_remove (x := H.buf p n cb) hj, by split <;> omega⟩
  have hny : ∀ y ∈ l1 ++ l2, recordId (wordOf v y) ≠ some r := by
    intro y hy hyr
    obtain ⟨j, hj, hjk⟩ := hpos y hy
    have h2 := tokens_two (D' := D) hkx hj (Ne.symm hjk) hxr hyr
    omega
  have hns : ∀ s ∈ ownerShares D v (l1 ++ H.buf p n cb :: l2), recordId (some s.2) ≠ some r :=
    fun s hs hsr => by
      have := tokens_share (D' := D) (List.mem_append_right _ (List.mem_cons_self ..)) hxr hs hsr
      omega
  have hni : (r, bs) ∉ (l1 ++ l2).filterMap (innerOf D v) := by
    intro hm
    obtain ⟨y, hy, hyi⟩ := List.mem_filterMap.mp hm
    apply hny y hy
    unfold innerOf at hyi
    cases hwy : wordOf v y with
    | none => rw [hwy] at hyi; cases hyi
    | some wy =>
      rw [hwy] at hyi
      simp only [Option.bind_some] at hyi
      cases hry : recordAt D v wy with
      | none => rw [hry] at hyi; cases hyi
      | some e =>
        obtain ⟨r', refs', st⟩ := e
        rw [hry] at hyi
        obtain ⟨⟨b1, s1, hw1⟩, -, -⟩ := recordAt_spec hry
        cases st with
        | native _ _ => cases hyi
        | external _ =>
          simp only [Option.some.injEq, Prod.mk.injEq] at hyi
          rw [hw1, ← hyi.1]; rfl

  -- The Bytes counts once, where the record kept it.
  have hP : (allBytes D v (l1 ++ .bytes bs :: l2)).Perm
      (allBytes D v (l1 ++ H.buf p n cb :: l2)) :=
    allBytes_named_remove.trans (allBytes_inner_remove rfl hxi hni).symm
  have hOS : (ownerShares D v (l1 ++ .bytes bs :: l2)).Perm
      (ownerShares D v (l1 ++ H.buf p n cb :: l2)) := by
    unfold ownerShares; exact dedup_perm (hP.filterMap _)
  have hwz : (l1 ++ .bytes bs :: l2).filterMap (wordOf v) = (l1 ++ l2).filterMap (wordOf v) := by
    have hz : wordOf v (H.bytes bs) = none := rfl
    simp [List.filterMap_append, List.filterMap_cons, hz]
  have hwords : ∀ w0 ∈ (l1 ++ .bytes bs :: l2).filterMap (wordOf v) ++
      (ownerShares D v (l1 ++ .bytes bs :: l2)).map (·.2),
      w0 ∈ (l1 ++ H.buf p n cb :: l2).filterMap (wordOf v) ++
        (ownerShares D v (l1 ++ H.buf p n cb :: l2)).map (·.2) ∧
      recordId (some w0) ≠ some r := by
    intro w0 hw0
    rw [hwz] at hw0
    rcases List.mem_append.mp hw0 with hw0 | hw0
    · obtain ⟨y, hy, hyw⟩ := List.mem_filterMap.mp hw0
      refine ⟨List.mem_append_left _ (List.mem_filterMap.mpr ⟨y, mem_remove hy, hyw⟩), ?_⟩
      have := hny y hy
      rwa [hyw] at this
    · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hw0
      have hs' := hOS.subset hs
      exact ⟨List.mem_append_right _ (List.mem_map.mpr ⟨s, hs', rfl⟩), hns s hs'⟩
  have htok : ∀ r', r' ≠ r →
      tokens D v (l1 ++ .bytes bs :: l2) r' = tokens D v (l1 ++ H.buf p n cb :: l2) r' := by
    intro r' hr'
    unfold tokens
    rw [(hOS.filter _).length_eq]
    have ex : (recordId (wordOf v (H.buf p n cb)) == some r') = false := by
      rw [hxr]; simp [Ne.symm hr']
    have ez : (recordId (wordOf v (H.bytes bs)) == some r') = false := rfl
    simp only [List.filter_append, List.filter_cons, ex, ez, List.length_append]
    rfl
  have hrecs : ∀ e ∈ records D v (l1 ++ .bytes bs :: l2),
      e ∈ records D v (l1 ++ H.buf p n cb :: l2) := by
    intro e he
    unfold records at he ⊢
    rw [mem_dedup, List.mem_filterMap] at he ⊢
    obtain ⟨w0, hw0, he0⟩ := he
    exact ⟨w0, (hwords w0 hw0).1, he0⟩
  have hcc : ∀ k ∈ countCells D v (l1 ++ .bytes bs :: l2),
      k ∈ countCells D v (l1 ++ H.buf p n cb :: l2) := by
    intro k hk
    unfold countCells at hk ⊢
    rcases List.mem_append.mp hk with hk | hk
    · obtain ⟨e, he, rfl⟩ := List.mem_map.mp hk
      exact List.mem_append_left _ (List.mem_map.mpr ⟨e, hrecs e he, rfl⟩)
    · obtain ⟨b, hb, hbk⟩ := List.mem_filterMap.mp hk
      exact List.mem_append_right _ (List.mem_filterMap.mpr ⟨b, hP.subset hb, hbk⟩)

  -- The Bytes is valid: the record's storage check.
  have hrb : repBytes D v bs = true := by
    have hx := hreps _ (List.mem_append_right _ (List.mem_cons_self ..))
    simp only [repH, hcw, Option.any_some] at hx
    unfold repBuf at hx
    have hcore : repBufCore D v p n word = false := by
      unfold repBufCore; rw [hword]; simp [← hword, hrec]
    rw [hcore, Bool.false_or, hrec] at hx
    simp only [Bool.and_eq_true] at hx
    exact hx.1.2

  -- The parts of Inv.
  refine ⟨?_, hcc, fun w0 hw0 => (hwords w0 hw0).2⟩
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  refine ⟨⟨⟨⟨fun y hy => ?_, ?_⟩, ?_⟩, ?_⟩, ?_⟩
  · rcases List.mem_append.mp hy with hy | hy
    · exact hreps y (List.mem_append_left _ hy)
    rcases List.mem_cons.mp hy with rfl | hy
    · exact hrb
    · exact hreps y (List.mem_append_right _ (List.mem_cons_of_mem _ hy))
  · unfold countsOk at hco ⊢
    rw [List.all_eq_true] at hco ⊢
    intro w0 hw0
    obtain ⟨hw0', hne⟩ := hwords w0 hw0
    have h0 := hco w0 hw0'
    revert h0 hne
    cases recordId (some w0) with
    | none => intro _ _; rfl
    | some r0 =>
      cases recordAt D v w0 with
      | none => intro _ h0; cases h0
      | some q =>
        intro hne h0
        simp only [beq_iff_eq] at h0 ⊢
        have hr0 : r0 ≠ r := fun e => hne (by rw [e])
        rw [htok r0 hr0]
        exact h0
  · have e : ∀ q : Bytes → Bool, ((allBytes D v (l1 ++ .bytes bs :: l2)).filter q).length =
        ((allBytes D v (l1 ++ H.buf p n cb :: l2)).filter q).length :=
      fun q => (hP.filter q).length_eq
    unfold sharesOk at hsh ⊢
    simp only [e]
    exact (all_perm hP _).trans hsh
  · rw [disjoint_pairwise] at hdis ⊢
    rw [List.pairwise_append, List.pairwise_cons] at hdis ⊢
    obtain ⟨hp1, ⟨hxl2, hp2⟩, hcross⟩ := hdis
    have hzs : ∀ a, soleAlloc v (H.bytes bs) = some a → False := fun a h => by cases h
    refine ⟨hp1, ⟨fun y hy => ?_, hp2⟩, fun a ha b hb => ?_⟩
    · obtain ⟨-, d2⟩ := hxl2 y hy
      exact ⟨fun c hc => (hzs c hc).elim, fun c hc hm => d2 c hc (viewAllocs_inner rfl hxi hm)⟩
    · rcases List.mem_cons.mp hb with rfl | hb
      · obtain ⟨d1, -⟩ := hcross a ha _ (List.mem_cons_self ..)
        exact ⟨fun c hc hm => d1 c hc (viewAllocs_inner rfl hxi hm), fun c hc => (hzs c hc).elim⟩
      · exact hcross a ha b (List.mem_cons_of_mem _ hb)
  · -- Separate: every list is among the old ones, and the new view is off the atomics and owned
    -- cells.
    obtain ⟨hnd, -⟩ := separate_parts hsep0
    have hsep1 := hsep0
    rw [separate_eq] at hsep1
    simp only [Bool.and_eq_true] at hsep1
    obtain ⟨⟨⟨⟨⟨-, -⟩, hatd⟩, -⟩, hownd⟩, -⟩ := hsep1
    have hatn := allDistinct_nodup hatd
    have hown := allDistinct_nodup hownd
    have hdb : (l1 ++ .bytes bs :: l2).filterMap (descBlock v) =
        (l1 ++ H.buf p n cb :: l2).filterMap (descBlock v) := by
      simp [List.filterMap_append, descBlock, wordOf, hcw, hword, isDesc]
    obtain ⟨hbn, hbl⟩ := blocks_sub (D' := D) (v := v) (v' := v)
      (l := l1 ++ H.buf p n cb :: l2) (l' := l1 ++ .bytes bs :: l2)
      (by rw [hdb]; exact List.Sublist.refl _)
      (fun e he => by
        unfold ownerViews at he ⊢
        rw [mem_dedup, List.mem_filterMap] at he ⊢
        obtain ⟨b, hb, hbe⟩ := he
        exact ⟨b, hP.subset hb, hbe⟩)
      hrecs (fun b hb => hP.subset hb) hnd
    have hoc : ownerCells (l1 ++ .bytes bs :: l2) = ownerCells l1 ++ ownerCells l2 := by
      simp [ownerCells, List.filterMap_append]
    have hoc' : ownerCells (l1 ++ H.buf p n cb :: l2) =
        ownerCells l1 ++ cb.id :: ownerCells l2 := by
      simp [ownerCells, List.filterMap_append]
    have hz1 : arcCell (H.bytes bs) = none := rfl
    have hz2 : arcCell (H.buf p n cb) = none := rfl
    have hac : arcCells (l1 ++ .bytes bs :: l2) = arcCells (l1 ++ l2) := by
      simp [arcCells, List.filterMap_append, List.filterMap_cons, hz1]
    have hac' : arcCells (l1 ++ H.buf p n cb :: l2) = arcCells (l1 ++ l2) := by
      simp [arcCells, List.filterMap_append, List.filterMap_cons, hz2]
    have hso : sepOwned (l1 ++ .bytes bs :: l2) = sepOwned (l1 ++ H.buf p n cb :: l2) := by
      simp [sepOwned, List.filterMap_append]
    have hocn : (ownerCells (l1 ++ H.buf p n cb :: l2)).Nodup := by
      unfold sepAtomics at hatn
      exact (List.nodup_append.mp (List.nodup_append.mp hatn).1).1
    refine separate_of_sub hsep0 hbn hbl hcc ?_ ?_ ?_ hrecs ?_ (by rw [hso]; exact hown)
      (fun c hc => by rw [hso] at hc; exact hc)
    · rw [hoc]
      rw [hoc'] at hocn
      exact hocn.sublist (List.Sublist.append_left (List.sublist_cons_self _ _) _)
    · intro c hc
      rw [hoc] at hc
      rw [hoc']
      rcases List.mem_append.mp hc with hc | hc
      · exact List.mem_append_left _ hc
      · exact List.mem_append_right _ (List.mem_cons_of_mem _ hc)
    · intro c hc
      rw [hac] at hc
      rw [hac']
      exact hc
    · intro c hc
      rw [List.filterMap_append, List.filterMap_cons] at hc
      have hold : ∀ c, c ∈ (l1 ++ H.buf p n cb :: l2).filterMap viewAlloc →
          c ∈ sepAllocs D v (l1 ++ H.buf p n cb :: l2) := fun c hc =>
        List.mem_append_left _ (List.mem_append_right _ hc)
      have hold2 : ∀ c, c ∈ l2.filterMap viewAlloc →
          c ∈ sepAllocs D v (l1 ++ H.buf p n cb :: l2) := fun c hc => by
        obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hc
        exact hold c (List.mem_filterMap.mpr
          ⟨y, List.mem_append_right _ (List.mem_cons_of_mem _ hy), hyc⟩)
      rcases List.mem_append.mp hc with hc | hc
      · exact .inl (hold c (by
          rw [List.filterMap_append]; exact List.mem_append_left _ hc))
      cases hva : viewAlloc (H.bytes bs) with
      | none =>
        rw [hva] at hc
        exact .inl (hold2 c hc)
      | some a =>
        rw [hva] at hc
        rcases List.mem_cons.mp hc with he | hc
        · -- The view of the Bytes: an allocation, owned by no one.
          rw [← he] at hva
          right
          have hpa : allocId bs.ptr = some c := by
            obtain ⟨ptr, len, kind⟩ := bs
            cases ptr <;> simp_all [viewAlloc, allocId]
          have hax : ∃ x, allocOf v c = some x := by
            have hpo := (Bool.and_eq_true _ _).mp hrb |>.1
            obtain ⟨ptr, len, kind⟩ := bs
            cases ptr with
            | addr _ => simp [allocId] at hpa
            | into a' b' s' o' =>
              simp only [allocId, Option.some.injEq] at hpa
              subst hpa
              unfold provOk at hpo
              obtain ⟨x, hx, -⟩ := any_some_of hpo
              exact ⟨x, hx⟩
          obtain ⟨xc, hxc⟩ := hax
          have hinx : c ∈ viewAllocs D v (H.buf p n cb) :=
            viewAllocs_inner rfl hxi (mem_viewAllocs_own hva)
          constructor
          · intro hat
            unfold sepAtomics at hat
            rcases List.mem_append.mp hat with hat | hat
            · rcases List.mem_append.mp hat with hat | hat
              · obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hat
                cases y with
                | buf p' n' c' =>
                  simp only [Option.some.injEq] at hyc
                  subst hyc
                  have hy' := hreps _ hy
                  simp only [repH] at hy'
                  obtain ⟨wd, hwd, -⟩ := any_some_of hy'
                  rw [ptr_none_of_alloc hxc] at hwd
                  cases hwd
                | _ => cases hyc
              · have hu := countCells_usize hinv (mem_dedup.mp hat)
                rw [usize_none_of_alloc hxc] at hu
                cases hu
            · rw [hac'] at hat
              have hu := harc c (mem_dedup.mp hat)
              rw [usize_none_of_alloc hxc] at hu
              cases hu
          · intro hown'
            obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hown'
            cases y with
            | own c' =>
              simp only [Option.some.injEq] at hyc
              subst c'
              have hy0 : H.own c ∈ l1 ++ l2 := by
                rcases List.mem_append.mp hy with hy | hy
                · exact List.mem_append_left _ hy
                rcases List.mem_cons.mp hy with he | hy
                · cases he
                · exact List.mem_append_right _ hy
              obtain ⟨j, hj, hjk⟩ := hpos _ hy0
              exact disjoint_pair hdis hj hkx hjk rfl hinx
            | _ => cases hyc
        · exact .inl (hold2 c hc)

end Unbox


/-! ## The counting layer across the release -/

/-- The held list split at a named handle of task `i`, with the other named handles of `i` in
the rest. -/
theorem bufsAt_split {w : World} {x : Handle} {hs : List Handle} {i : Nat} {g : Ghost}
    (hb : BufsAt w (x :: hs) i g) (hsx : x.Single := by trivial) :
    ∃ H1 H2, g.held = H1 ++ (i, x.h) :: H2 ∧ ∃ rest, (entries i hs ++ rest).Perm (H1 ++ H2) := by
  obtain ⟨rest, hk, hperm, -⟩ := held_index hb hsx
  obtain ⟨hlt, hke⟩ := List.getElem?_eq_some_iff.mp hk
  have hsplit : g.held = g.held.take (g.held.idxOf (i, x.h)) ++
      (i, x.h) :: g.held.drop (g.held.idxOf (i, x.h) + 1) := by
    conv => lhs; rw [← List.take_append_drop (g.held.idxOf (i, x.h)) g.held]
    rw [List.drop_eq_getElem_cons hlt, hke]
  refine ⟨_, _, hsplit, rest, ?_⟩
  have hp' := hperm
  rw [hsplit] at hp'
  exact (hp'.trans List.perm_middle).cons_inv

/-- The cell of a held `Arc` reference or `Weak` holds a count. -/
theorem arc_usize {w : World} {g : Ghost} (hl : Live D (w, g)) {y : H} (hy : y ∈ g.handles)
    {c : Nat} (hc : arcCell y = some c) : (cellAs (T := Usize) (lessOf w g) c).isSome := by
  obtain ⟨e, he, rfl⟩ := List.mem_map.mp hy
  have harc : arcsOk D (cellsOf w) g = true := hl.2.1
  unfold arcsOk at harc
  have h0 := List.all_eq_true.mp ((Bool.and_eq_true _ _).mp harc).1 e
    (List.mem_append_left _ he)
  have hsome : ∀ d : Atomic Usize, d.id = c → (countAt (cellsOf w) d).isSome →
      (cellAs (T := Usize) (lessOf w g) c).isSome := fun d hd hs => by
    have e1 : countAt (lessOf w g) d = (countAt w d).map
        (· - overIn D (cellsOf w) g.over d.id) := countAt_cellsLess D w g.over d
    have e2 : (countAt (lessOf w g) d).isSome = true := by
      rw [e1, Option.isSome_map]; exact hs
    rw [← hd]
    unfold countAt at e2
    rw [Option.isSome_map] at e2
    exact e2
  obtain ⟨j, y⟩ := e
  cases y with
  | arc d =>
    simp only [arcCell, Option.some.injEq] at hc
    simp only [Bool.and_eq_true, beq_iff_eq] at h0
    exact hsome d hc (by rw [h0.1]; rfl)
  | weak d =>
    simp only [arcCell, Option.some.injEq] at hc
    simp only [beq_iff_eq] at h0
    exact hsome d hc (by rw [h0]; rfl)
  | _ => cases hc

/-- The `IoBuf` that holds the only token of an external record gives its place in the held list
to the `Bytes` that the record keeps, in the same world. No word of the new list names the
record. -/
theorem live_unbox {w : World} {g : Ghost} {H1 H2 : List (Nat × H)} {i : Nat} {p : Ptr}
    {n : Nat} {cb : Atomic Ptr} {word : Ptr} {r : Nat} {refs : Atomic Usize} {bs : Bytes}
    (hl : Live D (w, g)) (hheld : g.held = H1 ++ (i, .buf p n cb) :: H2)
    (hcw : cellAs (T := Ptr) w cb.id = some word)
    (hrec : recordAt D w word = some (r, ⟨refs, .external bs⟩))
    (h1 : tokens D (lessOf w g) g.handles r = 1) :
    Live D (w, ⟨H1 ++ (i, .bytes bs) :: H2, g.over⟩) ∧
      ∀ w0 ∈ partWords D (lessOf w g) ((H1 ++ (i, .bytes bs) :: H2).map (·.2)),
        recordId (some w0) ≠ some r := by
  have hh : g.handles = H1.map (·.2) ++ .buf p n cb :: H2.map (·.2) := by
    unfold Ghost.handles; rw [hheld]; simp
  have hh1 : (H1 ++ (i, .bytes bs) :: H2).map (·.2) = H1.map (·.2) ++ .bytes bs :: H2.map (·.2) :=
    by simp
  have hall : ∀ a, allocOf (lessOf w g) a = allocOf w a := allocOf_cellsLess D w g.over
  have hinv : Rep.Inv D (lessOf w g) (H1.map (·.2) ++ .buf p n cb :: H2.map (·.2)) = true := by
    rw [← hh]; exact hl.1
  have hcwL : cellAs (T := Ptr) (lessOf w g) cb.id = some word := by
    unfold lessOf; rw [cellAs_ptr_cellsLess]; exact hcw
  have hrecL : recordAt D (lessOf w g) word = some (r, ⟨refs, .external bs⟩) := by
    rw [recordAt_shape hall]; exact hrec
  have h1' : tokens D (lessOf w g) (H1.map (·.2) ++ .buf p n cb :: H2.map (·.2)) r = 1 := by
    rw [← hh]; exact h1
  have harc : ∀ c ∈ arcCells (H1.map (·.2) ++ H2.map (·.2)),
      (cellAs (T := Usize) (lessOf w g) c).isSome := by
    intro c hc
    obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hc
    exact arc_usize hl (by rw [hh]; exact mem_remove hy) hyc
  obtain ⟨hinv1, hcc, hpw⟩ := inv_unbox hinv hcwL hrecL h1' harc
  refine ⟨?_, by rw [hh1]; exact hpw⟩
  have hwo : ∀ l : List H, ∀ y ∈ l, wordOf (lessOf w g) y = wordOf (cellsOf w) y := fun _ y _ => by
    cases y <;> simp only [wordOf, lessOf, cellAs_ptr_cellsLess] <;> rfl
  have ha : ∀ a, allocOf (lessOf w g) a = allocOf (cellsOf w) a := fun a => (hall a)
  have hrest : ∀ e ∈ H1 ++ (i, .bytes bs) :: H2, e ≠ (i, .bytes bs) → e ∈ g.held := by
    intro e he hne
    rw [hheld]
    simp only [List.mem_append, List.mem_cons] at he ⊢
    rcases he with he | he | he
    · exact .inl he
    · exact absurd he hne
    · exact .inr (.inr he)
  have hl' := live_of (held' := H1 ++ (i, .bytes bs) :: H2) hl
    (by rw [hh1]; exact hinv1)
    (fun e he harc' => by
      by_cases hne : e = (i, .bytes bs)
      · subst hne; cases harc'
      · exact hrest e he hne)
    (fun c => by rw [hheld]; simp [arcRefs, List.filter_append, List.filter_cons])
    (fun _ _ _ _ => rfl)
    (fun o ho => overStays_same ((overApart_iff.mp ((Bool.and_eq_true _ _).mp hl.2.1).2).2 o ho))
    (Nat.le_refl _) fun y hy => .inl (by
      obtain ⟨z, hz, hyz⟩ := mem_heldClaims.mp hy
      rw [hh1] at hz
      rcases List.mem_append.mp hz with hz | hz
      · exact mem_heldClaims.mpr ⟨z, by rw [hh]; exact List.mem_append_left _ hz, hyz⟩
      rcases List.mem_cons.mp hz with rfl | hz
      · -- the Bytes claims what the IoBuf claimed through its record
        have hro := (recordAt_spec hrec).2.1
        refine mem_heldClaims.mpr ⟨.buf p n cb, by
          rw [hh]; exact List.mem_append_right _ List.mem_cons_self, ?_⟩
        exact recordClaims_sub_of_word (y := .buf p n cb) hcw hrec (fun _ _ _ _ h => nomatch h)
          (recordClaims_bytes hro hyz)
      · exact mem_heldClaims.mpr ⟨z, by
          rw [hh]; exact List.mem_append_right _ (List.mem_cons_of_mem _ hz), hyz⟩)
  exact hl'

/-- An emptied heap record lies in the footprint of no valid buffer handle: the handle's words
would decode it. -/
theorem emptied_not_foot {v : World} {l : List H} (hinv : Rep.Inv D v l = true) {r : Nat}
    {x : Alloc} {ty : Nat} (hx : allocOf v r = some x) (hh : x.heap = true)
    (hc : x.content = .typed ty none) {y : Handle} (hy : y.h ∈ l) (hsy : y.Single := by trivial) :
    r ∉ footH D v y.h := by
  intro hm
  obtain ⟨hreps, hco, -, -, -⟩ := inv_parts hinv
  obtain ⟨word, hw, hid⟩ :=
    boxed_footH ⟨x, hx, hh, fun bs h => by rw [hc] at h; cases h⟩ (hreps _ hy) hm hsy
  obtain ⟨q, hq⟩ := recordAt_of_countsOk hco (repWords_partWords hy hw) hid
  rw [recordAt_none_of_empty hx hc hid] at hq
  cases hq


/-! ## The release -/

/--
The case `DropBufExternalOne` of `drop_buf`, from the one open case of the `Bytes` drop: under
an external record word whose raw count is 1 the generated `IoBuf::drop` empties the record,
drops the `Bytes` it keeps, then frees the record. The other handles stay valid, are spared and
show the same bytes.
Premises: `ShareNativeLast`; then as `DropBufExternalOne` states: the handle is valid with `hs`,
its owner cell holds `word`, which names an external record whose raw count is 1.
Outcomes: ok only. No panic: `release_record` asserts the count 1 it reads. No UB: the record is a
live heap allocation freed with its layout, and the `Bytes` drop is defined (`bytes_drop_out`).
No crash, no divergence.
-/
theorem drop_buf_external_one_of (hnat : ShareNativeLast) : DropBufExternalOne := by
  intro w b hs i g word r refs bs hbg hcw hrec hone hcs
  obtain ⟨H1, H2, hheld, hhs⟩ := bufsAt_split hbg
  have hl := hbg.1
  have hi := hbg.2.1
  have hinv0 : Rep.Inv D (lessOf w g) g.handles = true := hl.1
  have hall : ∀ a, allocOf (lessOf w g) a = allocOf w a := allocOf_cellsLess D w g.over
  have hcwL : cellAs (T := Ptr) (lessOf w g) b.owner._0.id = some word := by
    unfold lessOf; rw [cellAs_ptr_cellsLess]; exact hcw
  have hrecL : recordAt D (lessOf w g) word = some (r, ⟨refs, .external bs⟩) := by
    rw [recordAt_shape hall]; exact hrec

  -- The handle is the record's only token, and no reference past the limit raised its count.
  have hhand : g.handles = H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2) := by
    unfold Ghost.handles; rw [hheld]; simp
  have hmemb : (Handle.buf b).h ∈ g.handles := by
    rw [hhand]; exact List.mem_append_right _ (List.mem_cons_self ..)
  have hwb : word ∈ g.handles.filterMap (wordOf (lessOf w g)) :=
    List.mem_filterMap.mpr ⟨_, hmemb, hcwL⟩
  have htokc := countsOk_word (inv_parts hinv0).2.1 hwb hrecL
  have hraw : countAt (lessOf w g) refs = some (1 - overIn D (cellsOf w) g.over refs.id) := by
    unfold lessOf; rw [countAt_cellsLess, hone]; rfl
  obtain ⟨⟨b0', s0', hword'⟩, -, -⟩ := recordAt_spec hrec
  have hpos : 1 ≤ tokens D (lessOf w g) g.handles r := by
    have : 0 < (g.handles.filter fun y => recordId (wordOf (lessOf w g) y) == some r).length :=
      List.length_filter_pos_iff.mpr ⟨_, hmemb, by simp [Handle.h, wordOf, hcwL, hword', recordId]⟩
    unfold tokens; omega
  rw [hraw, Option.some.injEq] at htokc
  have h1 : tokens D (lessOf w g) g.handles r = 1 := by omega
  have hov0 : overIn D (cellsOf w) g.over refs.id = 0 := by omega

  -- The IoBuf gives its place to the Bytes.
  obtain ⟨hl1, hpw⟩ := live_unbox (p := b.ptr) (n := b.len.val.toNat) (cb := b.owner._0)
    hl hheld hcw hrec h1

  -- The record's cell and its count, which holds 1.
  obtain ⟨b0, x, val, rg, hword, hx, hlx, hbx, hhx, hyx, hcx, hdx, hrefs, hst⟩ := record_val hrec
  obtain ⟨b1, s1, xr, hw1, hxr, -, -, -, hwr, -, -, hb0, hev⟩ := recordAt_alloc hrec
  subst hword
  cases hw1
  have hxx : xr = x := by rw [hxr] at hx; exact Option.some.inj hx
  rw [hxx] at hwr
  have hrg : rg.storage = .External bs := by
    cases hs' : rg.storage with
    | Native _ _ => rw [hs'] at hst; cases hst
    | External _ => rw [hs'] at hst; cases hst; rfl
  have hu1 : cellAs (T := Usize) w refs.id = some 1 := by
    unfold countAt at hone
    obtain ⟨u, hu, e⟩ := Option.map_eq_some_iff.mp hone
    rw [hu]
    congr 1
    obtain ⟨v⟩ := u
    congr 1
    exact UInt64.toNat_inj.mp e
  obtain ⟨lk, hlk⟩ := usize_holds hu1

  -- w1: the record emptied in place.
  obtain ⟨slot, hsl, hdsl⟩ := slot_of_alloc hx
  obtain ⟨x1, hx1d⟩ : ∃ x1 : Alloc, x1 = { x with content := .typed recordTag none } := ⟨_, rfl⟩
  obtain ⟨s1, hs1⟩ : ∃ s1 : CellSlot, s1 = { slot with value := Cell.enc x1 } := ⟨_, rfl⟩
  have hlt : r < w.cells.length := allocOf_lt hx
  have hx1 : allocOf (w.setCell r s1) r = some x1 := by
    simp [allocOf, cellAs, World.setCell, List.getElem?_set_self hlt, hs1, Cell.dec_enc]
  have hB : Blanked r (cellsOf w) (cellsOf (w.setCell r s1)) := by
    refine ⟨by simp [cellsOf, World.setCell], fun c hc => ?_, x, recordTag, some val, hx, hcx,
      by rw [← hx1d]; exact hx1⟩
    simp [cellsOf, World.setCell, List.getElem?_set_ne (Ne.symm hc)]
  have hE := hB.emptied
  have hoc : ∀ o ∈ g.over,
      overCell D (cellsOf (w.setCell r s1)) o.2 = overCell D (cellsOf w) o.2 := by
    intro o ho
    obtain ⟨j, y⟩ := o
    cases y with
    | token word' =>
      simp only [overCell]
      by_cases hid : recordId (some word') = some r
      · have h0 : recordAt D (cellsOf w) word' = none := by
          cases hq : recordAt D (cellsOf w) word' with
          | none => rfl
          | some q =>
            exfalso
            obtain ⟨r'', rec''⟩ := q
            obtain ⟨⟨b2, s2, hw2⟩, -, -⟩ := recordAt_spec hq
            have hr'' : r'' = r := by rw [hw2] at hid; simpa [recordId] using hid
            subst hr''
            have hrec0 : recordAt D (cellsOf w) (.into r'' b0 40 0) =
                some (r'', ⟨refs, .external bs⟩) := hrec
            have he := recordAt_same hq hrec0
            have : 0 < overIn D (cellsOf w) g.over refs.id :=
              List.length_filter_pos_iff.mpr ⟨_, ho, by simp [overCell, hq, he]⟩
            omega
        rw [h0, recordAt_none_of_empty
          (show allocOf (cellsOf (w.setCell r s1)) r = some x1 from hx1) (by rw [hx1d]) hid]
      · rw [recordAt_emptied hE hid]
    | _ => rfl
  have hl1' : Live D (w.setCell r s1, ⟨H1 ++ (i, .bytes bs) :: H2, g.over⟩) :=
    live_blank hl1 hB hpw hoc

  -- w2: the Bytes drop.
  obtain ⟨w2, hwp2, g2, hb2, hsp2, hun2, hown2, hemp2⟩ :=
    bytes_drop_out hnat hl1' (H1 := H1) (H2 := H2) rfl (fun ⟨h, hm⟩ => hi ⟨h, hm⟩) hhs
  have hEA : EmptiedAt (w.setCell r s1) r := ⟨x1, recordTag, hx1, by rw [hx1d]⟩
  have hx2 : allocOf w2 r = some x1 := by
    unfold allocOf cellAs; rw [hemp2 r hEA]; exact hx1

  -- The generated drop returns in the world with the record freed.
  have hwp : ∀ Q, wp (core.marker.Destruct.drop_glue b) Q w = Q.ok () (freeAt w2 r) := by
    intro Q
    have hin := hwp2
    rw [hs1, hx1d] at hin
    have hr2 := hx2
    rw [hx1d] at hr2
    rw [wp_drop_glue_buf_view b hcw]
    unfold Owner.release_view
    simp only [drop_view_record hrec]
    rw [wp_bind, wp_drop_unless_unique hrec hlk]
    simp only [ite_true, Post.bind_ok]
    rw [wp_bind, wp_release_external hx hlx hbx hhx hwr hyx hcx hdx hev hb0 hrg
      (by rw [hrefs]; exact hu1) hsl hdsl hin hr2]
    simp only [Post.bind_ok, wp_pure]
  rw [hwp]

  -- w3: the record freed, which no handle reaches.
  have hF : Freed [r] w2 (freeAt w2 r) := freed_freeAt hx2
  have hinv2 : Rep.Inv D (lessOf w2 g2) g2.handles = true := hb2.1.1
  have hx2L : allocOf (lessOf w2 g2) r = some x1 := by
    unfold lessOf; rw [allocOf_cellsLess]; exact hx2
  have hc1 : x1.content = .typed recordTag none := by rw [hx1d]
  have hh1 : x1.heap = true := by rw [hx1d]; exact hhx
  have hboxL : Boxed (lessOf w2 g2) r := ⟨x1, hx2L, hh1, fun bs h => by rw [hc1] at h; cases h⟩
  have hlive3 : Live D (freeAt w2 r, g2) := by
    refine live_free0 hb2.1 hF.toCells ?_ ?_ ?_ ?_ ?_
    · intro o _
      obtain ⟨j, y⟩ := o
      cases y with
      | token word' =>
        simp only [overCell]
        rw [hF.toCells.recordAt (D' := D) ?_]
        intro r' hr' hrF
        simp only [List.mem_singleton] at hrF
        subst hrF
        exact recordAt_none_of_empty (show allocOf (cellsOf w2) r' = some x1 from hx2) hc1 hr'
      | _ => rfl
    · intro y _ _ c hc _
      simp only [List.mem_singleton] at hc
      rw [hc]
      exact hboxL
    · intro y _ word' _ r' hr' hrF
      simp only [List.mem_singleton] at hrF
      rw [hrF] at hr'
      exact recordAt_none_of_empty hx2L hc1 hr'
    · intro c hc hcF
      simp only [List.mem_singleton] at hcF
      rw [hcF] at hc
      have h2' : H.own r ∈ g.handles := own_trade hheld (hown2 r hc)
      obtain ⟨-, hnr⟩ := own_apart (inv_parts hinv0).2.2.2.2 h2'
      exact hnr (List.mem_map.mpr ⟨_, mem_records (List.mem_append_left _ hwb) hrecL, rfl⟩)
    · intro y _ word' _ c hc _
      simp only [List.mem_singleton] at hc
      rw [hc]
      exact hboxL

  -- What the other handles see.
  have hbox0 : Boxed (lessOf w g) r :=
    ⟨x, by rw [hall]; exact hx, hhx, fun bs h => by rw [hcx] at h; cases h⟩
  have hnf : ∀ x' ∈ hs, ∀ e ∈ x'.parts, r ∉ footH D w e := by
    intro x' hx' e he hm
    obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
    rw [← footH_lessOf w g] at hm
    have hxg : y.h ∈ g.handles := mem_handles_of_rest hheld (mem_rest_of_hs hhs hx' he)
    obtain ⟨word', hw', hid⟩ := boxed_footH hbox0 ((inv_parts hinv0).1 _ hxg) hm hy
    have hxn : y.h ∈ (H1 ++ (i, .bytes bs) :: H2).map (·.2) := by
      have := mem_rest_of_hs hhs hx' he
      simp only [List.map_append, List.map_cons, List.mem_append, List.mem_cons] at this ⊢
      rcases this with h | h
      · exact .inl h
      · exact .inr (.inr h)
    exact hpw word' (repWords_partWords hxn hw') hid
  have hS1 : Spared hs w (w.setCell r s1) := by
    refine ⟨by simp [World.setCell], fun c hc => .inl ?_⟩
    have hcr : c ≠ r := fun e => by
      rw [e] at hc
      obtain ⟨x', hx', e, he, hm⟩ := mem_foot.mp hc
      exact hnf x' hx' e he hm
    simp [World.setCell, List.getElem?_set_ne (Ne.symm hcr)]
  have hS3 : Spared hs w2 (freeAt w2 r) := by
    refine ⟨Nat.le_of_eq hF.1.symm, fun c hc => .inl (hF.2.1 c ?_)⟩
    intro hcF
    simp only [List.mem_singleton] at hcF
    rw [hcF] at hc
    obtain ⟨x', hx', e, he, hm⟩ := mem_foot.mp hc
    have he0 := he
    obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
    rw [← footH_lessOf w2 g2] at hm
    obtain ⟨rest2, hp2⟩ := hb2.2.2
    have hx'2 : y.h ∈ g2.handles :=
      List.mem_map.mpr ⟨_, hp2.subset (List.mem_append_left _ (mem_entries hx' he0)), rfl⟩
    exact emptied_not_foot hinv2 hx2L hh1 hc1 hx'2 hy hm
  have hEw : Emptied w (w.setCell r s1) r := by
    rw [hs1, hx1d]; exact emptied_store hsl hdsl hcx
  have hout : ∀ {p : Ptr}, Outside [r] w2 p := fun a _ ha => by
    simp only [List.mem_singleton] at ha
    rw [ha]
    exact ⟨x1, hx2, hh1, fun bs h => by rw [hc1] at h; cases h⟩
  refine ⟨⟨⟨i, g2, hlive3, fun ⟨h, hm⟩ => hb2.2.1 ⟨h, hm⟩, hb2.2.2⟩, by canons⟩,
    (hS1.trans hsp2).trans hS3, fun x' hx' => ?_⟩
  have e3 : view (freeAt w2 r) x' = view w2 x' := view_congr fun e _ => by
    cases e <;> simp only [viewBytes] <;> (try rw [hF.bytesAt (.inr hout)])
  have e1 : view (w.setCell r s1) x' = view w x' := view_congr fun e _ => by
    cases e <;> simp only [viewBytes] <;> (try rw [bytesAt_emptied hEw])
  rw [e3, hun2 x' hx', e1]

/--
`drop_buf` of `Std/BufferLawsOps.lean` over the generated `IoBuf::drop`, from the one open case
of the `Bytes` drop: the other handles stay valid, are spared and show the same bytes.
Premises: `ShareNativeLast`, and the handle is valid with `hs`.
Outcomes: ok only. No panic, no UB, no crash, no divergence.
-/
theorem drop_buf_of_share (hnat : ShareNativeLast) {w : World} {b : IoBuf} {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' } w :=
  drop_buf_of_external (drop_buf_external_one_of hnat) hb


/-! ## The laws of the `Bytes` drop (the raw-memory `Bytes`) -/

/--
`bytes_drop` of `Std/BufferLawsBytes.lean` for the raw-memory `Bytes` over the generated
`Bytes::drop`: the other handles stay valid, are spared and show the same bytes.
Premises: `ShareNativeLast`, and `b` is valid with `hs`.
Outcomes: ok only. No panic, no UB, no crash, no divergence.
-/
theorem bytes_drop_law_of (hnat : ShareNativeLast) {w : World} {b : Bytes} {hs : List Handle}
    (hb : Bufs w (.bytes b :: hs)) :
    wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' } w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  obtain ⟨H1, H2, hheld, hhs⟩ := bufsAt_split hbg
  obtain ⟨v', hwp, g', hb', hsp, hun, -, -⟩ := bytes_drop_out hnat hbg.1 hheld hbg.2.1 hhs
  show wp (core.mem.drop_glue b) _ w
  rw [hwp]
  exact ⟨⟨⟨i, g', hb'⟩, by canons⟩, hsp, hun⟩

/--
`bytes_drop_stays` of `Std/BufferLawsBytes.lean` for the raw-memory `Bytes` over the generated
`Bytes::drop`: a return changes, of the cells that existed, only those the handle reaches, and
nothing of the world but cells.
Premise: `b` is valid with `hs`.
Outcomes: ok only (`DropBuf.bytes_drop`); the post allows the others.
-/
theorem bytes_drop_stays (b : Bytes) (w : World) {hs : List Handle}
    (hb : Bufs w (.bytes b :: hs)) :
    wp (core.marker.Destruct.drop_glue b) (staysPost (foot w [.bytes b]) w) w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrb : repBytes D (lessOf w g) b = true := rep_of_bufsAt hbg (List.mem_cons_self ..)
  obtain ⟨v', hwp, hon, -⟩ := bytes_drop hrb (raisedTo_lessOf w g)
  show wp (core.mem.drop_glue b) _ w
  rw [hwp]
  exact hon.stays fun c hc => by
    simp only [foot, footOf, List.flatMap_cons, List.flatMap_nil, List.append_nil]
    exact hc

end Commonware.LawProof

