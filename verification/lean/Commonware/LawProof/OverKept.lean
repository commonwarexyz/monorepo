import Commonware.LawProof.VocabLaws

/-!
# References past the limit keep apart (O)

`Live` (`Core/RawConcRep.lean`) asks every cell that a reference past the limit claims to be
claimed by every entry of the ghost in a role that shares it (`overApart`, `Claim.Shares`), and
each such reference to be `overKept`. An entry claims each cell of its footprint with the role by
which it reaches it (`claimsH`, `footH_claims`). So `overApart` reads the world through few things:

```text
 claimsH       the footprint of each entry with its roles: allocations and owner pointers
 overKept      the record of a token, the owner record of a Bytes, the number of cells
```

A reference past the limit reads only the allocations of its footprint (`overKept_local`). So a
step keeps `overApart` when the references past the limit stay or go, the allocations of their
footprints stay, the cells only grow, and each claim of the held handles after it was one before
or lies on a cell that no reference past the limit claims (`overApart_mono`). A cell that a held
handle holds alone is such a cell (`overFree_of_own`). The clauses that the proofs read are
derived: a held count cell is claimed as that count or held alone (`count_mem_heldClaims`), so
an `Arc` past the limit names no held count, and no count past the limit is the count of a held
`IoBufMut` (`overApart_mem`, `overApart_sort`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-- The count cells of the records that the held `IoBufMut` handles name. -/
def mutCounts (D' : Decoders) (w : World) (hs : List H) : List Nat :=
  hs.filterMap fun
    | .bufMut _ _ _ word => (recordAt D' w word).map (·.2.refs.id)
    | _ => none

/-- The count cell a reference raised, with what it counts: the record of a token, the shares of
the kind of a `Bytes`. -/
def overSort (D' : Decoders) (w : World) : H → Option (Nat × (Nat ⊕ Kind))
  | .token word => (recordAt D' w word).map fun (r, rec) => (rec.refs.id, .inl r)
  | .bytes b => b.kind.count?.map fun c => (c.id, .inr b.kind)
  | _ => none

variable {D' : Decoders} {w w' : World} {hs hs' : List H}

/-- The sort of a reference reads only the records of the world. -/
theorem overSort_congr (hr : ∀ word, recordAt D' w' word = recordAt D' w word) (y : H) :
    overSort D' w' y = overSort D' w y := by
  unfold overSort
  cases y <;> simp only [hr]

/-- A reference keeps its sort when it keeps its count cell: the tag of a token is the record
its word names. -/
theorem overSort_eq_of_overCell {y : H} (h : overCell D' w' y = overCell D' w y) :
    overSort D' w' y = overSort D' w y := by
  cases y with
  | token word =>
    change (recordAt D' w' word).map (·.2.refs.id) = (recordAt D' w word).map (·.2.refs.id) at h
    change (recordAt D' w' word).map (fun (r, rec) => (rec.refs.id, (.inl r : Nat ⊕ Kind))) =
      (recordAt D' w word).map (fun (r, rec) => (rec.refs.id, (.inl r : Nat ⊕ Kind)))
    cases h1 : recordAt D' w' word with
    | none =>
      cases h2 : recordAt D' w word with
      | none => rfl
      | some q => rw [h1, h2] at h; cases h
    | some q' =>
      cases h2 : recordAt D' w word with
      | none => rw [h1, h2] at h; cases h
      | some q =>
        rw [h1, h2] at h
        obtain ⟨⟨b1, s1, e1⟩, -, -⟩ := recordAt_spec h1
        obtain ⟨⟨b2, s2, e2⟩, -, -⟩ := recordAt_spec h2
        rw [e1] at e2
        simp only [Ptr.into.injEq] at e2
        simp only [Option.map_some, Option.some.injEq] at h ⊢
        rw [h, e2.1]
  | bytes b => rfl
  | buf _ _ _ => rfl
  | bufMut _ _ _ _ => rfl
  | own _ => rfl
  | arc _ => rfl
  | weak _ => rfl

/-- The count cell of a sort is the cell that the reference lowers. -/
theorem overCell_of_overSort {y : H} {k : Nat × (Nat ⊕ Kind)} (h : overSort D' w y = some k) :
    overCell D' w y = some k.1 := by
  cases y with
  | token word =>
    change (recordAt D' w word).map (fun (r, rec) => (rec.refs.id, (.inl r : Nat ⊕ Kind))) =
      some k at h
    change (recordAt D' w word).map (·.2.refs.id) = some k.1
    cases hq : recordAt D' w word with
    | none => rw [hq] at h; cases h
    | some q => rw [hq] at h; cases h; rfl
  | bytes b =>
    change b.kind.count?.map (fun c => (c.id, (.inr b.kind : Nat ⊕ Kind))) = some k at h
    change b.kind.count?.map (·.id) = some k.1
    cases hq : b.kind.count? with
    | none => rw [hq] at h; cases h
    | some c => rw [hq] at h; cases h; rfl
  | buf _ _ _ => cases h
  | bufMut _ _ _ _ => cases h
  | own _ => cases h
  | arc _ => cases h
  | weak _ => cases h

/-- The count cell that a reference lowers is the cell of its sort. -/
theorem overSort_of_overCell {y : H} {c : Nat} (h : overCell D' w y = some c) :
    ∃ t, overSort D' w y = some (c, t) := by
  cases hs : overSort D' w y with
  | none =>
    cases y with
    | token word =>
      change (recordAt D' w word).map (·.2.refs.id) = some c at h
      change (recordAt D' w word).map (fun (r, rec) => (rec.refs.id, (.inl r : Nat ⊕ Kind))) =
        none at hs
      cases hq : recordAt D' w word with
      | none => rw [hq] at h; cases h
      | some q => rw [hq] at hs; cases hs
    | bytes b =>
      change b.kind.count?.map (·.id) = some c at h
      change b.kind.count?.map (fun c => (c.id, (.inr b.kind : Nat ⊕ Kind))) = none at hs
      cases hq : b.kind.count? with
      | none => rw [hq] at h; cases h
      | some q => rw [hq] at hs; cases hs
    | _ => cases h
  | some k =>
    have := overCell_of_overSort hs
    rw [h] at this
    cases this
    exact ⟨k.2, rfl⟩

theorem mem_dedup {α : Type} [BEq α] [LawfulBEq α] {l : List α} {x : α} :
    x ∈ dedup l ↔ x ∈ l := by
  unfold dedup
  suffices h : ∀ acc : List α,
      x ∈ l.foldl (fun acc x => if acc.contains x then acc else acc ++ [x]) acc ↔
        x ∈ acc ∨ x ∈ l by
    rw [h]; simp
  induction l with
  | nil => intro acc; simp
  | cons y ys ih =>
    intro acc
    simp only [List.foldl_cons]
    rw [ih]
    split
    · rename_i hc
      have hy : y ∈ acc := List.contains_iff_mem.mp hc
      constructor
      · rintro (h | h)
        · exact .inl h
        · exact .inr (List.mem_cons_of_mem _ h)
      · rintro (h | h)
        · exact .inl h
        · rcases List.mem_cons.mp h with rfl | h
          · exact .inl hy
          · exact .inr h
    · simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false]
      constructor
      · rintro ((h | h) | h)
        · exact .inl h
        · exact .inr (.inl h)
        · exact .inr (.inr h)
      · rintro (h | h | h)
        · exact .inl (.inl h)
        · exact .inl (.inr h)
        · exact .inr h

/-! ## Claims -/

theorem mem_footH_iff {y : H} {c : Nat} :
    c ∈ footH D' w y ↔ ∃ x ∈ claimsH D' w y, x.1 = c := by
  rw [← footH_claims, List.mem_map]

theorem mem_footH_of_claim {y : H} {x : Nat × Claim} (hx : x ∈ claimsH D' w y) :
    x.1 ∈ footH D' w y :=
  mem_footH_iff.mpr ⟨x, hx, rfl⟩

section Rec

variable (hrec : ∀ r, recordOf D' w' r = recordOf D' w r)
include hrec

theorem recordCells_rec : recordCells D' w' = recordCells D' w := by
  funext r
  unfold recordCells
  rw [hrec]

theorem recordFoot_rec : recordFoot D' w' = recordFoot D' w := by
  funext r
  unfold recordFoot bytesCells
  rw [recordCells_rec hrec, hrec]

theorem recordCellClaims_rec : recordCellClaims D' w' = recordCellClaims D' w := by
  funext r
  unfold recordCellClaims
  rw [hrec]

theorem bytesClaims_rec : bytesClaims D' w' = bytesClaims D' w := by
  funext b
  unfold bytesClaims
  rw [recordCellClaims_rec hrec]

theorem recordClaims_rec : recordClaims D' w' = recordClaims D' w := by
  funext r
  unfold recordClaims
  rw [recordCellClaims_rec hrec, hrec, bytesClaims_rec hrec]

/-- The claims of an entry read only the records and the pointer cells of the world. -/
theorem claimsH_rec (hp : ∀ c, cellAs (T := Ptr) w' c = cellAs (T := Ptr) w c) (h : H) :
    claimsH D' w' h = claimsH D' w h := by
  cases h <;> simp only [claimsH, hp, recordClaims_rec hrec, bytesClaims_rec hrec,
    recordFoot_rec hrec]

end Rec

/-- The claims of an entry read only allocations and pointer cells. -/
theorem claimsH_congr (ha : ∀ a, allocOf w' a = allocOf w a)
    (hp : ∀ c, cellAs (T := Ptr) w' c = cellAs (T := Ptr) w c) (h : H) :
    claimsH D' w' h = claimsH D' w h :=
  claimsH_rec (recordOf_congr ha) hp h

/-- The claims of an entry read the records and the word of the entry only. -/
theorem claimsH_word (hrec : ∀ r, recordOf D' w' r = recordOf D' w r) {y : H}
    (hw : wordOf w' y = wordOf w y) : claimsH D' w' y = claimsH D' w y := by
  cases y with
  | buf p n c =>
    simp only [wordOf] at hw
    simp only [claimsH, hw, recordClaims_rec hrec]
  | _ => simp only [claimsH, recordClaims_rec hrec, bytesClaims_rec hrec, recordFoot_rec hrec]

/-! ## The records the claims look up -/

/-- The records whose cells the claims of an entry read (`claimsH`): the record of its word or
of its owned cell with the owner record of the `Bytes` that record keeps (`recordLooks`), or the
owner record of its `Bytes`. A word may name no record: it is looked up all the same. -/
def looksH (D' : Decoders) (w : World) : H → List Nat
  | .buf _ _ c => (recordId (cellAs w c.id)).toList.flatMap (recordLooks D' w)
  | .bufMut _ _ _ word => (recordId (some word)).toList.flatMap (recordLooks D' w)
  | .bytes b => (ownerRecord D' b).toList
  | .token word => (recordId (some word)).toList.flatMap (recordLooks D' w)
  | .own c => recordLooks D' w c
  | .arc _ => []
  | .weak _ => []

section Looks

variable {b : Bytes} (hb : ∀ r, ownerRecord D' b = some r → recordOf D' w' r = recordOf D' w r)
include hb

theorem bytesClaims_looks : bytesClaims D' w' b = bytesClaims D' w b := by
  obtain ⟨ptr, len, kind⟩ := b
  cases kind with
  | static => rfl
  | heap base l c => rfl
  | owner tag v c =>
    unfold ownerRecord at hb
    dsimp only at hb
    unfold bytesClaims
    dsimp only
    cases ho : D'.owner tag v with
    | none => rfl
    | some o =>
      simp only [ho, Option.bind_some] at hb
      dsimp only
      cases hid : recordId (some o.word) with
      | none => rfl
      | some r =>
        simp only [Option.toList_some, List.flatMap_cons, List.flatMap_nil, List.append_nil]
        unfold recordCellClaims
        rw [hb r hid]

theorem bytesCells_looks : bytesCells D' w' b = bytesCells D' w b := by
  obtain ⟨ptr, len, kind⟩ := b
  cases kind with
  | static => rfl
  | heap base l c => rfl
  | owner tag v c =>
    unfold ownerRecord at hb
    dsimp only at hb
    unfold bytesCells
    dsimp only
    cases ho : D'.owner tag v with
    | none => rfl
    | some o =>
      simp only [ho, Option.bind_some] at hb
      dsimp only
      cases hid : recordId (some o.word) with
      | none => rfl
      | some r =>
        simp only [Option.toList_some, List.flatMap_cons, List.flatMap_nil, List.append_nil]
        unfold recordCells
        rw [hb r hid]

end Looks

section RecLooks

variable {r : Nat} (hr : ∀ r' ∈ recordLooks D' w r, recordOf D' w' r' = recordOf D' w r')
include hr

theorem recordOf_looks_self : recordOf D' w' r = recordOf D' w r :=
  hr r (by unfold recordLooks; exact List.mem_cons_self)

theorem owner_looks {refs : Atomic Usize} {b : Bytes}
    (hro : recordOf D' w r = some ⟨refs, .external b⟩) :
    ∀ r', ownerRecord D' b = some r' → recordOf D' w' r' = recordOf D' w r' := fun r' hr' =>
  hr r' (by simp [recordLooks, hro, hr'])

/-- The claims of record `r` read only the records it looks up. -/
theorem recordClaims_looks : recordClaims D' w' r = recordClaims D' w r := by
  have h0 := recordOf_looks_self hr
  unfold recordClaims recordCellClaims
  rw [h0]
  cases hro : recordOf D' w r with
  | none => rfl
  | some rec =>
    obtain ⟨refs, st⟩ := rec
    cases st with
    | native base l => rfl
    | external b => simp only [bytesClaims_looks (owner_looks hr hro)]

/-- The cells of record `r` read only the records it looks up. -/
theorem recordFoot_looks : recordFoot D' w' r = recordFoot D' w r := by
  have h0 := recordOf_looks_self hr
  unfold recordFoot recordCells
  rw [h0]
  cases hro : recordOf D' w r with
  | none => rfl
  | some rec =>
    obtain ⟨refs, st⟩ := rec
    cases st with
    | native base l => rfl
    | external b => simp only [bytesCells_looks (owner_looks hr hro)]

end RecLooks

theorem flatMap_looks {β : Type} {o : Option Nat} {f g : Nat → List β}
    (h : ∀ r, o = some r → f r = g r) : o.toList.flatMap f = o.toList.flatMap g := by
  cases o with
  | none => rfl
  | some r => simp only [Option.toList_some, List.flatMap_cons, List.flatMap_nil, h r rfl]

/-- The claims of an entry read only its word and the records it looks up (`looksH`). -/
theorem claimsH_looks {y : H} (hl : ∀ r ∈ looksH D' w y, recordOf D' w' r = recordOf D' w r)
    (hw : wordOf w' y = wordOf w y) : claimsH D' w' y = claimsH D' w y := by
  have hrec : ∀ o : Option Nat, (∀ r, o = some r → ∀ r' ∈ recordLooks D' w r, r' ∈
      o.toList.flatMap (recordLooks D' w)) := fun o r ho r' hr' => by
    subst ho
    simp only [Option.toList_some, List.flatMap_cons, List.flatMap_nil, List.append_nil]
    exact hr'
  cases y with
  | buf p n c =>
    simp only [wordOf] at hw
    simp only [looksH] at hl
    simp only [claimsH, hw]
    rw [flatMap_looks fun r hr => recordClaims_looks fun r' hr' => hl r' (hrec _ r hr r' hr')]
  | bufMut p n cap word =>
    simp only [looksH] at hl
    simp only [claimsH]
    rw [flatMap_looks fun r hr => recordFoot_looks fun r' hr' => hl r' (hrec _ r hr r' hr')]
  | bytes b =>
    exact bytesClaims_looks fun r hr => hl r (by simp [looksH, hr])
  | token word =>
    simp only [looksH] at hl
    simp only [claimsH]
    rw [flatMap_looks fun r hr => recordClaims_looks fun r' hr' => hl r' (hrec _ r hr r' hr')]
  | own c =>
    simp only [looksH] at hl
    simp only [claimsH]
    rw [recordFoot_looks hl]
  | arc c => rfl
  | weak c => rfl

/-! ## The records a valid entry looks up exist -/

theorem recordOf_some_lt {r : Nat} (h : (recordOf D' w r).isSome = true) : r < w.cells.length := by
  unfold recordOf at h
  cases ha : allocOf w r with
  | none => rw [ha] at h; cases h
  | some x => exact allocOf_lt ha

theorem ownerRec_eq (b : Bytes) : ownerRec D' b = (ownerRecord D' b).toList := by
  obtain ⟨ptr, len, kind⟩ := b
  cases kind with
  | static => rfl
  | heap base l c => rfl
  | owner tag v c =>
    unfold ownerRec ownerRecord
    dsimp only
    cases D'.owner tag v <;> rfl

/-- The owner record of a valid `Bytes` lies in a cell that exists: it is a record. -/
theorem ownerRecord_lt {b : Bytes} (h : repBytes D' w b = true) {r : Nat}
    (hr : ownerRecord D' b = some r) : r < w.cells.length :=
  recordOf_some_lt (repBytes_ownerRec h r (by rw [ownerRec_eq, hr]; simp))

/-- The records that a valid entry looks up lie in cells that exist. -/
theorem looksH_lt {y : H} (h : repH D' w y = true) : ∀ r ∈ looksH D' w y, r < w.cells.length := by
  have hrec : ∀ {r0 : Nat} {refs : Atomic Usize} {st : StorageV},
      recordOf D' w r0 = some ⟨refs, st⟩ →
      (∀ b, st = .external b → repBytes D' w b = true) →
      ∀ r ∈ recordLooks D' w r0, r < w.cells.length := by
    intro r0 refs st hro hst r hr
    simp only [recordLooks, hro, List.mem_cons] at hr
    rcases hr with rfl | hr
    · exact recordOf_some_lt (by rw [hro]; rfl)
    · cases st with
      | native base l => simp at hr
      | external b =>
        cases hob : ownerRecord D' b with
        | none => simp [hob] at hr
        | some r1 =>
          simp [hob] at hr
          rw [hr]
          exact ownerRecord_lt (hst b rfl) hob
  have hword : ∀ {word : Ptr},
      (∀ r0, recordId (some word) = some r0 → ∃ refs st, recordOf D' w r0 = some ⟨refs, st⟩ ∧
        ∀ b, st = .external b → repBytes D' w b = true) →
      ∀ r ∈ (recordId (some word)).toList.flatMap (recordLooks D' w), r < w.cells.length := by
    intro word hw r hr
    cases hid : recordId (some word) with
    | none => rw [hid] at hr; cases hr
    | some r0 =>
      rw [hid] at hr
      simp only [Option.toList_some, List.flatMap_cons, List.flatMap_nil, List.append_nil] at hr
      obtain ⟨refs, st, hro, hst⟩ := hw r0 hid
      exact hrec hro hst r hr
  cases y with
  | buf p n c =>
    simp only [repH, Option.any_eq_true] at h
    obtain ⟨word, hw, hrb⟩ := h
    simp only [looksH, hw]
    apply hword
    intro r0 hid
    unfold repBuf at hrb
    simp only [Bool.or_eq_true] at hrb
    rcases hrb with hcore | hext
    · obtain ⟨refs, base, l, hro⟩ := repBufCore_record hcore hid
      exact ⟨refs, _, hro, fun b hb => by cases hb⟩
    · split at hext
      · rename_i r0' refs b hq
        simp only [Bool.and_eq_true] at hext
        obtain ⟨⟨b0, s0, rfl⟩, hro, -⟩ := recordAt_spec hq
        simp only [recordId, Option.some.injEq] at hid
        subst hid
        exact ⟨refs, _, hro, fun b' hb' => by cases hb'; exact hext.1.2⟩
      · cases hext
  | bufMut p n cap word =>
    simp only [repH] at h
    unfold repMut at h
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    simp only [looksH]
    apply hword
    intro r0 hid
    match word, h, hid with
    | .into r1 b s 0, h, hid =>
      simp only [recordId, Option.some.injEq] at hid
      subst hid
      simp only at h
      split at h
      · rename_i r' refs base l hq
        obtain ⟨-, hro, -⟩ := recordAt_spec hq
        obtain ⟨⟨b0, s0, he⟩, -, -⟩ := recordAt_spec hq
        simp only [Ptr.into.injEq] at he
        obtain ⟨rfl, -, -, -⟩ := he
        exact ⟨refs, _, hro, fun b hb => by cases hb⟩
      · cases h
  | bytes b =>
    intro r hr
    simp only [looksH] at hr
    cases hob : ownerRecord D' b with
    | none => simp [hob] at hr
    | some r1 =>
      simp [hob] at hr
      rw [hr]
      exact ownerRecord_lt h hob
  | token word =>
    simp only [repH] at h
    simp only [looksH]
    apply hword
    intro r0 hid
    split at h
    · rename_i r0' rec hq
      obtain ⟨refs, st⟩ := rec
      simp only [Bool.and_eq_true] at h
      obtain ⟨⟨b0, s0, rfl⟩, hro, -⟩ := recordAt_spec hq
      simp only [recordId, Option.some.injEq] at hid
      subst hid
      exact ⟨refs, st, hro, fun b hb => by subst hb; exact h.2⟩
    · cases h
  | own c =>
    simp only [repH, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at h
    exact h.2
  | arc c => simp [looksH]
  | weak c => simp [looksH]

/-! ## Rep of an owned cell -/

theorem repH_own_iff {c : Nat} : repH D' w (.own c) = true ↔
    (c < w.cells.length ∧ (allocOf w c).all (·.live) = true) ∧
      ∀ r ∈ recordLooks D' w c, r < w.cells.length := by
  simp only [repH, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true]

theorem recordLooks_congr {c : Nat} (h : recordOf D' w' c = recordOf D' w c) :
    recordLooks D' w' c = recordLooks D' w c := by
  unfold recordLooks
  rw [h]

/-- The records an owned cell looks up stay in cells that exist when its record stays and no cell
goes. -/
theorem looks_own_mono {c : Nat} (hr : recordOf D' w' c = recordOf D' w c)
    (hlen : w.cells.length ≤ w'.cells.length)
    (h : ∀ r ∈ recordLooks D' w c, r < w.cells.length) :
    ∀ r ∈ recordLooks D' w' c, r < w'.cells.length := fun r hm => by
  rw [recordLooks_congr hr] at hm
  exact Nat.lt_of_lt_of_le (h r hm) hlen

/-- An owned cell that holds no external record looks up only itself. -/
theorem looks_own_of {c : Nat} (hc : c < w.cells.length)
    (h : ∀ refs b, recordOf D' w c = some ⟨refs, .external b⟩ →
      ∀ r, ownerRecord D' b = some r → r < w.cells.length) :
    ∀ r ∈ recordLooks D' w c, r < w.cells.length := by
  intro r hm
  unfold recordLooks at hm
  rcases List.mem_cons.mp hm with rfl | hm
  · exact hc
  · cases hro : recordOf D' w c with
    | none => rw [hro] at hm; cases hm
    | some rec =>
      obtain ⟨refs, st⟩ := rec
      rw [hro] at hm
      cases st with
      | native base l => cases hm
      | external b =>
        cases hob : ownerRecord D' b with
        | none => simp [hob] at hm
        | some r1 =>
          simp [hob] at hm
          rw [hm]
          exact h refs b hro r1 hob

theorem mem_heldClaims {y : Nat × Claim} :
    y ∈ heldClaims D' w hs ↔ ∃ h ∈ hs, y ∈ claimsH D' w h := by
  unfold heldClaims
  exact List.mem_flatMap

theorem mem_overClaimsOf {over : List (Nat × H)} {x : Nat × Claim} :
    x ∈ overClaimsOf D' w over ↔ ∃ e ∈ over, x ∈ claimsH D' w e.2 := by
  unfold overClaimsOf
  exact List.mem_flatMap

/-- The claims of the references past the limit are the same when each of theirs is. -/
theorem overClaimsOf_congr {over : List (Nat × H)}
    (h : ∀ e ∈ over, claimsH D' w' e.2 = claimsH D' w e.2) :
    overClaimsOf D' w' over = overClaimsOf D' w over := by
  unfold overClaimsOf
  induction over with
  | nil => rfl
  | cons e t ih =>
    simp only [List.flatMap_cons]
    rw [h e List.mem_cons_self, ih fun e' he' => h e' (List.mem_cons_of_mem _ he')]

theorem recordCellClaims_self {r : Nat} {rec : RecordV} (h : recordOf D' w r = some rec) :
    (r, Claim.record) ∈ recordCellClaims D' w r ∧
      (rec.refs.id, Claim.count (.inl r)) ∈ recordCellClaims D' w r := by
  unfold recordCellClaims
  rw [h]
  exact ⟨List.mem_cons_self, List.mem_cons_of_mem _ List.mem_cons_self⟩

theorem recordClaims_cell {r : Nat} {x : Nat × Claim} (hx : x ∈ recordCellClaims D' w r) :
    x ∈ recordClaims D' w r := by
  unfold recordClaims
  exact List.mem_append_left _ hx

theorem recordClaims_bytes {r : Nat} {refs : Atomic Usize} {b : Bytes}
    (h : recordOf D' w r = some ⟨refs, .external b⟩) {x : Nat × Claim}
    (hx : x ∈ bytesClaims D' w b) : x ∈ recordClaims D' w r := by
  unfold recordClaims
  rw [h]
  exact List.mem_append_right _ hx

/-- The count of a share is claimed by its `Bytes`. -/
theorem count_mem_bytesClaims {b : Bytes} {c : Atomic Usize} (hc : b.kind.count? = some c) :
    (c.id, Claim.count (.inr b.kind)) ∈ bytesClaims D' w b := by
  unfold bytesClaims
  apply List.mem_append_right
  obtain ⟨ptr, len, kind⟩ := b
  cases kind with
  | static => simp [Kind.count?] at hc
  | heap base l cc =>
    simp only [Kind.count?, Option.some.injEq] at hc
    subst hc
    exact List.mem_cons_self
  | owner tag v cc =>
    simp only [Kind.count?, Option.some.injEq] at hc
    subst hc
    exact List.mem_cons_self

/-- The count cell of a sort is claimed. -/
theorem count_mem_overClaims {y : H} {k : Nat × (Nat ⊕ Kind)} (h : overSort D' w y = some k) :
    (k.1, .count k.2) ∈ claimsH D' w y := by
  cases y with
  | token word =>
    change (recordAt D' w word).map (fun (r, rec) => (rec.refs.id, (.inl r : Nat ⊕ Kind))) =
      some k at h
    cases hq : recordAt D' w word with
    | none => rw [hq] at h; cases h
    | some q =>
      rw [hq] at h
      cases h
      obtain ⟨r, rec⟩ := q
      obtain ⟨⟨b, s, rfl⟩, hro, -⟩ := recordAt_spec hq
      show _ ∈ (recordId (some (Ptr.into r b s 0))).toList.flatMap (recordClaims D' w)
      simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
        List.append_nil]
      exact recordClaims_cell (recordCellClaims_self hro).2
  | bytes b =>
    change b.kind.count?.map (fun c => (c.id, (.inr b.kind : Nat ⊕ Kind))) = some k at h
    cases hc : b.kind.count? with
    | none => rw [hc] at h; cases h
    | some c =>
      rw [hc] at h
      cases h
      exact count_mem_bytesClaims hc
  | buf _ _ _ => cases h
  | bufMut _ _ _ _ => cases h
  | own _ => cases h
  | arc _ => cases h
  | weak _ => cases h

/-- The cell of an `Arc` reference is claimed. -/
theorem arc_mem_overClaims {y : H} {c : Nat} (h : arcCell y = some c) :
    (c, .arc) ∈ claimsH D' w y := by
  cases y with
  | arc a =>
    simp only [arcCell, Option.some.injEq] at h
    subst h
    exact List.mem_singleton_self _
  | weak a =>
    simp only [arcCell, Option.some.injEq] at h
    subst h
    exact List.mem_singleton_self _
  | _ => cases h

/-- A claim on what a handle reaches through its word: the handle claims it, or holds its cell
alone (an `IoBufMut`). -/
def ClaimsIn (D' : Decoders) (w : World) (y : H) (L : List (Nat × Claim)) : Prop :=
  ∀ x ∈ L, x ∈ claimsH D' w y ∨ (x.1, Claim.own) ∈ claimsH D' w y

theorem own_mem_map {l : List Nat} {c : Nat} (h : c ∈ l) :
    (c, Claim.own) ∈ l.map (·, Claim.own) :=
  List.mem_map.mpr ⟨c, h, rfl⟩

/-- The record that a handle's word names is claimed by the handle. -/
theorem recordClaims_in {y : H} {word : Ptr} (hw : wordOf w y = some word) {r : Nat}
    {rec : RecordV} (hr : recordAt D' w word = some (r, rec)) :
    ClaimsIn D' w y (recordClaims D' w r) := by
  obtain ⟨⟨b, s, rfl⟩, -, -⟩ := recordAt_spec hr
  intro x hx
  cases y with
  | buf p n cell =>
    simp only [wordOf] at hw
    left
    simp only [claimsH, hw, recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
      List.append_nil]
    exact List.mem_append_right _ hx
  | bufMut p n cap wd =>
    simp only [wordOf, Option.some.injEq] at hw
    subst hw
    right
    simp only [claimsH, recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
      List.append_nil]
    refine own_mem_map (List.mem_append_right _ ?_)
    rw [← recordClaims_cells]
    exact List.mem_map_of_mem hx
  | token wd =>
    simp only [wordOf, Option.some.injEq] at hw
    subst hw
    left
    simp only [claimsH, recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
      List.append_nil]
    exact hx
  | bytes _ => simp [wordOf] at hw
  | own _ => simp [wordOf] at hw
  | arc _ => simp [wordOf] at hw
  | weak _ => simp [wordOf] at hw

/-- The record that the word of an `IoBuf` or a token names is claimed by the handle in the same
roles. -/
theorem recordClaims_sub_of_word {y : H} {word : Ptr} (hw : wordOf w y = some word) {r : Nat}
    {rec : RecordV} (hr : recordAt D' w word = some (r, rec))
    (hm : ∀ p n cap wd, y ≠ .bufMut p n cap wd) {x : Nat × Claim}
    (hx : x ∈ recordClaims D' w r) : x ∈ claimsH D' w y := by
  obtain ⟨⟨b, s, rfl⟩, -, -⟩ := recordAt_spec hr
  cases y with
  | buf p n cell =>
    simp only [wordOf] at hw
    simp only [claimsH, hw, recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
      List.append_nil]
    exact List.mem_append_right _ hx
  | bufMut p n cap wd => exact absurd rfl (hm p n cap wd)
  | token wd =>
    simp only [wordOf, Option.some.injEq] at hw
    subst hw
    simp only [claimsH, recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
      List.append_nil]
    exact hx
  | bytes _ => simp [wordOf] at hw
  | own _ => simp [wordOf] at hw
  | arc _ => simp [wordOf] at hw
  | weak _ => simp [wordOf] at hw

/-- The claims of a token are those of its record. -/
theorem claimsH_token {word : Ptr} {r : Nat} {rec : RecordV}
    (hr : recordAt D' w word = some (r, rec)) :
    claimsH D' w (.token word) = recordClaims D' w r := by
  obtain ⟨⟨b, s, rfl⟩, -, -⟩ := recordAt_spec hr
  show (recordId (some (Ptr.into r b s 0))).toList.flatMap (recordClaims D' w) = _
  simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil, List.append_nil]

/-- A `Bytes` of a list is claimed by a handle of the list: its own, or that of the handle whose
external record keeps it. -/
theorem bytesClaims_in {l : List H} {b : Bytes} (hb : b ∈ allBytes D' w l) :
    ∃ y ∈ l, ClaimsIn D' w y (bytesClaims D' w b) := by
  unfold allBytes at hb
  rcases List.mem_append.mp hb with hb | hb
  · obtain ⟨y, hy, hyb⟩ := List.mem_filterMap.mp hb
    cases y with
    | bytes b' =>
      simp only [Option.some.injEq] at hyb
      subst hyb
      exact ⟨.bytes b', hy, fun x hx => .inl hx⟩
    | _ => simp at hyb
  · obtain ⟨⟨r, b'⟩, hm, rfl⟩ := List.mem_map.mp hb
    unfold innerBytes at hm
    rw [mem_dedup] at hm
    obtain ⟨y, hy, hyb⟩ := List.mem_filterMap.mp hm
    refine ⟨y, hy, fun x hx => ?_⟩
    cases hw : wordOf w y with
    | none => rw [hw] at hyb; simp at hyb
    | some word =>
      rw [hw] at hyb
      simp only [Option.bind_some] at hyb
      cases hwr : recordAt D' w word with
      | none => rw [hwr] at hyb; simp at hyb
      | some q =>
        rw [hwr] at hyb
        obtain ⟨r0, refs, st⟩ := q
        cases st with
        | native _ _ => simp at hyb
        | external b0 =>
          simp only [Option.some.injEq, Prod.mk.injEq] at hyb
          obtain ⟨rfl, rfl⟩ := hyb
          obtain ⟨-, hro, -⟩ := recordAt_spec hwr
          exact recordClaims_in hw hwr x (recordClaims_bytes hro hx)

/-- The record that a share of a list names is claimed by a handle of the list. -/
theorem shareClaims_in {l : List H} {s : Nat × Ptr} (hs : s ∈ ownerShares D' w l) {r : Nat}
    {rec : RecordV} (hr : recordAt D' w s.2 = some (r, rec)) :
    ∃ y ∈ l, ClaimsIn D' w y (recordCellClaims D' w r) := by
  unfold ownerShares at hs
  rw [mem_dedup] at hs
  obtain ⟨b, hb, hbs⟩ := List.mem_filterMap.mp hs
  obtain ⟨y, hy, hsub⟩ := bytesClaims_in hb
  refine ⟨y, hy, fun x hx => hsub x ?_⟩
  obtain ⟨ptr, len, kind⟩ := b
  cases kind with
  | owner tag v cnt =>
    simp only at hbs
    cases ho : D'.owner tag v with
    | none => rw [ho] at hbs; simp at hbs
    | some o =>
      rw [ho] at hbs
      simp only [Option.map_some, Option.some.injEq] at hbs
      subst hbs
      obtain ⟨⟨b0, s0, hword⟩, -, -⟩ := recordAt_spec hr
      simp only at hword
      unfold bytesClaims
      simp only [ho, hword, recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
        List.append_nil, List.mem_append, List.mem_cons]
      exact .inr (.inr (.inr hx))
  | _ => simp at hbs

/-- A held count cell is claimed as that count, or held alone (the count of the record of a held
`IoBufMut`). -/
theorem count_mem_heldClaims {k : Nat × (Nat ⊕ Kind)} (hk : k ∈ countCells D' w hs) :
    (k.1, .count k.2) ∈ heldClaims D' w hs ∨ (k.1, .own) ∈ heldClaims D' w hs := by
  have lift : ∀ y ∈ hs, ∀ L, ClaimsIn D' w y L → (k.1, Claim.count k.2) ∈ L →
      (k.1, .count k.2) ∈ heldClaims D' w hs ∨ (k.1, .own) ∈ heldClaims D' w hs :=
    fun y hy L hL hx => (hL _ hx).imp (fun h => mem_heldClaims.mpr ⟨y, hy, h⟩)
      (fun h => mem_heldClaims.mpr ⟨y, hy, h⟩)
  unfold countCells at hk
  rcases List.mem_append.mp hk with hk | hk
  · obtain ⟨⟨r, rec⟩, hm, rfl⟩ := List.mem_map.mp hk
    unfold records at hm
    rw [mem_dedup] at hm
    obtain ⟨word, hw, hr⟩ := List.mem_filterMap.mp hm
    obtain ⟨-, hro, -⟩ := recordAt_spec hr
    have hc := (recordCellClaims_self hro).2
    rcases List.mem_append.mp hw with hw | hw
    · obtain ⟨y, hy, hyw⟩ := List.mem_filterMap.mp hw
      exact lift y hy _ (recordClaims_in hyw hr) (recordClaims_cell hc)
    · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hw
      obtain ⟨y, hy, hsub⟩ := shareClaims_in hs hr
      exact lift y hy _ hsub hc
  · obtain ⟨b, hb, hbk⟩ := List.mem_filterMap.mp hk
    obtain ⟨y, hy, hsub⟩ := bytesClaims_in hb
    cases hc : b.kind.count? with
    | none => rw [hc] at hbk; simp at hbk
    | some c =>
      rw [hc] at hbk
      simp only [Option.map_some, Option.some.injEq] at hbk
      subst hbk
      exact lift y hy _ hsub (count_mem_bytesClaims hc)

/-- The count cell of the record of a held `IoBufMut` is held alone. -/
theorem mut_mem_heldClaims {c : Nat} (hc : c ∈ mutCounts D' w hs) :
    (c, .own) ∈ heldClaims D' w hs := by
  unfold mutCounts at hc
  obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hc
  cases y with
  | bufMut p n cap word =>
    dsimp only at hyc
    cases hr : recordAt D' w word with
    | none => rw [hr] at hyc; cases hyc
    | some q =>
      rw [hr] at hyc
      simp only [Option.map_some, Option.some.injEq] at hyc
      subst hyc
      obtain ⟨r, rec⟩ := q
      have hx := recordClaims_in (y := .bufMut p n cap word) rfl hr _
        (recordClaims_cell (recordCellClaims_self (recordAt_spec hr).2.1).2)
      refine mem_heldClaims.mpr ⟨_, hy, ?_⟩
      rcases hx with hx | hx
      · simp only [claimsH, List.mem_map] at hx
        obtain ⟨_, -, hx⟩ := hx
        cases hx
      · exact hx
  | _ => simp at hyc

/-- An owned cell is held alone. -/
theorem own_mem_heldClaims {c : Nat} (hc : H.own c ∈ hs) : (c, .own) ∈ heldClaims D' w hs :=
  mem_heldClaims.mpr ⟨.own c, hc, by
    simp only [claimsH, List.map_cons]
    exact List.mem_cons_self⟩

/-- The count cell of a held `Arc` reference or `Weak` is claimed as an `Arc`. -/
theorem arc_mem_heldClaims {y : H} (hy : y ∈ hs) {c : Nat} (h : arcCell y = some c) :
    (c, .arc) ∈ heldClaims D' w hs :=
  mem_heldClaims.mpr ⟨y, hy, arc_mem_overClaims h⟩

/-! ## The parts of `overApart` -/

theorem Claim.shares_own (x : Claim) : x.Shares .own = false := by
  cases x <;> rfl

/-- `overApart` as a statement: the claims, and each reference `overKept`. -/
theorem overApart_iff {g : Ghost} : overApart D' w g = true ↔
    (∀ x ∈ overClaimsOf D' w g.over,
      ∀ y ∈ heldClaims D' w g.handles ++ overClaimsOf D' w g.over,
        y.1 = x.1 → x.2.Shares y.2 = true) ∧ ∀ e ∈ g.over, overKept D' w e.2 = true := by
  unfold overApart
  simp only [Bool.and_eq_true, List.all_eq_true, Bool.or_eq_true, bne_iff_ne, ne_eq]
  constructor
  · rintro ⟨h1, h2⟩
    refine ⟨fun x hx y hy hxy => ?_, h2⟩
    rcases h1 x hx y hy with h | h
    · exact absurd hxy h
    · exact h
  · rintro ⟨h1, h2⟩
    refine ⟨fun x hx y hy => ?_, h2⟩
    by_cases hxy : y.1 = x.1
    · exact .inr (h1 x hx y hy hxy)
    · exact .inl hxy

/-- No reference past the limit claims cell `c`. -/
def OverFree (D' : Decoders) (w : World) (g : Ghost) (c : Nat) : Prop :=
  ∀ x ∈ overClaimsOf D' w g.over, x.1 ≠ c

/-- Every cell that a reference past the limit claims exists. -/
theorem overClaims_lt {g : Ghost} (h : overApart D' w g = true) {x : Nat × Claim}
    (hx : x ∈ overClaimsOf D' w g.over) : x.1 < w.cells.length := by
  obtain ⟨e, he, hxe⟩ := mem_overClaimsOf.mp hx
  have hk := (overApart_iff.mp h).2 e he
  unfold overKept at hk
  simp only [Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at hk
  exact hk.2 x hxe

/-- A cell at or past the end is claimed by no reference past the limit. -/
theorem overFree_of_le {g : Ghost} (h : overApart D' w g = true) {c : Nat}
    (hc : w.cells.length ≤ c) : OverFree D' w g c :=
  fun x hx e => by have := overClaims_lt h hx; omega

/-- A held claim on a cell that a reference past the limit claims shares it. -/
theorem overApart_held {g : Ghost} (h : overApart D' w g = true) {x y : Nat × Claim}
    (hx : x ∈ overClaimsOf D' w g.over) (hy : y ∈ heldClaims D' w g.handles) (hxy : y.1 = x.1) :
    x.2.Shares y.2 = true :=
  (overApart_iff.mp h).1 x hx y (List.mem_append_left _ hy) hxy

/-- A cell that a held handle holds alone is claimed by no reference past the limit. -/
theorem overFree_of_own {g : Ghost} (h : overApart D' w g = true) {c : Nat}
    (hc : (c, Claim.own) ∈ heldClaims D' w g.handles) : OverFree D' w g c := by
  intro x hx hxc
  have := overApart_held h hx hc hxc.symm
  rw [Claim.shares_own] at this
  cases this

/-- The count a reference past the limit raised: it exists, and a held handle counts there only
what the reference raised. -/
theorem overApart_sort {g : Ghost} (h : overApart D' w g = true) {e : Nat × H} (he : e ∈ g.over)
    {k : Nat × (Nat ⊕ Kind)} (hk : overSort D' w e.2 = some k) :
    k.1 < w.cells.length ∧ ∀ k' ∈ countCells D' w g.handles, k'.1 = k.1 → k' = k := by
  have hx : (k.1, Claim.count k.2) ∈ overClaimsOf D' w g.over :=
    mem_overClaimsOf.mpr ⟨e, he, count_mem_overClaims hk⟩
  refine ⟨overClaims_lt h hx, fun k' hk' e1 => ?_⟩
  rcases count_mem_heldClaims hk' with hy | hy
  · have := overApart_held h hx hy e1
    simp only [Claim.Shares, beq_iff_eq] at this
    exact Prod.ext e1 this.symm
  · exact absurd (overFree_of_own h hy _ hx) (by rw [e1]; exact fun h => h rfl)

/-- The clauses of `overApart` for one reference past the limit: an `Arc` one names no held
count cell, none counts in the record of a held `IoBufMut`, and it is `overKept`. -/
theorem overApart_mem {g : Ghost} (h : overApart D' w g = true) {e : Nat × H} (he : e ∈ g.over) :
    ((arcCell e.2).all fun c => !((countCells D' w g.handles).map (·.1)).contains c) = true ∧
      ((overCell D' w e.2).all fun c => !(mutCounts D' w g.handles).contains c) = true ∧
      overKept D' w e.2 = true := by
  refine ⟨?_, ?_, (overApart_iff.mp h).2 e he⟩
  · cases hc : arcCell e.2 with
    | none => rfl
    | some c =>
      have hx : (c, Claim.arc) ∈ overClaimsOf D' w g.over :=
        mem_overClaimsOf.mpr ⟨e, he, arc_mem_overClaims hc⟩
      simp only [Option.all_some, Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not,
        List.mem_map, not_exists, not_and]
      intro k hk e1
      rcases count_mem_heldClaims hk with hy | hy
      · have := overApart_held h hx hy e1
        cases this
      · exact overFree_of_own h hy _ hx e1.symm
  · cases hc : overCell D' w e.2 with
    | none => rfl
    | some c =>
      obtain ⟨t, ht⟩ := overSort_of_overCell hc
      have hx : (c, Claim.count t) ∈ overClaimsOf D' w g.over :=
        mem_overClaimsOf.mpr ⟨e, he, count_mem_overClaims ht⟩
      simp only [Option.all_some, Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not]
      intro hm
      exact overFree_of_own h (mut_mem_heldClaims hm) _ hx rfl

/-! ## What a step leaves of a reference past the limit -/

theorem recordOf_local {r : Nat} (ha : allocOf w' r = allocOf w r) :
    recordOf D' w' r = recordOf D' w r := by
  unfold recordOf
  rw [ha]

theorem recordAt_local {word : Ptr} {r : Nat} (hid : recordId (some word) = some r)
    (ha : allocOf w' r = allocOf w r) : recordAt D' w' word = recordAt D' w word := by
  match word, hid with
  | .into r b s 0, rfl => simp only [recordAt, ha]

theorem recordAt_allocs (ha : ∀ a, allocOf w' a = allocOf w a) (word : Ptr) :
    recordAt D' w' word = recordAt D' w word := by
  cases hid : recordId (some word) with
  | none =>
    match word, hid with
    | .addr _, _ => rfl
    | .into _ _ _ (_ + 1), _ => rfl
  | some r => exact recordAt_local hid (ha r)

/-- A world in which each record of the first `n` cells stays or is gone. -/
def RecStays (D' : Decoders) (n : Nat) (w w' : World) : Prop :=
  ∀ r < n, recordOf D' w' r = recordOf D' w r ∨ recordOf D' w' r = none

theorem recordCellClaims_sub {r : Nat}
    (h : recordOf D' w' r = recordOf D' w r ∨ recordOf D' w' r = none) {x : Nat × Claim}
    (hx : x ∈ recordCellClaims D' w' r) : x ∈ recordCellClaims D' w r := by
  rcases h with h | h
  · unfold recordCellClaims at hx ⊢
    rw [h] at hx
    exact hx
  · unfold recordCellClaims at hx
    rw [h] at hx
    cases hx

/-- The claims of a `Bytes` read only the record of its owner word. -/
theorem bytesClaims_sub {b : Bytes}
    (h : ∀ r, ownerRecord D' b = some r →
      recordOf D' w' r = recordOf D' w r ∨ recordOf D' w' r = none) {x : Nat × Claim}
    (hx : x ∈ bytesClaims D' w' b) : x ∈ bytesClaims D' w b := by
  obtain ⟨ptr, len, kind⟩ := b
  cases kind with
  | static => exact hx
  | heap base l c => exact hx
  | owner tag v c =>
    unfold ownerRecord at h
    dsimp only at h
    unfold bytesClaims at hx ⊢
    dsimp only at hx ⊢
    cases ho : D'.owner tag v with
    | none => simp only [ho] at hx; exact hx
    | some o =>
      simp only [ho, Option.bind_some] at h hx ⊢
      cases hid : recordId (some o.word) with
      | none => simp only [hid] at hx ⊢; exact hx
      | some r =>
        simp only [hid, Option.toList_some, List.flatMap_cons, List.flatMap_nil, List.append_nil,
          List.mem_append, List.mem_cons] at hx ⊢
        rcases hx with hx | hx | hx | hx
        · exact .inl hx
        · exact .inr (.inl hx)
        · exact .inr (.inr (.inl hx))
        · exact .inr (.inr (.inr (recordCellClaims_sub (h r hid) hx)))

/-- Each record of a world stays or is gone: what a free leaves. -/
def RecGone (D' : Decoders) (w w' : World) : Prop :=
  ∀ r, recordOf D' w' r = recordOf D' w r ∨ recordOf D' w' r = none

section Gone

variable (hrec : RecGone D' w w')
include hrec

theorem recordCells_stays {r c : Nat} (hc : c ∈ recordCells D' w' r) :
    c ∈ recordCells D' w r := by
  rcases hrec r with h | h
  · unfold recordCells at hc ⊢
    rw [h] at hc
    exact hc
  · unfold recordCells at hc
    rw [h] at hc
    cases hc

theorem bytesCells_stays {b : Bytes} {c : Nat} (hc : c ∈ bytesCells D' w' b) :
    c ∈ bytesCells D' w b := by
  obtain ⟨ptr, len, kind⟩ := b
  unfold bytesCells at hc ⊢
  rcases List.mem_append.mp hc with hc | hc
  · exact List.mem_append_left _ hc
  · apply List.mem_append_right
    cases kind with
    | static => exact hc
    | heap base l cc => exact hc
    | owner tag v cc =>
      dsimp only at hc ⊢
      rcases List.mem_cons.mp hc with hc | hc
      · rw [hc]
        exact List.mem_cons_self
      · apply List.mem_cons_of_mem
        revert hc
        cases D'.owner tag v with
        | none => exact id
        | some o =>
          intro hc
          rcases List.mem_append.mp hc with hc | hc
          · exact List.mem_append_left _ hc
          · apply List.mem_append_right
            obtain ⟨r, hr, hcr⟩ := List.mem_flatMap.mp hc
            exact List.mem_flatMap.mpr ⟨r, hr, recordCells_stays hrec hcr⟩

theorem recordFoot_stays {r c : Nat} (hc : c ∈ recordFoot D' w' r) : c ∈ recordFoot D' w r := by
  unfold recordFoot at hc ⊢
  rcases List.mem_append.mp hc with hc | hc
  · exact List.mem_append_left _ (recordCells_stays hrec hc)
  · apply List.mem_append_right
    rcases hrec r with h | h
    · rw [h] at hc
      revert hc
      cases recordOf D' w r with
      | none => exact id
      | some rec =>
        obtain ⟨refs, st⟩ := rec
        cases st with
        | native base l => exact id
        | external b => exact bytesCells_stays hrec
    · rw [h] at hc
      cases hc

theorem recordCellClaims_stays {r : Nat} {x : Nat × Claim} (hx : x ∈ recordCellClaims D' w' r) :
    x ∈ recordCellClaims D' w r :=
  recordCellClaims_sub (hrec r) hx

theorem bytesClaims_stays {b : Bytes} {x : Nat × Claim} (hx : x ∈ bytesClaims D' w' b) :
    x ∈ bytesClaims D' w b :=
  bytesClaims_sub (fun r _ => hrec r) hx

theorem recordClaims_stays {r : Nat} {x : Nat × Claim} (hx : x ∈ recordClaims D' w' r) :
    x ∈ recordClaims D' w r := by
  unfold recordClaims at hx ⊢
  rcases List.mem_append.mp hx with hx | hx
  · exact List.mem_append_left _ (recordCellClaims_stays hrec hx)
  · apply List.mem_append_right
    rcases hrec r with h | h
    · rw [h] at hx
      revert hx
      cases recordOf D' w r with
      | none => exact id
      | some rec =>
        obtain ⟨refs, st⟩ := rec
        cases st with
        | native base l => exact id
        | external b => exact bytesClaims_stays hrec
    · rw [h] at hx
      cases hx

/-- A world whose records stay or are gone and whose pointer cells stay leaves every entry its
claims or fewer. -/
theorem claimsH_stays (hp : ∀ c, cellAs (T := Ptr) w' c = cellAs (T := Ptr) w c) {y : H}
    {x : Nat × Claim} (hx : x ∈ claimsH D' w' y) : x ∈ claimsH D' w y := by
  cases y with
  | buf p n c =>
    simp only [claimsH, hp, List.mem_append, List.mem_cons, List.mem_flatMap] at hx ⊢
    rcases hx with (hx | hx) | ⟨r, hr, hx⟩
    · exact .inl (.inl hx)
    · exact .inl (.inr hx)
    · exact .inr ⟨r, hr, recordClaims_stays hrec hx⟩
  | bufMut p n cap word =>
    simp only [claimsH, List.mem_map, List.mem_append, List.mem_flatMap] at hx ⊢
    obtain ⟨c, hc, rfl⟩ := hx
    refine ⟨c, ?_, rfl⟩
    rcases hc with hc | ⟨r, hr, hc⟩
    · exact .inl hc
    · exact .inr ⟨r, hr, recordFoot_stays hrec hc⟩
  | bytes b => exact bytesClaims_stays hrec hx
  | token word =>
    simp only [claimsH, List.mem_flatMap] at hx ⊢
    obtain ⟨r, hr, hx⟩ := hx
    exact ⟨r, hr, recordClaims_stays hrec hx⟩
  | own c =>
    simp only [claimsH, List.mem_map, List.mem_cons] at hx ⊢
    obtain ⟨c', hc, rfl⟩ := hx
    refine ⟨c', ?_, rfl⟩
    rcases hc with hc | hc
    · exact .inl hc
    · exact .inr (recordFoot_stays hrec hc)
  | arc c => exact hx
  | weak c => exact hx

end Gone

/-- The first part of `overKept`: the kind of the reference, and that the cells of the
records it looks up exist. -/
def overKind (D' : Decoders) (w : World) : H → Bool
  | .token word =>
    match recordAt D' w word with
    | some (_, ⟨_, .external b⟩) => (ownerRecord D' b).all fun r => decide (r < w.cells.length)
    | some _ => true
    | none => false
  | .bytes b => viewKept D' b && (ownerRecord D' b).all fun r => decide (r < w.cells.length)
  | .arc _ => true
  | _ => false

theorem overKept_eq (y : H) : overKept D' w y =
    (overKind D' w y && (claimsH D' w y).all fun x => decide (x.1 < w.cells.length)) := by
  unfold overKept overKind
  cases y <;> rfl

theorem overKind_rec (hat : ∀ word, recordAt D' w' word = recordAt D' w word)
    (hl : w'.cells.length = w.cells.length) (y : H) :
    overKind D' w' y = overKind D' w y := by
  unfold overKind
  cases y <;> simp only [hat, hl]

/-- What a step leaves of a reference past the limit: its claims, or fewer of them, and its kind. -/
def OverStays (D' : Decoders) (w w' : World) (y : H) : Prop :=
  (∀ x ∈ claimsH D' w' y, x ∈ claimsH D' w y) ∧ overKind D' w' y = true

theorem overStays_same {y : H} (hk : overKept D' w y = true) : OverStays D' w w y := by
  rw [overKept_eq, Bool.and_eq_true] at hk
  exact ⟨fun _ hx => hx, hk.1⟩

theorem ownerRecord_lt_le {b : Bytes} (hlen : w.cells.length ≤ w'.cells.length)
    (h : ((ownerRecord D' b).all fun r => decide (r < w.cells.length)) = true) :
    ((ownerRecord D' b).all fun r => decide (r < w'.cells.length)) = true := by
  cases hr : ownerRecord D' b with
  | none => rfl
  | some r =>
    rw [hr] at h
    simp only [Option.all_some, decide_eq_true_eq] at h ⊢
    omega

/-- The record a token past the limit names exists. -/
theorem overKind_token {word : Ptr} (h : overKind D' w (.token word) = true) :
    ∃ q, recordAt D' w word = some q := by
  simp only [overKind] at h
  cases hq : recordAt D' w word with
  | none => rw [hq] at h; cases h
  | some q => exact ⟨q, rfl⟩

/-- The kind of a reference past the limit holds in a world with the same record under a token's
word and no fewer cells. -/
theorem overKind_mono {y : H} (hk : overKind D' w y = true)
    (hat : ∀ word, y = .token word → recordAt D' w' word = recordAt D' w word)
    (hlen : w.cells.length ≤ w'.cells.length) : overKind D' w' y = true := by
  cases y with
  | token word =>
    simp only [overKind] at hk ⊢
    rw [hat word rfl]
    cases hq : recordAt D' w word with
    | none => rw [hq] at hk; cases hk
    | some q =>
      rw [hq] at hk
      obtain ⟨r, refs, st⟩ := q
      cases st with
      | native base l => rfl
      | external b => exact ownerRecord_lt_le hlen hk
  | bytes b =>
    simp only [overKind, Bool.and_eq_true] at hk ⊢
    exact ⟨hk.1, ownerRecord_lt_le hlen hk.2⟩
  | arc c => rfl
  | buf _ _ _ => cases hk
  | bufMut _ _ _ _ => cases hk
  | own _ => cases hk
  | weak _ => cases hk

/--
A reference past the limit stays when each record among the cells that existed stays or is gone,
and a token's record stays: its claims are those it had or fewer, and its kind holds.
-/
theorem overStays_rec {y : H} (hk : overKept D' w y = true) (hrec : RecStays D' w.cells.length w w')
    (hat : ∀ word, y = .token word → recordAt D' w' word = recordAt D' w word)
    (hlen : w.cells.length ≤ w'.cells.length) : OverStays D' w w' y := by
  rw [overKept_eq, Bool.and_eq_true] at hk
  obtain ⟨hkind, -⟩ := hk
  have hown : ∀ b, ((ownerRecord D' b).all fun r => decide (r < w.cells.length)) = true →
      ∀ r, ownerRecord D' b = some r →
        recordOf D' w' r = recordOf D' w r ∨ recordOf D' w' r = none := by
    intro b hb r hr
    rw [hr] at hb
    simp only [Option.all_some, decide_eq_true_eq] at hb
    exact hrec r hb
  cases y with
  | token word =>
    have hat' := hat word rfl
    simp only [overKind] at hkind
    cases hq : recordAt D' w word with
    | none => rw [hq] at hkind; cases hkind
    | some q =>
      obtain ⟨r, rec⟩ := q
      obtain ⟨⟨b0, s0, rfl⟩, hro, -⟩ := recordAt_spec hq
      obtain ⟨-, hro', -⟩ := recordAt_spec (hat'.trans hq)
      rw [hq] at hkind
      refine ⟨fun x hx => ?_, ?_⟩
      · change x ∈ (recordId (some (Ptr.into r b0 s0 0))).toList.flatMap
          (recordClaims D' w') at hx
        change x ∈ (recordId (some (Ptr.into r b0 s0 0))).toList.flatMap (recordClaims D' w)
        simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
          List.append_nil] at hx ⊢
        unfold recordClaims at hx ⊢
        rw [List.mem_append] at hx ⊢
        rcases hx with hx | hx
        · exact .inl (recordCellClaims_sub (.inl (hro'.trans hro.symm)) hx)
        · right
          rw [hro'] at hx
          rw [hro]
          obtain ⟨refs, st⟩ := rec
          cases st with
          | native base l => cases hx
          | external b => exact bytesClaims_sub (hown b hkind) hx
      · simp only [overKind]
        rw [hat', hq]
        obtain ⟨refs, st⟩ := rec
        cases st with
        | native base l => rfl
        | external b => exact ownerRecord_lt_le hlen hkind
  | bytes b =>
    simp only [overKind, Bool.and_eq_true] at hkind
    refine ⟨fun x hx => bytesClaims_sub (hown b hkind.2) hx, ?_⟩
    simp only [overKind, Bool.and_eq_true]
    exact ⟨hkind.1, ownerRecord_lt_le hlen hkind.2⟩
  | arc c => exact ⟨fun _ hx => hx, rfl⟩
  | buf _ _ _ => cases hkind
  | bufMut _ _ _ _ => cases hkind
  | own _ => cases hkind
  | weak _ => cases hkind

/-- A step that keeps every allocation that existed keeps each reference past the limit. -/
theorem overStays_ext {y : H} (hk : overKept D' w y = true)
    (ha : ∀ c < w.cells.length, allocOf w' c = allocOf w c)
    (hlen : w.cells.length ≤ w'.cells.length) : OverStays D' w w' y := by
  refine overStays_rec hk (fun r hr => .inl (recordOf_local (ha r hr))) (fun word hy => ?_) hlen
  subst hy
  rw [overKept_eq, Bool.and_eq_true] at hk
  have hkind := hk.1
  simp only [overKind] at hkind
  cases hq : recordAt D' w word with
  | none => rw [hq] at hkind; cases hkind
  | some q =>
    obtain ⟨⟨b0, s0, hw⟩, -, hlt⟩ := recordAt_spec hq
    rw [← hq]
    exact recordAt_local (word := word) (r := q.1) (by rw [hw]; rfl) (ha _ hlt)

/-- In worlds with the same allocations and words, every entry claims the same. -/
theorem claimsH_shape (ha : ∀ a, allocOf w' a = allocOf w a)
    (hwo : ∀ y, wordOf w' y = wordOf w y) (y : H) : claimsH D' w' y = claimsH D' w y :=
  claimsH_word (recordOf_congr ha) (hwo y)

/-- The claims of handles that are old handles claiming the same are old claims. -/
theorem heldClaims_of_sub {hs hs' : List H} (hcl : ∀ y ∈ hs', claimsH D' w' y = claimsH D' w y)
    (hsub : ∀ y ∈ hs', y ∈ hs) {x : Nat × Claim} (hx : x ∈ heldClaims D' w' hs') :
    x ∈ heldClaims D' w hs := by
  obtain ⟨y, hy, hxy⟩ := mem_heldClaims.mp hx
  rw [hcl y hy] at hxy
  exact mem_heldClaims.mpr ⟨y, hsub y hy, hxy⟩

/-- A step that keeps every allocation keeps each reference past the limit. -/
theorem overStays_allocs {g : Ghost} (hap : overApart D' w g = true)
    (ha : ∀ a, allocOf w' a = allocOf w a) (hlen : w.cells.length ≤ w'.cells.length) :
    ∀ o ∈ g.over, OverStays D' w w' o.2 :=
  fun o ho => overStays_ext ((overApart_iff.mp hap).2 o ho) (fun c _ => ha c) hlen

/-- The footprints of the references past the limit lie in the cells that exist. -/
theorem overFoot_lt {g : Ghost} (h : overApart D' w g = true) {e : Nat × H} (he : e ∈ g.over)
    {c : Nat} (hc : c ∈ footH D' w e.2) : c < w.cells.length := by
  obtain ⟨x, hx, rfl⟩ := mem_footH_iff.mp hc
  exact overClaims_lt h (mem_overClaimsOf.mpr ⟨e, he, hx⟩)

/-! ## Steps that keep `overApart` -/

theorem heldClaims_cons {y : H} :
    heldClaims D' w (y :: hs) = claimsH D' w y ++ heldClaims D' w hs := by
  unfold heldClaims
  rw [List.flatMap_cons]

theorem heldClaims_append :
    heldClaims D' w (hs ++ hs') = heldClaims D' w hs ++ heldClaims D' w hs' := by
  unfold heldClaims
  rw [List.flatMap_append]

/-- The held claims are the same when each handle's claims are. -/
theorem heldClaims_eq (hcl : ∀ y ∈ hs, claimsH D' w' y = claimsH D' w y) :
    heldClaims D' w' hs = heldClaims D' w hs := by
  unfold heldClaims
  exact flatMap_congr' hcl

theorem mem_heldClaims_perm (h : hs.Perm hs') {y : Nat × Claim} :
    y ∈ heldClaims D' w hs ↔ y ∈ heldClaims D' w hs' := by
  rw [mem_heldClaims, mem_heldClaims]
  exact ⟨fun ⟨x, hx, hy⟩ => ⟨x, h.mem_iff.mp hx, hy⟩,
    fun ⟨x, hx, hy⟩ => ⟨x, h.mem_iff.mpr hx, hy⟩⟩

/--
A step keeps `overApart` when the references past the limit stay or go and each that stays
keeps its claims or fewer and its kind (`OverStays`), the cells only grow, and each claim of the
held handles after it was a held claim before or shares its cell with every claim there of a
reference past the limit before.
-/
theorem overApart_mono_shares {g g' : Ghost} (h : overApart D' w g = true)
    (hover : ∀ e ∈ g'.over, e ∈ g.over) (hstay : ∀ e ∈ g'.over, OverStays D' w w' e.2)
    (hlen : w.cells.length ≤ w'.cells.length)
    (hheld : ∀ y ∈ heldClaims D' w' g'.handles, y ∈ heldClaims D' w g.handles ∨
      ∀ x ∈ overClaimsOf D' w g.over, y.1 = x.1 → x.2.Shares y.2 = true) :
    overApart D' w' g' = true := by
  obtain ⟨h1, h2⟩ := overApart_iff.mp h
  have hsub : ∀ x ∈ overClaimsOf D' w' g'.over, x ∈ overClaimsOf D' w g.over := fun x hx => by
    obtain ⟨e, he, hxe⟩ := mem_overClaimsOf.mp hx
    exact mem_overClaimsOf.mpr ⟨e, hover e he, (hstay e he).1 x hxe⟩
  refine overApart_iff.mpr ⟨fun x hx y hy hxy => ?_, fun e he => ?_⟩
  · have hx0 := hsub x hx
    rcases List.mem_append.mp hy with hy | hy
    · rcases hheld y hy with hy0 | hsh
      · exact h1 x hx0 y (List.mem_append_left _ hy0) hxy
      · exact hsh x hx0 hxy
    · exact h1 x hx0 y (List.mem_append_right _ (hsub y hy)) hxy
  · rw [overKept_eq, Bool.and_eq_true, List.all_eq_true]
    refine ⟨(hstay e he).2, fun x hx => ?_⟩
    have := overClaims_lt h (hsub x (mem_overClaimsOf.mpr ⟨e, he, hx⟩))
    simp only [decide_eq_true_eq]
    omega

/-- `overApart_mono_shares` with each new held claim a held claim before, a claim of a reference
past the limit before, or on a cell that no reference past the limit claims. -/
theorem overApart_mono {g g' : Ghost} (h : overApart D' w g = true)
    (hover : ∀ e ∈ g'.over, e ∈ g.over) (hstay : ∀ e ∈ g'.over, OverStays D' w w' e.2)
    (hlen : w.cells.length ≤ w'.cells.length)
    (hheld : ∀ y ∈ heldClaims D' w' g'.handles, y ∈ heldClaims D' w g.handles ∨
      y ∈ overClaimsOf D' w g.over ∨ OverFree D' w g y.1) :
    overApart D' w' g' = true :=
  overApart_mono_shares h hover hstay hlen fun y hy => by
    rcases hheld y hy with hy0 | hy0 | hfree
    · exact .inl hy0
    · exact .inr fun x hx hxy =>
        (overApart_iff.mp h).1 x hx y (List.mem_append_right _ hy0) hxy
    · exact .inr fun x hx hxy => absurd hxy.symm (hfree x hx)

/-- A cell at or past the end of the world before new cells is claimed by no reference past the
limit after them. -/
theorem overFree_ext {g g' : Ghost} (h : overApart D' w g = true) (ho : g'.over = g.over)
    (ha : ∀ c < w.cells.length, allocOf w' c = allocOf w c)
    (hlen : w.cells.length ≤ w'.cells.length) {c : Nat} (hc : w.cells.length ≤ c) :
    OverFree D' w' g' c := by
  intro x hx hxc
  rw [ho] at hx
  obtain ⟨e, he, hxe⟩ := mem_overClaimsOf.mp hx
  have h1 := (overStays_ext ((overApart_iff.mp h).2 e he) ha hlen).1 x hxe
  have h2 := overClaims_lt h (mem_overClaimsOf.mpr ⟨e, he, h1⟩)
  omega

/-- `overApart_mono` for a step that keeps the handles and the references past the limit. -/
theorem overApart_same {g : Ghost} (h : overApart D' w g = true)
    (hstay : ∀ e ∈ g.over, OverStays D' w w' e.2) (hlen : w.cells.length ≤ w'.cells.length)
    (hcl : ∀ y ∈ g.handles, claimsH D' w' y = claimsH D' w y) :
    overApart D' w' g = true :=
  overApart_mono h (fun _ he => he) hstay hlen fun y hy => by
    rw [heldClaims_eq hcl] at hy
    exact .inl hy

/-- `overApart` reads the held claims as a set, the records, the pointer cells and the number of
cells. -/
theorem overApart_congr_rec {g g' : Ghost}
    (hh : ∀ y, y ∈ heldClaims D' w g'.handles ↔ y ∈ heldClaims D' w g.handles)
    (ho : g'.over = g.over) (hat : ∀ word, recordAt D' w' word = recordAt D' w word)
    (hrec : ∀ r, recordOf D' w' r = recordOf D' w r)
    (hp : ∀ c, cellAs (T := Ptr) w' c = cellAs (T := Ptr) w c)
    (hl : w'.cells.length = w.cells.length) : overApart D' w' g' = overApart D' w g := by
  have hcl : ∀ y, claimsH D' w' y = claimsH D' w y := claimsH_rec hrec hp
  have hk : ∀ y, overKept D' w' y = overKept D' w y := fun y => by
    rw [overKept_eq, overKept_eq, hcl, hl, overKind_rec hat hl]
  have hh' : ∀ y, y ∈ heldClaims D' w' g'.handles ↔ y ∈ heldClaims D' w g.handles :=
      fun y => by
    rw [heldClaims_eq fun x _ => hcl x]
    exact hh y
  apply Bool.eq_iff_iff.mpr
  rw [overApart_iff, overApart_iff, ho, overClaimsOf_congr fun e _ => hcl e.2]
  simp only [hk]
  constructor
  · rintro ⟨h1, h2⟩
    refine ⟨fun x hx y hy => h1 x hx y ?_, h2⟩
    rcases List.mem_append.mp hy with hy | hy
    · exact List.mem_append_left _ ((hh' y).mpr hy)
    · exact List.mem_append_right _ hy
  · rintro ⟨h1, h2⟩
    refine ⟨fun x hx y hy => h1 x hx y ?_, h2⟩
    rcases List.mem_append.mp hy with hy | hy
    · exact List.mem_append_left _ ((hh' y).mp hy)
    · exact List.mem_append_right _ hy

/-- `overApart_congr_rec` for two worlds with the same allocations and pointer cells. -/
theorem overApart_congr {g g' : Ghost}
    (hh : ∀ y, y ∈ heldClaims D' w g'.handles ↔ y ∈ heldClaims D' w g.handles)
    (ho : g'.over = g.over) (ha : ∀ a, allocOf w' a = allocOf w a)
    (hp : ∀ c, cellAs (T := Ptr) w' c = cellAs (T := Ptr) w c)
    (hl : w'.cells.length = w.cells.length) : overApart D' w' g' = overApart D' w g :=
  overApart_congr_rec hh ho (recordAt_allocs ha) (recordOf_congr ha) hp hl

end Commonware.LawProof

