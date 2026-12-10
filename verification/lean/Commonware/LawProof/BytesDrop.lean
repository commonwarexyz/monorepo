import Commonware.LawProof.DropBufShare
import Commonware.LawProof.Ext
import Commonware.LawProof.Perm

/-!
# The drop of a `Bytes` keeps the counting layer

`Bytes.drop` (`Std/BytesRaw.lean`) takes one from the share count with `fetch_sub`. The drop that
takes the count from 1 to 0 frees a heap block, or releases the view of its `BytesOwner`. This
file proves that the other handles stay valid across each case, for a `Bytes` that a task holds
(`live_bytes_drop`).

```text
 share count c, its holders m       world after                   ghost after
 static (no count)                  the same                      without bs
 m >= 2                             c: u -> u - 1                 without bs
 m = 1, u >= 2 (references past     c: u -> u - 1                 bs held by the task of a
   the limit hold the rest)                                       reference past the limit
 m = 1, u = 1, heap                 c: 1 -> 0, block freed        without bs
 m = 1, u = 1, owner null           c: 1 -> 0                     without bs
 m = 1, u = 1, owner descriptor     c: 1 -> 0, block freed        without bs
 m = 1, u = 1, owner record r       c: 1 -> 0, r stepped down     without bs
                                    or r and its block freed
```

The tools are general: `inv_cnt` (`Inv` reads only the counts of its records and shares),
`live_of` (the parts of `Live` besides `Inv`) and `live_free0` (a free that ends no handle).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-! ## Rep reads the counts of the records and shares it reaches -/

section CountFrame

variable {D' : Decoders} {w w' : World}

/-- The count of the record that `word` names reads the same in `w'` as in `w`. -/
def CntSame (D' : Decoders) (w w' : World) (word : Ptr) : Prop :=
  ∀ r refs st, recordAt D' w word = some (r, ⟨refs, st⟩) → countAt w' refs = countAt w refs

/-- The counts that `Rep` of `b` reads, its share count and the count of its owner's record,
read the same in `w'` as in `w`. -/
def BytesSame (D' : Decoders) (w w' : World) (b : Bytes) : Prop :=
  (∀ c, b.kind.count? = some c → countAt w' c = countAt w c) ∧
    ∀ tag val c o, b.kind = .owner tag val c → D'.owner tag val = some o →
      CntSame D' w w' o.word

theorem repBufCore_cnt (ha : ∀ a, allocOf w' a = allocOf w a) {p : Ptr} {n : Nat} {word : Ptr}
    (hw : CntSame D' w w' word) : repBufCore D' w' p n word = repBufCore D' w p n word := by
  unfold repBufCore
  rw [provOk_shape ha, staticView_shape ha, heapBlock_shape ha, bytesAt_shape ha,
    recordAt_shape ha, nativeView_shape ha]
  cases word with
  | addr d => rcases d with _ | d <;> rfl
  | into r b s o =>
    simp only
    cases hr : recordAt D' w (.into r b s o) with
    | none => rfl
    | some rr =>
      obtain ⟨r', refs, st⟩ := rr
      cases st with
      | native base l => simp only [hw r' refs _ hr]
      | external bs => rfl

theorem repBytes_cnt (ha : ∀ a, allocOf w' a = allocOf w a) {b : Bytes}
    (hb : BytesSame D' w w' b) : repBytes D' w' b = repBytes D' w b := by
  obtain ⟨ptr, len, kind⟩ := b
  obtain ⟨hc, ho⟩ := hb
  unfold repBytes
  rw [provOk_shape ha, staticView_shape ha, nativeView_shape ha, bytesAt_shape ha]
  cases kind with
  | static => rfl
  | heap base l c => simp only [hc c rfl]
  | owner tag v c =>
    simp only [hc c rfl]
    cases hd : D'.owner tag v with
    | none => rfl
    | some o => simp only [repBufCore_cnt ha (ho tag v c o rfl hd)]

theorem repBuf_cnt (ha : ∀ a, allocOf w' a = allocOf w a) {p : Ptr} {n : Nat} {word : Ptr}
    (hw : CntSame D' w w' word)
    (hx : ∀ r refs bs, recordAt D' w word = some (r, ⟨refs, .external bs⟩) →
      BytesSame D' w w' bs) :
    repBuf D' w' p n word = repBuf D' w p n word := by
  unfold repBuf
  rw [repBufCore_cnt ha hw, recordAt_shape ha]
  cases hr : recordAt D' w word with
  | none => rfl
  | some rr =>
    obtain ⟨r, refs, st⟩ := rr
    cases st with
    | native base l => rfl
    | external bs =>
      simp only [provOk_shape ha, bytesAt_shape ha, hw r refs _ hr,
        repBytes_cnt ha (hx r refs bs hr)]

theorem repMut_cnt (ha : ∀ a, allocOf w' a = allocOf w a) {p : Ptr} {n cap : Nat} {word : Ptr}
    (hw : CntSame D' w w' word) : repMut D' w' p n cap word = repMut D' w p n cap word := by
  unfold repMut
  rw [provOk_shape ha, heapBlock_shape ha, bytesAt_shape ha, recordAt_shape ha,
    nativeView_shape ha]
  cases word with
  | addr d => rcases d with _ | d <;> rfl
  | into r b s o =>
    simp only
    cases hr : recordAt D' w (.into r b s o) with
    | none => rfl
    | some rr =>
      obtain ⟨r', refs, st⟩ := rr
      cases st with
      | native base l => simp only [hw r' refs _ hr]
      | external bs => rfl

theorem storageOk_cnt (ha : ∀ a, allocOf w' a = allocOf w a) {st : StorageV}
    (hb : ∀ bs, st = .external bs → BytesSame D' w w' bs) :
    storageOk D' w' st = storageOk D' w st := by
  match st with
  | .native (.into c b s 0) l => rw [storageOk_native, storageOk_native, heapBlock_shape ha]
  | .native (.into _ _ _ (_ + 1)) _ => rfl
  | .native (.addr _) _ => rfl
  | .external bs => rw [storageOk_external, storageOk_external, repBytes_cnt ha (hb bs rfl)]

/-- `Rep` of a handle reads no count but those of the records its words name and of the
`Bytes` it reaches. -/
theorem repH_cnt (hlen : w'.cells.length = w.cells.length) (ha : ∀ a, allocOf w' a = allocOf w a)
    (hp : ∀ a, cellAs (T := Ptr) w' a = cellAs (T := Ptr) w a) {y : H}
    (hw : ∀ word ∈ repWords D' w y, CntSame D' w w' word)
    (hb : ∀ b ∈ allBytes D' w [y], ∀ c, b.kind.count? = some c → countAt w' c = countAt w c) :
    repH D' w' y = repH D' w y := by
  have hbs : ∀ b ∈ allBytes D' w [y], BytesSame D' w w' b := fun b hmem =>
    ⟨hb b hmem, fun tag val c o hk hd => hw o.word (List.mem_append_right _
      (List.mem_filterMap.mpr ⟨b, hmem, by simp [shareWord, hk, hd]⟩))⟩
  have hword : ∀ word, wordOf w y = some word → CntSame D' w w' word :=
    fun word hwy => hw word (List.mem_append_left _ (by simp [hwy]))
  cases y with
  | buf p n c =>
    unfold repH
    dsimp only
    rw [hp]
    cases hc : cellAs (T := Ptr) w c.id with
    | none => rfl
    | some word =>
      simp only [Option.any_some]
      refine repBuf_cnt ha (hword word hc) fun r refs bs hr => hbs bs ?_
      exact mem_allBytes_inner (r := r) (refs := refs) (List.mem_singleton_self _)
        (by simp [wordOf, hc, hr])
  | bufMut p n cap word =>
    unfold repH
    dsimp only
    exact repMut_cnt ha (hword word rfl)
  | bytes b =>
    unfold repH
    dsimp only
    exact repBytes_cnt ha (hbs b (mem_allBytes_named (List.mem_singleton_self _)))
  | token word =>
    unfold repH
    dsimp only
    rw [recordAt_shape ha]
    cases hr : recordAt D' w word with
    | none => rfl
    | some e =>
      obtain ⟨r, refs, st⟩ := e
      dsimp only
      have hst : ∀ bs, st = .external bs → BytesSame D' w w' bs := fun bs hst => hbs bs (by
        subst hst
        exact mem_allBytes_inner (r := r) (refs := refs) (List.mem_singleton_self _)
          (by simp [wordOf, hr]))
      rw [hword word rfl r refs st hr, storageOk_cnt ha hst]
  | own c =>
    unfold repH
    dsimp only
    rw [hlen, ha, recordLooks_congr (recordOf_congr ha c)]
  | arc c => rfl
  | weak c => rfl

/-- `Inv` reads no count but those of the records and shares it counts: a world with the same
allocations and pointer cells and the same counts at `countCells` has the same `Inv`. -/
theorem inv_cnt {l : List H} (hlen : w'.cells.length = w.cells.length)
    (ha : ∀ a, allocOf w' a = allocOf w a)
    (hp : ∀ a, cellAs (T := Ptr) w' a = cellAs (T := Ptr) w a)
    (hk : ∀ d : Atomic Usize, d.id ∈ (countCells D' w l).map (·.1) → countAt w' d = countAt w d) :
    Inv D' w' l = Inv D' w l := by
  have hwo : ∀ y, wordOf w' y = wordOf w y := fun y => by cases y <;> simp only [wordOf, hp]
  have hwl : ∀ y ∈ l, wordOf w' y = wordOf w y := fun y _ => hwo y
  have hrc : ∀ word ∈ partWords D' w l, CntSame D' w w' word := by
    intro word hm r refs st hr
    exact hk refs (mem_countCells_record (mem_records hm hr))
  have hrep : ∀ y ∈ l, repH D' w' y = repH D' w y := by
    intro y hy
    refine repH_cnt hlen ha hp (fun word hm => hrc word (repWords_partWords hy hm)) ?_
    intro b hm c hc
    exact hk c (mem_countCells_bytes (allBytes_sub hy hm) hc)
  have hco : countsOk D' w' l = countsOk D' w l := by
    unfold countsOk
    dsimp only
    rw [words_shape hwl, ownerShares_shape ha hwl]
    apply all_congr_mem
    intro word hm
    rw [recordAt_shape ha]
    cases hid : recordId (some word) with
    | none => rfl
    | some r =>
      cases hr : recordAt D' w word with
      | none => rfl
      | some e =>
        obtain ⟨r', refs, st⟩ := e
        dsimp only
        rw [hrc word hm r' refs st hr, tokens_shape ha hwl]
  have hsh : sharesOk D' w' l = sharesOk D' w l := by
    unfold sharesOk
    dsimp only
    rw [allBytes_shape ha hwl]
    apply all_congr_mem
    intro b hb
    cases hc : b.kind.count? with
    | none => rfl
    | some c =>
      dsimp only
      rw [hk c (mem_countCells_bytes hb hc)]
  unfold Rep.Inv
  rw [all_congr_mem hrep, hco, hsh, disjoint_shape ha hwl, separate_shape ha hwl]

end CountFrame

/-! ## The parts of Live besides Inv -/

/-- A step keeps `arcsOk` when it keeps the `Arc` and `Weak` entries and their counts, removes
no cell, keeps each reference past the limit (`OverStays`), and each claim of its handles was a
claim of the old handles or lies on a cell that no reference past the limit claims. -/
theorem live_of {w w' : World} {g : Ghost} {held' : List (Nat × H)} (hl : Live D (w, g))
    (hinv : Inv D (cellsLess D (cellsOf w') g.over) (held'.map (·.2)) = true)
    (hsub : ∀ e ∈ held', (arcCell e.2).isSome → e ∈ g.held)
    (hrefs : ∀ c, arcRefs held' c = arcRefs g.held c)
    (hcnt : ∀ e ∈ g.held ++ g.over, ∀ c : Atomic Usize, arcCell e.2 = some c.id →
      countAt w' c = countAt w c)
    (hstay : ∀ o ∈ g.over, OverStays D (cellsOf w) (cellsOf w') o.2)
    (hlen : w.cells.length ≤ w'.cells.length)
    (hheld : ∀ y ∈ heldClaims D (cellsOf w') (held'.map (·.2)),
      y ∈ heldClaims D (cellsOf w) g.handles ∨ OverFree D (cellsOf w) g y.1) :
    Live D (w', ⟨held', g.over⟩) := by
  obtain ⟨-, harc, hok⟩ := hl
  refine ⟨hinv, ?_, hok⟩
  have hr2 : ∀ c, arcRefs (held' ++ g.over) c = arcRefs (g.held ++ g.over) c := by
    intro c
    have := hrefs c
    unfold arcRefs at this ⊢
    simp only [List.filter_append, List.length_append, this]
  have hm : ∀ e ∈ held' ++ g.over, (arcCell e.2).isSome → e ∈ g.held ++ g.over := by
    intro e he hs
    rcases List.mem_append.mp he with h | h
    · exact List.mem_append_left _ (hsub e h hs)
    · exact List.mem_append_right _ h
  unfold arcsOk at harc ⊢
  obtain ⟨ha1, ha2⟩ := (Bool.and_eq_true _ _).mp harc
  refine (Bool.and_eq_true _ _).mpr ⟨?_, ?_⟩
  · rw [List.all_eq_true] at ha1 ⊢
    intro e he
    obtain ⟨j, y⟩ := e
    dsimp only at he
    cases y with
    | arc c =>
      have hme := hm _ he rfl
      have h0 := ha1 _ hme
      have hc : countAt (cellsOf w') c = countAt (cellsOf w) c := by
        rw [countAt_cellsOf, countAt_cellsOf]; exact hcnt _ hme c rfl
      dsimp only at h0 ⊢
      rw [hc, hr2 c, hrefs c]
      exact h0
    | weak c =>
      have hme := hm _ he rfl
      have h0 := ha1 _ hme
      have hc : countAt (cellsOf w') c = countAt (cellsOf w) c := by
        rw [countAt_cellsOf, countAt_cellsOf]; exact hcnt _ hme c rfl
      dsimp only at h0 ⊢
      rw [hc, hr2 c]
      exact h0
    | _ => rfl
  · refine overApart_mono ha2 (fun _ h => h) hstay hlen fun y hy => ?_
    rcases hheld y hy with h | h
    · exact .inl h
    · exact .inr (.inr h)

/-- A free keeps each reference past the limit that raises the same count afterwards: a token's
record is no freed cell, and the records it looks up stay or are gone. -/
theorem freed_overStays {w w' : World} {g : Ghost} {F : List Nat}
    (hap : overApart D (cellsOf w) g = true) (hF : Freed F (cellsOf w) (cellsOf w'))
    (hover : ∀ o ∈ g.over, overCell D (cellsOf w') o.2 = overCell D (cellsOf w) o.2) :
    ∀ o ∈ g.over, OverStays D (cellsOf w) (cellsOf w') o.2 := by
  intro o ho
  have hat : ∀ word, o.2 = .token word →
      recordAt D (cellsOf w') word = recordAt D (cellsOf w) word := by
    intro word hw
    apply hF.recordAt
    intro r hid hr
    have h1 := hover o ho
    rw [hw] at h1
    match word, hid with
    | .into r b s 0, rfl =>
      obtain ⟨x, -, hx'⟩ := hF.alloc_mem hr
      have hn : recordAt D (cellsOf w') (.into r b s 0) = none := by
        unfold Rep.recordAt
        simp [hx', freedOf]
      change (recordAt D (cellsOf w') _).map (·.2.refs.id) =
        (recordAt D (cellsOf w) _).map (·.2.refs.id) at h1
      rw [hn] at h1
      cases hq : recordAt D (cellsOf w) (.into r b s 0) with
      | none => rfl
      | some q => rw [hq] at h1; cases h1
  exact overStays_rec ((overApart_iff.mp hap).2 o ho) (fun r _ => hF.recGone r) hat
    (Nat.le_of_eq hF.1.symm)

/-- A free of cells that no handle needs keeps `Live` with the same ghost. It is `live_free`
without the end of a handle. -/
theorem live_free0 {w w' : World} {g : Ghost} {F : List Nat} (hlive : Live D (w, g))
    (hF : Freed F (cellsOf w) (cellsOf w'))
    (hover : ∀ o ∈ g.over, overCell D (cellsOf w') o.2 = overCell D (cellsOf w) o.2)
    (hv : ∀ y ∈ g.handles, (∀ word, y ≠ .token word) →
      ∀ c ∈ F, c ∈ viewAllocs D (lessOf w g) y → Boxed (lessOf w g) c)
    (hw : ∀ y ∈ g.handles, ∀ word ∈ repWords D (lessOf w g) y, Spares D F (lessOf w g) word)
    (ho : ∀ c, H.own c ∈ g.handles → c ∉ F)
    (ht : ∀ y ∈ g.handles, ∀ word, y = .token word → ∀ c ∈ F,
      c ∈ footH D (lessOf w g) y → Boxed (lessOf w g) c) :
    Live D (w', g) := by
  have hF' : Freed F (lessOf w g) (cellsLess D (cellsOf w') g.over) := Freed.cellsLess hover hF
  have hpw : ∀ word ∈ partWords D (lessOf w g) g.handles, Spares D F (lessOf w g) word := by
    intro word hm
    obtain ⟨y, hy, hwy⟩ := partWords_repWords hm
    exact hw y hy word hwy
  obtain ⟨p1, p2, p3, p4, -⟩ := parts_freed hF' hpw
  have hinv0 : Rep.Inv D (lessOf w g) g.handles = true := hlive.1
  obtain ⟨hreps, hcounts, hshares, hdisj, hsep⟩ := inv_parts hinv0
  have hinv : Rep.Inv D (cellsLess D (cellsOf w') g.over) g.handles = true := by
    unfold Rep.Inv
    rw [p1, p2, p3, p4, hcounts, hshares, hdisj, hsep]
    simp only [Bool.and_true]
    rw [List.all_eq_true]
    intro y hy
    rw [repH_freed hF' (hv y hy) (hw y hy) (fun c hc => ho c (hc ▸ hy)) (ht y hy)]
    exact hreps y hy
  refine live_of (held' := g.held) hlive hinv (fun e he _ => he) (fun _ => rfl) ?_
    (freed_overStays ((Bool.and_eq_true _ _).mp hlive.2.1).2 hF hover) (Nat.le_of_eq hF.1.symm)
    fun y hy => .inl ?_
  · intro e _ c _
    rw [← countAt_cellsOf w' c, ← countAt_cellsOf w c]
    exact hF.count c
  · obtain ⟨x, hx, hyx⟩ := mem_heldClaims.mp hy
    exact mem_heldClaims.mpr ⟨x, hx, claimsH_stays hF.recGone hF.ptr hyx⟩

/-! ## Separate for fewer handles -/

section Sub

variable {D' : Decoders} {v v' : World} {l l' : List H}

/-- The owner, count and `Arc` cells that `Separate` keeps apart. -/
def sepAtomics (D' : Decoders) (v : World) (l : List H) : List Nat :=
  ownerCells l ++ dedup ((countCells D' v l).map (·.1)) ++ dedup (arcCells l)

/-- The allocations that `Separate` keeps those cells out of. -/
def sepAllocs (D' : Decoders) (v : World) (l : List H) : List Nat :=
  (claims D' v l).map (·.2) ++ l.filterMap viewAlloc ++ (records D' v l).map (·.1)

/-- The owned cells of the handles. -/
def sepOwned (l : List H) : List Nat := l.filterMap fun | .own c => some c | _ => none

theorem separate_eq (D' : Decoders) (v : World) (l : List H) :
    Separate D' v l = (allDistinct ((claims D' v l).map (·.2))
      && (countCells D' v l).all (fun k => (countCells D' v l).all fun k' =>
        k.1 != k'.1 || k.2 == k'.2)
      && allDistinct (sepAtomics D' v l)
      && (sepAtomics D' v l).all (fun c => !(sepAllocs D' v l).contains c)
      && allDistinct (sepOwned l)
      && (sepOwned l).all (fun c =>
        !((claims D' v l).map (·.2) ++ sepAtomics D' v l ++ sepAllocs D' v l).contains c)) :=
  rfl

theorem contains_false_of_not_mem {X : List Nat} {c : Nat} (h : c ∉ X) : X.contains c = false :=
  Bool.eq_false_iff.mpr fun hc => h (List.contains_iff_mem.mp hc)

theorem not_mem_of_contains_false {X : List Nat} {c : Nat} (h : X.contains c = false) : c ∉ X :=
  fun hc => by rw [List.contains_iff_mem.mpr hc] at h; cases h

theorem not_mem_of_not_contains {X : List Nat} {c : Nat} (h : (!X.contains c) = true) : c ∉ X :=
  fun hc => by rw [List.contains_iff_mem.mpr hc] at h; cases h

theorem not_contains_of_not_mem {X : List Nat} {c : Nat} (h : c ∉ X) : (!X.contains c) = true := by
  rw [contains_false_of_not_mem h]; rfl

theorem nodup_map_sub {α β : Type} {f : α → β} {l l' : List α} (h : (l.map f).Nodup)
    (hn : l'.Nodup) (hsub : ∀ x ∈ l', x ∈ l) : (l'.map f).Nodup := by
  have e : ∀ m : List α, m.map f = m.filterMap (fun x => some (f x)) := fun m => by
    induction m with
    | nil => rfl
    | cons x xs ih => exact congrArg (f x :: ·) ih
  rw [e] at h ⊢
  exact nodup_filterMap_sub h hn hsub

/-- `Separate` of a list whose blocks, counts, cells and allocations are among those of a
separate list, without repeats, with each new allocation off the cells kept apart. -/
theorem separate_of_sub (hs : Separate D' v l = true)
    (hbn : ((claims D' v' l').map (·.2)).Nodup)
    (hbl : ∀ c ∈ (claims D' v' l').map (·.2), c ∈ (claims D' v l).map (·.2))
    (hcc : ∀ k ∈ countCells D' v' l', k ∈ countCells D' v l)
    (hon : (ownerCells l').Nodup) (hown : ∀ c ∈ ownerCells l', c ∈ ownerCells l)
    (harc : ∀ c ∈ arcCells l', c ∈ arcCells l)
    (hrec : ∀ e ∈ records D' v' l', e ∈ records D' v l)
    (hva : ∀ c ∈ l'.filterMap viewAlloc,
      c ∈ sepAllocs D' v l ∨ (c ∉ sepAtomics D' v l ∧ c ∉ sepOwned l))
    (hodn : (sepOwned l').Nodup) (hownd : ∀ c ∈ sepOwned l', c ∈ sepOwned l) :
    Separate D' v' l' = true := by
  rw [separate_eq] at hs ⊢
  obtain ⟨h15, h6⟩ := (Bool.and_eq_true _ _).mp hs
  obtain ⟨h14, h5⟩ := (Bool.and_eq_true _ _).mp h15
  obtain ⟨h13, h4⟩ := (Bool.and_eq_true _ _).mp h14
  obtain ⟨h12, h3⟩ := (Bool.and_eq_true _ _).mp h13
  obtain ⟨h1, h2⟩ := (Bool.and_eq_true _ _).mp h12
  rw [List.all_eq_true] at h2 h4 h6
  have hatom : ∀ c ∈ sepAtomics D' v' l', c ∈ sepAtomics D' v l := by
    intro c hc
    unfold sepAtomics at hc ⊢
    simp only [List.mem_append, mem_dedup] at hc ⊢
    rcases hc with (hc | hc) | hc
    · exact .inl (.inl (hown c hc))
    · obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hc
      exact .inl (.inr (List.mem_map.mpr ⟨k, hcc k hk, rfl⟩))
    · exact .inr (harc c hc)
  have halloc : ∀ c ∈ sepAllocs D' v' l',
      c ∈ sepAllocs D' v l ∨ (c ∉ sepAtomics D' v l ∧ c ∉ sepOwned l) := by
    intro c hc
    unfold sepAllocs at hc
    rcases List.mem_append.mp hc with hc | hc
    · rcases List.mem_append.mp hc with hc | hc
      · exact .inl (List.mem_append_left _ (List.mem_append_left _ (hbl c hc)))
      · exact hva c hc
    · obtain ⟨e, he, rfl⟩ := List.mem_map.mp hc
      exact .inl (List.mem_append_right _ (List.mem_map.mpr ⟨e, hrec e he, rfl⟩))
  have hnotin : ∀ c ∈ sepAtomics D' v l, c ∉ sepAllocs D' v l := fun c hc =>
    not_mem_of_not_contains (h4 c hc)
  refine (Bool.and_eq_true _ _).mpr ⟨(Bool.and_eq_true _ _).mpr ⟨(Bool.and_eq_true _ _).mpr
    ⟨(Bool.and_eq_true _ _).mpr ⟨(Bool.and_eq_true _ _).mpr ⟨allDistinct_of_nodup hbn, ?_⟩, ?_⟩,
    ?_⟩, allDistinct_of_nodup hodn⟩, ?_⟩
  · rw [List.all_eq_true]
    intro k hk
    have := h2 k (hcc k hk)
    rw [List.all_eq_true] at this ⊢
    intro k' hk'
    exact this k' (hcc k' hk')
  · have ha := allDistinct_nodup h3
    unfold sepAtomics at ha ⊢
    refine allDistinct_of_nodup (nodup_append_sub ha ?_ (dedup_nodup _) ?_ ?_)
    · refine nodup_append_sub (ha.sublist (List.sublist_append_left _ _)) hon (dedup_nodup _)
        hown ?_
      intro c hc
      rw [mem_dedup] at hc ⊢
      obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hc
      exact List.mem_map.mpr ⟨k, hcc k hk, rfl⟩
    · intro c hc
      rcases List.mem_append.mp hc with hc | hc
      · exact List.mem_append_left _ (hown c hc)
      · rw [mem_dedup] at hc
        obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hc
        exact List.mem_append_right _ (by rw [mem_dedup]; exact List.mem_map.mpr ⟨k, hcc k hk, rfl⟩)
    · intro c hc
      rw [mem_dedup] at hc ⊢
      exact harc c hc
  · rw [List.all_eq_true]
    intro c hc
    have hc0 := hatom c hc
    refine not_contains_of_not_mem fun hm => ?_
    rcases halloc c hm with h | h
    · exact hnotin c hc0 h
    · exact h.1 hc0
  · rw [List.all_eq_true]
    intro c hc
    have hc0 := hownd c hc
    have h60 := not_mem_of_not_contains (h6 c hc0)
    refine not_contains_of_not_mem fun hm => ?_
    rcases List.mem_append.mp hm with hm | hm
    · rcases List.mem_append.mp hm with hm | hm
      · exact h60 (List.mem_append_left _ (List.mem_append_left _ (hbl c hm)))
      · exact h60 (List.mem_append_left _ (List.mem_append_right _ (hatom c hm)))
    · rcases halloc c hm with h | h
      · exact h60 (List.mem_append_right _ h)
      · exact h.2 hc0

/-- The blocks of a list whose descriptor blocks are a sublist and whose owner views, records
and `Bytes` are among those of another list are among its blocks, without repeats. -/
theorem blocks_sub
    (hdb : (l'.filterMap (descBlock v')).Sublist (l.filterMap (descBlock v)))
    (hov : ∀ e ∈ ownerViews D' v' l', e ∈ ownerViews D' v l)
    (hrec : ∀ e ∈ records D' v' l', e ∈ records D' v l)
    (hab : ∀ b ∈ allBytes D' v' l', b ∈ allBytes D' v l)
    (hnd : ((claims D' v l).map (·.2)).Nodup) :
    ((claims D' v' l').map (·.2)).Nodup ∧
      ∀ c ∈ (claims D' v' l').map (·.2), c ∈ (claims D' v l).map (·.2) := by
  rw [claims_blocks] at hnd ⊢
  rw [claims_blocks]
  simp only [List.map_filterMap] at hnd ⊢
  have hE : ∀ x ∈ dedup ((allBytes D' v' l').filterMap fun
      | ⟨_, _, .heap base _ c⟩ => (allocId base).map ((Holder.share c.id, ·))
      | _ => none), x ∈ dedup ((allBytes D' v l).filterMap fun
      | ⟨_, _, .heap base _ c⟩ => (allocId base).map ((Holder.share c.id, ·))
      | _ => none) := by
    intro x hx
    rw [mem_dedup] at hx ⊢
    obtain ⟨b, hb, hbx⟩ := List.mem_filterMap.mp hx
    exact List.mem_filterMap.mpr ⟨b, hab b hb, hbx⟩
  have hA := hnd.sublist (List.sublist_append_left _ _)
  have hAB := hA.sublist (List.sublist_append_left _ _)
  have hA0 := hAB.sublist (List.sublist_append_left _ _)
  refine ⟨?_, ?_⟩
  · refine nodup_append_sub hnd ?_ (nodup_map_sub (hnd.sublist (List.sublist_append_right _ _))
      (dedup_nodup _) hE) ?_ (fun x hx => ?_)
    · refine nodup_append_sub hA ?_ (nodup_filterMap_sub
        (hA.sublist (List.sublist_append_right _ _)) (dedup_nodup _) hrec) ?_ (fun x hx => ?_)
      · refine nodup_append_sub hAB (hA0.sublist hdb) (nodup_filterMap_sub
          (hAB.sublist (List.sublist_append_right _ _)) (dedup_nodup _) hov)
          (fun x hx => hdb.subset hx) (fun x hx => ?_)
        obtain ⟨e, he, hex⟩ := List.mem_filterMap.mp hx
        exact List.mem_filterMap.mpr ⟨e, hov e he, hex⟩
      · intro x hx
        rcases List.mem_append.mp hx with hx | hx
        · exact List.mem_append_left _ (hdb.subset hx)
        · obtain ⟨e, he, hex⟩ := List.mem_filterMap.mp hx
          exact List.mem_append_right _ (List.mem_filterMap.mpr ⟨e, hov e he, hex⟩)
      · obtain ⟨e, he, hex⟩ := List.mem_filterMap.mp hx
        exact List.mem_filterMap.mpr ⟨e, hrec e he, hex⟩
    · intro x hx
      simp only [List.mem_append] at hx ⊢
      rcases hx with (hx | hx) | hx
      · exact .inl (.inl (hdb.subset hx))
      · obtain ⟨e, he, hex⟩ := List.mem_filterMap.mp hx
        exact .inl (.inr (List.mem_filterMap.mpr ⟨e, hov e he, hex⟩))
      · obtain ⟨e, he, hex⟩ := List.mem_filterMap.mp hx
        exact .inr (List.mem_filterMap.mpr ⟨e, hrec e he, hex⟩)
    · obtain ⟨e, he, rfl⟩ := List.mem_map.mp hx
      exact List.mem_map.mpr ⟨e, hE e he, rfl⟩
  · intro x hx
    simp only [List.mem_append] at hx ⊢
    rcases hx with ((hx | hx) | hx) | hx
    · exact .inl (.inl (.inl (hdb.subset hx)))
    · obtain ⟨e, he, hex⟩ := List.mem_filterMap.mp hx
      exact .inl (.inl (.inr (List.mem_filterMap.mpr ⟨e, hov e he, hex⟩)))
    · obtain ⟨e, he, hex⟩ := List.mem_filterMap.mp hx
      exact .inl (.inr (List.mem_filterMap.mpr ⟨e, hrec e he, hex⟩))
    · obtain ⟨e, he, rfl⟩ := List.mem_map.mp hx
      exact .inr (List.mem_map.mpr ⟨e, hE e he, rfl⟩)

end Sub

/-! ## Inv over a sublist -/

section Sublist

variable {D' : Decoders} {v : World} {l l' : List H}

theorem allBytes_sublist (h : l'.Sublist l) {b : Bytes} (hb : b ∈ allBytes D' v l') :
    b ∈ allBytes D' v l := by
  rw [allBytes_eq] at hb ⊢
  rcases List.mem_append.mp hb with hb | hb
  · exact List.mem_append_left _ ((h.filterMap _).subset hb)
  · obtain ⟨e, he, rfl⟩ := List.mem_map.mp hb
    rw [innerBytes_eq, mem_dedup] at he
    refine List.mem_append_right _ (List.mem_map.mpr ⟨e, ?_, rfl⟩)
    rw [innerBytes_eq, mem_dedup]
    exact (h.filterMap _).subset he

theorem ownerShares_sub {l l' : List H} (hab : ∀ b ∈ allBytes D' v l', b ∈ allBytes D' v l)
    {s : Nat × Ptr} (hs : s ∈ ownerShares D' v l') : s ∈ ownerShares D' v l := by
  unfold ownerShares at hs ⊢
  rw [mem_dedup] at hs ⊢
  obtain ⟨b, hb, hbs⟩ := List.mem_filterMap.mp hs
  exact List.mem_filterMap.mpr ⟨b, hab b hb, hbs⟩

theorem ownerViews_sub {l l' : List H} (hab : ∀ b ∈ allBytes D' v l', b ∈ allBytes D' v l)
    {s : Nat × OwnerV} (hs : s ∈ ownerViews D' v l') : s ∈ ownerViews D' v l := by
  unfold ownerViews at hs ⊢
  rw [mem_dedup] at hs ⊢
  obtain ⟨b, hb, hbs⟩ := List.mem_filterMap.mp hs
  exact List.mem_filterMap.mpr ⟨b, hab b hb, hbs⟩

theorem records_sub {l l' : List H}
    (hw : ∀ word ∈ l'.filterMap (wordOf v), word ∈ l.filterMap (wordOf v))
    (hab : ∀ b ∈ allBytes D' v l', b ∈ allBytes D' v l)
    {e : Nat × RecordV} (he : e ∈ records D' v l') : e ∈ records D' v l := by
  unfold records at he ⊢
  rw [mem_dedup] at he ⊢
  obtain ⟨word, hword, hwe⟩ := List.mem_filterMap.mp he
  refine List.mem_filterMap.mpr ⟨word, ?_, hwe⟩
  rcases List.mem_append.mp hword with h | h
  · exact List.mem_append_left _ (hw word h)
  · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp h
    exact List.mem_append_right _ (List.mem_map.mpr ⟨s, ownerShares_sub hab hs, rfl⟩)

theorem countCells_sub {l l' : List H}
    (hw : ∀ word ∈ l'.filterMap (wordOf v), word ∈ l.filterMap (wordOf v))
    (hab : ∀ b ∈ allBytes D' v l', b ∈ allBytes D' v l)
    {k : Nat × (Nat ⊕ Kind)} (hk : k ∈ countCells D' v l') : k ∈ countCells D' v l := by
  unfold countCells at hk ⊢
  rcases List.mem_append.mp hk with h | h
  · obtain ⟨e, he, rfl⟩ := List.mem_map.mp h
    exact List.mem_append_left _ (List.mem_map.mpr ⟨e, records_sub hw hab he, rfl⟩)
  · obtain ⟨b, hb, hbk⟩ := List.mem_filterMap.mp h
    exact List.mem_append_right _ (List.mem_filterMap.mpr ⟨b, hab b hb, hbk⟩)

/-- `Separate` holds of every sublist. -/
theorem separate_sublist (h : l'.Sublist l) (hs : Separate D' v l = true) :
    Separate D' v l' = true := by
  have hab : ∀ b ∈ allBytes D' v l', b ∈ allBytes D' v l := fun b hb => allBytes_sublist h hb
  have hw : ∀ word ∈ l'.filterMap (wordOf v), word ∈ l.filterMap (wordOf v) :=
    fun word hm => (h.filterMap _).subset hm
  have hs' := hs
  rw [separate_eq] at hs'
  obtain ⟨h15, -⟩ := (Bool.and_eq_true _ _).mp hs'
  obtain ⟨h14, h5⟩ := (Bool.and_eq_true _ _).mp h15
  obtain ⟨h13, -⟩ := (Bool.and_eq_true _ _).mp h14
  obtain ⟨h12, h3⟩ := (Bool.and_eq_true _ _).mp h13
  obtain ⟨h1, -⟩ := (Bool.and_eq_true _ _).mp h12
  have hat := allDistinct_nodup h3
  unfold sepAtomics at hat
  obtain ⟨hbn, hbl⟩ := blocks_sub (D' := D') (v := v) (v' := v) (l := l) (l' := l')
    (h.filterMap _) (fun e he => ownerViews_sub hab he) (fun e he => records_sub hw hab he) hab
    (allDistinct_nodup h1)
  refine separate_of_sub hs hbn hbl (fun k hk => countCells_sub hw hab hk)
    (((hat.sublist (List.sublist_append_left _ _)).sublist (List.sublist_append_left _ _)).sublist
      (h.filterMap _)) (fun c hc => (h.filterMap _).subset hc)
    (fun c hc => (h.filterMap _).subset hc) (fun e he => records_sub hw hab he)
    (fun c hc => .inl ?_) ((allDistinct_nodup h5).sublist (h.filterMap _))
    (fun c hc => (h.filterMap _).subset hc)
  unfold sepAllocs
  exact List.mem_append_left _ (List.mem_append_right _ ((h.filterMap _).subset hc))

end Sublist

/-! ## Inv without a named Bytes -/

section Named

variable {D' : Decoders} {v v' : World} {l1 l2 : List H} {bs : Bytes}

theorem allBytes_named_remove :
    (allBytes D' v (l1 ++ .bytes bs :: l2)).Perm (bs :: allBytes D' v (l1 ++ l2)) := by
  rw [allBytes_eq, allBytes_eq, innerBytes_eq, innerBytes_eq,
    ← filterMap_remove (f := innerOf D' v) (x := .bytes bs) rfl]
  simp only [List.filterMap_append, List.filterMap_cons, namedOf, List.append_assoc,
    List.cons_append]
  exact List.perm_middle

theorem mem_allBytes_named_remove {b : Bytes} (hb : b ∈ allBytes D' v (l1 ++ .bytes bs :: l2)) :
    b = bs ∨ b ∈ allBytes D' v (l1 ++ l2) :=
  List.mem_cons.mp (allBytes_named_remove.subset hb)

theorem length_filter_eq_of_mem {α : Type} {A B : List α} (hA : A.Nodup) (hB : B.Nodup)
    {p : α → Bool} (h : ∀ x, p x = true → (x ∈ A ↔ x ∈ B)) :
    (A.filter p).length = (B.filter p).length := by
  refine List.Perm.length_eq ((List.perm_ext_iff_of_nodup (hA.filter p) (hB.filter p)).mpr ?_)
  intro x
  rw [List.mem_filter, List.mem_filter]
  constructor
  · rintro ⟨hx, hp⟩; exact ⟨(h x hp).mp hx, hp⟩
  · rintro ⟨hx, hp⟩; exact ⟨(h x hp).mpr hx, hp⟩

/-- The tokens of every record are the same without the named `Bytes` when each share it
held is held by another or names no record. -/
theorem tokens_named_remove
    (hbs : ∀ s ∈ ownerShares D' v (l1 ++ .bytes bs :: l2),
      s ∈ ownerShares D' v (l1 ++ l2) ∨ recordId (some s.2) = none) (r : Nat) :
    tokens D' v (l1 ++ l2) r = tokens D' v (l1 ++ .bytes bs :: l2) r := by
  have hab : ∀ b ∈ allBytes D' v (l1 ++ l2), b ∈ allBytes D' v (l1 ++ .bytes bs :: l2) :=
    fun b hb => allBytes_named_remove.symm.subset (List.mem_cons_of_mem _ hb)
  unfold tokens
  rw [filter_remove (x := H.bytes bs) (by simp [wordOf, recordId])]
  congr 1
  refine length_filter_eq_of_mem (dedup_nodup _) (dedup_nodup _) fun s hp => ⟨fun hs =>
    ownerShares_sub hab hs, fun hs => ?_⟩
  rcases hbs s hs with h | h
  · exact h
  · simp [h] at hp

theorem countsOk_named_remove (hco : countsOk D' v (l1 ++ .bytes bs :: l2) = true)
    (hbs : ∀ s ∈ ownerShares D' v (l1 ++ .bytes bs :: l2),
      s ∈ ownerShares D' v (l1 ++ l2) ∨ recordId (some s.2) = none) :
    countsOk D' v (l1 ++ l2) = true := by
  have hab : ∀ b ∈ allBytes D' v (l1 ++ l2), b ∈ allBytes D' v (l1 ++ .bytes bs :: l2) :=
    fun b hb => allBytes_named_remove.symm.subset (List.mem_cons_of_mem _ hb)
  have htok : tokens D' v (l1 ++ l2) = tokens D' v (l1 ++ .bytes bs :: l2) :=
    funext (tokens_named_remove hbs)
  unfold countsOk at hco ⊢
  dsimp only at hco ⊢
  rw [List.all_eq_true] at hco ⊢
  intro word hm
  rw [htok]
  refine hco word ?_
  rw [← filterMap_remove (f := wordOf v) (x := H.bytes bs) rfl]
  rcases List.mem_append.mp hm with h | h
  · exact List.mem_append_left _ h
  · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp h
    exact List.mem_append_right _ (List.mem_map.mpr ⟨s, ownerShares_sub hab hs, rfl⟩)

/-- The filter of the `Bytes` that hold a count, with the named `Bytes` and without. -/
theorem filter_named_remove (p : Bytes → Bool) :
    ((allBytes D' v (l1 ++ .bytes bs :: l2)).filter p).length =
      ((allBytes D' v (l1 ++ l2)).filter p).length + (if p bs then 1 else 0) := by
  rw [(allBytes_named_remove.filter p).length_eq, List.filter_cons]
  split <;> simp [*] <;> omega

/-- `Inv` without a named `Bytes` whose count no other `Bytes` holds and whose owner word
names no record. -/
theorem inv_bytes_gone (hinv : Inv D' v (l1 ++ .bytes bs :: l2) = true)
    (hm1 : ∀ c, bs.kind.count? = some c → ∀ b ∈ allBytes D' v (l1 ++ l2), ∀ c',
      b.kind.count? = some c' → c'.id ≠ c.id)
    (hrw : ∀ tag val c o, bs.kind = .owner tag val c → D'.owner tag val = some o →
      recordId (some o.word) = none) :
    Inv D' v (l1 ++ l2) = true := by
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have hbs : ∀ s ∈ ownerShares D' v (l1 ++ .bytes bs :: l2),
      s ∈ ownerShares D' v (l1 ++ l2) ∨ recordId (some s.2) = none := by
    intro s hs
    unfold ownerShares at hs
    rw [mem_dedup] at hs
    obtain ⟨b, hb, hbs⟩ := List.mem_filterMap.mp hs
    rcases mem_allBytes_named_remove hb with rfl | hb
    · right
      obtain ⟨ptr, len, kind⟩ := b
      cases kind with
      | owner tag val c =>
        cases ho : D'.owner tag val with
        | none => simp [ho] at hbs
        | some o =>
          simp only [ho, Option.map_some, Option.some.injEq] at hbs
          subst hbs
          exact hrw tag val c o rfl ho
      | _ => simp at hbs
    · left
      unfold ownerShares
      rw [mem_dedup]
      exact List.mem_filterMap.mpr ⟨b, hb, hbs⟩
  unfold Rep.Inv
  refine (Bool.and_eq_true _ _).mpr ⟨(Bool.and_eq_true _ _).mpr ⟨(Bool.and_eq_true _ _).mpr
    ⟨(Bool.and_eq_true _ _).mpr ⟨?_, countsOk_named_remove hco hbs⟩, ?_⟩,
    disjoint_remove hdis⟩, separate_sublist sublist_remove hsep⟩
  · rw [List.all_eq_true]
    exact fun y hy => hreps y (mem_remove hy)
  · unfold sharesOk at hsh ⊢
    dsimp only at hsh ⊢
    rw [List.all_eq_true] at hsh ⊢
    intro b hb
    have h0 := hsh b (allBytes_named_remove.symm.subset (List.mem_cons_of_mem _ hb))
    cases hc : b.kind.count? with
    | none => rfl
    | some c =>
      rw [hc] at h0
      dsimp only at h0 ⊢
      rw [filter_named_remove] at h0
      have hp : (bs.kind.count?.map (·.id) == some c.id) = false := by
        cases hbc : bs.kind.count? with
        | none => rfl
        | some c' =>
          have := hm1 c' hbc b hb c hc
          simp only [Option.map_some, beq_iff_eq, Option.some.injEq]
          exact decide_eq_false (Ne.symm this)
      rw [hp] at h0
      simpa using h0

end Named

/-! ## One holder fewer of a share count -/

section Down

variable {D' : Decoders} {v v' : World} {l1 l2 : List H} {bs : Bytes}

theorem countsOk_cnt {l : List H} (ha : ∀ a, allocOf v' a = allocOf v a)
    (hp : ∀ a, cellAs (T := Ptr) v' a = cellAs (T := Ptr) v a)
    (hk : ∀ word ∈ partWords D' v l, CntSame D' v v' word) :
    countsOk D' v' l = countsOk D' v l := by
  have hwl : ∀ y ∈ l, wordOf v' y = wordOf v y := fun y _ => by cases y <;> simp only [wordOf, hp]
  unfold countsOk
  dsimp only
  rw [words_shape hwl, ownerShares_shape ha hwl]
  apply all_congr_mem
  intro word hm
  rw [recordAt_shape ha]
  cases hid : recordId (some word) with
  | none => rfl
  | some r =>
    cases hr : recordAt D' v word with
    | none => rfl
    | some e =>
      obtain ⟨r', refs, st⟩ := e
      dsimp only
      rw [hk word hm r' refs st hr, tokens_shape ha hwl]

theorem countOk_of {c : Nat} (h1 : 1 ≤ c) (h2 : c ≤ isizeMax + 1) : countOk c = true := by
  unfold countOk maxRefcount
  rw [decide_eq_true h1, decide_eq_true h2]
  rfl

theorem shareCountOk_of {c : Nat} (h1 : 1 ≤ c) (h2 : c ≤ isizeMax + 1) :
    shareCountOk c = true := by
  unfold shareCountOk
  rw [decide_eq_true h1, decide_eq_true h2]
  rfl

/-- The kind of a `Bytes` is the kind of every other `Bytes` with its count cell. -/
theorem kind_eq_of_count {l : List H} (hs : Separate D' v l = true) {b b' : Bytes}
    (hb : b ∈ allBytes D' v l) (hb' : b' ∈ allBytes D' v l) {c c' : Atomic Usize}
    (hc : b.kind.count? = some c) (hc' : b'.kind.count? = some c') (he : c'.id = c.id) :
    b'.kind = b.kind := by
  have := countCells_unique hs (mem_countCells_share hb hc) (mem_countCells_share hb' hc')
    he.symm
  simp only [Sum.inr.injEq] at this
  exact this.symm

/-- A record count is no share count. -/
theorem refs_ne_share {l : List H} (hs : Separate D' v l = true) {word : Ptr}
    (hw : word ∈ partWords D' v l) {r : Nat} {refs : Atomic Usize} {st : StorageV}
    (hr : recordAt D' v word = some (r, ⟨refs, st⟩)) {b : Bytes} (hb : b ∈ allBytes D' v l)
    {c : Atomic Usize} (hc : b.kind.count? = some c) : refs.id ≠ c.id :=
  fun he => share_ne_record hs (mem_records hw hr) hb hc he.symm

/-- `Inv` without a named `Bytes` whose count another `Bytes` also holds, after the count
went down by one. -/
theorem inv_bytes_down (hinv : Inv D' v (l1 ++ .bytes bs :: l2) = true) {c : Atomic Usize}
    (hc : bs.kind.count? = some c)
    (hb' : ∃ b' ∈ allBytes D' v (l1 ++ l2), ∃ c', b'.kind.count? = some c' ∧ c'.id = c.id)
    {k : Nat} (hu : CountUp v' v c.id k) :
    Inv D' v' (l1 ++ l2) = true := by
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  obtain ⟨b', hb'm, c', hc', hcc'⟩ := hb'
  have hbsm : bs ∈ allBytes D' v (l1 ++ .bytes bs :: l2) :=
    mem_allBytes_named (List.mem_append_right _ (List.mem_cons_self ..))
  have hab : ∀ b ∈ allBytes D' v (l1 ++ l2), b ∈ allBytes D' v (l1 ++ .bytes bs :: l2) :=
    fun b hb => allBytes_named_remove.symm.subset (List.mem_cons_of_mem _ hb)
  have hkind : b'.kind = bs.kind := kind_eq_of_count hsep hbsm (hab b' hb'm) hc hc' hcc'
  have ha : ∀ a, allocOf v' a = allocOf v a := fun a => (hu.alloc a).symm
  have hp : ∀ a, cellAs (T := Ptr) v' a = cellAs (T := Ptr) v a := fun a => (hu.ptr a).symm
  have hwo : ∀ y, wordOf v' y = wordOf v y := fun y => (hu.word y).symm
  -- the counts: k + 1 holders before, k after
  have hold : countAt v c = some (k + 1) := (countAt_id rfl).trans hu.new
  have hnew : countAt v' c = some k := (countAt_id rfl).trans hu.old
  have hrep := hreps _ (List.mem_append_right _ (List.mem_cons_self ..))
  have hsc : (countAt v c).any shareCountOk = true := by
    obtain ⟨ptr, len, kind⟩ := bs
    unfold repH repBytes at hrep
    cases kind with
    | static => cases hc
    | heap base l c0 =>
      cases hc
      exact ((Bool.and_eq_true _ _).mp ((Bool.and_eq_true _ _).mp hrep).2).1
    | owner tag val c0 =>
      cases hc
      exact ((Bool.and_eq_true _ _).mp ((Bool.and_eq_true _ _).mp hrep).2).1
  rw [hold] at hsc
  simp only [Option.any_some, shareCountOk, Bool.and_eq_true, decide_eq_true_eq] at hsc
  have hsh0 := hsh
  unfold sharesOk at hsh0
  dsimp only at hsh0
  rw [List.all_eq_true] at hsh0
  have hbsc := hsh0 bs hbsm
  rw [hc] at hbsc
  dsimp only at hbsc
  rw [hold, filter_named_remove] at hbsc
  simp only [hc, Option.map_some, beq_self_eq_true, ite_true, beq_iff_eq, Option.some.injEq]
    at hbsc
  have hpos : 0 < ((allBytes D' v (l1 ++ l2)).filter
      fun b => b.kind.count?.map (·.id) == some c.id).length :=
    List.length_filter_pos_iff.mpr ⟨b', hb'm, by simp [hc', hcc']⟩
  have hk1 : 1 ≤ k := by omega
  -- every other count is the same
  have hother : ∀ d : Atomic Usize, d.id ≠ c.id → countAt v' d = countAt v d :=
    fun d hd => (hu.other d hd).symm
  have hrecs : ∀ word ∈ partWords D' v (l1 ++ l2), CntSame D' v v' word := by
    intro word hw r refs st hr
    have hw' : word ∈ partWords D' v (l1 ++ .bytes bs :: l2) := by
      unfold partWords at hw ⊢
      rw [← filterMap_remove (f := wordOf v) (x := H.bytes bs) rfl]
      rcases List.mem_append.mp hw with h | h
      · exact List.mem_append_left _ h
      · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp h
        exact List.mem_append_right _ (List.mem_map.mpr ⟨s, ownerShares_sub hab hs, rfl⟩)
    exact hother refs (refs_ne_share hsep hw' hr hbsm hc)
  have hbs : ∀ s ∈ ownerShares D' v (l1 ++ .bytes bs :: l2),
      s ∈ ownerShares D' v (l1 ++ l2) ∨ recordId (some s.2) = none := by
    intro s hs
    left
    unfold ownerShares at hs ⊢
    rw [mem_dedup] at hs ⊢
    obtain ⟨b, hb, hbs⟩ := List.mem_filterMap.mp hs
    rcases mem_allBytes_named_remove hb with heq | hb
    · subst heq
      refine List.mem_filterMap.mpr ⟨b', hb'm, ?_⟩
      obtain ⟨ptr', len', kind'⟩ := b'
      obtain ⟨ptr, len, kind⟩ := b
      simp only at hkind
      subst hkind
      cases kind' <;> exact hbs
    · exact List.mem_filterMap.mpr ⟨b, hb, hbs⟩
  have hwl : ∀ y ∈ l1 ++ l2, wordOf v' y = wordOf v y := fun y _ => hwo y
  unfold Rep.Inv
  rw [countsOk_cnt ha hp hrecs, disjoint_shape ha hwl, separate_shape ha hwl]
  refine (Bool.and_eq_true _ _).mpr ⟨(Bool.and_eq_true _ _).mpr ⟨(Bool.and_eq_true _ _).mpr
    ⟨(Bool.and_eq_true _ _).mpr ⟨?_, countsOk_named_remove hco hbs⟩, ?_⟩,
    disjoint_remove hdis⟩, separate_sublist sublist_remove hsep⟩
  · rw [List.all_eq_true]
    intro y hy
    refine repH_reads (Nat.le_of_eq hu.len) ha ?_ ?_ (hwo y) ?_ (hreps y (mem_remove hy))
    · intro d
      by_cases hd : d.id = c.id
      · rw [(countAt_id hd).trans ((countAt_id rfl).symm.trans hnew),
          (countAt_id hd).trans ((countAt_id rfl).symm.trans hold)]
        rw [Option.any_some, Option.any_some, countOk_of hk1 (by omega),
          countOk_of (by omega) hsc.2]
      · rw [hother d hd]
    · intro d
      by_cases hd : d.id = c.id
      · rw [(countAt_id hd).trans ((countAt_id rfl).symm.trans hnew),
          (countAt_id hd).trans ((countAt_id rfl).symm.trans hold)]
        rw [Option.any_some, Option.any_some, shareCountOk_of hk1 (by omega),
          shareCountOk_of (by omega) hsc.2]
      · rw [hother d hd]
    · intro p n cap word hy' r rec hr
      subst hy'
      have hw' : word ∈ partWords D' v (l1 ++ .bytes bs :: l2) :=
        List.mem_append_left _ (List.mem_filterMap.mpr ⟨_, mem_remove hy, rfl⟩)
      obtain ⟨refs, st⟩ := rec
      rw [hother refs (refs_ne_share hsep hw' hr hbsm hc)]
  · unfold sharesOk at hsh ⊢
    dsimp only at hsh ⊢
    rw [allBytes_shape ha hwl]
    rw [List.all_eq_true] at hsh ⊢
    intro b hb
    have h0 := hsh b (hab b hb)
    cases hcb : b.kind.count? with
    | none => rfl
    | some d =>
      rw [hcb] at h0
      dsimp only at h0 ⊢
      rw [filter_named_remove] at h0
      by_cases hd : d.id = c.id
      · rw [(countAt_id hd).trans ((countAt_id rfl).symm.trans hnew)]
        simp only [hc, Option.map_some, hd, beq_self_eq_true, ite_true] at h0
        rw [(countAt_id hd).trans ((countAt_id rfl).symm.trans hold)] at h0
        simp only [beq_iff_eq, Option.some.injEq] at h0 ⊢
        rw [hd]
        omega
      · rw [hother d hd]
        have hp0 : (bs.kind.count?.map (·.id) == some d.id) = false := by
          simp only [hc, Option.map_some]
          exact beq_false_of_ne (fun e => hd (Option.some.inj e).symm)
        rw [hp0] at h0
        simpa using h0

end Down

/-! ## Live after a count write -/

section LiveSteps

/-- An `Arc` or `Weak` cell of the ghost is no count cell of the held handles. -/
theorem arc_ne_cnt {w : World} {g : Ghost} (hl : Live D (w, g)) {k : Nat}
    (hk : k ∈ (countCells D (lessOf w g) g.handles).map (·.1)) {e : Nat × H}
    (he : e ∈ g.held ++ g.over) {d : Nat} (hd : arcCell e.2 = some d) : d ≠ k := by
  have hinv0 : Rep.Inv D (lessOf w g) g.handles = true := hl.1
  obtain ⟨-, -, -, -, hsep⟩ := inv_parts hinv0
  rcases List.mem_append.mp he with he | he
  · rw [separate_eq] at hsep
    have h3 := (Bool.and_eq_true _ _).mp ((Bool.and_eq_true _ _).mp ((Bool.and_eq_true _ _).mp
      ((Bool.and_eq_true _ _).mp hsep).1).1).1
    have hnd := allDistinct_nodup h3.2
    unfold sepAtomics at hnd
    have hd' : d ∈ dedup (arcCells g.handles) := by
      rw [mem_dedup]
      exact List.mem_filterMap.mpr ⟨e.2, List.mem_map.mpr ⟨e, he, rfl⟩, hd⟩
    have hk' : k ∈ ownerCells g.handles ++
        dedup ((countCells D (lessOf w g) g.handles).map (·.1)) :=
      List.mem_append_right _ (by rw [mem_dedup]; exact hk)
    exact fun h => (List.nodup_append.mp hnd).2.2 k hk' d hd' h.symm
  · obtain ⟨-, harc, -⟩ := hl
    unfold arcsOk at harc
    have h21 := (overApart_mem ((Bool.and_eq_true _ _).mp harc).2 he).1
    rw [hd, Option.all_some] at h21
    have hall0 : ∀ a, allocOf (lessOf w g) a = allocOf (cellsOf w) a := allocOf_cellsLess D w g.over
    have hwo0 : ∀ y, wordOf (lessOf w g) y = wordOf (cellsOf w) y := by
      intro y; cases y <;> simp [wordOf, lessOf, cellAs_ptr_cellsLess] <;> rfl
    rw [countCells_shape hall0 fun y _ => hwo0 y] at hk
    exact fun h => not_mem_of_not_contains h21 (h ▸ hk)

/-- A write of a count cell of the held handles, with one handle without `Arc` ended: `Live`
of the rest follows from their `Inv` in the new world. -/
theorem live_count_write {w : World} {g : Ghost} {H1 H2 : List (Nat × H)} {e : Nat × H}
    {k : Nat} {u u' : Usize} {lk : LockState} (hl : Live D (w, g))
    (hheld : g.held = H1 ++ e :: H2) (hea : arcCell e.2 = none)
    (hk : w.cells[k]? = some ⟨Cell.enc u, lk⟩)
    (hkc : k ∈ (countCells D (lessOf w g) g.handles).map (·.1))
    (hinv : Inv D (cellsLess D (cellsOf (w.setCell k ⟨Cell.enc u', lk⟩)) g.over)
      ((H1 ++ H2).map (·.2)) = true) :
    Live D (w.setCell k ⟨Cell.enc u', lk⟩, ⟨H1 ++ H2, g.over⟩) := by
  have ha : ∀ a, allocOf (cellsOf (w.setCell k ⟨Cell.enc u', lk⟩)) a = allocOf (cellsOf w) a :=
    allocOf_count hk
  have hwo : ∀ y, wordOf (cellsOf (w.setCell k ⟨Cell.enc u', lk⟩)) y = wordOf (cellsOf w) y := by
    intro y; cases y <;> simp only [wordOf] <;> exact ptr_count hk _
  have hsub : ((H1 ++ H2).map (·.2)).Sublist g.handles := by
    unfold Ghost.handles; rw [hheld]
    exact (List.Sublist.append (List.Sublist.refl H1) (List.sublist_cons_self e H2)).map _
  have hab : ∀ b ∈ allBytes D (cellsOf w) ((H1 ++ H2).map (·.2)),
      b ∈ allBytes D (cellsOf w) g.handles := fun b hb => allBytes_sublist hsub hb
  have hw : ∀ word ∈ ((H1 ++ H2).map (·.2)).filterMap (wordOf (cellsOf w)),
      word ∈ g.handles.filterMap (wordOf (cellsOf w)) := fun word hm => (hsub.filterMap _).subset hm
  have hlen1 : (cellsOf w).cells.length ≤ (cellsOf (w.setCell k ⟨Cell.enc u', lk⟩)).cells.length :=
    Nat.le_of_eq (by exact List.length_set.symm)
  refine live_of hl hinv ?_ ?_ ?_ (overStays_allocs ((Bool.and_eq_true _ _).mp hl.2.1).2 ha hlen1)
    hlen1 fun y hy => .inl (heldClaims_of_sub (fun z _ => claimsH_shape ha hwo z)
      (fun z hz => hsub.subset hz) hy)
  · intro x hx _
    rw [hheld]
    rcases List.mem_append.mp hx with h | h
    · exact List.mem_append_left _ h
    · exact List.mem_append_right _ (List.mem_cons_of_mem _ h)
  · intro c
    unfold arcRefs
    rw [hheld, filter_remove (x := e) (by cases he : e.2 <;> simp_all [arcCell])]
  · intro x hx c hc
    have hne := arc_ne_cnt hl hkc hx hc
    unfold countAt cellAs
    simp only [World.setCell, List.getElem?_set_ne (Ne.symm hne)]

end LiveSteps

/-! ## Live after the count step of a held Bytes -/

section LiveBytes

variable {w : World} {g : Ghost} {H1 H2 : List (Nat × H)} {i : Nat} {bs : Bytes}

theorem handles_split (hheld : g.held = H1 ++ (i, .bytes bs) :: H2) :
    g.handles = H1.map (·.2) ++ .bytes bs :: H2.map (·.2) := by
  unfold Ghost.handles; rw [hheld]; simp

/-- The share count of a held `Bytes` counts its holders in the world `Live` reads. -/
theorem held_share_count (hl : Live D (w, g)) (hheld : g.held = H1 ++ (i, .bytes bs) :: H2)
    {c : Atomic Usize} (hc : bs.kind.count? = some c) :
    countAt (lessOf w g) c = some (((allBytes D (lessOf w g)
      ((H1 ++ H2).map (·.2))).filter fun b => b.kind.count?.map (·.id) == some c.id).length + 1) :=
    by
  have hinv0 : Rep.Inv D (lessOf w g) g.handles = true := hl.1
  rw [handles_split hheld] at hinv0
  obtain ⟨-, -, hsh, -, -⟩ := inv_parts hinv0
  unfold sharesOk at hsh
  dsimp only at hsh
  have h0 := List.all_eq_true.mp hsh bs
    (mem_allBytes_named (List.mem_append_right _ (List.mem_cons_self ..)))
  rw [hc] at h0
  dsimp only at h0
  rw [filter_named_remove] at h0
  simp only [hc, Option.map_some, beq_self_eq_true, ite_true, beq_iff_eq] at h0
  rw [h0, List.map_append]

/-- A held `Bytes` whose count another `Bytes` holds: its drop takes one from the count. -/
theorem live_bytes_down (hl : Live D (w, g)) (hheld : g.held = H1 ++ (i, .bytes bs) :: H2)
    {c : Atomic Usize} (hc : bs.kind.count? = some c)
    (hb' : ∃ b' ∈ allBytes D (lessOf w g) ((H1 ++ H2).map (·.2)), ∃ c',
      b'.kind.count? = some c' ∧ c'.id = c.id)
    {u : Usize} {lk : LockState} (hk : w.cells[c.id]? = some ⟨Cell.enc u, lk⟩) :
    Live D (w.setCell c.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩, ⟨H1 ++ H2, g.over⟩) := by
  have hinv0 : Rep.Inv D (lessOf w g) g.handles = true := hl.1
  rw [handles_split hheld] at hinv0
  have hcnt := held_share_count hl hheld hc
  obtain ⟨b', hb'm, c', hc', hcc'⟩ := hb'
  have hpos : 0 < ((allBytes D (lessOf w g) ((H1 ++ H2).map (·.2))).filter
      fun b => b.kind.count?.map (·.id) == some c.id).length :=
    List.length_filter_pos_iff.mpr ⟨b', hb'm, by simp [hc', hcc']⟩
  have hlow : countAt (lessOf w g) c = some (u.val.toNat - overIn D (cellsOf w) g.over c.id) := by
    unfold lessOf; rw [countAt_cellsLess]; simp [countAt, cellAs, hk, Cell.dec_enc]
  rw [hlow, Option.some.injEq] at hcnt
  have hu1 : 1 ≤ u.val.toNat := by omega
  have hraw := countUp_sub hk hu1
  have ha : ∀ a, allocOf (cellsOf (w.setCell c.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩)) a =
      allocOf (cellsOf w) a := allocOf_count hk
  have hov : overIn D (cellsOf (w.setCell c.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩)) g.over c.id =
      overIn D (cellsOf w) g.over c.id := by unfold overIn; rw [overCell_shape ha]
  have hlu := countUp_lower (D' := D) hraw g.over (by rw [hov]; omega)
  have hkc : c.id ∈ (countCells D (lessOf w g) g.handles).map (·.1) := by
    rw [handles_split hheld]
    exact mem_countCells_bytes (mem_allBytes_named (List.mem_append_right _
      (List.mem_cons_self ..))) hc
  refine live_count_write hl hheld rfl hk hkc ?_
  rw [List.map_append]
  exact inv_bytes_down hinv0 hc ⟨b', by rw [← List.map_append]; exact hb'm, c', hc', hcc'⟩ hlu

/-- A held `Bytes` whose count no other `Bytes` holds and whose owner word names no record:
`Live` without it after any write of its count cell. -/
theorem live_bytes_zero (hl : Live D (w, g)) (hheld : g.held = H1 ++ (i, .bytes bs) :: H2)
    {c : Atomic Usize} (hc : bs.kind.count? = some c)
    (hm1 : ∀ b ∈ allBytes D (lessOf w g) ((H1 ++ H2).map (·.2)), ∀ c',
      b.kind.count? = some c' → c'.id ≠ c.id)
    (hrw : ∀ tag val c o, bs.kind = .owner tag val c → D.owner tag val = some o →
      recordId (some o.word) = none)
    {u u' : Usize} {lk : LockState} (hk : w.cells[c.id]? = some ⟨Cell.enc u, lk⟩) :
    Live D (w.setCell c.id ⟨Cell.enc u', lk⟩, ⟨H1 ++ H2, g.over⟩) := by
  have hinv0 : Rep.Inv D (lessOf w g) g.handles = true := hl.1
  rw [handles_split hheld] at hinv0
  obtain ⟨-, -, -, -, hsep⟩ := inv_parts hinv0
  have hbsm : bs ∈ allBytes D (lessOf w g) (H1.map (·.2) ++ .bytes bs :: H2.map (·.2)) :=
    mem_allBytes_named (List.mem_append_right _ (List.mem_cons_self ..))
  have hgone := inv_bytes_gone hinv0 (fun c0 hc0 b hb c'' hc'' => by
    rw [hc] at hc0; cases hc0; exact hm1 b (by rw [List.map_append]; exact hb) c'' hc'') hrw
  have hkc : c.id ∈ (countCells D (lessOf w g) g.handles).map (·.1) := by
    rw [handles_split hheld]
    exact mem_countCells_bytes hbsm hc
  refine live_count_write hl hheld rfl hk hkc ?_
  have ha : ∀ a, allocOf (cellsOf (w.setCell c.id ⟨Cell.enc u', lk⟩)) a = allocOf (cellsOf w) a :=
    allocOf_count hk
  have hov : ∀ d, overIn D (cellsOf (w.setCell c.id ⟨Cell.enc u', lk⟩)) g.over d =
      overIn D (cellsOf w) g.over d := by intro d; unfold overIn; rw [overCell_shape ha]
  rw [List.map_append]
  refine (inv_cnt (D' := D) ?_ ?_ ?_ ?_).trans hgone
  · rw [show cellsLess D (cellsOf (w.setCell c.id ⟨Cell.enc u', lk⟩)) g.over =
      lessOf (w.setCell c.id ⟨Cell.enc u', lk⟩) g from rfl, lessOf_length, lessOf_length]
    simp [World.setCell]
  · intro a
    unfold lessOf
    rw [allocOf_cellsLess, allocOf_cellsLess]
    exact ha a
  · intro a
    unfold lessOf
    rw [cellAs_ptr_cellsLess, cellAs_ptr_cellsLess]
    exact ptr_count hk a
  · intro d hd
    have hne : d.id ≠ c.id := by
      intro he
      unfold countCells at hd
      rw [List.map_append] at hd
      rcases List.mem_append.mp hd with h | h
      · obtain ⟨e, he', hed⟩ := List.mem_map.mp h
        obtain ⟨e0, he0, rfl⟩ := List.mem_map.mp he'
        obtain ⟨r, refs, st⟩ := e0
        unfold records at he0
        rw [mem_dedup] at he0
        obtain ⟨word, hword, hwr⟩ := List.mem_filterMap.mp he0
        have hw' : word ∈ partWords D (lessOf w g) (H1.map (·.2) ++ .bytes bs :: H2.map (·.2)) := by
          unfold partWords
          rw [← filterMap_remove (f := wordOf (lessOf w g)) (x := H.bytes bs) rfl]
          rcases List.mem_append.mp hword with h' | h'
          · exact List.mem_append_left _ h'
          · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp h'
            exact List.mem_append_right _ (List.mem_map.mpr ⟨s, ownerShares_sub
              (fun b hb => allBytes_named_remove.symm.subset (List.mem_cons_of_mem _ hb)) hs, rfl⟩)
        exact refs_ne_share hsep hw' hwr hbsm hc (by simp only at hed; rw [hed]; exact he)
      · obtain ⟨e, he', hed⟩ := List.mem_map.mp h
        obtain ⟨b, hb, hbe⟩ := List.mem_filterMap.mp he'
        cases hcb : b.kind.count? with
        | none => rw [hcb] at hbe; cases hbe
        | some c' =>
          rw [hcb] at hbe
          simp only [Option.map_some, Option.some.injEq] at hbe
          subst hbe
          exact hm1 b (by rw [List.map_append]; exact hb) c' hcb
            (by simp only at hed; rw [hed]; exact he)
    unfold lessOf
    rw [countAt_cellsLess, countAt_cellsLess, hov]
    congr 1
    unfold countAt cellAs
    simp only [World.setCell, List.getElem?_set_ne (Ne.symm hne)]

/-- One handle without `Arc` ended in the same world: `Live` of the rest follows from their
`Inv`. -/
theorem live_remove {w : World} {g : Ghost} {H1 H2 : List (Nat × H)} {e : Nat × H}
    (hl : Live D (w, g)) (hheld : g.held = H1 ++ e :: H2) (hea : arcCell e.2 = none)
    (hinv : Inv D (lessOf w g) ((H1 ++ H2).map (·.2)) = true) :
    Live D (w, ⟨H1 ++ H2, g.over⟩) := by
  have hsub : ((H1 ++ H2).map (·.2)).Sublist g.handles := by
    unfold Ghost.handles; rw [hheld]
    exact (List.Sublist.append (List.Sublist.refl H1) (List.sublist_cons_self e H2)).map _
  have hab : ∀ b ∈ allBytes D (cellsOf w) ((H1 ++ H2).map (·.2)),
      b ∈ allBytes D (cellsOf w) g.handles := fun b hb => allBytes_sublist hsub hb
  have hw : ∀ word ∈ ((H1 ++ H2).map (·.2)).filterMap (wordOf (cellsOf w)),
      word ∈ g.handles.filterMap (wordOf (cellsOf w)) := fun word hm => (hsub.filterMap _).subset hm
  refine live_of hl hinv ?_ ?_ (fun _ _ _ _ => rfl)
    (fun o ho => overStays_same ((overApart_iff.mp ((Bool.and_eq_true _ _).mp hl.2.1).2).2 o ho))
    (Nat.le_refl _) fun y hy => .inl (heldClaims_of_sub (fun _ _ => rfl)
      (fun z hz => hsub.subset hz) hy)
  · intro x hx _
    rw [hheld]
    rcases List.mem_append.mp hx with h | h
    · exact List.mem_append_left _ h
    · exact List.mem_append_right _ (List.mem_cons_of_mem _ h)
  · intro c
    unfold arcRefs
    rw [hheld, filter_remove (x := e) (by cases he : e.2 <;> simp_all [arcCell])]

/-- A held static `Bytes` is dropped without a step: `Live` without it. -/
theorem live_bytes_static {w : World} {g : Ghost} {H1 H2 : List (Nat × H)} {i : Nat}
    {bs : Bytes} (hl : Live D (w, g)) (hheld : g.held = H1 ++ (i, .bytes bs) :: H2)
    (hst : bs.kind = .static) : Live D (w, ⟨H1 ++ H2, g.over⟩) := by
  have hinv0 : Rep.Inv D (lessOf w g) g.handles = true := hl.1
  rw [handles_split hheld] at hinv0
  refine live_remove hl hheld rfl ?_
  rw [List.map_append]
  refine inv_bytes_gone hinv0 (fun c hc => ?_) (fun tag val c o hk => ?_)
  · rw [hst] at hc; cases hc
  · rw [hst] at hk; cases hk

/-- A held `Bytes` whose count no other `Bytes` holds, while references past the limit hold
the rest of the raw count: the drop takes one from the count, and one of those references
becomes the holder of the `Bytes`, held by the task that took it. -/
theorem live_bytes_trade {w : World} {g : Ghost} {H1 H2 : List (Nat × H)} {i : Nat}
    {bs : Bytes} {c : Atomic Usize} {o : Nat × H} {u : Usize} {lk : LockState}
    (hl : Live D (w, g)) (hheld : g.held = H1 ++ (i, .bytes bs) :: H2)
    (hc : bs.kind.count? = some c) (ho : o ∈ g.over)
    (hoc : overCell D (cellsOf w) o.2 = some c.id)
    (hk : w.cells[c.id]? = some ⟨Cell.enc u, lk⟩) (hu1 : 1 ≤ u.val.toNat) :
    Live D (w.setCell c.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩,
      ⟨H1 ++ (o.1, .bytes bs) :: H2, g.over.erase o⟩) := by
  have hraw := countUp_sub hk hu1
  have ha : ∀ a, allocOf (cellsOf (w.setCell c.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩)) a =
      allocOf (cellsOf w) a := allocOf_count hk
  have hoa : arcCell o.2 = none := by
    obtain ⟨j, y⟩ := o
    cases y <;> simp_all [overCell, arcCell]
  have hhand : (H1 ++ (o.1, H.bytes bs) :: H2).map (·.2) = g.handles := by
    unfold Ghost.handles; rw [hheld]; simp
  have hkc : c.id ∈ (countCells D (lessOf w g) g.handles).map (·.1) := by
    rw [handles_split hheld]
    exact mem_countCells_bytes (mem_allBytes_named (List.mem_append_right _
      (List.mem_cons_self ..))) hc
  have hov : ∀ (over : List (Nat × H)) (d : Nat),
      overIn D (cellsOf (w.setCell c.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩)) over d =
        overIn D (cellsOf w) over d := fun _ _ => by unfold overIn; rw [overCell_shape ha]
  have hinv : Rep.Inv D (cellsLess D (cellsOf (w.setCell c.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩))
      (g.over.erase o)) ((H1 ++ (o.1, H.bytes bs) :: H2).map (·.2)) = true := by
    rw [hhand]
    refine (inv_cnt (D' := D) ?_ ?_ ?_ ?_).trans hl.1
    · rw [show cellsLess D (cellsOf (w.setCell c.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩))
        (g.over.erase o) = lessOf (w.setCell c.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩)
          ⟨g.held, g.over.erase o⟩ from rfl, lessOf_length,
        show cellsLess D (cellsOf w) g.over = lessOf w g from rfl, lessOf_length]
      simp [World.setCell]
    · intro a
      rw [allocOf_cellsLess, allocOf_cellsLess]
      exact ha a
    · intro a
      rw [cellAs_ptr_cellsLess, cellAs_ptr_cellsLess]
      exact ptr_count hk a
    · intro d _
      rw [countAt_cellsLess, countAt_cellsLess, hov _ d.id, overIn_erase ho hoc d.id]
      by_cases hd : d.id = c.id
      · rw [(countAt_id hd).trans hraw.old, (countAt_id hd).trans hraw.new]
        simp only [Option.map_some, Option.some.injEq, hd, ite_true]
        omega
      · rw [hraw.other d hd]
        simp only [Ne.symm hd, ite_false, Nat.zero_add]
  refine ⟨hinv, ?_, ?_⟩
  · -- the Arc counts read no count of a Bytes, and the references past the limit keep apart
    have hl0 := hl
    obtain ⟨-, harc, -⟩ := hl
    have hfo : ∀ d : Atomic Usize,
        ((g.over.erase o).filter fun e => e.2 == H.arc d).length =
          (g.over.filter fun e => e.2 == H.arc d).length := by
      intro d
      rw [((List.perm_cons_erase ho).filter _).length_eq, List.filter_cons]
      have : (o.2 == H.arc d) = false := by
        obtain ⟨j, y⟩ := o
        cases y <;> simp_all [arcCell]
      simp [this]
    have hfh : ∀ d : Atomic Usize,
        ((H1 ++ (o.1, H.bytes bs) :: H2).filter fun e => e.2 == H.arc d).length =
          (g.held.filter fun e => e.2 == H.arc d).length := by
      intro d; rw [hheld]; simp [List.filter_append, List.filter_cons]
    have hr2 : ∀ d, arcRefs ((H1 ++ (o.1, H.bytes bs) :: H2) ++ g.over.erase o) d =
        arcRefs (g.held ++ g.over) d := by
      intro d
      unfold arcRefs
      rw [List.filter_append, List.length_append, hfh d, hfo d, ← List.length_append,
        ← List.filter_append]
    have hr1 : ∀ d, arcRefs (H1 ++ (o.1, H.bytes bs) :: H2) d = arcRefs g.held d := hfh
    have hm : ∀ e ∈ (H1 ++ (o.1, H.bytes bs) :: H2) ++ g.over.erase o, (arcCell e.2).isSome →
        e ∈ g.held ++ g.over := by
      intro e he hs
      rcases List.mem_append.mp he with h | h
      · rw [hheld]
        refine List.mem_append_left _ ?_
        rcases List.mem_append.mp h with h' | h'
        · exact List.mem_append_left _ h'
        · rcases List.mem_cons.mp h' with h'' | h''
          · subst h''; simp [arcCell] at hs
          · exact List.mem_append_right _ (List.mem_cons_of_mem _ h'')
      · exact List.mem_append_right _ (List.mem_of_mem_erase h)
    have hcc : countCells D (cellsOf (w.setCell c.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩))
        ((H1 ++ (o.1, H.bytes bs) :: H2).map (·.2)) = countCells D (cellsOf w) g.handles := by
      rw [hhand]
      exact countCells_shape ha fun y _ => by
        cases y <;> simp only [wordOf] <;> exact ptr_count hk _
    have hmc : mutCounts D (cellsOf (w.setCell c.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩))
        ((H1 ++ (o.1, H.bytes bs) :: H2).map (·.2)) = mutCounts D (cellsOf w) g.handles := by
      rw [hhand]
      unfold mutCounts
      apply filterMap_congr_mem
      intro y _
      cases y <;> simp only [recordAt_shape ha]
    unfold arcsOk at harc ⊢
    obtain ⟨ha1, ha2⟩ := (Bool.and_eq_true _ _).mp harc
    refine (Bool.and_eq_true _ _).mpr ⟨?_, ?_⟩
    · rw [List.all_eq_true] at ha1 ⊢
      intro e he
      obtain ⟨j, y⟩ := e
      dsimp only at he
      cases y with
      | arc d =>
        have hme := hm _ he rfl
        have h0 := ha1 _ hme
        have hne := arc_ne_cnt hl0 hkc hme rfl
        have hcd : countAt (cellsOf (w.setCell c.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩)) d =
            countAt (cellsOf w) d := by
          rw [countAt_cellsOf, countAt_cellsOf]; exact (hraw.other d hne).symm
        dsimp only at h0 ⊢
        rw [hcd, hr2 d, hr1 d]
        exact h0
      | weak d =>
        have hme := hm _ he rfl
        have h0 := ha1 _ hme
        have hne := arc_ne_cnt hl0 hkc hme rfl
        have hcd : countAt (cellsOf (w.setCell c.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩)) d =
            countAt (cellsOf w) d := by
          rw [countAt_cellsOf, countAt_cellsOf]; exact (hraw.other d hne).symm
        dsimp only at h0 ⊢
        rw [hcd, hr2 d]
        exact h0
      | _ => rfl
    · have hlen1 : (cellsOf w).cells.length ≤
          (cellsOf (w.setCell c.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩)).cells.length :=
        Nat.le_of_eq (by exact List.length_set.symm)
      have hwo : ∀ y, wordOf (cellsOf (w.setCell c.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩)) y =
          wordOf (cellsOf w) y := fun y => by
        cases y <;> simp only [wordOf] <;> exact ptr_count hk _
      refine overApart_mono ha2 (fun e he => List.mem_of_mem_erase he)
        (fun e he => overStays_allocs ha2 ha hlen1 e (List.mem_of_mem_erase he)) hlen1
        fun y hy => .inl (heldClaims_of_sub (fun z _ => claimsH_shape ha hwo z)
          (fun z hz => by rw [← hhand]; exact hz) hy)
  · obtain ⟨hnd, hlt⟩ := hl.2.2
    exact ⟨hnd.sublist (List.erase_sublist.map _), fun e he => hlt e (List.mem_of_mem_erase he)⟩

end LiveBytes

/-! ## A claimed block is reached only by its holder -/

section Claimed

variable {v : World} {l : List H}

/-- `y` reaches holder `h0` of a block: it names the record or holds a share of it, or it
holds a `Bytes` with the share count. -/
def Reaches (v : World) (y : H) : Holder → Prop
  | .record r => recordId (wordOf v y) = some r ∨ ∃ b ∈ allBytes D v [y], ∃ tag val cnt o,
      b.kind = .owner tag val cnt ∧ D.owner tag val = some o ∧ recordId (some o.word) = some r
  | .share c => ∃ b ∈ allBytes D v [y], ∃ cnt, b.kind.count? = some cnt ∧ cnt.id = c
  | .descShare c => ∃ b ∈ allBytes D v [y], ∃ cnt, b.kind.count? = some cnt ∧ cnt.id = c
  | .descHandle _ => True

theorem claim_unique (hnd : ((claims D v l).map (·.2)).Nodup) {h0 h1 : Holder} {a : Nat}
    (h0m : (h0, a) ∈ claims D v l) (h1m : (h1, a) ∈ claims D v l) : h1 = h0 := by
  have he := nodup_map_inj hnd h1m h0m rfl
  simp only [Prod.mk.injEq] at he
  exact he.1

theorem owner_reach (hnd : ((claims D v l).map (·.2)).Nodup) {h0 : Holder} {a : Nat}
    (hcl : (h0, a) ∈ claims D v l) (hheap : ∃ xa, allocOf v a = some xa ∧ xa.heap = true)
    {y : H} (hy : y ∈ l) {b : Bytes} (hby : b ∈ allBytes D v [y]) {tag : Nat} {val : Val}
    {cnt : Atomic Usize} (hk : b.kind = .owner tag val cnt) {o : OwnerV}
    (ho : D.owner tag val = some o) (hr : repBufCore D v o.ptr o.len o.word = true)
    (hp : allocId o.ptr = some a) : Reaches v y h0 := by
  have hb : b ∈ allBytes D v l := allBytes_sub hy hby
  rcases core_view_in hr hp hheap with hd | ⟨r', refs, base, lay, hrec, hbase⟩
  · rw [← claim_unique hnd hcl (mem_claims_descShare hb hk ho hd hp)]
    exact ⟨b, hby, cnt, by rw [hk]; rfl, rfl⟩
  · have hs := mem_ownerShares hb hk ho
    have hmr := mem_records (List.mem_append_right _ (List.mem_map.mpr ⟨_, hs, rfl⟩)) hrec
    rw [← claim_unique hnd hcl (mem_claims_record hmr rfl hbase)]
    obtain ⟨⟨b0, s0, hw⟩, -, -⟩ := recordAt_spec hrec
    exact .inr ⟨b, hby, tag, val, cnt, o, hk, ho, by simp [hw, recordId]⟩

theorem bytes_reach (hnd : ((claims D v l).map (·.2)).Nodup) {h0 : Holder} {a : Nat}
    (hcl : (h0, a) ∈ claims D v l) (hheap : ∃ xa, allocOf v a = some xa ∧ xa.heap = true)
    (hreps : ∀ y ∈ l, repH D v y = true) {y : H} (hy : y ∈ l) {b : Bytes}
    (hby : b ∈ allBytes D v [y]) (hp : allocId b.ptr = some a) : Reaches v y h0 := by
  have hb : b ∈ allBytes D v l := allBytes_sub hy hby
  have hrb : repBytes D v b = true := repBytes_of_allBytes hreps hb
  rcases bytes_view_in hrb hp hheap with ⟨base, lay, cnt, hk, hbase⟩ |
      ⟨tag, val, cnt, o, hk, ho, hc, hpo⟩
  · rw [← claim_unique hnd hcl (mem_claims_share hb hk hbase)]
    exact ⟨b, hby, cnt, by rw [hk]; rfl, rfl⟩
  · exact owner_reach hnd hcl hheap hy hby hk ho hc hpo

/-- A view of a valid handle in a claimed heap block: the handle reaches the claim's holder. -/
theorem view_reach (hnd : ((claims D v l).map (·.2)).Nodup) {h0 : Holder} {a : Nat}
    (hcl : (h0, a) ∈ claims D v l) (hheap : ∃ xa, allocOf v a = some xa ∧ xa.heap = true)
    (hreps : ∀ y ∈ l, repH D v y = true) {y : H} (hy : y ∈ l)
    (hm : a ∈ viewAllocs D v y) : Reaches v y h0 := by
  obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hy
  unfold viewAllocs at hm
  rcases List.mem_append.mp hm with hm | hm
  · have hva : viewAlloc y = some a := by simpa using hm
    have hrepy := hreps y hy
    cases y with
    | buf p n c =>
      have hp : allocId p = some a := by
        cases p with
        | addr _ => simp [viewAlloc] at hva
        | into a' _ _ _ => simpa [viewAlloc, allocId] using hva
      unfold repH at hrepy
      dsimp only at hrepy
      obtain ⟨wy, hcw, hrb⟩ := any_some_of hrepy
      unfold repBuf at hrb
      rcases Bool.or_eq_true_iff.mp hrb with hcore | hext
      · rcases core_view_in hcore hp hheap with hd | ⟨r', refs, base, lay, hrec, hbase⟩
        · rw [← claim_unique hnd hcl (mem_claims_desc hj (by simpa [wordOf, hcw] using hd) hva)]
          trivial
        · have hmr :=
            mem_records (List.mem_append_left _ (List.mem_filterMap.mpr ⟨_, hy, hcw⟩)) hrec
          rw [← claim_unique hnd hcl (mem_claims_record hmr rfl hbase)]
          obtain ⟨⟨b0, s0, hw⟩, -, -⟩ := recordAt_spec hrec
          exact .inl (by simp [wordOf, hcw, hw, recordId])
      · cases hra : recordAt D v wy with
        | none => rw [hra] at hext; cases hext
        | some e =>
          obtain ⟨r', refs, st⟩ := e
          cases st with
          | native _ _ => rw [hra] at hext; cases hext
          | external bb =>
            rw [hra] at hext
            simp only [Bool.and_eq_true] at hext
            obtain ⟨⟨⟨⟨-, -⟩, hw⟩, -⟩, -⟩ := hext
            have hbb : bb ∈ allBytes D v [.buf p n c] :=
              mem_allBytes_inner (r := r') (refs := refs) (List.mem_singleton_self _)
                (by simp [wordOf, hcw, hra])
            exact bytes_reach hnd hcl hheap hreps hy hbb (within_alloc hw hp)
    | bufMut p n cap wy =>
      have hp : allocId p = some a := by
        cases p with
        | addr _ => simp [viewAlloc] at hva
        | into a' _ _ _ => simpa [viewAlloc, allocId] using hva
      unfold repH at hrepy
      dsimp only at hrepy
      by_cases hz : 0 < cap ∨ wy ≠ .addr 0
      · obtain ⟨-, hshape⟩ := repMut_shape hrepy hz hp
        rcases hshape with ⟨d, rfl, hd⟩ | ⟨rb, refs, base, lay, hrec, -, hbase⟩
        · rw [← claim_unique hnd hcl (mem_claims_desc hj (by simp [isDesc, wordOf, hd]) hva)]
          trivial
        · have hmr :=
            mem_records (List.mem_append_left _ (List.mem_filterMap.mpr ⟨_, hy, rfl⟩)) hrec
          rw [← claim_unique hnd hcl (mem_claims_record hmr rfl hbase)]
          obtain ⟨⟨b0, s0, hw⟩, -, -⟩ := recordAt_spec hrec
          exact .inl (by simp [wordOf, hw, recordId])
      · have hw0 : wy = .addr 0 := Classical.byContradiction fun h => hz (.inr h)
        subst hw0
        rcases p with ⟨_⟩ | ⟨a', b', s', o'⟩
        · cases hp
        · unfold repMut at hrepy; simp [noProv] at hrepy
    | bytes bb =>
      have hp : allocId bb.ptr = some a := by
        obtain ⟨ptr, len, kind⟩ := bb
        cases ptr with
        | addr _ => simp [viewAlloc] at hva
        | into a' _ _ _ => simpa [viewAlloc, allocId] using hva
      exact bytes_reach hnd hcl hheap hreps hy (mem_allBytes_named (List.mem_singleton_self _)) hp
    | token _ => simp [viewAlloc] at hva
    | own _ => simp [viewAlloc] at hva
    | arc _ => simp [viewAlloc] at hva
    | weak _ => simp [viewAlloc] at hva
  · obtain ⟨bb, hbb, hm⟩ := List.mem_flatMap.mp hm
    rcases List.mem_append.mp hm with hm | hm
    · exact bytes_reach hnd hcl hheap hreps hy hbb (by simpa using hm)
    · obtain ⟨ptr, len, kind⟩ := bb
      cases kind with
      | owner tag val cnt =>
        cases ho : D.owner tag val with
        | none => simp [ho] at hm
        | some o =>
          have hpo : allocId o.ptr = some a := by simpa [ho] using hm
          have hrbb := repBytes_of_allBytes hreps (allBytes_sub hy hbb)
          unfold repBytes at hrbb
          simp only [Bool.and_eq_true, ho] at hrbb
          obtain ⟨-, -, ⟨hc, -⟩, -⟩ := hrbb
          exact owner_reach hnd hcl hheap hy hbb rfl ho hc hpo
      | _ => simp at hm

/-- A heap block of bytes is no record cell and no count cell. -/
theorem block_ne_cells {a : Nat} (hblk : ∃ xa bl, allocOf v a = some xa ∧ xa.content = .bytes bl) :
    (∀ r rec, recordOf D v r = some rec → r ≠ a) ∧
      ∀ c : Atomic Usize, (countAt v c).isSome → c.id ≠ a := by
  obtain ⟨xa, bl, hxa, hca⟩ := hblk
  refine ⟨fun r rec hr he => ?_, fun c hc he => ?_⟩
  · obtain ⟨x, ty, val, hx, hxc⟩ := recordOf_typed hr
    rw [he, hxa] at hx
    cases hx
    rw [hca] at hxc
    cases hxc
  · subst he
    unfold countAt cellAs at hc
    unfold allocOf cellAs at hxa
    cases hs : v.cells[c.id]? with
    | none => rw [hs] at hxa; cases hxa
    | some slot =>
      rw [hs] at hxa hc
      simp only [Option.bind_some] at hxa hc
      obtain ⟨u, hu⟩ := Option.isSome_iff_exists.mp (by simpa using hc)
      rw [alloc_dec_none_of_usize hu] at hxa
      cases hxa

/-- A token whose footprint holds a claimed heap block of bytes reaches the claim's holder. -/
theorem token_reach (hinv : Rep.Inv D v l = true) {h0 : Holder} {a : Nat}
    (hcl : (h0, a) ∈ claims D v l)
    (hblk : ∃ xa bl, allocOf v a = some xa ∧ xa.heap = true ∧ xa.content = .bytes bl)
    {word : Ptr} (hy : H.token word ∈ l) (hm : a ∈ footH D v (.token word)) :
    Reaches v (.token word) h0 := by
  obtain ⟨hreps, -, -, -, hsep⟩ := inv_parts hinv
  obtain ⟨hnd, -⟩ := separate_parts hsep
  obtain ⟨xa, bl, hxa, hha, hca⟩ := hblk
  have hheap : ∃ xa, allocOf v a = some xa ∧ xa.heap = true := ⟨xa, hxa, hha⟩
  obtain ⟨notRec, notCnt⟩ := block_ne_cells (v := v) ⟨xa, bl, hxa, hca⟩
  have hrep := hreps _ hy
  unfold repH at hrep
  dsimp only at hrep
  cases hrec : recordAt D v word with
  | none => rw [hrec] at hrep; cases hrep
  | some e =>
    obtain ⟨r, rec⟩ := e
    rw [hrec] at hrep
    dsimp only at hrep
    obtain ⟨hcnt, hst⟩ := (Bool.and_eq_true _ _).mp hrep
    obtain ⟨⟨b0, s0, hw⟩, hro, -⟩ := recordAt_spec hrec
    have hwl : word ∈ l.filterMap (wordOf v) ++ (ownerShares D v l).map (·.2) :=
      List.mem_append_left _ (List.mem_filterMap.mpr ⟨_, hy, rfl⟩)
    have hmr := mem_records hwl hrec
    unfold footH at hm
    rw [hw] at hm
    simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
      List.append_nil] at hm
    unfold recordFoot recordCells at hm
    rw [hro] at hm
    obtain ⟨refs, st⟩ := rec
    rcases List.mem_append.mp hm with hm | hm
    · rcases List.mem_cons.mp hm with he | hm
      · exact absurd he.symm (notRec r _ hro)
      rcases List.mem_cons.mp hm with he | hm
      · exact absurd he.symm (notCnt refs (by obtain ⟨k, hk, -⟩ := any_some_of hcnt; simp [hk]))
      cases st with
      | native base lay =>
        have ha : allocId base = some a := by
          dsimp only at hm
          cases hb : allocId base with
          | none => rw [hb] at hm; cases hm
          | some a' => rw [hb] at hm; simp at hm; rw [hm]
        rw [← claim_unique hnd hcl (mem_claims_record hmr rfl ha)]
        exact .inl (by simp [wordOf, hw, recordId])
      | external _ => cases hm
    · cases st with
      | native _ _ => cases hm
      | external b =>
        have hby : b ∈ allBytes D v [.token word] :=
          mem_allBytes_inner (r := r) (refs := refs) (List.mem_singleton_self _)
            (by simp [wordOf, hrec])
        have hb : b ∈ allBytes D v l := allBytes_sub hy hby
        have hrb : repBytes D v b = true := repBytes_of_allBytes hreps hb
        obtain ⟨ptr, len, kind⟩ := b
        unfold bytesCells at hm
        rcases List.mem_append.mp hm with hm | hm
        · exact bytes_reach hnd hcl hheap hreps hy hby (by simpa using hm)
        · cases kind with
          | static => cases hm
          | heap base lay c =>
            rcases List.mem_cons.mp hm with he | hm
            · have hc := ((Bool.and_eq_true _ _).mp ((Bool.and_eq_true _ _).mp
                (show repBytes D v ⟨ptr, len, .heap base lay c⟩ = true from hrb)).2).1
              exact absurd he.symm (notCnt c (by obtain ⟨k, hk, -⟩ := any_some_of hc; simp [hk]))
            · have ha : allocId base = some a := by
                cases hb' : allocId base with
                | none => rw [hb'] at hm; cases hm
                | some a' => rw [hb'] at hm; simp at hm; rw [hm]
              rw [← claim_unique hnd hcl (mem_claims_share hb rfl ha)]
              exact ⟨_, hby, c, rfl, rfl⟩
          | owner tag val c =>
            unfold repBytes at hrb
            simp only [Bool.and_eq_true] at hrb
            obtain ⟨-, hc, hrb⟩ := hrb
            rcases List.mem_cons.mp hm with he | hm
            · exact absurd he.symm (notCnt c (by obtain ⟨k, hk, -⟩ := any_some_of hc; simp [hk]))
            · cases ho : D.owner tag val with
              | none => rw [ho] at hm; cases hm
              | some o =>
                rw [ho] at hm hrb
                simp only [Bool.and_eq_true] at hrb
                obtain ⟨⟨hcore, -⟩, -⟩ := hrb
                rcases List.mem_append.mp hm with hm | hm
                · exact owner_reach hnd hcl hheap hy hby rfl ho hcore (by simpa using hm)
                · obtain ⟨r', hr', hm⟩ := List.mem_flatMap.mp hm
                  have hid : recordId (some o.word) = some r' := by simpa using hr'
                  obtain ⟨refs', base', lay', hro'⟩ := repBufCore_recordAt hcore hid
                  obtain ⟨-, hrof, -⟩ := recordAt_spec hro'
                  unfold recordCells at hm
                  rw [hrof] at hm
                  have hs := mem_ownerShares hb rfl ho
                  have hmr' := mem_records (List.mem_append_right _
                    (List.mem_map.mpr ⟨_, hs, rfl⟩)) hro'
                  rcases List.mem_cons.mp hm with he | hm
                  · exact absurd he.symm (notRec r' _ hrof)
                  rcases List.mem_cons.mp hm with he | hm
                  · have hcore' := hcore
                    unfold repBufCore at hcore'
                    obtain ⟨-, hcore'⟩ := (Bool.and_eq_true _ _).mp hcore'
                    obtain ⟨⟨b1, s1, hw1⟩, -, -⟩ := recordAt_spec hro'
                    rw [hw1] at hcore'
                    dsimp only at hcore'
                    rw [← hw1, hro'] at hcore'
                    obtain ⟨hcc, -⟩ := (Bool.and_eq_true _ _).mp hcore'
                    exact absurd he.symm
                      (notCnt refs' (by obtain ⟨k, hk, -⟩ := any_some_of hcc; simp [hk]))
                  · have ha : allocId base' = some a := by
                      dsimp only at hm
                      cases hb' : allocId base' with
                      | none => rw [hb'] at hm; cases hm
                      | some a' => rw [hb'] at hm; simp at hm; rw [hm]
                    rw [← claim_unique hnd hcl (mem_claims_record hmr' rfl ha)]
                    exact .inr ⟨_, hby, tag, val, c, o, rfl, ho, hid⟩

end Claimed

end Commonware.LawProof
