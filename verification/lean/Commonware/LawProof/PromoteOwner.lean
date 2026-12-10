import Commonware.LawProof.Grow

/-!
# A new `IoBuf` over the owner word of a member

`Clone for IoBuf` and `IoBuf::slice` end with `OwnerCell::new(word)`: a new owner cell at the end
of the world that holds the word of the handle they share, and a new handle over that cell. When
the word names a record, the reference was taken first, by a count step or a promotion, and is
held as a token. The new handle takes the token's place. It names the same record, so every list
that counts or separates reads the same, and its owner cell is new, so no list of `Separate`
names it. An empty word holds no reference, and the new handle needs no token.

```text
 before   handles ..., buf p n c, ..., token word      cell c holds word
 after    handles ..., buf p n c, ..., buf p' n' N     cell N, new, holds word
```

The view `p'..p'+n'` of the new handle lies in the allocation of `p..p+n`: the whole view for a
clone, a part of it for a slice.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

section NewOwner

variable {D' : Decoders} {u : World} {l : List H}

/-- An `IoBuf` whose word is no descriptor owns no block alone. -/
theorem soleAlloc_buf {q : Ptr} {m : Nat} {cc : Atomic Ptr}
    (h : isDesc (wordOf u (.buf q m cc)) = false) : soleAlloc u (.buf q m cc) = none := by
  cases q with
  | addr d => simp [soleAlloc]
  | into a b s o =>
    unfold soleAlloc
    cases hw : wordOf u (.buf (.into a b s o) m cc) with
    | none => rfl
    | some word =>
      cases word with
      | addr d =>
        rw [hw] at h
        have hd : d % 2 ≠ 1 := fun e => by simp [isDesc, e] at h
        simp
        omega
      | into _ _ _ _ => rfl

/-- A handle with the word of a member reaches the views that member reaches, when its own view
lies in the member's allocation. -/
theorem viewAllocs_sameWord {x z : H} (hz : wordOf u z = wordOf u x) (hxb : ∀ b, x ≠ .bytes b)
    (hzb : ∀ b, z ≠ .bytes b) (hv : viewAlloc z = viewAlloc x) :
    viewAllocs D' u z = viewAllocs D' u x := by
  have e1 : innerBytes D' u [z] = innerBytes D' u [x] := by
    unfold innerBytes
    simp only [List.filterMap_cons, List.filterMap_nil, hz]
  have e : allBytes D' u [z] = allBytes D' u [x] := by
    unfold allBytes
    rw [e1]
    cases x with
    | bytes b => exact absurd rfl (hxb b)
    | _ =>
      cases z with
      | bytes b => exact absurd rfl (hzb b)
      | _ => rfl
  unfold viewAllocs
  rw [e, hv]

/-- The tokens of a list with one more handle that has the word of a member. -/
theorem tokens_sameWord {x z : H} (hx : x ∈ l) (hz : wordOf u z = wordOf u x)
    (hzb : ∀ b, z ≠ .bytes b) (r0 : Nat) :
    tokens D' u (l ++ [z]) r0 =
      tokens D' u l r0 + (if recordId (wordOf u z) = some r0 then 1 else 0) := by
  unfold tokens
  rw [ownerShares_dup hx hz hzb, List.filter_append, List.length_append]
  by_cases he : recordId (wordOf u z) = some r0
  · simp [he]
    omega
  · simp [he]

/-- `countsOk` reads a handle only through its word: two handles with one word count alike. -/
theorem countsOk_sameWord {x z z' : H} (hx : x ∈ l) (hz : wordOf u z = wordOf u x)
    (hz' : wordOf u z' = wordOf u x) (hzb : ∀ b, z ≠ .bytes b) (hzb' : ∀ b, z' ≠ .bytes b) :
    countsOk D' u (l ++ [z]) = countsOk D' u (l ++ [z']) := by
  have ht : tokens D' u (l ++ [z]) = tokens D' u (l ++ [z']) := funext fun r0 => by
    rw [tokens_sameWord hx hz hzb, tokens_sameWord hx hz' hzb', hz, hz']
  unfold countsOk
  rw [ownerShares_dup hx hz hzb, ownerShares_dup hx hz' hzb', ht, List.filterMap_append,
    List.filterMap_append]
  simp only [List.filterMap_cons, List.filterMap_nil, hz, hz']

/-- `disjoint` holds on a prefix. -/
theorem disjoint_prefix {l' : List H} (h : disjoint D' u (l ++ l') = true) :
    disjoint D' u l = true := by
  apply disjoint_of_pairs
  intro i j hi hj ei ej hij a ha
  have li := (List.getElem?_eq_some_iff.mp ei).1
  have lj := (List.getElem?_eq_some_iff.mp ej).1
  exact disjoint_pair h (by rw [List.getElem?_append_left li]; exact ei)
    (by rw [List.getElem?_append_left lj]; exact ej) hij ha

/-- A handle with the word of a member `x` that is no descriptor holder, whose view lies in the
allocation of `x`, keeps `disjoint`. -/
theorem disjoint_sameWord {q : Ptr} {m : Nat} {cc : Atomic Ptr} {x : H}
    (hd : disjoint D' u l = true) (hx : x ∈ l) (hz : wordOf u (.buf q m cc) = wordOf u x)
    (hxb : ∀ b, x ≠ .bytes b) (hv : viewAlloc (.buf q m cc) = viewAlloc x)
    (hxs : soleAlloc u x = none) (hzd : isDesc (wordOf u (.buf q m cc)) = false) :
    disjoint D' u (l ++ [.buf q m cc]) = true := by
  refine disjoint_append hd (soleAlloc_buf hzd) fun i hi a ei ha => ?_
  rw [viewAllocs_sameWord hz hxb (fun _ e => nomatch e) hv]
  obtain ⟨j, hj⟩ := List.getElem?_of_mem hx
  by_cases hij : i = j
  · subst hij
    rw [ei] at hj
    cases hj
    rw [hxs] at ha
    cases ha
  · exact disjoint_pair hd ei hj hij ha

/-- `Separate` with one more `IoBuf` that has the word of a member `x`, no descriptor, a view in
the allocation of `x`, and an owner cell that no list of `Separate` names. -/
theorem separate_sameWord {q : Ptr} {m N : Nat} {x : H} (hs : Separate D' u l = true)
    (hx : x ∈ l) (hz : wordOf u (.buf q m ⟨N⟩) = wordOf u x)
    (hzd : isDesc (wordOf u (.buf q m ⟨N⟩)) = false) (hv : viewAlloc (.buf q m ⟨N⟩) = viewAlloc x)
    (hO : N ∉ ownerCells l) (hC : N ∉ (countCells D' u l).map (·.1)) (hA : N ∉ arcCells l)
    (hB : N ∉ (claims D' u l).map (·.2)) (hV : N ∉ l.filterMap viewAlloc)
    (hR : N ∉ (records D' u l).map (·.1)) (hW : H.own N ∉ l) :
    Separate D' u (l ++ [.buf q m ⟨N⟩]) = true := by
  have hzb : ∀ b, H.buf q m ⟨N⟩ ≠ .bytes b := fun _ e => nomatch e
  have hcl := claims_dup (D' := D') hx hz hzb hzd
  have hcc := countCells_dup (D' := D') hx hz hzb
  have hre := records_dup (D' := D') hx hz hzb
  have hoc : ownerCells (l ++ [.buf q m ⟨N⟩]) = ownerCells l ++ [N] := by
    unfold ownerCells; simp [List.filterMap_append]
  have hac : arcCells (l ++ [.buf q m ⟨N⟩]) = arcCells l := by
    unfold arcCells; simp [List.filterMap_append, arcCell]
  have hvs : ∀ a ∈ (l ++ [H.buf q m ⟨N⟩]).filterMap viewAlloc, a ∈ l.filterMap viewAlloc := by
    intro a ha
    rw [List.filterMap_append, List.mem_append] at ha
    rcases ha with ha | ha
    · exact ha
    · obtain ⟨y, hy, hya⟩ := List.mem_filterMap.mp ha
      rw [List.mem_singleton] at hy
      subst hy
      exact List.mem_filterMap.mpr ⟨x, hx, hv ▸ hya⟩
  have hall : ∀ z, z ∈ (claims D' u l).map (·.2) ++ (l ++ [H.buf q m ⟨N⟩]).filterMap viewAlloc ++
      (records D' u l).map (·.1) →
      z ∈ (claims D' u l).map (·.2) ++ l.filterMap viewAlloc ++ (records D' u l).map (·.1) := by
    intro z hm
    simp only [List.mem_append] at hm ⊢
    rcases hm with (hm | hm) | hm
    · exact .inl (.inl hm)
    · exact .inl (.inr (hvs z hm))
    · exact .inr hm
  unfold Separate at hs ⊢
  simp only [hcl, hcc, hre, hoc, hac]
  simp only [List.filterMap_append, List.filterMap_cons, List.filterMap_nil, List.append_nil]
  simp only [Bool.and_eq_true, List.all_eq_true, bne_iff_ne, ne_eq, Bool.or_eq_true, beq_iff_eq,
    Bool.not_eq_true'] at hs ⊢
  obtain ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩ := hs
  have hnC : N ∉ dedup ((countCells D' u l).map (·.1)) := fun h => hC (mem_dedup.mp h)
  have hnA : N ∉ dedup (arcCells l) := fun h => hA (mem_dedup.mp h)
  have hnot : N ∉ ownerCells l ++ dedup ((countCells D' u l).map (·.1)) ++
      dedup (arcCells l) := by
    simp only [List.mem_append, not_or]; exact ⟨⟨hO, hnC⟩, hnA⟩
  have hnAl : N ∉ (claims D' u l).map (·.2) ++ l.filterMap viewAlloc ++
      (records D' u l).map (·.1) := by
    simp only [List.mem_append, not_or]; exact ⟨⟨hB, hV⟩, hR⟩
  refine ⟨⟨⟨⟨⟨h1, h2⟩, ?_⟩, ?_⟩, h5⟩, ?_⟩
  · apply allDistinct_of_nodup
    have hn3 := allDistinct_nodup h3
    have hperm : (ownerCells l ++ [N] ++ dedup ((countCells D' u l).map (·.1)) ++
        dedup (arcCells l)).Perm (N :: (ownerCells l ++
          dedup ((countCells D' u l).map (·.1)) ++ dedup (arcCells l))) := by
      simp only [List.append_assoc, List.singleton_append]
      exact List.perm_middle
    rw [hperm.nodup_iff, List.nodup_cons]
    exact ⟨hnot, hn3⟩
  · intro z hz
    rw [← Bool.not_eq_true, List.contains_iff_mem]
    intro hm
    have hm' := hall z (by
      simpa only [List.filterMap_append, List.filterMap_cons, List.filterMap_nil,
        List.append_nil] using hm)
    simp only [List.mem_append, List.mem_singleton] at hz
    rcases hz with ((hz | rfl) | hz) | hz
    · have h0 := h4 z (by simp only [List.mem_append]; exact .inl (.inl hz))
      rw [← Bool.not_eq_true, List.contains_iff_mem] at h0
      exact h0 hm'
    · exact hnAl hm'
    · have h0 := h4 z (by simp only [List.mem_append]; exact .inl (.inr hz))
      rw [← Bool.not_eq_true, List.contains_iff_mem] at h0
      exact h0 hm'
    · have h0 := h4 z (by simp only [List.mem_append]; exact .inr hz)
      rw [← Bool.not_eq_true, List.contains_iff_mem] at h0
      exact h0 hm'
  · intro z hzo
    have h6z := h6 z hzo
    have hzc : z ≠ N := by
      intro e
      obtain ⟨y, hy, hyz⟩ := List.mem_filterMap.mp hzo
      cases y with
      | own c' => simp only [Option.some.injEq] at hyz; rw [hyz, e] at hy; exact hW hy
      | _ => simp at hyz
    rw [← Bool.not_eq_true, List.contains_iff_mem] at h6z ⊢
    intro hm
    apply h6z
    simp only [List.mem_append, List.mem_singleton] at hm ⊢
    rcases hm with ((hm | (((hm | hm) | hm) | hm)) | hm)
    · exact .inl (.inl hm)
    · exact .inl (.inr (.inl (.inl hm)))
    · exact absurd hm hzc
    · exact .inl (.inr (.inl (.inr hm)))
    · exact .inl (.inr (.inr hm))
    · have := hall z (by
        simpa only [List.mem_append, List.filterMap_append, List.filterMap_cons,
          List.filterMap_nil, List.append_nil] using hm)
      simp only [List.mem_append] at this
      rcases this with (h | h) | h
      · exact .inr (.inl (.inl h))
      · exact .inr (.inl (.inr h))
      · exact .inr (.inr h)

/-- No list of `Separate` over `l` names the next cell, when a list `L` that holds the members of
`l` and has the same blocks, counts and records satisfies `Inv`. -/
theorem fresh_lists {L : List H} (hinv : Inv D' u L = true) (hsub : ∀ y ∈ l, y ∈ L)
    (hcc : countCells D' u l = countCells D' u L) (hcl : claims D' u l = claims D' u L)
    (hre : records D' u l = records D' u L) :
    u.cells.length ∉ ownerCells l ∧ u.cells.length ∉ (countCells D' u l).map (·.1) ∧
      u.cells.length ∉ (claims D' u l).map (·.2) ∧ u.cells.length ∉ l.filterMap viewAlloc ∧
      u.cells.length ∉ (records D' u l).map (·.1) ∧ H.own u.cells.length ∉ l := by
  refine ⟨fun hm => ?_, fun hm => ?_, fun hm => ?_, fun hm => ?_, fun hm => ?_, fun hm => ?_⟩
  · unfold ownerCells at hm
    obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hm
    have := ownerCells_lt hinv (List.mem_filterMap.mpr ⟨y, hsub y hy, hyc⟩)
    omega
  · rw [hcc] at hm; have := countCells_lt hinv hm; omega
  · rw [hcl] at hm; have := claims_lt hinv hm; omega
  · obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hm
    have := viewAllocs_lt hinv (List.mem_filterMap.mpr ⟨y, hsub y hy, hyc⟩)
    omega
  · rw [hre] at hm; have := recordIds_lt hm; omega
  · have := owned_lt hinv (hsub _ hm); omega

/-- `Inv` with one more `IoBuf` that has the word of a member `x`, no descriptor, a view in the
allocation of `x` and an owner cell that no list of `Separate` names, given the counts over the
longer list. -/
theorem inv_sameWord {x : H} {q : Ptr} {m N : Nat} (hreps : ∀ y ∈ l, repH D' u y = true)
    (hco : countsOk D' u (l ++ [.buf q m ⟨N⟩]) = true) (hsh : sharesOk D' u l = true)
    (hdis : disjoint D' u l = true) (hsep : Separate D' u l = true) (hx : x ∈ l)
    (hxb : ∀ b, x ≠ .bytes b) (hz : wordOf u (.buf q m ⟨N⟩) = wordOf u x)
    (hzd : isDesc (wordOf u (.buf q m ⟨N⟩)) = false) (hv : viewAlloc (.buf q m ⟨N⟩) = viewAlloc x)
    (hxs : soleAlloc u x = none) (hrz : repH D' u (.buf q m ⟨N⟩) = true)
    (hO : N ∉ ownerCells l) (hC : N ∉ (countCells D' u l).map (·.1)) (hA : N ∉ arcCells l)
    (hB : N ∉ (claims D' u l).map (·.2)) (hV : N ∉ l.filterMap viewAlloc)
    (hR : N ∉ (records D' u l).map (·.1)) (hW : H.own N ∉ l) :
    Inv D' u (l ++ [.buf q m ⟨N⟩]) = true := by
  have hzb : ∀ b, H.buf q m ⟨N⟩ ≠ .bytes b := fun _ e => nomatch e
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  refine ⟨⟨⟨⟨fun y hy => ?_, hco⟩, ?_⟩, ?_⟩, ?_⟩
  · rcases List.mem_append.mp hy with hy | hy
    · exact hreps y hy
    · rw [List.mem_singleton] at hy; subst hy; exact hrz
  · unfold sharesOk at hsh ⊢
    rw [allBytes_dup hx hz hzb]
    exact hsh
  · exact disjoint_sameWord hdis hx hz hxb hv hxs hzd
  · exact separate_sameWord hsep hx hz hzd hv hO hC hA hB hV hR hW

theorem viewAlloc_buf (q : Ptr) (m : Nat) (cc : Atomic Ptr) : viewAlloc (.buf q m cc) = allocId q := by
  cases q <;> rfl

/-- The new handle of the next cell, whose `Rep` is the view check of the word it holds. -/
theorem repH_next {u' : World} {q : Ptr} {m : Nat} {word : Ptr} (hg : Grows u u')
    (hcell : cellAs (T := Ptr) u' u.cells.length = some word) (hrep : repBuf D' u q m word = true) :
    repH D' u' (.buf q m ⟨u.cells.length⟩) = true := by
  show (cellAs (T := Ptr) u' u.cells.length).any (repBuf D' u' q m) = true
  rw [hcell, Option.any_some, repBuf_reads hg.alloc (fun c => by rw [hg.count])
    (fun c => by rw [hg.count])]
  exact hrep

/-- (N) A new `IoBuf` takes the place of a token. Its owner cell is the next cell and holds the
token's word, which a member holds, and its view lies in that member's allocation. -/
theorem inv_new_owner {u' : World} {p q : Ptr} {n m : Nat} {c : Atomic Ptr} {word : Ptr}
    (hg : Grows u u') (hinv : Inv D' u (l ++ [.token word]) = true) (hx : H.buf p n c ∈ l)
    (hxw : wordOf u (.buf p n c) = some word) (hd : isDesc (some word) = false)
    (hcell : cellAs (T := Ptr) u' u.cells.length = some word)
    (hrep : repBuf D' u q m word = true) (hq : allocId q = allocId p)
    (harc : ∀ c ∈ arcCells l, c < u.cells.length) :
    Inv D' u' (l ++ [.buf q m ⟨u.cells.length⟩]) = true := by
  obtain ⟨hreps0, -, -, -, -⟩ := inv_parts hinv
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts (hg.inv hinv)
  have hw : ∀ y ∈ l, wordOf u' y = wordOf u y := fun y hy =>
    hg.wordOf (fun _ _ _ he => ownerCell_lt (hreps0 y (List.mem_append_left _ hy)) he)
  have hwx' : wordOf u' (.buf p n c) = some word := by rw [hw _ hx]; exact hxw
  have hz : wordOf u' (.buf q m ⟨u.cells.length⟩) = wordOf u' (.buf p n c) := by
    rw [hwx']; exact hcell
  have htk : wordOf u' (.token word) = wordOf u' (.buf p n c) := by rw [hwx']; rfl
  have htk0 : wordOf u (.token word) = wordOf u (.buf p n c) := by rw [hxw]; rfl
  have htb : ∀ b, H.token word ≠ .bytes b := fun _ e => nomatch e
  have hzb : ∀ b, H.buf q m ⟨u.cells.length⟩ ≠ .bytes b := fun _ e => nomatch e
  have hxb : ∀ b, H.buf p n c ≠ .bytes b := fun _ e => nomatch e
  obtain ⟨hO, hC, hB, hV, hR, hW⟩ := fresh_lists (D' := D') (l := l) hinv
    (fun y hy => List.mem_append_left _ hy) (countCells_dup hx htk0 htb).symm
    (claims_dup hx htk0 htb (by rw [htk0, hxw]; exact hd)).symm (records_dup hx htk0 htb).symm
  refine inv_sameWord (fun y hy => hreps y (List.mem_append_left _ hy)) ?_ ?_
    (disjoint_prefix hdis) ?_ hx hxb hz (by rw [hz, hwx']; exact hd)
    (by rw [viewAlloc_buf, viewAlloc_buf, hq]) (soleAlloc_buf (by rw [hwx']; exact hd))
    (repH_next hg hcell hrep) hO ?_ (fun h => by have := harc _ h; omega) ?_ hV ?_ hW
  · rw [countsOk_sameWord hx hz htk hzb htb]; exact hco
  · unfold sharesOk at hsh ⊢
    rw [allBytes_dup hx htk htb] at hsh
    exact hsh
  · rw [← separate_token hx hwx' hd]; exact hsep
  · rw [countCells_shape hg.alloc hw]; exact hC
  · rw [claims_shape hg.alloc hw]; exact hB
  · rw [records_shape hg.alloc hw]; exact hR

/-- (N) A new `IoBuf` with the empty word of a member. Its owner cell is the next cell and holds
the empty word, and its view lies in that member's allocation. -/
theorem inv_new_null {u' : World} {p q : Ptr} {n m : Nat} {c : Atomic Ptr}
    (hg : Grows u u') (hinv : Inv D' u l = true) (hx : H.buf p n c ∈ l)
    (hxw : wordOf u (.buf p n c) = some (.addr 0))
    (hcell : cellAs (T := Ptr) u' u.cells.length = some (.addr 0))
    (hrep : repBuf D' u q m (.addr 0) = true) (hq : allocId q = allocId p)
    (harc : ∀ c ∈ arcCells l, c < u.cells.length) :
    Inv D' u' (l ++ [.buf q m ⟨u.cells.length⟩]) = true := by
  obtain ⟨hreps0, -, -, -, -⟩ := inv_parts hinv
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts (hg.inv hinv)
  have hw : ∀ y ∈ l, wordOf u' y = wordOf u y := fun y hy =>
    hg.wordOf (fun _ _ _ he => ownerCell_lt (hreps0 y hy) he)
  have hwx' : wordOf u' (.buf p n c) = some (.addr 0) := by rw [hw _ hx]; exact hxw
  have hz : wordOf u' (.buf q m ⟨u.cells.length⟩) = wordOf u' (.buf p n c) := by
    rw [hwx']; exact hcell
  have hzb : ∀ b, H.buf q m ⟨u.cells.length⟩ ≠ .bytes b := fun _ e => nomatch e
  have hxb : ∀ b, H.buf p n c ≠ .bytes b := fun _ e => nomatch e
  obtain ⟨hO, hC, hB, hV, hR, hW⟩ := fresh_lists (D' := D') (l := l) hinv (fun y hy => hy) rfl
    rfl rfl
  refine inv_sameWord hreps ?_ hsh hdis hsep hx hxb hz (by rw [hz, hwx']; rfl)
    (by rw [viewAlloc_buf, viewAlloc_buf, hq]) (soleAlloc_buf (by rw [hwx']; rfl))
    (repH_next hg hcell hrep) hO ?_ (fun h => by have := harc _ h; omega) ?_ hV ?_ hW
  · have ht : tokens D' u' (l ++ [.buf q m ⟨u.cells.length⟩]) = tokens D' u' l := funext fun r0 => by
      rw [tokens_sameWord hx hz hzb, hz, hwx']
      simp [recordId]
    unfold countsOk at hco ⊢
    rw [ownerShares_dup hx hz hzb, ht, List.filterMap_append]
    simp only [List.all_eq_true] at hco ⊢
    intro word hm
    simp only [List.mem_append, List.filterMap_cons, List.filterMap_nil, hz, hwx',
      List.mem_singleton] at hm
    rcases hm with (hm | rfl) | hm
    · exact hco word (List.mem_append_left _ hm)
    · rfl
    · exact hco word (List.mem_append_right _ hm)
  · rw [countCells_shape hg.alloc hw]; exact hC
  · rw [claims_shape hg.alloc hw]; exact hB
  · rw [records_shape hg.alloc hw]; exact hR

end NewOwner

/-! ## The counting layer -/

/-- An `IoBuf` over an owner cell that holds the word of another `IoBuf`, with a view in the same
allocation, claims its owner cell and claims of that other `IoBuf`. -/
theorem claimsH_buf_same {v : World} {p q : Ptr} {n m : Nat} {c c' : Atomic Ptr}
    (hw : wordOf v (.buf q m c') = wordOf v (.buf p n c)) (hq : allocId q = allocId p) :
    ∀ y ∈ claimsH D v (.buf q m c'), y = (c'.id, .own) ∨ y ∈ claimsH D v (.buf p n c) := by
  intro y hy
  simp only [wordOf] at hw
  simp only [claimsH] at hy ⊢
  rw [hw, hq] at hy
  rcases List.mem_cons.mp hy with hy | hy
  · exact .inl hy
  · exact .inr (List.mem_cons_of_mem _ hy)

/-- A new owner cell at the end is claimed by no reference past the limit. -/
theorem newCell_free {w : World} {g : Ghost} (harc : arcsOk D (cellsOf w) g = true) {lk : LockState}
    {word : Ptr} {held : List (Nat × H)} :
    OverFree D (cellsOf (w.addCell ⟨Cell.enc word, lk⟩)) ⟨held, g.over⟩ w.cells.length := by
  have hc : Grows (cellsOf w) (cellsOf (w.addCell ⟨Cell.enc word, lk⟩)) := grows_addCell w word lk
  exact overFree_ext (g := g) ((Bool.and_eq_true _ _).mp harc).2 rfl (fun c _ => hc.alloc c)
    (by rw [hc.length]; omega) (Nat.le_refl _)

theorem lessOf_cellAs {w : World} {g : Ghost} (a : Nat) :
    cellAs (T := Ptr) (lessOf w g) a = cellAs (T := Ptr) w a :=
  cellAs_ptr_cellsLess D w g.over a

/-- (N) The counting layer after `OwnerCell::new(word)`: the token that task `i` holds becomes a new
`IoBuf` over the next cell, which holds the word. A held member holds the word, and the new view
lies in that member's allocation wherever the member's view is valid. -/
theorem live_new_owner {w : World} {g g' : Ghost} {held : List (Nat × H)} {i : Nat}
    {p q : Ptr} {n m : Nat} {c : Atomic Ptr} {word : Ptr} {lk : LockState}
    (hl : Live D (w, g)) (hg : g.held = held ++ [(i, .token word)])
    (hg' : g'.held = held ++ [(i, .buf q m ⟨w.cells.length⟩)]) (ho : g'.over = g.over)
    (hx : H.buf p n c ∈ held.map (·.2)) (hxw : cellAs (T := Ptr) w c.id = some word)
    (hd : isDesc (some word) = false)
    (hrep : ∀ v, repBuf D v p n word = true → repBuf D v q m word = true)
    (hq : allocId q = allocId p) :
    Live D (w.addCell ⟨Cell.enc word, lk⟩, g') := by
  have h := grows_addCell w word lk
  obtain ⟨-, harc', -⟩ := live_grow h hl
  obtain ⟨hinv, harc, hok⟩ := hl
  change Rep.Inv D (cellsLess D (cellsOf w) g.over) g.handles = true at hinv
  change arcsOk D (cellsOf w) g = true at harc
  change arcsOk D (cellsOf (w.addCell ⟨Cell.enc word, lk⟩)) g = true at harc'
  have hc : Grows (cellsOf w) (cellsOf (w.addCell ⟨Cell.enc word, lk⟩)) := h
  have hv := hc.cellsLess (D' := D) g.over
  have hlen : (cellsLess D (cellsOf w) g.over).cells.length = w.cells.length := lessOf_length w g
  have hh1 : g.handles = held.map (·.2) ++ [.token word] := by
    simp [Ghost.handles, hg]
  have hh2 : g'.handles = held.map (·.2) ++ [.buf q m ⟨w.cells.length⟩] := by
    simp [Ghost.handles, hg']
  rw [hh1] at hinv
  have hxw' : wordOf (cellsLess D (cellsOf w) g.over) (.buf p n c) = some word := by
    show cellAs (T := Ptr) (cellsLess D (cellsOf w) g.over) c.id = some word
    rw [cellAs_ptr_cellsLess]; exact hxw
  have hrx : repBuf D (cellsLess D (cellsOf w) g.over) p n word = true := by
    have := (inv_parts hinv).1 _ (List.mem_append_left _ hx)
    simp only [repH] at this
    change (cellAs (T := Ptr) (cellsLess D (cellsOf w) g.over) c.id).any _ = true at this
    rw [cellAs_ptr_cellsLess, hxw, Option.any_some] at this
    exact this
  have hcell : cellAs (T := Ptr) (cellsLess D (cellsOf (w.addCell ⟨Cell.enc word, lk⟩)) g.over)
      (cellsLess D (cellsOf w) g.over).cells.length = some word := by
    rw [cellAs_ptr_cellsLess, hlen]; exact cellAs_addCell w word lk
  have harcs : ∀ c ∈ arcCells (held.map (·.2)),
      c < (cellsLess D (cellsOf w) g.over).cells.length := by
    intro c hm
    rw [hlen]
    have hm' : c ∈ arcCells g.handles := by
      rw [hh1]
      unfold arcCells at hm ⊢
      rw [List.filterMap_append]
      exact List.mem_append_left _ hm
    exact arcCells_lt (u := cellsOf w) harc hm'
  refine ⟨?_, ?_, ?_⟩
  · show Rep.Inv D (cellsLess D (cellsOf (w.addCell ⟨Cell.enc word, lk⟩)) g'.over)
      g'.handles = true
    rw [hh2, ho]
    have := inv_new_owner hv hinv hx hxw' hd hcell (hrep _ hrx) hq harcs
    rwa [hlen] at this
  · show arcsOk D (cellsOf (w.addCell ⟨Cell.enc word, lk⟩)) g' = true
    have hxw2 : wordOf (cellsOf (w.addCell ⟨Cell.enc word, lk⟩)) (.buf p n c) = some word := by
      show cellAs (T := Ptr) (cellsOf (w.addCell ⟨Cell.enc word, lk⟩)) c.id = some word
      rw [hc.ptr_lt (cellAs_lt hxw)]; exact hxw
    have hz : wordOf (cellsOf (w.addCell ⟨Cell.enc word, lk⟩)) (.buf q m ⟨w.cells.length⟩) =
        wordOf (cellsOf (w.addCell ⟨Cell.enc word, lk⟩)) (.buf p n c) := by
      rw [hxw2]; exact cellAs_addCell w word lk
    have ht : wordOf (cellsOf (w.addCell ⟨Cell.enc word, lk⟩)) (.token word) =
        wordOf (cellsOf (w.addCell ⟨Cell.enc word, lk⟩)) (.buf p n c) := by rw [hxw2]; rfl
    have eg : g = ⟨held ++ [(i, .token word)], g.over⟩ := by
      rcases g with ⟨gh, go⟩
      dsimp only at hg ⊢
      rw [hg]
    have eg' : g' = ⟨held ++ [(i, .buf q m ⟨w.cells.length⟩)], g.over⟩ := by
      rcases g' with ⟨gh, go⟩
      dsimp only at hg' ho ⊢
      rw [hg', ho]
    rw [eg] at harc'
    rw [eg']
    refine arcsOk_add rfl (arcsOk_drop rfl harc') fun y hy => ?_
    rcases claimsH_buf_same hz hq y hy with rfl | hy
    · exact .inr fun x hx hxy => absurd hxy.symm (newCell_free harc x hx)
    · exact .inl (mem_heldClaims.mpr ⟨_, hx, hy⟩)
  · show OverOk (w.addCell ⟨Cell.enc word, lk⟩, g')
    unfold OverOk at hok ⊢
    rw [ho]
    exact hok

/-- (N) The counting layer after `OwnerCell::new(word)` with the empty word of a held member: a new
`IoBuf` of task `i` over the next cell, with a view in that member's allocation wherever the
member's view is valid. The empty word holds no reference, so no token is spent. -/
theorem live_new_null {w : World} {g g' : Ghost} {i : Nat} {p q : Ptr} {n m : Nat}
    {c : Atomic Ptr} {lk : LockState} (hl : Live D (w, g))
    (hg' : g'.held = g.held ++ [(i, .buf q m ⟨w.cells.length⟩)]) (ho : g'.over = g.over)
    (hx : H.buf p n c ∈ g.handles) (hxw : cellAs (T := Ptr) w c.id = some (.addr 0))
    (hrep : ∀ v, repBuf D v p n (.addr 0) = true → repBuf D v q m (.addr 0) = true)
    (hq : allocId q = allocId p) :
    Live D (w.addCell ⟨Cell.enc (Ptr.addr 0), lk⟩, g') := by
  have h := grows_addCell w (.addr 0) lk
  obtain ⟨-, harc', -⟩ := live_grow h hl
  obtain ⟨hinv, harc, hok⟩ := hl
  change Rep.Inv D (cellsLess D (cellsOf w) g.over) g.handles = true at hinv
  change arcsOk D (cellsOf w) g = true at harc
  change arcsOk D (cellsOf (w.addCell ⟨Cell.enc (Ptr.addr 0), lk⟩)) g = true at harc'
  have hc : Grows (cellsOf w) (cellsOf (w.addCell ⟨Cell.enc (Ptr.addr 0), lk⟩)) := h
  have hv := hc.cellsLess (D' := D) g.over
  have hlen : (cellsLess D (cellsOf w) g.over).cells.length = w.cells.length := lessOf_length w g
  have hh2 : g'.handles = g.handles ++ [.buf q m ⟨w.cells.length⟩] := by
    simp [Ghost.handles, hg']
  have hxw' : wordOf (cellsLess D (cellsOf w) g.over) (.buf p n c) = some (.addr 0) := by
    show cellAs (T := Ptr) (cellsLess D (cellsOf w) g.over) c.id = some (.addr 0)
    rw [cellAs_ptr_cellsLess]; exact hxw
  have hrx : repBuf D (cellsLess D (cellsOf w) g.over) p n (.addr 0) = true := by
    have := (inv_parts hinv).1 _ hx
    simp only [repH] at this
    change (cellAs (T := Ptr) (cellsLess D (cellsOf w) g.over) c.id).any _ = true at this
    rw [cellAs_ptr_cellsLess, hxw, Option.any_some] at this
    exact this
  have hcell : cellAs (T := Ptr) (cellsLess D (cellsOf (w.addCell ⟨Cell.enc (Ptr.addr 0), lk⟩))
      g.over) (cellsLess D (cellsOf w) g.over).cells.length = some (.addr 0) := by
    rw [cellAs_ptr_cellsLess, hlen]; exact cellAs_addCell w (.addr 0) lk
  have harcs : ∀ c ∈ arcCells g.handles, c < (cellsLess D (cellsOf w) g.over).cells.length := by
    intro c hm
    rw [hlen]
    exact arcCells_lt (u := cellsOf w) harc hm
  refine ⟨?_, ?_, ?_⟩
  · show Rep.Inv D (cellsLess D (cellsOf (w.addCell ⟨Cell.enc (Ptr.addr 0), lk⟩)) g'.over)
      g'.handles = true
    rw [hh2, ho]
    have := inv_new_null hv hinv hx hxw' hcell (hrep _ hrx) hq harcs
    rwa [hlen] at this
  · show arcsOk D (cellsOf (w.addCell ⟨Cell.enc (Ptr.addr 0), lk⟩)) g' = true
    have hxw2 : wordOf (cellsOf (w.addCell ⟨Cell.enc (Ptr.addr 0), lk⟩)) (.buf p n c) =
        some (.addr 0) := by
      show cellAs (T := Ptr) (cellsOf (w.addCell ⟨Cell.enc (Ptr.addr 0), lk⟩)) c.id = some (.addr 0)
      rw [hc.ptr_lt (cellAs_lt hxw)]; exact hxw
    have hz : wordOf (cellsOf (w.addCell ⟨Cell.enc (Ptr.addr 0), lk⟩)) (.buf q m ⟨w.cells.length⟩) =
        wordOf (cellsOf (w.addCell ⟨Cell.enc (Ptr.addr 0), lk⟩)) (.buf p n c) := by
      rw [hxw2]; exact cellAs_addCell w (.addr 0) lk
    have hx' : H.buf p n c ∈ g.held.map (·.2) := hx
    have eg' : g' = ⟨g.held ++ [(i, .buf q m ⟨w.cells.length⟩)], g.over⟩ := by
      rcases g' with ⟨gh, go⟩
      dsimp only at hg' ho ⊢
      rw [hg', ho]
    rw [eg']
    refine arcsOk_add rfl harc' fun y hy => ?_
    rcases claimsH_buf_same hz hq y hy with rfl | hy
    · exact .inr fun x hx hxy => absurd hxy.symm (newCell_free harc x hx)
    · exact .inl (mem_heldClaims.mpr ⟨_, hx', hy⟩)
  · show OverOk (w.addCell ⟨Cell.enc (Ptr.addr 0), lk⟩, g')
    unfold OverOk at hok ⊢
    rw [ho]
    exact hok

end Commonware.LawProof
