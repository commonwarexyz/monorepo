import Commonware.LawProof.DropBufLaw

/-!
# `drop_buf` at a descriptor word

An `IoBuf` whose owner word is a descriptor owns the block of its view alone (`soleAlloc`). Its
generated drop frees that block and nothing else, so the other handles stay valid, keep every
cell they reach and show the same bytes: the case `DropBufDesc` of `drop_buf`.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The block of an `IoBuf` view under a descriptor word holds bytes. -/
theorem desc_block {v : World} {p : Ptr} {n : Nat} {c : Atomic Ptr} {d a : Nat}
    (hr : repH D v (.buf p n c) = true) (hcw : cellAs (T := Ptr) v c.id = some (.addr d))
    (hd : d % 2 = 1) (hp : allocId p = some a) :
    ∃ x bl, allocOf v a = some x ∧ x.content = .bytes bl := by
  simp only [repH, hcw, Option.any_some] at hr
  unfold repBuf at hr
  have hcore : repBufCore D v p n (.addr d) = true := by simpa [recordAt] using hr
  rcases repBufCore_facts hcore with h0 |
      ⟨d', a', bb, s, o, x, bl, -, hpt, -, -, hx, -, -, -, -, -, -, -, -, hc⟩ |
      ⟨r, refs, a', bb, l, xa, u, bl, hrec, -⟩
  · cases h0; omega
  · subst hpt
    simp only [allocId, Option.some.injEq] at hp
    subst hp
    exact ⟨x, bl, hx, hc⟩
  · simp [recordAt] at hrec

/-- (S) The block of an `IoBuf` under a descriptor word, named at position `k` of a list that
`Inv` checks, lies in the footprint of no handle at another position whose footprint cells are
`FootCell`s. -/
theorem desc_not_mem_foot {v : World} {l : List H} (hinv : Rep.Inv D v l = true) {k j : Nat}
    {p : Ptr} {n : Nat} {c : Atomic Ptr} {d : Nat} {y : H}
    (hk : l[k]? = some (.buf p n c)) (hj : l[j]? = some y) (hkj : k ≠ j)
    (hcw : cellAs (T := Ptr) v c.id = some (.addr d)) (hd : d % 2 = 1)
    {a : Nat} (hp : allocId p = some a)
    (hcases : ∀ c, c ∈ footH D v y → FootCell v l y c) :
    a ∉ footH D v y := by
  obtain ⟨hreps, -, -, hdisj, hsep⟩ := inv_parts hinv
  obtain ⟨hnodup, hatom⟩ := separate_parts hsep
  have hva : viewAlloc (.buf p n c) = some a := by
    cases p with
    | addr _ => cases hp
    | into a' _ _ _ => simp only [allocId, Option.some.injEq] at hp; subst hp; rfl
  have hval : a ∈ l.filterMap viewAlloc := List.mem_filterMap.mpr ⟨_, List.mem_of_getElem? hk, hva⟩
  have hsole : soleAlloc v (.buf p n c) = some a := by
    cases p with
    | addr _ => cases hp
    | into a' _ _ _ =>
      simp only [allocId, Option.some.injEq] at hp
      subst hp
      simp [soleAlloc, wordOf, hcw, hd]
  have hbclaim : (Holder.descHandle k, a) ∈ claims D v l :=
    mem_claims_desc hk (by simp [isDesc, wordOf, hcw, hd]) hva
  intro hm
  cases hcases a hm with
  | owner h => exact hatom a (.inl h) hval
  | view h => exact disjoint_pair hdisj hk hj hkj hsole h
  | count h => exact hatom a (.inr h) hval
  | record x' ty val hx' hc' =>
    obtain ⟨x, bl, hx, hc⟩ := desc_block (hreps _ (List.mem_of_getElem? hk)) hcw hd hp
    rw [hx] at hx'
    cases hx'
    rw [hc] at hc'
    cases hc'
  | native r rec base lay hmem hst hc hprov =>
    have he := nodup_map_inj hnodup (mem_claims_record hmem hst hc) hbclaim rfl
    simp only [Prod.mk.injEq] at he
    cases he.1
  | share cnt h =>
    have he := nodup_map_inj hnodup h hbclaim rfl
    simp only [Prod.mk.injEq] at he
    cases he.1


/-- (S) `desc_not_mem_foot` for a buffer handle at another position. -/
theorem desc_not_mem_footH {v : World} {l : List H} (hinv : Rep.Inv D v l = true) {k j : Nat}
    {p : Ptr} {n : Nat} {c : Atomic Ptr} {d : Nat} {x : Handle}
    (hk : l[k]? = some (.buf p n c)) (hj : l[j]? = some x.h) (hkj : k ≠ j)
    (hcw : cellAs (T := Ptr) v c.id = some (.addr d)) (hd : d % 2 = 1)
    {a : Nat} (hp : allocId p = some a) (hsx : x.Single := by trivial) : a ∉ footH D v x.h :=
  desc_not_mem_foot hinv hk hj hkj hcw hd hp fun _ hc =>
    footH_cases (List.mem_of_getElem? hj) ((inv_parts hinv).1 _ (List.mem_of_getElem? hj)) hc hsx

/--
What the drop of an `IoBuf` under a descriptor word leaves of the other handles: it frees the
block of the view, which the handle owns alone.
Premises: the handles are valid together, the owner cell holds the descriptor word `d`, the
view lies in block `a`, which holds bytes, and the world after is the world before with `a`
freed.
Outcomes: a statement about worlds.
-/
theorem drop_post_desc {w w' : World} {b : IoBuf} {hs : List Handle} {i : Nat} {g : Ghost}
    {d a : Nat} (hbg : BufsAt w (.buf b :: hs) i g) (hF : Freed [a] w w')
    (hcw : cellAs (T := Ptr) w b.owner._0.id = some (.addr d)) (hd : d % 2 = 1)
    (hp : allocId b.ptr = some a) (hab : ∃ x bs, allocOf w a = some x ∧ x.content = .bytes bs)
    (hcs : Canons hs := by canons) :
    Bufs w' hs ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' := by
  obtain ⟨rest, hk, hperm, hoth⟩ := held_index hbg
  obtain ⟨hlt, hke⟩ := List.getElem?_eq_some_iff.mp hk
  obtain ⟨H1, H2, hheld, hlen1⟩ : ∃ H1 H2, g.held = H1 ++ (i, (Handle.buf b).h) :: H2 ∧
      H1.length = g.held.idxOf (i, (Handle.buf b).h) := by
    refine ⟨g.held.take (g.held.idxOf (i, (Handle.buf b).h)),
      g.held.drop (g.held.idxOf (i, (Handle.buf b).h) + 1), ?_,
      List.length_take_of_le (Nat.le_of_lt hlt)⟩
    conv => lhs; rw [← List.take_append_drop (g.held.idxOf (i, (Handle.buf b).h)) g.held]
    rw [List.drop_eq_getElem_cons hlt, hke]
  have hlive := hbg.1
  have hhand : g.handles = H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2) := by
    unfold Ghost.handles; rw [hheld]; simp
  have hinv : Rep.Inv D (lessOf w g) g.handles = true := hlive.1
  rw [hhand] at hinv
  obtain ⟨hreps, -, -, hdisj, hsep⟩ := inv_parts hinv
  have hkb : (H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2))[(H1.map (·.2)).length]? =
      some (Handle.buf b).h := by simp
  have hmemb : (Handle.buf b).h ∈ H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2) :=
    List.mem_append_right _ (List.mem_cons_self ..)
  have hall : ∀ a, allocOf (lessOf w g) a = allocOf w a := allocOf_cellsLess D w g.over
  have hcwL : cellAs (T := Ptr) (lessOf w g) b.owner._0.id = some (.addr d) := by
    unfold lessOf; rw [cellAs_ptr_cellsLess]; exact hcw
  obtain ⟨xa, bl, hxa, hca⟩ := hab

  -- The handle names no record and owns its block alone.
  have hxr : ∀ r, recordId (wordOf (lessOf w g) (Handle.buf b).h) = some r →
      tokens D (lessOf w g) (H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2)) r = 1 := by
    intro r hr
    simp [Handle.h, wordOf, hcwL, recordId] at hr
  have hxi : innerOf D (lessOf w g) (Handle.buf b).h = none := by
    simp [innerOf, Handle.h, wordOf, hcwL, recordAt]
  have hsole : soleAlloc (lessOf w g) (Handle.buf b).h = some a := by
    cases hpt : b.ptr with
    | addr _ => rw [hpt] at hp; cases hp
    | into a' _ _ _ =>
      rw [hpt] at hp
      simp only [allocId, Option.some.injEq] at hp
      subst hp
      simp [soleAlloc, Handle.h, hpt, wordOf, hcwL, hd]
  have hpb : (H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2))[(H1.map (·.2)).length]? =
      some (.buf b.ptr b.len.val.toNat b.owner._0) := hkb

  -- The other handles sit at other positions.
  have hpos : ∀ y ∈ H1.map (·.2) ++ H2.map (·.2), ∃ j,
      (H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2))[j]? = some y ∧
        j ≠ (H1.map (·.2)).length := by
    intro y hy
    obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hy
    exact ⟨_, getElem?_remove hj, by split <;> omega⟩

  -- The freed block is reached by no other handle.
  have hspares : ∀ word ∈ partWords D (lessOf w g) (H1.map (·.2) ++ H2.map (·.2)),
      Spares D [a] (lessOf w g) word := by
    intro word _ c hrc hcF
    rw [List.mem_singleton] at hcF
    rw [hcF] at hrc
    exact recordAt_bytes_none (by rw [hall]; exact hxa) hca hrc
  have hmapl : (H1 ++ H2).map (·.2) = H1.map (·.2) ++ H2.map (·.2) := List.map_append ..
  have hview : ∀ y ∈ H1.map (·.2) ++ H2.map (·.2), ∀ c ∈ [a],
      c ∈ viewAllocs D (lessOf w g) y → Boxed (lessOf w g) c := by
    intro y hy c hcF hm
    rw [List.mem_singleton] at hcF
    rw [hcF] at hm
    obtain ⟨j, hj, hjk⟩ := hpos y hy
    exact absurd hm (disjoint_pair hdisj hkb hj (Ne.symm hjk) hsole)
  have htok : ∀ y ∈ H1.map (·.2) ++ H2.map (·.2), ∀ word, y = .token word → ∀ c ∈ [a],
      c ∈ footH D (lessOf w g) y → Boxed (lessOf w g) c := by
    intro y hy word hyw c hcF hm
    rw [List.mem_singleton] at hcF
    rw [hcF] at hm
    obtain ⟨j, hj, hjk⟩ := hpos y hy
    subst hyw
    exact absurd hm (desc_not_mem_foot hinv hpb hj (Ne.symm hjk) hcwL hd hp
      fun c hc => footH_cases_token (List.mem_of_getElem? hj)
        (hreps _ (List.mem_of_getElem? hj)) hc)
  have hown : ∀ c, H.own c ∈ H1.map (·.2) ++ H2.map (·.2) → c ∉ [a] := by
    intro c hc hcF
    rw [List.mem_singleton] at hcF
    obtain ⟨h1, -⟩ := own_apart hsep (mem_remove (x := (Handle.buf b).h) hc)
    apply h1
    rw [hcF]
    exact List.mem_filterMap.mpr ⟨(Handle.buf b).h, hmemb, viewAlloc_of_allocId (x := .buf b) hp⟩

  -- References past the limit name the same count cells.
  have hover : ∀ o ∈ g.over, overCell D (cellsOf w') o.2 = overCell D (cellsOf w) o.2 := by
    intro o _
    obtain ⟨j, y⟩ := o
    cases y with
    | token word =>
      simp only [overCell]
      rw [hF.toCells.recordAt (D' := D) ?_]
      intro c hrc hcF
      rw [List.mem_singleton] at hcF
      rw [hcF] at hrc
      exact recordAt_bytes_none hxa hca hrc
    | buf _ _ _ => rfl
    | bufMut _ _ _ _ => rfl
    | bytes _ => rfl
    | own _ => rfl
    | arc _ => rfl
    | weak _ => rfl

  -- The counting layer after the release.
  have hlive' : Live D (w', ⟨H1 ++ H2, g.over⟩) := by
    refine live_free hlive hheld hF.toCells hover rfl rfl hxi (by rw [hhand]; exact hxr) ?_ ?_ ?_
      ?_
    · rw [hmapl]; exact fun y hy _ => hview y hy
    · rw [hmapl]
      intro y hy word hw
      exact hspares word (repWords_partWords hy hw)
    · rw [hmapl]; exact hown
    · rw [hmapl]; exact htok

  -- The named handles sit at other positions.
  have hidx : ∀ h ∈ hs, ∀ e ∈ h.parts,
      ∃ j, (H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2))[j]? = some e ∧
      j ≠ (H1.map (·.2)).length := by
    intro h hh e he
    obtain ⟨j, hj, hjk⟩ := hoth h hh e he
    refine ⟨j, ?_, ?_⟩
    · rw [← hhand]; unfold Ghost.handles; rw [List.getElem?_map, hj]; rfl
    · rw [List.length_map, hlen1]; exact hjk
  refine ⟨⟨⟨i, ⟨H1 ++ H2, g.over⟩, hlive', hbg.2.1, rest, ?_⟩, by canons⟩, ⟨?_, fun c hc => ?_⟩, ?_⟩
  · have hp' := hperm
    rw [hheld] at hp'
    exact (hp'.trans List.perm_middle).cons_inv
  · exact Nat.le_of_eq hF.1.symm
  · apply hF.2.1 c
    intro hcF
    rw [List.mem_singleton] at hcF
    obtain ⟨h, hh, e, he, hc⟩ := mem_foot.mp hc
    obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
    rw [← footH_lessOf w g, hcF] at hc
    obtain ⟨j, hj, hjk⟩ := hidx h hh _ he
    exact desc_not_mem_footH hinv hpb hj (Ne.symm hjk) hcwL hd hp hy hc
  · intro h hh
    refine view_congr fun e he => ?_
    obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
    obtain ⟨j, hj, hjk⟩ := hidx h hh _ he
    have hout : ∀ {p : Ptr}, (∀ a, allocId p = some a → viewAlloc y.h = some a) →
        Outside [a] w p := by
      intro p hpa a' ha haF
      rw [List.mem_singleton] at haF
      rw [haF] at ha
      exact absurd (mem_viewAllocs_own (hpa a ha))
        (disjoint_pair hdisj hkb hj (Ne.symm hjk) hsole)
    cases y with
    | bufs _ => exact hy.elim
    | muts _ => exact hy.elim
    | «mut» b' =>
      simp only [Handle.h, viewBytes]
      rw [hF.bytesAt (.inr (hout fun a ha => viewAlloc_of_allocId (x := .mut b') ha))]
    | buf b' =>
      simp only [Handle.h, viewBytes]
      rw [hF.bytesAt (.inr (hout fun a ha => viewAlloc_of_allocId (x := .buf b') ha))]
    | bytes b' =>
      simp only [Handle.h, viewBytes]
      rw [hF.bytesAt (.inr (hout fun a ha => viewAlloc_of_allocId (x := .bytes b') ha))]

/--
The case `DropBufDesc` of `drop_buf`: under a descriptor word the generated `IoBuf::drop` frees
the view's block, and the other handles stay valid, keep every cell they reach and show the same
bytes.
Premises: the handle is valid with `hs` and its owner cell holds an odd word `d`.
Outcomes: ok only. No UB: the block is a live heap block freed with the layout the descriptor
packs. No panic, no crash, no divergence.
-/
theorem drop_buf_desc : DropBufDesc := by
  intro w b hs i g d hbg hcw hd hcs
  have hrep : repH D (lessOf w g) (Handle.buf b).h = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  have hR := raisedTo_lessOf w g
  have hcwL : cellAs (T := Ptr) (lessOf w g) b.owner._0.id = some (.addr d) := by
    unfold lessOf; rw [cellAs_ptr_cellsLess]; exact hcw
  simp only [Handle.h, repH, hcwL, Option.any_some] at hrep
  unfold repBuf at hrep
  have hcore : repBufCore D (lessOf w g) b.ptr b.len.val.toNat (.addr d) = true := by
    simpa [recordAt] using hrep
  rcases (repBufCore_facts hcore).raise hR with h0 |
      ⟨d', a, bb, s, o, x, bl, hdw, hpt, hd', hd64, hx, hl, hh, hb, hy, hs', hoe, hz, hv, hc⟩ |
      ⟨r, refs, a, bb, l, xa, u, bl, hrec, -⟩
  · cases h0; omega
  · cases hdw
    rw [wp_drop_glue_buf_view b hcw, hpt,
      release_view_desc hd' hd64 hx hl hh hb hy hs' hoe hz hv]
    have hp : allocId b.ptr = some a := by rw [hpt]; rfl
    obtain ⟨h1, h2, h3⟩ := drop_post_desc hbg (freed_freeAt hx) hcw hd hp ⟨x, bl, hx, hc⟩
    exact ⟨h1, spared_of_keeps h2, h3⟩
  · simp [recordAt] at hrec

end Commonware.LawProof
