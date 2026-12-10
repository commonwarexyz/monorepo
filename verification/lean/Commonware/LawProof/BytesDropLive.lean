import Commonware.LawProof.BytesReach

/-!
# The counting layer after the generated drop of a held `Bytes`

`Bytes::drop` (`Std/BytesRaw.lean`, run with the generated owner destructors) takes one from the
share count and, at the last release, frees the heap block or runs the owner's destructor. Task
`i` holds the dropped `Bytes` last in the held list (after a permutation). Each case names the
world after and the ghost in which the handles `i` still holds stay valid (`DropOut`):

```text
 kind, raw count u          world after                      ghost after
 static                     the same                         held without bs
 shared, u >= 2, another    count u -> u - 1                 held without bs
   Bytes holds the count
 shared, u >= 2, none       count u -> u - 1                 a reference past the limit
                                                             becomes the holder of bs
 heap, u = 1                count 0, block freed             held without bs
 owner, u = 1, null word    count 0                          held without bs
 owner, u = 1, descriptor   count 0, descriptor block freed  held without bs
 owner, u = 1, record       count 0, the record's release    (ShareNativeLast)
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- What a drop leaves for the handles `hs` that task `i` still holds: they are valid in the
world after with some ghost, are spared and show the same bytes. That ghost holds no owned cell
that `g` did not hold, and every emptied record keeps its cell. -/
def DropOut (v : World) (g : Ghost) (i : Nat) (hs : List Handle) (v' : World) : Prop :=
  ∃ g', BufsAt v' hs i g' ∧ Spared hs v v' ∧ Unmoved hs v v' ∧
    (∀ c, H.own c ∈ g'.handles → H.own c ∈ g.handles) ∧
    ∀ r0, EmptiedAt v r0 → v'.cells[r0]? = v.cells[r0]?

section Out

variable {v : World} {g : Ghost} {H1 H2 : List (Nat × H)} {i : Nat} {hs : List Handle}

/-- The rest of the held list holds `hs` for task `i`. -/
theorem bufsAt_rest {v' : World} (hl : Live D (v', ⟨H1 ++ H2, g.over⟩)) (hi : ¬ OverBy i (v, g))
    (hhs : ∃ rest, (entries i hs ++ rest).Perm (H1 ++ H2)) :
    BufsAt v' hs i ⟨H1 ++ H2, g.over⟩ :=
  ⟨hl, fun ⟨h, hm⟩ => hi ⟨h, hm⟩, hhs⟩

/-- The rest of the held list with a traded entry holds `hs` for task `i`. -/
theorem bufsAt_trade {v' : World} {o : Nat × H} {e : H}
    (hl : Live D (v', ⟨H1 ++ (o.1, e) :: H2, g.over.erase o⟩)) (hi : ¬ OverBy i (v, g))
    (hhs : ∃ rest, (entries i hs ++ rest).Perm (H1 ++ H2)) :
    BufsAt v' hs i ⟨H1 ++ (o.1, e) :: H2, g.over.erase o⟩ := by
  obtain ⟨rest, hp⟩ := hhs
  refine ⟨hl, fun ⟨h, hm⟩ => hi ⟨h, List.mem_of_mem_erase hm⟩, rest ++ [(o.1, e)], ?_⟩
  rw [← List.append_assoc]
  have hm := (List.perm_middle (a := (o.1, e)) (l₁ := H1) (l₂ := H2)).symm
  exact (hp.append_right _).trans (List.perm_append_comm.trans hm)

/-- An owned cell of the rest of the held list is one of the held list. -/
theorem own_rest {e : Nat × H} (hheld : g.held = H1 ++ e :: H2) {c : Nat}
    (h : H.own c ∈ (H1 ++ H2).map (·.2)) : H.own c ∈ g.handles := by
  unfold Ghost.handles
  rw [hheld]
  simp only [List.map_append, List.map_cons, List.mem_append, List.mem_cons] at h ⊢
  rcases h with h | h
  · exact .inl h
  · exact .inr (.inr h)

/-- An owned cell of the rest of the held list with a traded `Bytes` is one of the held list. -/
theorem own_trade {e : Nat × H} (hheld : g.held = H1 ++ e :: H2) {j : Nat} {b : Bytes} {c : Nat}
    (h : H.own c ∈ (H1 ++ (j, .bytes b) :: H2).map (·.2)) : H.own c ∈ g.handles := by
  apply own_rest hheld
  simp only [List.map_append, List.map_cons, List.mem_append, List.mem_cons,
    reduceCtorEq, false_or] at h ⊢
  exact h

/-- A drop that writes one count cell leaves the handles of a valid ghost after it. -/
theorem dropOut_count {g' : Ghost} {k : Nat} {u u' : Usize} {lk : LockState}
    (hk : v.cells[k]? = some ⟨Cell.enc u, lk⟩)
    (hb : BufsAt (v.setCell k ⟨Cell.enc u', lk⟩) hs i g')
    (hown : ∀ c, H.own c ∈ g'.handles → H.own c ∈ g.handles) :
    DropOut v g i hs (v.setCell k ⟨Cell.enc u', lk⟩) := by
  refine ⟨g', hb, spared_count hk hs, unmoved_count hk hs, hown, fun r0 h0 => ?_⟩
  have hku : cellAs (T := Usize) v k = some u := by
    unfold cellAs; rw [hk]; simp [Cell.dec_enc]
  exact (onlyIn_setCell v k _).2.2 r0 (by simpa using h0.ne_usize hku)

/-- A write of a count cell keeps what the lowered world shows of the allocations. -/
theorem allocOf_less_count {k : Nat} {u u' : Usize} {lk : LockState}
    (hk : v.cells[k]? = some ⟨Cell.enc u, lk⟩) (g g' : Ghost) (a : Nat) :
    allocOf (lessOf (v.setCell k ⟨Cell.enc u', lk⟩) g') a = allocOf (lessOf v g) a := by
  unfold lessOf
  rw [allocOf_cellsLess, allocOf_cellsLess, allocOf_count hk]

/-- A write of a count cell keeps the words that the lowered world shows. -/
theorem wordOf_less_count {k : Nat} {u u' : Usize} {lk : LockState}
    (hk : v.cells[k]? = some ⟨Cell.enc u, lk⟩) (g g' : Ghost) (y : H) :
    wordOf (lessOf (v.setCell k ⟨Cell.enc u', lk⟩) g') y = wordOf (lessOf v g) y := by
  unfold lessOf
  cases y <;> simp only [wordOf, cellAs_ptr_cellsLess, ptr_count hk]

theorem viewAllocs_less_count {k : Nat} {u u' : Usize} {lk : LockState}
    (hk : v.cells[k]? = some ⟨Cell.enc u, lk⟩) (g g' : Ghost) (y : H) :
    viewAllocs D (lessOf (v.setCell k ⟨Cell.enc u', lk⟩) g') y = viewAllocs D (lessOf v g) y :=
  viewAllocs_shape (allocOf_less_count hk g g') (wordOf_less_count hk g g' y)

theorem footH_less_count {k : Nat} {u u' : Usize} {lk : LockState}
    (hk : v.cells[k]? = some ⟨Cell.enc u, lk⟩) (g g' : Ghost) (y : H) :
    footH D (lessOf (v.setCell k ⟨Cell.enc u', lk⟩) g') y = footH D (lessOf v g) y :=
  footH_shape (allocOf_less_count hk g g') (wordOf_less_count hk g g' y)

/-- An owned cell is no block that a holder claims. -/
theorem own_not_claim {D' : Decoders} {w : World} {l : List H} (hs : Separate D' w l = true)
    {c : Nat} (hc : H.own c ∈ l) {h0 : Holder} (hcl : (h0, c) ∈ claims D' w l) : False := by
  unfold Separate at hs
  simp only [Bool.and_eq_true, List.all_eq_true] at hs
  have h6 := hs.2 c (List.mem_filterMap.mpr ⟨_, hc, rfl⟩)
  have hm : c ∈ (claims D' w l).map (·.2) ++ (ownerCells l ++ dedup ((countCells D' w l).map (·.1))
      ++ dedup (arcCells l)) ++ ((claims D' w l).map (·.2) ++ l.filterMap viewAlloc
      ++ (records D' w l).map (·.1)) :=
    List.mem_append_left _ (List.mem_append_left _ (List.mem_map.mpr ⟨_, hcl, rfl⟩))
  rw [List.contains_iff_mem.mpr hm] at h6
  cases h6


/-- The handles `hs` that the rest of the held list holds are among its handles. -/
theorem mem_rest_of_hs (hhs : ∃ rest, (entries i hs ++ rest).Perm (H1 ++ H2)) {x : Handle}
    (hx : x ∈ hs) {e : H} (he : e ∈ x.parts) : e ∈ (H1 ++ H2).map (·.2) := by
  obtain ⟨rest, hp⟩ := hhs
  have hm : (i, e) ∈ H1 ++ H2 :=
    hp.subset (List.mem_append_left _ (mem_entries hx he))
  exact List.mem_map.mpr ⟨_, hm, rfl⟩

/-- The rest of the held list is among the held handles. -/
theorem mem_handles_of_rest {e : Nat × H} (hheld : g.held = H1 ++ e :: H2) {y : H}
    (hy : y ∈ (H1 ++ H2).map (·.2)) : y ∈ g.handles := by
  unfold Ghost.handles
  rw [hheld]
  simp only [List.map_append, List.map_cons, List.mem_append, List.mem_cons] at hy ⊢
  rcases hy with h | h
  · exact .inl h
  · exact .inr (.inr h)

/--
The last share of a held `Bytes` released: its count written, then the heap block `a` that the
holder `h0` claims freed. No other held handle reaches `h0`, so no other footprint holds `a`.
Premises: the premises of `live_bytes_zero`, the claim of `a` by `h0` in the lowered world
before the drop, `a` a heap block of bytes, and no other held handle reaching `h0`.
Outcomes: a statement about worlds.
-/
theorem out_last_free {bs : Bytes} {c : Atomic Usize} {u u' : Usize} {lk : LockState} {a : Nat}
    {xa : Alloc} {bl : List (Option U8)} {h0 : Holder}
    (hl : Live D (v, g)) (hheld : g.held = H1 ++ (i, .bytes bs) :: H2) (hi : ¬ OverBy i (v, g))
    (hhs : ∃ rest, (entries i hs ++ rest).Perm (H1 ++ H2)) (hc : bs.kind.count? = some c)
    (hm1 : ∀ b ∈ allBytes D (lessOf v g) ((H1 ++ H2).map (·.2)), ∀ c',
      b.kind.count? = some c' → c'.id ≠ c.id)
    (hrw : ∀ tag val c o, bs.kind = .owner tag val c → D.owner tag val = some o →
      recordId (some o.word) = none)
    (hk : v.cells[c.id]? = some ⟨Cell.enc u, lk⟩)
    (hcl : (h0, a) ∈ claims D (lessOf v g) g.handles)
    (hxa : allocOf v a = some xa) (hha : xa.heap = true) (hca : xa.content = .bytes bl)
    (hnr : ∀ y ∈ (H1 ++ H2).map (·.2), ¬ Reaches (lessOf v g) y h0) :
    DropOut v g i hs (freeAt (v.setCell c.id ⟨Cell.enc u', lk⟩) a) := by
  have hl1 : Live D (v.setCell c.id ⟨Cell.enc u', lk⟩, ⟨H1 ++ H2, g.over⟩) :=
    live_bytes_zero hl hheld hc hm1 hrw hk
  have hxa1 : allocOf (v.setCell c.id ⟨Cell.enc u', lk⟩) a = some xa := by
    rw [allocOf_count hk]; exact hxa
  have hF := freed_freeAt hxa1
  have hinv0 : Rep.Inv D (lessOf v g) g.handles = true := hl.1
  obtain ⟨hreps, -, -, -, hsep⟩ := inv_parts hinv0
  obtain ⟨hnd, -⟩ := separate_parts hsep
  have hxaL : allocOf (lessOf v g) a = some xa := by
    unfold lessOf; rw [allocOf_cellsLess]; exact hxa
  have hheapL : ∃ xa, allocOf (lessOf v g) a = some xa ∧ xa.heap = true := ⟨xa, hxaL, hha⟩
  have hblkL : ∃ xa bl, allocOf (lessOf v g) a = some xa ∧ xa.heap = true ∧
      xa.content = .bytes bl := ⟨xa, bl, hxaL, hha, hca⟩
  have hnv : ∀ y ∈ (H1 ++ H2).map (·.2), a ∉ viewAllocs D (lessOf v g) y := fun y hy hm =>
    hnr y hy (view_reach hnd hcl hheapL hreps (mem_handles_of_rest hheld hy) hm)
  have hnt : ∀ word, H.token word ∈ (H1 ++ H2).map (·.2) →
      a ∉ footH D (lessOf v g) (.token word) := fun word hy hm =>
    hnr _ hy (token_reach hinv0 hcl hblkL (mem_handles_of_rest hheld hy) hm)
  have hnf : ∀ x : Handle, x.Single → x.h ∈ (H1 ++ H2).map (·.2) →
      a ∉ footH D (lessOf v g) x.h :=
    fun x hsx hy hm => hnr _ hy (foot_reach hinv0 hcl hblkL (mem_handles_of_rest hheld hy) hm hsx)

  -- The counting layer after the free.
  have hlive2 : Live D (freeAt (v.setCell c.id ⟨Cell.enc u', lk⟩) a, ⟨H1 ++ H2, g.over⟩) := by
    refine live_free0 hl1 hF.toCells ?_ ?_ ?_ ?_ ?_
    · intro o _
      obtain ⟨j, y⟩ := o
      cases y with
      | token word =>
        simp only [overCell]
        rw [hF.toCells.recordAt (D' := D) ?_]
        intro r hr hrF
        simp only [List.mem_singleton] at hrF
        subst hrF
        exact recordAt_bytes_none
          (show allocOf (cellsOf (v.setCell c.id ⟨Cell.enc u', lk⟩)) r = some xa from hxa1) hca hr
      | _ => rfl
    · intro y hy _ c' hc' hm
      simp only [List.mem_singleton] at hc'
      subst hc'
      rw [viewAllocs_less_count hk g] at hm
      exact absurd hm (hnv y hy)
    · intro y _ word _ r hr hrF
      simp only [List.mem_singleton] at hrF
      subst hrF
      exact recordAt_bytes_none (by rw [allocOf_less_count hk g]; exact hxaL) hca hr
    · intro c' hc' hcF
      simp only [List.mem_singleton] at hcF
      subst hcF
      exact own_not_claim hsep (own_rest hheld hc') hcl
    · intro y hy word hyw c' hc' hm
      simp only [List.mem_singleton] at hc'
      subst hc' hyw
      rw [footH_less_count hk g] at hm
      exact absurd hm (hnt word hy)

  -- What the other handles see.
  refine ⟨⟨H1 ++ H2, g.over⟩, bufsAt_rest hlive2 hi hhs, ?_, ?_, fun c' hc' => own_rest hheld hc',
    fun r0 h0 => ?_⟩
  · refine (spared_count hk hs).trans ⟨Nat.le_of_eq hF.1.symm, fun c' hc' => .inl (hF.2.1 c' ?_)⟩
    intro hcF
    simp only [List.mem_singleton] at hcF
    subst hcF
    obtain ⟨x, hx, e, he, hxc⟩ := mem_foot.mp hc'
    obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
    rw [← footH_lessOf _ ⟨H1 ++ H2, g.over⟩, footH_less_count hk g] at hxc
    exact hnf y hy (mem_rest_of_hs hhs hx he) hxc
  · intro x hx
    refine Eq.trans ?_ (unmoved_count (u' := u') hk hs x hx)
    refine view_congr fun e he => ?_
    obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
    have hout : ∀ {p : Ptr}, (∀ a', allocId p = some a' → viewAlloc y.h = some a') →
        Outside [a] (v.setCell c.id ⟨Cell.enc u', lk⟩) p := by
      intro p hpa a' ha haF
      simp only [List.mem_singleton] at haF
      subst haF
      exact absurd (mem_viewAllocs_own (hpa _ ha)) (hnv y.h (mem_rest_of_hs hhs hx he))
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
  · have hcu : cellAs (T := Usize) v c.id = some u := by
      unfold cellAs; rw [hk]; simp [Cell.dec_enc]
    rw [hF.2.1 r0 (by simpa using h0.ne_bytes hxa hca),
      (onlyIn_setCell v c.id _).2.2 r0 (by simpa using h0.ne_usize hcu)]


/-- A drop at a share count that holds `u >= 2`: one less. Another `Bytes` holds the count, or
a reference past the limit becomes the holder of the dropped one. -/
theorem out_down {bs : Bytes} {c : Atomic Usize} {u : Usize} {lk : LockState}
    (hl : Live D (v, g)) (hheld : g.held = H1 ++ (i, .bytes bs) :: H2) (hi : ¬ OverBy i (v, g))
    (hhs : ∃ rest, (entries i hs ++ rest).Perm (H1 ++ H2)) (hc : bs.kind.count? = some c)
    (hk : v.cells[c.id]? = some ⟨Cell.enc u, lk⟩) (hu1 : u.val.toNat ≠ 1) :
    DropOut v g i hs (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩) := by
  have hcnt := held_share_count hl hheld hc
  have hlow : countAt (lessOf v g) c = some (u.val.toNat - overIn D (cellsOf v) g.over c.id) := by
    unfold lessOf; rw [countAt_cellsLess]; simp [countAt, cellAs, hk, Cell.dec_enc]
  rw [hlow, Option.some.injEq] at hcnt
  by_cases hm : ∃ b' ∈ allBytes D (lessOf v g) ((H1 ++ H2).map (·.2)), ∃ c',
      b'.kind.count? = some c' ∧ c'.id = c.id
  · exact dropOut_count hk (bufsAt_rest (live_bytes_down hl hheld hc hm hk) hi hhs)
      fun c' h => own_rest hheld h
  · have h0 : ((allBytes D (lessOf v g) ((H1 ++ H2).map (·.2))).filter
        fun b => b.kind.count?.map (·.id) == some c.id).length = 0 := by
      rw [List.length_eq_zero_iff, List.filter_eq_nil_iff]
      intro b hb hp
      apply hm
      cases hbc : b.kind.count? with
      | none => simp [hbc] at hp
      | some c' => exact ⟨b, hb, c', hbc, by simpa [hbc] using hp⟩
    rw [h0] at hcnt
    have hov : 0 < overIn D (cellsOf v) g.over c.id := by omega
    obtain ⟨o, ho, hoc⟩ := exists_over_of_pos hov
    exact dropOut_count hk (bufsAt_trade
      (live_bytes_trade hl hheld hc ho hoc hk (by omega)) hi hhs) fun c' h => own_trade hheld h

/-- The last share of a held `Bytes`: no other `Bytes` holds its count. -/
theorem last_share {bs : Bytes} {c : Atomic Usize} {u : Usize} {lk : LockState}
    (hl : Live D (v, g)) (hheld : g.held = H1 ++ (i, .bytes bs) :: H2)
    (hc : bs.kind.count? = some c) (hk : v.cells[c.id]? = some ⟨Cell.enc u, lk⟩)
    (hu1 : u.val.toNat = 1) :
    ∀ b ∈ allBytes D (lessOf v g) ((H1 ++ H2).map (·.2)), ∀ c',
      b.kind.count? = some c' → c'.id ≠ c.id := by
  have hcnt := held_share_count hl hheld hc
  have hlow : countAt (lessOf v g) c = some (u.val.toNat - overIn D (cellsOf v) g.over c.id) := by
    unfold lessOf; rw [countAt_cellsLess]; simp [countAt, cellAs, hk, Cell.dec_enc]
  rw [hlow, Option.some.injEq] at hcnt
  intro b hb c' hbc hcc
  have hpos : 0 < ((allBytes D (lessOf v g) ((H1 ++ H2).map (·.2))).filter
      fun b => b.kind.count?.map (·.id) == some c.id).length :=
    List.length_filter_pos_iff.mpr ⟨b, hb, by simp [hbc, hcc]⟩
  omega

/-- A held handle other than the dropped one that reaches the share of count `c` holds a
`Bytes` with that count. -/
theorem not_reach_share {c : Atomic Usize}
    (hm1 : ∀ b ∈ allBytes D (lessOf v g) ((H1 ++ H2).map (·.2)), ∀ c',
      b.kind.count? = some c' → c'.id ≠ c.id) :
    ∀ y ∈ (H1 ++ H2).map (·.2), ¬ Reaches (lessOf v g) y (.share c.id) ∧
      ¬ Reaches (lessOf v g) y (.descShare c.id) := by
  intro y hy
  constructor
  · rintro ⟨b, hb, cnt, hbc, hcc⟩
    exact hm1 b (allBytes_sub hy hb) cnt hbc hcc
  · rintro ⟨b, hb, cnt, hbc, hcc⟩
    exact hm1 b (allBytes_sub hy hb) cnt hbc hcc

/-- The generated drop of the last share of a `from_owner` `Bytes` with the owner tag: the count
written, then the release of the owner's view under the unreached owner destructors. -/
theorem wp_owner_last {ptr : Ptr} {len : Nat} {val : Val} {c : Atomic Usize} {u : Usize}
    {lk : LockState} {bo : BytesOwner} {v' : World}
    (hk : v.cells[c.id]? = some ⟨Cell.enc u, lk⟩) (hu : u.val.toNat = 1)
    (hdec : (Cell.dec val : Option BytesOwner) = some bo)
    (hrel : ∀ Q, wp (letI : Commonware.RawBytes.OwnerDrops := Commonware.RawBytes.callerOwners;
      Owner.release_view bo.owner bo.ptr bo.len) Q
      (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) = Q.ok () v')
    (Q : Post Unit) :
    wp (core.mem.drop_glue (⟨ptr, len, .owner ownerTag val c⟩ : Bytes)) Q v = Q.ok () v' := by
  rw [drop_glue_bytes]
  unfold Bytes.drop
  rw [wp_bind, wp_count_release hk (by omega)]
  simp only [Post.bind_ok, hu, decide_true, ite_true]
  rw [ownerDrops_owner]
  simp only [hdec, drop_glue_owner]
  unfold BytesOwner.Drop.drop
  simp only [bind_assoc, pure_bind]
  rw [wp_bind, hrel]
  simp only [Post.bind_ok, wp_pure]

/-- The open case of the drop of a held `Bytes`: the last share of a `from_owner` `Bytes` whose
owner holds a record word. Its owner's release then steps the record's count down or frees the
record with its block. -/
def ShareNativeLast : Prop :=
  ∀ {v : World} {g : Ghost} {H1 H2 : List (Nat × H)} {i : Nat} {hs : List Handle} {ptr : Ptr}
    {len : Nat} {val : Val} {c : Atomic Usize} {o : OwnerV} {r : Nat} {u : Usize}
    {lk : LockState},
    Live D (v, g) → g.held = H1 ++ (i, .bytes ⟨ptr, len, .owner ownerTag val c⟩) :: H2 →
    ¬ OverBy i (v, g) → (∃ rest, (entries i hs ++ rest).Perm (H1 ++ H2)) →
    D.owner ownerTag val = some o → recordId (some o.word) = some r →
    v.cells[c.id]? = some ⟨Cell.enc u, lk⟩ → u.val.toNat = 1 →
    ∃ v', (∀ Q, wp (core.mem.drop_glue (⟨ptr, len, .owner ownerTag val c⟩ : Bytes)) Q v =
      Q.ok () v') ∧ DropOut v g i hs v'


/--
The generated drop of a held `Bytes` leaves the handles that its task still holds valid, spared
and showing the same bytes, in every case but `ShareNativeLast`.
Premises: `ShareNativeLast`, `Live` with the `Bytes` held by task `i`, which took no reference
past the limit, and `hs` held by `i` in the rest of the held list.
Outcomes: ok only (the equation holds for every postcondition). No UB: the count is positive and
a freed block is a live heap block of the layout it is freed with. The owner's view of a share
holds a null, descriptor or record word, so the nested owner drop (undefined behaviour) is not
reached. No panic, no crash, no divergence.
-/
theorem bytes_drop_out (hnat : ShareNativeLast) {bs : Bytes}
    (hl : Live D (v, g)) (hheld : g.held = H1 ++ (i, .bytes bs) :: H2) (hi : ¬ OverBy i (v, g))
    (hhs : ∃ rest, (entries i hs ++ rest).Perm (H1 ++ H2)) :
    ∃ v', (∀ Q, wp (core.mem.drop_glue bs) Q v = Q.ok () v') ∧ DropOut v g i hs v' := by
  have hinv0 : Rep.Inv D (lessOf v g) g.handles = true := hl.1
  have hbm : H.bytes bs ∈ g.handles := by rw [handles_split hheld]; simp
  have hrb : repBytes D (lessOf v g) bs = true := (inv_parts hinv0).1 _ hbm
  have hbA : bs ∈ allBytes D (lessOf v g) g.handles := mem_allBytes_named hbm
  have hR := raisedTo_lessOf v g
  obtain ⟨ptr, len, kind⟩ := bs
  cases kind with
  | static =>
    refine ⟨v, fun Q => ?_, ⟨H1 ++ H2, g.over⟩,
      bufsAt_rest (live_bytes_static hl hheld rfl) hi hhs, spared_refl hs v, fun _ _ => rfl,
      fun c hc => own_rest hheld hc, fun _ _ => rfl⟩
    rw [drop_glue_bytes]
    unfold Bytes.drop
    simp only [wp_pure]
  | heap base lay c =>
    have hr := hrb
    unfold repBytes at hr
    simp only [Bool.and_eq_true] at hr
    obtain ⟨-, hco, hnv⟩ := hr
    obtain ⟨u, lk, hk, hu⟩ := raised_count hR hco
    by_cases h1 : u.val.toNat = 1
    · -- The last share: the count goes to 0, then the block is freed.
      have hm1 := last_share hl hheld rfl hk h1
      cases base with
      | addr _ => simp [nativeView] at hnv
      | into a bb s off =>
        cases ptr with
        | addr _ => simp [nativeView] at hnv
        | into a' b' s' o =>
          cases off with
          | succ _ => simp [nativeView] at hnv
          | zero =>
            simp only [nativeView, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hnv
            obtain ⟨⟨⟨⟨⟨⟨⟨hhb, hsl⟩, -⟩, -⟩, -⟩, -⟩, -⟩, -⟩ := hnv
            obtain ⟨xa, bl, hxa0, hla, hha, -, hba, hya, hza, -, hca, -, -⟩ :=
              heapBlock_spec hhb
            have hxa : allocOf v a = some xa := by rw [hR.1]; exact hxa0
            have hcu : cellAs (T := Usize) v c.id = some u := by
              unfold cellAs; rw [hk]; simp [Cell.dec_enc]
            have hxa' : allocOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) a =
                some xa := by
              rw [allocOf_setCell_ne _ (ne_of_alloc_usize hxa hcu)]; exact hxa
            refine ⟨freeAt (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) a,
              fun Q => ?_, ?_⟩
            · rw [drop_glue_bytes]
              unfold Bytes.drop
              rw [wp_bind, wp_count_release hk hu]
              simp only [Post.bind_ok, h1, decide_true, ite_true]
              rw [wp_dealloc hxa' hla hha hba hya hsl hza]
            · exact out_last_free hl hheld hi hhs rfl hm1 (fun _ _ _ _ h _ => by cases h) hk
                (mem_claims_share hbA rfl rfl) hxa hha hca
                fun y hy => (not_reach_share hm1 y hy).1
    · refine ⟨_, fun Q => ?_, out_down hl hheld hi hhs rfl hk h1⟩
      rw [drop_glue_bytes]
      unfold Bytes.drop
      rw [wp_bind, wp_count_release hk hu]
      simp only [Post.bind_ok, h1, decide_false, Bool.false_eq_true, ite_false, wp_pure]
      rfl
  | owner tag val c =>
    have hr := hrb
    unfold repBytes at hr
    simp only [Bool.and_eq_true] at hr
    obtain ⟨-, hco, hr⟩ := hr
    obtain ⟨u, lk, hk, hu⟩ := raised_count hR hco
    by_cases h1 : u.val.toNat = 1
    · have hm1 := last_share hl hheld rfl hk h1
      have htag : tag = ownerTag := by
        by_cases ht : tag = ownerTag
        · exact ht
        · have hn : D.owner tag val = none := by simp [D, ht]
          rw [hn] at hr
          cases hr
      subst htag
      cases hdec : (Cell.dec val : Option BytesOwner) with
      | none =>
        have hn : D.owner ownerTag val = none := by simp [D, hdec]
        rw [hn] at hr
        cases hr
      | some bo =>
        have ho : D.owner ownerTag val = some ⟨bo.owner._0, bo.ptr, bo.len.val.toNat⟩ := by
          simp [D, hdec]
        rw [ho] at hr
        simp only [Bool.and_eq_true] at hr
        obtain ⟨⟨hcore, -⟩, -⟩ := hr
        have hcu : cellAs (T := Usize) v c.id = some u := by
          unfold cellAs; rw [hk]; simp [Cell.dec_enc]
        have hown : bo.owner = ⟨bo.owner._0⟩ := rfl
        have hrw : ∀ (d : Nat), bo.owner._0 = .addr d → ∀ tag' val' c' o',
            Kind.owner ownerTag val c = .owner tag' val' c' → D.owner tag' val' = some o' →
            recordId (some o'.word) = none := by
          intro d hw tag' val' c' o' hk' ho'
          injection hk' with e1 e2 e3
          subst e1 e2
          rw [ho] at ho'
          cases ho'
          simp [hw, recordId]
        rcases (repBufCore_facts hcore).raise hR with hw0 |
            ⟨d, a, bb, s, off, x, bl, hw, hp, hd, hd64, hx, hlx, hh, hb, hy, hs', hoe, hz, hv,
              hcx⟩ | ⟨r', refs', a', bb', l', xa', u', bl', hrec', -⟩
        · -- A null owner word: nothing more.
          refine ⟨v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩,
            wp_owner_last hk h1 hdec ?_, ?_⟩
          · intro Q
            rw [hown, hw0]
            exact release_view_null (OD := Commonware.RawBytes.callerOwners) _ _ _ Q
          · exact dropOut_count hk (bufsAt_rest (live_bytes_zero hl hheld rfl hm1 (hrw 0 hw0) hk)
              hi hhs) fun c' h => own_rest hheld h
        · -- A descriptor owner word: its block is freed.
          have hx1 : allocOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) a = some x := by
            rw [allocOf_count hk]; exact hx
          refine ⟨freeAt (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) a,
            wp_owner_last hk h1 hdec ?_, ?_⟩
          · intro Q
            rw [hown, hw]
            have hp' : bo.ptr = .into a bb s off := hp
            rw [hp']
            exact release_view_desc (OD := Commonware.RawBytes.callerOwners) hd hd64 hx1
              hlx hh hb hy hs' hoe hz hv Q
          · have hcl := mem_claims_descShare hbA rfl ho (by simp [isDesc, hw, hd])
              (show allocId bo.ptr = some a by rw [show bo.ptr = .into a bb s off from hp]; rfl)
            exact out_last_free hl hheld hi hhs rfl hm1 (hrw d hw) hk hcl hx hh hcx
              fun y hy => (not_reach_share hm1 y hy).2
        · -- A record owner word: the open case.
          obtain ⟨⟨b2, s2, hw2⟩, -, -⟩ := recordAt_spec hrec'
          have hw2' : bo.owner._0 = .into r' b2 s2 0 := hw2
          exact hnat (r := r') hl hheld hi hhs ho (by simp [hw2', recordId]) hk h1
    · refine ⟨_, fun Q => ?_, out_down hl hheld hi hhs rfl hk h1⟩
      rw [drop_glue_bytes]
      unfold Bytes.drop
      rw [wp_bind, wp_count_release hk hu]
      simp only [Post.bind_ok, h1, decide_false, Bool.false_eq_true, ite_false, wp_pure]
      rfl

end Out

end Commonware.LawProof

