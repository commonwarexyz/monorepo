import Commonware.LawProof.PutSlice

/-!
# `IoBufMut::truncate` and `IoBufMut::clear` over the generated `iobuf`

Both only shorten the handle: no cell changes. The handle stays valid because its `Rep` holds for
a shorter length (a prefix of written bytes is written), and the other parts of `Inv` read no
length (`live_set`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- In the same world, one held entry replaced by an entry of the same task and shape whose
`Rep` holds keeps the counting layer. -/
theorem live_set {w : World} {g : Ghost} {k : Nat} {e e' : Nat × H} (hk : g.held[k]? = some e)
    (he1 : e'.1 = e.1) (hshape : shape e'.2 = shape e.2)
    (hrep : repH D (cellsLess D (cellsOf w) g.over) e'.2 = true) (hlive : Live D (w, g)) :
    Live D (w, ⟨g.held.set k e', g.over⟩) := by
  obtain ⟨hinv, harcs, hover⟩ := hlive
  have hkh : g.handles[k]? = some e.2 := by
    unfold Ghost.handles; rw [List.getElem?_map, hk]; rfl
  have hset : (⟨g.held.set k e', g.over⟩ : Ghost).handles = g.handles.set k e'.2 := by
    unfold Ghost.handles; simp [List.map_set]
  refine ⟨?_, ?_, hover⟩
  · show Rep.Inv D (cellsLess D (cellsOf w) g.over) (⟨g.held.set k e', g.over⟩ : Ghost).handles
      = true
    rw [hset]
    obtain ⟨hreps, hcounts, hshares, hdisj, hsep⟩ := inv_parts hinv
    obtain ⟨p1, p2, p3, p4⟩ := parts_set (D' := D) (w := cellsLess D (cellsOf w) g.over) hkh hshape
    unfold Rep.Inv
    simp only [Bool.and_eq_true, List.all_eq_true]
    refine ⟨⟨⟨⟨fun y hy => ?_, by rw [p1]; exact hcounts⟩, by rw [p2]; exact hshares⟩,
      by rw [p3]; exact hdisj⟩, by rw [p4]; exact hsep⟩
    obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hy
    rw [List.getElem?_set] at hj
    split at hj
    · split at hj
      · cases hj; exact hrep
      · cases hj
    · exact hreps y (List.mem_of_getElem? hj)
  · have hm : (g.held.set k e').map eshape = g.held.map eshape := by
      rw [List.map_set]
      obtain ⟨hlt, hx⟩ := List.getElem?_eq_some_iff.mp hk
      have h1 : eshape e' = eshape e := by
        unfold eshape; rw [he1, hshape]
      have : (g.held.map eshape)[k]'(by simpa using hlt) = eshape e := by simp [hx]
      rw [h1, ← this, List.set_getElem_self]
    rw [← arcsOk_eshape, hm, arcsOk_eshape]
    exact harcs

theorem allInit_take : ∀ {l : List (Option U8)} {bs : List U8} (n : Nat), allInit l = some bs →
    allInit (l.take n) = some (bs.take n)
  | [], bs, n, h => by simp [allInit] at h; subst h; simp [allInit]
  | b :: l, bs, n, h => by
    cases n with
    | zero => simp [allInit]
    | succ n =>
      cases b with
      | none => simp [allInit] at h
      | some u =>
        cases hl : allInit l with
        | none => simp [allInit, hl] at h
        | some xs =>
          simp [allInit, hl] at h
          subst h
          simp [allInit, allInit_take n hl]

/-- A prefix of written bytes is written. -/
theorem bytesAt_prefix {w : World} {p : Ptr} {m m' : Nat} {bs : List U8}
    (h : bytesAt w p m = some bs) (hm : m' ≤ m) : bytesAt w p m' = some (bs.take m') := by
  by_cases h0 : m' = 0
  · subst h0; simp [bytesAt]
  · have hm0 : m ≠ 0 := by omega
    unfold bytesAt at h ⊢
    simp only [hm0, h0, ite_false] at h ⊢
    match p, h with
    | .addr _, h => simp at h
    | .into a b s o, h =>
      simp only at h ⊢
      cases hx : allocOf w a with
      | none => rw [hx] at h; cases h
      | some x =>
        rw [hx] at h
        simp only [Option.bind_some, Alloc.region] at h ⊢
        cases hc : x.content with
        | typed _ _ => rw [hc] at h; cases h
        | bytes bl =>
          simp only [hc] at h ⊢
          split at h
          · rename_i hfit
            simp only [Bool.and_eq_true, decide_eq_true_eq] at hfit
            have hfit' : (x.live && decide (o + m' ≤ bl.length)) = true := by
              simp only [Bool.and_eq_true, decide_eq_true_eq]; exact ⟨hfit.1, by omega⟩
            simp only [hfit', ite_true, Option.bind_some] at h ⊢
            have := allInit_take m' h
            rwa [List.take_take, Nat.min_eq_left hm] at this
          · cases h

theorem len_truncTo (b : IoBufMut) (n : Nat) : len (truncTo b n) = min (len b) n := by
  have h1 := b.len.val.toNat_lt
  have hs : UInt64.size = 2 ^ 64 := rfl
  have h2 : min (len b) n < UInt64.size := by unfold len; rw [hs] at *; omega
  unfold len truncTo
  exact UInt64.toNat_ofNat_of_lt' h2

/--
`truncTo_ok` of `Std/BufferLaws.lean` over the generated `IoBufMut`: after `truncate(n)` the
handle is valid with the others, it shows the first readable bytes, and its capacity holds the
same bytes. Premise: the handle is valid with `hs`. No cell is read or written.
-/
theorem truncTo_ok {w : World} {b : IoBufMut} {hs : List Handle} (n : Nat)
    (hb : Bufs w (.mut b :: hs)) :
    Bufs w (.mut (truncTo b n) :: hs)
      ∧ view w (.mut (truncTo b n)) = (view w (.mut b)).map (·.extract 0 (min (len b) n))
      ∧ ∀ k, region w (truncTo b n) k = region w b k := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH] at hrep
  obtain ⟨hb0, -, hncap, -⟩ := repMut_facts hrep
  obtain ⟨bs, hbs⟩ := Option.isSome_iff_exists.mp hb0
  have hlt := len_truncTo b n
  have hle : min (len b) n ≤ len b := Nat.min_le_left _ _
  have hpre := bytesAt_prefix hbs hle
  refine ⟨?_, ?_, fun k => by simp [region, truncTo]⟩
  · obtain ⟨rest, hk, hperm, -⟩ := held_index hbg
    have hshape : shape (Handle.mut (truncTo b n)).h = shape (Handle.mut b).h := by
      simp [Handle.h, shape, truncTo]
    have hrep' : repH D (cellsLess D (cellsOf w) g.over) (Handle.mut (truncTo b n)).h = true := by
      simp only [Handle.h, repH]
      have e1 : (truncTo b n).len.val.toNat = min (len b) n := hlt
      rw [e1]
      show repMut D _ b.ptr _ b.cap.val.toNat b.owner._0 = true
      exact repMut_len hrep (by unfold len at hle ⊢; omega) (by rw [lessOf] at hpre; rw [hpre]; rfl)
    exact ⟨⟨i, _, live_set (e' := (i, (Handle.mut (truncTo b n)).h)) hk rfl hshape hrep' hbg.1,
      hbg.2.1, rest, perm_set hk hperm⟩, by canons⟩
  · rw [lessOf, bytesAt_cellsLess] at hbs hpre
    have e1 : (truncTo b n).len.val.toNat = min (len b) n := hlt
    simp only [view, Handle.h, viewBytes, e1]
    have e2 : (truncTo b n).ptr = b.ptr := rfl
    rw [e2, hpre]
    rw [hbs]
    simp

/-- `clear_eq` of `Std/BufferLawsOps.lean`: `IoBufMut::clear` is `truncate(0)`, under any
cleanups `lent` of the caller. -/
theorem clear_eq (b : IoBufMut) {lent : List (IoBufMut → M Unit)} :
    IoBufMut.clear b lent = pure ((), truncTo b 0) := by
  unfold IoBufMut.clear truncTo
  simp
  rfl


/-- `truncate_eq` of `Std/BufferLaws.lean`: the generated `IoBufMut::truncate` sets the length
to the smaller of the length and `n`, under any cleanups `lent` of the caller: its one call
under them, `min`, returns. -/
theorem truncate_eq (b : IoBufMut) (n : Usize) {lent : List (IoBufMut → M Unit)} :
    IoBufMut.truncate b n lent = pure ((), truncTo b n.val.toNat) := by
  have h1 := b.len.val.toNat_lt
  have h2 := n.val.toNat_lt
  have hs : UInt64.size = 2 ^ 64 := rfl
  have key : (compare b.len.val n.val == Ordering.gt) =
      decide (n.val.toNat < b.len.val.toNat) := by
    show (compareOfLessAndEq b.len.val n.val == Ordering.gt) = _
    unfold compareOfLessAndEq
    by_cases h1 : b.len.val < n.val
    · have : b.len.val.toNat < n.val.toNat := UInt64.lt_iff_toNat_lt.mp h1
      simp [h1]; omega
    · by_cases h2 : b.len.val = n.val
      · simp [h2]
      · have h3 : ¬ b.len.val.toNat < n.val.toNat := fun h => h1 (UInt64.lt_iff_toNat_lt.mpr h)
        have h4 : b.len.val.toNat ≠ n.val.toNat := fun h => h2 (UInt64.toNat_inj.mp h)
        simp [h1, h2]; omega
  unfold IoBufMut.truncate truncTo
  show (pure ((), { b with len := if compare b.len.val n.val == Ordering.gt then n else b.len }) :
    M _) = _
  rw [key]
  congr 3
  apply usize_ext
  rw [UInt64.toNat_ofNat_of_lt' (by unfold len; rw [hs] at *; omega)]
  unfold len
  by_cases h : n.val.toNat < b.len.val.toNat
  · simp [h]; omega
  · simp [h]; omega

end Commonware.LawProof
