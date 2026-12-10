import Commonware.LawProof.DropBuf
import Commonware.LawProof.Trade
import Commonware.LawProof.Spared

/-!
# The law `drop_buf` over the generated `IoBuf::drop`

`drop_buf` of `Std/BufferLawsOps.lean` asks that after the drop of a valid `IoBuf` the other
handles stay valid, are spared and show the same bytes. The generated drop acts by owner word
and raw count (`DropBuf.lean`). Each case names the world after the drop and the ghost in which
the other handles stay valid:

```text
 word, raw count u          world after                  ghost after
 null                       w                            the same
 descriptor                 freeAt w a                   held without b
 native record, u = 1       freeAt (freeAt w a) r        held without b
 external record, u = 1     freeAt w2 r (Bytes drop)     held without b
 record, u >= 2, and
   a held twin              count u -> u - 1             held without b
   one token                count u -> u - 1             held without b, a reference past the
                                                         limit traded for a held token
   a from_owner share only  count u -> u - 1             held without b
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## The drop by owner word -/

/-- With a null owner word the generated `IoBuf::drop` changes nothing. -/
theorem drop_buf_null_step (b : IoBuf) {w : World}
    (hc : cellAs (T := Ptr) w b.owner._0.id = some (.addr 0)) (Q : Post Unit) :
    wp (core.marker.Destruct.drop_glue b) Q w = Q.ok () w := by
  rw [wp_drop_glue_buf_view b hc]
  exact release_view_null w b.ptr b.len Q

/-- With a record word whose raw count `u` is not 1, the generated `IoBuf::drop` takes one from
the count with `fetch_sub` and writes no other cell. -/
theorem drop_buf_down_step (b : IoBuf) {w : World} {word : Ptr} {r : Nat} {rec : RecordV}
    {u : Usize} {lk : LockState} (hc : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hrec : recordAt D w word = some (r, rec))
    (hk : w.cells[rec.refs.id]? = some ⟨Cell.enc u, lk⟩) (hu : u ≠ 1) (Q : Post Unit) :
    wp (core.marker.Destruct.drop_glue b) Q w =
      Q.ok () (w.setCell rec.refs.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩) := by
  rw [wp_drop_glue_buf_view b hc]
  unfold Owner.release_view
  simp only [drop_view_record hrec]
  rw [wp_bind, wp_drop_unless_unique hrec hk]
  simp only [hu, ite_false, Post.bind_ok, Bool.false_eq_true, wp_pure]

/-- `fetch_sub(1)` on a count cell that holds `u >= 1`, read backwards, is the count step from
`u - 1` to `u`. -/
theorem countUp_sub {w : World} {k : Nat} {u : Usize} {lk : LockState}
    (hk : w.cells[k]? = some ⟨Cell.enc u, lk⟩) (hu : 1 ≤ u.val.toNat) :
    CountUp (w.setCell k ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩) w k (u.val.toNat - 1) := by
  have hlt : k < w.cells.length := (List.getElem?_eq_some_iff.mp hk).1
  refine ⟨fun a => (allocOf_count hk a).symm, fun a => (ptr_count hk a).symm,
    by simp [World.setCell], fun c hc => ?_, ?_, ?_⟩
  · unfold countAt cellAs
    simp only [World.setCell, List.getElem?_set_ne (Ne.symm hc)]
  · unfold countAt cellAs
    simp only [World.setCell, List.getElem?_set_self hlt, Option.bind_some, Cell.dec_enc,
      Option.map_some, wrapSub_one_toNat hu]
  · unfold countAt cellAs
    simp only [hk, Option.bind_some, Cell.dec_enc, Option.map_some]
    congr 1
    omega


/-! ## A shared count stepped down -/

/-- The held entries of `BufsAt w (x :: hs) i g`, with `x` last. -/
theorem bufsAt_last {w : World} {x : Handle} {hs : List Handle} {i : Nat} {g : Ghost}
    (hbg : BufsAt w (x :: hs) i g) (hsx : x.Single := by trivial) :
    ∃ rest, g.held.Perm ((entries i hs ++ rest) ++ [(i, x.h)]) := by
  obtain ⟨-, -, rest, hp⟩ := hbg
  rw [entries_cons_single i hs hsx] at hp
  exact ⟨rest, hp.symm.trans (List.perm_append_comm (l₁ := [(i, x.h)]))⟩

/-- The case of `drop_buf` that is still open at a shared count: the step down of a record count
whose other tokens are `from_owner` shares only. It is `live_count_down` with the held twin
replaced by such a share. -/
def LiveShareDown : Prop :=
  ∀ {w w' : World} {g : Ghost} {rest : List (Nat × H)} {i : Nat} {p : Ptr} {n : Nat}
    {c : Atomic Ptr} {word : Ptr} {r : Nat} {rec : RecordV} {u : Nat},
    Live D (w, g) → g.held = rest ++ [(i, .buf p n c)] →
    cellAs (T := Ptr) w c.id = some word → recordAt D w word = some (r, rec) →
    2 ≤ tokens D (lessOf w g) g.handles r → (∀ z ∈ rest.map (·.2), wordOf w z ≠ some word) →
    CountUp w' w rec.refs.id u → Live D (w', ⟨rest, g.over⟩)

/--
`drop_buf` at a record word whose raw count `u` is not 1: the drop takes one from the count,
and the other handles stay valid, are spared and keep their views. A held twin of `b` keeps the
record (`live_count_down`). When `b` is the record's only token, a reference past the limit
holds the rest of the count and becomes a held token (`live_release_over`). The third case,
other tokens that are `from_owner` shares only, is the premise `LiveShareDown`.
Premises: `b` is valid with `hs`, its owner cell holds `word`, which names record `r`, whose
count cell holds `u`.
Outcomes: ok only.
-/
theorem drop_buf_down (hshare : LiveShareDown) {w : World} {b : IoBuf} {hs : List Handle}
    {i : Nat} {g : Ghost} {word : Ptr} {r : Nat} {rec : RecordV} {u : Usize} {lk : LockState}
    (hbg : BufsAt w (.buf b :: hs) i g) (hcw : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hrec : recordAt D w word = some (r, rec))
    (hk : w.cells[rec.refs.id]? = some ⟨Cell.enc u, lk⟩) (hu : u ≠ 1)
    (hcs : Canons hs := by canons) :
    wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' } w := by
  rw [drop_buf_down_step b hcw hrec hk hu]
  refine ⟨?_, spared_count hk hs, unmoved_count hk hs⟩

  -- The count that Live reads is the token count: b is one, so u is at least 1.
  have hR := raisedTo_lessOf w g
  have hrecL : recordAt D (lessOf w g) word = some (r, rec) := by
    rw [← recordAt_shape hR.1]; exact hrec
  have hcwL : cellAs (T := Ptr) (lessOf w g) b.owner._0.id = some word := by
    unfold lessOf; rw [cellAs_ptr_cellsLess]; exact hcw
  have hmem : (Handle.buf b).h ∈ g.handles :=
    List.mem_map.mpr ⟨_, held_of_bufsAt hbg (List.mem_cons_self ..), rfl⟩
  have hwb : word ∈ g.handles.filterMap (wordOf (lessOf w g)) :=
    List.mem_filterMap.mpr ⟨_, hmem, hcwL⟩
  have htok : countAt (lessOf w g) rec.refs = some (tokens D (lessOf w g) g.handles r) :=
    countsOk_word (inv_parts hbg.1.1).2.1 hwb hrecL
  obtain ⟨⟨b0, s0, hword⟩, -, -⟩ := recordAt_spec hrec
  have hpos : 1 ≤ tokens D (lessOf w g) g.handles r := by
    have : 0 < (g.handles.filter fun y => recordId (wordOf (lessOf w g) y) == some r).length :=
      List.length_filter_pos_iff.mpr ⟨_, hmem, by simp [Handle.h, wordOf, hcwL, hword, recordId]⟩
    unfold tokens; omega
  have hraw : countAt (lessOf w g) rec.refs =
      some (u.val.toNat - overIn D (cellsOf w) g.over rec.refs.id) := by
    unfold lessOf; rw [countAt_cellsLess]
    simp [countAt, cellAs, hk, Cell.dec_enc]
  rw [hraw, Option.some.injEq] at htok
  have hu1 : 1 ≤ u.val.toNat := by omega
  have hCU := countUp_sub hk hu1

  -- The ghost with b held last.
  obtain ⟨rest, hperm⟩ := bufsAt_last hbg
  obtain ⟨g1, hg1⟩ : ∃ g1 : Ghost,
      g1 = ⟨(entries i hs ++ rest) ++ [(i, (Handle.buf b).h)], g.over⟩ := ⟨_, rfl⟩
  have hl1 : Live D (w, g1) := by rw [hg1]; exact live_perm hbg.1 hperm
  have hheld1 : g1.held = (entries i hs ++ rest) ++ [(i, .buf b.ptr b.len.val.toNat b.owner._0)] :=
    by rw [hg1]; rfl
  have hover1 : g1.over = g.over := by rw [hg1]
  have hh1 : g1.handles.Perm g.handles := by
    rw [hg1]; exact (hperm.map (·.2)).symm
  have hless1 : lessOf w g1 = lessOf w g := by unfold lessOf; rw [hover1]
  have htok1 : tokens D (lessOf w g1) g1.handles r = tokens D (lessOf w g) g.handles r := by
    rw [hless1]; exact tokens_perm hh1 r
  have hnot : ∀ held : List (Nat × H), ¬ OverBy i (w.setCell rec.refs.id
      ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩, ⟨held, g1.over⟩) := by
    rintro held ⟨h, hm⟩
    exact hbg.2.1 ⟨h, by rw [← hover1]; exact hm⟩
  by_cases hz : ∃ z ∈ (entries i hs ++ rest).map (·.2), wordOf w z = some word
  · -- A held twin keeps the record.
    obtain ⟨z, hz, hzw⟩ := hz
    have hzm : ∀ p n cap wd, z ≠ .bufMut p n cap wd := by
      -- A held IoBufMut asks its record count be 1, but it and b are two tokens.
      rintro p n cap wd rfl
      have hwd : wd = word := Option.some.inj hzw
      rw [← hwd] at hrecL hword hcwL
      have hhand : g1.handles = (entries i hs ++ rest).map (·.2) ++ [(Handle.buf b).h] := by
        rw [hg1]; simp [Ghost.handles]
      have hzg : _ ∈ g.handles := hh1.subset (by rw [hhand]; exact List.mem_append_left _ hz)
      have hc1 : countAt (lessOf w g) rec.refs = some 1 :=
        (repMut_count ((inv_parts hbg.1.1).1 _ hzg) hrecL).1
      rw [hraw, Option.some.injEq] at hc1
      obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hz
      have hjlt := (List.getElem?_eq_some_iff.mp hj).1
      have h2 := tokens_two (D' := D) (w := lessOf w g1) (l := g1.handles) (r := r)
        (y := .bufMut p n cap wd) (z := (Handle.buf b).h) (k := j)
        (j := ((entries i hs ++ rest).map (·.2)).length)
        (by rw [hhand, List.getElem?_append_left hjlt]; exact hj)
        (by rw [hhand]; simp)
        (by omega)
        (by simp [wordOf, hword, recordId])
        (by simp [Handle.h, wordOf, hless1, hcwL, hword, recordId])
      rw [htok1] at h2
      omega
    have hl' := live_count_down (g := g1) hl1 hheld1 hcw hrec hz hzw hzm hCU
    exact ⟨⟨i, _, hl', hnot _, rest, List.Perm.refl _⟩, by canons⟩
  · by_cases h1 : tokens D (lessOf w g) g.handles r = 1
    · -- b is the only token: a reference past the limit holds the rest of the count.
      have hu' : u.val.toNat ≠ 1 := fun e => hu (by
        obtain ⟨v⟩ := u
        congr 1
        exact UInt64.toNat_inj.mp e)
      have hov : 0 < overIn D (cellsOf w) g1.over rec.refs.id := by rw [hover1]; omega
      obtain ⟨o, ho, hoc⟩ := exists_over_of_pos hov
      have hv : tokens D (cellsLess D (cellsOf w) g1.over) g1.handles r ≤ isizeMax := by
        show tokens D (lessOf w g1) g1.handles r ≤ isizeMax
        rw [htok1, h1]; decide
      have hl' := live_release_over (g := g1) hl1 hheld1 hcw hrec ho hoc hv hCU
      refine ⟨⟨i, _, hl', ?_, rest ++ [(o.1, .token word)], by rw [List.append_assoc]⟩, by canons⟩
      rintro ⟨h, hm⟩
      exact hbg.2.1 ⟨h, by rw [← hover1]; exact List.mem_of_mem_erase hm⟩
    · -- Other tokens are from_owner shares only.
      have hl' := hshare (g := g1) hl1 hheld1 hcw hrec (by rw [htok1]; omega)
        (fun z hz' hzw => hz ⟨z, hz', hzw⟩) hCU
      exact ⟨⟨i, _, hl', hnot _, rest, List.Perm.refl _⟩, by canons⟩


/-! ## The law from its open cases -/

/-- An open case of `drop_buf`: the owner word is a descriptor. -/
def DropBufDesc : Prop :=
  ∀ {w : World} {b : IoBuf} {hs : List Handle} {i : Nat} {g : Ghost} {d : Nat},
    BufsAt w (.buf b :: hs) i g → cellAs (T := Ptr) w b.owner._0.id = some (.addr d) →
    d % 2 = 1 → Canons hs →
    wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' } w

/-- An open case of `drop_buf`: the owner word names a native record whose raw count is 1. -/
def DropBufNativeOne : Prop :=
  ∀ {w : World} {b : IoBuf} {hs : List Handle} {i : Nat} {g : Ghost} {word : Ptr} {r : Nat}
    {refs : Atomic Usize} {base : Ptr} {l : Layout},
    BufsAt w (.buf b :: hs) i g → cellAs (T := Ptr) w b.owner._0.id = some word →
    recordAt D w word = some (r, ⟨refs, .native base l⟩) → countAt w refs = some 1 →
    Canons hs → wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' } w

/-- An open case of `drop_buf`: the owner word names an external record whose raw count is 1. -/
def DropBufExternalOne : Prop :=
  ∀ {w : World} {b : IoBuf} {hs : List Handle} {i : Nat} {g : Ghost} {word : Ptr} {r : Nat}
    {refs : Atomic Usize} {bs : Bytes},
    BufsAt w (.buf b :: hs) i g → cellAs (T := Ptr) w b.owner._0.id = some word →
    recordAt D w word = some (r, ⟨refs, .external bs⟩) → countAt w refs = some 1 →
    Canons hs → wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' } w

/--
`drop_buf` of `Std/BufferLawsOps.lean` over the generated `IoBuf::drop`, from its four open
cases: the other handles stay valid, are spared and show the same bytes. The null word and a
shared count with a held twin or a single token are proved here. The case split by owner word
and raw count is the one of `drop_buf_cases`, and it is exhaustive for a valid handle.
Premises: the four open cases, and the handle is valid with `hs`.
Outcomes: ok only, in every case the premises leave.
-/
theorem drop_buf_of (hdesc : DropBufDesc) (hone : DropBufNativeOne)
    (hext : DropBufExternalOne) (hshare : LiveShareDown) {w : World} {b : IoBuf}
    {hs : List Handle} (hb : Bufs w (.buf b :: hs)) :
    wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' } w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep : repH D (lessOf w g) (Handle.buf b).h = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  have hR := raisedTo_lessOf w g
  unfold Handle.h repH at hrep
  obtain ⟨word, hcw0, hrb⟩ := any_some_of hrep
  have hcw : cellAs (T := Ptr) w b.owner._0.id = some word := by
    rw [← cellAs_ptr_cellsLess D w g.over]; exact hcw0
  unfold repBuf at hrb
  rcases Bool.or_eq_true_iff.mp hrb with hcore | hxt
  · rcases (repBufCore_facts hcore).raise hR with rfl | ⟨d, a, bb, s, o, x, bl, rfl, -, hd, -⟩ |
      ⟨r, refs, a, bb, l, xa, u, bl, hrec, hu, -⟩
    · rw [drop_buf_null_step b hcw]
      exact ⟨forget ⟨⟨i, g, hbg⟩, by canons⟩, spared_refl hs w, fun _ _ => rfl⟩
    · exact hdesc hbg hcw hd hcn.tail
    · obtain ⟨lk, hlk⟩ := usize_holds hu
      by_cases h1 : u = 1
      · subst h1
        exact hone hbg hcw hrec (by simp [countAt, hu]; rfl) hcn.tail
      · exact drop_buf_down hshare hbg hcw hrec hlk h1
  · cases hrecL : recordAt D (lessOf w g) word with
    | none => rw [hrecL] at hxt; cases hxt
    | some e =>
      obtain ⟨r, refs, st⟩ := e
      cases st with
      | native _ _ => rw [hrecL] at hxt; cases hxt
      | external bs =>
        rw [hrecL] at hxt
        simp only [Bool.and_eq_true] at hxt
        obtain ⟨⟨⟨⟨-, hco⟩, -⟩, -⟩, -⟩ := hxt
        have hrec : recordAt D w word = some (r, ⟨refs, .external bs⟩) := by
          rw [recordAt_shape hR.1]; exact hrecL
        obtain ⟨k, hk, -⟩ := any_some_of hco
        obtain ⟨k', hk', -⟩ := hR.2 refs k hk
        unfold countAt at hk'
        obtain ⟨u, hu, -⟩ := Option.map_eq_some_iff.mp hk'
        obtain ⟨lk, hlk⟩ := usize_holds hu
        by_cases h1 : u = 1
        · subst h1
          exact hext hbg hcw hrec (by simp [countAt, hu]; rfl) hcn.tail
        · exact drop_buf_down hshare hbg hcw hrec hlk h1

end Commonware.LawProof
