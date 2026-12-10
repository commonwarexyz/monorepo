import Commonware.LawProof.PromoteOwner
import Commonware.LawProof.DropBuf

/-!
# `Clone for IoBuf` over the generated code

The generated `IoBuf::clone` reads the owner word (`OwnerCell::load`, Acquire), takes a reference
for the new handle (`IoBuf::retain`) and stores the word in a new owner cell (`OwnerCell::new`).

```text
 word in the cell    retain                                    then
 empty               nothing                                   new cell with the empty word
 record, count u     fetch_add(1): u -> u + 1, abort when      new cell with the record word
                     u > MAX_REFCOUNT (after the increment)
 descriptor          promote: a record with count 2 takes      new cell with the record word
                     over the block and replaces the word
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## Stepping the generated code -/

/-- The generated `OwnerCell::load` reads the word in the cell. Ok only. -/
theorem wp_owner_load {w : World} (cc : OwnerCell) {word : Ptr}
    (hc : cellAs (T := Ptr) w cc._0.id = some word) (Q : Post Owner) :
    wp (OwnerCell.load cc) Q w = Q.ok ⟨word⟩ w := by
  unfold OwnerCell.load
  rw [wp_bind, Atomic.wp_load_ord]
  have hv : (core.sync.atomic.Ordering.Acquire).toSync.validLoad = true := rfl
  simp only [hv, Bool.true_eq_false, false_implies, and_true, forall_const]
  rw [Atomic.wp_load, wp_readCell]
  unfold cellAs at hc
  rw [hc]
  simp

/-- The generated `OwnerCell::new`: a new cell that holds the word. Ok only. -/
theorem wp_owner_new {w : World} (word : Ptr) (Q : Post OwnerCell) :
    wp (OwnerCell.new ⟨word⟩) Q w =
      Q.ok ⟨⟨w.cells.length⟩⟩ (w.addCell ⟨Cell.enc word, .free⟩) := by
  unfold OwnerCell.new
  simp only [wp_bind, Atomic.wp_new, Post.bind_ok, wp_pure]

/-- The generated `clone_shared` of the empty word does nothing. -/
theorem clone_shared_null : Owner.clone_shared ⟨.addr 0⟩ = pure () := by
  unfold Owner.clone_shared
  simp [is_empty_eq, Ptr.address]

/-- The world after `fetch_add(1)` on count cell `k` that holds `u`. -/
def upAt (w : World) (k : Nat) (u : Usize) (lk : LockState) : World :=
  w.setCell k ⟨Cell.enc (Atomic.wrapAdd u (1 : Usize)), lk⟩

theorem upAt_length (w : World) (k : Nat) (u : Usize) (lk : LockState) :
    (upAt w k u lk).cells.length = w.cells.length := by
  simp [upAt, World.setCell]

/-- The generated `clone_shared` of a record word whose count cell holds `u`: `fetch_add(1)`, then an
abort when `u` is above `MAX_REFCOUNT`. Ok or crash: no panic, no UB, no divergence. -/
theorem wp_clone_shared_record {w : World} {word : Ptr} {r : Nat} {rv : RecordV} {u : Usize}
    {lk : LockState} (hrec : recordAt D w word = some (r, rv))
    (hk : w.cells[rv.refs.id]? = some ⟨Cell.enc u, lk⟩) (Q : Post Unit) :
    wp (Owner.clone_shared ⟨word⟩) Q w =
      if isizeMax < u.val.toNat then Q.crash (upAt w rv.refs.id u lk)
      else Q.ok () (upAt w rv.refs.id u lk) := by
  obtain ⟨b, x, val, rg, rfl, hx, hl, hb, hh, hy, hc, hd, hrefs, -⟩ := record_val hrec
  have gf : ∀ Q' : Post (core.sync.atomic.Atomic Usize),
      wp (Ref.get (Ref.field (Ref.ofPtr (R := Record) RECORD_TAG (.into r b 40 0))
        fun v => v.refs)) Q' w = Q'.ok rg.refs w := fun Q' => by
    rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  rw [← hrefs] at hk
  unfold Owner.clone_shared Owner.refs Owner.record
  simp only [is_empty_record hrec, pure_bind, Bool.false_eq_true, ite_false]
  rw [wp_bind, gf]
  simp only [Post.bind_ok]
  rw [wp_bind, core.sync.atomic.Atomic_Usize.fetch_add_eq, Atomic.wp_fetch_add_of_holds hk]
  simp only [Post.bind_ok, upAt, hrefs]
  have hgt : Usize.gt u (9223372036854775807 : Usize) = decide (isizeMax < u.val.toNat) := by
    have h1 : RInt.toInt u = (u.val.toNat : Int) := rfl
    have h2 : RInt.toInt (9223372036854775807 : Usize) = 9223372036854775807 := rfl
    have hm : isizeMax = 9223372036854775807 := rfl
    rw [hm]
    simp only [Usize.gt, RInt.gt, h1, h2, gt_iff_lt]
    exact decide_eq_decide.mpr (by constructor <;> intro h <;> omega)
  rw [hgt]
  by_cases h : isizeMax < u.val.toNat
  · simp [h]
  · simp [h]

/-- The generated `IoBuf::retain` with a record word: the count step of `clone_shared`. -/
theorem wp_retain_record {w : World} {b : IoBuf} {word : Ptr} {r : Nat} {rv : RecordV} {u : Usize}
    {lk : LockState} (hc : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hrec : recordAt D w word = some (r, rv)) (hk : w.cells[rv.refs.id]? = some ⟨Cell.enc u, lk⟩)
    (Q : Post Owner) :
    wp (IoBuf.retain b) Q w =
      if isizeMax < u.val.toNat then Q.crash (upAt w rv.refs.id u lk)
      else Q.ok ⟨word⟩ (upAt w rv.refs.id u lk) := by
  unfold IoBuf.retain
  rw [wp_bind, wp_owner_load _ hc]
  simp only [Post.bind_ok]
  rw [wp_bind, descriptor_record hrec, wp_pure]
  simp only [Post.bind_ok]
  rw [wp_bind, wp_clone_shared_record hrec hk]
  by_cases h : isizeMax < u.val.toNat <;> simp [h]

/-- The generated `IoBuf::retain` with the empty word takes nothing. Ok only. -/
theorem wp_retain_null {w : World} {b : IoBuf} (hc : cellAs (T := Ptr) w b.owner._0.id = some (.addr 0))
    (Q : Post Owner) : wp (IoBuf.retain b) Q w = Q.ok ⟨.addr 0⟩ w := by
  unfold IoBuf.retain
  rw [wp_bind, wp_owner_load _ hc]
  simp only [Post.bind_ok]
  rw [wp_bind, descriptor_eq, wp_pure]
  simp only [Post.bind_ok, Ptr.address]
  simp [clone_shared_null]

/-- The generated clone with a record word whose raw count is `u`: one more reference and a new
owner cell, or the abort after the increment when `u` is above `MAX_REFCOUNT`. -/
theorem wp_clone_record {w : World} {b : IoBuf} {word : Ptr} {r : Nat} {rv : RecordV} {u : Usize}
    {lk : LockState} (hc : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hrec : recordAt D w word = some (r, rv)) (hk : w.cells[rv.refs.id]? = some ⟨Cell.enc u, lk⟩)
    (Q : Post IoBuf) :
    wp (core.clone.Clone.clone b) Q w =
      if isizeMax < u.val.toNat then Q.crash (upAt w rv.refs.id u lk)
      else Q.ok ⟨b.ptr, b.len, ⟨⟨w.cells.length⟩⟩⟩
        ((upAt w rv.refs.id u lk).addCell ⟨Cell.enc word, .free⟩) := by
  show wp (IoBuf.Clone.clone b) Q w = _
  unfold IoBuf.Clone.clone
  rw [wp_bind, wp_retain_record hc hrec hk]
  by_cases h : isizeMax < u.val.toNat
  · simp [h]
  · simp only [h, ite_false, Post.bind_ok]
    rw [wp_bind, wp_owner_new, upAt_length]
    simp

/-- The generated clone with the empty word: a new owner cell with the empty word. Ok only. -/
theorem wp_clone_null {w : World} {b : IoBuf} (hc : cellAs (T := Ptr) w b.owner._0.id = some (.addr 0))
    (Q : Post IoBuf) :
    wp (core.clone.Clone.clone b) Q w =
      Q.ok ⟨b.ptr, b.len, ⟨⟨w.cells.length⟩⟩⟩ (w.addCell ⟨Cell.enc (Ptr.addr 0), .free⟩) := by
  show wp (IoBuf.Clone.clone b) Q w = _
  unfold IoBuf.Clone.clone
  rw [wp_bind, wp_retain_null hc]
  simp only [Post.bind_ok]
  rw [wp_bind, wp_owner_new]
  simp

/-! ## What the clone leaves -/

/-- A new cell at the end keeps what a call spared, when the footprint's cells exist. -/
theorem spared_grow {hs : List Handle} {w w1 w2 : World} (h : Spared hs w w1) (hg : Grows w1 w2)
    (hlt : ∀ c ∈ foot w hs, c < w.cells.length) : Spared hs w w2 := by
  obtain ⟨hlen, hs⟩ := h
  refine ⟨by rw [hg.length]; omega, fun c hc => ?_⟩
  have hc1 : c < w1.cells.length := Nat.lt_of_lt_of_le (hlt c hc) hlen
  rcases hs c hc with e | ⟨h1, h2, h3⟩
  · exact .inl ((hg.cell_lt hc1).trans e)
  · refine .inr ⟨h1, ?_, by rw [hg.cell_lt hc1]; exact h3⟩
    rw [hg.usize]
    exact h2

/-- A call that keeps every allocation moves no view. -/
theorem unmoved_of_alloc {hs : List Handle} {w w' : World} (ha : ∀ a, allocOf w' a = allocOf w a) :
    Unmoved hs w w' :=
  unmoved_of_parts fun _ _ e _ => viewBytes_shape ha e

/-- The raw count cell of a record that a held handle names holds a `usize`. -/
theorem raw_count {w : World} {g : Ghost} (hl : Live D (w, g)) {x : H} (hx : x ∈ g.handles)
    {word : Ptr} (hxw : wordOf w x = some word) {r : Nat} {rv : RecordV}
    (hrec : recordAt D w word = some (r, rv)) :
    ∃ (u : Usize) (lk : LockState), w.cells[rv.refs.id]? = some ⟨Cell.enc u, lk⟩ := by
  have hinv := hl.1
  change Rep.Inv D (cellsLess D (cellsOf w) g.over) g.handles = true at hinv
  have hwW : ∀ h, wordOf (cellsLess D (cellsOf w) g.over) h = wordOf w h := fun h => by
    cases h <;> simp only [wordOf, cellAs_ptr_cellsLess]
  have hrec' : recordAt D (cellsLess D (cellsOf w) g.over) word = some (r, rv) := by
    rw [recordAt_shape (allocOf_cellsLess D w g.over)]; exact hrec
  have hco := countsOk_word (inv_parts hinv).2.1
    (List.mem_filterMap.mpr ⟨x, hx, (hwW x).trans hxw⟩) hrec'
  rw [countAt_cellsLess] at hco
  cases hcu : countAt w rv.refs with
  | none => rw [hcu] at hco; cases hco
  | some v =>
    unfold countAt at hcu
    cases hu : cellAs (T := Usize) w rv.refs.id with
    | none => rw [hu] at hcu; cases hcu
    | some u =>
      obtain ⟨lk, hk⟩ := usize_holds hu
      exact ⟨u, lk, hk⟩

/-- The postcondition of `clone_spared` in `Std/BufferLawsOps.lean`. -/
def clonePost (w : World) (b : IoBuf) (hs : List Handle) : Post IoBuf where
  ok c w' := Bufs w' (.buf c :: .buf b :: hs) ∧ view w' (.buf c) = view w (.buf b)
    ∧ Spared hs w w' ∧ Unmoved (.buf b :: hs) w w'
  crash w' := Stays (foot w [.buf b]) w w'

/-- The entries after a clone: the new handle joins task `i`'s. -/
theorem clone_perm {i : Nat} {hs : List Handle} {rest held : List (Nat × H)} {z : Handle}
    (hp : (entries i hs ++ rest).Perm held) (hsz : z.Single := by trivial) :
    (entries i (z :: hs) ++ rest).Perm (held ++ [(i, z.h)]) := by
  rw [entries_cons_single i hs hsz]
  exact (List.perm_append_singleton _ _).symm.trans (hp.append_right _)

/-- `clone_spared` when the cell of `b` holds a record word. -/
theorem clone_spared_record {w : World} {b : IoBuf} {hs : List Handle} {i : Nat} {g : Ghost}
    (hb : BufsAt w (.buf b :: hs) i g) {word : Ptr} {r : Nat} {rv : RecordV}
    (hc : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hrec : recordAt D w word = some (r, rv))
    (hcs : Canons hs := by canons) : wp (core.clone.Clone.clone b) (clonePost w b hs) w := by
  have hx : (i, (Handle.buf b).h) ∈ g.held := held_of_bufsAt hb (List.mem_cons_self ..)
  have hxl : (Handle.buf b).h ∈ g.handles := List.mem_map.mpr ⟨_, hx, rfl⟩
  have hxw : wordOf w (Handle.buf b).h = some word := hc
  obtain ⟨u, lk, hk⟩ := raw_count hb.1 hxl hxw hrec
  have hlt := foot_lt ⟨⟨i, g, hb⟩, by canons⟩
  have hlt' : ∀ c ∈ foot w hs, c < w.cells.length := fun c hc =>
    hlt c (List.mem_append_right _ hc)
  obtain ⟨hl, ho, rest, hp⟩ := hb
  rw [wp_clone_record hc hrec hk]
  split
  · exact stays_count _ (by
      simp only [foot, footOf, List.flatMap_cons, List.flatMap_nil, List.append_nil]
      exact count_in_footH hxw hrec (fun _ e => nomatch e))
  · rename_i hle
    have hu : u.val.toNat + 1 < 2 ^ 64 := by
      have : u.val.toNat ≤ isizeMax := Nat.le_of_not_lt hle
      unfold isizeMax at this
      omega
    have hup := countUp_fetch_add hk hu
    have hl1 := live_count_up hl hx hxw (fun _ _ _ _ e => nomatch e) hrec hup
      (Nat.le_of_not_lt hle)
    have hcw : cellAs (T := Ptr) (upAt w rv.refs.id u lk) b.owner._0.id = some word := by
      unfold upAt; rw [ptr_count hk]; exact hc
    have hd : isDesc (some word) = false := by
      obtain ⟨⟨b0, s0, rfl⟩, -, -⟩ := recordAt_spec hrec
      rfl
    have hl2 := live_new_owner (g' := ⟨g.held ++ [(i, .buf b.ptr b.len.val.toNat
        ⟨w.cells.length⟩)], g.over⟩) (held := g.held) (lk := .free) hl1 rfl
      (by simp [World.setCell]) rfl (List.mem_map.mpr ⟨_, hx, rfl⟩) hcw hd (fun _ h => h) rfl
    have ha : ∀ a, allocOf ((upAt w rv.refs.id u lk).addCell ⟨Cell.enc word, .free⟩) a =
        allocOf w a := fun a => by
      rw [(grows_addCell _ word .free).alloc]; unfold upAt; exact allocOf_count hk a
    refine ⟨⟨⟨i, _, hl2, ho, rest, clone_perm hp⟩, by canons⟩, ?_, ?_, unmoved_of_alloc ha⟩
    · simp only [view]
      rw [viewBytes_shape ha]
      rfl
    · exact spared_grow (spared_count hk hs) (grows_addCell _ word .free) hlt'

/-- `clone_spared` when the cell of `b` holds the empty word. -/
theorem clone_spared_null {w : World} {b : IoBuf} {hs : List Handle} {i : Nat} {g : Ghost}
    (hb : BufsAt w (.buf b :: hs) i g) (hc : cellAs (T := Ptr) w b.owner._0.id = some (.addr 0))
    (hcs : Canons hs := by canons) : wp (core.clone.Clone.clone b) (clonePost w b hs) w := by
  have hx : (i, (Handle.buf b).h) ∈ g.held := held_of_bufsAt hb (List.mem_cons_self ..)
  have hxl : (Handle.buf b).h ∈ g.handles := List.mem_map.mpr ⟨_, hx, rfl⟩
  have hlt := foot_lt ⟨⟨i, g, hb⟩, by canons⟩
  have hlt' : ∀ c ∈ foot w hs, c < w.cells.length := fun c hc =>
    hlt c (List.mem_append_right _ hc)
  obtain ⟨hl, ho, rest, hp⟩ := hb
  rw [wp_clone_null hc]
  have hl2 := live_new_null (g' := ⟨g.held ++ [(i, .buf b.ptr b.len.val.toNat
      ⟨w.cells.length⟩)], g.over⟩) (lk := .free) hl rfl rfl hxl hc (fun _ h => h) rfl
  have hg := grows_addCell w (.addr 0) .free
  refine ⟨⟨⟨i, _, hl2, ho, rest, clone_perm hp⟩, by canons⟩, ?_, ?_, unmoved_of_alloc hg.alloc⟩
  · simp only [view]
    rw [viewBytes_shape hg.alloc]
    rfl
  · exact spared_grow ⟨Nat.le_refl _, fun _ _ => .inl rfl⟩ hg hlt'

end Commonware.LawProof
