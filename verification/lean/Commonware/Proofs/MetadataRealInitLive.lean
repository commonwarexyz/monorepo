import Commonware.Proofs.MetadataRealInitNorm

/-!
# The handle `init` returns is live

```text
 copy i at the end      wrapper wr, map m, opened with bytes b, its buffer shows sb
   Valid                sb = b, wr.version and m are those of copyOf b
   Invalid, reset       wr is empty, sb and the blob are empty, copyOf b is the empty copy too

 cursor                 1 exactly when the right version is strictly higher
 next_version           version of blobs[cursor] + 1
 key_order_changed      next_version, above both versions: no copy needs to be fresh
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Wrapper Info Loaded)
open Commonware.Std.Collections (lookup)

/-- Copy `i` at the end of `init`: the wrapper and the map of a copy opened with `bytes`, whose
buffer shows `sb`. -/
structure Final (d : Disk) (part : String) (i : Nat) (bytes sb : Bytes) (m : MapS)
    (wr : Wrapper SBlob U64) : Prop where
  held : Held d part i wr.blob sb
  size : sb.size < 2 ^ 63
  modified : wr.modified.items = []
  version : wr.version = (copyOf bytes).1
  view : copyOf sb = copyOf bytes
  entries : m.entries = (copyOf bytes).2
  /-- The copy loaded or was reset: it does not verify and fail to decode. -/
  loads : image bytes ≠ .corrupt
  /-- A reopen loads the bytes the buffer shows. -/
  shows : Loads sb
  /-- The buffer shows the opened bytes, or none when the copy failed validation and was
  reset. -/
  kept : sb = bytes ∨ (image bytes = .invalid ∧ sb = #[])

variable {d : Disk} {part : String} {i : Nat} {b : Blob} {bytes : Bytes} {m : MapS}
  {wr : Wrapper SBlob U64}

/-- A copy that loaded: its buffer shows the bytes. -/
theorem Final.of_valid {w : World} (hh : Held d part i b bytes)
    (hl : LoadedAs w b bytes (.Valid m wr)) : Final d part i bytes bytes m wr := by
  obtain ⟨ver, raw, himg, hm, hb, hv, hmod, -, hfit⟩ := hl
  have hc : copyOf bytes = (ver, insertAll raw) := by simp [copyOf, himg]
  exact ⟨by rw [hb]; exact hh, hfit, hmod, by rw [hv, hc], rfl, by rw [hm, hc],
    by rw [himg]; exact (fun h => nomatch h), ⟨ver, raw, himg⟩, .inl rfl⟩

/-- The buffer of a copy that loaded shows its bytes. -/
theorem LoadedAs.view {w : World} (hl : LoadedAs w b bytes (.Valid m wr)) :
    Buf.view w (.mut wr.data) = some bytes := by
  obtain ⟨-, -, -, -, -, -, -, h, -⟩ := hl
  exact h

/-- A copy that loaded does not fail validation. -/
theorem LoadedAs.not_invalid {w : World} (hl : LoadedAs w b bytes (.Valid m wr)) :
    image bytes ≠ .invalid := by
  obtain ⟨ver, raw, himg, -⟩ := hl
  rw [himg]
  exact fun h => nomatch h

/-- A copy that failed validation and was reset: an empty wrapper, whose buffer shows no
byte. -/
theorem Final.of_reset (hh : Held d part i b #[]) (himg : image bytes = .invalid)
    (hm : m.entries = []) (hb : wr.blob = b) (hver : wr.version = 0)
    (hmod : wr.modified.items = []) : Final d part i bytes #[] m wr := by
  have hc : copyOf bytes = (0, []) := copyOf_invalid himg
  exact ⟨by rw [hb]; exact hh, by simp, hmod, by rw [hc, hver], by rw [hc, copyOf_empty],
    by rw [hm, hc], by rw [himg]; exact (fun h => nomatch h), ⟨0, [], image_empty⟩,
    .inr ⟨himg, rfl⟩⟩

/-- The entries of a copy have strictly ascending keys. -/
theorem copyOf_sorted (bytes : Bytes) : ((copyOf bytes).2.map Prod.fst).Pairwise (· < ·) := by
  unfold copyOf
  split
  · exact insertAll_sorted_keys _
  · simp

/-- How `init` picks: the right copy only with the strictly higher version, and the next
version is one above the version of the picked copy. -/
def Picked (s : InnerS) (bytes0 bytes1 : Bytes) (m0 m1 : MapS) : Prop :=
  (cur s = 0 ∧ ¬(copyOf bytes0).1 < (copyOf bytes1).1 ∧ s.map = m0 ∧
      s.state.next_version.toNat = (copyOf bytes0).1.toNat + 1) ∨
    (cur s = 1 ∧ (copyOf bytes0).1 < (copyOf bytes1).1 ∧ s.map = m1 ∧
      s.state.next_version.toNat = (copyOf bytes1).1.toNat + 1)

variable {w' : World} {s : InnerS} {bytes0 bytes1 sb0 sb1 : Bytes} {m0 m1 : MapS}
  {wr0 wr1 : Wrapper SBlob U64}

/-- The bytes the buffers of the copies of a handle with blobs `#[wr0, wr1]` show. -/
theorem copiesOf_two {w : World} (hblobs : s.state.blobs = #[wr0, wr1])
    (hv0 : Buf.view w (.mut wr0.data) = some sb0) (hv1 : Buf.view w (.mut wr1.data) = some sb1)
    {i : Nat} (hi : i < 2) : copiesOf w s i = if i = 0 then sb0 else sb1 := by
  rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
  · simp [copiesOf, copy, hblobs, hv0]
  · simp [copiesOf, copy, hblobs, hv1]

/-- The handle built from two final copies is valid in a world where their buffers show the
bytes of the copies. -/
theorem valid_of_final (F0 : Final d s.partition 0 bytes0 sb0 m0 wr0)
    (F1 : Final d s.partition 1 bytes1 sb1 m1 wr1) (hblobs : s.state.blobs = #[wr0, wr1])
    (hkoc : s.state.key_order_changed = s.state.next_version)
    (hsel : Picked s bytes0 bytes1 m0 m1) {w : World}
    (hv0 : Buf.view w (.mut wr0.data) = some sb0) (hv1 : Buf.view w (.mut wr1.data) = some sb1) :
    Valid w s := by
  refine ValidAt.congr (cb := fun i => if i = 0 then sb0 else sb1) ?_
    fun i hi => copiesOf_two hblobs hv0 hv1 hi
  have c0 : copy s 0 = wr0 := by simp [copy, hblobs]
  have c1 : copy s 1 = wr1 := by simp [copy, hblobs]
  have hsize : ∀ i, i < 2 → (if i = 0 then sb0 else sb1).size < 2 ^ 63 := by
    intro i hi
    rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
    · exact F0.size
    · exact F1.size
  have hver : ∀ i, i < 2 → (copyOf (if i = 0 then sb0 else sb1)).1 = (copy s i).version := by
    intro i hi
    rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
    · rw [ite_eq_left rfl, c0, F0.view, F0.version]
    · rw [ite_eq_right (by decide), c1, F1.view, F1.version]
  have hloads : ∀ i, i < 2 → Loads (if i = 0 then sb0 else sb1) := by
    intro i hi
    rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
    · exact F0.shows
    · exact F1.shows
  rcases hsel with ⟨hc, hlt, hm, hn⟩ | ⟨hc, hlt, hm, hn⟩
  · have hle := UInt64.le_iff_toNat_le.mp (UInt64.not_lt.mp hlt)
    refine ⟨by rw [hblobs]; rfl, by omega, by rw [hm, F0.entries]; exact copyOf_sorted _,
      by rw [hc, c0, F0.version]; exact hn, ?_, .inr ?_, by rw [hkoc]; exact UInt64.le_refl _,
      ?_, hsize, hver, ?_, hloads⟩
    · rw [hc]; simp only [ite_true]
      rw [c0, c1, F0.version, F1.version]; exact UInt64.not_lt.mp hlt
    · rw [hc, c0, F0.version, hkoc]; exact UInt64.lt_iff_toNat_lt.mpr (by omega)
    · intro k hk; rw [hc, c0, F0.modified] at hk; cases hk
    · intro i hi hk
      rw [hkoc] at hk
      have hk' := UInt64.le_iff_toNat_le.mp hk
      rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
      · rw [c0, F0.version] at hk'; omega
      · rw [c1, F1.version] at hk'; omega
  · have hlt' := UInt64.lt_iff_toNat_lt.mp hlt
    refine ⟨by rw [hblobs]; rfl, by omega, by rw [hm, F1.entries]; exact copyOf_sorted _,
      by rw [hc, c1, F1.version]; exact hn, ?_, .inr ?_, by rw [hkoc]; exact UInt64.le_refl _,
      ?_, hsize, hver, ?_, hloads⟩
    · rw [hc]; simp only [Nat.succ_ne_zero, ite_false]
      rw [c0, c1, F0.version, F1.version]; exact hlt
    · rw [hc, c1, F1.version, hkoc]; exact UInt64.lt_iff_toNat_lt.mpr (by omega)
    · intro k hk; rw [hc, c1, F1.modified] at hk; cases hk
    · intro i hi hk
      rw [hkoc] at hk
      have hk' := UInt64.le_iff_toNat_le.mp hk
      rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
      · rw [c0, F0.version] at hk'; omega
      · rw [c1, F1.version] at hk'; omega

/-- The handle built from two final copies is live in a world where their buffers are valid
together with the handles `hs` of other owners and show the bytes of the copies. It stages the
picked entries, and a reopen of the bytes it keeps loads them. -/
theorem live_of_final {hs : List Buf.Handle} (hr : Ready w')
    (F0 : Final w'.disk s.partition 0 bytes0 sb0 m0 wr0)
    (F1 : Final w'.disk s.partition 1 bytes1 sb1 m1 wr1) (hblobs : s.state.blobs = #[wr0, wr1])
    (hpend : s.state.pending = none) (hkoc : s.state.key_order_changed = s.state.next_version)
    (hsel : Picked s bytes0 bytes1 m0 m1) (hB : Buf.Bufs w' (bufsOf s ++ hs))
    (hv0 : Buf.view w' (.mut wr0.data) = some sb0)
    (hv1 : Buf.view w' (.mut wr1.data) = some sb1) :
    LiveIdle ⟨s⟩ w' ∧
      stagedOf s = (fun k => lookup k (pick (copyOf bytes0) (copyOf bytes1))) ∧
      entriesOf w' s (cur s) = s.map.entries := by
  have c0 : copy s 0 = wr0 := by simp [copy, hblobs]
  have c1 : copy s 1 = wr1 := by simp [copy, hblobs]
  have e0 : copiesOf w' s 0 = sb0 := copiesOf_two hblobs hv0 hv1 (by decide)
  have e1 : copiesOf w' s 1 = sb1 := copiesOf_two hblobs hv0 hv1 (by decide)
  have hB0 : Buf.Bufs w' (bufsOf s ++ []) := by rw [List.append_nil]; exact bufs_left hB
  refine ⟨⟨valid_of_final F0 F1 hblobs hkoc hsel hv0 hv1, hr.idle, hr.fresh, hpend, ?_,
    bufShows_of_bufs hB0⟩, ?_, ?_⟩
  · intro i hi
    rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
    · show ∃ f, HoldsCopy w'.disk s.partition 0 (copy s 0) (copiesOf w' s 0) f
      rw [e0, c0]; exact F0.held.holds rfl
    · show ∃ f, HoldsCopy w'.disk s.partition 1 (copy s 1) (copiesOf w' s 1) f
      rw [e1, c1]; exact F1.held.holds rfl
  · rcases hsel with ⟨hc, hlt, hm, hn⟩ | ⟨hc, hlt, hm, hn⟩
    · unfold stagedOf pick; rw [hm, F0.entries, ite_eq_right hlt]
    · unfold stagedOf pick; rw [hm, F1.entries, ite_eq_left hlt]
  · rcases hsel with ⟨hc, hlt, hm, hn⟩ | ⟨hc, hlt, hm, hn⟩
    · unfold entriesOf; rw [hc, e0, F0.view, hm, F0.entries]
    · unfold entriesOf; rw [hc, e1, F1.view, hm, F1.entries]

/-- The buffer handles a result of `Inner::init` holds: those of the copies of an Ok. -/
noncomputable def innerOwn : core.result.Result InnerS MError → List Buf.Handle
  | .Ok s => bufsOf s
  | .Err _ => []

/-- What `Inner::init` can leave next to the handles `hs` of other owners. On Ok the handle is
live, stages what one crash state of the world before showed, every crash state shows that,
and the next version is one above the version of a copy of that crash state. The buffer of each
copy shows the bytes of that copy in that crash state, or none when it failed validation. On Err
nothing is pending. On Err and at every crash the crash states show what a crash state before
showed, or a stopped reset (`OldOrStop`). No return changes a cell of the world before, and the buffers
of the copies of an Ok are made of new cells and valid with `hs`. -/
def innerPost (part : String) (hs : List Buf.Handle) (w : World) :
    Post (core.result.Result InnerS MError) where
  ok r w' := Buf.Bufs w' (innerOwn r ++ hs) ∧ Buf.CellsOut [] w w' ∧
    Buf.FootFrom [] w w' (innerOwn r) ∧
    match r with
    | .Ok s =>
      LiveIdle ⟨s⟩ w' ∧ s.partition = part ∧
        CrashSafe (fun d => durableOf part d = stagedOf s) w' ∧
        ∃ d, crashStates w d ∧ stagedOf s = durableOf part d ∧ (∃ i, i < 2 ∧
          s.state.next_version.toNat = (copyOf (copyBytes d part i)).1.toNat + 1) ∧
          reopenOf (copyBytes d part 0) (copyBytes d part 1) = .ok s.map.entries ∧
          ∀ i, i < 2 → copiesOf w' s i = copyBytes d part i ∨
            (image (copyBytes d part i) = .invalid ∧ copiesOf w' s i = #[])
    | .Err _ => w'.pending = [] ∧ OldOrStop part w w'
  crash w' := OldOrStop part w w'

/-- The Ok post of `Inner::init` from two final copies whose opened bytes one crash state
of the world before shows, whose buffers show the bytes of the copies, are valid with `hs`
and are made of new cells, and with no cell of the world before changed. -/
theorem inner_ok {w : World} {hs : List Buf.Handle} (hr : Ready w') (hpart : s.partition = part)
    (F0 : Final w'.disk part 0 bytes0 sb0 m0 wr0) (F1 : Final w'.disk part 1 bytes1 sb1 m1 wr1)
    (hblobs : s.state.blobs = #[wr0, wr1]) (hpend : s.state.pending = none)
    (hkoc : s.state.key_order_changed = s.state.next_version)
    (hsel : Picked s bytes0 bytes1 m0 m1)
    (hwit : ∃ d0, crashStates w d0 ∧ copyBytes d0 part 0 = bytes0 ∧
      copyBytes d0 part 1 = bytes1)
    (hboth : ¬(image bytes0 = .invalid ∧ image bytes1 = .invalid))
    (hB : Buf.Bufs w' (bufsOf s ++ hs)) (hco : Buf.CellsOut [] w w')
    (hfo : Buf.FootFrom [] w w' (bufsOf s)) (hv0 : Buf.view w' (.mut wr0.data) = some sb0)
    (hv1 : Buf.view w' (.mut wr1.data) = some sb1) :
    (innerPost part hs w).ok (.Ok s) w' := by
  subst hpart
  obtain ⟨hl, hst, hent⟩ := live_of_final hr F0 F1 hblobs hpend hkoc hsel hB hv0 hv1
  refine ⟨hB, hco, hfo, hl, rfl, ?_, ?_⟩
  · intro d hd
    show durableOf s.partition d = stagedOf s
    rw [hl.durable hd, hent]; rfl
  · obtain ⟨d0, hd0, h0, h1⟩ := hwit
    refine ⟨d0, hd0, by rw [hst]; unfold durableOf; rw [h0, h1], ?_, ?_, ?_⟩
    · rcases hsel with ⟨_, _, _, hn⟩ | ⟨_, _, _, hn⟩
      · exact ⟨0, by decide, by rw [h0]; exact hn⟩
      · exact ⟨1, by decide, by rw [h1]; exact hn⟩
    · rw [h0, h1]
      unfold reopenOf
      rw [if_neg (by simp only [F0.loads, F1.loads, false_or]; exact hboth)]
      congr 1
      unfold pick
      rcases hsel with ⟨_, hlt, hm, _⟩ | ⟨_, hlt, hm, _⟩
      · rw [if_neg hlt, hm, F0.entries]
      · rw [if_pos hlt, hm, F1.entries]
    · intro i hi
      have e0 : copiesOf w' s 0 = sb0 := copiesOf_two hblobs hv0 hv1 (by decide)
      have e1 : copiesOf w' s 1 = sb1 := copiesOf_two hblobs hv0 hv1 (by decide)
      rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
      · rw [e0, h0]; exact F0.kept
      · rw [e1, h1]; exact F1.kept

end Commonware.Proofs.Metadata.Real
