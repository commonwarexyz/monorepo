import Commonware.Proofs.MetadataRealInitNorm
import Commonware.Proofs.MetadataRealCollision
import Commonware.Proofs.MetadataRealCollisionAffine

/-!
# A crashed reset can complete a crashed shrinking commit

A commit whose new copy is shorter writes the new copy and then resizes the blob
(`storage.rs:539-560`). A crash between the two leaves the new copy followed by the tail of the
old one. That image fails the checksum, so a reopen loads the copy at the cursor: the old
entries. The next `init` resets the invalid copy with `resize(0)` and then syncs
(`storage.rs:238-242`). A crash can stop that resize at any length, also at the length of the
new copy, and then the blob holds exactly the new copy, which verifies with the higher version.

```text
 step                         target blob            a reopen loads
 commit cut after write       new ++ old tail        old (cursor copy)        shrinkTorn_torn
 init: normalize, resize(0)   cut at |new|: new      new (staged entries)     shrink_reset_moves
```

So the reset proviso `ResetOk` fails on that disk (`shrink_not_resetOk`), the guard
`ResetHarmless` of the Err and crash clauses of `init_harmless` is false in such a world
(`not_resetHarmless`), and a crash during the reset moves the durable entries from the old to
the new ones. `init_safe` states `init` without that guard: such a crash state is a stopped
reset (`ResetStop`). The new entries were the staged entries of a commit that had started, so no
entries appear that the client did not write. What fails is the claim that `init` keeps the
durable entries.

`shrink_reset_moves` is about the generated `Inner.normalize.closure_0`, the reset that `init`
runs on a copy that fails validation, in a world where both blobs are open and held and the
oracle cuts the resize. It does not compose the open and the load of `init` before it.
If the torn image verifies, it is a colliding torn image (`shrink_collides_or`).
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Wrapper Info Loaded)
open Commonware.Std.Collections (lookup)

/-- The image a shrinking commit leaves when its write landed and its resize did not: the new
copy, then the bytes of the old copy past its end. -/
def shrinkTorn (old new : Bytes) : Bytes := applyWrite old 0 new

theorem getD_shrinkTorn (old new : Bytes) (k : Nat) :
    (shrinkTorn old new).getD k 0 = if k < new.size then new.getD k 0 else old.getD k 0 := by
  rw [shrinkTorn, applyWrite, getD_writeMasked]
  by_cases hk : k < new.size <;> simp [hk]

theorem size_shrinkTorn {old new : Bytes} (h : new.size ≤ old.size) :
    (shrinkTorn old new).size = old.size := by
  simp only [shrinkTorn, applyWrite, size_writeMasked, writeMaskedSize, writeEnd]
  split <;> omega

/-- The prefix of that image of the length of the new copy is the new copy. -/
theorem shrinkTorn_prefix {old new : Bytes} (h : new.size ≤ old.size) :
    (shrinkTorn old new).extract 0 new.size = new := by
  refine Bytes.ext_getD (by simp [size_shrinkTorn h]; omega) fun k => ?_
  rw [getD_extract, size_shrinkTorn h, Nat.zero_add, getD_shrinkTorn]
  by_cases hk : k < new.size
  · simp [hk]; omega
  · simp [hk]; omega

/-- A crash during a shrinking commit can leave that image: the write landed, the resize did
not. -/
theorem shrinkTorn_torn {old new : Bytes} (h : new.size < old.size) :
    crashContents old (commitLog old new) (shrinkTorn old new) := by
  refine ⟨fun k => if k = 0 then Cut.all else Cut.none, ?_⟩
  have hc : commitLog old new = [.write 0 new false, .resize new.size] := by
    simp [commitLog, h]
  rw [hc]
  simp only [crashLog_cons, crashLog_nil, ite_true, Mutation.crash, Cut.all, Cut.none]
  simp only [Nat.add_one_ne_zero, ite_false, Bool.false_eq_true, resizeReach_zero]
  have hs : (writeMasked old 0 new (fun _ => true) 0).size = old.size :=
    size_shrinkTorn (Nat.le_of_lt h)
  rw [hs, applyResize_le _ (by rw [hs]; exact Nat.le_refl _), ← hs, Array.extract_size]
  rfl


variable {s : InnerS} {old : Bytes} {w : World}

/-- The two copies of a disk whose cursor copy holds what the handle keeps and whose target copy
holds `x`. -/
noncomputable def bAt (w : World) (s : InnerS) (x : Bytes) (n : Nat) : Bytes :=
  if n = tgt s then x else copiesOf w s (cur s)

/-- What a reopen loads from such a disk. -/
theorem shownAt_tgt (hv : Valid w s) (x : Bytes) :
    shownAt (tgt s) x (copiesOf w s (cur s)) =
      fun k => lookup k (pick (copyOf (bAt w s x 0)) (copyOf (bAt w s x 1))) := by
  unfold shownAt shown bAt
  rcases hv.cur_cases with ⟨h0, h1⟩ | ⟨h0, h1⟩ <;> simp [h0, h1]

theorem bAt_cur (hv : Valid w s) (x : Bytes) : bAt w s x (cur s) = copiesOf w s (cur s) := by
  unfold bAt
  rcases hv.cur_cases with ⟨h0, h1⟩ | ⟨h0, h1⟩ <;> simp [h0, h1]

theorem bAt_tgt (x : Bytes) : bAt w s x (tgt s) = x := by simp [bAt]

/--
The reset proviso fails on the disk a cut shrinking commit leaves: a prefix of the target blob
shows the staged entries, the whole blob shows the entries of the cursor copy.

Premises: the handle is valid, its next commit writes a copy shorter than the bytes `old` of the
target blob, the torn image fails the checksum, and the staged entries differ from the durable
ones.
-/
theorem shrink_not_resetOk (hv : Valid w s) (hshrink : (newBytes s).size < old.size)
    (hbad : ¬Verifies (shrinkTorn (old) (newBytes s)))
    (hne : stagedOf s ≠ curEntries w s) :
    ¬ResetOk (tgt s) (shrinkTorn (old) (newBytes s)) (copiesOf w s (cur s)) := by
  intro h
  have e := h (newBytes s).size (by rw [size_shrinkTorn (Nat.le_of_lt hshrink)]; omega)
  rw [shrinkTorn_prefix (Nat.le_of_lt hshrink), shownAt_tgt hv, shownAt_tgt hv,
    hv.pick_new (bAt_cur hv _) (bAt_tgt _),
    hv.pick_zero (bAt_cur hv _) (by rw [bAt_tgt]; exact copyOf_torn hbad)] at e
  exact hne e

/-- `shrink_not_resetOk` without the checksum premise: the torn image collides, or the reset
proviso fails. The premise `hpre` excludes a new copy that is a prefix of the old one. -/
theorem shrink_collides_or (hv : Valid w s) (hshrink : (newBytes s).size < old.size)
    (hpre : old.extract 0 (newBytes s).size ≠ newBytes s)
    (hne : stagedOf s ≠ curEntries w s) :
    Collides (old) (newBytes s) (shrinkTorn (old) (newBytes s)) ∨
      ¬ResetOk (tgt s) (shrinkTorn (old) (newBytes s)) (copiesOf w s (cur s)) := by
  by_cases hver : Verifies (shrinkTorn (old) (newBytes s))
  · refine .inl ⟨shrinkTorn_torn hshrink, hver, fun he => hpre ?_, fun he => ?_⟩
    · have := shrinkTorn_prefix (Nat.le_of_lt hshrink) (old := old)
      rw [he] at this
      exact this
    · have := size_shrinkTorn (Nat.le_of_lt hshrink) (old := old)
      rw [he] at this
      omega
  · exact .inr (shrink_not_resetOk hv hshrink hver hne)

variable {w : World} {part : String} {i j : Nat} {b bj : Blob} {bytes bytesj : Bytes}

/-- In a world at rest whose two copies are held, every crash state shows what the two held
byte strings show. -/
theorem before_shows (hr : Ready w) (hi : Held w.disk part i b bytes)
    (hj : Held w.disk part j bj bytesj) (hij : i ≠ j) (hi2 : i < 2) (hj2 : j < 2) {d : Disk}
    (hd : crashStates w d) : durableOf part d = shownAt i bytes bytesj := by
  rw [crashStates_idle hr.idle] at hd
  obtain ⟨fi, hNi, -, hlogi, hduri⟩ := hi
  obtain ⟨fj, hNj, -, hlogj, hdurj⟩ := hj
  have hpi : AllPinned fi.log := by rw [hlogi]; exact fun m hm => nomatch hm
  have hpj : AllPinned fj.log := by rw [hlogj]; exact fun m hm => nomatch hm
  have e1 := hNi.crashed_pinned hpi hd
  have e2 := hNj.crashed_pinned hpj hd
  simp only [File.visible, hlogi, hduri, hlogj, hdurj, applyLog] at e1 e2
  rw [durableOf_eq_shown]
  rcases (by omega : (i = 0 ∧ j = 1) ∨ (i = 1 ∧ j = 0)) with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
  · rw [e1, e2]; rfl
  · rw [e1, e2]; rfl

/--
The generated reset of copy `i`, in a world whose oracle cuts the resize, crashes at that
resize, and one crash state holds copy `i` cut to its first `m` bytes and copy `j` as it was.

Premises: a world at rest with copies `i` and `j` held, the oracle answer 1 (cut) at the
resize, `m` below the length of copy `i`.

* Ok or Err: none.
* panic: none.
* crash: at the resize, and some crash state holds `bytes.extract 0 m` and `bytesj`.
* divergence: none.
-/
theorem normalize_cut_copies (hr : Ready w) (hi : Held w.disk part i b bytes)
    (hj : Held w.disk part j bj bytesj) (hi2 : i < 2) (hj2 : j < 2) (hij : i ≠ j)
    (htape : w.tape w.pos = 1) {m : Nat} (hm : m < bytes.size) (hmax : m < 2 ^ 62) :
    wp (Inner.normalize.closure_0 (E := Storage) (K := U64) (V := V64) (.Invalid b))
      { ok := fun _ _ => False,
        crash := fun w' => w' = w.cutAt (.resize b.id 0) ∧ ∃ d', crashStates w' d' ∧
          copyBytes d' part i = bytes.extract 0 m ∧ copyBytes d' part j = bytesj } w := by
  obtain ⟨f, hf, hvis, hname⟩ := hi.handle
  have hne : w.disk.handle? b.id ≠ none := by rw [hf]; exact fun h => nomatch h
  unfold Inner.normalize.closure_0
  simp only [wp_simps, pure_bind, sblob_resize]
  rw [wp_resizeFut hr.idle hr.fresh hne]
  simp only [htape, ite_true]
  have hz : (0 : U64).toNat = 0 := rfl
  rw [hz, Post.bind_crash]
  refine ⟨rfl, ?_⟩
  have hint : w.disk.interrupt (.resize b.id 0) (fun _ => m) =
      w.disk.logMuts b.id [.resize m] := by
    have hlow : min bytes.size 0 = 0 :=
      Nat.min_zero _
    simp only [Disk.interrupt, hf, hvis]
    rw [hlow, Nat.zero_add]
    have hmod : m % (max bytes.size 0 - 0 + 1) = m := Nat.mod_eq_of_lt (by omega)
    rw [hmod]
    split
    · rfl
    · next hc => exact absurd ⟨by omega, by unfold dataOffset fileMax; omega⟩ hc
  obtain ⟨fi, hNi, hli, hlogi, hduri⟩ := hi
  obtain ⟨fj, hNj, -, hlogj, hdurj⟩ := hj
  have hidne : b.id ≠ bj.id := hNi.id_ne hNj hi2 hj2 hij
  let d1 := w.disk.logMuts b.id [.resize m]
  let d' := d1.crash (fun _ _ => Cut.all) (fun _ => 0) (fun _ => false) []
  have hc : d1.crashed d' := ⟨_, _, _, _, rfl⟩
  refine ⟨d', (crashStates_cutAt hr.idle _ d').mpr ⟨fun _ => m, by rw [hint]; exact hc⟩, ?_⟩
  have e1 : copyBytes d' part i = bytes.extract 0 m := by
    rw [((hNi.logMuts [.resize m]).crash (fun _ _ => Cut.all) _ _ _).copyBytes]
    show crashLog (fun _ => Cut.all) _ _ = _
    rw [crashLog_all, hlogi, hduri]
    exact applyResize_le bytes (Nat.le_of_lt hm)
  have hpj : AllPinned fj.log := by rw [hlogj]; exact fun m hm => nomatch hm
  have e2 : copyBytes d' part j = bytesj := by
    rw [(hNj.other_logMuts hidne [.resize m]).crashed_pinned hpj hc]
    simp [File.visible, hlogj, hdurj, applyLog]
  exact ⟨e1, e2⟩

/--
The generated reset of copy `i`, in a world whose oracle cuts the resize, crashes, and one crash
state shows copy `i` cut to its first `m` bytes next to copy `j`.

Premises: a world at rest with copies `i` and `j` held, the oracle answer 1 (cut) at the
resize, `m` below the length of copy `i`.

* Ok or Err: none.
* panic: none.
* crash: some crash state shows `shownAt i (bytes.extract 0 m) bytesj`.
* divergence: none.
-/
theorem normalize_cut_shows (hr : Ready w) (hi : Held w.disk part i b bytes)
    (hj : Held w.disk part j bj bytesj) (hi2 : i < 2) (hj2 : j < 2) (hij : i ≠ j)
    (htape : w.tape w.pos = 1) {m : Nat} (hm : m < bytes.size) (hmax : m < 2 ^ 62) :
    wp (Inner.normalize.closure_0 (E := Storage) (K := U64) (V := V64) (.Invalid b))
      { ok := fun _ _ => False,
        crash := fun w' => ∃ d', crashStates w' d' ∧
          durableOf part d' = shownAt i (bytes.extract 0 m) bytesj } w := by
  refine wp_mono (normalize_cut_copies hr hi hj hi2 hj2 hij htape hm hmax) (fun _ _ h => h) id
    ?_ id
  rintro w' ⟨-, d', hd', e1, e2⟩
  refine ⟨d', hd', ?_⟩
  rw [durableOf_eq_shown]
  rcases (by omega : (i = 0 ∧ j = 1) ∨ (i = 1 ∧ j = 0)) with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
  · rw [e1, e2]; rfl
  · rw [e1, e2]; rfl

/-- The torn image of a shrinking commit that fails the checksum fails validation. -/
theorem image_shrinkTorn (hshrink : (newBytes s).size < old.size)
    (hbad : ¬Verifies (shrinkTorn (old) (newBytes s))) :
    image (shrinkTorn (old) (newBytes s)) = .invalid := by
  have h0 : (shrinkTorn (old) (newBytes s)).size ≠ 0 := by
    rw [size_shrinkTorn (Nat.le_of_lt hshrink)]; omega
  simp [image, h0, hbad]

/-- The guard `ResetHarmless` of the Err and crash clauses of `init_harmless` is false in a
world at rest that holds the disk a cut shrinking commit leaves. -/
theorem not_resetHarmless (hv : Valid w s) (hshrink : (newBytes s).size < old.size)
    (hbad : ¬Verifies (shrinkTorn (old) (newBytes s)))
    (hne : stagedOf s ≠ curEntries w s) (hr : Ready w)
    (hi : Held w.disk part (tgt s) b (shrinkTorn (old) (newBytes s)))
    (hj : Held w.disk part (cur s) bj (copiesOf w s (cur s))) :
    ¬ResetHarmless part w := by
  intro h
  obtain ⟨d, hd⟩ := crashed_exists w.disk
  have hd' : crashStates w d := (crashStates_idle hr.idle _).mpr hd
  have hpin : ∀ {k c} {bb : Blob}, Held w.disk part k bb c → copyBytes d part k = c := by
    intro k c bb hk
    obtain ⟨f, hN, -, hlog, hdur⟩ := hk
    rw [hN.crashed_pinned (by rw [hlog]; exact fun m hm => nomatch hm) hd]
    simp [File.visible, hlog, hdur, applyLog]
  have ht2 : tgt s < 2 := by rcases hv.cur_cases with ⟨_, h1⟩ | ⟨_, h1⟩ <;> omega
  have hct : 1 - tgt s = cur s := by rcases hv.cur_cases with ⟨h0, h1⟩ | ⟨h0, h1⟩ <;> omega
  have hk := h d hd' (tgt s) ht2 (by rw [hpin hi]; exact image_shrinkTorn hshrink hbad)
  rw [hpin hi, hct, hpin hj] at hk
  exact shrink_not_resetOk hv hshrink hbad hne hk

/--
A crash during the reset that `init` runs moves the durable entries from the old ones to the
staged entries of a cut shrinking commit.

Premises: the handle is valid and its next commit writes a copy shorter than the bytes `old` of
the target blob, the torn image fails the checksum, the world is at rest with the cursor copy
and the torn target copy held, the oracle cuts the resize, and the new copy is shorter than
2^62 bytes.

* before: every crash state of `w` shows the entries of the cursor copy.
* Ok or Err: none.
* panic: none.
* crash: some crash state shows the staged entries.
* divergence: none.
-/
theorem shrink_reset_moves (hv : Valid w s) (hshrink : (newBytes s).size < old.size)
    (hbad : ¬Verifies (shrinkTorn (old) (newBytes s))) (hr : Ready w)
    (hi : Held w.disk part (tgt s) b (shrinkTorn (old) (newBytes s)))
    (hj : Held w.disk part (cur s) bj (copiesOf w s (cur s)))
    (htape : w.tape w.pos = 1) (hmax : (newBytes s).size < 2 ^ 62) :
    (∀ d, crashStates w d → durableOf part d = curEntries w s) ∧
      wp (Inner.normalize.closure_0 (E := Storage) (K := U64) (V := V64) (.Invalid b))
        { ok := fun _ _ => False,
          crash := fun w' => ∃ d', crashStates w' d' ∧ durableOf part d' = stagedOf s } w := by
  have ht2 : tgt s < 2 := by rcases hv.cur_cases with ⟨_, h1⟩ | ⟨_, h1⟩ <;> omega
  have hc2 : cur s < 2 := by rcases hv.cur_cases with ⟨h0, _⟩ | ⟨h0, _⟩ <;> omega
  have hne : tgt s ≠ cur s := by rcases hv.cur_cases with ⟨h0, h1⟩ | ⟨h0, h1⟩ <;> omega
  have hsz := size_shrinkTorn (Nat.le_of_lt hshrink) (old := old) (new := newBytes s)
  refine ⟨fun d hd => ?_, ?_⟩
  · rw [before_shows hr hi hj hne ht2 hc2 hd, shownAt_tgt hv,
      hv.pick_zero (bAt_cur hv _) (by rw [bAt_tgt]; exact copyOf_torn hbad)]
    rfl
  · refine wp_mono (normalize_cut_shows hr hi hj ht2 hc2 hne htape (m := (newBytes s).size)
      (by omega) hmax) (fun _ _ h => h) id ?_ id
    rintro w' ⟨d', hd', he⟩
    refine ⟨d', hd', ?_⟩
    rw [he, shrinkTorn_prefix (Nat.le_of_lt hshrink), shownAt_tgt hv,
      hv.pick_new (bAt_cur hv _) (bAt_tgt _)]
    rfl

end Commonware.Proofs.Metadata.Real
