import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.MetadataRealInitLoad

/-!
# `normalize` of a copy that failed validation

```text
 Invalid(blob), bytes b            resize(0)          sync
 log of the blob     []            [resize 0]         []
 durable bytes       b             b                  empty
 a crash shows       b             a prefix of b      empty
```

A crash or a failure of the resize leaves a prefix of `b` of any length. The durable
entries stay the same when no prefix of `b` in place of `b` changes what a reopen loads
(`ResetOk`). After the sync the copy is the empty blob.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Wrapper Info Loaded)
open Commonware.Std.Collections (lookup)

/-- A resize to a shorter length keeps a prefix. -/
theorem applyResize_le (c : Bytes) {m : Nat} (h : m ≤ c.size) :
    applyResize c m = c.extract 0 m := by
  apply Array.ext
  · simp [applyResize]; omega
  · intro j h1 h2
    simp only [applyResize, Array.size_ofFn] at h1
    simp [applyResize, Array.getD_eq_getD_getElem?,
      Array.getElem?_eq_getElem (show j < c.size by omega)]

/-- A crash that cuts a resize to a shorter length leaves a prefix. -/
theorem crashContents_shrink {c c' : Bytes} {r : Nat} (hr : r ≤ c.size)
    (h : crashContents c [.resize r] c') : ∃ m, m ≤ c.size ∧ c' = c.extract 0 m := by
  obtain ⟨cuts, rfl⟩ := h
  simp only [crashLog_cons, crashLog_nil, Mutation.crash]
  split
  · exact ⟨r, hr, applyResize_le c hr⟩
  · have hb := (resizeReach_bounds c.size r (cuts 0).tail).2
    have hm : resizeReach c.size r (cuts 0).tail ≤ c.size := by omega
    exact ⟨_, hm, applyResize_le c hm⟩

/-- A resize to zero that is cut logged nothing, or a resize to a shorter length. -/
theorem interrupt_resize_zero {d : Disk} {id : Nat} {f : File} (hf : d.handle? id = some f)
    (choice : Nat → Nat) :
    d.interrupt (.resize id 0) choice = d ∨
      ∃ r, r ≤ f.visible.size ∧
        d.interrupt (.resize id 0) choice = d.logMuts id [.resize r] := by
  have hlow : min f.visible.size 0 = 0 :=
    Nat.min_zero _
  simp only [Disk.interrupt, hf, hlow]
  split
  · refine .inr ⟨_, ?_, rfl⟩
    have := Nat.mod_lt (choice 0) (show 0 < max f.visible.size 0 - 0 + 1 by omega)
    omega
  · exact .inl rfl

theorem nameOf_inj {i j : Nat} (hi : i < 2) (hj : j < 2) (h : nameOf i = nameOf j) : i = j := by
  rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl <;>
    rcases (by omega : j = 0 ∨ j = 1) with rfl | rfl <;>
    first | rfl | exact absurd h (by decide)

/-- The blobs of two different copies are two different files. -/
theorem Named.id_ne {d : Disk} {part : String} {i j a c : Nat} {f g : File}
    (h0 : Named d part i a f) (h1 : Named d part j c g) (hi : i < 2) (hj : j < 2)
    (hij : i ≠ j) : a ≠ c := by
  intro hac
  subst hac
  have := h0.file.symm.trans h1.file
  cases this
  have hn := h0.name.symm.trans h1.name
  simp only [Option.some.injEq, BlobName.mk.injEq, true_and] at hn
  exact hij (nameOf_inj hi hj hn)

/-- The entries a reopen loads from the bytes of the two copies. -/
def shown (c0 c1 : Bytes) : Entries U64 V64 := fun k => lookup k (pick (copyOf c0) (copyOf c1))

theorem durableOf_eq_shown (part : String) (d : Disk) :
    durableOf part d = shown (copyBytes d part 0) (copyBytes d part 1) := rfl

/-- `shown` with the bytes of copy `i` first and the bytes of the other copy second. -/
def shownAt (i : Nat) (own other : Bytes) : Entries U64 V64 :=
  if i = 0 then shown own other else shown other own

/-- Replacing copy `i` by a prefix of its bytes does not change what a reopen loads. -/
def ResetOk (i : Nat) (bytes other : Bytes) : Prop :=
  ∀ m, m ≤ bytes.size → shownAt i (bytes.extract 0 m) other = shownAt i bytes other

/-- Every prefix of the bytes gives the copy that the bytes give. -/
def PrefixSafe (bytes : Bytes) : Prop :=
  ∀ m, m ≤ bytes.size → copyOf (bytes.extract 0 m) = copyOf bytes

theorem PrefixSafe.resetOk {bytes : Bytes} (h : PrefixSafe bytes) (i : Nat) (other : Bytes) :
    ResetOk i bytes other := by
  intro m hm
  unfold shownAt shown
  rw [h m hm]

/--
The proviso for the reset of a copy that fails validation (storage.rs:238-242), in the form
the proof of `init` uses: in no crash state does a prefix of such a copy, in its place,
change what a reopen loads. A crash can stop the reset at any length.

```text
 torn commit   target = old ++ zeros    fails validation, and its prefix old verifies
 reset cut     target = old             a reopen still loads the copy at the cursor, whose
                                        version is not below the version of old
```

`ResetSafe` asks that no proper prefix verifies, which the state above violates.
-/
def ResetHarmless (part : String) (w : World) : Prop :=
  ∀ d, crashStates w d → ∀ i, i < 2 → image (copyBytes d part i) = .invalid →
    ResetOk i (copyBytes d part i) (copyBytes d part (1 - i))

/-- Under the reset proviso every prefix of a copy that failed validation is the empty copy. -/
theorem prefixSafe_of_reset {part : String} {w0 : World} (hs : ResetSafe part w0) {d0 : Disk}
    (hd0 : crashStates w0 d0)
    {i : Nat} (hi : i < 2) {bytes : Bytes} (hb : copyBytes d0 part i = bytes)
    (himg : image bytes = .invalid) : PrefixSafe bytes := by
  intro m hm
  subst hb
  rw [copyOf_invalid himg]
  by_cases h0 : m = 0
  · subst h0
    have : (copyBytes d0 part i).extract 0 0 = #[] := by simp
    rw [this, copyOf_empty]
  · by_cases hsz : m = (copyBytes d0 part i).size
    · subst hsz
      have : (copyBytes d0 part i).extract 0 (copyBytes d0 part i).size = copyBytes d0 part i := by
        simp
      rw [this, copyOf_invalid himg]
    · exact copyOf_of_not_verifies (by rw [Array.size_extract]; omega)
        (hs d0 hd0 i hi himg m (by omega) (by omega))

/-- The reset proviso of the contract implies the one the proof uses. -/
theorem ResetSafe.harmless {part : String} {w0 : World} (hs : ResetSafe part w0) :
    ResetHarmless part w0 :=
  fun _ hd i hi himg => (prefixSafe_of_reset hs hd hi rfl himg).resetOk i _

variable {w : World} {part : String} {i j : Nat} {b bj : Blob} {bytes bytesj : Bytes}

/-! ## A stopped reset

A crash can stop the reset of a copy that fails validation at any length. A prefix that
verifies is then loaded by the next reopen in place of the empty copy:

```text
 before   copy i = new ++ tail   fails validation (a torn shrinking commit)
 stopped  copy i = new           verifies: a reopen loads it        ResetStop
```

`OldOrStop part w w'` says that every crash state of `w'` shows what a crash state of `w` shows,
or is such a stopped reset of a crash state of `w`. It is the error and crash clause of `init`
with no proviso.
-/

/--
Disk `d'` shows copy `i` of disk `d` cut short by a stopped reset: copy `i` of `d` fails
validation, copy `i` of `d'` is a nonempty proper prefix of it that verifies, and the other
copy is unchanged.
-/
def ResetStop (part : String) (d d' : Disk) : Prop :=
  ∃ i, i < 2 ∧ image (copyBytes d part i) = .invalid ∧
    ∃ m, 0 < m ∧ m < (copyBytes d part i).size ∧
      copyBytes d' part i = (copyBytes d part i).extract 0 m ∧ Verifies (copyBytes d' part i) ∧
      copyBytes d' part (1 - i) = copyBytes d part (1 - i)

/-- Disk `d'` is a stopped reset of a copy of the store in partition `part` of a crash state of
`w0` (`ResetStop`). -/
def StopBad (part : String) (w0 : World) (d' : Disk) : Prop :=
  ∃ d, crashStates w0 d ∧ ResetStop part d d'

/-- Every crash state of `w'` shows the durable entries of a crash state of `w`, or is a
stopped reset of a copy of a crash state of `w`. -/
def OldOrStop (part : String) (w w' : World) : Prop :=
  ∀ d', crashStates w' d' → ∃ d, crashStates w d ∧
    (durableOf part d' = durableOf part d ∨ ResetStop part d d')

theorem OldOrStop.of_old (h : Old (durableOf part) w w') : OldOrStop part w w' := fun d' hd =>
  let ⟨d, hc, he⟩ := h d' hd
  ⟨d, hc, .inl he⟩

theorem OldOrStop.calm {w1 w2 : World} (h : OldOrStop part w w1) (hc : Calm w1 w2) :
    OldOrStop part w w2 :=
  fun d' hd => h d' (hc d' hd)

/-- A step that keeps every byte, then a step that keeps the durable entries or stops a
reset. -/
theorem OldOrStop.of_bytes {w1 w2 : World} (h : Old bytesAt w w1) (k : OldOrStop part w1 w2) :
    OldOrStop part w w2 := by
  intro d' hd
  obtain ⟨d1, hd1, hk⟩ := k d' hd
  obtain ⟨d, hd, he⟩ := h d1 hd1
  have hb : ∀ j, copyBytes d1 part j = copyBytes d part j := fun j => by
    rw [copyBytes_eq_bytesAt, copyBytes_eq_bytesAt, he]
  refine ⟨d, hd, ?_⟩
  rcases hk with hk | ⟨i, hi, himg, m, h0, hm, hc, hv, ho⟩
  · exact .inl (hk.trans (durableOf_congr he))
  · rw [hb] at himg hm hc ho
    exact .inr ⟨i, hi, himg, m, h0, hm, hc, hv, ho⟩

/-- Under `ResetHarmless` a stopped reset shows the durable entries of the disk before. -/
theorem OldOrStop.old_of_harmless (k : OldOrStop part w w') (hs : ResetHarmless part w) :
    Old (durableOf part) w w' := by
  intro d' hd
  obtain ⟨d, hd, hk⟩ := k d' hd
  refine ⟨d, hd, ?_⟩
  rcases hk with hk | ⟨i, hi, himg, m, -, hm, hc, -, ho⟩
  · exact hk
  · have h := hs d hd i hi himg m (Nat.le_of_lt hm)
    rw [durableOf_eq_shown, durableOf_eq_shown]
    rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
    · rw [hc, ho]
      simpa only [shownAt, ite_true] using h
    · rw [hc, ho]
      simpa only [shownAt, Nat.succ_ne_zero, ite_false] using h

/-- A prefix of a copy that fails validation gives the same copy, or it is a nonempty proper
prefix that verifies. -/
theorem prefix_or_stop {bytes : Bytes} (himg : image bytes = .invalid) {m : Nat}
    (hm : m ≤ bytes.size) :
    copyOf (bytes.extract 0 m) = copyOf bytes ∨
      (0 < m ∧ m < bytes.size ∧ Verifies (bytes.extract 0 m)) := by
  rw [copyOf_invalid himg]
  by_cases h0 : m = 0
  · subst h0
    have : bytes.extract 0 0 = #[] := by simp
    rw [this, copyOf_empty]
    exact .inl rfl
  · by_cases hsz : m = bytes.size
    · subst hsz
      have : bytes.extract 0 bytes.size = bytes := by simp
      rw [this, copyOf_invalid himg]
      exact .inl rfl
    · by_cases hv : Verifies (bytes.extract 0 m)
      · exact .inr ⟨by omega, by omega, hv⟩
      · exact .inl (copyOf_of_not_verifies (by rw [Array.size_extract]; omega) hv)

/--
A crash that cuts the reset of copy `i`, which fails validation, shows the durable entries of
the world before or a stopped reset of copy `i`. The other copy is held: it shows its bytes.
-/
theorem oldOrStop_cut_resize (hr : Ready w) (hi : Held w.disk part i b bytes)
    (hj : Held w.disk part j bj bytesj) (hi2 : i < 2) (hj2 : j < 2) (hij : i ≠ j)
    (himg : image bytes = .invalid) : OldOrStop part w (w.cutAt (.resize b.id 0)) := by
  intro d' hd'
  obtain ⟨choice, hc⟩ := (crashStates_cutAt hr.idle _ d').mp hd'
  obtain ⟨d0, hd0⟩ := crashed_exists w.disk
  obtain ⟨fi, hNi, hli, hlogi, hduri⟩ := hi
  obtain ⟨fj, hNj, -, hlogj, hdurj⟩ := hj
  have hf : w.disk.handle? b.id = some fi := by simp [Disk.handle?, hNi.file, hli]
  have hvi : fi.visible = bytes := by simp [File.visible, hlogi, hduri, applyLog]
  have hvj : fj.visible = bytesj := by simp [File.visible, hlogj, hdurj, applyLog]
  have hpi : AllPinned fi.log := by rw [hlogi]; exact fun m hm => nomatch hm
  have hpj : AllPinned fj.log := by rw [hlogj]; exact fun m hm => nomatch hm
  rcases interrupt_resize_zero hf choice with he | ⟨r, hrle, he⟩
  · rw [he] at hc
    exact ⟨d', (crashStates_idle hr.idle _).mpr hc, .inl rfl⟩
  · rw [he] at hc
    refine ⟨d0, (crashStates_idle hr.idle _).mpr hd0, ?_⟩
    have hne : b.id ≠ bj.id := hNi.id_ne hNj hi2 hj2 hij
    have hi' : ∃ m, m ≤ bytes.size ∧ copyBytes d' part i = bytes.extract 0 m := by
      obtain ⟨c, hcc, hb⟩ := (hNi.logMuts [.resize r]).crashed hc
      simp only [hlogi, hduri, List.nil_append] at hcc
      obtain ⟨m, hm, rfl⟩ := crashContents_shrink (by rw [← hvi]; exact hrle) hcc
      exact ⟨m, hm, hb⟩
    have hj' : copyBytes d' part j = bytesj := by
      rw [(hNj.other_logMuts hne [.resize r]).crashed_pinned hpj hc, hvj]
    have hi0 : copyBytes d0 part i = bytes := by rw [hNi.crashed_pinned hpi hd0, hvi]
    have hj0 : copyBytes d0 part j = bytesj := by rw [hNj.crashed_pinned hpj hd0, hvj]
    have hji : j = 1 - i := by omega
    obtain ⟨m, hm, hb⟩ := hi'
    rcases prefix_or_stop himg hm with hcp | ⟨h0, hlt, hv⟩
    · refine .inl ?_
      have hs : shownAt i (bytes.extract 0 m) bytesj = shownAt i bytes bytesj := by
        unfold shownAt shown; rw [hcp]
      rw [durableOf_eq_shown, durableOf_eq_shown]
      rcases (by omega : (i = 0 ∧ j = 1) ∨ (i = 1 ∧ j = 0)) with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
      · rw [hb, hj', hi0, hj0]
        simpa only [shownAt, ite_true] using hs
      · rw [hb, hj', hi0, hj0]
        simpa only [shownAt, Nat.succ_ne_zero, ite_false] using hs
    · subst hji
      refine .inr ⟨i, hi2, by rw [hi0]; exact himg, m, h0, by rw [hi0]; exact hlt,
        by rw [hb, hi0], by rw [hb]; exact hv, by rw [hj', hj0]⟩

/-- The disk after a resize to zero that returned Ok: the resize is in the log. -/
theorem after_resize_ok {id : Nat} {f : File} (hf : w.disk.handle? id = some f)
    (h : (w.completion (.resize id 0)).1 = .unit (.Ok ())) :
    (w.after (.resize id 0)).disk = w.disk.logMuts id [.resize 0] := by
  rw [World.after_disk]
  unfold World.completion at h ⊢
  cases hfate : World.fateOf (w.tape w.pos) with
  | some c =>
    rw [hfate] at h
    simp [Disk.complete, Disk.completeResize, hf] at h
  | none => rw [complete_resize_ok hf (by unfold dataOffset fileMax; omega)]

/-- The disk after a sync that returned Ok: the log is durable. -/
theorem after_sync_ok {id : Nat} {f : File} (hf : w.disk.handle? id = some f)
    (hn : f.name ≠ none) (h : (w.completion (.sync id)).1 = .unit (.Ok ())) :
    (w.after (.sync id)).disk =
      w.disk.setFile id
        { f with durable := f.visible, log := [], base := f.base + f.log.length } := by
  rw [World.after_disk]
  unfold World.completion at h ⊢
  cases hfate : World.fateOf (w.tape w.pos) with
  | some c =>
    rw [hfate, failed_sync_changes_nothing hf] at h
    cases h
  | none => rw [complete_sync_ok hf hn]

/-- The buffer handles a result of the reset holds: the buffer of the new wrapper. -/
def resetOwn : core.result.Result (MapS × Wrapper SBlob U64) MError → List Buf.Handle
  | .Ok (_, wr) => [.mut wr.data]
  | .Err _ => []

/-- The post of the reset of copy `i` from world `w`, next to the handles `hs` of other
owners. Every return changes no cell of `w`. The wrapper of an Ok is empty: version 0, no
modified key, a buffer of new cells that shows no byte and is valid with `hs`. -/
def resetPost (w : World) (hs : List Buf.Handle) (part : String) (i j : Nat) (b bj : Blob)
    (bytes bytesj : Bytes) : Post (core.result.Result (MapS × Wrapper SBlob U64) MError) where
  ok r w' := Ready w' ∧ OldOrStop part w w' ∧ NamesKept w.disk w'.disk ∧
    Buf.Bufs w' (resetOwn r ++ hs) ∧ Buf.CellsOut [] w w' ∧ Buf.FootFrom [] w w' (resetOwn r) ∧
    match r with
    | .Ok (m, wr) => m.entries = [] ∧ wr.blob = b ∧ wr.version = 0 ∧ wr.modified.items = [] ∧
        Buf.view w' (.mut wr.data) = some #[] ∧ Held w'.disk part i b #[] ∧
        Held w'.disk part j bj bytesj
    | .Err _ => True
  crash w' := OldOrStop part w w'

/--
The reset of copy `i`, which failed validation, next to the held copy `j` and valid handles
`hs` of other owners, keeps every fact `V` about worlds that its steps keep (`InitSteps`) in
every world it passes through. Ok leaves copy `i` held and empty, keeps copy `j` and returns
an empty wrapper. Wherever the reset stops, every crash state shows the durable entries of the
world before or a stopped reset of copy `i` (`OldOrStop`). No return changes a cell of the
world before.
-/
theorem normalize_invalid_v {V : World → Prop} {w0 : World} {hs : List Buf.Handle}
    (hI : InitSteps V part w0) (hr : Ready w) (hO : Old bytesAt w0 w) (hv : V w)
    (hb : Buf.Bufs w hs) (h0 : w0.cells.length ≤ w.cells.length)
    (hi : Held w.disk part i b bytes) (hj : Held w.disk part j bj bytesj) (hi2 : i < 2)
    (hj2 : j < 2) (hij : i ≠ j) (himg : image bytes = .invalid) :
    wpv V (Inner.normalize.closure_0 (E := Storage) (K := U64) (V := V64) (.Invalid b))
      (resetPost w hs part i j b bj bytes bytesj) w := by
  obtain ⟨f, hf, hvis, hname⟩ := hi.handle
  have hne : w.disk.handle? b.id ≠ none := by rw [hf]; exact fun h => nomatch h
  unfold Inner.normalize.closure_0
  simp only [M.onDrops_singleton, M.withDrops_singleton, M.onDrop_pure_bind, wpv_onDrop,
    wpv_withDrop_bind, pure_bind, sblob_resize]
  rw [wpv_bind]
  refine wpv_of_wp_v (M.always_bind_pure.mpr
    (hI.reset i j b bj bytes bytesj w hr hO hi hj hi2 hj2 hij himg hv)) ?_
  rw [wp_resizeFut hr.idle hr.fresh hne]
  have hz : (0 : U64).toNat = 0 := rfl
  simp only [hz]
  have hO1 : OldOrStop part w (w.cutAt (.resize b.id 0)) :=
    oldOrStop_cut_resize hr hi hj hi2 hj2 hij himg
  by_cases htape : w.tape w.pos = 1
  · rw [if_pos htape]
    exact hO1
  · rw [if_neg htape]
    intro r hrep hv2
    have hr2 := hr.after (.resize b.id 0)
    have hO2 : OldOrStop part w (w.after (.resize b.id 0)) := hO1.calm (calm_after_cut hr _)
    have hK2 : NamesKept w.disk (w.after (.resize b.id 0)).disk :=
      namesKept_after w fun _ _ h => nomatch h
    have hown2 : OwnIdx part (w.after (.resize b.id 0)).disk b.id := hK2.own hi.own
    have hc2 : (w.after (.resize b.id 0)).cells = w.cells := rfl
    cases r with
    | Err e =>
      simp only [Post.bindV_ok, resOf_err, core.ops.try_trait.Try.branch, pure_bind, wpv_bind,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, from_runtime,
        drop_glue_blob]
      exact wpv_close_ret hr2 (hI.close b _ hr2 hown2 hv2) _ _ (fun w' hc => hO2.calm hc)
        (fun w' h1 hc h3 h4 => ⟨h1, hO2.calm hc, hK2.trans h3,
          (Buf.frame hb (Buf.keeps_of_cells (h4.trans hc2))).1,
          Buf.CellsOut.of_cells (h4.trans hc2), Buf.FootFrom.nil _ _ _, trivial⟩)
    | Ok u =>
      have hd2 := after_resize_ok hf hrep
      obtain ⟨fi, hNi, hli, hlogi, hduri⟩ := hi
      obtain ⟨fj, hNj, hlj, hlogj, hdurj⟩ := hj
      have hidne : bj.id ≠ b.id := (hNi.id_ne hNj hi2 hj2 hij).symm
      have hNi2 := hNi.logMuts [.resize 0]
      have hNj2 := hNj.other_logMuts hidne.symm [.resize 0]
      rw [← hd2] at hNi2 hNj2
      generalize w.after (.resize b.id 0) = w2 at *
      have hf2 : w2.disk.handle? b.id = some { fi with log := fi.log ++ [.resize 0] } := by
        simp [Disk.handle?, hNi2.file, hli]
      have hne2 : w2.disk.handle? b.id ≠ none := by rw [hf2]; exact fun h => nomatch h
      simp only [Post.bindV_ok, resOf_ok, core.ops.try_trait.Try.branch, pure_bind,
        wpv_withDrop_bind, wpv_withDrop, wpv_bind, sblob_sync]
      have hlog2 : ∀ f, w2.disk.handle? b.id = some f → ∀ m ∈ f.log, m = .resize 0 := by
        intro f hf m hm
        rw [hf2] at hf
        cases hf
        simpa [hlogi] using hm
      refine wpv_of_wp_v (M.always_bind_pure.mpr (hI.sync b w2 hr2 hown2 hlog2 hv2)) ?_
      rw [wp_syncFut hr2.idle hr2.fresh hne2]
      by_cases htape2 : w2.tape w2.pos = 1
      · rw [if_pos htape2]
        exact hO2.calm (calm_cut_quiet hr2 rfl)
      · rw [if_neg htape2]
        intro r2 hrep2 hv3
        have hr3 := hr2.after (.sync b.id)
        have hO3 : OldOrStop part w (w2.after (.sync b.id)) := hO2.calm (calm_after_quiet hr2 rfl)
        have hK3 : NamesKept w.disk (w2.after (.sync b.id)).disk :=
          hK2.trans (namesKept_after w2 fun _ _ h => nomatch h)
        cases r2 with
        | Err e =>
          simp only [Post.bindV_ok, resOf_err, pure_bind, wpv_bind,
            core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, from_runtime,
            drop_glue_blob]
          exact wpv_close_ret hr3 (hI.close b _ hr3 (hK3.own ⟨fi, _, hNi.file, hNi.name, rfl⟩)
            hv3) _ _ (fun w' hc => hO3.calm hc)
            (fun w' h1 hc h4 h5 => ⟨h1, hO3.calm hc, hK3.trans h4,
              (Buf.frame hb (Buf.keeps_of_cells (h5.trans hc2))).1,
              Buf.CellsOut.of_cells (h5.trans hc2), Buf.FootFrom.nil _ _ _, trivial⟩)
        | Ok u2 =>
          have hd3 := after_sync_ok hf2 (by rw [hNi.name]; exact fun h => nomatch h) hrep2
          have hc3 : (w2.after (.sync b.id)).cells = w.cells := hc2
          have hb3 : Buf.Bufs (w2.after (.sync b.id)) hs :=
            (Buf.frame hb (Buf.keeps_of_cells hc3)).1
          simp only [Post.bindV_ok, resOf_ok, pure_bind,
            alloc.collections.btree.map.BTreeMap_Global.new, Wrapper.empty,
            std.collections.hash.map.HashMap_RandomState_Global.new,
            alloc.collections.btree.set.BTreeSet_Global.new, wpv_bind, M.unwinding_pure]

          -- The buffer of the empty wrapper: new cells that show no byte. Its unwind edge never
          -- runs: the default buffer does not panic.
          refine wpv_of_wp (wp_mono (M.wp_unwinding _ _ _ _ (by exact fun h => h.1.1.elim)
            (Buf.wp_and (Buf.wp_and (Buf.default_mut hb3)
            (Buf.default_mut_stays _)) (Buf.default_mut_fresh _))) ?_ (fun h => h.1.1.elim)
            (fun _ h => h.1.1.elim) (fun h => h.1.1.elim))
            (hI.buf (by rw [hc3]; exact h0) (Buf.FootFrom.nil _ _ _) hv3
              (Buf.default_mut_always hb3))
          rintro d w4 ⟨⟨⟨hb4, hl0, -, -, -⟩, hst⟩, hfr⟩
          simp only [Buf.staysPost, Buf.freshPost] at hst hfr
          rw [Buf.foot_nil] at hst hfr
          obtain ⟨a, ha⟩ := Option.isSome_iff_exists.mp (Buf.mut_view hb4).2.2
          have hsz := Buf.view_size hb4 ha
          rw [hl0] at hsz
          have hae : a = #[] := Array.eq_empty_of_size_eq_zero hsz
          subst hae
          have hHi : Held w4.disk part i b #[] := by
            rw [hst.1, hd3]
            refine ⟨_, hNi2.setFile rfl hNi.link hNi.tentative, hli, rfl, ?_⟩
            simp [File.visible, hlogi, hduri, applyLog, Mutation.apply, applyResize]
          have hHj : Held w4.disk part j bj bytesj := by
            rw [hst.1, hd3]
            exact ⟨fj, hNj2.other_setFile hidne.symm hNi2.file rfl rfl, hlj, hlogj, hdurj⟩
          have hv4 : V w4 := hI.fresh [] _ w4 (fun _ hc => absurd hc List.not_mem_nil) hst hv3
          simp only [Post.bindV_ok, wpv_pure]
          exact ⟨⟨⟨hr3.stays hst, hO3.calm (Calm.stays hst), by rw [hst.1]; exact hK3, hb4,
            (Buf.CellsOut.of_cells hc3).trans (Buf.CellsOut.of_stays hst) (fun _ _ h => h),
            footFrom_cells hfr hc3, rfl, rfl, rfl, rfl, ha, hHi, hHj⟩, hv4⟩, hv4⟩

/-- `OldOrStop part w` on one crash state: it shows the durable entries of a crash state of `w`,
or a stopped reset of a copy of one. `OldOrStop part w w'` is `CrashSafe (stopI part w) w'`. -/
abbrev stopI (part : String) (w : World) (d' : Disk) : Prop :=
  ∃ d, crashStates w d ∧ (durableOf part d' = durableOf part d ∨ ResetStop part d d')

/-- A world at rest whose crash states show old entries or a stopped reset is safe for
`stopI`. -/
theorem safeAt_stop {w0 : World} (hr : Ready w) (E : OldOrStop part w0 w) :
    SafeAt (stopI part w0) w :=
  ⟨Tame.of_pending_nil hr.wf hr.idle, E⟩

/-- The crash invariant `stopI` meets `InitSteps`: an open shows old bytes, and a cut reset
shows old entries or a stopped reset (`oldOrStop_cut_resize`). -/
theorem InitSteps.stop (part : String) (w0 : World) : InitSteps (SafeAt (stopI part w0)) part w0 :=
  InitSteps.safeAt (fun _ _ hO => OldOrStop.of_old (Old.durable hO))
    fun _ _ _ _ _ _ _ hr hO hi hj hi2 hj2 hij himg =>
      OldOrStop.of_bytes hO (oldOrStop_cut_resize hr hi hj hi2 hj2 hij himg)

end Commonware.Proofs.Metadata.Real
