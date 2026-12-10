import Commonware.Proofs.FixedJournalEnv
import Commonware.Proofs.MetadataRealStore
import Commonware.Proofs.ArcBlob
import Commonware.Proofs.PagedWriterFoot
import Commonware.Proofs.PagedWriterInv

/-!
# Recovery of the fixed journal: what the destructors do

The recovery paths drop the values they own on every exit. The destructor of a value is its
generated drop glue: a Lean definition that drops the fields in order. This file unfolds that
glue for the types the recovery paths drop and derives what each destructor does from the
laws of its leaves (`ClearLaws.drop_ctx`, `drop_cache`, `drop_blob`, `drop_jblob`).

```text
 value                          leaves of its glue             return       crash
 E, fixed::Config, Partition    context, page cache            HomeStep     QuietStep
 Writer, Option<Writer>         count of the blob's Arc, and   QuietStep    QuietStep
                                at its last release the blob,
                                then the tip buffer, which
                                must be valid (StepsOn)
 BTreeMap<u64, Writer>          one writer per entry           QuietStep    QuietStep
 Wrapper of the checkpoint      its blob, its buffer, which    QuietStep    QuietStep
 store                          must be valid (StepsOn)
```

A destructor is specified by two relations (`Steps`): one for the world it returns in and
one for a world it dies in. It starts in a world at rest and returns in a world at rest
(`Rest`, a parameter of `ClearLaws`). A crash inside a destructor is a `QuietStep` in every
row: nothing is written, and nothing is said about the handles of the checkpoint store.

A value that owns a blob handle returns as a `QuietStep` too, because the handle may be one
of the blobs of the store. Dropping the checkpoint closes them.

A writer holds its blob handle in a counted `Arc` (Std/Arc.lean) and a tip buffer. Its drop
gives back one reference: a step on the count cell, and at the release of the last reference
the destructor of the blob handle. Then the tip buffer drops: the release of its prefix and
its tail, which needs them valid (`PagedTip.Laws.wp_drop`). From a count of 0 the release is
undefined behaviour, so no law of the drop holds in every world at rest
(`quiet_wr_needs_live`). The drop is a step from a world at rest where the count cell holds a
reference, the tip's handles are valid and do not reach the count cell (`wp_drop_wr`), and it
changes that cell and the cells the tip's handles reach. The writers of a map drop in key
order, so each drop must leave the writers after it as they were (`DropW`): distinct count
cells, no count cell reached by a tip, and no cell reached by two tips.

```text
 drop wr        count cell c of wr.blob    n -> n - 1, and at n = 1 the blob's destructor
                cells of the tip of wr     the release of its prefix and its tail
 drop map       one drop per entry: the cells a drop changes are no cells of the writers
                after it, so they stay as they were
```

The theorems are stated for the destructor instances that the generated code uses. A change
of a struct in the Rust changes its glue, and the proof of its row fails until it is redone.
-/

namespace Commonware.Proofs.FixedJournal

open Commonware Commonware.Runtime Commonware.Proofs.Metadata Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)
open Commonware.Proofs.Metadata.Real (storeContract)
open scoped Commonware.Proofs.Metadata.Real

/-! ## Computations that take one step of a pair of relations -/

/--
Every run of `m` from a world at rest is a step of the pair `Lr`, `Lc`: the world it
returns in is related by `Lr` to the world it started in and is at rest again, and a world
it dies in is related by `Lc`. It does not panic and does not diverge.
-/
def Steps (Rest : World → Prop) (Lr Lc : World → World → Prop) (m : M Unit) : Prop :=
  ∀ w, Rest w → wp m (stepPost2 (AtRest Rest Lr) Lc w fun _ _ => True) w

/--
A pair of relations whose steps compose: the return relation is reflexive and transitive, and
a return step followed by a crash step is a crash step.
-/
structure Seq (Lr Lc : World → World → Prop) : Prop where
  refl : ∀ w, Lr w w
  trans : ∀ w₁ w₂ w₃, Lr w₁ w₂ → Lr w₂ w₃ → Lr w₁ w₃
  crash : ∀ w₁ w₂ w₃, Lr w₁ w₂ → Lc w₂ w₃ → Lc w₁ w₃

section algebra

variable {Rest : World → Prop} {Lr Lc : World → World → Prop}

/-- Doing nothing is a step. -/
theorem Steps.pure (hs : Seq Lr Lc) : Steps Rest Lr Lc (pure ()) := by
  intro w hr
  rw [wp_pure]
  exact ⟨⟨hs.refl w, hr⟩, trivial⟩

/-- Two steps in sequence are one step. -/
theorem Steps.bind (hs : Seq Lr Lc) {m : M Unit} {k : Unit → M Unit} (h₁ : Steps Rest Lr Lc m)
    (h₂ : ∀ u, Steps Rest Lr Lc (k u)) : Steps Rest Lr Lc (m >>= k) := by
  intro w hr
  rw [wp_bind]
  refine wp_mono (h₁ w hr) ?_ False.elim ?_ False.elim
  · rintro u w₁ ⟨⟨hl, hr₁⟩, -⟩
    refine wp_mono (h₂ u w₁ hr₁) ?_ False.elim ?_ False.elim
    · rintro u' w₂ ⟨⟨hl', hr₂⟩, -⟩
      exact ⟨⟨hs.trans _ _ _ hl hl', hr₂⟩, trivial⟩
    · intro w₂ hl'
      exact hs.crash _ _ _ hl hl'
  · intro w₁ hl
    exact hl

/-- A step of a pair of relations is a step of every weaker pair. -/
theorem Steps.mono {Lr' Lc' : World → World → Prop} (hr : ∀ w w', Lr w w' → Lr' w w')
    (hc : ∀ w w', Lc w w' → Lc' w w') {m : M Unit} (hm : Steps Rest Lr Lc m) :
    Steps Rest Lr' Lc' m :=
  fun w hw => step_mono2 (hm w hw) (fun w' h => ⟨hr w w' h.1, h.2⟩) (hc w) fun _ _ h => h

/-- The destructors of a list, first to last, are one step when each of them is. -/
theorem Steps.dropAll {T : Type} [core.marker.Destruct T] (hs : Seq Lr Lc) {l : List T}
    (h : ∀ x ∈ l, Steps Rest Lr Lc (core.mem.drop_glue x)) :
    Steps Rest Lr Lc (Commonware.Std.dropAll l) := by
  induction l with
  | nil => exact Steps.pure hs
  | cons x rest ih =>
    exact Steps.bind hs (h x List.mem_cons_self) fun _ =>
      ih fun y hy => h y (List.mem_cons_of_mem _ hy)

/-- The destructor of a pair drops the first component, then the second. -/
theorem Steps.pair {A B : Type} [core.marker.Destruct A] [core.marker.Destruct B]
    (hs : Seq Lr Lc) {x : A × B} (h₁ : Steps Rest Lr Lc (core.mem.drop_glue x.1))
    (h₂ : Steps Rest Lr Lc (core.mem.drop_glue x.2)) : Steps Rest Lr Lc (core.mem.drop_glue x) := by
  intro w hr
  have hne : (core.mem.drop_glue x.1).result w ≠ .panic := fun e => by
    have h := h₁ w hr
    rw [wp_def, e] at h
    exact h
  show wp (M.dropParts [core.mem.drop_glue x.1, core.mem.drop_glue x.2]) _ w
  rw [M.wp_dropParts_two hne]
  exact Steps.bind hs h₁ (fun _ => h₂) w hr

/-- Every run of `m` from a world at rest where `P` holds is a step of the pair `Lr`, `Lc`,
and when it returns only the cells of `cs` of the start changed. -/
def StepsOn (P : World → Prop) (cs : List Nat) (Rest : World → Prop)
    (Lr Lc : World → World → Prop) (m : M Unit) : Prop :=
  ∀ w, Rest w → P w → wp m
    (stepPost2 (fun w w' => AtRest Rest Lr w w' ∧ Buf.CellsOut cs w w') Lc w fun _ _ => True) w

/-- Doing nothing is a step from every world. -/
theorem StepsOn.pure (hs : Seq Lr Lc) {P : World → Prop} : StepsOn P [] Rest Lr Lc (pure ()) := by
  intro w hr _
  rw [wp_pure]
  exact ⟨⟨⟨hs.refl w, hr⟩, Buf.CellsOut.refl _ w⟩, trivial⟩

/-- Two runs that each change only their cells change only the cells of both. -/
theorem cellsOut_append {cs cs' : List Nat} {w w₁ w₂ : World} (h₁ : Buf.CellsOut cs w w₁)
    (h₂ : Buf.CellsOut cs' w₁ w₂) : Buf.CellsOut (cs ++ cs') w w₂ :=
  (h₁.mono fun _ hc => List.mem_append_left _ hc).trans
    (h₂.mono fun _ hc => List.mem_append_right _ hc) fun _ _ h => h

/-- Two steps in sequence are one step, when the first leaves the premise of the second. -/
theorem StepsOn.bind (hs : Seq Lr Lc) {P P' : World → Prop} {cs cs' : List Nat} {m : M Unit}
    {k : Unit → M Unit} (h₁ : StepsOn P cs Rest Lr Lc m)
    (h₂ : ∀ u, StepsOn P' cs' Rest Lr Lc (k u))
    (hP : ∀ w w', P w → Buf.CellsOut cs w w' → P' w') :
    StepsOn P (cs ++ cs') Rest Lr Lc (m >>= k) := by
  intro w hr hp
  rw [wp_bind]
  refine wp_mono (h₁ w hr hp) ?_ False.elim ?_ False.elim
  · rintro u w₁ ⟨⟨⟨hl, hr₁⟩, hc₁⟩, -⟩
    refine wp_mono (h₂ u w₁ hr₁ (hP w w₁ hp hc₁)) ?_ False.elim ?_ False.elim
    · rintro u' w₂ ⟨⟨⟨hl', hr₂⟩, hc₂⟩, -⟩
      exact ⟨⟨⟨hs.trans _ _ _ hl hl', hr₂⟩, cellsOut_append hc₁ hc₂⟩, trivial⟩
    · intro w₂ hl'
      exact hs.crash _ _ _ hl hl'
  · intro w₁ hl
    exact hl

/-- A step that changes, of the cells of the start, only cells of `cs` changes only cells of
every list that holds them. -/
theorem StepsOn.cells {P : World → Prop} {cs cs' : List Nat} {m : M Unit}
    (h : StepsOn P cs Rest Lr Lc m) (hsub : ∀ c ∈ cs, c ∈ cs') : StepsOn P cs' Rest Lr Lc m :=
  fun w hr hp => wp_mono (h w hr hp) (fun _ _ h' => ⟨⟨h'.1.1, h'.1.2.mono hsub⟩, trivial⟩)
    False.elim (fun _ h' => h') False.elim

end algebra

/-! ## The drop glue of the recovery types -/

section drops

variable {N : Nat} {home : Config Unit}
  {Backed : Disk → U64 → Prop} {Rest : World → Prop} {BlobPart : String → Prop}
  {JBlob : SBlob Storage → Prop}

/-- Home steps compose, and a home step followed by a crash inside a quiet step is quiet. -/
theorem homeSeq : Seq (HomeStep N home Backed) (QuietStep home Backed) :=
  ⟨HomeStep.refl N home Backed, fun _ _ _ h₁ h₂ => h₁.trans h₂,
    fun _ _ _ h₁ h₂ => h₁.quiet.trans h₂⟩

/-- Quiet steps compose. -/
theorem quietSeq : Seq (QuietStep home Backed) (QuietStep home Backed) :=
  ⟨QuietStep.refl home Backed, fun _ _ _ h₁ h₂ => h₁.trans h₂, fun _ _ _ h₁ h₂ => h₁.trans h₂⟩

/-- A destructor that keeps the checkpoint store usable when it returns. A crash inside it is
a quiet step: it promises nothing about the handles of the store. -/
abbrev HomeDrop (N : Nat) (home : Config Unit)
    (Backed : Disk → U64 → Prop) (Rest : World → Prop) (m : M Unit) : Prop :=
  Steps Rest (HomeStep N home Backed) (QuietStep home Backed) m

/-- A destructor that writes nothing, wherever it stops. -/
abbrev QuietDrop (home : Config Unit)
    (Backed : Disk → U64 → Prop) (Rest : World → Prop) (m : M Unit) : Prop :=
  Steps Rest (QuietStep home Backed) (QuietStep home Backed) m

/-- A destructor that keeps the store usable writes nothing, wherever it stops. -/
theorem Steps.quiet {m : M Unit} (h : HomeDrop N home Backed Rest m) :
    QuietDrop home Backed Rest m :=
  h.mono (fun _ _ h' => HomeStep.quiet h') fun _ _ h' => h'

/-- The writers `ws` hold their counts: the count cell of each holds a reference, and no two
of them share a count cell. -/
def HeldW (ws : List (Wr Storage)) (w : World) : Prop :=
  (∀ x ∈ ws, x.blob.Alive w) ∧ (ws.map (·.blob.strong.id)).Nodup

/-- After a step that changed only the count cell of the first writer, the others hold their
counts. -/
theorem HeldW.tail {x : Wr Storage} {rest : List (Wr Storage)} {w w' : World}
    (h : HeldW (x :: rest) w) (hc : Buf.CellsOut [x.blob.strong.id] w w') : HeldW rest w' := by
  obtain ⟨ha, hnd⟩ := h
  rw [List.map_cons, List.nodup_cons] at hnd
  refine ⟨fun y hy => ?_, hnd.2⟩
  obtain ⟨n, l, hh, h1⟩ := ha y (List.mem_cons_of_mem _ hy)
  have hne : y.blob.strong.id ∉ [x.blob.strong.id] := fun hm => hnd.1 (by
    rw [List.mem_singleton] at hm; rw [← hm]; exact List.mem_map_of_mem hy)
  have hh' : w.cells[y.blob.strong.id]? = some ⟨Cell.enc n, l⟩ := hh
  exact ⟨n, l, hc.slot hne hh', h1⟩

/-- The same writers in another order hold their counts. -/
theorem HeldW.perm {ws ws' : List (Wr Storage)} {w : World} (h : HeldW ws w)
    (hp : ws.Perm ws') : HeldW ws' w :=
  ⟨fun x hx => h.1 x (hp.mem_iff.mpr hx), (hp.map _).nodup_iff.mp h.2⟩

/-- A step that changed no count cell of the writers keeps their counts. -/
theorem HeldW.of_cellsOut {ws : List (Wr Storage)} {w w' : World} {fp : List Nat}
    (h : HeldW ws w) (hc : Buf.CellsOut fp w w') (hn : ∀ x ∈ ws, x.blob.strong.id ∉ fp) :
    HeldW ws w' :=
  ⟨fun x hx => by
    obtain ⟨n, l, hh, h1⟩ := h.1 x hx
    have hh' : w.cells[x.blob.strong.id]? = some ⟨Cell.enc n, l⟩ := hh
    exact ⟨n, l, hc.slot (hn x hx) hh', h1⟩, h.2⟩

/-- A step on a cell writes nothing: every crash state is one from before. -/
theorem quietStep_setCell (Backed : Disk → U64 → Prop) (w : World) (i : Nat) (s : CellSlot) :
    QuietStep home Backed w (w.setCell i s) :=
  ⟨fun d' hd => ⟨d', by rwa [ArcBlob.crashStates_setCell] at hd, rfl⟩,
    fun _ h => ArcBlob.crashSafe_setCell h i s⟩

/-- A buffer call writes nothing: it keeps every crash state. -/
theorem quietStep_stays (Backed : Disk → U64 → Prop) {fp : List Nat} {w w' : World}
    (h : Buf.Stays fp w w') : QuietStep home Backed w w' :=
  ⟨fun d' hd => ⟨d', (Real.crashStates_stays h d').mp hd, rfl⟩,
    fun _ hc d hd => hc d ((Real.crashStates_stays h d).mp hd)⟩

/-- A step on cell `i` changes no other cell. -/
theorem cellsOut_setCell (w : World) (i : Nat) (s : CellSlot) :
    Buf.CellsOut [i] w (w.setCell i s) :=
  ⟨by simp [World.setCell], fun _ _ hj =>
    List.getElem?_set_ne fun h => hj (List.mem_singleton.mpr h.symm)⟩

/-- The drop of a blob handle at the model storage, its close, changes no cell. -/
theorem drop_blob_cells (x : SBlob Storage) {w : World} {Q : Post Unit}
    (h : wp (core.mem.drop_glue x)
      { ok := fun a w' => w'.cells = w.cells → Q.ok a w', panic := Q.panic,
        crash := fun w' => w'.cells = w.cells → Q.crash w', div := Q.div } w) :
    wp (core.mem.drop_glue x) Q w :=
  PagedFoot.wp_cells (id := x.id) (show (Blob.close x).Within _ from
    (M.within_issue (A := PagedFoot.BlobIo x.id) (r := .close x.id) rfl).bind fun _ =>
      M.within_pure ()) h

/-- No destructor law of a writer holds in every world at rest: from a world at rest whose
count cell of the writer's `Arc` holds 0, its drop is undefined behaviour. -/
theorem quiet_wr_needs_live (wr : Wr Storage) {w : World} (hr : Rest w) {l : LockState}
    (h0 : w.Holds wr.blob.strong.id (⟨0⟩ : Usize) l) :
    ¬ QuietDrop home Backed Rest (core.mem.drop_glue wr) := fun h => by
  have h' := h w hr
  have hub : ∀ Q : Post Unit, ¬ wp (core.mem.drop_glue wr.blob) Q w := fun Q hq => by
    rw [Std.Arc.drop_glue_eq, Std.Arc.wp_drop_of_holds wr.blob h0] at hq
    simp at hq
  have hne : (core.mem.drop_glue wr.blob).result w ≠ .panic := fun hp =>
    hub { ok := fun _ _ => True, panic := True } (by rw [wp_def, hp]; trivial)
  rw [PagedInv.drop_writer_eq, wp_def, M.result_dropParts_cons _ _ w hne, ← wp_def,
    wp_bind] at h'
  exact hub _ h'

/-- A step on a cell is a step on that cell only: the rest of the world stays. -/
theorem stays_setCell (w : World) (i : Nat) (s : CellSlot) : Buf.Stays [i] w (w.setCell i s) :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, Nat.le_refl _, by simp [World.setCell],
    fun _ _ hj => List.getElem?_set_ne fun h => hj (List.mem_singleton.mpr h.symm)⟩

/-- The drop of a counted `Arc` of a blob handle gives back one reference: one step on the
count cell, then at the release of the last reference the destructor of the blob handle. It
returns in a world at rest that differs from the start in the count cell only. Premises: the
drop law of a blob handle (`hb`), a step on a cell keeps `Rest` (`hrc`), and the count cell
holds a reference when the drop starts (`Std.Arc.Alive`). -/
theorem quiet_arc (hb : ∀ x : SBlob Storage, QuietDrop home Backed Rest (core.mem.drop_glue x))
    (hrc : ∀ w i s, Rest w → Rest (w.setCell i s)) (a : Std.Arc (SBlob Storage)) :
    StepsOn a.Alive [a.strong.id] Rest (QuietStep home Backed) (QuietStep home Backed)
      (core.mem.drop_glue a) := by
  intro w hr ha
  rw [Std.Arc.drop_glue_eq]
  refine Std.Arc.wp_drop_alive a ha _ (fun n l _ _ => ?_) (fun n l _ _ => ?_)
  · have hq₁ := quietStep_setCell (home := home) Backed w a.strong.id
      ⟨Cell.enc (Std.Count.down n), l⟩
    refine drop_blob_cells a.val (wp_mono (hb a.val _ (hrc w _ _ hr))
      (fun _ w' h hc => ?_) False.elim (fun w' h _ => hq₁.trans h) False.elim)
    obtain ⟨⟨hq, hr'⟩, -⟩ := h
    refine ⟨⟨⟨hq₁.trans hq, hr'⟩, ?_⟩, trivial⟩
    rw [Buf.CellsOut, hc]
    exact cellsOut_setCell w _ _
  · exact ⟨⟨⟨quietStep_setCell Backed w _ _, hrc w _ _ hr⟩, cellsOut_setCell w _ _⟩,
      trivial⟩

/--
The drop of a paged writer, in any phase, from a world at rest: one reference less on the
counted `Arc` of its blob handle, whose release from 1 runs the destructor of the blob handle,
then the drop of its tip buffer (`PagedTip.Laws.wp_drop`).

Premises: the drop law of a blob handle (`hb`), a buffer call keeps `Rest` (`hrs`), and in `w`
the count cell holds a reference and the handles of the tip are valid and do not reach it.

- Ok: a quiet step into a world at rest that changed, of the cells of `w`, only the count cell
  and the cells the handles of the tip reach.
- Crash: inside the destructor of the blob handle, a quiet step.
- No panic, no divergence.
-/
theorem wp_drop_wr (hb : ∀ x : SBlob Storage, QuietDrop home Backed Rest (core.mem.drop_glue x))
    (hrs : ∀ (fp : List Nat) (w w' : World), Rest w → Buf.Stays fp w w' → Rest w')
    {Phase : Type} (wr : commonware_runtime.utils.buffer.paged.writer.Writer (SBlob Storage) Phase)
    {w : World} (hr : Rest w) (ha : wr.blob.Alive w) (hbs : Buf.Bufs w (PagedInv.handles wr))
    (hout : wr.blob.strong.id ∉ Buf.foot w (PagedInv.handles wr)) :
    wp (core.mem.drop_glue wr)
      (stepPost2 (fun w w' => AtRest Rest (QuietStep home Backed) w w' ∧
          Buf.CellsOut (wr.blob.strong.id :: Buf.foot w (PagedInv.handles wr)) w w')
        (QuietStep home Backed) w fun _ _ => True) w := by
  refine PagedInv.wp_drop_writer_seq wr ?_
  refine wp_mono (quiet_arc hb (fun w i s h => hrs _ _ _ h (stays_setCell w i s)) wr.blob w hr ha)
    (fun _ w₁ h₁ => ?_) False.elim (fun _ h => h) False.elim
  obtain ⟨⟨⟨hq₁, hr₁⟩, hc₁⟩, -⟩ := h₁
  have hk : Buf.Keeps (Buf.foot w (PagedInv.handles wr)) w w₁ :=
    ⟨hc₁.1, fun c hc => hc₁.2 c (Buf.foot_lt hbs c hc) fun hm => by
      rw [List.mem_singleton] at hm; exact hout (hm ▸ hc)⟩
  have hfe : Buf.foot w₁ (PagedInv.handles wr) = Buf.foot w (PagedInv.handles wr) :=
    Buf.foot_keeps hbs hk
  refine wp_mono (PagedTip.Laws.wp_drop (b := wr.buffer) (hs := []) (Buf.frame hbs hk).1)
    (fun _ w₂ h => ?_) False.elim (fun _ => False.elim) False.elim
  have hst : Buf.Stays (Buf.foot w (PagedInv.handles wr)) w₁ w₂ := by
    rw [← hfe]; exact h.2.2.2
  refine ⟨⟨⟨hq₁.trans (quietStep_stays Backed hst), hrs _ _ _ hr₁ hst⟩, ?_⟩, trivial⟩
  exact (hc₁.mono fun c hc => by simp at hc; simp [hc]).trans (Buf.CellsOut.of_stays hst)
    fun c _ hc => List.mem_cons_of_mem _ hc

/-- The drop of a recovering writer (`wp_drop_wr`) as a step that changes, of the cells of
the start, only its count cell and cells of `cs`. Premises as `wp_drop_wr`, and `cs` holds the
cells the handles of the tip reach. -/
theorem quiet_drop_wr (hb : ∀ x : SBlob Storage, QuietDrop home Backed Rest (core.mem.drop_glue x))
    (hrs : ∀ (fp : List Nat) (w w' : World), Rest w → Buf.Stays fp w w' → Rest w')
    {Phase : Type} (wr : commonware_runtime.utils.buffer.paged.writer.Writer (SBlob Storage) Phase)
    (cs : List Nat) :
    StepsOn (fun w => wr.blob.Alive w ∧ Buf.Bufs w (PagedInv.handles wr) ∧
        wr.blob.strong.id ∉ Buf.foot w (PagedInv.handles wr) ∧
        ∀ c ∈ Buf.foot w (PagedInv.handles wr), c ∈ cs)
      (wr.blob.strong.id :: cs) Rest (QuietStep home Backed) (QuietStep home Backed)
      (core.mem.drop_glue wr) := by
  rintro w hr ⟨ha, hbs, hout, hcs⟩
  refine wp_mono (wp_drop_wr hb hrs wr hr ha hbs hout) (fun _ w' h => ?_) False.elim
    (fun _ h => h) False.elim
  refine ⟨⟨h.1.1, h.1.2.mono fun c hc => ?_⟩, trivial⟩
  rcases List.mem_cons.mp hc with rfl | hc
  · exact List.mem_cons_self
  · exact List.mem_cons_of_mem _ (hcs c hc)

/-- The writers `ws` can drop one after another in `w`: they hold their counts (`HeldW`), the
handles of each are valid, no count cell is a cell the handles of a writer reach, and two
writers with distinct count cells reach no common cell. -/
structure DropW (ws : List (Wr Storage)) (w : World) : Prop where
  held : HeldW ws w
  bufs : ∀ x ∈ ws, Buf.Bufs w (PagedInv.handles x)
  out : ∀ x ∈ ws, ∀ y ∈ ws, x.blob.strong.id ∉ Buf.foot w (PagedInv.handles y)
  disj : ∀ x ∈ ws, ∀ y ∈ ws, x.blob.strong.id ≠ y.blob.strong.id →
    ∀ c ∈ Buf.foot w (PagedInv.handles x), c ∉ Buf.foot w (PagedInv.handles y)

/-- The cells the drops of the writers `ws` change in `w`: the count cell of each and the
cells the handles of its tip reach. -/
def dropCells (ws : List (Wr Storage)) (w : World) : List Nat :=
  ws.flatMap fun x => x.blob.strong.id :: Buf.foot w (PagedInv.handles x)

/-- Writers whose tips reach in `w'` the cells they reached in `w` have the same drop cells. -/
theorem dropCells_congr {ws : List (Wr Storage)} {w w' : World}
    (h : ∀ x ∈ ws, Buf.foot w' (PagedInv.handles x) = Buf.foot w (PagedInv.handles x)) :
    dropCells ws w' = dropCells ws w := by
  unfold dropCells
  induction ws with
  | nil => rfl
  | cons x rest ih =>
    rw [List.flatMap_cons, List.flatMap_cons, h x List.mem_cons_self,
      ih fun y hy => h y (List.mem_cons_of_mem _ hy)]

/-- A step that changes no cell the drops of the writers change keeps them able to drop, and
they change the cells they changed. -/
theorem DropW.keep {ws : List (Wr Storage)} {fp : List Nat} {w w' : World} (h : DropW ws w)
    (hc : Buf.CellsOut fp w w') (hout : ∀ c ∈ dropCells ws w, c ∉ fp) :
    DropW ws w' ∧ dropCells ws w' = dropCells ws w := by
  have hmem : ∀ x ∈ ws, ∀ c ∈ x.blob.strong.id :: Buf.foot w (PagedInv.handles x),
      c ∈ dropCells ws w := fun x hx c hc' => List.mem_flatMap.mpr ⟨x, hx, hc'⟩
  have hk : ∀ x ∈ ws, Buf.Keeps (Buf.foot w (PagedInv.handles x)) w w' := fun x hx =>
    ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt (h.bufs x hx) c hm)
      (hout c (hmem x hx c (List.mem_cons_of_mem _ hm)))⟩
  have hfe : ∀ x ∈ ws, Buf.foot w' (PagedInv.handles x) = Buf.foot w (PagedInv.handles x) :=
    fun x hx => Buf.foot_keeps (h.bufs x hx) (hk x hx)
  refine ⟨⟨h.held.of_cellsOut hc fun x hx => hout _ (hmem x hx _ List.mem_cons_self),
    fun x hx => (Buf.frame (h.bufs x hx) (hk x hx)).1,
    fun x hx y hy => by rw [hfe y hy]; exact h.out x hx y hy,
    fun x hx y hy hxy c hcx => by
      rw [hfe x hx] at hcx
      rw [hfe y hy]
      exact h.disj x hx y hy hxy c hcx⟩, dropCells_congr hfe⟩

/-- Whether writers can drop one after another depends on their count `Arc`s and their tips
only: writers each with the `Arc` and the tip of one of `ws` can, when their count cells are
distinct. -/
theorem DropW.congr {ws ws' : List (Wr Storage)} {w : World} (h : DropW ws w)
    (he : ∀ x ∈ ws', ∃ y ∈ ws, x.blob = y.blob ∧ PagedInv.handles x = PagedInv.handles y)
    (hnd : (ws'.map (·.blob.strong.id)).Nodup) : DropW ws' w := by
  refine ⟨⟨fun x hx => ?_, hnd⟩, fun x hx => ?_, fun x hx y hy => ?_, fun x hx y hy hxy => ?_⟩
  · obtain ⟨x', hx', hb, -⟩ := he x hx
    rw [hb]; exact h.held.1 x' hx'
  · obtain ⟨x', hx', -, hh⟩ := he x hx
    rw [hh]; exact h.bufs x' hx'
  · obtain ⟨x', hx', hb, -⟩ := he x hx
    obtain ⟨y', hy', -, hh⟩ := he y hy
    rw [hb, hh]; exact h.out x' hx' y' hy'
  · obtain ⟨x', hx', hb, hh⟩ := he x hx
    obtain ⟨y', hy', hb', hh'⟩ := he y hy
    rw [hh, hh']
    rw [hb, hb'] at hxy
    exact h.disj x' hx' y' hy' hxy

/-- Writers each with the `Arc` and the tip of one of `ws` change on their drops only cells the
drops of `ws` change. -/
theorem dropCells_sub {ws ws' : List (Wr Storage)} {w : World}
    (he : ∀ x ∈ ws', ∃ y ∈ ws, x.blob = y.blob ∧ PagedInv.handles x = PagedInv.handles y) :
    ∀ c ∈ dropCells ws' w, c ∈ dropCells ws w := fun c hc => by
  obtain ⟨x, hx, hcx⟩ := List.mem_flatMap.mp hc
  obtain ⟨y, hy, hb, hh⟩ := he x hx
  rw [hb, hh] at hcx
  exact List.mem_flatMap.mpr ⟨y, hy, hcx⟩

/-- The same writers in another order can drop one after another. -/
theorem DropW.perm {ws ws' : List (Wr Storage)} {w : World} (h : DropW ws w)
    (hp : ws.Perm ws') : DropW ws' w :=
  h.congr (fun y hy => ⟨y, hp.mem_iff.mpr hy, rfl, rfl⟩) ((hp.map _).nodup_iff.mp h.held.2)

/-- Of writers that can drop one after another, the cells the drops of the first part change
are no cells the drops of the second part change. -/
theorem DropW.apart {l₁ l₂ : List (Wr Storage)} {w : World} (h : DropW (l₁ ++ l₂) w) :
    ∀ c ∈ dropCells l₁ w, c ∉ dropCells l₂ w := by
  intro c hc hc'
  obtain ⟨x, hx, hcx⟩ := List.mem_flatMap.mp hc
  obtain ⟨y, hy, hcy⟩ := List.mem_flatMap.mp hc'
  have hx' : x ∈ l₁ ++ l₂ := List.mem_append_left _ hx
  have hy' : y ∈ l₁ ++ l₂ := List.mem_append_right _ hy
  have hne : x.blob.strong.id ≠ y.blob.strong.id := by
    have hnd := h.held.2
    rw [List.map_append, List.nodup_append] at hnd
    exact hnd.2.2 _ (List.mem_map_of_mem hx) _ (List.mem_map_of_mem hy)
  rcases List.mem_cons.mp hcx with rfl | hcx <;> rcases List.mem_cons.mp hcy with he | hcy
  · exact hne he
  · exact h.out x hx' y hy' hcy
  · subst he; exact h.out y hy' x hx' hcx
  · exact h.disj x hx' y hy' hne c hcx hcy

/-- After the drop of the first writer, which changed only its count cell and the cells of its
tip, the others can drop as before and reach the cells they reached. -/
theorem DropW.tail {x : Wr Storage} {rest : List (Wr Storage)} {w w' : World}
    (h : DropW (x :: rest) w)
    (hc : Buf.CellsOut (x.blob.strong.id :: Buf.foot w (PagedInv.handles x)) w w') :
    DropW rest w' ∧
      ∀ y ∈ rest, Buf.foot w' (PagedInv.handles y) = Buf.foot w (PagedInv.handles y) := by
  have hnd := h.held.2
  rw [List.map_cons, List.nodup_cons] at hnd
  have hne : ∀ y ∈ rest, x.blob.strong.id ≠ y.blob.strong.id := fun y hy he =>
    hnd.1 (he ▸ List.mem_map_of_mem hy)
  have hm : ∀ y ∈ rest, y ∈ x :: rest := fun y hy => List.mem_cons_of_mem _ hy
  -- The cells a later writer reaches are no cells the drop changed.
  have hkeep : ∀ y ∈ rest, Buf.Keeps (Buf.foot w (PagedInv.handles y)) w w' := fun y hy =>
    ⟨hc.1, fun c hcy => hc.2 c (Buf.foot_lt (h.bufs y (hm y hy)) c hcy) fun hc' => by
      rcases List.mem_cons.mp hc' with he | hc'
      · exact h.out x List.mem_cons_self y (hm y hy) (he ▸ hcy)
      · exact h.disj x List.mem_cons_self y (hm y hy) (hne y hy) c hc' hcy⟩
  have hfe : ∀ y ∈ rest, Buf.foot w' (PagedInv.handles y) = Buf.foot w (PagedInv.handles y) :=
    fun y hy => Buf.foot_keeps (h.bufs y (hm y hy)) (hkeep y hy)
  refine ⟨⟨HeldW.of_cellsOut ⟨fun y hy => h.held.1 y (hm y hy), hnd.2⟩ hc fun y hy hc' => ?_,
    fun y hy => (Buf.frame (h.bufs y (hm y hy)) (hkeep y hy)).1,
    fun y hy z hz => by rw [hfe z hz]; exact h.out y (hm y hy) z (hm z hz),
    fun y hy z hz hyz c hcy => by
      rw [hfe y hy] at hcy
      rw [hfe z hz]
      exact h.disj y (hm y hy) z (hm z hz) hyz c hcy⟩, hfe⟩
  rcases List.mem_cons.mp hc' with he | hc'
  · exact hne y hy he.symm
  · exact h.out y (hm y hy) x List.mem_cons_self hc'

theorem DropW.nil (w : World) : DropW [] w :=
  ⟨⟨(fun _ h => nomatch h), List.nodup_nil⟩, (fun _ h => nomatch h), (fun _ h => nomatch h),
    (fun _ h => nomatch h)⟩

/-- Writers that can drop one after another, with one more in front: its count cell holds a
reference and is none of theirs, its handles are valid, reach no count cell of them all and no
cell their handles reach, and their handles do not reach its count cell. -/
theorem DropW.cons {x : Wr Storage} {ws : List (Wr Storage)} {w : World} (h : DropW ws w)
    (ha : x.blob.Alive w) (hn : ∀ y ∈ ws, y.blob.strong.id ≠ x.blob.strong.id)
    (hb : Buf.Bufs w (PagedInv.handles x))
    (ho : ∀ y ∈ x :: ws, y.blob.strong.id ∉ Buf.foot w (PagedInv.handles x))
    (hi : ∀ y ∈ ws, x.blob.strong.id ∉ Buf.foot w (PagedInv.handles y))
    (hd : ∀ y ∈ ws, ∀ c ∈ Buf.foot w (PagedInv.handles x), c ∉ Buf.foot w (PagedInv.handles y)) :
    DropW (x :: ws) w := by
  refine ⟨⟨fun y hy => ?_, ?_⟩, fun y hy => ?_, fun y hy z hz => ?_, fun y hy z hz hyz => ?_⟩
  · rcases List.mem_cons.mp hy with rfl | hy
    · exact ha
    · exact h.held.1 y hy
  · rw [List.map_cons, List.nodup_cons]
    refine ⟨fun hm => ?_, h.held.2⟩
    obtain ⟨y, hy, he⟩ := List.mem_map.mp hm
    exact hn y hy he
  · rcases List.mem_cons.mp hy with rfl | hy
    · exact hb
    · exact h.bufs y hy
  · rcases List.mem_cons.mp hz with rfl | hz₁
    · exact ho y hy
    · rcases List.mem_cons.mp hy with rfl | hy₁
      · exact hi z hz₁
      · exact h.out y hy₁ z hz₁
  · rcases List.mem_cons.mp hy with rfl | hy₁ <;> rcases List.mem_cons.mp hz with rfl | hz₁
    · exact absurd rfl hyz
    · exact hd z hz₁
    · exact fun c hc hm => hd y hy₁ c hm hc
    · exact h.disj y hy₁ z hz₁ hyz

/--
The drops of the writers of the entries `l`, first to last (`Commonware.Std.dropAll`), each as
`wp_drop_wr`.

Premises as `wp_drop_wr`, for writers that can drop one after another (`DropW`).

- Ok: a quiet step into a world at rest that changed, of the cells of `w`, only the cells the
  drops change (`dropCells`).
- Crash: inside the destructor of a blob handle, a quiet step.
- No panic, no divergence.
-/
theorem wp_drop_wrs (hb : ∀ x : SBlob Storage, QuietDrop home Backed Rest (core.mem.drop_glue x))
    (hrs : ∀ (fp : List Nat) (w w' : World), Rest w → Buf.Stays fp w w' → Rest w')
    (l : List (U64 × Wr Storage)) {w : World} (hr : Rest w) (hd : DropW (l.map (·.2)) w) :
    wp (Commonware.Std.dropAll l)
      (stepPost2 (fun w w' => AtRest Rest (QuietStep home Backed) w w' ∧
          Buf.CellsOut (dropCells (l.map (·.2)) w) w w')
        (QuietStep home Backed) w fun _ _ => True) w := by
  induction l generalizing w with
  | nil =>
    show wp (pure ()) _ w
    rw [wp_pure]
    exact ⟨⟨⟨QuietStep.refl home Backed w, hr⟩, Buf.CellsOut.refl _ w⟩, trivial⟩
  | cons kv rest ih =>
    show wp (core.mem.drop_glue kv >>= fun _ => Commonware.Std.dropAll rest) _ w
    rw [wp_bind]
    show wp (M.dropParts [core.mem.drop_glue kv.1, core.mem.drop_glue kv.2]) _ w
    rw [show core.mem.drop_glue kv.1 = (pure () : M Unit) from rfl, M.dropParts_pure_cons,
      M.dropParts_single, wp_erase]
    have hx : kv.2 ∈ (kv :: rest).map (·.2) := List.mem_cons_self
    refine wp_mono (wp_drop_wr hb hrs kv.2 hr (hd.held.1 _ hx) (hd.bufs _ hx) (hd.out _ hx _ hx))
      (fun _ w₁ h₁ => ?_) False.elim (fun _ h => h) False.elim
    obtain ⟨⟨⟨hq₁, hr₁⟩, hc₁⟩, -⟩ := h₁
    obtain ⟨hd₁, hfe⟩ := DropW.tail hd hc₁
    refine wp_mono (ih hr₁ hd₁) (fun _ w₂ h₂ => ?_) False.elim (fun _ h => hq₁.trans h)
      False.elim
    obtain ⟨⟨⟨hq₂, hr₂⟩, hc₂⟩, -⟩ := h₂
    refine ⟨⟨⟨hq₁.trans hq₂, hr₂⟩, (cellsOut_append hc₁ hc₂).mono fun c hc => ?_⟩, trivial⟩
    simp only [dropCells, List.map_cons, List.flatMap_cons, List.mem_append, List.mem_flatMap]
      at hc ⊢
    rcases hc with hc | ⟨y, hy, hcy⟩
    · exact Or.inl hc
    · rw [hfe y hy] at hcy
      exact Or.inr ⟨y, hy, hcy⟩

/-- Dropping the recovered writers drops each of them in key order (`wp_drop_wrs`), as a step
that changes, of the cells of the start, only cells of `cs`. Nothing is written. Premises as
`wp_drop_wr`, the writers can drop one after another (`DropW`), and `cs` holds the cells their
drops change. -/
theorem quiet_writers (hb : ∀ x : SBlob Storage, QuietDrop home Backed Rest (core.mem.drop_glue x))
    (hrs : ∀ (fp : List Nat) (w w' : World), Rest w → Buf.Stays fp w w' → Rest w')
    (m : FixedRecovery.Pending Storage) (cs : List Nat) :
    StepsOn (fun w => DropW (m.entries.map (·.2)) w ∧
        ∀ c ∈ dropCells (m.entries.map (·.2)) w, c ∈ cs) cs Rest
      (QuietStep home Backed) (QuietStep home Backed) (core.mem.drop_glue m) := by
  rintro w hr ⟨hd, hcs⟩
  show wp (Commonware.Std.dropSlice m.entries) _ w
  exact Commonware.Std.wp_dropSlice_of_dropAll (wp_mono (wp_drop_wrs hb hrs m.entries hr hd)
    (fun _ _ h => ⟨⟨h.1.1, h.1.2.mono hcs⟩, trivial⟩) False.elim (fun _ h => h) False.elim)

/-- `quiet_dropWraps` for the loop of the drops of the wrappers. -/
private theorem quiet_dropAll
    (hb : ∀ x : SBlob Storage, QuietDrop home Backed Rest (core.mem.drop_glue x))
    (hrs : ∀ (fp : List Nat) (w w' : World), Rest w → Buf.Stays fp w w' → Rest w')
    (l : List Real.Wrap) (cs : List Nat) :
    StepsOn (fun w => Buf.Bufs w (Real.dataOf l) ∧ Buf.foot w (Real.dataOf l) = cs) cs Rest
      (QuietStep home Backed) (QuietStep home Backed) (Commonware.Std.dropAll l) := by
  induction l generalizing cs with
  | nil =>
    intro w hr _
    simp only [Commonware.Std.dropAll, wp_pure]
    exact ⟨⟨⟨QuietStep.refl home Backed w, hr⟩, Buf.CellsOut.refl _ w⟩, trivial⟩
  | cons x rest ih =>
    rintro w hr ⟨hbw, rfl⟩
    simp only [Commonware.Std.dropAll]
    rw [wp_bind]
    have hb0 : Buf.Bufs w (.mut x.data :: Real.dataOf rest) := hbw
    refine Real.wp_drop_wrap_of x hb0
      (wp_mono (hb x.blob w hr) ?_ False.elim (fun _ h => h) False.elim)
    rintro _ v1 ⟨⟨hq1, hr1⟩, -⟩ v' hst hb' hk' - hco
    have hfr : Buf.foot v' (Real.dataOf rest) = Buf.foot w (Real.dataOf rest) :=
      Buf.foot_keeps (Buf.forget hb0) hk'
    have hq' : QuietStep home Backed w v' := hq1.trans (quietStep_stays Backed hst)
    refine wp_mono (ih (Buf.foot w (Real.dataOf rest)) v' (hrs _ _ _ hr1 hst) ⟨hb', hfr⟩)
      ?_ False.elim (fun _ h => hq'.trans h) False.elim
    rintro _ v'' ⟨⟨⟨hq'', hr''⟩, hc''⟩, -⟩
    refine ⟨⟨⟨hq'.trans hq'', hr''⟩, (cellsOut_append hco hc'').mono fun c hc => ?_⟩, trivial⟩
    rcases List.mem_append.mp hc with h | h
    · exact Buf.foot_mono (fun y hy => by
        rw [List.mem_singleton] at hy; subst hy; exact List.mem_cons_self ..) c h
    · exact Buf.foot_mono (fun y hy => List.mem_cons_of_mem _ hy) c h

/--
Dropping the blob wrappers `l` of the checkpoint store, first to last (`Real.dropWraps`), as
the drop of the store runs it: each closes its blob handle and releases its buffer
(`Real.wp_drop_wrap_of`).

Premises: the drop law of a blob handle (`hb`), a buffer call keeps `Rest` (`hrs`), and in
the world of the start the buffers of `l` are valid together and reach the cells `cs`.

- Ok: a quiet step into a world at rest that changed, of the cells of the start, only `cs`.
- Crash: inside a close, a quiet step.
- No panic, no divergence.
-/
theorem quiet_dropWraps
    (hb : ∀ x : SBlob Storage, QuietDrop home Backed Rest (core.mem.drop_glue x))
    (hrs : ∀ (fp : List Nat) (w w' : World), Rest w → Buf.Stays fp w w' → Rest w')
    (l : List Real.Wrap) (cs : List Nat) :
    StepsOn (fun w => Buf.Bufs w (Real.dataOf l) ∧ Buf.foot w (Real.dataOf l) = cs) cs Rest
      (QuietStep home Backed) (QuietStep home Backed) ((Real.dropWraps l).erase) := by
  intro w hr hP
  rw [wp_erase, wp_def, Real.result_dropWraps l (hs := []) (by rw [List.append_nil]; exact hP.1),
    ← wp_def]
  exact quiet_dropAll hb hrs l cs w hr hP

namespace ClearLaws

variable (R : ClearLaws N home Backed Rest BlobPart JBlob (journalOps Storage))
include R

/-- The leaf law of the context on the constant extracted code calls. -/
theorem blob_ctx (x : Storage) : HomeDrop N home Backed Rest (core.mem.drop_glue x) :=
  R.drop_ctx x

/-- The leaf law of the page cache handle on the constant extracted code calls. -/
theorem blob_cache (x : Cache) : HomeDrop N home Backed Rest (core.mem.drop_glue x) :=
  R.drop_cache x

/-- The leaf law of a blob handle on the constant extracted code calls. -/
theorem quiet_blob (x : SBlob Storage) : QuietDrop home Backed Rest (core.mem.drop_glue x) :=
  R.drop_blob x

/-- The leaf law of a journal blob handle on the constant extracted code calls. -/
theorem blob_jblob (x : SBlob Storage) (h : JBlob x) :
    HomeDrop N home Backed Rest (core.mem.drop_glue x) :=
  fun w hr => R.drop_jblob x w hr h

/-- Dropping a `fixed::Config` drops its page cache handle. The checkpoint store stays
usable, nothing is written. -/
theorem blob_cfg (cfg : commonware_storage.journal.contiguous.fixed.Config) :
    HomeDrop N home Backed Rest (core.mem.drop_glue cfg) :=
  R.blob_cache cfg.page_cache

/-- Dropping a blob `Partition` drops its context and its page cache handle. The checkpoint
store stays usable, nothing is written. -/
theorem blob_partition (p : Partition Storage) : HomeDrop N home Backed Rest
    (core.mem.drop_glue p) :=
  Steps.bind homeSeq (R.blob_ctx p.context) fun _ => R.blob_cache p.page_cache

/-- A recovering writer gives back one reference of its blob handle's `Arc` (at the release
of the last one the destructor of the blob handle, which writes nothing), then releases its tip
buffer (`quiet_drop_wr`). It returns in a world at rest that differs from the start in the
count cell and cells of `cs` only. Premises: a buffer call keeps `Rest` (`hrs`), the count cell
holds a reference, the handles of the tip are valid, do not reach the count cell and reach
cells of `cs` only. -/
theorem quiet_wr (hrs : ∀ (fp : List Nat) (w w' : World), Rest w → Buf.Stays fp w w' → Rest w')
    (wr : Wr Storage) (cs : List Nat) :
    StepsOn (fun w => wr.blob.Alive w ∧ Buf.Bufs w (PagedInv.handles wr) ∧
        wr.blob.strong.id ∉ Buf.foot w (PagedInv.handles wr) ∧
        ∀ c ∈ Buf.foot w (PagedInv.handles wr), c ∈ cs)
      (wr.blob.strong.id :: cs) Rest (QuietStep home Backed) (QuietStep home Backed)
      (core.mem.drop_glue wr) :=
  quiet_drop_wr R.quiet_blob hrs wr cs

/-- Dropping an optional writer, such as the value a map insert or remove returns. Nothing
is written. Premises as `quiet_wr` for a writer it holds. -/
theorem quiet_writer (hrs : ∀ (fp : List Nat) (w w' : World), Rest w → Buf.Stays fp w w' → Rest w')
    (x : Option (Wr Storage)) (cs : List Nat) :
    StepsOn (fun w => ∀ wr, x = some wr → wr.blob.Alive w ∧ Buf.Bufs w (PagedInv.handles wr) ∧
        wr.blob.strong.id ∉ Buf.foot w (PagedInv.handles wr) ∧
        ∀ c ∈ Buf.foot w (PagedInv.handles wr), c ∈ cs)
      (x.toList.map (·.blob.strong.id) ++ cs)
      Rest (QuietStep home Backed) (QuietStep home Backed) (core.mem.drop_glue x) := by
  cases x with
  | none => exact (StepsOn.pure quietSeq).cells fun _ h => nomatch h
  | some wr => exact fun w hr hh => R.quiet_wr hrs wr cs w hr (hh wr rfl)

/-- Dropping the recovered writers drops each of them in key order. Nothing is written.
Premises: the writers can drop one after another (`DropW`), and `cs` holds the cells their
drops change. -/
theorem quiet_pending (hrs : ∀ (fp : List Nat) (w w' : World), Rest w → Buf.Stays fp w w' → Rest w')
    (m : FixedRecovery.Pending Storage) (cs : List Nat) :
    StepsOn (fun w => DropW (m.entries.map (·.2)) w ∧
        ∀ c ∈ dropCells (m.entries.map (·.2)) w, c ∈ cs) cs Rest
      (QuietStep home Backed) (QuietStep home Backed) (core.mem.drop_glue m) :=
  quiet_writers R.quiet_blob hrs m cs

end ClearLaws

end drops

end Commonware.Proofs.FixedJournal
