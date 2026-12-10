import Commonware.Proofs.FixedJournalR3WriterFrame

/-!
# A computation that stays on one blob, next to an open checkpoint store

```text
 CalmD I m            Calm where defined: a run that reaches undefined behaviour is not
                      covered, a wp fact of m rules it out (wp_and_wpd)
 Local id m           m issues requests on handle id only (OnBlob) and, from a world with
                      nothing pending and fresh tickets, returns in such a world where it
                      has a meaning (CalmD)
 Kept n H .. X w w'   return of a step on the objects in X: the world is at rest for the open
                      store (RestH), the objects of the partition of home and the stored
                      replies are kept and every crash state shows old checkpoint copies
                      (HomeKept), and every object outside X is the same object
 KeptCrash n home X   crash inside such a step: every crash state shows old checkpoint
                      entries, and every settled object outside X shows one of its own
                      crash contents under its name
 wp_local             a Local computation on a handle that is not a store handle, started at
                      rest, is such a step, on top of any other fact about it
 KeptF H .. X w w'    Kept with the frame of the partition of home (Framed, the stored
                      replies) in place of HomeKept: what the frame rule alone gives. A store
                      of home stays usable where its cells are kept (HomeKept.live)
 wp_localF            wp_local with KeptF
```
-/

namespace Commonware.Proofs.FixedJournal.R3W

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Journal
open Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.Paged (Plain)
open Commonware.Proofs.PagedSync (FileIn Cuts)
open commonware_storage.metadata (Config)

/--
`Calm` where defined. From a world with nothing pending, fresh tickets and a disk with `I` the
computation returns in such a world, unless it reaches undefined behaviour. A `wp` fact of the
same computation rules that out (`wp_and_wpd`).
-/
def CalmD {α : Type} (I : Disk → Prop) (m : M α) : Prop :=
  ∀ w : World, w.pending = [] → w.Fresh → I w.disk → wpd m (calmPost I α) w

theorem calmD_of_calm {α : Type} {I : Disk → Prop} {m : M α} (h : Calm I m) : CalmD I m :=
  fun w hi hf hd => wpd_of_wp (h w hi hf hd)

theorem CalmD.bind {α β : Type} {I : Disk → Prop} {m : M α} {k : α → M β} (hm : CalmD I m)
    (hk : ∀ a, CalmD I (k a)) : CalmD I (m >>= k) := by
  intro w hi hf hd
  rw [wpd_bind]
  exact wpd_mono (hm w hi hf hd) (fun a w' h => hk a w' h.1 h.2.1 h.2.2) (fun _ => trivial)
    (fun _ _ => trivial) (fun _ => trivial)

/-- The computation stays on the blob behind handle `id`: it issues requests on that handle
only, and from a world with nothing pending and fresh tickets it returns in such a world, where
it has a meaning. -/
structure Local (id : Nat) {α : Type} (m : M α) : Prop where
  within : m.Within (OnBlob id)
  calm : CalmD (fun _ => True) m

/-- What a step on the objects in `X` keeps when it returns. -/
structure Kept (n : Nat) (H : Nat → Prop) (BlobPart : String → Prop) (home : Config Unit)
    (X : Nat → Prop) (w w' : World) : Prop where
  rest : RestH H BlobPart home w'
  home : HomeKept n home w w'
  others : ∀ j f, ¬ X j → w.disk.files[j]? = some f → w'.disk.files[j]? = some f

/-- Object `j` of disk `d` is `f`, settled under the name `nm` and committed. A handle on
it need not exist. -/
structure Linked (d : Disk) (j : Nat) (f : File) (nm : BlobName) : Prop where
  file : d.files[j]? = some f
  name : f.name = some nm
  settled : f.link = .settled
  committed : f.tentative = false

theorem Linked.of_plain {d : Disk} {j : Nat} {f : File} {nm : BlobName} (h : Plain d j f nm) :
    Linked d j f nm :=
  ⟨Disk.handle_file h.handle, h.name, h.settled, h.committed⟩

/-- What a step on the objects in `X` keeps when the process dies inside it. -/
structure KeptCrash (n : Nat) (home : Config Unit) (X : Nat → Prop) (w w' : World) : Prop where
  old : Old (copiesView home.partition) w w'
  others : ∀ j f nm, ¬ X j → Linked w.disk j f nm → CrashSafe (FileIn j nm (Cuts f)) w'

/-- No effect changes a stored reply, also when the process dies at it. -/
theorem stable_replies (w0 : World) :
    Stable fun w => ∀ t x, w0.reply? t = some x → w.reply? t = some x := by
  intro e w h
  cases hx : w.exec e with
  | next r w' => exact fun t x h0 => World.exec_reply_stable e w w' r t x (h t x h0) hx
  | hang => trivial
  | crash w' =>
    cases e with
    | wait t' =>
      simp only [World.exec] at hx
      split at hx
      · simp only [Exec.crash.injEq] at hx
        subst hx
        intro t x h0
        exact World.reply?_background _ _ w t x (h t x h0)
      · split at hx <;> cases hx
    | draw => simp [World.exec] at hx
    | emit ev => simp [World.exec] at hx
    | issue q => simp [World.exec] at hx
    | poll t' => simp [World.exec] at hx
    | cell c =>
      rw [World.exec_cell] at hx
      split at hx <;> cases hx
    | yield =>
      rw [World.exec_yield_crash hx]
      exact h
    | task op =>
      rw [World.exec_task_crash hx]
      exact h
    | weak q o => simp [World.exec] at hx
    | tls key put => simp [World.exec] at hx

variable {n : Nat} {H : Nat → Prop} {BlobPart : String → Prop} {home : Config Unit}
  {w : World} {id : Nat}

/-- Two frames of a partition compose. The fence of the second step is the fence of the first:
the first keeps the objects behind its fence, and every object of the partition is behind it. -/
theorem framed_trans {P : String} {w₁ w₂ w₃ : World}
    (h₁ : Framed P (w₁.disk.partIdx P) w₁.disk w₂) (h₂ : Framed P (w₂.disk.partIdx P) w₂.disk w₃) :
    Framed P (w₁.disk.partIdx P) w₁.disk w₃ := by
  have hX : w₂.disk.partIdx P = w₁.disk.partIdx P := by
    funext i
    apply propext
    constructor
    · rintro ⟨f, hf, hin⟩
      exact h₁.fenced.inside i f hf hin
    · rintro ⟨f, hf, hin⟩
      exact ⟨f, by rw [h₁.kept i ⟨f, hf, hin⟩]; exact hf, hin⟩
  rw [hX] at h₂
  exact ⟨h₁.base, h₂.fenced, fun i hi => (h₂.kept i hi).trans (h₁.kept i hi),
    h₂.parts.trans h₁.parts, h₂.pending⟩

/-- What a step on the objects in `X` keeps when it returns, by the frame rule: the world is at
rest for the open store (`RestH`), the objects of the partition of `home` are those of `w`
(`Framed`, the fence the objects of that partition in `w`), every stored reply stays, and
every object outside `X` is the same object. -/
structure KeptF (H : Nat → Prop) (BlobPart : String → Prop) (home : Config Unit)
    (X : Nat → Prop) (w w' : World) : Prop where
  rest : RestH H BlobPart home w'
  framed : Framed home.partition (w.disk.partIdx home.partition) w.disk w'
  replies : ∀ t x, w.reply? t = some x → w'.reply? t = some x
  others : ∀ j f, ¬ X j → w.disk.files[j]? = some f → w'.disk.files[j]? = some f

/-- Two steps keep what the first keeps, when the second touches only objects of the first. -/
theorem KeptF.trans {X Y : Nat → Prop} {w₁ w₂ w₃ : World}
    (h₁ : KeptF H BlobPart home X w₁ w₂) (h₂ : KeptF H BlobPart home Y w₂ w₃)
    (hXY : ∀ j, Y j → X j) : KeptF H BlobPart home X w₁ w₃ :=
  ⟨h₂.rest, framed_trans h₁.framed h₂.framed, fun t x h => h₂.replies t x (h₁.replies t x h),
    fun j f hj hf => h₂.others j f (fun hy => hj (hXY j hy)) (h₁.others j f hj hf)⟩

/-- `KeptF` from a world at rest is `Kept`: the frame of the partition of `home` keeps its
objects and the stored replies, and every crash state shows old checkpoint copies. -/
theorem KeptF.kept {X : Nat → Prop} {w' : World} (hr : RestH H BlobPart home w)
    (hk : KeptF H BlobPart home X w w') : Kept n H BlobPart home X w w' :=
  ⟨hk.rest, ⟨⟨hk.framed.sameOn, hk.replies⟩,
    LawsW.old_of_framed (hr.rest.framed home.partition) hk.framed⟩, hk.others⟩

/-- A step on the objects in `X` from a world at rest, that changed of the cells of `w` only
cells of `F`, none of them a cell of the buffers of the live checkpoint store `cp` opened with
`home`, keeps `cp` live (`HomeKept.liveRest`). -/
theorem Kept.live
    {X : Nat → Prop} {F : List Nat} {w' : World}
    (hk : Kept n H BlobPart home X w w') (hr : RestH H BlobPart home w)
    {cp : commonware_storage.journal.contiguous.checkpoint.Checkpoint Storage}
    (hl : (storeContract n).Live cp.metadata w)
    (hh : ((storeContract n).abs cp.metadata).home = home) (hc : Buf.CellsOut F w w')
    (hF : ∀ c ∈ F, c ∉ Buf.foot w ((storeContract n).handles cp.metadata)) :
    (storeContract n).Live cp.metadata w' := by
  have hb : Buf.Bufs w ((storeContract n).handles cp.metadata) := by
    have h := hl.1.shows.bufs
    rw [List.append_nil] at h
    exact h
  exact (hk.home.liveRest hl hh hr.rest hk.rest.rest
    ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt hb c hm) fun hf => hF c hf hm⟩).1

/-- A crash in a second step on objects of the first is a crash of the two steps. -/
theorem KeptCrash.after_keptF {X Y : Nat → Prop} {w₁ w₂ w₃ : World} (hr : LawsW.Rest w₁)
    (h₁ : KeptF H BlobPart home X w₁ w₂) (h₂ : KeptCrash n home Y w₂ w₃)
    (hXY : ∀ j, Y j → X j) : KeptCrash n home X w₁ w₃ :=
  ⟨Journal.Old.trans (LawsW.old_of_framed (hr.framed home.partition) h₁.framed) h₂.old,
    fun j f nm hj hp => h₂.others j f nm (fun hy => hj (hXY j hy))
      ⟨h₁.others j f hj hp.file, hp.name, hp.settled, hp.committed⟩⟩

/--
The frame of a computation that stays on one blob, by the frame rule alone. Started at rest for
an open store, on a handle that is no handle of the store, it is a step on that handle alone:
`KeptF` when it returns and `KeptCrash` when the process dies, on top of any other fact `Q`
about it. Panic and divergence are those of `Q`.
-/
theorem wp_localF {α : Type} {m : M α} (hl : Local id m) (hr : RestH H BlobPart home w)
    (hid : ¬ H id) {Q : Post α} (h : wp m Q w) :
    wp m { ok := fun a w' => Q.ok a w' ∧ KeptF H BlobPart home (· = id) w w'
           panic := Q.panic
           crash := fun w' => Q.crash w' ∧ KeptCrash n home (· = id) w w'
           div := Q.div } w := by
  have hX : ¬ w.disk.partIdx home.partition id :=
    fun ⟨f, hf, hin⟩ => hid (hr.homeIn id f hf hin)
  have h1 := wp_and_frame (hl.within.mono (OnBlob.outside hX))
    (hr.rest.framed home.partition) h
  have h2 := wp_beside hl.within hr.rest.idle h1
  have h3 := wp_with_stable stable_wellFormed hr.wf h2
  have h4 := wp_with_stable (stable_of_diskStable (diskStable_outOf H BlobPart)) hr.outOf h3
  have h5 := wp_with_stable (stable_replies w) (fun _ _ h => h) h4
  have h6 := wp_and_wpd h5 (hl.calm w hr.rest.idle hr.rest.fresh trivial)
  refine wp_mono h6 ?_ (fun h => h.1) ?_ (fun h => h.1)
  · rintro a w' ⟨⟨⟨⟨⟨⟨hq, hF⟩, hB⟩, hwf⟩, hout⟩, hrep⟩, hi', hf', -⟩
    refine ⟨hq, ⟨⟨hi', hf', hwf.links⟩, hwf, fun i f hf hin => ?_, hout⟩, hF, hrep,
      fun j f hj hf => hB.kept j f hj hf⟩
    obtain ⟨f0, hf0, hin0⟩ := hF.fenced.inside i f hf hin
    exact hr.homeIn i f0 hf0 hin0
  · rintro w' ⟨⟨⟨⟨⟨⟨hq, hF⟩, hB⟩, -⟩, -⟩, -⟩, -⟩
    exact ⟨hq, LawsW.old_of_framed (hr.rest.framed home.partition) hF, fun j f nm hj hp =>
      hB.crashSafe hj hp.file hp.name hp.settled hp.committed⟩

/--
The frame of a computation that stays on one blob. Started at rest for an open store, on a
handle that is no handle of the store, it is a step on that handle alone: `Kept` when it
returns and `KeptCrash` when the process dies, on top of any other fact `Q` about it.
Panic and divergence are those of `Q`. It is `wp_localF`, with the frame of the partition of
`home` read as `HomeKept`.
-/
theorem wp_local {α : Type} {m : M α} (hl : Local id m) (hr : RestH H BlobPart home w)
    (hid : ¬ H id) {Q : Post α} (h : wp m Q w) :
    wp m { ok := fun a w' => Q.ok a w' ∧ Kept n H BlobPart home (· = id) w w'
           panic := Q.panic
           crash := fun w' => Q.crash w' ∧ KeptCrash n home (· = id) w w'
           div := Q.div } w := by
  refine wp_mono (wp_localF (n := n) hl hr hid h) ?_ (fun h => h) (fun _ h => h) (fun h => h)
  rintro a w' ⟨hq, hk⟩
  exact ⟨hq, hk.kept hr⟩

end Commonware.Proofs.FixedJournal.R3W
