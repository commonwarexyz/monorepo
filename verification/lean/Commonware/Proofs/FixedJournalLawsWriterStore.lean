import Commonware.Proofs.FixedJournalLawsWriterFrame

/-!
# Laws of the repair path: remove, open and drop of a blob of another partition

The storage calls of the repair path, on the model storage, as extracted code issues them:
the trait method returns a future and the future is awaited at once.

```text
 T : String -> Prop      the partitions the step may touch (the blob partitions)

 ForeignKept T w w'      return: a store outside T that was live is live, crash states show
                         old store copies of every partition outside T, at rest again
 ForeignCrash T w w'     crash: crash states show old store copies of every partition outside T

 premise                 Rest w: nothing pending, fresh tickets, linksAgree
 remove_foreign          Storage::remove of a blob (or of the partition) in T
 open_foreign            Storage::open of a blob in T
 close_foreign           drop of a blob handle whose file is in no partition outside T
```

The crash clause does not keep `Live`. It cannot: see `remove_crash_not_storeKept`.
-/

namespace Commonware.Proofs.FixedJournal.LawsW

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Journal
open commonware_storage.metadata (Config)

/-- What a completed step that touches only partitions in `T` keeps: the handle of a store
in another partition stays live, every crash state shows the store copies of another
partition that a crash state before showed, the world is at rest again, the objects of every
other partition are those of `w` and every stored reply stays. -/
def ForeignKept (T : String → Prop) (w w' : World) : Prop :=
  (∀ s : Store, ¬ T s._0.partition → Live s w → Live s w') ∧
    (∀ P, ¬ T P → Old (copiesView P) w w') ∧ Rest w' ∧
    (∀ P, ¬ T P → w.disk.SameOn P w'.disk) ∧ ∀ t x, w.reply? t = some x → w'.reply? t = some x

/-- What a step that touches only partitions in `T` keeps when the process dies inside it:
every crash state shows the store copies of another partition that a crash state before
showed. -/
def ForeignCrash (T : String → Prop) (w w' : World) : Prop :=
  ∀ P, ¬ T P → Old (copiesView P) w w'

/-- The postcondition of a step with one relation for a return and one for a crash. The
step does not panic and does not diverge. -/
def stepPost2 {α : Type} (R Rc : World → World → Prop) (w : World) (ok : α → World → Prop) :
    Post α where
  ok a w' := R w w' ∧ ok a w'
  crash w' := Rc w w'

variable {T : String → Prop} {w : World}

/--
One request, issued and awaited in a world at rest by a computation that stays outside the
fence of every partition outside `T`. It returns in `w.after req` or dies in
`w.cutAt req`, and keeps what `ForeignKept` and `ForeignCrash` say.
-/
theorem wp_foreign {α : Type} {m : M α} {req : Request} {okp : α → Prop} (hr : Rest w)
    (hex : wp m (exactPost w req okp) w)
    (hout : ∀ P, ¬ T P → m.Within (Outside P (w.disk.partIdx P))) :
    wp m (stepPost2 (ForeignKept T) (ForeignCrash T) w fun a w' => w' = w.after req ∧ okp a)
      w := by
  have hall := wp_all (ι := { P : String // ¬ T P }) hex fun P =>
    wp_and_frame (hout P.1 P.2) (hr.framed P.1) hex
  refine wp_mono (wp_and hex hall) ?_ (fun h => h.1.elim) ?_ (fun h => h.1.elim)
  · rintro a w' ⟨he, hF⟩
    have he' : w' = w.after req := he.1
    subst he'
    refine ⟨⟨fun s hs hl => ?_, fun P hP => old_of_framed (hr.framed P) (hF ⟨P, hP⟩).2,
      hr.after req, fun P hP => (hF ⟨P, hP⟩).2.sameOn, fun t x h => reply?_after h req⟩,
      rfl, he.2⟩
    exact live_of_cells hl hr.idle rfl (hF ⟨_, hs⟩).2.sameOn hr.idle (hr.fresh.after req)
      fun t x h => reply?_after h req
  · rintro w' ⟨-, hF⟩ P hP
    exact old_of_framed (hr.framed P) (hF ⟨P, hP⟩).2

/-! ## Remove -/

theorem remove_exact (hr : Rest w) (s : Storage) (p : String) (name : Option Bytes) :
    wp (removeFut s p name) (exactPost w (.remove p name) fun _ => True) w := by
  unfold removeFut
  rw [wp_bind, wp_remove hr.idle hr.fresh]
  split
  · exact rfl
  · intro r _
    simp only [Post.bind_ok, wp_pure]
    exact ⟨rfl, trivial⟩

/--
`Storage::remove` of a blob or of a whole partition `p`, awaited, at the model storage. It
returns or dies without panic. It keeps every store of a partition outside `T` live and
keeps the entries that crash states show of those partitions (`ForeignKept`, and
`ForeignCrash` at a crash). It assumes that `p` is in `T` and that the world is at rest.
-/
theorem remove_foreign (ctx : Storage) (p : String) (name : Option (Array U8)) (hT : T p)
    (hr : Rest w) :
    wp (do let f ← commonware_runtime.Storage.remove ctx p name; Future.await f)
      (stepPost2 (ForeignKept T) (ForeignCrash T) w fun _ w' =>
        w' = w.after (.remove p name) ∧ True) w := by
  simp only [storage_remove, pure_bind]
  exact wp_foreign hr (remove_exact hr ctx p name) fun P hP =>
    (outside_remove ctx (fun h : p = P => hP (h ▸ hT)) name).bind fun _ => M.within_pure _

/-! ## Open -/

/-- The result of `Storage::open` as extracted code receives it, from the reply of the
model: the handle and the length, or the error. -/
def openedAs (r0 : Res (Blob × Nat × Nat)) : RRes (Blob × U64) :=
  resOf (fun x => (x.1, x.2.toUInt64)) (openResult r0)

theorem open_exact (hr : Rest w) (s : Storage) (p : String) (name : Bytes) :
    wp (openFut s p name) (exactPost w (.open p name 0 0) fun r =>
      ∃ r0, (w.completion (.open p name 0 0)).1 = .opened r0 ∧ r = openedAs r0) w := by
  unfold openFut
  rw [wp_bind, wp_open hr.idle hr.fresh]
  split
  · exact rfl
  · intro r0 h0
    simp only [Post.bind_ok, wp_pure]
    exact ⟨rfl, r0, h0, rfl⟩

/--
`Storage::open` of a blob of partition `p`, awaited, at the model storage. It returns or
dies without panic and keeps what `remove_foreign` keeps. The result is the reply of the
model to the open request (`openedAs`), and the world is `w.after` of that request. It
assumes that `p` is in `T` and that the world is at rest.
-/
theorem open_foreign (ctx : Storage) (p : String) (name : Array U8) (hT : T p) (hr : Rest w) :
    wp (do let f ← commonware_runtime.Storage.«open» ctx p name; Future.await f)
      (stepPost2 (ForeignKept T) (ForeignCrash T) w fun r w' =>
        w' = w.after (.open p name 0 0) ∧
          ∃ r0, (w.completion (.open p name 0 0)).1 = .opened r0 ∧ r = openedAs r0) w := by
  simp only [storage_open, pure_bind]
  exact wp_foreign hr (open_exact hr ctx p name) fun P hP =>
    (outside_open ctx (fun h : p = P => hP (h ▸ hT)) name).bind fun _ => M.within_pure _

/-! ## Drop of a blob handle -/

/-- The object behind handle `b` belongs to partitions in `T` only. A removed blob whose
removal is durable belongs to no partition. -/
def BlobIn (T : String → Prop) (d : Disk) (b : Blob) : Prop :=
  ∀ f, d.files[b.id]? = some f → ∀ P, f.inPart P → T P

/-- A blob that is linked under a name of a partition in `T` belongs to `T` only. -/
theorem BlobIn.of_named {d : Disk} (hl : d.linksAgree) {b : Blob} {f : File} {n : BlobName}
    (hf : d.files[b.id]? = some f) (hn : f.name = some n) (hT : T n.partition) :
    BlobIn T d b := by
  intro g hg P hin
  have hfg : f = g := Option.some.inj (hf.symm.trans hg)
  subst hfg
  rcases hin with ⟨m, hm, rfl⟩ | ⟨m, hm, rfl⟩
  · rw [hn] at hm
    cases hm
    exact hT
  · rcases hl b.id f m hf hm with h | h
    · rw [hn] at h
      cases h
    · rw [hn] at h
      cases h
      exact hT

/-- The world a drop returns in: the close took effect at once. A drop cannot die. -/
def closedPost (w : World) (id : Nat) : Post Unit where
  ok _ w' := w' = w.closed id
  crash _ := False

theorem close_exact (hr : Rest w) (b : Blob) : wp b.close (closedPost w b.id) w := by
  rw [wp_close hr.idle hr.fresh]
  rfl

/-- A world at rest is still at rest after a drop. -/
theorem Rest.closed (h : Rest w) (id : Nat) : Rest (w.closed id) :=
  ⟨h.idle, h.fresh.closed id, Disk.linksAgree_complete h.links (.close id) 0 none [] fun _ => 0⟩

/--
`Blob.close`, the destructor of a model blob handle, on a handle whose object belongs to
partitions in `T` only. It returns without panic and keeps what `remove_foreign` keeps. It
cannot die. It assumes that the world is at rest.
-/
theorem close_foreign (b : Blob) (hb : BlobIn T w.disk b) (hr : Rest w) :
    wp b.close (stepPost2 (ForeignKept T) (ForeignCrash T) w fun _ w' =>
      w' = w.closed b.id ∧ True) w := by
  have hex := close_exact hr b
  have hall := wp_all (ι := { P : String // ¬ T P }) hex fun P =>
    wp_and_frame (outside_close fun ⟨f, hf, hin⟩ => P.2 (hb f hf P.1 hin)) (hr.framed P.1) hex
  refine wp_mono (wp_and hex hall) ?_ (fun h => h.1.elim) ?_ (fun h => h.1.elim)
  · rintro a w' ⟨he, hF⟩
    have he' : w' = w.closed b.id := he
    subst he'
    refine ⟨⟨fun s hs hl => ?_, fun P hP => old_of_framed (hr.framed P) (hF ⟨P, hP⟩).2,
      hr.closed b.id, fun P hP => (hF ⟨P, hP⟩).2.sameOn,
      fun t x h => World.reply?_closed h b.id⟩, rfl, trivial⟩
    exact live_of_cells hl hr.idle rfl (hF ⟨_, hs⟩).2.sameOn hr.idle (hr.fresh.closed _)
      fun t x h => World.reply?_closed h b.id
  · rintro w' ⟨h, -⟩
    exact h.elim

/-- `close_foreign` for the drop glue of a blob handle of the model storage, with the
destructor instance of `Metadata.Real` (a drop is a close). -/
theorem drop_blob_foreign (b : SBlob) (hb : BlobIn T w.disk b) (hr : Rest w) :
    wp (core.mem.drop_glue b) (stepPost2 (ForeignKept T) (ForeignCrash T) w fun _ w' =>
      w' = w.closed b.id ∧ True) w :=
  close_foreign b hb hr

end Commonware.Proofs.FixedJournal.LawsW
