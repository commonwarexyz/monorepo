import Commonware.Proofs.FixedJournalR3WriterOpen
import Commonware.Proofs.FixedJournalR3WriterStore
import Commonware.Proofs.FixedJournalR3WriterSync
import Commonware.Proofs.PagedWriterLocal
import Commonware.Proofs.FixedJournalR3RepairVals
import Commonware.Proofs.FixedJournalR3Pub
import Commonware.Proofs.FixedJournalR3PubSync
import Commonware.Runtime.NewNameLaws
import Commonware.Proofs.PagedBufsAlways

/-!
# `Recovery::repair_to` at the model storage: the steps

The vocabulary and the steps of the walk of `Recovery::repair_to` (`FixedJournalR3Repair.lean`),
at the model storage `Storage` with the checkpoint store of `storeContract n`.

```text
 WrT G H w wr b k     wr is the writer of blob b, on no handle of the store, and its first
                      k bytes are valid pages that are durable (TrackedG with cut and
                      durable length k)
 need tail c b wr     the k the walk keeps for blob b: every byte below the tail blob, the
                      cut c at the tail blob, nothing above it
 Cover G lo size l    every blob from lo with an item below size has a writer in l that holds
                      the bytes of those items
 Weak .. size b w     every crash state shows a watermark of at most b and backs every item
                      below b and below size
```

Every crash state backs the items below `size` because the writers do: each one is tracked,
and a tracked writer backs its durable length in every crash state (`TrackedG.backed`), also
across the crash of a step on other objects (`TrackedG.backed_crash`).
-/

namespace Commonware.Proofs.FixedJournal.R3R

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3W
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked Backed)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit} {H : Nat → Prop}

/-! ## The writers of the walk -/

/-- The name of blob `b` in the layout `G`. -/
abbrev nmOf (G : Geom) (b : U64) : BlobName := ⟨G.part, G.key b.toNat⟩

/-- The bytes the walk keeps valid and durable for the writer `wr` of blob `b`, for a repair
whose tail blob is `tail` with cut `c`. -/
def need (tail : U64) (c : Nat) (b : U64) (wr : Wr Storage) : Nat :=
  if b.toNat < tail.toNat then PagedInv.sizeOf wr else if b = tail then c else 0

/-- In world `w`, `wr` is the writer of blob `b` on a handle that is no handle of the store,
and its first `k` bytes are valid pages that are durable. -/
def WrT (G : Geom) (H : Nat → Prop) (w : World) (wr : Wr Storage) (b : U64) (k : Nat) : Prop :=
  ¬ H wr.blob.val.id ∧ ∃ g, TrackedG G.ps (nmOf G b) k k wr g w

/-- Every writer of the map entries `l` keeps what the walk needs of it in world `w`. -/
def Writers (G : Geom) (H : Nat → Prop) (tail : U64) (c : Nat) (l : List (U64 × Wr Storage))
    (w : World) : Prop :=
  ∀ x ∈ l, WrT G H w x.2 x.1 (need tail c x.1 x.2)

/-- Every blob from `lo` that holds an item below `size` has a writer in `l` that holds the
bytes of those items. -/
def Cover (G : Geom) (lo : Nat) (size : U64) (l : List (U64 × Wr Storage)) : Prop :=
  ∀ b, lo ≤ b → b * G.perBlob < size.toNat →
    ∃ x ∈ l, x.1.toNat = b ∧ G.bytesBelow b size.toNat ≤ PagedInv.sizeOf x.2

/-- The tail blob `tail` has a writer in `l` that holds exactly the bytes of the items below
`size`, or it has none and no item below `size` lies in it. -/
def TailSz (G : Geom) (tail size : U64) (l : List (U64 × Wr Storage)) : Prop :=
  (∃ x ∈ l, x.1 = tail ∧ PagedInv.sizeOf x.2 = G.bytesBelow tail.toNat size.toNat) ∨
    ((∀ x ∈ l, x.1 ≠ tail) ∧ G.bytesBelow tail.toNat size.toNat = 0)

/-- Wherever the repair stops: every crash state shows a watermark of at most `b`, backs every
item below `b` and below `size`, and reopens the checkpoint store. -/
def Weak
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (size b : U64) (w : World) :
    Prop :=
  CrashSafe (fun d => WmLe (R3Pub.dur n home d) b ∧ Backed G lo d b ∧ Backed G lo d size ∧
    Opens home.partition d) w

/-- A step that writes nothing keeps `Weak`. -/
theorem Weak.quiet
    {size b : U64} {w w' : World} (h : Weak n G lo home size b w)
    (hq : QuietStep home (Backed G lo) w w') : Weak n G lo home size b w' := by
  have h1 := hq.2 b fun d hd => (h d hd).2.1
  have h2 := hq.2 size fun d hd => (h d hd).2.2.1
  intro d hd
  obtain ⟨d0, hd0, he⟩ := hq.1 d hd
  refine ⟨?_, h1 d hd, h2 d hd, (opens_copies he).mpr (h d0 hd0).2.2.2⟩
  have hdur : R3Pub.dur n home d = R3Pub.dur n home d0 := durableOf_copies he
  rw [hdur]
  exact (h d0 hd0).1

/-- `Weak` up to the copies `T`: every crash state backs every item below `b` and below
`size`, and shows a watermark of at most `b` and reopens the checkpoint store unless its
checkpoint copies satisfy `T`. -/
def WeakT
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (size b : U64)
    (T : Bytes × Bytes → Prop) (w : World) : Prop :=
  CrashSafe (fun d => (WmLe (R3Pub.dur n home d) b ∨ T (copiesView home.partition d)) ∧
    Backed G lo d b ∧ Backed G lo d size ∧
    (Opens home.partition d ∨ T (copiesView home.partition d))) w

theorem Weak.weakT
    {size b : U64} {w : World} (h : Weak n G lo home size b w)
    (T : Bytes × Bytes → Prop) : WeakT n G lo home size b T w :=
  fun d hd => ⟨.inl (h d hd).1, (h d hd).2.1, (h d hd).2.2.1, .inl (h d hd).2.2.2⟩

/-- A step that writes nothing keeps `WeakT`. -/
theorem WeakT.quiet
    {size b : U64} {T : Bytes × Bytes → Prop} {w w' : World}
    (h : WeakT n G lo home size b T w) (hq : QuietStep home (Backed G lo) w w') :
    WeakT n G lo home size b T w' := by
  have h1 := hq.2 b fun d hd => (h d hd).2.1
  have h2 := hq.2 size fun d hd => (h d hd).2.2.1
  intro d hd
  obtain ⟨d0, hd0, he⟩ := hq.1 d hd
  have hdur : R3Pub.dur n home d = R3Pub.dur n home d0 := durableOf_copies he
  refine ⟨?_, h1 d hd, h2 d hd, ?_⟩
  · rw [hdur, he]
    exact (h d0 hd0).1
  · rw [he]
    exact (h d0 hd0).2.2.2.imp_left (opens_copies he).mpr

/-! ## Blob names and handles -/

/-- Two blobs with the same eight byte name are the same blob. -/
theorem blobKey_inj {a b : U64} (h : blobKey a = blobKey b) : a = b := by
  have ha := Commonware.Proofs.Metadata.Real.beValue_beBytes 8 a.toNat
    (by have := a.toNat_lt; simpa using this)
  have hb := Commonware.Proofs.Metadata.Real.beValue_beBytes 8 b.toNat
    (by have := b.toNat_lt; simpa using this)
  unfold blobKey at h
  rw [h] at ha
  exact UInt64.toNat_inj.mp (ha.symm.trans hb)

variable {w w' : World} {wr wr' : Wr Storage} {b b' : U64} {k k' : Nat}

/-- The handle of a guarded writer is a plain file linked under the name of its blob. -/
theorem WrT.plain (h : WrT G H w wr b k) : ∃ f, Paged.Plain w.disk wr.blob.val.id f (nmOf G b) := by
  obtain ⟨-, g, ht⟩ := h
  exact ⟨g.f, ht.att.nm_eq ▸ ht.att.inv.held.plain⟩

/-- Writers of two different blobs have different handles, when the layout names blob `x`
by its eight byte name. -/
theorem WrT.apart (hkey : ∀ x : U64, G.key x.toNat = blobKey x) (h : WrT G H w wr b k)
    (h' : WrT G H w wr' b' k') (hne : b ≠ b') : wr.blob.val.id ≠ wr'.blob.val.id := by
  intro he
  obtain ⟨f, hf⟩ := h.plain
  obtain ⟨f', hf'⟩ := h'.plain
  rw [he] at hf
  have hn := hf.handle
  rw [hf'.handle] at hn
  cases hn
  have hnm : nmOf G b = nmOf G b' := Option.some.inj (hf.name.symm.trans hf'.name)
  have hk : G.key b.toNat = G.key b'.toNat := congrArg BlobName.name hnm
  rw [hkey, hkey] at hk
  exact hne (blobKey_inj hk)

/-- An object under the name of another blob is not the object of a guarded writer. -/
theorem WrT.ne_named (hkey : ∀ x : U64, G.key x.toNat = blobKey x) (h : WrT G H w wr b k)
    {q : U64} {j : Nat} {f : File} (hf : w.disk.files[j]? = some f)
    (hl : f.name = some (nmOf G q)) (hne : q ≠ b) : j ≠ wr.blob.val.id := by
  intro he
  obtain ⟨f', hp⟩ := h.plain
  rw [he, Disk.handle_file hp.handle] at hf
  cases hf
  have hnm : nmOf G b = nmOf G q := Option.some.inj (hp.name.symm.trans hl)
  have hk : G.key b.toNat = G.key q.toNat := congrArg BlobName.name hnm
  rw [hkey, hkey] at hk
  exact hne (blobKey_inj hk).symm

/-- A remove of another blob does not touch the handle of a guarded writer. -/
theorem WrT.untouched_remove (hkey : ∀ x : U64, G.key x.toNat = blobKey x)
    (h : WrT G H w wr b k) (hne : b ≠ b') :
    ¬ (Request.remove G.part (some (blobKey b'))).touches w.disk wr.blob.val.id := by
  obtain ⟨f, hf⟩ := h.plain
  refine not_touched_remove hf fun he => hne ?_
  have hk : G.key b.toNat = blobKey b' := congrArg BlobName.name he
  rw [hkey] at hk
  exact blobKey_inj hk

/-- An open of another blob does not touch the handle of a guarded writer. -/
theorem WrT.untouched_open (hkey : ∀ x : U64, G.key x.toNat = blobKey x)
    (h : WrT G H w wr b k) (hne : b ≠ b') (vlo vhi : Nat) :
    ¬ (Request.open G.part (blobKey b') vlo vhi).touches w.disk wr.blob.val.id := by
  obtain ⟨f, hf⟩ := h.plain
  refine not_touched_open hf fun he => hne ?_
  have hk : G.key b.toNat = blobKey b' := congrArg BlobName.name he
  rw [hkey] at hk
  exact blobKey_inj hk

/-- A step that keeps the object behind the handle, the cells of the writer's tip and the count
of the writer's `Arc` keeps the guard. -/
theorem WrT.kept {BP : String → Prop} {X : Nat → Prop} (h : WrT G H w wr b k)
    (hX : ¬ X wr.blob.val.id) (hk : Kept n H BP home X w w')
    (hkt : Buf.Keeps (Buf.foot w (PagedInv.handles wr)) w w') (hcnt : PagedInv.CountKept wr w w') :
    WrT G H w' wr b k := by
  obtain ⟨hid, g, ht⟩ := h
  exact ⟨hid, g, ht.kept_step hX hk hkt hcnt⟩

/-- A guarded writer backs its bytes in every crash state. -/
theorem WrT.backed (h : WrT G H w wr b k) : CrashSafe (BlobBacked G.ps (nmOf G b) k) w := by
  obtain ⟨-, g, ht⟩ := h
  exact ht.backed

/-- A guarded writer backs its bytes across the crash of a step on other objects. -/
theorem WrT.backed_crash {X : Nat → Prop} (h : WrT G H w wr b k) (hX : ¬ X wr.blob.val.id)
    (hk : KeptCrash n home X w w') : CrashSafe (BlobBacked G.ps (nmOf G b) k) w' := by
  obtain ⟨-, g, ht⟩ := h
  exact ht.backed_crash hX hk

/-- A writer whose every byte is a valid durable page is a writer of its blob as `publish`
needs it. -/
theorem WrT.wrOf (h : WrT G H w wr b (PagedInv.sizeOf wr)) :
    R3Pub.WrOf G b.toNat wr (PagedInv.sizeOf wr) w := by
  obtain ⟨-, g, ht⟩ := h
  refine ⟨⟨g, ht.att.inv, ht.allFull (Nat.le_refl _), ht.att.nm_eq, ?_⟩, ht.att.ps_eq,
    ht.att.fits, ht.att.small⟩
  have hd := ht.dur
  rw [ht.att.ps_eq]
  omega

/-- A writer whose durable length covers its logical length has every buffered byte on the
blob: the durable length is at most the full pages and the flushed partial page, which covers
no more than the tip holds. -/
theorem flushed_of_synced {Phase : Type}
    {s : commonware_runtime.utils.buffer.paged.writer.Writer Blob Phase} {w : World}
    {g : PagedInv.Ghost} (h : PagedInv.Inv s w g)
    (hd : PagedInv.sizeOf s ≤ PagedInv.syncedLen (PagedInv.psOf s) g) : PagedInv.Flushed s := by
  have h1 := h.synced_le
  have h2 := h.partLen_le
  rw [h.shape.tip_size] at h2
  unfold PagedInv.sizeOf at hd
  intro hne
  unfold PagedInv.partLen at h1 h2
  cases hp : s.partial_page_state with
  | none => simp only [hp] at h1; omega
  | some a => simp only [hp] at h1 h2; exact ⟨a, rfl, by omega⟩

/-- A guarded writer whose every byte is a valid durable page can be sealed without a flush:
the open left it `Clean` or `Dirty` (`AttachedG.quiet`), and its bytes are durable. -/
theorem WrT.sealable (h : WrT G H w wr b (PagedInv.sizeOf wr)) : R3Pub.Sealable wr := by
  obtain ⟨-, g, ht⟩ := h
  refine ⟨ht.att.quiet, flushed_of_synced ht.att.inv ?_⟩
  have hd := ht.dur
  rw [ht.att.ps_eq]
  omega

/-! ## Backing below the retained size -/

/-- Every crash state backs the items below `size` when each covering writer backs what the
walk needs of it. The tail blob holds position `size` and its cut `c` is the bytes of the
items of the tail below `size`. -/
theorem backed_of_cover {l : List (U64 × Wr Storage)} {size tail : U64} {c : Nat}
    (hc : Cover G lo size l) (htail : tail.toNat = size.toNat / G.perBlob) (hpb : 0 < G.perBlob)
    (hcc : c = G.bytesBelow tail.toNat size.toNat)
    (hb : ∀ x ∈ l, CrashSafe (BlobBacked G.ps (nmOf G x.1) (need tail c x.1 x.2)) w) :
    CrashSafe (fun d => Backed G lo d size) w := by
  intro d hd b hlo hlt
  obtain ⟨x, hx, hxb, hxs⟩ := hc b hlo hlt
  have hbk := hb x hx d hd
  subst hxb
  refine hbk.mono ?_
  unfold need
  split
  · exact hxs
  · rename_i h1
    split
    · rename_i h2
      subst h2
      rw [hcc]
      exact Nat.le_refl _
    · rename_i h2
      exfalso
      have hne : x.1.toNat ≠ tail.toNat := fun he => h2 (UInt64.toNat_inj.mp he)
      have hle : x.1.toNat ≤ size.toNat / G.perBlob :=
        (Nat.le_div_iff_mul_le hpb).mpr (Nat.le_of_lt hlt)
      omega

/-- Every crash state backs the items below `size` when each covering writer backs all its
bytes. -/
theorem backed_of_full {l : List (U64 × Wr Storage)} {size : U64} (hc : Cover G lo size l)
    (hb : ∀ x ∈ l, CrashSafe (BlobBacked G.ps (nmOf G x.1) (PagedInv.sizeOf x.2)) w) :
    CrashSafe (fun d => Backed G lo d size) w := by
  intro d hd b hlo hlt
  obtain ⟨x, hx, hxb, hxs⟩ := hc b hlo hlt
  have hbk := hb x hx d hd
  subst hxb
  exact hbk.mono hxs

/-- Guarded writers back what the walk needs of them in every crash state. -/
theorem Writers.backed {tail : U64} {c : Nat} {l : List (U64 × Wr Storage)}
    (h : Writers G H tail c l w) :
    ∀ x ∈ l, CrashSafe (BlobBacked G.ps (nmOf G x.1) (need tail c x.1 x.2)) w :=
  fun x hx => (h x hx).backed

/-- Guarded writers on objects a step does not touch back what the walk needs of them across
a crash inside the step. -/
theorem Writers.backed_crash {tail : U64} {c : Nat} {l : List (U64 × Wr Storage)}
    {X : Nat → Prop} (h : Writers G H tail c l w) (hX : ∀ x ∈ l, ¬ X x.2.blob.val.id)
    (hk : KeptCrash n home X w w') :
    ∀ x ∈ l, CrashSafe (BlobBacked G.ps (nmOf G x.1) (need tail c x.1 x.2)) w' :=
  fun x hx => (h x hx).backed_crash (hX x hx) hk

/-- Guarded writers on objects a step does not touch stay guarded when it returns and keeps
the cells of their tips and the counts of their `Arc`s. -/
theorem Writers.kept {BP : String → Prop} {tail : U64} {c : Nat}
    {l : List (U64 × Wr Storage)} {X : Nat → Prop} (h : Writers G H tail c l w)
    (hX : ∀ x ∈ l, ¬ X x.2.blob.val.id) (hk : Kept n H BP home X w w')
    (hkt : ∀ x ∈ l, Buf.Keeps (Buf.foot w (PagedInv.handles x.2)) w w')
    (hcnt : ∀ x ∈ l, PagedInv.CountKept x.2 w w') : Writers G H tail c l w' :=
  fun x hx => (h x hx).kept (hX x hx) hk (hkt x hx) (hcnt x hx)

/-- After the commit: every crash state shows the new entries, whose watermark is at most
`size`, and backs every item below `size`. -/
theorem weak_of
    {size : U64} {new : CpEntries} (hb : CrashSafe (fun d => Backed G lo d size) w)
    (hd : CrashSafe (fun d => R3Pub.dur n home d = new ∧ Opens home.partition d) w)
    (hwm : WmLe new size) : Weak n G lo home size size w :=
  fun d h => ⟨by rw [(hd d h).1]; exact hwm, hb d h, hb d h, (hd d h).2⟩

/-- A step that shows old checkpoint copies keeps the entries every crash state shows and the
reopen of the store. -/
theorem durable_kept {new : CpEntries}
    (hd : CrashSafe (fun d => R3Pub.dur n home d = new ∧ Opens home.partition d) w)
    (ho : Old (copiesView home.partition) w w') :
    CrashSafe (fun d => R3Pub.dur n home d = new ∧ Opens home.partition d) w' := by
  intro d h
  obtain ⟨d0, hd0, he⟩ := ho d h
  refine ⟨?_, (opens_copies he).mpr (hd d0 hd0).2⟩
  have hdur : R3Pub.dur n home d = R3Pub.dur n home d0 := durableOf_copies he
  rw [hdur]
  exact (hd d0 hd0).1

/-! ## Steps that open no blob and touch no weak memory

A step of the walks on the blob of a writer (a sync, a truncation, the drop of the writer) or
a remove opens no blob and has no weak effect. So it adds no object under any name
(`Runtime.wp_noNewName`), and it keeps the weak memory and the views, with them the id
counter of the page cache (`World.stable_sameWeak`). An open of a blob needs room for one
more page under its name (`Room`), and such a step keeps that room wherever it keeps the
objects under the name (`StepQuiet.room`).
-/

/-- The effects that open no blob and have no weak effect. -/
def QuietEff (e : Eff) : Prop := NoOpenEff (fun _ => True) e ∧ ¬ e.IsWeak

/-- Work on one blob opens no blob and has no weak effect. -/
theorem quietEff_of_ownBlob {id : Nat} {e : Eff} (h : PagedFoot.OwnBlob id e) : QuietEff e := by
  refine ⟨?_, PagedFoot.noWeak_of_ownBlob h⟩
  cases e with
  | issue r => cases r <;> first | exact h.elim | trivial
  | _ => trivial

/-- `w'` holds a named object only at an index where `w` held an object with that name, and
has the weak memory and the views of `w`. -/
structure StepQuiet (w w' : World) : Prop where
  names : NoNewName (fun _ => True) w.disk w'
  weak : w'.weak = w.weak
  views : w'.views = w.views

/-- A step that opens no blob and has no weak effect, from a world with nothing pending, ends
in `StepQuiet` wherever it stops. The other outcomes are those of `h`. -/
theorem wp_stepQuiet {α : Type} {m : M α} (hm : m.Within QuietEff) {w : World}
    (hp : w.pending = []) {Q : Post α} (h : wp m Q w) :
    wp m { ok := fun a w' => Q.ok a w' ∧ StepQuiet w w', panic := Q.panic,
           crash := fun w' => Q.crash w' ∧ StepQuiet w w', div := Q.div } w := by
  have hS : World.Stable QuietEff (fun w' => NoNewName (fun _ => True) w.disk w' ∧
      (w'.weak = w.weak ∧ w'.views = w.views)) :=
    ((noNewName_stable _ w.disk).mono fun _ h => h.1).and
      (World.stable_sameWeak (A := QuietEff) (fun _ h => h.2) w.weak w.views)
  refine wp_mono (wp_and_within hS hm
    ⟨⟨fun _ f _ hf hn _ => ⟨f, hf, hn⟩, by simp [hp]⟩, rfl, rfl⟩ h)
    (fun _ _ h => ⟨h.1, h.2.1, h.2.2.1, h.2.2.2⟩) id
    (fun _ h => ⟨h.1, h.2.1, h.2.2.1, h.2.2.2⟩) id

theorem StepQuiet.cnt {w w' : World} (h : StepQuiet w w') {id : Nat} {x : U64}
    (hx : w.WeakCounter id x) : w'.WeakCounter id x :=
  hx.congr h.weak h.views

/-- Room under a name survives a step that adds no object under it and keeps every object
under it. -/
theorem Room.keep {S : BlobName → Prop} {ps : Nat} {nm : BlobName} {w w' : World}
    (h : Room ps nm w) (hn : NoNewName S w.disk w') (hS : S nm)
    (hk : ∀ (j : Nat) (f : File), w.disk.files[j]? = some f → f.name = some nm →
      w'.disk.files[j]? = some f) :
    Room ps nm w' := by
  refine ⟨h.1, fun j f hf hnm c hc => ?_⟩
  obtain ⟨f0, hf0, hn0⟩ := hn.old j f nm hf hnm hS
  have h1 := hk j f0 hf0 hn0
  rw [hf] at h1
  cases h1
  exact h.2 j _ hf0 hn0 c hc

/-- A quiet step keeps room under a name whose objects it keeps. -/
theorem StepQuiet.room {w w' : World} (h : StepQuiet w w') {ps : Nat} {nm : BlobName}
    (hr : Room ps nm w)
    (hk : ∀ (j : Nat) (f : File), w.disk.files[j]? = some f → f.name = some nm →
      w'.disk.files[j]? = some f) :
    Room ps nm w' :=
  Room.keep hr h.names trivial hk

/-- Empty objects under a name stay so across a step that adds no object under it and keeps
every object under it. -/
theorem Empty.keep {S : BlobName → Prop} {nm : BlobName} {w w' : World} (h : Empty nm w)
    (hn : NoNewName S w.disk w') (hS : S nm)
    (hk : ∀ (j : Nat) (f : File), w.disk.files[j]? = some f → f.name = some nm →
      w'.disk.files[j]? = some f) :
    Empty nm w' := by
  intro j f hf hnm c hc
  obtain ⟨f0, hf0, hn0⟩ := hn.old j f nm hf hnm hS
  have h1 := hk j f0 hf0 hn0
  rw [hf] at h1
  cases h1
  exact h j _ hf0 hn0 c hc

/-- A quiet step keeps the objects under a name empty when it keeps them. -/
theorem StepQuiet.empty {w w' : World} (h : StepQuiet w w') {nm : BlobName} (he : Empty nm w)
    (hk : ∀ (j : Nat) (f : File), w.disk.files[j]? = some f → f.name = some nm →
      w'.disk.files[j]? = some f) :
    Empty nm w' :=
  Empty.keep he h.names trivial hk

/-- `Partition::remove` (blobs.rs) opens no blob and has no weak effect. -/
theorem within_remove_quiet (p : Partition Storage) (b : U64) :
    (Partition.remove.closure_0 p b).Within QuietEff := by
  unfold Partition.remove.closure_0
  simp only [M.onDrops_pure_bind, M.onDrop_pure_bind, core.ops.deref.Deref.deref,
    core.num.U64.to_be_bytes, pure_bind,
    storage_remove, Future.await, removeFut, Runtime.Storage.remove]
  refine M.within_onDrops_nil ?_
  wauto
  · exact M.within_issue ⟨trivial, fun h => h⟩
  · exact within_awaitUnit ⟨trivial, fun h => h⟩

/-! ## Destructors at the model storage -/

section drops

variable {BP : String → Prop} {Bk : Disk → U64 → Prop}

/-- Dropping a storage context does nothing. -/
theorem home_ctx (x : Storage) : HomeDrop n home Bk (RestH H BP home) (core.mem.drop_glue x) :=
  fun w hr => drop_ctx_h Bk x w hr

/-- Dropping a page cache handle does nothing. -/
theorem home_cache (x : Cache) : HomeDrop n home Bk (RestH H BP home) (core.mem.drop_glue x) :=
  Steps.pure homeSeq

/-- Dropping a blob handle closes it: nothing is written. -/
theorem quiet_blob (x : SBlob Storage) :
    QuietDrop home Bk (RestH H BP home) (core.mem.drop_glue x) :=
  fun w hr => drop_blob_h Bk x w hr

/-- A buffer call keeps a world at rest for an open store: `RestH` reads the requests, the
tickets and the disk, never a cell. -/
theorem _root_.Commonware.Proofs.FixedJournal.RealOps.RestH.stays {fp : List Nat} {w w' : World}
    (h : RestH H BP home w) (hs : Buf.Stays fp w w') : RestH H BP home w' :=
  ⟨⟨by rw [hs.2.1]; exact h.rest.idle, Real.fresh_stays h.rest.fresh hs,
    by rw [hs.1]; exact h.rest.links⟩, by rw [hs.1]; exact h.wf, by rw [hs.1]; exact h.homeIn,
    by rw [hs.1]; exact h.outOf⟩

/--
Dropping a `Checkpoint` drops its store: the context and the entries drop without effect,
then each of its two wrappers closes its blob and releases its buffer (`quiet_dropWraps`).

Premises: the store has two copies, and in the world of the start the buffers of the copies
are valid together and reach the cells `cs`.

- Ok: a quiet step into a world at rest that changed, of the cells of the start, only `cs`.
- Crash: inside a close, a quiet step.
- No panic, no divergence.
-/
theorem quiet_checkpoint (cp : Checkpoint Storage) (h2 : cp.metadata._0.state.blobs.size = 2)
    (cs : List Nat) :
    StepsOn (fun w => Buf.Bufs w (bufsOf cp.metadata._0) ∧ Buf.foot w (bufsOf cp.metadata._0) = cs)
      cs (RestH H BP home) (QuietStep home Bk) (QuietStep home Bk) (core.mem.drop_glue cp) := by
  show StepsOn _ cs _ _ _ (core.mem.drop_glue cp.metadata)
  rw [drop_glue_store_wraps, ← dataOf_blobs h2]
  exact quiet_dropWraps (fun x => quiet_blob x) (fun _ _ _ hr hs => hr.stays hs) _ cs

/-- A conditional drop of a checkpoint in front of a continuation (`quiet_checkpoint`): when
it runs, its store has two copies whose buffers are valid. A predicate `P` that quiet steps
keep holds when the continuation starts, in a world at rest, and at a crash inside the drop. -/
theorem checkpoint_if_then
    (cp : Checkpoint Storage) (flag : Bool) {α : Type} (k : Unit → M α)
    (Q : Post α) (P : World → Prop) (hP : ∀ w₂ w₃, P w₂ → QuietStep home Bk w₂ w₃ → P w₃)
    {w : World} (hr : RestH H BP home w)
    (hd : flag = true → cp.metadata._0.state.blobs.size = 2 ∧
      Buf.Bufs w ((storeContract n).handles cp.metadata))
    (hw : P w) (hcrash : ∀ w', P w' → Q.crash w')
    (hk : ∀ w', RestH H BP home w' → P w' → wp (k ()) Q w') :
    wp (core.mem.drop_glue_if flag cp >>= k) Q w :=
  Model.drop_if_then_on (Pd := fun w' => cp.metadata._0.state.blobs.size = 2 ∧
      Buf.Bufs w' (bufsOf cp.metadata._0) ∧
      Buf.foot w' (bufsOf cp.metadata._0) = Buf.foot w (bufsOf cp.metadata._0))
    (fun w' hr' hp => quiet_checkpoint cp hp.1 _ w' hr' hp.2) flag k Q P hP hr
    (fun h => ⟨(hd h).1, (hd h).2, rfl⟩) hw hcrash fun w' hr' hw' _ => hk w' hr' hw'

/-- Dropping a `fixed::Config` drops its page cache handle. -/
theorem home_cfg (cfg : commonware_storage.journal.contiguous.fixed.Config) :
    HomeDrop n home Bk (RestH H BP home) (core.mem.drop_glue cfg) :=
  home_cache cfg.page_cache

/-- Dropping a blob `Partition` drops its context and its page cache handle. -/
theorem home_partition (p : Partition Storage) :
    HomeDrop n home Bk (RestH H BP home) (core.mem.drop_glue p) :=
  Steps.bind homeSeq (home_ctx p.context) fun _ => home_cache p.page_cache

/-- Dropping a recovering writer gives back one reference of the `Arc` of its blob handle, the
blob closing at the release of the last one, then releases its tip. Premises: the count cell
holds a reference, and the handles of the tip are valid, do not reach the count cell and reach
cells of `cs` only. -/
theorem quiet_wr (wr : Wr Storage) (cs : List Nat) :
    StepsOn (fun w => wr.blob.Alive w ∧ Buf.Bufs w (PagedInv.handles wr) ∧
        wr.blob.strong.id ∉ Buf.foot w (PagedInv.handles wr) ∧
        ∀ c ∈ Buf.foot w (PagedInv.handles wr), c ∈ cs)
      (wr.blob.strong.id :: cs) (RestH H BP home) (QuietStep home Bk)
      (QuietStep home Bk) (core.mem.drop_glue wr) :=
  quiet_drop_wr quiet_blob (fun _ _ _ hr hs => hr.stays hs) wr cs

/-- Dropping a map of recovering writers drops each in key order. Premises: they can drop one
after another (`DropW`), and `cs` holds the cells their drops change. -/
theorem quiet_pending (m : FixedRecovery.Pending Storage) (cs : List Nat) :
    StepsOn (fun w => DropW (m.entries.map (·.2)) w ∧
        ∀ c ∈ dropCells (m.entries.map (·.2)) w, c ∈ cs) cs
      (RestH H BP home) (QuietStep home Bk) (QuietStep home Bk) (core.mem.drop_glue m) :=
  quiet_writers quiet_blob (fun _ _ _ hr hs => hr.stays hs) m cs

/-- The error exit of `repair_to`: the fields of the recovery that are still owned drop.
Nothing is written. A predicate `P` that steps which write nothing keep holds wherever it
stops, and the world it returns in is at rest. Premises: when the writers drop, they can drop
one after another (`DropW`). When the checkpoint drops, its store has two copies whose buffers
are valid, and none of the cells the drops of the writers after it change (count cells and the
cells of their tips) is a cell of those buffers. -/
theorem exit_m {A : Type} (ret : core.result.Result (Recovery Storage A) JError)
    (self : Recovery Storage A) (f1 f2 f3 f4 f5 : Bool) (P : World → Prop)
    (hP : ∀ w₂ w₃, P w₂ → QuietStep home Bk w₂ w₃ → P w₃) {w : World}
    (hr : RestH H BP home w) (hw : P w)
    (hpend : f5 = true → DropW (self.pending.entries.map (·.2)) w)
    (hcp : f3 = true → self.checkpoint.metadata._0.state.blobs.size = 2 ∧
      Buf.Bufs w (bufsOf self.checkpoint.metadata._0) ∧ (f5 = true →
        ∀ c ∈ dropCells (self.pending.entries.map (·.2)) w,
          c ∉ Buf.foot w (bufsOf self.checkpoint.metadata._0)))
    (Q : Post (core.result.Result (Recovery Storage A) JError))
    (hok : ∀ w', RestH H BP home w' → P w' → Q.ok ret w') (hcrash : ∀ w', P w' → Q.crash w') :
    wp (do
      let _ ← core.mem.drop_glue_if f1 self.context
      let _ ← core.mem.drop_glue_if f2 self.cfg
      let _ ← core.mem.drop_glue_if f3 self.checkpoint
      let _ ← core.mem.drop_glue_if f4 self.partition
      let _ ← core.mem.drop_glue_if f5 self.pending
      pure ret) Q w := by
  rw [R3Pub.drop_glue_if_pure (x := self.context) rfl, R3Pub.drop_glue_if_pure (x := self.cfg) rfl,
    R3Pub.drop_glue_if_pure (Model.partition_glue self.partition), pure_bind, pure_bind]
  simp only [pure_bind]
  have hfin : ∀ w₂, RestH H BP home w₂ → P w₂ →
      (f5 = true → DropW (self.pending.entries.map (·.2)) w₂) →
      wp (do let _ ← core.mem.drop_glue_if f5 self.pending; pure ret) Q w₂ :=
    fun w₂ hr₂ h₂ hp₂ => Model.drop_if_then_on
      (quiet_pending self.pending (dropCells (self.pending.entries.map (·.2)) w₂)) f5 _ Q P hP
      hr₂ (fun h5 => ⟨hp₂ h5, fun _ h => h⟩) h₂ hcrash fun w₃ hr₃ h₃ _ => by
        rw [wp_pure]; exact hok w₃ hr₃ h₃
  cases f3 with
  | false =>
    rw [show core.mem.drop_glue_if false self.checkpoint = pure () from rfl, pure_bind]
    exact hfin w hr hw hpend
  | true =>
    obtain ⟨h2, hb, hout⟩ := hcp rfl
    exact Model.drop_if_then_on (quiet_checkpoint self.checkpoint h2 _) true _ Q P hP hr
      (fun _ => ⟨hb, rfl⟩) hw hcrash fun w₂ hr₂ h₂ hc₂ =>
        hfin w₂ hr₂ h₂ fun h5 => ((hpend h5).keep hc₂ fun c hc hm => hout h5 c hc hm).1

end drops

/-! ## The blob steps -/

section blobs

variable {BP : String → Prop}

/-- `Partition::remove` (blobs.rs) of blob `b`, next to an open store: one `Storage::remove`
of its name. It keeps every object it does not touch, changes no cell, opens no blob and
keeps the weak memory, and returns in the world after the remove. It does not panic and
ends. -/
theorem remove_m (hhome : ¬ BP home.partition) (p : Partition Storage) (b : U64)
    (hb : BP p.name) (hr : RestH H BP home w) :
    wp (Partition.remove.closure_0 p b)
      { ok := fun _ w' =>
          Kept n H BP home ((Request.remove p.name (some (blobKey b))).touches w.disk) w w' ∧
            Buf.CellsOut [] w w' ∧ StepQuiet w w' ∧
            w' = w.after (.remove p.name (some (blobKey b)))
        crash := fun w' =>
          KeptCrash n home ((Request.remove p.name (some (blobKey b))).touches w.disk) w w' }
      w := by
  refine wp_mono (wp_stepQuiet (within_remove_quiet p b) hr.rest.idle (Q :=
    { ok := fun _ w' =>
        (Kept n H BP home ((Request.remove p.name (some (blobKey b))).touches w.disk) w w' ∧
          Buf.CellsOut [] w w') ∧ w' = w.after (.remove p.name (some (blobKey b)))
      crash := fun w' =>
        KeptCrash n home ((Request.remove p.name (some (blobKey b))).touches w.disk) w w' }) ?_)
    (fun _ _ h => ⟨h.1.1.1, h.1.1.2, h.2, h.1.2⟩) id (fun _ h => h.1) id
  unfold Partition.remove.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, M.onDrop_pure_bind, wp_onDrop,
    core.ops.deref.Deref.deref, core.num.U64.to_be_bytes,
    pure_bind]
  rw [wp_call_await]
  have hx : wp (do
      let f ← commonware_runtime.Storage.remove p.context p.name (some (blobKey b))
      Future.await f) (LawsW.exactPost w (.remove p.name (some (blobKey b))) fun _ => True) w := by
    simp only [storage_remove, pure_bind]
    exact LawsW.remove_exact hr.rest _ _ _
  refine wp_mono (wp_and (remove_kept (n := n) hhome p.context p.name (some (blobKey b)) hr hb)
    hx) ?_ (fun h => h.1.elim) ?_ (fun h => h.1.elim)
  · rintro r w' ⟨hk, hw, -⟩
    cases r with
    | Ok u =>
      simp only [Post.bind_ok, FixedRecovery.branch_ok, pure_bind, wp_pure]
      exact ⟨hk, hw⟩
    | Err e =>
      simp only [Post.bind_ok, FixedRecovery.branch_err, pure_bind,
        core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from,
        commonware_storage.journal.Error.From_commonware_runtime_Error.from, wp_pure]
      exact ⟨hk, hw⟩
  · intro w' h
    exact h.1

/-- A step on a cell keeps every object, the stored replies and a world at rest. -/
theorem kept_setCell (hr : RestH H BP home w) (X : Nat → Prop) (i : Nat) (s : CellSlot) :
    Kept n H BP home X w (w.setCell i s) :=
  ⟨hr.setCell i s, ⟨⟨Disk.SameOn.refl _ _, fun _ _ h => by simpa [World.reply?] using h⟩,
    fun d' hd => ⟨d', by rwa [ArcBlob.crashStates_setCell] at hd, rfl⟩⟩,
   fun _ _ _ h => by simpa using h⟩

/-- No law of the destructor of a recovering writer holds where the count cell of its `Arc`
holds 0: there its drop is undefined behaviour, so `drop_writer_m` needs `Alive`. -/
theorem drop_writer_m_needs_live {l : LockState} (h0 : w.Holds wr.blob.strong.id (⟨0⟩ : Usize) l)
    (Q : Post Unit) : ¬ wp (core.mem.drop_glue (some wr : Option (Wr Storage))) Q w := fun h => by
  have h' : wp (core.mem.drop_glue wr) Q w := h
  -- The release of a reference that is not held is undefined behaviour, and so is the drop of
  -- the writer, whose first part it is.
  have hall : ¬ wp (core.mem.drop_glue wr.blob)
      { ok := fun _ _ => True, panic := True, crash := fun _ => True, div := True } w := by
    rw [Std.Arc.drop_glue_eq, Std.Arc.wp_drop_of_holds wr.blob h0]
    simp
  have harc : (core.mem.drop_glue wr.blob).result w = .ub := by
    rw [wp_def] at hall
    cases hres : (core.mem.drop_glue wr.blob).result w <;> simp_all [Post.holds]
  rw [PagedInv.drop_writer_eq, wp_def, M.result_dropParts_ub harc] at h'
  exact h'

/-- Buffer work opens no blob and has no weak effect. -/
theorem quietEff_of_bufEff {e : Eff} (h : Buf.BufEff e) : QuietEff e := by
  cases e <;> first | exact h.elim | exact ⟨trivial, fun h' => h'⟩

/-- The destructor of a recovering writer passes only through worlds that hold no new named
object and keep the weak memory and the views of its start: the release of the count of its
blob handle opens no blob (a close at the last release), and the release of its tip is buffer
work on the cells of the tip (`PagedTip.Laws.drop_always`). Premises: the world is at rest, the
count cell holds a reference, and the handles of the tip are valid and do not reach it. -/
theorem drop_writer_quiet_always (hr : RestH H BP home w) (ha : wr.blob.Alive w)
    (hbs : Buf.Bufs w (PagedInv.handles wr))
    (hout : wr.blob.strong.id ∉ Buf.foot w (PagedInv.handles wr)) :
    (core.mem.drop_glue (some wr : Option (Wr Storage))).Always (StepQuiet w) w := by
  show (core.mem.drop_glue wr).Always (StepQuiet w) w
  let V : World → Prop := fun w' =>
    NoNewName (fun _ => True) w.disk w' ∧ (w'.weak = w.weak ∧ w'.views = w.views)
  have hS : World.Stable QuietEff V :=
    ((noNewName_stable _ w.disk).mono fun _ h => h.1).and
      (World.stable_sameWeak (A := QuietEff) (fun _ h => h.2) w.weak w.views)
  have h0 : V w :=
    ⟨⟨fun _ f _ hf hn _ => ⟨f, hf, hn⟩, by simp [hr.rest.idle]⟩, rfl, rfl⟩
  suffices hV : (core.mem.drop_glue wr).Always V w from hV.mono fun _ h => ⟨h.1, h.2.1, h.2.2⟩
  rw [PagedInv.drop_writer_eq]
  -- The release of the count: no open, no weak effect, and no panic where the count is held.
  have hA : (core.mem.drop_glue wr.blob).Always V w := M.Within.always hS
    ((PagedFootOps.within_drop_arc PagedFootOps.within_drop_close wr.blob).mono
      fun _ h => quietEff_of_ownBlob h) h0
  have hset : ∀ s : CellSlot,
      Buf.CellsOut [wr.blob.strong.id] w (w.setCell wr.blob.strong.id s) :=
    fun s => ⟨by simp [World.setCell], fun _ _ hj =>
      List.getElem?_set_ne fun h => hj (List.mem_singleton.mpr h.symm)⟩
  have hwA : wp (core.mem.drop_glue wr.blob)
      { ok := fun _ w₁ => Buf.CellsOut [wr.blob.strong.id] w w₁, panic := False,
        crash := fun _ => True, div := True } w := by
    rw [Std.Arc.drop_glue_eq]
    refine Std.Arc.wp_drop_alive wr.blob ha _ (fun n l _ _ => ?_) (fun n l _ _ => hset _)
    exact wp_mono (PagedInv.blobDropSafe_close wr.blob.val _ (fun _ => True)
      (by simpa using hr.rest.idle) (ArcBlob.fresh_setCell hr.rest.fresh _ _)
      (by simpa using hr.wf) (fun _ _ => trivial))
      (fun _ w' h => (hset _).trans (Buf.CellsOut.of_cells (fp := []) h.2) fun _ _ hm => by
        cases hm) False.elim (fun _ _ => trivial) False.elim
  have hnp : (core.mem.drop_glue wr.blob).result w ≠ .panic := fun he => by
    have h := hwA
    unfold wp at h
    rw [he] at h
    exact h
  refine M.always_dropParts_cons hA hnp fun w₁ hr₁ => ?_
  -- The tip drops in a world that differs from `w` in the count cell only.
  have hc₁ := wp_ok_of_result hwA hr₁
  have hk : Buf.Keeps (Buf.foot w (PagedInv.handles wr)) w w₁ :=
    ⟨hc₁.1, fun c hc => hc₁.2 c (Buf.foot_lt hbs c hc) fun hm => by
      rw [List.mem_singleton] at hm; exact hout (hm ▸ hc)⟩
  have hb₁ : Buf.Bufs w₁ (.bufs wr.buffer.«prefix» :: .mut wr.buffer.tail :: []) :=
    (Buf.frame hbs hk).1
  have hV₁ := hA.result_ok hr₁
  rw [M.dropParts_single]
  exact (PagedTip.Laws.drop_always hb₁).erase.mono fun w₂ hst =>
    ⟨hV₁.1.congr hst.1 hst.2.1, hst.2.2.2.2.2.2.1.trans hV₁.2.1,
      hst.2.2.2.2.2.2.2.1.trans hV₁.2.2⟩

/-- The destructor of a recovering writer whose handle is no handle of the store gives back
one reference of the `Arc` of its blob handle, at the release of the last one closes the blob,
then releases its tip. It keeps every other object and changes no cell of the start but the
count cell and the cells of the tip. Premises: the count cell holds a reference, and the handles
of the tip are valid and do not reach it. It does not panic and ends. -/
theorem drop_writer_m (hr : RestH H BP home w) (hid : ¬ H wr.blob.val.id)
    (ha : wr.blob.Alive w) (hbs : Buf.Bufs w (PagedInv.handles wr))
    (hout : wr.blob.strong.id ∉ Buf.foot w (PagedInv.handles wr)) :
    wp (core.mem.drop_glue (some wr : Option (Wr Storage)))
      { ok := fun _ w' => Kept n H BP home (· = wr.blob.val.id) w w' ∧
          Buf.CellsOut (wr.blob.strong.id :: Buf.foot w (PagedInv.handles wr)) w w' ∧
          StepQuiet w w'
        crash := fun w' => KeptCrash n home (· = wr.blob.val.id) w w' } w := by
  refine wp_mono (Metadata.Real.wpv.final (V := StepQuiet w) (Q :=
    { ok := fun _ w' => Kept n H BP home (· = wr.blob.val.id) w w' ∧
        Buf.CellsOut (wr.blob.strong.id :: Buf.foot w (PagedInv.handles wr)) w w'
      crash := fun w' => KeptCrash n home (· = wr.blob.val.id) w w' })
    ⟨?_, drop_writer_quiet_always hr ha hbs hout⟩)
    (fun _ _ h => ⟨h.1.1, h.1.2, h.2⟩) id (fun _ h => h.1) id
  show wp (core.mem.drop_glue wr) _ w
  refine PagedInv.wp_drop_writer_seq wr ?_
  rw [Std.Arc.drop_glue_eq]
  -- After the release the tip drops in a world that differs from `w` in the count cell only.
  have htip : ∀ w₁, Kept n H BP home (· = wr.blob.val.id) w w₁ →
      Buf.CellsOut [wr.blob.strong.id] w w₁ →
      wp (core.mem.drop_glue wr.buffer)
        { ok := fun _ w' => Kept n H BP home (· = wr.blob.val.id) w w' ∧
            Buf.CellsOut (wr.blob.strong.id :: Buf.foot w (PagedInv.handles wr)) w w'
          crash := fun w' => KeptCrash n home (· = wr.blob.val.id) w w' } w₁ := by
    intro w₁ hk₁ hc₁
    have hk : Buf.Keeps (Buf.foot w (PagedInv.handles wr)) w w₁ :=
      ⟨hc₁.1, fun c hc => hc₁.2 c (Buf.foot_lt hbs c hc) fun hm => by
        rw [List.mem_singleton] at hm; exact hout (hm ▸ hc)⟩
    have hfe := Buf.foot_keeps hbs hk
    refine wp_mono (PagedTip.Laws.wp_drop (b := wr.buffer) (hs := []) (Buf.frame hbs hk).1)
      (fun _ w₂ h => ?_) False.elim (fun _ => False.elim) False.elim
    have hst : Buf.Stays (Buf.foot w (PagedInv.handles wr)) w₁ w₂ := by
      rw [← hfe]; exact h.2.2.2
    have hr₁ := hk₁.rest
    -- The release of the tip keeps every object and the stored replies.
    have hk₂ : Kept n H BP home (· = wr.blob.val.id) w₁ w₂ :=
      ⟨hr₁.stays hst, ⟨⟨by rw [hst.1]; exact Disk.SameOn.refl _ _, fun _ _ h => by
            simpa [World.reply?, hst.2.2.1] using h⟩,
        fun d' hd => ⟨d', (Real.crashStates_stays hst d').mp hd, rfl⟩⟩,
       fun _ _ _ h => by rw [hst.1]; exact h⟩
    refine ⟨hk₁.trans hk₂ fun _ h' => h', ?_⟩
    exact (hc₁.mono fun c hc => by simp at hc; simp [hc]).trans (Buf.CellsOut.of_stays hst)
      fun c _ hc => List.mem_cons_of_mem _ hc
  refine Std.Arc.wp_drop_alive wr.blob ha _ (fun n' l _ _ => ?_) (fun n' l _ _ => ?_)
  · have hk₁ := kept_setCell (n := n) hr (· = wr.blob.val.id) wr.blob.strong.id
      ⟨Cell.enc (Std.Count.down n'), l⟩
    refine drop_blob_cells wr.blob.val (wp_mono (drop_blob_kept (n := n) wr.blob.val
      (hr.setCell _ _) hid) (fun _ w' h hc => ?_) False.elim
      (fun w' h _ => ⟨Real.Old.trans hk₁.home.2 h.old,
        fun j f nm hj hl => h.others j f nm hj (by simpa using hl)⟩) False.elim)
    refine htip w' (hk₁.trans h fun _ h' => h') ?_
    rw [Buf.CellsOut, hc]
    exact cellsOut_setCell w _ _
  · exact htip _ (kept_setCell hr _ _ _) (cellsOut_setCell w _ _)

end blobs

/-! ## The writer steps -/

section writer

variable {BP : String → Prop}

/-- `Writer::sync` of a guarded writer next to an open store. Premises: a world at rest, the
guard. Ok or Err: `Kept` and the guarded bytes
backed. Ok: the writer is on the same blob with the same size and stays guarded, and when
it held at most the guarded bytes all its bytes are valid and durable. Ok or Err: the cells
change as `StepCells` says. Panic: never. Crash: `KeptCrash` and the guarded bytes backed.
Divergence: never. -/
theorem sync_m [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hr : RestH H BP home w) (h : WrT G H w wr b k) :
    wp (do let f ← commonware_runtime.utils.buffer.paged.writer.Writer.sync wr; Future.await f)
      { ok := fun r w' => Kept n H BP home (· = wr.blob.val.id) w w' ∧
          CrashSafe (BlobBacked G.ps (nmOf G b) k) w' ∧
          (∀ wr', r = .Ok wr' → wr'.blob = wr.blob ∧ PagedInv.sizeOf wr' = PagedInv.sizeOf wr ∧
            WrT G H w' wr' b k ∧
            (PagedInv.sizeOf wr ≤ k → WrT G H w' wr' b (PagedInv.sizeOf wr'))) ∧
          StepCells w wr r w' ∧ StepQuiet w w'
        crash := fun w' => KeptCrash n home (· = wr.blob.val.id) w w' ∧
          CrashSafe (BlobBacked G.ps (nmOf G b) k) w' } w := by
  obtain ⟨hid, g, ht⟩ := h
  show wp (commonware_runtime.utils.buffer.paged.writer.Writer.sync.closure_0 wr) _ w
  have hw : (commonware_runtime.utils.buffer.paged.writer.Writer.sync.closure_0 wr).Within
      QuietEff :=
    (PagedFootOps.within_of_until (PagedFootOps.until_sync (B := fun _ => False)
      PagedFootOps.within_drop_close wr ht.att.inv.shape.fields ht.att.small
      (PagedFootOps.tkOk_of_quiet ht.att.quiet))).mono fun _ h => quietEff_of_ownBlob h
  refine wp_mono (wp_stepQuiet hw hr.rest.idle
    (sync_tracked (n := n) Commonware.Proofs.PagedLocal.pagedLocal hr hid ht)) ?_ False.elim ?_
    False.elim
  · rintro r w' ⟨⟨hk, hbk, hok, hcells⟩, hq⟩
    refine ⟨hk, hbk, fun wr' he => ?_, hcells, hq⟩
    obtain ⟨hb, -, hs, g', ht', hsl⟩ := hok wr' he
    have hid' : ¬ H wr'.blob.val.id := by rw [hb]; exact hid
    refine ⟨hb, hs, ⟨hid', g', ht'⟩, fun hle => ⟨hid', g', ?_⟩⟩
    have hle' : PagedInv.sizeOf wr' ≤ k := by rw [hs]; exact hle
    exact ht'.att.tracked (ht'.allFull hle') _
      (by rw [hsl]; exact Nat.le_min.mpr ⟨Nat.le_refl _, Nat.le_refl _⟩)
  · rintro w' ⟨⟨hk, hbk⟩, -⟩
    exact ⟨hk, hbk⟩

/-- `Writer::<Recovering>::truncate` of a guarded writer to its guarded bytes, next to an open
store. Premises: a world at rest, the guard, a length equal to the guarded
bytes. Ok or Err: `Kept` and the guarded bytes backed, and the cells change as `StepCells`
says. Ok: the writer is on the same blob, holds at most the guarded bytes, all of them valid
and durable. Panic: never. Crash: `KeptCrash` and the guarded bytes backed. Divergence:
never. -/
theorem truncate_m [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hr : RestH H BP home w) (h : WrT G H w wr b k)
    (bytes : U64) (hbk : bytes.toNat = k) :
    wp (do
        let f ← commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate wr bytes
        Future.await f)
      { ok := fun r w' => Kept n H BP home (· = wr.blob.val.id) w w' ∧
          CrashSafe (BlobBacked G.ps (nmOf G b) k) w' ∧
          (∀ wr', r = .Ok wr' → wr'.blob = wr.blob ∧
            PagedInv.sizeOf wr' = min k (PagedInv.sizeOf wr) ∧
            WrT G H w' wr' b (PagedInv.sizeOf wr')) ∧
          StepCells w wr r w' ∧ StepQuiet w w'
        crash := fun w' => KeptCrash n home (· = wr.blob.val.id) w w' ∧
          CrashSafe (BlobBacked G.ps (nmOf G b) k) w' } w := by
  obtain ⟨hid, g, ht⟩ := h
  show wp (commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate.closure_0
    wr bytes) _ w
  have hw : (commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate.closure_0
      wr bytes).Within QuietEff :=
    (PagedFootOps.within_truncate_close wr ht.att.inv.shape ht.att.small ht.att.fits
      (PagedFootOps.tkOk_of_quiet ht.att.quiet) bytes).mono fun _ h => quietEff_of_ownBlob h
  refine wp_mono (wp_stepQuiet hw hr.rest.idle (truncate_tracked (n := n)
    Commonware.Proofs.PagedLocal.pagedLocal hr hid ht bytes (by omega))) ?_ False.elim ?_
    False.elim
  · rintro r w' ⟨⟨hk, hb, hok, hcells⟩, hq⟩
    rw [hbk, Nat.min_self] at hb
    refine ⟨hk, hb, fun wr' he => ?_, hcells, hq⟩
    obtain ⟨hbl, -, hs, g', -, -, ht'⟩ := hok wr' he
    have hid' : ¬ H wr'.blob.val.id := by rw [hbl]; exact hid
    have h2 := ht' (PagedInv.sizeOf wr')
    rw [Nat.min_self] at h2
    exact ⟨hbl, by rw [hs, hbk], hid', g', h2⟩
  · rintro w' ⟨⟨hk, hb⟩, -⟩
    rw [hbk, Nat.min_self] at hb
    exact ⟨hk, hb⟩

/-- `Writer::size` of a guarded writer returns its logical size and has no effect. -/
theorem size_m (h : WrT G H w wr b k) :
    ∃ v : U64, commonware_runtime.utils.buffer.paged.writer.Writer.size wr = pure v ∧
      v.toNat = PagedInv.sizeOf wr := by
  obtain ⟨-, g, ht⟩ := h
  exact ht.att.size

end writer

/-! ## The commit -/

/-- `Checkpoint::persist` keeps every object of another partition than the one of the store:
when it returns, each such object is the same object, and no other object is in that
partition (`Framed` by the disk before). -/
theorem persist_files
    {q : String} (hpart : q ≠ home.partition) (cp : Checkpoint Storage)
    (ipb b0 wm : U64) (hlive : (storeContract n).Live cp.metadata w)
    (hhome : ((storeContract n).abs cp.metadata).home = home)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (persistS (storeContract n) cp ipb b0 wm).metadata) :
    wp (Checkpoint.persist.closure_0 cp ipb b0 wm)
      { ok := fun _ w' => Framed q (w.disk.partIdx q) w.disk w'
        panic := True, crash := fun _ => True, div := True } w := by
  have hv := (storeContract n).valid_of_live _ _ hlive
  rw [persist_eq (storeContract n) _ _ _ _ hv, sync_closure_eq (storeContract n), wp_bind]
  have hs := staged_persistS (storeContract n) cp ipb b0 wm
  have habs := hs.1 hv
  have hl := hs.2.1 w hlive
  have hhome' : ((storeContract n).abs (persistS (storeContract n) cp ipb b0 wm).metadata).home =
      home := by rw [habs]; exact hhome
  have hroom' : 0 < ((storeContract n).abs
      (persistS (storeContract n) cp ipb b0 wm).metadata).headroom := by rw [habs]; exact hroom
  have hq : q ≠ (persistS (storeContract n) cp ipb b0 wm).metadata._0.partition := by
    rw [← hhome'] at hpart
    exact hpart
  obtain ⟨hX, hf⟩ := hl.1.framed hl.2 hq
  have hframe := sync_framed writeRule hl.1 hroom' hfit hX hf
  refine wp_mono hframe ?_ (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  intro r w' hf'
  simp only [Post.bind_ok, wp_pure]
  exact hf'

/-- `Checkpoint::persist` changes, of the cells of `w`, only cells of the store's buffers, on
every return. On Ok the buffers of the checkpoint it returns reach those cells or new ones.
Premises: those of the commit, and the store's buffers are valid. -/
theorem persist_foot
    (cp : Checkpoint Storage) (ipb b0 wm : U64)
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (persistS (storeContract n) cp ipb b0 wm).metadata)
    (hb : Buf.Bufs w ((storeContract n).handles cp.metadata)) :
    wp (Checkpoint.persist.closure_0 cp ipb b0 wm)
      { ok := fun r w' =>
          Buf.CellsOut (Buf.foot w ((storeContract n).handles cp.metadata)) w w' ∧
          ∀ cp', r = .Ok cp' → Buf.FootFrom (Buf.foot w ((storeContract n).handles cp.metadata))
            w w' ((storeContract n).handles cp'.metadata)
        panic := True, crash := fun _ => True, div := True } w := by
  have hs := staged_persistS (storeContract n) cp ipb b0 wm
  have hv := (storeContract n).valid_of_live _ _ hlive
  have hh := Model.handles_persistS (n := n) cp ipb b0 wm
  rw [persist_eq (storeContract n) _ _ _ _ hv, sync_closure_eq (storeContract n), wp_bind]
  have h := (storeContract n).sync_bufs _ w [] (hs.2.1 w hlive) (by rw [hs.1 hv]; exact hroom)
    hfit (by rw [hh, List.append_nil]; exact hb)
  refine wp_mono h ?_ id (fun _ _ => trivial) id
  intro r w' hr'
  simp only [Post.bind_ok, wp_pure]
  rw [← hh]
  refine ⟨hr'.2.2.2.1, fun cp' he => ?_⟩
  cases r with
  | Ok m =>
    cases he
    exact hr'.2.2.2.2
  | Err e => cases he

/-! ## Map entries with ascending keys -/

section lists

open Commonware.Std.Collections Commonware.Std.CollectionsLaws

variable {V : Type}

/-- An entry under another key survives a remove. -/
theorem mem_removeEntry_of_ne {q : U64} {l : List (U64 × V)} {x : U64 × V} (h : x ∈ l)
    (hne : x.1 ≠ q) : x ∈ (removeEntry q l).2 := by
  induction l with
  | nil => cases h
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    unfold removeEntry
    rcases List.mem_cons.mp h with h | h
    · subst h
      have hb : hits (K := U64) q k' = false := by
        rw [hits_u64]
        exact beq_eq_false_iff_ne.mpr fun h' => hne h'.symm
      simp only [hb, Bool.false_eq_true, ite_false]
      exact List.mem_cons_self
    · split
      · exact h
      · exact List.mem_cons_of_mem _ (ih h)

/-- After a remove from ascending keys the removed key is gone. -/
theorem key_ne_removeEntry {q : U64} {l : List (U64 × V)}
    (hs : (l.map Prod.fst).Pairwise (· < ·)) {x : U64 × V} (h : x ∈ (removeEntry q l).2) :
    x.1 ≠ q := by
  induction l with
  | nil => simp [removeEntry] at h
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    simp only [List.map_cons, List.pairwise_cons] at hs
    unfold removeEntry at h
    split at h
    · rename_i hq
      rw [hits_u64, beq_iff_eq] at hq
      subst hq
      intro he
      have := hs.1 x.1 (List.mem_map_of_mem h)
      rw [he] at this
      exact UInt64.lt_irrefl _ this
    · rename_i hq
      rw [hits_u64] at hq
      rcases List.mem_cons.mp h with h | h
      · subst h
        intro he
        exact hq (beq_iff_eq.mpr he.symm)
      · exact ih hs.2 h

/-- An insert under a key that is not stored returns nothing. -/
theorem insertEntry_none {k : U64} {v : V} {l : List (U64 × V)} (h : ∀ x ∈ l, x.1 ≠ k) :
    (insertEntry k v l).1 = none := by
  cases hv : (insertEntry k v l).1 with
  | none => rfl
  | some v' => exact absurd rfl (h _ (insertEntry_some k v hv))

/-- The inserted entry is stored after an insert. -/
theorem mem_insertEntry_self (k : U64) (v : V) (l : List (U64 × V)) :
    (k, v) ∈ (insertEntry k v l).2 := by
  induction l with
  | nil => simp [insertEntry]
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    unfold insertEntry
    split
    · exact List.mem_cons_self
    · rename_i hc
      have he : k = k' := Std.compare_eq_iff_eq.mp hc
      subst he
      exact List.mem_cons_self
    · exact List.mem_cons_of_mem _ ih

/-- An entry under another key survives an insert. -/
theorem mem_insertEntry_of_ne {k : U64} {v : V} {l : List (U64 × V)} {x : U64 × V} (h : x ∈ l)
    (hne : x.1 ≠ k) : x ∈ (insertEntry k v l).2 := by
  induction l with
  | nil => cases h
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    unfold insertEntry
    split
    · exact List.mem_cons_of_mem _ h
    · rename_i hc
      have he : k = k' := Std.compare_eq_iff_eq.mp hc
      subst he
      rcases List.mem_cons.mp h with h | h
      · subst h
        exact absurd rfl hne
      · exact List.mem_cons_of_mem _ h
    · rcases List.mem_cons.mp h with h | h
      · subst h
        exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (ih h)

/-- Ascending keys store one value per key. -/
theorem value_unique {k : U64} {v v' : V} {l : List (U64 × V)}
    (hs : (l.map Prod.fst).Pairwise (· < ·)) (h : (k, v) ∈ l) (h' : (k, v') ∈ l) : v = v' := by
  induction l with
  | nil => cases h
  | cons e t ih =>
    simp only [List.map_cons, List.pairwise_cons] at hs
    have h1 := List.mem_cons.mp h
    have h2 := List.mem_cons.mp h'
    rcases h1 with e1 | t1
    · rcases h2 with e2 | t2
      · rw [← e1] at e2
        exact (Prod.mk.inj e2).2.symm
      · subst e1
        exact absurd (hs.1 k (List.mem_map_of_mem (f := Prod.fst) t2)) (UInt64.lt_irrefl _)
    · rcases h2 with e2 | t2
      · subst e2
        exact absurd (hs.1 k (List.mem_map_of_mem (f := Prod.fst) t1)) (UInt64.lt_irrefl _)
      · exact ih hs.2 t1 t2

end lists

/-- A guarded writer stays guarded in a world at rest whose objects of the blob partition are
the objects of the world it was guarded in, when the step keeps the cells of its tip and the
count of its `Arc`. -/
theorem WrT.kept_files {BP : String → Prop} (h : WrT G H w wr b k)
    (hf : ∀ i, w.disk.partIdx G.part i → w'.disk.files[i]? = w.disk.files[i]?)
    (hr' : RestH H BP home w') (hkt : Buf.Keeps (Buf.foot w (PagedInv.handles wr)) w w')
    (hcnt : PagedInv.CountKept wr w w') : WrT G H w' wr b k := by
  obtain ⟨hid, g, ht⟩ := h
  have hp := ht.att.inv.held.plain
  have hin : w.disk.partIdx G.part wr.blob.val.id :=
    ⟨g.f, hp.file, Or.inl ⟨g.nm, hp.name, by rw [ht.att.nm_eq]⟩⟩
  exact ⟨hid, g, ht.kept (hf _ hin) hr'.rest.idle hr'.rest.fresh hr'.wf hkt hcnt⟩

/-! ## The counts and the tips of the writers

A step changes, of the cells of the world it starts in, only some cells `F`. Every guarded
writer keeps its count and its tip when its count cell and the cells its handles reach are
outside `F` (`OutsideW`). For a step of one writer this needs the writers to be apart
(`WApart`): no count cell of one of them is a cell the handles of one of them reach, and two
of them reach no common cell.

```text
 step                                  F of the start              OutsideW F from
 return of a remove or an open         []                          nothing
 return of a sync or truncate of y     the cells of the tip of y   WApart of y with the others
 drop of the writer y                  the count cell of y and     WApart of y with the others
                                         the cells of its tip
 commit                                the store's buffer cells    the caller
```
-/

/-- A guarded writer's handles are valid. -/
theorem WrT.bufs (h : WrT G H w wr b k) : Buf.Bufs w (PagedInv.handles wr) := by
  obtain ⟨-, g, ht⟩ := h
  exact ht.att.inv.shape.tip.bufs

/-- A guarded writer holds a reference of the `Arc` of its blob handle. -/
theorem WrT.alive (h : WrT G H w wr b k) : wr.blob.Alive w := by
  obtain ⟨-, g, ht⟩ := h
  exact ht.att.inv.alive

/-- The handles of a guarded writer do not reach the count cell of its `Arc`. -/
theorem WrT.out (h : WrT G H w wr b k) : wr.blob.strong.id ∉ Buf.foot w (PagedInv.handles wr) := by
  obtain ⟨-, g, ht⟩ := h
  exact ht.att.inv.out

/-- A step that changed, of the cells of `w`, only cells of `F` keeps the cells of a writer's
tip when they are outside `F`. -/
theorem keeps_of_cellsOut {F : List Nat} {x : Wr Storage} (hc : Buf.CellsOut F w w')
    (hb : Buf.Bufs w (PagedInv.handles x)) (hf : ∀ c ∈ Buf.foot w (PagedInv.handles x), c ∉ F) :
    Buf.Keeps (Buf.foot w (PagedInv.handles x)) w w' :=
  ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt hb c hm) (hf c hm)⟩

/-- A step that changed, of the cells of `w`, only cells of `F` keeps the count of a writer
whose count cell and handles' cells are outside `F`. -/
theorem countKept_of_cellsOut {F : List Nat} {x : Wr Storage} (hc : Buf.CellsOut F w w')
    (hb : Buf.Bufs w (PagedInv.handles x)) (hn : x.blob.strong.id ∉ F)
    (hf : ∀ c ∈ Buf.foot w (PagedInv.handles x), c ∉ F) : PagedInv.CountKept x w w' := by
  intro ha ho
  obtain ⟨n', l', hh, h1⟩ := ha
  have hh' : w.cells[x.blob.strong.id]? = some ⟨Cell.enc n', l'⟩ := hh
  exact ⟨⟨n', l', hc.slot hn hh', h1⟩, by
    rw [Buf.foot_keeps hb (keeps_of_cellsOut hc hb hf)]; exact ho⟩

/-- The writers of the map entries `l` have their count cells and the cells their handles
reach outside `F` in `w`. -/
def OutsideW (F : List Nat) (l : List (U64 × Wr Storage)) (w : World) : Prop :=
  ∀ x ∈ l, x.2.blob.strong.id ∉ F ∧ ∀ c ∈ Buf.foot w (PagedInv.handles x.2), c ∉ F

theorem outsideW_nil (l : List (U64 × Wr Storage)) (w : World) : OutsideW [] l w :=
  fun _ _ => ⟨List.not_mem_nil, fun _ _ => List.not_mem_nil⟩

/-- Writers outside `F` are outside every part of it. -/
theorem OutsideW.mono {F F' : List Nat} {l : List (U64 × Wr Storage)} (h : OutsideW F l w)
    (hsub : ∀ c ∈ F', c ∈ F) : OutsideW F' l w :=
  fun x hx => ⟨fun hm => (h x hx).1 (hsub _ hm), fun c hc hm => (h x hx).2 c hc (hsub c hm)⟩

/-- The drops of writers outside `F` change no cell of `F`. -/
theorem OutsideW.drops {F : List Nat} {l : List (U64 × Wr Storage)} (h : OutsideW F l w) :
    ∀ c ∈ dropCells (l.map (·.2)) w, c ∉ F := fun c hc => by
  obtain ⟨x, hx, hcx⟩ := List.mem_flatMap.mp hc
  obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx
  rcases List.mem_cons.mp hcx with rfl | hcx
  · exact (h y hy).1
  · exact (h y hy).2 c hcx

/-- Guarded writers on objects a step does not touch stay guarded when it returns, when it
changed only cells outside them. -/
theorem Writers.kept_cells {BP : String → Prop} {X : Nat → Prop} {tail : U64} {c : Nat}
    {l : List (U64 × Wr Storage)} {F : List Nat} (h : Writers G H tail c l w)
    (hX : ∀ x ∈ l, ¬ X x.2.blob.val.id) (hk : Kept n H BP home X w w')
    (hc : Buf.CellsOut F w w') (hF : OutsideW F l w) : Writers G H tail c l w' :=
  h.kept hX hk (fun x hx => keeps_of_cellsOut hc (h x hx).bufs (hF x hx).2)
    fun x hx => countKept_of_cellsOut hc (h x hx).bufs (hF x hx).1 (hF x hx).2

/-- The writers of the map entries `l` are apart in `w`: they can drop one after another
(`DropW`). They hold their counts, the handles of each are valid, no count cell is a cell the
handles of one of them reach, and two of them reach no common cell. A count cell is no
buffer's: it is new when its `Arc` is made. A tip is its writer's own: `Writer::open` makes
it from new cells, and a sync or truncate makes the new tip from cells of the old one and new
cells. -/
def WApart (l : List (U64 × Wr Storage)) (w : World) : Prop :=
  DropW (l.map (·.2)) w

theorem WApart.nil (w : World) : WApart [] w :=
  DropW.nil w

/-- The handles of apart writers are valid. -/
theorem WApart.valid {l : List (U64 × Wr Storage)} (h : WApart l w) :
    ∀ x ∈ l, Buf.Bufs w (PagedInv.handles x.2) :=
  fun x hx => DropW.bufs h x.2 (List.mem_map_of_mem hx)

/-- Apart writers stay apart across a step that changed only cells outside them. -/
theorem WApart.of_cellsOut {l : List (U64 × Wr Storage)} {F : List Nat} (h : WApart l w)
    (hc : Buf.CellsOut F w w') (hF : OutsideW F l w) : WApart l w' :=
  (DropW.keep h hc hF.drops).1

/-- The writers of a sublist are apart. -/
theorem WApart.sub {l l' : List (U64 × Wr Storage)} (h : WApart l w) (hs : l'.Sublist l) :
    WApart l' w :=
  DropW.congr h (fun x hx => ⟨x, (hs.map _).subset hx, rfl, rfl⟩)
    (((hs.map _).map _).nodup (DropW.held h).2)

/-- The same writers in another order are apart. -/
theorem WApart.perm {l l' : List (U64 × Wr Storage)} (h : WApart l w) (hp : l.Perm l') :
    WApart l' w :=
  DropW.perm h (hp.map _)

/-- Of apart writers, the others have their count cells and handles' cells outside the cells
the drop of the first changes: its count cell and the cells its handles reach. -/
theorem WApart.outside_drop {l : List (U64 × Wr Storage)} {y : U64 × Wr Storage}
    (h : WApart (y :: l) w) :
    OutsideW (y.2.blob.strong.id :: Buf.foot w (PagedInv.handles y.2)) l w := by
  have hy : y.2 ∈ (y :: l).map (·.2) := List.mem_map_of_mem List.mem_cons_self
  intro x hx
  have hx' : x.2 ∈ (y :: l).map (·.2) := List.mem_map_of_mem (List.mem_cons_of_mem _ hx)
  have hne : x.2.blob.strong.id ≠ y.2.blob.strong.id := fun he => by
    have hnd := (DropW.held h).2
    simp only [List.map_cons, List.nodup_cons] at hnd
    exact hnd.1 (by rw [← he]; exact List.mem_map_of_mem (List.mem_map_of_mem hx))
  refine ⟨fun hm => ?_, fun c hc hm => ?_⟩
  · rcases List.mem_cons.mp hm with he | hm
    · exact hne he
    · exact DropW.out h x.2 hx' y.2 hy hm
  · rcases List.mem_cons.mp hm with rfl | hm
    · exact DropW.out h y.2 hy x.2 hx' hc
    · exact DropW.disj h x.2 hx' y.2 hy hne c hc hm

/-- Of apart writers, the others have their count cells and handles' cells outside the cells
the handles of the first reach. -/
theorem WApart.outside_tip {l : List (U64 × Wr Storage)} {y : U64 × Wr Storage}
    (h : WApart (y :: l) w) : OutsideW (Buf.foot w (PagedInv.handles y.2)) l w :=
  h.outside_drop.mono fun _ hc => List.mem_cons_of_mem _ hc

/-- After the drop of the first of apart writers, which changed only its count cell and the
cells of its tip, the others are apart. -/
theorem WApart.drop_head {l : List (U64 × Wr Storage)} {y : U64 × Wr Storage}
    (h : WApart (y :: l) w)
    (hc : Buf.CellsOut (y.2.blob.strong.id :: Buf.foot w (PagedInv.handles y.2)) w w') :
    WApart l w' :=
  (DropW.tail h hc).1

/-- One writer is apart: its count cell holds a reference, and its handles are valid and do not
reach it. -/
theorem WApart.single {q : U64} {wr : Wr Storage} (ha : wr.blob.Alive w)
    (hb : Buf.Bufs w (PagedInv.handles wr))
    (ho : wr.blob.strong.id ∉ Buf.foot w (PagedInv.handles wr)) : WApart [(q, wr)] w := by
  show DropW [wr] w
  exact DropW.cons (DropW.nil w) ha (fun _ h => nomatch h) hb
    (fun y hy => by rw [List.mem_singleton.mp hy]; exact ho) (fun _ h => nomatch h)
    (fun _ h => nomatch h)

/-- The handles of the first of apart writers do not reach its count cell. -/
theorem WApart.head_out {l : List (U64 × Wr Storage)} {y : U64 × Wr Storage}
    (h : WApart (y :: l) w) : y.2.blob.strong.id ∉ Buf.foot w (PagedInv.handles y.2) :=
  have hy : y.2 ∈ (y :: l).map (·.2) := List.mem_map_of_mem List.mem_cons_self
  DropW.out h y.2 hy y.2 hy

section lists2

open Commonware.Std.Collections Commonware.Std.CollectionsLaws

/-- A remove that returns a value takes out the entry under its key. -/
theorem removeEntry_perm {V : Type} {q : U64} {v : V} {l : List (U64 × V)}
    (h : (removeEntry q l).1 = some v) : l.Perm ((q, v) :: (removeEntry q l).2) := by
  induction l with
  | nil => simp [removeEntry] at h
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    by_cases hh : hits q k' = true
    · unfold removeEntry at h ⊢
      simp only [hh, ite_true, Option.some.injEq] at h ⊢
      subst h
      rw [hits_u64] at hh
      have hk : q = k' := by simpa using hh
      subst hk
      exact List.Perm.refl _
    · unfold removeEntry at h ⊢
      simp only [hh, Bool.false_eq_true, ite_false] at h ⊢
      exact ((ih h).cons (k', v')).trans (List.Perm.swap _ _ _)

/-- A remove keeps the other entries in their order. -/
theorem removeEntry_sublist {V : Type} (q : U64) (l : List (U64 × V)) :
    (removeEntry q l).2.Sublist l := by
  induction l with
  | nil => simp [removeEntry]
  | cons e t ih =>
    obtain ⟨k', v'⟩ := e
    by_cases hh : hits q k' = true
    · unfold removeEntry
      simp only [hh, ite_true]
      exact List.sublist_cons_self _ _
    · unfold removeEntry
      simp only [hh, Bool.false_eq_true, ite_false]
      exact ih.cons₂ _

end lists2

/-- The count cells of writers that hold their counts in `w` are cells of `w`. -/
theorem WApart.lt {l : List (U64 × Wr Storage)} (h : WApart l w) :
    ∀ x ∈ l, x.2.blob.strong.id < w.cells.length := fun x hx => by
  obtain ⟨n', l', hh, -⟩ := (DropW.held h).1 x.2 (List.mem_map_of_mem hx)
  exact PagedInv.lt_of_holds hh

/-- A writer an open returned joins apart writers: its count cell is new, its handles are
valid and reach new cells only, and the open changed no cell of the others. -/
theorem WApart.cons_open {l : List (U64 × Wr Storage)} {q : U64} {wa : Wr Storage}
    (h : WApart l w) (hc : Buf.CellsOut [] w w') (hnew : w.cells.length ≤ wa.blob.strong.id)
    (hff : Buf.FootFrom [] w w' (PagedInv.handles wa)) (ha : wa.blob.Alive w')
    (hbw : Buf.Bufs w' (PagedInv.handles wa))
    (ho : wa.blob.strong.id ∉ Buf.foot w' (PagedInv.handles wa)) :
    WApart ((q, wa) :: l) w' := by
  have hlt := h.lt
  -- the others reach cells of `w`, the new writer reaches new cells
  have hold : ∀ x ∈ l, ∀ c ∈ Buf.foot w' (PagedInv.handles x.2), c < w.cells.length :=
    fun x hx c hm => Buf.foot_lt (h.valid x hx) c
      (by rw [← PagedInv.foot_of_cellsOut_nil (h.valid x hx) hc]; exact hm)
  have hnw : ∀ c ∈ Buf.foot w' (PagedInv.handles wa), w.cells.length ≤ c := fun c hm =>
    (hff c hm).resolve_left List.not_mem_nil
  show DropW (wa :: l.map (·.2)) w'
  refine DropW.cons (h.of_cellsOut hc (outsideW_nil l w)) ha (fun y hy => ?_) hbw
    (fun y hy => ?_) (fun y hy hm => ?_) (fun y hy c hc hm => ?_)
  · obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hy
    have := hlt x hx
    omega
  · rcases List.mem_cons.mp hy with rfl | hy
    · exact ho
    · obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hy
      intro hm
      have := hnw _ hm
      have := hlt x hx
      omega
  · obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hy
    have := hold x hx _ hm
    omega
  · obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hy
    have := hold x hx c hm
    have := hnw c hc
    omega

/-- A step of the first of apart writers that changed, of the cells of the start, only cells
its handles reached, and returned a writer on the same blob with valid handles that reach such
cells or new cells, keeps them apart. -/
theorem WApart.step_head {l : List (U64 × Wr Storage)} {q : U64} {y y' : Wr Storage}
    (h : WApart ((q, y) :: l) w) (hc : Buf.CellsOut (Buf.foot w (PagedInv.handles y)) w w')
    (hff : Buf.FootFrom (Buf.foot w (PagedInv.handles y)) w w' (PagedInv.handles y'))
    (hbl : y'.blob = y.blob) (hbw : Buf.Bufs w' (PagedInv.handles y')) :
    WApart ((q, y') :: l) w' := by
  have hm : ∀ x ∈ l, x.2 ∈ ((q, y) :: l).map (·.2) := fun x hx =>
    List.mem_map_of_mem (f := fun x : U64 × Wr Storage => x.2) (List.mem_cons_of_mem _ hx)
  have hy : y ∈ ((q, y) :: l).map (·.2) :=
    List.mem_map_of_mem (f := fun x : U64 × Wr Storage => x.2) List.mem_cons_self
  have hrest : WApart l w := h.sub (List.sublist_cons_self _ _)
  have hlt := h.lt
  have hyl : y.blob.strong.id < w.cells.length := hlt (q, y) List.mem_cons_self
  have hyo : y.blob.strong.id ∉ Buf.foot w (PagedInv.handles y) := DropW.out h y hy y hy
  have hne : ∀ x ∈ l, y.blob.strong.id ≠ x.2.blob.strong.id := fun x hx he => by
    have hnd := (DropW.held h).2
    simp only [List.map_cons, List.nodup_cons] at hnd
    exact hnd.1 (by rw [he]; exact List.mem_map_of_mem (List.mem_map_of_mem hx))
  -- the others reach in `w'` the cells of `w` they reached
  have hfe : ∀ x ∈ l, Buf.foot w' (PagedInv.handles x.2) = Buf.foot w (PagedInv.handles x.2) :=
    fun x hx => Buf.foot_keeps (hrest.valid x hx) ⟨hc.1, fun c hcx => hc.2 c
      (Buf.foot_lt (hrest.valid x hx) c hcx) ((h.outside_tip x hx).2 c hcx)⟩
  have ha : y'.blob.Alive w' := by
    obtain ⟨n', l', hh, h1⟩ := (DropW.held h).1 y hy
    have hh' : w.cells[y.blob.strong.id]? = some ⟨Cell.enc n', l'⟩ := hh
    rw [hbl]
    exact ⟨n', l', hc.slot hyo hh', h1⟩
  show DropW (y' :: l.map (·.2)) w'
  refine DropW.cons (hrest.of_cellsOut hc h.outside_tip) ha (fun z hz he => ?_) hbw
    (fun z hz => ?_) (fun z hz => ?_) (fun z hz c hcy hcz => ?_)
  · obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hz
    rw [hbl] at he
    exact hne x hx he.symm
  · rcases List.mem_cons.mp hz with rfl | hz
    · rw [hbl]
      exact hff.not_mem hyo hyl
    · obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hz
      exact hff.not_mem (DropW.out h x.2 (hm x hx) y hy) (hlt x (List.mem_cons_of_mem _ hx))
  · obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hz
    rw [hfe x hx, hbl]
    exact DropW.out h y hy x.2 (hm x hx)
  · obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hz
    rw [hfe x hx] at hcz
    rcases hff c hcy with h1 | h1
    · exact DropW.disj h y hy x.2 (hm x hx) (hne x hx) c h1 hcz
    · have := Buf.foot_lt (hrest.valid x hx) c hcz
      omega

/-- The writers of `l` are apart, and their count cells and the cells their handles reach are
at or above `N`: cells that a world with `N` cells did not have. -/
def WFresh (N : Nat) (l : List (U64 × Wr Storage)) (w : World) : Prop :=
  WApart l w ∧ ∀ x ∈ l, N ≤ x.2.blob.strong.id ∧
    ∀ c ∈ Buf.foot w (PagedInv.handles x.2), N ≤ c

theorem WFresh.nil (N : Nat) (w : World) : WFresh N [] w :=
  ⟨WApart.nil w, fun _ h => nomatch h⟩

/-- Fresh writers stay fresh across a step that changed no cell of `w`. -/
theorem WFresh.of_cellsOut_nil {N : Nat} {l : List (U64 × Wr Storage)} (h : WFresh N l w)
    (hc : Buf.CellsOut [] w w') : WFresh N l w' :=
  ⟨h.1.of_cellsOut hc (outsideW_nil l w), fun x hx => ⟨(h.2 x hx).1, fun c hm => by
    rw [PagedInv.foot_of_cellsOut_nil (h.1.valid x hx) hc] at hm
    exact (h.2 x hx).2 c hm⟩⟩

theorem WFresh.perm {N : Nat} {l l' : List (U64 × Wr Storage)} (h : WFresh N l w)
    (hp : l.Perm l') : WFresh N l' w :=
  ⟨h.1.perm hp, fun x hx => h.2 x (hp.mem_iff.mpr hx)⟩

theorem WFresh.sub {N : Nat} {l l' : List (U64 × Wr Storage)} (h : WFresh N l w)
    (hs : l'.Sublist l) : WFresh N l' w :=
  ⟨h.1.sub hs, fun x hx => h.2 x (hs.subset hx)⟩

/-- A writer an open returned in a world with at least `N` cells joins fresh writers. -/
theorem WFresh.cons_open {N : Nat} {l : List (U64 × Wr Storage)} {q : U64} {wa : Wr Storage}
    (h : WFresh N l w) (hN : N ≤ w.cells.length) (hc : Buf.CellsOut [] w w')
    (hnew : w.cells.length ≤ wa.blob.strong.id) (hff : Buf.FootFrom [] w w' (PagedInv.handles wa))
    (ha : wa.blob.Alive w') (hbw : Buf.Bufs w' (PagedInv.handles wa))
    (ho : wa.blob.strong.id ∉ Buf.foot w' (PagedInv.handles wa)) :
    WFresh N ((q, wa) :: l) w' := by
  have h' := h.of_cellsOut_nil hc
  refine ⟨h.1.cons_open hc hnew hff ha hbw ho, fun x hx => ?_⟩
  rcases List.mem_cons.mp hx with rfl | hx
  · refine ⟨Nat.le_trans hN hnew, fun c hm => ?_⟩
    rcases hff c hm with h1 | h1
    · exact absurd h1 List.not_mem_nil
    · exact Nat.le_trans hN h1
  · exact h'.2 x hx

/-- A step of the first of fresh writers in a world with at least `N` cells, as
`WApart.step_head`, keeps them fresh. -/
theorem WFresh.step_head {N : Nat} {l : List (U64 × Wr Storage)} {q : U64} {y y' : Wr Storage}
    (h : WFresh N ((q, y) :: l) w) (hN : N ≤ w.cells.length)
    (hc : Buf.CellsOut (Buf.foot w (PagedInv.handles y)) w w')
    (hff : Buf.FootFrom (Buf.foot w (PagedInv.handles y)) w w' (PagedInv.handles y'))
    (hbl : y'.blob = y.blob) (hbw : Buf.Bufs w' (PagedInv.handles y')) :
    WFresh N ((q, y') :: l) w' := by
  refine ⟨h.1.step_head hc hff hbl hbw, fun x hx => ?_⟩
  rcases List.mem_cons.mp hx with rfl | hx
  · refine ⟨by rw [hbl]; exact (h.2 (q, y) List.mem_cons_self).1, fun c hm => ?_⟩
    rcases hff c hm with h1 | h1
    · exact (h.2 (q, y) List.mem_cons_self).2 c h1
    · exact Nat.le_trans hN h1
  · have hx' := List.mem_cons_of_mem (q, y) hx
    have hv := h.1.valid x hx'
    refine ⟨(h.2 x hx').1, fun c hm => ?_⟩
    rw [Buf.foot_keeps hv ⟨hc.1, fun c' hcx => hc.2 c' (Buf.foot_lt hv c' hcx)
      ((h.1.outside_tip x hx).2 c' hcx)⟩] at hm
    exact (h.2 x hx').2 c hm

/-- Fresh writers have their count cells and handles' cells outside cells below `N`. -/
theorem WFresh.outside {N : Nat} {l : List (U64 × Wr Storage)} {P : List Nat}
    (h : WFresh N l w) (hP : ∀ c ∈ P, c < N) : OutsideW P l w :=
  fun x hx => ⟨fun hm => Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (hP _ hm) (h.2 x hx).1),
    fun c hc hm => Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (hP _ hm) ((h.2 x hx).2 c hc))⟩

/-- The cells of a walk that started in `w0` next to the checkpoint store `cp`: no cell of
`w0` is lost, the writers of `l` are fresh since `w0` (`WFresh`), and the buffers of the
store are valid and reach the cells they reached in `w0`. -/
def CellsW
    (n : Nat) (cp : Checkpoint Storage) (w0 : World) (l : List (U64 × Wr Storage))
    (w : World) : Prop :=
  w0.cells.length ≤ w.cells.length ∧ WFresh w0.cells.length l w ∧
    Buf.Bufs w ((storeContract n).handles cp.metadata) ∧
    Buf.foot w ((storeContract n).handles cp.metadata) =
      Buf.foot w0 ((storeContract n).handles cp.metadata)

namespace CellsW

variable {cp : Checkpoint Storage} {w0 : World} {l l' : List (U64 × Wr Storage)}

theorem init
    (hb : Buf.Bufs w0 ((storeContract n).handles cp.metadata)) :
    CellsW n cp w0 [] w0 :=
  ⟨Nat.le_refl _, WFresh.nil _ _, hb, rfl⟩

/-- A step that changed no cell of `w` keeps the cells of the walk. -/
theorem of_cellsOut_nil
    (h : CellsW n cp w0 l w) (hc : Buf.CellsOut [] w w') :
    CellsW n cp w0 l w' :=
  ⟨Nat.le_trans h.1 hc.1, h.2.1.of_cellsOut_nil hc,
    (Buf.frame h.2.2.1 ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt h.2.2.1 c hm)
      List.not_mem_nil⟩).1, (PagedInv.foot_of_cellsOut_nil h.2.2.1 hc).trans h.2.2.2⟩

theorem perm
    (h : CellsW n cp w0 l w) (hp : l.Perm l') : CellsW n cp w0 l' w :=
  ⟨h.1, h.2.1.perm hp, h.2.2⟩

theorem sub
    (h : CellsW n cp w0 l w) (hs : l'.Sublist l) : CellsW n cp w0 l' w :=
  ⟨h.1, h.2.1.sub hs, h.2.2⟩

/-- A writer an open returned joins the writers of the walk. -/
theorem cons_open
    (h : CellsW n cp w0 l w) {q : U64} {wa : Wr Storage}
    (hc : Buf.CellsOut [] w w') (hnew : w.cells.length ≤ wa.blob.strong.id)
    (hff : Buf.FootFrom [] w w' (PagedInv.handles wa)) (ha : wa.blob.Alive w')
    (hbw : Buf.Bufs w' (PagedInv.handles wa))
    (ho : wa.blob.strong.id ∉ Buf.foot w' (PagedInv.handles wa)) :
    CellsW n cp w0 ((q, wa) :: l) w' :=
  have h' := h.of_cellsOut_nil hc
  ⟨h'.1, h.2.1.cons_open h.1 hc hnew hff ha hbw ho, h'.2.2⟩

/-- A step of the first writer that changed, of the cells of `w`, only cells its handles
reached keeps the cells of the walk: those cells are new since `w0`, the store's are not. -/
theorem step_head
    (h : CellsW n cp w0 ((q, y) :: l) w) {y' : Wr Storage}
    (hb0 : Buf.Bufs w0 ((storeContract n).handles cp.metadata))
    (hc : Buf.CellsOut (Buf.foot w (PagedInv.handles y)) w w')
    (hff : Buf.FootFrom (Buf.foot w (PagedInv.handles y)) w w' (PagedInv.handles y'))
    (hbl : y'.blob = y.blob) (hbw : Buf.Bufs w' (PagedInv.handles y')) :
    CellsW n cp w0 ((q, y') :: l) w' := by
  have hk : Buf.Keeps (Buf.foot w ((storeContract n).handles cp.metadata)) w w' :=
    ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt h.2.2.1 c hm) fun hy => by
      have h1 := (h.2.1.2 (q, y) List.mem_cons_self).2 c hy
      rw [h.2.2.2] at hm
      have h2 := Buf.foot_lt hb0 c hm
      omega⟩
  exact ⟨Nat.le_trans h.1 hc.1, h.2.1.step_head h.1 hc hff hbl hbw, (Buf.frame h.2.2.1 hk).1,
    (Buf.foot_keeps h.2.2.1 hk).trans h.2.2.2⟩

/-- The writers of the walk are outside the cells of the store's buffers. -/
theorem outside (h : CellsW n cp w0 l w)
    (hb0 : Buf.Bufs w0 ((storeContract n).handles cp.metadata)) :
    OutsideW (Buf.foot w ((storeContract n).handles cp.metadata)) l w :=
  h.2.1.outside fun c hc => by rw [h.2.2.2] at hc; exact Buf.foot_lt hb0 c hc

end CellsW

/-- The count cells of the writers of `l` and the cells their handles reach are no cells of
the buffers of the checkpoint store `cp` in `w`. The error exits of the walks drop the
checkpoint before the writers, and the release of its buffers must leave the writers able to
drop. -/
def CountsOut
    (n : Nat) (cp : Checkpoint Storage) (l : List (U64 × Wr Storage)) (w : World) :
    Prop :=
  OutsideW (Buf.foot w ((storeContract n).handles cp.metadata)) l w

namespace CountsOut

variable {cp : Checkpoint Storage} {l l' : List (U64 × Wr Storage)} {q : U64}
  {y : Wr Storage}

theorem sub
    (h : CountsOut n cp l w) (hs : l'.Sublist l) : CountsOut n cp l' w :=
  fun x hx => h x (hs.subset hx)

theorem perm
    (h : CountsOut n cp l w) (hp : l.Perm l') : CountsOut n cp l' w :=
  fun x hx => h x (hp.mem_iff.mpr hx)

/-- A step that changed, of the cells of `w`, only cells outside the store's buffers and
outside apart writers keeps the writers outside the store's buffers. -/
theorem of_cellsOut (h : CountsOut n cp l w)
    (hb : Buf.Bufs w ((storeContract n).handles cp.metadata)) (hap : WApart l w) {F : List Nat}
    (hc : Buf.CellsOut F w w') (hF : OutsideW F l w)
    (hFs : ∀ c ∈ F, c ∉ Buf.foot w ((storeContract n).handles cp.metadata)) :
    CountsOut n cp l w' := fun x hx => by
  have hv := hap.valid x hx
  rw [Buf.foot_keeps hb ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt hb c hm) fun hf => hFs c hf hm⟩,
    Buf.foot_keeps hv ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt hv c hm) ((hF x hx).2 c hm)⟩]
  exact h x hx

/-- The drop of the first of apart writers, which changed only its count cell and the cells of
its tip, keeps the others outside. -/
theorem drop_head
    (h : CountsOut n cp ((q, y) :: l) w)
    (hb : Buf.Bufs w ((storeContract n).handles cp.metadata)) (hap : WApart ((q, y) :: l) w)
    (hc : Buf.CellsOut (y.blob.strong.id :: Buf.foot w (PagedInv.handles y)) w w') :
    CountsOut n cp l w' :=
  (h.sub (List.sublist_cons_self _ _)).of_cellsOut hb (hap.sub (List.sublist_cons_self _ _)) hc
    hap.outside_drop fun c hm => by
      rcases List.mem_cons.mp hm with rfl | hm
      · exact (h _ List.mem_cons_self).1
      · exact (h _ List.mem_cons_self).2 c hm

/-- A writer an open returned joins: its count cell is new and its handles reach new cells
only. -/
theorem cons_open (h : CountsOut n cp l w)
    (hb : Buf.Bufs w ((storeContract n).handles cp.metadata)) (hap : WApart l w)
    (hc : Buf.CellsOut [] w w') {wa : Wr Storage} (hnew : w.cells.length ≤ wa.blob.strong.id)
    (hff : Buf.FootFrom [] w w' (PagedInv.handles wa)) :
    CountsOut n cp ((q, wa) :: l) w' := fun x hx => by
  rw [PagedInv.foot_of_cellsOut_nil hb hc]
  rcases List.mem_cons.mp hx with rfl | hx
  · show wa.blob.strong.id ∉ _ ∧ ∀ c ∈ Buf.foot w' (PagedInv.handles wa), c ∉ _
    refine ⟨fun hm => ?_, fun c hm hs => ?_⟩
    · have := Buf.foot_lt hb _ hm
      omega
    · have h1 := Buf.foot_lt hb c hs
      rcases hff c hm with h2 | h2
      · exact absurd h2 List.not_mem_nil
      · omega
  · rw [PagedInv.foot_of_cellsOut_nil (hap.valid x hx) hc]
    exact h x hx

/-- A step of the first of apart writers that changed, of the cells of `w`, only cells its
handles reached, and returned a writer on the same blob whose handles reach such cells or new
cells, keeps them outside. -/
theorem step_head
    (h : CountsOut n cp ((q, y) :: l) w)
    (hb : Buf.Bufs w ((storeContract n).handles cp.metadata)) (hap : WApart ((q, y) :: l) w)
    (hc : Buf.CellsOut (Buf.foot w (PagedInv.handles y)) w w') {y' : Wr Storage}
    (hff : Buf.FootFrom (Buf.foot w (PagedInv.handles y)) w w' (PagedInv.handles y'))
    (hbl : y'.blob = y.blob) : CountsOut n cp ((q, y') :: l) w' := fun x hx => by
  have hy := h (q, y) List.mem_cons_self
  rw [Buf.foot_keeps hb ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt hb c hm) fun hc' =>
    hy.2 c hc' hm⟩]
  rcases List.mem_cons.mp hx with rfl | hx
  · show y'.blob.strong.id ∉ _ ∧ ∀ c ∈ Buf.foot w' (PagedInv.handles y'), c ∉ _
    refine ⟨by rw [hbl]; exact hy.1, fun c hm hs => ?_⟩
    rcases hff c hm with h1 | h1
    · exact hy.2 c h1 hs
    · have := Buf.foot_lt hb c hs
      omega
  · have hv := hap.valid x (List.mem_cons_of_mem _ hx)
    rw [Buf.foot_keeps hv ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt hv c hm)
      ((hap.outside_tip x hx).2 c hm)⟩]
    exact h x (List.mem_cons_of_mem _ hx)

/-- The store's buffers stay valid across a step that changed only cells the drops of the
writers change. -/
theorem bufs_of_counts (h : CountsOut n cp l w)
    (hb : Buf.Bufs w ((storeContract n).handles cp.metadata)) {F : List Nat}
    (hc : Buf.CellsOut F w w') (hF : ∀ c ∈ F, c ∈ dropCells (l.map (·.2)) w) :
    Buf.Bufs w' ((storeContract n).handles cp.metadata) :=
  (Buf.frame hb ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt hb c hm) fun hf =>
    OutsideW.drops h c (hF c hf) hm⟩).1

/-- The buffers of a live store are valid. -/
theorem _root_.Commonware.Proofs.FixedJournal.R3R.live_bufs
    (hl : (storeContract n).Live cp.metadata w) :
    Buf.Bufs w ((storeContract n).handles cp.metadata) := by
  have h := hl.1.shows.bufs
  rw [List.append_nil] at h
  exact h

/-- The checkpoint premise of an error exit (`exit_m`): the store of a live checkpoint has
two copies whose buffers are valid, and none of the cells the drops of the writers change is a
cell of them. -/
theorem exit
    (h : CountsOut n cp l w) (hl : (storeContract n).Live cp.metadata w) :
    cp.metadata._0.state.blobs.size = 2 ∧ Buf.Bufs w (bufsOf cp.metadata._0) ∧
      ∀ c ∈ dropCells (l.map (·.2)) w, c ∉ Buf.foot w (bufsOf cp.metadata._0) :=
  ⟨hl.1.valid.two, by simpa using hl.1.shows.bufs, OutsideW.drops h⟩

/-- A step on the objects in `X` from a world at rest that changed, of the cells of `w`, only
cells of the first writer of `l`, its count cell or the cells of its tip, keeps the live
checkpoint store live: those cells are no cells of its buffers (`R3W.Kept.live`). -/
theorem live_head
    {b : U64} {wr : Wr Storage} {rest : List (U64 × Wr Storage)} {X : Nat → Prop}
    {H : Nat → Prop} {BP : String → Prop} {home : Config Unit} {w' : World}
    (h : CountsOut n cp ((b, wr) :: rest) w) (hk : R3W.Kept n H BP home X w w')
    (hr : RestH H BP home w) (hl : (storeContract n).Live cp.metadata w)
    (hh : ((storeContract n).abs cp.metadata).home = home)
    (hc : Buf.CellsOut (wr.blob.strong.id :: Buf.foot w (PagedInv.handles wr)) w w') :
    (storeContract n).Live cp.metadata w' :=
  hk.live hr hl hh hc fun c hc hm =>
    OutsideW.drops h c (List.mem_flatMap.mpr ⟨wr, List.mem_cons_self, hc⟩) hm

/-- `live_head` for a step that changed only cells of the tip of the first writer. -/
theorem live_tip
    {b : U64} {wr : Wr Storage} {rest : List (U64 × Wr Storage)} {X : Nat → Prop}
    {H : Nat → Prop} {BP : String → Prop} {home : Config Unit} {w' : World}
    (h : CountsOut n cp ((b, wr) :: rest) w) (hk : R3W.Kept n H BP home X w w')
    (hr : RestH H BP home w) (hl : (storeContract n).Live cp.metadata w)
    (hh : ((storeContract n).abs cp.metadata).home = home)
    (hc : Buf.CellsOut (Buf.foot w (PagedInv.handles wr)) w w') :
    (storeContract n).Live cp.metadata w' :=
  h.live_head hk hr hl hh (hc.mono fun _ h => List.mem_cons_of_mem _ h)

end CountsOut

/-- The writers of the walk have their count cells and the cells their handles reach outside
the store's buffers. -/
theorem CellsW.counts
    {cp : Checkpoint Storage} {w0 : World} {l : List (U64 × Wr Storage)}
    (h : CellsW n cp w0 l w) (hb0 : Buf.Bufs w0 ((storeContract n).handles cp.metadata)) :
    CountsOut n cp l w :=
  h.outside hb0

end Commonware.Proofs.FixedJournal.R3R
