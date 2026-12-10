import Commonware.Proofs.MetadataRealMain
import Commonware.Proofs.MetadataRealFrame
import Commonware.Proofs.Glue.JournalEnv
import Commonware.Glue.Reach

/-!
# Laws of the repair path: what a step on other partitions keeps of a store

The repair of a fixed journal removes and opens blobs of the blob partitions and drops blob
handles. The checkpoint store lives in another partition. This file states what any such step
keeps, as facts about two worlds, for the extracted store at the model storage
(`Metadata.Real`).

```text
 w at rest (Rest w)         nothing pending, fresh tickets, disk with linksAgree
 a request outside the fence of P, issued and awaited in w

 world after              Framed P (objects of P in w) w.disk     wpd_frame (WorldFrameLaws)
   w.after req  (return)    Live s kept for a store s in P          live_of_cells
                            Rest kept                               Rest.after
   w.cutAt req  (crash)     the request is pending: not Live        cutAt_not_live
   both                     crash states show old copies of P       old_of_framed
```

`Live` of the extracted store asks for a world with nothing pending but the sync of the
store itself. So no store is live in the world of a crash inside an awaited request, and a
step relation that asks `Live` at a crash (the crash clause of `stepPost (StoreKept ..)`)
does not hold of any awaited request (`cutAt_not_live`).
-/

namespace Commonware.Proofs.FixedJournal.LawsW

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Journal

/-- The world is at rest: nothing is pending, tickets are fresh and the directory of the disk
is well formed (`linksAgree`, which holds on every reachable disk). -/
structure Rest (w : World) : Prop where
  idle : w.pending = []
  fresh : w.Fresh
  links : w.disk.linksAgree

/-- A world at rest is still at rest after one request was issued and awaited. -/
theorem Rest.after {w : World} (h : Rest w) (req : Request) : Rest (w.after req) :=
  ⟨h.idle, h.fresh.after req, Disk.linksAgree_complete h.links _ _ _ _ _⟩

/-! ## Entries of a partition in crash states -/

/-- The entries a reopen loads from partition `P` depend on the objects of `P` only. -/
theorem durableOf_sameOn {P : String} {d d' : Disk} (h : d.SameOn P d') :
    durableOf P d = durableOf P d' := by
  have h0 := h.find (n := ⟨P, nameOf 0⟩) rfl
  have h1 := h.find (n := ⟨P, nameOf 1⟩) rfl
  unfold durableOf copyBytes
  rw [h0, h1]

/-- The bytes of the two copies of the store in partition `P` depend on the objects of `P`
only. -/
theorem copiesView_sameOn {P : String} {d d' : Disk} (h : d.SameOn P d') :
    copiesView P d = copiesView P d' := by
  have h0 := h.find (n := ⟨P, nameOf 0⟩) rfl
  have h1 := h.find (n := ⟨P, nameOf 1⟩) rfl
  unfold copiesView copyBytes
  rw [h0, h1]

/-- Two worlds framed by one reference disk: every crash state of the second shows the
copies of the store in `P` that a crash state of the first shows. -/
theorem old_of_framed {P : String} {X : Nat → Prop} {d0 : Disk} {w w' : World}
    (h : Framed P X d0 w) (h' : Framed P X d0 w') : Old (copiesView P) w w' := by
  intro c' hc'
  obtain ⟨c, hc, hs⟩ := h.crashStates_sameOn h' hc'
  exact ⟨c, hc, (copiesView_sameOn hs).symm⟩

/-! ## A live handle and the objects of its partition -/

variable {P : String} {d d' : Disk}

/-- A name of `P` that only file `id` carries on `d` is carried only by `id` on a disk
with the same objects of `P`. -/
theorem alone_of_sameOn (hs : d.SameOn P d') {n : Bytes} {id : Nat}
    (ha : ∀ j g, j ≠ id → d.files[j]? = some g →
      g.name ≠ some ⟨P, n⟩ ∧ g.link ≠ .unsettled ⟨P, n⟩) :
    ∀ j g, j ≠ id → d'.files[j]? = some g →
      g.name ≠ some ⟨P, n⟩ ∧ g.link ≠ .unsettled ⟨P, n⟩ := by
  intro j g hj hg
  refine ⟨fun hn => ?_, fun hl => ?_⟩
  · exact (ha j g hj (hs.right j g hg (Or.inl ⟨_, hn, rfl⟩))).1 hn
  · exact (ha j g hj (hs.right j g hg (Or.inr ⟨_, hl, rfl⟩))).2 hl

theorem holdsCopy_of_sameOn (hs : d.SameOn P d') {i : Nat} {wr : Wrap} {b : Bytes} {f : File}
    (h : HoldsCopy d P i wr b f) : HoldsCopy d' P i wr b f :=
  ⟨hs.left _ _ h.file (Or.inl ⟨_, h.name, rfl⟩), h.name, h.link, h.tentative, h.held,
    alone_of_sameOn hs h.alone, h.bytes, h.pinned, h.last⟩

theorem startedCopy_of_sameOn (hs : d.SameOn P d') {i : Nat} {wr : Wrap} {b : Bytes} {f : File}
    (h : StartedCopy d P i wr b f) : StartedCopy d' P i wr b f :=
  ⟨hs.left _ _ h.file (Or.inl ⟨_, h.name, rfl⟩), h.name, h.link, h.tentative, h.held,
    alone_of_sameOn hs h.alone, h.bytes, h.log⟩

/-- A reply that is stored stays stored when a request is issued and awaited. -/
theorem reply?_after {w : World} {t : Nat} {x : Reply} (h : w.reply? t = some x)
    (req : Request) : (w.after req).reply? t = some x := by
  unfold World.reply? at h ⊢
  obtain ⟨y, hy, rfl⟩ := Option.map_eq_some_iff.mp h
  simp [World.after, List.find?_append, hy]

/--
A live handle of a store in partition `P` stays live from an idle world to an idle world
with the same objects of `P` that keeps the stored replies and the cells that the buffers of
its two copies read, and its copies show the same bytes. The buffer laws carry the buffers
(`Valid.frame`). A handle with a started sync in flight is not covered: its world is not idle.
-/
theorem live_of_keeps {s : Store} {w w' : World} (hl : Live s w) (hi : w.pending = [])
    (hk : Buf.Keeps (Buf.foot w (bufsOf s._0 ++ [])) w w')
    (hs : w.disk.SameOn s._0.partition w'.disk) (hi' : w'.pending = []) (hf' : w'.Fresh)
    (hrep : ∀ t x, w.reply? t = some x → w'.reply? t = some x) :
    Live s w' ∧ ∀ i, i < 2 → copiesOf w' s._0 i = copiesOf w s._0 i := by
  rcases hl with h | ⟨t, f, hb⟩ | ⟨t, f, e, hx⟩
  · obtain ⟨hv, hb, he⟩ := h.valid.frame h.shows hk
    refine ⟨.inl ⟨hv, hi', hf', h.quiet, fun i hi2 => ?_, hb⟩, he⟩
    obtain ⟨g, hg⟩ := h.copies i hi2
    exact ⟨g, by rw [he i hi2]; exact holdsCopy_of_sameOn hs hg⟩
  · have := hb.inflight
    simp [hi] at this
  · obtain ⟨g, hg⟩ := hx.started.other
    obtain ⟨hv, hb, he⟩ := hx.started.valid.frame hx.started.shows hk
    have hc : cur s._0 < 2 := hx.started.valid.cursor
    have ht : tgt s._0 < 2 := by unfold tgt; omega
    exact ⟨.inr (.inr ⟨t, f, e, ⟨hv, hf', hx.started.stored,
      by rw [he _ hc]; exact startedCopy_of_sameOn hs hx.started.mine,
      ⟨g, by rw [he _ ht]; exact holdsCopy_of_sameOn hs hg⟩, hb⟩, hi',
      hrep _ _ hx.reply, hx.typed⟩), he⟩

/--
A live handle of a store in partition `P` stays live from an idle world to an idle world
with the same cells and the same objects of `P` that keeps the stored replies
(`live_of_keeps`). An issued and awaited request and the close of a blob change no cell.
-/
theorem live_of_cells {s : Store} {w w' : World} (hl : Live s w) (hi : w.pending = [])
    (hc : w'.cells = w.cells) (hs : w.disk.SameOn s._0.partition w'.disk)
    (hi' : w'.pending = []) (hf' : w'.Fresh)
    (hrep : ∀ t x, w.reply? t = some x → w'.reply? t = some x) : Live s w' :=
  (live_of_keeps hl hi (Buf.keeps_of_cells hc) hs hi' hf' hrep).1

/-- A live handle has fresh tickets. -/
theorem fresh_of_live {s : Store} {w : World} (hl : Live s w) : w.Fresh := by
  rcases hl with h | ⟨t, f, hb⟩ | ⟨t, f, e, hx⟩
  · exact h.fresh
  · exact hb.started.fresh
  · exact hx.started.fresh

/--
No store handle is live in the world of a crash inside an awaited request that is not a sync:
the request is pending there. So `Live` cannot be asked of a crash world.
-/
theorem cutAt_not_live {s : Store} {w : World} (hi : w.pending = []) {req : Request}
    (hreq : ∀ id, req ≠ .sync id) : ¬ Live s (w.cutAt req) := by
  rintro (h | ⟨t, f, hb⟩ | ⟨t, f, e, hx⟩)
  · have := h.idle
    simp [hi] at this
  · have := hb.inflight
    simp only [World.cutAt_pending, hi, List.nil_append, List.cons.injEq, and_true] at this
    exact hreq _ (congrArg Pending.req this)
  · have := hx.idle
    simp [hi] at this

/-! ## One awaited request -/

/-- The postcondition that names the world: the request completed and the result satisfies
`okp`, or the process died at its wait. No panic and no divergence. -/
def exactPost {α : Type} (w : World) (req : Request) (okp : α → Prop) : Post α where
  ok a w' := w' = w.after req ∧ okp a
  crash w' := w' = w.cutAt req

/--
A family of facts about one computation on one world holds together. `h0` is one more fact
of the computation: it rules out undefined behaviour when the family is empty.
-/
theorem wp_all {α ι : Type} {m : M α} {Q₀ : Post α} {Q : ι → Post α} {w : World}
    (h0 : wp m Q₀ w) (h : ∀ i, wp m (Q i) w) :
    wp m { ok := fun a w' => ∀ i, (Q i).ok a w', panic := ∀ i, (Q i).panic,
           crash := fun w' => ∀ i, (Q i).crash w', div := ∀ i, (Q i).div } w := by
  unfold wp at h0 h ⊢
  cases hm : m.result w
  · intro i; have hi := h i; rw [hm] at hi; exact hi
  · intro i; have hi := h i; rw [hm] at hi; exact hi
  · rw [hm] at h0; exact h0
  · intro i; have hi := h i; rw [hm] at hi; exact hi
  · intro i; have hi := h i; rw [hm] at hi; exact hi

/-- The objects of `P` in the disk of `w` fence `P`, and a world at rest is framed by its
own disk. -/
theorem Rest.framed {w : World} (h : Rest w) (P : String) :
    Framed P (w.disk.partIdx P) w.disk w :=
  Framed.of_idle (Disk.fenced_partIdx h.links P) h.idle

end Commonware.Proofs.FixedJournal.LawsW
