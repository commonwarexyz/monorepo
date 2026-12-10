import Commonware.Proofs.FixedJournalR3RebootClose
import Commonware.Proofs.CheckpointCommit

/-!
# What a commit of the checkpoint gives the parts of `Reboot`

The pieces of the commit theorems of FixedJournalR3RebootStore.lean.

```text
 JBackedAt, BlobsGive  the journal part from a predicate local to the blob partition
 StoreClosed           the store part after a call of the store, up to its exception
 rebootPost            Reboot after Ok, Reboot or the exception after Err and at a crash
 sync_frame_store      a commit keeps every crash invariant of another partition
 reboot_of_entries     old or new entries, the blobs and the store part give Reboot
```
-/

namespace Commonware.Proofs.FixedJournal.R3Reboot

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Metadata
open Commonware.Proofs.Checkpoint Commonware.Proofs.Metadata.Real
open Commonware.Proofs.FixedJournal.LawsW Commonware.Proofs.PagedJournal
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

/-- `JBacked` with the checkpoint entries fixed: a predicate of the blob partition only. -/
def JBackedAt (G : Geom) (e : CpEntries) (d : Disk) (p : U64) : Prop :=
  ∃ lo, Oldest G e lo d ∧ (0 < p.toNat → Present G lo d) ∧ BackedFrom G (startOf G e lo) d p

theorem jBacked_of_at {G : Geom} {part : String} {d : Disk} {p : U64} {e : CpEntries}
    (hd : Metadata.Real.durableOf part d = e) (h : JBackedAt G e d p) : JBacked G part d p := by
  unfold JBacked
  rw [hd]
  exact h

/-- A fact about the object linked under a name of partition `P` depends on `P` only. -/
theorem namedHas_local {P : String} {key : Bytes} (Q : Bytes → Prop) :
    Disk.LocalTo P (NamedHas ⟨P, key⟩ Q) := by
  rintro d d' hs ⟨id, g, hg, hn, hq⟩
  exact ⟨id, g, hs.left id g hg (Or.inl ⟨_, hn, rfl⟩), hn, hq⟩

theorem not_present_local (G : Geom) (b : Nat) :
    Disk.LocalTo G.part fun d => ¬Present G b d :=
  fun d d' hs h hp => h (namedHas_local _ d' d hs.symm hp)

theorem jBackedAt_local (G : Geom) (e : CpEntries) (p : U64) :
    Disk.LocalTo G.part fun d => JBackedAt G e d p := by
  rintro d d' hs ⟨lo, ho, hp, hb⟩
  exact ⟨lo, ⟨fun b hb' => not_present_local G b d d' hs (ho.below b hb'), ho.hint⟩,
    fun h0 => namedHas_local _ d d' hs (hp h0),
    fun b h1 h2 => namedHas_local _ d d' hs (hb b h1 h2)⟩

/-- The blobs of world `w` give the journal part on the crash states that show `e`: some
predicate local to the blob partition holds in every crash state and gives it. -/
def BlobsGive (G : Geom) (part : String) (e : CpEntries) (w : World) : Prop :=
  ∃ I : Disk → Prop, Disk.LocalTo G.part I ∧ CrashSafe I w ∧
    ∀ d, Metadata.Real.durableOf part d = e → I d → JournalD (JBacked G part) e d

/-- A watermark at most `p` with `p` backed in every crash state. -/
theorem blobsGive_witness {G : Geom} {part : String} {e : CpEntries} {w : World}
    (hc : ClearWm e) {p : U64} (hwm : Journal.WmLe e p)
    (hb : CrashSafe (fun d => JBackedAt G e d p) w) : BlobsGive G part e w :=
  ⟨_, jBackedAt_local G e p, hb, fun _ hd hi => journalD_of_witness hc hwm (jBacked_of_at hd hi)⟩

/-- A recorded clear needs nothing of the blobs. -/
theorem blobsGive_clear {G : Geom} {part : String} {e : CpEntries} {w : World}
    (hc : ClearWm e) {t : U64} (ht : clearOf e = some t) : BlobsGive G part e w :=
  ⟨fun _ => True, fun _ _ _ h => h, fun _ _ => trivial, fun _ _ _ => ⟨hc, Or.inr ⟨t, ht⟩⟩⟩

/-- The post of `StoreClosed`: after Ok every crash state meets `StoreD n part`, after an
error or at a crash every crash state meets it or `bad`. No panic and no divergence. -/
def storeClosedPost (n : Nat) (part : String) (bad : Disk → Prop) :
    Post (core.result.Result (Checkpoint Storage) JError) where
  ok r w' := match r with
    | .Ok _ => CrashSafe (StoreD n part) w'
    | .Err _ => CrashSafe (fun d => StoreD n part d ∨ bad d) w'
  crash w' := CrashSafe (fun d => StoreD n part d ∨ bad d) w'

/--
The store part of the reboot predicate is closed under the call `m` of the checkpoint store
from world `w`, up to its exception `bad`. After Ok every crash state meets `StoreD n part`.
After an error or at a crash every crash state meets it or `bad`. The call does not panic and
does not diverge. For a commit `bad` is the torn image of the commit that verifies, and
`storeClosed_commit` proves it. The room for `n` commits after a commit needs room for
`n + 1` before it.
-/
def StoreClosed (n : Nat) (part : String) (bad : Disk → Prop)
    (m : M (core.result.Result (Checkpoint Storage) JError)) (w : World) : Prop :=
  wp m (storeClosedPost n part bad) w

/-- What a commit leaves: `Reboot` in every crash state after Ok. After an error or at a
crash every crash state meets `Reboot` or the exception `bad` of the commit. No panic and no
divergence. -/
def rebootPost (n : Nat) (part : String) (G : Geom) (bad : Disk → Prop) :
    Post (core.result.Result (Checkpoint Storage) JError) where
  ok r w' := match r with
    | .Ok _ => CrashSafe (Reboot n part G) w'
    | .Err _ => CrashSafe (fun d => Reboot n part G d ∨ bad d) w'
  crash w' := CrashSafe (fun d => Reboot n part G d ∨ bad d) w'

/-- The durable entries of the store of a checkpoint whose home is `home`. -/
theorem durableOf_cp
    {n : Nat} {home : Config Unit} {cp : Checkpoint Storage}
    (hhome : ((storeContract n).abs cp.metadata).home = home) (d : Disk) :
    Checkpoint.durableOf (storeContract n) cp d = Metadata.Real.durableOf home.partition d := by
  unfold Checkpoint.durableOf
  rw [hhome]
  rfl

/-- The sync of a checkpoint keeps every predicate local to another partition. -/
theorem sync_frame_store
    (n : Nat) (cp' : Checkpoint Storage) {w : World}
    (hl : (storeContract n).Live cp'.metadata w)
    (hroom : 0 < ((storeContract n).abs cp'.metadata).headroom)
    (hfit : (storeContract n).Fits cp'.metadata) {q : String}
    (hq : q ≠ ((storeContract n).abs cp'.metadata).home.partition) {I : Disk → Prop}
    (hI : Disk.LocalTo q I) (hs : CrashSafe I w) :
    wp (Checkpoint.sync.closure_0 cp')
      { ok := fun _ w' => CrashSafe I w'
        panic := True
        crash := fun w' => CrashSafe I w'
        div := True } w := by
  rw [sync_closure_eq (storeContract n), wp_bind]
  refine wp_mono ((storeContract n).syncFrame cp'.metadata w q I hl hroom hfit hl.2 hq hI hs)
    ?_ id (fun _ h => h) id
  intro r w' h
  cases r <;> simp only [Post.bind_ok, wp_pure] <;> exact h

/-- The crash states after a commit: each shows `e` or `new`, both of which give the journal
part, or is the exception `bad`. -/
theorem reboot_of_entries {n : Nat} {part : String} {G : Geom} {w' : World}
    {e new : CpEntries} {I₁ I₂ : Disk → Prop} {bad : Disk → Prop}
    (hon : CrashSafe (fun d => (Metadata.Real.durableOf part d = e ∨
      Metadata.Real.durableOf part d = new) ∨ bad d) w')
    (hfr : CrashSafe (fun d => I₁ d ∧ I₂ d) w')
    (hsd : CrashSafe (fun d => StoreD n part d ∨ bad d) w')
    (hg₁ : ∀ d, Metadata.Real.durableOf part d = e → I₁ d → JournalD (JBacked G part) e d)
    (hg₂ : ∀ d, Metadata.Real.durableOf part d = new → I₂ d →
      JournalD (JBacked G part) new d) :
    CrashSafe (fun d => Reboot n part G d ∨ bad d) w' := by
  intro d hd
  rcases hsd d hd with hs | hb
  · rcases hon d hd with (h | h) | hb
    · refine .inl ⟨hs, ?_⟩
      rw [h]
      exact hg₁ d h (hfr d hd).1
    · refine .inl ⟨hs, ?_⟩
      rw [h]
      exact hg₂ d h (hfr d hd).2
    · exact .inr hb
  · exact .inr hb
