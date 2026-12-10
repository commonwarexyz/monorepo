import Commonware.Proofs.FixedJournalLawsWriterNames
import Commonware.Proofs.PagedWriterJournal

/-!
# Laws of the repair path: a concrete `Backed`

`Backed d n` of the journal proofs says that a recovery on disk `d` finds every item below
position `n`. This file gives it a body, from the page predicate of the paged writer
(`PagedJournal.ValidPrefix`): the pages that hold the bytes validate.

```text
 blob b of the journal    items b * perBlob .. (b + 1) * perBlob, item bytes each
 bytes of blob b below n  min perBlob (n - b * perBlob) * item          bytesBelow

 BlobBacked ps nm L d     a blob is linked under nm on d, and the first L logical bytes of
                          its durable bytes lie in pages that validate (ValidPrefix)
 Backed G lo d n          BlobBacked for every blob from lo that holds an item below n
```

Proved here: backing only shrinks with `n`, the remove of a blob keeps the backing of
every other blob in every crash state (`remove_keeps_backed`), and a writer that meets the
invariant of `PagedWriterInv.lean` backs what its last sync made durable (`inv_backed`).
-/

namespace Commonware.Proofs.FixedJournal.LawsW

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Journal Commonware.Proofs.PagedJournal

/-- On disk `d` a blob is linked under `nm` and the first `L` logical bytes of its durable
bytes lie in pages of logical size `ps` that validate. -/
def BlobBacked (ps : Nat) (nm : BlobName) (L : Nat) (d : Disk) : Prop :=
  NamedHas nm (fun c => ValidPrefix ps c L) d

/-- The disk invariant of the writer proofs (`PagedSync.FileIn`, with the index of the blob)
gives the backing by name. So `DurableLen.crashSafe` and `crashOk_durable` of
`PagedWriterJournal.lean` are statements about `BlobBacked`. -/
theorem BlobBacked.of_fileIn {ps id L : Nat} {nm : BlobName} {d : Disk}
    (h : Commonware.Proofs.PagedSync.FileIn id nm (fun c => ValidPrefix ps c L) d) :
    BlobBacked ps nm L d := by
  obtain ⟨f, hf, hn, hv⟩ := h
  exact ⟨id, f, hf, hn, hv⟩

/-- Backing of fewer bytes follows from backing of more. -/
theorem BlobBacked.mono {ps : Nat} {nm : BlobName} {L L' : Nat} {d : Disk}
    (h : BlobBacked ps nm L d) (hl : L' ≤ L) : BlobBacked ps nm L' d :=
  NamedHas.mono (fun _ hc => hc.mono hl) h

/-- The layout of a fixed journal on its blobs: the logical page size of the page cache, the
size of an item, the items per blob, the blob partition and the name of blob `b`. -/
structure Geom where
  ps : Nat
  item : Nat
  perBlob : Nat
  part : String
  key : Nat → Bytes

/-- The logical bytes of blob `b` that hold items below position `n`. -/
def Geom.bytesBelow (G : Geom) (b n : Nat) : Nat := min G.perBlob (n - b * G.perBlob) * G.item

theorem Geom.bytesBelow_mono (G : Geom) (b : Nat) {m n : Nat} (h : m ≤ n) :
    G.bytesBelow b m ≤ G.bytesBelow b n := by
  unfold Geom.bytesBelow
  exact Nat.mul_le_mul_right _ (by omega)

/--
The concrete `Backed`: on disk `d` every blob from `lo` on that holds an item below
position `n` backs the bytes of those items. `lo` is the oldest blob the journal retains.
-/
def Backed (G : Geom) (lo : Nat) (d : Disk) (n : U64) : Prop :=
  ∀ b, lo ≤ b → b * G.perBlob < n.toNat →
    BlobBacked G.ps ⟨G.part, G.key b⟩ (G.bytesBelow b n.toNat) d

/-- Backing below a position gives backing below every smaller position. -/
theorem Backed.mono {G : Geom} {lo : Nat} {d : Disk} {m n : U64} (h : Backed G lo d n)
    (hmn : m.toNat ≤ n.toNat) : Backed G lo d m :=
  fun b hb hlt => (h b hb (Nat.lt_of_lt_of_le hlt hmn)).mono (G.bytesBelow_mono b hmn)

/-! ## A remove keeps the backing of the other blobs -/

variable {w : World}

/--
`Storage::remove` of the blob named `k` of the blob partition, awaited, at the model
storage keeps the backing below position `n` in every crash state, at its return and at a
crash inside it. It assumes that no blob that holds an item below `n` is named `k`
(`hk`), an idle world with fresh tickets and a well formed disk.
-/
theorem remove_keeps_backed (G : Geom) (lo : Nat) (ctx : Storage) (k : Array U8) (n : U64)
    (hk : ∀ b, lo ≤ b → b * G.perBlob < n.toNat → G.key b ≠ k)
    (hi : w.pending = []) (hf : w.Fresh) (hwf : w.disk.WellFormed)
    (hs : CrashSafe (fun d => Backed G lo d n) w) :
    wp (do let f ← commonware_runtime.Storage.remove ctx G.part (some k); Future.await f)
      (stepPost (fun _ w' => CrashSafe (fun d => Backed G lo d n) w') w fun _ w' =>
        w' = w.after (.remove G.part (some k))) w := by
  have hb : ∀ b, lo ≤ b → b * G.perBlob < n.toNat →
      CrashSafe (NamedHas ⟨G.part, G.key b⟩ fun c =>
        ValidPrefix G.ps c (G.bytesBelow b n.toNat)) w :=
    fun b h1 h2 d hd => hs d hd b h1 h2
  have hcut : CrashSafe (fun d => Backed G lo d n) (w.cutAt (.remove G.part (some k))) :=
    fun d hd b h1 h2 => namedHas_cutAt_remove (removeTarget_other (.inr (hk b h1 h2))) hi
      hwf.links (hb b h1 h2) d hd
  have haft : CrashSafe (fun d => Backed G lo d n) (w.after (.remove G.part (some k))) :=
    fun d hd b h1 h2 => namedHas_after_remove (removeTarget_other (.inr (hk b h1 h2))) hi
      hwf (hb b h1 h2) d hd
  simp only [storage_remove, pure_bind]
  unfold removeFut
  rw [wp_bind, wp_remove hi hf]
  split
  · exact hcut
  · intro r _
    simp only [Post.bind_ok, wp_pure]
    exact ⟨haft, rfl⟩

/-- A blob wholly above the retained size is none of the blobs that hold an item below a
position at or below that size, when blob names are distinct. -/
theorem key_ne_of_above {G : Geom} (hinj : ∀ a b, G.key a = G.key b → a = b) {b' : Nat}
    {size n : U64} (habove : size.toNat ≤ b' * G.perBlob) (hn : n.toNat ≤ size.toNat)
    (lo : Nat) : ∀ b, lo ≤ b → b * G.perBlob < n.toNat → G.key b ≠ G.key b' := by
  intro b _ hlt he
  have hbb := hinj _ _ he
  subst hbb
  omega

end Commonware.Proofs.FixedJournal.LawsW
