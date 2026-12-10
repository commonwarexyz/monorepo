import Commonware.Proofs.PagedReadRangeReal
import Commonware.Proofs.PagedReadTail

/-!
# `Writer::read_tail` meets its clauses at the generated code

The clauses `readTail_spec`, `readTail_healthy`, `readTailPast_spec` and `readTailTorn_spec` of
`Interface/PagedSpec.lean` at `load` = `validData`, the bytes the generated recovery keeps
(`realSpec`), from the walks of `PagedReadTail.lean`. A blob as `Storage::open` returns it
shows its durable bytes, which hold their `validData` as a recoverable prefix, and no longer one.

These are lemmas of the instance: they name `validData` and the walks' predicates.
-/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Interface (call)
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.PagedSession (validData)
open Commonware.Proofs.PagedReadRange (read_tail_walks tailPost tailHealthy pastPost)

/-- The call of the generated `read_tail` is its body. -/
theorem call_read_tail (b : Blob) (size : U64) (p : core.num.nonzero.NonZero U16) (len : Usize)
    (o : commonware_runtime.ReadOptions) :
    call (Writer_Append.read_tail b size p len o) =
      Writer_Append.read_tail.closure_0 b size p len o := by
  simp only [call, Writer_Append.read_tail, pure_bind]

/-- The walks of `read_tail` on a blob as `Storage::open` returns it, whose pages are those
of `validData`. -/
theorem fresh_walks {nm : BlobName} {c : Bytes} {b : Blob} {size : U64} {w : World}
    (hfr : Fresh nm c b size w) (p : core.num.nonzero.NonZero U16) (len : Usize)
    (o : commonware_runtime.ReadOptions) (hps : 0 < p.val.toNat)
    (hpages : c.size = ((validData p.val.toNat c).size + p.val.toNat - 1) / p.val.toNat *
      (p.val.toNat + 12)) :
    (len.val.toNat ≤ (validData p.val.toNat c).size →
      wp (call (Writer_Append.read_tail b size p len o))
        (tailPost w [] (validData p.val.toNat c) len) w) ∧
    (len.val.toNat ≤ (validData p.val.toNat c).size → c.size + dataOffset ≤ fileMax →
      wph (call (Writer_Append.read_tail b size p len o))
        (tailHealthy [] (validData p.val.toNat c) len) w) ∧
    ((validData p.val.toNat c).size < len.val.toNat →
      wp (call (Writer_Append.read_tail b size p len o)) (pastPost w) w) := by
  obtain ⟨f, hh, hvis, -⟩ := fresh_visible hfr
  have hL := PagedSession.validData_held hps c
  have hmax : ∀ m, PagedJournal.ValidPrefix p.val.toNat c m →
      m ≤ (validData p.val.toNat c).size := fun m hm => by
    rw [PagedSession.validData_size hps]
    exact PagedSession.validLen_max hps hm
  have hszv : size.toNat = f.visible.size := by rw [hvis]; exact hfr.size
  rw [← hvis] at hL hmax hpages
  rw [call_read_tail, ← hvis]
  exact read_tail_walks hfr.idle hfr.fresh hh size p len o (Buf.bufs_nil w) hps hL hmax hszv
    hpages

/-- `readTail_spec` at the generated `read_tail` and `load` = `validData`. -/
theorem readTail_clause (nm : BlobName) (c : Bytes) (b : Blob) (size : U64) (w : World)
    (p : core.num.nonzero.NonZero U16) (len : Usize) (o : commonware_runtime.ReadOptions)
    (hfr : Fresh nm c b size w) (hps : 0 < p.val.toNat) (hlen63 : len.val.toNat < 2 ^ 63)
    (hlen : len.val.toNat ≤ (validData p.val.toNat c).size)
    (hpages : c.size = ((validData p.val.toNat c).size + p.val.toNat - 1) / p.val.toNat *
      (p.val.toNat + 12)) :
    wp (call (Writer_Append.read_tail b size p len o))
      { ok := fun r w' => w'.disk = w.disk ∧ w'.pending = w.pending ∧ ∀ n bs, r = .Ok (n, bs) →
          n.toNat = (validData p.val.toNat c).size ∧
          Buf.Holds bs ((validData p.val.toNat c).extract
            ((validData p.val.toNat c).size - len.val.toNat) (validData p.val.toNat c).size) w'
        crash := fun w' => w'.disk = w.disk ∧ ∀ d, crashStates w' d → crashStates w d } w := by
  refine wp_mono ((fresh_walks hfr p len o hps hpages).1 hlen) ?_ (fun h => h) (fun _ h => h)
    (fun h => h)
  rintro r w' ⟨hd, hp, -, -, -, hr⟩
  refine ⟨hd, hp.trans hfr.idle.symm, fun n bs hrr => ?_⟩
  subst hrr
  obtain ⟨hn, hb, hv⟩ := hr
  exact ⟨hn, Commonware.Proofs.Interface.Buf.holds_of hb hv
    (by simp only [Array.size_extract]; omega)⟩

/-- `readTail_healthy` at the generated `read_tail` and `load` = `validData`. -/
theorem readTail_healthy_clause (nm : BlobName) (c : Bytes) (b : Blob) (size : U64) (w : World)
    (p : core.num.nonzero.NonZero U16) (len : Usize) (o : commonware_runtime.ReadOptions)
    (hfr : Fresh nm c b size w) (hps : 0 < p.val.toNat) (hlen63 : len.val.toNat < 2 ^ 63)
    (hlen : len.val.toNat ≤ (validData p.val.toNat c).size)
    (hpages : c.size = ((validData p.val.toNat c).size + p.val.toNat - 1) / p.val.toNat *
      (p.val.toNat + 12))
    (hfile : c.size + dataOffset ≤ fileMax) :
    wph (call (Writer_Append.read_tail b size p len o))
      { ok := fun r w' => ∃ n bs, r = .Ok (n, bs) ∧ n.toNat = (validData p.val.toNat c).size ∧
          Buf.Holds bs ((validData p.val.toNat c).extract
            ((validData p.val.toNat c).size - len.val.toNat) (validData p.val.toNat c).size) w' }
      w := by
  refine wph_mono ((fresh_walks hfr p len o hps hpages).2.1 hlen hfile) ?_ (fun h => h)
    (fun _ h => h) (fun h => h)
  rintro r w' ⟨n, out, rfl, hn, hb, hv⟩
  exact ⟨n, out, rfl, hn, Commonware.Proofs.Interface.Buf.holds_of hb hv
    (by simp only [Array.size_extract]; omega)⟩

/-- `readTailPast_spec` at the generated `read_tail` and `load` = `validData`. -/
theorem readTailPast_clause (nm : BlobName) (c : Bytes) (b : Blob) (size : U64) (w : World)
    (p : core.num.nonzero.NonZero U16) (len : Usize) (o : commonware_runtime.ReadOptions)
    (hfr : Fresh nm c b size w) (hps : 0 < p.val.toNat)
    (hpast : (validData p.val.toNat c).size < len.val.toNat)
    (hpages : c.size = ((validData p.val.toNat c).size + p.val.toNat - 1) / p.val.toNat *
      (p.val.toNat + 12)) :
    wp (call (Writer_Append.read_tail b size p len o))
      { ok := fun r w' => w'.disk = w.disk ∧ w'.pending = w.pending ∧ ∃ e, r = .Err e
        crash := fun w' => w'.disk = w.disk ∧ ∀ d, crashStates w' d → crashStates w d } w :=
  wp_mono ((fresh_walks hfr p len o hps hpages).2.2 hpast)
    (fun _ _ h => ⟨h.1, h.2.1.trans hfr.idle.symm, h.2.2⟩) (fun h => h) (fun _ h => h)
    (fun h => h)

/-- `readTailTorn_spec` at the generated `read_tail`. -/
theorem readTailTorn_clause (b : Blob) (size : U64) (w : World)
    (p : core.num.nonzero.NonZero U16) (len : Usize) (o : commonware_runtime.ReadOptions)
    (htorn : size.toNat % (p.val.toNat + 12) ≠ 0) :
    wp (call (Writer_Append.read_tail b size p len o))
      { ok := fun r w' => w'.disk = w.disk ∧ w'.pending = w.pending ∧ ∃ e, r = .Err e } w := by
  rw [call_read_tail]
  refine wp_mono (PagedReadRange.wp_read_tail_torn b size p len o w htorn) ?_ (fun h => h)
    (fun _ h => h) (fun h => h)
  rintro r w' ⟨rfl, e, he⟩
  exact ⟨rfl, rfl, e, he⟩

end Commonware.Proofs.Interface.Paged.Real
