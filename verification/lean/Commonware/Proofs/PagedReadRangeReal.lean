import Commonware.Proofs.PagedRealClauses
import Commonware.Proofs.PagedReadRangeHealthy
import Commonware.Proofs.BufHolds

/-!
# `Writer::read_range` meets its clauses at the generated code

The clauses `readRange_spec`, `readRange_healthy` and `readPast_spec` of
`Interface/PagedSpec.lean` at `load` = `validData`, the bytes the generated recovery keeps
(`realSpec`), from the walks of `PagedReadRange*.lean`. A blob as `Storage::open` returns it
shows its durable bytes, which hold their `validData` as a recoverable prefix, and no longer one.

These are lemmas of the instance: they name `validData` and the walks' predicates.
-/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Interface (call)
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.PagedSession (validData validLen)

/-- The visible bytes of the file of a blob as `Storage::open` returns it are its durable
bytes. -/
theorem fresh_visible {nm : BlobName} {c : Bytes} {b : Blob} {size : U64} {w : World}
    (hfr : Fresh nm c b size w) :
    ∃ f : File, w.disk.handle? b.id = some f ∧ f.visible = c ∧ f.visible.size < 2 ^ 64 := by
  obtain ⟨f, hh, -, -, -, -, hlog, hdur⟩ := hfr.file
  have hvis : f.visible = c := by
    show applyLog f.durable f.log = c
    rw [hlog, hdur]
    rfl
  refine ⟨f, hh, hvis, ?_⟩
  rw [hvis, ← hfr.size]
  exact size.toNat_lt

/-- `readRange_spec` at the generated `read_range` and `load` = `validData`. -/
theorem readRange_clause (nm : BlobName) (c : Bytes) (b : Blob) (size : U64) (w : World)
    (p : core.num.nonzero.NonZero U16) (off : U64) (len : Usize)
    (o : commonware_runtime.ReadOptions) (hfr : Fresh nm c b size w)
    (hps : 0 < p.val.toNat) (hlen : 0 < len.val.toNat) (hlen63 : len.val.toNat < 2 ^ 63)
    (hin : off.toNat + len.val.toNat ≤ (validData p.val.toNat c).size) :
    wp (call (realOps.readRange b p off len o))
      { ok := fun r w' => w'.disk = w.disk ∧ w'.pending = w.pending ∧ ∀ bs, r = .Ok bs →
          Buf.Holds bs ((validData p.val.toNat c).extract off.toNat
            (off.toNat + len.val.toNat)) w'
        crash := fun w' => w'.disk = w.disk ∧ ∀ d, crashStates w' d → crashStates w d } w := by
  obtain ⟨f, hh, hvis, hsz⟩ := fresh_visible hfr
  have hL := PagedSession.validData_held hps c
  rw [← hvis] at hL hin
  refine wp_mono (PagedReadRange.wp_read_range hfr.idle hfr.fresh hh p off len o
    (Buf.bufs_nil w) hps hL hlen hin hsz) ?_ (fun h => h) (fun _ h => h) (fun h => h)
  intro r w' h
  refine ⟨h.1, h.2.1.trans hfr.idle.symm, fun bs hr => ?_⟩
  subst hr
  obtain ⟨-, -, -, -, -, hb, hv⟩ := h
  rw [← hvis]
  exact Commonware.Proofs.Interface.Buf.holds_of hb hv (by simp only [Array.size_extract]; omega)

/-- `readRange_healthy` at the generated `read_range` and `load` = `validData`. -/
theorem readRange_healthy_clause (nm : BlobName) (c : Bytes) (b : Blob) (size : U64)
    (w : World) (p : core.num.nonzero.NonZero U16) (off : U64) (len : Usize)
    (o : commonware_runtime.ReadOptions) (hfr : Fresh nm c b size w)
    (hps : 0 < p.val.toNat) (hlen : 0 < len.val.toNat) (hlen63 : len.val.toNat < 2 ^ 63)
    (hin : off.toNat + len.val.toNat ≤ (validData p.val.toNat c).size)
    (hfile : c.size + dataOffset ≤ fileMax) :
    wph (call (realOps.readRange b p off len o))
      { ok := fun r w' => ∃ bs, r = .Ok bs ∧
          Buf.Holds bs ((validData p.val.toNat c).extract off.toNat
            (off.toNat + len.val.toNat)) w' } w := by
  obtain ⟨f, hh, hvis, -⟩ := fresh_visible hfr
  have hL := PagedSession.validData_held hps c
  rw [← hvis] at hL hin hfile
  refine wph_mono (PagedReadRange.wph_read_range hfr.idle hfr.fresh hh p off len o
    (Buf.bufs_nil w) hps hL hlen hin hfile) ?_ (fun h => h) (fun _ h => h) (fun h => h)
  rintro r w' ⟨out, rfl, hb, hv⟩
  refine ⟨out, rfl, ?_⟩
  rw [← hvis]
  exact Commonware.Proofs.Interface.Buf.holds_of hb hv (by simp only [Array.size_extract]; omega)

/-- `readPast_spec` at the generated `read_range` and `load` = `validData`: `validData` is the
longest recoverable prefix (`validLen_max`). -/
theorem readPast_clause (nm : BlobName) (c : Bytes) (b : Blob) (size : U64) (w : World)
    (p : core.num.nonzero.NonZero U16) (off : U64) (len : Usize)
    (o : commonware_runtime.ReadOptions) (hfr : Fresh nm c b size w)
    (hps : 0 < p.val.toNat) (hlen : 0 < len.val.toNat)
    (hpast : (validData p.val.toNat c).size < off.toNat + len.val.toNat)
    (hpages : c.size ≤ ((validData p.val.toNat c).size + p.val.toNat - 1) / p.val.toNat *
      (p.val.toNat + 12)) :
    wp (call (realOps.readRange b p off len o))
      { ok := fun r w' => w'.disk = w.disk ∧ w'.pending = w.pending ∧ ∃ e, r = .Err e
        crash := fun w' => w'.disk = w.disk ∧ ∀ d, crashStates w' d → crashStates w d } w := by
  obtain ⟨f, hh, hvis, hsz⟩ := fresh_visible hfr
  have hL := PagedSession.validData_held hps c
  have hmax : ∀ m, PagedJournal.ValidPrefix p.val.toNat c m →
      m ≤ (validData p.val.toNat c).size := fun m hm => by
    rw [PagedSession.validData_size hps]
    exact PagedSession.validLen_max hps hm
  rw [← hvis] at hL hmax hpast hpages
  refine wp_mono (PagedReadRange.wp_read_range_past hfr.idle hfr.fresh hh p off len o
    (Buf.bufs_nil w) hps hL hmax hpages hlen hpast hsz) ?_ (fun h => h) (fun _ h => h)
    (fun h => h)
  intro r w' h
  exact ⟨h.1, h.2.1.trans hfr.idle.symm, h.2.2.2.2.2.2⟩

end Commonware.Proofs.Interface.Paged.Real
