import Commonware.Proofs.PagedReadWitness

/-!
# Wrong readers that do not return the bytes on a healthy run

On a healthy run `readRange_healthy` admits no crash: a page read returns the only handle of its
allocation (`Glue.Laws.get_page_lone`), so the slice of it does not abort. The generated reader
then returns on every healthy run, which also refutes readers that run it with other bounds.

Each wrong reader below stands in for `Writer::read_range`, every other operation generated. No
instance of `Spec` exists at its operations among the instances that accept the cache of the
example whatever the oracle answers:

```text
 wrong reader     what it does                                refused by          at
 readAbort        dies at once                                readRange_healthy   [0, 3)
 readThenAbort    runs the generated reader, then dies        readRange_healthy   [0, 3)
 readShort        the generated reader, one byte less         readRange_healthy   [0, 3)
 readShift        the generated reader, one byte later        readRange_healthy   [0, 2)
 readLong         the generated reader, one byte more         readRange_healthy   [0, 3)
```
-/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Interface (call)
open Commonware.Proofs.Paged
open Commonware.Proofs.PagedSession (validData)

/-- A program has some outcome: no `wp` fact holds of a post that admits none. -/
theorem wp_none {α : Type} {m : M α} {w : World} (h : wp m { ok := fun _ _ => False } w) :
    False := by
  unfold wp at h
  cases hr : m.result w <;> rw [hr] at h <;> exact h

/-- Two facts of one healthy run. -/
theorem wph_ok_both {α : Type} {m : M α} {P : α → World → Prop} {Q : Post α} {w : World}
    (hH : M.Healthy m w) (h1 : wph m { ok := P } w) (h2 : wph m Q w) : ∃ a w', P a w' ∧ Q.ok a w' :=
  wp_ok_both (h1 hH) (h2 hH)

/-- `Writer::read_range` that dies at once. -/
def readAbort (_b : Blob) (_p : core.num.nonzero.NonZero U16) (_off : U64) (_len : Usize)
    (_o : commonware_runtime.ReadOptions) : M (Future (RRes IoBufs)) :=
  M.abort

/-- `Writer::read_range` that runs the generated function, then dies. -/
noncomputable def readThenAbort (b : Blob) (p : core.num.nonzero.NonZero U16) (off : U64)
    (len : Usize) (o : commonware_runtime.ReadOptions) : M (Future (RRes IoBufs)) := do
  let _ ← call (realOps.readRange b p off len o)
  M.abort

/-- `Writer::read_range` that reads one byte less. -/
noncomputable def readShort (b : Blob) (p : core.num.nonzero.NonZero U16) (off : U64) (len : Usize)
    (o : commonware_runtime.ReadOptions) : M (Future (RRes IoBufs)) :=
  realOps.readRange b p off ⟨len.val - 1⟩ o

/-- `Writer::read_range` that reads from one byte later. -/
noncomputable def readShift (b : Blob) (p : core.num.nonzero.NonZero U16) (off : U64) (len : Usize)
    (o : commonware_runtime.ReadOptions) : M (Future (RRes IoBufs)) :=
  realOps.readRange b p (off + 1) len o

/-- `Writer::read_range` that reads one byte more. -/
noncomputable def readLong (b : Blob) (p : core.num.nonzero.NonZero U16) (off : U64) (len : Usize)
    (o : commonware_runtime.ReadOptions) : M (Future (RRes IoBufs)) :=
  realOps.readRange b p off ⟨len.val + 1⟩ o

/-! The operations of a wrong reader agree with `realOps` everywhere but `read_range`. Stated
for every reader, so that checking them never compares two readers. -/

section withReader

variable (r : Blob → core.num.nonzero.NonZero U16 → U64 → Usize →
  commonware_runtime.ReadOptions → M (Future (RRes IoBufs)))

theorem recoverRun_with :
    Spec.recoverRun { realOps with readRange := r } ⟨0⟩ 20 0 (exCache ⟨0⟩) exBuf exOpts =
      Spec.recoverRun realOps ⟨0⟩ 20 0 (exCache ⟨0⟩) exBuf exOpts := rfl

theorem pageSize_with : ({ realOps with readRange := r } : Ops).pageSize = realOps.pageSize := rfl

theorem size_with : ({ realOps with readRange := r } : Ops).size = realOps.size := rfl

theorem readInto_with : ({ realOps with readRange := r } : Ops).readInto = realOps.readInto := rfl

end withReader

noncomputable def readAbortOps : Ops := { realOps with readRange := readAbort }
noncomputable def readThenAbortOps : Ops := { realOps with readRange := readThenAbort }
noncomputable def readShortOps : Ops := { realOps with readRange := readShort }
noncomputable def readShiftOps : Ops := { realOps with readRange := readShift }
noncomputable def readLongOps
    : Ops := { realOps with readRange := readLong }

/-- `readAbort` dies on a healthy run of `[0, 3)` at `exR`, where `readRange_healthy` admits no
crash: no instance. -/
theorem readAbort_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = readAbortOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨τ, hH⟩ :=
    M.healthy_exists (call (readAbortOps.readRange ⟨0⟩ ps8 0 3 exOpts)) (exWc exR)
  obtain ⟨hf, hp, hl, hl63, hin, hfile⟩ := readRange_premises sp rfl rfl rfl rfl hc τ
  have h := sp.readRange_healthy exName exR ⟨0⟩ 20 _ ps8 0 3 exOpts hf hp hl hl63 hin hfile hH
  simp only [readAbortOps, readAbort, call] at h
  rw [wp_bind, wp_abort] at h
  exact h

/-- `readThenAbort` dies on a healthy run of `[0, 3)` at `exR`, where `readRange_healthy`
admits no crash: no instance. -/
theorem readThenAbort_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = readThenAbortOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨τ, hH⟩ :=
    M.healthy_exists (call (readThenAbortOps.readRange ⟨0⟩ ps8 0 3 exOpts)) (exWc exR)
  obtain ⟨hf, hp, hl, hl63, hin, hfile⟩ := readRange_premises sp rfl rfl rfl rfl hc τ
  have h := sp.readRange_healthy exName exR ⟨0⟩ 20 _ ps8 0 3 exOpts hf hp hl hl63 hin hfile hH
  have he : call (readThenAbortOps.readRange ⟨0⟩ ps8 0 3 exOpts) =
      (call (realOps.readRange ⟨0⟩ ps8 0 3 exOpts) >>= fun _ =>
        (M.abort : M (Future (RRes IoBufs))) >>= fun f => f) := by
    simp only [readThenAbortOps, readThenAbort, call, bind_assoc]
  rw [he, wp_bind] at h
  refine wp_none (wp_mono h (fun _ _ h' => ?_) id (fun _ h' => h') id)
  rw [Post.bind_ok, wp_bind, wp_abort, Post.bind_crash] at h'
  exact h'

/-- The generated reader returns the bytes of `exR` on every healthy run of a range inside what
recovery keeps: `readRange_healthy` of `realSpec`. -/
theorem read_exR_healthy
    (τ : Nat → Nat) (off : U64) (len : Usize) (hlen : 0 < len.val.toNat)
    (hin : off.toNat + len.val.toNat ≤ 3) :
    wph (call (realOps.readRange ⟨0⟩ ps8 off len exOpts))
      { ok := fun r w' => ∃ bs, r = .Ok bs ∧
          Buf.Holds bs ((#[1, 2, 3] : Bytes).extract off.toNat (off.toNat + len.val.toNat)) w' }
      ((exWc exR).withTape τ) := by
  have h := realSpec.readRange_healthy exName exR ⟨0⟩ 20 _ ps8 off len exOpts
    (exWc_fresh exR 20 exR_size64 τ) (by decide) hlen (by omega)
    (by show off.toNat + len.val.toNat ≤ (validData 8 exR).size; rw [exR_valid]; exact hin)
    (by rw [exR_size]; unfold fileMax dataOffset; decide)
  have hv : realSpec.load ps8.val.toNat exR = #[1, 2, 3] := exR_valid
  rw [hv] at h
  exact h

/-- `readShort` returns `[1, 2]` on a healthy run of `[0, 3)` at `exR`, where
`readRange_healthy` demands `[1, 2, 3]`: no instance. -/
theorem readShort_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = readShortOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨τ, hH⟩ :=
    M.healthy_exists (call (readShortOps.readRange ⟨0⟩ ps8 0 3 exOpts)) (exWc exR)
  obtain ⟨hf, hp, hl, hl63, hin, hfile⟩ := readRange_premises sp (recoverRun_with _)
    (pageSize_with _) (size_with _) (readInto_with _) hc τ
  have hload := load_exR sp (recoverRun_with _) (pageSize_with _) (size_with _)
    (readInto_with _) hc
  have h := sp.readRange_healthy exName exR ⟨0⟩ 20 _ ps8 0 3 exOpts hf hp hl hl63 hin hfile
  rw [hload] at h
  have hg := read_exR_healthy τ 0 ⟨(3 : Usize).val - 1⟩ (by decide) (by decide)
  simp only [readShortOps, readShort] at hH h
  obtain ⟨_, w', ⟨bs, rfl, h1⟩, ⟨bs', he, h2⟩⟩ := wph_ok_both hH hg h
  cases he
  exact absurd (holds_unique h1 h2) (by decide)

/-- `readShift` returns `[2, 3]` on a healthy run of `[0, 2)` at `exR`, where
`readRange_healthy` demands `[1, 2]`: no instance. -/
theorem readShift_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = readShiftOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨τ, hH⟩ :=
    M.healthy_exists (call (readShiftOps.readRange ⟨0⟩ ps8 0 2 exOpts)) (exWc exR)
  obtain ⟨hf, hp, -, -, -, hfile⟩ := readRange_premises sp (recoverRun_with _)
    (pageSize_with _) (size_with _) (readInto_with _) hc τ
  have hload := load_exR sp (recoverRun_with _) (pageSize_with _) (size_with _)
    (readInto_with _) hc
  have h := sp.readRange_healthy exName exR ⟨0⟩ 20 _ ps8 0 2 exOpts hf hp (by decide)
    (by decide) (by rw [hload]; decide) hfile
  rw [hload] at h
  have hg := read_exR_healthy τ (0 + 1) 2 (by decide) (by decide)
  simp only [readShiftOps, readShift] at hH h
  obtain ⟨_, w', ⟨bs, rfl, h1⟩, ⟨bs', he, h2⟩⟩ := wph_ok_both hH hg h
  cases he
  exact absurd (holds_unique h1 h2) (by decide)

/-- `readLong` reads `[0, 4)` for `[0, 3)` at `exR`, past what recovery keeps: the generated reader
returns an error there (`readPast_spec` of `realSpec`), where `readRange_healthy` demands Ok on a
healthy run: no instance. -/
theorem readLong_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = readLongOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨τ, hH⟩ :=
    M.healthy_exists (call (readLongOps.readRange ⟨0⟩ ps8 0 3 exOpts)) (exWc exR)
  obtain ⟨hf, hp, hl, hl63, hin, hfile⟩ := readRange_premises sp (recoverRun_with _)
    (pageSize_with _) (size_with _) (readInto_with _) hc τ
  have h := sp.readRange_healthy exName exR ⟨0⟩ 20 _ ps8 0 3 exOpts hf hp hl hl63 hin hfile hH
  simp only [readLongOps, readLong] at h
  have hpast := realSpec.readPast_spec exName exR ⟨0⟩ 20 _ ps8 0 ⟨(3 : Usize).val + 1⟩ exOpts
    (exWc_fresh exR 20 exR_size64 τ) (by decide) (by decide)
    (by show (validData 8 exR).size < _; rw [exR_valid]; decide)
    (by show exR.size ≤ ((validData 8 exR).size + 8 - 1) / 8 * (8 + 12)
        rw [exR_valid, exR_size]; decide)
  obtain ⟨_, w', ⟨bs, rfl, -⟩, -, -, e, he⟩ := wp_ok_both h hpast
  cases he

end Commonware.Proofs.Interface.Paged.Real
