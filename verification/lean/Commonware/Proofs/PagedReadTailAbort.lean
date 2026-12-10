import Commonware.Proofs.PagedReadTailWitness
import Commonware.Proofs.PagedReadLoneWitness

/-!
# Readers of the tail that die on a healthy run

`readTail_healthy` admits no crash: on a healthy run the generated `read_tail` returns. Where
the range starts before the last page it reads that page, then the pages before it with
`read_range`, then slices the last page. That slice cannot abort: the buffer of the last page
is the only handle of its allocation, and `read_range` changes no memory that existed before it
(`PagedReadRange.wp_read_range_cells`).

`exT2` is a blob of two pages, so that a range of its last 4 bytes starts in the first page:

```text
 exT2, page size 8     page 0: [1, ..., 8], a record of 8 bytes; page 1: [9, 10], a record of 2
 last 4 bytes          [7, 8, 9, 10]: read_range reads [6, 8) of page 0, then the last page
```

The generated reader returns there (`readTail_cross_runs`). Each wrong reader below stands in for
`Writer::read_tail`, every other operation generated, and dies on a healthy run. No instance of
`Spec` exists at its operations among the instances that accept the cache of the example
whatever the oracle answers:

```text
 wrong reader     what it does                                refused by          at
 tailAbort        dies at once                                readTail_healthy    exR, 2 bytes
 tailThenAbort    the generated reader, then dies             readTail_healthy    exR, 2 bytes
 tailEmptyAbort   dies on an empty range, else the generated  readTail_healthy    exR, 0 bytes
 tailWholeAbort   the generated reader, then dies when the    readTail_healthy    exR, 3 bytes
                  range is all the logical bytes
 tailCrossAbort   the generated reader, then dies when the    readTail_healthy    exT2, 4 bytes
                  range starts before the last page
```
-/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Interface (call)
open Commonware.Proofs.Paged
open Commonware.Proofs.PagedSession (validData)

/-! ## A blob of two pages -/

/-- Two physical pages of 8 logical bytes: `[1, ..., 8]` with a checksum record of its 8 bytes,
then `[9, 10]` and six zeros with a record of 2 bytes. Each page ends with an empty record. -/
def exT2 : Bytes :=
  #[1, 2, 3, 4, 5, 6, 7, 8] ++ slotBytes 8 (Std.crc32 #[1, 2, 3, 4, 5, 6, 7, 8]) ++
    slotBytes 0 0 ++ #[9, 10, 0, 0, 0, 0, 0, 0] ++ slotBytes 2 (Std.crc32 #[9, 10]) ++
    slotBytes 0 0

theorem exT2_size : exT2.size = 40 := by
  decide +kernel

/-- Recovery at the generated writer keeps the ten logical bytes of `exT2`. -/
theorem exT2_valid : validData 8 exT2 = #[1, 2, 3, 4, 5, 6, 7, 8, 9, 10] := by
  decide +kernel

theorem exT2_size64 : (40 : U64).toNat = exT2.size := by
  rw [exT2_size]; rfl

theorem exT2_room : exT2.size + (ps8.val.toNat + 12) + dataOffset ≤ fileMax := by
  rw [exT2_size]; unfold fileMax dataOffset; decide

/-- The generated reader on a healthy run at `exT2` returns the logical end 10 and
`[7, 8, 9, 10]` for its last 4 bytes, which start in the first page: `readTail_healthy` of
`realSpec` where `read_tail` calls `read_range` before it slices the last page. -/
theorem readTail_cross_runs (τ : Nat → Nat) :
    wph (call (realOps.readTail ⟨0⟩ 40 ps8 4 exOpts))
      { ok := fun r w' => ∃ n bs, r = .Ok (n, bs) ∧ n.toNat = 10 ∧
          Buf.Holds bs #[7, 8, 9, 10] w' } ((exWc exT2).withTape τ) := by
  have hn : (realSpec.load ps8.val.toNat exT2).size = 10 := by
    show (validData 8 exT2).size = 10
    rw [exT2_valid]; rfl
  have h := realSpec.readTail_healthy exName exT2 ⟨0⟩ 40 _ ps8 4 exOpts
    (exWc_fresh exT2 40 exT2_size64 τ) (by decide) (by decide) (by rw [hn]; decide)
    (by rw [hn, exT2_size]; decide) (by rw [exT2_size]; unfold fileMax dataOffset; decide)
  have hv : (realSpec.load ps8.val.toNat exT2).extract
      ((realSpec.load ps8.val.toNat exT2).size - (4 : Usize).val.toNat)
      (realSpec.load ps8.val.toNat exT2).size = #[7, 8, 9, 10] := by
    rw [hn]
    show (validData 8 exT2).extract (10 - 4) 10 = _
    rw [exT2_valid]; decide
  rw [hv, hn] at h
  exact h

/-- Under every instance whose recovery calls and size are the generated ones and that accepts
the cache of the example on `exT2` whatever the oracle answers, recovery keeps 10 bytes of
`exT2`: the generated recovery returns a writer on a healthy oracle (`recover_healthy` of
`realSpec`), and the size of that writer pins the length of the instance's view
(`size_spec`). -/
theorem load_size_exT2 {ops : Ops} (sp : Spec ops)
    (hrec : Spec.recoverRun ops ⟨0⟩ 40 0 (exCache ⟨0⟩) exBuf exOpts =
      Spec.recoverRun realOps ⟨0⟩ 40 0 (exCache ⟨0⟩) exBuf exOpts)
    (hps : ops.pageSize = realOps.pageSize) (hsz : ops.size = realOps.size)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exT2).withTape τ)) :
    (sp.load ps8.val.toNat exT2).size = 10 := by
  obtain ⟨τ, hH⟩ :=
    M.healthy_exists (Spec.recoverRun realOps ⟨0⟩ 40 0 (exCache ⟨0⟩) exBuf exOpts)
      (exWc exT2)
  have hf := exWc_fresh exT2 40 exT2_size64 τ
  have h1 := realSpec.recover_healthy (nm := exName) (c := exT2) (cap := 0) (p := ps8) exBuf
    exOpts hf (exWc_cache exT2 τ) ex_pageSize (by decide) exT2_room hH
  have h2 := (sp.recoverRun_spec (nm := exName) (c := exT2) (cap := 0) (p := ps8) exBuf exOpts
    hf (hc τ) (by rw [hps]; exact ex_pageSize) (by decide) exT2_room).1
  rw [hrec] at h2
  unfold wp at h1 h2
  cases hres : (Spec.recoverRun realOps ⟨0⟩ 40 0 (exCache ⟨0⟩) exBuf exOpts).result
      ((exWc exT2).withTape τ) with
  | ok r w1 =>
    rw [hres] at h1 h2
    simp only [Post.holds] at h1 h2
    obtain ⟨s, rfl, hR⟩ := h1
    have hS : sp.Unfailed (sp.recovered exName ps8.val.toNat exT2) s w1 := h2
    obtain ⟨v, hv, hvn⟩ := sp.size_spec _ s w1 (sp.unfailed_rep _ _ _ hS)
    obtain ⟨v', hv', hvn'⟩ := realSpec.size_spec _ s w1 (realSpec.unfailed_rep _ _ _ hR)
    rw [hsz] at hv
    have hvv : v = v' := pure_eq (hv.symm.trans hv')
    have e1 : (sp.recovered exName ps8.val.toNat exT2).bytes = sp.load ps8.val.toNat exT2 := rfl
    have e2 : (realSpec.recovered exName ps8.val.toNat exT2).bytes = validData 8 exT2 := rfl
    rw [e1] at hvn
    rw [e2, exT2_valid] at hvn'
    rw [← hvn, hvv, hvn']
    rfl
  | panic => rw [hres] at h1; exact h1.elim
  | ub => rw [hres] at h1; exact h1.elim
  | crash w' => rw [hres] at h1; exact h1.elim
  | div => rw [hres] at h1; exact h1.elim

/-! ## Wrong readers -/

/-- `Writer::read_tail` that dies at once. -/
def tailAbort (_b : Blob) (_size : U64) (_p : core.num.nonzero.NonZero U16) (_len : Usize)
    (_o : commonware_runtime.ReadOptions) : M (Future (RRes (U64 × IoBufs))) :=
  M.abort

/-- `Writer::read_tail` that dies on an empty range and otherwise runs the generated function. -/
noncomputable def tailEmptyAbort (b : Blob) (size : U64) (p : core.num.nonzero.NonZero U16)
    (len : Usize) (o : commonware_runtime.ReadOptions) : M (Future (RRes (U64 × IoBufs))) :=
  if len.val.toNat = 0 then M.abort else realOps.readTail b size p len o

/-- `Writer::read_tail` that runs the generated function and dies when its Ok answer meets `P`,
a test of the logical end, the length of the range, the length of the blob and the page size. -/
noncomputable def tailAbortWhen (P : Nat → Nat → Nat → Nat → Bool) (b : Blob) (size : U64)
    (p : core.num.nonzero.NonZero U16) (len : Usize) (o : commonware_runtime.ReadOptions) :
    M (Future (RRes (U64 × IoBufs))) := do
  let r ← call (realOps.readTail b size p len o)
  match r with
  | .Ok (n, _) =>
    if P n.toNat len.val.toNat size.toNat p.val.toNat then M.abort else pure (pure r)
  | .Err _ => pure (pure r)

/-- The generated reader, then death, whatever it answered Ok. -/
noncomputable def tailThenAbort := tailAbortWhen fun _ _ _ _ => true

/-- The generated reader, then death when the range is all the logical bytes. -/
noncomputable def tailWholeAbort := tailAbortWhen fun n l _ _ => n == l

/-- The generated reader, then death when the range starts before the last physical page: the
case where `read_tail` calls `read_range` before it slices the last page. -/
noncomputable def tailCrossAbort :=
  tailAbortWhen fun n l s ps => decide (n - l < (s / (ps + 12) - 1) * ps)

noncomputable def tailAbortOps : Ops := { realOps with readTail := tailAbort }
noncomputable def tailThenAbortOps : Ops := { realOps with readTail := tailThenAbort }
noncomputable def tailEmptyAbortOps : Ops := { realOps with readTail := tailEmptyAbort }
noncomputable def tailWholeAbortOps : Ops := { realOps with readTail := tailWholeAbort }
noncomputable def tailCrossAbortOps : Ops := { realOps with readTail := tailCrossAbort }

/-- The call of `tailAbortWhen P` is the call of the generated reader, then the test. -/
theorem call_tailAbortWhen (P : Nat → Nat → Nat → Nat → Bool) (b : Blob) (size : U64)
    (p : core.num.nonzero.NonZero U16) (len : Usize) (o : commonware_runtime.ReadOptions) :
    call (tailAbortWhen P b size p len o) =
      call (realOps.readTail b size p len o) >>= fun r =>
        (match r with
          | .Ok (n, _) =>
            if P n.toNat len.val.toNat size.toNat p.val.toNat then M.abort else pure (pure r)
          | .Err _ => pure (pure r)) >>= fun f => f := by
  simp only [tailAbortWhen, call, bind_assoc]

/-- A post with no crash refuses `tailAbortWhen P` at a healthy run where the generated reader
answers Ok with an answer that meets `P`: the reader dies there. -/
theorem abortWhen_refused {P : Nat → Nat → Nat → Nat → Bool} {size : U64} {len : Usize}
    {w : World} {Q : Post (RRes (U64 × IoBufs))} (hQ : ∀ w', ¬ Q.crash w')
    (hH : M.Healthy (call (tailAbortWhen P ⟨0⟩ size ps8 len exOpts)) w)
    (hgen : wph (call (realOps.readTail ⟨0⟩ size ps8 len exOpts))
      { ok := fun r _ => ∃ n bs, r = .Ok (n, bs) ∧
          P n.toNat len.val.toNat size.toNat ps8.val.toNat = true } w)
    (h : wp (call (tailAbortWhen P ⟨0⟩ size ps8 len exOpts)) Q w) : False := by
  rw [call_tailAbortWhen] at hH h
  rw [wp_bind] at h
  obtain ⟨r, w', ⟨n, bs, rfl, hP⟩, h'⟩ := wp_ok_both (hgen hH.left) h
  rw [Post.bind_ok] at h'
  simp only [hP, ite_true] at h'
  rw [wp_bind, wp_abort, Post.bind_crash] at h'
  exact hQ _ h'

/-! ### Refutations -/

/-- `tailAbort` dies on a healthy run of the last 2 bytes of `exR`, where `readTail_healthy`
admits no crash: no instance. -/
theorem tailAbort_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = tailAbortOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨τ, hH⟩ :=
    M.healthy_exists (call (tailAbortOps.readTail ⟨0⟩ 20 ps8 2 exOpts)) (exWc exR)
  obtain ⟨hf, hp, hl63, hl, hpg, hfile⟩ := readTail_premises sp rfl rfl rfl rfl hc τ
  have h := sp.readTail_healthy exName exR ⟨0⟩ 20 _ ps8 2 exOpts hf hp hl63 hl hpg hfile hH
  simp only [tailAbortOps, tailAbort, call] at h
  rw [wp_bind, wp_abort] at h
  exact h

/-- `tailEmptyAbort` dies on a healthy run of no byte of `exR`, where `readTail_healthy`
admits no crash: no instance. -/
theorem tailEmptyAbort_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = tailEmptyAbortOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨τ, hH⟩ :=
    M.healthy_exists (call (tailEmptyAbortOps.readTail ⟨0⟩ 20 ps8 0 exOpts)) (exWc exR)
  obtain ⟨hf, hp, -, -, hpg, hfile⟩ := readTail_premises sp rfl rfl rfl rfl hc τ
  have h := sp.readTail_healthy exName exR ⟨0⟩ 20 _ ps8 0 exOpts hf hp (by decide)
    (Nat.zero_le _) hpg hfile hH
  have he : tailEmptyAbortOps.readTail ⟨0⟩ 20 ps8 0 exOpts = M.abort := by
    simp only [tailEmptyAbortOps, tailEmptyAbort]
    rfl
  rw [he] at h
  simp only [call] at h
  rw [wp_bind, wp_abort] at h
  exact h

/-- `tailThenAbort` dies on a healthy run of the last 2 bytes of `exR` after the generated
reader answered Ok, where `readTail_healthy` admits no crash: no instance. -/
theorem tailThenAbort_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = tailThenAbortOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨τ, hH⟩ :=
    M.healthy_exists (call (tailThenAbortOps.readTail ⟨0⟩ 20 ps8 2 exOpts)) (exWc exR)
  obtain ⟨hf, hp, hl63, hl, hpg, hfile⟩ := readTail_premises sp rfl rfl rfl rfl hc τ
  have h := sp.readTail_healthy exName exR ⟨0⟩ 20 _ ps8 2 exOpts hf hp hl63 hl hpg hfile hH
  have he : tailThenAbortOps.readTail = tailAbortWhen fun _ _ _ _ => true := rfl
  rw [he] at hH h
  exact abortWhen_refused (fun _ h => h) hH
    (wph_mono (readTail_runs τ) (fun _ _ ⟨n, bs, hr, _⟩ => ⟨n, bs, hr, rfl⟩) id
      (fun _ h => h) id) h

/-- `tailWholeAbort` dies on a healthy run of all 3 logical bytes of `exR`, where
`readTail_healthy` admits no crash: no instance. -/
theorem tailWholeAbort_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = tailWholeAbortOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨τ, hH⟩ :=
    M.healthy_exists (call (tailWholeAbortOps.readTail ⟨0⟩ 20 ps8 3 exOpts)) (exWc exR)
  obtain ⟨hf, hp, -, -, hpg, hfile⟩ := readTail_premises sp rfl rfl rfl rfl hc τ
  have hload := load_exR sp rfl rfl rfl rfl hc
  have h := sp.readTail_healthy exName exR ⟨0⟩ 20 _ ps8 3 exOpts hf hp (by decide)
    (by rw [hload]; decide) hpg hfile hH
  have hn : (realSpec.load ps8.val.toNat exR).size = 3 := by
    show (validData 8 exR).size = 3
    rw [exR_valid]; rfl
  have hg := realSpec.readTail_healthy exName exR ⟨0⟩ 20 _ ps8 3 exOpts hf hp (by decide)
    (by rw [hn]; decide) (by rw [hn, exR_size]; decide) hfile
  have he : tailWholeAbortOps.readTail = tailAbortWhen fun n l _ _ => n == l := rfl
  rw [he] at hH h
  refine abortWhen_refused (fun _ h => h) hH (wph_mono hg ?_ id (fun _ h => h) id) h
  rintro r w' ⟨n, bs, hr, hnn, -⟩
  refine ⟨n, bs, hr, ?_⟩
  rw [hnn, hn]
  rfl

/-- `tailCrossAbort` dies on a healthy run of the last 4 bytes of `exT2`, which start in the
first page, where `readTail_healthy` admits no crash: no instance. -/
theorem tailCrossAbort_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = tailCrossAbortOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exT2).withTape τ)) : False := by
  subst hops
  obtain ⟨τ, hH⟩ :=
    M.healthy_exists (call (tailCrossAbortOps.readTail ⟨0⟩ 40 ps8 4 exOpts)) (exWc exT2)
  have hn := load_size_exT2 sp rfl rfl rfl hc
  have h := sp.readTail_healthy exName exT2 ⟨0⟩ 40 _ ps8 4 exOpts
    (exWc_fresh exT2 40 exT2_size64 τ) (by decide) (by decide) (by rw [hn]; decide)
    (by rw [hn, exT2_size]; decide) (by rw [exT2_size]; unfold fileMax dataOffset; decide) hH
  have he : tailCrossAbortOps.readTail =
      tailAbortWhen fun n l s ps => decide (n - l < (s / (ps + 12) - 1) * ps) := rfl
  rw [he] at hH h
  refine abortWhen_refused (fun _ h => h) hH
    (wph_mono (readTail_cross_runs τ) ?_ id (fun _ h => h) id) h
  rintro r w' ⟨n, bs, hr, hnn, -⟩
  refine ⟨n, bs, hr, ?_⟩
  rw [hnn]
  decide

end Commonware.Proofs.Interface.Paged.Real
