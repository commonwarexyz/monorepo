import Commonware.Proofs.PagedReadWitness
import Commonware.Proofs.PagedReadTailReal

/-!
# The read_tail clauses at a real blob, and wrong readers they refuse

The clauses `readTail_spec`, `readTail_healthy`, `readTailPast_spec` and `readTailTorn_spec`
of `Interface/PagedSpec.lean` on the blob `exR` of `PagedReadWitness.lean`: one physical page
of 8 logical bytes whose checksum record covers `[1, 2, 3]`.

```text
 exR, page size 8     one page of 20 bytes, recovery keeps [1, 2, 3] under every instance
                      whose recovery, size and read_into are the generated ones (load_exR)
 premises             its last 2 bytes: readTail_spec, readTail_healthy
                      4 bytes, more than recovery keeps: readTailPast_spec
                      a length of 19 bytes, not whole pages: readTailTorn_spec
```

Each wrong reader below stands in for `Writer::read_tail`, every other operation generated.
No instance of `Spec` exists at those operations among the instances that accept the cache of
the example whatever the oracle answers:

```text
 wrong reader   what it returns                           refused by          at
 tailErr        an error, always                          readTail_healthy    exR, 2 bytes
 tailEmpty      Ok with a logical end of 0 and no bytes,  readTail_spec       exR, 2 bytes
                read from no blob                         readTailPast_spec   exR, 4 bytes
 tailPhys       Ok with the length it is given (the       readTail_spec       exR, 0 bytes
                blob's physical length) as the logical
                end and no bytes, read from no blob
 tailSwallow    the generated read, an error turned into  readTailTorn_spec   19 bytes
                Ok with no bytes
 tailDiv        never returns                             readTail_spec       exR, 2 bytes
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

/-! ## The premises of the read_tail clauses at exR -/

section premises

variable {ops : Ops} (sp : Spec ops)
  (hrec : Spec.recoverRun ops ⟨0⟩ 20 0 (exCache ⟨0⟩) exBuf exOpts =
    Spec.recoverRun realOps ⟨0⟩ 20 0 (exCache ⟨0⟩) exBuf exOpts)
  (hps : ops.pageSize = realOps.pageSize) (hsz : ops.size = realOps.size)
  (hrd : ops.readInto = realOps.readInto)
  (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ))

include hrec hps hsz hrd hc in
/-- The premises of `readTail_spec` and `readTail_healthy` hold together at `exR`, whatever
the oracle answers, under every instance as in `load_exR`: a fresh handle on `exR` with its
length, a page size of 8, its last 2 bytes, its one page the page of what recovery keeps, a
blob inside the file limit. -/
theorem readTail_premises (τ : Nat → Nat) :
    Fresh exName exR ⟨0⟩ 20 ((exWc exR).withTape τ) ∧ 0 < ps8.val.toNat ∧
      (2 : Usize).val.toNat < 2 ^ 63 ∧
      (2 : Usize).val.toNat ≤ (sp.load ps8.val.toNat exR).size ∧
      exR.size = ((sp.load ps8.val.toNat exR).size + ps8.val.toNat - 1) / ps8.val.toNat *
        (ps8.val.toNat + 12) ∧
      exR.size + dataOffset ≤ fileMax := by
  rw [load_exR sp hrec hps hsz hrd hc]
  exact ⟨exWc_fresh exR 20 exR_size64 τ, by decide, by decide, by decide,
    by rw [exR_size]; decide, by rw [exR_size]; unfold fileMax dataOffset; decide⟩

include hrec hps hsz hrd hc in
/-- The premises of `readTailPast_spec` hold together at `exR`, whatever the oracle answers,
under every instance as in `load_exR`: 4 bytes, more than the 3 recovery keeps. -/
theorem readTailPast_premises (τ : Nat → Nat) :
    Fresh exName exR ⟨0⟩ 20 ((exWc exR).withTape τ) ∧ 0 < ps8.val.toNat ∧
      (sp.load ps8.val.toNat exR).size < (4 : Usize).val.toNat ∧
      exR.size = ((sp.load ps8.val.toNat exR).size + ps8.val.toNat - 1) / ps8.val.toNat *
        (ps8.val.toNat + 12) := by
  rw [load_exR sp hrec hps hsz hrd hc]
  exact ⟨exWc_fresh exR 20 exR_size64 τ, by decide, by decide, by rw [exR_size]; decide⟩

end premises

/-- The premise of `readTailTorn_spec`: 19 bytes are not a whole number of pages of 8 logical
bytes. -/
theorem readTailTorn_premise : (19 : U64).toNat % (ps8.val.toNat + 12) ≠ 0 := by
  decide

/-- The generated reader on a healthy run at `exR` returns the logical end 3 and `[2, 3]` for
its last 2 bytes: `readTail_healthy` of `realSpec` at the premises above. -/
theorem readTail_runs (τ : Nat → Nat) :
    wph (call (realOps.readTail ⟨0⟩ 20 ps8 2 exOpts))
      { ok := fun r w' => ∃ n bs, r = .Ok (n, bs) ∧ n.toNat = 3 ∧ Buf.Holds bs #[2, 3] w' }
      ((exWc exR).withTape τ) := by
  obtain ⟨hf, hp, hl63, hl, hpg, hfile⟩ :=
    readTail_premises realSpec rfl rfl rfl rfl (fun τ => exWc_cache exR τ) τ
  have h := realSpec.readTail_healthy exName exR ⟨0⟩ 20 _ ps8 2 exOpts hf hp hl63 hl hpg hfile
  have hn : (realSpec.load ps8.val.toNat exR).size = 3 := by
    show (validData 8 exR).size = 3
    rw [exR_valid]; rfl
  have hv : (realSpec.load ps8.val.toNat exR).extract
      ((realSpec.load ps8.val.toNat exR).size - (2 : Usize).val.toNat)
      (realSpec.load ps8.val.toNat exR).size = #[2, 3] := by
    rw [hn]
    show (validData 8 exR).extract (3 - 2) 3 = _
    rw [exR_valid]; decide
  rw [hv, hn] at h
  exact h

/-! ## Wrong readers -/

/-- `Writer::read_tail` that always returns an error. -/
def tailErr (_b : Blob) (_size : U64) (_p : core.num.nonzero.NonZero U16) (_len : Usize)
    (_o : commonware_runtime.ReadOptions) : M (Future (RRes (U64 × IoBufs))) :=
  pure (pure (.Err .BlobInsufficientLength))

/-- `Writer::read_tail` that reads nothing and returns Ok with `f size` as the logical end and an
empty list. -/
noncomputable def tailOkWith (f : U64 → U64) (_b : Blob) (size : U64)
    (_p : core.num.nonzero.NonZero U16) (_len : Usize) (_o : commonware_runtime.ReadOptions) :
    M (Future (RRes (U64 × IoBufs))) := do
  let d ← core.default.Default.default (Self := IoBufs)
    (self := commonware_runtime.«commonware_runtime::iobuf::bufs::{impl#1}»)
  pure (pure (.Ok (f size, d)))

/-- `Writer::read_tail` that reads nothing and returns Ok with a logical end of 0 and an empty
list. -/
noncomputable def tailEmpty := tailOkWith fun _ => 0

/-- `Writer::read_tail` that reads nothing and returns Ok with the length it is given, the blob's
physical length, as the logical end and an empty list. -/
noncomputable def tailPhys := tailOkWith id

/-- `Writer::read_tail` that runs the generated function and turns its error into Ok with a
logical end of 0 and an empty list. -/
noncomputable def tailSwallow (b : Blob) (size : U64) (p : core.num.nonzero.NonZero U16)
    (len : Usize) (o : commonware_runtime.ReadOptions) : M (Future (RRes (U64 × IoBufs))) := do
  let r ← call (Writer_Append.read_tail b size p len o)
  match r with
  | .Ok x => pure (pure (.Ok x))
  | .Err _ => do
    let d ← core.default.Default.default (Self := IoBufs)
      (self := commonware_runtime.«commonware_runtime::iobuf::bufs::{impl#1}»)
    pure (pure (.Ok (0, d)))

/-- `Writer::read_tail` that never returns. -/
def tailDiv (_b : Blob) (_size : U64) (_p : core.num.nonzero.NonZero U16) (_len : Usize)
    (_o : commonware_runtime.ReadOptions) : M (Future (RRes (U64 × IoBufs))) :=
  M.div

noncomputable def tailErrOps : Ops := { realOps with readTail := tailErr }
noncomputable def tailEmptyOps : Ops := { realOps with readTail := tailEmpty }
noncomputable def tailPhysOps : Ops := { realOps with readTail := tailPhys }
noncomputable def tailSwallowOps : Ops := { realOps with readTail := tailSwallow }
noncomputable def tailDivOps : Ops := { realOps with readTail := tailDiv }

/-- A run of `tailOkWith f` returns Ok with the logical end `f size`. -/
theorem tailOkWith_ok (f : U64 → U64) (size : U64) (len : Usize) (w : World) :
    wp (call (tailOkWith f ⟨0⟩ size ps8 len exOpts))
      { ok := fun r _ => ∃ d, r = .Ok (f size, d) } w := by
  simp only [tailOkWith, call, bind_assoc, pure_bind]
  rw [wp_bind]
  refine wp_mono (Buf.bufs_default (Buf.bufs_nil _)) ?_ (fun h => h) (fun _ h => h) (fun h => h)
  intro d w1 _
  rw [Post.bind_ok, wp_pure]
  exact ⟨d, rfl⟩

/-! ### Refutations -/

/-- `tailErr` returns an error on a healthy run of the last 2 bytes of `exR`, where
`readTail_healthy` demands Ok: no instance. -/
theorem tailErr_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = tailErrOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨τ, hH⟩ :=
    M.healthy_exists (call (tailErrOps.readTail ⟨0⟩ 20 ps8 2 exOpts)) (exWc exR)
  obtain ⟨hf, hp, hl63, hl, hpg, hfile⟩ := readTail_premises sp rfl rfl rfl rfl hc τ
  have h := sp.readTail_healthy exName exR ⟨0⟩ 20 _ ps8 2 exOpts hf hp hl63 hl hpg hfile hH
  simp only [tailErrOps, tailErr, call, pure_bind, wp_pure] at h
  obtain ⟨_, _, h1, -⟩ := h
  cases h1

/-- `tailEmpty` returns Ok with a logical end of 0 for the last 2 bytes of `exR`, where
`readTail_spec` demands the 3 bytes recovery keeps: no instance. -/
theorem tailEmpty_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = tailEmptyOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨hf, hp, hl63, hl, hpg, -⟩ := readTail_premises sp rfl rfl rfl rfl hc (fun _ => 0)
  have hload := load_exR sp rfl rfl rfl rfl hc
  have h := sp.readTail_spec exName exR ⟨0⟩ 20 _ ps8 2 exOpts hf hp hl63 hl hpg
  obtain ⟨_, _, ⟨d, rfl⟩, -, -, hall⟩ := wp_ok_both (tailOkWith_ok (fun _ => 0) 20 2 _) h
  have h2 := (hall 0 d rfl).1
  rw [hload] at h2
  exact absurd h2 (by decide)

/-- `tailEmpty` returns Ok for 4 bytes of `exR`, more than recovery keeps, where
`readTailPast_spec` demands an error: no instance. -/
theorem tailEmpty_no_past
    {ops : Ops} (sp : Spec ops) (hops : ops = tailEmptyOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨hf, hp, hpast, hpg⟩ := readTailPast_premises sp rfl rfl rfl rfl hc (fun _ => 0)
  have h := sp.readTailPast_spec exName exR ⟨0⟩ 20 _ ps8 4 exOpts hf hp hpast hpg
  obtain ⟨_, _, ⟨d, rfl⟩, -, -, e, he⟩ := wp_ok_both (tailOkWith_ok (fun _ => 0) 20 4 _) h
  cases he

/-- `tailPhys` returns the physical length 20 of `exR` as the logical end of its last 0 bytes,
where `readTail_spec` demands the 3 bytes recovery keeps. The bytes it returns are right (none):
the logical end alone refuses it. No instance. -/
theorem tailPhys_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = tailPhysOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨hf, hp, -, -, hpg, -⟩ := readTail_premises sp rfl rfl rfl rfl hc (fun _ => 0)
  have hload := load_exR sp rfl rfl rfl rfl hc
  have h := sp.readTail_spec exName exR ⟨0⟩ 20 _ ps8 0 exOpts hf hp (by decide)
    (Nat.zero_le _) hpg
  obtain ⟨_, _, ⟨d, rfl⟩, -, -, hall⟩ := wp_ok_both (tailOkWith_ok id 20 0 _) h
  have h2 := (hall 20 d rfl).1
  rw [hload] at h2
  exact absurd h2 (by decide)

/-- `tailSwallow` returns Ok for a length of 19 bytes, where the generated reader returns an
error before any I/O and `readTailTorn_spec` demands one: no instance. -/
theorem tailSwallow_no_spec {ops : Ops} (sp : Spec ops) (hops : ops = tailSwallowOps) :
    False := by
  subst hops
  have h := sp.readTailTorn_spec ⟨0⟩ 19 (exWc exR) ps8 2 exOpts readTailTorn_premise
  have hrun : wp (call (tailSwallowOps.readTail ⟨0⟩ 19 ps8 2 exOpts))
      { ok := fun r _ => ∃ x, r = .Ok x } (exWc exR) := by
    simp only [tailSwallowOps, tailSwallow]
    rw [call_read_tail]
    simp only [call, bind_assoc]
    rw [wp_bind]
    refine wp_mono (PagedReadRange.wp_read_tail_torn _ _ _ _ _ _ readTailTorn_premise) ?_
      (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
    rintro r w1 ⟨rfl, e, rfl⟩
    rw [Post.bind_ok]
    simp only [bind_assoc]
    rw [wp_bind]
    refine wp_mono (Buf.bufs_default (Buf.bufs_nil _)) ?_ (fun h => h) (fun _ h => h)
      (fun h => h)
    intro d w2 _
    rw [Post.bind_ok]
    simp only [pure_bind, Future.await, wp_pure]
    exact ⟨_, rfl⟩
  obtain ⟨_, _, ⟨x, rfl⟩, -, -, e, he⟩ := wp_ok_both hrun h
  cases he

/-- `tailDiv` never returns for the last 2 bytes of `exR`, where `readTail_spec` excludes
divergence: no instance. -/
theorem tailDiv_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = tailDivOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨hf, hp, hl63, hl, hpg, -⟩ := readTail_premises sp rfl rfl rfl rfl hc (fun _ => 0)
  have h := sp.readTail_spec exName exR ⟨0⟩ 20 _ ps8 2 exOpts hf hp hl63 hl hpg
  simp only [tailDivOps, tailDiv, call] at h
  rw [wp_bind, wp_div] at h
  exact h

end Commonware.Proofs.Interface.Paged.Real
