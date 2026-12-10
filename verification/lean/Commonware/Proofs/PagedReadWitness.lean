import Commonware.Proofs.PagedWitnessShrink
import Commonware.Proofs.Interface.PagedReal

/-!
# The reader clauses at a real blob, and wrong readers they refuse

The clauses `readRange_spec`, `readRange_healthy` and `readPast_spec` of
`Interface/PagedSpec.lean` on the blob `exR`: one physical page of 8 logical bytes whose
checksum record covers `[1, 2, 3]`.

```text
 exR, page size 8     [1, 2, 3, 0, 0, 0, 0, 0] | a record of 3 bytes and their CRC-32C,
                                                 an empty record
 recovery keeps       [1, 2, 3] under every instance whose recovery, size and read_into are
                      the generated ones (load_exR)
 premises             [0, 3) inside load: readRange_spec, readRange_healthy
                      [1, 4) past load, no page past the pages of load: readPast_spec
```

Each wrong reader below stands in for `Writer::read_range`, every other operation generated.
No instance of `Spec` exists at those operations among the instances that accept the cache of
the example whatever the oracle answers:

```text
 wrong reader   what it returns                           refused by          at
 readErr        an error, always                          readRange_healthy   [0, 3)
 readEmpty      Ok with no bytes: a short read as full    readRange_spec      [0, 3)
 readZeros      Ok with len zero bytes: other bytes       readRange_spec      [0, 3)
 readSwallow    the generated read, an error turned into  readPast_spec       an end past
                Ok with no bytes: a read past the end                         u64::MAX
 readDiv        never returns                             readRange_spec      [0, 3)
```

On a healthy run `readSwallow` returns what the generated reader returns for a range inside
what recovery keeps, so `readRange_healthy` holds of it. Its refutation uses a range whose end
overflows a `u64`, where the generated reader returns `OffsetOverflow` before any I/O.
-/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf)
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Interface (call)
open Commonware.Proofs.Paged
open Commonware.Proofs.PagedSession (validData)

/-! ## The blob -/

/-- One physical page of 8 logical bytes: `[1, 2, 3]` and five zeros, a checksum record of 3
bytes with their CRC-32C, and an empty record. -/
def exR : Bytes :=
  #[1, 2, 3, 0, 0, 0, 0, 0] ++ slotBytes 3 (Std.crc32 #[1, 2, 3]) ++ slotBytes 0 0

theorem exR_size : exR.size = 20 := by
  decide +kernel

/-- Recovery at the generated writer keeps `[1, 2, 3]` of `exR`. -/
theorem exR_valid : validData 8 exR = #[1, 2, 3] := by
  decide +kernel

theorem exR_size64 : (20 : U64).toNat = exR.size := by
  rw [exR_size]; rfl

theorem exR_room : exR.size + (ps8.val.toNat + 12) + dataOffset ≤ fileMax := by
  rw [exR_size]; unfold fileMax dataOffset; decide

/-! ## Two facts of one run -/

/-- Two `wp` facts of one program, the first with no panic, crash or divergence: one return
meets both. -/
theorem wp_ok_both {α : Type} {m : M α} {P : α → World → Prop} {Q : Post α} {w : World}
    (h1 : wp m { ok := P } w) (h2 : wp m Q w) : ∃ a w', P a w' ∧ Q.ok a w' := by
  unfold wp at h1 h2
  cases h : m.result w <;> rw [h] at h1 h2 <;> first | exact ⟨_, _, h1, h2⟩ | exact h1.elim

/-- A list holds one content in a world: `Buf.Holds` runs one program. -/
theorem holds_unique {b : IoBufs} {x y : Array U8} {w : World} (hx : Buf.Holds b x w)
    (hy : Buf.Holds b y w) : x = y := by
  obtain ⟨_, _, h1, h2⟩ := wp_ok_both hx hy
  exact h1.symm.trans h2

theorem pure_eq {α : Type} {x y : α} (h : (pure x : M α) = pure y) : x = y := by
  have := congrArg (fun m => M.result m World.init) h
  simpa using this

/-! ## What recovery keeps of exR, under every instance -/

/-- Under every instance whose recovery calls, size and read_into are the generated ones and
that accepts the cache of the example on `exR` whatever the oracle answers, recovery keeps
`[1, 2, 3]`: the generated recovery returns a writer on a healthy oracle (`recover_healthy` of
`realSpec`), and its size and a read of its three bytes pin the bytes of the instance's view
(`size_spec`, `read_spec`). -/
theorem load_exR {ops : Ops} (sp : Spec ops)
    (hrec : Spec.recoverRun ops ⟨0⟩ 20 0 (exCache ⟨0⟩) exBuf exOpts =
      Spec.recoverRun realOps ⟨0⟩ 20 0 (exCache ⟨0⟩) exBuf exOpts)
    (hps : ops.pageSize = realOps.pageSize) (hsz : ops.size = realOps.size)
    (hrd : ops.readInto = realOps.readInto)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) :
    sp.load ps8.val.toNat exR = #[1, 2, 3] := by
  obtain ⟨τ, hH⟩ :=
    M.healthy_exists (Spec.recoverRun realOps ⟨0⟩ 20 0 (exCache ⟨0⟩) exBuf exOpts)
      (exWc exR)
  have hf := exWc_fresh exR 20 exR_size64 τ
  have h1 := realSpec.recover_healthy (nm := exName) (c := exR) (cap := 0) (p := ps8) exBuf
    exOpts hf (exWc_cache exR τ) ex_pageSize (by decide) exR_room hH
  have h2 := (sp.recoverRun_spec (nm := exName) (c := exR) (cap := 0) (p := ps8) exBuf exOpts
    hf (hc τ) (by rw [hps]; exact ex_pageSize) (by decide) exR_room).1
  rw [hrec] at h2
  unfold wp at h1 h2
  cases hres : (Spec.recoverRun realOps ⟨0⟩ 20 0 (exCache ⟨0⟩) exBuf exOpts).result
      ((exWc exR).withTape τ) with
  | ok r w1 =>
    rw [hres] at h1 h2
    simp only [Post.holds] at h1 h2
    obtain ⟨s, rfl, hR⟩ := h1
    have hS : sp.Unfailed (sp.recovered exName ps8.val.toNat exR) s w1 := h2
    -- the size of the writer: the length of what recovery keeps
    obtain ⟨v, hv, hvn⟩ := sp.size_spec _ s w1 (sp.unfailed_rep _ _ _ hS)
    obtain ⟨v', hv', hvn'⟩ := realSpec.size_spec _ s w1 (realSpec.unfailed_rep _ _ _ hR)
    rw [hsz] at hv
    have hvv : v = v' := pure_eq (hv.symm.trans hv')
    have hsize : (sp.load ps8.val.toNat exR).size = 3 := by
      have e1 : (sp.recovered exName ps8.val.toNat exR).bytes = sp.load ps8.val.toNat exR := rfl
      have e2 : (realSpec.recovered exName ps8.val.toNat exR).bytes = validData 8 exR := rfl
      rw [e1] at hvn
      rw [e2, exR_valid] at hvn'
      rw [← hvn, hvv, hvn']
      rfl
    -- a read of the three bytes: the bytes recovery keeps
    have hq1 := (realSpec.read_spec _ s w1 #[0, 0, 0] 0 (realSpec.unfailed_rep _ _ _ hR)
      (Or.inr ⟨by show (validData 8 exR).size / 8 * 8 ≤ 0; rw [exR_valid]; decide,
        by show 0 + 3 ≤ (validData 8 exR).size; rw [exR_valid]; decide⟩)).1
    have hq2 := (sp.read_spec _ s w1 #[0, 0, 0] 0 (sp.unfailed_rep _ _ _ hS)
      (Or.inr ⟨by show (sp.load ps8.val.toNat exR).size / ps8.val.toNat * ps8.val.toNat ≤ 0
                  rw [hsize]; decide,
        by show 0 + 3 ≤ (sp.load ps8.val.toNat exR).size; rw [hsize]; decide⟩)).1
    rw [hrd] at hq2
    obtain ⟨a, w2, ⟨ha1, -⟩, ⟨ha2, -⟩⟩ := wp_ok_both hq1 hq2
    have hx := (Prod.mk.inj (ha1.symm.trans ha2)).2
    have e3 : (realSpec.recovered exName ps8.val.toNat exR).bytes = validData 8 exR := rfl
    have e4 : (sp.recovered exName ps8.val.toNat exR).bytes = sp.load ps8.val.toNat exR := rfl
    rw [e3, e4, exR_valid] at hx
    have hx' : (sp.load ps8.val.toNat exR).extract 0 3 = #[1, 2, 3] :=
      hx.symm.trans (by decide)
    rw [← hsize, Array.extract_size] at hx'
    exact hx'
  | panic => rw [hres] at h1; exact h1.elim
  | ub => rw [hres] at h1; exact h1.elim
  | crash w' => rw [hres] at h1; exact h1.elim
  | div => rw [hres] at h1; exact h1.elim

/-! ## The premises of the reader clauses at exR -/

section premises

variable {ops : Ops} (sp : Spec ops)
  (hrec : Spec.recoverRun ops ⟨0⟩ 20 0 (exCache ⟨0⟩) exBuf exOpts =
    Spec.recoverRun realOps ⟨0⟩ 20 0 (exCache ⟨0⟩) exBuf exOpts)
  (hps : ops.pageSize = realOps.pageSize) (hsz : ops.size = realOps.size)
  (hrd : ops.readInto = realOps.readInto)
  (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ))

include hrec hps hsz hrd hc in
/-- The premises of `readRange_spec` and `readRange_healthy` hold together at `exR`, whatever
the oracle answers, under every instance as in `load_exR`: a fresh handle on `exR`, a page
size of 8, the range `[0, 3)` of 3 bytes inside what recovery keeps, a blob inside the file
limit. -/
theorem readRange_premises (τ : Nat → Nat) :
    Fresh exName exR ⟨0⟩ 20 ((exWc exR).withTape τ) ∧ 0 < ps8.val.toNat ∧
      0 < (3 : Usize).val.toNat ∧ (3 : Usize).val.toNat < 2 ^ 63 ∧
      (0 : U64).toNat + (3 : Usize).val.toNat ≤ (sp.load ps8.val.toNat exR).size ∧
      exR.size + dataOffset ≤ fileMax := by
  rw [load_exR sp hrec hps hsz hrd hc]
  exact ⟨exWc_fresh exR 20 exR_size64 τ, by decide, by decide, by decide, by decide,
    by rw [exR_size]; unfold fileMax dataOffset; decide⟩

include hrec hps hsz hrd hc in
/-- The premises of `readPast_spec` hold together at `exR`, whatever the oracle answers, under
every instance as in `load_exR`: the range `[1, 4)` ends past what recovery keeps, and the one
page of `exR` is the page that holds it. -/
theorem readPast_premises (τ : Nat → Nat) :
    Fresh exName exR ⟨0⟩ 20 ((exWc exR).withTape τ) ∧ 0 < ps8.val.toNat ∧
      0 < (3 : Usize).val.toNat ∧
      (sp.load ps8.val.toNat exR).size < (1 : U64).toNat + (3 : Usize).val.toNat ∧
      exR.size ≤ ((sp.load ps8.val.toNat exR).size + ps8.val.toNat - 1) / ps8.val.toNat *
        (ps8.val.toNat + 12) := by
  rw [load_exR sp hrec hps hsz hrd hc]
  exact ⟨exWc_fresh exR 20 exR_size64 τ, by decide, by decide, by decide,
    by rw [exR_size]; decide⟩

end premises

/-- The generated reader on a healthy run at `exR` returns `[1, 2, 3]` for the range `[0, 3)`:
`readRange_healthy` of `realSpec` at the premises above. -/
theorem readRange_runs (τ : Nat → Nat) :
    wph (call (realOps.readRange ⟨0⟩ ps8 0 3 exOpts))
      { ok := fun r w' => ∃ bs, r = .Ok bs ∧ Buf.Holds bs #[1, 2, 3] w' }
      ((exWc exR).withTape τ) := by
  obtain ⟨hf, hp, hl, hl63, hin, hfile⟩ :=
    readRange_premises realSpec rfl rfl rfl rfl (fun τ => exWc_cache exR τ) τ
  have h := realSpec.readRange_healthy exName exR ⟨0⟩ 20 _ ps8 0 3 exOpts hf hp hl hl63 hin
    hfile
  have hv : (realSpec.load ps8.val.toNat exR).extract (0 : U64).toNat
      ((0 : U64).toNat + (3 : Usize).val.toNat) = #[1, 2, 3] := by
    show (validData 8 exR).extract 0 3 = _
    rw [exR_valid]; decide
  rw [hv] at h
  exact h

/-! ## Wrong readers -/

/-- `Writer::read_range` that always returns an error. -/
def readErr (_b : Blob) (_p : core.num.nonzero.NonZero U16) (_off : U64) (_len : Usize)
    (_o : commonware_runtime.ReadOptions) : M (Future (RRes IoBufs)) :=
  pure (pure (.Err .BlobInsufficientLength))

/-- `Writer::read_range` that returns Ok with an empty list: a short read reported as full. -/
noncomputable def readEmpty (_b : Blob) (_p : core.num.nonzero.NonZero U16) (_off : U64)
    (_len : Usize) (_o : commonware_runtime.ReadOptions) : M (Future (RRes IoBufs)) := do
  let d ← core.default.Default.default (Self := IoBufs)
    (self := commonware_runtime.«commonware_runtime::iobuf::bufs::{impl#1}»)
  pure (pure (.Ok d))

/-- `Writer::read_range` that returns Ok with `len` zero bytes, read from no blob. -/
noncomputable def readZeros (_b : Blob) (_p : core.num.nonzero.NonZero U16) (_off : U64)
    (len : Usize) (_o : commonware_runtime.ReadOptions) : M (Future (RRes IoBufs)) := do
  let c ← IoBuf.copy_from_slice (Array.replicate len.val.toNat (0 : U8))
  let d ← core.convert.From.«from» (Self := IoBufs) c
  pure (pure (.Ok d))

/-- `Writer::read_range` that runs the generated function and turns its error into Ok with an
empty list: a read past the end reported as a read. -/
noncomputable def readSwallow (b : Blob) (p : core.num.nonzero.NonZero U16) (off : U64)
    (len : Usize) (o : commonware_runtime.ReadOptions) : M (Future (RRes IoBufs)) := do
  let r ← call (Writer_Append.read_range b p off len o)
  match r with
  | .Ok x => pure (pure (.Ok x))
  | .Err _ => do
    let d ← core.default.Default.default (Self := IoBufs)
      (self := commonware_runtime.«commonware_runtime::iobuf::bufs::{impl#1}»)
    pure (pure (.Ok d))

/-- `Writer::read_range` that never returns. -/
def readDiv (_b : Blob) (_p : core.num.nonzero.NonZero U16) (_off : U64) (_len : Usize)
    (_o : commonware_runtime.ReadOptions) : M (Future (RRes IoBufs)) :=
  M.div

noncomputable def readErrOps : Ops := { realOps with readRange := readErr }
noncomputable def readDivOps : Ops := { realOps with readRange := readDiv }
noncomputable def readEmptyOps : Ops := { realOps with readRange := readEmpty }
noncomputable def readZerosOps : Ops := { realOps with readRange := readZeros }
noncomputable def readSwallowOps : Ops := { realOps with readRange := readSwallow }

/-- The generated `read_range` of a range whose end overflows a `u64`: `OffsetOverflow` before
any I/O, the world unchanged. -/
theorem wp_read_range_overflow {β : Type} (b : Blob) (p : core.num.nonzero.NonZero U16)
    (off : U64) (len : Usize) (o : commonware_runtime.ReadOptions) {k : RRes IoBufs → M β}
    {Q : Post β} {w : World} (hov : 2 ^ 64 ≤ off.toNat + len.val.toNat)
    (h : wp (k (.Err .OffsetOverflow)) Q w) :
    wp (call (Writer_Append.read_range b p off len o) >>= k) Q w := by
  have hnfit : ¬ (off.toNat + len.val.toNat < 2 ^ 64) := by omega
  unfold call Writer_Append.read_range Writer_Append.read_range.closure_0
  simp only [pure_bind, bind_assoc, M.onDrops_pure_bind, core.num.U64.checked_add_eq,
    core.option.Option.ok_or_eq, core.ops.try_trait.Try.branch,
    Commonware.Proofs.PagedRead.widen_usize_u64, hnfit, ite_false,
    core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
  exact h

/-! ### Refutations -/

/-- `readErr` returns an error on a healthy run of `[0, 3)` at `exR`, where
`readRange_healthy` demands Ok: no instance. -/
theorem readErr_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = readErrOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨τ, hH⟩ :=
    M.healthy_exists (call (readErrOps.readRange ⟨0⟩ ps8 0 3 exOpts)) (exWc exR)
  obtain ⟨hf, hp, hl, hl63, hin, hfile⟩ := readRange_premises sp rfl rfl rfl rfl hc τ
  have h := sp.readRange_healthy exName exR ⟨0⟩ 20 _ ps8 0 3 exOpts hf hp hl hl63 hin hfile hH
  simp only [readErrOps, readErr, call, pure_bind, wp_pure] at h
  obtain ⟨_, h1, -⟩ := h
  cases h1

/-- `readEmpty` returns Ok with no bytes for `[0, 3)` at `exR`, where `readRange_spec` demands
the three bytes recovery keeps: no instance. -/
theorem readEmpty_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = readEmptyOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨hf, hp, hl, hl63, hin, -⟩ := readRange_premises sp rfl rfl rfl rfl hc (fun _ => 0)
  have hload := load_exR sp rfl rfl rfl rfl hc
  have h := sp.readRange_spec exName exR ⟨0⟩ 20 _ ps8 0 3 exOpts hf hp hl hl63 hin
  have hrun : wp (call (readEmptyOps.readRange ⟨0⟩ ps8 0 3 exOpts))
      { ok := fun r w' => ∃ d, r = .Ok d ∧ Buf.Holds d #[] w' }
      ((exWc exR).withTape fun _ => 0) := by
    simp only [readEmptyOps, readEmpty, call, bind_assoc, pure_bind]
    rw [wp_bind]
    refine wp_mono (Buf.bufs_default (Buf.bufs_nil _)) ?_ (fun h => h) (fun _ h => h)
      (fun h => h)
    intro d w1 hd
    rw [Post.bind_ok, wp_pure]
    exact ⟨d, rfl, Commonware.Proofs.Interface.Buf.holds_of hd.1 hd.2.1 (by decide)⟩
  obtain ⟨_, _, ⟨d, rfl, hd⟩, -, -, hall⟩ := wp_ok_both hrun h
  have h2 := hall d rfl
  rw [hload] at h2
  exact absurd (holds_unique hd h2) (by decide)

/-- `readZeros` returns Ok with three zero bytes for `[0, 3)` at `exR`, where `readRange_spec`
demands `[1, 2, 3]`: no instance. -/
theorem readZeros_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = readZerosOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨hf, hp, hl, hl63, hin, -⟩ := readRange_premises sp rfl rfl rfl rfl hc (fun _ => 0)
  have hload := load_exR sp rfl rfl rfl rfl hc
  have h := sp.readRange_spec exName exR ⟨0⟩ 20 _ ps8 0 3 exOpts hf hp hl hl63 hin
  have hrun : wp (call (readZerosOps.readRange ⟨0⟩ ps8 0 3 exOpts))
      { ok := fun r w' => ∃ d, r = .Ok d ∧ Buf.Holds d #[0, 0, 0] w' }
      ((exWc exR).withTape fun _ => 0) := by
    simp only [readZerosOps, readZeros, call, bind_assoc, pure_bind]
    rw [wp_bind]
    refine wp_mono (Commonware.Buf.copy_from_slice _ (Buf.bufs_nil _) (by decide)) ?_
      (fun h => h) (fun _ h => h) (fun h => h)
    intro c w1 ⟨hb1, hv1, _, _⟩
    rw [Post.bind_ok, wp_bind]
    refine wp_mono (Commonware.Buf.buf_into_bufs hb1) ?_ (fun h => h) (fun _ h => h)
      (fun h => h)
    intro d w2 ⟨hb2, hv2, _, _⟩
    rw [Post.bind_ok, wp_pure]
    refine ⟨d, rfl, Commonware.Proofs.Interface.Buf.holds_of hb2 ?_ (by decide)⟩
    rw [hv2, hv1]
    rfl
  obtain ⟨_, _, ⟨d, rfl, hd⟩, -, -, hall⟩ := wp_ok_both hrun h
  have h2 := hall d rfl
  rw [hload] at h2
  exact absurd (holds_unique hd h2) (by decide)

/-- `readSwallow` returns Ok for a range whose end overflows a `u64`, past what recovery keeps
of `exR`, where `readPast_spec` demands an error: no instance. -/
theorem readSwallow_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = readSwallowOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  have hload := load_exR sp rfl rfl rfl rfl hc
  have hf := exWc_fresh exR 20 exR_size64 (fun _ => 0)
  have h := sp.readPast_spec exName exR ⟨0⟩ 20 _ ps8 18446744073709551615 2 exOpts hf
    (by decide) (by decide) (by rw [hload]; decide) (by rw [hload, exR_size]; decide)
  have hrun : wp (call (readSwallowOps.readRange ⟨0⟩ ps8 18446744073709551615 2 exOpts))
      { ok := fun r _ => ∃ d, r = .Ok d } ((exWc exR).withTape fun _ => 0) := by
    simp only [readSwallowOps, readSwallow, call, bind_assoc]
    refine wp_read_range_overflow _ _ _ _ _ (by decide) ?_
    simp only [bind_assoc, pure_bind]
    rw [wp_bind]
    refine wp_mono (Buf.bufs_default (Buf.bufs_nil _)) ?_ (fun h => h) (fun _ h => h)
      (fun h => h)
    intro d w1 _
    rw [Post.bind_ok, wp_pure]
    exact ⟨d, rfl⟩
  obtain ⟨_, _, ⟨d, rfl⟩, -, -, e, he⟩ := wp_ok_both hrun h
  cases he

/-- `readDiv` never returns for `[0, 3)` at `exR`, where `readRange_spec` excludes
divergence: no instance. -/
theorem readDiv_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = readDivOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨hf, hp, hl, hl63, hin, -⟩ := readRange_premises sp rfl rfl rfl rfl hc (fun _ => 0)
  have h := sp.readRange_spec exName exR ⟨0⟩ 20 _ ps8 0 3 exOpts hf hp hl hl63 hin
  simp only [readDivOps, readDiv, call] at h
  rw [wp_bind, wp_div] at h
  exact h

end Commonware.Proofs.Interface.Paged.Real
