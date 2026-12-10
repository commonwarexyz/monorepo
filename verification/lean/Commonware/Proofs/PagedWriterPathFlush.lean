import Commonware.Core.Until
import Commonware.Proofs.PagedWriterInvPages

/-!
# The pieces of the flush of the paged writer

`Writer::size`, `has_flush_work` and the steps of `flush_internal` of
`runtime/src/utils/buffer/paged/writer.rs`, as extracted, for a tip buffer of less than one
page (`SmallTip`): the work test, the offset and page arithmetic, the empty list of chunks that
`drain_full_pages` returns, and the names of what the flush computes (`durOf`, `imgOf`,
`newOf`, `offOf`, `optOf`). `PagedWriterPathFlushLaws.lean` walks the generated flush with
them.

```text
 flush_internal(write_partial_page, sync), less than one page buffered
   no work           -> Ok(false), nothing touched, a pending sync is not awaited
   work              -> wait_for_pending
                        Clean now: durable_page_state := partial_page_state
                        one write_at of one page image at current_page * (page size + 12)
                        partial_page_state := the new checksum
                        sync: durable_page_state := the new checksum, after the write
```
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedInv

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedImage
open Commonware.Proofs.PagedTip (un uz)

section size

variable {Phase : Type} {w : World}

/-- The page size of the writer as a `usize`: what `page_size().widen()` returns. -/
def psU (s : Writer Blob Phase) : Usize := ⟨(WriterEnv.pageSizeOf s.cache_ref).val.toUInt64⟩

theorem un_psU (s : Writer Blob Phase) : un (psU s) = psOf s := by
  simp [psU, psOf, un]

theorem psU_ne_zero (s : Writer Blob Phase) (hps : 0 < psOf s) :
    (psU s == (0 : Usize)) = false := by
  rw [PagedTip.ubeq, un_psU, PagedTip.un_zero]
  exact decide_eq_false (by omega)

end size

section work

variable {Phase : Type} {w : World}

/-- What `has_flush_work` returns: a full page is buffered, or the partial page is asked
for and differs from the one last flushed. -/
def workB (s : Writer Blob Phase) (wpp : Bool) : Bool :=
  Usize.gt (uz (un s.buffer.len / psOf s)) 0 ||
    (wpp && dirtyB (uz (un s.buffer.len / psOf s)) (uz (un s.buffer.len % psOf s))
      s.partial_page_state)

/-- `has_flush_work` computes `workB` and never panics. Hypothesis: the page size is not
zero (the Rust type is `NonZeroU16`). -/
theorem has_flush_work_eq (s : Writer Blob Phase) (wpp : Bool) (hps : 0 < psOf s) :
    Writer.has_flush_work s wpp = pure (workB s wpp) := by
  have hne := psU_ne_zero s hps
  have hun := un_psU s
  have hdiv : Usize.div s.buffer.len (psU s) = pure (uz (un s.buffer.len / psOf s)) := by
    rw [PagedTip.udiv _ _ (by rw [hun]; omega), hun]
  have hrem : Usize.rem s.buffer.len (psU s) = pure (uz (un s.buffer.len % psOf s)) := by
    rw [PagedTip.urem _ _ (by rw [hun]; omega), hun]
  unfold Writer.has_flush_work workB
  simp only [WriterEnv.page_size, widen_usize_eq, pure_bind, PagedTip.len_eq]
  change (do
    massert (!(psU s == (0 : Usize)))
    let full_pages ← Usize.div s.buffer.len (psU s)
    _) = _
  simp only [hne, massert, Bool.not_false, ite_true, pure_bind, hdiv]
  cases hg : Usize.gt (uz (un s.buffer.len / psOf s)) 0
  · cases wpp
    · simp
    · simp only [Bool.false_eq_true, ite_false, ite_true, pure_bind, PathEnv.as_ref,
        partial_page_dirty_eq, Bool.false_or, Bool.true_and]
      change (do
        massert (!(psU s == (0 : Usize)))
        let t17 ← Usize.rem s.buffer.len (psU s)
        _) = _
      simp only [hne, massert, Bool.not_false, ite_true, pure_bind, hrem, partial_page_dirty_eq]
  · simp

end work

section small

variable {Phase : Type} {w : World}

/-- With less than one page buffered the tip holds `len` bytes below the page size. -/
theorem SmallTip.len_lt {s : Writer Blob Phase} (hs : Shape s w) (hsm : SmallTip s) :
    un s.buffer.len < psOf s :=
  hsm

/-- With less than one page buffered there is flush work exactly when the partial page is
asked for and differs from the one last flushed. -/
theorem workB_small {s : Writer Blob Phase} (hs : Shape s w) (hsm : SmallTip s) (wpp : Bool) :
    workB s wpp = (wpp && dirtyB 0 s.buffer.len s.partial_page_state) := by
  have hlt := hsm.len_lt hs
  unfold workB
  rw [Nat.div_eq_of_lt hlt, Nat.mod_eq_of_lt hlt, PagedTip.uz_un]
  rfl

/-- What a dirty partial page means in numbers: the tip is not empty and no flushed checksum
covers exactly its bytes. -/
theorem dirtyB_small {s : Writer Blob Phase} (hs : Shape s w)
    (hd : dirtyB 0 s.buffer.len s.partial_page_state = true) :
    (tipOf w s).size ≠ 0 ∧
      ∀ p, s.partial_page_state = some p → p.len.toNat ≠ (tipOf w s).size := by
  rw [hs.tip_size]
  simp only [dirtyB, Bool.and_eq_true, bne_iff_ne, ne_eq, Bool.or_eq_true] at hd
  obtain ⟨h1, h2⟩ := hd
  refine ⟨fun h0 => h1 (PagedTip.un_inj h0), fun p hp heq => ?_⟩
  rw [hp] at h2
  rcases h2 with h2 | h2
  · exact absurd h2 (by decide)
  · simp only [bne_iff_ne, ne_eq] at h2
    apply h2
    apply PagedTip.un_inj
    rw [← heq]
    exact Commonware.Proofs.Paged.toNat_cast_U16_Usize p.len

end small

section arith

/-- A checked `u64` product with a known result. -/
theorem u64_mul_nat (x y : U64) (h : x.toNat * y.toNat < 2 ^ 64) :
    U64.mul x y = pure (x.toNat * y.toNat).toUInt64 := by
  have hr : RInt.InRange U64 ((x.toNat * y.toNat : Nat) : Int) := by
    show (0 : Int) ≤ ((x.toNat * y.toNat : Nat) : Int) ∧
      ((x.toNat * y.toNat : Nat) : Int) ≤ 2 ^ 64 - 1
    omega
  show RInt.check (RInt.toInt x * RInt.toInt y) = _
  have hx : RInt.toInt x = (x.toNat : Int) := rfl
  have hy : RInt.toInt y = (y.toNat : Int) := rfl
  rw [hx, hy, ← Int.natCast_mul, RInt.check, ite_eq_left hr]
  congr 1
  apply RInt.toInt_inj.mp
  rw [RInt.toInt_ofInt_of_inRange hr]
  show _ = (((x.toNat * y.toNat).toUInt64).toNat : Int)
  simp only [Nat.toUInt64_eq, UInt64.toNat_ofNat', Nat.reducePow]
  omega

/-- A checked `u64` sum with a known result. -/
theorem u64_add_nat (x y : U64) (h : x.toNat + y.toNat < 2 ^ 64) :
    U64.add x y = pure (x.toNat + y.toNat).toUInt64 := by
  have hr : RInt.InRange U64 ((x.toNat + y.toNat : Nat) : Int) := by
    show (0 : Int) ≤ ((x.toNat + y.toNat : Nat) : Int) ∧
      ((x.toNat + y.toNat : Nat) : Int) ≤ 2 ^ 64 - 1
    omega
  show RInt.check (RInt.toInt x + RInt.toInt y) = _
  have hx : RInt.toInt x = (x.toNat : Int) := rfl
  have hy : RInt.toInt y = (y.toNat : Int) := rfl
  rw [hx, hy, ← Int.natCast_add, RInt.check, ite_eq_left hr]
  congr 1
  apply RInt.toInt_inj.mp
  rw [RInt.toInt_ofInt_of_inRange hr]
  show _ = (((x.toNat + y.toNat).toUInt64).toNat : Int)
  simp only [Nat.toUInt64_eq, UInt64.toNat_ofNat', Nat.reducePow]
  omega

end arith

section eqn

variable {Phase : Type} {w : World}

/-- The checksum a flush keeps: the flushed one when nothing is unsynced, else the durable
one. This is the refresh of `durable_page_state` after `wait_for_pending`. -/
def durOf (s : Writer Blob Phase) (st : SyncState) : Option ActiveChecksum :=
  if cleanB st then s.partial_page_state else s.durable_page_state

/-- The physical page a flush of the buffered bytes `t` submits. -/
def imgOf (s : Writer Blob Phase) (t : Bytes) (dur : Option ActiveChecksum) : Bytes :=
  pageImage (psOf s) t (oldP dur)

/-- The checksum of the flushed bytes `t`: `partial_page_state` after the flush. -/
def newOf (t : Bytes) (dur : Option ActiveChecksum) : ActiveChecksum :=
  activeOf (newLen t) (Std.crc32 t) dur

/-- The offset of the flush: `current_page` physical pages. -/
def offOf (s : Writer Blob Phase) : U64 := (cpOf s * (psOf s + 12)).toUInt64

/-- The write options of the flush: `SYNC | DONT_CACHE` or `DONT_CACHE`. -/
def optOf (sync : Bool) : commonware_runtime.WriteOptions := if sync then ⟨3⟩ else ⟨2⟩

theorem toNat_toUInt64_lt (n : Nat) (h : n < 2 ^ 64) : n.toUInt64.toNat = n := by
  simp only [Nat.toUInt64_eq, UInt64.toNat_ofNat', Nat.reducePow]
  omega

/-- The offset of the flush as a number. -/
theorem offOf_toNat (s : Writer Blob Phase) (h : cpOf s * (psOf s + 12) < 2 ^ 64) :
    (offOf s).toNat = cpOf s * (psOf s + 12) := toNat_toUInt64_lt _ h

theorem psOf_lt (s : Writer Blob Phase) : psOf s < 65536 :=
  (WriterEnv.pageSizeOf s.cache_ref).val.toNat_lt

/-- Inside the file limit the offset of the flush fits `u64`. -/
theorem Fits.off_lt {s : Writer Blob Phase} (h : Fits s) : cpOf s * (psOf s + 12) < 2 ^ 64 := by
  unfold Fits fileMax at h
  have h1 : cpOf s * (psOf s + 12) ≤
      (cpOf s + un s.buffer.len / psOf s + 1) * (psOf s + 12) :=
    Nat.mul_le_mul_right _ (Nat.le_trans (Nat.le_add_right _ _) (Nat.le_add_right _ _))
  omega

end eqn

section steps

variable {Phase : Type} {w : World}

theorem step_add (s : Writer Blob Phase) :
    Usize.add (psU s) (U64.toUsize 12) = pure (uz (psOf s + 12)) := by
  have h := psOf_lt s
  have h12 : un (U64.toUsize 12) = 12 := rfl
  rw [PagedTip.uadd _ _ (by rw [un_psU, h12]; omega), un_psU, h12]

theorem step_off (s : Writer Blob Phase) (hfit : Fits s) :
    U64.mul s.current_page (Usize.toU64 (uz (psOf s + 12))) = pure (offOf s) := by
  have h := psOf_lt s
  have hy : (Usize.toU64 (uz (psOf s + 12))).toNat = psOf s + 12 := by
    rw [PagedTip.toU64_toNat, PagedTip.un_uz _ (by omega)]
  rw [u64_mul_nat _ _ (by rw [hy]; exact hfit.off_lt), hy]
  rfl

theorem step_cp (s : Writer Blob Phase) :
    U64.add s.current_page (Usize.toU64 (0 : Usize)) = pure s.current_page := by
  have h0 : (Usize.toU64 (0 : Usize)).toNat = 0 := rfl
  have hlt := s.current_page.toNat_lt
  rw [u64_add_nat _ _ (by rw [h0]; omega), h0, Nat.add_zero]
  congr 1
  apply UInt64.toNat_inj.mp
  rw [toNat_toUInt64_lt _ hlt]

theorem step_assert (s : Writer Blob Phase) (hs : Shape s w) :
    U64.mul s.current_page (WriterEnv.pageSizeOf s.cache_ref).val.toUInt64 =
      pure s.buffer.offset := by
  have hy : ((WriterEnv.pageSizeOf s.cache_ref).val.toUInt64).toNat = psOf s := by
    simp [psOf]
  have hoff : cpOf s * psOf s = s.buffer.offset.toNat := hs.tip_off.symm
  have hlt := s.buffer.offset.toNat_lt
  have hcp : s.current_page.toNat = cpOf s := rfl
  rw [u64_mul_nat _ _ (by rw [hy, hcp, hoff]; exact hlt), hy, hcp, hoff]
  congr 1
  apply UInt64.toNat_inj.mp
  rw [toNat_toUInt64_lt _ hlt]

end steps

section drain

/-- The steps of `drain_full_pages` before its result, with less than one page buffered: the
default list of chunks, whose panics run the cleanups `lent` on the buffer, and the buffer as it
is. From the extracted definition. -/
private theorem drain_small_steps (b : tip.Buffer) (hps : un b.page_size ≠ 0)
    (hlt : un b.len < un b.page_size) (lent : List (tip.Buffer → M Unit)) :
    tip.Buffer.drain_full_pages b lent =
      (do
        let d ← M.unwinding (lent.map fun e => e b) (core.default.Default.default (Self := IoBufs))
        pure (d, b)) := by
  have hne : (b.page_size == (0 : Usize)) = false := by
    rw [PagedTip.ubeq, PagedTip.un_zero]
    exact decide_eq_false hps
  have hdiv : Usize.div b.len b.page_size = pure (0 : Usize) := by
    rw [PagedTip.udiv _ _ hps, Nat.div_eq_of_lt hlt]
    rfl
  have hmul : Usize.mul (0 : Usize) b.page_size = pure (0 : Usize) := by
    rw [PagedTip.umul _ _ (by rw [PagedTip.un_zero, Nat.zero_mul]; decide), PagedTip.un_zero,
      Nat.zero_mul]
    rfl
  unfold tip.Buffer.drain_full_pages
  simp only [hne, massert, Bool.not_false, ite_true, pure_bind, hdiv, hmul, beq_self_eq_true,
    M.unwinding_pure]

/--
`drain_small` with cleanups `lent` lent by the caller: they run at a panic of the default list
of chunks, on the buffer as it is.

Premises: those of `drain_small`, and `hl`: every cleanup of the lender, on the buffer, stays in
the footprint `A`. Outcomes: as `drain_small`.
-/
theorem drain_small_lent (b : tip.Buffer) (hps : un b.page_size ≠ 0)
    (hlt : un b.len < un b.page_size) {A B : Eff → Prop} (hA : ∀ e, Buf.BufEff e → A e)
    {lent : List (tip.Buffer → M Unit)} (hl : ∀ c ∈ lent.map (fun e => e b), c.Within A) :
    (tip.Buffer.drain_full_pages b lent).Until A B
      (fun x => x.2 = b ∧ IoBufs.len x.1 = pure (0 : Usize)) := by
  rw [drain_small_steps b hps hlt lent]
  exact (M.until_unwinding hl (Buf.bufs_default_len hA)).bind fun _ hd => M.until_pure _ ⟨rfl, hd⟩

/-- `drain_full_pages` with less than one page buffered and cleanups `lent` of the caller is the
drain without them up to its panics: they run only where the default list of chunks panics. -/
theorem drain_small_unwLe (b : tip.Buffer) (hps : un b.page_size ≠ 0)
    (hlt : un b.len < un b.page_size) (lent : List (tip.Buffer → M Unit)) :
    M.UnwLe (tip.Buffer.drain_full_pages b) (tip.Buffer.drain_full_pages b lent) := by
  rw [drain_small_steps b hps hlt [], drain_small_steps b hps hlt lent, List.map_nil,
    M.unwinding_nil]
  exact M.UnwLe.bind (M.UnwLe.unwinding _ _) fun _ => .refl _

/--
`drain_full_pages` with less than one page buffered returns the buffer as it is and a list of
chunks whose length reads as zero, with no effect. The flush branches on that length into
`IoBufs::iter` and `Writer::append_full_pages`, which are not generated, so the footprint of
the flush needs the length as an equation of the code: `Buf.bufs_default_len` gives it.

Premises: the page size of the buffer is not zero, less than one page is buffered, and the
footprint `A` holds every cell operation and draw.
Outcomes: on every path the effects lie in `A` and every return has the claim above. The fact
does not speak of panic or divergence: the steps divide by a page size that is not zero,
multiply zero, and call `Default for IoBufs`, which returns (`Buf.bufs_default`).
-/
theorem drain_small (b : tip.Buffer) (hps : un b.page_size ≠ 0)
    (hlt : un b.len < un b.page_size) {A B : Eff → Prop} (hA : ∀ e, Buf.BufEff e → A e) :
    (tip.Buffer.drain_full_pages b).Until A B
      (fun x => x.2 = b ∧ IoBufs.len x.1 = pure (0 : Usize)) :=
  drain_small_lent b hps hlt hA (by simp)

end drain

/-! ## The preconditions on the tip in plain terms -/

section pre

variable {Phase : Type} {w : World}

/-- An empty tip buffer is a small tip: the state every flush of the partial page and every
`sync` leaves when the logical length is a whole number of pages. -/
theorem smallTip_of_empty {s : Writer Blob Phase} (hs : Shape s w)
    (h : (tipOf w s).size = 0) : SmallTip s := by
  rw [SmallTip, ← hs.tip_size, h]
  exact hs.ps_pos

/-- With a small tip, `Fits` asks for room for one more physical page. -/
theorem fits_of_small {s : Writer Blob Phase} (hsm : SmallTip s)
    (h : (cpOf s + 1) * (psOf s + 12) + dataOffset ≤ fileMax) : Fits s := by
  unfold Fits
  rw [Nat.div_eq_of_lt hsm]
  exact h

end pre

end Commonware.Proofs.PagedInv
