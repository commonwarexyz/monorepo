import Commonware.Proofs.PagedWriterInvPages
import Commonware.Proofs.PagedWriterSyncLaws

/-!
# `Recovery::sync_shrunk_page`: the three slot writes the Rust issues

`sync_shrunk_page` in `runtime/src/utils/buffer/paged/writer.rs` rewrites the record of a
durable page to a shorter length. This file rewrites the extracted function as an equation
and proves its crash safety on the model blob.

```text
 crc_start = page * (page_size + 12) + page_size      OffsetOverflow when it does not fit
 o = the slot the old checksum does not use, s = its slot

 write_at(crc_start + offset(o), slot_bytes(0, new_crc),   SYNC | DONT_CACHE)   stage
 write_at(crc_start + offset(o), slot_len_bytes(new_len),  SYNC | DONT_CACHE)   publish
 write_at(crc_start + offset(s), slot_bytes(0, 0),         SYNC | DONT_CACHE)   retire
 Ok(ActiveChecksum::new(o, new_len, new_crc))
```

Each write goes through `SyncState::write_at` (`writeAt` of `PagedWriterSync.lean`), so a
pending sync is awaited first and a `Dirty` state gets a full barrier.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedShrink

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedOpen (OpenEnv)

/-- A `Vec<u8>` drops without effect. -/
theorem vec_drop (v : alloc.vec.Vec U8 alloc.alloc.Global) : core.mem.drop_glue v = pure () :=
  Commonware.Std.dropSlice_pure (fun _ => rfl) v.toList

/-! ## The function as an equation -/

/-- The offset of the record of page `page`: `page * (ps + 12) + ps`. `none` when a step
overflows a `u64`, as the checked arithmetic of the Rust. -/
def crcStart (page ps : U64) : Option U64 :=
  if ps.toNat + 12 < 2 ^ 64 ∧ page.toNat * (ps.toNat + 12) + ps.toNat < 2 ^ 64 then
    some (page * (ps + 12) + ps)
  else none

/-- The offset of slot `sl` of the record at `cs`. `none` when it overflows a `u64`. -/
def slotOff (cs : U64) (sl : Slot) : Option U64 :=
  if cs.toNat + 6 * slotIndex sl < 2 ^ 64 then some (cs + (6 * slotIndex sl).toUInt64) else none

section eqn

variable {B : Type} [commonware_runtime.Blob B]

/--
What `sync_shrunk_page` does (writer.rs:254-321). The offsets are checked, then three
`SyncState::write_at` calls with `SYNC | DONT_CACHE` run in order, each awaited, stopping at
the first error. The offset of the old slot is checked after the second write, as in the Rust.
The future owns nothing: a drop of it before its first poll runs nothing. A drop during a
write runs the cleanups `lent` of the lender on the writer with the state as it is there.
-/
def shrunkPage (s : Writer B Recovering) (page ps : U64) (newLen : U16) (newCrc : U32)
    (old : ActiveChecksum) (lent : List (Writer B Recovering → M Unit) := []) :
    M (core.result.Result ActiveChecksum RErr × Writer B Recovering) :=
  M.onDrops [] <| match crcStart page ps with
  | none => pure (.Err .OffsetOverflow, s)
  | some cs =>
    match slotOff cs (otherSlot old.slot) with
    | none => pure (.Err .OffsetOverflow, s)
    | some offO => do
      let x1 ← writeAt s.sync_state s.blob offO
        (slotBytes 0 newCrc : alloc.vec.Vec U8 alloc.alloc.Global) ⟨3⟩
        (lent.map fun e st => e { s with sync_state := st })
      match x1.1 with
      | .Err e => pure (.Err e, { s with sync_state := x1.2 })
      | .Ok _ => do
        let x2 ← writeAt x1.2 s.blob offO
          ((slotBytes newLen newCrc).extract 0 2 : alloc.vec.Vec U8 alloc.alloc.Global) ⟨3⟩
          (lent.map fun e st => e { s with sync_state := st })
        match x2.1 with
        | .Err e => pure (.Err e, { s with sync_state := x2.2 })
        | .Ok _ =>
          match slotOff cs old.slot with
          | none => pure (.Err .OffsetOverflow, { s with sync_state := x2.2 })
          | some offS => do
            let x3 ← writeAt x2.2 s.blob offS
              (slotBytes 0 0 : alloc.vec.Vec U8 alloc.alloc.Global) ⟨3⟩
              (lent.map fun e st => e { s with sync_state := st })
            match x3.1 with
            | .Err e => pure (.Err e, { s with sync_state := x3.2 })
            | .Ok _ =>
              pure (.Ok ⟨otherSlot old.slot, newLen, newCrc⟩, { s with sync_state := x3.2 })

/-- With cleanups lent, `shrunkPage` behaves as without them from every world where the run
without them does not panic: the same outcome and only worlds that run passes. The lent ones
run only at a panic of a write. No hypotheses. -/
theorem shrunkPage_unwLe (s : Writer B Recovering) (page ps : U64) (newLen : U16)
    (newCrc : U32) (old : ActiveChecksum) (lent : List (Writer B Recovering → M Unit)) :
    M.UnwLe (shrunkPage s page ps newLen newCrc old)
      (shrunkPage s page ps newLen newCrc old lent) := by
  unfold shrunkPage
  refine M.UnwLe.onDrops ?_ _ _
  split
  · exact .refl _
  · split
    · exact .refl _
    · refine M.UnwLe.bind (writeAt_unwLe _ _ _ _ _ _) fun x1 => ?_
      split
      · exact .refl _
      · refine M.UnwLe.bind (writeAt_unwLe _ _ _ _ _ _) fun x2 => ?_
        split
        · exact .refl _
        · split
          · exact .refl _
          · exact M.UnwLe.bind (writeAt_unwLe _ _ _ _ _ _) fun _ => .refl _

end eqn

theorem u64_twelve : (12 : U64).toNat = 12 := rfl

theorem slot_toU64 (sl : Slot) :
    Usize.toU64 ⟨(6 * slotIndex sl).toUInt64⟩ = (6 * slotIndex sl).toUInt64 :=
  Commonware.Proofs.PagedTip.toU64_eq _

theorem slot_toNat (sl : Slot) : ((6 * slotIndex sl).toUInt64).toNat = 6 * slotIndex sl := by
  cases sl <;> rfl

theorem slotOff_def (cs : U64) (sl : Slot) :
    slotOff cs sl =
      if cs.toNat + 6 * slotIndex sl < 2 ^ 64 then some (cs + (6 * slotIndex sl).toUInt64)
      else none := rfl

section eqn2
variable {B : Type} [commonware_runtime.Blob B]

/-- The generated `sync_shrunk_page` is `shrunkPage`: the three writes are the ones the Rust
issues, with the bytes of `slot_bytes(0, new_crc)`, `slot_len_bytes(new_len)` and
`slot_bytes(0, 0)`. For every `lent`. No hypotheses. -/
theorem sync_shrunk_page_eq (s : Writer B Recovering) (page ps : U64) (newLen : U16)
    (newCrc : U32) (old : ActiveChecksum) (lent : List (Writer B Recovering → M Unit)) :
    Writer_Recovering.sync_shrunk_page.closure_0 s page ps newLen newCrc old lent =
      shrunkPage s page ps newLen newCrc old lent := by
  unfold Writer_Recovering.sync_shrunk_page.closure_0 shrunkPage
  simp only [M.onDrops_pure_bind, core.num.U64.checked_add, core.num.U64.checked_mul, pure_bind,
    u64_twelve, Writer_Recovering.sync_shrunk_page.closure_0.closure_0, OpenEnv.and_then,
    M.unwinding_pure]
  congr 1
  by_cases h1 : ps.toNat + 12 < 2 ^ 64
  · have h12 : (ps + 12).toNat = ps.toNat + 12 := by
      rw [UInt64.toNat_add, u64_twelve]; exact Nat.mod_eq_of_lt h1
    simp only [h1, ite_true, core.option.Option.ok_or_eq, core.ops.try_trait.Try.branch, pure_bind,
      h12, M.unwinding_pure]
    by_cases h2 : page.toNat * (ps.toNat + 12) < 2 ^ 64
    · have hm : (page * (ps + 12)).toNat = page.toNat * (ps.toNat + 12) := by
        rw [UInt64.toNat_mul, h12]; exact Nat.mod_eq_of_lt h2
      simp only [h2, ite_true, pure_bind, hm, M.unwinding_pure]
      by_cases h3 : page.toNat * (ps.toNat + 12) + ps.toNat < 2 ^ 64
      · have hc : crcStart page ps = some (page * (ps + 12) + ps) := by simp [crcStart, h1, h3]
        simp only [h3, ite_true, pure_bind, hc, Slot.other_eq, Slot.offset_eq, M.unwinding_pure]
        simp only [slot_toU64, slot_toNat, ← slotOff_def, M.unwinding_pure]
        cases h4 : slotOff (page * (ps + 12) + ps) (otherSlot old.slot) with
        | none => simp [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
        | some offO =>
          simp only [pure_bind, Checksum.slot_bytes_eq, OpenEnv.to_vec, sync_eq, dont_cache_eq,
            sync_or_dont_cache, SyncState.write_at, write_at_eq, Future.await,
            Checksum.slot_len_bytes_eq newLen newCrc, ActiveChecksum.new_eq, M.unwinding_pure]
          congr 1
          funext x1
          obtain ⟨r1, st1⟩ := x1
          cases r1 with
          | Err e => simp [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
          | Ok u1 =>
            simp only [pure_bind, M.unwinding_pure]
            congr 1
            funext x2
            obtain ⟨r2, st2⟩ := x2
            cases r2 with
            | Err e =>
              simp [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
            | Ok u2 =>
              simp only [pure_bind, M.unwinding_pure]
              cases h5 : slotOff (page * (ps + 12) + ps) old.slot with
              | none =>
                simp [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
              | some offS =>
                simp only [pure_bind, M.unwinding_pure]
                congr 1
                funext x3
                obtain ⟨r3, st3⟩ := x3
                cases r3 <;>
                  simp [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
      · have hc : crcStart page ps = none := by simp [crcStart, h3]
        rw [hc]
        simp [h3, core.option.Option.ok_or_eq, core.ops.try_trait.Try.branch,
          core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    · have hc : crcStart page ps = none := by
        simp only [crcStart, ite_eq_right_iff, reduceCtorEq, imp_false, not_and]
        intro _ h; omega
      rw [hc]
      simp [h2, core.option.Option.ok_or_eq, core.ops.try_trait.Try.branch,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
  · have hc : crcStart page ps = none := by simp [crcStart, h1]
    rw [hc]
    simp [h1, core.option.Option.ok_or_eq, core.ops.try_trait.Try.branch,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
end eqn2

/-! ## A write inside one page of the file -/

/-- The end of page `n` as an offset plus a page length. -/
theorem page_end (ps n : Nat) : (n + 1) * (ps + 12) = n * (ps + 12) + (ps + 12) := by
  rw [Nat.add_mul]; omega

/-- A write inside page `n`, torn or complete, keeps the size of a file that holds the page. -/
theorem size_writeMasked_inside (ps n : Nat) (c : Bytes) (k : Nat) (bytes : Bytes)
    (keep : Nat → Bool) (tail : Nat) (hsz : (n + 1) * (ps + 12) ≤ c.size)
    (hk : k + bytes.size ≤ ps + 12) :
    (writeMasked c (n * (ps + 12) + k) bytes keep tail).size = c.size := by
  have h1 := size_le_writeMasked c (n * (ps + 12) + k) bytes keep tail
  have h2 := writeMasked_size_le c (n * (ps + 12) + k) bytes keep tail
  have h3 := page_end ps n
  omega

/-- A write inside page `n` leaves every earlier page as it is. -/
theorem pageAt_writeMasked_inside_below (ps n : Nat) (c : Bytes) (k : Nat) (bytes : Bytes)
    (keep : Nat → Bool) (tail : Nat) (hsz : (n + 1) * (ps + 12) ≤ c.size) (i : Nat)
    (hi : i < n) :
    pageAt ps (writeMasked c (n * (ps + 12) + k) bytes keep tail) i = pageAt ps c i := by
  have hle : (i + 1) * (ps + 12) ≤ n * (ps + 12) := Nat.mul_le_mul_right _ hi
  have h3 := page_end ps n
  exact pageAt_writeMasked_below ps c _ bytes keep tail i (by omega) (by omega)

/-- Page `n` after a torn write at index `k` inside it: any subset of the bytes landed. -/
theorem pageAt_writeMasked_inside (ps n : Nat) (c : Bytes) (k : Nat) (bytes : Bytes)
    (keep : Nat → Bool) (tail : Nat) (hsz : (n + 1) * (ps + 12) ≤ c.size) :
    MixAt (pageAt ps c n) k bytes
      (pageAt ps (writeMasked c (n * (ps + 12) + k) bytes keep tail) n) := by
  have h := page_writeMasked c (n * (ps + 12)) (ps + 12) k bytes keep tail
    (by rw [← page_end]; exact hsz)
  rw [← page_end] at h
  exact h

/-- Page `n` after a complete write at index `k` inside it. -/
theorem pageAt_applyWrite_inside (ps n : Nat) (c : Bytes) (k : Nat) (bytes : Bytes)
    (hsz : (n + 1) * (ps + 12) ≤ c.size) :
    Overlaid (pageAt ps c n) k bytes (pageAt ps (applyWrite c (n * (ps + 12) + k) bytes) n) := by
  have h := page_applyWrite c (n * (ps + 12)) (ps + 12) k bytes (by rw [← page_end]; exact hsz)
  rw [← page_end] at h
  exact h

/--
`c'` is the file `c1` with page `n` replaced by a page that satisfies `P`: the same size,
the same earlier pages. Nothing is said about later pages.
-/
def PageSwap (ps n : Nat) (P : Bytes → Prop) (c1 c' : Bytes) : Prop :=
  c'.size = c1.size ∧ (∀ i, i < n → pageAt ps c' i = pageAt ps c1 i) ∧ P (pageAt ps c' n)

theorem PageSwap.mono {ps n : Nat} {P Q : Bytes → Prop} {c1 c' : Bytes}
    (h : PageSwap ps n P c1 c') (hpq : ∀ m, P m → Q m) : PageSwap ps n Q c1 c' :=
  ⟨h.1, h.2.1, hpq _ h.2.2⟩

/-- Two page swaps in a row are one. -/
theorem PageSwap.trans {ps n : Nat} {P Q : Bytes → Prop} {c1 c2 c3 : Bytes}
    (h1 : PageSwap ps n P c1 c2) (h2 : PageSwap ps n Q c2 c3) : PageSwap ps n Q c1 c3 :=
  ⟨h2.1.trans h1.1, fun i hi => (h2.2.1 i hi).trans (h1.2.1 i hi), h2.2.2⟩

/-- A torn write inside page `n` swaps that page for a mix. -/
theorem pageSwap_writeMasked (ps n : Nat) (c : Bytes) (k : Nat) (bytes : Bytes)
    (keep : Nat → Bool) (tail : Nat) (hsz : (n + 1) * (ps + 12) ≤ c.size)
    (hk : k + bytes.size ≤ ps + 12) :
    PageSwap ps n (MixAt (pageAt ps c n) k bytes) c
      (writeMasked c (n * (ps + 12) + k) bytes keep tail) :=
  ⟨size_writeMasked_inside ps n c k bytes keep tail hsz hk,
    fun i hi => pageAt_writeMasked_inside_below ps n c k bytes keep tail hsz i hi,
    pageAt_writeMasked_inside ps n c k bytes keep tail hsz⟩

/-- A complete write inside page `n` swaps that page for the overlaid page. -/
theorem pageSwap_applyWrite (ps n : Nat) (c : Bytes) (k : Nat) (bytes : Bytes)
    (hsz : (n + 1) * (ps + 12) ≤ c.size) (hk : k + bytes.size ≤ ps + 12) :
    PageSwap ps n (Overlaid (pageAt ps c n) k bytes) c
      (applyWrite c (n * (ps + 12) + k) bytes) :=
  ⟨size_writeMasked_inside ps n c k bytes _ 0 hsz hk,
    fun i hi => pageAt_writeMasked_inside_below ps n c k bytes _ 0 hsz i hi,
    pageAt_applyWrite_inside ps n c k bytes hsz⟩

/-- A torn write inside page `n` of a file whose crash contents all hold the page: the crash
content is one of before with that page swapped for a mix. -/
theorem torn_pageSwap {f : File} {ps n k : Nat} {bytes c' : Bytes}
    (hsz : ∀ c1, Cuts f c1 → (n + 1) * (ps + 12) ≤ c1.size) (hk : k + bytes.size ≤ ps + 12)
    (h : Torn f (n * (ps + 12) + k) bytes c') :
    ∃ c1, Cuts f c1 ∧ PageSwap ps n (MixAt (pageAt ps c1 n) k bytes) c1 c' := by
  obtain ⟨c1, keep, tail, h1, rfl⟩ := h
  exact ⟨c1, h1, pageSwap_writeMasked ps n c1 k bytes keep tail (hsz c1 h1) hk⟩

/-! ## The offsets of the three writes -/

/-- Inside the file limit of the storage model the record offset of a page fits a `u64`. -/
theorem crcStart_fits (page ps : U64)
    (hfit : page.toNat * (ps.toNat + 12) + (ps.toNat + 12) + dataOffset ≤ fileMax) :
    ∃ cs, crcStart page ps = some cs ∧ cs.toNat = page.toNat * (ps.toNat + 12) + ps.toNat := by
  unfold fileMax dataOffset at hfit
  have h1 : ps.toNat + 12 < 2 ^ 64 := by omega
  have h3 : page.toNat * (ps.toNat + 12) + ps.toNat < 2 ^ 64 := by omega
  have h12 : (ps + 12).toNat = ps.toNat + 12 := by
    rw [UInt64.toNat_add, u64_twelve]; exact Nat.mod_eq_of_lt h1
  have hm : (page * (ps + 12)).toNat = page.toNat * (ps.toNat + 12) := by
    rw [UInt64.toNat_mul, h12]; exact Nat.mod_eq_of_lt (by omega)
  refine ⟨page * (ps + 12) + ps, by simp [crcStart, h1, h3], ?_⟩
  rw [UInt64.toNat_add, hm]
  exact Nat.mod_eq_of_lt h3

/-- The offset of a slot of that record: the page offset plus the index of the slot in the
page (`slotAt`). -/
theorem slotOff_fits (page ps cs : U64) (sl : Slot)
    (hfit : page.toNat * (ps.toNat + 12) + (ps.toNat + 12) + dataOffset ≤ fileMax)
    (hcs : cs.toNat = page.toNat * (ps.toNat + 12) + ps.toNat) :
    ∃ off, slotOff cs sl = some off ∧
      off.toNat = page.toNat * (ps.toNat + 12) + slotAt (ps.toNat + 12) sl := by
  unfold fileMax dataOffset at hfit
  have h6 := slotIndex_le sl
  have h : cs.toNat + 6 * slotIndex sl < 2 ^ 64 := by omega
  refine ⟨cs + (6 * slotIndex sl).toUInt64, by simp [slotOff, h], ?_⟩
  rw [UInt64.toNat_add, slot_toNat, Nat.mod_eq_of_lt h, hcs]
  simp only [slotAt]
  omega

/-! ## Well formed disks on every path -/

/-- A well formed disk stays well formed wherever a computation stops, so a proof may use it
in the return and crash cases. Error paths need it to drop the writer. -/
theorem wp_wf {α : Type} {m : M α} {Q : Post α} {w : World} (hwf : w.disk.WellFormed)
    (h : wp m { ok := fun a w' => w'.disk.WellFormed → Q.ok a w', panic := Q.panic,
                crash := fun w' => w'.disk.WellFormed → Q.crash w', div := Q.div } w) :
    wp m Q w :=
  wp_mono (wp_with_stable stable_wellFormed hwf h) (fun _ _ h' => h'.1 h'.2) id
    (fun _ h' => h'.1 h'.2) id

/-! ## The page at each point of the three writes -/

/-- The page after write 1: the durable page with `(0, newCrc)` in the other slot. -/
def Staged (d0 : Bytes) (c : ActiveChecksum) (newCrc : U32) (m : Bytes) : Prop :=
  OnlySlot d0 m (otherSlot c.slot) ∧ slotOf (footer m) (otherSlot c.slot) = (0, newCrc)

section pages

variable {d0 : Bytes} {c : ActiveChecksum} {newLen : U16} {newCrc : U32}

/-- A crash during write 1 changes only the other slot. -/
theorem shrinking_of_mix1 {m : Bytes}
    (h : MixAt d0 (slotAt d0.size (otherSlot c.slot)) (slotBytes 0 newCrc) m) :
    Shrinking d0 c newLen newCrc m :=
  Or.inl (h.onlySlot (by simp))

/-- Write 1 landed: the page is `Staged`. -/
theorem staged_of_overlaid (h12 : 12 ≤ d0.size) {m : Bytes}
    (h : Overlaid d0 (slotAt d0.size (otherSlot c.slot)) (slotBytes 0 newCrc) m) :
    Staged d0 c newCrc m :=
  ⟨h.onlySlot (by simp), h.slot h12⟩

/-- A crash during write 2 changes only the other slot. -/
theorem shrinking_of_mix2 {m1 m : Bytes} (h1 : Staged d0 c newCrc m1)
    (h : MixAt m1 (slotAt d0.size (otherSlot c.slot)) ((slotBytes newLen newCrc).extract 0 2) m) :
    Shrinking d0 c newLen newCrc m := by
  rw [← h1.1.1] at h
  exact Or.inl (h1.1.trans (h.onlySlot (by simp)))

/-- Write 2 landed: the page is `Published`. -/
theorem published_of_overlaid (h12 : 12 ≤ d0.size) {m1 m2 : Bytes} (h1 : Staged d0 c newCrc m1)
    (h : Overlaid m1 (slotAt d0.size (otherSlot c.slot))
      ((slotBytes newLen newCrc).extract 0 2) m2) :
    Published d0 c newLen newCrc m2 := by
  rw [← h1.1.1] at h
  exact ⟨h1.1.trans (h.onlySlot (by simp)), h.slot_len (by rw [h1.1.1]; exact h12) h1.2⟩

/-- A crash during write 3 changes only the old slot of the published page. -/
theorem shrinking_of_mix3 {m2 m : Bytes} (h2 : Published d0 c newLen newCrc m2)
    (h : MixAt m2 (slotAt d0.size c.slot) (slotBytes 0 0) m) :
    Shrinking d0 c newLen newCrc m := by
  rw [← h2.1.1] at h
  exact Or.inr ⟨m2, h2, h.onlySlot (by simp)⟩

/-- Write 3 landed: the page is `Retired`. -/
theorem retired_of_overlaid (h12 : 12 ≤ d0.size) {m2 m3 : Bytes}
    (h2 : Published d0 c newLen newCrc m2)
    (h : Overlaid m2 (slotAt d0.size c.slot) (slotBytes 0 0) m3) :
    Retired d0 c newLen newCrc m3 := by
  rw [← h2.1.1] at h
  exact ⟨m2, h2, h.onlySlot (by simp), h.slot (by rw [h2.1.1]; exact h12)⟩

end pages

/-- A crash content at any point of `sync_shrunk_page`: a crash content of before with page
`n` swapped for a page that satisfies `P`. -/
def ShrunkCut (f : File) (ps n : Nat) (P : Bytes → Prop) (c' : Bytes) : Prop :=
  ∃ c1, Cuts f c1 ∧ PageSwap ps n P c1 c'

/-- In a `Clean` state the crash contents of a torn write inside page `n` are the visible
file with that page swapped for a mix. -/
theorem torn_clean_pageSwap {f1 : File} {id : Nat} {w : World} {ps n k : Nat}
    {bytes c' : Bytes} (hrel : SyncRel id f1 w .Clean)
    (hsz : (n + 1) * (ps + 12) ≤ f1.visible.size) (hk : k + bytes.size ≤ ps + 12)
    (h : Torn f1 (n * (ps + 12) + k) bytes c') :
    PageSwap ps n (MixAt (pageAt ps f1.visible n) k bytes) f1.visible c' := by
  obtain ⟨c1, hc1, hsw⟩ := torn_pageSwap (f := f1)
    (fun c1 hc1 => by rw [hrel.cuts_clean hc1]; exact hsz) hk h
  rw [hrel.cuts_clean hc1] at hsw
  exact hsw

/-! ## The crash images of each write -/

section steps

variable (d0 : Bytes) (c : ActiveChecksum) (newLen : U16) (newCrc : U32)

/-- A crash image of write 1: any subset of `slot_bytes(0, newCrc)` landed on the other slot
of the durable page. -/
def Staging (m : Bytes) : Prop :=
  MixAt d0 (slotAt d0.size (otherSlot c.slot)) (slotBytes 0 newCrc) m

/-- A crash image of write 2: any subset of `slot_len_bytes(newLen)` landed on the other slot
of the staged page. -/
def Publishing (m : Bytes) : Prop :=
  ∃ m1, Staged d0 c newCrc m1 ∧
    MixAt m1 (slotAt d0.size (otherSlot c.slot)) ((slotBytes newLen newCrc).extract 0 2) m

/-- A crash image of write 3: any subset of `slot_bytes(0, 0)` landed on the old slot of the
published page. -/
def Retiring (m : Bytes) : Prop :=
  ∃ m2, Published d0 c newLen newCrc m2 ∧ MixAt m2 (slotAt d0.size c.slot) (slotBytes 0 0) m

/-- A page at a crash of `sync_shrunk_page`: a crash image of one of its three writes. A
write that has not started or has completed is the image with no or all bytes landed. -/
def ShrinkStep (m : Bytes) : Prop :=
  Staging d0 c newCrc m ∨ Publishing d0 c newLen newCrc m ∨ Retiring d0 c newLen newCrc m

end steps

section stepLaws

variable {d0 : Bytes} {c : ActiveChecksum} {newLen : U16} {newCrc : U32} {m : Bytes}

/-- Every crash image is `Shrinking` in the sense of the byte theory: only the other slot
differs from the durable page, or only the old slot differs from the published page. -/
theorem ShrinkStep.shrinking (h : ShrinkStep d0 c newLen newCrc m) :
    Shrinking d0 c newLen newCrc m := by
  rcases h with h | ⟨m1, h1, h⟩ | ⟨m2, h2, h⟩
  · exact shrinking_of_mix1 h
  · exact shrinking_of_mix2 h1 h
  · exact shrinking_of_mix3 h2 h

/--
The page at a crash validates to the old checksum, to the new shorter one, or to the contents
of the slot that was being written after a CRC collision there. The collision is named with
the write in flight: the slot holds neither its contents of before nor those the write puts
there, and it verifies. During write 1 the other slot must have been inert (`hinert`), which
`Recovery::open` establishes for a partial page.

Premises: `hc`, `hpos`, `hlt`, `hcrc` (the new checksum is that of a shorter nonempty prefix
of the page), `hinert`. No property of the CRC is assumed.
-/
theorem ShrinkStep.old_new_or_collision (hc : pageResult d0 = some c) (hpos : 0 < newLen.toNat)
    (hlt : newLen.toNat < c.len.toNat) (hcrc : newCrc = Std.crc32 (d0.extract 0 newLen.toNat))
    (h : ShrinkStep d0 c newLen newCrc m)
    (hinert : Staging d0 c newCrc m → inertB d0 c = true) :
    pageResult m = some c ∨ pageResult m = some ⟨otherSlot c.slot, newLen, newCrc⟩ ∨
      (Staging d0 c newCrc m ∧ pageResult m = some (slotChecksum m (otherSlot c.slot)) ∧
        SlotCollision m (otherSlot c.slot) (slotOf (footer d0) (otherSlot c.slot))
          (0, newCrc)) ∨
      (Publishing d0 c newLen newCrc m ∧
        pageResult m = some (slotChecksum m (otherSlot c.slot)) ∧
        SlotCollision m (otherSlot c.slot) (0, newCrc) (newLen, newCrc)) ∨
      (Retiring d0 c newLen newCrc m ∧ pageResult m = some (slotChecksum m c.slot) ∧
        SlotCollision m c.slot (c.len, c.crc) (0, 0)) := by
  rcases h with h | ⟨m1, h1, h⟩ | ⟨m2, h2, h⟩
  · rcases shrink_staging_old_or_collision (newCrc := newCrc) hc (hinert h)
      (h.onlySlot (by simp)) with h' | h'
    · exact Or.inl h'
    · exact Or.inr (Or.inr (Or.inl ⟨h, h'⟩))
  · have hm : OnlySlot d0 m (otherSlot c.slot) := by
      have h' := h
      rw [← h1.1.1] at h'
      exact h1.1.trans (h'.onlySlot (by simp))
    rcases shrink_publishing_old_or_collision (newCrc := newCrc) hc hlt hm with h' | h'
    · exact Or.inl h'
    · exact Or.inr (Or.inr (Or.inr (Or.inl ⟨⟨m1, h1, h⟩, h'⟩)))
  · have hm : OnlySlot m2 m c.slot := by
      have h' := h
      rw [← h2.1.1] at h'
      exact h'.onlySlot (by simp)
    rcases shrink_retiring_old_new_or_collision hc h2.1 h2.2 hpos hlt hcrc hm with h' | h' | h'
    · exact Or.inl h'
    · exact Or.inr (Or.inl h')
    · exact Or.inr (Or.inr (Or.inr (Or.inr ⟨⟨m2, h2, h⟩, h'⟩)))

end stepLaws

/-! ## Crash safety of `sync_shrunk_page` on the model blob -/

section rule

variable {w : World} {f : File} {nm : BlobName}

/--
`sync_shrunk_page` on the model blob (writer.rs:254-321), as a rule with the three outcomes.
`d0` is page `page` in every crash content before the call (`hpre`), `c` the old checksum.

- Crash, or an error of a wait, a write or a sync: every crash state holds a crash content of
  before with page `page` swapped for a crash image of one of the three writes (`ShrinkStep`).
  Earlier pages and the file size are those of before. Such a page is `Shrinking`
  (`ShrinkStep.shrinking`), so it validates when `d0` does (`Shrinking.holds`).
- Ok: the state is `Clean`, the invariant of the blob holds, and a read sees the file of
  before with page `page` `Retired`: the new checksum is in the other slot and the old slot is
  zero. `Retired.facts` gives exactly the new checksum when `d0` validates.

- In both returns the handles `hs` are valid and keep their cells (`Keeps`), and so do the
  cells `ks`: the slot bytes are new vectors.

It never panics. Hypotheses: `Held` and `SyncRel` (the blob), `hb` (the handles `hs` are
valid), `hks` (the cells `ks` exist), `hfit` (the page lies inside the file limit of the
storage model, so no offset overflows), `hd0`, `hpre`.
Not covered: a page that is not durable in every crash content, other tasks.
-/
theorem wp_shrunkPage {s : Writer Blob Recovering} {d0 : Bytes} {c : ActiveChecksum}
    {hs : List Buf.Handle} {ks : List Nat} (page ps : U64) (newLen : U16) (newCrc : U32)
    (hh : Held s.blob.val.id f nm w) (hrel : SyncRel s.blob.val.id f w s.sync_state)
    (hb : Buf.Bufs w hs) (hks : ∀ k ∈ ks, k < w.cells.length)
    (hfit : page.toNat * (ps.toNat + 12) + (ps.toNat + 12) + dataOffset ≤ fileMax)
    (hd0 : d0.size = ps.toNat + 12)
    (hpre : ∀ c1, Cuts f c1 →
      (page.toNat + 1) * (ps.toNat + 12) ≤ c1.size ∧ pageAt ps.toNat c1 page.toNat = d0)
    (Q : Post (core.result.Result ActiveChecksum RErr × Writer Blob Recovering))
    (hcrash : ∀ w', CrashSafe (FileIn s.blob.val.id nm
      (ShrunkCut f ps.toNat page.toNat (ShrinkStep d0 c newLen newCrc))) w' → Q.crash w')
    (herr : ∀ e st' w', Buf.Bufs w' hs → Buf.Keeps (Buf.foot w hs) w w' → Buf.Keeps ks w w' →
      w'.pending = [] → w'.Fresh → CrashSafe (FileIn s.blob.val.id nm
      (ShrunkCut f ps.toNat page.toNat (ShrinkStep d0 c newLen newCrc))) w' →
      Q.ok (.Err e, { s with sync_state := st' }) w')
    (hok : ∀ w' f', Buf.Bufs w' hs → Buf.Keeps (Buf.foot w hs) w w' → Buf.Keeps ks w w' →
      Held s.blob.val.id f' nm w' → SyncRel s.blob.val.id f' w' .Clean →
      PageSwap ps.toNat page.toNat (Retired d0 c newLen newCrc) f.visible f'.visible →
      Q.ok (.Ok ⟨otherSlot c.slot, newLen, newCrc⟩, { s with sync_state := .Clean }) w')
    {lent : List (Writer Blob Recovering → M Unit)} :
    wp (shrunkPage s page ps newLen newCrc c lent) Q w := by
  obtain ⟨cs, hcs, hcsn⟩ := crcStart_fits page ps hfit
  obtain ⟨offO, hoO, hoOn⟩ := slotOff_fits page ps cs (otherSlot c.slot) hfit hcsn
  obtain ⟨offS, hoS, hoSn⟩ := slotOff_fits page ps cs c.slot hfit hcsn
  rw [show slotAt (ps.toNat + 12) (otherSlot c.slot) = slotAt d0.size (otherSlot c.slot) by
    rw [hd0]] at hoOn
  rw [show slotAt (ps.toNat + 12) c.slot = slotAt d0.size c.slot by rw [hd0]] at hoSn
  have h6o := slotIndex_le (otherSlot c.slot)
  have h6s := slotIndex_le c.slot
  have h12 : 12 ≤ d0.size := by omega
  have hkO : ∀ b : Bytes, b.size ≤ 6 →
      slotAt d0.size (otherSlot c.slot) + b.size ≤ ps.toNat + 12 := by
    intro b hb; simp only [slotAt]; omega
  have hkS : ∀ b : Bytes, b.size ≤ 6 → slotAt d0.size c.slot + b.size ≤ ps.toNat + 12 := by
    intro b hb; simp only [slotAt]; omega
  have hw3 : written ⟨3⟩ = .Clean := by simp [written, syncBit_three]
  have hv := hpre _ (Cuts.visible f)
  have hpe := page_end ps.toNat page.toNat
  have hT1 : ∀ c', Torn f offO.toNat (slotBytes 0 newCrc) c' →
      ShrunkCut f ps.toNat page.toNat (ShrinkStep d0 c newLen newCrc) c' := by
    intro c' ht
    rw [hoOn] at ht
    obtain ⟨c1, hc1, hsw⟩ := torn_pageSwap (fun c1 h1 => (hpre c1 h1).1) (hkO _ (by simp)) ht
    rw [(hpre c1 hc1).2] at hsw
    exact ⟨c1, hc1, hsw.mono fun m hm => Or.inl hm⟩
  unfold shrunkPage
  simp only [hcs, hoO, hoS]
  rw [wp_onDrops, wp_bind]
  -- The slot bytes are new vectors: the cells `ks` are kept by each write.
  have hks' : ∀ {w₁ : World}, w.cells.length ≤ w₁.cells.length →
      ∀ k ∈ ks, k < w₁.cells.length ∧ k ∉ Buf.foot w₁ [] := fun hle k hk =>
    ⟨Nat.lt_of_lt_of_le (hks k hk) hle, by rw [Buf.foot_nil]; exact List.not_mem_nil⟩
  refine PagedSync.Laws.wp_writeAt (ks := ks) hh hrel _
    (PagedSync.Laws.vec_into_spec _ hb (by simp) (hks' (Nat.le_refl _)))
      (PagedSync.Laws.vec_drop_spec _ hb) (fun _ h => h)
    (by simp) offO
    (by rw [hoOn]; have := hkO (slotBytes 0 newCrc) (by simp); simp at this ⊢; omega) ⟨3⟩ _
    (fun w' h => ?_) (fun e st' w' hb' hk' hkk' hi' hf' h => ?_)
    (fun w1 f1 hb1 hk1 hkk1 hh1 hrel1 hv1 _ => ?_)
  · simp only [Post.bind_crash]
    exact hcrash w' (CrashSafe.file_mono hT1 h)
  · simp only [Post.bind_ok, wp_pure]
    exact herr e st' w' hb' hk' hkk' hi' hf' (CrashSafe.file_mono hT1 h)
  · rw [hw3] at hrel1
    have hsw1 : PageSwap ps.toNat page.toNat (Staged d0 c newCrc) f.visible f1.visible := by
      rw [hv1, hoOn]
      have h := pageSwap_applyWrite ps.toNat page.toNat f.visible
        (slotAt d0.size (otherSlot c.slot)) (slotBytes 0 newCrc) hv.1 (hkO _ (by simp))
      rw [hv.2] at h
      exact h.mono fun m hm => staged_of_overlaid h12 hm
    have hsz1 : (page.toNat + 1) * (ps.toNat + 12) ≤ f1.visible.size := by
      rw [hsw1.1]; exact hv.1
    have hT2 : ∀ c', Torn f1 offO.toNat ((slotBytes newLen newCrc).extract 0 2) c' →
        ShrunkCut f ps.toNat page.toNat (ShrinkStep d0 c newLen newCrc) c' := by
      intro c' ht
      rw [hoOn] at ht
      have h := torn_clean_pageSwap hrel1 hsz1 (hkO _ (by simp)) ht
      exact ⟨f.visible, Cuts.visible f,
        hsw1.trans (h.mono fun m hm => Or.inr (Or.inl ⟨_, hsw1.2.2, hm⟩))⟩
    simp only [Post.bind_ok, hw3]
    rw [wp_bind]
    refine PagedSync.Laws.wp_writeAt (ks := ks) hh1 hrel1 _
      (PagedSync.Laws.vec_into_spec _ hb1 (by simp) (hks' hkk1.1))
      (PagedSync.Laws.vec_drop_spec _ hb1) (fun _ h => h) (by simp) offO
      (by rw [hoOn]; have := hkO (slotBytes 0 newCrc) (by simp); simp at this ⊢; omega) ⟨3⟩ _
      (fun w' h => ?_) (fun e st' w' hb' hk' hkk' hi' hf' h => ?_)
      (fun w2 f2 hb2 hk2 hkk2 hh2 hrel2 hv2 _ => ?_)
    · simp only [Post.bind_crash]
      exact hcrash w' (CrashSafe.file_mono hT2 h)
    · simp only [Post.bind_ok, wp_pure]
      exact herr e st' w' hb' (Buf.keeps_trans_foot hk1 hk')
        (PagedSync.Laws.keeps_trans' hkk1 hkk') hi' hf' (CrashSafe.file_mono hT2 h)
    · rw [hw3] at hrel2
      have hsw2 : PageSwap ps.toNat page.toNat (Published d0 c newLen newCrc) f1.visible
          f2.visible := by
        rw [hv2, hoOn]
        exact (pageSwap_applyWrite ps.toNat page.toNat f1.visible
          (slotAt d0.size (otherSlot c.slot)) _ hsz1 (hkO _ (by simp))).mono
          fun m hm => published_of_overlaid h12 hsw1.2.2 hm
      have hsz2 : (page.toNat + 1) * (ps.toNat + 12) ≤ f2.visible.size := by
        rw [hsw2.1]; exact hsz1
      have hT3 : ∀ c', Torn f2 offS.toNat (slotBytes 0 0) c' →
          ShrunkCut f ps.toNat page.toNat (ShrinkStep d0 c newLen newCrc) c' := by
        intro c' ht
        rw [hoSn] at ht
        have h := torn_clean_pageSwap hrel2 hsz2 (hkS _ (by simp)) ht
        exact ⟨f.visible, Cuts.visible f,
          (hsw1.trans hsw2).trans (h.mono fun m hm => Or.inr (Or.inr ⟨_, hsw2.2.2, hm⟩))⟩
      simp only [Post.bind_ok, hw3]
      rw [wp_bind]
      have hk12 := Buf.keeps_trans_foot hk1 hk2
      have hkk12 := PagedSync.Laws.keeps_trans' hkk1 hkk2
      refine PagedSync.Laws.wp_writeAt (ks := ks) hh2 hrel2 _
        (PagedSync.Laws.vec_into_spec _ hb2 (by simp) (hks' hkk12.1))
        (PagedSync.Laws.vec_drop_spec _ hb2) (fun _ h => h) (by simp) offS
        (by rw [hoSn]; have := hkS (slotBytes 0 0) (by simp); simp at this ⊢; omega) ⟨3⟩ _
        (fun w' h => ?_) (fun e st' w' hb' hk' hkk' hi' hf' h => ?_)
        (fun w3 f3 hb3 hk3 hkk3 hh3 hrel3 hv3 _ => ?_)
      · simp only [Post.bind_crash]
        exact hcrash w' (CrashSafe.file_mono hT3 h)
      · simp only [Post.bind_ok, wp_pure]
        exact herr e st' w' hb' (Buf.keeps_trans_foot hk12 hk')
          (PagedSync.Laws.keeps_trans' hkk12 hkk') hi' hf' (CrashSafe.file_mono hT3 h)
      · rw [hw3] at hrel3
        simp only [Post.bind_ok, hw3, wp_pure]
        refine hok w3 f3 hb3 (Buf.keeps_trans_foot hk12 hk3)
          (PagedSync.Laws.keeps_trans' hkk12 hkk3) hh3 hrel3
          ((hsw1.trans hsw2).trans ?_)
        rw [hv3, hoSn]
        exact (pageSwap_applyWrite ps.toNat page.toNat f2.visible (slotAt d0.size c.slot) _
          hsz2 (hkS _ (by simp))).mono fun m hm => retired_of_overlaid h12 hsw2.2.2 hm

end rule

/-! ## What a page holds at a crash, without a CRC hypothesis -/

/-- The slot that `authoritative` picks has the largest length. -/
theorem authSlot_longest (r : Checksum) (s : Slot) :
    (slotOf r s).1.toNat ≤ (slotOf r (authSlot r)).1.toNat := by
  unfold authSlot
  cases s <;> split <;> simp only [slotOf] <;> omega

/-- A page with a slot that verifies validates, to a checksum at least as long as that slot. -/
theorem pageResult_of_verifies {m : Bytes} {sl : Slot} (hv : SlotVerifies m sl) :
    ∃ x, pageResult m = some x ∧ (slotOf (footer m) sl).1.toNat ≤ x.len.toNat := by
  have h12 := hv.1
  have hne := (slotVerifies_iff m sl h12).mp hv
  unfold pageResult
  simp only [show ¬ m.size < 12 by omega, ite_false]
  cases ha : checkSlot (footer m) (authSlot (footer m)) m (m.size - 12) with
  | some x =>
    obtain ⟨rfl, _⟩ := (checkSlot_some_iff _ _ _ _ _).mp ha
    exact ⟨_, rfl, authSlot_longest _ _⟩
  | none =>
    rcases slot_cases (authSlot (footer m)) sl with h | h
    · rw [h] at hne; exact absurd ha hne
    · rw [h] at hne
      cases hb : checkSlot (footer m) (otherSlot (authSlot (footer m))) m (m.size - 12) with
      | none => exact absurd hb hne
      | some x =>
        obtain ⟨rfl, _⟩ := (checkSlot_some_iff _ _ _ _ _).mp hb
        exact ⟨_, rfl, by rw [h]; exact Nat.le_refl _⟩

/-- The page `m` validates to a checksum that covers at least `n` bytes, and its first `n`
bytes are those of `d0`: recovery reads at least the first `n` bytes of `d0` from it. -/
def HoldsPrefix (d0 : Bytes) (n : Nat) (m : Bytes) : Prop :=
  ∃ x, pageResult m = some x ∧ n ≤ x.len.toNat ∧ m.extract 0 n = d0.extract 0 n

section holds

variable {d0 : Bytes} {c : ActiveChecksum} {newLen : U16} {newCrc : U32} {m : Bytes}

/-- The published slot verifies. The new length may equal the old one: `shrink_to_partial`
checks `page_data.len() < partial_bytes`, so a page that covers exactly the new length is
rewritten too. -/
theorem published_verifies (hc : pageResult d0 = some c) {p : Bytes}
    (hp : OnlySlot d0 p (otherSlot c.slot))
    (hslot : slotOf (footer p) (otherSlot c.slot) = (newLen, newCrc)) (hpos : 0 < newLen.toNat)
    (hle : newLen.toNat ≤ c.len.toNat) (hcrc : newCrc = Std.crc32 (d0.extract 0 newLen.toNat)) :
    SlotVerifies p (otherSlot c.slot) := by
  obtain ⟨⟨h12, _, hlen0, _⟩, hsl⟩ := pageResult_sound d0 c hc
  rw [hsl] at hlen0
  have hlen : c.len.toNat ≤ d0.size - 12 := hlen0
  refine ⟨by rw [hp.1]; exact h12, ?_, ?_, ?_⟩
  · rw [hslot]; exact hpos
  · rw [hslot, hp.1]
    show newLen.toNat ≤ d0.size - 12
    omega
  · rw [hslot]
    show Std.crc32 (p.extract 0 newLen.toNat) = newCrc
    rw [hcrc, (hp.torn_other newLen.toNat (s := c.slot)).prefix_eq (by omega)]

/-- After write 3 validation returns exactly the new checksum: the published slot verifies and
the zero old slot does not. Also when the new length equals the old one. -/
theorem retired_validates (hc : pageResult d0 = some c) (hpos : 0 < newLen.toNat)
    (hle : newLen.toNat ≤ c.len.toNat) (hcrc : newCrc = Std.crc32 (d0.extract 0 newLen.toNat))
    (h : Retired d0 c newLen newCrc m) :
    pageResult m = some ⟨otherSlot c.slot, newLen, newCrc⟩ := by
  obtain ⟨p, ⟨hp, hslot⟩, hm, hz⟩ := h
  have hvp := published_verifies hc hp hslot hpos hle hcrc
  obtain ⟨hvm, hsm⟩ := slotVerifies_torn hvp (hm.torn_same _)
  rw [hslot] at hsm
  cases hres : pageResult m with
  | none => exact absurd hvm ((pageResult_none_iff m).mp hres _)
  | some c' =>
    obtain ⟨hv', hs'⟩ := pageResult_sound m c' hres
    rcases slot_cases c.slot c'.slot with h | h
    · rw [h] at hv'
      exact absurd hv' (not_verifies_of_len_zero hz)
    · rw [h, hsm] at hs'
      cases c'
      simp only [Prod.mk.injEq] at hs'
      simp_all

/--
At every point of the three writes the page validates to a checksum that covers at least the
new length, and the bytes below the new length are those of the durable page. No property of
the CRC is assumed: a slot that verifies by accident can only be longer. The new length may
equal the old one.
-/
theorem Shrinking.holds (hc : pageResult d0 = some c) (hpos : 0 < newLen.toNat)
    (hle : newLen.toNat ≤ c.len.toNat) (hcrc : newCrc = Std.crc32 (d0.extract 0 newLen.toNat))
    (h : Shrinking d0 c newLen newCrc m) : HoldsPrefix d0 newLen.toNat m := by
  obtain ⟨⟨h12, _, hlen0, _⟩, hsl⟩ := pageResult_sound d0 c hc
  rw [hsl] at hlen0
  have hlen : c.len.toNat ≤ d0.size - 12 := hlen0
  rcases h with h | ⟨p, ⟨hp, hslot⟩, hm⟩
  · obtain ⟨h12', hcheck⟩ := checkSlot_torn d0 m c hc (h.torn_other _)
    obtain ⟨_, hv, hs⟩ := checkSlot_sound m _ c h12' hcheck
    obtain ⟨x, hx, hxl⟩ := pageResult_of_verifies hv
    rw [hs] at hxl
    have hxl' : c.len.toNat ≤ x.len.toNat := hxl
    exact ⟨x, hx, by omega, (h.torn_other newLen.toNat (s := c.slot)).prefix_eq (by omega)⟩
  · have hvp := published_verifies hc hp hslot hpos hle hcrc
    obtain ⟨hvm, hsm⟩ := slotVerifies_torn hvp (hm.torn_same _)
    rw [hslot] at hsm
    obtain ⟨x, hx, hxl⟩ := pageResult_of_verifies hvm
    rw [hsm] at hxl
    refine ⟨x, hx, hxl, ?_⟩
    rw [(hm.torn_same newLen.toNat).prefix_eq (by rw [hp.1]; omega),
      (hp.torn_other newLen.toNat (s := c.slot)).prefix_eq (by omega)]

/-- After the three writes the page validates to exactly the new checksum, the old slot is
zero, so the other slot of the new checksum is inert, and the bytes below the new length are
those of the durable page. -/
theorem Retired.facts (hc : pageResult d0 = some c) (hpos : 0 < newLen.toNat)
    (hle : newLen.toNat ≤ c.len.toNat) (hcrc : newCrc = Std.crc32 (d0.extract 0 newLen.toNat))
    (h : Retired d0 c newLen newCrc m) :
    pageResult m = some ⟨otherSlot c.slot, newLen, newCrc⟩ ∧
      slotOf (footer m) c.slot = (0, 0) ∧
      inertB m ⟨otherSlot c.slot, newLen, newCrc⟩ = true ∧
      m.extract 0 newLen.toNat = d0.extract 0 newLen.toNat := by
  have hres := retired_validates hc hpos hle hcrc h
  obtain ⟨⟨h12, _, hlen0, _⟩, hsl⟩ := pageResult_sound d0 c hc
  rw [hsl] at hlen0
  have hlen : c.len.toNat ≤ d0.size - 12 := hlen0
  obtain ⟨p, ⟨hp, hslot⟩, hm, hz⟩ := h
  refine ⟨hres, hz, ?_, ?_⟩
  · simp [inertB, Paged.otherSlot_otherSlot, hz]
  · rw [(hm.torn_same newLen.toNat).prefix_eq (by rw [hp.1]; omega),
      (hp.torn_other newLen.toNat (s := c.slot)).prefix_eq (by omega)]

end holds

/-! ## The extracted function -/

section headline

variable {w : World} {f : File} {nm : BlobName}

/-- A crash content at a crash of `sync_shrunk_page` holds a page that validates and keeps
the bytes below the new length. No CRC hypothesis. -/
theorem ShrunkCut.holds {ps n : Nat} {d0 : Bytes} {c : ActiveChecksum} {newLen : U16}
    {newCrc : U32} {c' : Bytes} (hc : pageResult d0 = some c) (hpos : 0 < newLen.toNat)
    (hle : newLen.toNat ≤ c.len.toNat) (hcrc : newCrc = Std.crc32 (d0.extract 0 newLen.toNat))
    (h : ShrunkCut f ps n (ShrinkStep d0 c newLen newCrc) c') :
    ShrunkCut f ps n (HoldsPrefix d0 newLen.toNat) c' := by
  obtain ⟨c1, h1, hsw⟩ := h
  exact ⟨c1, h1, hsw.mono fun m hm => Shrinking.holds hc hpos hle hcrc hm.shrinking⟩

/--
Crash safety of the extracted `sync_shrunk_page` (writer.rs:254-321) on the model blob.

`d0` is page `page` in every crash content before the call, with checksum `c`. The new
checksum `(newLen, newCrc)` is that of a nonempty prefix of the page, at most as long as the
old one. Equal lengths occur: `shrink_to_partial` rewrites a page that covers exactly the
new length.

- Ok: the function returns `ActiveChecksum::new(other slot, newLen, newCrc)` and the state is
  `Clean`. A read sees the file of before with page `page` changed only in its record. That
  page validates to exactly the returned checksum, its old slot is zero (so the other slot
  is inert), and its first `newLen` bytes are those of `d0`. A crash shows the same file.
- Error or crash: every crash state holds a crash content of before with page `page` swapped
  for a crash image of one of the three writes (`ShrinkStep`). Such a page validates and keeps
  the first `newLen` bytes (`ShrunkCut.holds`). For a strictly shorter length it validates
  to the old checksum, to the new one, or after a CRC collision in the slot being written to
  that slot (`ShrinkStep.old_new_or_collision`).

It never panics. Hypotheses: `Held`, `SyncRel`, `hfit`
(file limit of the model), `hd0`, `hpre`, `hc`, `hpos`, `hle`, `hcrc`.
Not covered: other tasks, a page that is not durable before the call.
-/
theorem sync_shrunk_page_crashSafe {s : Writer Blob Recovering} {d0 : Bytes}
    {c : ActiveChecksum} (page ps : U64) (newLen : U16) (newCrc : U32)
    (hh : Held s.blob.val.id f nm w) (hrel : SyncRel s.blob.val.id f w s.sync_state)
    (hfit : page.toNat * (ps.toNat + 12) + (ps.toNat + 12) + dataOffset ≤ fileMax)
    (hd0 : d0.size = ps.toNat + 12)
    (hpre : ∀ c1, Cuts f c1 →
      (page.toNat + 1) * (ps.toNat + 12) ≤ c1.size ∧ pageAt ps.toNat c1 page.toNat = d0)
    (hc : pageResult d0 = some c) (hpos : 0 < newLen.toNat)
    (hle : newLen.toNat ≤ c.len.toNat) (hcrc : newCrc = Std.crc32 (d0.extract 0 newLen.toNat))
    {lent : List (Writer Blob Recovering → M Unit)} :
    wp (Writer_Recovering.sync_shrunk_page.closure_0 s page ps newLen newCrc c lent)
      { ok := fun r w' =>
          match r.1 with
          | .Ok a => a = ⟨otherSlot c.slot, newLen, newCrc⟩ ∧
              r.2 = { s with sync_state := .Clean } ∧
              ∃ f', Held s.blob.val.id f' nm w' ∧ SyncRel s.blob.val.id f' w' .Clean ∧
                f'.visible.size = f.visible.size ∧
                (∀ i, i < page.toNat →
                  pageAt ps.toNat f'.visible i = pageAt ps.toNat f.visible i) ∧
                pageResult (pageAt ps.toNat f'.visible page.toNat) = some a ∧
                slotOf (footer (pageAt ps.toNat f'.visible page.toNat)) c.slot = (0, 0) ∧
                inertB (pageAt ps.toNat f'.visible page.toNat) a = true ∧
                (pageAt ps.toNat f'.visible page.toNat).extract 0 newLen.toNat =
                  d0.extract 0 newLen.toNat ∧
                CrashSafe (FileIn s.blob.val.id nm (· = f'.visible)) w'
          | .Err _ => CrashSafe (FileIn s.blob.val.id nm
              (ShrunkCut f ps.toNat page.toNat (ShrinkStep d0 c newLen newCrc))) w'
        panic := False
        crash := fun w' => CrashSafe (FileIn s.blob.val.id nm
          (ShrunkCut f ps.toNat page.toNat (ShrinkStep d0 c newLen newCrc))) w'
        div := False } w := by
  rw [sync_shrunk_page_eq]
  refine wp_shrunkPage (hs := []) (ks := []) page ps newLen newCrc hh hrel (Buf.bufs_nil w)
    (fun _ h => nomatch h) hfit hd0 hpre _
    (fun _ h => h) (fun _ _ _ _ _ _ _ _ h => h) (fun w' f' _ _ _ hh' hrel' hsw => ?_)
  obtain ⟨h1, h2, h3, h4⟩ := Retired.facts hc hpos hle hcrc hsw.2.2
  exact ⟨rfl, rfl, f', hh', hrel', hsw.1, hsw.2.1, h1, h2, h3, h4,
    (hrel'.crashSafe_iff hh'.plain).mpr fun _ hcut => hrel'.cuts_clean hcut⟩

end headline

end Commonware.Proofs.PagedShrink
