import Commonware.Proofs.FixedJournalR3PubPending
import Commonware.Proofs.PagedWriterBuild

/-!
# A rewrite of the tip page that keeps no durable checksum loses the durable page

`NamesKept` (FixedJournalR3PubPending.lean) asks that no backing of a blob by name is lost,
for every length. A writer that is not `Flushed` rewrites its tip page when it syncs, and
`WrOf` does not tie the checksum that the rewrite keeps (`durable_page_state`) to the
durable page on the blob. In a `Dirty` state whose ghost has no durable partial page at the
tip (`K = current_page`, `dpage = none`) the invariant forces `durable_page_state = none`
(`Inv.ds_dirty`) and says nothing of that page in a crash state (`Dur`). With `none` the
rewrite carries the record of `Checksum::new`, whose second slot is zero (writer.rs
`to_physical_pages`, `to_physical_pages_partial_wp`).

```text
 durable page   [1, 0, 0, 0] ++ slot 1 (0, 0) ++ slot 2 (1, crc32 [1])     backs 1 byte
 rewrite        [1, 2, 0, 0] ++ slot 1 (2, crc32 [1, 2]) ++ slot 2 (0, 0)  tip [1, 2]
 torn           only the six bytes of slot 2 land: both slots are zero     backs nothing
```

The disk part is checked here: every crash state of `w0` backs one byte of the blob
(`w0_backs`), and with the write of the rewrite in flight a crash state backs none
(`cut_loses`), so `NamesKept` fails between the two worlds (`not_namesKept`). The writer
of that blob with the tip `[1, 2]`, `partial_page_state` the checksum of slot 2,
`durable_page_state` unset and the state `Dirty` meets `WrOf` with `D = 0`, and its sync
issues exactly this write: `has_flush_work` holds (the tip has 2 bytes, the flushed checksum
covers 1), the state is not `Clean` so `durable_page_state` stays unset, and
`SyncState::write_at` in the `Dirty` state issues the write without SYNC. In the join an
oracle answer other than 0 leaves that poll Pending with the write in flight, and the yield
after it crashes on answer 1. `SyncJoinLaw` therefore asks every writer to be `Flushed`: a
flushed writer has no flush work, so its sync writes nothing.
-/

namespace Commonware.Proofs.FixedJournal.R3Pub.PendingCheck

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Paged Commonware.Proofs.PagedImage
open Commonware.Proofs.FixedJournal.LawsW (BlobBacked)
open Commonware.Proofs.PagedJournal (ValidPrefix)
open Commonware.Proofs.PagedInv (pageAt)
open commonware_runtime.utils.buffer.paged (Checksum ActiveChecksum)

/-! ## The pages -/

/-- The record of the durable page: slot 1 zero, slot 2 covering one byte. -/
def durRecord : Checksum := ⟨0, 0, 1, Std.crc32 #[1]⟩

/-- A durable partial page for a logical page size of 4: one payload byte, protected by
slot 2. -/
def durPage : Array U8 := #[1, 0, 0, 0] ++ recordBytes durRecord

/-- The checksum `validate_page` returns for `durPage`. -/
def durSum : ActiveChecksum := ⟨.Second, 1, Std.crc32 #[1]⟩

/-- The page that a flush of the tip `[1, 2]` writes when `durable_page_state` is unset. -/
def newPage : Array U8 := pageImage 4 #[1, 2] (PagedBuild.oldP none)

/-- A cut that lands the six bytes of slot 2 and nothing else. -/
def slot2 : Nat → Bool := fun i => decide (10 ≤ i)

/-- The page after a crash that cut the write of `newPage` over `durPage` with `slot2`. -/
def tornPage : Array U8 := writeMasked durPage 0 newPage slot2 0

theorem durPage_size : durPage.size = 16 := by simp [durPage]

theorem newPage_size : newPage.size = 16 := by
  simp [newPage, pageImage]

theorem durPage_footer : footer durPage = durRecord := by
  simp [footer, durPage, Array.extract_append, Array.extract_eq_empty_of_le,
    Array.extract_eq_self_of_le, decodeRecord_recordBytes]

theorem durPage_prefix : durPage.extract 0 1 = #[1] := by
  simp [durPage, Array.extract_append, Array.extract_eq_empty_of_le]

/-- The durable page validates to its slot 2. -/
theorem durPage_result : pageResult durPage = some durSum := by
  simp [pageResult, durPage_size, durPage_footer, authSlot, durRecord, checkSlot, slotOf,
    durPage_prefix, durSum]

theorem pageAt_durPage : pageAt 4 durPage 0 = durPage := by
  simp only [pageAt, Nat.zero_mul, Nat.zero_add, Nat.one_mul]
  exact Array.extract_eq_self_of_le (by rw [durPage_size]; decide)

/-- The durable page backs its one byte. -/
theorem durPage_backs : ValidPrefix 4 durPage 1 := by
  refine ⟨fun i hi => absurd hi (by simp), fun _ => ⟨by rw [durPage_size]; decide, durSum, ?_, ?_⟩⟩
  · rw [pageAt_durPage, durPage_result]
  · decide

/-- The torn page: the payload byte, then fifteen zero bytes. -/
theorem tornPage_eq : tornPage = #[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] := by
  apply Bytes.ext_getD
  · rw [tornPage, size_writeMasked, durPage_size, newPage_size]
    decide
  · intro i
    rw [tornPage, getD_writeMasked, newPage_size]
    by_cases h16 : i < 16
    · have hi : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨ i = 8 ∨
          i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 := by omega
      rcases hi with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
          rfl | rfl | rfl | rfl <;>
        simp [slot2, durPage, newPage, pageImage, recordImage, slotImage, recordBytes,
          slotBytes, durRecord, Commonware.Std.beBytes, Array.getD_eq_getD_getElem?, newLen,
          PagedBuild.oldP]
    · split
      · rename_i h
        exact absurd h.2.1 (by omega)
      · rw [Bytes.getD_of_le (by rw [durPage_size]; omega), Bytes.getD_of_le (by simp; omega)]

/-- The torn page validates to nothing: both slots have length 0. -/
theorem tornPage_result : pageResult tornPage = none := by
  rw [tornPage_eq]
  rfl

theorem pageAt_tornPage : pageAt 4 tornPage 0 = tornPage := by
  simp only [pageAt, Nat.zero_mul, Nat.zero_add, Nat.one_mul]
  exact Array.extract_eq_self_of_le (by rw [tornPage_eq]; decide)

/-- The torn page backs no byte. -/
theorem tornPage_not_backs : ¬ ValidPrefix 4 tornPage 1 := by
  rintro ⟨-, h⟩
  obtain ⟨-, x, hx, -⟩ := h (by decide)
  rw [show (1 : Nat) / 4 = 0 from rfl, pageAt_tornPage, tornPage_result] at hx
  cases hx

/-! ## The worlds -/

/-- The name of the blob. -/
def nm : BlobName := ⟨"j", #[0]⟩

/-- The blob: `durPage` durable, nothing logged, open. -/
def file0 : File :=
  { name := some nm, version := some 0, durable := durPage, log := [], base := 0,
    link := .settled, tentative := false, lease := .held }

/-- The world of the call: the blob and nothing pending. -/
def w0 : World := { World.init with disk := ⟨[file0], ["j"]⟩ }

/-- The write of the rewrite, without SYNC: `SyncState::write_at` in the `Dirty` state. -/
def req : Request := .write 0 0 newPage false

/-- Every crash state of `w0` backs one byte of the blob. -/
theorem w0_backs : CrashSafe (BlobBacked 4 nm 1) w0 := by
  intro d hd
  rw [crashStates_idle rfl] at hd
  obtain ⟨c, hc, h2⟩ := Disk.crashed_settled_file (i := 0) (f := file0) hd rfl rfl rfl rfl
  have hc' : c = durPage := (crashContents_nil _ _).mp hc
  subst hc'
  exact ⟨0, _, h2, rfl, durPage_backs⟩

/-- A crash with the write of the rewrite in flight leaves a state that backs no byte. -/
theorem cut_loses : ∃ d, crashStates (w0.cutAt req) d ∧ ¬ BlobBacked 4 nm 1 d := by
  have hlog : w0.disk.interrupt req (fun _ => 0) =
      w0.disk.logMuts 0 [.write 0 newPage false] :=
    Disk.interrupt_write_plain (f := file0) rfl 0 newPage false
      (by rw [newPage_size]; decide) (by rw [newPage_size]; decide) _
  refine ⟨(w0.disk.logMuts 0 [.write 0 newPage false]).crash (fun _ _ => ⟨slot2, 0⟩)
      (fun _ => 0) (fun _ => false) [],
    (crashStates_cutAt rfl req _).mpr ⟨fun _ => 0, by rw [hlog]; exact ⟨_, _, _, _, rfl⟩⟩, ?_⟩
  rintro ⟨id, g, hg, -, hv⟩
  have hfiles : ((w0.disk.logMuts 0 [.write 0 newPage false]).crash (fun _ _ => ⟨slot2, 0⟩)
      (fun _ => 0) (fun _ => false) []).files =
      [{ name := some nm, version := some 0, durable := tornPage, log := [], base := 0,
         link := .settled, tentative := false, lease := .absent }] := rfl
  rw [hfiles] at hg
  match id, hg with
  | 0, hg =>
    cases hg
    exact tornPage_not_backs hv

/-- `NamesKept` fails between `w0` and the crash with the write of the rewrite in flight. -/
theorem not_namesKept : ¬ NamesKept 4 w0 (w0.cutAt req) := fun h => by
  obtain ⟨d, hd, hnb⟩ := cut_loses
  exact hnb (h nm 1 w0_backs d hd)

end Commonware.Proofs.FixedJournal.R3Pub.PendingCheck
