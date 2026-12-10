import Commonware.Proofs.PagedWriterOpenNew

/-!
# The hypotheses of `open_spec` are satisfiable together

One world for all premises of `open_spec` about the storage model at once, for any durable
bytes `c0` inside the file limit.

```text
 disk     one file: linked under nm, committed, settled, bytes c0, empty log, a live handle
 world    nothing pending, nothing done, any oracle
 blob     handle 0, dropped by Blob.close (blobDropSafe_close)
 call     open(blob, c0.size, capacity 0, cache_ref)
```

What stays a premise: a nonzero page size of the cache, and a weak counter at the place of
its id counter (`ex_counter` shows one: the location `Atomic::new(x)` makes there).
-/

namespace Commonware.Proofs.PagedOpen

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedBuild Commonware.Proofs.PagedRead
open Commonware.Proofs.PagedTip (un nextMul)

/-- A file with durable bytes `c0`, an empty log and a live handle. -/
def exFile (nm : BlobName) (c0 : Bytes) : File :=
  { name := some nm, version := some 0, durable := c0, log := [], base := 0, link := .settled,
    tentative := false, lease := .held }

/-- An idle world whose disk holds that one file, with the cells `cs`, the weak memory `m` and
the task views `vs`. -/
def exWorld (nm : BlobName) (c0 : Bytes) (cs : List CellSlot)
    (m : Commonware.Weak.Mem Val := .empty) (vs : Commonware.Weak.Views := []) : World :=
  { disk := ⟨[exFile nm c0], []⟩, pending := [], done := [], next := 0, tape := fun _ => 0,
    pos := 0, trace := [], cells := cs, weak := m, views := vs }

theorem one_file {f g : File} {i : Nat} (h : [f][i]? = some g) : i = 0 ∧ g = f := by
  cases i with
  | zero => exact ⟨rfl, (Option.some.inj h).symm⟩
  | succ k => simp at h

/-- The example world is fresh and well formed and handle 0 is a plain handle of the file. -/
theorem exWorld_held (nm : BlobName) (c0 : Bytes) (cs : List CellSlot)
    (m : Commonware.Weak.Mem Val := .empty) (vs : Commonware.Weak.Views := []) :
    Held 0 (exFile nm c0) nm (exWorld nm c0 cs m vs) := by
  refine ⟨⟨fun x hx => (nomatch hx), fun p hp => (nomatch hp)⟩, ⟨?_, ?_, ?_⟩,
    ⟨rfl, rfl, rfl, rfl, rfl⟩⟩
  · intro i j f g n hf hg _ _
    rw [(one_file hf).1, (one_file hg).1]
  · intro id f k hf hl
    rw [(one_file hf).2] at hl
    cases hl
  · intro i f hf hv
    rw [(one_file hf).2] at hv
    cases hv

/-- The destructor of the blob handle: `Blob.close`, the drop of the last handle. -/
local instance exDrop : core.marker.Destruct Blob := ⟨Blob.close⟩

/--
Every premise of `open_spec` about the storage model holds in the example world when its
weak memory holds the id counter of the cache, so its conclusion does: `open` on that world never
panics and ends, leaves `OpenSafe` in every crash state of an error or a crash, and returns
an `Opened` writer whose id is the counter value.
-/
theorem ex_open
    (nm : BlobName) (c0 : Bytes) (hfit : c0.size + dataOffset ≤ fileMax)
    (cr : cache.CacheRef) (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0) (cs : List CellSlot)
    (m : Commonware.Weak.Mem Val) (vs : Commonware.Weak.Views) (x : U64)
    (hid : (exWorld nm c0 cs m vs).WeakCounter (OpenEnv.counter cr).id x) :
    wp (Writer_Recovering.«open».closure_0 (⟨0⟩ : Blob) c0.size.toUInt64 0 cr)
      (openPost ⟨0⟩ nm cr c0 x) (exWorld nm c0 cs m vs) :=
  open_spec blobDropSafe_close (f := exFile nm c0) rfl (exWorld_held nm c0 cs m vs) rfl
    c0.size.toUInt64 (toNat_toUInt64 (by unfold fileMax dataOffset at hfit; omega)) 0 cr hps0
    (by
      have h0 : nextMul (un (0 : Usize)) (WriterEnv.pageSizeOf cr).val.toNat = 0 := by
        simp [nextMul]
      rw [h0]; decide)
    hfit hid

/-- The example world has a weak counter that holds `x` at the place of the id counter of the
cache, for some weak memory and views: those `Atomic::new(x)` leaves when it makes that
location (`Sync.Weak.wp_new_weakCounter`). -/
theorem ex_counter (nm : BlobName) (c0 : Bytes) (cs : List CellSlot) (cr : cache.CacheRef)
    (x : U64) :
    ∃ m vs, (exWorld nm c0 cs m vs).WeakCounter (OpenEnv.counter cr).id x := by
  -- The creation in a world with that many slots of the weak memory before it.
  let w0 := exWorld nm c0 cs ⟨List.replicate (OpenEnv.counter cr).id none, [], 0⟩ []
  have hlen : w0.weak.locs.length = (OpenEnv.counter cr).id := List.length_replicate ..
  have hw := Commonware.Sync.Weak.wp_new_weakCounter (w := w0) x
    (Q := ⟨fun _ _ => ∃ m vs, (exWorld nm c0 cs m vs).WeakCounter (OpenEnv.counter cr).id x,
      False, fun _ => False, False⟩) fun w1 hc hs => by
      rw [hlen] at hc
      obtain ⟨⟨m, vs, rfl⟩, -, -⟩ := hs
      exact ⟨m, vs, hc.congr rfl rfl⟩
  revert hw
  unfold wp
  generalize M.result _ _ = o
  cases o <;> intro h <;> first | exact h | exact h.elim

end Commonware.Proofs.PagedOpen
