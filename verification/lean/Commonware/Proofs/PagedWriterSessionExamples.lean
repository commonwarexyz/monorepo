import Commonware.Proofs.PagedWriterSessionRecovers
import Commonware.Proofs.PagedWriterOpenExamples

/-!
# The premises of the session headline hold together

One world for all premises of `session_recovers` at once, for any durable bytes `c0` that
leave room for one page inside the file limit, any cache with a nonzero page size, and any
data that leaves less than a page buffered.

```text
 disk     one file: linked under nm, committed, settled, bytes c0, empty log, a live handle
 world    nothing pending, nothing done, the cells hold the id counter of the cache
 blob     handle 0, dropped by Blob.close
 call     session(blob, c0.size, capacity 0, cache_ref, buffer_size, read_options, data)
```

`exWorld`, `exFile` and `exWorld_held` are those of `PagedWriterOpenExamples.lean`.
-/

namespace Commonware.Proofs.PagedSession

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedBuild Commonware.Proofs.PagedRead
open Commonware.Proofs.PagedOpen (OpenEnv exFile exWorld exWorld_held ex_counter)
open Commonware.Proofs.PagedTip (un nextMul)

/-- Capacity 0 meets the capacity bound: it rounds to 0. -/
theorem ex_cap (ps : Nat) : nextMul (un (0 : Usize)) ps < 2 ^ 64 := by
  have h0 : nextMul (un (0 : Usize)) ps = 0 := by simp [nextMul]
  rw [h0]
  decide

/--
Every premise of `session_recovers` holds in the example world, so its conclusion does: the
session never panics and ends, after Ok every crash content recovers to exactly the valid
data of `c0` followed by `data`, and otherwise to bytes that start with the valid data of `c0`.
What stays a premise is about values only: the room for one page, the page size, the weak
counter (`ex_counter` shows one) and the length of the data.
-/
theorem ex_session
    (nm : BlobName) (c0 : Bytes) (cr : cache.CacheRef)
    (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0)
    (hfit : c0.size + (psC cr + 12) + dataOffset ≤ fileMax) (cs : List CellSlot)
    (m : Commonware.Weak.Mem Val) (vs : Commonware.Weak.Views) (x : U64)
    (hid : (exWorld nm c0 cs m vs).WeakCounter (OpenEnv.counter cr).id x)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions)
    (data : Array U8) (hdata : validLen (psC cr) c0 % psC cr + data.size < psC cr) :
    wp (session (⟨0⟩ : Blob) c0.size.toUInt64 0 cr buf o data)
      { ok := fun r w' =>
          match r with
          | .Ok s =>
            (∃ f', w'.disk.handle? s.blob.val.id = some f' ∧
              dataOf w' s f' = validData (psC cr) c0 ++ data) ∧
            CrashSafe (FileIn 0 nm fun c =>
              ∀ k, Exact nm (psC cr) (validData (psC cr) c0 ++ data) k c) w'
          | .Err _ => CrashSafe (FileIn 0 nm fun c =>
              ∀ k, Starts nm (psC cr) (validData (psC cr) c0) k c) w'
        panic := False
        crash := fun w' => CrashSafe (FileIn 0 nm fun c =>
          ∀ k, Starts nm (psC cr) (validData (psC cr) c0) k c) w'
        div := False } (exWorld nm c0 cs m vs) :=
  session_recovers (f := exFile nm c0) rfl (exWorld_held nm c0 cs m vs) rfl c0.size.toUInt64
    (toNat_toUInt64 (by unfold fileMax dataOffset at hfit; omega)) 0 cr hps0 (ex_cap _) hfit
    hid buf o data hdata

/-- The empty append meets the premise on the data for every nonzero page size. -/
theorem ex_data (ps : Nat) (hps : 0 < ps) (c0 : Bytes) :
    validLen ps c0 % ps + (#[] : Array U8).size < ps := by
  have := Nat.mod_lt (validLen ps c0) hps
  simpa using this

/-- The restart world of `RecoverStep` exists for every content inside the limit: the example
world, with the weak counter `Atomic::new(x)` makes (`ex_counter`). So `Starts` and `Exact`
are statements about at least one run of `recover` for each such content. -/
theorem ex_restart (nm : BlobName) (c : Bytes) (cr : cache.CacheRef) (x : U64) :
    ∃ m vs, (exWorld nm c [] m vs).pending = [] ∧
      Held 0 (exFile nm c) nm (exWorld nm c [] m vs) ∧
      (exFile nm c).log = [] ∧ (exFile nm c).durable = c ∧
      (exWorld nm c [] m vs).WeakCounter (OpenEnv.counter cr).id x := by
  obtain ⟨m, vs, h⟩ := ex_counter nm c [] cr x
  exact ⟨m, vs, rfl, exWorld_held nm c [] m vs, rfl, rfl, h⟩

end Commonware.Proofs.PagedSession
