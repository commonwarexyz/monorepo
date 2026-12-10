import Commonware.Proofs.PagedWriterOpen

/-!
# `From<Recovery>` and `Writer::new`

`From<Recovery<B>> for Writer<B>` copies every field (`from_eq`), so every statement about a
recovery writer holds for the append writer it becomes. `Writer::new` is `Recovery::open`
followed by that copy (`new_eq`), so it has the contract of `open`.

```text
 Recovery::open   ->  Writer<B, Recovering>  s0     Opened b nm cr c0 s0 w'
 .into()          ->  Writer<B, Append>      toAppend s0, same fields, same world
```
-/

namespace Commonware.Proofs.PagedOpen

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedBuild
open Commonware.Proofs.PagedTip (un nextMul)

/-! ## The field copy keeps the invariant -/

/--
Target 3, first part. The append writer that `From<Recovery>` returns satisfies the writer
invariant in the same world for the same ghost. No hypotheses: the conversion copies the
fields and runs no I/O (`from_eq`).
-/
theorem inv_toAppend {s : Writer Blob Recovering} {w : World} {g : Ghost}
    (h : Inv s w g) : Inv (toAppend s) w g :=
  ⟨h.held, h.rel,
    ⟨h.shape.ps_pos, h.shape.tip, h.shape.tip_ps, h.shape.tip_off, h.shape.ds_none⟩,
    ⟨h.vis.size, h.vis.part⟩, h.K_le, h.snap_eq, h.dur, h.dur_part, h.ds_dirty,
    h.ds_clean, h.alive, h.out⟩

/-- The converse: the invariant of the append writer is the invariant of the recovery
writer it came from. -/
theorem inv_ofAppend {s : Writer Blob Recovering} {w : World} {g : Ghost}
    (h : Inv (toAppend s) w g) : Inv s w g :=
  ⟨h.held, h.rel,
    ⟨h.shape.ps_pos, h.shape.tip, h.shape.tip_ps, h.shape.tip_off, h.shape.ds_none⟩,
    ⟨h.vis.size, h.vis.part⟩, h.K_le, h.snap_eq, h.dur, h.dur_part, h.ds_dirty,
    h.ds_clean, h.alive, h.out⟩

/-- Valid full pages below `current_page` are the same statement for both writers. -/
theorem allFull_toAppend {s : Writer Blob Recovering} {v : Bytes} :
    AllFull (toAppend s) v ↔ AllFull s v := Iff.rfl

/-- `From<Recovery>` as a computation: it returns the copy in the same world, so the writer
invariant transfers for the same ghost. The durable length is that of the same ghost, and
valid pages stay valid (`AllFull`). It cannot crash, fail or panic. -/
theorem from_spec {s : Writer Blob Recovering} {w : World} {g : Ghost}
    (h : Inv s w g) :
    wp (Writer_Append.From_commonware_runtime_utils_buffer_paged_writer_Writer.«from» s)
      { ok := fun s' w' => w' = w ∧ s' = toAppend s ∧ Inv s' w' g ∧
          PagedInv.sizeOf s' = PagedInv.sizeOf s ∧
          syncedLen (psOf s) g ≤ syncedLen (psOf s') g ∧
          (AllFull s g.f.visible → AllFull s' g.f.visible) } w := by
  rw [from_eq, wp_pure]
  exact ⟨rfl, rfl, inv_toAppend h, rfl, Nat.le_refl _, fun hf => hf⟩

/-! ## `Writer::new` -/

/--
The postcondition of `Writer::new`: that of `open`, for the append writer with the fields of
the recovery writer `open` returned. Ok: the writer is `Opened`, its id is the value `x` the
weak counter of the cache held, and the counter holds the successor. Error or crash:
`OpenSafe` in
every crash state. No panic, no divergence.
-/
def newPost (b : Blob) (nm : BlobName) (cr : cache.CacheRef) (c0 : Bytes) (x : U64) :
    Post (RRes (Writer Blob Append)) where
  ok r w' :=
    match r with
    | .Ok s => ∃ s0, s = toAppend s0 ∧ Opened b nm cr c0 s0 w' ∧ s0.id = x ∧
        w'.WeakCounter (OpenEnv.counter cr).id (Commonware.Sync.Atomic.wrapAdd x 1)
    | .Err _ => CrashSafe (FileIn b.id nm (OpenSafe (WriterEnv.pageSizeOf cr).val.toNat c0)) w'
  panic := False
  crash w' := CrashSafe (FileIn b.id nm (OpenSafe (WriterEnv.pageSizeOf cr).val.toNat c0)) w'
  div := False

/--
`Writer::new` on the model blob has the contract of `Recovery::open` (`open_spec`).

Premises: those of `open_spec`, with the same meaning.

Outcomes.
- Ok: the append writer with the fields of an `Opened` recovery writer, whose id is the
  counter value `x`. Err: every crash state holds the blob with bytes `OpenSafe` allows.
- Panic: never.
- Crash: every crash state holds the blob with bytes `OpenSafe` allows.
- Divergence: never.
-/
theorem new_spec
    [core.marker.Destruct Blob] (hdrop : BlobDropSafe) {w : World}
    {b : Blob} {f : File} {nm : BlobName} (hi : w.pending = []) (hh : Held b.id f nm w)
    (hlog : f.log = []) (size : U64) (hsize : size.toNat = f.durable.size) (cap : Usize)
    (cr : cache.CacheRef) (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0)
    (hcap : nextMul (un cap) (WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    (hfit : f.durable.size + dataOffset ≤ fileMax) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) :
    wp (Writer_Append.new.closure_0 b size cap cr) (newPost b nm cr f.durable x) w := by
  rw [new_eq, ← open_eq, wp_onDrop, wp_bind]
  refine wp_mono (open_spec hdrop hi hh hlog size hsize cap cr hps0 hcap hfit hid)
    (fun r w' h => ?_) id (fun _ h => h) id
  cases r with
  | Ok s =>
    rw [Post.bind_ok, wp_pure]
    exact ⟨s, rfl, h⟩
  | Err e =>
    rw [Post.bind_ok, wp_pure]
    exact h

/--
After an Ok `Writer::new`, on every blob, the append writer satisfies the writer invariant
for a ghost with the name of the blob. A read sees `openImage`, that is the only crash
content, and the whole recovered length is durable. The pages below `current_page` are valid
full pages (`AllFull`) exactly when the pages below the last valid page of `c0` were
(`PrefixFull`). No hypotheses beyond `Opened`.
-/
theorem new_inv {b : Blob} {nm : BlobName} {cr : cache.CacheRef} {c0 : Bytes}
    {s0 : Writer Blob Recovering} {w' : World} (h : Opened b nm cr c0 s0 w') :
    ∃ g, Inv (toAppend s0) w' g ∧ g.nm = nm ∧
      g.f.visible = openImage (psOf (toAppend s0)) c0 ∧
      (∀ c, Cuts g.f c → c = g.f.visible) ∧
      syncedLen (psOf (toAppend s0)) g = PagedInv.sizeOf (toAppend s0) ∧
      (AllFull (toAppend s0) g.f.visible ↔ PrefixFull (psOf (toAppend s0)) c0) := by
  obtain ⟨g, hinv, hnm, hvis, hcuts, hlen, hfull⟩ := h.inv
  exact ⟨g, inv_toAppend hinv, hnm, hvis, hcuts, hlen, hfull⟩

end Commonware.Proofs.PagedOpen
