import Commonware.Proofs.PagedWriterBuildLaws
import Commonware.Proofs.PagedWriterCrash

/-!
# The extracted page builder, the storage model and validation in one statement

```text
 Writer::to_physical_pages(empty, payload, true, flushed, Some(c))    extracted
        |  a new handle showing the physical page: payload, zeros, record that keeps c
        v
 Blob::write_at(offset, page, options).await                          extracted class, model blob
        |  crash: any subset of the page landed.  Ok or Err: closure law
        v
 every crash state of every world this can leave
        |  the page at offset is a torn rewrite of the durable page d0 that keeps c
        v
 Checksum::validate_page(page) = Some(c) or the other slot when it verifies    extracted
```

The three extracted functions appear in one kernel-checked theorem. The buffers are handles
into the memory of the world: the list of full pages is a handle that shows no byte, and the
page is what the handle `to_physical_pages` returns shows (`to_physical_pages_partial_wp`).
What it does not contain is the code of `flush_internal` between the two calls: the arguments
are premises here (`hext`, `hdirty`, the offset, `durable = Some(c)`). The flush itself is
`PagedInv.flush_partial_wp`.
-/

namespace Commonware.Proofs.Paged

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.PagedImage Commonware.Proofs.PagedBuild

variable {Phase : Type} {w : World} {f : File} {nm : BlobName}

/--
Crash closure of a partial-page flush, from the extracted page builder to the model blob.
`d0` is the durable physical page, which `validate_page` accepts with checksum `c`. The
program builds the page with the extracted `to_physical_pages` (no full page, durable
checksum `c`) and submits it with the extracted `Blob::write_at`. If every crash state before
holds a torn rewrite of `d0` that keeps `c`, so does every crash state of every world the
program can leave: crash, Ok or error. Neither call panics. The program always terminates.

Premises: an idle fresh world, a well formed disk, a plain handle, `hsz` (the durable page has
the physical page size), the list of full pages `fp` is a valid handle next to `hs` that
shows no byte, `hlt` and `hdirty` (the partial page is shorter than a page, as
`Buffer::partial` asserts, and dirty), `hext` (the buffered page starts with the durable
bytes), `hr` (the page is inside the file limit).
-/
theorem partial_flush_crashSafe (hi : w.pending = []) (hf : w.Fresh) (hwf : w.disk.WellFormed)
    (self : Writer Blob Phase) (hp : Plain w.disk self.blob.val.id f nm) (d0 : Array U8)
    (hd0 : d0.size < 2 ^ 64) (c : ActiveChecksum)
    (hc : Checksum.validate_page d0 = pure (some c))
    (hsz : d0.size = (WriterEnv.pageSizeOf self.cache_ref).val.toNat + 12)
    {hs : List Buf.Handle} (fp : commonware_runtime.iobuf.bufs.IoBufs)
    (hfp : Buf.Bufs w (.bufs fp :: hs)) (hv : Buf.view w (.bufs fp) = some #[])
    (payload : Array U8)
    (hlt : payload.size < (WriterEnv.pageSizeOf self.cache_ref).val.toNat)
    (flushed : Option ActiveChecksum)
    (hdirty : dirtyB 0 (core.slice.raw_len payload) flushed = true)
    (hext : ∀ i : Nat, i < c.len.toNat → payload[i]? = d0[i]?) (offset : U64)
    (hr : offset.toNat + dataOffset + d0.size ≤ fileMax)
    (options : commonware_runtime.WriteOptions)
    (hpre : CrashSafe (PageIn self.blob.val.id nm offset.toNat d0.size (Kept d0 c)) w) :
    wp (do
        let pages ← Writer.to_physical_pages self fp payload true flushed (some c)
        let fut ← commonware_runtime.Blob.write_at self.blob offset pages.1 options
        Future.await fut)
      { ok := fun _ w' => CrashSafe (PageIn self.blob.val.id nm offset.toNat d0.size (Kept d0 c)) w'
        crash := CrashSafe (PageIn self.blob.val.id nm offset.toNat d0.size (Kept d0 c)) } w := by
  rw [wp_bind]
  refine wp_mono (to_physical_pages_partial_wp self fp payload flushed (some c) hfp hv hlt hdirty)
    ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro ⟨io, a⟩ w' ⟨-, hb', hv', -, -, ⟨hdisk, hpend, hdone, hnext, -⟩, -, -⟩
  -- The page builder touched buffer memory only: the requests and the disk are those of `w`.
  have hf' : w'.Fresh :=
    ⟨by rw [hdone, hnext]; exact hf.done, by rw [hpend, hnext]; exact hf.pending⟩
  have hpre' : CrashSafe (PageIn self.blob.val.id nm offset.toNat d0.size (Kept d0 c)) w' :=
    fun d hd => hpre d ((crashStates_congr hdisk hpend d).mp hd)
  refine write_page_image_crashSafe (by rw [hpend]; exact hi) hf' (by rw [hdisk]; exact hwf)
    (by rw [hdisk]; exact hp) d0 hd0 c hc _ hsz payload (Nat.le_of_lt hlt) hext offset hr io ?_
    options hpre'
  show wp (pure io) _ w'
  rw [wp_pure]
  exact ⟨⟨_, hb'⟩, hv', rfl, rfl, rfl, rfl⟩

/--
The same program, read by recovery. In every crash state of every world the flush can leave,
the blob is still linked, the physical page is whole, and the extracted `validate_page`
returns a checksum: the durable one `c`, or the content of the other slot when it verifies.
Same premises as `partial_flush_crashSafe`.
-/
theorem partial_flush_recoverable (hi : w.pending = []) (hf : w.Fresh)
    (hwf : w.disk.WellFormed) (self : Writer Blob Phase) (hp : Plain w.disk self.blob.val.id f nm)
    (d0 : Array U8) (hd0 : d0.size < 2 ^ 64) (c : ActiveChecksum)
    (hc : Checksum.validate_page d0 = pure (some c))
    (hsz : d0.size = (WriterEnv.pageSizeOf self.cache_ref).val.toNat + 12)
    {hs : List Buf.Handle} (fp : commonware_runtime.iobuf.bufs.IoBufs)
    (hfp : Buf.Bufs w (.bufs fp :: hs)) (hv : Buf.view w (.bufs fp) = some #[])
    (payload : Array U8)
    (hlt : payload.size < (WriterEnv.pageSizeOf self.cache_ref).val.toNat)
    (flushed : Option ActiveChecksum)
    (hdirty : dirtyB 0 (core.slice.raw_len payload) flushed = true)
    (hext : ∀ i : Nat, i < c.len.toNat → payload[i]? = d0[i]?) (offset : U64)
    (hr : offset.toNat + dataOffset + d0.size ≤ fileMax)
    (options : commonware_runtime.WriteOptions)
    (hpre : CrashSafe (PageIn self.blob.val.id nm offset.toNat d0.size (Kept d0 c)) w)
    (w' : World)
    (hleft : (∃ r, M.result (do
        let pages ← Writer.to_physical_pages self fp payload true flushed (some c)
        let fut ← commonware_runtime.Blob.write_at self.blob offset pages.1 options
        Future.await fut) w = .ok r w') ∨ M.result (do
        let pages ← Writer.to_physical_pages self fp payload true flushed (some c)
        let fut ← commonware_runtime.Blob.write_at self.blob offset pages.1 options
        Future.await fut) w = .crash w')
    (d : Disk) (hd : crashStates w' d) :
    ∃ g, d.files[self.blob.val.id]? = some g ∧ g.name = some nm ∧
      offset.toNat + d0.size ≤ g.durable.size ∧
      ∀ w'' : World,
        wp (Checksum.validate_page (g.durable.extract offset.toNat (offset.toNat + d0.size)))
          { ok := fun res v => v = w'' ∧ ∃ c', res = some c' ∧
              (c' = c ∨ (c'.slot = otherSlot c.slot ∧
                SlotVerifies (g.durable.extract offset.toNat (offset.toNat + d0.size)) c'.slot ∧
                slotOf (footer (g.durable.extract offset.toNat (offset.toNat + d0.size)))
                  c'.slot = (c'.len, c'.crc))) } w'' := by
  have h := partial_flush_crashSafe hi hf hwf self hp d0 hd0 c hc hsz fp hfp hv payload hlt
    flushed hdirty hext offset hr options hpre
  unfold wp at h
  have hs : CrashSafe (PageIn self.blob.val.id nm offset.toNat d0.size (Kept d0 c)) w' := by
    rcases hleft with ⟨r, hres⟩ | hres
    · rw [hres] at h
      exact h
    · rw [hres] at h
      exact h
  exact crashSafe_kept_validates hd0 hc hs d hd

end Commonware.Proofs.Paged
