import Commonware.Proofs.PagedWriterInv
import Commonware.Proofs.PagedTipLawsAppend
import Commonware.Std.BufferLawsGuar

/-!
# The invariant of the paged writer through the tip laws

The steps of the writer that change the tip buffer without I/O, through the laws of the tip
(`PagedTip.Laws`): `Writer::size`, `Writer::try_append` and the invariant under a longer tip.
-/

namespace Commonware.Proofs.PagedInv

open Commonware Commonware.Runtime Commonware.Glue Commonware.Buf
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedTip (un uz)
open Commonware.Proofs.PagedTip.Laws (Rest wp_seq)

/-- An awaited request of the storage model writes no cell. -/
theorem keeps_after (fp : List Nat) (w : World) (r : Request) : Keeps fp w (w.after r) :=
  keeps_of_cells rfl

/-! ## What the writer holds -/

section content

variable {Phase : Type}

/--
`Writer::size` returns the logical length.

Premises: the tip starts at `current_page` (`hoff`) and the length fits `u64` (`h64`).

Outcomes. An equation, also for the generated buffers: `Buffer::size` reads only the fields
`offset` and `len`, no buffer memory.
- ok: the length, in every world. No `Err`.
- panic: none under `h64`. Without it the Rust panics with "buffer size overflow".
- crash, div: none. No I/O, no loop.
-/
theorem size_spec (s : Writer Blob Phase) (hoff : s.buffer.offset.toNat = cpOf s * psOf s)
    (h64 : sizeOf s < 2 ^ 64) :
    ∃ v : U64, Writer.size s = pure v ∧ v.toNat = sizeOf s := by
  have hlen : s.buffer.offset.toNat + un s.buffer.len = sizeOf s := by
    rw [sizeOf, hoff]
  refine ⟨s.buffer.offset + s.buffer.len.val, ?_, ?_⟩
  · unfold Writer.size
    simp only [PagedTip.size_eq, hlen, h64, ite_true, bind_pure]
  · rw [PagedTip.size_toNat _ (by rw [hlen]; exact h64), hlen]


/-- While the tip page is page `K`, a durable partial page means a partial page was flushed,
and the flushed checksum covers at least the durable bytes. -/
theorem Inv.part_of_dur {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g)
    (hK : g.K = cpOf s) {d0 : Bytes} {a : ActiveChecksum} (hd : g.dpage = some (d0, a)) :
    ∃ p, s.partial_page_state = some p ∧ a.len.toNat ≤ p.len.toNat := by
  cases hp : s.partial_page_state with
  | some p => exact ⟨p, rfl, ((h.dur_part d0 a hd).2.2.2.2 hK).2 p hp⟩
  | none =>
    exfalso
    cases hc : cleanB s.sync_state with
    | true =>
      have h3 := (h.ds_clean hc).2.2
      rw [hd, hp] at h3
      cases h3
    | false =>
      have h3 := h.ds_dirty hc
      rw [ite_eq_left hK, hd, h.shape.ds_none hp] at h3
      cases h3

/-- The durable partial page covers no more than the tip holds. -/
theorem Inv.dur_le_tip {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g)
    (hK : g.K = cpOf s) {d0 : Bytes} {a : ActiveChecksum} (hd : g.dpage = some (d0, a)) :
    a.len.toNat ≤ (tipOf w s).size := by
  obtain ⟨p, hp, hle⟩ := h.part_of_dur hK hd
  exact Nat.le_trans hle (h.vis.part p hp).2.2.2.1

/-- The invariant holds in `w'` for a tip buffer that has its shape there, kept its position and
page size, and whose bytes grew at the end: every flushed and every durable byte is still a
prefix of them. The blob and its sync state relate in `w'` as before. Of the cells of `w` only
the old tip's changed, and the new tip reaches those or new cells, so the count cell of the
blob stays live and out of its reach. -/
theorem Inv.append_tip {s : Writer Blob Phase} {w w' : World} {g : Ghost} (h : Inv s w g)
    (b' : tip.Buffer) (data : Array U8) (hb : PagedTip.Laws.Inv w' [] b')
    (hc : PagedTip.Laws.content w' b' = tipOf w s ++ data)
    (hoff : b'.offset = s.buffer.offset) (hps : b'.page_size = s.buffer.page_size)
    (hh : Held s.blob.val.id g.f g.nm w') (hrel : SyncRel s.blob.val.id g.f w' s.sync_state)
    (hst : Buf.Stays (foot w (handles s)) w w')
    (hff : Buf.FootFrom (foot w (handles s)) w w' [.bufs b'.«prefix», .mut b'.tail]) :
    Inv { s with buffer := b' } w' g := by
  obtain ⟨ha', ho'⟩ := count_out h.alive h.out (Buf.CellsOut.of_stays hst) hff
  have hget : ∀ j, j < (tipOf w s).size →
      (PagedTip.Laws.content w' b')[j]? = (tipOf w s)[j]? := fun j hj => by
    rw [hc, Array.getElem?_append_left hj]
  refine ⟨hh, hrel, ⟨h.shape.ps_pos, hb, ?_, ?_, h.shape.ds_none⟩,
    ⟨h.vis.size, fun a ha => ?_⟩, h.K_le, h.snap_eq, h.dur, fun d0 a hd => ?_,
    h.ds_dirty, h.ds_clean, ha', ho'⟩
  · show un b'.page_size = psOf s
    rw [hps]
    exact h.shape.tip_ps
  · show b'.offset.toNat = cpOf s * psOf s
    rw [hoff]
    exact h.shape.tip_off
  · obtain ⟨h1, h2, h3, h4, h5⟩ := h.vis.part a ha
    refine ⟨h1, h2, h3, ?_, fun j hj => ?_⟩
    · show a.len.toNat ≤ (PagedTip.Laws.content w' b').size
      rw [hc, Array.size_append]
      omega
    · show (PagedTip.Laws.content w' b')[j]? = _
      rw [hget j (by omega)]
      exact h5 j hj
  · obtain ⟨h1, h2, h3, h4, h5⟩ := h.dur_part d0 a hd
    refine ⟨h1, h2, h3, h4, fun hK => ⟨fun j hj => ?_, (h5 hK).2⟩⟩
    show (PagedTip.Laws.content w' b')[j]? = _
    have hle := h.dur_le_tip hK hd
    rw [hget j (by omega)]
    exact (h5 hK).1 j hj

/--
`Writer::try_append` when the data fits the flush threshold (writer.rs:759-761).

Premises: the invariant, `hfit` (the data fits the threshold), `h64` (the length fits `u64`,
else `Buffer::size` panics), `hgrow` (a request to grow the tail of the tip stays below
`isize::MAX`: `try_append_some_spec` and `try_append_some_small` give it).

Outcomes. A `wp` fact, not an equation: the call writes and allocates buffer memory.
- ok: `some v` with `v` the length before, and the writer with a new tip buffer and nothing
  else changed. The invariant holds in the new world with the same ghost: the blob, its file
  and its crash contents are as before. The tip shows the old bytes and then `data`, so the
  logical bytes and the length grew by `data`. The threshold is unchanged and `AllFull` is
  kept (the file is the same). No `Err`.
- panic, crash, div: none. The call runs no I/O and no loop.
-/
theorem try_append_some_grow (s : Writer Blob Phase) (w : World) (g : Ghost)
    (hinv : Inv s w g) (data : Array U8)
    (hfit : un s.buffer.len + data.size ≤ un s.buffer.capacity) (h64 : sizeOf s < 2 ^ 64)
    (hgrow : PagedTip.Laws.spare s.buffer < data.size →
      PagedTip.growRequest (un s.buffer.len) (PagedTip.Laws.spare s.buffer) data.size
        (un s.buffer.capacity) (un s.buffer.page_size) < 2 ^ 63) :
    wp (Writer.try_append s data)
      { ok := fun r w' => ∃ (v : U64) (b' : tip.Buffer),
          r = (some v, { s with buffer := b' }) ∧ v.toNat = sizeOf s ∧
          Inv ({ s with buffer := b' } : Writer Blob Phase) w' g ∧
          tipOf w' ({ s with buffer := b' } : Writer Blob Phase) = tipOf w s ++ data ∧
          dataOf w' ({ s with buffer := b' } : Writer Blob Phase) g.f = dataOf w s g.f ++ data ∧
          sizeOf ({ s with buffer := b' } : Writer Blob Phase) = sizeOf s + data.size ∧
          b'.capacity = s.buffer.capacity ∧
          (AllFull s g.f.visible →
            AllFull ({ s with buffer := b' } : Writer Blob Phase) g.f.visible) } w := by
  have hs := hinv.shape
  have hlen : s.buffer.offset.toNat + un s.buffer.len = sizeOf s := by
    rw [sizeOf, hs.tip_off]
  have hsz : s.buffer.offset.toNat + un s.buffer.len < 2 ^ 64 := by rw [hlen]; exact h64
  have hA := wp_and (PagedTip.Laws.try_append_grow hs.tip data hfit hsz hgrow)
    (PagedTip.Laws.try_append_rest hs.tip data hfit hsz)
  unfold Writer.try_append
  refine wp_seq hA ?_ (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
  rintro ⟨r1, b'⟩ w' ⟨⟨hr1, hi, hc, ho, hca, hps, hl, -, -, -, hS, hF⟩, hrest, -⟩
  simp only [wp_pure]
  have hinv' := hinv.append_tip b' data hi hc ho hps (held_rest hinv.held hrest)
    (syncRel_rest hinv.rel hrest) hS hF
  refine ⟨s.buffer.offset + s.buffer.len.val, b', by rw [show r1 = _ from hr1], ?_, hinv', hc,
    ?_, ?_, hca,
    fun hfull => hfull⟩
  · rw [PagedTip.size_toNat _ hsz, hlen]
  · show payload (psOf s) g.f.visible (cpOf s) ++ PagedTip.Laws.content w' b' = _
    rw [hc, dataOf, Array.append_assoc]
    rfl
  · show cpOf s * psOf s + un b'.len = _
    rw [hl, sizeOf]
    omega

/-- `try_append_some_grow` with a threshold of at most `isize::MAX`: every request to grow the
tail stays within it. -/
theorem try_append_some_spec (s : Writer Blob Phase) (w : World) (g : Ghost)
    (hinv : Inv s w g) (data : Array U8)
    (hfit : un s.buffer.len + data.size ≤ un s.buffer.capacity) (h64 : sizeOf s < 2 ^ 64)
    (hcap : un s.buffer.capacity < 2 ^ 63) :
    wp (Writer.try_append s data)
      { ok := fun r w' =>
      ∃ (v : U64) (b' : tip.Buffer),
          r = (some v, { s with buffer := b' }) ∧ v.toNat = sizeOf s ∧
          Inv ({ s with buffer := b' } : Writer Blob Phase) w' g ∧
          tipOf w' ({ s with buffer := b' } : Writer Blob Phase) = tipOf w s ++ data ∧
          dataOf w' ({ s with buffer := b' } : Writer Blob Phase) g.f = dataOf w s g.f ++ data ∧
          sizeOf ({ s with buffer := b' } : Writer Blob Phase) = sizeOf s + data.size ∧
          b'.capacity = s.buffer.capacity ∧
          (AllFull s g.f.visible →
            AllFull ({ s with buffer := b' } : Writer Blob Phase) g.f.visible) } w :=
  try_append_some_grow s w g hinv data hfit h64 fun hgt => by
    have hs := hinv.shape.tip
    have hb := PagedTip.growRequest_le_budget (un s.buffer.len) (PagedTip.Laws.spare s.buffer)
      data.size (un s.buffer.capacity) (un s.buffer.page_size) hs.ps_pos hs.filled_mod
      hs.cap_whole hgt hfit
    omega

/-- `try_append_some_grow` when the buffered bytes and the data take less than a page: every
request to grow the tail stays below three pages, with no bound on the threshold. -/
theorem try_append_some_small (s : Writer Blob Phase) (w : World) (g : Ghost)
    (hinv : Inv s w g) (data : Array U8)
    (hfit : un s.buffer.len + data.size ≤ un s.buffer.capacity) (h64 : sizeOf s < 2 ^ 64)
    (hsmall : un s.buffer.len + data.size < psOf s) :
    wp (Writer.try_append s data)
      { ok := fun r w' =>
      ∃ (v : U64) (b' : tip.Buffer),
          r = (some v, { s with buffer := b' }) ∧ v.toNat = sizeOf s ∧
          Inv ({ s with buffer := b' } : Writer Blob Phase) w' g ∧
          tipOf w' ({ s with buffer := b' } : Writer Blob Phase) = tipOf w s ++ data ∧
          dataOf w' ({ s with buffer := b' } : Writer Blob Phase) g.f = dataOf w s g.f ++ data ∧
          sizeOf ({ s with buffer := b' } : Writer Blob Phase) = sizeOf s + data.size ∧
          b'.capacity = s.buffer.capacity ∧
          (AllFull s g.f.visible →
            AllFull ({ s with buffer := b' } : Writer Blob Phase) g.f.visible) } w :=
  try_append_some_grow s w g hinv data hfit h64 fun hgt => by
    have hb := PagedTip.growRequest_lt (un s.buffer.len) (PagedTip.Laws.spare s.buffer)
      data.size (un s.buffer.capacity) (un s.buffer.page_size) hinv.shape.tip.ps_pos hgt
    have hps := hinv.shape.tip_ps
    have hlt : psOf s < 65536 := (WriterEnv.pageSizeOf s.cache_ref).val.toNat_lt
    omega


end content

end Commonware.Proofs.PagedInv
