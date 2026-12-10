import Commonware.Proofs.Glue.JournalModelSync
import Commonware.Proofs.PagedTipLawsValue
import Commonware.Proofs.PagedWriterFootOpsShrink

/-!
# The blob set of a fixed journal after a write into the tip of its tail

`Journal::append` buffers an item that fits the tip page of the tail writer: the call writes
buffer memory of the tip and nothing else. This file carries the facts the journal keeps about
its blob set across such a step: the history (sealed blobs and their snapshot) is held, the tip
and the history are apart, and the checkpoint store is apart from the blob set.

```text
 w   tip cells T (foot of the old tip), history cells H, page cells P, store cells C
     T, H, P, C pairwise apart (TipApart, Apart)
 the step changes cells of T only (Stays T) and the new tip reaches cells of T or new ones
 (FootFrom T)
 w'  H, P, C unchanged, the new tip reaches T or cells w did not have: still apart
```
-/

namespace Commonware.Proofs.Journal.Model

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open commonware_runtime.utils.buffer.paged.writer (Writer Append)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.metadata (Config)
open commonware_storage.journal.contiguous.fixed (Inner)

/-- A step of the tip of the tail of `b`, giving `b'`, from `w` to `w'`: only cells the old tip
reaches changed, the new tip reaches those or new cells, and the rest of the blob set is as
before. -/
structure TipStep (b b' : Writable Storage) (w w' : World) : Prop where
  stays : Buf.Stays (Buf.foot w (PagedInv.handles b.tail)) w w'
  from_ : Buf.FootFrom (Buf.foot w (PagedInv.handles b.tail)) w w' (PagedInv.handles b'.tail)
  sealed : b'.sealed = b.sealed
  snap : b'.sealed_snapshot = b.sealed_snapshot
  blob : b'.tail.blob = b.tail.blob

/-- The count cells of a held history exist. -/
theorem HistoryHeld.lt {b : Writable Storage} {w : World} (h : HistoryHeld b w) :
    ∀ c ∈ historyCells b, c < w.cells.length := by
  have alt : ∀ {T : Type} (a : Std.Arc T), a.Alive w → a.strong.id < w.cells.length :=
    fun _ ha => by obtain ⟨_, _, hh, _⟩ := ha; exact PagedInv.lt_of_holds hh
  intro c hc
  rcases List.mem_append.mp hc with hc | hc
  · cases hs : b.sealed_snapshot with
    | none => rw [hs] at hc; exact absurd hc (by simp)
    | some a =>
      rw [hs] at hc
      have hca : c = a.strong.id := by simpa using hc
      rw [hca]
      exact alt _ (h.snap a hs).1
  · obtain ⟨x, hx, hm⟩ := List.mem_flatMap.mp hc
    rcases List.mem_cons.mp hm with rfl | hm
    · exact alt _ (h.sealed x hx).1
    · rw [List.mem_singleton] at hm
      rw [hm]
      exact alt _ (h.sealed x hx).2

namespace TipStep

variable {b b' : Writable Storage} {w w' : World}

/-- The cells a valid list of handles reaches keep their slots when none of them is a cell the
old tip reaches. -/
theorem keeps (h : TipStep b b' w w') {hs : List Buf.Handle} (hb : Buf.Bufs w hs)
    (hout : ∀ c ∈ Buf.foot w hs, c ∉ Buf.foot w (PagedInv.handles b.tail)) :
    Buf.Keeps (Buf.foot w hs) w w' :=
  ⟨(Buf.CellsOut.of_stays h.stays).1, fun c hc =>
    (Buf.CellsOut.of_stays h.stays).2 c (Buf.foot_lt hb c hc) (hout c hc)⟩

/-- A cell the new tip reaches is a cell of the old tip or a cell `w` did not have. -/
theorem new_foot (h : TipStep b b' w w') {c : Nat}
    (hc : c ∈ Buf.foot w' (PagedInv.handles b'.tail)) :
    c ∈ Buf.foot w (PagedInv.handles b.tail) ∨ w.cells.length ≤ c :=
  h.from_ c hc

/-- The history cells stay. -/
theorem historyCells_eq (h : TipStep b b' w w') : historyCells b' = historyCells b := by
  simp only [historyCells, h.sealed, h.snap]

/-- The count cells stay. -/
theorem writableCells_eq (h : TipStep b b' w w') : writableCells b' = writableCells b := by
  simp only [writableCells, h.blob, h.historyCells_eq]

/-- The history stays held, and its pages reach the cells they reached. Premises: the history
is held and the tip and the history are apart in `w`. -/
theorem history (h : TipStep b b' w w') (hh : HistoryHeld b w) (ha : TipApart b w) :
    HistoryHeld b' w' ∧ pageCells b'.sealed.toList w' = pageCells b.sealed.toList w := by
  have hk := hh.keep (Buf.CellsOut.of_stays h.stays) (fun c hc => ha.hist c hc)
    (fun c hc hm => by
      obtain ⟨x, hx, hcx⟩ := List.mem_flatMap.mp hc
      exact (ha.pages x hx).2 c hm hcx)
  refine ⟨hk.1.congr h.sealed h.snap, ?_⟩
  rw [h.sealed]
  exact hk.2

/-- The tip and the history stay apart. Premises: the history is held and the tip and the
history are apart in `w`. -/
theorem tipApart (h : TipStep b b' w w') (hh : HistoryHeld b w) (ha : TipApart b w) :
    TipApart b' w' := by
  have hpk : ∀ x ∈ b.sealed.toList, Buf.foot w' (pageOf x) = Buf.foot w (pageOf x) :=
    fun x hx => Buf.foot_keeps (hh.pages x hx)
      (h.keeps (hh.pages x hx) fun c hc hm => (ha.pages x hx).2 c hm hc)
  have hcl := hh.lt
  refine ⟨fun c hc hm => ?_, fun x hx => ?_⟩
  · rw [h.historyCells_eq] at hc
    rcases h.new_foot hm with hm | hm
    · exact ha.hist c hc hm
    · exact absurd (hcl c hc) (by omega)
  · rw [h.sealed] at hx
    rw [hpk x hx, h.blob]
    refine ⟨(ha.pages x hx).1, fun c hm hp => ?_⟩
    rcases h.new_foot hm with hm | hm
    · exact (ha.pages x hx).2 c hm hp
    · exact absurd (Buf.foot_lt (hh.pages x hx) c hp) (by omega)

/-- The checkpoint store and the blob set stay apart. Premises: they are apart in `w`, the history
is held and apart from the tip, and the store's buffers and the new tip are valid together in
`w'`. -/
theorem apart
    (h : TipStep b b' w w') {s : Store} (hap : Apart s b w) (hh : HistoryHeld b w)
    (ha : TipApart b w)
    (hbufs : Buf.Bufs w' ((storeContract 0).handles s ++ PagedInv.handles b'.tail)) :
    Apart s b' w' := by
  have hbs : Buf.Bufs w ((storeContract 0).handles s) :=
    PagedTip.Laws.bufs_sub hap.bufs (List.sublist_append_left _ _)
  have hks : Buf.Keeps (Buf.foot w ((storeContract 0).handles s)) w w' :=
    h.keeps hbs fun c hc hm => hap.feet c (List.mem_append_left _ hm) hc
  have hfs : Buf.foot w' ((storeContract 0).handles s) = Buf.foot w ((storeContract 0).handles s) :=
    Buf.foot_keeps hbs hks
  have hpc := (h.history hh ha).2
  refine ⟨hbufs, fun c hc => ?_, fun c hc => ?_⟩
  · rw [hfs]
    rw [h.writableCells_eq] at hc
    exact hap.cells c hc
  · rw [hfs]
    unfold dropFoot at hc
    rcases List.mem_append.mp hc with hm | hm
    · rcases h.new_foot hm with hm | hm
      · exact hap.feet c (List.mem_append_left _ hm)
      · intro hc'
        exact absurd (Buf.foot_lt hbs c hc') (by omega)
    · rw [hpc] at hm
      exact hap.feet c (List.mem_append_right _ hm)

/-- The store's buffers keep their cells. -/
theorem store_keeps
    (h : TipStep b b' w w') {s : Store} (hap : Apart s b w) :
    Buf.Keeps (Buf.foot w ((storeContract 0).handles s)) w w' :=
  h.keeps (PagedTip.Laws.bufs_sub hap.bufs (List.sublist_append_left _ _))
    fun c hc hm => hap.feet c (List.mem_append_left _ hm) hc

/-- The disk, the requests in flight and done and the ticket counter stay. -/
theorem disk_eq (h : TipStep b b' w w') : w'.disk = w.disk := h.stays.1

theorem pending_eq (h : TipStep b b' w w') : w'.pending = w.pending := h.stays.2.1

/-- A world at rest stays at rest. -/
theorem rest {home : Config Unit} (h : TipStep b b' w w') (hr : Rest home w) : Rest home w' := by
  obtain ⟨hd, hp, hdn, hn, -⟩ := h.stays
  obtain ⟨⟨hi, hf, hl⟩, hwf, hout⟩ := hr
  refine ⟨⟨by rw [hp]; exact hi, ⟨fun x hx => ?_, fun p hx => ?_⟩, by rw [hd]; exact hl⟩,
    by rw [hd]; exact hwf, fun i hi' => by rw [hd]; exact hout i hi'⟩
  · rw [hdn] at hx; rw [hn]; exact hf.done x hx
  · rw [hp] at hx; rw [hn]; exact hf.pending p hx

/-- Every crash state stays: the disk and the requests in flight are as before. -/
theorem crashSafe {I : Disk → Prop} (h : TipStep b b' w w') (hc : CrashSafe I w) :
    CrashSafe I w' := fun d hd => hc d ((crashStates_congr h.disk_eq h.pending_eq d).mp hd)

/-- A checkpoint store live in `w` and apart from the blob set stays live. -/
theorem live
    {s : Store} (h : TipStep b b' w w') (hr : Rest home w) (hap : Apart s b w)
    (hl : (storeContract 0).Live s w) : (storeContract 0).Live s w' := by
  obtain ⟨hd, hp, hdn, hn, -⟩ := h.stays
  have hk := h.store_keeps hap
  refine ⟨(LawsW.live_of_keeps hl.1 hr.rest.idle (by rw [List.append_nil]; exact hk)
    (by rw [hd]; exact Disk.SameOn.refl _ _) (by rw [hp]; exact hr.rest.idle)
    ((h.rest hr).rest.fresh) (fun t x hx => ?_)).1, ?_⟩
  · simp only [World.reply?, hdn] at hx ⊢
    exact hx
  · show w'.disk.linksAgree
    rw [hd]
    exact hl.2

end TipStep

/-! ## The tail writer after one more buffered item -/

section tail

variable {G : Geom} {lo : Nat} {s : Writer Blob Append}
  {b' : commonware_runtime.utils.buffer.paged.tip.Buffer} {g : Ghost} {n k : U64} {w w' : World}

/-- The items of blob `lo` below `n + 1`: those below `n` and one more item, when `n + 1` ends
inside the blob. -/
theorem bytesBelow_succ (hlo : lo * G.perBlob ≤ n.toNat) (hn : n.toNat + 1 ≤ (lo + 1) * G.perBlob)
    {m : Nat} (hm : m = n.toNat + 1) :
    G.bytesBelow lo m = G.bytesBelow lo n.toNat + G.item := by
  have h1 : (lo + 1) * G.perBlob = lo * G.perBlob + G.perBlob := Nat.succ_mul _ _
  unfold Geom.bytesBelow
  rw [Nat.min_eq_right (by omega), Nat.min_eq_right (by omega), hm,
    show n.toNat + 1 - lo * G.perBlob = (n.toNat - lo * G.perBlob) + 1 by omega, Nat.succ_mul]

/-- What the tail writer knows durable stays known when only its tip buffer changed, in a world
with the same requests in flight. -/
theorem Knows.of_buffer (hk : Knows G lo s g k w) (hp : w'.pending = w.pending) :
    Knows G lo { s with buffer := b' } g k w' := by
  obtain ⟨hle, hs | ⟨hi, hlog, hcl, hq⟩⟩ := hk
  · exact ⟨hle, .inl hs⟩
  · exact ⟨hle, .inr ⟨by rw [hp]; exact hi, hlog, hcl, hq⟩⟩

/-- The tail writer holds one more item when its tip took one more item's bytes, with the
invariant and the ghost of before. Premises: the items below `n` start at blob `lo`, and `n + 1`
ends inside it. -/
theorem TailAt.of_buffer (t : TailAt G lo s g n w) (hinv : Inv { s with buffer := b' } w' g)
    (hsz : PagedInv.sizeOf ({ s with buffer := b' } : Writer Blob Append) =
      PagedInv.sizeOf s + G.item)
    (hlo : lo * G.perBlob ≤ n.toNat) (hn : n.toNat + 1 ≤ (lo + 1) * G.perBlob) {n' : U64}
    (hn' : n'.toNat = n.toNat + 1) :
    TailAt G lo { s with buffer := b' } g n' w' :=
  ⟨hinv, t.full, t.name, t.ps, by rw [hsz, t.size, bytesBelow_succ hlo hn hn'], by omega⟩

end tail

/-- The blob set holds one more item after a tip step that kept its other parts, when the tail
writer after it holds the item and knows what was durable. -/
theorem Holds.tip_step {G : Geom} {lo : Nat} {b b' : Writable Storage} {n n' k : U64}
    {w w' : World} (h : Holds G lo b n k w) (hs : TipStep b b' w w')
    (hpred : b'.tail_predecessor_sync = b.tail_predecessor_sync) (hfit : Fits b'.tail)
    (hsm : SmallTip b'.tail)
    (htail : ∀ g, TailAt G lo b.tail g n w → Knows G lo b.tail g k w →
      ∃ g', TailAt G lo b'.tail g' n' w' ∧ Knows G lo b'.tail g' k w') :
    Holds G lo b' n' k w' := by
  obtain ⟨hp, -, -, hhist, hout, hta, g, t, hk⟩ := h
  refine ⟨by rw [hpred]; exact hp, hfit, hsm, (hs.history hhist hta).1, ?_,
    hs.tipApart hhist hta, htail g t hk⟩
  rw [hs.historyCells_eq, hs.blob]
  exact hout

/-- The journal stays ready for a sync after a tip step of its blob set that kept the checkpoint
store, when the blob set holds the new end and the store's buffers and the new tip are valid
together. -/
theorem SyncReady.tip_step
    {A : Type} {G : Geom} {lo : Nat} {home : Config Unit}
    {j j' : Inner Storage A} {k : U64} {w w' : World} (h : SyncReady G lo home j k w)
    (hs : TipStep j.blobs j'.blobs w w') (hcp : j'.checkpoint = j.checkpoint)
    (hholds : Holds G lo j'.blobs j'.bounds.«end» k w')
    (hbufs : Buf.Bufs w' ((storeContract 0).handles j.checkpoint.metadata ++
      PagedInv.handles j'.blobs.tail)) :
    SyncReady G lo home j' k w' := by
  obtain ⟨-, -, -, hhist, -, hta, -⟩ := h.holds
  refine ⟨hs.rest h.rest, h.part, ?_, ?_, ?_, ?_, hholds, ?_⟩ <;> rw [hcp]
  · exact hs.live h.rest h.apart h.live
  · exact h.home
  · exact h.room
  · exact h.keys
  · exact hs.apart h.apart hhist hta hbufs

/-! ## `try_append_value` of a `u64` issues no storage request -/

open commonware_runtime.utils.buffer.paged in
/-- `Buffer::try_append_value` of a `u64` performs buffer effects only, for every buffer and
value. -/
theorem within_tip_try_append_value_u64 [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : tip.Buffer) (x : U64) :
    (tip.Buffer.try_append_value (T := U64) b x).Within Buf.BufEff := by
  unfold tip.Buffer.try_append_value
  simp only [PagedTip.Laws.write_u64_mut, PagedTip.Laws.write_u64_dst,
    bytes.buf.buf_mut.BufMut.limit_eq, bytes.buf.buf_mut.BufMut.chain_mut_eq,
    PagedTip.Laws.encode_size_u64]
  wauto
  all_goals first
    | with_reducible exact PagedTip.Laws.within_put_chain _ _
    | with_reducible exact PagedTip.Laws.within_remaining_mut_dst _

/-! ## The tail writer after `try_append_value` of a `u64` -/

section writer

variable {Phase : Type}

open commonware_runtime.utils.buffer.paged

/--
`Writer::try_append_value` of a `u64` when the value fits the flush threshold and the page the
buffered bytes end in: the tip takes the eight bytes, the writer keeps its invariant with the
same ghost, and only cells of its old tip changed.

Premises: the invariant, the tip valid with the other handles `hs`, `hfit` (the new length is
within the flush threshold), `h64` (the length fits `u64`), `hpage` (the value fits the page).
Outcomes. ok: `some` of the old length, and the writer with a new tip buffer: the invariant,
the length grew by eight, the threshold is unchanged, the tip and `hs` are valid together and
`hs` show the same bytes. No panic, crash or divergence.
-/
theorem try_append_value_u64_writer (s : Writer Blob Phase) (w : World) (g : Ghost)
    (hinv : Inv s w g) {hs : List Buf.Handle}
    (hb : Buf.Bufs w (.bufs s.buffer.«prefix» :: .mut s.buffer.tail :: hs)) (x : U64)
    (hfit : PagedTip.un s.buffer.len + 8 ≤ PagedTip.un s.buffer.capacity)
    (h64 : PagedInv.sizeOf s < 2 ^ 64) (hpage : PagedTip.un s.buffer.len + 8 ≤ psOf s) :
    wp (writer.Writer.try_append_value (T := U64) s x)
      { ok := fun r w' => ∃ b' : tip.Buffer,
          r = (some (s.buffer.offset + s.buffer.len.val), { s with buffer := b' }) ∧
          Inv { s with buffer := b' } w' g ∧
          PagedInv.sizeOf ({ s with buffer := b' } : Writer Blob Phase) =
            PagedInv.sizeOf s + 8 ∧
          PagedTip.un b'.len = PagedTip.un s.buffer.len + 8 ∧ b'.capacity = s.buffer.capacity ∧
          Buf.Bufs w' (.bufs b'.«prefix» :: .mut b'.tail :: hs) ∧ Buf.Unmoved hs w w' ∧
          Buf.Stays (Buf.foot w (handles s)) w w' ∧
          Buf.FootFrom (Buf.foot w (handles s)) w w'
            (handles ({ s with buffer := b' } : Writer Blob Phase)) } w := by
  have hs0 := hinv.shape
  have hlen : s.buffer.offset.toNat + PagedTip.un s.buffer.len = PagedInv.sizeOf s := by
    rw [PagedInv.sizeOf, hs0.tip_off]
  have htip : PagedTip.Laws.Inv w hs s.buffer := { hs0.tip with bufs := hb }
  have hps : PagedTip.un s.buffer.page_size < 2 ^ 63 := by
    rw [hs0.tip_ps]
    have := (PagedBuild.WriterEnv.pageSizeOf s.cache_ref).val.toNat_lt
    unfold psOf
    omega
  have hA := PagedTip.Laws.try_append_value_u64_spec htip x hfit (by omega)
    (by rw [hs0.tip_ps]; exact hpage) hps
  unfold writer.Writer.try_append_value
  refine PagedTip.Laws.wp_seq hA ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro ⟨r1, b'⟩ w' ⟨hr1, hi, hc, ho, hca, hps', hl, hu, hrest, hS, hF⟩
  rw [wp_pure]
  have hi0 : PagedTip.Laws.Inv w' [] b' :=
    { hi with bufs := PagedTip.Laws.bufs_sub hi.bufs (by simp) }
  have hinv' := hinv.append_tip b' (PagedTip.Laws.u64Bytes x) hi0 hc ho hps'
    (held_rest hinv.held hrest) (syncRel_rest hinv.rel hrest) hS hF
  refine ⟨b', by rw [show r1 = _ from hr1], hinv', ?_, hl, hca, hi.bufs, hu, hS, hF⟩
  show cpOf s * psOf s + PagedTip.un b'.len = _
  rw [hl, PagedInv.sizeOf]
  omega

end writer

end Commonware.Proofs.Journal.Model
