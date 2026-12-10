import Commonware.Proofs.PagedWriterPathFlush
import Commonware.Proofs.PagedWriterInvLaws
import Commonware.Proofs.PagedWriterFoot

/-!
# The flush of a partial page keeps the invariant of the paged writer

`flush_internal` with less than one page buffered (`SmallTip`), on the storage model.

```text
 start: Inv s w g                 ghost g = what the last completed sync made durable
 wait_for_pending   Ok            Clean or Dirty: same ghost.  Pending: the sync completed,
                                  the ghost catches up to the visible file (cleanGhost)
 refresh            Clean now     durable_page_state := partial_page_state
 one write_at       page image    keeps the slot of durable_page_state, new checksum in the
                    at page cp    other slot. Every torn image keeps Dur of the ghost
 Ok, no SYNC        Dirty         same ghost, durable_page_state trails
 Ok, SYNC           Clean         ghost = the visible file (Inv.of_clean)
 Err or crash                     every crash content satisfies Dur of g, or Dur of the
                                  caught up ghost when a started sync completed in the wait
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

/-! ## The page image validates to its new checksum -/

/-- The footer of a page image without an old checksum: the new checksum, then zeros. -/
theorem footer_pageImage_none (pageSize : Nat) (payload : Array U8)
    (hle : payload.size ≤ pageSize) :
    footer (pageImage pageSize payload none) =
      ⟨newLen payload, Std.crc32 payload, 0, 0⟩ := by
  unfold footer
  rw [pageImage_size _ _ _ hle, show pageSize + 12 - 12 = pageSize by omega,
    pageImage_footer _ _ _ hle]
  exact decodeRecord_recordBytes ⟨newLen payload, Std.crc32 payload, 0, 0⟩

/-- A first flush of a page validates to the new checksum in the first slot. -/
theorem pageImage_validates_none (pageSize : Nat) (payload : Array U8)
    (hle : payload.size ≤ pageSize) (h16 : pageSize < 65536) (hpos : payload.size ≠ 0) :
    pageResult (pageImage pageSize payload none) =
      some ⟨.First, newLen payload, Std.crc32 payload⟩ := by
  have hsz := pageImage_size pageSize payload none hle
  have hf := footer_pageImage_none pageSize payload hle
  have hnl := newLen_toNat payload (by omega)
  have hauth : authSlot (⟨newLen payload, Std.crc32 payload, 0, 0⟩ : Checksum) = .First := by
    simp [authSlot]
  have hcheck : checkSlot (⟨newLen payload, Std.crc32 payload, 0, 0⟩ : Checksum) .First
      (pageImage pageSize payload none) (pageSize + 12 - 12) =
      some ⟨.First, newLen payload, Std.crc32 payload⟩ := by
    rw [checkSlot_some_iff]
    refine ⟨rfl, ?_, ?_, ?_⟩
    · show 0 < (newLen payload).toNat
      omega
    · show (newLen payload).toNat ≤ pageSize + 12 - 12
      omega
    · show Std.crc32 ((pageImage pageSize payload none).extract 0 (newLen payload).toNat) = _
      rw [hnl, pageImage_extract_payload]
      rfl
  unfold pageResult
  rw [ite_eq_right (by omega), hf, hauth, hsz, hcheck]

/-- The page image of a flush validates to the checksum the flush records: the new length
and CRC in the slot the kept checksum does not use. `hgrow`: the kept checksum covers
fewer bytes than the payload. -/
theorem pageImage_validates (pageSize : Nat) (payload : Array U8) (dur : Option ActiveChecksum)
    (hle : payload.size ≤ pageSize) (h16 : pageSize < 65536) (hpos : payload.size ≠ 0)
    (hgrow : ∀ a, dur = some a → a.len.toNat < payload.size) :
    pageResult (pageImage pageSize payload (oldP dur)) =
      some (activeOf (newLen payload) (Std.crc32 payload) dur) := by
  cases dur with
  | none => exact pageImage_validates_none pageSize payload hle h16 hpos
  | some a => exact pageImage_validates_new pageSize payload a hle h16 (hgrow a rfl)

theorem otherSlot_otherSlot (s : Slot) : otherSlot (otherSlot s) = s := by
  cases s <;> rfl

/-- The other slot of the page image of a flush is inert for the new checksum: it is zero,
or it holds the kept checksum, which still verifies and covers no more bytes. `hk`: the kept
checksum is the checksum of a page whose covered bytes start the payload. -/
theorem pageImage_inert (pageSize : Nat) (payload : Array U8) (dur : Option ActiveChecksum)
    (hle : payload.size ≤ pageSize) (h16 : pageSize < 65536)
    (hk : ∀ a, dur = some a → ∃ d0, pageResult d0 = some a ∧ d0.size = pageSize + 12 ∧
      a.len.toNat ≤ payload.size ∧ ∀ i, i < a.len.toNat → payload[i]? = d0[i]?) :
    inertB (pageImage pageSize payload (oldP dur))
      (activeOf (newLen payload) (Std.crc32 payload) dur) = true := by
  cases dur with
  | none =>
    have hf : footer (pageImage pageSize payload (oldP none)) =
        ⟨newLen payload, Std.crc32 payload, 0, 0⟩ := footer_pageImage_none _ _ hle
    unfold inertB
    rw [hf]
    rfl
  | some a =>
    obtain ⟨d0, hc, hsz, hlen, hpre⟩ := hk a rfl
    have ht := pageImage_tornRewrite d0 a hc pageSize hsz payload hle hpre
    have hchk := (checkSlot_torn d0 _ a hc ht).2
    have hnl := newLen_toNat payload (by omega)
    unfold inertB
    show (_ || match checkSlot (footer (pageImage pageSize payload (oldOf a)))
        (otherSlot (otherSlot a.slot)) (pageImage pageSize payload (oldOf a))
        ((pageImage pageSize payload (oldOf a)).size - 12) with
      | some c => decide (c.len.toNat ≤ (newLen payload).toNat)
      | none => false) = true
    rw [otherSlot_otherSlot, hchk, hnl]
    simp [hlen]

/-! ## Facts of the invariant -/

section facts

variable {Phase : Type}

/-- The invariant moves to a file with the same visible bytes and no new crash content, as
left by a wait that did not change the state and kept every cell. -/
theorem Inv.settled {s : Writer Blob Phase} {w w1 : World} {g : Ghost} {f1 : File}
    (h : Inv s w g) (hh : Held s.blob.val.id f1 g.nm w1)
    (hrel : SyncRel s.blob.val.id f1 w1 s.sync_state) (hset : Settled g.f f1)
    (hcl : w1.cells = w.cells) :
    Inv s w1 { g with f := f1 } := by
  obtain ⟨hs1, ht⟩ := h.shape.of_cells hcl
  obtain ⟨ha1, ho1⟩ := CountKept.of_cells hcl h.alive h.out
  refine ⟨hh, hrel, hs1, ?_, h.K_le, fun i hi => ?_, fun c hc => ?_,
    fun d0 a hd => by rw [ht]; exact h.dur_part d0 a hd, h.ds_dirty, fun hc => ?_, ha1, ho1⟩
  · show Vis s (tipOf w1 s) f1.visible
    rw [hset.1, ht]
    exact h.vis
  · show pageAt _ f1.visible i = _
    rw [hset.1]
    exact h.snap_eq i hi
  · exact (h.dur c (hset.2 c hc)).congr rfl rfl rfl
  · obtain ⟨h1, h2, h3⟩ := h.ds_clean hc
    refine ⟨h1, ?_, ?_⟩
    · show g.snap = f1.visible
      rw [hset.1]
      exact h2
    · show g.dpage = _
      rw [hset.1]
      exact h3

/-- The invariant does not look at the oracle position. -/
theorem Inv.skip {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g) (n : Nat) :
    Inv s (w.skip n) g :=
  h.settled (h.held.skip n) (h.rel.skip n) ⟨rfl, fun _ hc => hc⟩ rfl

/-- The length of a flushed partial page, zero when there is none. -/
def partLen (s : Writer Blob Phase) : Nat :=
  match s.partial_page_state with
  | some p => p.len.toNat
  | none => 0

/-- The durable length never exceeds what was flushed. -/
theorem Inv.synced_le {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g) :
    syncedLen (psOf s) g ≤ cpOf s * psOf s + partLen s := by
  unfold syncedLen
  rcases Nat.lt_or_ge g.K (cpOf s) with hlt | hge
  · have hm : (g.K + 1) * psOf s ≤ cpOf s * psOf s := Nat.mul_le_mul_right _ hlt
    rw [Nat.add_mul, Nat.one_mul] at hm
    cases hd : g.dpage with
    | none => simp only []; omega
    | some x =>
      obtain ⟨d0, a⟩ := x
      have := (h.dur_part d0 a hd).2.2.1
      simp only []
      omega
  · have hK : g.K = cpOf s := Nat.le_antisymm h.K_le hge
    cases hd : g.dpage with
    | none => simp only [hK]; omega
    | some x =>
      obtain ⟨d0, a⟩ := x
      obtain ⟨p, hp, hle⟩ := h.part_of_dur hK hd
      simp only [hK, partLen, hp]
      omega

end facts

/-! ## A writer about to write its partial page -/

section ready

variable {Phase : Type}

/-- The state a flush of the buffered bytes `t` leaves after its write returned Ok. -/
def wrote (s : Writer Blob Phase) (t : Bytes) (sync : Bool) : Writer Blob Phase :=
  { s with
    sync_state := if sync then .Clean else .Dirty
    partial_page_state := some (newOf t s.durable_page_state)
    durable_page_state :=
      if sync then some (newOf t s.durable_page_state) else s.durable_page_state }

/--
A writer about to write its partial page: the invariant holds, `durable_page_state` names
the checksum of the durable partial page (`ds`, also in a `Clean` state: this is what the
refresh after `wait_for_pending` establishes), less than one page is buffered, and the
buffered bytes are not the flushed ones.
-/
structure Ready (s : Writer Blob Phase) (w : World) (g : Ghost) : Prop where
  inv : Inv s w g
  ds : s.durable_page_state = if g.K = cpOf s then g.dpage.map (·.2) else none
  small : SmallTip s
  fits : Fits s
  pos : (tipOf w s).size ≠ 0
  dirty : ∀ p, s.partial_page_state = some p → p.len.toNat ≠ (tipOf w s).size

variable {s : Writer Blob Phase} {w : World} {g : Ghost}

/-- The checksum the rewrite keeps is the checksum of the durable partial page. -/
theorem Ready.ds_some (h : Ready s w g) {a : ActiveChecksum}
    (ha : s.durable_page_state = some a) : g.K = cpOf s ∧ ∃ d0, g.dpage = some (d0, a) := by
  have hds := h.ds
  rw [ha] at hds
  by_cases hK : g.K = cpOf s
  · rw [ite_eq_left hK] at hds
    refine ⟨hK, ?_⟩
    cases hd : g.dpage with
    | none => rw [hd] at hds; cases hds
    | some x =>
      obtain ⟨d0, a'⟩ := x
      rw [hd] at hds
      cases hds
      exact ⟨d0, rfl⟩
  · rw [ite_eq_right hK] at hds
    cases hds

/-- The kept checksum covers fewer bytes than the tip buffer holds. -/
theorem Ready.grow (h : Ready s w g) {a : ActiveChecksum}
    (ha : s.durable_page_state = some a) : a.len.toNat < (tipOf w s).size := by
  obtain ⟨hK, d0, hd⟩ := h.ds_some ha
  obtain ⟨p, hp, hle⟩ := h.inv.part_of_dur hK hd
  have h1 := (h.inv.vis.part p hp).2.2.2.1
  have h2 := h.dirty p hp
  omega

/-- The buffered bytes are fewer than one page. -/
theorem Ready.tip_lt (h : Ready s w g) : (tipOf w s).size < psOf s := by
  rw [h.inv.shape.tip_size]; exact h.small

/-- The page image is one physical page. -/
theorem Ready.img_size (h : Ready s w g) (dur : Option ActiveChecksum) :
    (imgOf s (tipOf w s) dur).size = psOf s + 12 :=
  pageImage_size _ _ _ (Nat.le_of_lt h.tip_lt)

/-- The page image is a torn rewrite of the durable partial page that keeps its checksum. -/
theorem Ready.kept (h : Ready s w g) (hK : g.K = cpOf s) {d0 : Bytes} {a : ActiveChecksum}
    (hd : g.dpage = some (d0, a)) : Kept d0 a (imgOf s (tipOf w s) s.durable_page_state) := by
  have hds := h.ds
  rw [ite_eq_left hK, hd] at hds
  obtain ⟨h1, h2, _, _, h5⟩ := h.inv.dur_part d0 a hd
  rw [hds]
  exact pageImage_tornRewrite d0 a h2 (psOf s) h1 (tipOf w s) (Nat.le_of_lt h.tip_lt) (h5 hK).1

/-- Every crash content keeps `Dur` of the ghost across the write of the page image,
whatever part of it landed. -/
theorem Ready.dur_torn (h : Ready s w g) {c : Bytes}
    (hc : Torn g.f (cpOf s * (psOf s + 12)) (imgOf s (tipOf w s) s.durable_page_state) c) :
    Dur (psOf s) g c :=
  dur_of_torn h.inv.dur (cpOf s) _ h.inv.K_le
    (fun hK _ _ hd => kept_extract_page (h.img_size _) (h.kept hK.symm hd)) hc

end ready

section wrote

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}

theorem activeOf_len (len : U16) (crc : U32) (o : Option ActiveChecksum) :
    (activeOf len crc o).len = len := by
  cases o <;> rfl

/-- The new checksum covers exactly the buffered bytes. -/
theorem Ready.new_len (h : Ready s w g) (dur : Option ActiveChecksum) :
    (newOf (tipOf w s) dur).len.toNat = (tipOf w s).size := by
  have h1 := psOf_lt s
  have h2 := h.tip_lt
  rw [newOf, activeOf_len, newLen_toNat _ (by omega)]

theorem Ready.shape_wrote (h : Ready s w g) (t : Bytes) (sync : Bool) : Shape (wrote s t sync) w :=
  ⟨h.inv.shape.ps_pos, h.inv.shape.tip, h.inv.shape.tip_ps, h.inv.shape.tip_off,
    fun hn => absurd hn (by simp [wrote])⟩

/-- What a read sees after the write of the page image: the old pages below it, then the
image, which validates to the new checksum. -/
theorem Ready.vis_wrote (h : Ready s w g) (sync : Bool) :
    Vis (wrote s (tipOf w s) sync) (tipOf w s)
      (applyWrite g.f.visible (cpOf s * (psOf s + 12))
        (imgOf s (tipOf w s) s.durable_page_state)) := by
  have hv := h.inv.vis
  have himg := h.img_size s.durable_page_state
  have hle : (tipOf w s).size ≤ psOf s := Nat.le_of_lt h.tip_lt
  have hvs : cpOf s * (psOf s + 12) ≤ g.f.visible.size := by
    rw [hv.size]
    exact Nat.mul_le_mul_right _ (Nat.le_add_right _ _)
  have hvs2 : g.f.visible.size ≤ cpOf s * (psOf s + 12) + (psOf s + 12) := by
    rw [hv.size, Nat.add_mul]
    split <;> omega
  refine ⟨?_, fun a ha => ?_⟩
  · show (applyWrite _ _ _).size = (cpOf s + 1) * (psOf s + 12)
    rw [size_applyWrite_pos _ _ _ (by rw [himg]; omega), himg, Nat.add_mul]
    omega
  · have ha' : some (newOf (tipOf w s) s.durable_page_state) = some a := ha
    cases ha'
    show pageResult (pageAt (psOf s) (applyWrite _ _ _) (cpOf s)) = some _ ∧ _ < psOf s ∧
      inertB (pageAt (psOf s) (applyWrite _ _ _) (cpOf s)) _ = true ∧
      _ ≤ (tipOf w s).size ∧
      ∀ j, j < _ → (tipOf w s)[j]? = (pageAt (psOf s) (applyWrite _ _ _) (cpOf s))[j]?
    rw [pageAt_applyWrite_page _ _ _ _ himg, h.new_len]
    refine ⟨pageImage_validates _ _ _ hle (psOf_lt s) h.pos (fun a ha => h.grow ha),
      h.tip_lt, pageImage_inert _ _ _ hle (psOf_lt s) (fun a ha => ?_),
      Nat.le_refl _, fun j hj => (pageImage_payload _ _ _ j hj).symm⟩
    obtain ⟨hK, d0, hd⟩ := h.ds_some ha
    obtain ⟨h1, h2, _, _, h5⟩ := h.inv.dur_part d0 a hd
    exact ⟨d0, h2, h1, Nat.le_of_lt (h.grow ha), (h5 hK).1⟩

end wrote

section okinv

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}

theorem Ready.vis_le (h : Ready s w g) : cpOf s * (psOf s + 12) ≤ g.f.visible.size := by
  rw [h.inv.vis.size]
  exact Nat.mul_le_mul_right _ (Nat.le_add_right _ _)

/-- After an Ok write without SYNC the invariant holds with the same ghost: the durable
state did not move, and every crash content is a torn write over an old crash content. The
write kept the cells of the tip's handles (`hk`) and the count cell of the blob (`hcnt`). -/
theorem Ready.inv_unsynced (h : Ready s w g) {w2 : World} {f2 : File}
    (hk : Buf.Keeps (Buf.foot w (handles s)) w w2) (hcnt : CountKept s w w2)
    (hh2 : Held s.blob.val.id f2 g.nm w2) (hrel2 : SyncRel s.blob.val.id f2 w2 .Dirty)
    (hv : f2.visible =
      applyWrite g.f.visible (cpOf s * (psOf s + 12)) (imgOf s (tipOf w s) s.durable_page_state))
    (hcuts : ∀ c, Cuts f2 c →
      Torn g.f (cpOf s * (psOf s + 12)) (imgOf s (tipOf w s) s.durable_page_state) c) :
    Inv (wrote s (tipOf w s) false) w2 { g with f := f2 } := by
  have hvis := h.vis_wrote false
  rw [← hv] at hvis
  obtain ⟨hs2, ht⟩ := (h.shape_wrote (tipOf w s) false).frame hk
  obtain ⟨ha2, ho2⟩ := hcnt h.inv.alive h.inv.out
  refine ⟨hh2, hrel2, hs2, by rw [ht]; exact hvis, h.inv.K_le,
    fun i hi => ?_, fun c hc => ?_, fun d0 a hd => ?_, fun _ => h.ds,
    fun hc => absurd hc (by simp [wrote, cleanB]), ha2, ho2⟩
  · show pageAt (psOf s) f2.visible i = pageAt (psOf s) g.snap i
    have hik : i + 1 ≤ cpOf s := Nat.le_trans hi h.inv.K_le
    rw [hv, pageAt_applyWrite_below _ _ _ _ i (Nat.mul_le_mul_right _ hik)
      (Nat.le_trans (Nat.mul_le_mul_right _ hik) h.vis_le)]
    exact h.inv.snap_eq i hi
  · exact (h.dur_torn (hcuts c hc)).congr rfl rfl rfl
  · obtain ⟨h1, h2, h3, h4, h5⟩ := h.inv.dur_part d0 a hd
    refine ⟨h1, h2, h3, h4, fun hK => ⟨by rw [ht]; exact (h5 hK).1, fun p hp => ?_⟩⟩
    have hp' : some (newOf (tipOf w s) s.durable_page_state) = some p := hp
    cases hp'
    rw [h.new_len]
    exact h.inv.dur_le_tip hK hd

/-- After an Ok write with SYNC the state is `Clean` and the ghost is the visible file. -/
theorem Ready.inv_synced (h : Ready s w g) {w2 : World} {f2 : File}
    (hk : Buf.Keeps (Buf.foot w (handles s)) w w2) (hcnt : CountKept s w w2)
    (hh2 : Held s.blob.val.id f2 g.nm w2) (hrel2 : SyncRel s.blob.val.id f2 w2 .Clean)
    (hv : f2.visible =
      applyWrite g.f.visible (cpOf s * (psOf s + 12)) (imgOf s (tipOf w s) s.durable_page_state)) :
    Inv (wrote s (tipOf w s) true) w2 (cleanGhost (wrote s (tipOf w s) true) f2 g.nm) := by
  have hvis := h.vis_wrote true
  rw [← hv] at hvis
  obtain ⟨hs2, ht⟩ := (h.shape_wrote (tipOf w s) true).frame hk
  obtain ⟨ha2, ho2⟩ := hcnt h.inv.alive h.inv.out
  exact Inv.of_clean hh2 hrel2 rfl hs2 (by rw [ht]; exact hvis) ha2 ho2

/-- The write of the partial page changes no logical byte the writer holds. -/
theorem Ready.data_wrote (h : Ready s w g) (sync : Bool) {w2 : World} {f2 : File}
    (hk : Buf.Keeps (Buf.foot w (handles s)) w w2)
    (hv : f2.visible =
      applyWrite g.f.visible (cpOf s * (psOf s + 12)) (imgOf s (tipOf w s) s.durable_page_state)) :
    dataOf w2 (wrote s (tipOf w s) sync) f2 = dataOf w s g.f := by
  have ht := ((h.shape_wrote (tipOf w s) sync).frame hk).2
  show payload (psOf s) f2.visible (cpOf s) ++ tipOf w2 (wrote s (tipOf w s) sync) = _
  rw [ht, hv, payload_applyWrite _ _ _ _ _ (Nat.le_refl _) h.vis_le]
  rfl

/-- The write of the page image leaves every page below `current_page`, so pages that
were valid full pages stay so. -/
theorem Ready.full_wrote (h : Ready s w g) (t : Bytes) (sync : Bool)
    (hfull : AllFull s g.f.visible) :
    AllFull (wrote s t sync)
      (applyWrite g.f.visible (cpOf s * (psOf s + 12)) (imgOf s t s.durable_page_state)) := by
  intro i hi
  have hi : i < cpOf s := hi
  show FullPage (psOf s) (pageAt (psOf s) (applyWrite _ _ _) i)
  rw [pageAt_applyWrite_below _ _ _ _ i (Nat.mul_le_mul_right _ hi)
    (Nat.le_trans (Nat.mul_le_mul_right _ hi) h.vis_le)]
  exact hfull i hi

/-- The write of the page image leaves the bytes of every page below `current_page`. -/
theorem Ready.pages_wrote (h : Ready s w g) {f2 : File} {t : Bytes}
    (hv : f2.visible =
      applyWrite g.f.visible (cpOf s * (psOf s + 12)) (imgOf s t s.durable_page_state))
    (i : Nat) (hi : i < cpOf s) :
    pageAt (psOf s) f2.visible i = pageAt (psOf s) g.f.visible i := by
  rw [hv]
  exact pageAt_applyWrite_below _ _ _ _ i (Nat.mul_le_mul_right _ hi)
    (Nat.le_trans (Nat.mul_le_mul_right _ hi) h.vis_le)

/-- The flushed partial page covers no more than the tip buffer holds. -/
theorem Inv.partLen_le {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g) :
    partLen s ≤ (tipOf w s).size := by
  unfold partLen
  cases hp : s.partial_page_state with
  | none => exact Nat.zero_le _
  | some p => exact (h.vis.part p hp).2.2.2.1

/-- A SYNC flush does not lower the durable length: it is now the whole length. -/
theorem Ready.synced_wrote (h : Ready s w g) (f2 : File) :
    syncedLen (psOf s) g ≤
      syncedLen (psOf s) (cleanGhost (wrote s (tipOf w s) true) f2 g.nm) := by
  have h1 := h.inv.synced_le
  have h2 := h.inv.partLen_le
  have h3 : syncedLen (psOf s) (cleanGhost (wrote s (tipOf w s) true) f2 g.nm) =
      cpOf s * psOf s + (newOf (tipOf w s) s.durable_page_state).len.toNat := rfl
  rw [h3, h.new_len]
  omega

end okinv

/-! ## The write of the partial page -/

section step

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}

theorem written_sync : written (optOf true) = .Clean := by
  simp [written, optOf, syncBit_three]

theorem written_unsync : written (optOf false) = .Dirty := by
  simp [written, optOf, syncBit_two]

/-- The write stays inside the file limit of the storage model. -/
theorem Ready.in_file (h : Ready s w g) :
    cpOf s * (psOf s + 12) + dataOffset + (psOf s + 12) ≤ fileMax := by
  have hf := h.fits
  unfold Fits at hf
  have h1 : (cpOf s + 1) * (psOf s + 12) ≤
      (cpOf s + un s.buffer.len / psOf s + 1) * (psOf s + 12) :=
    Nat.mul_le_mul_right _ (Nat.add_le_add_right (Nat.le_add_right _ _) 1)
  rw [Nat.add_mul] at h1
  omega

end step

/-! ## After the wait and the refresh -/

section wait

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}

/-- The invariant reads a writer only through its blob, cache, tip buffer, page count,
flushed checksum and state, and through `durable_page_state` outside `Clean`. -/
theorem Inv.congr_state (h : Inv s w g) (s' : Writer Blob Phase) (hb : s'.blob = s.blob)
    (hc : s'.cache_ref = s.cache_ref) (hbuf : s'.buffer = s.buffer)
    (hcp : s'.current_page = s.current_page)
    (hp : s'.partial_page_state = s.partial_page_state) (hst : s'.sync_state = s.sync_state)
    (hd : cleanB s.sync_state = false → s'.durable_page_state = s.durable_page_state)
    (hdn : s'.partial_page_state = none → s'.durable_page_state = none) : Inv s' w g := by
  have hps : psOf s' = psOf s := by unfold psOf; rw [hc]
  have hcpo : cpOf s' = cpOf s := by unfold cpOf; rw [hcp]
  have hs := h.shape
  have hv := h.vis
  have ht : tipOf w s' = tipOf w s := by unfold tipOf; rw [hbuf]
  refine ⟨by rw [hb]; exact h.held, by rw [hb, hst]; exact h.rel,
    ⟨by rw [hps]; exact hs.ps_pos, by rw [hbuf]; exact hs.tip,
      by rw [hbuf, hps]; exact hs.tip_ps, by rw [hbuf, hps, hcpo]; exact hs.tip_off, hdn⟩,
    ⟨by rw [hcpo, hps, hp]; exact hv.size, by rw [hp, hps, hcpo, ht]; exact hv.part⟩,
    by rw [hcpo]; exact h.K_le, by rw [hps]; exact h.snap_eq, by rw [hps]; exact h.dur,
    by rw [hps, hcpo, ht, hp]; exact h.dur_part, fun hcl => ?_, fun hcl => ?_,
    by rw [hb]; exact h.alive, by unfold handles; rw [hb, hbuf]; exact h.out⟩
  · rw [hst] at hcl
    rw [hd hcl, hcpo]
    exact h.ds_dirty hcl
  · rw [hst] at hcl
    rw [hcpo, hps, hp]
    exact h.ds_clean hcl

/-- Without flush work for the partial page every buffered byte reached the blob. -/
theorem flushed_of_clean (hd : dirtyB 0 s.buffer.len s.partial_page_state = false) :
    Flushed s := by
  intro hne
  have h0 : (s.buffer.len != 0) = true := by
    rw [bne_iff_ne]
    intro h
    apply hne
    rw [h]
    rfl
  cases hp : s.partial_page_state with
  | none => simp [dirtyB, h0, hp] at hd
  | some p =>
    refine ⟨p, rfl, ?_⟩
    simp only [dirtyB, h0, hp, Bool.true_and, Bool.or_eq_false_iff, bne_eq_false_iff_eq] at hd
    rw [← hd.2]
    exact (Commonware.Proofs.Paged.toNat_cast_U16_Usize p.len).symm

end wait

section wait2

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}

/-- The writer after `wait_for_pending` returned Ok and the refresh ran. -/
def waitedW (s : Writer Blob Phase) : Writer Blob Phase :=
  { s with
    sync_state := waited s.sync_state
    durable_page_state := durOf s (waited s.sync_state) }

theorem durOf_none (hs : Shape s w) (st : SyncState) (hp : s.partial_page_state = none) :
    durOf s st = none := by
  unfold durOf
  split
  · exact hp
  · exact hs.ds_none hp

/--
After an Ok `wait_for_pending` and the refresh the writer is ready to write its partial
page, for a ghost `g1`. From `Clean` or `Dirty` it is the old ghost on the settled file. From
`Pending` the started sync completed and `g1` is the visible file. In both cases a crash
content that satisfies `Dur` of `g1` satisfies `Dur` of `g` or of the visible file at the
start, and the durable length did not drop.
-/
theorem ready_after_wait (hinv : Inv s w g) (hsm : SmallTip s) (hfit : Fits s)
    (hpos : (tipOf w s).size ≠ 0)
    (hdirty : ∀ p, s.partial_page_state = some p → p.len.toNat ≠ (tipOf w s).size)
    {w1 : World} {f1 : File} (hh1 : Held s.blob.val.id f1 g.nm w1)
    (hrel1 : SyncRel s.blob.val.id f1 w1 (waited s.sync_state)) (hset : Settled g.f f1)
    (hcl : w1.cells = w.cells) :
    ∃ g1, Ready (waitedW s) w1 g1 ∧ g1.nm = g.nm ∧ g1.f.visible = g.f.visible ∧
      (∀ c, Dur (psOf s) g1 c →
        Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c) ∧
      syncedLen (psOf s) g ≤ syncedLen (psOf s) g1 := by
  have hdn : (waitedW s).partial_page_state = none → (waitedW s).durable_page_state = none :=
    fun hp => durOf_none hinv.shape _ hp
  have ht0 : tipOf w1 (waitedW s) = tipOf w s := (hinv.shape.of_cells hcl).2
  have hpos1 : (tipOf w1 (waitedW s)).size ≠ 0 := by rw [ht0]; exact hpos
  have hdirty1 : ∀ p, (waitedW s).partial_page_state = some p →
      p.len.toNat ≠ (tipOf w1 (waitedW s)).size := by
    rw [ht0]; exact hdirty
  by_cases hpend : ∃ c, s.sync_state = .Pending c
  · obtain ⟨c, hst⟩ := hpend
    have hcl' : cleanB (waitedW s).sync_state = true := by
      show cleanB (waited s.sync_state) = true
      rw [hst]
      rfl
    obtain ⟨hs1, ht⟩ := hinv.shape.of_cells hcl
    have hv : Vis (waitedW s) (tipOf w1 (waitedW s)) f1.visible := by
      show Vis (waitedW s) (tipOf w1 s) f1.visible
      rw [hset.1, ht]
      exact ⟨hinv.vis.size, hinv.vis.part⟩
    obtain ⟨ha1, ho1⟩ := CountKept.of_cells hcl hinv.alive hinv.out
    have hi1 : Inv (waitedW s) w1 (cleanGhost (waitedW s) f1 g.nm) :=
      Inv.of_clean hh1 hrel1 hcl'
        ⟨hinv.shape.ps_pos, hs1.tip, hinv.shape.tip_ps, hinv.shape.tip_off, hdn⟩ hv ha1 ho1
    have hds : (waitedW s).durable_page_state = s.partial_page_state := by
      show durOf s (waited s.sync_state) = _
      rw [hst]
      rfl
    refine ⟨_, ⟨hi1, ?_, hsm, hfit, hpos1, hdirty1⟩, rfl, hset.1, fun c hc => Or.inr ?_, ?_⟩
    · rw [hds]
      show _ = if cpOf s = cpOf s then (s.partial_page_state.map _).map _ else none
      rw [ite_eq_left rfl]
      cases s.partial_page_state <;> rfl
    · refine hc.congr rfl hset.1.symm ?_
      show s.partial_page_state.map _ = s.partial_page_state.map _
      rw [hset.1]
      rfl
    · have h1 := hinv.synced_le
      have h2 : syncedLen (psOf s) (cleanGhost (waitedW s) f1 g.nm) =
          cpOf s * psOf s + partLen s := by
        cases hp : s.partial_page_state <;>
          simp [syncedLen, cleanGhost, partLen, waitedW, hp, cpOf]
      omega
  · have hw : waited s.sync_state = s.sync_state := by
      cases hst : s.sync_state with
      | Clean => rfl
      | Dirty => rfl
      | Pending c => exact absurd ⟨c, hst⟩ hpend
    have hrel0 : SyncRel s.blob.val.id f1 w1 s.sync_state := by
      rw [hw] at hrel1
      exact hrel1
    have hi0 : Inv s w1 { g with f := f1 } := hinv.settled hh1 hrel0 hset hcl
    have hi1 : Inv (waitedW s) w1 { g with f := f1 } :=
      hi0.congr_state (waitedW s) rfl rfl rfl rfl rfl hw
        (fun hcl => by
          show durOf s (waited s.sync_state) = _
          rw [hw, durOf, hcl]
          rfl) hdn
    refine ⟨_, ⟨hi1, ?_, hsm, hfit, hpos1, hdirty1⟩, rfl, hset.1,
      fun c hc => Or.inl (hc.congr rfl rfl rfl), Nat.le_refl _⟩
    show durOf s (waited s.sync_state) = if g.K = cpOf s then g.dpage.map (·.2) else none
    rw [hw, durOf]
    cases hcl : cleanB s.sync_state with
    | false => exact hinv.ds_dirty hcl
    | true =>
      obtain ⟨h1, _, h3⟩ := hinv.ds_clean hcl
      rw [ite_eq_left h1, h3]
      cases s.partial_page_state <;> rfl

end wait2

/-! ## The flush -/

section flush

variable {Phase : Type}

/--
The postcondition of `flush_internal` started with ghost `g`. Ok: the invariant holds for
some ghost of the same blob, the writer holds the same logical bytes, the durable length did
not drop, the pages below `current_page` keep their bytes (so valid full pages stay valid,
`AllFull`), blob, cache, tip buffer and page count are unchanged, every buffered byte reached
the blob when the partial page was asked for, a `true` result means `Clean`, and every
crash content still satisfies `crashOk` of the start. Error: `crashOk`, nothing is
pending, and the count of the returned writer's blob is live (its drop is defined). Crash:
`crashOk`. No panic.
-/
def flushPost (w : World) (s : Writer Blob Phase) (g : Ghost) (wpp : Bool) :
    Post (RRes Bool × Writer Blob Phase) where
  ok x w' :=
    match x.1 with
    | .Ok b =>
      (∃ g', Inv x.2 w' g' ∧ g'.nm = g.nm ∧ dataOf w' x.2 g'.f = dataOf w s g.f ∧
        syncedLen (psOf s) g ≤ syncedLen (psOf x.2) g' ∧
        (AllFull s g.f.visible → AllFull x.2 g'.f.visible) ∧
        ∀ i, i < cpOf s → pageAt (psOf s) g'.f.visible i = pageAt (psOf s) g.f.visible i) ∧
        x.2.blob = s.blob ∧ x.2.cache_ref = s.cache_ref ∧ x.2.buffer = s.buffer ∧
        x.2.current_page = s.current_page ∧ (wpp = true → Flushed x.2) ∧
        (b = true → cleanB x.2.sync_state = true) ∧ crashOk s g w'
    | .Err _ => crashOk s g w' ∧ w'.pending = [] ∧ x.2.blob.Alive w'
  panic := False
  crash w' := crashOk s g w'
  div := False

theorem Inv.crashOk {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g) :
    crashOk s g w :=
  CrashSafe.file_mono (fun _ hc => Or.inl hc) h.crashSafe

end flush



/-! ## The contract of the flush for any tip size -/

section contract

variable {Phase : Type}

/-- The length of a writer is read from its page count, cache and tip buffer. -/
theorem sizeOf_congr {s s' : Writer Blob Phase} (hcp : s'.current_page = s.current_page)
    (hc : s'.cache_ref = s.cache_ref) (hb : s'.buffer = s.buffer) : sizeOf s' = sizeOf s := by
  unfold sizeOf cpOf psOf
  rw [hcp, hc, hb]

/-- The postcondition of `flush_internal` without the facts that hold only when no full
page is buffered: the tip buffer and the page count may change, the length may not. -/
def flushPostG (w : World) (s : Writer Blob Phase) (g : Ghost) (wpp : Bool) :
    Post (RRes Bool × Writer Blob Phase) where
  ok x w' :=
    match x.1 with
    | .Ok b =>
      (∃ g', Inv x.2 w' g' ∧ g'.nm = g.nm ∧ dataOf w' x.2 g'.f = dataOf w s g.f ∧
        syncedLen (psOf s) g ≤ syncedLen (psOf x.2) g' ∧
        (AllFull s g.f.visible → AllFull x.2 g'.f.visible) ∧
        ∀ i, i < cpOf s → pageAt (psOf s) g'.f.visible i = pageAt (psOf s) g.f.visible i) ∧
        x.2.blob = s.blob ∧ x.2.cache_ref = s.cache_ref ∧ sizeOf x.2 = sizeOf s ∧
        (wpp = true → Flushed x.2) ∧ (b = true → cleanB x.2.sync_state = true) ∧
        crashOk s g w'
    | .Err _ => crashOk s g w' ∧ w'.pending = [] ∧ x.2.blob.Alive w'
  panic := False
  crash w' := crashOk s g w'
  div := False

/-- The contract of `flush_internal` for the states that satisfy `Pre`, for every `lent` of
the caller. `sync` and `start_sync` are proved from it, so a proof of it for tips with full
pages extends both. -/
def FlushSpec (Pre : Writer Blob Phase → Prop) : Prop :=
  ∀ (s : Writer Blob Phase) (w : World) (g : Ghost), Inv s w g → Fits s → Pre s →
    ∀ wpp sync (lent : List (Writer Blob Phase → M Unit)),
      wp (Writer.flush_internal.closure_0 s wpp sync lent) (flushPostG w s g wpp) w

end contract


/-! ## Why a crash may show the caught up ghost -/

section witness

open Commonware.Proofs.PagedImage

/--
The page a flush submits after the refresh `durable_page_state := partial_page_state` does
not keep an older checksum `a` that sits in the other slot: the new checksum takes the slot
of `a`. So when a started sync completed inside `wait_for_pending`, a crash in the next
write can leave a page that is not `Kept` for the ghost the method started with. This is why
`crashOk` also admits `Dur` of the visible file at the start.

`d0` is the page with checksum `a`, `p` is the flushed checksum in the other slot, and the
new length differs from the one of `a`.
-/
theorem refresh_overwrites_older_slot (pageSize : Nat) (d0 payload : Array U8)
    (a p : ActiveChecksum) (hc : pageResult d0 = some a) (hslot : p.slot = otherSlot a.slot)
    (hle : payload.size ≤ pageSize) (hlen : newLen payload ≠ a.len) :
    ¬ Kept d0 a (pageImage pageSize payload (oldOf p)) := by
  intro hk
  have hchk := (checkSlot_torn d0 _ a hc hk).2
  rw [checkSlot_some_iff, footer_pageImage pageSize payload p hle] at hchk
  have ha : a.slot = otherSlot p.slot := by rw [hslot, otherSlot_otherSlot]
  have h1 := hchk.1
  rw [ha, slotOf_rewriteRecord_new] at h1
  apply hlen
  rw [h1]

end witness

end Commonware.Proofs.PagedInv



