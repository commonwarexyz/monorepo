import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.PagedReadBatch

/-!
# Filling the replay buffer (`PageReader::fill` and `Replay::ensure` of `read.rs`)

The generated `fill` and `ensure` run against the storage model through the generated `Blob`
class (`Glue/Instances.lean`).

```text
 fill      position at the tail page and a frozen tail   -> the tail, from memory
           no page left                                   -> None
           otherwise read_batch, then for each page: validate_page, checksum covers the page
             all pages pass   -> the batch, position += pages
             a page fails     -> Err(InvalidChecksum), position unchanged
 ensure n  loop: fill and push until n bytes are buffered or the replay is exhausted
```

Results are stated against the bytes `v` the blob shows: `content g v` in
`PagedReadReplay.lean`. The world side is `Env` of `PagedReadWorld.lean`.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedRead

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Paged
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.read (PageReader Replay ReplayBuf BufferState Inflight)

variable {img : Img}


/-- Why a fill at page `bp` fails. Either a stored page that the blob holds does not validate
in full: no slot verifies, or the checksum covers less than a page. Or the demand read of the
batch failed, with the error of that read. -/
def FillError (g : Geom) (v : Bytes) (bp : Nat) (e : commonware_runtime.Error) : Prop :=
  (e = .InvalidChecksum ∧ ∃ p, bp ≤ p ∧ p < g.full ∧ (p + 1) * g.pps ≤ v.size ∧
      ¬ PageFull g v p) ∨
    ∃ e0 m, e = ofModel e0 ∧ ReadError (bp * g.pps) (m * g.pps) v e0

/-- What `fill` returns for a reader `rd` and leaves as reader `rd'`. -/
def FillResult (img : Img) (g : Geom) (v : Bytes) (rd rd' : PageReader Blob)
    (res : RRes (Option (BufferState × Usize))) : Prop :=
  (∃ st n m, res = .Ok (some (st, n)) ∧ 0 < m ∧ rd.blob_page.toNat + m ≤ g.full ∧
      rd'.blob_page.toNat = rd.blob_page.toNat + m ∧
      img st.buffer = v.extract (rd.blob_page.toNat * g.pps) ((rd.blob_page.toNat + m) * g.pps) ∧
      st.num_pages.val.toNat = m ∧ st.last_page_len.val.toNat = g.ps ∧ n.val.toNat = m * g.ps ∧
      (rd.blob_page.toNat + m) * g.pps ≤ v.size ∧
      ∀ p, rd.blob_page.toNat ≤ p → p < rd.blob_page.toNat + m → PageFull g v p) ∨
  (∃ st n, res = .Ok (some (st, n)) ∧ rd.blob_page.toNat = g.full ∧
      rd'.blob_page.toNat = g.full + 1 ∧ (img st.buffer).toList = g.tail ∧ g.tail ≠ [] ∧
      st.num_pages.val.toNat = 1 ∧ st.last_page_len.val.toNat = g.tail.length ∧
      n.val.toNat = g.tail.length) ∨
  (res = .Ok none ∧ rd'.blob_page = rd.blob_page ∧ g.total ≤ rd.blob_page.toNat * g.ps) ∨
  (∃ e, res = .Err e ∧ rd'.blob_page = rd.blob_page ∧ FillError g v rd.blob_page.toNat e)

/-! ## Integer steps of `fill` -/

/-- `u64::saturating_mul` below `2^64`: the product. -/
theorem u64_sat_mul_eq {a b : U64} (h : a.toNat * b.toNat < 2 ^ 64) :
    core.num.U64.saturating_mul a b = pure (a.toNat * b.toNat).toUInt64 := by
  rw [core.num.U64.saturating_mul_eq, if_pos h, u64_mul_val h]

/-- `u64::saturating_sub` of a number not below the first: zero. -/
theorem u64_sat_sub_zero {a b : U64} (h : a.toNat ≤ b.toNat) :
    core.num.U64.saturating_sub a b = pure 0 := by
  rw [core.num.U64.saturating_sub_eq]
  congr 1
  by_cases hle : b ≤ a
  · rw [if_pos hle]
    have : b.toNat ≤ a.toNat := UInt64.le_iff_toNat_le.mp hle
    apply u64_ext
    rw [UInt64.toNat_sub_of_le _ _ hle]
    simp only [u64_zero_n]
    omega
  · rw [if_neg hle]

/-- `x - 0` on `usize` is `x`. -/
theorem usize_sub_zero (x : Usize) : Usize.sub x ⟨0⟩ = pure x := by
  rw [usize_sub_eq (by simp)]
  simp

/-- `Ord::min` on `usize` of a number not above the other: that number. -/
theorem usize_min_eq_left {a b : Usize} (h : a.val.toNat ≤ b.val.toNat) :
    core.cmp.Ord.min (Self := Usize) a b = pure a := by
  show pure (if (compare a b == Ordering.gt) = true then b else a) = _
  congr 1
  have hc : (compare a b == Ordering.gt) = decide (b.val.toNat < a.val.toNat) :=
    u64_compare_gt a.val b.val
  rw [hc, if_neg (by simp only [decide_eq_true_eq]; omega)]

/-- The handles a reader holds: its frozen tail. -/
def readerHandles {B : Type} (rd : PageReader B) : List Buf.Handle :=
  (rd.partial_page.map Buf.Handle.bytes).toList

/-- The handle a fill hands out: the bytes of the batch or of the tail. -/
def fillHandles : RRes (Option (BufferState × Usize)) → List Buf.Handle
  | .Ok (some (st, _)) => [.bytes st.buffer]
  | _ => []

/--
`PageReader::fill`: "Fills a buffer with the next batch of pages." For a reader of shape `g` on
the model blob, in every world, with any reads pending:

- a batch from storage: a new `Bytes` whose bytes are exactly the pages the blob shows from the
  reader's position, every one of them passed `validate_page` with a checksum that covers the
  whole page, and the position moves past them.
- the frozen tail: a clone of it handed out from memory when the position is at the last
  stored page. No request is issued.
- `None`: only when no page is left.
- an error: `InvalidChecksum` for a stored page that the blob holds and that does not validate
  in full (the `Bytes` of the batch is dropped), or the error of the demand read. The position
  does not move ("The decoder's position advances only after a batch passes checksum
  validation").

Premises: the reader's shape at the bytes of `w`, its frozen tail valid in `w` with any other
handles `hs`, at most 3 batches queued, `Env`. On return the handle handed out
(`fillHandles`) is valid with the reader's and `hs`, which keep their bytes. `hs` are spared
(`Buf.Spared`): their cells but shared counts are unchanged.

It never panics and never hangs. `Err(OffsetOverflow)` cannot occur for a reader built by
`PageReader::new`. The process can die at a wait or at the clone of the tail (the shared count
would overflow). `S` holds in every world it leaves.
-/
theorem wp_fill [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {S : World → Prop} {g : Geom} {v : Bytes} {hs : List Buf.Handle}
    (rd : PageReader Blob) (hS : World.Stable (ReadFoot rd.blob.val.id) S) {w : World}
    (hrd : ReaderOk (Buf.bytesIn w) g rd) (hbp : rd.blob_page.toNat ≤ g.maxPage)
    (hlen : (items rd.inflight).length ≤ 3) (henv : Env S g rd.blob.val.id v (items rd.inflight) w)
    (hb : Buf.Bufs w (readerHandles rd ++ hs)) {lent : List (PageReader Blob → M Unit)} :
    wp (PageReader.fill.closure_0 rd lent)
      { ok := fun x w' =>
          x.2 = { rd with blob_page := x.2.blob_page, inflight := x.2.inflight } ∧
          (items x.2.inflight).length ≤ 3 ∧ Env S g rd.blob.val.id v (items x.2.inflight) w' ∧
          FillResult (Buf.bytesIn w') g v rd x.2 x.1 ∧
          Buf.Bufs w' (fillHandles x.1 ++ readerHandles rd ++ hs) ∧
          Buf.Spared hs w w' ∧
          Buf.Unmoved (readerHandles rd ++ hs) w w',
        crash := fun w' => Env S g rd.blob.val.id v [] w' } w := by
  unfold PageReader.fill.closure_0
  extract_lets bb252 t6 t8 t7 t12 retOv t50 retNone lt57 tl0 bb244 t401 retInv bb25 t14 t21 t23
    t25 jpMain
  rw [M.onDrops_pure_bind, wp_onDrops]
  have hps := hrd.ps_pos
  have hpps := hrd.pps_eq
  have hpbs := hrd.pbs_eq
  have hroom := hrd.room
  have htl := hrd.tail_lt
  have hmulle : rd.blob_page.toNat * (g.ps + 12) ≤ g.maxPage * (g.ps + 12) :=
    Nat.mul_le_mul_right _ hbp
  have hlt : rd.blob_page.toNat * rd.physical_page_size.val.toNat < 2 ^ 64 := by
    rw [hpps]; omega
  have estart : (rd.blob_page * rd.physical_page_size.val).toNat =
      rd.blob_page.toNat * (g.ps + 12) := by
    rw [u64_mul_val hlt, toNat_toUInt64 hlt, hpps]
  have hmulinj : rd.blob_page.toNat * (g.ps + 12) = g.full * (g.ps + 12) ↔
      rd.blob_page.toNat = g.full :=
    ⟨fun h => Nat.eq_of_mul_eq_mul_right (Nat.succ_pos _) h, fun h => by rw [h]⟩
  -- The read path: no page left, or a batch from storage that is validated page by page.
  have hread : ∀ w1, Env S g rd.blob.val.id v (items rd.inflight) w1 →
      Buf.Bufs w1 (readerHandles rd ++ hs) →
      (g.full ≤ rd.blob_page.toNat → g.total ≤ rd.blob_page.toNat * g.ps) →
      wp (bb25 (rd.blob_page * rd.physical_page_size.val) rd.page_size.val rd)
        { ok := fun x w' =>
            x.2 = { rd with blob_page := x.2.blob_page, inflight := x.2.inflight } ∧
            (items x.2.inflight).length ≤ 3 ∧ Env S g rd.blob.val.id v (items x.2.inflight) w' ∧
            FillResult (Buf.bytesIn w') g v rd x.2 x.1 ∧
            Buf.Bufs w' (fillHandles x.1 ++ readerHandles rd ++ hs) ∧
            Buf.Spared hs w1 w' ∧
            Buf.Unmoved (readerHandles rd ++ hs) w1 w',
          crash := fun w' => Env S g rd.blob.val.id v [] w' } w1 := by
    intro w1 he1 hb1 hend
    -- The reads stop at the end of the stored pages.
    have hpendN : rd.physical_end.toNat = g.full * (g.ps + 12) := by rw [hrd.pend, hpbs]
    simp only [bb25, bb252, bb244, retNone, t50, retInv, t401, tl0, u64_ge_eq, estart, hpendN]
    by_cases hge : g.full ≤ rd.blob_page.toNat
    · have hle : g.full * (g.ps + 12) ≤ rd.blob_page.toNat * (g.ps + 12) :=
        Nat.mul_le_mul_right _ hge
      simp only [hle, decide_true, ite_true, wp_pure]
      exact ⟨trivial, hlen, he1, Or.inr (Or.inr (Or.inl ⟨rfl, rfl, hend hge⟩)), hb1,
        Buf.spared_refl _ _, fun _ _ => rfl⟩
    · have hlt' : rd.blob_page.toNat < g.full := by omega
      have hnle : ¬ (g.full * (g.ps + 12) ≤ rd.blob_page.toNat * (g.ps + 12)) := by
        intro hle
        have := Nat.le_of_mul_le_mul_right hle (Nat.succ_pos _)
        omega
      simp only [hnle, decide_false, Bool.false_eq_true, ite_false, PageReader.read_batch,
        pure_bind]
      rw [wp_bind]
      refine wp_mono (wp_read_batch rd hS hrd hlt' hlen he1 hb1) ?_ False.elim (fun _ h => h)
        False.elim
      rintro ⟨res, rd1⟩ w2 ⟨hrd1, hl1, he2, hk2, hu2, hres⟩
      simp only at hrd1 hl1 he2 hres
      obtain ⟨q1, rfl⟩ : ∃ q1, rd1 = { rd with inflight := q1 } := ⟨_, hrd1⟩
      rcases hres with ⟨pages, bufs, rfl, hpos, hle, hb2, hview, hin, h63⟩ |
        ⟨e0, m, rfl, hb2, herr⟩
      · simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind]
        -- Coalesce, freeze and the conversion to Bytes: one new Bytes of the batch. Every step
        -- keeps Env and the cells and bytes of the handles held.
        have hS2 := env_stable hS g v (items q1)
        rw [wp_bind]
        have hn : ∀ v', Buf.view w2 (.muts bufs) = some v' → v'.size < 2 ^ 63 := fun _ hv => by
          rw [hview] at hv; cases hv; rw [Array.size_extract]; omega
        refine wp_mono (wp_and_within hS2 ((Buf.coalesce_within _).mono bufEff_readFoot) he2
          (Buf.coalesce hb2 hn)) ?_ False.elim (fun _ h => h.1.elim) False.elim
        rintro mb wa ⟨⟨hba, hva, hka, hua⟩, hea⟩
        rw [Post.bind_ok, wp_bind]
        refine wp_mono (wp_and_within hS2 ((Buf.freeze_within _).mono bufEff_readFoot) hea
          (Buf.freeze hba)) ?_ False.elim (fun _ h => h.1.elim) False.elim
        rintro fb wb ⟨⟨hbb, hvb, hkb, hub⟩, heb⟩
        rw [Post.bind_ok, wp_bind]
        refine wp_mono (wp_and_within hS2 ((Buf.into_bytes_within _).mono bufEff_readFoot) heb
          (Buf.into_bytes_view hbb)) ?_ False.elim (fun _ h => h.2.mono fun _ h => nomatch h)
          False.elim
        rintro B w3 ⟨⟨hb3, hv3, hk3, hu3⟩, he3⟩
        rw [Post.bind_ok]
        simp only [core.iter.traits.collect.IntoIterator.into_iter, pure_bind]
        have h13 : Buf.Spared (readerHandles rd ++ hs) w1 w3 ∧
            Buf.Unmoved (readerHandles rd ++ hs) w1 w3 := by
          have t1 := keeps_unmoved_trans hk2 hu2 hka hua
          have t2 := keeps_unmoved_trans t1.1 t1.2 hkb hub
          exact spared_unmoved_trans (Buf.spared_of_keeps t2.1) t2.2 hk3 hu3
        have hpl := usize_lt pages
        have hbm : (rd.blob_page.toNat + pages.val.toNat) * (g.ps + 12) ≤ g.full * (g.ps + 12) :=
          Nat.mul_le_mul_right _ hle
        have hadd : (rd.blob_page.toNat + pages.val.toNat) * (g.ps + 12) =
            rd.blob_page.toNat * (g.ps + 12) + pages.val.toNat * (g.ps + 12) := Nat.add_mul _ _ _
        have hpbslt := rd.physical_blob_size.toNat_lt
        have hin' : rd.blob_page.toNat * (g.ps + 12) + pages.val.toNat * (g.ps + 12) ≤ v.size := hin
        -- The bytes of the batch, as the world shows them from here on.
        have hvB : Buf.view w3 (.bytes B) = some (v.extract (rd.blob_page.toNat * (g.ps + 12))
            (rd.blob_page.toNat * (g.ps + 12) + pages.val.toNat * (g.ps + 12))) := by
          rw [hv3, hvb, hva, hview]
          rfl
        have harr : Buf.bytesIn w3 B = v.extract (rd.blob_page.toNat * (g.ps + 12))
            (rd.blob_page.toNat * (g.ps + 12) + pages.val.toNat * (g.ps + 12)) := by
          have h := Buf.view_bytesIn hb3
          rw [hvB] at h
          exact (Option.some.inj h).symm
        have hsize : (Buf.bytesIn w3 B).size = pages.val.toNat * (g.ps + 12) := by
          rw [harr, Array.size_extract]; omega
        refine wp_rustLoop_variant
          (fun s w' => w' = w3 ∧ s.1 = rd.page_size.val ∧ s.2.1 = pages ∧ s.2.2.1 = B ∧
            s.2.2.2.2.2.2 = { rd with inflight := q1 } ∧
            ∃ i, i ≤ pages.val.toNat ∧ s.2.2.2.2.2.1 = ⟨usz i, pages⟩ ∧
              s.2.2.2.1.val.toNat = i * g.ps ∧ (0 < i → s.2.2.2.2.1.val.toNat = g.ps) ∧
              ∀ j, j < i → PageFull g v (rd.blob_page.toNat + j))
          (fun s _ => pages.val.toNat - s.2.2.2.2.2.1.start.val.toNat) ?_
          ⟨rfl, rfl, rfl, rfl, rfl, 0, Nat.zero_le _, rfl, by simp, by simp, by simp⟩
        rintro ⟨ps', p', b', tot, last, it, self⟩ w4
          ⟨hw, hps', hp', hb', hself, i, hi, hit, htot, hlast, hval⟩
        simp only at hw hps' hp' hb' hself hit htot hlast
        subst w4 ps' p' b' self it
        have ei : (usz i).val.toNat = i := usz_n (by omega)
        simp only [range_next, pure_bind, ei]
        by_cases hlt2 : i < pages.val.toNat
        · have himul : i * (g.ps + 12) + (g.ps + 12) ≤ pages.val.toNat * (g.ps + 12) := by
            have := Nat.mul_le_mul_right (g.ps + 12) (show i + 1 ≤ pages.val.toNat from hlt2)
            rwa [Nat.succ_mul] at this
          have himul' : i * g.ps + g.ps ≤ pages.val.toNat * (g.ps + 12) := by
            have := Nat.mul_le_mul_left i (Nat.le_add_right g.ps 12)
            omega
          have e1 : (usz (i * (g.ps + 12))).val.toNat = i * (g.ps + 12) := usz_n (by omega)
          have e2 : (usz (i * (g.ps + 12) + (g.ps + 12))).val.toNat =
              i * (g.ps + 12) + (g.ps + 12) := usz_n (by omega)
          have hslice : (Buf.bytesIn w3 B).extract (i * (g.ps + 12))
              (i * (g.ps + 12) + (g.ps + 12)) =
              v.extract ((rd.blob_page.toNat + i) * g.pps)
                ((rd.blob_page.toNat + i + 1) * g.pps) := by
            rw [harr, Array.extract_extract]
            show v.extract _ _ = v.extract ((rd.blob_page.toNat + i) * (g.ps + 12))
              ((rd.blob_page.toNat + i + 1) * (g.ps + 12))
            rw [Nat.succ_mul, Nat.add_mul]
            congr 1
            omega
          simp only [hlt2, ite_true]
          rw [usize_mul_eq (by rw [ei, hpps]; omega), ei, hpps]
          simp only [pure_bind]
          rw [wp_bind]
          refine wp_mono (Buf.bytes_as_ref hb3) ?_ False.elim (fun _ h => h.elim) False.elim
          rintro a w5 ⟨hw5, ha⟩
          subst w5
          have ha' : a = Buf.bytesIn w3 B := by
            have h := Buf.view_bytesIn hb3
            rw [ha] at h
            exact Option.some.inj h
          subst ha'
          rw [Post.bind_ok]
          rw [usize_add_eq (by rw [e1, hpps]; omega), e1, hpps]
          simp only [pure_bind, core.ops.index.Index.index, e1, e2]
          rw [ite_eq_left ⟨Nat.le_add_right _ _, by rw [hsize]; exact himul⟩]
          simp only [pure_bind]
          rw [Checksum.validate_page_eq _ (by rw [Array.size_extract]; omega), hslice]
          simp only [pure_bind]
          have hpin : (rd.blob_page.toNat + i + 1) * g.pps ≤ v.size := by
            have := Nat.mul_le_mul_right (g.ps + 12)
              (show rd.blob_page.toNat + i + 1 ≤ rd.blob_page.toNat + pages.val.toNat by omega)
            show (rd.blob_page.toNat + i + 1) * (g.ps + 12) ≤ v.size
            omega
          have hpfull : rd.blob_page.toNat + i < g.full := by omega
          -- A page that fails drops the Bytes of the batch: the handles held stay valid.
          have hdrop : ∀ (Q : Post _), (∀ w4, Buf.Bufs w4 (readerHandles rd ++ hs) →
              Buf.Spared hs w1 w4 →
              Buf.Unmoved (readerHandles rd ++ hs) w1 w4 →
              Env S g rd.blob.val.id v (items q1) w4 → Q.ok () w4) →
              wp (core.mem.drop_glue B) Q w3 := by
            intro Q hQ
            refine wp_mono (wp_and_within hS2 ((Buf.bytes_drop_within _).mono bufEff_readFoot) he3
              (Buf.bytes_drop hb3)) ?_ False.elim (fun _ h => h.1.elim) False.elim
            rintro u w4 ⟨⟨hb4, hk4, hu4⟩, he4⟩
            have t := spared_unmoved_trans h13.1 h13.2 hk4 hu4
            exact hQ w4 hb4 (t.1.mono fun x hx => List.mem_append_right _ hx) t.2 he4
          cases hres : pageResult (v.extract ((rd.blob_page.toNat + i) * g.pps)
              ((rd.blob_page.toNat + i + 1) * g.pps)) with
          | none =>
            simp only [pure_bind, wp_bind]
            refine hdrop _ fun w4 hb4 hk4 hu4 he4 => ?_
            simp only [Post.bind_ok, wp_pure, Post.loop_ok_inr]
            refine ⟨trivial, hl1, he4, Or.inr (Or.inr (Or.inr ⟨_, rfl, rfl, Or.inl ⟨rfl,
              rd.blob_page.toNat + i, Nat.le_add_right _ _, hpfull, hpin, ?_⟩⟩)), hb4, hk4, hu4⟩
            rintro ⟨c, hc, -⟩
            rw [hres] at hc
            cases hc
          | some c =>
            have hclen := u16_toUsize c.len
            simp only [usize_lt_eq, hclen, hrd.ps_eq]
            by_cases hshort : c.len.toNat < g.ps
            · simp only [hshort, decide_true, ite_true, pure_bind, wp_bind]
              refine hdrop _ fun w4 hb4 hk4 hu4 he4 => ?_
              simp only [Post.bind_ok, wp_pure, Post.loop_ok_inr]
              refine ⟨trivial, hl1, he4, Or.inr (Or.inr (Or.inr ⟨_, rfl, rfl, Or.inl ⟨rfl,
                rd.blob_page.toNat + i, Nat.le_add_right _ _, hpfull, hpin, ?_⟩⟩)), hb4, hk4,
                hu4⟩
              rintro ⟨c', hc', hlen'⟩
              rw [hres] at hc'
              cases hc'
              omega
            · have hfit : tot.val.toNat + rd.page_size.val.toNat < 2 ^ 64 := by
                rw [htot, hrd.ps_eq]; omega
              simp only [hshort, decide_false, Bool.false_eq_true, ite_false]
              rw [usize_add_eq hfit]
              simp only [pure_bind, wp_pure, Post.loop_ok_inl]
              refine ⟨⟨trivial, trivial, trivial, trivial, trivial, i + 1, hlt2, rfl, ?_,
                fun _ => hrd.ps_eq, ?_⟩, ?_⟩
              · show (usz (tot.val.toNat + rd.page_size.val.toNat)).val.toNat = (i + 1) * g.ps
                rw [usz_n hfit, htot, hrd.ps_eq, Nat.succ_mul]
              · intro j hj
                by_cases hji : j < i
                · exact hval j hji
                · have hje : j = i := by omega
                  subst hje
                  refine ⟨c, hres, ?_⟩
                  obtain ⟨⟨h12, -, hle2, -⟩, hslot⟩ := pageResult_sound _ c hres
                  rw [hslot] at hle2
                  have hsz : (v.extract ((rd.blob_page.toNat + j) * g.pps)
                      ((rd.blob_page.toNat + j + 1) * g.pps)).size = g.ps + 12 := by
                    rw [Array.size_extract, Nat.succ_mul]
                    have : (rd.blob_page.toNat + j) * g.pps + g.pps ≤ v.size := by
                      rw [← Nat.succ_mul]; exact hpin
                    show min ((rd.blob_page.toNat + j) * g.pps + g.pps) v.size -
                      (rd.blob_page.toNat + j) * g.pps = g.ps + 12
                    have hg : g.pps = g.ps + 12 := rfl
                    omega
                  have hle3 : c.len.toNat ≤ (v.extract ((rd.blob_page.toNat + j) * g.pps)
                      ((rd.blob_page.toNat + j + 1) * g.pps)).size - 12 := hle2
                  rw [hsz] at hle3
                  omega
              · show pages.val.toNat - (usz (i + 1)).val.toNat < pages.val.toNat - i
                rw [usz_n (by omega)]
                omega
        · have him : i = pages.val.toNat := by omega
          subst him
          have hbsum : rd.blob_page.toNat + pages.val.toNat < 2 ^ 64 := by
            have := Nat.le_mul_of_pos_right g.full (show 0 < g.ps + 12 from Nat.succ_pos _)
            omega
          -- The replay ends at the logical size, at or past the end of the batch: the cut of the
          -- last page is zero.
          have hmul64 : (rd.blob_page.toNat + pages.val.toNat).toUInt64.toNat *
              rd.page_size.val.toNat < 2 ^ 64 := by
            rw [toNat_toUInt64 hbsum, hrd.ps_eq]
            have h1 := Nat.mul_le_mul_left (rd.blob_page.toNat + pages.val.toNat)
              (Nat.le_add_right g.ps 12)
            omega
          have hcut : ((rd.blob_page.toNat + pages.val.toNat).toUInt64.toNat *
              rd.page_size.val.toNat).toUInt64.toNat ≤ rd.logical_end.toNat := by
            rw [toNat_toUInt64 hmul64, toNat_toUInt64 hbsum, hrd.ps_eq, hrd.lend, hrd.lbs_eq]
            unfold Geom.total
            have h1 := Nat.mul_le_mul_right g.ps hle
            omega
          simp only [hlt2, ite_false, widen_usize_u64, pure_bind]
          rw [u64_add_eq hbsum]
          simp only [pure_bind, u64_sat_mul_eq hmul64]
          simp only [pure_bind, u64_sat_sub_zero hcut, u64_toUsize, usize_sub_zero, wp_pure,
            Post.loop_ok_inr]
          refine ⟨trivial, hl1, he3, Or.inl ⟨_, _, pages.val.toNat, rfl, hpos, hle, ?_, ?_, rfl,
            hlast hpos, htot, ?_, ?_⟩, ?_, h13.1.mono fun x hx => List.mem_append_right _ hx,
            h13.2⟩
          · exact toNat_toUInt64 hbsum
          · rw [harr]
            show _ = v.extract (rd.blob_page.toNat * (g.ps + 12))
              ((rd.blob_page.toNat + pages.val.toNat) * (g.ps + 12))
            rw [hadd]
          · show (rd.blob_page.toNat + pages.val.toNat) * (g.ps + 12) ≤ v.size
            rw [hadd]
            exact hin'
          · intro p hp1 hp2
            have := hval (p - rd.blob_page.toNat) (by omega)
            rwa [show rd.blob_page.toNat + (p - rd.blob_page.toNat) = p by omega] at this
          · exact hb3
      · simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, wp_pure,
          core.ops.try_trait.FromResidual.from_residual, from_self]
        exact ⟨trivial, hl1, he2,
          Or.inr (Or.inr (Or.inr ⟨_, rfl, rfl, Or.inr ⟨e0, m, rfl, herr⟩⟩)), hb2,
          (Buf.spared_of_keeps hk2).mono fun x hx => List.mem_append_right _ hx, hu2⟩
  -- The stored bytes before the reader's page: `blob_page * page_size`, no saturation.
  have hst : rd.blob_page.toNat * rd.page_size.val.toNat < 2 ^ 64 := by
    rw [hrd.ps_eq]
    have h1 := Nat.mul_le_mul_left rd.blob_page.toNat (Nat.le_add_right g.ps 12)
    omega
  simp only [t6, t8, t7, t12, retOv, t14, t21, t23, t25, jpMain, bb252, core.num.U64.checked_mul,
    usize_toU64, hlt, ite_true, pure_bind, u64_beq_eq, estart, hpbs, hmulinj, widen_usize_u64]
  simp only [u64_sat_mul_eq hst, pure_bind]
  by_cases hfull : rd.blob_page.toNat = g.full
  · have hdec : decide (rd.blob_page.toNat = g.full) = true := decide_eq_true hfull
    simp only [hdec, ite_true]
    have hpe := hrd.partial_eq
    -- The replay ends at the logical size: past the stored pages exactly when a tail is frozen.
    have hgt : U64.gt rd.logical_end (rd.blob_page.toNat * rd.page_size.val.toNat).toUInt64 =
        decide (g.full * g.ps < g.total) := by
      rw [u64_gt_eq, toNat_toUInt64 hst, hrd.ps_eq, hfull, hrd.lend, hrd.lbs_eq]
    rw [hgt]
    rcases Option.eq_none_or_eq_some rd.partial_page with hp | ⟨p, hp⟩
    · rw [hp] at hpe
      simp only at hpe
      have hno : decide (g.full * g.ps < g.total) = false := by
        unfold Geom.total
        rw [hpe]
        simp
      simp only [hno, Bool.false_eq_true, ite_false]
      exact hread w henv hb (fun _ => by
        unfold Geom.total
        rw [hpe, hfull]
        simp)
    · rw [hp] at hpe
      simp only at hpe
      have htl0 : g.tail.length ≠ 0 := fun h => hpe.2 (List.eq_nil_of_length_eq_zero h)
      have hyes : decide (g.full * g.ps < g.total) = true := by
        unfold Geom.total
        simp only [decide_eq_true_eq]
        omega
      have hmax : g.maxPage = g.full + 1 := by
        unfold Geom.maxPage
        rw [ite_eq_right hpe.2]
      have hone : g.full + 1 ≤ (g.full + 1) * (g.ps + 12) :=
        Nat.le_mul_of_pos_right _ (Nat.succ_pos _)
      have hpslt := hrd.ps_lt
      have hadd1 : rd.blob_page.toNat + (1 : U64).toNat < 2 ^ 64 := by
        rw [u64_one_n, hfull]
        rw [hmax] at hroom
        omega
      -- The frozen tail: its bytes in w, then a clone of it handed out.
      have hrh : readerHandles rd = [.bytes p] := by simp [readerHandles, hp]
      have hbp' : Buf.Bufs w (.bytes p :: hs) := by rw [hrh] at hb; exact hb
      obtain ⟨a, hva, hsza⟩ := Buf.bytes_view_size hbp'
      have hbi : Buf.bytesIn w p = a := by
        have h := Buf.view_bytesIn hbp'
        rw [hva] at h
        exact (Option.some.inj h).symm
      -- The length the law gives the tail is the length of its bytes.
      have hsz : _ = g.tail.length :=
        hsza.symm.trans (by rw [← hbi, ← hpe.1, Array.length_toList])
      -- The tail's length, clamped at the replay's end: the whole tail.
      have hsubN : (rd.blob_page.toNat * rd.page_size.val.toNat).toUInt64.toNat ≤
          rd.logical_end.toNat := by
        rw [toNat_toUInt64 hst, hrd.ps_eq, hfull, hrd.lend, hrd.lbs_eq]
        unfold Geom.total
        omega
      have hsubv : U64.sub rd.logical_end (rd.blob_page.toNat * rd.page_size.val.toNat).toUInt64 =
          pure g.tail.length.toUInt64 := by
        rw [u64_sub_eq hsubN, toNat_toUInt64 hst, hrd.ps_eq, hfull, hrd.lend, hrd.lbs_eq]
        unfold Geom.total
        congr 2
        omega
      have hmin : core.cmp.Ord.min (Self := Usize) (Raw.usize p.len) ⟨g.tail.length.toUInt64⟩ =
          pure (Raw.usize p.len) :=
        usize_min_eq_left (Nat.le_of_eq (by
          show p.len.toUInt64.toNat = g.tail.length.toUInt64.toNat
          rw [hsz]))
      simp only [hyes, ite_true, hp, Buf.bytes_len_eq, pure_bind]
      rw [u64_add_eq hadd1]
      simp only [pure_bind, hsubv, u64_toUsize, hmin]
      rw [wp_bind]
      refine wp_mono (wp_and_within (env_stable hS g v _)
        ((Buf.bytes_clone_within _).mono bufEff_readFoot) henv (Buf.bytes_clone hbp')) ?_
        False.elim (fun _ h => h.2.mono fun _ h => nomatch h) False.elim
      rintro c w' ⟨⟨hbc, hvc, hkc, huc⟩, he'⟩
      rw [Post.bind_ok, wp_pure]
      have hbc' : Buf.bytesIn w' c = a := by
        have h := Buf.view_bytesIn hbc
        rw [hvc, hva] at h
        exact (Option.some.inj h).symm
      rw [hrh]
      refine ⟨rfl, hlen, he', Or.inr (Or.inl ⟨_, _, rfl, hfull, ?_, ?_, hpe.2, rfl, ?_, ?_⟩),
        hbc, hkc, huc⟩
      · show (rd.blob_page.toNat + (1 : U64).toNat).toUInt64.toNat = g.full + 1
        rw [toNat_toUInt64 hadd1, u64_one_n, hfull]
      · show (Buf.bytesIn w' c).toList = g.tail
        rw [hbc', ← hbi]
        exact hpe.1
      · change (Nat.toUInt64 _).toNat = g.tail.length
        rw [toNat_toUInt64 (by omega), hsz]
      · change (Nat.toUInt64 _).toNat = g.tail.length
        rw [toNat_toUInt64 (by omega), hsz]
  · have hdec : decide (rd.blob_page.toNat = g.full) = false := decide_eq_false hfull
    simp only [hdec, Bool.false_eq_true, ite_false]
    refine hread w henv hb (fun hge => ?_)
    have h1 : (g.full + 1) * g.ps ≤ rd.blob_page.toNat * g.ps :=
      Nat.mul_le_mul_right _ (by omega)
    rw [Nat.succ_mul] at h1
    unfold Geom.total
    omega


/-! ## `Replay::ensure` -/

/-- A reader that differs in its position and its queue only has the same shape. -/
theorem ReaderOk.same {g : Geom} {rd rd' : PageReader Blob} (h : ReaderOk img g rd)
    (he : rd' = { rd with blob_page := rd'.blob_page, inflight := rd'.inflight }) :
    ReaderOk img g rd' := by
  rw [he]
  exact ⟨h.ps_pos, h.ps_lt, h.ps_eq, h.pps_eq, h.pbs_eq, h.lbs_eq, h.tail_lt, h.partial_eq,
    h.batch, h.room, h.lend, h.pend⟩

/-- Replacing the reader by one at the same position keeps the replay invariant. -/
theorem ReplayAt.with_reader {g : Geom} {v : Bytes} {r : Replay Blob} {pos : Nat}
    (h : ReplayAt img g v r pos) (rd : PageReader Blob)
    (he : rd = { r.reader with blob_page := rd.blob_page, inflight := rd.inflight })
    (hbp : rd.blob_page = r.reader.blob_page) : ReplayAt img g v { r with reader := rd } pos := by
  have hpps : rd.physical_page_size = r.reader.physical_page_size := by rw [he]
  have hps : rd.page_size = r.reader.page_size := by rw [he]
  refine ⟨h.reader.same he, h.buf, h.buf_pps.trans hpps.symm, h.buf_ps.trans hps.symm, ?_, ?_, ?_,
    h.bytes, ?_, ?_⟩
  · show rd.blob_page.toNat ≤ g.maxPage
    rw [hbp]; exact h.bp_le
  · intro hemp
    show pos = g.reach rd.blob_page.toNat + _ ∧ _ ≤ g.nextLen rd.blob_page.toNat
    rw [hbp]; exact h.place_empty hemp
  · intro hne
    show pos + _ = g.reach rd.blob_page.toNat
    rw [hbp]; exact h.place_full hne
  · intro p hp1 hp2 hp3
    have hp2' : p < rd.blob_page.toNat := hp2
    rw [hbp] at hp2'
    exact h.valid p hp1 hp2' hp3
  · exact h.done

/-- What `ensure n` returns for a replay at position `pos` and leaves as replay `r'`. -/
def EnsureResult (g : Geom) (v : Bytes) (pos : Nat) (n : Usize) (r' : Replay Blob)
    (res : RRes Bool) : Prop :=
  (res = .Ok true ∧ n.val.toNat ≤ r'.buffer.remaining.val.toNat) ∨
  (res = .Ok false ∧ r'.exhausted = true ∧
      r'.buffer.remaining.val.toNat = g.total - pos ∧ g.total - pos < n.val.toNat) ∨
  (∃ e, res = .Err e ∧ FillError g v r'.reader.blob_page.toNat e)

/-- The handles of a replay with others, the reader's first. -/
theorem replayHandles_perm {B : Type} (r : Replay B) (hs : List Buf.Handle) :
    (replayHandles r ++ hs).Perm (readerHandles r.reader ++ (handlesOf r.buffer ++ hs)) := by
  show ((handlesOf r.buffer ++ readerHandles r.reader) ++ hs).Perm _
  rw [List.append_assoc]
  exact List.perm_append_comm_assoc _ _ _

/-- The handles of a buffer after a push: those before, then the pushed batch. -/
theorem handlesOf_pushed (rb : ReplayBuf) (st : BufferState) (n : Usize) :
    handlesOf (pushed rb st n) = handlesOf rb ++ [.bytes st.buffer] := by
  simp [handlesOf, pushed, items_deque]

/-- The handles after a fill that handed out `b` and a push of it, with the others. -/
theorem pushed_perm (A R H : List Buf.Handle) (b : Buf.Handle) :
    (b :: (R ++ (A ++ H))).Perm ((A ++ [b]) ++ R ++ H) := by
  have h1 : ((A ++ [b]) ++ R ++ H) = A ++ (b :: (R ++ H)) := by simp
  rw [h1]
  exact ((List.perm_append_comm_assoc A R H).cons b).symm.trans List.perm_middle.symm

/--
`Replay::ensure n` buffers `n` bytes of the content from the replay position, or all that
remain, and keeps the buffered bytes equal to the content.

Premises: `ReplayAt g v r pos` at the bytes of `w` (`Buf.bytesIn w`): the replay is at `pos` of
the content its blob stands for when the blob shows `v`, reading its buffered bytes through its
handles in the world. The replay's handles are valid in `w` with any others `hs` (`hb`). At
most 3 batches in flight (`hlen`). `Env`: `S` holds, tickets are well formed, the blob is
`Steady` at `v` (no pending request writes it, other requests on other blobs may be pending),
each queued batch is a started read of its pages. `S` is stable under reads of the blob (`hS`).

Outcomes. In each `Env` holds again and, on return, `ReplayAt` holds at the same `pos` at the
bytes of the world it returns in, the replay's handles are valid with `hs`, and `hs` keep their
cells and their bytes.
- ok: `Ok(true)` with at least `n` bytes buffered. `Ok(false)`: exhausted, and the buffer is
  everything from `pos` to the end, fewer than `n` bytes. `Err e` with `FillError`: a stored
  page did not validate in full (`InvalidChecksum`), or the error of a read. Nothing buffered
  is lost.
- panic: never.
- crash: the process can die at a wait or at the clone of the frozen tail. `S` holds there,
  with every started or dropped read pending or completed, as the oracle decides.
- div: never. The loop variant is `2 * (maxPage - blob_page)`, plus one until exhausted.
-/
theorem wp_ensure [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {S : World → Prop} {g : Geom} {v : Bytes} {hs : List Buf.Handle}
    (r : Replay Blob) (n : Usize) (pos : Nat) (hS : World.Stable (ReadFoot r.reader.blob.val.id) S)
    {w : World} (h : ReplayAt (Buf.bytesIn w) g v r pos)
    (hb : Buf.Bufs w (replayHandles r ++ hs)) (hlen : (items r.reader.inflight).length ≤ 3)
    (henv : Env S g r.reader.blob.val.id v (items r.reader.inflight) w)
    {lent : List (Replay Blob → M Unit)} :
    wp (Replay.ensure.closure_0 r n lent)
      { ok := fun x w' => ReplayAt (Buf.bytesIn w') g v x.2 pos ∧
          Buf.Bufs w' (replayHandles x.2 ++ hs) ∧ Buf.Spared hs w w' ∧
          Buf.Unmoved hs w w' ∧ x.2.reader.blob = r.reader.blob ∧
          (items x.2.reader.inflight).length ≤ 3 ∧
          Env S g r.reader.blob.val.id v (items x.2.reader.inflight) w' ∧
          EnsureResult g v pos n x.2 x.1,
        crash := fun w' => Env S g r.reader.blob.val.id v [] w' } w := by
  unfold Replay.ensure.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, pure_bind]
  refine wp_rustLoop_variant
    (fun s w' => s.1 = n ∧ ReplayAt (Buf.bytesIn w') g v s.2 pos ∧
      Buf.Bufs w' (replayHandles s.2 ++ hs) ∧ Buf.Spared hs w w' ∧
      Buf.Unmoved hs w w' ∧ s.2.reader.blob = r.reader.blob ∧
      (items s.2.reader.inflight).length ≤ 3 ∧
      Env S g r.reader.blob.val.id v (items s.2.reader.inflight) w')
    (fun s _ => 2 * (g.maxPage - s.2.reader.blob_page.toNat) +
      (if s.2.exhausted = true then 0 else 1)) ?_
    ⟨rfl, h, hb, Buf.spared_refl _ _, fun _ _ => rfl, rfl, hlen, henv⟩
  rintro ⟨n', self⟩ w1 ⟨hn', hr1, hb1, hkw, huw, hbl, hl, he⟩
  simp only at hn' hr1 hb1 hkw huw hbl hl he
  subst n'
  simp only [usize_lt_eq, usize_ge_eq]
  by_cases hlt : self.buffer.remaining.val.toNat < n.val.toNat
  · simp only [hlt, decide_true, ite_true]
    by_cases hx : self.exhausted = true
    · have hnle : ¬ (n.val.toNat ≤ self.buffer.remaining.val.toNat) := by omega
      have hall := hr1.exhausted_all hx
      simp only [hx, ite_true, wp_pure, Post.loop_ok_inr, hnle, decide_false]
      exact ⟨hr1, hb1, hkw, huw, hbl, hl, he, Or.inr (Or.inl ⟨rfl, hx, hall, by omega⟩)⟩
    · have hxf : self.exhausted = false := by simpa using hx
      have hS' : World.Stable (ReadFoot self.reader.blob.val.id) S := by rw [hbl]; exact hS
      have he' : Env S g self.reader.blob.val.id v (items self.reader.inflight) w1 := by
        rw [hbl]; exact he
      simp only [hx, Bool.false_eq_true, ite_false, PageReader.fill, pure_bind]
      rw [wp_bind]
      refine wp_mono (wp_fill self.reader hS' hr1.reader hr1.bp_le hl he'
        (Buf.perm hb1 (replayHandles_perm self hs))) ?_ False.elim
        (fun _ hc => by rw [← hbl]; exact hc) False.elim
      rintro ⟨res, rd1⟩ w2 ⟨hrd1, hl1, he2, hres, hb2, hk2, hu2⟩
      simp only at hrd1 hl1 he2 hres hb2 hk2 hu2
      rw [hbl] at he2
      have hb1' : rd1.blob = r.reader.blob := by rw [hrd1]; exact hbl
      have hpps1 : rd1.physical_page_size = self.reader.physical_page_size := by rw [hrd1]
      have hps1 : rd1.page_size = self.reader.page_size := by rw [hrd1]
      have hpp1 : rd1.partial_page = self.reader.partial_page := by rw [hrd1]
      have hrh1 : readerHandles rd1 = readerHandles self.reader := by
        simp only [readerHandles, hpp1]
      -- What the fill kept: the replay's handles show the same bytes, hs are spared.
      have hu2' : Buf.Unmoved (replayHandles self ++ hs) w1 w2 := fun x hx =>
        hu2 x ((replayHandles_perm self hs).subset hx)
      have hag := replay_agree hu2'
      have hr2 : ReplayAt (Buf.bytesIn w2) g v self pos := hr1.congr hag.1 hag.2
      have hkh := spared_unmoved_trans hkw huw (hk2.mono fun x hx => List.mem_append_right _ hx)
        (fun x hx => hu2 x (by simp [hx]))
      -- The handles of the replay after the fill, with no batch pushed.
      have hbn : ∀ x : RRes (Option (BufferState × Usize)), fillHandles x = [] →
          Buf.Bufs w2
            (fillHandles x ++ readerHandles self.reader ++ (handlesOf self.buffer ++ hs)) →
          Buf.Bufs w2 (replayHandles { self with reader := rd1 } ++ hs) := by
        intro x hx hbx
        rw [hx, List.nil_append] at hbx
        have := Buf.perm hbx (replayHandles_perm self hs).symm
        show Buf.Bufs w2 ((handlesOf self.buffer ++ readerHandles rd1) ++ hs)
        rw [hrh1]
        exact this
      rcases hres with ⟨st, nn, m, rfl, hm, hfull, hbp1, hbuf, hnum, hlast, hnn, hin, hval⟩ |
        ⟨st, nn, rfl, hat, hbp1, hbuf, hne, hnum, hlast, hnn⟩ | ⟨rfl, hbp1, hend⟩ |
        ⟨e, rfl, hbp1, herr⟩
      · obtain ⟨hpush, hat'⟩ := replayAt_push_batch hr2 rd1 st nn (hr2.reader.same hrd1) hpps1
          hps1 hbp1 hbuf hnum hlast hm hin hfull hnn hval hxf
        have hble := hat'.bp_le
        rw [hxf] at hat'
        simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, hpush, wp_pure,
          Post.loop_ok_inl]
        refine ⟨⟨trivial, hat', ?_, hkh.1, hkh.2, hb1', hl1, he2⟩, ?_⟩
        · show Buf.Bufs w2 ((handlesOf (pushed self.buffer st nn) ++ readerHandles rd1) ++ hs)
          rw [handlesOf_pushed, hrh1]
          exact Buf.perm hb2 (pushed_perm _ _ _ _)
        · simp only [hx, Bool.false_eq_true, ite_false]
          have hble' : rd1.blob_page.toNat ≤ g.maxPage := hble
          omega
      · obtain ⟨hpush, hat'⟩ := replayAt_push_tail hr2 rd1 st nn (hr2.reader.same hrd1) hpps1
          hps1 hat hbp1 hbuf hne hnum hlast hnn hxf
        have hble := hat'.bp_le
        rw [hxf] at hat'
        simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, hpush, wp_pure,
          Post.loop_ok_inl]
        refine ⟨⟨trivial, hat', ?_, hkh.1, hkh.2, hb1', hl1, he2⟩, ?_⟩
        · show Buf.Bufs w2 ((handlesOf (pushed self.buffer st nn) ++ readerHandles rd1) ++ hs)
          rw [handlesOf_pushed, hrh1]
          exact Buf.perm hb2 (pushed_perm _ _ _ _)
        · simp only [hx, Bool.false_eq_true, ite_false]
          have hble' : rd1.blob_page.toNat ≤ g.maxPage := hble
          omega
      · have hat' := replayAt_exhaust (hr2.with_reader rd1 hrd1 hbp1) (by
          show g.total ≤ rd1.blob_page.toNat * g.ps
          rw [hbp1]; exact hend)
        simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, wp_pure,
          Post.loop_ok_inl]
        refine ⟨⟨trivial, hat', hbn _ rfl hb2, hkh.1, hkh.2, hb1', hl1, he2⟩, ?_⟩
        simp only [hx, Bool.false_eq_true, ite_false, ite_true, hbp1]
        omega
      · have hat' := hr2.with_reader rd1 hrd1 hbp1
        rw [show ({ self with reader := rd1 } : Replay Blob) =
          ⟨rd1, self.buffer, false⟩ from by rw [← hxf]] at hat'
        have hbr := hbn _ rfl hb2
        rw [show ({ self with reader := rd1 } : Replay Blob) =
          ⟨rd1, self.buffer, false⟩ from by rw [← hxf]] at hbr
        simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, wp_pure,
          core.ops.try_trait.FromResidual.from_residual, from_self,
          Post.loop_ok_inr]
        exact ⟨hat', hbr, hkh.1, hkh.2, hb1', hl1, he2, Or.inr (Or.inr ⟨e, rfl, by
          show FillError g v rd1.blob_page.toNat e
          rw [hbp1]; exact herr⟩)⟩
  · have hge : n.val.toNat ≤ self.buffer.remaining.val.toNat := by omega
    simp only [hlt, decide_false, Bool.false_eq_true, ite_false, wp_pure, Post.loop_ok_inr, hge,
      decide_true]
    exact ⟨hr1, hb1, hkw, huw, hbl, hl, he, Or.inl ⟨rfl, hge⟩⟩

end Commonware.Proofs.PagedRead
