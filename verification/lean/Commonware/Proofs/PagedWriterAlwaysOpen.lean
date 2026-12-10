import Commonware.Proofs.PagedWriterAlwaysScan
import Commonware.Proofs.PagedWriterFootOpsOpen
import Commonware.Proofs.PagedWriterOpen
import Commonware.Proofs.PagedReadLastAlways

/-!
# Every visited world of `Recovery::open`

`open_spec` checks the crash invariant `OpenSafe c0` at the outcome. This file proves it in
every world the run passes through, for every fuel. The debt of each step:

```text
 step                          what is owed right after its issues
 read_last_valid_page          nothing: reads only (read_last_valid_page_always_of)
 trim: resize, then sync       the cut of the resize keeps a cut of the invalid tail
 zeroSlot: one write           the torn write keeps a subset of the six zero bytes
 finish                        nothing: no issue (Buffer::from, the drop of the seed buffer,
                               the fetch_add of the id)
 failOpen                      the destructor of the blob handle (BlobDropAlways)
 failPart                      the drop of the partial page (no issue), then failOpen
```
-/

namespace Commonware.Proofs.PagedAlways

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf)
open Commonware.Proofs.Paged Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedBuild Commonware.Proofs.PagedRead
open Commonware.Proofs.PagedOpen
open Commonware.Proofs.PagedTip (un uz nextMul)

/-! ## The steps of `open` -/

section steps

variable {w : World} {b : Blob} {f : File} {nm : BlobName} {I : Disk → Prop}

/-- `Arc::new` of the blob handle issues nothing: it adds the count cell. -/
theorem arc_new_noIssue (x : Blob) : (Std.Arc.new x).NoIssue :=
  M.Within.noIssue (fun _ h => h)
    (Std.Arc.within_new (A := fun e => ∀ r, e ≠ .issue r) x fun _ _ h => nomatch h)

/-- The error exit of `open`: the drop of the counted `Arc` of the blob handle
(`arc_drop_always`), then the error. -/
theorem failOpen_always [core.marker.Destruct Blob] (hdropA : BlobDropAlways) {a : Std.Arc Blob}
    (e : RErr) (hs : SafeAt I w) : (failOpen a e).Always (SafeAt I) w := by
  unfold failOpen
  have hd := arc_drop_always hdropA a hs
  exact M.always_bind.mpr ⟨hd, fun _ w' hres => M.always_pure.mpr (hd.result_ok hres)⟩

/-- The drop of the partial page that the scan returned issues nothing. -/
theorem drop_part_noIssue [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (part : Option (IoBuf × ActiveChecksum × Bool)) :
    (core.mem.drop_glue part).NoIssue := by
  cases part with
  | none => exact M.noIssue_pure _
  | some x =>
    obtain ⟨buf, a, i⟩ := x
    show (M.dropParts [core.mem.drop_glue buf,
      M.dropParts [core.mem.drop_glue a, core.mem.drop_glue i]]).NoIssue
    refine Commonware.LawProof.noIssue_of_within (M.within_dropParts fun c hc => ?_)
    simp only [List.mem_cons, List.mem_nil_iff, or_false] at hc
    rcases hc with rfl | rfl
    · exact Buf.drop_buf_within buf
    · refine M.within_dropParts fun c hc => ?_
      simp only [List.mem_cons, List.mem_nil_iff, or_false] at hc
      rcases hc with rfl | rfl <;> exact M.within_pure _

/-- The error exit of `open` after the scan: the drop of the partial page, valid next to the
handles `ks`, changes only the cells of its buffer (`drop_part_always`), then
`failOpen_always`. -/
theorem failPart_always [core.marker.Destruct Blob] (hdropA : BlobDropAlways) {a : Std.Arc Blob}
    {ks : List Buf.Handle} (part : Option (IoBuf × ActiveChecksum × Bool)) (e : RErr)
    (hb : Buf.Bufs w (partHandles part ++ ks)) (hs : SafeAt I w) :
    (failPart a part e).Always (SafeAt I) w := by
  unfold failPart
  have hd := Buf.always_of_stays (drop_part_always part hb) (Buf.safeAt_staysStable _ I) hs
  exact M.always_bind.mpr ⟨hd, fun _ w' hres => failOpen_always hdropA e (hd.result_ok hres)⟩

/-- `finish` issues nothing: `Buffer::from` and the `fetch_add` of the id counter. -/
theorem finish_noIssue [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (a : Std.Arc Blob) (cr : cache.CacheRef) (ps pages : U64) (cap : Usize)
    (st : SyncState) (part : Option (IoBuf × ActiveChecksum × Bool)) :
    (finish a cr ps pages cap st part).NoIssue :=
  M.Within.noIssue (fun _ h => h) (PagedFootOps.within_of_until
    (PagedFootOps.until_finish (A := fun e => ∀ r, e ≠ .issue r) (B := fun _ => False) a cr ps
      pages cap st part (fun _ h => Buf.bufEff_noIssue h)
      (Or.inl fun _ ⟨_, h⟩ _ hr => by rw [h] at hr; cases hr)))

/-- A view of a buffer has fewer than `2^64` bytes: its length is a `usize`. -/
theorem buf_view_size_lt {v : World} {d : IoBuf} {a : Array U8}
    (hv : Buf.view v (.buf d) = some a) : a.size < 2 ^ 64 := by
  rw [LawProof.view_buf] at hv
  obtain ⟨bl, hbl, rfl⟩ := Option.map_eq_some_iff.mp hv
  rw [List.size_toArray, LawProof.bytesAt_length hbl]
  exact d.len.val.toNat_lt

/-- `CacheRef::next_id` issues nothing: one Relaxed `fetch_add` on the counter of the cache. -/
theorem next_id_noIssue (cr : cache.CacheRef) : (cache.CacheRef.next_id' cr).NoIssue := by
  rw [OpenEnv.next_id]
  exact M.Within.noIssue (fun _ h => h) (PagedFootOps.within_of_until
    (PagedFootOps.until_fetch_add (A := fun e => ∀ r, e ≠ .issue r) (B := fun _ => False) _
      (fun _ h => nomatch h) (Or.inl fun _ ⟨_, h⟩ _ hr => by rw [h] at hr; cases hr)))

/--
`finish` from a world where the buffer of the partial page is valid next to the handles `ks`:
every world it passes through keeps `SafeAt I`. The buffer calls change cells only, the drop of
the seed buffer reaches the cells of that buffer only (`drop_buf_always`), and the `fetch_add`
of the id issues nothing. The form of `finish_noIssue` for one world.
Premises: `hb`, `hs`. Outcomes: the claim covers every visited world of every outcome.
`finish_spec` says which.
-/
theorem finish_always {ks : List Buf.Handle} (a : Std.Arc Blob) (cr : cache.CacheRef)
    (ps pages : U64) (cap : Usize) (st : SyncState)
    (part : Option (IoBuf × ActiveChecksum × Bool))
    (hb : Buf.Bufs w (partHandles part ++ ks)) (hs : SafeAt I w) :
    (finish a cr ps pages cap st part).Always (SafeAt I) w := by
  have hS := Buf.safeAt_cellBlind I
  -- A checked operation returns in the world it starts in.
  have chk : ∀ {v : World} {m : M U64} {β : Type} {f : U64 → M β}, m.Within Buf.BufEff →
      wp m { ok := fun _ v1 => v1 = v, panic := True, crash := fun _ => True, div := True } v →
      SafeAt I v → (∀ x, (f x).Always (SafeAt I) v) → (m >>= f).Always (SafeAt I) v :=
    fun hm hw hv hf => always_bind_safe (Buf.always_of_within hm hS hv) hw
      fun x v1 _ h => by subst h; exact hf x
  -- The seed buffer `d`: its bytes, the tip, its drop, then the id.
  have seed : ∀ (d : IoBuf) (off cp : U64) (v : World) (rest : List Buf.Handle),
      Buf.Bufs v (.buf d :: rest) → SafeAt I v →
      (do
        let bytes ← core.convert.AsRef.as_ref (T := Array U8) d
        let buffer ← tip.Buffer.«from» off bytes cap (U64.toUsize ps)
        core.mem.drop_glue d
        let id ← cache.CacheRef.next_id' cr
        pure (.Ok ⟨.mk, a, cp, part.map (·.2.1), part.map (·.2.1), st, id, cr, buffer⟩) :
          M OpenRes).Always (SafeAt I) v := by
    intro d off cp v rest hd hv
    have haR := Buf.always_of_stays (Buf.buf_as_ref_always d hd) (Buf.safeAt_staysStable _ I) hv
    refine always_bind_safe haR (Buf.buf_as_ref hd) fun bytes v1 hv1 h1 => ?_
    obtain ⟨rfl, hb1⟩ := h1
    have hlt := buf_view_size_lt hb1
    refine always_bind_safe (PagedTip.Laws.from_always off bytes cap (U64.toUsize ps) hd hlt hS hv1)
      (PagedTip.Laws.from_stays off bytes cap (U64.toUsize ps) hd hlt) fun buffer v2 hv2 hst2 => ?_
    have hd2 := (Buf.frame hd (PagedTip.Laws.keeps_of_stays_nil hst2 hd)).1
    have haD := Buf.always_of_stays (Buf.drop_buf_always d hd2) (Buf.safeAt_staysStable _ I) hv2
    refine M.always_bind.mpr ⟨haD, fun _ v3 hr3 => ?_⟩
    have haI := (next_id_noIssue cr).always (haD.result_ok hr3)
    exact M.always_bind.mpr ⟨haI, fun _ _ hr4 => M.always_pure.mpr (haI.result_ok hr4)⟩
  unfold finish
  cases part with
  | none =>
    simp only [pure_bind, Option.map_none, core.option.Option.unwrap_or_default_eq]
    refine chk (PagedFootOps.within_mul (T := U64) _ _)
      ((RInt.wp_mul _ _).mpr ⟨fun _ _ _ => rfl, fun _ => trivial⟩) hs fun off => ?_
    -- The empty buffer of `unwrap_or_default`.
    have haD := Buf.always_of_stays (Buf.default_buf_always hb) (Buf.safeAt_staysStable _ I) hs
    exact always_bind_safe haD (Buf.default_buf hb) fun d w1 hs1 h1 =>
      seed d off pages w1 _ h1.1 hs1
  | some x =>
    obtain ⟨buf, a', i'⟩ := x
    simp only [pure_bind, Option.map_some, OpenEnv.unwrap_some]
    refine chk (PagedFootOps.within_sub (T := U64) _ _)
      ((RInt.wp_sub _ _).mpr ⟨fun _ _ _ => rfl, fun _ => trivial⟩) hs fun cp => ?_
    refine chk (PagedFootOps.within_mul (T := U64) _ _)
      ((RInt.wp_mul _ _).mpr ⟨fun _ _ _ => rfl, fun _ => trivial⟩) hs fun off => ?_
    exact seed buf off cp w ks hb hs

/--
The trim of `open` (writer.rs:191-199), a resize to the kept pages and a sync, on a blob with
an empty log in an idle world: in every visited world every crash state holds the blob under
its name with bytes that satisfy `P`, when `P` holds at the start and allows `c0` cut
somewhere in its invalid tail (`TailCut`). Premises: as `wp_trim`.
-/
theorem trim_always {cs : List (M Unit)} {P : Bytes → Prop} (hi : w.pending = [])
    (hh : Held b.id f nm w)
    (hlog : f.log = []) (ps : U64) (hps : ps.toNat + 12 < 2 ^ 64)
    (hfit : f.durable.size + dataOffset ≤ fileMax)
    (hP : ∀ c, TailCut ps.toNat f.durable c → P c)
    (hs : SafeAt (FileIn b.id nm P) w) :
    (trim cs b ps (keptPages ps.toNat f.durable).toUInt64).Always
      (SafeAt (FileIn b.id nm P)) w := by
  have hkle := keptPages_mul_le ps.toNat f.durable
  have hmax : f.durable.size < 2 ^ 63 := by unfold fileMax dataOffset at hfit; omega
  have hn : (keptPages ps.toNat f.durable).toUInt64.toNat = keptPages ps.toNat f.durable :=
    toNat_toUInt64 (by
      have := Nat.le_mul_of_pos_right (keptPages ps.toNat f.durable)
        (show 0 < ps.toNat + 12 by omega)
      omega)
  have hpps : (ps.toNat + 12).toUInt64.toNat = ps.toNat + 12 := toNat_toUInt64 hps
  have hlen : (keptPages ps.toNat f.durable * (ps.toNat + 12)).toUInt64.toNat =
      keptPages ps.toNat f.durable * (ps.toNat + 12) := toNat_toUInt64 (by omega)
  have hvis := visible_of_log_nil hlog
  have hcut : ∀ c, Resized f (keptPages ps.toNat f.durable * (ps.toNat + 12)) c →
      TailCut ps.toNat f.durable c := by
    rintro c ⟨c1, r, hc1, rfl, h1, h2⟩
    rw [(cuts_of_log_nil hlog c1).mp hc1, hvis] at h1 h2
    exact ⟨r, by omega, by omega, by rw [(cuts_of_log_nil hlog c1).mp hc1]⟩
  have h12 : (12 : U64).toNat = 12 := rfl
  unfold trim
  simp only [u64_add_eq (x := ps) (y := 12) (by rw [h12]; exact hps), h12, pure_bind,
    u64_mul_eq (x := (keptPages ps.toNat f.durable).toUInt64) (y := (ps.toNat + 12).toUInt64)
      (by rw [hn, hpps]; omega), hn, hpps, blob_resize, M.always_withDrops_bind]

  -- The debt of the resize: its cut keeps a cut of the invalid tail.
  have hr : (resizeFut b (keptPages ps.toNat f.durable * (ps.toNat + 12)).toUInt64).Always
      (SafeAt (FileIn b.id nm P)) w :=
    (always_resizeFut_idle hi).mpr ⟨hs, safeAt_cutAt hs
      (issuable_resize (by rw [hh.plain.handle]; rfl) _)
      (CrashSafe.file_mono (by rw [hlen]; exact fun c h => hP c (hcut c h))
        (crashSafe_cut_resize hi hh.plain _))⟩
  refine M.always_bind.mpr ⟨hr, fun r w1 hres => ?_⟩
  have hs1 := hr.result_ok hres

  -- The sync after the resize leaves nothing.
  cases r with
  | Err e => exact M.always_pure.mpr hs1
  | Ok _ =>
    simp only [blob_sync, pure_bind, M.always_withDrops]
    exact always_syncFut b hs1

/--
The zeroing of the slot of the partial last page that is not inert (writer.rs:212-227), one
SYNC write of six zero bytes: in every visited world every crash state holds the blob under
its name with the kept pages and any subset of the six bytes landed (`OpenSafe c0`).
Premises: as `wp_zero`.
-/
theorem zeroSlot_always {cs : List (M Unit)} {st : SyncState} {c0 : Bytes} {buf : Bytes}
    {a : ActiveChecksum}
    (ps : U64) (hh : Held b.id f nm w) (hrel : SyncRel b.id f w st) (hlog : f.log = [])
    (hdur : f.durable = trimmed ps.toNat c0)
    (hpart : partScan ps.toNat c0 = some (buf, a, false)) (hps : ps.toNat + 12 < 2 ^ 64)
    (hfit : c0.size + dataOffset ≤ fileMax) :
    (zeroSlot cs st b ps (keptPages ps.toNat c0).toUInt64 a).Always
      (SafeAt (FileIn b.id nm (OpenSafe ps.toNat c0))) w := by
  obtain ⟨hn, -⟩ := partScan_some hpart
  have hkle := keptPages_mul_le ps.toNat c0
  have hb := slotOff_bounds ps.toNat (keptPages ps.toNat c0) a hn
  have h6 := slotIndex_le (otherSlot a.slot)
  have hmax : c0.size < 2 ^ 63 := by unfold fileMax dataOffset at hfit; omega
  have hn64 : (keptPages ps.toNat c0).toUInt64.toNat = keptPages ps.toNat c0 :=
    toNat_toUInt64 (by
      have := Nat.le_mul_of_pos_right (keptPages ps.toNat c0) (show 0 < ps.toNat + 12 by omega)
      omega)
  have hpps : (ps.toNat + 12).toUInt64.toNat = ps.toNat + 12 := toNat_toUInt64 hps
  have h12 : (12 : U64).toNat = 12 := rfl
  have hlen : (keptPages ps.toNat c0 * (ps.toNat + 12)).toUInt64.toNat =
      keptPages ps.toNat c0 * (ps.toNat + 12) := toNat_toUInt64 (by omega)
  have hsub : (keptPages ps.toNat c0 * (ps.toNat + 12) - 12).toUInt64.toNat =
      keptPages ps.toNat c0 * (ps.toNat + 12) - 12 := toNat_toUInt64 (by omega)
  have hidx : (6 * slotIndex (otherSlot a.slot)).toUInt64.toNat =
      6 * slotIndex (otherSlot a.slot) := toNat_toUInt64 (by omega)
  have hoff : (keptPages ps.toNat c0 * (ps.toNat + 12) - 12 +
      6 * slotIndex (otherSlot a.slot)).toUInt64.toNat =
      slotOff ps.toNat (keptPages ps.toNat c0) a := toNat_toUInt64 (by omega)
  have hcuts : ∀ c1, Cuts f c1 → c1 = trimmed ps.toNat c0 := fun c1 h => by
    rw [(cuts_of_log_nil hlog c1).mp h, hdur]
  unfold zeroSlot
  simp only [u64_add_eq (x := ps) (y := 12) (by rw [h12]; exact hps), h12, pure_bind,
    u64_mul_eq (x := (keptPages ps.toNat c0).toUInt64) (y := (ps.toNat + 12).toUInt64)
      (by rw [hn64, hpps]; omega), hn64, hpps,
    u64_sub_eq (x := (keptPages ps.toNat c0 * (ps.toNat + 12)).toUInt64) (y := 12)
      (by rw [hlen, h12]; omega), hlen,
    u64_add_eq (x := (keptPages ps.toNat c0 * (ps.toNat + 12) - 12).toUInt64)
      (y := (6 * slotIndex (otherSlot a.slot)).toUInt64) (by rw [hsub, hidx]; omega), hsub,
    hidx, write_at_eq, M.always_withDrops]
  refine always_file_mono (PagedSync.Laws.writeAt_vec_always_bufs hh hrel _ (by simp) _
    (by rw [hoff, slotBytes_size]; omega) ⟨3⟩) fun c hc => ?_
  obtain ⟨c1, keep, tail, hc1, rfl⟩ := hc
  rw [hcuts c1 hc1, hoff]
  exact Or.inr ⟨buf, a, keep, tail, hpart, rfl⟩

end steps

/-! ## `open` -/

section open_

variable [core.marker.Destruct Blob] {w : World} {a : Std.Arc Blob} {f : File} {nm : BlobName}

/-- `open` after the trim: the capacity, the zeroing of a slot, then `finish` or the error
exit. Only the zeroing write owes anything. -/
theorem openTail_always (hdropA : BlobDropAlways) {c0 : Bytes} {st0 : SyncState} (inv : Bool)
    (cr : cache.CacheRef) (cap : Usize) (ps : U64) (hh : Held a.val.id f nm w) (hlog : f.log = [])
    (hdur : f.durable = trimmed ps.toNat c0) (hrel : SyncRel a.val.id f w st0)
    (hpsN : ps.toNat = (WriterEnv.pageSizeOf cr).val.toNat) (hps12 : ps.toNat + 12 < 2 ^ 64)
    (hps0 : ps.toNat ≠ 0)
    (hcap : nextMul (un cap) (WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    (hfit : c0.size + dataOffset ≤ fileMax)
    (hs : SafeAt (FileIn a.val.id nm (OpenSafe ps.toNat c0)) w)
    {part : Option (IoBuf × ActiveChecksum × Bool)}
    (hpart : part.map (·.2) = (partScan ps.toNat c0).map (·.2))
    (hb : Buf.Bufs w (partHandles part)) :
    (openTail a cr ps cap (part, (keptPages ps.toNat c0).toUInt64, inv) st0).Always
      (SafeAt (FileIn a.val.id nm (OpenSafe ps.toNat c0))) w := by
  unfold openTail
  simp only []
  have h16 : ps.toNat < 2 ^ 16 := by rw [hpsN]; exact (WriterEnv.pageSizeOf cr).val.toNat_lt
  rw [adjusted_capacity_eq cap ps hps0 (by omega) (by rw [hpsN]; exact hcap), pure_bind]
  split
  · rename_i _ buf a
    obtain ⟨xp, hxp⟩ : ∃ x, partScan ps.toNat c0 = some (x, a, false) := by
      cases h : partScan ps.toNat c0 with
      | none => rw [h] at hpart; cases hpart
      | some y =>
        obtain ⟨x, a', i'⟩ := y
        rw [h] at hpart
        simp only [Option.map_some, Option.some.injEq, Prod.mk.injEq] at hpart
        obtain ⟨rfl, rfl⟩ := hpart
        exact ⟨x, rfl⟩
    have hz := zeroSlot_always (cs := [core.mem.drop_glue (some (buf, a, false)),
      core.mem.drop_glue ‹Std.Arc Blob›]) (st := st0) ps hh hrel hlog hdur hxp hps12 hfit
    -- The zeroing keeps every cell of the start, so the partial page stays valid.
    have hwz := wp_zero (cs := [core.mem.drop_glue (some (buf, a, false)),
      core.mem.drop_glue ‹Std.Arc Blob›]) (st := st0) ps hh hrel hlog hdur hxp hps12 hfit
      { ok := fun _ w1 => Buf.Keeps (List.range w.cells.length) w w1
        panic := True, crash := fun _ => True, div := True }
      (fun _ _ => trivial) (fun _ _ _ _ _ _ _ hk => hk) (fun _ _ _ _ _ _ hk => hk)
    refine always_bind_safe hz hwz fun z w1 hs1 hk1 => ?_
    have hb1 := (Buf.frame hb (Buf.keeps_mono hk1 fun c hc =>
      List.mem_range.mpr (Buf.foot_lt hb c hc))).1
    obtain ⟨r, st⟩ := z
    cases r with
    | Err e => exact failPart_always hdropA _ e (ks := []) (by rw [List.append_nil]; exact hb1) hs1
    | Ok _ =>
      exact finish_always (ks := []) _ _ _ _ _ _ _ (by rw [List.append_nil]; exact hb1) hs1
  · rw [pure_bind]
    exact finish_always (ks := []) _ _ _ _ _ _ _ (by rw [List.append_nil]; exact hb) hs

/-- `open` after it made the counted `Arc` `a` of the blob handle (`openM`): in every
visited world every crash state satisfies `OpenSafe c0`. Premises: those of `open_always` for
the blob `a.val`. -/
theorem openM_always
    (hdropA : BlobDropAlways) (hi : w.pending = []) (hh : Held a.val.id f nm w)
    (hlog : f.log = []) (size : U64) (hsize : size.toNat = f.durable.size) (cap : Usize)
    (cr : cache.CacheRef) (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0)
    (hcap : nextMul (un cap) (WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    (hfit : f.durable.size + dataOffset ≤ fileMax) :
    (openM a size cap cr).Always
      (SafeAt (FileIn a.val.id nm (OpenSafe (WriterEnv.pageSizeOf cr).val.toNat f.durable))) w := by
  obtain ⟨ps, hpsdef⟩ : ∃ ps : U64, ps = (WriterEnv.pageSizeOf cr).val.toUInt64 :=
    ⟨_, rfl⟩
  have hpsN : ps.toNat = (WriterEnv.pageSizeOf cr).val.toNat := by rw [hpsdef]; simp
  have h16 : ps.toNat < 2 ^ 16 := by
    rw [hpsN]; exact (WriterEnv.pageSizeOf cr).val.toNat_lt
  have hpos : 0 < ps.toNat := by
    rw [hpsN]
    exact Nat.pos_of_ne_zero fun h => hps0 (UInt16.toNat_inj.mp h)
  have hps12 : ps.toNat + 12 < 2 ^ 64 := by omega
  have hvis0 := visible_of_log_nil hlog
  have hsafe0 : CrashSafe (FileIn a.val.id nm (OpenSafe ps.toNat f.durable)) w :=
    (crashSafe_idle_iff hi hh.plain).mpr fun c hc => by
      rw [(cuts_of_log_nil hlog c).mp hc]; exact OpenSafe.refl _ _
  have hs0 : SafeAt (FileIn a.val.id nm (OpenSafe ps.toNat f.durable)) w :=
    ⟨Tame.of_pending_nil hh.wf hi, hsafe0⟩
  rw [← hpsN]
  unfold openM
  rw [← hpsdef, M.always_withDrop_bind]

  -- The scan reads only. The existing rule says where it returns and what it returns.
  refine always_bind_safe (read_last_valid_page_always_of hi hh.fresh hh.plain.handle size ps
      hps12 (safeAt_stable_readOwn _ _) (fun fp => Buf.safeAt_staysStable fp _) hs0)
    (wp_readLast hi hh.fresh hh.plain.handle size ps hps12 (Buf.bufs_nil w)
      { ok := fun r w1 => ScanKept w w1 [] ∧
          ∀ x, r = .Ok x → ScanIn w1 [] ps.toNat f.visible size.toNat x
        panic := True, crash := fun _ => True, div := True }
      (fun _ _ => trivial) (fun _ _ h => ⟨h, fun _ hx => nomatch hx⟩)
      (fun _ _ h hx _ => ⟨h, fun _ hy => by cases hy; exact hx⟩)) ?_
  rintro r w1 hs1 ⟨hro, hr⟩
  cases r with
  | Err e => exact failOpen_always hdropA e hs1
  | Ok x =>
    obtain ⟨part, pages, inv0⟩ := x
    obtain ⟨hn2, hpart1, hbp⟩ := hr _ rfl
    have hh1 : Held a.val.id f nm w1 :=
      ⟨hro.fresh, by rw [hro.disk]; exact hh.wf, by rw [hro.disk]; exact hh.plain⟩
    rw [hvis0, hsize] at hn2 hpart1
    rw [scanOut_part] at hpart1
    have hn2' : (pages, inv0) = ((keptPages ps.toNat f.durable).toUInt64,
        decide (keptPages ps.toNat f.durable * (ps.toNat + 12) ≠ f.durable.size)) := hn2
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj hn2'
    have hsnd := hpart1.snd
    have hbp1 : Buf.Bufs w1 (partHandles part) := by simpa using hbp
    simp only []
    by_cases hinv : keptPages ps.toNat f.durable * (ps.toNat + 12) = f.durable.size
    · simp only [hinv, ne_eq, not_true_eq_false, decide_false, Bool.false_eq_true, ite_false,
        pure_bind]
      exact openTail_always hdropA false cr cap ps hh1 hlog (trimmed_self hinv).symm
        (.dirty hro.idle) hpsN hps12 (by omega) hcap hfit hs1 hsnd hbp1
    · simp only [hinv, ne_eq, not_false_eq_true, decide_true, ite_true]

      -- The trim owes the cut of its resize. The existing rule says where it returns.
      refine always_bind_safe (trim_always hro.idle hh1 hlog ps hps12 hfit
          (fun c hc => Or.inl hc) hs1)
        (wp_trim hro.idle hh1 hlog ps hps12 hfit
          { ok := fun t w2 => w2.cells = w1.cells ∧ ∀ u, t = .Ok u → ∃ f2,
              w2.pending = [] ∧ Held a.val.id f2 nm w2 ∧ f2.log = [] ∧
                f2.durable = trimmed ps.toNat f.durable
            panic := True, crash := fun _ => True, div := True }
          (fun _ _ => trivial) (fun _ _ _ _ _ _ hc => ⟨hc, fun _ hx => nomatch hx⟩)
          (fun w2 f2 hi2 hh2 hlog2 hdur2 hc =>
            ⟨hc, fun _ _ => ⟨f2, hi2, hh2, hlog2, hdur2⟩⟩)) ?_
      rintro t w2 hs2 ⟨hc2, ht⟩
      -- The trim changes no cell, so the partial page stays valid.
      have hbp2 := (Buf.frame hbp1 (Buf.keeps_of_cells hc2)).1
      cases t with
      | Err e => exact failPart_always hdropA _ e (by rw [List.append_nil]; exact hbp2) hs2
      | Ok u =>
        obtain ⟨f2, hi2, hh2, hlog2, hdur2⟩ := ht u rfl
        exact openTail_always hdropA true cr cap ps hh2 hlog2 hdur2
          (.clean hi2 (by simp [hlog2])) hpsN hps12 (by omega) hcap hfit hs2 hsnd hbp2

/--
In every world the generated `Recovery::open` passes through, for every fuel, every crash
state holds the blob under its name with bytes that `OpenSafe c0` allows: `c0` with part of
its invalid tail cut off, or the kept pages with any subset of the six zero bytes on the slot
of the partial last page that is not inert.

Premises: those of `open_spec` except the id counter, and `hdropA` for the destructor of the
blob handle (`blobDropAlways_close`). Every outcome: Ok, Err, panic, crash, and each prefix
of a run that does not end.
-/
theorem open_always
    {b : Blob} (hdropA : BlobDropAlways) (hi : w.pending = [])
    (hh : Held b.id f nm w) (hlog : f.log = []) (size : U64) (hsize : size.toNat = f.durable.size)
    (cap : Usize) (cr : cache.CacheRef) (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0)
    (hcap : nextMul (un cap) (WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    (hfit : f.durable.size + dataOffset ≤ fileMax) :
    (Writer_Recovering.«open».closure_0 b size cap cr).Always
      (SafeAt (FileIn b.id nm (OpenSafe (WriterEnv.pageSizeOf cr).val.toNat f.durable))) w := by
  have hs : SafeAt (FileIn b.id nm (OpenSafe (WriterEnv.pageSizeOf cr).val.toNat f.durable)) w :=
    ⟨Tame.of_pending_nil hh.wf hi, (crashSafe_idle_iff hi hh.plain).mpr fun c hc => by
      rw [(cuts_of_log_nil hlog c).mp hc]; exact OpenSafe.refl _ _⟩
  rw [open_eq, M.always_onDrop]

  -- `Arc::new` adds the count cell and issues nothing: no fact about storage changes.
  refine always_bind_safe ((arc_new_noIssue b).always hs)
    (Q := { ok := fun a w1 => a = ⟨b, ⟨w.cells.length⟩⟩ ∧
              w1 = w.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩
            panic := True, crash := fun _ => True, div := True })
    (by rw [Std.Arc.wp_new]; exact ⟨rfl, rfl⟩) ?_
  rintro a w1 - ⟨rfl, rfl⟩
  exact openM_always (w := w.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩)
    (a := ⟨b, ⟨w.cells.length⟩⟩) hdropA (by simpa using hi)
    ⟨⟨hh.fresh.done, hh.fresh.pending⟩, hh.wf, hh.plain⟩ hlog size hsize cap cr hps0 hcap hfit

end open_

/--
`Recovery::open` with the real destructor of the blob handle (`Blob.close`): its contract
`openPost` (`open_spec`) and the crash invariant in every visited world, as one judgment.

Premises: those of `open_spec` (idle world, plain handle with an empty log, the size of the
blob, a nonzero page size, the rounded capacity and the file limit, the id counter at `x`).
- Ok: the writer is `Opened`, its id is `x`, the counter holds the successor of `x`.
- Err: every crash state satisfies `OpenSafe c0`.
- Panic: never. Divergence: never.
- Crash: every crash state satisfies `OpenSafe c0`, in every world the run passes through.
-/
theorem wpv_open
    {w : World} {b : Blob} {f : File} {nm : BlobName} (hi : w.pending = [])
    (hh : Held b.id f nm w) (hlog : f.log = []) (size : U64) (hsize : size.toNat = f.durable.size)
    (cap : Usize) (cr : cache.CacheRef) (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0)
    (hcap : nextMul (un cap) (WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    (hfit : f.durable.size + dataOffset ≤ fileMax) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) :
    wpv (SafeAt (FileIn b.id nm (OpenSafe (WriterEnv.pageSizeOf cr).val.toNat f.durable)))
      (letI : core.marker.Destruct Blob := ⟨Blob.close⟩;
        Writer_Recovering.«open».closure_0 b size cap cr)
      (openPost b nm cr f.durable x) w :=
  wpv_of_wp (@open_spec ⟨Blob.close⟩ blobDropSafe_close w b f nm hi hh hlog size hsize cap cr
      hps0 hcap hfit x hid)
    (@open_always ⟨Blob.close⟩ w f nm b blobDropAlways_close hi hh hlog size hsize cap cr hps0
      hcap hfit)

end Commonware.Proofs.PagedAlways
