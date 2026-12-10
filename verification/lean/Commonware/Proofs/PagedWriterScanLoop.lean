import Commonware.Proofs.PagedWriterScan
import Commonware.Proofs.PagedWriterOpenScan

/-!
# The forward scan of the paged writer: the extracted loop

`Writer::recoverable_prefix_len_at_most` and `Writer::recoverable_prefix_len`
(`runtime/src/utils/buffer/paged/writer.rs`), as extracted, on the model blob.

```text
 outer loop    page = p, valid_len = p * ps, start <= p <= total
               one read of batch = min(max_batch, total - p) physical pages at p * (ps + 12)
 inner loop    chunks_exact over the bytes read: chunk j is page p + j
               invalid          return Ok(min(valid_len, max_size))
               valid, len < ps  return Ok(min(valid_len + len, max_size))
               valid, full      valid_len += ps
 after it      page = p + batch

 crash at a read      no new crash state          (NoNewCrash)
 Err                  reads only, the same disk   (Quiet)
 Ok n                 reads only, the same disk, n = scanLen of the visible bytes
```

The rule `wp_scan` is total: the scan always ends. It never panics when the page size is not
zero and `current_page + 1` fits a `u64`. Every overflow of the checked arithmetic and every
failed read is the error outcome.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedScan

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedRead
open Commonware.Proofs.PagedBuild (WriterEnv)
open Commonware.Proofs.PagedOpen (ReadOnly NoNewCrash ScanKept)
open Commonware.Proofs.Glue.Laws (stays_fresh_trans)

/-! ## The chunks of a slice -/

/-- The chunks `chunks_exact(n)` yields: the whole pieces of `n` elements from the front. -/
def exactChunks (a : Bytes) (n : Nat) : List Bytes :=
  (List.range (a.size / n)).map fun j => a.extract (j * n) ((j + 1) * n)

/-- The chunks an iterator of `chunks_exact` has not yielded yet. -/
def ScanEnv.rest (it : core.slice.iter.ChunksExact U8) : List (Array U8) := it.rest

/-- `<[u8]>::chunks_exact` for a chunk size that is not zero (Rust panics for zero): an
iterator over the whole chunks, in order. A shorter last piece is omitted. -/
theorem ScanEnv.chunks_exact (a : Array U8) (n : Usize) (hn : n.val.toNat ≠ 0) :
    ∃ it, core.slice.Slice.chunks_exact a n = pure it ∧
      ScanEnv.rest it = exactChunks a n.val.toNat := by
  have h0 : ¬n.val = 0 := fun hc => hn (by rw [hc]; rfl)
  refine ⟨⟨Commonware.Std.chunksExactOf n.val.toNat a⟩, ?_, rfl⟩
  rw [core.slice.Slice.chunks_exact_eq, ite_eq_right h0]

/-- `Iterator::next` for `ChunksExact` yields the next chunk and advances. -/
theorem ScanEnv.next (it : core.slice.iter.ChunksExact U8) : ∃ it',
    core.iter.traits.iterator.Iterator.next it = pure ((ScanEnv.rest it).head?, it') ∧
      ScanEnv.rest it' = (ScanEnv.rest it).tail :=
  ⟨⟨it.rest.tail⟩, core.slice.iter.ChunksExact.next_eq it, rfl⟩

/-! ## Chunks of a read -/

theorem exactChunks_length (a : Bytes) (n : Nat) : (exactChunks a n).length = a.size / n := by
  simp [exactChunks]

/-- The next chunk after `j` were yielded. -/
theorem exactChunks_drop_head (a : Bytes) (n j : Nat) :
    ((exactChunks a n).drop j).head? =
      if j < a.size / n then some (a.extract (j * n) ((j + 1) * n)) else none := by
  rw [List.head?_drop]
  unfold exactChunks
  rw [List.getElem?_map]
  by_cases h : j < a.size / n
  · rw [List.getElem?_range h, ite_eq_left h]
    rfl
  · rw [List.getElem?_eq_none (by rw [List.length_range]; omega), ite_eq_right h]
    rfl

/-- Chunk `j` of a read of `bt` whole pages that starts at page `p` is page `p + j`. -/
theorem chunk_page (ps : Nat) (V : Bytes) (p bt j : Nat) (hj : j < bt) :
    (V.extract (p * (ps + 12)) (p * (ps + 12) + bt * (ps + 12))).extract (j * (ps + 12))
      ((j + 1) * (ps + 12)) = pageAt ps V (p + j) := by
  have h1 : (j + 1) * (ps + 12) ≤ bt * (ps + 12) := Nat.mul_le_mul_right _ hj
  unfold pageAt
  rw [Array.extract_extract, Nat.min_eq_left (by omega)]
  congr 1
  · rw [Nat.add_mul]
  · rw [Nat.add_mul, Nat.add_mul, Nat.add_mul]
    omega

/-! ## Arithmetic of the prelude -/

theorem dceil_le (a : Nat) {b : Nat} (hb : 0 < b) : dceil a b ≤ a := by
  have hd := Nat.div_add_mod' a b
  unfold dceil
  split
  · rw [Nat.add_zero]
    exact Nat.div_le_self _ _
  · rename_i hr
    have hb2 : 2 ≤ b := by
      rcases Nat.lt_or_ge b 2 with h | h
      · have : b = 1 := by omega
        subst this
        exact absurd (Nat.mod_one a) hr
      · exact h
    have h2 : a / b * 2 ≤ a / b * b := Nat.mul_le_mul_left _ hb2
    omega

/-- `u64::div_ceil` with a nonzero divisor rounds the quotient up and does not panic. -/
theorem u64_div_ceil_eq (a b : U64) (hb : b.toNat ≠ 0) :
    core.num.U64.div_ceil a b = pure (dceil a.toNat b.toNat).toUInt64 := by
  have hb0 : ¬ b = 0 := fun h => hb (by rw [h]; rfl)
  have hle := dceil_le a.toNat (Nat.pos_of_ne_zero hb)
  have ha := a.toNat_lt
  unfold core.num.U64.div_ceil
  rw [ite_eq_right hb0]
  congr 1
  apply u64_ext
  rw [toNat_toUInt64 (by omega)]
  have hmod : (a % b = 0) ↔ a.toNat % b.toNat = 0 := by
    rw [← UInt64.toNat_inj, UInt64.toNat_mod]
    rfl
  unfold dceil at hle ⊢
  by_cases hr : a.toNat % b.toNat = 0
  · rw [ite_eq_left (hmod.mpr hr), ite_eq_left hr, UInt64.add_zero, UInt64.toNat_div,
      Nat.add_zero]
  · rw [ite_eq_right hr] at hle
    rw [ite_eq_right (fun h => hr (hmod.mp h)), ite_eq_right hr, UInt64.toNat_add,
      UInt64.toNat_div]
    exact Nat.mod_eq_of_lt (by show a.toNat / b.toNat + 1 < 2 ^ 64; omega)


/-! ## What reads leave of the world -/

/-- `w'` is `w` after reads and buffer calls only: nothing pending, fresh, the same disk, no
cell of `w` changed (`ScanKept` with no handles), and every reply that was stored is still
stored. The last part keeps the description of a completed `start_sync` that a `SyncState`
holds. -/
structure Quiet (w w' : World) : Prop where
  ro : ScanKept w w' []
  replies : ∀ t r, w.reply? t = some r → w'.reply? t = some r

theorem Quiet.refl {w : World} (hi : w.pending = []) (hf : w.Fresh) : Quiet w w :=
  ⟨ScanKept.refl hi hf (Buf.bufs_nil w), fun _ _ h => h⟩

/-- A completed request keeps the replies that were stored. -/
theorem reply?_after {w : World} {t : Nat} {r : Reply} (req : Request)
    (h : w.reply? t = some r) : (w.after req).reply? t = some r := by
  unfold World.reply? at h ⊢
  show (((w.done ++ [(w.next, (w.completion req).1)]).find? fun x => x.1 == t).map (·.2)) = _
  rw [List.find?_append]
  cases hfind : w.done.find? fun x => x.1 == t with
  | none => rw [hfind] at h; cases h
  | some x => rw [hfind] at h; exact h

/-- One more completed read. -/
theorem Quiet.after {w w' : World} (h : Quiet w w') (id off len : Nat) :
    Quiet w (w'.after (.read id off len)) :=
  ⟨h.ro.after id off len, fun t r hr => reply?_after _ (h.replies t r hr)⟩

/-- Buffer calls after one more completed read. -/
theorem Quiet.step {w w1 w' : World} {i off len : Nat} (h : Quiet w w1)
    (hs : Buf.Stays [] (w1.after (.read i off len)) w') : Quiet w w' := by
  obtain ⟨-, -, hdn, -, -, -, -, -, -, -, -⟩ := id hs
  refine ⟨h.ro.step hs (Buf.bufs_nil _) (fun _ hx => nomatch hx), fun t r hr => ?_⟩
  have h1 := reply?_after (.read i off len) (h.replies t r hr)
  unfold World.reply? at h1 ⊢
  rw [hdn]
  exact h1

/-- The cast `u16` to `u64` keeps the number. -/
theorem u16_u64_n (x : U16) : (UInt16.toUInt64 x).toNat = x.toNat := by simp

/-- The `u64` of a flag: `u64::from(bool)`. -/
theorem flag_n (b : Bool) : (if b = true then (1 : U64) else 0).toNat = if b then 1 else 0 := by
  cases b <;> rfl


/-! ## The loop on the model blob -/

section loop

open Commonware.Proofs.PagedShrink (u64_lt)

variable {Phase : Type}

set_option maxHeartbeats 1000000 in
/--
`recoverable_prefix_len_at_most` on the model blob, in an idle fresh world, as a rule with
the three outcomes. It never panics and always ends. It issues reads only: a crash adds no
crash state (`NoNewCrash`), an error or Ok leaves an idle fresh world, the same disk and every
cell and stored reply of the start (`Quiet`). Ok returns `scanLen` of the bytes a read sees.

Hypotheses: `hi`, `hf`, `hh` (idle fresh world, the blob of the writer is a handle of this
run), `hps` (the page size of the cache is not zero: `div_ceil` and the division by the page
size panic on zero, and every `NonZeroU16` meets it: `NonZero.ne`), `hcp` (`current_page`
plus one for a flushed partial page fits a `u64`: the Rust adds them unchecked). Nothing is
assumed of the other fields of the writer or of the pages: a read past the end of the blob and every overflow of the checked
arithmetic are the error outcome.

Not covered: other tasks (the world is idle, so no `start_sync` of this writer is in
flight), and `read_options`, which the model blob ignores.
-/
theorem wp_scan {w : World} {s : Writer Blob Phase} {f : File} (hi : w.pending = [])
    (hf : w.Fresh) (hh : w.disk.handle? s.blob.val.id = some f) (hps : 0 < psOf s)
    (hcp : cpOf s + (if s.partial_page_state.isSome then 1 else 0) < 2 ^ 64)
    (proven maxSize : U64) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) (Q : Post (RRes U64))
    (hcrash : ∀ w', NoNewCrash w w' → Q.crash w')
    (herr : ∀ e w', Quiet w w' → Q.ok (.Err e) w')
    (hok : ∀ w', Quiet w w' → Q.ok (.Ok (scanLen (psOf s) f.visible (cpOf s)
      s.partial_page_state.isSome proven.toNat maxSize.toNat).toUInt64) w') :
    wp (Writer.recoverable_prefix_len_at_most.closure_0 s proven maxSize buf o) Q w := by
  obtain ⟨lps, hlps⟩ : ∃ lps : U64, lps = UInt16.toUInt64 (WriterEnv.pageSizeOf s.cache_ref).val :=
    ⟨_, rfl⟩
  have hlpsN : lps.toNat = psOf s := by rw [hlps]; exact u16_u64_n _
  have h16 : psOf s < 2 ^ 16 := (WriterEnv.pageSizeOf s.cache_ref).val.toNat_lt
  have h12 : (12 : U64).toNat = 12 := rfl
  have hne : lps.toNat ≠ 0 := by omega
  have hadd : lps.toNat + UInt64.toNat 12 < 2 ^ 64 := by rw [h12]; omega
  have hppsN : (lps + 12).toNat = psOf s + 12 := by
    rw [u64_add_val hadd, toNat_toUInt64 hadd, hlpsN, h12]
  have hppsN' : (lps + 12).toNat = lps.toNat + 12 := by rw [hppsN, hlpsN]
  have hcp' : s.current_page.toNat +
      (if s.partial_page_state.isSome = true then (1 : U64) else 0).toNat < 2 ^ 64 := by
    rw [flag_n]; exact hcp
  have hnz : ((⟨lps + 12⟩ : Usize) == 0) = false := by
    rw [usize_beq_eq]; simp only [usize_zero_n, hppsN]; simp
  have hnz2 : (lps == 0) = false := by rw [u64_beq_eq]; simp [hne]
  rw [← hlpsN] at hok hps
  obtain ⟨tot, htot⟩ : ∃ tot : Nat,
      tot = scanTotal lps.toNat (cpOf s) s.partial_page_state.isSome maxSize.toNat := ⟨_, rfl⟩
  obtain ⟨st, hst⟩ : ∃ st : Nat, st = scanStart lps.toNat (cpOf s)
      s.partial_page_state.isSome proven.toNat maxSize.toNat := ⟨_, rfl⟩
  have hlen : scanLen lps.toNat f.visible (cpOf s) s.partial_page_state.isSome proven.toNat
      maxSize.toNat = min (fwdLen lps.toNat f.visible (tot - st) st) maxSize.toNat := by
    rw [htot, hst]; rfl
  rw [hlen] at hok
  have hflag := flag_n s.partial_page_state.isSome
  have hdc := dceil_le maxSize.toNat hps
  have hmx := maxSize.toNat_lt
  have hpv : proven.toNat / lps.toNat < 2 ^ 64 :=
    Nat.lt_of_le_of_lt (Nat.div_le_self _ _) proven.toNat_lt
  have hP := toNat_toUInt64 hpv
  have hB : (s.current_page.toNat +
      if s.partial_page_state.isSome = true then 1 else 0).toUInt64.toNat = _ :=
    toNat_toUInt64 hcp
  have hC := toNat_toUInt64 (show dceil maxSize.toNat lps.toNat < 2 ^ 64 by omega)
  have hTot0 : min (s.current_page.toNat + if s.partial_page_state.isSome = true then 1 else 0)
      (dceil maxSize.toNat lps.toNat) = tot := by rw [htot]; rfl
  have htl : tot < 2 ^ 64 := by
    rw [← hTot0]; exact Nat.lt_of_le_of_lt (Nat.min_le_right _ _) (by omega)
  have hTotN := toNat_toUInt64 htl
  have hD := toNat_toUInt64 (show min (proven.toNat / lps.toNat) s.current_page.toNat < 2 ^ 64
    from Nat.lt_of_le_of_lt (Nat.min_le_left _ _) hpv)
  have hSt0 : min (min (proven.toNat / lps.toNat) s.current_page.toNat) tot = st := by
    rw [hst, htot]; rfl
  have hstl : st ≤ tot := by rw [← hSt0]; exact Nat.min_le_right _ _
  have hStN := toNat_toUInt64 (Nat.lt_of_le_of_lt hstl htl)
  unfold Writer.recoverable_prefix_len_at_most.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, pure_bind, WriterEnv.page_size, widen_u64_eq,
    core.option.Option.is_some,
    core.convert.From.from, u64_min_eq, core.num.U64.checked_add, core.option.Option.ok_or_eq,
    core.ops.try_trait.Try.branch, core.convert.TryFrom.try_from, core.result.Result.map_err,
    core.num.nonzero.NonZero.get, usize_max_eq, widen_usize_u64_eq,
    core.num.U64.checked_mul, ← hlps, u64_add_eq hcp', u64_div_ceil_eq maxSize lps hne,
    hadd, ite_true, hnz, hnz2, massert, Bool.not_false,
    usize_div_eq (x := buf.val) (y := ⟨lps + 12⟩) (by rw [hppsN]; omega),
    u64_div_eq (x := proven) (y := lps) hne, hflag, hP, hB, hC, hTot0, hTotN, hD, hSt0, hStN]
  by_cases hov : st * lps.toNat < 2 ^ 64
  · simp only [hov, ite_true, pure_bind]
    refine wp_rustLoop_variant
      (fun x w' => x.1 = s ∧ x.2.1 = maxSize ∧ x.2.2.2.1 = lps ∧ x.2.2.2.2.1 = tot.toUInt64 ∧
        x.2.2.2.2.2.1 = lps + 12 ∧ x.2.2.2.2.2.2.1 = ⟨lps + 12⟩ ∧
        1 ≤ x.2.2.2.2.2.2.2.1.toNat ∧ Quiet w w' ∧
        ∃ p, x.2.2.2.2.2.2.2.2.2.toNat = p ∧ st ≤ p ∧ p ≤ tot ∧
          x.2.2.2.2.2.2.2.2.1.toNat = p * lps.toNat ∧
          fwdLen lps.toNat f.visible (tot - st) st = fwdLen lps.toNat f.visible (tot - p) p)
      (fun x _ => tot - x.2.2.2.2.2.2.2.2.2.toNat) ?_ ?_
    · rintro ⟨s', max', o', lps', tot', pps', ppsU', mb, vl, page⟩ w1
        ⟨e1, e2, e3, e4, e5, e6, hmb, hq, p, hp, hsp, hpt, hvl, hfw⟩
      simp only at e1 e2 e3 e4 e5 e6 hmb hp hvl
      subst s' max' lps' tot' pps' ppsU'
      simp only [u64_lt, hTotN, hp]
      by_cases hlt : p < tot
      · obtain ⟨bt, hbt⟩ : ∃ bt : Nat, bt = min mb.toNat (tot - p) := ⟨_, rfl⟩
        have hbt1 : 1 ≤ bt := by rw [hbt]; exact Nat.le_min.mpr ⟨hmb, by omega⟩
        have hbt2 : bt ≤ tot - p := by rw [hbt]; exact Nat.min_le_right _ _
        have hsubN := toNat_toUInt64 (show tot - p < 2 ^ 64 by omega)
        have hbtN := toNat_toUInt64 (show bt < 2 ^ 64 by omega)
        have hsum : p + bt < 2 ^ 64 := by omega
        simp only [hlt, decide_true, ite_true,
          u64_sub_eq (x := tot.toUInt64) (y := page) (by rw [hTotN, hp]; omega), hTotN, hp,
          pure_bind, hsubN, ← hbt, hbtN, hsum, hppsN']
        by_cases hov1 : p * (lps.toNat + 12) < 2 ^ 64
        · by_cases hov2 : bt * (lps.toNat + 12) < 2 ^ 64
          · simp only [hov1, hov2, ite_true, pure_bind, ArcBlob.read_at_eq, blob_read_at_world]
            have hhandle : w1.disk.handle? s.blob.val.id ≠ none := by
              rw [hq.ro.disk, hh]; exact fun h => nomatch h
            have hoff : (page * (lps + 12)).toNat = p * (lps.toNat + 12) := by
              rw [u64_mul_val (by rw [hp, hppsN']; exact hov1), hp, hppsN', toNat_toUInt64 hov1]
            have hlenN : (bt.toUInt64 * (lps + 12)).toNat = bt * (lps.toNat + 12) := by
              rw [u64_mul_val (by rw [hbtN, hppsN']; exact hov2), hbtN, hppsN',
                toNat_toUInt64 hov2]
            rw [wp_bind, wp_await]
            refine wp_readAtFut hq.ro.idle hq.ro.fresh hhandle _ _ (Buf.bufs_nil w1)
              (fun _ => ?_) (fun _ e _ => ?_) (fun _ data hr y wy hby hvy hsy hfy _ _ => ?_)
            · rw [Post.bind_crash]
              exact hcrash _ (hq.ro.noNew_cut hi _ _ _)
            · simp only [Post.bind_ok, pure_bind, wp_pure,
                core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
                Post.loop_ok_inr]
              exact herr _ _ (hq.after _ _ _)
            rw [hoff, hlenN] at hr
            have hh1 : w1.disk.handle? s.blob.val.id = some f := by rw [hq.ro.disk]; exact hh
            obtain ⟨hdata, -⟩ := completion_read_ok hh1 hr
            have hsize : data.size = bt * (lps.toNat + 12) := completion_read_size hh1 hr
            have hdsz : data.size / (lps.toNat + 12) = bt := by
              rw [hsize]; exact Nat.mul_div_cancel _ (by omega)

            -- The reply as a buffer: coalesce it, then borrow its bytes.
            simp only [Post.bind_ok, pure_bind]
            rw [wp_bind]
            have hn : ∀ v, Buf.view wy (.muts y) = some v → v.size < 2 ^ 63 := fun _ hv => by
              rw [hvy] at hv; cases hv; exact completion_read_size_lt hr
            refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.coalesce hby hn)
              (Buf.coalesce_stays y wy hby)) (Buf.coalesce_fresh y wy hby)) ?_
              (fun h => h.1.1.elim) (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
            rintro m wm ⟨⟨⟨hbm, hvm, -, -⟩, hsm⟩, hfm⟩
            have hsym := stays_fresh_trans hsy hfy hsm
            have hq' : Quiet w wm := hq.step hsym
            -- The buffer `m` reached new cells only: its drop at every exit of the loop over
            -- its pages keeps the scan quiet.
            have hfmA := Commonware.Proofs.Glue.Laws.footFrom_trans hfy hfm
              hsy.2.2.2.2.2.2.2.2.2.1
            have hdropm : ∀ {β : Type} (k : Unit → M β) (Q' : Post β),
                (∀ w6, Quiet w w6 → wp (k ()) Q' w6) → wp (core.mem.drop_glue m >>= k) Q' wm := by
              intro β k Q' hk
              rw [wp_bind]
              refine wp_mono (Buf.wp_and (Buf.drop_mut hbm) (Buf.drop_mut_stays m wm hbm))
                (fun _ w6 hd => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim)
                (fun h => h.1.elim)
              rw [Post.bind_ok]
              exact hk w6 (hq.step (stays_fresh_trans hsym hfmA hd.2))
            rw [Post.bind_ok, wp_bind]
            refine wp_mono (M.wp_unwinding _ _ _ _ id (Buf.as_ref hbm)) ?_ False.elim
              (fun _ => False.elim) False.elim
            rintro a0 w5 ⟨hw5, ha0⟩
            subst hw5
            rw [hvm, hvy, Option.some.injEq] at ha0
            subst ha0
            rw [Post.bind_ok]
            obtain ⟨it, hit, hrest⟩ :=
              ScanEnv.chunks_exact data ⟨lps + 12⟩ (by rw [hppsN']; omega)
            rw [hppsN'] at hrest
            simp only [pure_bind, hit, core.iter.traits.collect.IntoIterator.into_iter]
            refine wp_rustLoop_variant
              (fun x w' => x.1 = s ∧ x.2.1 = maxSize ∧ x.2.2.2.1 = lps ∧
                x.2.2.2.2.1 = tot.toUInt64 ∧ x.2.2.2.2.2.1 = lps + 12 ∧
                x.2.2.2.2.2.2.1 = ⟨lps + 12⟩ ∧ x.2.2.2.2.2.2.2.1 = mb ∧
                x.2.2.2.2.2.2.2.2.2.1 = page + bt.toUInt64 ∧
                x.2.2.2.2.2.2.2.2.2.2.1 = m ∧ w' = w5 ∧ Quiet w w' ∧
                ∃ j, j ≤ bt ∧ ScanEnv.rest x.2.2.2.2.2.2.2.2.2.2.2 =
                    (exactChunks data (lps.toNat + 12)).drop j ∧
                  x.2.2.2.2.2.2.2.2.1.toNat = (p + j) * lps.toNat ∧
                  fwdLen lps.toNat f.visible (tot - st) st =
                    fwdLen lps.toNat f.visible (tot - (p + j)) (p + j))
              (fun x _ => (ScanEnv.rest x.2.2.2.2.2.2.2.2.2.2.2).length) ?_ ?_
            · rintro ⟨s', max', o'', lps', tot', pps', ppsU', mb', vl', bend, ph', it'⟩ w2
                ⟨e1, e2, e3, e4, e5, e6, e7, e8, eph, ew2, ew, j, hj, hrj, hvj, hfj⟩
              simp only at e1 e2 e3 e4 e5 e6 e7 e8 eph hrj hvj
              subst s' max' lps' tot' pps' ppsU' mb' bend ph' ew2
              obtain ⟨it2, hnext, hrest2⟩ := ScanEnv.next it'
              simp only [hnext, M.unwinding_pure, pure_bind, hrj, exactChunks_drop_head, hdsz]
              by_cases hjb : j < bt
              · have hchunk : data.extract (j * (lps.toNat + 12))
                    ((j + 1) * (lps.toNat + 12)) = pageAt lps.toNat f.visible (p + j) := by
                  rw [hdata]; exact chunk_page _ _ _ _ _ hjb
                have hcsz : (pageAt lps.toNat f.visible (p + j)).size < 2 ^ 64 :=
                  Nat.lt_of_le_of_lt
                    (Commonware.Proofs.PagedJournal.pageAt_size_le _ _ _) (by omega)
                have hk : tot - (p + j) = (tot - (p + j) - 1) + 1 := by omega
                simp only [hjb, ite_true]
                rw [hchunk, Checksum.validate_page_eq _ hcsz, M.unwinding_pure, pure_bind]
                cases hres : pageResult (pageAt lps.toNat f.visible (p + j)) with
                | none =>
                  simp only [bind_assoc]
                  refine hdropm _ _ fun w6 ew6 => ?_
                  simp only [pure_bind, wp_pure, Post.loop_ok_inr]
                  have h := hok _ ew6
                  rw [hfj, hk, fwdLen_none _ hres, ← hvj] at h
                  exact h
                | some a =>
                  have han := u16_u64_n a.len
                  simp only [han]
                  by_cases hov3 : vl'.toNat + a.len.toNat < 2 ^ 64
                  · have hx : (vl' + UInt16.toUInt64 a.len).toNat =
                        vl'.toNat + a.len.toNat := by
                      rw [u64_add_val (by rw [han]; exact hov3), han, toNat_toUInt64 hov3]
                    simp only [hov3, ite_true, M.unwinding_pure, pure_bind]
                    by_cases hl : a.len.toNat < lps.toNat
                    · simp only [hl, decide_true, ite_true, hx, bind_assoc, M.unwinding_pure]
                      refine hdropm _ _ fun w6 ew6 => ?_
                      simp only [pure_bind, wp_pure, Post.loop_ok_inr]
                      have h := hok _ ew6
                      rw [hfj, hk, fwdLen_part _ hres hl, ← hvj] at h
                      exact h
                    · simp only [hl, decide_false, Bool.false_eq_true, ite_false, wp_pure,
                        Post.loop_ok_inl, M.unwinding_pure]
                      have hal : a.len.toNat = lps.toNat := by
                        obtain ⟨a', ha', hl'⟩ := fullPage_of_not_lt hres hl
                        rw [hres] at ha'
                        cases ha'
                        exact hl'
                      refine ⟨⟨trivial, trivial, trivial, trivial, trivial, trivial, trivial,
                        trivial, by trivial, by trivial, ew, j + 1, by omega, ?_, ?_, ?_⟩, ?_⟩
                      · show ScanEnv.rest it2 = _
                        rw [hrest2, hrj, List.tail_drop]
                      · show (vl' + UInt16.toUInt64 a.len).toNat = _
                        rw [hx, hvj, hal, ← Nat.add_assoc, Nat.succ_mul]
                      · rw [hfj, hk, fwdLen_full _ hres hl]
                        congr 1
                      · show (ScanEnv.rest it2).length < _
                        rw [hrest2, hrj, List.length_tail, List.length_drop,
                          exactChunks_length, hdsz]
                        omega
                  · simp only [hov3, ite_false, M.unwinding_pure, pure_bind,
                      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
                      bind_assoc]
                    refine hdropm _ _ fun w6 ew6 => ?_
                    simp only [M.unwinding_pure, pure_bind, wp_pure, Post.loop_ok_inr]
                    exact herr _ _ ew6
              · have hje : j = bt := by omega
                subst hje
                have hpe : (page + j.toUInt64).toNat = p + j := by
                  rw [u64_add_val (by rw [hp, hbtN]; exact hsum), hp, hbtN,
                    toNat_toUInt64 hsum]
                simp only [hjb, ite_false, bind_assoc]
                refine hdropm _ _ fun w6 ew6 => ?_
                simp only [M.unwinding_pure, pure_bind, wp_pure, Post.loop_ok_inr, Post.loop_ok_inl]
                exact ⟨⟨trivial, trivial, trivial, trivial, trivial, trivial, hmb, ew6,
                  p + j, hpe, by omega, by omega, hvj, hfj⟩, by rw [hpe]; omega⟩
            · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hq', 0, Nat.zero_le _,
                by rw [hrest]; rfl, by rw [Nat.add_zero]; exact hvl,
                by rw [Nat.add_zero]; exact hfw⟩
          · simp only [hov1, hov2, ite_true, ite_false, M.unwinding_pure, pure_bind, wp_pure,
              core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
              Post.loop_ok_inr]
            exact herr _ _ hq
        · simp only [hov1, ite_false, M.unwinding_pure, pure_bind, wp_pure,
            core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
            Post.loop_ok_inr]
          exact herr _ _ hq
      · have hpe : p = tot := by omega
        subst hpe
        simp only [hlt, decide_false, Bool.false_eq_true, ite_false, wp_pure, Post.loop_ok_inr]
        have h := hok w1 hq
        rw [hfw, Nat.sub_self] at h
        simp only [fwdLen] at h
        rw [← hvl] at h
        exact h
    · refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, Quiet.refl hi hf, st, hStN, Nat.le_refl _, hstl,
        ?_, rfl⟩
      · show 1 ≤ (usz (max _ 1)).val.toNat
        rw [usz_n (Nat.max_lt.mpr ⟨usize_lt _, by decide⟩)]
        exact Nat.le_max_right _ _
      · show (st.toUInt64 * lps).toNat = _
        rw [u64_mul_val (by rw [hStN]; exact hov), hStN, toNat_toUInt64 hov]
  · simp only [hov, ite_false, pure_bind, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from, wp_pure]
    exact herr _ _ (Quiet.refl hi hf)

end loop


section spec

variable {Phase : Type}

/--
The exact contract of `recoverable_prefix_len_at_most` on the storage model, in one
statement. In an idle fresh world it does not panic and does not run forever. A crash adds no
crash state. A return leaves an idle fresh world on the same disk, and an Ok result is
`scanLen` of the visible bytes, of `current_page`, of whether a partial page was flushed, of
`proven` and of `max_size`.
Hypotheses and limits: as for `wp_scan`.
-/
theorem recoverable_prefix_len_at_most_spec {w : World} {s : Writer Blob Phase} {f : File}
    (hi : w.pending = []) (hf : w.Fresh) (hh : w.disk.handle? s.blob.val.id = some f)
    (hps : 0 < psOf s)
    (hcp : cpOf s + (if s.partial_page_state.isSome then 1 else 0) < 2 ^ 64)
    (proven maxSize : U64) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) :
    wp (Writer.recoverable_prefix_len_at_most.closure_0 s proven maxSize buf o)
      { ok := fun r w' => Quiet w w' ∧ ∀ n, r = .Ok n →
          n.toNat = scanLen (psOf s) f.visible (cpOf s) s.partial_page_state.isSome
            proven.toNat maxSize.toNat
        panic := False
        crash := fun w' => NoNewCrash w w'
        div := False } w :=
  wp_scan hi hf hh hps hcp proven maxSize buf o _ (fun _ h => h)
    (fun _ _ h => ⟨h, fun _ hx => nomatch hx⟩)
    (fun _ h => ⟨h, fun _ hx => by
      cases hx
      exact toNat_toUInt64 (Nat.lt_of_le_of_lt (scanLen_le_max _ _ _ _ _ _) maxSize.toNat_lt)⟩)

/-- `recoverable_prefix_len` is `recoverable_prefix_len_at_most` with `max_size = u64::MAX`.
Its future borrows the writer and owns nothing: a drop of it before its first poll runs
nothing. No hypotheses, any blob type. -/
theorem recoverable_prefix_len_eq {B : Type} [commonware_runtime.Blob B] (s : Writer B Phase)
    (proven : U64) (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    Writer.recoverable_prefix_len.closure_0 s proven buf o = M.onDrops []
      (Writer.recoverable_prefix_len_at_most.closure_0 s proven (18446744073709551615 : U64)
        buf o) := by
  unfold Writer.recoverable_prefix_len.closure_0 Writer.recoverable_prefix_len_at_most
  simp only [M.onDrops_pure_bind, Future.await, pure_bind, bind_pure]

/--
The exact contract of the unbounded scan `recoverable_prefix_len`: as
`recoverable_prefix_len_at_most_spec` with the limit `u64::MAX`.
-/
theorem recoverable_prefix_len_spec {w : World} {s : Writer Blob Phase} {f : File}
    (hi : w.pending = []) (hf : w.Fresh) (hh : w.disk.handle? s.blob.val.id = some f)
    (hps : 0 < psOf s)
    (hcp : cpOf s + (if s.partial_page_state.isSome then 1 else 0) < 2 ^ 64)
    (proven : U64) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) :
    wp (Writer.recoverable_prefix_len.closure_0 s proven buf o)
      { ok := fun r w' => Quiet w w' ∧ ∀ n, r = .Ok n →
          n.toNat = scanLen (psOf s) f.visible (cpOf s) s.partial_page_state.isSome
            proven.toNat (2 ^ 64 - 1)
        panic := False
        crash := fun w' => NoNewCrash w w'
        div := False } w := by
  rw [recoverable_prefix_len_eq, wp_onDrops]
  exact recoverable_prefix_len_at_most_spec hi hf hh hps hcp proven _ buf o

end spec


section call

variable {B Phase : Type} [commonware_runtime.Blob B]

/-- A call of `recoverable_prefix_len_at_most` that is awaited at once runs its body: the
form a caller of the async function has after extraction. No hypotheses, any blob type. -/
theorem recoverable_prefix_len_at_most_await (s : Writer B Phase) (proven maxSize : U64)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    (do
      let fut ← Writer.recoverable_prefix_len_at_most s proven maxSize buf o
      Future.await fut) =
      Writer.recoverable_prefix_len_at_most.closure_0 s proven maxSize buf o := by
  simp only [Writer.recoverable_prefix_len_at_most, Future.await, pure_bind]

/-- The same for `recoverable_prefix_len`. -/
theorem recoverable_prefix_len_await (s : Writer B Phase) (proven : U64)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    (do
      let fut ← Writer.recoverable_prefix_len s proven buf o
      Future.await fut) = Writer.recoverable_prefix_len.closure_0 s proven buf o := by
  simp only [Writer.recoverable_prefix_len, Future.await, pure_bind]

end call

end Commonware.Proofs.PagedScan
