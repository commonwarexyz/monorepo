import Commonware.Proofs.PagedWriterInv
import Commonware.Proofs.PagedReadArith
import Commonware.Proofs.Glue.PagedRead

/-!
# The backward scan of `read_last_valid_page`

`Writer::read_last_valid_page` (`runtime/src/utils/buffer/paged/writer.rs`) looks for the last
physical page of a blob that `validate_page` accepts. It reads whole pages from the end.

```text
 blob_size                 | page 0 | ... | page n-1 | page n | ... | page K-1 | rest |
                                           valid      no slot verifies          < one page
 K = blob_size / (ps + 12)                 ^ the scan stops here and returns
 lastValid ps v K = n                        (partial page n-1 if len != ps, n, invalid tail?)
```

The scan is a pure function of the bytes a read sees (`scanOut`). The rule `wp_readLast`
says that the extracted loop computes it on the model blob, never panics, always ends, and
changes no disk. Pages below `n - 1` are never read.
-/

namespace Commonware.Proofs.PagedOpen

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf IoBufMut)
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedRead
open Commonware.Proofs.Glue (pageResult_len_le)
open Commonware.Proofs.Glue.Laws (keeps_all_of_stays stays_fresh_trans footFrom_trans)

/-! ## The pure scan -/

/-- The number of pages up to and including the last valid page among the first `k`. -/
def lastValid (ps : Nat) (v : Bytes) : Nat → Nat
  | 0 => 0
  | k + 1 => if (pageResult (pageAt ps v k)).isSome then k + 1 else lastValid ps v k

/-- What the scan finds in a last valid page `p`: nothing when its checksum covers a whole
page, else the covered bytes, the checksum and whether the other slot is inert. -/
def partBytes (ps : Nat) (p : Bytes) : Option (Bytes × ActiveChecksum × Bool) :=
  match pageResult p with
  | some a => if a.len.toNat = ps then none else some (p.extract 0 a.len.toNat, a, inertB p a)
  | none => none

/-- The result of `read_last_valid_page` on visible bytes `v` for `blob_size = size`, with
the covered bytes of the partial page where the Rust returns a buffer that shows them. -/
def scanOut (ps : Nat) (v : Bytes) (size : Nat) :
    Option (Bytes × ActiveChecksum × Bool) × U64 × Bool :=
  let n := lastValid ps v (size / (ps + 12))
  (if n = 0 then none else partBytes ps (pageAt ps v (n - 1)), n.toUInt64,
    decide (n * (ps + 12) ≠ size))

/-- The handles of a scan result: the buffer of its partial page, if any. -/
def partHandles : Option (IoBuf × ActiveChecksum × Bool) → List Buf.Handle
  | some (buf, _, _) => [.buf buf]
  | none => []

/-- No partial page reaches no cell. -/
theorem footFrom_partNone {w w' : World} : Buf.FootFrom [] w w' (partHandles none) := by
  intro c hc
  rw [partHandles, Buf.foot_nil] at hc
  cases hc

/-- A partial page as the scan returns it in `w`: none for none, else a buffer that shows the
covered bytes, with the checksum and the inert flag. -/
def PartIn (w : World) : Option (Bytes × ActiveChecksum × Bool) →
    Option (IoBuf × ActiveChecksum × Bool) → Prop
  | none, none => True
  | some (x, a, i), some (buf, a', i') => Buf.view w (.buf buf) = some x ∧ a' = a ∧ i' = i
  | _, _ => False

/-- A partial page in a buffer has the checksum and the flag of the bytes it shows. -/
theorem PartIn.snd {w : World} {o : Option (Bytes × ActiveChecksum × Bool)}
    {p : Option (IoBuf × ActiveChecksum × Bool)} (h : PartIn w o p) :
    p.map (·.2) = o.map (·.2) := by
  cases o with
  | none =>
    cases p with
    | none => rfl
    | some _ => exact h.elim
  | some x =>
    cases p with
    | none => exact h.elim
    | some y =>
      obtain ⟨_, a, i⟩ := x
      obtain ⟨_, a', i'⟩ := y
      obtain ⟨_, ha, hi⟩ := h
      rw [ha, hi]
      rfl

/-- A scan result `o` in `w` for visible bytes `v`: the page count and the trailing flag of
`scanOut`, its partial page shown by a buffer valid with the caller's handles `hs`. -/
def ScanIn (w : World) (hs : List Buf.Handle) (ps : Nat) (v : Bytes) (size : Nat)
    (o : Option (IoBuf × ActiveChecksum × Bool) × U64 × Bool) : Prop :=
  o.2 = (scanOut ps v size).2 ∧ PartIn w (scanOut ps v size).1 o.1 ∧
    Buf.Bufs w (partHandles o.1 ++ hs)

theorem lastValid_le (ps : Nat) (v : Bytes) (k : Nat) : lastValid ps v k ≤ k := by
  induction k with
  | zero => exact Nat.le_refl _
  | succ k ih =>
    unfold lastValid
    split
    · exact Nat.le_refl _
    · exact Nat.le_succ_of_le ih

/-- A valid page ends the scan. -/
theorem lastValid_some {ps : Nat} {v : Bytes} {k : Nat} {a : ActiveChecksum}
    (h : pageResult (pageAt ps v k) = some a) : lastValid ps v (k + 1) = k + 1 := by
  simp [lastValid, h]

/-- An invalid page is skipped. -/
theorem lastValid_none {ps : Nat} {v : Bytes} {k : Nat}
    (h : pageResult (pageAt ps v k) = none) : lastValid ps v (k + 1) = lastValid ps v k := by
  simp [lastValid, h]

/-- The last valid page is valid and every later whole page is not. -/
theorem lastValid_spec (ps : Nat) (v : Bytes) (k : Nat) :
    (lastValid ps v k = 0 ∨ (pageResult (pageAt ps v (lastValid ps v k - 1))).isSome) ∧
      ∀ j, lastValid ps v k ≤ j → j < k → pageResult (pageAt ps v j) = none := by
  induction k with
  | zero => exact ⟨Or.inl rfl, fun j _ h => absurd h (Nat.not_lt_zero _)⟩
  | succ k ih =>
    cases hk : pageResult (pageAt ps v k) with
    | some a =>
      rw [lastValid_some hk]
      exact ⟨Or.inr (by simp [hk]), fun j h1 h2 => absurd h2 (by omega)⟩
    | none =>
      rw [lastValid_none hk]
      refine ⟨ih.1, fun j h1 h2 => ?_⟩
      rcases Nat.lt_succ_iff_lt_or_eq.mp h2 with h | h
      · exact ih.2 j h1 h
      · rw [h]; exact hk

/-! ## What a read leaves of the world -/

/-- `w'` is `w` after reads only: nothing pending, fresh, the same disk, the same cells. -/
structure ReadOnly (w w' : World) : Prop where
  idle : w'.pending = []
  fresh : w'.Fresh
  disk : w'.disk = w.disk
  cells : w'.cells = w.cells

theorem ReadOnly.refl {w : World} (hi : w.pending = []) (hf : w.Fresh) : ReadOnly w w :=
  ⟨hi, hf, rfl, rfl⟩

/-- A crash of `w'` shows no state that a crash of `w` does not show. -/
def NoNewCrash (w w' : World) : Prop := ∀ d, crashStates w' d → crashStates w d

theorem NoNewCrash.crashSafe {w w' : World} (h : NoNewCrash w w') {I : Disk → Prop}
    (hs : CrashSafe I w) : CrashSafe I w' := fun d hd => hs d (h d hd)

/-- Reads add no crash state. -/
theorem ReadOnly.noNew {w w' : World} (hi : w.pending = []) (h : ReadOnly w w') :
    NoNewCrash w w' := fun d hd => by
  rw [crashStates_idle hi]
  rw [crashStates_idle h.idle, h.disk] at hd
  exact hd

/-- A crash in the middle of a read after reads only adds no crash state. -/
theorem ReadOnly.noNew_cut {w w' : World} (hi : w.pending = []) (h : ReadOnly w w')
    (id off len : Nat) : NoNewCrash w (w'.cutAt (.read id off len)) := fun d hd => by
  rw [crashStates_cutAt_of_leavesNothing h.idle rfl] at hd
  exact h.noNew hi d hd

/-- One more completed read. -/
theorem ReadOnly.after {w w' : World} (h : ReadOnly w w') (id off len : Nat) :
    ReadOnly w (w'.after (.read id off len)) :=
  ⟨by rw [World.after_pending, h.idle], h.fresh.after _,
    by rw [World.after_disk, completion_read_disk, h.disk], h.cells⟩

/-- `w'` is `w` after reads and buffer calls only: nothing pending, fresh, the same disk, no
cell of `w` changed, and the handles `hs` valid with the bytes they showed in `w`. -/
structure ScanKept (w w' : World) (hs : List Buf.Handle) : Prop where
  idle : w'.pending = []
  fresh : w'.Fresh
  disk : w'.disk = w.disk
  keeps : Buf.Keeps (List.range w.cells.length) w w'
  bufs : Buf.Bufs w' hs
  unmoved : Buf.Unmoved hs w w'

theorem ScanKept.refl {w : World} {hs : List Buf.Handle} (hi : w.pending = []) (hf : w.Fresh)
    (hb : Buf.Bufs w hs) : ScanKept w w hs :=
  ⟨hi, hf, rfl, Buf.keeps_refl _ _, hb, fun _ _ => rfl⟩

/-- Reads and buffer calls add no crash state. -/
theorem ScanKept.noNew {w w' : World} {hs : List Buf.Handle} (hi : w.pending = [])
    (h : ScanKept w w' hs) : NoNewCrash w w' := fun d hd => by
  rw [crashStates_idle hi]
  rw [crashStates_idle h.idle, h.disk] at hd
  exact hd

/-- A crash in the middle of a read after reads and buffer calls adds no crash state. -/
theorem ScanKept.noNew_cut {w w' : World} {hs : List Buf.Handle} (hi : w.pending = [])
    (h : ScanKept w w' hs) (id off len : Nat) : NoNewCrash w (w'.cutAt (.read id off len)) :=
  fun d hd => by
    rw [crashStates_cutAt_of_leavesNothing h.idle rfl] at hd
    exact h.noNew hi d hd

/-- Cells of `w` that `w1` kept and `w2` kept of `w1` are kept from `w` to `w2`. -/
theorem keeps_range_trans {w w1 w2 : World} (h1 : Buf.Keeps (List.range w.cells.length) w w1)
    (h2 : Buf.Keeps (List.range w1.cells.length) w1 w2) :
    Buf.Keeps (List.range w.cells.length) w w2 :=
  ⟨Nat.le_trans h1.1 h2.1, fun i hi => (h2.2 i (List.mem_range.mpr
    (Nat.lt_of_lt_of_le (List.mem_range.mp hi) h1.1))).trans (h1.2 i hi)⟩

/-- One more completed read. -/
theorem ScanKept.after {w w1 : World} {hs : List Buf.Handle} (h : ScanKept w w1 hs)
    (i off len : Nat) : ScanKept w (w1.after (.read i off len)) hs :=
  have hfr := Buf.frame h.bufs (Buf.keeps_of_cells (w' := w1.after (.read i off len)) rfl)
  ⟨by rw [World.after_pending, h.idle], h.fresh.after _,
    by rw [World.after_disk, completion_read_disk, h.disk],
    keeps_range_trans h.keeps (Buf.keeps_of_cells rfl), hfr.1,
    fun x hx => (hfr.2 x hx).trans (h.unmoved x hx)⟩

/-- A completed read, then buffer calls that keep the cells of the world after the read. -/
theorem ScanKept.step {w w1 w' : World} {hs : List Buf.Handle} {i off len : Nat}
    (h : ScanKept w w1 hs) (hs' : Buf.Stays [] (w1.after (.read i off len)) w')
    (hb : Buf.Bufs w' hs) (hu : Buf.Unmoved hs (w1.after (.read i off len)) w') :
    ScanKept w w' hs := by
  have ha := h.after i off len
  obtain ⟨hd, hp, hdn, hnx, -, -, -, -, -, -, -⟩ := id hs'
  refine ⟨by rw [hp]; exact ha.idle, ⟨by rw [hdn, hnx]; exact ha.fresh.done,
    by rw [hp, hnx]; exact ha.fresh.pending⟩, by rw [hd]; exact ha.disk,
    keeps_range_trans ha.keeps (keeps_all_of_stays rfl hs'), hb,
    fun x hx => (hu x hx).trans (ha.unmoved x hx)⟩

theorem u64_mul_eq {x y : U64} (h : x.toNat * y.toNat < 2 ^ 64) :
    U64.mul x y = pure (x.toNat * y.toNat).toUInt64 :=
  check_u64 (by simp only [toInt_u64]; exact (Int.natCast_mul _ _).symm) h

/-! ## The loop on the model blob -/

/-- The cast `u16 as u64` keeps the number. -/
theorem u16_toU64_n (x : U16) : (U16.toU64 x).toNat = x.toNat := by
  have h := Commonware.Proofs.Paged.toInt_cast_U16_U64 x
  simp only [toInt_u64, Commonware.Proofs.Paged.toInt_U16] at h
  exact Int.ofNat_inj.mp h

/--
`read_last_valid_page` in an idle fresh world, as a rule with the three outcomes. It never
panics and always ends. It issues reads only, so wherever it stops the disk is the one it
started with: a crash adds no crash state (`NoNewCrash`). An error or Ok leaves an idle fresh
world on the same disk where no cell of the start world changed and the caller's handles `hs`
are valid with their bytes (`ScanKept`). Ok returns `scanOut` of the bytes a read sees
(`ScanIn`): the partial last valid page, if its checksum covers less than a page, as a new
buffer valid with `hs` that shows the covered bytes and reaches new cells only (`FootFrom`),
the number of pages up to that page, and whether bytes follow it.

Premises: `hi`, `hf`, `hh` (idle fresh world, `b` is a handle of this run), `hb` (the
handles `hs` are valid) and `hps`, the only size bound the code needs: `page_size + 12`
fits a `u64`. `blob_size` is arbitrary. A page beyond the visible bytes makes its read fail,
which is the error outcome.
Not covered: other tasks (the world is idle), and pages below the last valid one, which the
code does not read. The loop drops the buffer of each page it does not return.
-/
theorem wp_readLast {w : World} {b : Blob} {f : File} (hi : w.pending = []) (hf : w.Fresh)
    (hh : w.disk.handle? b.id = some f) (size ps : U64) (hps : ps.toNat + 12 < 2 ^ 64)
    {hs : List Buf.Handle} (hb0 : Buf.Bufs w hs)
    (Q : Post (RRes (Option (IoBuf × ActiveChecksum × Bool) × U64 × Bool)))
    (hcrash : ∀ w', NoNewCrash w w' → Q.crash w')
    (herr : ∀ e w', ScanKept w w' hs → Q.ok (.Err e) w')
    (hok : ∀ o w', ScanKept w w' hs → ScanIn w' hs ps.toNat f.visible size.toNat o →
      Buf.FootFrom [] w w' (partHandles o.1) → Q.ok (.Ok o) w') :
    wp (Writer_Append.read_last_valid_page.closure_0 b size ps) Q w := by
  have hpps : (ps.toNat + 12).toUInt64.toNat = ps.toNat + 12 := toNat_toUInt64 hps
  have h12 : (12 : U64).toNat = 12 := rfl
  have hne : ((ps.toNat + 12).toUInt64 == (0 : U64)) = false := by
    rw [u64_beq_eq, hpps]; simp
  have hmod : (size.toNat % (ps.toNat + 12)).toUInt64.toNat = size.toNat % (ps.toNat + 12) :=
    toNat_toUInt64 (Nat.lt_of_le_of_lt (Nat.mod_le _ _) size.toNat_lt)
  have hsub : size.toNat - size.toNat % (ps.toNat + 12) < 2 ^ 64 :=
    Nat.lt_of_le_of_lt (Nat.sub_le _ _) size.toNat_lt
  unfold Writer_Append.read_last_valid_page.closure_0
  simp only [pure_bind, u64_add_eq (x := ps) (y := 12) (by rw [h12]; exact hps), h12, hne,
    Bool.not_false, massert, ite_true, u64_rem_eq (x := size) (y := (ps.toNat + 12).toUInt64)
      (by rw [hpps]; omega), hpps,
    u64_sub_eq (x := size) (y := (size.toNat % (ps.toNat + 12)).toUInt64)
      (by rw [hmod]; exact Nat.mod_le _ _), hmod]
  refine wp_rustLoop_variant
    (fun s w' => s.1 = b ∧ s.2.1 = ps ∧ s.2.2.1 = (ps.toNat + 12).toUInt64 ∧ ScanKept w w' hs ∧
      ∃ k, s.2.2.2.1.toNat = k * (ps.toNat + 12) ∧ k * (ps.toNat + 12) ≤ size.toNat ∧
        lastValid ps.toNat f.visible (size.toNat / (ps.toNat + 12)) =
          lastValid ps.toNat f.visible k ∧
        s.2.2.2.2 = decide (k * (ps.toNat + 12) ≠ size.toNat))
    (fun s _ => s.2.2.2.1.toNat) ?_ ?_
  · rintro ⟨b', ps', pps', lpe, inv⟩ w1 ⟨hb, hps', hpps', hro, k, hk, hkle, hlv, hinv⟩
    simp only at hb hps' hpps' hk hlv hinv
    subst hb hps' hpps'
    by_cases h0 : lpe = 0
    · subst h0
      have hk0 : k = 0 := by
        rcases Nat.eq_zero_or_pos k with h | h
        · exact h
        · have := Nat.mul_le_mul_right (ps'.toNat + 12) h
          simp only [u64_zero_n] at hk
          omega
      subst hk0
      simp only [bne_self_eq_false, Bool.false_eq_true, ite_false, wp_pure, Post.loop_ok_inr]
      refine hok _ w1 hro ⟨?_, ?_, ?_⟩ footFrom_partNone
      · simp only [scanOut, hlv, lastValid, ite_true, hinv]; rfl
      · simp only [scanOut, hlv, lastValid, ite_true, PartIn]
      · exact hro.bufs
    · have hk1 : 1 ≤ k := by
        rcases Nat.eq_zero_or_pos k with h | h
        · subst h
          exact absurd (u64_ext (by rw [hk]; simp)) h0
        · exact h
      have hle : ps'.toNat + 12 ≤ lpe.toNat := by
        rw [hk]; exact Nat.le_mul_of_pos_left _ hk1
      have hne0 : (lpe != 0) = true := by simp [h0]
      simp only [hne0, ite_true, u64_sub_eq (x := lpe) (y := (ps'.toNat + 12).toUInt64)
        (by rw [hpps]; exact hle), hpps, pure_bind, blob_read_at_world, u64_toUsize]
      have hdef : core.default.Default.default (Self := commonware_runtime.ReadOptions) =
          pure ⟨⟨0⟩⟩ := rfl
      have hhandle : w1.disk.handle? b'.id ≠ none := by
        rw [hro.disk, hh]; exact fun h => nomatch h
      have hoff : (lpe.toNat - (ps'.toNat + 12)).toUInt64.toNat = (k - 1) * (ps'.toNat + 12) := by
        rw [toNat_toUInt64 (Nat.lt_of_le_of_lt (Nat.sub_le _ _) lpe.toNat_lt), hk,
          Nat.sub_mul, Nat.one_mul]
      rw [hdef, pure_bind, wp_bind, wp_await]
      have hh1 : w1.disk.handle? b'.id = some f := by rw [hro.disk]; exact hh
      have hkk : k - 1 + 1 = k := by omega
      refine wp_readAtFut hro.idle hro.fresh hhandle _ _ hro.bufs (fun _ => ?_)
        (fun _ e _ => ?_) (fun _ data hr y w2 hb2 hv2 hs2 hf2 _ hu2 => ?_)
      · rw [Post.bind_crash]
        exact hcrash _ (hro.noNew_cut hi _ _ _)
      · simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, wp_pure,
          core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
          Post.loop_ok_inr]
        exact herr _ _ (hro.after _ _ _)
      rw [hoff, hpps] at hr hs2 hf2 hu2
      obtain ⟨hdata, -⟩ := completion_read_ok hh1 hr
      have hsize : data.size = ps'.toNat + 12 := completion_read_size hh1 hr
      have hpage : data = pageAt ps'.toNat f.visible (k - 1) := by
        rw [hdata]
        unfold pageAt
        rw [hkk, Nat.sub_mul, Nat.one_mul, Nat.sub_add_cancel (Nat.le_mul_of_pos_left _ hk1)]
      simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind]
      -- The page as a buffer: coalesce, freeze, then its bytes.
      rw [wp_bind]
      have hn : ∀ v, Buf.view w2 (.muts y) = some v → v.size < 2 ^ 63 := fun _ hv => by
        rw [hv2] at hv; cases hv; exact completion_read_size_lt hr
      refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.coalesce hb2 hn)
        (Buf.coalesce_stays y w2 hb2)) (Buf.coalesce_fresh y w2 hb2)) ?_ (fun h => h.1.1.elim)
        (fun _ h => h.1.1.elim)
        (fun h => h.1.1.elim)
      rintro m w3 ⟨⟨⟨hb3, hv3, -, hu3⟩, hs3⟩, hf3⟩
      rw [Post.bind_ok, wp_bind]
      refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.wp_and (Buf.freeze hb3)
        (Buf.freeze_stays m w3 hb3)) (Buf.freeze_fresh m w3 hb3)) (Buf.freeze_lone hb3)) ?_
        (fun h => h.1.1.1.elim) (fun _ h => h.1.1.1.elim) (fun h => h.1.1.1.elim)
      rintro buf w4 ⟨⟨⟨⟨hb4, hv4, -, hu4⟩, hs4⟩, hf4⟩, hl4⟩
      have hs13 := stays_fresh_trans hs2 hf2 hs3
      have hf13 := footFrom_trans hf2 hf3 hs2.2.2.2.2.2.2.2.2.2.1
      have hs14 := stays_fresh_trans hs13 hf13 hs4
      have hf14 := footFrom_trans hf13 hf4 hs13.2.2.2.2.2.2.2.2.2.1
      have hu14 : Buf.Unmoved hs _ w4 := fun x hx => (hu4 x hx).trans ((hu3 x hx).trans (hu2 x hx))
      have hvb : Buf.view w4 (.buf buf) = some data := hv4.trans (hv3.trans hv2)
      rw [Post.bind_ok, wp_bind]
      -- The read of the page does not panic, so the drop of the page on its unwind edge never
      -- runs.
      refine wp_mono (M.wp_unwinding _ _ _ _ id (Buf.buf_as_ref hb4)) ?_ False.elim
        (fun _ => False.elim) False.elim
      rintro a0 w5 ⟨hw5, ha0⟩
      subst w5
      rw [hvb, Option.some.injEq] at ha0
      subst ha0
      rw [Post.bind_ok]
      simp only [Checksum.validate_page_eq data (by rw [hsize]; exact hps), M.unwinding_pure,
        pure_bind]
      cases hres : pageResult data with
      | none =>
        -- An invalid page is dropped.
        dsimp only
        rw [wp_bind (m := core.mem.drop_glue buf)]
        refine wp_mono (Buf.wp_and (Buf.drop_buf hb4) (Buf.drop_buf_stays buf w4 hb4))
          (fun _ w5 h => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
        obtain ⟨⟨hb5, -, hu5⟩, hs5⟩ := h
        simp only [Post.bind_ok, wp_pure, Post.loop_ok_inl, true_and]
        rw [hpage] at hres
        refine ⟨⟨hro.step (stays_fresh_trans hs14 hf14 hs5) hb5
          (fun x hx => (hu5 x hx).trans (hu14 x hx)), k - 1, hoff,
          Nat.le_trans (Nat.mul_le_mul_right _ (Nat.sub_le k 1)) hkle, ?_, ?_⟩,
          by rw [hoff, hk]; exact Nat.mul_lt_mul_of_pos_right (by omega) (by omega)⟩
        · rw [hlv, ← lastValid_none hres, hkk]
        · have : (k - 1) * (ps'.toNat + 12) < k * (ps'.toNat + 12) :=
            Nat.mul_lt_mul_of_pos_right (by omega) (by omega)
          simp only [ne_eq, true_eq_decide_iff]
          omega
      | some a =>
        have hlen := pageResult_len_le hres
        have hn : (a.len.toU64).toNat = a.len.toNat := u16_toU64_n a.len
        have hdiv : lpe.toNat / (ps'.toNat + 12) = k := by
          rw [hk]; exact Nat.mul_div_cancel _ (by omega)
        have hbne : (a.len.toU64 != ps') = decide (a.len.toNat ≠ ps'.toNat) := by
          rw [bne, u64_beq_eq, hn]; simp
        have hres' := hres
        rw [hpage] at hres'
        have hlvk : lastValid ps'.toNat f.visible k = k := by
          have := lastValid_some hres'
          rwa [hkk] at this
        have hk0 : ¬ k = 0 := by omega
        have hsc : scanOut ps'.toNat f.visible size.toNat =
            (partBytes ps'.toNat data, k.toUInt64, inv) := by
          simp only [scanOut, hlv, hlvk, hk0, ite_false, hinv, ← hpage]
        have hro4 : ScanKept w w4 hs := hro.step hs14 (Buf.forget hb4) hu14
        by_cases hfull : a.len.toNat = ps'.toNat
        · simp only [hbne, hfull, ne_eq, not_true_eq_false, decide_false, Bool.false_eq_true,
            ite_false, pure_bind, hne, Bool.not_false, massert, ite_true, wp_pure,
            Post.loop_ok_inr, u64_div_eq (x := lpe) (y := (ps'.toNat + 12).toUInt64)
              (by rw [hpps]; omega), hpps, hdiv, M.unwinding_pure]
          -- The full page is dropped.
          simp only [bind_assoc]
          rw [wp_bind (m := core.mem.drop_glue buf)]
          refine wp_mono (Buf.wp_and (Buf.drop_buf hb4) (Buf.drop_buf_stays buf w4 hb4))
            (fun _ w5 h => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
          obtain ⟨⟨hb5, -, hu5⟩, hs5⟩ := h
          simp only [Post.bind_ok, pure_bind, wp_pure, Post.loop_ok_inr]
          have hro5 : ScanKept w w5 hs := hro.step (stays_fresh_trans hs14 hf14 hs5) hb5
            (fun x hx => (hu5 x hx).trans (hu14 x hx))
          refine hok _ w5 hro5 ⟨?_, ?_, ?_⟩ footFrom_partNone
          · rw [hsc]
          · rw [hsc]; simp only [partBytes, hres, hfull, ite_true, PartIn]
          · exact hro5.bufs
        · simp only [hbne, hfull, ne_eq, not_false_eq_true, decide_true, ite_true, pure_bind]
          rw [wp_bind]
          refine wp_mono (M.wp_unwinding _ _ _ _ id (Buf.buf_as_ref hb4)) ?_ False.elim
            (fun _ => False.elim) False.elim
          rintro a1 w6 ⟨hw6, ha1⟩
          subst w6
          rw [hvb, Option.some.injEq] at ha1
          subst ha1
          rw [Post.bind_ok]
          simp only [Checksum.other_slot_is_inert_eq data a (by rw [hsize]; exact hps)
            (by rw [hsize]; omega), M.unwinding_pure, pure_bind, hn]
          rw [wp_bind]
          have hr0 := core.ops.range.RangeTo.start_bound_eq (T := Usize)
          have he0 := core.ops.range.RangeTo.end_bound_eq (T := Usize)
          -- The slice ends within the page, so it does not panic and the drop of the page on its
          -- unwind edge never runs.
          refine wp_mono (M.wp_unwinding _ _ _ _ (by
            intro h
            obtain ⟨a2, ha2, hsa⟩ := Buf.buf_view hb4
            rw [hvb] at ha2
            cases ha2
            have hp := h.1.1.1
            change ¬ (a.len.toU64).toNat ≤ _ at hp
            rw [hn] at hp
            omega)
            (Buf.wp_and (Buf.wp_and (Buf.wp_and (Buf.slice_to _ hb4)
            (Buf.slice_stays buf _ w4 (hr0 _) (he0 _) rfl hb4))
            (Buf.slice_fresh buf _ w4 (hr0 _) (he0 _) rfl hb4))
            (Buf.slice_foot buf _ w4 (hr0 _) (he0 _) rfl hb4))) ?_ (fun h => ?_)
            (fun _ h => absurd hl4 h.1.1.1.2.1) (fun h => h.1.1.1.elim)
          · rintro c w7 ⟨⟨⟨⟨-, hb7, hv7, -, hu7⟩, hs7⟩, hfc7⟩, hfb7⟩
            simp only [Post.bind_ok, pure_bind, hne, Bool.not_false, massert, ite_true,
              u64_div_eq (x := lpe) (y := (ps'.toNat + 12).toUInt64)
                (by rw [hpps]; omega), hpps, hdiv, M.unwinding_pure]
            -- The page is dropped: the slice keeps its bytes.
            have hb7' : Buf.Bufs w7 (.buf buf :: .buf c :: hs) :=
              Buf.perm hb7 (List.Perm.swap _ _ _)
            simp only [bind_assoc]
            rw [wp_bind (m := core.mem.drop_glue buf)]
            refine wp_mono (Buf.wp_and (Buf.drop_buf hb7') (Buf.drop_buf_stays buf w7 hb7'))
              (fun _ w8 h => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
            obtain ⟨⟨hb8, hsp8, hu8⟩, hs8⟩ := h
            simp only [Post.bind_ok, pure_bind, wp_pure, Post.loop_ok_inr]
            have hs47 := stays_fresh_trans hs14 hf14 hs7
            have hro8 : ScanKept w w8 hs := hro.step (stays_fresh_trans hs47
              (footFrom_trans hf14 hfb7 hs14.2.2.2.2.2.2.2.2.2.1) hs8) (Buf.forget hb8)
              fun x hx => (hu8 x (List.mem_cons_of_mem _ hx)).trans
                ((hu7 x (List.mem_cons_of_mem _ hx)).trans (hu14 x hx))
            -- The slice reaches the cells of the page and new ones, and the page reached new
            -- cells only. The drop of the page spares the slice.
            have hfc : Buf.FootFrom [] w w8 [.buf c] := by
              have h7 := footFrom_trans hf14 hfc7 hs14.2.2.2.2.2.2.2.2.2.1
              have hfe : Buf.foot w8 [.buf c] = Buf.foot w7 [.buf c] :=
                (hsp8.mono fun x hx => by simp at hx; simp [hx]).foot
                  (PagedTip.Laws.bufs_sub hb7 (List.singleton_sublist.mpr (by simp)))
              intro c' hc'
              rw [hfe] at hc'
              exact (h7 c' hc').imp id fun h => Nat.le_trans (hro.after _ _ _).keeps.1 h
            refine hok _ w8 hro8 ⟨?_, ?_, ?_⟩ hfc
            · rw [hsc]
            · rw [hsc]
              simp only [partBytes, hres, hfull, ite_false, PartIn, and_true]
              rw [hu8 _ (List.mem_cons_self ..), hv7, hvb, Option.map_some]
              change some (data.extract 0 (a.len.toU64).toNat) = _
              rw [hn]
            · exact hb8
          · obtain ⟨a2, ha2, hsa⟩ := Buf.buf_view hb4
            rw [hvb] at ha2
            cases ha2
            have hp := h.1.1.1
            change ¬ (a.len.toU64).toNat ≤ _ at hp
            rw [hn] at hp
            omega
  · have hdm := Nat.div_add_mod size.toNat (ps.toNat + 12)
    have hkm : size.toNat / (ps.toNat + 12) * (ps.toNat + 12) =
        size.toNat - size.toNat % (ps.toNat + 12) := by
      rw [Nat.mul_comm]; omega
    refine ⟨rfl, rfl, rfl, ScanKept.refl hi hf hb0, size.toNat / (ps.toNat + 12), ?_, ?_, rfl, ?_⟩
    · show (size.toNat - size.toNat % (ps.toNat + 12)).toUInt64.toNat = _
      rw [toNat_toUInt64 hsub, hkm]
    · rw [hkm]; exact Nat.sub_le _ _
    · show ((size.toNat % (ps.toNat + 12)).toUInt64 != 0) = _
      rw [bne, u64_beq_eq, hmod, hkm]
      by_cases hz : size.toNat % (ps.toNat + 12) = 0
      · simp [hz]
      · have := Nat.mod_le size.toNat (ps.toNat + 12)
        simp only [u64_zero_n, hz, decide_false, Bool.not_false, ne_eq, true_eq_decide_iff]
        omega

/--
Target 1, in one statement. On an idle fresh world `read_last_valid_page` does not panic and
does not run forever. A crash adds no crash state. A return leaves an idle fresh world on the
same disk with no cell of the start world changed and the handles `hs` valid with their
bytes, and an Ok result is `scanOut` of the visible bytes, its partial page a new buffer.
Premises: as for `wp_readLast`.
-/
theorem read_last_valid_page_spec {w : World} {b : Blob} {f : File} (hi : w.pending = [])
    (hf : w.Fresh) (hh : w.disk.handle? b.id = some f) (size ps : U64)
    (hps : ps.toNat + 12 < 2 ^ 64) {hs : List Buf.Handle} (hb : Buf.Bufs w hs) :
    wp (Writer_Append.read_last_valid_page.closure_0 b size ps)
      { ok := fun r w' => ScanKept w w' hs ∧
          ∀ x, r = .Ok x → ScanIn w' hs ps.toNat f.visible size.toNat x
        panic := False
        crash := fun w' => NoNewCrash w w'
        div := False } w :=
  wp_readLast hi hf hh size ps hps hb _ (fun _ h => h)
    (fun _ _ h => ⟨h, fun _ hx => nomatch hx⟩)
    (fun _ _ h hx _ => ⟨h, fun _ hy => by cases hy; exact hx⟩)

/-! ## Reading the result of the scan -/

/-- A partial result names the checksum of the page, its covered bytes and the inert test. -/
theorem partBytes_some {ps : Nat} {p : Bytes} {x : Bytes × ActiveChecksum × Bool}
    (h : partBytes ps p = some x) :
    pageResult p = some x.2.1 ∧ x.2.1.len.toNat ≠ ps ∧
      x.1 = p.extract 0 x.2.1.len.toNat ∧ x.2.2 = inertB p x.2.1 := by
  unfold partBytes at h
  cases hp : pageResult p with
  | none => simp [hp] at h
  | some a =>
    simp only [hp] at h
    by_cases hl : a.len.toNat = ps
    · simp [hl] at h
    · simp only [hl, ite_false, Option.some.injEq] at h
      subst h
      exact ⟨rfl, hl, rfl, rfl⟩

/-- No partial result for a valid page means the page is full. -/
theorem partBytes_none {ps : Nat} {p : Bytes} (hv : (pageResult p).isSome = true)
    (h : partBytes ps p = none) : FullPage ps p := by
  unfold partBytes at h
  cases hp : pageResult p with
  | none => simp [hp] at hv
  | some a =>
    simp only [hp] at h
    by_cases hl : a.len.toNat = ps
    · exact ⟨a, hp, hl⟩
    · simp [hl] at h

/-- The pages the scan keeps lie inside `size`. -/
theorem lastValid_mul_le (ps : Nat) (v : Bytes) (size : Nat) :
    lastValid ps v (size / (ps + 12)) * (ps + 12) ≤ size :=
  Nat.le_trans (Nat.mul_le_mul_right _ (lastValid_le ps v _)) (Nat.div_mul_le_self _ _)

end Commonware.Proofs.PagedOpen
