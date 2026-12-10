import Commonware.Proofs.PagedTipLaws
import Commonware.Proofs.PagedWriterOpenScan
import Commonware.Proofs.Glue.CrashRunExample
import Commonware.LawProof.AppendAlways
import Commonware.Proofs.PagedWriterFootOpsRead

/-!
# The drops of the paged writer, in the worlds where its buffers are valid

A footprint of a drop (`PagedTip.Laws.within_drop`, `Buf.drop_bufs_within`) holds for every
buffer in every world. So it rests on the destructors of the owner types that a caller may hand
to `From<Bytes> for IoBuf` (`LawProof.OwnerDropsRun`). The drop of a buffer that is valid in
the world where it runs (`Buf.Bufs`) never reaches such a destructor: `Bufs` decodes only the
owner records that the runtime makes. The forms below take `Bufs` and no premise on the owners.
The drop of a whole writer uses the first of them (`PagedAlways.drop_writer_always_bufs` in
`PagedWriterAlways.lean`).

```text
 call                      premise                                 every visited world
 drop of the tip buffer    Bufs of its prefix and tail             Stays of their cells
 replace of the tip        the invariant of the tip                S blind to cells
 Buffer::from              Bufs of the caller's handles            S blind to cells
 Buffer::append            the invariant of the tip                S blind to cells
 Buffer::retire_tail       Bufs of the tail, prefix and next tail  S blind to cells
 Writer::try_append        the invariant of the tip, a fitting     S blind to cells
                           append
 drop of the partial page  Bufs of its buffer                      Stays of its cells
 the argument of write_at  its conversion and its drop keep SafeAt  SafeAt of the torn write
                           from the worlds with the cells of the
                           start (writeAt_always_bufs)
 IoBufs::from(vec)         Bufs of the caller's handles            S blind to cells
 write_at of a new Vec     the invariant of the blob               SafeAt of the torn write
```
-/

namespace Commonware.Proofs.PagedAlways

/-- `always_bind` with the facts of a `wp` rule and the safety of the world it returns in. -/
theorem always_bind_safe {α β : Type} {w : World} {m : M α} {f : α → M β} {V : World → Prop}
    {Q : Post α} (hm : m.Always V w) (hw : wp m Q w)
    (hf : ∀ a w1, V w1 → Q.ok a w1 → (f a).Always V w1) : (m >>= f).Always V w :=
  M.always_bind.mpr ⟨hm, fun a w1 hr => hf a w1 (hm.result_ok hr) (wp_ok_of_result hw hr)⟩

/-- `always_bind_safe` for a first call under the cleanups `cs` of its unwind edge, with a `wp`
fact whose post allows no panic: the cleanups never run. -/
theorem always_bind_safe_unw {α β : Type} {w : World} {cs : List (M Unit)} {m : M α}
    {f : α → M β} {V : World → Prop} {Q : Post α} (hm : m.Always V w) (hw : wp m Q w)
    (hQ : ¬ Q.panic) (hf : ∀ a w1, V w1 → Q.ok a w1 → (f a).Always V w1) :
    (M.unwinding cs m >>= f).Always V w :=
  always_bind_safe (LawProof.always_unwinding_of_wp hQ hw hm) (M.wp_unwinding cs m Q w hQ hw) hf

end Commonware.Proofs.PagedAlways

namespace Commonware.Proofs.PagedTip.Laws

open Commonware Commonware.Buf
open commonware_runtime.utils.buffer.paged

/-- A `wp` fact whose post rules out a panic rules out a panic of the run. -/
theorem result_ne_panic_of_wp {α : Type} {m : M α} {Q : Post α} {w : World} (h : wp m Q w)
    (hp : ¬ Q.panic) : m.result w ≠ .panic := by
  intro he
  unfold wp at h
  rw [he] at h
  exact hp h

/--
The destructor of a tip buffer whose prefix and tail are valid next to the handles `hs`: every
world it passes through differs from the start only in the cells of the prefix and the tail,
new cells and the oracle position. The form of `within_drop` for one world.
Premise: `hb`. Outcomes: the claim covers every visited world of every outcome. `wp_drop` says
the drop returns: no panic, crash or divergence.
-/
theorem drop_always {w : World} {b : tip.Buffer} {hs : List Handle}
    (hb : Bufs w (.bufs b.«prefix» :: .mut b.tail :: hs)) :
    (core.mem.drop_glue b).Always (Stays (foot w [.bufs b.«prefix», .mut b.tail]) w) w := by
  show (M.dropParts [core.mem.drop_glue b.«prefix», core.mem.drop_glue b.tail]).Always _ w
  have hfp : ∀ (x : Handle) (l : List Handle), x ∈ l → ∀ c ∈ foot w [x], c ∈ foot w l :=
    fun x l hx => foot_mono (by simpa using hx)
  have hpre := drop_bufs_always b.«prefix» hb
  have hw := drop_bufs hb
  refine M.always_dropParts_cons (hpre.mono fun _ h => h.mono (hfp _ _ (by simp)))
    (result_ne_panic_of_wp hw id) fun w₁ hr => ?_
  obtain ⟨hb₁, hk₁, -⟩ := wp_ok_of_result hw hr
  have hs₁ := hpre.result_ok hr
  have hsub : ∀ x ∈ [Handle.mut b.tail], x ∈ (Handle.mut b.tail :: hs) := by simp
  have hft : foot w₁ [.mut b.tail] = foot w [.mut b.tail] :=
    (hk₁.mono hsub).foot (bufs_sub hb (by simp))
  rw [M.dropParts_single]
  refine (drop_mut_always b.tail hb₁).erase.mono fun w₂ h₂ => ?_
  rw [hft] at h₂
  exact (hs₁.mono (hfp _ _ (by simp))).trans (h₂.mono (hfp _ _ (by simp)))

/--
`Buffer::replace` on a tip buffer that satisfies the invariant with the handles `hs`: every world it
passes through satisfies each predicate blind to cells that holds at the start. The new tail
and prefix are new handles, the old prefix and tail are valid where they drop. The form of
`PagedFootOps.within_replace` for one world.
Premises: the invariant, a slice of fewer than `2^64` bytes, `S` blind to cells and true at the
start. Outcomes: the claim covers every visited world of every outcome. `replace_spec` says
which: a panic exactly when the data is not less than one page.
-/
theorem replace_always {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (offset : U64) (data : Array U8) (hdata : data.size < 2 ^ 64) {S : World → Prop}
    (hS : CellBlind S) (hw : S w) :
    (tip.Buffer.replace b offset data).Always S w := by
  unfold tip.Buffer.replace
  simp only [core.slice.Slice.len, pure_bind, ult, un_raw_len data hdata, decide_eq_true_eq,
    List.map_nil, List.append_nil, M.unwinding_nil, M.unwinding_pure,
    PagedFootOps.put_slice_lent1]
  by_cases hlt : data.size < un b.page_size
  · simp only [hlt, ite_true]
    -- The new tail: one page of backing, or none for no bytes, then the bytes: no drop.
    have hA := allocate_page_spec b.page_size (core.slice.raw_len data) h.bufs
    have haA := always_of_within (PagedFootOps.within_allocate_page b.page_size
      (core.slice.raw_len data)) hS hw
    refine M.always_bind.mpr ⟨haA, fun t w₁ hr₁ => ?_⟩
    obtain ⟨hb₁, hl₁, hc₁, h63, -⟩ := wp_ok_of_result hA hr₁
    have hs₁ := haA.result_ok hr₁
    rw [un_raw_len data hdata] at hc₁ h63
    have hsz : data.size < 2 ^ 63 := by
      by_cases h0 : data.size = 0
      · omega
      · have := h63 h0; omega
    have hP := Buf.put_slice data hb₁ hsz
    have hnp : ¬ (cap t < len t + data.size) := by
      rw [hc₁, hl₁]
      by_cases h0 : data.size = 0
      · simp [h0]
      · simp only [h0, ite_false]; omega
    have haP := LawProof.always_unwinding (cs := [core.mem.drop_glue_if true t])
      (result_ne_panic_of_wp hP hnp) (always_of_within (put_within t data) hS hs₁)
    refine M.always_bind.mpr ⟨haP, fun x w₂ hr₂ => ?_⟩
    obtain ⟨hb₂, -⟩ := wp_ok_of_result (M.wp_unwinding _ _ _ _ hnp hP) hr₂
    have hs₂ := haP.result_ok hr₂
    -- The new prefix: a new empty chunk list.
    have hD := bufs_default hb₂
    have haD := LawProof.always_unwinding (cs := [core.mem.drop_glue_if true x.2])
      (result_ne_panic_of_wp hD id) (always_of_within bufs_default_within hS hs₂)
    refine M.always_bind.mpr ⟨haD, fun p w₃ hr₃ => ?_⟩
    obtain ⟨hb₃, -⟩ := wp_ok_of_result (M.wp_unwinding _ _ _ _ id hD) hr₃
    have hs₃ := haD.result_ok hr₃
    -- The old prefix is dropped, then the old tail: both valid in the worlds where they drop.
    have hst : ∀ {fp : List Nat} {v v' : World}, S v → Stays fp v v' → S v' :=
      fun hv hs' => staysStable_of_cellBlind hS _ _ hs' hv
    have hb₃' := bufs_rot hb₃
    have hDP := drop_bufs hb₃'
    have haDP := LawProof.always_unwinding (cs := [core.mem.drop_glue_if true x.2])
      (result_ne_panic_of_wp hDP id)
      ((drop_bufs_always b.«prefix» hb₃').mono fun _ h' => hst hs₃ h')
    refine M.always_bind.mpr ⟨haDP, fun _ w₄ hr₄ => ?_⟩
    obtain ⟨hb₄, -⟩ := wp_ok_of_result (M.wp_unwinding _ _ _ _ id hDP) hr₄
    have hs₄ := haDP.result_ok hr₄
    have hb₄' := bufs_rot hb₄
    have hDT := drop_mut hb₄'
    have haDT := LawProof.always_unwinding (cs := [core.mem.drop_glue_if false x.2])
      (result_ne_panic_of_wp hDT id) ((drop_mut_always b.tail hb₄').mono fun _ h' => hst hs₄ h')
    exact M.always_bind.mpr ⟨haDT, fun _ _ hr₅ => M.always_pure.mpr (haDT.result_ok hr₅)⟩
  · -- A replacement of a page or more panics at the assert.
    simp only [hlt, ite_false]
    exact M.always_panic.mpr hw

/--
`Buffer::from` in one world: every world it passes through satisfies each predicate blind to
cells that holds at the start. Its cleanups never run: the calls they guard do not panic. The
form of `PagedFootOps.within_buffer_from` for one world.
Premises: the handles `hs` are valid, a slice of fewer than `2^64` bytes, `S` blind to cells and
true at the start. Outcomes: the claim covers every visited world of every outcome. `from_spec`
says which: a panic exactly when the arguments miss its preconditions.
-/
theorem from_always {w : World} {hs : List Handle} (offset : U64) (data : Array U8)
    (capacity ps : Usize) (hb : Bufs w hs) (hdata : data.size < 2 ^ 64) {S : World → Prop}
    (hS : CellBlind S) (hw : S w) :
    (tip.Buffer.«from» offset data capacity ps).Always S w := by
  unfold tip.Buffer.«from»
  simp only [ugt, Commonware.Proofs.PagedTip.un_zero, decide_eq_true_eq,
    Commonware.Proofs.PagedTip.TipEnv.is_multiple_of, pure_bind, core.slice.Slice.len, ult,
    un_raw_len data hdata, M.unwinding_pure, PagedFootOps.put_slice_lent1]
  by_cases hps : 0 < un ps
  · have hne : un ps ≠ 0 := by omega
    by_cases hcap : un capacity % un ps = 0
    · by_cases hlt : data.size < un ps
      · simp only [hps, hne, hcap, hlt, ite_true, ite_false, decide_true]
        -- The tail: one page of backing, or none for no bytes, then the bytes.
        have hA := allocate_page_spec ps (core.slice.raw_len data) hb
        have haA := always_of_within (PagedFootOps.within_allocate_page ps
          (core.slice.raw_len data)) hS hw
        refine M.always_bind.mpr ⟨haA, fun t w₁ hr₁ => ?_⟩
        obtain ⟨hb₁, hl₁, hc₁, h63, -⟩ := wp_ok_of_result hA hr₁
        have hs₁ := haA.result_ok hr₁
        rw [un_raw_len data hdata] at hc₁ h63
        have hsz : data.size < 2 ^ 63 := by
          by_cases h0 : data.size = 0
          · omega
          · have := h63 h0; omega
        have hP := Buf.put_slice data hb₁ hsz
        have hnp : ¬ (cap t < len t + data.size) := by
          rw [hc₁, hl₁]
          by_cases h0 : data.size = 0
          · simp [h0]
          · simp only [h0, ite_false]; omega
        have haP := LawProof.always_unwinding (cs := [core.mem.drop_glue_if true t])
          (result_ne_panic_of_wp hP hnp) (always_of_within (put_within t data) hS hs₁)
        refine M.always_bind.mpr ⟨haP, fun x w₂ hr₂ => ?_⟩
        obtain ⟨hb₂, -⟩ := wp_ok_of_result (M.wp_unwinding _ _ _ _ hnp hP) hr₂
        have hs₂ := haP.result_ok hr₂
        -- The prefix: a new empty chunk list, then the buffer.
        have hD := bufs_default hb₂
        have haD := LawProof.always_unwinding (cs := [core.mem.drop_glue_if true x.2])
          (result_ne_panic_of_wp hD id) (always_of_within bufs_default_within hS hs₂)
        exact M.always_bind.mpr ⟨haD, fun _ _ hr₃ => M.always_pure.mpr (haD.result_ok hr₃)⟩
      · simp only [hps, hne, hcap, hlt, ite_true, ite_false, decide_true]
        exact M.always_panic.mpr hw
    · simp only [hps, hne, hcap, ite_true, ite_false, decide_false]
      exact M.always_panic.mpr hw
  · simp only [hps, ite_false]
    exact M.always_panic.mpr hw

/--
`Buffer::from` changes no cell that existed: a normal return leaves the cells of the start
as they were, and of the rest of the world only new cells and the oracle position may change.
Premises: the handles `hs` are valid, a slice of fewer than `2^64` bytes. Outcomes: a claim
about a normal return only. `from_spec` says when the call panics.
-/
theorem from_stays {w : World} {hs : List Handle} (offset : U64) (data : Array U8)
    (capacity ps : Usize) (hb : Bufs w hs) (hdata : data.size < 2 ^ 64) :
    wp (tip.Buffer.«from» offset data capacity ps) (staysPost (foot w []) w) w := by
  unfold tip.Buffer.«from»
  simp only [ugt, Commonware.Proofs.PagedTip.un_zero, decide_eq_true_eq,
    Commonware.Proofs.PagedTip.TipEnv.is_multiple_of, pure_bind, core.slice.Slice.len, ult,
    un_raw_len data hdata]
  by_cases hps : 0 < un ps
  · have hne : un ps ≠ 0 := by omega
    by_cases hcap : un capacity % un ps = 0
    · by_cases hlt : data.size < un ps
      · simp only [hps, hne, hcap, hlt, ite_true, ite_false, decide_true]
        refine seed_tail_wp data ps (core.slice.raw_len data) (un_raw_len data hdata) hlt hb ?_
          (fun _ => trivial)
        intro t w₁ hb₁ _ _ _ _ _ _ hs₁ _
        refine wp_seq (wp_and (bufs_default hb₁) (bufs_default_stays w₁)) ?_
          (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
        intro p w₂ ⟨_, hs₂⟩
        rw [M.unwinding_pure, pure_bind, wp_pure]
        exact hs₁.step (FootFrom.nil _ w w₁) hs₂
      · simp [hps, hne, hcap, hlt, staysPost]
    · simp [hps, hne, hcap, staysPost]
  · simp [hps, staysPost]

/--
`Buffer::retire_tail` with a tail of whole pages, under any cleanups `lent` of the caller: every
world it passes through satisfies each predicate blind to cells that holds at the start. The
freeze cannot panic, so the cleanups never run, and the prefix and the frozen tail are valid
where they join (`LawProof.append_always`). The form of `PagedFootOps.within_retire_tail` for
one world.
Premises: as `retire_tail_whole`, `S` blind to cells and true at the start. Outcomes: the claim
covers every visited world of every outcome. `retire_tail_whole` says the call returns.
-/
theorem retire_tail_always {w : World} {hs : List Handle} {b : tip.Buffer}
    {next : commonware_runtime.iobuf.buf.IoBufMut} {T : Array U8}
    {lent : List (tip.Buffer → M Unit)}
    (hb : Bufs w (.mut b.tail :: .bufs b.«prefix» :: .mut next :: hs))
    (ht : view w (.mut b.tail) = some T) (hps : 0 < un b.page_size) (hT : T.size < 2 ^ 64)
    (hm : T.size % un b.page_size = 0) {S : World → Prop} (hS : CellBlind S) (hw : S w) :
    (tip.Buffer.retire_tail b next lent).Always S w := by
  have hne : un b.page_size ≠ 0 := by omega
  have hst : ∀ {fp : List Nat} {v v' : World}, S v → Stays fp v v' → S v' :=
    fun hv hs' => staysStable_of_cellBlind hS _ _ hs' hv
  unfold tip.Buffer.retire_tail
  simp only [Commonware.Proofs.PagedTip.replace_eq', M.unwinding_pure, pure_bind]
  -- The freeze cannot panic, so the caller's cleanups around it never run.
  refine PagedAlways.always_bind_safe_unw ((freeze_always b.tail hb).mono fun _ h' => hst hw h')
    (Buf.freeze hb) id fun y w₁ hs₁ h₁ => ?_
  obtain ⟨hb₁, hv₁, -, -⟩ := h₁
  obtain ⟨a, ha, hsz⟩ := buf_view hb₁
  rw [hv₁, ht, Option.some.injEq] at ha
  subst ha
  simp only [buf_len'_eq, M.unwinding_pure, pure_bind, TipEnv.is_multiple_of, hne, ite_false]
  have hbl : un (⟨(blen y).toUInt64⟩ : Usize) = T.size := by
    show un (uz (blen y)) = _
    rw [← hsz]; exact un_uz _ hT
  rw [hbl]
  simp only [hm, decide_true, ite_true]
  -- The tail's bytes join the prefix, both valid there.
  refine M.always_bind.mpr ⟨(LawProof.append_always (bufs_swap hb₁)).mono fun _ h' => hst hs₁ h',
    fun _ w₂ hr₂ => M.always_pure.mpr ?_⟩
  exact ((LawProof.append_always (bufs_swap hb₁)).mono fun _ h' => hst hs₁ h').result_ok hr₂

/--
`Buffer::append` on a tip buffer that satisfies the invariant with the handles `hs`: every world
it passes through satisfies each predicate blind to cells that holds at the start. The writes
cannot panic, so the drops of the next tail on their unwind edges never run, and the old tail
retires into the prefix with both valid (`retire_tail_always`). The form of
`PagedFootOps.within_tip_append` for one world.
Premises: the invariant, `hend` (the new length fits a `usize`), `S` blind to cells and true at
the start. Outcomes: the claim covers every visited world of every outcome. `append_spec` says
which: a panic exactly when a grown tail would exceed `isize::MAX` bytes.
-/
theorem append_always {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (data : Array U8) (hend : un b.len + data.size < 2 ^ 64) {S : World → Prop}
    (hS : CellBlind S) (hw : S w) : (tip.Buffer.append b data).Always S w := by
  have hfit := h.tail_fit
  have hlim := h.tail_lim
  have hsp : spare b < 2 ^ 64 := by unfold spare; omega
  have hdata : data.size < 2 ^ 64 := by omega
  have hT := h.tail_view
  have hTs := h.tailView_size
  unfold tip.Buffer.append
  simp only [List.map_nil, List.append_nil, M.unwinding_nil, M.unwinding_pure,
    core.slice.Slice.len, pure_bind, TipEnv.checked_add, un_raw_len data hdata,
    core.option.Option.expect, hend, ite_true, tail_spare_eq h, ule, un_uz _ hsp,
    decide_eq_true_eq]
  by_cases hle : data.size ≤ spare b
  · -- The data fits the spare room of the tail: one write.
    simp only [hle, ite_true]
    have haP := always_of_within (put_within b.tail data) hS hw
    exact M.always_bind.mpr ⟨haP, fun x _ hr => by
      obtain ⟨_, _⟩ := x; exact M.always_pure.mpr (haP.result_ok hr)⟩
  · -- The data does not fit: grow.
    have hgt : spare b < data.size := by omega
    have hmul := h.filled_mod
    simp only [hle, ite_false]
    rw [allocate_growth_req b (core.slice.raw_len data) (uz (spare b)) h.ps_pos
      (by rw [un_uz _ hsp, un_raw_len data hdata]; exact hgt) (by rw [un_uz _ hsp]; omega)
      (by rw [un_uz _ hsp]; exact hmul)]
    simp only [un_uz _ hsp, un_raw_len data hdata]
    have hfst : (data.extract 0 (spare b)).size = spare b := by
      simp only [Array.size_extract]; omega
    have hrest : (data.extract (spare b) data.size).size = data.size - spare b := by
      simp only [Array.size_extract]; omega
    have hle_req := le_growRequest (un b.len) (spare b) data.size (un b.capacity)
      (un b.page_size)
    by_cases h64 : growRequest (un b.len) (spare b) data.size (un b.capacity) (un b.page_size)
        < 2 ^ 64
    · simp only [h64, ite_true]
      -- The next tail: new cells only.
      refine PagedAlways.always_bind_safe (always_of_within (with_capacity_within _) hS hw)
        (with_capacity _ h.bufs) fun nx w₁ hs₁ h₁ => ?_
      obtain ⟨hb₁, hl₁, hc₁, h63, -, hu₁⟩ := h₁
      have hval : (uz (growRequest (un b.len) (spare b) data.size (un b.capacity)
          (un b.page_size))).val.toNat = growRequest (un b.len) (spare b) data.size
          (un b.capacity) (un b.page_size) := un_uz _ h64
      rw [hval] at hc₁ h63
      simp only [TipEnv.split_at, un_uz _ hsp, Nat.le_of_lt hgt, ite_true, M.unwinding_pure,
        pure_bind]
      -- Fill the old tail with the first part. The write cannot panic, so the drop of the next
      -- tail around it never runs.
      have hsz₁ : (data.extract 0 (spare b)).size < 2 ^ 63 := by rw [hfst]; unfold spare; omega
      rw [Commonware.LawProof.put_slice_lent _ _ [_]]
      simp only [List.map_cons, List.map_nil]
      refine PagedAlways.always_bind_safe_unw (always_of_within (put_within _ _) hS hs₁)
        (Buf.put_slice (data.extract 0 (spare b)) (bufs_rot hb₁) hsz₁)
        (fun hp => absurd hp (by rw [hfst]; unfold spare; omega)) fun x w₂ hs₂ h₂ => ?_
      obtain ⟨⟨⟩, t₁⟩ := x
      obtain ⟨hb₂, hv₂, -, -, -, hu₂⟩ := h₂
      -- Write the rest into the next tail, under the same argument.
      have hsz₂ : (data.extract (spare b) data.size).size < 2 ^ 63 := by rw [hrest]; omega
      rw [Commonware.LawProof.put_slice_lent _ _ [_]]
      simp only [List.map_cons, List.map_nil]
      refine PagedAlways.always_bind_safe_unw (always_of_within (put_within _ _) hS hs₂)
        (Buf.put_slice (data.extract (spare b) data.size) (bufs_swap hb₂) hsz₂)
        (fun hp => absurd hp (by rw [hrest, hc₁, hl₁]; omega)) fun y w₃ hs₃ h₃ => ?_
      obtain ⟨⟨⟩, n₁⟩ := y
      obtain ⟨hb₃, -, -, -, -, hu₃⟩ := h₃
      -- Retire the full old tail into the prefix.
      have hT₃ : view w₃ (.mut t₁) = some (tailView w b ++ data.extract 0 (spare b)) := by
        rw [unmoved_head hu₃, hv₂, hu₁ _ (by simp), hT]; rfl
      have hTsz : (tailView w b ++ data.extract 0 (spare b)).size = cap b.tail := by
        rw [Array.size_append, hTs, hfst]; unfold spare; omega
      have haR := fun {lent : List (tip.Buffer → M Unit)} =>
        retire_tail_always (lent := lent) (b := { b with tail := t₁ }) (bufs_unrot hb₃) hT₃
          h.ps_pos (by rw [hTsz]; omega) (by rw [hTsz]; exact h.tail_whole) hS hs₃
      exact M.always_bind.mpr ⟨haR, fun z _ hr => by
        obtain ⟨_, _⟩ := z; exact M.always_pure.mpr (haR.result_ok hr)⟩
    · simp only [h64, ite_false, panic_bind]
      exact M.always_panic.mpr hw

/-- `Buffer::try_append` when the data fits: `append_always` behind the offset of the first new
byte. Premises: as `try_append_grow` without its bound on growth, `S` blind to cells and true
at the start. Outcomes: the claim covers every visited world of every outcome. -/
theorem try_append_always {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (data : Array U8) (hfit : un b.len + data.size ≤ un b.capacity)
    (hsize : b.offset.toNat + un b.len < 2 ^ 64) {S : World → Prop} (hS : CellBlind S)
    (hw : S w) : (tip.Buffer.try_append b data).Always S w := by
  have hc64 := un_lt b.capacity
  have hdata : data.size < 2 ^ 64 := by omega
  have hend : un b.len + data.size < 2 ^ 64 := by omega
  rw [Commonware.Proofs.PagedTip.try_append_eq b data hdata hfit]
  simp only [hsize, ite_true]
  have haA := append_always h data hend hS hw
  exact M.always_bind.mpr ⟨haA, fun x _ hr => by
    obtain ⟨_, _⟩ := x; exact M.always_pure.mpr (haA.result_ok hr)⟩

end Commonware.Proofs.PagedTip.Laws

namespace Commonware.Proofs.PagedAlways

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf)
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv

/--
The drop of the partial page that the scan of `open` returned, its buffer valid next to the
handles `hs`: every world it passes through differs from the start only in the cells of that
buffer, new cells and the oracle position. The form of `drop_part_noIssue` for one world.
Premise: `hb`. Outcomes: the claim covers every visited world of every outcome. `Buf.drop_buf`
says the drop returns: no panic, crash or divergence.
-/
theorem drop_part_always {w : World} {hs : List Buf.Handle}
    (part : Option (IoBuf × ActiveChecksum × Bool))
    (hb : Buf.Bufs w (PagedOpen.partHandles part ++ hs)) :
    (core.mem.drop_glue part).Always (Buf.Stays (Buf.foot w (PagedOpen.partHandles part)) w) w := by
  cases part with
  | none => exact M.always_pure.mpr (Buf.stays_refl _ _)
  | some x =>
    obtain ⟨buf, a, i⟩ := x
    have hb' : Buf.Bufs w (.buf buf :: hs) := hb
    show (M.dropParts [core.mem.drop_glue buf,
      M.dropParts [core.mem.drop_glue a, core.mem.drop_glue i]]).Always _ w
    have hd := Buf.drop_buf_always buf hb'
    refine M.always_dropParts_cons hd (PagedTip.Laws.result_ne_panic_of_wp (Buf.drop_buf hb') id)
      fun w₁ hr => ?_
    have hs₁ := hd.result_ok hr
    rw [M.dropParts_single]
    refine M.Always.erase ?_
    show (M.dropParts [(pure () : M Unit), (pure () : M Unit)]).Always _ w₁
    rw [M.dropParts_pure_cons, M.dropParts_single]
    exact (M.always_pure.mpr hs₁).erase

/-- `Writer::try_append` when the data fits: `try_append_always` on the tip, then the field
update. Premises: as `PagedTip.Laws.try_append_always` for the tip of `s`. Outcomes: the claim
covers every visited world of every outcome. -/
theorem writer_try_append_always {B Phase : Type} {w : World} {hs : List Buf.Handle}
    (s : Writer B Phase) (h : PagedTip.Laws.Inv w hs s.buffer) (data : Array U8)
    (hfit : PagedTip.un s.buffer.len + data.size ≤ PagedTip.un s.buffer.capacity)
    (hsize : s.buffer.offset.toNat + PagedTip.un s.buffer.len < 2 ^ 64) {S : World → Prop}
    (hS : Buf.CellBlind S) (hw : S w) : (Writer.try_append s data).Always S w := by
  unfold Writer.try_append
  have haT := PagedTip.Laws.try_append_always h data hfit hsize hS hw
  exact M.always_bind.mpr ⟨haT, fun x _ hr => by
    obtain ⟨_, _⟩ := x; exact M.always_pure.mpr (haT.result_ok hr)⟩

end Commonware.Proofs.PagedAlways

namespace Commonware.Proofs.PagedSync.Laws

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open Commonware.Buf (Handle Bufs view)
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.PagedTip.Laws (Rest)
open Commonware.Proofs.PagedInv (held_rest)
open Commonware.Proofs.PagedFoot (wp_cells within_waitPending_io tkOk_of_rel)

variable {w : World} {f : File} {nm : BlobName} {bytes : Bytes}

/--
`writeAt_always` with the conversion and the destructor of the argument taken in the worlds where
they run: from every world with the cells of the start, each keeps every crash invariant it
starts with. Every world `SyncState::write_at` passes through on the model blob, for every
fuel: a crash leaves the blob linked under its name with a crash content of before and any
subset of the new bytes landed.

Premises: `Held` and `SyncRel` (the invariant of the blob), a nonempty write inside the file
limit, `hinto` as in `writeAt_always`, and `hni`, `hdni`: in a world with the cells of the
start, the conversion and the destructor of the argument keep `SafeAt I` in every world they
pass through. Outcomes: the claim covers every visited world of every outcome (ok, panic, crash,
divergence), for every fuel.
-/
theorem writeAt_always_bufs {Impl1 : Type} [core.marker.Destruct Impl1]
    [core.convert.Into Impl1 IoBufs] {b : Blob} {s : SyncState} {hs : List Handle}
    (hh : Held b.id f nm w) (hrel : SyncRel b.id f w s) (bufs : Impl1)
    (hinto : ∀ w₁ : World, w₁.cells = w.cells →
      wp (core.convert.Into.into (T := IoBufs) bufs)
        { ok := fun io w₂ => Bufs w₂ (.bufs io :: hs) ∧ view w₂ (.bufs io) = some bytes
            ∧ Rest w₁ w₂ } w₁)
    (hni : ∀ w₁ : World, w₁.cells = w.cells → ∀ I : Disk → Prop, SafeAt I w₁ →
      (core.convert.Into.into (T := IoBufs) bufs).Always (SafeAt I) w₁)
    (hdni : ∀ w₁ : World, w₁.cells = w.cells → ∀ I : Disk → Prop, SafeAt I w₁ →
      (core.mem.drop_glue bufs).Always (SafeAt I) w₁)
    (hb : bytes.size ≠ 0) (offset : U64)
    (hr : offset.toNat + dataOffset + bytes.size ≤ fileMax)
    (o : commonware_runtime.WriteOptions) :
    (writeAt s b offset bufs o).Always
      (SafeAt (FileIn b.id nm (Torn f offset.toNat bytes))) w := by
  have hs : SafeAt (FileIn b.id nm (Torn f offset.toNat bytes)) w :=
    safeAt_of_rel hh hrel fun c hc => Torn.of_cuts hc _ _
  unfold writeAt
  rw [M.always_onDrops]
  refine M.UnwLe.always_bind (waitPending_unwLe_nil _ _) (waitPending_noPanic hh hrel) ?_
  simp only [List.map_nil, M.unwinding_nil]
  -- The await of a stored sync issues nothing and changes no cell.
  refine M.always_bind_of_wp ((noIssue_waitPending hrel).always hs)
    (wp_cells (within_waitPending_io (id := b.id) (tkOk_of_rel hrel))
      (Q := {
        ok := fun x w' =>
          (∃ e, x = (.Err e, s) ∧ SafeAt (FileIn b.id nm (Torn f offset.toNat bytes)) w' ∧
            w'.cells = w.cells) ∨
          (∃ f', x = (.Ok (), waited s) ∧ Held b.id f' nm w' ∧
            SyncRel b.id f' w' (waited s) ∧ Settled f f' ∧ w'.cells = w.cells)
        panic := True, crash := fun _ => True, div := True })
      (wp_waitPending hh hrel _ (fun _ _ _ => trivial)
        (fun e w' _ hh' hrel' hc =>
          .inl ⟨e, rfl, safeAt_of_rel hh' hrel' fun c hc => Torn.of_cuts hc _ _, hc⟩)
        (fun w' f' hh' hrel' hset hc => .inr ⟨f', rfl, hh', hrel', hset, hc⟩))) ?_
  rintro x w1 hx
  rcases hx with ⟨e, rfl, hs1, hc1⟩ | ⟨f1, rfl, hh1, hrel1, hset, hc1⟩
  · -- The wait failed: the argument is dropped and the error returned.
    have hd := hdni w1 hc1 _ hs1
    exact M.always_bind.mpr ⟨hd, fun _ w' hres => M.always_pure.mpr (hd.result_ok hres)⟩
  · -- The wait returned Ok: the conversion, then the write in an idle world.
    have hP : ∀ c, Torn f1 offset.toNat bytes c → Torn f offset.toNat bytes c :=
      fun c hc => hc.settled hset
    have hs1 : SafeAt (FileIn b.id nm (Torn f offset.toNat bytes)) w1 :=
      safeAt_of_rel hh1 hrel1 fun c hc => hP c (Torn.of_cuts hc _ _)
    refine M.always_bind_of_wp (hni w1 hc1 _ hs1) (hinto w1 hc1) ?_
    rintro io w2 ⟨hio, hv, hr2⟩
    have hh2 := held_rest hh1 hr2
    have hi2 : w2.pending = [] := by rw [hr2.2.1]; exact hrel1.idle_waited
    cases hsb : syncBit o with
    | false =>
      simp only [Bool.false_eq_true, ite_false]
      rw [M.always_bind_withDrops]
      refine always_blob_write_then hi2 hh2 hio hv hb offset hr o hP fun r w' h => ?_
      cases r <;> exact M.always_pure.mpr h
    | true =>
      simp only [ite_true]
      have hclean : (do
          let r ← M.withDrops [pure ()] (← commonware_runtime.Blob.write_at b offset io o)
          pure (r, SyncState.Clean) : M (RRes Unit × SyncState)).Always
            (SafeAt (FileIn b.id nm (Torn f offset.toNat bytes))) w2 :=
        M.always_bind_withDrops.mpr
          (always_blob_write_then hi2 hh2 hio hv hb offset hr o hP fun r w' h =>
            M.always_pure.mpr h)
      cases s with
      | Clean => exact hclean
      | Pending c => exact hclean
      | Dirty =>
        -- A SYNC write on a Dirty state: a plain write, then a blob sync, which leaves nothing.
        dsimp only [waited]
        rw [M.always_bind_withDrops]
        refine always_blob_write_then hi2 hh2 hio hv hb offset hr (withoutSync o) hP
          fun r w' h => ?_
        cases r with
        | Err e => exact M.always_pure.mpr h
        | Ok u =>
          rw [M.always_bind_withDrops]
          exact always_blob_sync_then h fun r2 => by cases r2 <;> exact M.noIssue_pure _

/--
`From<Vec<u8>> for IoBufs` in one world: every world it passes through satisfies each predicate
blind to cells that holds at the start. The chunk is made and frozen: no buffer of a caller is
dropped. The form of `Buf.bufs_from_vec_noIssue` for one world.
Premises: the handles `hs` are valid, and the vector holds fewer than `2^63` bytes, as every Rust
`Vec<u8>` does. Outcomes: the claim covers every visited world of every outcome.
-/
theorem bufs_from_vec_always {hs : List Handle} (v : alloc.vec.Vec U8 alloc.alloc.Global)
    (hb : Bufs w hs) (hv : v.size < 2 ^ 63) {S : World → Prop} (hS : Buf.CellBlind S)
    (hw : S w) : (core.convert.From.«from» (Self := IoBufs) v).Always S w := by
  rw [LawProof.from_vec_eq]
  have hM := LawProof.mut_from_vec hb hv
  have haM := Buf.always_of_within
    (commonware_runtime.iobuf.buf.IoBufMut.From_alloc_vec_Vec.«from».within_buf v) hS hw
  -- The new chunk, then its freeze: changes of its own cells only.
  have h1 : (commonware_runtime.iobuf.buf.IoBufMut.From_alloc_vec_Vec.«from» v >>= fun m =>
      commonware_runtime.iobuf.buf.IoBufMut.freeze m).Always S w :=
    M.always_bind.mpr ⟨haM, fun m w₁ hr₁ => Buf.always_of_stays
      (Buf.freeze_always m (wp_ok_of_result hM hr₁).1) (Buf.staysStable_of_cellBlind hS)
      (haM.result_ok hr₁)⟩
  refine M.always_bind.mpr ⟨h1, fun y w₂ hr₂ => ?_⟩
  unfold IoBufs.From_commonware_runtime_iobuf_buf_IoBuf.«from»
  exact M.always_pure.mpr (h1.result_ok hr₂)

/-- `writeAt_always_bufs` for a new `Vec<u8>` argument: its conversion keeps every predicate
blind to cells (`bufs_from_vec_always`) and the drop of a vector does nothing. The form of
`writeAt_vec_always` without a premise on the owners. Premises: `Held` and `SyncRel` (the
invariant of the blob), a nonempty write inside the file limit. -/
theorem writeAt_vec_always_bufs {b : Blob} {s : SyncState} (hh : Held b.id f nm w)
    (hrel : SyncRel b.id f w s) (v : alloc.vec.Vec U8 alloc.alloc.Global) (hb : v.size ≠ 0)
    (offset : U64) (hr : offset.toNat + dataOffset + v.size ≤ fileMax)
    (o : commonware_runtime.WriteOptions) :
    (writeAt s b offset v o).Always (SafeAt (FileIn b.id nm (Torn f offset.toNat v))) w :=
  writeAt_always_bufs (hs := []) hh hrel v
    (fun w₁ hc => wp_mono (vec_into_spec (ks := []) v (Buf.bufs_nil w)
      (by unfold fileMax at hr; omega) (fun _ h => nomatch h) w₁ hc)
      (fun _ _ h => ⟨h.1, h.2.1, h.2.2.2.2⟩) id (fun _ => id) id)
    (fun w₁ _ I hs₁ => bufs_from_vec_always v (Buf.bufs_nil w₁)
      (by unfold fileMax at hr; omega) (Buf.safeAt_cellBlind I) hs₁)
    (fun w₁ _ I hs₁ => by
      rw [show core.mem.drop_glue v = pure () from
        Commonware.Std.dropSlice_pure (fun _ => rfl) v.toList]
      exact M.always_pure.mpr hs₁)
    hb offset hr o

end Commonware.Proofs.PagedSync.Laws
