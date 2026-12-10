import Commonware.Proofs.PagedTipAppend
import Commonware.Core.DropList
import Commonware.Std.BufferLawsOps
import Commonware.Std.BufferLawsGuar
import Commonware.Std.BufferLawsAlways

/-!
# Paged tip buffer through the buffer laws: the invariant and the simple methods

The tip buffer of `Proofs/PagedTipInv.lean`, stated and proved from the laws of
`Std/BufferLaws.lean` and `Std/BufferLawsOps.lean` only. No buffer definition or buffer
operation is unfolded here.

```text
 blob offset   offset                                   offset + len
               |  prefix: frozen chunks, whole pages  |  tail: one allocation, whole pages  |
               |<------------- content w b: len readable bytes ------------->|<-- spare -->|
               view w (.bufs prefix)                   view w (.mut tail)
```

A buffer handle is a pointer into the memory of a world, so the bytes of the buffer are
read in a world: `content w b`. `Inv w hs b` holds the tip's two handles valid together with
the other handles `hs` the caller holds (`Bufs`), and the page facts of `tip.rs`.

Other tasks act between the steps of a task. `Inv.rely` says that what they may do while we
hold the handles (`Rely`) keeps the invariant and the content. A method that reads or writes
buffer memory has a `wp` fact, not an equation, because the generated operation reads or
writes cells. Each states the four outcomes. A crash or a divergence never happens: the
methods run no I/O and no loop.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedTip.Laws

open Commonware Commonware.Buf
open Commonware.Proofs.PagedTip (un uz un_lt un_uz uz_un un_inj un_raw_len usub uadd ult ugt ule
  ubeq toU64_eq SeedOk growRequest le_growRequest growRequest_mod growRequest_lt
  growRequest_le_budget compare_gt umax umin)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-! ## Sequencing `wp` facts -/

/-- Run `m` to a world where `P` holds, then `f`. -/
theorem wp_seq {α β : Type} {m : M α} {f : α → M β} {P : Post α} {Q : Post β} {w : World}
    (h : wp m P w) (hok : ∀ a w', P.ok a w' → wp (f a) Q w') (hp : P.panic → Q.panic)
    (hc : ∀ w', P.crash w' → Q.crash w') (hd : P.div → Q.div) : wp (m >>= f) Q w := by
  rw [wp_bind]; exact wp_mono h hok hp hc hd

/-- `wp_seq` for a first step that neither panics, crashes nor diverges. -/
theorem wp_seq' {α β : Type} {m : M α} {f : α → M β} {ok : α → World → Prop} {Q : Post β}
    {w : World} (h : wp m { ok := ok } w) (hok : ∀ a w', ok a w' → wp (f a) Q w') :
    wp (m >>= f) Q w :=
  wp_seq h hok False.elim (fun _ => False.elim) False.elim

/-! ## What a step leaves of the world outside buffer memory -/

/-- The world outside buffer memory is as before: disk, requests in flight and done, the
trace and the oracle. The oracle position did not go back. This is `Stays` without its clause
on cells. -/
def Rest (w w' : World) : Prop :=
  w'.disk = w.disk ∧ w'.pending = w.pending ∧ w'.done = w.done ∧ w'.next = w.next ∧
    w'.tape = w.tape ∧ w'.trace = w.trace ∧ w.pos ≤ w'.pos

theorem Rest.refl (w : World) : Rest w w :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, Nat.le_refl _⟩

theorem Rest.trans {w₁ w₂ w₃ : World} (h₁ : Rest w₁ w₂) (h₂ : Rest w₂ w₃) :
    Rest w₁ w₃ := by
  obtain ⟨a1, b1, c1, d1, e1, f1, g1⟩ := h₁
  obtain ⟨a2, b2, c2, d2, e2, f2, g2⟩ := h₂
  exact ⟨a2.trans a1, b2.trans b1, c2.trans c1, d2.trans d1, e2.trans e1, f2.trans f1,
    Nat.le_trans g1 g2⟩

/-- The guarantee of a buffer operation leaves the rest of the world. -/
theorem Stays.rest {fp : List Nat} {w w' : World} (h : Stays fp w w') : Rest w w' :=
  ⟨h.1, h.2.1, h.2.2.1, h.2.2.2.1, h.2.2.2.2.1, h.2.2.2.2.2.1, h.2.2.2.2.2.2.2.2.1⟩

/-! ## Handles in a different order -/

theorem bufs_swap {w : World} {a b : Handle} {hs : List Handle} (h : Bufs w (a :: b :: hs)) :
    Bufs w (b :: a :: hs) :=
  perm h (List.Perm.swap _ _ _)

theorem bufs_rot {w : World} {a b c : Handle} {hs : List Handle}
    (h : Bufs w (a :: b :: c :: hs)) : Bufs w (c :: a :: b :: hs) :=
  perm h (by
    refine List.Perm.trans (List.Perm.cons a (List.Perm.swap _ _ _)) ?_
    exact List.Perm.swap _ _ _)

theorem bufs_unrot {w : World} {a b c : Handle} {hs : List Handle}
    (h : Bufs w (c :: a :: b :: hs)) : Bufs w (a :: b :: c :: hs) :=
  perm h (by
    refine List.Perm.trans (List.Perm.swap _ _ _) ?_
    exact List.Perm.cons a (List.Perm.swap _ _ _))

/-- A handle in second place may be forgotten. -/
theorem forget₂ {w : World} {a b : Handle} {hs : List Handle} (h : Bufs w (a :: b :: hs)) :
    Bufs w (a :: hs) :=
  forget (bufs_swap h)

theorem some_getD {α : Type} {o : Option α} (h : o.isSome) (d : α) : o = some (o.getD d) := by
  cases o with
  | none => simp at h
  | some x => rfl

/-! ## Content and invariant -/

/-- The bytes of the frozen prefix chunks in `w`. -/
def prefixBytes (w : World) (b : tip.Buffer) : Array U8 := (view w (.bufs b.«prefix»)).getD #[]

/-- The readable bytes of the tail in `w`. -/
def tailView (w : World) (b : tip.Buffer) : Array U8 := (view w (.mut b.tail)).getD #[]

/-- The buffered logical bytes in `w`: the prefix chunks, then the readable bytes of the
tail. Byte `i` is the byte of the blob at logical offset `offset + i`. -/
def content (w : World) (b : tip.Buffer) : Array U8 := prefixBytes w b ++ tailView w b

/-- The invariant of `tip::Buffer` in `w`, with `hs` the other handles the caller holds. -/
structure Inv (w : World) (hs : List Handle) (b : tip.Buffer) : Prop where
  /-- The prefix, the tail and the other handles are valid together. -/
  bufs : Bufs w (.bufs b.«prefix» :: .mut b.tail :: hs)
  /-- The page size is not zero. -/
  ps_pos : 0 < un b.page_size
  /-- The flush threshold is a whole number of pages. -/
  cap_whole : un b.capacity % un b.page_size = 0
  /-- The flush threshold holds at least one page. Every buffer a writer makes holds at least
  two (`adjusted_capacity`). -/
  cap_page : un b.page_size ≤ un b.capacity
  /-- The prefix holds whole pages. -/
  prefix_whole : (prefixBytes w b).size % un b.page_size = 0
  /-- The tail allocation is a whole number of pages. -/
  tail_whole : cap b.tail % un b.page_size = 0
  /-- The tail allocation has at most `isize::MAX` bytes, as every allocation. -/
  tail_lim : cap b.tail < 2 ^ 63
  /-- `len` is the number of readable bytes in the prefix and the tail. -/
  len_eq : un b.len = (prefixBytes w b).size + len b.tail

theorem Inv.tail_bufs {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b) :
    Bufs w (.mut b.tail :: .bufs b.«prefix» :: hs) :=
  bufs_swap h.bufs

theorem Inv.prefix_view {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b) :
    view w (.bufs b.«prefix») = some (prefixBytes w b) :=
  some_getD (view_isSome h.bufs) _

theorem Inv.tail_view {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b) :
    view w (.mut b.tail) = some (tailView w b) :=
  some_getD (view_isSome h.tail_bufs) _

/-- The readable bytes of the tail fit its allocation. -/
theorem Inv.tail_fit {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b) :
    len b.tail ≤ cap b.tail :=
  (mut_view h.tail_bufs).1

theorem Inv.tailView_size {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b) :
    (tailView w b).size = len b.tail :=
  Buf.view_size h.tail_bufs h.tail_view

/-- `len` is the length of the content. -/
theorem Inv.content_size {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b) :
    (content w b).size = un b.len := by
  simp only [content, Array.size_append, h.tailView_size, h.len_eq]

/-- With less than one page buffered the prefix is empty and the tail is the content. -/
theorem Inv.prefix_empty {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (hlt : un b.len < un b.page_size) : prefixBytes w b = #[] := by
  have h1 := h.len_eq
  have h2 := h.prefix_whole
  have h3 : (prefixBytes w b).size < un b.page_size := by omega
  rw [Nat.mod_eq_of_lt h3] at h2
  exact Array.eq_empty_of_size_eq_zero h2

theorem Inv.content_tail {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (hlt : un b.len < un b.page_size) : content w b = tailView w b := by
  simp [content, h.prefix_empty hlt]

/-- The invariant and the content read only the views of the tip's handles. -/
theorem Inv.of_views {w w' : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (hb : Bufs w' (.bufs b.«prefix» :: .mut b.tail :: hs))
    (hp : view w' (.bufs b.«prefix») = view w (.bufs b.«prefix»))
    (ht : view w' (.mut b.tail) = view w (.mut b.tail)) :
    Inv w' hs b ∧ content w' b = content w b := by
  have hpb : prefixBytes w' b = prefixBytes w b := by simp only [prefixBytes, hp]
  have htv : tailView w' b = tailView w b := by simp only [tailView, ht]
  refine ⟨⟨hb, h.ps_pos, h.cap_whole, h.cap_page, ?_, h.tail_whole, h.tail_lim, ?_⟩, ?_⟩
  · rw [hpb]; exact h.prefix_whole
  · rw [hpb]; exact h.len_eq
  · simp only [content, hpb, htv]

/-- What other tasks may do while we hold the tip's handles and `hs` keeps the invariant,
the content and the bytes of `hs`. -/
theorem Inv.rely {w w' : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (hr : Rely (.bufs b.«prefix» :: .mut b.tail :: hs) w w') :
    Inv w' hs b ∧ content w' b = content w b ∧ Unmoved hs w w' := by
  obtain ⟨hb', hu⟩ := Buf.rely h.bufs hr
  obtain ⟨hi, hc⟩ := h.of_views hb' (hu _ (by simp)) (hu _ (by simp))
  exact ⟨hi, hc, fun x hx => hu x (by simp [hx])⟩

/-- An effect that keeps the cells of the tip's handles and of `hs` keeps the invariant, the
content and the bytes of `hs`. -/
theorem Inv.frame {w w' : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (hk : Keeps (foot w (.bufs b.«prefix» :: .mut b.tail :: hs)) w w') :
    Inv w' hs b ∧ content w' b = content w b ∧ Unmoved hs w w' := by
  obtain ⟨hb', hu⟩ := Buf.frame h.bufs hk
  obtain ⟨hi, hc⟩ := h.of_views hb' (hu _ (by simp)) (hu _ (by simp))
  exact ⟨hi, hc, fun x hx => hu x (by simp [hx])⟩

/-- Handles in front may be forgotten. -/
theorem forget_all {w : World} {own hs : List Handle} (hb : Bufs w (own ++ hs)) : Bufs w hs := by
  induction own with
  | nil => exact hb
  | cons h t ih => exact ih (Buf.forget hb)

/-- The other handles may be forgotten. -/
theorem Inv.forget {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b) :
    Inv w [] b := by
  have hp : ([Handle.bufs b.«prefix», Handle.mut b.tail] ++ hs).Perm
      (hs ++ [Handle.bufs b.«prefix», Handle.mut b.tail]) :=
    List.perm_append_comm
  exact { h with bufs := forget_all (perm h.bufs hp) }

/-- The invariant with other handles `hs` that are valid together with the tip's. -/
theorem Inv.with {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w [] b)
    (hb : Bufs w (.bufs b.«prefix» :: .mut b.tail :: hs)) : Inv w hs b :=
  { h with bufs := hb }

/-! ## Methods that read no buffer memory -/

/-- The spare room of the tail allocation. -/
def spare (b : tip.Buffer) : Nat := cap b.tail - len b.tail

/-- The bytes of backing the buffer holds in `w`: the prefix and the whole tail allocation. -/
def backing (w : World) (b : tip.Buffer) : Nat := (prefixBytes w b).size + cap b.tail

/-- `Buffer::tail_spare` returns the spare room of the tail. Hypothesis: the invariant. -/
theorem tail_spare_eq {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b) :
    tip.Buffer.tail_spare b = pure (uz (spare b)) := by
  have h1 := h.tail_fit
  have h2 := h.tail_lim
  simp only [tip.Buffer.tail_spare, capacity_eq, mut_len'_eq, pure_bind]
  have hs := usub (uz (cap b.tail)) (uz (len b.tail))
    (by rw [un_uz _ (by omega), un_uz _ (by omega)]; exact h1)
  rw [un_uz _ (by omega), un_uz _ (by omega)] at hs
  rw [hs, bind_pure]
  rfl

/-! ## Methods that read buffer memory -/

/--
`Buffer::parts` returns the prefix handle and the readable bytes of the tail, read in place.
Their concatenation is the content.

Premises: the invariant. Outcomes: ok with the world unchanged. No panic, crash or
divergence.
-/
theorem parts_spec {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b) :
    wp (tip.Buffer.parts b)
      { ok := fun r w' => w' = w ∧ r.1 = b.«prefix» ∧ r.2 = tailView w b
          ∧ prefixBytes w b ++ r.2 = content w b } w := by
  unfold tip.Buffer.parts
  refine wp_seq' (as_ref h.tail_bufs) ?_
  intro a w' ⟨hw, ha⟩
  subst hw
  rw [h.tail_view, Option.some.injEq] at ha
  subst ha
  rw [wp_pure]
  exact ⟨rfl, rfl, rfl, rfl⟩

/--
`Buffer::partial` returns all buffered bytes when less than one page is buffered.

Premises: the invariant. Outcomes: ok exactly when `len < page_size`, with the content and
the world unchanged. Panic exactly when `page_size <= len`. No crash or divergence.
-/
theorem partial_spec {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b) :
    wp (tip.Buffer.«partial» b)
      { ok := fun a w' => w' = w ∧ un b.len < un b.page_size ∧ a = content w b
        panic := un b.page_size ≤ un b.len } w := by
  unfold tip.Buffer.«partial»
  simp only [ult, decide_eq_true_eq]
  by_cases hlt : un b.len < un b.page_size
  · simp only [hlt, ite_true]
    refine wp_seq' (as_ref h.tail_bufs) ?_
    intro a w' ⟨hw, ha⟩
    subst hw
    rw [h.tail_view, Option.some.injEq] at ha
    subst ha
    rw [wp_pure]
    exact ⟨rfl, trivial, (h.content_tail hlt).symm⟩
  · simp only [hlt, ite_false, wp_panic]; omega

/--
`Buffer::allocate_page`: no allocation when no byte is needed, else one page of capacity.

Premises: the handles `hs` are valid. Outcomes: ok with an empty handle valid with `hs`, of
capacity 0 or one page, the bytes of `hs` and the rest of the world unchanged. No cell that
existed changed (`Stays`) and the new handle reaches new cells only (`FootFrom`). Panic
exactly when a page is needed and the page size exceeds `isize::MAX`. No crash or
divergence.
-/
theorem allocate_page_spec {w : World} {hs : List Handle} (ps needed : Usize)
    (hb : Bufs w hs) :
    wp (tip.Buffer.allocate_page ps needed)
      { ok := fun t w' => Bufs w' (.mut t :: hs) ∧ len t = 0
          ∧ cap t = (if un needed = 0 then 0 else un ps) ∧ (un needed ≠ 0 → un ps < 2 ^ 63)
          ∧ Unmoved hs w w' ∧ Rest w w' ∧ Stays (foot w []) w w'
          ∧ FootFrom (foot w []) w w' [.mut t]
        panic := un needed ≠ 0 ∧ ¬ un ps < 2 ^ 63 } w := by
  unfold tip.Buffer.allocate_page
  simp only [ubeq, decide_eq_true_eq, Commonware.Proofs.PagedTip.un_zero]
  by_cases h0 : un needed = 0
  · simp only [h0, ite_true]
    refine wp_seq (wp_and (wp_and (default_mut hb) (default_mut_stays w)) (default_mut_fresh w))
      ?_ (fun h => h.1.1.elim) (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
    intro t w' ⟨⟨⟨hb', hl, hc, _, hu⟩, hs'⟩, hf'⟩
    simp only [wp_pure]
    exact ⟨hb', hl, hc, by simp [h0], hu, Stays.rest hs', hs', hf'⟩
  · simp only [h0, ite_false]
    refine wp_seq (wp_and (wp_and (with_capacity ps hb) (with_capacity_stays ps w))
      (with_capacity_fresh ps w)) ?_
      (fun hp => ⟨h0, hp.1.1⟩) (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
    intro t w' ⟨⟨⟨hb', hl, hc, h63, _, hu⟩, hs'⟩, hf'⟩
    simp only [wp_pure]
    exact ⟨hb', hl, hc, fun _ => h63, hu, Stays.rest hs', hs', hf'⟩


/-! ## Frames over several steps -/

theorem unmoved_trans {hs : List Handle} {w₁ w₂ w₃ : World} (h₁ : Unmoved hs w₁ w₂)
    (h₂ : Unmoved hs w₂ w₃) : Unmoved hs w₁ w₃ :=
  fun x hx => (h₂ x hx).trans (h₁ x hx)

theorem unmoved_tail {h : Handle} {hs : List Handle} {w₁ w₂ : World}
    (hu : Unmoved (h :: hs) w₁ w₂) : Unmoved hs w₁ w₂ :=
  fun x hx => hu x (List.mem_cons_of_mem _ hx)

theorem unmoved_head {h : Handle} {hs : List Handle} {w₁ w₂ : World}
    (hu : Unmoved (h :: hs) w₁ w₂) : view w₂ h = view w₁ h :=
  hu h (List.mem_cons_self ..)

/-- The third and fourth handle may be forgotten. -/
theorem forget_two {w : World} {a b c d : Handle} {hs : List Handle}
    (h : Bufs w (a :: b :: c :: d :: hs)) : Bufs w (a :: b :: hs) :=
  forget (forget (perm h ((List.perm_append_comm (l₁ := [a, b]) (l₂ := [c, d])).append_right
    hs)))

/-- An empty valid `IoBufMut` shows no byte. -/
theorem view_empty {w : World} {t : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut t :: hs))
    (hl : len t = 0) : view w (.mut t) = some #[] := by
  have hv := some_getD (mut_view hb).2.2 #[]
  have hs := Buf.view_size hb hv
  rw [hl] at hs
  rw [hv, Array.eq_empty_of_size_eq_zero hs]

/-! ## `Buffer::from` and `Buffer::replace` -/

/-- A step that changes no cell that existed keeps the cells of valid handles. -/
theorem keeps_of_stays_nil {w w' : World} {hs : List Handle} (h : Stays (foot w []) w w')
    (hb : Bufs w hs) : Keeps (foot w hs) w w' :=
  ⟨(CellsOut.of_stays h).1, fun c hc => (CellsOut.of_stays h).2 c (foot_lt hb c hc)
    (by rw [foot_nil]; simp)⟩

/-! ## The cell frame of a run of buffer calls

A law of a method that runs several buffer calls states which cells of the start changed
(`Stays fp`, with `fp` the cells of the handles the method takes) and that the handles it
returns reach cells of `fp` or new cells (`FootFrom fp`). Each call adds one step:

```text
 Stays fp w w1, FootFrom fp w w1 xs     the run so far, xs among its handles
 a call on xs: Stays (foot w1 xs),      X_stays and X_fresh of the call
   makes ys from foot w1 xs or new
 Stays fp w w2, FootFrom fp w w2 ys     frame_step
 a handle the call did not take         footFrom_keeps, footFrom_spared
```
-/

/-- Valid handles: any sublist of them. -/
theorem bufs_sub {w : World} {hs hs' : List Handle} (hb : Bufs w hs) (h : hs'.Sublist hs) :
    Bufs w hs' := by
  obtain ⟨l, hp⟩ := h.exists_perm_append
  exact forget_all (perm hb (hp.trans List.perm_append_comm))

/-- The run so far, then a call on handles `xs` it made that makes `ys`. -/
theorem frame_step {fp : List Nat} {w w₁ w₂ : World} {xs ys : List Handle}
    (h₁ : Stays fp w w₁) (hx : FootFrom fp w w₁ xs) (h₂ : Stays (foot w₁ xs) w₁ w₂)
    (hy : FootFrom (foot w₁ xs) w₁ w₂ ys) : Stays fp w w₂ ∧ FootFrom fp w w₂ ys :=
  ⟨h₁.step hx h₂, hx.trans (CellsOut.of_stays h₁).1 hy⟩

/-- Handles among valid handles `ks` whose cells a call kept reach the cells they reached. -/
theorem footFrom_keeps {fp : List Nat} {w w₁ w₂ : World} {hs ks : List Handle}
    (h : FootFrom fp w w₁ hs) (hl : hs.Sublist ks) (hb : Bufs w₁ ks)
    (hk : Keeps (foot w₁ ks) w₁ w₂) : FootFrom fp w w₂ hs :=
  h.keeps (keeps_mono hk (foot_mono fun _ hx => hl.subset hx)) (bufs_sub hb hl)

/-- Handles among valid handles `ks` that a call spared reach the cells they reached. -/
theorem footFrom_spared {fp : List Nat} {w w₁ w₂ : World} {hs ks : List Handle}
    (h : FootFrom fp w w₁ hs) (hl : hs.Sublist ks) (hb : Bufs w₁ ks)
    (hk : Spared ks w₁ w₂) : FootFrom fp w w₂ hs := fun c hc => by
  rw [(hk.mono fun _ hx => hl.subset hx).foot (bufs_sub hb hl)] at hc
  exact h c hc

/-- Handles among `own` and among valid handles `ks` whose cells a call kept reach cells of
`own`. -/
theorem footFrom_own {w w' : World} {own hs ks : List Handle} (hsub : ∀ x ∈ hs, x ∈ own)
    (hl : hs.Sublist ks) (hb : Bufs w ks) (hk : Keeps (foot w ks) w w') :
    FootFrom (foot w own) w w' hs :=
  footFrom_keeps (FootFrom.sub hsub) hl hb hk

/--
The first two steps of `from` and `replace`: a tail of one page (none when there is no data)
with the data written into it, then the rest `k`. The write is lent any drops `lent`: it does
not panic, so they never run.
-/
theorem seed_tail_wp {β : Type} {w : World} {hs : List Handle} (data : Array U8)
    (ps needed : Usize) (hn : un needed = data.size) (hlt : data.size < un ps)
    (hb : Bufs w hs) {lent : List (IoBufMut → M Unit)} {k : Unit × IoBufMut → M β} {Q : Post β}
    (hk : ∀ t w', Bufs w' (.mut t :: hs) → view w' (.mut t) = some data →
      len t = data.size → cap t = (if data.size = 0 then 0 else un ps) →
      SeedOk data ps → Unmoved hs w w' → Rest w w' → Stays (foot w []) w w' →
      FootFrom (foot w []) w w' [.mut t] → wp (k ((), t)) Q w')
    (hp : ¬(data.size = 0 ∨ un ps < 2 ^ 63) → Q.panic) :
    wp (tip.Buffer.allocate_page ps needed >>= fun tail =>
      IoBufMut.BufMut.put_slice tail data lent >>= k) Q w := by
  refine wp_seq (allocate_page_spec ps needed hb) ?_ (fun h => hp (by rw [← hn]; omega))
    (fun _ => False.elim) False.elim
  intro t w₁ ⟨hb₁, hl₁, hc₁, h63, hu₁, hr₁, hs₁, hf₁⟩
  rw [hn] at hc₁ h63
  have hseed : SeedOk data ps := ⟨hlt, by by_cases h0 : data.size = 0 <;> simp_all⟩
  have hsz : data.size < 2 ^ 63 := by
    by_cases h0 : data.size = 0
    · omega
    · have := h63 h0; omega
  show wp (IoBufMut.BufMut.put_slice t data lent >>= k) Q w₁
  rw [Commonware.LawProof.put_slice_lent, wp_bind]
  refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
  refine wp_mono (wp_and (wp_and (put_slice data hb₁ hsz) (put_stays data hb₁ hsz))
    (put_fresh data hb₁ hsz)) ?_
    (fun h => absurd h.1.1 ?_)
    (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
  · intro r w₂ ⟨⟨⟨hb₂, hv₂, hl₂, hc₂, _, hu₂⟩, hs₂⟩, hf₂⟩
    show wp (k r) Q w₂
    rw [view_empty hb₁ hl₁] at hv₂
    simp only [Option.map_some, Array.empty_append] at hv₂
    exact hk r.2 w₂ hb₂ hv₂ (by rw [hl₂, hl₁]; omega) (by rw [hc₂, hc₁]) hseed
      (unmoved_trans hu₁ hu₂) (hr₁.trans (Stays.rest hs₂)) (hs₁.step hf₁ hs₂)
      (hf₁.trans (CellsOut.of_stays hs₁).1 hf₂)
  · rw [hc₁, hl₁]; split <;> omega

/-- A seeded buffer, no prefix and the data in the tail, satisfies the invariant. -/
theorem seeded_inv {w : World} {hs : List Handle} {p : IoBufs} {t : IoBufMut} (data : Array U8)
    (offset : U64) (capacity ps : Usize) (hb : Bufs w (.bufs p :: .mut t :: hs))
    (hp : view w (.bufs p) = some #[]) (ht : view w (.mut t) = some data)
    (hl : len t = data.size) (hc : cap t = (if data.size = 0 then 0 else un ps))
    (hps : 0 < un ps) (hcap : un capacity % un ps = 0) (hpc : un ps ≤ un capacity)
    (hdata : data.size < 2 ^ 64) (hps63 : data.size ≠ 0 → un ps < 2 ^ 63) :
    Inv w hs ⟨p, t, core.slice.raw_len data, offset, capacity, ps⟩ ∧
      content w ⟨p, t, core.slice.raw_len data, offset, capacity, ps⟩ = data := by
  have hp64 := un_lt ps
  have hpb : prefixBytes w ⟨p, t, core.slice.raw_len data, offset, capacity, ps⟩ = #[] := by
    simp only [prefixBytes, hp, Option.getD_some]
  have htv : tailView w ⟨p, t, core.slice.raw_len data, offset, capacity, ps⟩ = data := by
    simp only [tailView, ht, Option.getD_some]
  refine ⟨⟨hb, hps, hcap, hpc, ?_, ?_, ?_, ?_⟩, ?_⟩
  · rw [hpb]; simp
  · show cap t % un ps = 0
    rw [hc]; split <;> simp
  · show cap t < 2 ^ 63
    rw [hc]; split
    · omega
    · exact hps63 (by assumption)
  · rw [hpb]
    show un (core.slice.raw_len data) = _ + len t
    rw [un_raw_len data hdata, hl]; simp
  · simp only [content, hpb, htv, Array.empty_append]

/--
`Buffer::from` builds a buffer that holds exactly `data` at `offset`.

Premises: the handles `hs` the caller holds are valid. `hdata`: a slice has fewer than
`2^64` bytes. `hpc`: the capacity holds at least one page, as the writer's adjusted capacity
does (two pages at least). `Buffer::from` itself also accepts a smaller multiple of the page
size: `Inv` does not cover such a buffer.

Outcomes.
- ok: the buffer satisfies `Inv` with `hs`, holds exactly `data`, keeps the offset, capacity
  and page size it was given, and the bytes of `hs` are unchanged. Of the world outside buffer
  memory only the oracle position may advance (`Rest`). No cell that existed changed
  (`Stays`), and the prefix and the tail reach new cells only (`FootFrom`), so a cell of the
  caller keeps its slot across later writes to the buffer. The arguments meet the
  preconditions: the page size is not zero, the capacity is whole pages, `SeedOk`.
- panic: exactly when they do not: the page size is zero, the capacity is not a whole
  number of pages, the data is not less than one page, or a page of backing exceeds
  `isize::MAX` bytes.
- crash, div: none. The call runs no I/O and no loop.
-/
theorem from_spec {w : World} {hs : List Handle} (offset : U64) (data : Array U8)
    (capacity ps : Usize) (hb : Bufs w hs) (hdata : data.size < 2 ^ 64)
    (hpc : un ps ≤ un capacity) :
    wp (tip.Buffer.«from» offset data capacity ps)
      { ok := fun b w' => Inv w' hs b ∧ content w' b = data ∧ b.offset = offset
          ∧ b.capacity = capacity ∧ b.page_size = ps ∧ un b.len = data.size ∧ SeedOk data ps
          ∧ Unmoved hs w w' ∧ Rest w w' ∧ Stays (foot w []) w w'
          ∧ FootFrom (foot w []) w w' [.bufs b.«prefix», .mut b.tail]
        panic := ¬(0 < un ps ∧ un capacity % un ps = 0 ∧ SeedOk data ps) } w := by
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
          (fun h ⟨_, _, _, h'⟩ => h h')
        intro t w₁ hb₁ hv₁ hl₁ hc₁ hseed hu₁ hr₁ hs₁ hf₁
        refine wp_seq (wp_and (wp_and (bufs_default hb₁) (bufs_default_stays w₁))
          (bufs_default_fresh w₁)) ?_
          (fun h => h.1.1.elim) (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
        intro p w₂ ⟨⟨⟨hb₂, hv₂, _, hu₂⟩, hs₂⟩, hf₂⟩
        rw [M.unwinding_pure, pure_bind, wp_pure]
        have ht₂ : view w₂ (.mut t) = some data := by rw [unmoved_head hu₂, hv₁]
        obtain ⟨hi, hc⟩ := seeded_inv data offset capacity ps hb₂ hv₂ ht₂ hl₁ hc₁ hps hcap hpc hdata
          hseed.2.resolve_left
        -- The tail's cells were new after the seed and the default prefix changed no cell.
        have hpt : (Handle.mut t :: hs).Perm (hs ++ [.mut t]) :=
          (List.perm_append_singleton (Handle.mut t) hs).symm
        have hbt : Bufs w₁ [.mut t] := forget_all (perm hb₁ hpt)
        have hft : FootFrom (foot w []) w w₂ [.mut t] :=
          hf₁.keeps (keeps_of_stays_nil hs₂ hbt) hbt
        have hfp : FootFrom (foot w []) w w₂ [.bufs p] :=
          (FootFrom.nil _ w w₁).trans (CellsOut.of_stays hs₁).1 hf₂
        exact ⟨hi, hc, rfl, rfl, rfl, un_raw_len data hdata, hseed,
          unmoved_trans hu₁ (unmoved_tail hu₂), hr₁.trans (Stays.rest hs₂),
          hs₁.step (FootFrom.nil _ w w₁) hs₂, hfp.append hft⟩
      · simp [hps, hne, hcap, hlt, SeedOk]
    · simp [hps, hne, hcap]
  · simp [hps]


/--
`Buffer::replace` drops what is buffered and seeds the buffer with `data` at `offset`.

Premises: the invariant with the other handles `hs`. `hdata`: a slice has fewer than `2^64`
bytes.

Outcomes.
- ok: the new buffer satisfies `Inv` with `hs`, holds exactly `data` at `offset`, keeps the
  capacity and the page size, and the bytes of `hs` are unchanged. Of the world outside buffer
  memory only the oracle position may advance (`Rest`). The old prefix and tail are dropped.
  `SeedOk` holds. Of the cells that existed only those of the old prefix and tail may have
  changed (`Stays`), and the new prefix and tail reach new cells only (`FootFrom`).
- panic: exactly when `SeedOk` fails: the data is not less than one page, or a page of
  backing exceeds `isize::MAX` bytes.
- crash, div: none.
-/
theorem replace_spec {w : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (offset : U64) (data : Array U8) (hdata : data.size < 2 ^ 64) :
    wp (tip.Buffer.replace b offset data)
      { ok := fun r w' => Inv w' hs r.2 ∧ content w' r.2 = data ∧ r.2.offset = offset
          ∧ r.2.capacity = b.capacity ∧ r.2.page_size = b.page_size ∧ un r.2.len = data.size
          ∧ SeedOk data b.page_size ∧ Unmoved hs w w' ∧ Rest w w'
          ∧ Stays (foot w [.bufs b.«prefix», .mut b.tail]) w w'
          ∧ FootFrom (foot w []) w w' [.bufs r.2.«prefix», .mut r.2.tail]
        panic := ¬SeedOk data b.page_size } w := by
  unfold tip.Buffer.replace
  simp only [core.slice.Slice.len, pure_bind, ult, un_raw_len data hdata, decide_eq_true_eq,
    List.map_nil, List.append_nil, M.unwinding_nil, M.unwinding_pure]
  by_cases hlt : data.size < un b.page_size
  · simp only [hlt, ite_true]
    refine seed_tail_wp data b.page_size (core.slice.raw_len data) (un_raw_len data hdata) hlt
      h.bufs ?_ (fun h' ⟨_, h''⟩ => h' h'')
    intro t w₁ hb₁ hv₁ hl₁ hc₁ hseed hu₁ hr₁ hs₁ hf₁
    refine wp_seq (M.wp_unwinding _ _ _ _ (by simp) (wp_and (wp_and (bufs_default hb₁)
      (bufs_default_stays w₁)) (bufs_default_fresh w₁))) ?_
      (fun h => h.1.1.elim) (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
    intro p w₂ ⟨⟨⟨hb₂, hv₂, _, hu₂⟩, hs₂⟩, hf₂⟩
    have ht₂ : view w₂ (.mut t) = some data := by rw [unmoved_head hu₂, hv₁]
    -- The new tail and prefix reach new cells only, as in `from_spec`.
    have hbt : Bufs w₁ [.mut t] := bufs_sub hb₁ (by simp)
    have hft : FootFrom (foot w []) w w₂ [.mut t] :=
      hf₁.keeps (keeps_of_stays_nil hs₂ hbt) hbt
    have hfp : FootFrom (foot w []) w w₂ [.bufs p] :=
      (FootFrom.nil _ w w₁).trans (CellsOut.of_stays hs₁).1 hf₂
    have hs02 : Stays (foot w []) w w₂ := hs₁.step (FootFrom.nil _ w w₁) hs₂
    -- The old prefix is dropped, then the old tail.
    refine wp_seq (M.wp_unwinding _ _ _ _ (by simp) (wp_and (drop_bufs (bufs_rot hb₂))
        (drop_bufs_stays b.«prefix» w₂ (bufs_rot hb₂))))
      (fun _ w₃ h₃ => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
    obtain ⟨⟨hb₃, hk₃, hu₃⟩, hs₃⟩ := h₃
    refine wp_seq (M.wp_unwinding _ _ _ _ (by simp) (wp_and (drop_mut (bufs_rot hb₃))
        (drop_mut_stays b.tail w₃ (bufs_rot hb₃))))
      (fun _ w₄ h₄ => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
    obtain ⟨⟨hb₄, hk₄, hu₄⟩, hs₄⟩ := h₄
    rw [wp_pure]
    have hv₄ : view w₄ (.bufs p) = some #[] := by
      rw [hu₄ _ (by simp), hu₃ _ (by simp), hv₂]
    have ht₄ : view w₄ (.mut t) = some data := by
      rw [hu₄ _ (by simp), hu₃ _ (by simp), ht₂]
    obtain ⟨hi, hc⟩ := seeded_inv (hs := hs) data offset b.capacity b.page_size hb₄
      hv₄ ht₄ hl₁ hc₁ h.ps_pos h.cap_whole h.cap_page hdata hseed.2.resolve_left
    -- The old prefix and tail reach in `w₂` and `w₃` the cells they reached in `w`.
    have hk02 : Keeps (foot w [.bufs b.«prefix», .mut b.tail]) w w₂ :=
      keeps_of_stays_nil hs02 (bufs_sub h.bufs (by simp))
    have hfo₂ :
        foot w₂ [.bufs b.«prefix», .mut b.tail] = foot w [.bufs b.«prefix», .mut b.tail] :=
      foot_keeps (bufs_sub h.bufs (by simp)) hk02
    have hft₃ : foot w₃ [.mut b.tail] = foot w₂ [.mut b.tail] :=
      (hk₃.mono fun x hx => by simp at hx; simp [hx]).foot (bufs_sub hb₂ (by simp))
    have hsub : ∀ (l : List Handle),
        (∀ x ∈ l, x ∈ [Handle.bufs b.«prefix», .mut b.tail]) →
        ∀ c ∈ foot w₂ l, c ∈ foot w [.bufs b.«prefix», .mut b.tail] := fun l hl c hc => by
      rw [← hfo₂]; exact foot_mono hl c hc
    have hst : Stays (foot w [.bufs b.«prefix», .mut b.tail]) w w₄ :=
      ((hs02.mono fun c hc => by rw [foot_nil] at hc; cases hc).trans
        ((hs₃.mono (hsub _ (by simp))).trans
          (hs₄.mono (by rw [hft₃]; exact hsub _ (by simp)))))
    -- The new prefix and tail reach in `w₄` the cells they reached in `w₂`.
    have hn₃ : foot w₃ [.bufs p, .mut t] = foot w₂ [.bufs p, .mut t] :=
      (hk₃.mono fun x hx => by simp at hx; rcases hx with rfl | rfl <;> simp).foot
        (bufs_sub hb₂ (by simp))
    have hn₄ : foot w₄ [.bufs p, .mut t] = foot w₃ [.bufs p, .mut t] :=
      foot_keeps (bufs_sub hb₃ (by simp)) (keeps_mono hk₄ (foot_mono (by simp)))
    have hnew : foot w₄ [.bufs p, .mut t] = foot w₂ [.bufs p, .mut t] := hn₄.trans hn₃
    exact ⟨hi, hc, rfl, rfl, rfl, un_raw_len data hdata, hseed,
      unmoved_trans (unmoved_trans (unmoved_tail (unmoved_tail hu₁))
        (unmoved_tail (unmoved_tail (unmoved_tail hu₂))))
        (unmoved_trans (fun x hx => hu₃ x (by simp [hx])) (fun x hx => hu₄ x (by simp [hx]))),
      ((hr₁.trans (Stays.rest hs₂)).trans (Stays.rest hs₃)).trans (Stays.rest hs₄),
      hst, fun c hc => (hfp.append hft) c (by
        rw [List.singleton_append, ← hnew]; exact hc)⟩
  · simp [hlt, SeedOk]

/-! ## The destructor of the tip buffer -/

/-- The destructor of a tip buffer, the drop of its prefix and then of its tail, performs cell
operations and draws only. -/
theorem within_drop [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : tip.Buffer) : (core.mem.drop_glue b).Within BufEff := by
  show (M.dropParts [core.mem.drop_glue b.«prefix», core.mem.drop_glue b.tail]).Within _
  refine M.within_dropParts fun c hc => ?_
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl
  · exact drop_bufs_within _
  · exact drop_mut_within _

/--
The destructor of a tip buffer whose prefix and tail are valid next to the handles `hs`: the
drop of the prefix, then of the tail.

Premise: `hb`, the prefix, the tail and `hs` are valid together.
Outcomes: ok, with `hs` valid, spared and showing their bytes, and every cell outside the prefix
and the tail as it was, as is the rest of the world (`Stays`). `Spared`, not `Keeps`: a chunk
of the prefix may share its record with a handle of `hs`, whose count the drop moves. Panic,
crash, divergence: none.
-/
theorem wp_drop {w : World} {b : tip.Buffer} {hs : List Handle}
    (hb : Bufs w (.bufs b.«prefix» :: .mut b.tail :: hs)) :
    wp (core.mem.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' ∧
          Stays (foot w [.bufs b.«prefix», .mut b.tail]) w w' } w := by
  show wp (M.dropParts [core.mem.drop_glue b.«prefix», core.mem.drop_glue b.tail]) _ w
  refine M.wp_dropParts_cons (wp_mono (wp_and (drop_bufs hb) (drop_bufs_stays b.«prefix» w hb))
    (fun _ w₁ h₁ => ?_) (fun h => h.1) (fun _ h => h.1) (fun h => h.1))
  obtain ⟨⟨hb₁, hk₁, hu₁⟩, hs₁⟩ := h₁
  show wp (M.dropParts [core.mem.drop_glue b.tail]) _ w₁
  rw [M.dropParts_single, wp_erase]
  refine wp_mono (wp_and (drop_mut hb₁) (drop_mut_stays b.tail w₁ hb₁)) (fun _ w₂ h₂ => ?_)
    (fun h => h.1) (fun _ h => h.1) (fun h => h.1)
  obtain ⟨⟨hb₂, hk₂, hu₂⟩, hs₂⟩ := h₂
  have hsub : ∀ x ∈ [Handle.mut b.tail], x ∈ (Handle.mut b.tail :: hs) := by simp
  have hft : foot w₁ [.mut b.tail] = foot w [.mut b.tail] :=
    (hk₁.mono hsub).foot (bufs_sub hb (by simp))
  have hfp : ∀ (x : Handle) (l : List Handle), x ∈ l →
      ∀ c ∈ foot w [x], c ∈ foot w l := fun x l hx => foot_mono (by simpa using hx)
  refine ⟨hb₂, hk₁.tail.trans (spared_of_keeps hk₂),
    fun x hx => (hu₂ x hx).trans (hu₁ x (List.mem_cons_of_mem _ hx)), ?_⟩
  rw [hft] at hs₂
  exact (hs₁.mono (hfp _ _ (by simp))).trans (hs₂.mono (hfp _ _ (by simp)))

end Commonware.Proofs.PagedTip.Laws
