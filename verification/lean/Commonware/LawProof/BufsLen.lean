import Commonware.LawProof.Chunks
import Commonware.Core.Until

/-!
# `IoBufs::len` over the generated `bufs.rs`

`IoBufs::len` is `Buf::remaining` of `bufs.rs`: the chunk lengths added with
`usize::saturating_add`, in place for two or three chunks, and by `fold` over `VecDeque::iter`
mapped to `IoBuf::remaining` for more. Each way gives the sum of the chunk lengths capped at
`usize::MAX` (`remaining_sat`). A valid chunk list shows as many bytes as its chunk lengths
add up to (`view_bufs_chunks`), so below `2 ^ 64` the result is the size of the view.

```text
 Single x        x.len
 Pair [x, y]     saturating_add(x.len, y.len)
 Triple [x,y,z]  saturating_add(saturating_add(x.len, y.len), z.len)
 Chunked d       d.iter().map(remaining).fold(0, saturating_add)
                 = min (sum of the chunk lengths) usize::MAX        in every case
```
-/

namespace Commonware.LawProof

open Commonware commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs
open core.iter.traits.iterator

/-! ## Saturating sums -/

/-- The largest `usize`: the cap of a saturating sum. -/
abbrev satMax : Nat := 2 ^ 64 - 1

/-- One step of `usize::saturating_add`, as a function. -/
def satAdd (acc y : Usize) : Usize := ⟨(min (acc.val.toNat + y.val.toNat) satMax).toUInt64⟩

theorem satAdd_toNat (acc y : Usize) :
    (satAdd acc y).val.toNat = min (acc.val.toNat + y.val.toNat) satMax := by
  unfold satAdd
  simp only [Nat.toUInt64_eq, UInt64.toNat_ofNat', satMax]
  omega

theorem saturating_add_eq_sat (a b : Usize) :
    core.num.Usize.saturating_add a b = pure (satAdd a b) := rfl

/-- Saturating steps over a list add up to the sum capped at `usize::MAX`. -/
theorem foldl_satAdd (l : List Usize) (acc : Usize) :
    (l.foldl satAdd acc).val.toNat
      = min (acc.val.toNat + (l.map (·.val.toNat)).sum) satMax := by
  induction l generalizing acc with
  | nil =>
    have := acc.val.toNat_lt
    simp only [List.foldl_nil, List.map_nil, List.sum_nil, Nat.add_zero, satMax]
    omega
  | cons y t ih =>
    rw [List.foldl_cons, ih, satAdd_toNat]
    simp only [List.map_cons, List.sum_cons, satMax]
    omega

/-! ## `fold` over a deque iterator mapped by a closure without effect -/

/-- The iterator `d.iter().map(g)`. -/
abbrev MapIter (T C : Type) :=
  core.iter.adapters.map.Map (alloc.collections.vec_deque.iter.Iter T) (T → M C)

theorem map_next {T C : Type} (xs : List T) (g : T → M C) (q : T → C)
    (hg : ∀ x, g x = pure (q x)) :
    Iterator.next (⟨⟨xs⟩, g⟩ : MapIter T C) = pure ((xs.map q).head?, ⟨⟨xs.tail⟩, g⟩) := by
  cases xs with
  | nil => rfl
  | cons a t =>
    show (do
      let (x, iter) ← Iterator.next (⟨a :: t⟩ : alloc.collections.vec_deque.iter.Iter T)
      match x with
      | none => pure (none, { (⟨⟨a :: t⟩, g⟩ : MapIter T C) with iter })
      | some v => pure (some (← g (Commonware.Std.TypeEq.cast v)),
          { (⟨⟨a :: t⟩, g⟩ : MapIter T C) with iter })) = _
    simp [Iterator.next, hg, Commonware.Std.TypeEq.cast]

/-- One step of the fold on `d.iter().map(g)`, with `g` and the operation without effect. The
last step hands back the iterator it ends with, for the drop. -/
theorem foldStep_map {T C B : Type} (xs : List T) (g : T → M C) (q : T → C)
    (hg : ∀ x, g x = pure (q x)) (op : B → C → M B) (p : B → C → B)
    (hop : ∀ b c, op b c = pure (p b c)) (acc : B) :
    Commonware.Std.Iter.foldStep op (acc, (⟨⟨xs⟩, g⟩ : MapIter T C))
      = pure (match xs with
        | [] => .inr (acc, ⟨⟨[]⟩, g⟩)
        | a :: t => .inl (p acc (q a), ⟨⟨t⟩, g⟩)) := by
  unfold Commonware.Std.Iter.foldStep
  rw [map_next xs g q hg]
  cases xs with
  | nil => simp
  | cons a t => simp [hop]

/-- `fold` over `d.iter().map(g)` folds the mapped elements and changes nothing. The iterator
borrows the deque and its closure captures nothing that drops, so rustc gives it no drop glue,
and generated code drops it by `Destruct.none`. -/
theorem wp_fold_map {T C B : Type} (xs : List T) (g : T → M C) (q : T → C)
    (hg : ∀ x, g x = pure (q x)) (op : B → C → M B) (p : B → C → B)
    (hop : ∀ b c, op b c = pure (p b c)) (init : B) {Q : Post B} {w : World}
    (hq : Q.ok ((xs.map q).foldl p init) w) :
    wp (letI : core.marker.Destruct (MapIter T C) := core.marker.Destruct.none;
      Iterator.fold (Self := MapIter T C) ⟨⟨xs⟩, g⟩ init op) Q w := by
  simp only [Iterator.fold_eq, wp_bind]
  refine wp_rustLoop_variant
    (Inv := fun s w' => w' = w ∧ s.2.f = g ∧
      (s.2.iter.items.map q).foldl p s.1 = (xs.map q).foldl p init)
    (measure := fun s _ => s.2.iter.items.length) ?_ ⟨rfl, rfl, rfl⟩
  rintro ⟨acc, ⟨⟨items⟩, f⟩⟩ w' ⟨rfl, hf, hs⟩
  simp only at hf hs
  subst hf
  rw [foldStep_map items f q hg op p hop acc, wp_pure]
  cases items with
  | nil =>
    simp only [Post.loop_ok_inr, Post.bind_ok, core.mem.drop_glue, wp_bind]
    show wp (pure () : M Unit) _ w'
    simp only [List.map_nil, List.foldl_nil] at hs
    simp only [wp_pure, Post.bind_ok]
    rw [hs]
    exact hq
  | cons a t =>
    simp only [Post.loop_ok_inl]
    refine ⟨⟨trivial, trivial, ?_⟩, ?_⟩
    · simpa using hs
    · simp

/-- A loop whose body has no effect at the states it reaches performs no effect. -/
theorem within_rustLoop_pure {σ ρ : Type} {A : Eff → Prop} {body : σ → M (σ ⊕ ρ)}
    (P : σ → Prop) (step : σ → σ ⊕ ρ) (hb : ∀ s, P s → body s = pure (step s))
    (hP : ∀ s s', P s → step s = .inl s' → P s') {init : σ} (h0 : P init) :
    (rustLoop body init).Within A := by
  intro n
  have key : ∀ k s, P s → (rustLoop.go body n k s).Within A := by
    intro k
    induction k with
    | zero => intro s _; exact .div
    | succ k ih =>
      intro s hs
      show (((body s).tree n).bind _).Within A
      rw [hb s hs]
      show Prog.Within A ((Prog.ret (step s)).bind _)
      cases hst : step s with
      | inl s' => exact ih s' (hP s s' hs hst)
      | inr r => exact .ret r
  exact key n init h0

/-- `fold` over `d.iter().map(g)` performs no effect. -/
theorem fold_map_within {T C B : Type} {A : Eff → Prop} (xs : List T) (g : T → M C)
    (q : T → C) (hg : ∀ x, g x = pure (q x)) (op : B → C → M B) (p : B → C → B)
    (hop : ∀ b c, op b c = pure (p b c)) (init : B) :
    (letI : core.marker.Destruct (MapIter T C) := core.marker.Destruct.none;
      Iterator.fold (Self := MapIter T C) ⟨⟨xs⟩, g⟩ init op).Within A := by
  simp only [Iterator.fold_eq, core.mem.drop_glue]
  refine M.Within.bind ?_ (fun _ => M.Within.bind (M.within_pure ()) (fun _ => M.within_pure _))
  refine within_rustLoop_pure (fun s => s.2.f = g)
    (fun s => match s.2.iter.items with
      | [] => .inr (s.1, ⟨⟨[]⟩, g⟩)
      | a :: t => .inl (p s.1 (q a), ⟨⟨t⟩, g⟩)) ?_ ?_ rfl
  · rintro ⟨acc, ⟨⟨items⟩, f⟩⟩ hf
    simp only at hf
    subst hf
    rw [foldStep_map items f q hg op p hop acc]
  · rintro ⟨acc, ⟨⟨items⟩, f⟩⟩ s' - hst
    cases items with
    | nil => cases hst
    | cons a t =>
      simp only [Sum.inl.injEq] at hst
      subst hst
      rfl

/-! ## `IoBufs::len` -/

theorem len_eq_remaining (b : IoBufs) : IoBufs.len b = IoBufs.Buf.remaining b := by
  unfold IoBufs.len
  simp only
  rfl

theorem remaining_closure_eq (x : IoBuf) :
    IoBufs.Buf.remaining.closure_0 x = pure x.len := by
  unfold IoBufs.Buf.remaining.closure_0
  simp only
  rfl

theorem remaining_single (x : IoBuf) :
    IoBufs.Buf.remaining ⟨.Single x⟩ = pure x.len := by
  unfold IoBufs.Buf.remaining
  simp only [bind_pure, pure_bind]
  rfl

theorem remaining_pair (x y : IoBuf) :
    IoBufs.Buf.remaining ⟨.Pair ⟨[x, y]⟩⟩ = pure (satAdd x.len y.len) := by
  unfold IoBufs.Buf.remaining
  simp [core.slice.index_usize, saturating_add_eq_sat]
  rfl

theorem remaining_triple (x y z : IoBuf) :
    IoBufs.Buf.remaining ⟨.Triple ⟨[x, y, z]⟩⟩ = pure (satAdd (satAdd x.len y.len) z.len) := by
  unfold IoBufs.Buf.remaining
  simp [core.slice.index_usize, saturating_add_eq_sat]
  rfl

theorem remaining_chunked (d : alloc.collections.vec_deque.VecDeque IoBuf alloc.alloc.Global) :
    IoBufs.Buf.remaining ⟨.Chunked d⟩
      = (letI : core.marker.Destruct (MapIter IoBuf Usize) := core.marker.Destruct.none;
        Iterator.fold (Self := MapIter IoBuf Usize) ⟨⟨d.items⟩, IoBufs.Buf.remaining.closure_0⟩
          (0 : Usize) core.num.Usize.saturating_add) := by
  unfold IoBufs.Buf.remaining
  simp only [bind_pure, pure_bind, alloc.collections.vec_deque.VecDeque.iter_eq]
  rfl

/-- `Buf::remaining` of a chunk list of the shape `bufs.rs` keeps: the sum of the chunk
lengths capped at `usize::MAX`, and nothing changed. -/
theorem wp_remaining {b : IoBufs} (hc : (Handle.bufs b).Canon) {Q : Post Usize} {w : World}
    (hq : ∀ n : Usize, n.val.toNat = min ((chunkBufs b).map blen).sum satMax → Q.ok n w) :
    wp (IoBufs.Buf.remaining b) Q w := by
  obtain ⟨inner⟩ := b
  cases inner with
  | Single x =>
    rw [remaining_single, wp_pure]
    apply hq
    have := x.len.val.toNat_lt
    simp only [chunkBufs, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil, blen,
      satMax]
    omega
  | Pair a =>
    obtain ⟨h2, -⟩ := hc
    obtain ⟨l⟩ := a
    simp only [List.size_toArray] at h2
    match l, h2 with
    | [x, y], _ =>
      rw [remaining_pair, wp_pure]
      apply hq
      have := x.len.val.toNat_lt
      have := y.len.val.toNat_lt
      simp only [satAdd_toNat, chunkBufs, List.map_cons, List.map_nil, List.sum_cons,
        List.sum_nil, blen, satMax]
      omega
  | Triple a =>
    obtain ⟨h3, -⟩ := hc
    obtain ⟨l⟩ := a
    simp only [List.size_toArray] at h3
    match l, h3 with
    | [x, y, z], _ =>
      rw [remaining_triple, wp_pure]
      apply hq
      have := x.len.val.toNat_lt
      have := y.len.val.toNat_lt
      have := z.len.val.toNat_lt
      simp only [satAdd_toNat, chunkBufs, List.map_cons, List.map_nil, List.sum_cons,
        List.sum_nil, blen, satMax]
      omega
  | Chunked d =>
    rw [remaining_chunked]
    refine wp_fold_map d.items _ (fun x => x.len) remaining_closure_eq _ satAdd
      saturating_add_eq_sat _ (hq _ ?_)
    rw [foldl_satAdd]
    simp [chunkBufs, List.map_map, Function.comp_def]
    rfl

/-- `IoBufs::len` performs no effect: every chunk list, any shape. -/
theorem bufs_len_within (b : IoBufs) : (IoBufs.len b).Within BufEff := by
  rw [len_eq_remaining]
  obtain ⟨inner⟩ := b
  cases inner with
  | Single x => rw [remaining_single]; exact M.within_pure _
  | Pair a => unfold IoBufs.Buf.remaining; within_walk
  | Triple a => unfold IoBufs.Buf.remaining; within_walk
  | Chunked d =>
    rw [remaining_chunked]
    exact fold_map_within d.items _ (fun x => x.len) remaining_closure_eq _ satAdd
      saturating_add_eq_sat _

theorem bufs_len_noIssue (b : IoBufs) : (IoBufs.len b).NoIssue :=
  noIssue_of_within (bufs_len_within b)

/-- `IoBufs::len`: the number of readable bytes when it fits a `usize`, nothing changed.
Premise: `Bufs w (.bufs b :: hs)`. Outcomes: ok only, in the same world. No panic (the shape
`bufs.rs` keeps puts every index in bounds), no crash, no divergence. -/
theorem bufs_len {w : World} {b : IoBufs} {hs : List Handle} (_hb : Bufs w (.bufs b :: hs)) :
    wp (IoBufs.len b)
      { ok := fun n w' => w' = w
          ∧ ∃ a, view w (.bufs b) = some a ∧ (a.size < 2 ^ 64 → n = ⟨a.size.toUInt64⟩) } w := by
  obtain ⟨vs, hv, hlen⟩ := view_bufs_chunks _hb
  rw [len_eq_remaining]
  refine wp_remaining (bufs_iff.mp _hb).2 fun n hn => ⟨rfl, _, hv, fun hlt => ?_⟩
  simp only [List.size_toArray, hlen] at hlt ⊢
  obtain ⟨v⟩ := n
  simp only at hn
  congr 1
  apply UInt64.toNat_inj.mp
  rw [hn, Nat.toUInt64_eq, UInt64.toNat_ofNat']
  simp only [satMax]
  omega

/-! ## The length of the default chunk list -/

/-- `IoBuf::default` makes a handle of length zero (buf.rs: `len: 0`), and its effects are
cell operations and draws, so they lie in every footprint `A` that holds those. -/
theorem default_buf_len {A B : Eff → Prop} (hA : ∀ e, BufEff e → A e) :
    (core.default.Default.default (Self := IoBuf)).Until A B (fun x => x.len = 0) := by
  show IoBuf.Default.default.Until A B _
  unfold IoBuf.Default.default
  simp only [pure_bind]
  have h : (commonware_runtime.iobuf.owner.OwnerCell.empty).Within BufEff := by within_walk
  exact (h.mono hA).until.bind fun _ _ => M.until_pure _ rfl

/--
`bufs_default_len` of `Std/BufferLawsAlways.lean` over the generated `Default for IoBufs`:
every list it returns is one chunk of length zero, so `IoBufs::len` of it is the equation
`pure 0` (`remaining_single`). The effects on the way are cell operations and draws.
Premise: the footprint `A` holds every cell operation and draw. Outcomes: the fact speaks
about returns only. `bufs_default` says the call returns, with no panic, UB, crash or
divergence.
-/
theorem bufs_default_len {A B : Eff → Prop} (_hA : ∀ e, BufEff e → A e) :
    (core.default.Default.default (Self := IoBufs)).Until A B
      (fun d => IoBufs.len d = pure (0 : Usize)) := by
  show IoBufs.Default.default.Until A B _
  unfold IoBufs.Default.default
  refine (default_buf_len _hA).bind fun x hx => M.until_pure _ ?_
  rw [len_eq_remaining, remaining_single, hx]

end Commonware.LawProof
