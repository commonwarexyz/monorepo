import Commonware.LawProof.Append
import Commonware.LawProof.PutBytes
import Commonware.LawProof.VocabRely

/-!
# `IoBufsMut::coalesce` over the generated `bufs.rs`

`coalesce` hands back the only chunk of a one-chunk list. Otherwise it asks `with_capacity`
for a buffer of `len()` bytes, copies every chunk into it through `for_each_chunk_mut`
(`as_ref` of the chunk, then `put_slice`), and drops the list, which drops each chunk.

```text
 Single x        x
 more chunks     len    with_capacity(len)    put_slice(as_ref(chunk)) per chunk    drop
                 sum    panics from 2 ^ 63
```

The law `coalesce` of `Std/BufferLawsOps.lean` promises a normal return only. That is false:
two valid chunks of `2 ^ 62` bytes each make `len()` reach `2 ^ 63`, and `with_capacity`
panics there (`coalesce_false`). It holds below `2 ^ 63` readable bytes (`coalesce_of`), and
a panic happens only from `2 ^ 63` (`coalesce_full`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs
open core.iter.traits.iterator

/-! ## A chunk list of `IoBufMut` through its chunks -/

/-- The chunks of an `IoBufsMut` as handles of one buffer. -/
def mutsH (b : IoBufsMut) : List Handle := (chunkMuts b).map .mut

private theorem entries_map_mut (i : Nat) : ∀ l : List IoBufMut,
    entries i (l.map .mut) = l.map fun x => (i, (Handle.mut x).h)
  | [] => rfl
  | x :: l => by rw [List.map_cons, entries_cons_mut, entries_map_mut i l, List.map_cons]

private theorem parts_map_mut : ∀ l : List IoBufMut,
    (l.map Handle.mut).flatMap Handle.parts = l.map fun x => (Handle.mut x).h
  | [] => rfl
  | x :: l => by
    rw [List.map_cons, List.flatMap_cons, parts_map_mut l, List.map_cons]
    rfl

/-- The parts of a chunk list are those of its chunks. -/
theorem parts_muts (b : IoBufsMut) : (Handle.muts b).parts = (mutsH b).flatMap Handle.parts := by
  rw [mutsH, parts_map_mut]
  rfl

theorem entries_muts (i : Nat) (b : IoBufsMut) (hs : List Handle) :
    entries i (.muts b :: hs) = entries i (mutsH b ++ hs) := by
  rw [entries_cons, entries_append, mutsH, entries_map_mut]
  simp only [Handle.parts, List.map_map]
  rfl

/-- The chunks of an `IoBufsMut` have the shape of handles of one buffer. -/
theorem canons_mutsH (b : IoBufsMut) : Canons (mutsH b) := fun x hx => by
  obtain ⟨y, -, rfl⟩ := List.mem_map.mp hx
  trivial

/-- A chunk list is valid with `hs` when its chunks are, and it has the shape. -/
theorem muts_iff {w : World} {b : IoBufsMut} {hs : List Handle} :
    Bufs w (.muts b :: hs) ↔ Bufs w (mutsH b ++ hs) ∧ (Handle.muts b).Canon := by
  constructor
  · rintro ⟨⟨i, g, hl, ho, rest, hp⟩, hc⟩
    exact ⟨⟨⟨i, g, hl, ho, rest, by rw [← entries_muts]; exact hp⟩,
      (canons_mutsH b).append hc.tail⟩, hc.head⟩
  · rintro ⟨⟨⟨i, g, hl, ho, rest, hp⟩, hc⟩, hb⟩
    exact ⟨⟨i, g, hl, ho, rest, by rw [entries_muts]; exact hp⟩,
      Canons.cons hb fun x hx => hc x (List.mem_append_right _ hx)⟩

theorem foot_muts (w : World) (b : IoBufsMut) (hs : List Handle) :
    foot w (.muts b :: hs) = foot w (mutsH b ++ hs) := by
  simp only [foot_eq, List.flatMap_cons, parts_muts, List.flatMap_append]

theorem foot_muts_one (w : World) (b : IoBufsMut) : foot w [.muts b] = foot w (mutsH b) := by
  rw [foot_muts, List.append_nil]

/-- Valid chunks show bytes, as many as their lengths add up to. -/
theorem mapM_mut_views {w : World} {hs : List Handle} : ∀ (l : List IoBufMut),
    Bufs w (l.map .mut ++ hs) →
      ∃ vs, (l.mapM fun x => viewBytes w (Handle.mut x).h) = some vs ∧
        vs.flatten.length = (l.map len).sum
  | [], _ => ⟨[], rfl, rfl⟩
  | x :: l, hb => by
    obtain ⟨a, hva⟩ := Option.isSome_iff_exists.mp (view_isSome hb)
    have hsa := view_size hb hva
    obtain ⟨vs, hvs, hlen⟩ := mapM_mut_views l (forget hb)
    have hv : viewBytes w (Handle.mut x).h = some a.toList := by
      rw [view_single w (h := .mut x) trivial] at hva
      obtain ⟨v, hv, rfl⟩ := Option.map_eq_some_iff.mp hva
      simpa using hv
    refine ⟨a.toList :: vs, by simp [List.mapM_cons, hv, hvs], ?_⟩
    simp only [List.flatten_cons, List.length_append, Array.length_toList, hlen, hsa,
      List.map_cons, List.sum_cons]

/-- A valid chunk list shows the bytes of its chunks laid end to end, as many as its chunk
lengths add up to. -/
theorem view_muts_chunks {w : World} {d : IoBufsMut} {hs : List Handle}
    (hb : Bufs w (.muts d :: hs)) :
    ∃ vs : List (List U8),
      ((chunkMuts d).mapM fun x => viewBytes w (Handle.mut x).h) = some vs ∧
      view w (.muts d) = some vs.flatten.toArray ∧
      vs.flatten.length = ((chunkMuts d).map len).sum := by
  obtain ⟨hb, -⟩ := muts_iff.mp hb
  obtain ⟨vs, hvs, hlen⟩ := mapM_mut_views (chunkMuts d) hb
  refine ⟨vs, hvs, ?_, hlen⟩
  show ((chunkMuts d).mapM fun x => viewBytes w (Handle.mut x).h).map _ = _
  rw [hvs]; rfl

/-- A handle among valid handles is valid on its own. -/
theorem bufs_of_mem {w : World} {hs : List Handle} {h : Handle} (hb : Bufs w hs) (hh : h ∈ hs) :
    Bufs w [h] := by
  obtain ⟨s, t, rfl⟩ := List.mem_iff_append.mp hh
  exact bufs_head (perm hb List.perm_middle)

/-- Valid handles stay valid without the ones in front. -/
theorem bufs_drop_left {w : World} {hs : List Handle} : ∀ {ks : List Handle},
    Bufs w (ks ++ hs) → Bufs w hs
  | [], hb => hb
  | _ :: ks, hb => bufs_drop_left (ks := ks) (forget hb)

/-! ## `IoBufsMut::len` -/

theorem muts_len_eq_remaining (b : IoBufsMut) :
    IoBufsMut.len b = IoBufsMut.Buf.remaining b := by
  unfold IoBufsMut.len
  simp only
  rfl

theorem muts_remaining_closure_eq (x : IoBufMut) :
    IoBufsMut.Buf.remaining.closure_0 x = pure x.len := by
  unfold IoBufsMut.Buf.remaining.closure_0
  simp only
  rfl

theorem muts_remaining_single (x : IoBufMut) :
    IoBufsMut.Buf.remaining ⟨.Single x⟩ = pure x.len := by
  unfold IoBufsMut.Buf.remaining
  simp only [bind_pure, pure_bind]
  rfl

theorem muts_remaining_pair (x y : IoBufMut) :
    IoBufsMut.Buf.remaining ⟨.Pair ⟨[x, y]⟩⟩ = pure (satAdd x.len y.len) := by
  unfold IoBufsMut.Buf.remaining
  simp [core.slice.index_usize, saturating_add_eq_sat]
  rfl

theorem muts_remaining_triple (x y z : IoBufMut) :
    IoBufsMut.Buf.remaining ⟨.Triple ⟨[x, y, z]⟩⟩ =
      pure (satAdd (satAdd x.len y.len) z.len) := by
  unfold IoBufsMut.Buf.remaining
  simp [core.slice.index_usize, saturating_add_eq_sat]
  rfl

theorem muts_remaining_chunked
    (d : alloc.collections.vec_deque.VecDeque IoBufMut alloc.alloc.Global) :
    IoBufsMut.Buf.remaining ⟨.Chunked d⟩
      = (letI : core.marker.Destruct (MapIter IoBufMut Usize) := core.marker.Destruct.none;
        Iterator.fold (Self := MapIter IoBufMut Usize)
          ⟨⟨d.items⟩, IoBufsMut.Buf.remaining.closure_0⟩ (0 : Usize)
          core.num.Usize.saturating_add) := by
  unfold IoBufsMut.Buf.remaining
  simp only [bind_pure, pure_bind, alloc.collections.vec_deque.VecDeque.iter_eq]
  rfl

/-- `Buf::remaining` of a chunk list of the shape `bufs.rs` keeps: the sum of the chunk
lengths capped at `usize::MAX`, and nothing changed. -/
theorem wp_muts_remaining {b : IoBufsMut} (hc : (Handle.muts b).Canon) {Q : Post Usize}
    {w : World}
    (hq : ∀ n : Usize, n.val.toNat = min ((chunkMuts b).map len).sum satMax → Q.ok n w) :
    wp (IoBufsMut.Buf.remaining b) Q w := by
  obtain ⟨inner⟩ := b
  cases inner with
  | Single x =>
    rw [muts_remaining_single, wp_pure]
    apply hq
    have := x.len.val.toNat_lt
    simp only [chunkMuts, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil, len,
      satMax]
    omega
  | Pair a =>
    obtain ⟨l⟩ := a
    have h2 : l.length = 2 := hc
    match l, h2 with
    | [x, y], _ =>
      rw [muts_remaining_pair, wp_pure]
      apply hq
      have := x.len.val.toNat_lt
      have := y.len.val.toNat_lt
      simp only [satAdd_toNat, chunkMuts, List.map_cons, List.map_nil, List.sum_cons,
        List.sum_nil, len, satMax]
      omega
  | Triple a =>
    obtain ⟨l⟩ := a
    have h3 : l.length = 3 := hc
    match l, h3 with
    | [x, y, z], _ =>
      rw [muts_remaining_triple, wp_pure]
      apply hq
      have := x.len.val.toNat_lt
      have := y.len.val.toNat_lt
      have := z.len.val.toNat_lt
      simp only [satAdd_toNat, chunkMuts, List.map_cons, List.map_nil, List.sum_cons,
        List.sum_nil, len, satMax]
      omega
  | Chunked d =>
    rw [muts_remaining_chunked]
    refine wp_fold_map d.items _ (fun x => x.len) muts_remaining_closure_eq _ satAdd
      saturating_add_eq_sat _ (hq _ ?_)
    rw [foldl_satAdd]
    simp [chunkMuts, List.map_map, Function.comp_def]
    rfl

/-! ## The drop of an `IoBufsMut` -/

/-- The generated drop of an `IoBufsMut` drops its one chunk, or its array or deque of chunks as
a slice. -/
theorem drop_glue_muts_parts (b : IoBufsMut) :
    Commonware.Std.DropsEach (core.marker.Destruct.drop_glue b) (chunkMuts b) := by
  obtain ⟨inner⟩ := b
  cases inner with
  | Single x => exact .inl ⟨x, rfl, rfl⟩
  | Pair a => exact .inr (.inr rfl)
  | Triple a => exact .inr (.inr rfl)
  | Chunked d => exact .inr (.inr rfl)

/-- Dropping the chunks `l` in order, valid with `hs`, leaves `hs` valid, kept and showing the
same bytes. -/
theorem dropAll_muts (l : List IoBufMut) : ∀ {w : World} {hs : List Handle},
    Bufs w (l.map .mut ++ hs) →
    wp (Commonware.Std.dropAll l)
      { ok := fun _ w' => Bufs w' hs ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  induction l with
  | nil =>
    intro w hs hb
    simp only [Commonware.Std.dropAll, wp_pure]
    exact ⟨hb, keeps_refl _ _, fun _ _ => rfl⟩
  | cons x l ih =>
    intro w hs hb
    simp only [Commonware.Std.dropAll]
    rw [wp_bind]
    refine wp_mono (drop_mut hb) ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
    rintro _ w1 ⟨hb1, hk1, hun1⟩
    simp only [Post.bind_ok]
    refine wp_mono (ih hb1) ?_ (fun h => h) (fun _ h => h) (fun h => h)
    rintro _ w2 ⟨hb2, hk2, hun2⟩
    have hk1' : Keeps (foot w hs) w w1 :=
      ⟨hk1.1, fun c hc => hk1.2 c (foot_mono (fun x hx => List.mem_append_right _ hx) c hc)⟩
    refine ⟨hb2, keeps_trans_foot hk1' hk2, fun h hh => ?_⟩
    exact (hun2 h hh).trans (hun1 h (List.mem_append_right _ hh))


/-! ## The loop of `coalesce` -/

/-- The callable `coalesce` hands to `for_each_chunk_mut`, with the buffer `out` it fills. -/
abbrev CoF :=
  Commonware.Std.FnSt IoBufMut (IoBufMut → IoBufMut → M (Unit × IoBufMut × IoBufMut))

/-- One step of the loop: the body of `closure_0` without the chunk it hands back. -/
def putChunk (out x : IoBufMut) : M (Unit × IoBufMut) := do
  let a ← core.convert.AsRef.as_ref (Self := IoBufMut) (T := Array U8) x
  bytes.buf.buf_mut.BufMut.put_slice (Self := IoBufMut) out a

theorem closure_eq (out x : IoBufMut) :
    IoBufsMut.coalesce.closure_0 out x = (do let (r, o) ← putChunk out x; pure (r, o, x)) := by
  unfold IoBufsMut.coalesce.closure_0 putChunk
  simp only [bind_assoc]

/-- The chunks `l` copied into `out` in order. -/
def putAll : IoBufMut → List IoBufMut → M IoBufMut
  | out, [] => pure out
  | out, x :: l => do
    let (_, o) ← putChunk out x
    putAll o l

/-- The callable of `coalesce` with `out`. -/
def coF (out : IoBufMut) : CoF :=
  Commonware.Std.FnSt.mkPlain1 (fun s_ => IoBufsMut.coalesce.closure_0 s_) out

/-- Without drops of its caller, the function of `coF` is the closure of `coalesce`. -/
theorem coF_callWith_nil (out : IoBufMut) :
    (coF out).callWith [] = fun s_ => IoBufsMut.coalesce.closure_0 s_ :=
  Commonware.Std.FnSt.mkPlain1_callWith_nil _ _

/-- The callable of `coalesce` owns nothing with a destructor: its drop runs nothing, at every
state. -/
theorem drop_coF (out : IoBufMut)
    (c : List (IoBufMut → M Unit) → IoBufMut → IoBufMut → M (Unit × IoBufMut × IoBufMut))
    (st : IoBufMut) :
    core.mem.drop_glue (Commonware.Std.FnSt.ofParts c st (coF out).drop) = pure () := rfl

theorem into_iter_deque (it : alloc.collections.vec_deque.iter_mut.IterMut IoBufMut) :
    core.iter.traits.collect.IntoIterator.into_iter it = pure it := rfl

/-- The postcondition of the copy, for the loop of `for_each_chunk_mut` that ends with `b`. -/
def loopPost (b : IoBufsMut) (Q : Post (Unit × IoBufsMut × CoF)) : Post IoBufMut :=
  Q.withOk fun o w' => Q.ok ((), b, coF o) w'

theorem wp_for_each_chunked (d : alloc.collections.vec_deque.VecDeque IoBufMut alloc.alloc.Global)
    (out : IoBufMut) {Q : Post (Unit × IoBufsMut × CoF)} {w : World}
    (h : wp (putAll out d.items) (loopPost ⟨.Chunked d⟩ Q) w) :
    wp (IoBufsMut.for_each_chunk_mut'lend ⟨.Chunked d⟩ (coF out)) Q w := by
  unfold IoBufsMut.for_each_chunk_mut'lend
  simp only [alloc.collections.vec_deque.VecDeque.iter_mut_eq,
    alloc.collections.vec_deque.iter_mut.IterMut.lends_eq, pure_bind, into_iter_deque]
  refine wp_rustLoop_variant
    (Inv := fun s w' => s.1 = ⟨.Chunked d⟩ ∧ s.2.1.callWith = (coF out).callWith ∧
      s.2.1.drop = (coF out).drop ∧
      s.2.2.items = d.items ∧ s.2.2.pos ≤ d.items.length ∧
      wp (putAll s.2.1.state (d.items.drop s.2.2.pos)) (loopPost ⟨.Chunked d⟩ Q) w')
    (measure := fun s _ => d.items.length - s.2.2.pos) ?_
    ⟨rfl, rfl, rfl, rfl, Nat.zero_le _, h⟩
  rintro ⟨self, ⟨call, st, dr⟩, ⟨items, pos⟩⟩ w'
    ⟨hself, hcall, hdr, hitems, hpos, hw⟩
  simp only at hself hcall hdr hitems hpos hw
  subst hself hitems hcall hdr
  simp only [alloc.collections.vec_deque.iter_mut.IterMut.next_eq, pure_bind,
    alloc.collections.vec_deque.iter_mut.IterMut.step]
  cases hx : d.items[pos]? with
  | none =>
    dsimp only
    simp only [drop_coF, pure_bind, wp_pure, Post.loop_ok_inr]
    have hd : d.items.drop pos = [] := List.drop_eq_nil_of_le (List.getElem?_eq_none_iff.mp hx)
    rw [hd, putAll, wp_pure] at hw
    exact hw
  | some x =>
    dsimp only
    obtain ⟨hlt, hxe⟩ := List.getElem?_eq_some_iff.mp hx
    rw [List.drop_eq_getElem_cons hlt, hxe, putAll, wp_bind] at hw
    simp only [Commonware.Std.FnSt.run'_eq, Commonware.Std.FnSt.call_ofParts,
      Commonware.Std.FnSt.mkPlain1_callWith_nil, Commonware.Std.FnSt.mkPlain1_drop, bind_assoc,
      pure_bind, coF, closure_eq, alloc.collections.vec_deque.iter_mut.IterMut.back_eq,
      alloc.collections.vec_deque.iter_mut.IterMut.put]
    rw [wp_bind]
    refine wp_mono hw ?_ id (fun _ => id) id
    rintro ⟨r, o⟩ w'' ho
    simp only [Post.bind_ok, wp_pure, Post.loop_ok_inl] at ho ⊢
    have hset : d.items.set pos x = d.items := by rw [← hxe]; exact List.set_getElem_self hlt
    rw [hset]
    refine ⟨⟨?_, ?_, ?_, ?_, hlt, ho⟩, by omega⟩ <;> first | rfl | trivial


theorem into_iter_slice (it : core.slice.iter.IterMut IoBufMut) :
    core.iter.traits.collect.IntoIterator.into_iter it = pure it := rfl

theorem wp_for_each_pair (a : Array IoBufMut) (out : IoBufMut)
    {Q : Post (Unit × IoBufsMut × CoF)} {w : World}
    (h : wp (putAll out a.toList) (loopPost ⟨.Pair a⟩ Q) w) :
    wp (IoBufsMut.for_each_chunk_mut'lend ⟨.Pair a⟩ (coF out)) Q w := by
  unfold IoBufsMut.for_each_chunk_mut'lend
  simp only [core.slice.Slice.iter_mut_eq, core.slice.iter.IterMut.lends_eq, pure_bind,
    into_iter_slice]
  refine wp_rustLoop_variant
    (Inv := fun s w' => s.1 = ⟨.Pair a⟩ ∧ s.2.1.callWith = (coF out).callWith ∧
      s.2.1.drop = (coF out).drop ∧
      s.2.2.items = a ∧ s.2.2.pos ≤ a.size ∧
      wp (putAll s.2.1.state (a.toList.drop s.2.2.pos)) (loopPost ⟨.Pair a⟩ Q) w')
    (measure := fun s _ => a.size - s.2.2.pos) ?_
    ⟨rfl, rfl, rfl, rfl, Nat.zero_le _, h⟩
  rintro ⟨self, ⟨call, st, dr⟩, ⟨items, pos⟩⟩ w'
    ⟨hself, hcall, hdr, hitems, hpos, hw⟩
  simp only at hself hcall hdr hitems hpos hw
  subst hself hcall hdr
  subst items
  simp only [core.slice.iter.IterMut.next_eq, pure_bind, core.slice.iter.IterMut.step]
  cases hx : a[pos]? with
  | none =>
    dsimp only
    simp only [drop_coF, pure_bind, wp_pure, Post.loop_ok_inr]
    have hd : a.toList.drop pos = [] :=
      List.drop_eq_nil_of_le (by simpa using Array.getElem?_eq_none_iff.mp hx)
    rw [hd, putAll, wp_pure] at hw
    exact hw
  | some x =>
    dsimp only
    obtain ⟨hlt, hxe⟩ := Array.getElem?_eq_some_iff.mp hx
    have hlt' : pos < a.toList.length := by simpa using hlt
    rw [List.drop_eq_getElem_cons hlt', Array.getElem_toList, hxe, putAll, wp_bind] at hw
    simp only [Commonware.Std.FnSt.run'_eq, Commonware.Std.FnSt.call_ofParts,
      Commonware.Std.FnSt.mkPlain1_callWith_nil, Commonware.Std.FnSt.mkPlain1_drop, bind_assoc,
      pure_bind, coF, closure_eq, core.slice.iter.IterMut.back_eq, core.slice.iter.IterMut.put]
    rw [wp_bind]
    refine wp_mono hw ?_ id (fun _ => id) id
    rintro ⟨r, o⟩ w'' ho
    simp only [Post.bind_ok, wp_pure, Post.loop_ok_inl] at ho ⊢
    have hset : a.set! pos x = a := by
      rw [← hxe]
      simp only [Array.set!_eq_setIfInBounds, Array.setIfInBounds, hlt, dite_true]
      exact Array.set_getElem_self hlt
    rw [hset]
    refine ⟨⟨?_, ?_, ?_, ?_, hlt, ho⟩, by omega⟩ <;> first | rfl | trivial

theorem wp_for_each_triple (a : Array IoBufMut) (out : IoBufMut)
    {Q : Post (Unit × IoBufsMut × CoF)} {w : World}
    (h : wp (putAll out a.toList) (loopPost ⟨.Triple a⟩ Q) w) :
    wp (IoBufsMut.for_each_chunk_mut'lend ⟨.Triple a⟩ (coF out)) Q w := by
  unfold IoBufsMut.for_each_chunk_mut'lend
  simp only [core.slice.Slice.iter_mut_eq, core.slice.iter.IterMut.lends_eq, pure_bind,
    into_iter_slice]
  refine wp_rustLoop_variant
    (Inv := fun s w' => s.1 = ⟨.Triple a⟩ ∧ s.2.1.callWith = (coF out).callWith ∧
      s.2.1.drop = (coF out).drop ∧
      s.2.2.items = a ∧ s.2.2.pos ≤ a.size ∧
      wp (putAll s.2.1.state (a.toList.drop s.2.2.pos)) (loopPost ⟨.Triple a⟩ Q) w')
    (measure := fun s _ => a.size - s.2.2.pos) ?_
    ⟨rfl, rfl, rfl, rfl, Nat.zero_le _, h⟩
  rintro ⟨self, ⟨call, st, dr⟩, ⟨items, pos⟩⟩ w'
    ⟨hself, hcall, hdr, hitems, hpos, hw⟩
  simp only at hself hcall hdr hitems hpos hw
  subst hself hcall hdr
  subst items
  simp only [core.slice.iter.IterMut.next_eq, pure_bind, core.slice.iter.IterMut.step]
  cases hx : a[pos]? with
  | none =>
    dsimp only
    simp only [drop_coF, pure_bind, wp_pure, Post.loop_ok_inr]
    have hd : a.toList.drop pos = [] :=
      List.drop_eq_nil_of_le (by simpa using Array.getElem?_eq_none_iff.mp hx)
    rw [hd, putAll, wp_pure] at hw
    exact hw
  | some x =>
    dsimp only
    obtain ⟨hlt, hxe⟩ := Array.getElem?_eq_some_iff.mp hx
    have hlt' : pos < a.toList.length := by simpa using hlt
    rw [List.drop_eq_getElem_cons hlt', Array.getElem_toList, hxe, putAll, wp_bind] at hw
    simp only [Commonware.Std.FnSt.run'_eq, Commonware.Std.FnSt.call_ofParts,
      Commonware.Std.FnSt.mkPlain1_callWith_nil, Commonware.Std.FnSt.mkPlain1_drop, bind_assoc,
      pure_bind, coF, closure_eq, core.slice.iter.IterMut.back_eq, core.slice.iter.IterMut.put]
    rw [wp_bind]
    refine wp_mono hw ?_ id (fun _ => id) id
    rintro ⟨r, o⟩ w'' ho
    simp only [Post.bind_ok, wp_pure, Post.loop_ok_inl] at ho ⊢
    have hset : a.set! pos x = a := by
      rw [← hxe]
      simp only [Array.set!_eq_setIfInBounds, Array.setIfInBounds, hlt, dite_true]
      exact Array.set_getElem_self hlt
    rw [hset]
    refine ⟨⟨?_, ?_, ?_, ?_, hlt, ho⟩, by omega⟩ <;> first | rfl | trivial

theorem wp_for_each_single (x : IoBufMut) (out : IoBufMut)
    {Q : Post (Unit × IoBufsMut × CoF)} {w : World}
    (h : wp (putAll out [x]) (loopPost ⟨.Single x⟩ Q) w) :
    wp (IoBufsMut.for_each_chunk_mut'lend ⟨.Single x⟩ (coF out)) Q w := by
  unfold IoBufsMut.for_each_chunk_mut'lend
  simp only [Commonware.Std.FnSt.run'_eq, Commonware.Std.FnSt.mkPlain1_call,
    Commonware.Std.FnSt.mkPlain1_drop, Commonware.Std.FnSt.mkPlain1_state, bind_assoc, pure_bind,
    coF, closure_eq, Commonware.Std.FnSt.drop_glue_eq]
  simp only [putAll] at h
  rw [wp_bind] at h
  rw [wp_bind]
  refine wp_mono h ?_ id (fun _ => id) id
  rintro ⟨r, o⟩ w'' ho
  simp only [Post.bind_ok, wp_pure] at ho ⊢
  exact ho

/-- `for_each_chunk_mut` with the callable of `coalesce` copies the chunks in order into
`out` and hands back the list as it was. -/
theorem wp_for_each (b : IoBufsMut) (out : IoBufMut) {Q : Post (Unit × IoBufsMut × CoF)}
    {w : World} (h : wp (putAll out (chunkMuts b)) (loopPost b Q) w) :
    wp (IoBufsMut.for_each_chunk_mut'lend b (coF out)) Q w := by
  obtain ⟨inner⟩ := b
  cases inner with
  | Single x => exact wp_for_each_single x out h
  | Pair a => exact wp_for_each_pair a out h
  | Triple a => exact wp_for_each_triple a out h
  | Chunked d => exact wp_for_each_chunked d out h


/-! ## The copy of the chunks -/

theorem viewBytes_of_view_mut {w w' : World} {x : IoBufMut}
    (h : view w' (.mut x) = view w (.mut x)) :
    viewBytes w' (Handle.mut x).h = viewBytes w (Handle.mut x).h := by
  rw [view_single w' (h := .mut x) trivial, view_single w (h := .mut x) trivial] at h
  cases h1 : viewBytes w' (Handle.mut x).h <;> cases h2 : viewBytes w (Handle.mut x).h <;>
    simp_all

/-- A valid `IoBufMut` shows fewer than `2 ^ 63` bytes. -/
theorem view_lt {w : World} {x : IoBufMut} {hs : List Handle} {a : Array U8}
    (hb : Bufs w (.mut x :: hs)) (hv : view w (.mut x) = some a) : a.size < 2 ^ 63 := by
  have h1 := view_size hb hv
  have h2 := (mut_view hb).1
  have h3 := mut_cap_le hb
  unfold isizeMax at h3
  omega

/-- The copy of the chunks `l` into `out`, each among the handles `ks` valid with `out`, when
`out` has room for their bytes: `out` shows its bytes and theirs after them, and `ks` keep their
cells and bytes. Outcomes: ok only. -/
theorem putAll_spec {ks : List Handle} : ∀ (l : List IoBufMut) (out : IoBufMut) (w : World)
    (vs : List (List U8)), Bufs w (.mut out :: ks) → (∀ x ∈ l, Handle.mut x ∈ ks) →
    (l.mapM fun x => viewBytes w (Handle.mut x).h) = some vs →
    len out + vs.flatten.length ≤ cap out →
    wp (putAll out l)
      { ok := fun o w' => Bufs w' (.mut o :: ks)
          ∧ view w' (.mut o) = (view w (.mut out)).map (· ++ vs.flatten.toArray)
          ∧ len o = len out + vs.flatten.length ∧ cap o = cap out
          ∧ Keeps (foot w ks) w w' ∧ Unmoved ks w w'
          ∧ FootFrom (foot w [.mut out]) w w' [.mut o] } w
  | [], out, w, vs, hb, _, hv, _ => by
    simp only [List.mapM_nil] at hv
    cases hv
    simp only [putAll, wp_pure]
    refine ⟨hb, ?_, ?_, ?_, keeps_refl _ _, fun _ _ => rfl, fun c hc => .inl hc⟩
    · cases view w (.mut out) <;> simp
    all_goals simp
  | x :: l, out, w, vs, hb, hmem, hv, hle => by
    obtain ⟨v, vs', hvx, hvl, rfl⟩ : ∃ v vs', viewBytes w (Handle.mut x).h = some v ∧
        (l.mapM fun x => viewBytes w (Handle.mut x).h) = some vs' ∧ vs = v :: vs' := by
      simp only [List.mapM_cons] at hv
      cases h1 : viewBytes w (Handle.mut x).h <;>
        cases h2 : (l.mapM fun x => viewBytes w (Handle.mut x).h) <;> simp_all
    have hbx : Bufs w [.mut x] :=
      bufs_of_mem hb (List.mem_cons_of_mem _ (hmem x (List.mem_cons_self ..)))
    have hva : view w (.mut x) = some v.toArray := by
      rw [view_single w (h := .mut x) trivial, hvx]; rfl
    have hlt := view_lt hbx hva
    simp only [putAll, putChunk, bind_assoc]
    rw [wp_bind]
    refine wp_mono (as_ref hbx) ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
    rintro a w0 ⟨hw0, ha⟩
    rw [hw0]
    rw [hva] at ha
    cases ha
    simp only [Post.bind_ok]
    rw [wp_bind]
    refine wp_mono (wp_and' (put_slice _ hb hlt) (put_fresh _ hb hlt)) ?_ ?_
      (fun _ h => h.1.elim) (fun h => h.1.elim)
    · rintro ⟨r, o⟩ w1 ⟨⟨hb1, hv1, hl1, hc1, hk1, hu1⟩, hf1⟩
      dsimp only at hb1 hv1 hl1 hc1 hf1
      simp only [Post.bind_ok]
      have hvl1 : (l.mapM fun x => viewBytes w1 (Handle.mut x).h) = some vs' := by
        rw [← hvl]
        apply mapM_congr
        intro y hy
        exact viewBytes_of_view_mut (hu1 _ (hmem y (List.mem_cons_of_mem _ hy)))
      have hle1 : len o + vs'.flatten.length ≤ cap o := by
        simp only [List.flatten_cons, List.length_append, List.size_toArray] at hle hl1
        omega
      refine wp_mono (putAll_spec l o w1 vs' hb1 (fun y hy => hmem y (List.mem_cons_of_mem _ hy))
        hvl1 hle1) ?_ (fun h => h) (fun _ h => h) (fun h => h)
      rintro o' w2 ⟨hb2, hv2, hl2, hc2, hk2, hu2, hf2⟩
      refine ⟨hb2, ?_, ?_, hc2.trans hc1, keeps_trans_foot hk1 hk2,
        fun h hh => (hu2 h hh).trans (hu1 h hh), hf1.trans hk1.1 hf2⟩
      · rw [hv2, hv1]
        cases view w (.mut out) <;> simp [Array.append_assoc]
      · simp only [List.flatten_cons, List.length_append, List.size_toArray] at hl1 ⊢
        omega
    · intro hp
      simp only [List.flatten_cons, List.length_append, List.size_toArray] at hle hp
      omega

/-- The path of `coalesce` for more than one chunk, as generated. -/
def copyPath (b : IoBufsMut) : M IoBufMut := do
  let t8 ← IoBufsMut.len b
  let out ← IoBufMut.with_capacity t8
  let (_, t14, t15) ← IoBufsMut.for_each_chunk_mut'lend b (coF out)
  core.mem.drop_glue t14
  pure t15.state

theorem coalesce_pair (a : Array IoBufMut) :
    IoBufsMut.coalesce ⟨.Pair a⟩ = copyPath ⟨.Pair a⟩ := by
  unfold IoBufsMut.coalesce copyPath
  simp only [Commonware.Std.FnSt.lends_eq, pure_bind]
  rfl

theorem coalesce_single (x : IoBufMut) : IoBufsMut.coalesce ⟨.Single x⟩ = pure x := by
  unfold IoBufsMut.coalesce
  simp only [pure_bind, ite_true]


theorem coalesce_triple (a : Array IoBufMut) :
    IoBufsMut.coalesce ⟨.Triple a⟩ = copyPath ⟨.Triple a⟩ := by
  unfold IoBufsMut.coalesce copyPath
  simp only [Commonware.Std.FnSt.lends_eq, pure_bind]
  rfl

theorem coalesce_chunked (d : alloc.collections.vec_deque.VecDeque IoBufMut alloc.alloc.Global) :
    IoBufsMut.coalesce ⟨.Chunked d⟩ = copyPath ⟨.Chunked d⟩ := by
  unfold IoBufsMut.coalesce copyPath
  simp only [Commonware.Std.FnSt.lends_eq, pure_bind]
  rfl

theorem mem_drop_glue_muts_parts (b : IoBufsMut) :
    Commonware.Std.DropsEach (core.mem.drop_glue b) (chunkMuts b) := drop_glue_muts_parts b

/-- A step that keeps the cells of `ks` keeps those of a part of them. -/
theorem keeps_sub {w w' : World} {ks hs : List Handle} (h : Keeps (foot w ks) w w')
    (hsub : ∀ x ∈ hs, x ∈ ks) : Keeps (foot w hs) w w' :=
  ⟨h.1, fun c hc => h.2 c (foot_mono hsub c hc)⟩

/-- The handles after one in front: a chunk list among them is valid when its chunks are. -/
theorem muts_iff_snd {w : World} {h : Handle} {b : IoBufsMut} {hs : List Handle} :
    Bufs w (h :: .muts b :: hs) ↔ Bufs w (h :: (mutsH b ++ hs)) ∧ (Handle.muts b).Canon := by
  constructor
  · intro hb
    have hb' := perm hb (List.Perm.swap _ _ _)
    obtain ⟨hb2, hc⟩ := muts_iff.mp hb'
    exact ⟨perm hb2 List.perm_middle, hc⟩
  · rintro ⟨hb, hc⟩
    have hb' := perm hb List.perm_middle.symm
    exact perm (muts_iff.mpr ⟨hb', hc⟩) (List.Perm.swap _ _ _)

/-- The copy path of `coalesce`: one new buffer with the readable bytes of `b`, its chunks
dropped. Premise: `b` is valid with `hs`. Outcomes: ok as stated, or a panic of
`with_capacity` when the readable bytes are `2 ^ 63` or more. No UB, crash or divergence. -/
theorem copy_full {w : World} {b : IoBufsMut} {hs : List Handle} (hb : Bufs w (.muts b :: hs)) :
    wp (copyPath b)
      { ok := fun m w' => Bufs w' (.mut m :: hs) ∧ view w' (.mut m) = view w (.muts b)
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'
          ∧ FootFrom (foot w [.muts b]) w w' [.mut m]
        panic := ∃ v, view w (.muts b) = some v ∧ 2 ^ 63 ≤ v.size } w := by
  obtain ⟨vs, hmapM, hview, hlen⟩ := view_muts_chunks hb
  obtain ⟨hbs, hcanon⟩ := muts_iff.mp hb
  unfold copyPath
  rw [wp_bind, muts_len_eq_remaining]
  refine wp_muts_remaining hcanon fun n hn => ?_
  simp only [Post.bind_ok]
  rw [wp_bind]
  by_cases hbig' : 2 ^ 63 ≤ ((chunkMuts b).map len).sum
  · rw [wp_with_capacity_big (by simp only [satMax] at hn; omega)]
    exact ⟨_, hview, by simp only [List.size_toArray, hlen]; omega⟩
  have hbig : ((chunkMuts b).map len).sum < 2 ^ 63 := by omega
  have hn' : n.val.toNat = ((chunkMuts b).map len).sum := by
    simp only [satMax] at hn; omega
  refine wp_mono (wp_and (with_capacity n hbs) (with_capacity_fresh n w)) ?_
    (fun h => absurd (hn' ▸ hbig) h.1) (fun _ h => h.1.elim) (fun h => h.1.elim)
  rintro out w1 ⟨⟨hb1, hl0, hcap, -, hk1, hu1⟩, hf1⟩
  simp only [Post.bind_ok]
  rw [wp_bind]
  have hvs1 : ((chunkMuts b).mapM fun x => viewBytes w1 (Handle.mut x).h) = some vs := by
    rw [← hmapM]
    apply mapM_congr
    intro y hy
    exact viewBytes_of_view_mut (hu1 _ (List.mem_append_left _ (List.mem_map_of_mem hy)))
  have hle : len out + vs.flatten.length ≤ cap out := by rw [hl0, hcap, hlen, hn']; omega
  refine wp_for_each b out (wp_mono (putAll_spec (chunkMuts b) out w1 vs hb1
    (fun x hx => List.mem_append_left _ (List.mem_map_of_mem hx)) hvs1 hle) ?_
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim))
  rintro o w2 ⟨hb2, hv2, hl2, hc2, hk2, hu2, hf2⟩
  simp only [loopPost, Post.withOk, Post.bind_ok]
  rw [wp_bind]
  have hb2' : Bufs w2 ((chunkMuts b).map .mut ++ .mut o :: hs) :=
    perm hb2 List.perm_middle.symm
  refine (mem_drop_glue_muts_parts b).wp (wp_mono (dropAll_muts (chunkMuts b) hb2') ?_
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim))
  rintro _ w3 ⟨hb3, hk3, hu3⟩
  simp only [Post.bind_ok, wp_pure, coF, Commonware.Std.FnSt.mkPlain1_state]
  have hu12 : ∀ h ∈ hs, view w2 h = view w h := fun h hh =>
    (hu2 h (List.mem_append_right _ hh)).trans (hu1 h (List.mem_append_right _ hh))
  obtain ⟨a0, ha0⟩ := Option.isSome_iff_exists.mp (view_isSome hb1)
  have ha0s : a0 = #[] := Array.eq_empty_of_size_eq_zero (by rw [view_size hb1 ha0, hl0])
  refine ⟨hb3, ?_, ?_, fun h hh => (hu3 h (List.mem_cons_of_mem _ hh)).trans (hu12 h hh), ?_⟩
  · rw [hu3 _ (List.mem_cons_self ..), hv2, ha0, ha0s, hview]
    simp
  · exact keeps_trans_foot (keeps_trans_foot (keeps_sub hk1 fun _ hx => List.mem_append_right _ hx)
      (keeps_sub hk2 fun _ hx => List.mem_append_right _ hx))
      (keeps_sub hk3 fun _ hx => List.mem_cons_of_mem _ hx)
  · have h02 := FootFrom.trans hf1 hk1.1 hf2
    have h03 := FootFrom.keeps h02 (keeps_sub hk3 fun x hx =>
      List.mem_cons.mpr (.inl (List.mem_singleton.mp hx))) (bufs_head hb2)
    intro c hc
    exact (h03 c hc).imp_left fun hc' => by simp [foot_nil] at hc'


/-! ## The laws of `coalesce` -/

theorem view_single_muts (w : World) (x : IoBufMut) :
    view w (.muts ⟨.Single x⟩) = view w (.mut x) := by
  show (([x].mapM fun x => viewBytes w (Handle.mut x).h)).map (fun vs => vs.flatten.toArray) = _
  cases h : viewBytes w (Handle.mut x).h <;> simp [List.mapM_cons, h, view]

/--
`IoBufsMut::coalesce` over the generated code: one `IoBufMut` with the readable bytes of `b`,
and `b` is consumed.
Premise: `b` is valid with `hs`.
Outcomes: ok with the result valid with `hs`, showing the bytes of `b`, `hs` kept and showing
the same bytes, and the result reaching cells of `b` or new ones. A panic only when `b` shows
`2 ^ 63` bytes or more (`with_capacity`). No UB, crash or divergence.
-/
theorem coalesce_full {w : World} {b : IoBufsMut} {hs : List Handle}
    (hb : Bufs w (.muts b :: hs)) :
    wp (IoBufsMut.coalesce b)
      { ok := fun m w' => Bufs w' (.mut m :: hs) ∧ view w' (.mut m) = view w (.muts b)
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'
          ∧ FootFrom (foot w [.muts b]) w w' [.mut m]
        panic := ∃ v, view w (.muts b) = some v ∧ 2 ^ 63 ≤ v.size } w := by
  obtain ⟨inner⟩ := b
  cases inner with
  | Single x =>
    rw [coalesce_single, wp_pure]
    obtain ⟨hbs, -⟩ := muts_iff.mp hb
    refine ⟨hbs, (view_single_muts w x).symm, keeps_refl _ _, fun _ _ => rfl,
      fun c hc => .inl ?_⟩
    rwa [foot_muts_one]
  | Pair a => rw [coalesce_pair]; exact copy_full hb
  | Triple a => rw [coalesce_triple]; exact copy_full hb
  | Chunked d => rw [coalesce_chunked]; exact copy_full hb

/--
`coalesce` of `Std/BufferLawsOps.lean` with the premise it needs over the generated code: `b`
shows fewer than `2 ^ 63` bytes.
Premises: `b` is valid with `hs`, and shows fewer than `2 ^ 63` bytes.
Outcomes: ok only, as stated (`coalesce_full`).
-/
theorem coalesce_of {w : World} {b : IoBufsMut} {hs : List Handle}
    (hb : Bufs w (.muts b :: hs)) (hn : ∀ v, view w (.muts b) = some v → v.size < 2 ^ 63) :
    wp (IoBufsMut.coalesce b)
      { ok := fun m w' => Bufs w' (.mut m :: hs) ∧ view w' (.mut m) = view w (.muts b)
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w :=
  wp_mono (coalesce_full hb) (fun _ _ h => ⟨h.1, h.2.1, h.2.2.1, h.2.2.2.1⟩)
    (fun ⟨v, hv, hs⟩ => absurd (hn v hv) (by omega)) (fun _ h => h.elim) (fun h => h.elim)

/--
`coalesce_fresh` of `Std/BufferLawsGuar.lean` over the generated code: the result reaches cells
of `b` or new ones.
Premise: `b` is valid with `hs`.
Outcomes: ok as stated (`coalesce_full`). The post allows the others.
-/
theorem coalesce_fresh (b : IoBufsMut) (w : World) {hs : List Handle}
    (hb : Bufs w (.muts b :: hs)) :
    wp (IoBufsMut.coalesce b) (freshPost (foot w [.muts b]) w fun y => [.mut y]) w :=
  wp_mono (coalesce_full hb) (fun _ _ h => h.2.2.2.2) (fun _ => trivial) (fun _ h => h.elim)
    (fun h => h.elim)

/-- A `wp` fact whose postcondition rules out a panic, a crash and divergence has a normal
return. -/
theorem exists_ok_of_wp {α : Type} {m : M α} {Q : Post α} {w : World} (h : wp m Q w)
    (hp : ¬ Q.panic) (hc : ∀ w', ¬ Q.crash w') (hd : ¬ Q.div) : ∃ a w', Q.ok a w' := by
  unfold wp at h
  cases hr : m.result w with
  | ok a w' => rw [hr] at h; exact ⟨a, w', h⟩
  | panic => rw [hr] at h; exact absurd h hp
  | ub => rw [hr] at h; exact h.elim
  | crash w' => rw [hr] at h; exact absurd h (hc w')
  | div => rw [hr] at h; exact absurd h hd

/-- A new zeroed `IoBufMut` of `2 ^ 62` bytes, valid with the handles that were. -/
theorem exists_zeroed {w : World} {hs : List Handle} (hb : Bufs w hs) :
    ∃ a w', Bufs w' (.mut a :: hs) ∧ len a = 2 ^ 62 := by
  obtain ⟨a, w', ha⟩ := exists_ok_of_wp (zeroed (⟨(2 ^ 62 : Nat).toUInt64⟩ : Usize) hb)
    (fun hp => hp (by decide)) (fun _ h => h) (fun h => h)
  exact ⟨a, w', ha.1, by rw [ha.2.1]; decide⟩

/--
`coalesce` as `Std/BufferLawsOps.lean` states it is false over the generated code. From the
initial world, two `zeroed` buffers of `2 ^ 62` bytes form a valid `IoBufsMut` of two chunks.
Its `len()` is `2 ^ 63`, so `with_capacity` panics where the law promises a normal return.
The true form is `coalesce_of`.
-/
theorem coalesce_false :
    ¬ ∀ (w : World) (b : IoBufsMut) (hs : List Handle), Bufs w (.muts b :: hs) →
      wp (IoBufsMut.coalesce b)
        { ok := fun m w' => Bufs w' (.mut m :: hs) ∧ view w' (.mut m) = view w (.muts b)
            ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  intro h
  obtain ⟨a, w1, hb1, ha⟩ := exists_zeroed (bufs_init [])
  obtain ⟨c, w2, hb2, hc⟩ := exists_zeroed hb1
  have hp : Bufs w2 [.muts ⟨.Pair ⟨[c, a]⟩⟩] := muts_iff.mpr ⟨hb2, rfl⟩
  have := h w2 _ [] hp
  rw [coalesce_pair] at this
  unfold copyPath at this
  rw [wp_bind, muts_len_eq_remaining, muts_remaining_pair, wp_pure, Post.bind_ok, wp_bind,
    wp_with_capacity_big] at this
  · exact this
  · rw [satAdd_toNat]
    simp only [len] at ha hc
    simp only [ha, hc, satMax]
    decide


/-! ## Every effect of `coalesce` is a buffer effect -/

/-- Every value the tree `p` returns satisfies `R`. -/
inductive RetsIn {α : Type} (R : α → Prop) : Prog α → Prop
  | ret (a : α) (h : R a) : RetsIn R (.ret a)
  | panic : RetsIn R .panic
  | ub : RetsIn R .ub
  | abort : RetsIn R .abort
  | div : RetsIn R .div
  | op (e : Eff) (k : e.Resp → Prog α) (hk : ∀ r, RetsIn R (k r)) : RetsIn R (.op e k)
  | mark (m : Mark) (p : Prog α) (hp : RetsIn R p) : RetsIn R (.mark m p)

theorem rets_true {α : Type} : ∀ p : Prog α, RetsIn (fun _ => True) p
  | .ret a => .ret a trivial
  | .panic => .panic
  | .ub => .ub
  | .abort => .abort
  | .div => .div
  | .op e k => .op e k fun r => rets_true (k r)
  | .mark m p => .mark m p (rets_true p)

theorem rets_bind {α β : Type} {R : α → Prop} {S : β → Prop} {p : Prog α}
    {f : α → Prog β}
    (hp : RetsIn R p) (hf : ∀ a, R a → RetsIn S (f a)) : RetsIn S (p.bind f) := by
  induction hp with
  | ret a h => exact hf a h
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k _ ih => exact .op e _ ih
  | mark m p _ ih => exact .mark m _ ih

/-- A tree within `A` whose returns satisfy `R`, followed by trees within `A` at those
returns, is within `A`. -/
theorem within_bind_rets {α β : Type} {A : Eff → Prop} {R : α → Prop} {p : Prog α}
    {f : α → Prog β} (hp : p.Within A) (hr : RetsIn R p) (hf : ∀ a, R a → (f a).Within A) :
    (p.bind f).Within A := by
  induction hp with
  | ret a => cases hr with | ret _ h => exact hf a h
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k he _ ih => cases hr with | op _ _ hk => exact .op e _ he fun r => ih r (hk r)
  | mark m p hm _ ih => cases hr with | mark _ _ hp' => exact .mark m _ hm (ih hp')

/-- A loop is within `A` when its body is at every state of an invariant `P` that every back
edge of the body keeps. -/
theorem within_rustLoop_inv {σ ρ : Type} {A : Eff → Prop} {body : σ → M (σ ⊕ ρ)}
    (P : σ → Prop) (hb : ∀ s, P s → (body s).Within A)
    (hr : ∀ s, P s → ∀ n, RetsIn (fun x => ∀ s', x = .inl s' → P s') ((body s).tree n))
    {init : σ} (h0 : P init) : (rustLoop body init).Within A := by
  intro n
  have key : ∀ k s, P s → (rustLoop.go body n k s).Within A := by
    intro k
    induction k with
    | zero => intro s _; exact .div
    | succ k ih =>
      intro s hs
      show (((body s).tree n).bind _).Within A
      refine within_bind_rets (hb s hs n) (hr s hs n) fun x hx => ?_
      cases x with
      | inl s' => exact ih s' (hx s' rfl)
      | inr r => exact .ret r
  exact key n init h0

theorem closure_within (st x : IoBufMut) :
    (IoBufsMut.coalesce.closure_0 st x).Within BufEff := by
  within_walk

theorem for_each_within_chunked
    (d : alloc.collections.vec_deque.VecDeque IoBufMut alloc.alloc.Global) (out : IoBufMut) :
    (IoBufsMut.for_each_chunk_mut'lend ⟨.Chunked d⟩ (coF out)).Within BufEff := by
  unfold IoBufsMut.for_each_chunk_mut'lend
  simp only [alloc.collections.vec_deque.VecDeque.iter_mut_eq,
    alloc.collections.vec_deque.iter_mut.IterMut.lends_eq, pure_bind, into_iter_deque]
  refine within_rustLoop_inv
    (fun s => s.2.1.callWith = (coF out).callWith ∧
      s.2.1.drop = (coF out).drop ∧ ∃ d', s.1 = ⟨.Chunked d'⟩) ?_ ?_
    ⟨rfl, rfl, _, rfl⟩
  · rintro ⟨self, ⟨call, st, dr⟩, ⟨items, pos⟩⟩ ⟨hc, hdr, d', hs⟩
    simp only at hc hdr hs
    subst hc hdr hs
    simp only [alloc.collections.vec_deque.iter_mut.IterMut.next_eq, pure_bind,
      alloc.collections.vec_deque.iter_mut.IterMut.step]
    cases items[pos]? with
    | none =>
      simp only [drop_coF, pure_bind]
      exact M.within_pure _
    | some x =>
      simp only [Commonware.Std.FnSt.run'_eq, Commonware.Std.FnSt.call_ofParts, coF_callWith_nil,
        bind_assoc, pure_bind, alloc.collections.vec_deque.iter_mut.IterMut.back_eq]
      exact M.Within.bind (closure_within st x) fun _ => M.within_pure _
  · rintro ⟨self, ⟨call, st, dr⟩, ⟨items, pos⟩⟩ ⟨hc, hdr, d', hs⟩ n
    simp only at hc hdr hs
    subst hc hdr hs
    simp only [alloc.collections.vec_deque.iter_mut.IterMut.next_eq, pure_bind,
      alloc.collections.vec_deque.iter_mut.IterMut.step]
    cases items[pos]? with
    | none =>
      simp only [drop_coF, pure_bind, M.tree_pure]
      exact .ret _ fun s' h => by cases h
    | some x =>
      simp only [Commonware.Std.FnSt.run'_eq, Commonware.Std.FnSt.call_ofParts, coF_callWith_nil,
        bind_assoc, pure_bind, alloc.collections.vec_deque.iter_mut.IterMut.back_eq, M.tree_bind,
        M.tree_pure]
      exact rets_bind (rets_true _) fun y _ =>
        .ret _ fun s' h => by cases h; exact ⟨rfl, rfl, _, rfl⟩


theorem for_each_within_pair (a : Array IoBufMut) (out : IoBufMut) :
    (IoBufsMut.for_each_chunk_mut'lend ⟨.Pair a⟩ (coF out)).Within BufEff := by
  unfold IoBufsMut.for_each_chunk_mut'lend
  simp only [core.slice.Slice.iter_mut_eq, core.slice.iter.IterMut.lends_eq, pure_bind,
    into_iter_slice]
  refine within_rustLoop_inv
    (fun s => s.2.1.callWith = (coF out).callWith ∧
      s.2.1.drop = (coF out).drop ∧ ∃ a', s.1 = ⟨.Pair a'⟩) ?_ ?_ ⟨rfl, rfl, _, rfl⟩
  · rintro ⟨self, ⟨call, st, dr⟩, ⟨items, pos⟩⟩ ⟨hc, hdr, a', hs⟩
    simp only at hc hdr hs
    subst hc hdr hs
    simp only [core.slice.iter.IterMut.next_eq, pure_bind, core.slice.iter.IterMut.step]
    cases items[pos]? with
    | none =>
      simp only [drop_coF, pure_bind]
      exact M.within_pure _
    | some x =>
      simp only [Commonware.Std.FnSt.run'_eq, Commonware.Std.FnSt.call_ofParts, coF_callWith_nil,
        bind_assoc, pure_bind, core.slice.iter.IterMut.back_eq]
      exact M.Within.bind (closure_within st x) fun _ => M.within_pure _
  · rintro ⟨self, ⟨call, st, dr⟩, ⟨items, pos⟩⟩ ⟨hc, hdr, a', hs⟩ n
    simp only at hc hdr hs
    subst hc hdr hs
    simp only [core.slice.iter.IterMut.next_eq, pure_bind, core.slice.iter.IterMut.step]
    cases items[pos]? with
    | none =>
      simp only [drop_coF, pure_bind, M.tree_pure]
      exact .ret _ fun s' h => by cases h
    | some x =>
      simp only [Commonware.Std.FnSt.run'_eq, Commonware.Std.FnSt.call_ofParts, coF_callWith_nil,
        bind_assoc, pure_bind, core.slice.iter.IterMut.back_eq, M.tree_bind, M.tree_pure]
      exact rets_bind (rets_true _) fun y _ =>
        .ret _ fun s' h => by cases h; exact ⟨rfl, rfl, _, rfl⟩

theorem for_each_within_triple (a : Array IoBufMut) (out : IoBufMut) :
    (IoBufsMut.for_each_chunk_mut'lend ⟨.Triple a⟩ (coF out)).Within BufEff := by
  unfold IoBufsMut.for_each_chunk_mut'lend
  simp only [core.slice.Slice.iter_mut_eq, core.slice.iter.IterMut.lends_eq, pure_bind,
    into_iter_slice]
  refine within_rustLoop_inv
    (fun s => s.2.1.callWith = (coF out).callWith ∧
      s.2.1.drop = (coF out).drop ∧ ∃ a', s.1 = ⟨.Triple a'⟩) ?_ ?_
    ⟨rfl, rfl, _, rfl⟩
  · rintro ⟨self, ⟨call, st, dr⟩, ⟨items, pos⟩⟩ ⟨hc, hdr, a', hs⟩
    simp only at hc hdr hs
    subst hc hdr hs
    simp only [core.slice.iter.IterMut.next_eq, pure_bind, core.slice.iter.IterMut.step]
    cases items[pos]? with
    | none =>
      simp only [drop_coF, pure_bind]
      exact M.within_pure _
    | some x =>
      simp only [Commonware.Std.FnSt.run'_eq, Commonware.Std.FnSt.call_ofParts, coF_callWith_nil,
        bind_assoc, pure_bind, core.slice.iter.IterMut.back_eq]
      exact M.Within.bind (closure_within st x) fun _ => M.within_pure _
  · rintro ⟨self, ⟨call, st, dr⟩, ⟨items, pos⟩⟩ ⟨hc, hdr, a', hs⟩ n
    simp only at hc hdr hs
    subst hc hdr hs
    simp only [core.slice.iter.IterMut.next_eq, pure_bind, core.slice.iter.IterMut.step]
    cases items[pos]? with
    | none =>
      simp only [drop_coF, pure_bind, M.tree_pure]
      exact .ret _ fun s' h => by cases h
    | some x =>
      simp only [Commonware.Std.FnSt.run'_eq, Commonware.Std.FnSt.call_ofParts, coF_callWith_nil,
        bind_assoc, pure_bind, core.slice.iter.IterMut.back_eq, M.tree_bind, M.tree_pure]
      exact rets_bind (rets_true _) fun y _ =>
        .ret _ fun s' h => by cases h; exact ⟨rfl, rfl, _, rfl⟩

theorem for_each_within_single (x : IoBufMut) (out : IoBufMut) :
    (IoBufsMut.for_each_chunk_mut'lend ⟨.Single x⟩ (coF out)).Within BufEff := by
  unfold IoBufsMut.for_each_chunk_mut'lend
  simp only [Commonware.Std.FnSt.run'_eq, Commonware.Std.FnSt.mkPlain1_call,
    Commonware.Std.FnSt.mkPlain1_drop, Commonware.Std.FnSt.mkPlain1_state, bind_assoc, pure_bind,
    coF, Commonware.Std.FnSt.drop_glue_eq]
  exact M.Within.bind (closure_within out x) fun _ => M.within_pure _

theorem for_each_within (b : IoBufsMut) (out : IoBufMut) :
    (IoBufsMut.for_each_chunk_mut'lend b (coF out)).Within BufEff := by
  obtain ⟨inner⟩ := b
  cases inner with
  | Single x => exact for_each_within_single x out
  | Pair a => exact for_each_within_pair a out
  | Triple a => exact for_each_within_triple a out
  | Chunked d => exact for_each_within_chunked d out

/-- `IoBufsMut::len` performs no effect: every chunk list, any shape. -/
theorem muts_len_within (b : IoBufsMut) : (IoBufsMut.len b).Within BufEff := by
  rw [muts_len_eq_remaining]
  obtain ⟨inner⟩ := b
  cases inner with
  | Single x => rw [muts_remaining_single]; exact M.within_pure _
  | Pair a => unfold IoBufsMut.Buf.remaining; within_walk
  | Triple a => unfold IoBufsMut.Buf.remaining; within_walk
  | Chunked d =>
    rw [muts_remaining_chunked]
    exact fold_map_within d.items _ (fun x => x.len) muts_remaining_closure_eq _ satAdd
      saturating_add_eq_sat _

theorem copy_within [OwnerDropsRun RawBytes.callerOwners]
    (b : IoBufsMut) : (copyPath b).Within BufEff := by
  unfold copyPath
  refine M.Within.bind (muts_len_within b) fun n => M.Within.bind (with_capacity_within n)
    fun out => M.Within.bind (for_each_within b out) fun ⟨_, t14, t15⟩ => ?_
  refine M.Within.bind ?_ fun _ => M.within_pure _
  exact (mem_drop_glue_muts_parts _).within fun x _ => drop_mut_within x

/--
`coalesce_within` of `Std/BufferLawsAlways.lean` over the generated code: every effect of
`coalesce` is a cell operation or a draw, whatever the chunk list.
Premises: none.
Outcomes: all, each with buffer effects only on the way.
-/
theorem coalesce_within [OwnerDropsRun RawBytes.callerOwners]
    (b : IoBufsMut) : (IoBufsMut.coalesce b).Within BufEff := by
  obtain ⟨inner⟩ := b
  cases inner with
  | Single x => rw [coalesce_single]; exact M.within_pure _
  | Pair a => rw [coalesce_pair]; exact copy_within _
  | Triple a => rw [coalesce_triple]; exact copy_within _
  | Chunked d => rw [coalesce_chunked]; exact copy_within _


/-! ## Every world `coalesce` passes through -/

/-- A world that differs from `w1` only in cells of `fp'`, each a cell of `fp` or one that `w0`
did not have, differs from `w0` only as `Stays fp` allows when `w1` does. -/
theorem stays_new {fp fp' : List Nat} {w0 w1 w2 : World} (h1 : Stays fp w0 w1)
    (h2 : Stays fp' w1 w2) (hn : ∀ c ∈ fp', c ∈ fp ∨ w0.cells.length ≤ c) :
    Stays fp w0 w2 := by
  obtain ⟨a1, b1, c1, d1, e1, f1, g1, i1, p1, l1, k1⟩ := h1
  obtain ⟨a2, b2, c2, d2, e2, f2, g2, i2, p2, l2, k2⟩ := h2
  refine ⟨a2.trans a1, b2.trans b1, c2.trans c1, d2.trans d1, e2.trans e1, f2.trans f1,
    g2.trans g1, i2.trans i1, Nat.le_trans p1 p2, Nat.le_trans l1 l2, fun c hc hf => ?_⟩
  have hc1 : c < w1.cells.length := Nat.lt_of_lt_of_le hc l1
  by_cases hm : c ∈ fp'
  · rcases hn c hm with h | h
    · exact absurd h hf
    · omega
  · rw [k2 c hc1 hm, k1 c hc hf]

/-- `always_from`: the visited worlds of a call that writes only `fp'`, from a world that
`Stays fp` of `w0`, when every cell of `fp'` is one of `fp` or new since `w0`. -/
theorem always_from {α : Type} {m : M α} {fp fp' : List Nat} {w0 w : World}
    (hm : m.Always (Stays fp' w) w) (h0 : Stays fp w0 w)
    (hn : ∀ c ∈ fp', c ∈ fp ∨ w0.cells.length ≤ c) : m.Always (Stays fp w0) w :=
  hm.mono fun _ h => stays_new h0 h hn

theorem as_ref_read (x : IoBufMut) :
    (core.convert.AsRef.as_ref (Self := IoBufMut) (T := Array U8) x).Within (BufIn []) := by
  within_walk

/-- The visited worlds of the copy of the chunks `l` into `out`: each differs from `w0` only in
cells of `fp` and new ones, when `out` reaches only such cells. -/
theorem putAll_always {ks : List Handle} {fp : List Nat} {w0 : World} :
    ∀ (l : List IoBufMut) (out : IoBufMut) (w : World),
    Bufs w (.mut out :: ks) → (∀ x ∈ l, Handle.mut x ∈ ks) → Stays fp w0 w →
    (∀ c ∈ foot w [.mut out], c ∈ fp ∨ w0.cells.length ≤ c) →
    (putAll out l).Always (Stays fp w0) w
  | [], out, w, _, _, h0, _ => by
    simp only [putAll]
    exact M.always_pure.mpr h0
  | x :: l, out, w, hb, hmem, h0, hn => by
    have hbx : Bufs w [.mut x] :=
      bufs_of_mem hb (List.mem_cons_of_mem _ (hmem x (List.mem_cons_self ..)))
    simp only [putAll, putChunk, bind_assoc]
    refine M.always_bind_of_wp (always_from (always_stays_read (as_ref_read x) [] w) h0
      fun c hc => nomatch hc) (as_ref hbx) ?_
    rintro a w' ⟨hw', ha⟩
    subst hw'
    have hlt := view_lt hbx ha
    refine M.always_bind_of_wp (always_from (put_always out a hb) h0 hn)
      (wp_and' (wp_and' (put_slice a hb hlt) (put_fresh a hb hlt)) (put_stays a hb hlt)) ?_
    rintro ⟨r, o⟩ w1 ⟨⟨⟨hb1, -, -, -, hk1, -⟩, hf1⟩, hs1⟩
    dsimp only at hb1 hf1
    refine putAll_always l o w1 hb1 (fun y hy => hmem y (List.mem_cons_of_mem _ hy))
      (stays_new h0 hs1 hn) fun c hc => ?_
    rcases hf1 c hc with h | h
    · exact hn c h
    · exact .inr (Nat.le_trans h0.2.2.2.2.2.2.2.2.2.1 h)


theorem always_for_each_chunked
    (d : alloc.collections.vec_deque.VecDeque IoBufMut alloc.alloc.Global) (out : IoBufMut)
    {V : World → Prop} {w : World} (h : (putAll out d.items).Always V w) :
    (IoBufsMut.for_each_chunk_mut'lend ⟨.Chunked d⟩ (coF out)).Always V w := by
  unfold IoBufsMut.for_each_chunk_mut'lend
  simp only [alloc.collections.vec_deque.VecDeque.iter_mut_eq,
    alloc.collections.vec_deque.iter_mut.IterMut.lends_eq, pure_bind, into_iter_deque]
  refine M.always_rustLoop
    (fun s w' => s.2.1.callWith = (coF out).callWith ∧
      s.2.1.drop = (coF out).drop ∧ s.2.2.items = d.items ∧
      (∃ d', s.1 = ⟨.Chunked d'⟩) ∧
      (putAll s.2.1.state (d.items.drop s.2.2.pos)).Always V w')
    ?_ ⟨rfl, rfl, rfl, ⟨_, rfl⟩, h⟩
  rintro ⟨self, ⟨call, st, dr⟩, ⟨items, pos⟩⟩ w' ⟨hc, hdr, hi, ⟨d', hs⟩, ha⟩
  simp only at hc hdr hi hs ha
  subst hc hdr hi hs
  simp only [alloc.collections.vec_deque.iter_mut.IterMut.next_eq, pure_bind,
    alloc.collections.vec_deque.iter_mut.IterMut.step]
  cases hx : d.items[pos]? with
  | none =>
    dsimp only
    simp only [drop_coF, pure_bind]
    have hd : d.items.drop pos = [] := List.drop_eq_nil_of_le (List.getElem?_eq_none_iff.mp hx)
    rw [hd, putAll] at ha
    refine ⟨M.always_pure.mpr (M.always_pure.mp ha), fun s' w'' hr => ?_⟩
    rw [M.result_pure] at hr
    cases hr
  | some x =>
    dsimp only
    obtain ⟨hlt, hxe⟩ := List.getElem?_eq_some_iff.mp hx
    rw [List.drop_eq_getElem_cons hlt, hxe, putAll] at ha
    simp only [Commonware.Std.FnSt.run'_eq, Commonware.Std.FnSt.call_ofParts,
      Commonware.Std.FnSt.mkPlain1_callWith_nil, Commonware.Std.FnSt.mkPlain1_drop, bind_assoc,
      pure_bind, coF, closure_eq, alloc.collections.vec_deque.iter_mut.IterMut.back_eq,
      alloc.collections.vec_deque.iter_mut.IterMut.put]
    obtain ⟨ha1, ha2⟩ := M.always_bind.mp ha
    refine ⟨M.always_bind.mpr ⟨ha1, fun a w1 hr => M.always_pure.mpr (ha1.result_ok hr)⟩,
      fun s' w'' hr => ?_⟩
    rw [M.result_bind] at hr
    cases hp : (putChunk st x).result w' with
    | ok a w1 =>
      obtain ⟨r, o⟩ := a
      simp only [hp, M.result_pure, Outcome.ok.injEq, Sum.inl.injEq] at hr
      obtain ⟨rfl, rfl⟩ := hr
      have hset : d.items.set pos x = d.items := by
        rw [← hxe]; exact List.set_getElem_self hlt
      refine ⟨rfl, rfl, hset, ⟨_, rfl⟩, ?_⟩
      simpa [hset] using ha2 (r, o) w1 hp
    | panic => simp [hp] at hr
    | ub => simp [hp] at hr
    | crash w1 => simp [hp] at hr
    | div => simp [hp] at hr


theorem always_for_each_pair (a : Array IoBufMut) (out : IoBufMut)
    {V : World → Prop} {w : World} (h : (putAll out a.toList).Always V w) :
    (IoBufsMut.for_each_chunk_mut'lend ⟨.Pair a⟩ (coF out)).Always V w := by
  unfold IoBufsMut.for_each_chunk_mut'lend
  simp only [core.slice.Slice.iter_mut_eq, core.slice.iter.IterMut.lends_eq, pure_bind,
    into_iter_slice]
  refine M.always_rustLoop
    (fun s w' => s.2.1.callWith = (coF out).callWith ∧
      s.2.1.drop = (coF out).drop ∧ s.2.2.items = a ∧
      (∃ a', s.1 = ⟨.Pair a'⟩) ∧ (putAll s.2.1.state (a.toList.drop s.2.2.pos)).Always V w')
    ?_ ⟨rfl, rfl, rfl, ⟨_, rfl⟩, h⟩
  rintro ⟨self, ⟨call, st, dr⟩, ⟨items, pos⟩⟩ w' ⟨hc, hdr, hi, ⟨a', hs⟩, ha⟩
  simp only at hc hdr hi hs ha
  subst hc hdr hs
  subst items
  simp only [core.slice.iter.IterMut.next_eq, pure_bind, core.slice.iter.IterMut.step]
  cases hx : a[pos]? with
  | none =>
    dsimp only
    simp only [drop_coF, pure_bind]
    have hd : a.toList.drop pos = [] :=
      List.drop_eq_nil_of_le (by simpa using Array.getElem?_eq_none_iff.mp hx)
    rw [hd, putAll] at ha
    refine ⟨M.always_pure.mpr (M.always_pure.mp ha), fun s' w'' hr => ?_⟩
    rw [M.result_pure] at hr
    cases hr
  | some x =>
    dsimp only
    obtain ⟨hlt, hxe⟩ := Array.getElem?_eq_some_iff.mp hx
    have hlt' : pos < a.toList.length := by simpa using hlt
    rw [List.drop_eq_getElem_cons hlt', Array.getElem_toList, hxe, putAll] at ha
    simp only [Commonware.Std.FnSt.run'_eq, Commonware.Std.FnSt.call_ofParts,
      Commonware.Std.FnSt.mkPlain1_callWith_nil, Commonware.Std.FnSt.mkPlain1_drop, bind_assoc,
      pure_bind, coF, closure_eq, core.slice.iter.IterMut.back_eq, core.slice.iter.IterMut.put]
    obtain ⟨ha1, ha2⟩ := M.always_bind.mp ha
    refine ⟨M.always_bind.mpr ⟨ha1, fun a w1 hr => M.always_pure.mpr (ha1.result_ok hr)⟩,
      fun s' w'' hr => ?_⟩
    rw [M.result_bind] at hr
    cases hp : (putChunk st x).result w' with
    | ok b w1 =>
      obtain ⟨r, o⟩ := b
      simp only [hp, M.result_pure, Outcome.ok.injEq, Sum.inl.injEq] at hr
      obtain ⟨rfl, rfl⟩ := hr
      have hset : a.set! pos x = a := by
        rw [← hxe]
        simp only [Array.set!_eq_setIfInBounds, Array.setIfInBounds, hlt, dite_true]
        exact Array.set_getElem_self hlt
      refine ⟨rfl, rfl, hset, ⟨_, rfl⟩, ?_⟩
      simpa [hset] using ha2 (r, o) w1 hp
    | panic => simp [hp] at hr
    | ub => simp [hp] at hr
    | crash w1 => simp [hp] at hr
    | div => simp [hp] at hr

theorem always_for_each_triple (a : Array IoBufMut) (out : IoBufMut)
    {V : World → Prop} {w : World} (h : (putAll out a.toList).Always V w) :
    (IoBufsMut.for_each_chunk_mut'lend ⟨.Triple a⟩ (coF out)).Always V w := by
  unfold IoBufsMut.for_each_chunk_mut'lend
  simp only [core.slice.Slice.iter_mut_eq, core.slice.iter.IterMut.lends_eq, pure_bind,
    into_iter_slice]
  refine M.always_rustLoop
    (fun s w' => s.2.1.callWith = (coF out).callWith ∧
      s.2.1.drop = (coF out).drop ∧ s.2.2.items = a ∧
      (∃ a', s.1 = ⟨.Triple a'⟩) ∧
      (putAll s.2.1.state (a.toList.drop s.2.2.pos)).Always V w')
    ?_ ⟨rfl, rfl, rfl, ⟨_, rfl⟩, h⟩
  rintro ⟨self, ⟨call, st, dr⟩, ⟨items, pos⟩⟩ w' ⟨hc, hdr, hi, ⟨a', hs⟩, ha⟩
  simp only at hc hdr hi hs ha
  subst hc hdr hs
  subst items
  simp only [core.slice.iter.IterMut.next_eq, pure_bind, core.slice.iter.IterMut.step]
  cases hx : a[pos]? with
  | none =>
    dsimp only
    simp only [drop_coF, pure_bind]
    have hd : a.toList.drop pos = [] :=
      List.drop_eq_nil_of_le (by simpa using Array.getElem?_eq_none_iff.mp hx)
    rw [hd, putAll] at ha
    refine ⟨M.always_pure.mpr (M.always_pure.mp ha), fun s' w'' hr => ?_⟩
    rw [M.result_pure] at hr
    cases hr
  | some x =>
    dsimp only
    obtain ⟨hlt, hxe⟩ := Array.getElem?_eq_some_iff.mp hx
    have hlt' : pos < a.toList.length := by simpa using hlt
    rw [List.drop_eq_getElem_cons hlt', Array.getElem_toList, hxe, putAll] at ha
    simp only [Commonware.Std.FnSt.run'_eq, Commonware.Std.FnSt.call_ofParts,
      Commonware.Std.FnSt.mkPlain1_callWith_nil, Commonware.Std.FnSt.mkPlain1_drop, bind_assoc,
      pure_bind, coF, closure_eq, core.slice.iter.IterMut.back_eq, core.slice.iter.IterMut.put]
    obtain ⟨ha1, ha2⟩ := M.always_bind.mp ha
    refine ⟨M.always_bind.mpr ⟨ha1, fun a w1 hr => M.always_pure.mpr (ha1.result_ok hr)⟩,
      fun s' w'' hr => ?_⟩
    rw [M.result_bind] at hr
    cases hp : (putChunk st x).result w' with
    | ok b w1 =>
      obtain ⟨r, o⟩ := b
      simp only [hp, M.result_pure, Outcome.ok.injEq, Sum.inl.injEq] at hr
      obtain ⟨rfl, rfl⟩ := hr
      have hset : a.set! pos x = a := by
        rw [← hxe]
        simp only [Array.set!_eq_setIfInBounds, Array.setIfInBounds, hlt, dite_true]
        exact Array.set_getElem_self hlt
      refine ⟨rfl, rfl, hset, ⟨_, rfl⟩, ?_⟩
      simpa [hset] using ha2 (r, o) w1 hp
    | panic => simp [hp] at hr
    | ub => simp [hp] at hr
    | crash w1 => simp [hp] at hr
    | div => simp [hp] at hr

theorem always_for_each_single (x : IoBufMut) (out : IoBufMut) {V : World → Prop} {w : World}
    (h : (putAll out [x]).Always V w) :
    (IoBufsMut.for_each_chunk_mut'lend ⟨.Single x⟩ (coF out)).Always V w := by
  unfold IoBufsMut.for_each_chunk_mut'lend
  simp only [Commonware.Std.FnSt.run'_eq, Commonware.Std.FnSt.mkPlain1_call,
    Commonware.Std.FnSt.mkPlain1_drop, Commonware.Std.FnSt.mkPlain1_state, bind_assoc, pure_bind,
    coF, closure_eq, Commonware.Std.FnSt.drop_glue_eq]
  simp only [putAll] at h
  obtain ⟨h1, h2⟩ := M.always_bind.mp h
  exact M.always_bind.mpr ⟨h1, fun a w1 hr => M.always_pure.mpr (h1.result_ok hr)⟩

/-- `for_each_chunk_mut` with the callable of `coalesce` passes through the worlds the copy of
the chunks passes through. -/
theorem always_for_each (b : IoBufsMut) (out : IoBufMut) {V : World → Prop} {w : World}
    (h : (putAll out (chunkMuts b)).Always V w) :
    (IoBufsMut.for_each_chunk_mut'lend b (coF out)).Always V w := by
  obtain ⟨inner⟩ := b
  cases inner with
  | Single x => exact always_for_each_single x out h
  | Pair a => exact always_for_each_pair a out h
  | Triple a => exact always_for_each_triple a out h
  | Chunked d => exact always_for_each_chunked d out h

/-- Every world of the drop of the chunks `l` in order differs from `w0` only in `fp`, when `fp`
holds their cells. -/
theorem dropAll_muts_always {fp : List Nat} {w0 : World} (l : List IoBufMut) :
    ∀ {w : World} {hs : List Handle}, Bufs w (l.map .mut ++ hs) → Stays fp w0 w →
      (∀ c ∈ foot w (l.map .mut), c ∈ fp) →
      (Commonware.Std.dropAll l).Always (Stays fp w0) w := by
  induction l with
  | nil =>
    intro w hs _ h0 _
    simp only [Commonware.Std.dropAll]
    exact M.always_pure.mpr h0
  | cons x l ih =>
    intro w hs hb h0 hf
    simp only [Commonware.Std.dropAll]
    have hfx : ∀ c ∈ foot w [.mut x], c ∈ fp := fun c hc => hf c (by
      rw [List.map_cons, foot_cons_eq]
      rw [foot_cons_eq, foot_nil, List.append_nil] at hc
      exact List.mem_append_left _ hc)
    have hm : (core.mem.drop_glue x).Always (Stays fp w0) w :=
      (drop_mut_always x hb).mono fun _ h => h0.trans (h.mono hfx)
    refine M.always_bind.mpr ⟨hm, fun _ w1 hr => ?_⟩
    obtain ⟨hb1, hk1, -⟩ := wp_ok_of_result (drop_mut hb) hr
    refine ih hb1 (hm.result_ok hr) fun c hc => ?_
    have hfe : foot w1 (l.map .mut) = foot w (l.map .mut) :=
      foot_keeps (bufs_append_left (forget hb))
        (keeps_sub hk1 fun _ hy => List.mem_append_left _ hy)
    rw [hfe] at hc
    exact hf c (by rw [List.map_cons, foot_cons_eq]; exact List.mem_append_right _ hc)

theorem muts_len_read (b : IoBufsMut) : (IoBufsMut.len b).Within (BufIn []) := by
  rw [muts_len_eq_remaining]
  obtain ⟨inner⟩ := b
  cases inner with
  | Single x => rw [muts_remaining_single]; exact M.within_pure _
  | Pair a => unfold IoBufsMut.Buf.remaining; within_walk
  | Triple a => unfold IoBufsMut.Buf.remaining; within_walk
  | Chunked d =>
    rw [muts_remaining_chunked]
    exact fold_map_within d.items _ (fun x => x.len) muts_remaining_closure_eq _ satAdd
      saturating_add_eq_sat _


/-- Every world of the copy path differs from the start only in the cells of the chunks of `b`,
new cells and the oracle position. -/
theorem copy_always {w : World} {b : IoBufsMut} {hs : List Handle}
    (hb : Bufs w (.muts b :: hs)) : (copyPath b).Always (Stays (foot w [.muts b]) w) w := by
  obtain ⟨vs, hmapM, -, hlen⟩ := view_muts_chunks hb
  obtain ⟨hbs, hcanon⟩ := muts_iff.mp hb
  unfold copyPath
  refine M.always_bind_of_wp (always_stays_read (muts_len_read b) _ w)
    (Q := { ok := fun n w' => w' = w ∧ n.val.toNat = min ((chunkMuts b).map len).sum satMax
            panic := True, crash := fun _ => True, div := True })
    (by rw [muts_len_eq_remaining]; exact wp_muts_remaining hcanon fun n hn => ⟨rfl, hn⟩) ?_
  rintro n w' ⟨hw', hn⟩
  rw [hw']
  have hnil : ∀ c ∈ foot w [], c ∈ foot w [.muts b] := fun c hc => by simp [foot_nil] at hc
  refine M.always_bind_of_wp ((with_capacity_always n hbs).mono fun _ h => h.mono hnil)
    (Q := { ok := fun out w1 => (Bufs w1 (.mut out :: (mutsH b ++ hs)) ∧ len out = 0
              ∧ cap out = n.val.toNat ∧ n.val.toNat < 2 ^ 63
              ∧ Keeps (foot w (mutsH b ++ hs)) w w1 ∧ Unmoved (mutsH b ++ hs) w w1)
              ∧ FootFrom (foot w []) w w1 [.mut out] ∧ Stays (foot w []) w w1
            panic := True, crash := fun _ => True, div := True })
    (wp_mono (wp_and (with_capacity n hbs)
      (wp_and (with_capacity_fresh n w) (with_capacity_stays n w)))
      (fun _ _ h => ⟨h.1, h.2.1, h.2.2⟩) (fun _ => trivial) (fun _ _ => trivial)
      (fun _ => trivial)) ?_
  rintro out w1 ⟨⟨hb1, hl0, hcap, hlt, hk1, hu1⟩, hf1, hs1⟩
  have hs1' : Stays (foot w [.muts b]) w w1 := hs1.mono hnil
  have hvs1 : ((chunkMuts b).mapM fun x => viewBytes w1 (Handle.mut x).h) = some vs := by
    rw [← hmapM]
    apply mapM_congr
    intro y hy
    exact viewBytes_of_view_mut (hu1 _ (List.mem_append_left _ (List.mem_map_of_mem hy)))
  have hle : len out + vs.flatten.length ≤ cap out := by
    rw [hl0, hcap, hlen, hn]; simp only [satMax] at hn ⊢; omega
  have hmemb : ∀ x ∈ chunkMuts b, Handle.mut x ∈ mutsH b ++ hs :=
    fun x hx => List.mem_append_left _ (List.mem_map_of_mem hx)
  have hnew : ∀ c ∈ foot w1 [.mut out], c ∈ foot w [.muts b] ∨ w.cells.length ≤ c :=
    fun c hc => (hf1 c hc).imp_left fun h => by simp [foot_nil] at h
  have hm := always_for_each b out (putAll_always (chunkMuts b) out w1 hb1 hmemb hs1' hnew)
  have hw := wp_for_each b out
    (Q := { ok := fun r w2 => r.2.1 = b ∧ Bufs w2 (.mut r.2.2.state :: (mutsH b ++ hs))
              ∧ Keeps (foot w1 (mutsH b ++ hs)) w1 w2
            panic := True, crash := fun _ => True, div := True })
    (wp_mono (putAll_spec (chunkMuts b) out w1 vs hb1 hmemb hvs1 hle)
      (fun o w2 h => ⟨rfl, h.1, h.2.2.2.2.1⟩) (fun h => h.elim) (fun _ h => h.elim)
      (fun h => h.elim))
  refine M.always_bind.mpr ⟨hm, fun r w2 hr => ?_⟩
  obtain ⟨hr1, hb2, hk2⟩ := wp_ok_of_result hw hr
  have hs2 := hm.result_ok hr
  obtain ⟨u, t14, t15⟩ := r
  dsimp only at hr1 hb2 hk2 ⊢
  subst hr1
  have hb2' : Bufs w2 ((chunkMuts t14).map .mut ++ .mut t15.state :: hs) :=
    perm hb2 List.perm_middle.symm
  have hmd := dropAll_muts_always (chunkMuts t14) hb2' hs2 fun c hc => by
    have hbm : Bufs w (mutsH t14) := bufs_append_left hbs
    have hk01 : Keeps (foot w (mutsH t14)) w w1 :=
      keeps_sub hk1 fun _ hx => List.mem_append_left _ hx
    have hb1m : Bufs w1 (mutsH t14) := bufs_append_left (forget hb1)
    have hk12 : Keeps (foot w1 (mutsH t14)) w1 w2 :=
      keeps_sub hk2 fun _ hx => List.mem_append_left _ hx
    have h2 : foot w2 (mutsH t14) = foot w (mutsH t14) := by
      rw [foot_keeps hb1m hk12, foot_keeps hbm hk01]
    rw [foot_muts_one]
    exact h2 ▸ hc
  replace hmd := (mem_drop_glue_muts_parts t14).always hmd
    (wp_mono (dropAll_muts _ hb2') (fun _ _ _ => trivial) id (fun _ h => h.elim) fun h => h.elim)
  exact M.always_bind.mpr ⟨hmd, fun _ w3 hr3 => M.always_pure.mpr (hmd.result_ok hr3)⟩

/--
`coalesce_always` of `Std/BufferLawsAlways.lean` over the generated code: every world the call
passes through differs from the start only in the cells of the chunks of `b`, new cells and the
oracle position.
Premise: `b` is valid with `hs`.
Outcomes: all, each with every visited world as stated.
-/
theorem coalesce_always {w : World} {hs : List Handle} (b : IoBufsMut)
    (hb : Bufs w (.muts b :: hs)) :
    (IoBufsMut.coalesce b).Always (Stays (foot w [.muts b]) w) w := by
  obtain ⟨inner⟩ := b
  cases inner with
  | Single x => rw [coalesce_single]; exact M.always_pure.mpr (stays_refl _ w)
  | Pair a => rw [coalesce_pair]; exact copy_always hb
  | Triple a => rw [coalesce_triple]; exact copy_always hb
  | Chunked d => rw [coalesce_chunked]; exact copy_always hb

/--
`coalesce_stays` of `Std/BufferLawsGuar.lean` over the generated code: a return changes no cell
that existed outside the cells of the chunks of `b`, and nothing but cells and the oracle
position.
Premise: `b` is valid with `hs`.
Outcomes: ok as stated (`coalesce_always` at the end world). No UB (`coalesce_full`). The post
allows the others.
-/
theorem coalesce_stays (b : IoBufsMut) (w : World) {hs : List Handle}
    (hb : Bufs w (.muts b :: hs)) :
    wp (IoBufsMut.coalesce b) (staysPost (foot w [.muts b]) w) w := by
  have hw := coalesce_full hb
  have ha := coalesce_always b hb
  unfold wp at hw ⊢
  cases hr : (IoBufsMut.coalesce b).result w with
  | ok m w' => exact ha.result_ok hr
  | panic => trivial
  | ub => rw [hr] at hw; exact hw.elim
  | crash w' => trivial
  | div => trivial

end Commonware.LawProof
