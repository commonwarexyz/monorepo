import Commonware.LawProof.Coalesce
import Commonware.LawProof.BufsLen

/-!
# `IoBufs::coalesce` over the generated `bufs.rs`

`coalesce` hands back the only chunk of a one-chunk list. Otherwise it asks `with_capacity`
for a buffer of `remaining()` bytes, copies every chunk into it through `for_each_chunk`
(`as_ref` of the chunk, skipped when empty, then `put_slice`), freezes it and drops the list,
which drops each chunk.

```text
 Single x       x
 more chunks    remaining   with_capacity       put_slice(as_ref(chunk))   freeze   drop
                sum         panics from 2 ^ 63  per nonempty chunk                  each chunk
```

The result is valid with the handles `hs` the caller holds and shows the bytes of the list
(`coalesce_bufs_full`). The chunks may share their storage with handles of `hs`, so the drop
of the list spares those (`Spared`: a shared count may move) and keeps their bytes.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-! ## The walk of `for_each_chunk` with the callable of `coalesce` -/

/-- The callable of `IoBufs::coalesce`: its state is the buffer the chunks are copied into. -/
abbrev CoB := Commonware.Std.FnSt IoBufMut (IoBufMut → Array U8 → M (Unit × IoBufMut))

/-- The callable of `coalesce` with the buffer `out`. -/
def coB (out : IoBufMut) : CoB :=
  Commonware.Std.FnSt.mkPlain1 (fun s_ => IoBufs.coalesce.closure_0 s_) out

/-- One chunk of the walk: its readable bytes, copied into `out` unless there are none. -/
def putChunkB (out : IoBufMut) (x : IoBuf) : M IoBufMut := do
  let a ← core.convert.AsRef.as_ref (Self := IoBuf) (T := Array U8) x
  if (a.size == 0) = true then pure out
  else do
    let (_, o) ← bytes.buf.buf_mut.BufMut.put_slice (Self := IoBufMut) out a
    pure o

/-- The chunks `l` copied into `out` in order. -/
def putAllB : IoBufMut → List IoBuf → M IoBufMut
  | out, [] => pure out
  | out, x :: l => do
    let o ← putChunkB out x
    putAllB o l

/-- What the walk must establish for the post `Q` of `for_each_chunk`: the callable it hands
back holds the buffer the copy ended with. -/
def loopPostB (Q : Post (Unit × CoB)) : Post IoBufMut :=
  Q.withOk fun o w' => Q.ok ((), coB o) w'

theorem array_into_iter (a : Array IoBuf) :
    (letI : core.iter.traits.collect.IntoIterator (Array IoBuf) :=
      core.iter.traits.collect.IntoIterator.ofRef
    core.iter.traits.collect.IntoIterator.into_iter a) =
      (pure ⟨a.toList⟩ : M (core.slice.iter.Iter IoBuf)) := rfl

theorem slice_iter_next (it : core.slice.iter.Iter IoBuf) :
    core.iter.traits.iterator.Iterator.next it = pure (it.rest.head?, ⟨it.rest.tail⟩) := rfl

theorem deque_into_iter (d : alloc.collections.vec_deque.VecDeque IoBuf alloc.alloc.Global) :
    (letI : core.iter.traits.collect.IntoIterator
        (alloc.collections.vec_deque.VecDeque IoBuf alloc.alloc.Global) :=
      core.iter.traits.collect.IntoIterator.ofRef
    core.iter.traits.collect.IntoIterator.into_iter d) =
      (pure ⟨d.items⟩ : M (alloc.collections.vec_deque.iter.Iter IoBuf)) := rfl

theorem deque_iter_next (it : alloc.collections.vec_deque.iter.Iter IoBuf) :
    core.iter.traits.iterator.Iterator.next it = pure (it.items.head?, ⟨it.items.tail⟩) := rfl

theorem wp_eachB_single (x : IoBuf) (out : IoBufMut) {Q : Post (Unit × CoB)} {w : World}
    (h : wp (putAllB out [x]) (loopPostB Q) w) :
    wp (IoBufs.for_each_chunk'lend ⟨.Single x⟩ (coB out)) Q w := by
  unfold IoBufs.for_each_chunk'lend
  simp only [pure_bind]
  simp only [putAllB, putChunkB, bind_assoc] at h
  rw [wp_bind] at h ⊢
  refine wp_mono h ?_ id (fun _ => id) id
  intro c w'' hc
  simp only [Post.bind_ok, core.slice.Slice.is_empty_eq, pure_bind] at hc ⊢
  by_cases hz : (c.size == 0) = true
  · rw [if_pos hz, pure_bind] at hc
    rw [if_pos hz]
    simp only [putAllB, wp_pure, loopPostB, Post.withOk, Commonware.Std.FnSt.drop_glue_eq, coB,
      Commonware.Std.FnSt.mkPlain1_state, Commonware.Std.FnSt.mkPlain1_drop, pure_bind] at hc ⊢
    exact hc
  · rw [if_neg hz, bind_assoc] at hc
    rw [if_neg hz]
    simp only [Commonware.Std.FnSt.run_eq, coB, Commonware.Std.FnSt.mkPlain1_call,
      Commonware.Std.FnSt.mkPlain1_state, Commonware.Std.FnSt.mkPlain1_drop,
      IoBufs.coalesce.closure_0, bind_assoc, pure_bind]
    rw [wp_bind] at hc ⊢
    refine wp_mono hc ?_ id (fun _ => id) id
    rintro ⟨r, o⟩ w3 ho
    simp only [Post.bind_ok, pure_bind, putAllB, wp_pure, loopPostB, Post.withOk,
      Commonware.Std.FnSt.drop_glue_eq] at ho ⊢
    exact ho

theorem wp_eachB_pair (a : Array IoBuf) (out : IoBufMut) {Q : Post (Unit × CoB)} {w : World}
    (h : wp (putAllB out a.toList) (loopPostB Q) w) :
    wp (IoBufs.for_each_chunk'lend ⟨.Pair a⟩ (coB out)) Q w := by
  unfold IoBufs.for_each_chunk'lend
  simp only [array_into_iter, pure_bind]
  refine wp_rustLoop_variant
    (Inv := fun s w' => s.1.callWith = (coB out).callWith ∧ s.1.drop = (coB out).drop ∧
      wp (putAllB s.1.state s.2.rest) (loopPostB Q) w')
    (measure := fun s _ => s.2.rest.length) ?_ ⟨rfl, rfl, h⟩
  rintro ⟨⟨call, st, dr⟩, ⟨rest⟩⟩ w' ⟨hcall, hdr, hw⟩
  simp only at hcall hdr hw
  subst hcall hdr
  simp only [slice_iter_next, pure_bind]
  cases rest with
  | nil =>
    simp only [List.head?_nil, List.tail_nil, Commonware.Std.FnSt.drop_glue_eq, coB,
      Commonware.Std.FnSt.mkPlain1_drop, pure_bind, wp_pure, Post.loop_ok_inr]
    simp only [putAllB, wp_pure, loopPostB, Post.withOk, coB] at hw
    exact hw
  | cons x rest =>
    simp only [List.head?_cons, List.tail_cons]
    simp only [putAllB, putChunkB, bind_assoc] at hw
    rw [wp_bind] at hw ⊢
    refine wp_mono hw ?_ id (fun _ => id) id
    intro c w'' hc
    simp only [Post.bind_ok, core.slice.Slice.is_empty_eq, pure_bind] at hc ⊢
    by_cases hz : (c.size == 0) = true
    · rw [if_pos hz, pure_bind] at hc
      rw [if_pos hz, wp_pure, Post.loop_ok_inl]
      exact ⟨⟨by first | rfl | trivial, by first | rfl | trivial, hc⟩, by simp⟩
    · rw [if_neg hz, bind_assoc] at hc
      rw [if_neg hz]
      simp only [Commonware.Std.FnSt.run_eq, coB, Commonware.Std.FnSt.mkPlain1_callWith_nil,
        Commonware.Std.FnSt.mkPlain1_drop, Commonware.Std.FnSt.call_ofParts,
        IoBufs.coalesce.closure_0, bind_assoc, pure_bind]
      rw [wp_bind] at hc ⊢
      refine wp_mono hc ?_ id (fun _ => id) id
      rintro ⟨r, o⟩ w3 ho
      simp only [Post.bind_ok, pure_bind, wp_pure, Post.loop_ok_inl] at ho ⊢
      exact ⟨⟨by first | rfl | trivial, by first | rfl | trivial, ho⟩, by simp⟩


theorem wp_eachB_triple (a : Array IoBuf) (out : IoBufMut) {Q : Post (Unit × CoB)} {w : World}
    (h : wp (putAllB out a.toList) (loopPostB Q) w) :
    wp (IoBufs.for_each_chunk'lend ⟨.Triple a⟩ (coB out)) Q w := by
  unfold IoBufs.for_each_chunk'lend
  simp only [array_into_iter, pure_bind]
  refine wp_rustLoop_variant
    (Inv := fun s w' => s.1.callWith = (coB out).callWith ∧ s.1.drop = (coB out).drop ∧
      wp (putAllB s.1.state s.2.rest) (loopPostB Q) w')
    (measure := fun s _ => s.2.rest.length) ?_ ⟨rfl, rfl, h⟩
  rintro ⟨⟨call, st, dr⟩, ⟨rest⟩⟩ w' ⟨hcall, hdr, hw⟩
  simp only at hcall hdr hw
  subst hcall hdr
  simp only [slice_iter_next, pure_bind]
  cases rest with
  | nil =>
    simp only [List.head?_nil, List.tail_nil, Commonware.Std.FnSt.drop_glue_eq, coB,
      Commonware.Std.FnSt.mkPlain1_drop, pure_bind, wp_pure, Post.loop_ok_inr]
    simp only [putAllB, wp_pure, loopPostB, Post.withOk, coB] at hw
    exact hw
  | cons x rest =>
    simp only [List.head?_cons, List.tail_cons]
    simp only [putAllB, putChunkB, bind_assoc] at hw
    rw [wp_bind] at hw ⊢
    refine wp_mono hw ?_ id (fun _ => id) id
    intro c w'' hc
    simp only [Post.bind_ok, core.slice.Slice.is_empty_eq, pure_bind] at hc ⊢
    by_cases hz : (c.size == 0) = true
    · rw [if_pos hz, pure_bind] at hc
      rw [if_pos hz, wp_pure, Post.loop_ok_inl]
      exact ⟨⟨by first | rfl | trivial, by first | rfl | trivial, hc⟩, by simp⟩
    · rw [if_neg hz, bind_assoc] at hc
      rw [if_neg hz]
      simp only [Commonware.Std.FnSt.run_eq, coB, Commonware.Std.FnSt.mkPlain1_callWith_nil,
        Commonware.Std.FnSt.mkPlain1_drop, Commonware.Std.FnSt.call_ofParts,
        IoBufs.coalesce.closure_0, bind_assoc, pure_bind]
      rw [wp_bind] at hc ⊢
      refine wp_mono hc ?_ id (fun _ => id) id
      rintro ⟨r, o⟩ w3 ho
      simp only [Post.bind_ok, pure_bind, wp_pure, Post.loop_ok_inl] at ho ⊢
      exact ⟨⟨by first | rfl | trivial, by first | rfl | trivial, ho⟩, by simp⟩


theorem wp_eachB_chunked (d : alloc.collections.vec_deque.VecDeque IoBuf alloc.alloc.Global)
    (out : IoBufMut) {Q : Post (Unit × CoB)} {w : World}
    (h : wp (putAllB out d.items) (loopPostB Q) w) :
    wp (IoBufs.for_each_chunk'lend ⟨.Chunked d⟩ (coB out)) Q w := by
  unfold IoBufs.for_each_chunk'lend
  simp only [deque_into_iter, pure_bind]
  refine wp_rustLoop_variant
    (Inv := fun s w' => s.1.callWith = (coB out).callWith ∧ s.1.drop = (coB out).drop ∧
      wp (putAllB s.1.state s.2.items) (loopPostB Q) w')
    (measure := fun s _ => s.2.items.length) ?_ ⟨rfl, rfl, h⟩
  rintro ⟨⟨call, st, dr⟩, ⟨rest⟩⟩ w' ⟨hcall, hdr, hw⟩
  simp only at hcall hdr hw
  subst hcall hdr
  simp only [deque_iter_next, pure_bind]
  cases rest with
  | nil =>
    simp only [List.head?_nil, List.tail_nil, Commonware.Std.FnSt.drop_glue_eq, coB,
      Commonware.Std.FnSt.mkPlain1_drop, pure_bind, wp_pure, Post.loop_ok_inr]
    simp only [putAllB, wp_pure, loopPostB, Post.withOk, coB] at hw
    exact hw
  | cons x rest =>
    simp only [List.head?_cons, List.tail_cons]
    simp only [putAllB, putChunkB, bind_assoc] at hw
    rw [wp_bind] at hw ⊢
    refine wp_mono hw ?_ id (fun _ => id) id
    intro c w'' hc
    simp only [Post.bind_ok, core.slice.Slice.is_empty_eq, pure_bind] at hc ⊢
    by_cases hz : (c.size == 0) = true
    · rw [if_pos hz, pure_bind] at hc
      rw [if_pos hz, wp_pure, Post.loop_ok_inl]
      exact ⟨⟨by first | rfl | trivial, by first | rfl | trivial, hc⟩, by simp⟩
    · rw [if_neg hz, bind_assoc] at hc
      rw [if_neg hz]
      simp only [Commonware.Std.FnSt.run_eq, coB, Commonware.Std.FnSt.mkPlain1_callWith_nil,
        Commonware.Std.FnSt.mkPlain1_drop, Commonware.Std.FnSt.call_ofParts,
        IoBufs.coalesce.closure_0, bind_assoc, pure_bind]
      rw [wp_bind] at hc ⊢
      refine wp_mono hc ?_ id (fun _ => id) id
      rintro ⟨r, o⟩ w3 ho
      simp only [Post.bind_ok, pure_bind, wp_pure, Post.loop_ok_inl] at ho ⊢
      exact ⟨⟨by first | rfl | trivial, by first | rfl | trivial, ho⟩, by simp⟩


/-- `for_each_chunk` with the callable of `coalesce` copies the chunks in order into `out`. -/
theorem wp_for_eachB (b : IoBufs) (out : IoBufMut) {Q : Post (Unit × CoB)} {w : World}
    (h : wp (putAllB out (chunkBufs b)) (loopPostB Q) w) :
    wp (IoBufs.for_each_chunk'lend b (coB out)) Q w := by
  obtain ⟨inner⟩ := b
  cases inner with
  | Single x => exact wp_eachB_single x out h
  | Pair a => exact wp_eachB_pair a out h
  | Triple a => exact wp_eachB_triple a out h
  | Chunked d => exact wp_eachB_chunked d out h

/-! ## The copy of the chunks -/

theorem viewBytes_of_view_buf {w w' : World} {x : IoBuf}
    (h : view w' (.buf x) = view w (.buf x)) :
    viewBytes w' (Handle.buf x).h = viewBytes w (Handle.buf x).h := by
  rw [view_single w' (h := .buf x) trivial, view_single w (h := .buf x) trivial] at h
  cases h1 : viewBytes w' (Handle.buf x).h <;> cases h2 : viewBytes w (Handle.buf x).h <;>
    simp_all

/-- The copy of the chunks `l` into `out`, each among the handles `ks` valid with `out`, when
`out` has room for their bytes: `out` shows its bytes and theirs after them, and `ks` keep their
cells and bytes. Outcomes: ok only. -/
theorem putAllB_spec {ks : List Handle} : ∀ (l : List IoBuf) (out : IoBufMut) (w : World)
    (vs : List (List U8)), Bufs w (.mut out :: ks) → (∀ x ∈ l, Handle.buf x ∈ ks) →
    (l.mapM fun x => viewBytes w (Handle.buf x).h) = some vs →
    len out + vs.flatten.length ≤ cap out →
    wp (putAllB out l)
      { ok := fun o w' => Bufs w' (.mut o :: ks)
          ∧ view w' (.mut o) = (view w (.mut out)).map (· ++ vs.flatten.toArray)
          ∧ len o = len out + vs.flatten.length ∧ cap o = cap out
          ∧ Keeps (foot w ks) w w' ∧ Unmoved ks w w' } w
  | [], out, w, vs, hb, _, hv, _ => by
    simp only [List.mapM_nil] at hv
    cases hv
    simp only [putAllB, wp_pure]
    refine ⟨hb, ?_, ?_, by first | rfl | trivial, keeps_refl _ _, fun _ _ => rfl⟩
    · cases view w (.mut out) <;> simp
    · simp
  | x :: l, out, w, vs, hb, hmem, hv, hle => by
    obtain ⟨v, vs', hvx, hvl, rfl⟩ : ∃ v vs', viewBytes w (Handle.buf x).h = some v ∧
        (l.mapM fun x => viewBytes w (Handle.buf x).h) = some vs' ∧ vs = v :: vs' := by
      simp only [List.mapM_cons] at hv
      cases h1 : viewBytes w (Handle.buf x).h <;>
        cases h2 : (l.mapM fun x => viewBytes w (Handle.buf x).h) <;> simp_all
    have hbx : Bufs w [.buf x] :=
      bufs_of_mem hb (List.mem_cons_of_mem _ (hmem x (List.mem_cons_self ..)))
    have hva : view w (.buf x) = some v.toArray := by
      rw [view_single w (h := .buf x) trivial, hvx]; rfl
    have hcap := mut_cap_le hb
    have hmem' : ∀ y ∈ l, Handle.buf y ∈ ks := fun y hy => hmem y (List.mem_cons_of_mem _ hy)
    simp only [putAllB, putChunkB, bind_assoc]
    rw [wp_bind]
    refine wp_mono (buf_as_ref hbx) ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
    rintro a w0 ⟨hw0, ha⟩
    rw [hw0]
    rw [hva] at ha
    cases ha
    simp only [Post.bind_ok]
    by_cases hz : (v.toArray.size == 0) = true
    · -- An empty chunk: nothing is copied.
      have hv0 : v = [] := by simpa using hz
      subst hv0
      rw [if_pos hz, pure_bind]
      refine wp_mono (putAllB_spec l out w vs' hb hmem' hvl (by simpa using hle)) ?_
        (fun h => h) (fun _ h => h) (fun h => h)
      rintro o w' ⟨h1, h2, h3, h4, h5, h6⟩
      exact ⟨h1, by simpa using h2, by simpa using h3, h4, h5, h6⟩
    · rw [if_neg hz, bind_assoc, wp_bind]
      have hlt : v.toArray.size < 2 ^ 63 := by
        simp only [List.flatten_cons, List.length_append, List.size_toArray] at hle ⊢
        unfold isizeMax at hcap
        omega
      refine wp_mono (put_slice _ hb hlt) ?_ ?_ (fun _ h => h.elim) (fun h => h.elim)
      · rintro ⟨r, o⟩ w1 ⟨hb1, hv1, hl1, hc1, hk1, hu1⟩
        dsimp only at hb1 hv1 hl1 hc1
        simp only [Post.bind_ok, pure_bind]
        have hvl1 : (l.mapM fun x => viewBytes w1 (Handle.buf x).h) = some vs' := by
          rw [← hvl]
          apply mapM_congr
          intro y hy
          exact viewBytes_of_view_buf (hu1 _ (hmem' y hy))
        have hle1 : len o + vs'.flatten.length ≤ cap o := by
          simp only [List.flatten_cons, List.length_append, List.size_toArray] at hle hl1
          omega
        refine wp_mono (putAllB_spec l o w1 vs' hb1 hmem' hvl1 hle1) ?_ (fun h => h)
          (fun _ h => h) (fun h => h)
        rintro o' w2 ⟨hb2, hv2, hl2, hc2, hk2, hu2⟩
        refine ⟨hb2, ?_, ?_, hc2.trans hc1, keeps_trans_foot hk1 hk2,
          fun h hh => (hu2 h hh).trans (hu1 h hh)⟩
        · rw [hv2, hv1]
          cases view w (.mut out) <;> simp [Array.append_assoc]
        · simp only [List.flatten_cons, List.length_append, List.size_toArray] at hl1 ⊢
          omega
      · intro hp
        simp only [List.flatten_cons, List.length_append, List.size_toArray] at hle hp
        omega

/-- The path of `coalesce` for more than one chunk, as generated. -/
def copyPathB (b : IoBufs) : M IoBuf := do
  let n ← bytes.buf.buf_impl.Buf.remaining (Self := IoBufs) b
  let out ← IoBufMut.with_capacity n
  let x ← IoBufs.for_each_chunk'lend b (coB out)
  let ret ← IoBufMut.freeze x.2.state
  core.mem.drop_glue b
  pure ret

/-- `IoBufs::coalesce` hands back the only chunk of a one-chunk list. -/
theorem coalesce_bufs_single (x : IoBuf) : IoBufs.coalesce ⟨.Single x⟩ = pure x := by
  unfold IoBufs.coalesce
  simp only [pure_bind, ite_true]

theorem coalesce_pairB (a : Array IoBuf) :
    IoBufs.coalesce ⟨.Pair a⟩ = copyPathB ⟨.Pair a⟩ := by
  unfold IoBufs.coalesce copyPathB
  simp only [Commonware.Std.FnSt.lends_eq, pure_bind, Bool.false_eq_true, ite_false]
  rfl

theorem coalesce_tripleB (a : Array IoBuf) :
    IoBufs.coalesce ⟨.Triple a⟩ = copyPathB ⟨.Triple a⟩ := by
  unfold IoBufs.coalesce copyPathB
  simp only [Commonware.Std.FnSt.lends_eq, pure_bind, Bool.false_eq_true, ite_false]
  rfl

theorem coalesce_chunkedB (d : alloc.collections.vec_deque.VecDeque IoBuf alloc.alloc.Global) :
    IoBufs.coalesce ⟨.Chunked d⟩ = copyPathB ⟨.Chunked d⟩ := by
  unfold IoBufs.coalesce copyPathB
  simp only [Commonware.Std.FnSt.lends_eq, pure_bind, Bool.false_eq_true, ite_false]
  rfl

theorem mem_drop_glue_bufs_parts (b : IoBufs) :
    Commonware.Std.DropsEach (core.mem.drop_glue b) (chunkBufs b) := drop_glue_bufs_parts b

/-- The copy path of `coalesce`: one new `IoBuf` with the readable bytes of `b`, the chunks
dropped. Premise: `b` is valid with `hs`. Outcomes: ok as stated, or a panic of `with_capacity`
when the readable bytes are `2 ^ 63` or more. No UB, crash or divergence. -/
theorem copy_fullB {w : World} {b : IoBufs} {hs : List Handle} (hb : Bufs w (.bufs b :: hs)) :
    wp (copyPathB b)
      { ok := fun m w' => Bufs w' (.buf m :: hs) ∧ view w' (.buf m) = view w (.bufs b)
          ∧ Spared hs w w' ∧ Unmoved hs w w'
        panic := ∃ v, view w (.bufs b) = some v ∧ 2 ^ 63 ≤ v.size } w := by
  obtain ⟨hbs, hcanon⟩ := bufs_iff.mp hb
  obtain ⟨vs, hmapM, hlen⟩ := mapM_views (chunkBufs b) hbs
  have hview : view w (.bufs b) = some vs.flatten.toArray := by
    show ((chunkBufs b).mapM fun x => viewBytes w (Handle.buf x).h).map _ = _
    rw [hmapM]
    rfl
  have hin : ∀ x ∈ hs, x ∈ bufsH b ++ hs := fun _ hx => List.mem_append_right _ hx
  unfold copyPathB
  rw [wp_bind]
  refine wp_remaining hcanon fun n hn => ?_
  simp only [satMax] at hn
  simp only [Post.bind_ok]
  rw [wp_bind]
  by_cases hbig : 2 ^ 63 ≤ ((chunkBufs b).map blen).sum
  · rw [wp_with_capacity_big (by omega)]
    exact ⟨_, hview, by simp only [List.size_toArray, hlen]; omega⟩
  have hn' : n.val.toNat = ((chunkBufs b).map blen).sum := by omega
  refine wp_mono (with_capacity n hbs) ?_ (fun h => absurd (by omega) h) (fun _ h => h.elim)
    (fun h => h.elim)
  rintro out w1 ⟨hb1, hl0, hcap, -, hk1, hu1⟩
  simp only [Post.bind_ok]
  rw [wp_bind]
  have hvs1 : ((chunkBufs b).mapM fun x => viewBytes w1 (Handle.buf x).h) = some vs := by
    rw [← hmapM]
    apply mapM_congr
    intro y hy
    exact viewBytes_of_view_buf (hu1 _ (List.mem_append_left _ (List.mem_map_of_mem hy)))
  have hle : len out + vs.flatten.length ≤ cap out := by rw [hl0, hcap, hlen, hn']; omega
  refine wp_for_eachB b out (wp_mono (putAllB_spec (chunkBufs b) out w1 vs hb1
    (fun x hx => List.mem_append_left _ (List.mem_map_of_mem hx)) hvs1 hle) ?_
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim))
  rintro o w2 ⟨hb2, hv2, -, -, hk2, hu2⟩
  simp only [loopPostB, Post.withOk, Post.bind_ok, coB, Commonware.Std.FnSt.mkPlain1_state]
  rw [wp_bind]
  refine wp_mono (freeze hb2) ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro y w3 ⟨hb3, hv3, hk3, hu3⟩
  simp only [Post.bind_ok]
  rw [wp_bind]
  have hb3' : Bufs w3 ((chunkBufs b).map .buf ++ .buf y :: hs) :=
    perm hb3 List.perm_middle.symm
  refine (mem_drop_glue_bufs_parts b).wp (wp_mono (dropAll_bufs (chunkBufs b) hb3') ?_
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim))
  rintro _ w4 ⟨hb4, hsp4, hu4⟩
  simp only [Post.bind_ok, wp_pure]
  obtain ⟨a0, ha0⟩ := Option.isSome_iff_exists.mp (view_isSome hb1)
  have ha0s : a0 = #[] := Array.eq_empty_of_size_eq_zero (by rw [view_size hb1 ha0, hl0])
  have hk : Keeps (foot w hs) w w3 :=
    keeps_trans_foot (keeps_trans_foot (keeps_sub hk1 hin) (keeps_sub hk2 hin))
      (keeps_sub hk3 hin)
  refine ⟨hb4, ?_, (spared_of_keeps hk).trans hsp4.tail, fun h hh =>
    (hu4 h (List.mem_cons_of_mem _ hh)).trans ((hu3 h (hin h hh)).trans
      ((hu2 h (hin h hh)).trans (hu1 h (hin h hh))))⟩
  rw [hu4 _ (List.mem_cons_self ..), hv3, hv2, ha0, ha0s, hview]
  simp

/-! ## The laws of `IoBufs::coalesce` -/

/--
`IoBufs::coalesce` over the generated code: one `IoBuf` with the readable bytes of `b`, and `b`
is consumed.
Premise: `b` is valid with `hs`.
Outcomes: ok with the result valid with `hs` and showing the bytes of `b`, `hs` spared and
showing the same bytes. A panic only when `b` shows `2 ^ 63` bytes or more (`with_capacity` of
the copy path). No UB, crash or divergence.
-/
theorem coalesce_bufs_full {w : World} {b : IoBufs} {hs : List Handle}
    (hb : Bufs w (.bufs b :: hs)) :
    wp (IoBufs.coalesce b)
      { ok := fun m w' => Bufs w' (.buf m :: hs) ∧ view w' (.buf m) = view w (.bufs b)
          ∧ Spared hs w w' ∧ Unmoved hs w w'
        panic := ∃ v, view w (.bufs b) = some v ∧ 2 ^ 63 ≤ v.size } w := by
  obtain ⟨inner⟩ := b
  cases inner with
  | Single x =>
    rw [coalesce_bufs_single, wp_pure]
    obtain ⟨hbs, -⟩ := bufs_iff.mp hb
    exact ⟨hbs, (view_single_bufs w x).symm, spared_refl _ _, fun _ _ => rfl⟩
  | Pair a => rw [coalesce_pairB]; exact copy_fullB hb
  | Triple a => rw [coalesce_tripleB]; exact copy_fullB hb
  | Chunked d => rw [coalesce_chunkedB]; exact copy_fullB hb

/--
`coalesce_bufs_full` for a list of fewer than `2 ^ 63` bytes.
Premises: `b` is valid with `hs` and shows fewer than `2 ^ 63` bytes.
Outcomes: ok only, as stated.
-/
theorem coalesce_bufs_of {w : World} {b : IoBufs} {hs : List Handle}
    (hb : Bufs w (.bufs b :: hs)) (hn : ∀ v, view w (.bufs b) = some v → v.size < 2 ^ 63) :
    wp (IoBufs.coalesce b)
      { ok := fun m w' => Bufs w' (.buf m :: hs) ∧ view w' (.buf m) = view w (.bufs b)
          ∧ Spared hs w w' ∧ Unmoved hs w w' } w :=
  wp_mono (coalesce_bufs_full hb) (fun _ _ h => h)
    (fun ⟨v, hv, hs⟩ => absurd (hn v hv) (by omega)) (fun _ h => h.elim) (fun h => h.elim)

end Commonware.LawProof
