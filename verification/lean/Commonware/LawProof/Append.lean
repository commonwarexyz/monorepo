import Commonware.LawProof.BufsLen

/-!
# `IoBufs::append` over the generated `bufs.rs`

`append(c)` drops an empty `c`. Otherwise it puts an empty `IoBuf::default()` in place,
takes the old chunks, and builds the next shape: an empty single chunk is dropped and `c`
takes its place, else `c` joins at the back (two, three, then a deque from
`VecDeque::with_capacity(4)`). The placeholder is dropped last.

A caller that lends its own place to `append` (`out.append(x)` in a frame with locals to drop)
passes its cleanups as `lent`: they run only if `append` panics. Every law here holds for every
`lent`. Each call of the body under cleanups is taken by `M.wp_unwinding`, which reads no
cleanup, so the laws do not depend on the cleanup lists the extractor writes.

When `append` panics in Rust: only when a buffer it drops (an empty `c`, or an empty single
chunk of `b`) is the last view of a caller's `Bytes::from_owner` owner whose `Drop` panics.
Then the caller's drops run: its chunk list, then its other locals. `Bufs` excludes that
buffer: its decoders read the runtime's own owner type only (`D`, `Vocab.lean`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw.Rep commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-- Dropping a list of `IoBuf`s in order performs cell operations and draws only. -/
theorem dropAll_buf_within [OwnerDropsRun RawBytes.callerOwners]
    : ∀ l : List IoBuf, (Commonware.Std.dropAll l).Within BufEff
  | [] => M.within_pure _
  | x :: l => by
    simp only [Commonware.Std.dropAll]
    exact M.Within.bind (by within_walk) fun _ => dropAll_buf_within l

/-- Dropping a slice of `IoBuf`s performs cell operations and draws only. -/
theorem dropSlice_buf_within [OwnerDropsRun RawBytes.callerOwners]
    (l : List IoBuf) : (Commonware.Std.dropSlice l).Within BufEff :=
  Commonware.Std.within_dropSlice fun _ _ => by within_walk

set_option maxHeartbeats 1000000 in
/-- `IoBufs::append` under the cleanups `lent` of a caller performs cell operations and draws
only, when each cleanup does at every chunk list. The drops on its unwind edges are walked once,
here, and the walk takes them as hypotheses. -/
theorem append_within_lent [OwnerDropsRun RawBytes.callerOwners]
    (b : IoBufs) (c : IoBuf) (lent : List (IoBufs → M Unit))
    (hl : ∀ x, M.AllWithin BufEff (lent.map fun e => e x)) :
    (IoBufs.append b c lent).Within BufEff := by
  have hd := dropAll_buf_within
  have hds := dropSlice_buf_within
  have hc : (core.mem.drop_glue c).Within BufEff := by within_walk
  have ho : ∀ o : Option IoBuf, (core.mem.drop_glue o).Within BufEff := fun o => by
    cases o <;> within_walk
  unfold IoBufs.append
  within_walk_joins
  all_goals exact hl _

/-- `IoBufs::append` performs cell operations and draws only. -/
theorem append_within [OwnerDropsRun RawBytes.callerOwners]
    (b : IoBufs) (c : IoBuf) : (IoBufs.append b c).Within BufEff :=
  append_within_lent b c [] fun _ => trivial

/-- The post of `IoBufs::append` in `Std/BufferLawsOps.lean`, with what the call leaves of the
rest of the world (`append_stays` of `Std/BufferLawsGuar.lean`) and the cells the new chunk
list reaches (`append_fresh`). -/
def appendPost (w : World) (b : IoBufs) (c : IoBuf) (hs : List Handle) : Post (Unit × IoBufs) :=
  { ok := fun r w' => (Bufs w' (.bufs r.2 :: hs)
      ∧ view w' (.bufs r.2) = (view w (.bufs b)).bind (fun x => (view w (.buf c)).map (x ++ ·))
      ∧ Spared hs w w' ∧ Unmoved hs w w')
      ∧ Stays (foot w [.bufs b, .buf c]) w w'
      ∧ FootFrom (foot w [.bufs b, .buf c]) w w' [.bufs r.2] }

theorem mem_foot_pair_left {w : World} {b : IoBufs} {c : IoBuf} {x : Nat}
    (hx : x ∈ foot w [.bufs b]) : x ∈ foot w [.bufs b, .buf c] := by
  simp only [foot_cons_eq, foot_nil, List.append_nil] at hx ⊢
  exact List.mem_append_left _ hx

theorem mem_foot_pair_right {w : World} {b : IoBufs} {c : IoBuf} {x : Nat}
    (hx : x ∈ foot w [.buf c]) : x ∈ foot w [.bufs b, .buf c] := by
  simp only [foot_cons_eq, foot_nil, List.append_nil] at hx ⊢
  exact List.mem_append_right _ hx

theorem append_empty {w : World} {b : IoBufs} {c : IoBuf} {hs : List Handle}
    (lent : List (IoBufs → M Unit))
    (hb : Bufs w (.bufs b :: .buf c :: hs)) (hc0 : blen c = 0) :
    wp (IoBufs.append b c lent) (appendPost w b c hs) w := by
  have hb' : Bufs w (.buf c :: .bufs b :: hs) := perm hb (List.Perm.swap ..)
  obtain ⟨vc, hvc, hsc⟩ := buf_view hb'
  have hv0 : vc = #[] := by
    rw [hc0] at hsc
    exact Array.eq_empty_of_size_eq_zero hsc
  unfold IoBufs.append
  simp only [buf_is_empty_eq, hc0, pure_bind, beq_self_eq_true, ite_true, M.unwinding_pure]
  rw [wp_bind]
  refine M.wp_unwinding _ _ _ _ id ?_
  refine wp_mono (wp_and (drop_buf_law hb') (drop_buf_stays c w hb')) ?_ (fun h => h.1)
    (fun _ h => h.1) (fun h => h.1)
  intro _ w' hh
  obtain ⟨⟨hb2, hsp, hun⟩, hst⟩ := hh
  rw [Post.bind_ok, wp_pure]
  dsimp only [appendPost]
  have hfb : foot w' [.bufs b] = foot w [.bufs b] :=
    (hsp.mono fun x hx => by simp_all).foot (bufs_head hb)
  refine ⟨⟨hb2, ?_, hsp.tail, fun x hx => hun x (List.mem_cons_of_mem _ hx)⟩,
    Stays.mono hst fun x hx => mem_foot_pair_right hx,
    fun x hx => .inl (mem_foot_pair_left (by rw [hfb] at hx; exact hx))⟩
  rw [hun _ (List.mem_cons_self ..), hvc, hv0]
  cases view w (.bufs b) <;> simp

/-! ## Views and validity of the new chunk list -/

/-- A chunk shows the same bytes in two worlds where its view is the same. -/
theorem viewBytes_of_view {w w' : World} {x : IoBuf} (h : view w' (.buf x) = view w (.buf x)) :
    viewBytes w' (Handle.buf x).h = viewBytes w (Handle.buf x).h := by
  rw [view_single w' (h := .buf x) trivial, view_single w (h := .buf x) trivial] at h
  cases h1 : viewBytes w' (Handle.buf x).h <;> cases h2 : viewBytes w (Handle.buf x).h <;>
    simp_all

/-- A chunk list shows the same bytes in two worlds where each chunk does. -/
theorem view_bufs_congr {w w' : World} {t : IoBufs}
    (h : ∀ x ∈ chunkBufs t, view w' (.buf x) = view w (.buf x)) :
    view w' (.bufs t) = view w (.bufs t) := by
  apply view_congr
  intro e he
  rw [parts_bufs] at he
  obtain ⟨y, hy, he⟩ := List.mem_flatMap.mp he
  unfold bufsH at hy
  obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hy
  rw [Handle.parts_single (x := .buf x) trivial, List.mem_singleton] at he
  subst he
  exact viewBytes_of_view (h x hx)

/-- One chunk more at the back shows its bytes after the others. -/
theorem view_bufs_snoc (w : World) {b t : IoBufs} {c : IoBuf}
    (ht : chunkBufs t = chunkBufs b ++ [c]) :
    view w (.bufs t) = (view w (.bufs b)).bind (fun x => (view w (.buf c)).map (x ++ ·)) := by
  rw [view_single w (h := .buf c) trivial]
  simp only [view, ht, List.mapM_append, List.mapM_cons, List.mapM_nil]
  cases (chunkBufs b).mapM (fun x => viewBytes w (Handle.buf x).h) <;>
    cases viewBytes w (Handle.buf c).h <;> simp

/-- An empty single chunk replaced by `c` shows the bytes of `c`. -/
theorem view_bufs_empty_single (w : World) {e c : IoBuf} (he : view w (.buf e) = some #[]) :
    view w (.bufs ⟨.Single c⟩)
      = (view w (.bufs ⟨.Single e⟩)).bind (fun x => (view w (.buf c)).map (x ++ ·)) := by
  rw [view_single_bufs, view_single_bufs, he]
  cases view w (.buf c) <;> simp

/-- A chunk list made of chunks that are valid one by one, in the shape `bufs.rs` keeps. -/
theorem bufs_in {w : World} {d : IoBuf} {t : IoBufs} {rest : List Handle}
    (h : Bufs w (.buf d :: (bufsH t ++ rest))) (hc : (Handle.bufs t).Canon) :
    Bufs w (.buf d :: .bufs t :: rest) :=
  perm (bufs_iff.mpr ⟨perm h List.perm_middle.symm, hc⟩) (List.Perm.swap ..)

/-- The drop of the placeholder chunk list `Single(d)` is the drop of `d`. -/
theorem drop_inner_single (d : IoBuf) :
    core.mem.drop_glue (IoBufsInner.Single d) = core.marker.Destruct.drop_glue d := rfl

/-- The end of every path of `append` that keeps `c`: the placeholder `d` is dropped and the
new chunk list `t` is returned. The cells of `d` are new since `w0`, so its drop leaves the
cells of `w0` outside the foot of `b` and `c`. The drop does not panic, so the cleanups `cs`
on its unwind edge never run. -/
theorem append_finish {w0 w : World} {b : IoBufs} {c d : IoBuf} {t : IoBufs} {hs : List Handle}
    (cs : List (M Unit)) (hb : Bufs w (.buf d :: .bufs t :: hs))
    (hv : view w (.bufs t) = (view w0 (.bufs b)).bind (fun x => (view w0 (.buf c)).map (x ++ ·)))
    (hsp : Spared hs w0 w) (hun : Unmoved hs w0 w)
    (hst : Stays (foot w0 [.bufs b, .buf c]) w0 w)
    (hfr : FootFrom (foot w0 [.bufs b, .buf c]) w0 w [.buf d])
    (hft : FootFrom (foot w0 [.bufs b, .buf c]) w0 w [.bufs t]) :
    wp (M.unwinding cs (core.mem.drop_glue (IoBufsInner.Single d)) >>= fun _ => pure ((), t))
      (appendPost w0 b c hs) w := by
  rw [wp_bind]
  refine M.wp_unwinding _ _ _ _ id ?_
  rw [drop_inner_single]
  refine wp_mono (wp_and (drop_buf_law hb) (drop_buf_stays d w hb)) ?_ (fun h => h.1)
    (fun _ h => h.1) (fun h => h.1)
  intro _ w' hh
  obtain ⟨⟨hb2, hsp2, hun2⟩, hst2⟩ := hh
  rw [Post.bind_ok, wp_pure]
  dsimp only [appendPost]
  have hft' : foot w' [.bufs t] = foot w [.bufs t] :=
    (hsp2.mono fun x hx => by simp_all).foot (bufs_head (perm hb (List.Perm.swap ..)))
  refine ⟨⟨hb2, ?_, hsp.trans hsp2.tail, fun x hx => ?_⟩, Stays.step hst hfr hst2,
    fun x hx => hft x (by rw [hft'] at hx; exact hx)⟩
  · rw [hun2 _ (List.mem_cons_self ..), hv]
  · rw [hun2 x (List.mem_cons_of_mem _ hx), hun x hx]

theorem mk_getElem? {α : Type} (l : List α) (i : Nat) : (Array.mk l)[i]? = l[i]? := by simp

theorem usize_lit_toNat (n : Nat) (h : n < 2 ^ 64) :
    (Usize.val (OfNat.ofNat n)).toNat = n := by
  show (UInt64.ofNat n).toNat = n
  rw [UInt64.toNat_ofNat']
  exact Nat.mod_eq_of_lt h

/-- A chunk list of the chunks of `b` and then `c`, in a world that keeps the cells of the
chunks, reaches the cells of `b` and `c`. -/
theorem footFrom_snoc {w w1 : World} {b t : IoBufs} {c : IoBuf} {hs : List Handle}
    (hbx : Bufs w (bufsH b ++ .buf c :: hs))
    (hk : Keeps (foot w (bufsH b ++ .buf c :: hs)) w w1)
    (ht : chunkBufs t = chunkBufs b ++ [c]) :
    FootFrom (foot w [.bufs b, .buf c]) w w1 [.bufs t] := by
  have hl : bufsH t = bufsH b ++ [.buf c] := by simp [bufsH, ht]
  have hsub : Bufs w (bufsH b ++ [.buf c]) :=
    bufs_append_left (ks := hs) (by rw [List.append_assoc]; exact hbx)
  have hf : foot w1 (bufsH b ++ [.buf c]) = foot w (bufsH b ++ [.buf c]) :=
    foot_keeps hsub (keeps_mono hk (foot_mono fun y hy => by
      simp only [List.mem_append, List.mem_cons, List.mem_singleton, List.not_mem_nil,
        or_false] at hy ⊢
      rcases hy with h | h
      · exact .inl h
      · exact .inr (.inl h)))
  intro x hx
  left
  rw [foot_bufs_one, hl, hf] at hx
  rw [foot_bufs]
  exact hx

theorem append_nonempty {w : World} {b : IoBufs} {c : IoBuf} {hs : List Handle}
    (lent : List (IoBufs → M Unit))
    (hb : Bufs w (.bufs b :: .buf c :: hs)) (hc0 : blen c ≠ 0) :
    wp (IoBufs.append b c lent) (appendPost w b c hs) w := by
  obtain ⟨hbx, hcan⟩ := bufs_iff.mp hb
  have hne : (blen c == 0) = false := by simpa using hc0
  unfold IoBufs.append
  simp only [buf_is_empty_eq, hne, pure_bind, Bool.false_eq_true, ite_false, core.mem.replace,
    M.unwinding_pure]
  rw [wp_bind]
  refine M.wp_unwinding _ _ _ _ id ?_
  refine wp_mono (wp_and (wp_and (default_buf hbx) (default_buf_stays w)) (default_buf_fresh w)) ?_
    (fun h => h.1.1) (fun _ h => h.1.1) (fun h => h.1.1)
  intro d w1 hh
  obtain ⟨⟨⟨hb1, -, hk1, hun1⟩, hst1⟩, hfr1⟩ := hh
  rw [Post.bind_ok]
  have hst1' : Stays (foot w [.bufs b, .buf c]) w w1 :=
    Stays.mono hst1 fun x hx => by simp only [foot_nil, List.not_mem_nil] at hx
  have hfr1' : FootFrom (foot w [.bufs b, .buf c]) w w1 [.buf d] := fun x hx =>
    ((hfr1 : FootFrom (foot w []) w w1 [.buf d]) x hx).imp
      (fun h => by simp only [foot_nil, List.not_mem_nil] at h) id
  have hsp1 : Spared hs w w1 := (spared_of_keeps hk1).mono fun x hx => by simp [hx]
  have hunh : Unmoved hs w w1 := fun x hx => hun1 x (by simp [hx])
  have huc : view w1 (.buf c) = view w (.buf c) := hun1 _ (by simp)
  obtain ⟨inner⟩ := b
  cases inner with
  | Single e =>
    dsimp only
    have hb1' : Bufs w1 (.buf d :: .buf e :: .buf c :: hs) := hb1
    by_cases he : blen e = 0
    · simp only [he, beq_self_eq_true, core.mem.drop_glue_if, Bool.false_eq_true, ↓reduceIte,
        drop_glue_none]
      have hev : view w (.buf e) = some #[] := by
        obtain ⟨v, hv, hsz⟩ := buf_view (bufs_head hbx)
        rw [hv, he] at *
        rw [Array.eq_empty_of_size_eq_zero hsz]
      have hbe : Bufs w1 (.buf e :: .buf d :: .buf c :: hs) := perm hb1' (List.Perm.swap ..)
      have hfe : foot w1 [.buf e] = foot w [.buf e] :=
        foot_keeps (bufs_head hbx) (keeps_mono hk1 fun x hx => by
          simp only [foot_cons_eq, foot_nil, List.append_nil] at hx
          exact List.mem_append_left _ hx)
      rw [wp_bind]
      refine M.wp_unwinding _ _ _ _ id ?_
      refine wp_mono (wp_and (drop_buf_law hbe) (drop_buf_stays e w1 hbe)) ?_ (fun h => h.1)
        (fun _ h => h.1) (fun h => h.1)
      intro _ w2 hh
      obtain ⟨⟨hb2, hsp2, hun2⟩, hst2⟩ := hh
      rw [Post.bind_ok]
      have hfd : foot w2 [.buf d] = foot w1 [.buf d] :=
        (hsp2.mono fun x hx => by simp_all).foot (bufs_head hb1)
      have hc1 : foot w1 [.buf c] = foot w [.buf c] :=
        foot_keeps (bufs_head (forget hbx)) (keeps_mono hk1 (foot_mono fun y hy => by
          rw [List.mem_singleton.mp hy]
          exact List.mem_append_right _ (List.mem_cons_self ..)))
      have hc2 : foot w2 [.buf c] = foot w1 [.buf c] :=
        (hsp2.mono fun x hx => by simp_all).foot (bufs_head (forget (forget hbe)))
      have hft : FootFrom (foot w [.bufs ⟨.Single e⟩, .buf c]) w w2 [.bufs ⟨.Single c⟩] := by
        intro x hx
        have hx' : x ∈ foot w2 [.buf c] := by rw [foot_bufs_one] at hx; exact hx
        rw [hc2, hc1] at hx'
        exact .inl (mem_foot_pair_right hx')
      refine append_finish (t := ⟨.Single c⟩) _ (bufs_in hb2 trivial) ?_
        (hsp1.trans (hsp2.mono fun x hx => by simp [hx]))
        (fun x hx => (hun2 x (by simp [hx])).trans (hunh x hx))
        (Stays.trans hst1' (Stays.mono hst2 fun x hx => mem_foot_pair_left (by
          rw [foot_bufs_one]
          rw [hfe] at hx
          exact hx)))
        (fun x hx => hfr1' x (by rw [hfd] at hx; exact hx)) hft
      rw [view_bufs_congr (w := w) fun x hx => ?_]
      · exact view_bufs_empty_single w hev
      · simp only [chunkBufs, List.mem_singleton] at hx
        subst hx
        exact (hun2 _ (by simp)).trans huc
    · have hne' : (blen e == 0) = false := by simpa using he
      simp only [hne', Bool.false_eq_true, core.mem.drop_glue_if, ↓reduceIte, drop_glue_none]
      refine append_finish (t := ⟨.Pair #[e, c]⟩) _ (bufs_in hb1 ⟨rfl, ?_⟩) ?_ hsp1 hunh hst1' hfr1'
        (footFrom_snoc hbx hk1 rfl)
      · intro x hx
        simp only [List.mem_cons, List.mem_nil_iff, or_false] at hx
        rcases hx with rfl | rfl
        · exact he
        · exact hc0
      · rw [view_bufs_congr (w := w) fun x hx => hun1 _ ?_]
        · exact view_bufs_snoc w rfl
        · simp only [chunkBufs, List.mem_cons, List.mem_nil_iff,
            or_false] at hx
          rcases hx with rfl | rfl <;> simp [bufsH, chunkBufs]
  | Pair a =>
    obtain ⟨h2, hnz⟩ := hcan
    obtain ⟨l⟩ := a
    simp only [List.size_toArray] at h2
    match l, h2 with
    | [x, y], _ =>
      dsimp only
      simp only [core.slice.index_usize, usize_lit_toNat 0 (by decide),
        usize_lit_toNat 1 (by decide), mk_getElem?, List.getElem?_cons_zero,
        List.getElem?_cons_succ, pure_bind, core.mem.drop_glue_if, Bool.false_eq_true, ↓reduceIte,
        drop_glue_none]
      refine append_finish (t := ⟨.Triple #[x, y, c]⟩) _ (bufs_in hb1 ⟨rfl, ?_⟩) ?_ hsp1 hunh hst1'
        hfr1' (footFrom_snoc hbx hk1 rfl)
      · intro z hz
        simp only [List.mem_cons, List.mem_nil_iff, or_false] at hz
        rcases hz with rfl | rfl | rfl
        · exact hnz z (by simp)
        · exact hnz z (by simp)
        · exact hc0
      · rw [view_bufs_congr (w := w) fun z hz => hun1 _ ?_]
        · exact view_bufs_snoc w rfl
        · simp only [chunkBufs, List.mem_cons, List.mem_nil_iff,
            or_false] at hz
          rcases hz with rfl | rfl | rfl <;> simp [bufsH, chunkBufs]
  | Triple a =>
    obtain ⟨h3, hnz⟩ := hcan
    obtain ⟨l⟩ := a
    simp only [List.size_toArray] at h3
    match l, h3 with
    | [x, y, z], _ =>
      dsimp only
      simp only [core.slice.index_usize, usize_lit_toNat 0 (by decide),
        usize_lit_toNat 1 (by decide), usize_lit_toNat 2 (by decide), mk_getElem?,
        List.getElem?_cons_zero, List.getElem?_cons_succ, pure_bind,
        alloc.collections.vec_deque.VecDeque_Global.with_capacity_eq,
        alloc.collections.vec_deque.VecDeque.push_back_eq, List.nil_append,
        List.cons_append, core.mem.drop_glue_if, Bool.false_eq_true, ↓reduceIte, drop_glue_none,
        M.unwinding_cons_pure, M.unwinding_pure]
      refine append_finish (t := ⟨.Chunked ⟨[x, y, z, c]⟩⟩) _ (bufs_in hb1 ⟨by simp, ?_⟩) ?_
        hsp1 hunh hst1' hfr1' (footFrom_snoc hbx hk1 rfl)
      · intro u hu
        simp only [List.mem_cons, List.mem_nil_iff, or_false] at hu
        rcases hu with rfl | rfl | rfl | rfl
        · exact hnz u (by simp)
        · exact hnz u (by simp)
        · exact hnz u (by simp)
        · exact hc0
      · rw [view_bufs_congr (w := w) fun u hu => hun1 _ ?_]
        · exact view_bufs_snoc w rfl
        · simp only [chunkBufs, List.mem_cons, List.mem_nil_iff, or_false] at hu
          rcases hu with rfl | rfl | rfl | rfl <;> simp [bufsH, chunkBufs]
  | Chunked q =>
    obtain ⟨h4, hnz⟩ := hcan
    dsimp only
    simp only [alloc.collections.vec_deque.VecDeque.push_back_eq, pure_bind,
      core.mem.drop_glue_if, Bool.false_eq_true, ↓reduceIte, drop_glue_none, M.unwinding_pure]
    have hb1' : Bufs w1 (.buf d :: (bufsH ⟨.Chunked ⟨q.items ++ [c]⟩⟩ ++ hs)) := by
      simpa [bufsH, chunkBufs] using hb1
    refine append_finish (t := ⟨.Chunked ⟨q.items ++ [c]⟩⟩) _ (bufs_in hb1' ⟨by simp; omega, ?_⟩)
      ?_ hsp1 hunh hst1' hfr1' (footFrom_snoc hbx hk1 rfl)
    · intro u hu
      simp only [List.mem_append, List.mem_singleton] at hu
      rcases hu with hu | rfl
      · exact hnz u hu
      · exact hc0
    · rw [view_bufs_congr (w := w) fun u hu => hun1 _ ?_]
      · exact view_bufs_snoc w rfl
      · simp only [chunkBufs, List.mem_append, List.mem_singleton] at hu
        rcases hu with hu | rfl
        · simp [bufsH, chunkBufs, hu]
        · simp [bufsH, chunkBufs]

theorem append_full {w : World} {b : IoBufs} {c : IoBuf} {hs : List Handle}
    (lent : List (IoBufs → M Unit)) (hb : Bufs w (.bufs b :: .buf c :: hs)) :
    wp (IoBufs.append b c lent) (appendPost w b c hs) w := by
  by_cases hc0 : blen c = 0
  · exact append_empty lent hb hc0
  · exact append_nonempty lent hb hc0

/-- `append` of `Std/BufferLawsOps.lean` over the generated `IoBufs::append`: the bytes of `c`
follow the bytes of `b`, and `c` is consumed, under any cleanups `lent` of the caller.
Premise: `b`, `c` and `hs` valid together. Outcomes: ok only. An empty `c`, an empty single
chunk of `b` and the placeholder are dropped, so the others are spared and show the same bytes.
No panic (the shape `bufs.rs` keeps puts every index in bounds, and a valid buffer's drop does
not panic), so `lent` never runs. No crash, no divergence. The call without cleanups is
`lent = []`. -/
theorem append {w : World} {b : IoBufs} {c : IoBuf} {hs : List Handle}
    {lent : List (IoBufs → M Unit)} (hb : Bufs w (.bufs b :: .buf c :: hs)) :
    wp (IoBufs.append b c lent)
      { ok := fun r w' => Bufs w' (.bufs r.2 :: hs)
          ∧ view w' (.bufs r.2)
            = (view w (.bufs b)).bind (fun x => (view w (.buf c)).map (x ++ ·))
          ∧ Spared hs w w' ∧ Unmoved hs w w' } w :=
  wp_mono (append_full lent hb) (fun _ _ h => h.1) id (fun _ => id) id

/-- `append_stays` of `Std/BufferLawsGuar.lean` over the generated `IoBufs::append`: of the cells
that existed, only those of `b` and `c` changed, and nothing but cells and the oracle position
did, under any cleanups `lent` of the caller. Premise: `b`, `c` and `hs` valid together.
Outcomes: ok only (as `append`). The cells of the placeholder chunk are new, so its drop is
inside the bound. -/
theorem append_stays (b : IoBufs) (c : IoBuf) (w : World) {hs : List Handle}
    {lent : List (IoBufs → M Unit)} (hb : Bufs w (.bufs b :: .buf c :: hs)) :
    wp (IoBufs.append b c lent) (staysPost (foot w [.bufs b, .buf c]) w) w :=
  wp_mono (append_full lent hb) (fun _ _ h => h.2.1) (fun _ => trivial) (fun _ _ => trivial)
    (fun _ => trivial)

/-- `append_fresh` of `Std/BufferLawsGuar.lean` over the generated `IoBufs::append`: the new
chunk list reaches the cells of `b` and `c` and new ones. Its chunks are chunks of `b` and
`c` itself, and the drops on the way spare them, under any cleanups `lent` of the caller.
Premise: `b`, `c` and `hs` valid together. Outcomes: ok only (as `append`). -/
theorem append_fresh (b : IoBufs) (c : IoBuf) (w : World) {hs : List Handle}
    {lent : List (IoBufs → M Unit)} (hb : Bufs w (.bufs b :: .buf c :: hs)) :
    wp (IoBufs.append b c lent) (freshPost (foot w [.bufs b, .buf c]) w fun r => [.bufs r.2]) w :=
  wp_mono (append_full lent hb) (fun _ _ h => h.2.2) (fun _ => trivial) (fun _ _ => trivial)
    (fun _ => trivial)

end Commonware.LawProof
