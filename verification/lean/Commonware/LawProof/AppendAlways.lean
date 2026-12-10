import Commonware.LawProof.Append
import Commonware.LawProof.AlwaysLaws
import Commonware.LawProof.DropBufAlways

/-!
# `IoBufs::append` in every world it passes through

`append_within` states the footprint of `IoBufs::append` for every chunk list and every world,
so it rests on the destructors of the owner types a caller may hand to `From<Bytes> for IoBuf`
(`OwnerDropsRun`). The form below takes the chunk list and the new chunk valid in the world
where the call runs (`Bufs`), as `append` does, and needs no premise on the owners: every
buffer the call drops (an empty `c`, an empty single chunk of `b`, the placeholder) is valid
there.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw.Rep commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-- A `wp` fact whose post rules out a panic rules out a panic of the run. -/
theorem ne_panic_of_wp {α : Type} {m : M α} {Q : Post α} {w : World} (h : wp m Q w)
    (hp : ¬ Q.panic) : m.result w ≠ .panic := by
  intro he
  unfold wp at h
  rw [he] at h
  exact hp h

/-- The end of every path of `append` that keeps `c`, in every world it passes through: the drop
of the placeholder `d`, whose cells are new since `w0`, then the return. -/
theorem append_finish_always {w0 w : World} {b : IoBufs} {c d : IoBuf} {t : IoBufs}
    {hs : List Handle} (cs : List (M Unit)) (hb : Bufs w (.buf d :: .bufs t :: hs))
    (hst : Stays (foot w0 [.bufs b, .buf c]) w0 w)
    (hfr : FootFrom (foot w0 [.bufs b, .buf c]) w0 w [.buf d]) :
    (M.unwinding cs (core.mem.drop_glue (IoBufsInner.Single d)) >>= fun _ => pure ((), t)).Always
      (Stays (foot w0 [.bufs b, .buf c]) w0) w := by
  rw [drop_inner_single]
  have hd := (drop_buf_always d hb).mono fun _ h => Stays.step hst hfr h
  have hu := always_unwinding (cs := cs) (ne_panic_of_wp (drop_buf_law hb) id) hd
  exact M.always_bind.mpr ⟨hu, fun _ _ hr => M.always_pure.mpr (hu.result_ok hr)⟩

/--
`IoBufs::append` of `c` to `b`, both valid next to the handles `hs`, under any cleanups `lent`
of the caller: every world it passes through differs from the start only in the cells of `b`
and `c`, new cells and the oracle position. The form of `append_within` for one world.
Premise: `hb`. Outcomes: the claim covers every visited world of every outcome. `append` says
the call returns: no panic, crash or divergence.
-/
theorem append_always {w : World} {b : IoBufs} {c : IoBuf} {hs : List Handle}
    {lent : List (IoBufs → M Unit)} (hb : Bufs w (.bufs b :: .buf c :: hs)) :
    (IoBufs.append b c lent).Always (Stays (foot w [.bufs b, .buf c]) w) w := by
  by_cases hc0 : blen c = 0
  · -- An empty `c` is dropped.
    have hb' : Bufs w (.buf c :: .bufs b :: hs) := perm hb (List.Perm.swap ..)
    unfold IoBufs.append
    simp only [buf_is_empty_eq, hc0, pure_bind, beq_self_eq_true, ite_true, M.unwinding_pure]
    have hd : (core.marker.Destruct.drop_glue c).Always (Stays (foot w [.bufs b, .buf c]) w) w :=
      (drop_buf_always c hb').mono fun _ h => Stays.mono h fun _ hx => mem_foot_pair_right hx
    refine M.always_bind.mpr ⟨always_unwinding (ne_panic_of_wp (drop_buf_law hb') id) hd,
      fun _ _ hr => M.always_pure.mpr ?_⟩
    exact (always_unwinding (ne_panic_of_wp (drop_buf_law hb') id) hd).result_ok hr
  · obtain ⟨hbx, hcan⟩ := bufs_iff.mp hb
    have hne : (blen c == 0) = false := by simpa using hc0
    unfold IoBufs.append
    simp only [buf_is_empty_eq, hne, pure_bind, Bool.false_eq_true, ite_false, core.mem.replace,
      M.unwinding_pure]
    -- The placeholder: new cells only.
    have hwD := wp_and (wp_and (default_buf hbx) (default_buf_stays w)) (default_buf_fresh w)
    have hdef : (core.default.Default.default (Self := IoBuf)).Always
        (Stays (foot w [.bufs b, .buf c]) w) w :=
      (default_buf_always hbx).mono fun _ h => Stays.mono h fun x hx => by
        simp only [foot_nil, List.not_mem_nil] at hx
    refine M.always_bind_of_wp (always_unwinding (ne_panic_of_wp (default_buf hbx) id) hdef)
      (M.wp_unwinding _ _ _ _ (by exact fun h => h.1.1) hwD) ?_
    intro d w1 hh
    obtain ⟨⟨⟨hb1, -, hk1, hun1⟩, hst1⟩, hfr1⟩ := hh
    have hst1' : Stays (foot w [.bufs b, .buf c]) w w1 :=
      Stays.mono hst1 fun x hx => by simp only [foot_nil, List.not_mem_nil] at hx
    have hfr1' : FootFrom (foot w [.bufs b, .buf c]) w w1 [.buf d] := fun x hx =>
      ((hfr1 : FootFrom (foot w []) w w1 [.buf d]) x hx).imp
        (fun h => by simp only [foot_nil, List.not_mem_nil] at h) id
    obtain ⟨inner⟩ := b
    cases inner with
    | Single e =>
      dsimp only
      have hb1' : Bufs w1 (.buf d :: .buf e :: .buf c :: hs) := hb1
      by_cases he : blen e = 0
      · simp only [he, beq_self_eq_true, core.mem.drop_glue_if, Bool.false_eq_true, ↓reduceIte,
          drop_glue_none]
        have hbe : Bufs w1 (.buf e :: .buf d :: .buf c :: hs) := perm hb1' (List.Perm.swap ..)
        have hfe : foot w1 [.buf e] = foot w [.buf e] :=
          foot_keeps (bufs_head hbx) (keeps_mono hk1 fun x hx => by
            simp only [foot_cons_eq, foot_nil, List.append_nil] at hx
            exact List.mem_append_left _ hx)
        -- The empty single chunk is dropped: its cells are cells of `b`.
        have hdE : (core.marker.Destruct.drop_glue e).Always
            (Stays (foot w [.bufs ⟨.Single e⟩, .buf c]) w) w1 :=
          (drop_buf_always e hbe).mono fun _ h => Stays.trans hst1' (Stays.mono h
            fun x hx => mem_foot_pair_left (by rw [foot_bufs_one]; rw [hfe] at hx; exact hx))
        have hwE := wp_and (drop_buf_law hbe) (drop_buf_stays e w1 hbe)
        refine M.always_bind_of_wp
          (always_unwinding (cs := _) (ne_panic_of_wp (drop_buf_law hbe) id) hdE)
          (M.wp_unwinding _ _ _ _ (by exact fun h => h.1) hwE) ?_
        intro _ w2 hh
        obtain ⟨⟨hb2, hsp2, -⟩, hst2⟩ := hh
        have hfd : foot w2 [.buf d] = foot w1 [.buf d] :=
          (hsp2.mono fun x hx => by simp_all).foot (bufs_head hb1)
        exact append_finish_always (t := ⟨.Single c⟩) _ (bufs_in hb2 trivial)
          (Stays.trans hst1' (Stays.mono hst2 fun x hx => mem_foot_pair_left (by
            rw [foot_bufs_one]
            rw [hfe] at hx
            exact hx)))
          (fun x hx => hfr1' x (by rw [hfd] at hx; exact hx))
      · have hne' : (blen e == 0) = false := by simpa using he
        simp only [hne', Bool.false_eq_true, core.mem.drop_glue_if, ↓reduceIte, drop_glue_none]
        exact append_finish_always (t := ⟨.Pair #[e, c]⟩) _ (bufs_in hb1 ⟨rfl, by
          intro x hx
          simp only [List.mem_cons, List.mem_nil_iff, or_false] at hx
          rcases hx with rfl | rfl
          · exact he
          · exact hc0⟩) hst1' hfr1'
    | Pair a =>
      obtain ⟨h2, hnz⟩ := hcan
      obtain ⟨l⟩ := a
      simp only [List.size_toArray] at h2
      match l, h2 with
      | [x, y], _ =>
        dsimp only
        simp only [core.slice.index_usize, usize_lit_toNat 0 (by decide),
          usize_lit_toNat 1 (by decide), mk_getElem?, List.getElem?_cons_zero,
          List.getElem?_cons_succ, pure_bind, core.mem.drop_glue_if, Bool.false_eq_true,
          ↓reduceIte, drop_glue_none]
        exact append_finish_always (t := ⟨.Triple #[x, y, c]⟩) _ (bufs_in hb1 ⟨rfl, by
          intro z hz
          simp only [List.mem_cons, List.mem_nil_iff, or_false] at hz
          rcases hz with rfl | rfl | rfl
          · exact hnz z (by simp)
          · exact hnz z (by simp)
          · exact hc0⟩) hst1' hfr1'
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
          List.cons_append, core.mem.drop_glue_if, Bool.false_eq_true, ↓reduceIte,
          drop_glue_none, M.unwinding_cons_pure, M.unwinding_pure]
        exact append_finish_always (t := ⟨.Chunked ⟨[x, y, z, c]⟩⟩) _
          (bufs_in hb1 ⟨by simp, by
          intro u hu
          simp only [List.mem_cons, List.mem_nil_iff, or_false] at hu
          rcases hu with rfl | rfl | rfl | rfl
          · exact hnz u (by simp)
          · exact hnz u (by simp)
          · exact hnz u (by simp)
          · exact hc0⟩) hst1' hfr1'
    | Chunked q =>
      obtain ⟨h4, hnz⟩ := hcan
      dsimp only
      simp only [alloc.collections.vec_deque.VecDeque.push_back_eq, pure_bind,
        core.mem.drop_glue_if, Bool.false_eq_true, ↓reduceIte, drop_glue_none, M.unwinding_pure]
      have hb1' : Bufs w1 (.buf d :: (bufsH ⟨.Chunked ⟨q.items ++ [c]⟩⟩ ++ hs)) := by
        simpa [bufsH, chunkBufs] using hb1
      exact append_finish_always (t := ⟨.Chunked ⟨q.items ++ [c]⟩⟩) _
        (bufs_in hb1' ⟨by simp; omega, by
          intro u hu
          simp only [List.mem_append, List.mem_singleton] at hu
          rcases hu with hu | rfl
          · exact hnz u hu
          · exact hc0⟩) hst1' hfr1'

end Commonware.LawProof
