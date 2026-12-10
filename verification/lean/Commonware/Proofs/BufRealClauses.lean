import Commonware.Proofs.Interface.BufClauses
import Commonware.Proofs.BufHolds
import Commonware.Std.BufferLawsOps

/-!
# The generated buffer types meet their interface: the clauses

The clauses of `Interface/BufClauses.lean` at the generated `IoBuf` and `IoBufs`, each from a
law of `Std/BufferLaws.lean` (a theorem of `LawProof/` about the generated code). The held
buffers are valid together (`Bufs`) and each shows its bytes (`view`), below `2 ^ 63`.
-/

namespace Commonware.Proofs.Interface.Buf

open Commonware
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs
open Commonware.Buf (Handle Bufs view perm bufs_nil)

/-- The handle of the buffer laws for a held buffer. -/
def Held.handle : Held → Handle
  | .buf b _ => .buf b
  | .bufs b _ => .bufs b

/-- The bytes a held buffer stands for. -/
def Held.bytes : Held → Array U8
  | .buf _ x => x
  | .bufs _ x => x

namespace Real

/-- The generated public functions of the buffer types. -/
noncomputable def realOps : Ops where
  copyFromSlice := IoBuf.copy_from_slice
  len := IoBuf.len'
  slice b r := IoBuf.slice b r
  dropBuf b := core.marker.Destruct.drop_glue b
  empty := core.default.Default.default (Self := IoBufs)
  fromBuf b := core.convert.From.«from» (Self := IoBufs) b
  append b c := IoBufs.append b c
  bufsLen := IoBufs.len
  dropBufs b := core.marker.Destruct.drop_glue b

/-- The held buffers are valid together in `w` and each shows its bytes, fewer than `2 ^ 63`. -/
def RealOwn (hs : List Held) (w : World) : Prop :=
  Bufs w (hs.map Held.handle) ∧ ∀ h ∈ hs, view w h.handle = some h.bytes ∧ h.bytes.size < 2 ^ 63

/-- The other held buffers keep their bytes when their handles do. -/
theorem own_rest {hs : List Held} {w w' : World} (ho : RealOwn hs w)
    (hu : Commonware.Buf.Unmoved (hs.map Held.handle) w w') :
    ∀ h ∈ hs, view w' h.handle = some h.bytes ∧ h.bytes.size < 2 ^ 63 := fun h hm =>
  ⟨(hu h.handle (List.mem_map_of_mem hm)).trans (ho.2 h hm).1, (ho.2 h hm).2⟩

/-- A new head and the others kept. -/
theorem own_cons {h : Held} {hs : List Held} {w w' : World} (ho : RealOwn hs w)
    (hb : Bufs w' (h.handle :: hs.map Held.handle)) (hv : view w' h.handle = some h.bytes)
    (hn : h.bytes.size < 2 ^ 63) (hu : Commonware.Buf.Unmoved (hs.map Held.handle) w w') :
    RealOwn (h :: hs) w' := by
  refine ⟨hb, fun g hg => ?_⟩
  rcases List.mem_cons.mp hg with rfl | hg
  · exact ⟨hv, hn⟩
  · exact own_rest ho hu g hg

theorem own_shows_clause (hs : List Held) (w : World) (h : Held) (ho : RealOwn hs w)
    (hm : h ∈ hs) : h.Shows w := by
  obtain ⟨s, t, rfl⟩ := List.append_of_mem hm
  have hb : Bufs w (h.handle :: (s ++ t).map Held.handle) := by
    refine perm ho.1 ?_
    rw [List.map_append, List.map_cons, List.map_append]
    exact List.perm_middle
  obtain ⟨hv, hn⟩ := ho.2 h hm
  cases h with
  | buf b x => exact holdsBuf_of hb hv
  | bufs b x => exact holds_of hb hv hn

theorem own_perm_clause (hs hs' : List Held) (w : World) (ho : RealOwn hs w)
    (hp : hs.Perm hs') : RealOwn hs' w :=
  ⟨perm ho.1 (hp.map _), fun h hm => ho.2 h (hp.mem_iff.mpr hm)⟩

theorem own_nil_clause (w : World) : RealOwn [] w :=
  ⟨bufs_nil w, fun _ hm => nomatch hm⟩

theorem copy_clause (hs : List Held) (w : World) (d : Array U8) (ho : RealOwn hs w)
    (hd : d.size < 2 ^ 63) :
    wp (realOps.copyFromSlice d) { ok := fun b w' => RealOwn (.buf b d :: hs) w' } w := by
  refine wp_mono (Commonware.Buf.copy_from_slice d ho.1 hd) (fun b w' h => ?_) id
    (fun _ h => h) id
  obtain ⟨hb, hv, -, hu⟩ := h
  exact own_cons (h := .buf b d) ho hb hv hd hu

theorem len_clause (hs : List Held) (w : World) (b : IoBuf) (x : Array U8)
    (ho : RealOwn (.buf b x :: hs) w) :
    ∃ n, realOps.len b = pure n ∧ n.val.toNat = x.size := by
  obtain ⟨a, ha, hsz⟩ := Commonware.Buf.buf_view ho.1
  obtain ⟨hx, hn⟩ := ho.2 (.buf b x) (List.mem_cons_self ..)
  have hax : a = x := Option.some.inj (ha.symm.trans hx)
  subst hax
  refine ⟨⟨(LawProof.blen b).toUInt64⟩, Commonware.Buf.buf_len'_eq b, ?_⟩
  show (LawProof.blen b).toUInt64.toNat = a.size
  have hn' : a.size < 2 ^ 63 := hn
  have hlt : LawProof.blen b < 2 ^ 64 := by omega
  simp [Nat.mod_eq_of_lt hlt, hsz]

theorem slice_clause (hs : List Held) (w : World) (b : IoBuf) (x : Array U8) (i j : Usize)
    (ho : RealOwn (.buf b x :: hs) w) (hij : i.val.toNat ≤ j.val.toNat)
    (hj : j.val.toNat ≤ x.size) :
    wp (realOps.slice b ⟨i, j⟩)
      { ok := fun c w' =>
          RealOwn (.buf c (x.extract i.val.toNat j.val.toNat) :: .buf b x :: hs) w'
        crash := fun _ => True } w := by
  obtain ⟨a, ha, hsz⟩ := Commonware.Buf.buf_view ho.1
  obtain ⟨hx, hn⟩ := ho.2 (.buf b x) (List.mem_cons_self ..)
  have hax : a = x := Option.some.inj (ha.symm.trans hx)
  subst hax
  have hl := Commonware.Buf.slice (s := .Included i) (e := .Excluded j)
    (core.ops.range.Range.mk i j) rfl rfl rfl ho.1
  refine wp_mono hl (fun c w' h => ?_) (fun hp => hp ⟨i.val.toNat, j.val.toNat, rfl, rfl, hij,
    by rw [← hsz]; exact hj⟩) (fun _ _ => trivial) id
  obtain ⟨i', j', hi', hj', -, -, hb, hv, -, hu⟩ := h
  cases hi'
  cases hj'
  refine ⟨hb, fun g hg => ?_⟩
  rcases List.mem_cons.mp hg with rfl | hg
  · refine ⟨?_, ?_⟩
    · show view w' (.buf c) = some (a.extract i.val.toNat j.val.toNat)
      rw [hv, ha]
      rfl
    · have hn' : a.size < 2 ^ 63 := hn
      show (a.extract i.val.toNat j.val.toNat).size < 2 ^ 63
      rw [Array.size_extract]
      omega
  · rcases List.mem_cons.mp hg with rfl | hg
    · exact ⟨(hu _ (List.mem_cons_self ..)).trans ha, hn⟩
    · exact ⟨(hu g.handle (List.mem_cons_of_mem _ (List.mem_map_of_mem hg))).trans
        (ho.2 g (List.mem_cons_of_mem _ hg)).1, (ho.2 g (List.mem_cons_of_mem _ hg)).2⟩

theorem dropBuf_clause (hs : List Held) (w : World) (b : IoBuf) (x : Array U8)
    (ho : RealOwn (.buf b x :: hs) w) :
    wp (realOps.dropBuf b) { ok := fun _ w' => RealOwn hs w' } w := by
  refine wp_mono (Commonware.Buf.drop_buf ho.1) (fun _ w' h => ?_) id (fun _ h => h) id
  obtain ⟨hb, -, hu⟩ := h
  exact ⟨hb, fun g hg => ⟨(hu g.handle (List.mem_map_of_mem hg)).trans
    (ho.2 g (List.mem_cons_of_mem _ hg)).1, (ho.2 g (List.mem_cons_of_mem _ hg)).2⟩⟩

theorem empty_clause (hs : List Held) (w : World) (ho : RealOwn hs w) :
    wp realOps.empty { ok := fun y w' => RealOwn (.bufs y #[] :: hs) w' } w := by
  refine wp_mono (Commonware.Buf.bufs_default ho.1) (fun y w' h => ?_) id (fun _ h => h) id
  obtain ⟨hb, hv, -, hu⟩ := h
  exact own_cons (h := .bufs y #[]) ho hb hv (by show (#[] : Array U8).size < 2 ^ 63; decide) hu

theorem fromBuf_clause (hs : List Held) (w : World) (b : IoBuf) (x : Array U8)
    (ho : RealOwn (.buf b x :: hs) w) :
    wp (realOps.fromBuf b) { ok := fun y w' => RealOwn (.bufs y x :: hs) w' } w := by
  refine wp_mono (Commonware.Buf.buf_into_bufs ho.1) (fun y w' h => ?_) id (fun _ h => h) id
  obtain ⟨hb, hv, -, hu⟩ := h
  obtain ⟨hx, hn⟩ := ho.2 (.buf b x) (List.mem_cons_self ..)
  refine ⟨hb, fun g hg => ?_⟩
  rcases List.mem_cons.mp hg with rfl | hg
  · exact ⟨hv.trans hx, hn⟩
  · exact ⟨(hu g.handle (List.mem_map_of_mem hg)).trans (ho.2 g (List.mem_cons_of_mem _ hg)).1,
      (ho.2 g (List.mem_cons_of_mem _ hg)).2⟩

theorem append_clause (hs : List Held) (w : World) (b : IoBufs) (c : IoBuf) (x y : Array U8)
    (ho : RealOwn (.bufs b x :: .buf c y :: hs) w) (hn : x.size + y.size < 2 ^ 63) :
    wp (realOps.append b c) { ok := fun r w' => RealOwn (.bufs r.2 (x ++ y) :: hs) w' } w := by
  refine wp_mono (Commonware.Buf.append ho.1) (fun r w' h => ?_) id (fun _ h => h) id
  obtain ⟨hb, hv, -, hu⟩ := h
  obtain ⟨hx, -⟩ := ho.2 (.bufs b x) (List.mem_cons_self ..)
  obtain ⟨hy, -⟩ := ho.2 (.buf c y) (List.mem_cons_of_mem _ (List.mem_cons_self ..))
  refine ⟨hb, fun g hg => ?_⟩
  rcases List.mem_cons.mp hg with rfl | hg
  · refine ⟨?_, by show (x ++ y).size < 2 ^ 63; rw [Array.size_append]; exact hn⟩
    show view w' (.bufs r.2) = some (x ++ y)
    rw [hv]
    show ((view w (.bufs b)).bind fun z => (view w (.buf c)).map (z ++ ·)) = _
    have hx' : view w (.bufs b) = some x := hx
    have hy' : view w (.buf c) = some y := hy
    rw [hx', hy']
    rfl
  · exact ⟨(hu g.handle (List.mem_map_of_mem hg)).trans
      (ho.2 g (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hg))).1,
      (ho.2 g (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hg))).2⟩

theorem bufsLen_clause (hs : List Held) (w : World) (b : IoBufs) (x : Array U8)
    (ho : RealOwn (.bufs b x :: hs) w) :
    wp (realOps.bufsLen b)
      { ok := fun n w' => n.val.toNat = x.size ∧ RealOwn (.bufs b x :: hs) w' } w := by
  refine wp_mono (Commonware.Buf.bufs_len ho.1) (fun n w' h => ?_) id (fun _ h => h) id
  obtain ⟨rfl, a, ha, hn⟩ := h
  obtain ⟨hx, hlt⟩ := ho.2 (.bufs b x) (List.mem_cons_self ..)
  have hax : a = x := Option.some.inj (ha.symm.trans hx)
  subst hax
  have hlt' : a.size < 2 ^ 64 := by
    have : Held.bytes (.bufs b a) = a := rfl
    rw [this] at hlt; omega
  refine ⟨?_, ho⟩
  rw [hn hlt']
  show a.size.toUInt64.toNat = a.size
  simp [Nat.mod_eq_of_lt hlt']

theorem dropBufs_clause (hs : List Held) (w : World) (b : IoBufs) (x : Array U8)
    (ho : RealOwn (.bufs b x :: hs) w) :
    wp (realOps.dropBufs b) { ok := fun _ w' => RealOwn hs w' } w := by
  refine wp_mono (Commonware.Buf.drop_bufs ho.1) (fun _ w' h => ?_) id (fun _ h => h) id
  obtain ⟨hb, -, hu⟩ := h
  exact ⟨hb, fun g hg => ⟨(hu g.handle (List.mem_map_of_mem hg)).trans
    (ho.2 g (List.mem_cons_of_mem _ hg)).1, (ho.2 g (List.mem_cons_of_mem _ hg)).2⟩⟩

/-! ## Runs under two instances -/

/-- Two facts about one run whose posts accept only a return: the run returns, and both hold. -/
theorem wp_both {α : Type} {m : M α} {P Q : α → World → Prop} {w : World}
    (h1 : wp m { ok := P } w) (h2 : wp m { ok := Q } w) : ∃ a w', P a w' ∧ Q a w' := by
  unfold wp at h1 h2
  cases h : m.result w with
  | ok a w' =>
    rw [h] at h1 h2
    exact ⟨a, w', h1, h2⟩
  | _ => rw [h] at h1; simp [Post.holds] at h1

/-- `IoBuf::copy_from_slice` under an instance whose copy is the generated one, and at the
generated buffers: a new buffer for the bytes, held with the others under both. -/
theorem copy_both {ops : Ops} (sp : Spec ops) (hc : ops.copyFromSlice = realOps.copyFromSlice)
    {hs : List Held} {w : World} (h1 : sp.Own hs w) (h2 : RealOwn hs w) (d : Array U8)
    (hd : d.size < 2 ^ 63) :
    ∃ b w', sp.Own (.buf b d :: hs) w' ∧ RealOwn (.buf b d :: hs) w' := by
  have a1 := sp.copy_spec hs w d h1 hd
  rw [hc] at a1
  exact wp_both a1 (copy_clause hs w d h2 hd)

/-- `From<IoBuf> for IoBufs` under an instance whose conversion is the generated one, and at
the generated buffers. -/
theorem fromBuf_both {ops : Ops} (sp : Spec ops) (hf : ops.fromBuf = realOps.fromBuf)
    {hs : List Held} {w : World} {b : IoBuf} {x : Array U8} (h1 : sp.Own (.buf b x :: hs) w)
    (h2 : RealOwn (.buf b x :: hs) w) :
    ∃ y w', sp.Own (.bufs y x :: hs) w' ∧ RealOwn (.bufs y x :: hs) w' := by
  have a1 := sp.fromBuf_spec hs w b x h1
  rw [hf] at a1
  exact wp_both a1 (fromBuf_clause hs w b x h2)

end Real

end Commonware.Proofs.Interface.Buf
