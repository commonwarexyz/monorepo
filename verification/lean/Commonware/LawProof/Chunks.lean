import Commonware.LawProof.ShareRelease
import Commonware.LawProof.DropMutAlways
import Commonware.LawProof.DropBufAlways
import Commonware.LawProof.IntoMut
import Commonware.LawProof.FreezeLaw
import Commonware.LawProof.Grow
import Commonware.LawProof.FreezeAlways
import Commonware.LawProof.AlwaysLaws
import Commonware.Std.DropSliceLaws

/-!
# Chunk lists over the generated `bufs.rs`

`IoBufs` and `IoBufsMut` are generated from `runtime/src/iobuf/bufs.rs`: a private enum of
`IoBuf` (or `IoBufMut`) chunks. The law vocabulary (`Vocab.lean`) reads a chunk list through its
chunks: the parts of `.bufs b` are those of its chunks, in order, and a valid chunk list has the
shape `bufs.rs` keeps (`Canon`).

```text
 Bufs w (.bufs b :: hs)   <->  Bufs w (bufsH b ++ hs)  and  Canon (.bufs b)     bufs_iff
 foot w (.bufs b :: hs)    =   foot w (bufsH b ++ hs)                           foot_bufs
 view w (.bufs b)          =   the bytes of the chunks, laid end to end         view_eq
```

So the laws of a chunk list follow from the laws of its chunks by induction over the list. The
generated drop of a chunk list drops its one chunk, its array of chunks in order, or its deque
of chunks as a slice (`drop_glue_bufs_parts`). No chunk's drop panics, so `drop_bufs` follows from
`drop_buf_law` by the loop of drops (`Std.DropsEach`). Each law below is stated as
`Std/BufferLaws*.lean` states it.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-- The chunks of an `IoBufs` as handles of one buffer. -/
def bufsH (b : IoBufs) : List Handle := (chunkBufs b).map .buf

private theorem entries_map_buf (i : Nat) : ∀ l : List IoBuf,
    entries i (l.map .buf) = l.map fun x => (i, (Handle.buf x).h)
  | [] => rfl
  | x :: l => by rw [List.map_cons, entries_cons_buf, entries_map_buf i l, List.map_cons]

private theorem parts_map_buf : ∀ l : List IoBuf,
    (l.map Handle.buf).flatMap Handle.parts = l.map fun x => (Handle.buf x).h
  | [] => rfl
  | x :: l => by
    rw [List.map_cons, List.flatMap_cons, parts_map_buf l, List.map_cons]
    rfl

/-- The parts of a chunk list are those of its chunks. -/
theorem parts_bufs (b : IoBufs) : (Handle.bufs b).parts = (bufsH b).flatMap Handle.parts := by
  rw [bufsH, parts_map_buf]
  rfl

theorem entries_bufs (i : Nat) (b : IoBufs) (hs : List Handle) :
    entries i (.bufs b :: hs) = entries i (bufsH b ++ hs) := by
  rw [entries_cons, entries_append, bufsH, entries_map_buf]
  simp only [Handle.parts, List.map_map]
  rfl

/-- The chunks of an `IoBufs` have the shape of handles of one buffer. -/
theorem canons_bufsH (b : IoBufs) : Canons (bufsH b) := fun x hx => by
  obtain ⟨y, -, rfl⟩ := List.mem_map.mp hx
  trivial

/-- A chunk list is valid with `hs` when its chunks are, and it has the shape. -/
theorem bufs_iff {w : World} {b : IoBufs} {hs : List Handle} :
    Bufs w (.bufs b :: hs) ↔ Bufs w (bufsH b ++ hs) ∧ (Handle.bufs b).Canon := by
  constructor
  · rintro ⟨⟨i, g, hl, ho, rest, hp⟩, hc⟩
    exact ⟨⟨⟨i, g, hl, ho, rest, by rw [← entries_bufs]; exact hp⟩,
      (canons_bufsH b).append hc.tail⟩, hc.head⟩
  · rintro ⟨⟨⟨i, g, hl, ho, rest, hp⟩, hc⟩, hb⟩
    exact ⟨⟨i, g, hl, ho, rest, by rw [entries_bufs]; exact hp⟩,
      Canons.cons hb fun x hx => hc x (List.mem_append_right _ hx)⟩

theorem foot_bufs (w : World) (b : IoBufs) (hs : List Handle) :
    foot w (.bufs b :: hs) = foot w (bufsH b ++ hs) := by
  simp only [foot_eq, List.flatMap_cons, parts_bufs, List.flatMap_append]

theorem foot_bufs_one (w : World) (b : IoBufs) : foot w [.bufs b] = foot w (bufsH b) := by
  rw [foot_bufs, List.append_nil]

/-- A single chunk shows its own bytes. -/
theorem view_single_bufs (w : World) (x : IoBuf) :
    view w (.bufs ⟨.Single x⟩) = view w (.buf x) := by
  show (([x].mapM fun x => viewBytes w (Handle.buf x).h)).map (fun vs => vs.flatten.toArray) = _
  cases h : viewBytes w (Handle.buf x).h <;> simp [List.mapM_cons, h, view]

/-- Handles valid together stay valid without the ones at the end. -/
theorem bufs_append_left {w : World} {hs ks : List Handle} (hb : Bufs w (hs ++ ks)) :
    Bufs w hs := by
  obtain ⟨⟨i, g, hl, ho, rest, hp⟩, hc⟩ := hb
  refine ⟨⟨i, g, hl, ho, entries i ks ++ rest, ?_⟩, hc.mono fun x hx => List.mem_append_left _ hx⟩
  rw [← List.append_assoc, ← entries_append]
  exact hp

/-- The generated drop of an `IoBufs` drops its one chunk, or its array or deque of chunks as a
slice. -/
theorem drop_glue_bufs_parts (b : IoBufs) :
    Commonware.Std.DropsEach (core.marker.Destruct.drop_glue b) (chunkBufs b) := by
  obtain ⟨inner⟩ := b
  cases inner with
  | Single x => exact .inl ⟨x, rfl, rfl⟩
  | Pair a => exact .inr (.inr rfl)
  | Triple a => exact .inr (.inr rfl)
  | Chunked d => exact .inr (.inr rfl)

/-! ## The drop of a chunk list -/

/-- Dropping the chunks `l` in order, valid with `hs`, leaves `hs` valid, spared and showing the
same bytes. -/
theorem dropAll_bufs (l : List IoBuf) : ∀ {w : World} {hs : List Handle},
    Bufs w (l.map .buf ++ hs) →
    wp (Commonware.Std.dropAll l)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' } w := by
  induction l with
  | nil =>
    intro w hs hb
    simp only [Commonware.Std.dropAll, wp_pure]
    exact ⟨hb, spared_refl _ _, fun _ _ => rfl⟩
  | cons x l ih =>
    intro w hs hb
    simp only [Commonware.Std.dropAll]
    rw [wp_bind]
    refine wp_mono (drop_buf_law hb) ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
    rintro _ w1 ⟨hb1, hsp1, hun1⟩
    simp only [Post.bind_ok]
    refine wp_mono (ih hb1) ?_ (fun h => h) (fun _ h => h) (fun h => h)
    rintro _ w2 ⟨hb2, hsp2, hun2⟩
    exact ⟨hb2, (hsp1.mono fun h hh => List.mem_append_right _ hh).trans hsp2,
      fun h hh => (hun2 h hh).trans (hun1 h (List.mem_append_right _ hh))⟩

/--
`drop_bufs` of `Std/BufferLawsOps.lean` over the generated drop of `IoBufs`, with the chunks
of `b` in place of `.bufs b`: the other handles stay valid, spared and show the same bytes.
Premise: the chunks of `b` are valid with `hs`.
Outcomes: ok only (each chunk's drop returns, `drop_buf_law`).
-/
theorem drop_bufs_chunked {w : World} {b : IoBufs} {hs : List Handle}
    (hb : Bufs w (bufsH b ++ hs)) :
    wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' } w := by
  exact (drop_glue_bufs_parts b).wp (dropAll_bufs _ hb)

/-- Every world of the drop of the chunks `l` in order differs from `w0` only in `fp`, when `fp`
holds their cells. -/
theorem dropAll_bufs_always {fp : List Nat} {w0 : World} (l : List IoBuf) :
    ∀ {w : World} {hs : List Handle}, Bufs w (l.map .buf ++ hs) → Stays fp w0 w →
      (∀ c ∈ foot w (l.map .buf), c ∈ fp) →
      (Commonware.Std.dropAll l).Always (Stays fp w0) w := by
  induction l with
  | nil =>
    intro w hs _ h0 _
    simp only [Commonware.Std.dropAll]
    exact M.always_pure.mpr h0
  | cons x l ih =>
    intro w hs hb h0 hf
    simp only [Commonware.Std.dropAll]
    have hfx : ∀ c ∈ foot w [.buf x], c ∈ fp := fun c hc => hf c (by
      rw [List.map_cons, foot_cons_eq]
      rw [foot_cons_eq, foot_nil, List.append_nil] at hc
      exact List.mem_append_left _ hc)
    have hm : (core.mem.drop_glue x).Always (Stays fp w0) w :=
      (drop_buf_always x hb).mono fun _ h => h0.trans (h.mono hfx)
    refine M.always_bind.mpr ⟨hm, fun _ w1 hr => ?_⟩
    obtain ⟨hb1, hsp1, -⟩ := wp_ok_of_result (drop_buf_law hb) hr
    refine ih hb1 (hm.result_ok hr) fun c hc => ?_
    have hfe : foot w1 (l.map .buf) = foot w (l.map .buf) :=
      (hsp1.mono fun h hh => List.mem_append_left _ hh).foot (bufs_append_left (forget hb))
    rw [hfe] at hc
    exact hf c (by rw [List.map_cons, foot_cons_eq]; exact List.mem_append_right _ hc)

/--
`drop_bufs_always` of `Std/BufferLawsAlways.lean` over the generated drop of `IoBufs`, with the
chunks of `b` in place of `.bufs b`: every world the drop passes through differs from the start
only in the cells of the chunks, new cells and the oracle position.
Premise: the chunks of `b` are valid with `hs`.
Outcomes: all.
-/
theorem drop_bufs_always_chunked {w : World} {hs : List Handle} (b : IoBufs)
    (hb : Bufs w (bufsH b ++ hs)) :
    (core.marker.Destruct.drop_glue b).Always (Stays (foot w (bufsH b)) w) w := by
  exact (drop_glue_bufs_parts b).always (dropAll_bufs_always _ hb (stays_refl _ w) fun c hc => hc)
    (wp_mono (dropAll_bufs _ hb) (fun _ _ _ => trivial) id (fun _ h => h.elim) fun h => h.elim)

/--
`drop_bufs_stays` of `Std/BufferLawsGuar.lean` over the generated drop of `IoBufs`, with the
chunks of `b` in place of `.bufs b`: a return changes no cell that existed outside the cells of
the chunks, and nothing but cells and the oracle position.
Premise: the chunks of `b` are valid with `hs`.
Outcomes: ok as stated (`drop_bufs_always_chunked` at the end world). No UB. The post allows the
others.
-/
theorem drop_bufs_stays_chunked (b : IoBufs) (w : World) {hs : List Handle}
    (hb : Bufs w (bufsH b ++ hs)) :
    wp (core.marker.Destruct.drop_glue b) (staysPost (foot w (bufsH b)) w) w := by
  have hw := drop_bufs_chunked hb
  have ha := drop_bufs_always_chunked b hb
  unfold wp at hw ⊢
  cases hr : (core.marker.Destruct.drop_glue b).result w with
  | ok m w' => exact ha.result_ok hr
  | panic => trivial
  | ub => rw [hr] at hw; exact hw.elim
  | crash w' => trivial
  | div => trivial

/-- The drop of a list performs only effects of a footprint `P` when each element's drop does. -/
theorem dropAll_within {T : Type} [core.marker.Destruct T] {P : Eff → Prop}
    (h : ∀ x : T, (core.mem.drop_glue x).Within P) :
    ∀ l : List T, (Commonware.Std.dropAll l).Within P
  | [] => M.within_pure _
  | x :: l => by
    have ih := dropAll_within h l
    have hx := h x
    simp only [Commonware.Std.dropAll]
    within_walk

/-- `drop_bufs_within` of `Std/BufferLawsAlways.lean` over the generated drop of `IoBufs`. -/
theorem drop_bufs_within [OwnerDropsRun RawBytes.callerOwners]
    (b : IoBufs) : (core.marker.Destruct.drop_glue b).Within BufEff := by
  exact (drop_glue_bufs_parts b).within fun x _ => drop_buf_within x

/-- `drop_bufs_within_run` of `Std/BufferLawsAlways.lean`: the generated drop of an `IoBufs`
never stops a poll. It drops the chunks in order, each by `drop_buf_within_run`. -/
theorem drop_bufs_within_run [OwnerDropsRun RawBytes.callerOwners] (b : IoBufs) :
    (core.marker.Destruct.drop_glue b).Within BufRunEff := by
  exact (drop_glue_bufs_parts b).within fun x _ => drop_buf_within_run x

/-- `drop_bufs_noIssue` of `Std/BufferLawsAlways.lean` over the generated drop of `IoBufs`. -/
theorem drop_bufs_noIssue [OwnerDropsRun RawBytes.callerOwners]
    (b : IoBufs) : (core.marker.Destruct.drop_glue b).NoIssue :=
  noIssue_of_within (drop_bufs_within b)

/-! ## Effects of the chunk-list operations -/

/-- `buf_into_bufs_within` of `Std/BufferLawsAlways.lean` over the generated code. -/
theorem buf_into_bufs_within (b : IoBuf) :
    (core.convert.From.«from» (Self := IoBufs) b).Within BufEff := by within_walk

theorem buf_into_bufs_noIssue (b : IoBuf) :
    (core.convert.From.«from» (Self := IoBufs) b).NoIssue :=
  noIssue_of_within (buf_into_bufs_within b)

/-- `into_bufs_within` of `Std/BufferLawsAlways.lean` over the generated code. -/
theorem into_bufs_within [OwnerDropsRun RawBytes.callerOwners] (b : IoBufMut) :
    (core.convert.From.«from» (Self := IoBufs) b).Within BufEff := by within_walk

theorem into_bufs_noIssue [OwnerDropsRun RawBytes.callerOwners] (b : IoBufMut) :
    (core.convert.From.«from» (Self := IoBufs) b).NoIssue :=
  noIssue_of_within (into_bufs_within b)

/-- `bufs_default_within` of `Std/BufferLawsAlways.lean` over the generated code. -/
theorem bufs_default_within :
    (core.default.Default.default (Self := IoBufs)).Within BufEff := by within_walk

theorem bufs_default_noIssue :
    (core.default.Default.default (Self := IoBufs)).NoIssue :=
  noIssue_of_within bufs_default_within

/-- `bufs_is_empty_within` of `Std/BufferLawsAlways.lean` over the generated code. -/
theorem bufs_is_empty_within (b : IoBufs) : (IoBufs.is_empty b).Within BufEff := by within_walk

theorem bufs_is_empty_noIssue (b : IoBufs) : (IoBufs.is_empty b).NoIssue :=
  noIssue_of_within (bufs_is_empty_within b)

/-! ## A chunk list of one buffer -/

/--
`buf_into_bufs` of `Std/BufferLawsOps.lean` over the generated `From<IoBuf> for IoBufs`: one chunk,
`b` itself, showing its bytes, and nothing of the others changed.
Premise: `b` is valid with `hs`.
Outcomes: ok only.
-/
theorem buf_into_bufs {w : World} {b : IoBuf} {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufs) b)
      { ok := fun y w' => Bufs w' (.bufs y :: hs) ∧ view w' (.bufs y) = view w (.buf b)
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  show wp (IoBufs.From_commonware_runtime_iobuf_buf_IoBuf.«from» b) _ w
  unfold IoBufs.From_commonware_runtime_iobuf_buf_IoBuf.«from»
  simp only [wp_pure]
  exact ⟨bufs_iff.mpr ⟨hb, trivial⟩, view_single_bufs w b, keeps_refl _ _, fun _ _ => rfl⟩

/--
`into_bufs` of `Std/BufferLaws.lean` over the generated `From<IoBufMut> for IoBufs`: one chunk, the
frozen `b`, showing the readable bytes of `b`, and nothing the others read changed.
Premise: `b` is valid with `hs`.
Outcomes: ok only (`freeze`).
-/
theorem into_bufs {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.From.from (Self := IoBufs) b)
      { ok := fun y w' => Bufs w' (.bufs y :: hs) ∧ view w' (.bufs y) = view w (.mut b)
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  show wp (IoBufs.From_commonware_runtime_iobuf_buf_IoBufMut.«from» b) _ w
  unfold IoBufs.From_commonware_runtime_iobuf_buf_IoBufMut.«from»
  rw [wp_bind]
  refine wp_mono (freeze hb) ?_ (fun h => h) (fun _ h => h) (fun h => h)
  rintro y w' ⟨hb', hv, hk, hu⟩
  simp only [Post.bind_ok, wp_pure]
  exact ⟨bufs_iff.mpr ⟨hb', trivial⟩, (view_single_bufs w' y).trans hv, hk, hu⟩

/--
`bufs_default` of `Std/BufferLawsOps.lean` over the generated `Default for IoBufs`: one empty chunk,
and nothing the others read changed.
Premise: the handles `hs` are valid together.
Outcomes: ok only (`default_buf`).
-/
theorem bufs_default {w : World} {hs : List Handle} (hb : Bufs w hs) :
    wp (core.default.Default.default (Self := IoBufs))
      { ok := fun y w' => Bufs w' (.bufs y :: hs) ∧ view w' (.bufs y) = some #[]
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  show wp IoBufs.Default.default _ w
  unfold IoBufs.Default.default
  rw [wp_bind]
  refine wp_mono (default_buf hb) ?_ (fun h => h) (fun _ h => h) (fun h => h)
  rintro y w' ⟨hb', hv, hk, hu⟩
  simp only [Post.bind_ok, wp_pure]
  exact ⟨bufs_iff.mpr ⟨hb', trivial⟩, (view_single_bufs w' y).trans hv, hk, hu⟩

/-! ## The bytes of a chunk list -/

theorem le_sum_of_mem' {l : List Nat} {x : Nat} (h : x ∈ l) : x ≤ l.sum := by
  induction l with
  | nil => cases h
  | cons y l ih =>
    rcases List.mem_cons.mp h with rfl | h
    · simp
    · have := ih h
      simp only [List.sum_cons]
      omega

/-- Valid chunks show bytes, as many as their lengths add up to. -/
theorem mapM_views {w : World} {hs : List Handle} : ∀ (l : List IoBuf),
    Bufs w (l.map .buf ++ hs) → ∃ vs, (l.mapM fun x => viewBytes w (Handle.buf x).h) = some vs ∧
      vs.flatten.length = (l.map blen).sum
  | [], _ => ⟨[], rfl, rfl⟩
  | x :: l, hb => by
    obtain ⟨a, hva, hsa⟩ := buf_view (bufs_head hb)
    obtain ⟨vs, hvs, hlen⟩ := mapM_views l (forget hb)
    have hv : viewBytes w (Handle.buf x).h = some a.toList := by
      rw [view_single w (h := .buf x) trivial] at hva
      obtain ⟨v, hv, rfl⟩ := Option.map_eq_some_iff.mp hva
      simpa using hv
    refine ⟨a.toList :: vs, by simp [List.mapM_cons, hv, hvs], ?_⟩
    simp only [List.flatten_cons, List.length_append, Array.length_toList, hlen, hsa,
      List.map_cons, List.sum_cons]

/--
`bufs_is_empty` of `Std/BufferLawsOps.lean` over the generated `IoBufs::is_empty`: it reads nothing
and
answers whether the chunks show no byte.
Premise: `b` is valid with `hs`: its chunks are, and it has the shape `bufs.rs` keeps. A pair of
empty chunks would not be empty for the code, and is no valid `IoBufs` (`Canon`).
Outcomes: ok only.
-/
theorem bufs_is_empty {w : World} {b : IoBufs} {hs : List Handle}
    (_hb : Bufs w (.bufs b :: hs)) :
    wp (IoBufs.is_empty b)
      { ok := fun e w' => w' = w
          ∧ ∃ a, view w (.bufs b) = some a ∧ e = (a.size == 0) } w := by
  obtain ⟨hb, hc⟩ := bufs_iff.mp _hb
  obtain ⟨vs, hvs, hlen⟩ := mapM_views (chunkBufs b) hb
  have hv : view w (.bufs b) = some vs.flatten.toArray := by
    show ((chunkBufs b).mapM fun x => viewBytes w (Handle.buf x).h).map _ = _
    rw [hvs]; rfl
  obtain ⟨inner⟩ := b
  cases inner with
  | Single x =>
    unfold IoBufs.is_empty
    simp only [buf_is_empty_eq, pure_bind, wp_pure]
    refine ⟨trivial, _, hv, ?_⟩
    simp only [chunkBufs, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil,
      Nat.add_zero] at hlen
    simp only [List.size_toArray, hlen]
  | Pair a =>
    unfold IoBufs.is_empty
    simp only [wp_pure]
    refine ⟨trivial, _, hv, ?_⟩
    obtain ⟨h2, hne⟩ := hc
    simp only [chunkBufs] at hlen hne
    have hpos : 0 < (a.toList.map blen).sum := by
      obtain ⟨x, hx⟩ : ∃ x, x ∈ a.toList := ⟨a[0], by simp⟩
      exact Nat.lt_of_lt_of_le (Nat.pos_of_ne_zero (hne x hx))
        (le_sum_of_mem' (List.mem_map_of_mem hx))
    simp only [List.size_toArray, hlen]
    exact (beq_eq_false_iff_ne.mpr (Nat.ne_of_gt hpos)).symm
  | Triple a =>
    unfold IoBufs.is_empty
    simp only [wp_pure]
    refine ⟨trivial, _, hv, ?_⟩
    obtain ⟨h3, hne⟩ := hc
    simp only [chunkBufs] at hlen hne
    have hpos : 0 < (a.toList.map blen).sum := by
      obtain ⟨x, hx⟩ : ∃ x, x ∈ a.toList := ⟨a[0], by simp⟩
      exact Nat.lt_of_lt_of_le (Nat.pos_of_ne_zero (hne x hx))
        (le_sum_of_mem' (List.mem_map_of_mem hx))
    simp only [List.size_toArray, hlen]
    exact (beq_eq_false_iff_ne.mpr (Nat.ne_of_gt hpos)).symm
  | Chunked d =>
    unfold IoBufs.is_empty
    simp only [wp_pure]
    refine ⟨trivial, _, hv, ?_⟩
    obtain ⟨h4, hne⟩ := hc
    simp only [chunkBufs] at hlen hne
    have hpos : 0 < (d.items.map blen).sum := by
      obtain ⟨x, hx⟩ := List.exists_mem_of_ne_nil d.items
        (List.ne_nil_of_length_pos (by omega))
      exact Nat.lt_of_lt_of_le (Nat.pos_of_ne_zero (hne x hx))
        (le_sum_of_mem' (List.mem_map_of_mem hx))
    simp only [List.size_toArray, hlen]
    exact (beq_eq_false_iff_ne.mpr (Nat.ne_of_gt hpos)).symm

/-! ## Companions, and the drop as the law files state it -/

/-- `buf_into_bufs_stays` of `Std/BufferLawsGuar.lean` over the generated code: no cell changes.
Premise: none used (the `Bufs` premise of the law files is kept). Outcomes: ok only. -/
theorem buf_into_bufs_stays (b : IoBuf) (w : World) {hs : List Handle}
    (_hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufs) b) (staysPost (foot w [.buf b]) w) w := by
  show wp (IoBufs.From_commonware_runtime_iobuf_buf_IoBuf.«from» b) _ w
  unfold IoBufs.From_commonware_runtime_iobuf_buf_IoBuf.«from»
  simp only [wp_pure]
  exact stays_refl _ w

/-- `buf_into_bufs_always` of `Std/BufferLawsAlways.lean` over the generated code. Premise: none
used. Outcomes: all. -/
theorem buf_into_bufs_always {w : World} {hs : List Handle} (b : IoBuf)
    (_hb : Bufs w (.buf b :: hs)) :
    (core.convert.From.«from» (Self := IoBufs) b).Always (Stays (foot w [.buf b]) w) w :=
  always_stays_read (by within_walk) _ _

/-- `buf_into_bufs_fresh` of `Std/BufferLawsGuar.lean`: the one chunk of the result is `b`.
Premise: none used. Outcomes: ok only. -/
theorem buf_into_bufs_fresh (b : IoBuf) (w : World) {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufs) b)
      (freshPost (foot w [.buf b]) w fun y => [.bufs y]) w := by
  show wp (IoBufs.From_commonware_runtime_iobuf_buf_IoBuf.«from» b) _ w
  unfold IoBufs.From_commonware_runtime_iobuf_buf_IoBuf.«from»
  simp only [wp_pure]
  intro c hc
  rw [foot_bufs_one] at hc
  exact .inl hc

/-- `into_bufs_stays` of `Std/BufferLawsGuar.lean` over the generated code (`freeze_stays`).
Premise: `b` is valid with `hs`. Outcomes: ok only. -/
theorem into_bufs_stays (b : IoBufMut) (w : World) {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufs) b) (staysPost (foot w [.mut b]) w) w := by
  show wp (IoBufs.From_commonware_runtime_iobuf_buf_IoBufMut.«from» b) _ w
  unfold IoBufs.From_commonware_runtime_iobuf_buf_IoBufMut.«from»
  rw [wp_bind]
  refine wp_mono (freeze_stays b w hb) ?_ (fun h => h) (fun _ h => h) (fun h => h)
  intro y w' h
  simp only [Post.bind_ok, wp_pure]
  exact h

/-- `into_bufs_always` of `Std/BufferLawsAlways.lean` over the generated code
(`freeze_always`). Premise: `b` is valid with `hs`. Outcomes: all. -/
theorem into_bufs_always {w : World} {hs : List Handle} (b : IoBufMut)
    (hb : Bufs w (.mut b :: hs)) :
    (core.convert.From.«from» (Self := IoBufs) b).Always (Stays (foot w [.mut b]) w) w :=
  always_bind_pure_of (freeze_always b hb)

/-- `into_bufs_fresh` of `Std/BufferLawsGuar.lean`: the one chunk of the result is the frozen `b`
(`freeze_fresh`). Premise: `b` is valid with `hs`. Outcomes: ok only. -/
theorem into_bufs_fresh (b : IoBufMut) (w : World) {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufs) b)
      (freshPost (foot w [.mut b]) w fun y => [.bufs y]) w := by
  show wp (IoBufs.From_commonware_runtime_iobuf_buf_IoBufMut.«from» b) _ w
  unfold IoBufs.From_commonware_runtime_iobuf_buf_IoBufMut.«from»
  rw [wp_bind]
  refine wp_mono (freeze_fresh b w hb) ?_ (fun h => h) (fun _ h => h) (fun h => h)
  intro y w' h
  simp only [Post.bind_ok, wp_pure]
  intro c hc
  rw [foot_bufs_one] at hc
  exact h c hc

/-- `bufs_default_stays` of `Std/BufferLawsGuar.lean` over the generated code
(`default_buf_stays`). Outcomes: ok only. -/
theorem bufs_default_stays (w : World) :
    wp (core.default.Default.default (Self := IoBufs)) (staysPost (foot w []) w) w := by
  show wp IoBufs.Default.default _ w
  unfold IoBufs.Default.default
  rw [wp_bind]
  refine wp_mono (default_buf_stays w) ?_ (fun h => h) (fun _ h => h) (fun h => h)
  intro y w' h
  simp only [Post.bind_ok, wp_pure]
  exact h

/-- `bufs_default_always` of `Std/BufferLawsAlways.lean` over the generated code: it makes
new cells only. Premise: none used. Outcomes: all. -/
theorem bufs_default_always {w : World} {hs : List Handle} (_hb : Bufs w hs) :
    (core.default.Default.default (Self := IoBufs)).Always (Stays (foot w []) w) w :=
  always_stays_read (by within_walk) _ _

/-- `bufs_default_fresh` of `Std/BufferLawsGuar.lean`: the one chunk of the result is a new empty
`IoBuf` (`default_buf_fresh`). Outcomes: ok only. -/
theorem bufs_default_fresh (w : World) :
    wp (core.default.Default.default (Self := IoBufs))
      (freshPost (foot w []) w fun y => [.bufs y]) w := by
  show wp IoBufs.Default.default _ w
  unfold IoBufs.Default.default
  rw [wp_bind]
  refine wp_mono (default_buf_fresh w) ?_ (fun h => h) (fun _ h => h) (fun h => h)
  intro y w' h
  simp only [Post.bind_ok, wp_pure]
  intro c hc
  rw [foot_bufs_one] at hc
  exact h c hc

/-- `bufs_is_empty_always` of `Std/BufferLawsAlways.lean`: it writes no cell. Premise: none used.
Outcomes: all. -/
theorem bufs_is_empty_always {w : World} {hs : List Handle} (b : IoBufs)
    (_hb : Bufs w (.bufs b :: hs)) :
    (IoBufs.is_empty b).Always (Stays (foot w [.bufs b]) w) w :=
  always_stays_read (by within_walk) _ _

/--
`drop_bufs` of `Std/BufferLawsOps.lean` over the generated drop of `IoBufs`: the other handles stay
valid, spared and show the same bytes.
Premise: `b` is valid with `hs`.
Outcomes: ok only (each chunk's drop returns, `drop_buf_law`).
-/
theorem drop_bufs {w : World} {b : IoBufs} {hs : List Handle} (hb : Bufs w (.bufs b :: hs)) :
    wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' } w :=
  drop_bufs_chunked (bufs_iff.mp hb).1

/-- `drop_bufs_always` of `Std/BufferLawsAlways.lean` over the generated drop: every world it passes
through differs from the start only in the cells of the chunks, new cells and the oracle position.
Premise: `b` is valid with `hs`. Outcomes: all. -/
theorem drop_bufs_always {w : World} {hs : List Handle} (b : IoBufs)
    (_hb : Bufs w (.bufs b :: hs)) :
    (core.marker.Destruct.drop_glue b).Always (Stays (foot w [.bufs b]) w) w := by
  rw [foot_bufs_one]
  exact drop_bufs_always_chunked b (bufs_iff.mp _hb).1

/-- `drop_bufs_stays` of `Std/BufferLawsGuar.lean` over the generated drop: a return changes no cell
that existed outside the cells of the chunks. Premise: `b` is valid with `hs`. Outcomes: ok as
stated, no UB. -/
theorem drop_bufs_stays (b : IoBufs) (w : World) {hs : List Handle}
    (_hb : Bufs w (.bufs b :: hs)) :
    wp (core.marker.Destruct.drop_glue b) (staysPost (foot w [.bufs b]) w) w := by
  rw [foot_bufs_one]
  exact drop_bufs_stays_chunked b w (bufs_iff.mp _hb).1

/-! ## Chunks laid end to end: the list facts the law files state (no Rust) -/

/-- Chunks laid end to end. -/
def cat (l : List (Array U8)) : Array U8 := ⟨l.flatMap (·.toList)⟩


/-- `ks` is `parts` with neighbours joined and empty chunks dropped: each non-empty chunk of
`ks` is a run of non-empty parts laid end to end, in order. -/
def Merges (ks parts : List (Array U8)) : Prop :=
  ∃ groups : List (List (Array U8)), (∀ g ∈ groups, g ≠ []) ∧
    groups.flatten = parts.filter (·.size != 0) ∧ ks.filter (·.size != 0) = groups.map cat

theorem cat_nil_of_sizes {l : List (Array U8)} (h : ∀ a ∈ l, a.size = 0) : cat l = #[] := by
  unfold cat
  induction l with
  | nil => rfl
  | cons a l ih =>
    obtain ⟨xs⟩ := a
    have hx : xs = [] := by
      have := h ⟨xs⟩ (List.mem_cons_self ..)
      simp only [List.size_toArray] at this
      exact List.eq_nil_of_length_eq_zero this
    subst hx
    simpa using ih fun b hb => h b (List.mem_cons_of_mem _ hb)

theorem cat_filter (l : List (Array U8)) : cat (l.filter (·.size != 0)) = cat l := by
  unfold cat
  congr 1
  induction l with
  | nil => rfl
  | cons a l ih =>
    obtain ⟨xs⟩ := a
    cases xs with
    | nil => simpa [List.filter_cons] using ih
    | cons x xs => simp [List.filter_cons, ih]

/-- One chunk of all the bytes merges any parts. -/
theorem merges_one (parts : List (Array U8)) : Merges [cat parts] parts := by
  by_cases h : parts.filter (·.size != 0) = []
  · refine ⟨[], by simp, by simp [h], ?_⟩
    have hz : cat parts = #[] := by
      rw [← cat_filter, h]; rfl
    simp [hz]
  · refine ⟨[parts.filter (·.size != 0)], by simpa using h, by simp, ?_⟩
    have hne : (cat parts).size ≠ 0 := by
      intro hz
      apply h
      rw [← cat_filter] at hz
      unfold cat at hz
      simp only [List.size_toArray, List.length_eq_zero_iff, List.flatMap_eq_nil_iff] at hz
      exact List.eq_nil_iff_forall_not_mem.mpr fun a ha => by
        have := hz a ha
        simp only [List.mem_filter, bne_iff_ne, ne_eq] at ha
        exact ha.2 (by simpa [Array.toList_eq_nil_iff] using this)
    simp [hne, cat_filter]

/-- What a merge keeps: a property of every part that empty chunks have and that holds of two
neighbours laid end to end holds of every chunk. Whole pages are such a property. -/
theorem Merges.forall {ks parts : List (Array U8)} (hm : Merges ks parts) {P : Array U8 → Prop}
    (hp : ∀ a ∈ parts, P a) (h0 : P #[]) (happ : ∀ a b, P a → P b → P (a ++ b)) :
    ∀ k ∈ ks, P k := by
  obtain ⟨groups, -, hflat, hks⟩ := hm
  have hcat : ∀ g : List (Array U8), (∀ a ∈ g, P a) → P (cat g) := by
    intro g hg
    induction g with
    | nil => exact h0
    | cons a g ih =>
      have : cat (a :: g) = a ++ cat g := by
        unfold cat; simp
      rw [this]
      exact happ _ _ (hg a (List.mem_cons_self ..))
        (ih fun b hb => hg b (List.mem_cons_of_mem _ hb))
  intro k hk
  by_cases hz : k.size = 0
  · have : k = #[] := by
      obtain ⟨xs⟩ := k
      simp only [List.size_toArray] at hz
      rw [List.eq_nil_of_length_eq_zero hz]
    rw [this]; exact h0
  · have hkf : k ∈ ks.filter (·.size != 0) := List.mem_filter.mpr ⟨hk, by simpa using hz⟩
    rw [hks] at hkf
    obtain ⟨g, hg, rfl⟩ := List.mem_map.mp hkf
    apply hcat
    intro a ha
    have : a ∈ groups.flatten := List.mem_flatten.mpr ⟨g, hg, ha⟩
    rw [hflat] at this
    exact hp a (List.mem_filter.mp this).1

/-! ## The view of a chunk list -/

/-- `chunks_view` (`view w (.bufs d) = some (cat (chunks w d))` with no premise) is false as
stated, whatever `chunks` and `cat` are: an `IoBufs` whose one chunk names no allocation has no
view in any world. The true form, with `Bufs`, is `view_bufs_chunks`. -/
theorem chunks_view_false (f : World → IoBufs → Array U8) :
    ¬ ∀ (w : World) (d : IoBufs), view w (.bufs d) = some (f w d) := by
  intro h
  have := h default ⟨.Single ⟨.addr 0, ⟨1⟩, ⟨⟨0⟩⟩⟩⟩
  simp [view, chunkBufs, Handle.h, viewBytes, bytesAt] at this

/-- A valid chunk list shows the bytes of its chunks laid end to end, as many as its chunk
lengths add up to. -/
theorem view_bufs_chunks {w : World} {d : IoBufs} {hs : List Handle}
    (hb : Bufs w (.bufs d :: hs)) :
    ∃ vs : List (List U8), view w (.bufs d) = some vs.flatten.toArray ∧
      vs.flatten.length = ((chunkBufs d).map blen).sum := by
  obtain ⟨hb, -⟩ := bufs_iff.mp hb
  obtain ⟨vs, hvs, hlen⟩ := mapM_views (chunkBufs d) hb
  refine ⟨vs, ?_, hlen⟩
  show ((chunkBufs d).mapM fun x => viewBytes w (Handle.buf x).h).map _ = _
  rw [hvs]; rfl

end Commonware.LawProof
