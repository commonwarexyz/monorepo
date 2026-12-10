import Commonware.Std.BufferIO
import Commonware.LawProof.AlwaysLaws
import Commonware.LawProof.BytesLaws
import Commonware.LawProof.Chunks
import Commonware.LawProof.PutSlice
import Commonware.LawProof.SetLen
import Commonware.LawProof.VocabRely
import Commonware.LawProof.FreezeAlways

/-!
# The memory side of storage I/O over the generated buffers

The laws of `Std/BufferLawsIO.lean` for the runtime model of `Std/BufferIO.lean`: a read hands
back a new buffer made by the generated `with_capacity`, `set_len` and `From<IoBufMut>` around
the bytes the read stores, and a write reads the readable cells of each chunk.

```text
 law             proof
 ioBytes_spec    the read of each chunk is the generated AsRef of IoBuf (buf_as_ref), the
                 world unchanged, the bytes those of view
 ioBytes_*       a read of cells only (always_stays_read)
 readOut_*       with_capacity, the fill and set_len as put_slice on an empty buffer, From
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

export Commonware.Buf (readOut ioBytes)

/-! ## The bytes of a write -/

/-- A handle among valid handles is valid on its own. -/
theorem bufs_one_of_mem {w : World} {hs : List Handle} {h : Handle} (hb : Bufs w hs)
    (hm : h ∈ hs) : Bufs w [h] := by
  obtain ⟨s, t, rfl⟩ := List.append_of_mem hm
  exact bufs_head (perm hb List.perm_middle)

theorem chunksOf_eq (io : IoBufs) : Buf.chunksOf io = chunkBufs io := rfl

/-- The read of one chunk is the generated `AsRef<[u8]>` of `IoBuf`. -/
theorem fromRawParts_buf_eq (x : IoBuf) :
    Raw.fromRawParts x.ptr x.len.val.toNat = core.convert.AsRef.as_ref (T := Array U8) x := by
  show _ = IoBuf.AsRef_Slice.as_ref x
  unfold IoBuf.AsRef_Slice.as_ref
  simp

/-- The reads of valid chunks change nothing and give their views. -/
theorem wp_mapM_chunks {w : World} :
    ∀ l : List IoBuf, (∀ x ∈ l, Bufs w [.buf x]) →
    wp (l.mapM fun x => Raw.fromRawParts x.ptr x.len.val.toNat)
      { ok := fun vs w' => w' = w
          ∧ l.mapM (fun x => viewBytes w (Handle.buf x).h) = some (vs.map Array.toList) } w
  | [], _ => by
    simp [wp_pure]
  | x :: l, h => by
    rw [List.mapM_cons, wp_bind, fromRawParts_buf_eq]
    refine wp_mono (buf_as_ref (h x (by simp))) ?_ (fun h => h.elim) (fun _ h => h.elim)
      (fun h => h.elim)
    intro a w1 hh
    obtain ⟨hw1, hv⟩ := hh
    subst w1
    rw [Post.bind_ok, wp_bind]
    refine wp_mono (wp_mapM_chunks l fun y hy => h y (by simp [hy])) ?_ (fun h => h.elim)
      (fun _ h => h.elim) (fun h => h.elim)
    intro vs w2 hh
    obtain ⟨hw2, hvs⟩ := hh
    subst w2
    rw [Post.bind_ok, wp_pure]
    refine ⟨rfl, ?_⟩
    rw [view_single w (h := .buf x) trivial] at hv
    obtain ⟨l', hl', rfl⟩ := Option.map_eq_some_iff.mp hv
    simp [List.mapM_cons, hl', hvs]

/-- `ioBytes_spec` of `Std/BufferLawsIO.lean` over the runtime model: the bytes a write sends
are the readable bytes of `io`, read in place, the world unchanged. Premise: `io` is valid with
the handles `hs`. Outcomes: ok as above. No panic, UB, crash or divergence. -/
theorem ioBytes_spec {w : World} {io : IoBufs} {hs : List Handle}
    (hb : Bufs w (.bufs io :: hs)) :
    wp (ioBytes io) { ok := fun a w' => w' = w ∧ view w (.bufs io) = some a } w := by
  have hx : ∀ x ∈ chunkBufs io, Bufs w [.buf x] := fun x hx =>
    bufs_one_of_mem (bufs_iff.mp hb).1 (List.mem_append_left _ (List.mem_map_of_mem hx))
  show wp (Buf.ioBytes io) _ w
  unfold Buf.ioBytes
  rw [wp_bind, chunksOf_eq]
  refine wp_mono (wp_mapM_chunks _ hx) ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  intro vs w1 hh
  obtain ⟨hw1, hvs⟩ := hh
  subst w1
  rw [Post.bind_ok, wp_pure]
  exact ⟨rfl, by simp [view, hvs]⟩

/-- Reading cells in order writes none. -/
theorem within_mapM {α β : Type} {A : Eff → Prop} (f : α → M β) (hf : ∀ x, (f x).Within A) :
    ∀ l : List α, (l.mapM f).Within A
  | [] => M.within_pure _
  | x :: l => by
    rw [List.mapM_cons]
    exact (hf x).bind fun _ => (within_mapM f hf l).bind fun _ => M.within_pure _

theorem ioBytes_read (io : IoBufs) : (ioBytes io).Within (BufIn []) := by
  show (Buf.ioBytes io).Within _
  unfold Buf.ioBytes
  refine (within_mapM _ (fun x => ?_) _).bind fun _ => M.within_pure _
  rw [fromRawParts_buf_eq]
  show (IoBuf.AsRef_Slice.as_ref x).Within _
  within_walk

/-- `ioBytes_within` of `Std/BufferLawsAlways.lean`: the read of the bytes a write sends performs
cell operations and draws only. -/
theorem ioBytes_within (io : IoBufs) : (ioBytes io).Within BufEff :=
  (ioBytes_read io).mono fun _ h => bufIn_bufEff h

/-- `ioBytes_always` of `Std/BufferLawsAlways.lean`: every world the read passes through is
`Stays` of the start, for the cells of `io` and so for any cells: it writes none. Premise: the
law's `Bufs`, not needed. Outcomes: all. -/
theorem ioBytes_always {w : World} {io : IoBufs} {hs : List Handle}
    (_hb : Bufs w (.bufs io :: hs)) :
    (ioBytes io).Always (Stays (foot w [.bufs io]) w) w :=
  always_stays_read (ioBytes_read io) _ w


/-! ## The buffer of a read -/

theorem usize_of_lt {n : Nat} (h : n < 2 ^ 64) : (⟨n.toUInt64⟩ : Usize).val.toNat = n := by
  show (UInt64.ofNat n).toNat = n
  rw [UInt64.toNat_ofNat']
  exact Nat.mod_eq_of_lt h

/-- The fill of a read and `set_len`, on a valid buffer with no readable byte and room for `src`:
one run, to the world that `put_slice` of `src` reaches, with the handle that `put_slice`
returns. So the laws of `put_slice` hold for it. -/
theorem fill_run {β : Type} {w : World} {m : IoBufMut} {hs : List Handle} {src : Array U8}
    (hb : Bufs w (.mut m :: hs)) (h0 : len m = 0) (hfit : src.size ≤ cap m)
    (hsrc : src.size < 2 ^ 63) :
    ∃ W : World,
      (∀ (f : Unit × IoBufMut → M β) (Q : Post β),
        wp (Raw.copyFromValue src m.ptr src.size >>= fun _ =>
          IoBufMut.set_len m ⟨src.size.toUInt64⟩ >>= f) Q w
          = wp (f ((), setLen m src.size)) Q W)
      ∧ (∀ Q : Post (Unit × IoBufMut),
          wp (bytes.buf.buf_mut.BufMut.put_slice m src) Q w → Q.ok ((), setLen m src.size) W) := by
  have hnn := mut_nonnull hb
  have hsrc' : src.size ≤ isizeMax := by unfold isizeMax; omega
  have hn : (⟨src.size.toUInt64⟩ : Usize).val.toNat = src.size := usize_of_lt (by omega)
  have hset : IoBufMut.set_len m ⟨src.size.toUInt64⟩ = pure ((), setLen m src.size) := by
    rw [set_len_eq, hn]
    simp [hfit]
  -- The handle put_slice returns is setLen m src.size.
  have hret : ∀ r : Unit × IoBufMut, r.2.ptr = m.ptr → r.2.cap = m.cap → r.2.owner = m.owner →
      len r.2 = len m + src.size → r = ((), setLen m src.size) := by
    rintro ⟨⟨⟩, ⟨p2, l2, c2, o2⟩⟩ hp hc ho hl
    obtain ⟨p1, l1, c1, o1⟩ := m
    simp only at hp hc ho hl ⊢
    subst hp hc ho
    have h0' : l1.val.toNat = 0 := h0
    have hl' : l2.val.toNat = l1.val.toNat + src.size := hl
    have : l2 = ⟨src.size.toUInt64⟩ := usize_ext (by rw [hn]; omega)
    subst this
    rfl
  -- The second conjunct from the exact world of put_slice.
  have hput : ∀ W : World, (∀ (r : Unit × IoBufMut) (w' : World), r.2.ptr = m.ptr →
      r.2.cap = m.cap → r.2.owner = m.owner → len r.2 = len m + src.size →
      ((src.size = 0 ∧ w' = w) ∨
        (0 < src.size ∧ ∃ a base s o x bl slot, m.ptr = .into a base s o ∧
          w.cells[a]? = some slot ∧ allocOf w a = some x ∧ x.content = .bytes bl ∧
          o + len m + src.size ≤ bl.length ∧
          w' = withBytes w a slot x (storeAt bl (src.toList.map some) (o + len m)))) → w' = W) →
      ∀ Q : Post (Unit × IoBufMut),
        wp (bytes.buf.buf_mut.BufMut.put_slice m src) Q w → Q.ok ((), setLen m src.size) W := by
    intro W hW Q hQ
    have hw := wp_and' hQ (put_slice_world src hb hsrc')
    unfold wp at hw
    cases hr : (bytes.buf.buf_mut.BufMut.put_slice m src).result w with
    | ok r w' =>
      rw [hr] at hw
      obtain ⟨hq, hptr, hcap, hown, hlen, -, hcase⟩ := hw
      rw [← hret r hptr hcap hown hlen, ← hW r w' hptr hcap hown hlen hcase]
      exact hq
    | panic =>
      rw [hr] at hw
      have := hw.2
      omega
    | ub => rw [hr] at hw; exact hw.elim
    | crash w' => rw [hr] at hw; exact hw.2.elim
    | div => rw [hr] at hw; exact hw.2.elim
  by_cases hk0 : src.size = 0
  · -- Nothing is stored: the world stays.
    refine ⟨w, fun f Q => ?_, hput w fun r w' _ _ _ _ hc => ?_⟩
    · have hsrc0 : src = #[] := Array.eq_empty_of_size_eq_zero hk0
      subst hsrc0
      simp only [Array.size_empty] at hset
      rw [wp_bind]
      simp only [copyFromValue, Array.size_empty, Nat.le_refl, ite_true, List.take_zero,
        List.map_nil, writeRegion, List.isEmpty_nil, hnn, Bool.false_eq_true, ite_false,
        wp_pure, Post.bind_ok, hset, pure_bind]
    · rcases hc with ⟨-, rfl⟩ | ⟨h, -⟩
      · rfl
      · omega
  · -- The bytes are stored at the pointer: one cell changes, the block.
    have hcap0 : 0 < m.cap.val.toNat := by unfold cap at hfit; omega
    obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
    have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
    simp only [Handle.h, repH] at hrep
    obtain ⟨a, base, s, o, x, bl, hp, hx, hl, hw, hc, hbl, hos⟩ := repMut_block hrep hcap0
    rw [lessOf, allocOf_cellsLess] at hx
    obtain ⟨slot, hslot⟩ : ∃ slot, w.cells[a]? = some slot := by
      unfold allocOf cellAs at hx
      cases h : w.cells[a]? with
      | none => rw [h] at hx; cases hx
      | some sl => exact ⟨sl, rfl⟩
    have hne : src.toList.map some ≠ [] := by
      intro h
      have := congrArg List.length h
      simp only [List.length_map, Array.length_toList, List.length_nil] at this
      exact hk0 this
    refine ⟨withBytes w a slot x (storeAt bl (src.toList.map some) o), fun f Q => ?_,
      hput _ fun r w' _ _ _ _ hcase => ?_⟩
    · have hfit2 : o + (src.toList.map some).length ≤ bl.length := by
        simp only [List.length_map, Array.length_toList]
        unfold cap at hfit
        omega
      have htake : List.take src.size src.toList = src.toList := List.take_of_length_le (by simp)
      rw [wp_bind, hp]
      simp only [copyFromValue, Nat.le_refl, ite_true, htake]
      rw [wp_writeRegion_bytes hx hslot hl hw hc hne hfit2]
      simp only [Post.bind_ok, hset, pure_bind]
    · rcases hcase with
        ⟨h, -⟩ | ⟨-, a', base', s', o', x', bl', slot', hp', hslot', hx', hc', -, rfl⟩
      · exact absurd h hk0
      · rw [hp] at hp'
        cases hp'
        rw [hslot] at hslot'
        cases hslot'
        rw [hx] at hx'
        cases hx'
        rw [hc] at hc'
        cases hc'
        rw [h0, Nat.add_zero]


/-- The capacity a read asks for: at least the bytes read, below `2 ^ 63` when they are. -/
theorem readCap_bounds (bytes : Array U8) (c : Nat) (h : bytes.size < 2 ^ 63) :
    Buf.readCap bytes c < 2 ^ 63 ∧ bytes.size ≤ Buf.readCap bytes c := by
  unfold Buf.readCap
  by_cases hm : max bytes.size c < 2 ^ 63
  · simp only [hm, ↓reduceIte]
    exact ⟨by simp, Nat.le_max_left _ _⟩
  · simp only [hm, ↓reduceIte, Nat.min_eq_left (Nat.le_of_lt h)]
    exact ⟨h, Nat.le_refl _⟩

/-- A read of `2 ^ 63` bytes or more asks for a capacity of `2 ^ 63`. -/
theorem readCap_big (bytes : Array U8) (c : Nat) (h : 2 ^ 63 ≤ bytes.size) :
    Buf.readCap bytes c = 2 ^ 63 := by
  unfold Buf.readCap
  have hm : ¬ max bytes.size c < 2 ^ 63 := fun hm => by
    have := Nat.le_max_left bytes.size c
    omega
  simp only [hm, ↓reduceIte, Nat.min_eq_right h]

/-- An `IoBufsMut` of one chunk is that chunk for validity. -/
theorem bufs_muts_single {w : World} {x : IoBufMut} {hs : List Handle}
    (h : Bufs w (.mut x :: hs)) : Bufs w (.muts ⟨.Single x⟩ :: hs) := by
  obtain ⟨⟨i, g, hl, ho, rest, hp⟩, hc⟩ := h
  exact ⟨⟨i, g, hl, ho, rest, hp⟩, Canons.cons trivial hc.tail⟩

theorem view_muts_single (w : World) (x : IoBufMut) :
    view w (.muts ⟨.Single x⟩) = view w (.mut x) := by
  simp only [view, chunkMuts, List.mapM_cons, List.mapM_nil]
  cases viewBytes w (Handle.mut x).h <;> simp

theorem foot_muts_single (w : World) (x : IoBufMut) :
    foot w [.muts ⟨.Single x⟩] = foot w [.mut x] := by
  simp [foot, footOf, chunkMuts]

/-- The generated `From<IoBufMut> for IoBufsMut`: one chunk, nothing run. -/
theorem from_mut_eq (x : IoBufMut) :
    core.convert.From.«from» (Self := IoBufsMut) x = pure ⟨.Single x⟩ := by
  show IoBufsMut.From_commonware_runtime_iobuf_buf_IoBufMut.«from» x = _
  unfold IoBufsMut.From_commonware_runtime_iobuf_buf_IoBufMut.«from»
  simp

/-- An empty valid buffer shows no byte. -/
theorem view_empty_mut {w : World} {m : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut m :: hs))
    (h0 : len m = 0) : view w (.mut m) = some #[] := by
  obtain ⟨a, ha⟩ := Option.isSome_iff_exists.mp (mut_view hb).2.2
  have hs0 : a.size = 0 := by rw [view_size hb ha, h0]
  rw [ha, Array.eq_empty_of_size_eq_zero hs0]

theorem keeps_trans {fp : List Nat} {w w1 w2 : World} (h1 : Keeps fp w w1) (h2 : Keeps fp w1 w2) :
    Keeps fp w w2 :=
  ⟨Nat.le_trans h1.1 h2.1, fun i hi => (h2.2 i hi).trans (h1.2 i hi)⟩

/-- `readOut_spec` of `Std/BufferLawsIO.lean` over the runtime model, for a read of fewer than
`2 ^ 63` bytes: the buffer of a read is a new handle, valid with the others, whose readable
bytes are `bytes`. No cell that existed changed and nothing else of the world did. Premises:
the handles `hs` are valid, `bytes.size < 2 ^ 63` (the length of a slice, so of every read the
runtime hands back). Outcomes: ok as above. No panic, UB, crash or divergence. -/
theorem readOut_spec_of {w : World} {hs : List Handle} (bytes : Array U8) (capacity : Nat)
    (hb : Bufs w hs) (hsz : bytes.size < 2 ^ 63) :
    wp (readOut bytes capacity)
      { ok := fun y w' => Bufs w' (.muts y :: hs) ∧ view w' (.muts y) = some bytes
          ∧ Stays [] w w' ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  obtain ⟨hlt, hge⟩ := readCap_bounds bytes capacity hsz
  have hN : (⟨(Buf.readCap bytes capacity).toUInt64⟩ : Usize).val.toNat
      = Buf.readCap bytes capacity := usize_of_lt (by omega)
  show wp (Buf.readOut bytes capacity) _ w
  unfold Buf.readOut
  rw [wp_bind]
  refine wp_mono (wp_and' (wp_and' (with_capacity _ hb) (with_capacity_stays _ w))
    (with_capacity_fresh _ w)) ?_ (fun h => absurd (by rw [hN]; exact hlt) h.1.1)
    (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
  intro m w1 hh
  obtain ⟨⟨⟨hb1, hl0, hcap, -, hk1, hun1⟩, hst1⟩, hfr1⟩ := hh
  rw [Post.bind_ok]
  have hfit : bytes.size ≤ cap m := by rw [hcap, hN]; exact hge
  obtain ⟨W, hrun, hput⟩ := fill_run (β := IoBufsMut) hb1 hl0 hfit hsz
  rw [hrun]
  simp only [from_mut_eq, wp_pure]
  obtain ⟨hbW, hvW, -, -, hkW, hunW⟩ := hput _ (put_slice bytes hb1 hsz)
  have hstW : Stays (foot w1 [.mut m]) w1 W := hput _ (put_stays bytes hb1 hsz)
  refine ⟨bufs_muts_single hbW, ?_, ?_, ?_, fun h hh => (hunW h hh).trans (hun1 h hh)⟩
  · rw [view_muts_single, hvW, view_empty_mut hb1 hl0]
    simp
  · refine stays_fresh (Stays.mono hst1 fun _ hc => by simp [foot_nil] at hc) (fun c hc => ?_) hstW
    rcases (hfr1 : FootFrom (foot w []) w w1 [.mut m]) c hc with h | h
    · simp [foot_nil] at h
    · exact h
  · have hf : foot w1 hs = foot w hs := foot_keeps hb hk1
    exact keeps_trans hk1 (by rw [← hf]; exact hkW)

/-- `readOut_spec` as `Std/BufferLawsIO.lean` states it is false for the runtime model: a read
of `2 ^ 63` bytes asks `IoBufMut::with_capacity` for `2 ^ 63` bytes, which panics. The true
form is `readOut_spec_of`, with `bytes.size < 2 ^ 63`. -/
theorem readOut_spec_false :
    ¬ ∀ (w : World) (hs : List Handle) (bytes : Array U8) (capacity : Nat), Bufs w hs →
      wp (readOut bytes capacity)
        { ok := fun y w' => Bufs w' (.muts y :: hs) ∧ view w' (.muts y) = some bytes
            ∧ Stays [] w w' ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  intro h
  let w := World.init []
  let bytes : Array U8 := Array.replicate (2 ^ 63) 0
  have hbig : 2 ^ 63 ≤ bytes.size := by simp [bytes]
  have h1 := h w [] bytes 0 (bufs_nil w)
  change wp (Buf.readOut bytes 0) _ w at h1
  unfold Buf.readOut at h1
  rw [wp_bind, readCap_big bytes 0 hbig] at h1
  have h2 := wp_and' h1 (with_capacity ⟨(2 ^ 63 : Nat).toUInt64⟩ (bufs_nil w))
  have hn : (⟨(2 ^ 63 : Nat).toUInt64⟩ : Usize).val.toNat = 2 ^ 63 := usize_of_lt (by omega)
  unfold wp at h2
  cases hr : (IoBufMut.with_capacity ⟨(2 ^ 63 : Nat).toUInt64⟩).result w with
  | ok m w' =>
    rw [hr] at h2
    have := h2.2.2.2.2.1
    rw [hn] at this
    omega
  | panic => rw [hr] at h2; exact h2.1
  | ub => rw [hr] at h2; exact h2.elim
  | crash w' => rw [hr] at h2; exact h2.1
  | div => rw [hr] at h2; exact h2.1

/-- `readOut_fresh` of `Std/BufferLawsIO.lean` over the runtime model: the read buffer reaches only
new cells. Premise: none. Outcomes: ok as above, or a panic for a read of `2 ^ 63` bytes or more
(the post accepts it). No UB, crash or divergence. -/
theorem readOut_fresh (bytes : Array U8) (capacity : Nat) (w : World) :
    wp (readOut bytes capacity) (freshPost (foot w []) w fun y => [.muts y]) w := by
  show wp (Buf.readOut bytes capacity) _ w
  unfold Buf.readOut
  rw [wp_bind]
  by_cases hsz : bytes.size < 2 ^ 63
  · obtain ⟨hlt, hge⟩ := readCap_bounds bytes capacity hsz
    have hN : (⟨(Buf.readCap bytes capacity).toUInt64⟩ : Usize).val.toNat
        = Buf.readCap bytes capacity := usize_of_lt (by omega)
    refine wp_mono (wp_and' (with_capacity _ (bufs_nil w)) (with_capacity_fresh _ w)) ?_
      (fun _ => trivial) (fun _ h => h.1.elim) (fun h => h.1.elim)
    intro m w1 hh
    obtain ⟨⟨hb1, hl0, hcap, -, hk1, -⟩, hfr1⟩ := hh
    rw [Post.bind_ok]
    have hfit : bytes.size ≤ cap m := by rw [hcap, hN]; exact hge
    obtain ⟨W, hrun, hput⟩ := fill_run (β := IoBufsMut) hb1 hl0 hfit hsz
    rw [hrun]
    simp only [from_mut_eq, wp_pure]
    have hfW := hput _ (put_fresh bytes hb1 hsz)
    have hbW := (hput _ (put_slice bytes hb1 hsz)).1
    intro c hc
    rw [foot_muts_single] at hc
    right
    rcases (hfW : FootFrom (foot w1 [.mut m]) w1 W [.mut (setLen m bytes.size)]) c hc with h | h
    · rcases (hfr1 : FootFrom (foot w []) w w1 [.mut m]) c h with h' | h'
      · simp [foot_nil] at h'
      · exact h'
    · have := hk1.1
      omega
  · have hbig : 2 ^ 63 ≤ bytes.size := by omega
    rw [readCap_big bytes capacity hbig]
    refine wp_mono (with_capacity ⟨(2 ^ 63 : Nat).toUInt64⟩ (bufs_nil w)) ?_ (fun _ => trivial)
      (fun _ h => h.elim) (fun h => h.elim)
    intro m w1 hh
    have hn : (⟨(2 ^ 63 : Nat).toUInt64⟩ : Usize).val.toNat = 2 ^ 63 := usize_of_lt (by omega)
    have := hh.2.2.2.1
    rw [hn] at this
    omega


/-- `readOut_within` of `Std/BufferLawsAlways.lean` over the runtime model: making the buffer of a
read performs cell operations and draws only. -/
theorem readOut_within (bytes : Array U8) (capacity : Nat) :
    (readOut bytes capacity).Within BufEff := by
  show (Buf.readOut bytes capacity).Within _
  unfold Buf.readOut
  within_walk

/-- After `with_capacity`, the fill, `set_len` and `From` write only the block of the new
buffer. -/
theorem fill_within_block (bytes : Array U8) (m : IoBufMut) :
    (do Raw.copyFromValue bytes m.ptr bytes.size
        let (_, m) ← IoBufMut.set_len m ⟨bytes.size.toUInt64⟩
        core.convert.From.«from» (Self := IoBufsMut) m).Within (BufIn (allocId m.ptr).toList) := by
  obtain ⟨p, l, c, o⟩ := m
  cases p <;> simp only [allocId, Option.toList] <;> within_walk

/-- `readOut_always` of `Std/BufferLawsAlways.lean` over the runtime model: every world on the way
differs from the start only in new cells and the oracle position. Premise: the law's `Bufs`.
Outcomes: all, as the run passes through no world after a panic. -/
theorem readOut_always (bytes : Array U8) (capacity : Nat) {w : World} {hs : List Handle}
    (hb : Bufs w hs) :
    (readOut bytes capacity).Always (Stays (foot w []) w) w := by
  show (Buf.readOut bytes capacity).Always _ w
  unfold Buf.readOut
  refine M.always_bind_of_wp (with_capacity_always _ hb)
    (wp_and' (wp_and' (with_capacity _ hb) (with_capacity_stays _ w)) (with_capacity_fresh _ w))
    fun m w1 hh => ?_
  obtain ⟨⟨⟨hb1, -, -, -, -, -⟩, hst1⟩, hfr1⟩ := hh
  have hst1' : Stays [] w w1 := Stays.mono hst1 fun _ hc => by simp [foot_nil] at hc
  have hnew : ∀ c ∈ (allocId m.ptr).toList, w.cells.length ≤ c := by
    intro c hc
    have hcf : c ∈ foot w1 [.mut m] := by
      simp only [Option.mem_toList] at hc
      simp [foot, footOf, Handle.h, footH, hc]
    rcases (hfr1 : FootFrom (foot w []) w w1 [.mut m]) c hcf with h | h
    · simp [foot_nil] at h
    · exact h
  refine ((fill_within_block bytes m).always (stable_bufIn _ w1) (stays_refl _ w1)).mono
    fun w2 h2 => ?_
  rw [foot_nil]
  exact stays_fresh hst1' hnew h2

end Commonware.LawProof
