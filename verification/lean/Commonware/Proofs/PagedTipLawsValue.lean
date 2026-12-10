import Commonware.Proofs.PagedTipLawsAppend
import Commonware.Std.BytesAdapters

/-!
# Paged tip buffer: `try_append_value` of a `u64`

`Buffer::try_append_value` (tip.rs) encodes a value straight into the tail of the buffer. For a
`u64` the encoder is `put_u64`: the eight big-endian bytes through `put_slice`. When the value
fits the page the tip ends in, the tip takes one of two paths:

```text
 the tail allocation has room (it holds whole pages, at least one):
   prefix | tail ...... spare |        put_slice of the eight bytes into the tail
 the tail has no allocation (capacity 0, so nothing is buffered):
   (empty) | tail (no room) |          next = allocate_growth(8, 0): one page
                                       write through limit(tail, 0).chain_mut(next).limit(8):
                                       the first writer has no room, every byte goes to next
                                       in one chunk (chunk_mut, copy, advance_mut)
                                       the empty tail joins the prefix, next is the tail
```

Both keep the invariant of the tip and add the eight bytes at the end of the content. The one
chunk write leaves the world and the handle that `put_slice` of the same bytes into `next`
leaves (`put_chain_result`), so the buffer laws of `put_slice` carry over.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedTip.Laws

open Commonware Commonware.Buf
open Commonware.Proofs.PagedTip (un uz un_lt un_uz uz_un un_inj usub uadd ult ugt ule ubeq
  toU64_eq growRequest growRequest_mod nextMul umax umin compare_gt)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-- The bytes that `u64::write` puts into a writer: `put_u64`, eight big-endian bytes. -/
def u64Bytes (x : U64) : Array U8 := Commonware.Std.beBytes 8 x.toNat

theorem u64Bytes_size (x : U64) : (u64Bytes x).size = 8 := by
  simp [u64Bytes, Commonware.Std.beBytes]

/-- `u64::encode_size` is `SIZE`, eight. -/
theorem encode_size_u64 (x : U64) :
    commonware_codec.codec.EncodeSize.encode_size (Self := U64) x = pure (8 : Usize) := rfl

/-- `u64::write` into an `IoBufMut` is `put_slice` of its eight bytes. -/
theorem write_u64_mut (x : U64) (t : IoBufMut) :
    commonware_codec.codec.Write.write (Self := U64) x t =
      bytes.buf.buf_mut.BufMut.put_slice t (u64Bytes x) := by
  show (do
    let (_, t6) ← bytes.buf.buf_mut.BufMut.put_slice t (u64Bytes x)
    pure ((), t6) : M (Unit × IoBufMut)) = _
  conv => rhs; rw [← bind_pure (bytes.buf.buf_mut.BufMut.put_slice t (u64Bytes x))]

/-! ## The chain path -/

/-- `BufMut` of `&mut IoBufMut`, as the generated code passes it to the adapters. -/
abbrev iM : bytes.buf.buf_mut.BufMut IoBufMut :=
  @bytes.buf.buf_mut.instBufMutRefMut _
    commonware_runtime.«commonware_runtime::iobuf::buf::{impl#42}»

/-- `BufMut` of `Limit<&mut IoBufMut>`. -/
abbrev iL : bytes.buf.buf_mut.BufMut (bytes.buf.limit.Limit IoBufMut) :=
  @bytes.buf.limit.Limit.instBufMut _ iM

/-- `BufMut` of `Chain<Limit<&mut IoBufMut>, &mut IoBufMut>`. -/
abbrev iC : bytes.buf.buf_mut.BufMut
    (bytes.buf.chain.Chain (bytes.buf.limit.Limit IoBufMut) IoBufMut) :=
  @bytes.buf.chain.Chain.instBufMut _ _ iL iM

/-- The writer of the chain path: `limit(tail, spare).chain_mut(next).limit(size)`. -/
abbrev ChainDst := bytes.buf.limit.Limit
  (bytes.buf.chain.Chain (bytes.buf.limit.Limit IoBufMut) IoBufMut)

/-- `BufMut` of the writer of the chain path. -/
abbrev iD : bytes.buf.buf_mut.BufMut ChainDst := @bytes.buf.limit.Limit.instBufMut _ iC

/-- `remaining_mut` of `IoBufMut` with its length within its capacity. -/
theorem remaining_mut_mut (t : IoBufMut) (h : len t ≤ cap t) :
    iM.remaining_mut t = pure (uz (cap t - len t)) := by
  show commonware_runtime.iobuf.buf.IoBufMut.BufMut.remaining_mut t = _
  unfold commonware_runtime.iobuf.buf.IoBufMut.BufMut.remaining_mut
  have hs := usub t.cap t.len h
  simp only [pure_bind]
  rw [hs]
  rfl

/-- A writer limited to zero bytes has no room. -/
theorem remaining_mut_limit0 (t : IoBufMut) (h : len t ≤ cap t) :
    iL.remaining_mut ⟨t, 0⟩ = pure (0 : Usize) := by
  show (do
    let r ← iM.remaining_mut t
    pure (if r.val ≤ (0 : Usize).val then r else 0)) = _
  rw [remaining_mut_mut t h, pure_bind]
  congr 1
  split
  · rename_i hle
    apply un_inj
    have : un (uz (cap t - len t)) ≤ 0 := hle
    show un (uz (cap t - len t)) = 0
    omega
  · rfl

/-- The chain of a writer without room and `next`: the room of `next`. -/
theorem remaining_mut_chain (t nb : IoBufMut) (ht : len t ≤ cap t) (hn : len nb ≤ cap nb) :
    iC.remaining_mut ⟨⟨t, 0⟩, nb⟩ = pure (uz (cap nb - len nb)) := by
  have hc : cap nb < 2 ^ 64 := nb.cap.val.toNat_lt
  show (do
    let x ← iL.remaining_mut ⟨t, 0⟩
    let y ← iM.remaining_mut nb
    core.num.Usize.saturating_add x y) = _
  rw [remaining_mut_limit0 t ht, pure_bind, remaining_mut_mut nb hn, pure_bind,
    core.num.Usize.saturating_add_eq]
  congr 1
  apply un_inj
  have hlt : cap nb - len nb < 2 ^ 64 := by omega
  have e1 : un (uz (cap nb - len nb)) = cap nb - len nb := un_uz _ hlt
  show un (uz (min (un (0 : Usize) + un (uz (cap nb - len nb))) (2 ^ 64 - 1))) =
    un (uz (cap nb - len nb))
  rw [e1, un_zero, Nat.zero_add, Nat.min_eq_left (by omega), un_uz _ hlt]

/-- The writer of the chain path limited to `n` bytes that `next` has room for: room `n`. -/
theorem remaining_mut_dst (t nb : IoBufMut) (n : Nat) (ht : len t ≤ cap t)
    (hn : len nb + n ≤ cap nb) :
    iD.remaining_mut ⟨⟨⟨t, 0⟩, nb⟩, uz n⟩ = pure (uz n) := by
  have hc : cap nb < 2 ^ 64 := nb.cap.val.toNat_lt
  show (do
    let r ← iC.remaining_mut ⟨⟨t, 0⟩, nb⟩
    pure (if r.val ≤ (uz n).val then r else uz n)) = _
  rw [remaining_mut_chain t nb ht (by omega), pure_bind]
  congr 1
  split
  · rename_i hle
    apply un_inj
    have h1 : un (uz (cap nb - len nb)) = cap nb - len nb := un_uz _ (by omega)
    have h2 : un (uz n) = n := un_uz _ (by omega)
    have : un (uz (cap nb - len nb)) ≤ un (uz n) := hle
    rw [h1, h2] at this ⊢
    omega
  · rfl

/-- `chunk_mut` of the writer of the chain path: the region `next` gives, cut to the limit.
Premise: `chunk_mut` of `next` gives a region of at least `n` bytes and changes nothing. -/
theorem chunk_mut_dst {w : World} {t nb : IoBufMut} {n : Nat} {p : Raw.Ptr} {m : Nat}
    (ht : len t ≤ cap t) (hn : n < 2 ^ 64) (hmn : n ≤ m)
    (hchunk : ∀ Q : Post (Raw.UninitSlice × IoBufMut),
      wp (bytes.buf.buf_mut.BufMut.chunk_mut nb) Q w = Q.ok (⟨p, m⟩, nb) w)
    (Q : Post (Raw.UninitSlice × ChainDst)) :
    wp (iD.chunk_mut ⟨⟨⟨t, 0⟩, nb⟩, uz n⟩) Q w = Q.ok (⟨p, n⟩, ⟨⟨⟨t, 0⟩, nb⟩, uz n⟩) w := by
  have hu : (uz n).val.toNat = n := un_uz n hn
  show wp (do
    let (bytes, inner) ← iC.chunk_mut ⟨⟨t, 0⟩, nb⟩
    let s ← bytes.index 0 (min bytes.len (uz n).val.toNat)
    pure (s, { (⟨⟨⟨t, 0⟩, nb⟩, uz n⟩ : ChainDst) with inner := inner })) Q w = _
  have hc : iC.chunk_mut ⟨⟨t, 0⟩, nb⟩ = (do
      let (s, b) ← bytes.buf.buf_mut.BufMut.chunk_mut nb
      pure (s, { (⟨⟨t, 0⟩, nb⟩ : bytes.buf.chain.Chain (bytes.buf.limit.Limit IoBufMut) IoBufMut)
        with b := b })) := by
    show (do
      let r ← iL.remaining_mut ⟨t, 0⟩
      if 0 < r.val then do
        let (s, a) ← iL.chunk_mut ⟨t, 0⟩
        pure (s, { (⟨⟨t, 0⟩, nb⟩ : bytes.buf.chain.Chain (bytes.buf.limit.Limit IoBufMut) IoBufMut)
          with a := a })
      else do
        let (s, b) ← iM.chunk_mut nb
        pure (s, { (⟨⟨t, 0⟩, nb⟩ : bytes.buf.chain.Chain (bytes.buf.limit.Limit IoBufMut) IoBufMut)
          with b := b })) = _
    rw [remaining_mut_limit0 t ht, pure_bind]
    rfl
  rw [hc, bind_assoc, wp_bind, hchunk]
  simp only [Post.bind_ok, pure_bind, hu, Nat.min_eq_right hmn, Raw.UninitSlice.index, massert,
    decide_true, ite_true, Nat.zero_le, hmn, Raw.add, Nat.sub_zero, wp_pure]

/-- `advance_mut` of the writer of the chain path by its limit: `next` grows by it. -/
theorem advance_mut_dst (t nb : IoBufMut) (n : Nat) (ht : len t ≤ cap t)
    (hn : len nb + n ≤ cap nb) :
    iD.advance_mut ⟨⟨⟨t, 0⟩, nb⟩, uz n⟩ (Raw.usize n) =
      pure ((), ⟨⟨⟨t, 0⟩, setLen nb (len nb + n)⟩, 0⟩) := by
  have hc : cap nb < 2 ^ 64 := nb.cap.val.toNat_lt
  have hu : (Raw.usize n).val.toNat = n := un_uz n (by omega)
  show (do
    massert (decide ((Raw.usize n).val ≤ (uz n).val))
    let ((), inner) ← iC.advance_mut ⟨⟨t, 0⟩, nb⟩ (Raw.usize n)
    pure ((), ({ inner := inner, limit := ⟨(uz n).val - (Raw.usize n).val⟩ } : ChainDst))) = _
  have ha : iC.advance_mut ⟨⟨t, 0⟩, nb⟩ (Raw.usize n) =
      pure ((), ⟨⟨t, 0⟩, setLen nb (len nb + n)⟩) := by
    show (do
      let aRem ← iL.remaining_mut ⟨t, 0⟩
      if aRem.val ≠ 0 then
        if (Raw.usize n).val ≤ aRem.val then do
          let ((), a) ← iL.advance_mut ⟨t, 0⟩ (Raw.usize n)
          pure ((), { (⟨⟨t, 0⟩, nb⟩ : bytes.buf.chain.Chain (bytes.buf.limit.Limit IoBufMut)
            IoBufMut) with a := a })
        else do
          let ((), a) ← iL.advance_mut ⟨t, 0⟩ aRem
          let ((), b) ← iM.advance_mut nb ⟨(Raw.usize n).val - aRem.val⟩
          pure ((), ({ a := a, b := b } : bytes.buf.chain.Chain
            (bytes.buf.limit.Limit IoBufMut) IoBufMut))
      else do
        let ((), b) ← iM.advance_mut nb (Raw.usize n)
        pure ((), { (⟨⟨t, 0⟩, nb⟩ : bytes.buf.chain.Chain (bytes.buf.limit.Limit IoBufMut)
          IoBufMut) with b := b })) = _
    rw [remaining_mut_limit0 t ht, pure_bind]
    have hadv : iM.advance_mut nb (Raw.usize n) = pure ((), setLen nb (len nb + n)) := by
      have := LawProof.advance_mut_eq nb (Raw.usize n) (by omega) (by rw [hu]; omega)
      rw [hu] at this
      exact this
    have hz : (¬ (0 : Usize).val = 0) ↔ False := ⟨fun h => h rfl, False.elim⟩
    simp only [hz, ite_false, hadv, pure_bind]
  have hle : decide ((Raw.usize n).val ≤ (uz n).val) = true := by
    simp [Raw.usize]
  have h0 : (⟨(uz n).val - (Raw.usize n).val⟩ : Usize) = 0 := by
    simp [Raw.usize]
    rfl
  rw [hle, ha]
  simp only [massert, ite_true, pure_bind, h0]

open Commonware.Raw.Rep (allocOf)
open Commonware.LawProof (withBytes storeAt)

/--
The default `put_slice` of bytes through the writer of the chain path, when the first writer has
no room and `next` has room for `src`: one chunk, all of it into `next` right after its
readable bytes. It leaves the world in which the block of `next` holds `src` there, the world
`put_slice` of `src` into `next` leaves (`LawProof.put_slice_world`).
Premises: `next` is valid with `hs`, `src` is not empty and fits the room of `next`, and the
first writer has its length within its capacity.
Outcomes: ok only. No panic, UB, crash or divergence.
-/
theorem put_chain_wp {w : World} {t nb : IoBufMut} {hs : List Handle} (src : Array U8)
    (hb : Bufs w (.mut nb :: hs)) (h0 : src.size ≠ 0) (hfit : len nb + src.size ≤ cap nb)
    (ht : len t ≤ cap t) :
    ∃ a base s o x bl slot, nb.ptr = .into a base s o ∧ w.cells[a]? = some slot ∧
      allocOf w a = some x ∧ x.content = .bytes bl ∧ o + len nb + src.size ≤ bl.length ∧
      ∀ Q : Post (Unit × ChainDst),
        wp (@bytes.buf.buf_mut.BufMut.put_slice _ iD ⟨⟨⟨t, 0⟩, nb⟩, uz src.size⟩ src) Q w =
          Q.ok ((), ⟨⟨⟨t, 0⟩, setLen nb (len nb + src.size)⟩, 0⟩)
            (withBytes w a slot x (storeAt bl (src.toList.map some) (o + len nb))) := by
  have hc : cap nb < 2 ^ 64 := nb.cap.val.toNat_lt
  have hn : src.size < 2 ^ 64 := by omega
  obtain ⟨a, base, s, o, x, bl, slot, hp, hslot, hx, hl, hw, hcx, hbl, hos, hsz, hchunk⟩ :=
    LawProof.chunk_mut_spare hb (by omega)
  have hfitb : o + len nb + src.size ≤ bl.length := by omega
  refine ⟨a, base, s, o, x, bl, slot, hp, hslot, hx, hcx, hfitb, fun Q => ?_⟩
  show wp (Commonware.Std.putSliceDefault iD.remaining_mut iD.advance_mut iD.chunk_mut
    ⟨⟨⟨t, 0⟩, nb⟩, uz src.size⟩ src) Q w = _
  unfold Commonware.Std.putSliceDefault
  rw [remaining_mut_dst t nb src.size ht hfit, pure_bind]
  have hun : (uz src.size).val.toNat = src.size := un_uz _ hn
  simp only [hun, Nat.lt_irrefl, ite_false]
  rw [wp_rustLoop_unfold]
  simp only [h0, ite_false, bind_assoc]
  rw [wp_bind, chunk_mut_dst ht hn (by omega) hchunk]
  have hext : src.extract 0 src.size = src := by simp
  have hcopy := LawProof.wp_copyFromSlice_block (base := base) (s := s) hx hslot hl hw hcx src h0
    hfitb
  simp only [Post.bind_ok, Nat.min_self, Raw.UninitSlice.index, massert, decide_true, ite_true,
    Nat.zero_le, Nat.le_refl, Raw.add, Nat.sub_zero, pure_bind, hext, wp_bind, hcopy,
    advance_mut_dst t nb src.size ht hfit]
  rw [wp_rustLoop_unfold]
  simp

/-- A program whose `wp` is the same normal return for every post has that return as its
meaning. -/
theorem result_of_wp_eq {α : Type} {m : M α} {w w' : World} {a : α}
    (h : ∀ Q : Post α, wp m Q w = Q.ok a w') : m.result w = .ok a w' := by
  have h1 := h { ok := fun a' w'' => a' = a ∧ w'' = w' }
  have h2 : (({ ok := fun a' w'' => a' = a ∧ w'' = w' } : Post α).ok a w') := ⟨rfl, rfl⟩
  rw [← h1, wp_def] at h2
  cases hr : m.result w with
  | ok a' w'' =>
    rw [hr] at h2
    obtain ⟨rfl, rfl⟩ := h2
    rfl
  | panic => rw [hr] at h2; exact h2.elim
  | ub => rw [hr] at h2; exact h2.elim
  | crash w'' => rw [hr] at h2; exact h2.elim
  | div => rw [hr] at h2; exact h2.elim

/-- Two programs with the same meaning in `w` have the same `wp` in front of a continuation. -/
theorem wp_bind_of_result {α β : Type} {m m' : M α} {w : World} (h : m.result w = m'.result w)
    (k : α → M β) (Q : Post β) : wp (m >>= k) Q w = wp (m' >>= k) Q w := by
  simp only [wp_def, M.result_bind, h]

/-- The put of the chain path means `put_slice` of `src` into `next`, with the writer of the
chain path around the new `next`. Premises as `put_chain_wp`. -/
theorem put_chain_result {w : World} {t nb : IoBufMut} {hs : List Handle} (src : Array U8)
    (hb : Bufs w (.mut nb :: hs)) (h0 : src.size ≠ 0) (hsrc : src.size < 2 ^ 63)
    (hfit : len nb + src.size ≤ cap nb) (ht : len t ≤ cap t) :
    (@bytes.buf.buf_mut.BufMut.put_slice _ iD ⟨⟨⟨t, 0⟩, nb⟩, uz src.size⟩ src).result w =
      (bytes.buf.buf_mut.BufMut.put_slice nb src >>= fun r =>
        pure ((), (⟨⟨⟨t, 0⟩, r.2⟩, 0⟩ : ChainDst))).result w := by
  obtain ⟨a, base, s, o, x, bl, slot, hp, hslot, hx, hcx, hfitb, hwp⟩ :=
    put_chain_wp src hb h0 hfit ht
  rw [result_of_wp_eq hwp, M.result_bind]
  have hcb := nb.cap.val.toNat_lt
  have hsrc' : src.size ≤ Raw.isizeMax := by unfold Raw.isizeMax; omega
  have h1 := LawProof.put_slice_world src hb hsrc'
  rw [wp_def] at h1
  cases hr : (bytes.buf.buf_mut.BufMut.put_slice nb src).result w with
  | ok r w'' =>
    rw [hr] at h1
    obtain ⟨hptr, hcap, hown, hlen, -, hcase⟩ := h1
    rcases hcase with ⟨hk0, -⟩ |
      ⟨-, a', base', s', o', x', bl', slot', hp', hslot', hx', hc', -, hw'⟩
    · exact absurd hk0 h0
    · rw [hp] at hp'
      obtain ⟨rfl, rfl, rfl, rfl⟩ : a = a' ∧ base = base' ∧ s = s' ∧ o = o' := by
        cases hp'; exact ⟨rfl, rfl, rfl, rfl⟩
      rw [hslot] at hslot'
      cases hslot'
      rw [hx] at hx'
      cases hx'
      rw [hcx] at hc'
      cases hc'
      have hr2 : r.2 = setLen nb (len nb + src.size) := by
        obtain ⟨_, ⟨p2, l2, c2, o2⟩⟩ := r
        obtain ⟨p1, l1, c1, o1⟩ := nb
        simp only at hptr hcap hown hlen hcb ⊢
        subst hptr hown hcap
        unfold setLen
        congr
        apply LawProof.usize_ext
        simp only [len, cap] at hlen hfit ⊢
        have hU : UInt64.size = 2 ^ 64 := rfl
        rw [hlen]
        exact (UInt64.toNat_ofNat_of_lt' (by omega)).symm
      simp only [M.result_pure, hr2, hw']
  | panic =>
    rw [hr] at h1
    exact absurd h1 (by simp only [Post.holds]; omega)
  | ub => rw [hr] at h1; exact h1.elim
  | crash w'' => rw [hr] at h1; exact h1.elim
  | div => rw [hr] at h1; exact h1.elim

/-- `u64::write` into the writer of the chain path is its `put_slice` of the eight bytes. -/
theorem write_u64_dst (x : U64) (d : ChainDst) :
    (letI : bytes.buf.buf_mut.BufMut ChainDst := iD;
      commonware_codec.codec.Write.write (Self := U64) x d) =
      @bytes.buf.buf_mut.BufMut.put_slice ChainDst iD d (u64Bytes x) := by
  show (do
    let (_, t6) ← @bytes.buf.buf_mut.BufMut.put_slice ChainDst iD d (u64Bytes x)
    pure ((), t6) : M (Unit × ChainDst)) = _
  conv => rhs; rw [← bind_pure (@bytes.buf.buf_mut.BufMut.put_slice ChainDst iD d (u64Bytes x))]

/-- The writer of the chain path after its limit is used up: no room left. -/
theorem remaining_mut_spent (t nb : IoBufMut) (ht : len t ≤ cap t) (hn : len nb ≤ cap nb) :
    iD.remaining_mut ⟨⟨⟨t, 0⟩, nb⟩, 0⟩ = pure (0 : Usize) := by
  show (do
    let r ← iC.remaining_mut ⟨⟨t, 0⟩, nb⟩
    pure (if r.val ≤ (0 : Usize).val then r else 0)) = _
  rw [remaining_mut_chain t nb ht hn, pure_bind]
  congr 1
  split
  · rename_i hle
    apply un_inj
    have : un (uz (cap nb - len nb)) ≤ 0 := hle
    show un (uz (cap nb - len nb)) = 0
    omega
  · rfl

/-- The put of the chain path performs buffer effects only, for every writer and source. -/
theorem within_put_chain (d : ChainDst) (src : Array U8) :
    (@bytes.buf.buf_mut.BufMut.put_slice ChainDst iD d src).Within Buf.BufEff := by
  show (Commonware.Std.putSliceDefault iD.remaining_mut iD.advance_mut iD.chunk_mut d src).Within _
  unfold Commonware.Std.putSliceDefault
  within_walk


/-! ## `try_append_value` of a `u64` -/

/--
`Buffer::try_append_value` of a `u64` under the invariant, when the value fits the flush
threshold and the page the buffered bytes end in. It returns the logical offset of its first
byte, `offset + len`, and the tip holds the eight big-endian bytes after the old ones.

Premises: the invariant with the other handles `hs`, `hfit` (the new length is within the flush
threshold), `hsize` (`offset + len` fits `u64`, else `Buffer::size` panics), `hpage` (the
value fits the page the buffered bytes end in), `hps` (a page fits an allocation).

Outcomes. A `wp` fact: the call writes and may allocate buffer memory.
- ok: `some (offset + len)`. The new buffer satisfies `Inv` with `hs`, its content is the old
  content followed by the eight bytes, its length grew by eight, offset, capacity and page size
  are unchanged, the bytes of `hs` are unchanged, and the world outside buffer memory is as
  before. Of the cells that existed only those of the old prefix and tail changed (`Stays`), and
  the new prefix and tail reach those or new cells (`FootFrom`).
- panic, crash, div: none under the premises.
-/
theorem try_append_value_u64_spec {w : World} {hs : List Handle} {b : tip.Buffer}
    (h : Inv w hs b) (x : U64) (hfit : un b.len + 8 ≤ un b.capacity)
    (hsize : b.offset.toNat + un b.len < 2 ^ 64) (hpage : un b.len + 8 ≤ un b.page_size)
    (hps : un b.page_size < 2 ^ 63) :
    wp (tip.Buffer.try_append_value (T := U64) b x)
      { ok := fun r w' => r.1 = some (b.offset + b.len.val) ∧ Inv w' hs r.2
          ∧ content w' r.2 = content w b ++ u64Bytes x ∧ r.2.offset = b.offset
          ∧ r.2.capacity = b.capacity ∧ r.2.page_size = b.page_size
          ∧ un r.2.len = un b.len + 8 ∧ Unmoved hs w w' ∧ Rest w w'
          ∧ Stays (foot w [.bufs b.«prefix», .mut b.tail]) w w'
          ∧ FootFrom (foot w [.bufs b.«prefix», .mut b.tail]) w w'
              [.bufs r.2.«prefix», .mut r.2.tail] } w := by
  have hfitT := h.tail_fit
  have hlim := h.tail_lim
  have hc64 := un_lt b.capacity
  have hsp : spare b < 2 ^ 64 := by unfold spare; omega
  have hend : un b.len + 8 < 2 ^ 64 := by omega
  have hnb : ¬ un b.capacity < un b.len + 8 := by omega
  have hT := h.tail_view
  have hTs := h.tailView_size
  have hP := h.prefix_view
  have h8 : un (8 : Usize) = 8 := rfl
  have hbsz := u64Bytes_size x
  unfold tip.Buffer.try_append_value
  simp only [encode_size_u64, pure_bind, TipEnv.checked_add, h8, hend, ite_true,
    core.ops.try_trait.Try.branch, ugt, un_uz _ hend, hnb, decide_false, Bool.false_eq_true,
    ite_false, size_eq, hsize, tail_spare_eq h, ule, un_uz _ hsp]
  by_cases hle : 8 ≤ spare b
  · -- The tail has room: `put_slice` of the eight bytes into it.
    simp only [hle, decide_true, ite_true, mut_len'_eq, pure_bind, write_u64_mut, bind_assoc]
    have hsz : (u64Bytes x).size < 2 ^ 63 := by rw [hbsz]; omega
    refine wp_seq (wp_and (wp_and (Buf.put_slice (u64Bytes x) h.tail_bufs hsz)
      (put_stays _ h.tail_bufs hsz)) (put_fresh _ h.tail_bufs hsz)) ?_
      (fun hp => absurd hp.1.1 (by rw [hbsz]; unfold spare at hle; omega))
      (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
    rintro ⟨⟨⟩, t⟩ w₁ ⟨⟨⟨hb₁, hv₁, hl₁, hc₁, hk₁, hu₁⟩, hs₁⟩, hf₁⟩
    have hlt : len t < 2 ^ 64 := by rw [hl₁, hbsz]; unfold spare at hle; omega
    have hsub : Usize.sub ⟨(len t).toUInt64⟩ ⟨(len b.tail).toUInt64⟩ = pure (uz 8) := by
      rw [usub _ _ (by
        show un (uz (len b.tail)) ≤ un (uz (len t))
        rw [un_uz _ (by omega), un_uz _ hlt, hl₁]; omega)]
      congr 1
      apply un_inj
      rw [un_uz _ (by rw [un_uz _ hlt, un_uz _ (by omega)]; omega), un_uz _ hlt,
        un_uz _ (by omega), hl₁, hbsz]
      simp only [Nat.add_sub_cancel_left]
      exact (un_uz 8 (by omega)).symm
    simp only [mut_len'_eq, pure_bind, hsub, wp_pure]
    have heq : ((uz 8 : Usize) == (8 : Usize)) = true := rfl
    simp only [heq, ite_true, wp_pure]
    have hp₁ : prefixBytes w₁ { b with tail := t, len := uz (un b.len + 8) }
        = prefixBytes w b := by
      simp only [prefixBytes]; rw [unmoved_head hu₁]
    have ht₁ : tailView w₁ { b with tail := t, len := uz (un b.len + 8) }
        = tailView w b ++ u64Bytes x := by
      simp only [tailView]; rw [hv₁, hT]; rfl
    refine ⟨trivial, ⟨bufs_swap hb₁, h.ps_pos, h.cap_whole, h.cap_page, ?_, ?_, ?_, ?_⟩, ?_, trivial,
      trivial, trivial, un_uz _ hend, unmoved_tail hu₁, Stays.rest hs₁,
      hs₁.mono (foot_mono (by simp)),
      (footFrom_own (hs := [.bufs b.«prefix»]) (by simp) (by simp) (forget h.tail_bufs)
        hk₁).append (hf₁.widen (foot_mono (by simp)))⟩
    · rw [hp₁]; exact h.prefix_whole
    · show cap t % _ = 0
      rw [hc₁]; exact h.tail_whole
    · show cap t < _
      rw [hc₁]; exact hlim
    · show un (uz (un b.len + 8)) = _ + len t
      rw [un_uz _ hend, hp₁, hl₁, h.len_eq, hbsz]; omega
    · simp only [content, hp₁, ht₁, Array.append_assoc]
  · -- The tail has no room. Its allocation holds whole pages and the value fits the page, so it
    -- has none: nothing is buffered, and every byte goes to a new tail of one page.
    have hgt : spare b < 8 := by omega
    have hcap0 : cap b.tail = 0 := by
      have hw := h.tail_whole
      have hps := h.ps_pos
      rcases Nat.eq_zero_or_pos (cap b.tail) with h0 | h0
      · exact h0
      · exfalso
        have : un b.page_size ≤ cap b.tail := Nat.le_of_dvd h0 (Nat.dvd_of_mod_eq_zero hw)
        have := h.len_eq
        unfold spare at hgt
        omega
    have hlen0 : len b.tail = 0 := by omega
    have hpre0 : (prefixBytes w b).size = 0 := by
      have hpw := h.prefix_whole
      have := h.len_eq
      rcases Nat.eq_zero_or_pos (prefixBytes w b).size with h0 | h0
      · exact h0
      · exfalso
        have : un b.page_size ≤ (prefixBytes w b).size :=
          Nat.le_of_dvd h0 (Nat.dvd_of_mod_eq_zero hpw)
        omega
    have hlen : un b.len = 0 := by have := h.len_eq; omega
    have hspare0 : spare b = 0 := by unfold spare; omega
    have hmul := h.filled_mod
    simp only [hle, decide_false, Bool.false_eq_true, ite_false]
    rw [allocate_growth_req b (8 : Usize) (uz (spare b)) h.ps_pos
      (by rw [un_uz _ hsp, h8]; exact hgt) (by rw [un_uz _ hsp]; omega)
      (by rw [un_uz _ hsp]; exact hmul)]
    simp only [un_uz _ hsp, h8]
    have hreq : growRequest (un b.len) (spare b) 8 (un b.capacity) (un b.page_size) =
        un b.page_size := by
      rw [hlen, hspare0]
      unfold growRequest
      have hm : max (8 - 0) (max (un b.page_size) (min (0 + 0) (un b.capacity - (0 + 0)))) =
          un b.page_size := by omega
      rw [hm]
      unfold nextMul
      simp [Nat.mod_self]
    have h64 : growRequest (un b.len) (spare b) 8 (un b.capacity) (un b.page_size) < 2 ^ 64 := by
      rw [hreq]; omega
    simp only [h64, ite_true]
    have hval : (uz (growRequest (un b.len) (spare b) 8 (un b.capacity)
        (un b.page_size))).val.toNat = un b.page_size := (un_uz _ h64).trans hreq
    refine wp_seq (wp_and (wp_and (with_capacity _ h.bufs) (with_capacity_stays _ w))
      (with_capacity_fresh _ w)) ?_ (fun hp => absurd hp.1.1 (by rw [hval]; omega))
      (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
    intro nx w₁ ⟨⟨⟨hb₁, hl₁, hc₁, h63, hk₁, hu₁⟩, hs₁⟩, hf₁⟩
    rw [hval] at hc₁
    -- Write the eight bytes through the writer of the chain path: all of them go to `next`.
    have hz : (uz (spare b) : Usize) = 0 := by rw [hspare0]; rfl
    have h8u : (8 : Usize) = uz (u64Bytes x).size := by rw [hbsz]; rfl
    simp only [bytes.buf.buf_mut.BufMut.limit_eq, bytes.buf.buf_mut.BufMut.chain_mut_eq,
      pure_bind, hz, write_u64_dst]
    rw [h8u]
    have hsz : (u64Bytes x).size < 2 ^ 63 := by rw [hbsz]; omega
    have hres := put_chain_result (t := b.tail) (u64Bytes x) hb₁ (by rw [hbsz]; omega) hsz
      (by rw [hl₁, hc₁, hbsz]; omega) hfitT
    rw [wp_bind_of_result hres, bind_assoc]
    simp only [pure_bind]
    refine wp_seq (wp_and (wp_and (Buf.put_slice (u64Bytes x) hb₁ hsz)
      (put_stays _ hb₁ hsz)) (put_fresh _ hb₁ hsz)) ?_
      (fun hp => absurd hp.1.1 (by rw [hl₁, hc₁, hbsz]; omega))
      (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
    rintro ⟨⟨⟩, n₁⟩ w₂ ⟨⟨⟨hb₂, hv₂, hl₂, hc₂, hk₂, hu₂⟩, hs₂⟩, hf₂⟩
    simp only [Post.bind_ok, wp_pure, pure_bind]
    -- No room is left in the writer, so the length check passes.
    rw [remaining_mut_spent b.tail n₁ hfitT (by rw [hl₂, hc₂, hl₁, hc₁, hbsz]; omega)]
    simp only [pure_bind, beq_self_eq_true, ite_true]
    -- Retire the empty old tail into the prefix.
    have hP₂ : view w₂ (.bufs b.«prefix») = some (prefixBytes w b) := by
      rw [hu₂ _ (by simp), hu₁ _ (by simp), hP]
    have hT₂ : view w₂ (.mut b.tail) = some (tailView w b) := by
      rw [hu₂ _ (by simp), hu₁ _ (by simp), hT]
    have hTsz : (tailView w b).size = 0 := by rw [hTs, hlen0]
    have hb₂' : Bufs w₂ (.mut b.tail :: .bufs b.«prefix» :: .mut n₁ :: hs) :=
      perm (bufs_rot hb₂) (List.Perm.cons _ (List.Perm.swap _ _ _))
    refine wp_seq (retire_tail_spec (b := b) hb₂' hP₂ hT₂ h.ps_pos (by rw [hTsz]; omega)) ?_
      (fun hp => absurd (by rw [hTsz]; exact Nat.zero_mod _) hp) (fun _ => False.elim) False.elim
    rintro r w₄ ⟨p', rfl, hb₄, hv₄, hu₄, hr₄, hsp₄, hS₄, hF₄⟩
    simp only [wp_pure]
    -- The cell frame: of the cells of `w` only the old prefix's and tail's changed.
    have hS₁ : Stays (foot w [.bufs b.«prefix», .mut b.tail]) w w₁ :=
      hs₁.mono (foot_mono (by simp))
    have hP₁ : FootFrom (foot w [.bufs b.«prefix», .mut b.tail]) w w₁ [.bufs b.«prefix»] :=
      footFrom_own (by simp) (by simp) h.bufs hk₁
    have hX₁ : FootFrom (foot w [.bufs b.«prefix», .mut b.tail]) w w₁ [.mut b.tail] :=
      footFrom_own (by simp) (by simp) h.bufs hk₁
    have hN₁ : FootFrom (foot w [.bufs b.«prefix», .mut b.tail]) w w₁ [.mut nx] :=
      hf₁.widen (foot_mono (by simp))
    obtain ⟨hS₂, hM₁⟩ := frame_step hS₁ hN₁ hs₂ hf₂
    have hT₂' : FootFrom (foot w [.bufs b.«prefix», .mut b.tail]) w w₂ [.mut b.tail] :=
      footFrom_keeps hX₁ (by simp) (forget hb₁) hk₂
    have hP₂' : FootFrom (foot w [.bufs b.«prefix», .mut b.tail]) w w₂ [.bufs b.«prefix»] :=
      footFrom_keeps hP₁ (by simp) (forget hb₁) hk₂
    obtain ⟨hS₄', hQ⟩ := frame_step hS₂ (hT₂'.append hP₂') hS₄ hF₄
    have hM₂ := footFrom_spared hM₁ (by simp) (bufs_sub hb₂ (by simp)) hsp₄
    have hn₄ : view w₄ (.mut n₁) = some (u64Bytes x) := by
      rw [unmoved_head hu₄, hv₂, view_empty hb₁ hl₁]; simp
    have hp₄ : view w₄ (.bufs p') = some (prefixBytes w b ++ tailView w b) := hv₄
    have hpre0' : ((view w (.bufs b.«prefix»)).getD #[]).size = 0 := hpre0
    have hT0' : ((view w (.mut b.tail)).getD #[]).size = 0 := hTsz
    refine ⟨trivial, ⟨hb₄, h.ps_pos, h.cap_whole, h.cap_page, ?_, ?_, ?_, ?_⟩, ?_, trivial, trivial, trivial,
      un_uz _ hend, ?_, (Stays.rest hs₁).trans ((Stays.rest hs₂).trans hr₄), hS₄',
      hQ.append hM₂⟩
    · simp only [prefixBytes, tailView, hp₄, Option.getD_some, Array.size_append, hpre0', hT0']
      exact Nat.zero_mod _
    · show cap n₁ % _ = 0
      rw [hc₂, hc₁]; exact Nat.mod_self _
    · show cap n₁ < _
      rw [hc₂, hc₁]; exact hps
    · simp only [prefixBytes, tailView, hp₄, Option.getD_some, Array.size_append, hpre0', hT0']
      rw [un_uz _ hend, hl₂, hl₁, hbsz, hlen]
    · simp only [content, prefixBytes, tailView, hp₄, hn₄, Option.getD_some]
    · intro y hy
      rw [hu₄ y (by simp [hy]), hu₂ y (by simp [hy]), hu₁ y (by simp [hy])]

/-- `remaining_mut` of the writer of the chain path reads no memory and issues nothing. -/
theorem within_remaining_mut_dst (d : ChainDst) : (iD.remaining_mut d).Within Buf.BufEff := by
  show (do
    let r ← iC.remaining_mut d.inner
    pure (if r.val ≤ d.limit.val then r else d.limit)).Within _
  within_walk

end Commonware.Proofs.PagedTip.Laws
