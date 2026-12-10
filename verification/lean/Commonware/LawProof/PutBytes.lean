import Commonware.LawProof.PutSlice
import Commonware.LawProof.IntoMut
import Commonware.LawProof.WithinLaws

/-!
# `BufMut::put_bytes` of `IoBufMut` over the generated code

The generated `put_bytes(val, cnt)` is the generated `put_slice` of `cnt` copies of `val`: the
same room check, `write_bytes` writes the cells that `copy_nonoverlapping` of the copies writes,
and the same new length (`put_bytes_eq`). So its laws are those of `put_slice` for fewer than
`2 ^ 63` bytes. For more bytes the room check panics, since a valid buffer has a capacity of at
most `isize::MAX` (`mut_cap_le`).

```text
 law                proof
 put_bytes          put_slice of the copies, or the panic of the room check
 put_bytes_stays    put_stays of the copies, or the panic
 put_bytes_fresh    put_fresh of the copies, or the panic
 put_bytes_within   the walk of the generated body
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep commonware_runtime.iobuf.buf

/-- `<[u8]>::len` of `cnt` copies is `cnt`. -/
theorem raw_len_replicate (cnt : Usize) (val : U8) :
    core.slice.raw_len (Array.replicate cnt.val.toNat val) = cnt := by
  obtain ⟨v⟩ := cnt
  show (⟨(Array.replicate v.toNat val).size.toUInt64⟩ : Usize) = ⟨v⟩
  simp

/-- `copy_nonoverlapping` of `n` copies of `v` writes what `write_bytes(p, v, n)` writes. -/
theorem copyFromValue_replicate (p : Ptr) (v : U8) (n : Nat) :
    copyFromValue (Array.replicate n v) p n = writeBytes p v n := by
  unfold copyFromValue writeBytes
  simp [List.map_replicate]

/-- The generated `put_bytes(val, cnt)` is the generated `put_slice` of `cnt` copies of
`val`. -/
theorem put_bytes_eq (b : IoBufMut) (val : U8) (cnt : Usize) :
    bytes.buf.buf_mut.BufMut.put_bytes b val cnt
      = bytes.buf.buf_mut.BufMut.put_slice b (Array.replicate cnt.val.toNat val) := by
  show IoBufMut.BufMut.put_bytes b val cnt = IoBufMut.BufMut.put_slice b _
  unfold IoBufMut.BufMut.put_bytes IoBufMut.BufMut.put_slice
  simp only [List.map_nil, M.unwinding_nil, core.slice.Slice.len, pure_bind, raw_len_replicate, copyFromValue_replicate]

/-- A native view with an extent lies in a block of at most `isize::MAX` bytes. -/
theorem nativeView_cap {w : World} {base : Ptr} {l : Layout} {p : Ptr} {n cap : Nat}
    (h : nativeView w base l p n (some cap) = true) : cap ≤ isizeMax := by
  match base, p, h with
  | .into a b s 0, .into a' b' s' o, h =>
    simp only [nativeView, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    obtain ⟨⟨⟨⟨⟨⟨⟨hb, hs⟩, -⟩, -⟩, hs'⟩, -⟩, he⟩, -⟩ := h
    have hsz := heapBlock_size hb
    omega
  | .into _ _ _ (_ + 1), _, h => simp [nativeView] at h
  | .addr _, _, h => simp [nativeView] at h
  | .into _ _ _ 0, .addr _, h => simp [nativeView] at h

/-- The capacity `Rep` accepts for an `IoBufMut` is at most `isize::MAX`. -/
theorem repMut_cap {D' : Decoders} {w : World} {p : Ptr} {n cap : Nat} {word : Ptr}
    (h : repMut D' w p n cap word = true) : cap ≤ isizeMax := by
  unfold repMut at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  obtain ⟨-, h⟩ := h
  match word, p, h with
  | .addr 0, _, h =>
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    unfold isizeMax
    omega
  | .addr (d + 1), .into a base s o, h =>
    simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    obtain ⟨⟨⟨⟨⟨⟨-, -⟩, -⟩, hb⟩, -⟩, ho⟩, -⟩ := h
    have hsz := heapBlock_size hb
    simp only at hsz
    omega
  | .addr (d + 1), .addr _, h => simp at h
  | .into r b s o, p, h =>
    simp only at h
    split at h
    · simp only [Bool.and_eq_true] at h
      exact nativeView_cap h.2
    · cases h

/-- A valid `IoBufMut` has a capacity of at most `isize::MAX`. -/
theorem mut_cap_le {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs)) :
    cap b ≤ isizeMax := by
  obtain ⟨⟨i, g, hbg⟩, -⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH] at hrep
  exact repMut_cap hrep

/-- `put_bytes` of `2 ^ 63` bytes or more into a valid buffer panics at the room check. -/
theorem put_bytes_big {w : World} {b : IoBufMut} {hs : List Handle} {val : U8} {cnt : Usize}
    (hb : Bufs w (.mut b :: hs)) (hbig : 2 ^ 63 ≤ cnt.val.toNat) {Q : Post (Unit × IoBufMut)}
    (hq : Q.panic) : wp (bytes.buf.buf_mut.BufMut.put_bytes b val cnt) Q w := by
  have hcap := mut_cap_le hb
  obtain ⟨⟨i, g, hbg⟩, -⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH] at hrep
  obtain ⟨-, -, hncap, -⟩ := repMut_facts hrep
  show wp (IoBufMut.BufMut.put_bytes b val cnt) Q w
  unfold IoBufMut.BufMut.put_bytes
  simp only [List.map_nil, M.unwinding_nil]
  rw [wp_bind]
  refine wp_usize_sub_of hncap (fun z hz => ?_)
  have hgt : z.val.toNat < cnt.val.toNat := by
    unfold cap isizeMax at hcap
    omega
  simp only [Post.bind_ok, usize_gt, hgt, decide_true, ite_true, wp_bind,
    commonware_runtime.iobuf.panic_advance, wp_panic]
  exact hq

/-- `put_bytes` of `Std/BufferLawsOps.lean` over the generated `IoBufMut::put_bytes`: `cnt`
copies of `val` follow the readable bytes, the capacity is kept, the other handles keep their
cells and bytes. Premise: the handle is valid with the others `hs`. Ok: as `put_slice` of the
copies. Panic: exactly when they do not fit. No undefined behaviour, crash or divergence. -/
theorem put_bytes {w : World} {b : IoBufMut} {hs : List Handle} (val : U8) (cnt : Usize)
    (hb : Bufs w (.mut b :: hs)) :
    wp (bytes.buf.buf_mut.BufMut.put_bytes b val cnt)
      { ok := fun r w' => Bufs w' (.mut r.2 :: hs)
          ∧ view w' (.mut r.2) = (view w (.mut b)).map (· ++ Array.replicate cnt.val.toNat val)
          ∧ len r.2 = len b + cnt.val.toNat ∧ cap r.2 = cap b
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'
        panic := cap b < len b + cnt.val.toNat } w := by
  by_cases hsz : cnt.val.toNat < 2 ^ 63
  · rw [put_bytes_eq]
    have h := put_slice (Array.replicate cnt.val.toNat val) hb (by simpa using hsz)
    simp only [Array.size_replicate] at h
    exact h
  · refine put_bytes_big hb (by omega) ?_
    show cap b < len b + cnt.val.toNat
    have := mut_cap_le hb
    unfold isizeMax at this
    omega

/-- `put_bytes_stays` of `Std/BufferLawsGuar.lean` over the generated code: a normal return
changed, of the cells that existed, only cells that `b` reaches. Premise: `b` is valid. -/
theorem put_bytes_stays {w : World} {b : IoBufMut} {hs : List Handle} (val : U8) (cnt : Usize)
    (hb : Bufs w (.mut b :: hs)) :
    wp (bytes.buf.buf_mut.BufMut.put_bytes b val cnt) (staysPost (foot w [.mut b]) w) w := by
  by_cases hsz : cnt.val.toNat < 2 ^ 63
  · rw [put_bytes_eq]
    exact put_stays _ hb (by simpa using hsz)
  · exact put_bytes_big hb (by omega) trivial

/-- `put_bytes_fresh` of `Std/BufferLawsGuar.lean` over the generated code: the returned
buffer reaches the cells of `b` and new ones. Premise: `b` is valid. -/
theorem put_bytes_fresh {w : World} {b : IoBufMut} {hs : List Handle} (val : U8) (cnt : Usize)
    (hb : Bufs w (.mut b :: hs)) :
    wp (bytes.buf.buf_mut.BufMut.put_bytes b val cnt)
      (freshPost (foot w [.mut b]) w fun r => [.mut r.2]) w := by
  by_cases hsz : cnt.val.toNat < 2 ^ 63
  · rw [put_bytes_eq]
    exact put_fresh _ hb (by simpa using hsz)
  · exact put_bytes_big hb (by omega) trivial

/-- `put_bytes_within` of `Std/BufferLawsAlways.lean`: the generated `put_bytes` performs cell
operations and draws only. -/
theorem put_bytes_within (b : IoBufMut) (val : U8) (cnt : Usize) :
    (bytes.buf.buf_mut.BufMut.put_bytes b val cnt).Within BufEff := by within_walk

/-- The generated `put_bytes` with the drops its caller lends is the call with none, under one scope
of those drops on the handle it was given: its only panic comes before its write. -/
theorem put_bytes_lent (b : IoBufMut) (val : U8) (cnt : Usize) (lent : List (IoBufMut → M Unit)) :
    IoBufMut.BufMut.put_bytes b val cnt lent =
      M.unwinding (lent.map fun e => e b) (IoBufMut.BufMut.put_bytes b val cnt []) := by
  unfold IoBufMut.BufMut.put_bytes
  simp only [List.map_nil, M.unwinding_nil, M.unwinding_bind, M.unwinding_pure]
  congr 1; funext t26
  by_cases h : cnt.gt t26 = true
  · simp only [h, ite_true, M.unwinding_bind]
    congr 1; funext t13
    exact t13.elim
  · simp only [h, Bool.false_eq_true, ite_false, M.unwinding_bind, M.unwinding_pure]

end Commonware.LawProof
