import Commonware.Proofs.MetadataRealExamplesCrc
import Commonware.Proofs.MetadataRealCollision

/-!
# The CRC proviso fails for an affine checksum

A crash during a commit can leave on the target blob any torn image of the write: each byte
from the old copy or from the new one. The store accepts a blob whose last four bytes are the
checksum of the bytes before them.

```text
 old   | o0 o1 o2 ... o33 ... | sum(old) |
 new   | n0 n1 n2 ... n33 ... | sum(new) |     differs at 34 body positions p0 .. p33
 torn  | n0 o1 n2 ... o33 ... | sum(old) |     new bytes at a selection S of p0 .. p32

 affine checksum:  crc(torn body) = crc(old body) xor (XOR over p in S of L(len, p, o_p xor n_p))
 33 terms of 32 bits are dependent over GF(2): some nonempty S makes the XOR zero
 so the torn image verifies, differs from old in S, and from new at p33
```

`collides_of_affine_with` proves this for every checksum that is `ByteAffine`: changing one
byte changes the checksum by a term that depends only on the length, the position and the
XOR difference. CRC-32C with its initial value and final XOR is such a function.

The generated code calls `Commonware.Std.crc32`, defined as `crc32cImpl`.
`byteAffine_crc32cImpl` proves that `crc32cImpl` is affine from its definition, with no table
check, and `byteAffine_crc32` carries it to `crc32`.

So the proviso `CrcOk` of a commit is false for every commit of this shape.
`tornFreeWith_of_one_byte` is the one case in which the proviso holds for every checksum
function: the bodies differ in at most one byte.

`byteAffine_xorBytes` shows that `ByteAffine` holds for a checksum that is not constant.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware.Runtime
open Commonware.Std (crc32)

/-- The XOR of a list of numbers. -/
def xorN : List Nat → Nat
  | [] => 0
  | x :: l => x ^^^ xorN l

/-- A number below `2^(n+1)` without bit `n` is below `2^n`. -/
theorem lt_of_testBit {x n : Nat} (hx : x < 2 ^ (n + 1)) (hb : x.testBit n = false) :
    x < 2 ^ n := by
  refine Nat.lt_pow_two_of_testBit x fun i hi => ?_
  rcases Nat.eq_or_lt_of_le hi with rfl | hlt
  · exact hb
  · exact Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hx (Nat.pow_le_pow_right (by omega) hlt))

/-- When each `f q` is `g q` or `g q ^^^ c`, the XOR of the `f q` is that of the `g q`, or
that XOR with `c`. -/
theorem xorN_split {f g : Nat → Nat} {c : Nat} :
    ∀ l : List Nat, (∀ q ∈ l, f q = g q ∨ f q = g q ^^^ c) →
      xorN (l.map f) = xorN (l.map g) ∨ xorN (l.map f) = xorN (l.map g) ^^^ c
  | [], _ => .inl rfl
  | q :: l, h => by
    have hq := h q (List.mem_cons_self ..)
    have hl := xorN_split l fun r hr => h r (List.mem_cons_of_mem _ hr)
    simp only [List.map_cons, xorN]
    rcases hq with e | e <;> rcases hl with e2 | e2 <;> rw [e, e2]
    · exact .inl rfl
    · exact .inr (by ac_rfl)
    · exact .inr (by ac_rfl)
    · refine .inl ?_
      rw [Nat.xor_assoc, Nat.xor_comm c, Nat.xor_assoc, Nat.xor_self, Nat.xor_zero]

/--
Any `n + 1` numbers below `2^n` are linearly dependent over GF(2): some nonempty selection of
them, without repeats, has XOR zero. The numbers are `f p` for the positions `p` of `ps`.
-/
theorem xor_dependent (n : Nat) : ∀ (ps : List Nat) (f : Nat → Nat), ps.Nodup →
    n < ps.length → (∀ p ∈ ps, f p < 2 ^ n) →
    ∃ sel : List Nat, sel ≠ [] ∧ sel.Nodup ∧ (∀ p ∈ sel, p ∈ ps) ∧
      xorN (sel.map f) = 0 := by
  induction n with
  | zero =>
    intro ps f _ hlen hb
    obtain ⟨p, l, rfl⟩ : ∃ p l, ps = p :: l := by
      cases ps with
      | nil => simp at hlen
      | cons p l => exact ⟨p, l, rfl⟩
    have h0 : f p = 0 := by have := hb p (List.mem_cons_self ..); simp at this; exact this
    exact ⟨[p], by simp, by simp, by simp, by simp [xorN, h0]⟩
  | succ n ih =>
    intro ps f hnd hlen hb
    by_cases hx : ∃ p ∈ ps, (f p).testBit n = true
    · obtain ⟨p, hp, hbit⟩ := hx
      let g : Nat → Nat := fun q => if (f q).testBit n then f q ^^^ f p else f q
      have hlen' : n < (ps.erase p).length := by
        rw [List.length_erase_of_mem hp]; omega
      have hb' : ∀ q ∈ ps.erase p, g q < 2 ^ n := by
        intro q hq
        have hq' := hb q (List.mem_of_mem_erase hq)
        simp only [g]
        split
        · next hbq =>
          refine lt_of_testBit (Nat.xor_lt_two_pow hq' (hb p hp)) ?_
          rw [Nat.testBit_xor, hbq, hbit]; rfl
        · next hbq => exact lt_of_testBit hq' (by simpa using hbq)
      obtain ⟨sel, hne, hsnd, hsub, hz⟩ := ih (ps.erase p) g (hnd.erase p) hlen' hb'
      have hfg : ∀ q ∈ sel, f q = g q ∨ f q = g q ^^^ f p := by
        intro q _
        simp only [g]
        split
        · refine .inr ?_
          rw [Nat.xor_assoc, Nat.xor_self, Nat.xor_zero]
        · exact .inl rfl
      have hpn : p ∉ sel := fun hm => ((hnd.mem_erase_iff).mp (hsub p hm)).1 rfl
      rcases xorN_split sel hfg with e | e
      · exact ⟨sel, hne, hsnd, fun q hq => List.mem_of_mem_erase (hsub q hq), by rw [e, hz]⟩
      · refine ⟨p :: sel, by simp, List.nodup_cons.mpr ⟨hpn, hsnd⟩, ?_, ?_⟩
        · intro q hq
          rcases List.mem_cons.mp hq with rfl | hq
          · exact hp
          · exact List.mem_of_mem_erase (hsub q hq)
        · simp only [List.map_cons, xorN]
          rw [e, hz, Nat.zero_xor, Nat.xor_self]
    · have hb' : ∀ p ∈ ps, f p < 2 ^ n := by
        intro p hp
        refine lt_of_testBit (hb p hp) ?_
        simpa using fun h => hx ⟨p, hp, h⟩
      exact ih ps f hnd (by omega) hb'


/-- The XOR of a list of checksums. -/
def xorU : List UInt32 → UInt32
  | [] => 0
  | x :: l => x ^^^ xorU l

theorem toNat_xorU : ∀ l : List UInt32, (xorU l).toNat = xorN (l.map UInt32.toNat)
  | [] => rfl
  | x :: l => by simp [xorU, xorN, UInt32.toNat_xor, toNat_xorU l]

/--
Changing byte `i` of an input changes the checksum by a term that depends only on the length,
the position and the XOR difference of the byte. Every CRC with any initial value and final
XOR has this form, since a CRC is linear over GF(2) up to a constant that depends on the
length.
-/
def ByteAffine (crc : Bytes → UInt32) : Prop :=
  ∃ L : Nat → Nat → UInt8 → UInt32, ∀ (b : Bytes) (i : Nat) (x : UInt8), i < b.size →
    crc (b.setIfInBounds i x) = crc b ^^^ L b.size i (b.getD i 0 ^^^ x)

theorem getD_setIfInBounds (b : Bytes) (p i : Nat) (x : UInt8) :
    (b.setIfInBounds p x).getD i 0 = if p = i ∧ p < b.size then x else b.getD i 0 := by
  simp only [Array.getD_eq_getD_getElem?, Array.getElem?_setIfInBounds]
  by_cases h1 : p = i
  · subst h1
    by_cases h2 : p < b.size
    · simp [h2]
    · simp [h2]
  · simp [h1]

theorem getD_extract (b : Bytes) (s e i : Nat) :
    (b.extract s e).getD i 0 = if i < min e b.size - s then b.getD (s + i) 0 else 0 := by
  simp only [Array.getD_eq_getD_getElem?, Array.getElem?_extract]
  split <;> rfl

/-- `a` with the bytes of `b` at the positions `l`. -/
def overlay (a b : Bytes) : List Nat → Bytes
  | [] => a
  | p :: l => (overlay a b l).setIfInBounds p (b.getD p 0)

theorem size_overlay (a b : Bytes) : ∀ l, (overlay a b l).size = a.size
  | [] => rfl
  | p :: l => by simp [overlay, size_overlay a b l]

theorem getD_overlay (a b : Bytes) (i : Nat) : ∀ l,
    (overlay a b l).getD i 0 = if i ∈ l ∧ i < a.size then b.getD i 0 else a.getD i 0
  | [] => by simp [overlay]
  | p :: l => by
    rw [overlay, getD_setIfInBounds, size_overlay, getD_overlay a b i l]
    by_cases h1 : p = i
    · subst h1
      by_cases h2 : p < a.size <;> simp [h2]
    · have h1' : i ≠ p := Ne.symm h1
      simp [h1, h1']

/-- An affine checksum of an overlay: the checksum of `a` and one term per changed byte. -/
theorem crc_overlay {crc : Bytes → UInt32} {L : Nat → Nat → UInt8 → UInt32}
    (hL : ∀ (b : Bytes) (i : Nat) (x : UInt8), i < b.size →
      crc (b.setIfInBounds i x) = crc b ^^^ L b.size i (b.getD i 0 ^^^ x))
    (a b : Bytes) : ∀ l : List Nat, l.Nodup → (∀ p ∈ l, p < a.size) →
    crc (overlay a b l) = crc a ^^^ xorU (l.map fun p => L a.size p (a.getD p 0 ^^^ b.getD p 0))
  | [], _, _ => by simp [overlay, xorU]
  | p :: l, hnd, hl => by
    have hp : p < a.size := hl p (by simp)
    have hpn : p ∉ l := (List.nodup_cons.mp hnd).1
    rw [overlay, hL _ _ _ (by rw [size_overlay]; exact hp),
      crc_overlay hL a b l (List.nodup_cons.mp hnd).2 (fun q hq => hl q (by simp [hq])),
      size_overlay, getD_overlay]
    simp only [hpn, false_and, ite_false, List.map_cons, xorU]
    ac_rfl

/-- The torn image of a write of `new` over `old` in which exactly the bytes at `l` landed. -/
def tornImage (old new : Bytes) (l : List Nat) : Bytes :=
  writeMasked old 0 new (fun p => decide (p ∈ l)) 0

theorem size_tornImage {old new : Bytes} (h : new.size = old.size) (l : List Nat) :
    (tornImage old new l).size = old.size := by
  simp only [tornImage, size_writeMasked, writeMaskedSize, writeEnd]
  split <;> omega

theorem getD_tornImage {old new : Bytes} (h : new.size = old.size) (l : List Nat) (i : Nat) :
    (tornImage old new l).getD i 0 =
      if i ∈ l ∧ i < old.size then new.getD i 0 else old.getD i 0 := by
  rw [tornImage, getD_writeMasked]
  by_cases h1 : i ∈ l <;> by_cases h2 : i < old.size <;> simp [h1, h2, h]

/-- A crash during the commit that replaces `old` by `new` of the same size can leave every
such image. -/
theorem torn_tornImage {old new : Bytes} (h : new.size = old.size) (l : List Nat) :
    crashContents old (commitLog old new) (tornImage old new l) := by
  have hc : commitLog old new = [.write 0 new false] := by simp [commitLog, h]
  rw [hc]
  exact (crashContents_unsynced_write ..).mpr ⟨_, _, rfl⟩


theorem getD_bodyOf (b : Bytes) (i : Nat) :
    (bodyOf b).getD i 0 = if i < b.size - 4 then b.getD i 0 else 0 := by
  rw [bodyOf, getD_extract]
  have : min (b.size - 4) b.size - 0 = b.size - 4 := by omega
  rw [this, Nat.zero_add]

theorem bodyOf_tornImage {old new : Bytes} (h : new.size = old.size) {l : List Nat}
    (hl : ∀ p ∈ l, p < old.size - 4) :
    bodyOf (tornImage old new l) = overlay (bodyOf old) (bodyOf new) l := by
  refine Bytes.ext_getD ?_ fun i => ?_
  · rw [size_bodyOf, size_overlay, size_bodyOf, size_tornImage h]
  · rw [getD_bodyOf, getD_overlay, getD_bodyOf, getD_bodyOf, size_tornImage h, size_bodyOf,
      getD_tornImage h]
    by_cases hi : i ∈ l
    · have := hl i hi
      simp [hi, this, h]
      omega
    · simp [hi]

/-- A torn image that changed body bytes only keeps the stored checksum of `old`. -/
theorem sumOf_tornImage {old new : Bytes} (h : new.size = old.size) {l : List Nat}
    (hl : ∀ p ∈ l, p < old.size - 4) : sumOf (tornImage old new l) = sumOf old := by
  unfold sumOf
  congr 2
  refine Bytes.ext_getD ?_ fun i => ?_
  · simp [size_tornImage h]
  · rw [getD_extract, getD_extract, size_tornImage h, getD_tornImage h]
    split
    · have : old.size - 4 + i ∉ l := fun hm => by have := hl _ hm; omega
      simp [this]
    · rfl

/--
For any affine checksum, a commit that changes 34 or more body bytes and keeps the size has a
torn image that verifies and is neither copy.

Premises: `crc` is `ByteAffine`, `new` has the size of `old`, `old` verifies, and `ps` holds 34
distinct body positions at which the copies differ.

Proof: the 33 checksum terms of the first 33 differences are 33 vectors of 32 bits, so some
nonempty selection of them has XOR zero (`xor_dependent`). The image that takes exactly those
bytes from `new` keeps the checksum of `old`. It differs from `old` at a selected position and
from `new` at the 34th.
-/
theorem collides_of_affine_with {crc : Bytes → UInt32} (ha : ByteAffine crc) {old new : Bytes}
    (hsz : new.size = old.size) (hv : VerifiesWith crc old) (ps : List Nat) (hnd : ps.Nodup)
    (hlen : 34 ≤ ps.length) (hbody : ∀ p ∈ ps, p < old.size - 4)
    (hdiff : ∀ p ∈ ps, old.getD p 0 ≠ new.getD p 0) :
    ∃ t, crashContents old (commitLog old new) t ∧ VerifiesWith crc t ∧ t ≠ old ∧
      t ≠ new := by
  obtain ⟨L, hL⟩ := ha
  obtain ⟨q, hq⟩ : ∃ q, q ∈ ps := by
    cases ps with
    | nil => simp at hlen
    | cons q _ => exact ⟨q, by simp⟩
  let f : Nat → Nat := fun p =>
    (L (bodyOf old).size p ((bodyOf old).getD p 0 ^^^ (bodyOf new).getD p 0)).toNat
  have hlen' : 32 < (ps.erase q).length := by rw [List.length_erase_of_mem hq]; omega
  obtain ⟨sel, hne, hsnd, hsub, hz⟩ :=
    xor_dependent 32 (ps.erase q) f (hnd.erase q) hlen' (fun p _ => UInt32.toNat_lt _)
  have hsel : ∀ p ∈ sel, p ∈ ps := fun p hp => List.mem_of_mem_erase (hsub p hp)
  have hqn : q ∉ sel := fun hm => ((hnd.mem_erase_iff).mp (hsub q hm)).1 rfl
  have hlb : ∀ p ∈ sel, p < old.size - 4 := fun p hp => hbody p (hsel p hp)
  refine ⟨tornImage old new sel, torn_tornImage hsz sel, ⟨?_, ?_⟩, ?_, ?_⟩
  · rw [size_tornImage hsz]; exact hv.1
  · show sumOf _ = crc (bodyOf _)
    rw [sumOf_tornImage hsz hlb, bodyOf_tornImage hsz hlb,
      crc_overlay hL _ _ sel hsnd (fun p hp => by rw [size_bodyOf]; exact hlb p hp)]
    have hx : xorU (sel.map fun p => L (bodyOf old).size p
        ((bodyOf old).getD p 0 ^^^ (bodyOf new).getD p 0)) = 0 := by
      apply UInt32.toNat_inj.mp
      rw [toNat_xorU, List.map_map]
      exact hz
    rw [hx, UInt32.xor_zero]
    exact hv.2
  · obtain ⟨p, hp⟩ : ∃ p, p ∈ sel := by
      cases sel with
      | nil => exact absurd rfl hne
      | cons p _ => exact ⟨p, by simp⟩
    intro he
    have := congrArg (fun b : Bytes => b.getD p 0) he
    simp only [getD_tornImage hsz, hp, true_and] at this
    have hpl := hlb p hp
    have hlt : p < old.size := by omega
    simp only [hlt, ↓reduceIte] at this
    exact hdiff p (hsel p hp) this.symm
  · intro he
    have := congrArg (fun b : Bytes => b.getD q 0) he
    simp only [getD_tornImage hsz, hqn, false_and, ite_false] at this
    exact hdiff q hq this


/-- XOR of the images of a list after one element is replaced, for an XOR homomorphism. -/
theorem xorU_set (g : UInt8 → UInt32) (hg : ∀ a b, g (a ^^^ b) = g a ^^^ g b) :
    ∀ (l : List UInt8) (i : Nat) (x : UInt8), i < l.length →
      xorU ((l.set i x).map g) = xorU (l.map g) ^^^ g (l.getD i 0 ^^^ x)
  | [], _, _, h => absurd h (by simp)
  | a :: l, 0, x, _ => by
    simp only [List.set_cons_zero, List.map_cons, xorU, List.getD_cons_zero, hg]
    calc g x ^^^ xorU (l.map g) = (g a ^^^ g a) ^^^ (g x ^^^ xorU (l.map g)) := by
          rw [UInt32.xor_self, UInt32.zero_xor]
      _ = g a ^^^ xorU (l.map g) ^^^ (g a ^^^ g x) := by ac_rfl
  | a :: l, i + 1, x, h => by
    simp only [List.set_cons_succ, List.map_cons, xorU, List.getD_cons_succ]
    rw [xorU_set g hg l i x (by simpa using h)]
    ac_rfl

/-- The XOR of all bytes of a string: a checksum that is affine over GF(2). -/
def xorBytes (b : Bytes) : UInt32 := xorU (b.toList.map UInt8.toUInt32)

theorem byteAffine_xorBytes : ByteAffine xorBytes := by
  refine ⟨fun _ _ d => d.toUInt32, fun b i x hi => ?_⟩
  unfold xorBytes
  rw [Array.toList_setIfInBounds, xorU_set _ UInt8.toUInt32_xor _ _ _ (by simpa using hi)]
  congr 3
  simp [Array.getD_eq_getD_getElem?, List.getD_eq_getElem?_getD]

/-- `ByteAffine` holds for a checksum that is not constant. -/
theorem xorBytes_ne : xorBytes #[0] ≠ xorBytes #[1] := by decide

/--
For every checksum function, a commit that keeps the size and whose bodies differ in at most
one position `p` has no colliding torn image: a torn image that verifies is `old` or `new`.
Both copies must verify. Each body byte of a torn image is the byte of `old` or of `new`, so
its body is the body of `old` or of `new`, and the stored checksum then fixes the trailer.
-/
theorem tornFreeWith_of_one_byte (crc : Bytes → UInt32) {old new : Bytes}
    (hsz : new.size = old.size) (ho : VerifiesWith crc old) (hn : VerifiesWith crc new) (p : Nat)
    (hp : ∀ i, i < old.size - 4 → i ≠ p → old.getD i 0 = new.getD i 0) :
    TornFreeWith crc old new := by
  intro t ht hv
  have hc : commitLog old new = [.write 0 new false] := by simp [commitLog, hsz]
  rw [hc] at ht
  obtain ⟨keep, tail, rfl⟩ := (crashContents_unsynced_write ..).mp ht
  have htsz : (writeMasked old 0 new keep tail).size = old.size := by
    simp only [size_writeMasked, writeMaskedSize, writeEnd]
    split <;> omega
  have hget : ∀ i, (writeMasked old 0 new keep tail).getD i 0 =
      if i < old.size ∧ keep i = true then new.getD i 0 else old.getD i 0 := by
    intro i
    rw [getD_writeMasked]
    by_cases h1 : i < old.size <;> simp [h1, hsz]
  have hs : sumOf (writeMasked old 0 new keep tail) =
      crc (bodyOf (writeMasked old 0 new keep tail)) := hv.2
  have h12 : 12 ≤ (writeMasked old 0 new keep tail).size := hv.1
  by_cases hk : p < old.size - 4 ∧ keep p = true
  · have hb : bodyOf (writeMasked old 0 new keep tail) = bodyOf new := by
      refine Bytes.ext_getD (by rw [size_bodyOf, size_bodyOf, htsz, hsz]) fun i => ?_
      rw [getD_bodyOf, getD_bodyOf, htsz, hget, hsz]
      by_cases hi : i < old.size - 4
      · by_cases hip : i = p
        · subst hip; simp [hi, hk.2]; omega
        · have := hp i hi hip
          split <;> simp [this]
      · simp [hi]
    refine .inr (eq_of_parts h12 hb ?_)
    rw [hs, hb]; exact hn.2.symm
  · have hb : bodyOf (writeMasked old 0 new keep tail) = bodyOf old := by
      refine Bytes.ext_getD (by rw [size_bodyOf, size_bodyOf, htsz]) fun i => ?_
      rw [getD_bodyOf, getD_bodyOf, htsz, hget]
      by_cases hi : i < old.size - 4
      · by_cases hip : i = p
        · subst hip
          have : keep i = false := by simpa [hi] using hk
          simp [hi, this]
        · have := hp i hi hip
          split <;> simp [this]
      · simp [hi]
    refine .inl (eq_of_parts h12 hb ?_)
    rw [hs, hb]; exact ho.2.symm


/-! ## CRC-32C is affine

`crc32cImpl` (Std/RuntimeItems.lean) is the transparent CRC-32C body: a fold of `crcStep` over
the bytes from `0xFFFFFFFF`, then a final XOR with `0xFFFFFFFF`.

```text
 crcTableStep (a xor b) = crcTableStep a xor crcTableStep b     shift and conditional XOR
 crcEntry = crcTableStep 8 times, so it is linear too           crc32cTable[n] = crcEntry n
 crcStep (c xor c') (b xor b') = crcStep c b xor crcStep c' b'  shift, mask and table
```

A changed byte at position `i` of `n` bytes adds `crcStep 0 d` to the state at step `i`, and
`crcCarry` moves that difference through the `n - i - 1` unchanged bytes after it. So
`byteAffine_crc32cImpl` holds with `L n i d = carryN (n - i - 1) (crcStep 0 d)`.
-/

open Commonware.Std (crc32cTable crc32cImpl)

/-- One of the eight shifts that build an entry of `crc32cTable`. -/
def crcTableStep (c : UInt32) : UInt32 :=
  if c &&& 1 = 1 then (c >>> 1) ^^^ 0x82F63B78 else c >>> 1

theorem and_one_iff (c : UInt32) : c &&& 1 = 1 ↔ c.toNat.testBit 0 = true := by
  rw [← UInt32.toNat_inj, UInt32.toNat_and]
  simp [Nat.testBit_zero, Nat.and_one_is_mod]

theorem crcTableStep_xor (a b : UInt32) :
    crcTableStep (a ^^^ b) = crcTableStep a ^^^ crcTableStep b := by
  have hx : (a ^^^ b).toNat.testBit 0 = (a.toNat.testBit 0 ^^ b.toNat.testBit 0) := by
    rw [UInt32.toNat_xor, Nat.testBit_xor]
  unfold crcTableStep
  rw [UInt32.shiftRight_xor]
  simp only [and_one_iff, hx]
  cases a.toNat.testBit 0 <;> cases b.toNat.testBit 0 <;> simp
  · ac_rfl
  · ac_rfl
  · rw [UInt32.xor_comm (b >>> 1), ← UInt32.xor_assoc, UInt32.xor_assoc (a >>> 1),
      UInt32.xor_self, UInt32.xor_zero]

/-- The table entry of a byte: eight shifts. -/
def crcEntry (c : UInt32) : UInt32 := (List.range 8).foldl (fun c _ => crcTableStep c) c

theorem foldl_crcTableStep_xor : ∀ (l : List Nat) (a b : UInt32),
    l.foldl (fun c _ => crcTableStep c) (a ^^^ b) =
      l.foldl (fun c _ => crcTableStep c) a ^^^ l.foldl (fun c _ => crcTableStep c) b
  | [], _, _ => rfl
  | _ :: l, a, b => by
    simp only [List.foldl_cons, crcTableStep_xor]
    exact foldl_crcTableStep_xor l _ _

theorem crcEntry_xor (a b : UInt32) : crcEntry (a ^^^ b) = crcEntry a ^^^ crcEntry b :=
  foldl_crcTableStep_xor _ a b

theorem crc32cTable_eq (u : UInt32) :
    crc32cTable[(u &&& 0xFF).toNat]! = crcEntry (u &&& 0xFF) := by
  have hlt : (u &&& 0xFF).toNat < 256 := by
    rw [UInt32.toNat_and]; exact Nat.lt_of_le_of_lt Nat.and_le_right (by decide)
  have hs : (u &&& 0xFF).toNat < crc32cTable.size := by simp [crc32cTable]; exact hlt
  rw [getElem!_pos crc32cTable _ hs]
  simp only [crc32cTable, Array.getElem_map, Array.getElem_range]
  show crcEntry (UInt32.ofNat (u &&& 0xFF).toNat) = _
  rw [UInt32.ofNat_toNat]

theorem and_ff_xor (a b : UInt32) : (a ^^^ b) &&& 0xFF = (a &&& 0xFF) ^^^ (b &&& 0xFF) := by
  rw [← UInt32.toNat_inj]
  simp only [UInt32.toNat_and, UInt32.toNat_xor, Nat.and_xor_distrib_right]

theorem u8_xor_cancel (p x : UInt8) : p ^^^ (p ^^^ x) = x := by
  rw [← UInt8.xor_assoc, UInt8.xor_self, UInt8.zero_xor]

/-- One step of the fold of `crc32cImpl`. -/
def crcStep (crc : UInt32) (b : UInt8) : UInt32 :=
  (crc >>> 8) ^^^ crc32cTable[((crc ^^^ b.toUInt32) &&& 0xFF).toNat]!

theorem crcStep_xor (c c' : UInt32) (b b' : UInt8) :
    crcStep (c ^^^ c') (b ^^^ b') = crcStep c b ^^^ crcStep c' b' := by
  unfold crcStep
  rw [crc32cTable_eq, crc32cTable_eq, crc32cTable_eq, UInt8.toUInt32_xor, UInt32.shiftRight_xor]
  have : c ^^^ c' ^^^ (b.toUInt32 ^^^ b'.toUInt32) =
      (c ^^^ b.toUInt32) ^^^ (c' ^^^ b'.toUInt32) := by ac_rfl
  rw [this, and_ff_xor, crcEntry_xor]
  ac_rfl

/-- How a difference of the state moves through one step over an unchanged byte. -/
def crcCarry (d : UInt32) : UInt32 := crcStep d 0

/-- `crcCarry` applied `n` times. -/
def carryN : Nat → UInt32 → UInt32
  | 0, d => d
  | n + 1, d => carryN n (crcCarry d)

theorem foldl_crcStep_xor : ∀ (t : List UInt8) (c d : UInt32),
    t.foldl crcStep (c ^^^ d) = t.foldl crcStep c ^^^ carryN t.length d
  | [], _, _ => rfl
  | b :: t, c, d => by
    have h : crcStep (c ^^^ d) b = crcStep c b ^^^ crcCarry d := by
      have := crcStep_xor c d b 0
      rwa [UInt8.xor_zero] at this
    simp only [List.foldl_cons, h, List.length_cons, carryN]
    exact foldl_crcStep_xor t _ _

theorem foldl_crcStep_set : ∀ (l : List UInt8) (c : UInt32) (i : Nat) (x : UInt8)
    (hi : i < l.length),
    (l.set i x).foldl crcStep c =
      l.foldl crcStep c ^^^ carryN (l.length - i - 1) (crcStep 0 (l[i] ^^^ x))
  | [], _, _, _, hi => absurd hi (by simp)
  | b :: t, c, 0, x, _ => by
    have h : crcStep c x = crcStep c b ^^^ crcStep 0 (b ^^^ x) := by
      have := crcStep_xor c 0 b (b ^^^ x)
      rwa [UInt32.xor_zero, u8_xor_cancel] at this
    simp only [List.set_cons_zero, List.foldl_cons, h, foldl_crcStep_xor, List.length_cons,
      List.getElem_cons_zero, Nat.add_sub_cancel, Nat.sub_zero]
  | b :: t, c, i + 1, x, hi => by
    simp only [List.set_cons_succ, List.foldl_cons, List.length_cons, List.getElem_cons_succ]
    rw [foldl_crcStep_set t _ i x (by simp at hi; omega)]
    have : t.length - i - 1 = t.length + 1 - (i + 1) - 1 := by omega
    rw [this]

/--
CRC-32C, as the transparent body `crc32cImpl` computes it, is `ByteAffine`: changing byte `i`
of `n` bytes changes the checksum by a term that depends only on `n`, `i` and the XOR
difference of the byte.

Premises: none.
-/
theorem byteAffine_crc32cImpl : ByteAffine crc32cImpl := by
  refine ⟨fun n i d => carryN (n - i - 1) (crcStep 0 d), fun b i x hi => ?_⟩
  show (b.setIfInBounds i x).foldl crcStep 0xFFFFFFFF ^^^ 0xFFFFFFFF =
    (b.foldl crcStep 0xFFFFFFFF ^^^ 0xFFFFFFFF) ^^^ carryN (b.size - i - 1) (crcStep 0 _)
  have hi' : i < b.toList.length := by simpa using hi
  rw [← Array.foldl_toList, ← Array.foldl_toList, Array.toList_setIfInBounds,
    foldl_crcStep_set _ _ i x hi']
  have hg : b.getD i 0 = b.toList[i] := by
    simp [Array.getD_eq_getD_getElem?, hi]
  rw [hg, Array.length_toList]
  ac_rfl

/-- The checksum that the generated code calls is affine. Premises: none. -/
theorem byteAffine_crc32 : ByteAffine crc32 := byteAffine_crc32cImpl

/--
A commit of the real store that changes 34 or more body bytes and keeps the size has a
colliding torn image: one that verifies and is neither the old copy nor the new one.

Premises: the old copy verifies, the sizes are equal, `ps` lists 34 distinct body positions
at which the copies differ. It is a pure statement about bytes and `crc32`.
-/
theorem collision_of_affine {old new : Bytes}
    (hsz : new.size = old.size) (hv : Verifies old) (ps : List Nat) (hnd : ps.Nodup)
    (hlen : 34 ≤ ps.length) (hbody : ∀ p ∈ ps, p < old.size - 4)
    (hdiff : ∀ p ∈ ps, old.getD p 0 ≠ new.getD p 0) : Collision old new := by
  obtain ⟨t, ht, hv', h1, h2⟩ :=
    collides_of_affine_with byteAffine_crc32 hsz hv ps hnd hlen hbody hdiff
  exact ⟨t, ht, hv', h1, h2⟩

/-- The CRC proviso is false for such a commit. -/
theorem not_tornFree_of_affine {old new : Bytes}
    (hsz : new.size = old.size) (hv : Verifies old) (ps : List Nat) (hnd : ps.Nodup)
    (hlen : 34 ≤ ps.length) (hbody : ∀ p ∈ ps, p < old.size - 4)
    (hdiff : ∀ p ∈ ps, old.getD p 0 ≠ new.getD p 0) : ¬TornFree old new :=
  fun h => (tornFree_iff_not_collision old new).mp h
    (collision_of_affine hsz hv ps hnd hlen hbody hdiff)

/-- The CRC proviso `CrcOk` of the next commit of a handle is false when that commit keeps the
size of the target copy, the target copy verifies and 34 body bytes change. -/
theorem not_crcOk_of_affine {s : InnerS}
    (hsz : (newBytes s).size = (oldBytes w s).size) (hv : Verifies (oldBytes w s)) (ps : List Nat)
    (hnd : ps.Nodup) (hlen : 34 ≤ ps.length) (hbody : ∀ p ∈ ps, p < (oldBytes w s).size - 4)
    (hdiff : ∀ p ∈ ps, (oldBytes w s).getD p 0 ≠ (newBytes s).getD p 0) : ¬CrcOk w s :=
  fun h => not_tornFree_of_affine hsz hv ps hnd hlen hbody hdiff (crcOk_iff_tornFree.mp h)

end Commonware.Proofs.Metadata.Real
