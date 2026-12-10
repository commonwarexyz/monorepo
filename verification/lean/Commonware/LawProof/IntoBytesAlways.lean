import Commonware.LawProof.IntoBytesLaw
import Commonware.LawProof.DropBufAlways
import Commonware.LawProof.CloneLawAlways
import Commonware.LawProof.IntoMut

/-!
# `into_bytes_always` and `into_bytes_stays` over the generated `From<IoBuf> for Bytes`

The conversion writes cells whose numbers it reads from memory: the share count of the `Bytes`
an external record keeps, and the cells the drop of `b` releases. So the run is cut where the
owner word, the storage and the kept `Bytes` are read, and each piece is walked with the cells it
writes known. Every piece writes cells of `foot w [.buf b]` or new cells only.

```text
 length, word            reads                then                        walked as
 0                       none                 drop of b                   drop_buf_always
 > 0, empty word         owner cell, view     a new static cell, drop     BufIn [], drop_buf_always
 > 0, descriptor         owner cell, view     a new count cell            into_bytes_owner_always
 > 0, Native record      owner cell, record   a new count cell            into_bytes_owner_always
 > 0, External record     owner cell, record,  the share count, drop       BufIn [count],
                         kept Bytes                                       drop_buf_always
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The drop of `b` that ends the conversion, from a world `w1` that `Stays` of the start, in
which `b` is valid and reaches the cells it reached at the start. -/
theorem drop_tail_always {w w1 : World} {hs : List Handle} {b : IoBuf} {y : RawBytes.Bytes}
    (h1 : Stays (foot w [.buf b]) w w1) (hb1 : Bufs w1 (.buf b :: hs))
    (hf : foot w1 [.buf b] = foot w [.buf b]) :
    (core.mem.drop_glue b >>= fun _ => pure y).Always (Stays (foot w [.buf b]) w) w1 := by
  have hd := drop_buf_always b hb1
  rw [hf] at hd
  exact M.always_bind.mpr ⟨hd.mono fun _ h => h1.trans h,
    fun _ w3 hr3 => M.always_pure.mpr (h1.trans (hd.result_ok hr3))⟩

/-- The generated `Bytes::slice` writes only the share count of the `Bytes` it slices. -/
theorem slice_in {fp : List Nat} (ib : RawBytes.Bytes) (s : Nat) (e : Option Nat)
    (hc : ∀ c, ib.kind.count? = some c → c.id ∈ fp) : (ib.slice s e).Within (BufIn fp) := by
  obtain ⟨ptr, len, kind⟩ := ib
  unfold RawBytes.Bytes.slice RawBytes.Bytes.clone
  cases kind with
  | static => within_walk
  | heap base l c => exact M.Within.mono (fun _ => bufIn_one (hc c rfl)) (by within_walk)
  | owner tag v c => exact M.Within.mono (fun _ => bufIn_one (hc c rfl)) (by within_walk)

/--
`Owner::into_bytes` over a view whose bytes are written passes only through worlds that
`Stays fp` of its start, for every `fp`: it adds the count cell, and `as_ref` returns, so the
drop of the share on its unwind edge never runs.
Premises: the view's bytes are written, its pointer is not null, its length is at most
`isize::MAX`.
-/
theorem into_bytes_owner_always {w : World} {word p : Ptr} {len : Usize} {bs : List U8}
    (hb : bytesAt w p len.val.toNat = some bs) (hnull : p.isNull = false)
    (hn : len.val.toNat ≤ isizeMax) (fp : List Nat) :
    (Owner.into_bytes ⟨word⟩ p len).Always (Stays fp w) w := by
  have hE : Ext w (ownerW w) := ⟨[_], rfl⟩
  have hb' : bytesAt (ownerW w) p len.val.toNat = some bs := hE.bytesAt hb
  have hs : Stays fp w (ownerW w) := stays_addCell fp w _
  unfold Owner.into_bytes Bytes.fromOwner
  refine always_bind_eq (a := ⟨w.cells.length⟩) (w1 := ownerW w)
    (always_stays_read (by within_walk) _ _)
    (fun Q => by
      unfold Atomic.new ownerW
      simp only [wp_bind, wp_newCell, Post.bind_ok, wp_pure]) ?_
  dsimp only
  refine always_unwinding_bind_eq (a := (p, len.val.toNat)) (w1 := ownerW w)
    (always_stays_of_within (by within_walk) hs)
    (fun Q => by
      unfold BytesOwner.as_ref_at fromRawPartsAt
      simp only [wp_bind, pure_bind, bind_assoc]
      rw [wp_fromRawParts_of_bytesAt hb' (fun _ => hnull) hn]
      simp only [Post.bind_ok, wp_pure]) ?_
  exact M.always_pure.mpr hs

set_option maxHeartbeats 1000000 in
/--
`into_bytes_always` of `Std/BufferLawsAlways.lean` over the generated `From<IoBuf> for Bytes`,
for the `Bytes` the generated code returns: every world the conversion passes through differs
from the start only in the cells of `b`'s foot, new cells and the oracle position.
Premise: `Bufs w (.buf b :: hs)`.
Outcomes: all (the abort of the clone of an external record's `Bytes` too).
-/
theorem into_bytes_always {w : World} {hs : List Handle} (b : IoBuf)
    (hb : Bufs w (.buf b :: hs)) :
    (core.convert.From.«from» (Self := RawBytes.Bytes) b).Always (Stays (foot w [.buf b]) w) w := by
  have hb0 := hb
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  obtain ⟨word, hcw, hcase⟩ := clone_word_cases hbg
  show (Bytes.From_commonware_runtime_iobuf_buf_IoBuf.«from» b).Always _ w
  unfold Bytes.From_commonware_runtime_iobuf_buf_IoBuf.«from» OwnerCell.get Atomic.get_mut
  simp only [bind_assoc, pure_bind]
  rw [buf_is_empty_eq]
  simp only [pure_bind, M.unwinding_pure]
  by_cases h0 : (blen b == 0) = true
  · simp only [h0, ↓reduceIte]
    exact always_bind_pure_of (drop_buf_always b hb0)
  · simp only [h0, Bool.false_eq_true, ↓reduceIte]
    have hn0 : b.len.val.toNat ≠ 0 := by simpa [blen] using h0
    -- The view's bytes are written: the owner's `as_ref` and the static copy read them.
    have hrep : repH D (lessOf w g) (Handle.buf b).h = true :=
      rep_of_bufsAt hbg (List.mem_cons_self ..)
    simp only [Handle.h, repH, Option.any_eq_true] at hrep
    obtain ⟨_, -, hrb⟩ := hrep
    obtain ⟨hf, hbs, -⟩ := repBuf_fits hrb
    obtain ⟨hnn, hn⟩ := hf.nonnull
    rw [lessOf, bytesAt_cellsLess] at hbs
    obtain ⟨bs, hbs⟩ := Option.isSome_iff_exists.mp hbs
    refine always_unwinding_bind_eq (always_stays_read (by within_walk) _ _) (fun Q => by
      rw [wp_bind, wp_readCell]; unfold cellAs at hcw; rw [hcw]
      simp only [Post.bind_ok, wp_pure]
      rfl) ?_
    dsimp only
    rcases hcase with h0w | ⟨d, a, bb, s, o, x, slot, hw, -, hd, -⟩ | ⟨r, rv, u, lk, hrec, hk⟩
    · subst h0w
      simp only [descriptor_eq, is_empty_eq, Ptr.address, pure_bind, Nat.zero_mod,
        Nat.zero_ne_one, ↓reduceIte, core.option.Option.is_none, Option.isNone_none,
        beq_self_eq_true, core.mem.drop_glue_if, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
      have hsz : bs.toArray.size = b.len.val.toNat := by
        rw [List.size_toArray]; exact bytesAt_length hbs
      have h1 : bs.toArray.size ≠ 0 := by rw [hsz]; exact hn0
      have h2 : bs.toArray.size ≤ isizeMax := by rw [hsz]; exact hn
      refine always_unwinding_bind_eq (always_stays_read (by within_walk) _ _)
        (fun Q => wp_fromRawParts_of_bytesAt hbs (fun _ => hnn) hn Q) ?_
      have hsw : Stays (foot w [.buf b]) w (staticW w bs.toArray) :=
        (always_stays_read (m := Bytes.fromStatic bs.toArray) (by within_walk) _ w).result_ok
          (result_of_wp_eq fun Q => wp_fromStatic h1 h2 Q w)
      refine always_unwinding_bind_eq (always_stays_read (by within_walk) _ _)
        (fun Q => wp_fromStatic h1 h2 Q w) ?_
      -- The drop, with `b` and the new static `Bytes` held.
      have hL := live_newStatic (i := i) hbg.1 (v := bs.toArray) h1 h2
      obtain ⟨-, ho, rest, hp⟩ := hbg
      have hB : Bufs (staticW w bs.toArray)
          (.buf b :: .bytes ⟨staticP w bs.toArray, bs.toArray.size, .static⟩ :: hs) := by
        refine ⟨⟨i, _, hL, fun ⟨h, hh⟩ => ho ⟨h, hh⟩, rest, ?_⟩, by canons⟩
        have hp' : ((i, (Handle.buf b).h) :: (entries i hs ++ rest)).Perm g.held := hp
        show ((i, (Handle.buf b).h) :: (i, staticB (staticP w bs.toArray) bs.toArray.size) ::
          (entries i hs ++ rest)).Perm
            (g.held ++ [(i, staticB (staticP w bs.toArray) bs.toArray.size)])
        exact (List.Perm.swap _ _ _).trans
          ((List.perm_append_singleton _ _).symm.trans (hp'.append_right _))
      have hku := keeps_unmoved_ext (bufs_head hb0) (w' := staticW w bs.toArray) ⟨[_], rfl⟩
      exact drop_tail_always hsw hB (foot_keeps (bufs_head hb0) hku.1)
    · subst hw
      simp only [descriptor_eq, Ptr.address, hd, pure_bind, ↓reduceIte,
        core.option.Option.is_none, Option.isNone_some, Bool.false_eq_true, bind_pure,
        core.mem.drop_glue_if, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
      exact into_bytes_owner_always hbs hnn hn _
    · obtain ⟨b0, x, val, rg, rfl, hx, hl, hbb, hh, hy, hc, hd, hrefs, hst⟩ := record_val hrec
      have gs : ∀ Q : Post Storage, wp (Ref.get (Ref.field (Ref.ofPtr (R := Record)
          RECORD_TAG (.into r b0 40 0)) fun v => v.storage)) Q w = Q.ok rg.storage w :=
        fun Q => by rw [wp_ref_get _ rfl rfl hx hl hbb hc hd]; rfl
      simp only [descriptor_record hrec, is_empty_record hrec, pure_bind, Bool.false_eq_true,
        ↓reduceIte, core.option.Option.is_none, Option.isNone_none]
      unfold Owner.storage Owner.record
      simp only [is_empty_record hrec, pure_bind, Bool.false_eq_true, ↓reduceIte,
        core.mem.drop_glue_if, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
      refine always_bind_eq (always_stays_read (by within_walk) _ _) gs ?_
      cases hs' : rg.storage with
      | Native base l =>
        simp only []
        exact always_bind_pure_of (into_bytes_owner_always hbs hnn hn _)
      | External ib =>
        simp only []
        -- The record keeps `ib`: the offset and the end fit, and the slice is held.
        have hrec' : recordAt D w (.into r b0 40 0) = some (r, ⟨rv.refs, .external ib⟩) := by
          rw [hrec]
          obtain ⟨refs, st⟩ := rv
          rw [hs'] at hst
          simp only at hst
          rw [← hst]
          rfl
        obtain ⟨e1, e64, e2, hsl⟩ := external_slice hb0 hn0 hcw hrec'
        have gv : ∀ (Q' : Post RawBytes.Bytes) (f : Record → Option RawBytes.Bytes)
            (t : RawBytes.Bytes), f rg = some t →
            wp (Ref.get (⟨.into r b0 40 0, RECORD_TAG, f⟩ : Ref Record RawBytes.Bytes))
              Q' w = Q'.ok t w :=
          fun Q' f t hf => by
            rw [wp_ref_get (⟨.into r b0 40 0, RECORD_TAG, f⟩ :
              Ref Record RawBytes.Bytes) rfl rfl hx hl hbb hc hd Q']
            dsimp only
            rw [hf]
        have gv' : ∀ Q' : Post RawBytes.Bytes, wp (Ref.get (⟨.into r b0 40 0, RECORD_TAG,
            fun v => match v.storage with | .External x0 => some x0 | _ => none⟩ :
              Ref Record RawBytes.Bytes)) Q' w = Q'.ok ib w :=
          fun Q' => gv Q' _ ib (by simp [hs'])
        refine always_bind_eq (always_stays_read (by within_walk) _ _) gv' ?_
        have hib : ib.ptr.address < 2 ^ 64 := by omega
        have hU : UInt64.size = 2 ^ 64 := rfl
        simp only [RawBytes.Bytes.asPtr]
        rw [usize_sub_pure (by rw [addrOf_toNat e64, addrOf_toNat hib]; exact e1)]
        simp only [pure_bind, addrOf_toNat e64, addrOf_toNat hib, M.unwinding_pure]
        rw [usize_add_pure (by rw [UInt64.toNat_ofNat_of_lt' (by omega)]; exact e2)]
        simp only [pure_bind, M.unwinding_pure,
          UInt64.toNat_ofNat_of_lt' (show b.ptr.address - ib.ptr.address < 2 ^ 64 by omega)]
        refine always_bind_eq (always_stays_read (by within_walk) _ _) gv' ?_
        simp only [UInt64.toNat_ofNat_of_lt' e2]
        -- The slice writes the share count of `ib`, a cell of `b`.
        have hcnt : ∀ c, ib.kind.count? = some c → c.id ∈ foot w [.buf b] := by
          intro c hcb
          refine slice_foot_sub hcw hrec' b.len.val.toNat c.id ?_
          obtain ⟨ip, il, ik⟩ := ib
          cases ik with
          | static => cases hcb
          | heap base lay c' =>
            cases hcb; simp [foot, footOf, Handle.h, footH, bytesCells]
          | owner tag v c' =>
            cases hcb; simp [foot, footOf, Handle.h, footH, bytesCells]
        have hsa := always_stays_of_within (slice_in ib (b.ptr.address - ib.ptr.address)
          (some (b.ptr.address - ib.ptr.address + b.len.val.toNat)) hcnt) (stays_refl _ w)
        have hne : (ib.slice (b.ptr.address - ib.ptr.address)
            (some (b.ptr.address - ib.ptr.address + b.len.val.toNat))).result w ≠ .panic :=
          fun e => by unfold wp at hsl; rw [e] at hsl; exact hsl
        refine M.always_bind.mpr ⟨always_unwinding hne hsa, fun y w1 hr => ?_⟩
        rw [M.result_unwinding _ _ _ hne] at hr
        obtain ⟨rfl, -, hB, hsp, -⟩ := wp_ok_of_result hsl hr
        exact drop_tail_always (hsa.result_ok hr) hB
          ((hsp.mono fun x hx => by
            rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..).foot
            (bufs_head hb0))

/--
`into_bytes_stays` of `Std/BufferLawsGuar.lean` over the generated `From<IoBuf> for Bytes`, for
the `Bytes` the generated code returns: a return changes no cell that existed outside the
footprint of `b`, and nothing but cells and the oracle position.
Premise: `Bufs w (.buf b :: hs)`.
Outcomes: ok as stated (`into_bytes_always` at the end world). No UB (`into_bytes_full`). The
post allows the others.
-/
theorem into_bytes_stays (b : IoBuf) (w : World) {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := RawBytes.Bytes) b) (staysPost (foot w [.buf b]) w) w := by
  have hw := into_bytes_full hb
  have ha := into_bytes_always b hb
  unfold wp at hw ⊢
  cases hr : (core.convert.From.«from» (Self := RawBytes.Bytes) b).result w with
  | ok m w' => exact ha.result_ok hr
  | panic => trivial
  | ub => rw [hr] at hw; exact hw.elim
  | crash w' => trivial
  | div => trivial

end Commonware.LawProof
