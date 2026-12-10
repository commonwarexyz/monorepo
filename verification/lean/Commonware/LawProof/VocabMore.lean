import Commonware.LawProof.Reads
import Commonware.LawProof.Trunc
import Commonware.LawProof.BytesLaws
import Commonware.LawProof.Boxed

/-!
# Small rules of the law vocabulary over the generated types

`truncate` keeps the capacity and the footprint, and `as_ref` of either buffer type reads only,
so its return is the start world. A valid handle shows its bytes: `Rep` asks that every byte
of its view is written (`repMut_fits`, `repBuf_fits`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- `truncate(n)` leaves `min (len b) n` readable bytes. -/
theorem truncTo_len (b : IoBufMut) (n : Nat) : len (truncTo b n) = min (len b) n := by
  have h : min (len b) n < 2 ^ 64 :=
    Nat.lt_of_le_of_lt (Nat.min_le_left _ _) b.len.val.toNat_lt
  show (min (len b) n).toUInt64.toNat = min (len b) n
  exact UInt64.toNat_ofNat_of_lt' h

/-- `truncate(n)` keeps the capacity. -/
theorem truncTo_cap (b : IoBufMut) (n : Nat) : cap (truncTo b n) = cap b := rfl

/-- The truncated handle reaches the cells of `b`: its pointer and owner word are those of `b`. -/
theorem truncTo_fresh (b : IoBufMut) (n : Nat) (w : World) :
    FootFrom (foot w [.mut b]) w w [.mut (truncTo b n)] := fun _ hc => .inl hc

/-- `AsRef<[u8]> for IoBufMut` returns in its start world. Premise: `b` is valid with `hs`.
Outcomes: ok only (`as_ref`). The post allows the others. -/
theorem as_ref_stays (b : IoBufMut) (w : World) {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.AsRef.as_ref (T := Array U8) b) (staysPost (foot w [.mut b]) w) w :=
  wp_mono (as_ref hb) (fun _ _ h => by rw [h.1]; exact stays_refl _ _) (fun _ => trivial)
    (fun _ _ => trivial) (fun _ => trivial)

/-- `AsRef<[u8]> for IoBuf` returns in its start world. Premise: `b` is valid with `hs`.
Outcomes: ok only (`buf_as_ref`). The post allows the others. -/
theorem buf_as_ref_stays (b : IoBuf) (w : World) {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.AsRef.as_ref (T := Array U8) b) (staysPost (foot w [.buf b]) w) w :=
  wp_mono (buf_as_ref hb) (fun _ _ h => by rw [h.1]; exact stays_refl _ _) (fun _ => trivial)
    (fun _ _ => trivial) (fun _ => trivial)

/-- A shown view of a mutable handle has its length. -/
theorem view_size {w : World} {b : IoBufMut} {hs : List Handle} {a : Array U8}
    (_hb : Bufs w (.mut b :: hs)) (hv : view w (.mut b) = some a) : a.size = len b := by
  rw [view_mut] at hv
  obtain ⟨bl, hbl, rfl⟩ := Option.map_eq_some_iff.mp hv
  rw [List.size_toArray, bytesAt_length hbl]

/-- A valid mutable handle fits its capacity and shows the written bytes of its region. -/
theorem mut_view {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs)) :
    len b ≤ cap b ∧ view w (.mut b) = region w b (len b) ∧ (view w (.mut b)).isSome := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep : repMut D (lessOf w g) b.ptr b.len.val.toNat b.cap.val.toNat b.owner._0 = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  obtain ⟨-, hbs, -, hle⟩ := repMut_fits hrep
  rw [lessOf, bytesAt_cellsLess] at hbs
  refine ⟨hle, ?_, ?_⟩
  · rw [view_mut]
    unfold region len
    rw [if_pos hle]
  · rw [view_mut]
    unfold len
    cases hx : bytesAt w b.ptr b.len.val.toNat with
    | none => rw [hx] at hbs; cases hbs
    | some bl => rfl

/-- A valid `IoBuf` shows `blen b` bytes. -/
theorem buf_view {w : World} {b : IoBuf} {hs : List Handle} (hb : Bufs w (.buf b :: hs)) :
    ∃ a, view w (.buf b) = some a ∧ a.size = blen b := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  obtain ⟨word, -, hrb⟩ := any_some_of (show (Rep.cellAs (T := Ptr) (lessOf w g)
    b.owner._0.id).any (repBuf D (lessOf w g) b.ptr b.len.val.toNat) = true from hrep)
  obtain ⟨-, hbs, -⟩ := repBuf_fits hrb
  rw [show lessOf w g = cellsLess D (cellsOf w) g.over from rfl, bytesAt_cellsLess] at hbs
  obtain ⟨bl, hbl⟩ := Option.isSome_iff_exists.mp hbs
  refine ⟨bl.toArray, by rw [view_buf]; unfold blen; rw [hbl]; rfl, ?_⟩
  rw [List.size_toArray, bytesAt_length hbl]
  rfl

/-- Every valid handle of one buffer shows its bytes. -/
theorem view_isSome_single {w : World} {h : Handle} {hs : List Handle} (hb : Bufs w (h :: hs))
    (hsx : h.Single) : (view w h).isSome := by
  match h, hb, hsx with
  | .bufs _, _, hsx => exact hsx.elim
  | .muts _, _, hsx => exact hsx.elim
  | .mut b, hb, _ => exact (mut_view hb).2.2
  | .buf b, hb, _ =>
    obtain ⟨a, ha, -⟩ := buf_view hb
    rw [ha]
    rfl
  | .bytes b, hb, _ =>
    obtain ⟨a, ha, -⟩ := bytes_view_size hb
    rw [ha]
    rfl

/-- Every valid handle shows its bytes: a chunk list shows those of its chunks. -/
theorem view_isSome {w : World} {h : Handle} {hs : List Handle} (hb : Bufs w (h :: hs)) :
    (view w h).isSome := by
  have hall : ∀ e ∈ h.parts, (viewBytes w e).isSome := fun e he => by
    obtain ⟨y, hy, rfl, hb1⟩ := bufs_part hb he
    have := view_isSome_single hb1 hy
    rwa [view_single w hy, Option.isSome_map] at this
  obtain ⟨vs, hvs⟩ := mapM_some hall
  rw [view_eq, hvs]
  rfl

end Commonware.LawProof
