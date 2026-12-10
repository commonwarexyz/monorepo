import Commonware.Proofs.MetadataRealInitLive

/-!
# The end of `init`, and its error exits

```text
 both copies normalized      pick the cursor, next_version = version + 1, build the handle
 an error on the way         close the blobs still held, return the error
```

`finishCode` is the generated end of `Inner::init` as one term. `wp_finishCode` proves it
from two final copies. `exit_close_v` and `exit0_v` walk an error exit: a close adds no
crash state and changes no cell, so the crash states keep showing old entries and the handles
of other owners stay valid.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Inner Wrapper Info Loaded)
open Commonware.Std.Collections (lookup)

theorem deref_string (x : alloc.string.String) :
    core.ops.deref.Deref.deref (Self := alloc.string.String) x = pure x := rfl

theorem blob_names : commonware_storage.metadata.storage.BLOB_NAMES =
    pure #[nameOf 0, nameOf 1] := rfl

theorem index_name0 : core.slice.index_usize #[nameOf 0, nameOf 1] (0 : Usize) = pure (nameOf 0) :=
  rfl

theorem index_name1 : core.slice.index_usize #[nameOf 0, nameOf 1] (1 : Usize) = pure (nameOf 1) :=
  rfl

/-- `normalize` of a valid copy returns its map and wrapper. A drop of the future before its
first poll drops the loaded copy. -/
theorem normalize_valid (m : MapS) (wr : Wrapper SBlob U64) :
    Inner.normalize.closure_0 (E := Storage) (K := U64) (V := V64) (.Valid m wr) =
      M.onDrop (core.mem.drop_glue
        (commonware_storage.metadata.storage.Loaded.Valid (B := SBlob) m wr))
        (pure (.Ok (m, wr))) := by
  unfold Inner.normalize.closure_0
  rfl

theorem massert_true : massert true = pure () := rfl

variable {w0 w : World} {part : String}

theorem u64_gt (x y : U64) : U64.gt x y = decide (y < x) := by
  show decide ((x.toNat : Int) > (y.toNat : Int)) = decide (y < x)
  rw [decide_eq_decide, UInt64.lt_iff_toNat_lt]
  omega

theorem u64_succ_toNat {v : U64} (h : v.toNat + 1 < 2 ^ 64) : (v + 1).toNat = v.toNat + 1 := by
  rw [UInt64.toNat_add]
  exact Nat.mod_eq_of_lt h

/-- The end of `init` after both copies are normalized: pick, next version, the handle. -/
def finishCode (ctx : Storage) (part : String) (m0 m1 : MapS) (wr0 wr1 : Wrapper SBlob U64) :
    M (core.result.Result InnerS MError) :=
  if U64.gt wr1.version wr0.version = true then do
    let t208 ← core.num.U64.checked_add wr1.version 1
    let next_version ← core.option.Option.expect t208 "version overflow"
    let _ ← m1.len
    pure (.Ok (Inner.make ctx m1 part
      (commonware_storage.metadata.storage.State.make 1 next_version next_version #[wr0, wr1]
        none)
      .mk .mk .mk))
  else do
    let t208 ← core.num.U64.checked_add wr0.version 1
    let next_version ← core.option.Option.expect t208 "version overflow"
    let _ ← m0.len
    pure (.Ok (Inner.make ctx m0 part
      (commonware_storage.metadata.storage.State.make 0 next_version next_version #[wr0, wr1]
        none)
      .mk .mk .mk))

/-- The end of `init` from two final copies with room for the next version, whose buffers
show the bytes of the copies and are the handles `init` holds: the Ok post. -/
theorem wp_finishCode {w' : World} {bytes0 bytes1 sb0 sb1 : Bytes} {m0 m1 : MapS}
    {wr0 wr1 : Wrapper SBlob U64} {hs : List Buf.Handle} (ctx : Storage) (hr : Ready w')
    (F0 : Final w'.disk part 0 bytes0 sb0 m0 wr0) (F1 : Final w'.disk part 1 bytes1 sb1 m1 wr1)
    (hroom0 : (copyOf bytes0).1.toNat + 1 < 2 ^ 64) (hroom1 : (copyOf bytes1).1.toNat + 1 < 2 ^ 64)
    (hwit : ∃ d0, crashStates w0 d0 ∧ copyBytes d0 part 0 = bytes0 ∧
      copyBytes d0 part 1 = bytes1)
    (hboth : ¬(image bytes0 = .invalid ∧ image bytes1 = .invalid))
    (hF : InitBufs hs w0 [.mut wr0.data, .mut wr1.data] w')
    (hv0 : Buf.view w' (.mut wr0.data) = some sb0) (hv1 : Buf.view w' (.mut wr1.data) = some sb1) :
    wp (finishCode ctx part m0 m1 wr0 wr1) (innerPost part hs w0) w' := by
  obtain ⟨hB, hco, hfo⟩ := hF
  unfold finishCode
  rw [u64_gt]
  have h1 : (1 : U64).toNat = 1 := rfl
  by_cases hlt : wr0.version < wr1.version
  · have hroom : wr1.version.toNat + (1 : U64).toNat < 2 ^ 64 := by
      rw [F1.version, h1]; exact hroom1
    simp only [hlt, decide_true, ite_true, core.num.U64.checked_add, hroom, pure_bind,
      core.option.Option.expect, alloc.collections.btree.map.BTreeMap.len, wp_pure]
    refine inner_ok hr rfl F0 F1 rfl rfl rfl (.inr ⟨rfl, ?_, rfl, ?_⟩) hwit hboth hB hco hfo
      hv0 hv1
    · rw [← F0.version, ← F1.version]; exact hlt
    · show (wr1.version + 1).toNat = _
      rw [u64_succ_toNat (by rw [F1.version]; exact hroom1), F1.version]
  · have hroom : wr0.version.toNat + (1 : U64).toNat < 2 ^ 64 := by
      rw [F0.version, h1]; exact hroom0
    simp only [hlt, decide_false, Bool.false_eq_true, ite_false, core.num.U64.checked_add, hroom,
      ite_true, pure_bind, core.option.Option.expect, alloc.collections.btree.map.BTreeMap.len,
      wp_pure]
    refine inner_ok hr rfl F0 F1 rfl rfl rfl (.inl ⟨rfl, ?_, rfl, ?_⟩) hwit hboth hB hco hfo
      hv0 hv1
    · rw [← F0.version, ← F1.version]; exact hlt
    · show (wr0.version + 1).toNat = _
      rw [u64_succ_toNat (by rw [F0.version]; exact hroom0), F0.version]

/-! ## Every visited world -/

variable {V : World → Prop}

/-- An error return of `init` in a world whose crash states show old entries, in every visited
world. The handles `init` holds are forgotten. -/
theorem exit0_v {hs own : List Buf.Handle} (hr : Ready w) (E : OldOrStop part w0 w) (hv : V w)
    (hF : InitBufs hs w0 own w) (e : MError) :
    wpv V (pure (.Err e)) (innerPost part hs w0) w := by
  rw [wpv_pure]
  exact ⟨⟨bufs_right hF.1, hF.2.1, Buf.FootFrom.nil _ _ _, hr.idle, E⟩, hv⟩

/-- A close on the way to an error return of `init`, in every visited world, for a close that
keeps `V`. The close changes no cell. -/
theorem exit_close_v {hs own : List Buf.Handle} (hr : Ready w) (E : OldOrStop part w0 w)
    {b : Blob} (ha : b.close.Always V w) (hF : InitBufs hs w0 own w)
    (k : M (core.result.Result InnerS MError))
    (hk : ∀ w', Ready w' → OldOrStop part w0 w' → NamesKept w.disk w'.disk → V w' →
      InitBufs hs w0 own w' → wpv V k (innerPost part hs w0) w') :
    wpv V (do Blob.close b; k) (innerPost part hs w0) w := by
  rw [wpv_bind]
  exact wpv_close_calm hr ha _ (fun w' hc => E.calm hc)
    (fun w' h1 hc h3 h4 hv => hk w' h1 (E.calm hc) h3 hv (hF.cells h4))

/-- The drop of a wrapper on the way to an error return of `init`, in every visited world: its
blob closes and its buffer, which `init` holds, is released. The release changes only cells of
the buffer, which are new since `w0`. It is the generated drop of `IoBufMut`, used through the
law `Buf.drop_mut`. -/
theorem exit_wrap_v {hs own : List Buf.Handle} (hI : InitSteps V part w0) (hr : Ready w)
    (E : OldOrStop part w0 w) {x : Wrap} (ha : x.blob.close.Always V w)
    (hF : InitBufs hs w0 (.mut x.data :: own) w) (k : M (core.result.Result InnerS MError))
    (hk : ∀ w', Ready w' → OldOrStop part w0 w' → NamesKept w.disk w'.disk → V w' →
      InitBufs hs w0 own w' → wpv V k (innerPost part hs w0) w') :
    wpv V (do core.mem.drop_glue x; k) (innerPost part hs w0) w := by
  rw [drop_glue_wrapper, bind_assoc]
  refine exit_close_v hr E ha hF _ fun w₁ hr₁ E₁ hK₁ hv₁ hF₁ => ?_
  rw [wpv_bind, wpv_erase, ← wpv_bind]
  have hb₁ : Buf.Bufs w₁ (.mut x.data :: (own ++ hs)) := hF₁.1
  have hfx : ∀ c ∈ Buf.foot w₁ [.mut x.data], w0.cells.length ≤ c := fun c hc =>
    ((hF₁.2.2.mono fun y hy => by
      rw [List.mem_singleton.mp hy]; exact List.mem_cons_self) c hc).elim
      (fun h => absurd h List.not_mem_nil) id
  refine Buf.wpv_buf (Buf.drop_mut hb₁) (Buf.drop_mut_always x.data hb₁)
    (fun _ _ hs' hv' => hI.fresh _ _ _ hfx hs' hv') hv₁ (fun _ w₂ hp hst hv₂ => ?_)
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  have hko : Buf.Keeps (Buf.foot w₁ own) w₁ w₂ :=
    Buf.keeps_mono hp.2.1 fun c hc => Buf.foot_mono (fun y hy => List.mem_append_left _ hy) c hc
  exact hk w₂ (hr₁.stays hst) (E₁.calm (Calm.stays hst)) (by rw [hst.1]; exact hK₁) hv₂
    ⟨hp.1, hF₁.2.1.trans (Buf.CellsOut.of_stays hst) fun c hc hm =>
      absurd (hfx c hm) (by omega),
      Buf.FootFrom.keeps (hF₁.2.2.mono fun y hy => List.mem_cons_of_mem _ hy) hko
        (bufs_left (Buf.forget hb₁))⟩

/-- The drop of an invalid copy on the way to an error return of `init`, in every visited
world: its blob closes and its buffer is released, as the drop of a wrapper over them does
(`exit_wrap_v`). -/
theorem exit_invalid_v {hs own : List Buf.Handle} (hI : InitSteps V part w0) (hr : Ready w)
    (E : OldOrStop part w0 w) {b : Blob} {d : commonware_runtime.iobuf.buf.IoBufMut}
    (ha : b.close.Always V w) (hF : InitBufs hs w0 (.mut d :: own) w)
    (k : M (core.result.Result InnerS MError))
    (hk : ∀ w', Ready w' → OldOrStop part w0 w' → NamesKept w.disk w'.disk → V w' →
      InitBufs hs w0 own w' → wpv V k (innerPost part hs w0) w') :
    wpv V (do Blob.close b; (core.mem.drop_glue d).erase; k) (innerPost part hs w0) w := by
  have h := exit_wrap_v (x := ⟨b, 0, ⟨[]⟩, ⟨[]⟩, d⟩) hI hr E ha hF k hk
  rwa [drop_glue_wrapper, bind_assoc] at h

/-- `wp_finishCode` in every visited world: the end of `init` has no effect. -/
theorem wpv_finishCode {w' : World} {bytes0 bytes1 sb0 sb1 : Bytes} {m0 m1 : MapS}
    {wr0 wr1 : Wrapper SBlob U64} {hs : List Buf.Handle} (ctx : Storage) (hr : Ready w')
    (hv : V w')
    (F0 : Final w'.disk part 0 bytes0 sb0 m0 wr0) (F1 : Final w'.disk part 1 bytes1 sb1 m1 wr1)
    (hroom0 : (copyOf bytes0).1.toNat + 1 < 2 ^ 64) (hroom1 : (copyOf bytes1).1.toNat + 1 < 2 ^ 64)
    (hwit : ∃ d0, crashStates w0 d0 ∧ copyBytes d0 part 0 = bytes0 ∧
      copyBytes d0 part 1 = bytes1)
    (hboth : ¬(image bytes0 = .invalid ∧ image bytes1 = .invalid))
    (hF : InitBufs hs w0 [.mut wr0.data, .mut wr1.data] w')
    (hv0 : Buf.view w' (.mut wr0.data) = some sb0) (hv1 : Buf.view w' (.mut wr1.data) = some sb1) :
    wpv V (finishCode ctx part m0 m1 wr0 wr1) (innerPost part hs w0) w' := by
  refine ⟨wp_finishCode ctx hr F0 F1 hroom0 hroom1 hwit hboth hF hv0 hv1, ?_⟩
  unfold finishCode
  rw [u64_gt]
  have h1 : (1 : U64).toNat = 1 := rfl
  by_cases hlt : wr0.version < wr1.version
  · have hroom : wr1.version.toNat + (1 : U64).toNat < 2 ^ 64 := by
      rw [F1.version, h1]; exact hroom1
    simp only [hlt, decide_true, ite_true, core.num.U64.checked_add, hroom, pure_bind,
      core.option.Option.expect, alloc.collections.btree.map.BTreeMap.len]
    exact M.always_pure.mpr hv
  · have hroom : wr0.version.toNat + (1 : U64).toNat < 2 ^ 64 := by
      rw [F0.version, h1]; exact hroom0
    simp only [hlt, decide_false, Bool.false_eq_true, ite_false, core.num.U64.checked_add, hroom,
      ite_true, pure_bind, core.option.Option.expect, alloc.collections.btree.map.BTreeMap.len]
    exact M.always_pure.mpr hv

end Commonware.Proofs.Metadata.Real
