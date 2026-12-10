import Commonware.Proofs.MetadataRealWritePieces
import Commonware.Proofs.MetadataRealCodecLaws2
import Commonware.Proofs.MetadataRealCodecCalls
import Commonware.Proofs.MetadataWpv

/-!
# The handle during and after a commit

`write_next_version` moves the cursor and the next version first, then works on the target
copy, and at the end seals it: new version, new lengths, no modified keys, the new bytes.

```text
 s      blobs[cur]  v        blobs[tgt]  older copy       cursor = cur   next_version = v + 1
 Mid    blobs[cur]  same     blobs[tgt]  same blob        cursor = tgt   next_version = v + 2
 sealed blobs[cur]  same     blobs[tgt]  v + 1, buffer m  pending: the started sync, if any
```

`committed_sealed` says that sealing a `Mid` handle gives a `Committed` one.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Wrapper Info)
open commonware_runtime.iobuf.buf (IoBufMut IoBuf)
open Commonware.Std.Collections (find)

/-- One copy as the generated code types it: the blob type is not unfolded. -/
abbrev SWrap := Wrapper SBlob U64

/-- The map from a key to the offset and length of its value. -/
abbrev Lengths :=
  std.collections.hash.map.HashMap U64 Info std.hash.random.RandomState alloc.alloc.Global

/-- The copy at an index of the array of copies. An index out of range reads `noCopy`. -/
noncomputable def wat (a : Array SWrap) (i : Nat) : SWrap := a.getD i noCopy

theorem copy_eq_wat (s : InnerS) (i : Nat) : copy s i = wat s.state.blobs i := rfl

/-- An index in range reads the copy there. -/
theorem index_wrap {a : Array SWrap} {i : Usize} (h : i.val.toNat < a.size) :
    core.slice.index_usize a i = pure (wat a i.val.toNat) := by
  simp only [core.slice.index_usize, wat, Array.getD_eq_getD_getElem?,
    Array.getElem?_eq_getElem h, Option.getD_some]

/-- An index in range stores the copy there. -/
theorem set_wrap {a : Array SWrap} {i : Usize} (h : i.val.toNat < a.size) (v : SWrap) :
    core.slice.set_usize a i v = pure (a.setIfInBounds i.val.toNat v) := by
  simp only [core.slice.set_usize, h, dite_true, Array.setIfInBounds_def]

theorem wat_set_self {a : Array SWrap} {i : Nat} (h : i < a.size) (v : SWrap) :
    wat (a.setIfInBounds i v) i = v := by
  simp only [wat, Array.getD_eq_getD_getElem?, Array.getElem?_setIfInBounds_self, h, ite_true,
    Option.getD_some]

theorem wat_set_ne {a : Array SWrap} {i j : Nat} (h : i ≠ j) (v : SWrap) :
    wat (a.setIfInBounds i v) j = wat a j := by
  simp only [wat, Array.getD_eq_getD_getElem?, Array.getElem?_setIfInBounds_ne h]

/--
The handle after the requests of a commit succeeded: copy `i` gets the version, the lengths,
the buffer `m` that `IoBufMut::from` made of the written bytes and an empty modified set, and a
started sync is recorded.
-/
noncomputable def sealed (s : InnerS) (ver : U64) (i : Nat) (L : Lengths) (m : IoBufMut)
    (sy : Option SyncHandle) : InnerS :=
  { s with state := { s.state with
      blobs := s.state.blobs.setIfInBounds i ⟨(wat s.state.blobs i).blob, ver, L, ⟨[]⟩, m⟩
      pending := match sy with
        | some h => some ⟨h.fut⟩
        | none => s.state.pending } }

/-! ## Clones

The clones of keys and completions that `write_next_version` makes are copies: the instances of
`Commonware/Std` say so, so these need no separate fact. The clone of a frozen buffer is a
buffer call (`Buf.clone_spared`).
-/

theorem clone_key_eq (x : U64) : core.clone.Clone.clone x = pure x := rfl

/-- A clone of a shared completion is another handle to it. -/
theorem clone_shared_eq (x : Completion) : core.clone.Clone.clone x = pure x := rfl

/-- `record_pending` (storage.rs:585-593): the handle of the started sync, which the store
keeps as its pending completion, or a ready handle. -/
theorem record_pending_eq (s : InnerS) (sy : Option SyncHandle) :
    Inner.record_pending s sy = pure (handleOf sy, { s with state := { s.state with
      pending := match sy with
        | some h => some ⟨h.fut⟩
        | none => s.state.pending } }) := by
  cases sy with
  | none =>
    simp only [Inner.record_pending, commonware_runtime.utils.handle.Handle.ready, pure_bind]
    rfl
  | some h =>
    simp only [Inner.record_pending, futures_util.future.future.FutureExt.boxed,
      futures_util.future.future.FutureExt.shared, clone_shared_eq,
      commonware_runtime.utils.handle.Handle.from_future, pure_bind]
    rfl

/--
`s2` is `s` in the middle of a commit: the cursor and the next version moved on, the copy
under the old cursor is untouched, and the target copy still has its blob.
-/
structure Mid (s s2 : InnerS) : Prop where
  map : s2.map = s.map
  partition : s2.partition = s.partition
  cursor : cur s2 = tgt s
  next : s2.state.next_version.toNat = s.state.next_version.toNat + 1
  koc : s2.state.key_order_changed = s.state.key_order_changed
  pending : s2.state.pending = s.state.pending
  two : s2.state.blobs.size = 2
  kept : wat s2.state.blobs (cur s) = copy s (cur s)
  blob : (wat s2.state.blobs (tgt s)).blob = (copy s (tgt s)).blob

theorem tgt_lt {s : InnerS} (h : cur s < 2) : tgt s < 2 := by unfold tgt; omega

theorem tgt_ne {s : InnerS} (h : cur s < 2) : tgt s ≠ cur s := by unfold tgt; omega

/-- The handle right after the cursor and the next version moved (storage.rs:397-398). -/
theorem mid_start {s : InnerS} {tc : Usize} (htc : tc.val.toNat = tgt s) {nnv : U64}
    (hn : nnv.toNat = s.state.next_version.toNat + 1) (h2 : s.state.blobs.size = 2) :
    Mid s { s with state := { s.state with cursor := tc, next_version := nnv } } :=
  ⟨rfl, rfl, htc, hn, rfl, rfl, h2, rfl, rfl⟩

/-- A write to the target copy that keeps its blob keeps the handle in the middle. -/
theorem Mid.set {s s2 : InnerS} (h : Mid s s2) (hc : cur s < 2) (v : SWrap)
    (hb : v.blob = (copy s (tgt s)).blob) :
    Mid s { s2 with state := { s2.state with
      blobs := s2.state.blobs.setIfInBounds (tgt s) v } } where
  map := h.map
  partition := h.partition
  cursor := h.cursor
  next := h.next
  koc := h.koc
  pending := h.pending
  two := by simp only [Array.size_setIfInBounds, h.two]
  kept := by simp only [wat_set_ne (tgt_ne hc), h.kept]
  blob := by simp only [wat_set_self (h.two ▸ tgt_lt hc), hb]

theorem two_eq (a : Array SWrap) (h : a.size = 2) : a = #[wat a 0, wat a 1] := by
  rcases a with ⟨l⟩
  rcases l with _ | ⟨b0, _ | ⟨b1, _ | ⟨b2, l⟩⟩⟩ <;> simp at h
  rfl

/-- The blob handles are those of the handle before the commit. -/
theorem Mid.sameBlobs {s s2 : InnerS} {cb : Copies} (h : Mid s s2) (hv : ValidAt s cb) :
    SameBlobs s s2 := by
  have hk := h.kept
  have hb := h.blob
  rw [copy_eq_wat] at hk hb
  unfold SameBlobs
  rw [two_eq _ h.two, two_eq _ hv.two]
  rcases (by have := hv.cursor; omega : cur s = 0 ∨ cur s = 1) with h0 | h1
  · have ht : tgt s = 1 := by unfold tgt; omega
    rw [h0] at hk; rw [ht] at hb
    simp only [List.map_cons, List.map_nil, hk, hb]
  · have ht : tgt s = 0 := by unfold tgt; omega
    rw [h1] at hk; rw [ht] at hb
    simp only [List.map_cons, List.map_nil, hk, hb]

/-! ## Small steps of the generated code -/

/-- A loop exit that runs `m` and returns its result. -/
theorem wp_exit {S R : Type} {m : M R} {Q : Post R} (Inv : S → World → Prop) {w : World}
    (h : wp m Q w) :
    wp (do let r ← m; pure (Sum.inr r : S ⊕ R)) (Q.loop Inv) w := by
  rw [wp_bind]
  refine wp_mono h ?_ id (fun _ => id) id
  intro r w' hr
  simpa only [Post.bind_ok, wp_pure, Post.loop_ok_inr] using hr

theorem bb460_eq (r : RRes SyncHandle) (s : InnerS) : Piece.bb460 r s = pure (r, s) := rfl

/-- `Blob::write_at` of the store's blobs is the future of `Glue.writeAtFut`. -/
theorem sblob_write_at_world (b : Blob) (offset : U64) (buf : IoBuf)
    (options : commonware_runtime.WriteOptions) :
    commonware_runtime.Blob.write_at (Self := SBlob) b offset buf options =
      pure (writeAtFut b offset buf options) := rfl

theorem branch_ok {T E : Type} (v : T) :
    core.ops.try_trait.Try.branch (Self := core.result.Result T E) (.Ok v) =
      pure (.Continue v) := rfl

theorem branch_err {T E : Type} (e : E) :
    core.ops.try_trait.Try.branch (Self := core.result.Result T E) (.Err e) =
      pure (.Break (.Err e)) := rfl

theorem residual_err {T E : Type} (e : E) :
    core.ops.try_trait.FromResidual.from_residual (Self := core.result.Result T E)
      (R := core.result.Result Empty E) (.Err e) = pure (.Err e) := by
  simp only [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, pure_bind]

/-- `WriteOptions::DONT_CACHE` is bit 1. -/
theorem dont_cache_eq : commonware_runtime.WriteOptions.DONT_CACHE = pure ⟨2⟩ := by
  unfold commonware_runtime.WriteOptions.DONT_CACHE
  rfl

/-- `WriteOptions::SYNC` is bit 0. -/
theorem sync_eq : commonware_runtime.WriteOptions.SYNC = pure ⟨1⟩ := by
  unfold commonware_runtime.WriteOptions.SYNC
  rfl

theorem bitor_eq (a b : commonware_runtime.WriteOptions) :
    core.ops.bit.BitOr.bitor a b = (pure ⟨a._0 ||| b._0⟩ : M commonware_runtime.WriteOptions) :=
  rfl

/-- `DONT_CACHE` alone does not ask for durability. -/
theorem syncBit_dont_cache : syncBit ⟨2⟩ = false := by decide

/-- `SYNC | DONT_CACHE` asks for durability. -/
theorem syncBit_sync : syncBit ⟨(1 : U8) ||| 2⟩ = true := by decide

end Commonware.Proofs.Metadata.Real
