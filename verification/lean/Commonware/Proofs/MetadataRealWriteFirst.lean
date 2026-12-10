import Commonware.Proofs.MetadataRealWriteReBlocks
import Commonware.Proofs.MetadataRealWriteSlice

/-!
# The rewrite path of `write_next_version`: facts of the first loop

After a key change the target copy is rebuilt. `bb38` with `overwrite = false` clears the
modified set, sizes the new copy in a first loop over the map, picks the buffer and hands
over to `bb209`. `MetadataRealWriteAside.lean` walks both through the buffer laws. These are
the facts of its first loop.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Wrapper Info)
open commonware_runtime.iobuf.buf (IoBufMut IoBuf)
open Commonware.Std.Collections (find putEntry)

/-- A key that is not stored yet goes to the end of the entries of a `HashMap`. -/
theorem putEntry_new {V : Type} (k : U64) (v : V) {l : List (U64 × V)}
    (h : ∀ x ∈ l, x.1 ≠ k) : (putEntry k v l).2 = l ++ [(k, v)] := by
  induction l with
  | nil => rfl
  | cons x t ih =>
    obtain ⟨k', v'⟩ := x
    have hne : k' ≠ k := h (k', v') List.mem_cons_self
    simp only [putEntry, hne, ite_false, List.cons_append, List.cons.injEq, true_and]
    exact ih fun y hy => h y (List.mem_cons_of_mem _ hy)

/-- The keys before index `j` of a strictly ascending list differ from the key at `j`. -/
theorem take_keys_ne {es : List KV} (hs : (es.map Prod.fst).Pairwise (· < ·)) {j : Nat} {e : KV}
    (hj : es[j]? = some e) : ∀ x ∈ es.take j, x.1 ≠ e.1 := by
  intro x hx hk
  obtain ⟨i, hi⟩ := List.getElem?_of_mem hx
  have hij : i < j := by
    have := (List.getElem?_eq_some_iff.mp hi).1
    simp only [List.length_take] at this; omega
  rw [List.getElem?_take_of_lt hij] at hi
  have := key_inj hs hi hj hk
  omega

/-- The handle after the modified set of copy `i` was cleared (storage.rs:503). -/
noncomputable def cleared (s : InnerS) (i : Nat) : InnerS :=
  { s with state := { s.state with
      blobs := s.state.blobs.setIfInBounds i { (wat s.state.blobs i) with modified := ⟨[]⟩ } } }

/-- The lengths entry the first loop of a rewrite makes for an entry of the map. -/
def zeroInfo (e : KV) : U64 × Info := (e.1, ⟨⟨0⟩, ⟨9⟩⟩)

end Commonware.Proofs.Metadata.Real
