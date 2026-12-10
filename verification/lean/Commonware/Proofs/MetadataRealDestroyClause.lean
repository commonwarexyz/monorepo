import Commonware.Proofs.MetadataRealClauses
import Commonware.Proofs.MetadataRealDestroy

/-!
# The real metadata store: destroy

`Metadata::destroy` removes the older copy, then the newer one, then the partition (storage.rs,
`Inner::destroy`). On a handle that stands for a view, wherever the call stops every crash state
loads the synced entries or no entry, and after Ok it loads no entry (`destroy_idle`).
-/

namespace Commonware.Proofs.Interface.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata (Entries setKey MError Ops realOps noEntries OldOrNew)
open Commonware.Proofs.Metadata.Real
open commonware_storage.metadata (Config)

/--
`Metadata::destroy` on a handle of view `a`.

Premises: the handle stands for `a`.
- Ok: every crash state loads no entry.
- Err: every crash state loads the synced entries or no entry.
- panic, divergence: never.
- crash: as Err, wherever the call stops.
-/
theorem destroy_clause (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRep a s w) :
    wp (call ((realOps Storage U64 V64 Unit).destroy s)) (destroyPost durableAt a) w := by
  obtain ⟨hl, -, hp, -, -, hs⟩ := h
  have hc : call ((realOps Storage U64 V64 Unit).destroy s) =
      commonware_storage.metadata.storage.Metadata.destroy.closure_0 s := by
    simp only [call, realOps, destroy_call, pure_bind]
  rw [hc]
  have hsyn : ∀ d, crashStates w d → durableOf s._0.partition d = a.synced := fun d hd => by
    have := (hs d hd).2
    rw [hp]
    exact this
  have hold : ∀ w', OldOrNew (durableOf s._0.partition) w w' noEntries →
      CrashSafe (fun d => durableAt a.cfg d = a.synced ∨ durableAt a.cfg d = noEntries) w' := by
    intro w' ho d' hd'
    show durableOf a.cfg.partition d' = a.synced ∨ durableOf a.cfg.partition d' = noEntries
    rw [← hp]
    rcases ho d' hd' with ⟨d, hd, he⟩ | he
    · exact .inl (he.trans (hsyn d hd))
    · exact .inr he
  refine wp_mono (destroy_idle s w hl) ?_ id hold id
  intro r w' hr
  cases r with
  | Ok u =>
    intro d' hd'
    show durableOf a.cfg.partition d' = noEntries
    rw [← hp]
    exact hr d' hd'
  | Err e => exact hold w' hr

end Commonware.Proofs.Interface.Metadata.Real
