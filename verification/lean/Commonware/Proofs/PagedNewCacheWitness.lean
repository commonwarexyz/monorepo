import Commonware.Proofs.Interface.PagedReal
import Commonware.Proofs.PagedReadInflight

/-!
# The cache constructor clause at a real world, and wrong constructors it refuses

`newCache_spec` (`Interface/PagedSpec.lean`): `CacheRef::new` of fewer than `2 ^ 56` pages
returns a cache of the page size it was given that recovery accepts, with no I/O. Its premise
holds of the cache of the differential cases (`pages4`: four pages), and the recovery calls of
the real instance take the cache the generated constructor returns, in a world with a fresh
handle, with no other premise on it (`newCache_recover_example`).

Each wrong constructor below stands in for `CacheRef::new`, every other operation generated. No
instance of `Spec` exists at those operations:

```text
 wrong constructor  what it does                                  newCache_spec refuses it by
 newPanic           panics                                        no panic
 newDiv             never returns                                 no divergence
 newAbort           kills the process                             no crash
 newPage4096        the generated constructor at page size 4096,  the page size it was given
                    whatever page size it is given
 newPend            the generated constructor, then a write of    nothing in flight
                    blob 0 left in flight
```

A constructor that returns a cache whose id counter is no atomic of the weak memory is not
refuted here: its refutation needs a walk of `Recovery::open` to the fetch of the next id.
-/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open Commonware.Proofs.PagedNewCache (Frame wp_cacheRef_new)

/-- Four pages: the page count of the cache of the differential cases (`cachePages`). -/
def pages4 : core.num.nonzero.NonZero Usize := ⟨⟨4⟩, by decide⟩

/-- Page size 4096. -/
def ps4096 : core.num.nonzero.NonZero U16 := ⟨4096, by decide⟩

theorem pages4_lt : pages4.val.val.toNat < 2 ^ 56 := by decide

/-! ## The premise at a real world -/

/-- In a world with a fresh handle on the blob `exName` of content `c`, the generated
`CacheRef::new` of page size 8 and four pages returns a cache with which the recovery calls of
the real instance meet `RecoverChain`: the cache premise of the recovery is met by the public
constructor. -/
theorem newCache_recover_example (c : Bytes)
    (hroom : c.size + (ps8.val.toNat + 12) + dataOffset ≤ fileMax) (cap : Usize)
    (hcap : cap.val.toNat + ps8.val.toNat ≤ 2 ^ 64) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) :
    ∃ w b size, Fresh exName c b size w ∧
      wp (realOps.newCache ps8 pages4)
        { ok := fun cr w' => realSpec.RecoverChain exName ps8.val.toNat c b size cap cr buf o w' }
        w := by
  obtain ⟨w, b, size, hf, -⟩ := cacheOk_exists_clause exName c (exCache ⟨0⟩) ps8 rfl hroom
  exact ⟨w, b, size, hf, realSpec.newCache_then_recover ps8 pages4 buf o hf pages4_lt hcap hroom⟩

/-! ## Wrong constructors -/

/-- `CacheRef::new` that panics. -/
def newPanic (_p : core.num.nonzero.NonZero U16) (_n : core.num.nonzero.NonZero Usize) :
    M cache.CacheRef := M.panic

/-- `CacheRef::new` that never returns. -/
def newDiv (_p : core.num.nonzero.NonZero U16) (_n : core.num.nonzero.NonZero Usize) :
    M cache.CacheRef := M.div

/-- `CacheRef::new` that kills the process. -/
def newAbort (_p : core.num.nonzero.NonZero U16) (_n : core.num.nonzero.NonZero Usize) :
    M cache.CacheRef := M.abort

/-- `CacheRef::new` that makes a cache of page size 4096 whatever page size it is given. -/
def newPage4096 (_p : core.num.nonzero.NonZero U16) (n : core.num.nonzero.NonZero Usize) :
    M cache.CacheRef := cache.CacheRef.new ps4096 n

/-- `CacheRef::new` that makes the cache, then leaves a write of blob 0 in flight. -/
def newPend (p : core.num.nonzero.NonZero U16) (n : core.num.nonzero.NonZero Usize) :
    M cache.CacheRef := do
  let cr ← cache.CacheRef.new p n
  let _ ← M.issue (.write 0 0 #[9] false)
  pure cr

noncomputable def newPanicOps : Ops := { realOps with newCache := newPanic }
noncomputable def newDivOps : Ops := { realOps with newCache := newDiv }
noncomputable def newAbortOps : Ops := { realOps with newCache := newAbort }
noncomputable def newPage4096Ops : Ops := { realOps with newCache := newPage4096 }
noncomputable def newPendOps : Ops := { realOps with newCache := newPend }

/-! ## Refutations -/

/-- `newPanic` panics where `newCache_spec` admits no panic: no instance. -/
theorem newPanic_no_spec {ops : Ops} (sp : Spec ops) (hops : ops = newPanicOps) : False := by
  subst hops
  have h := sp.newCache_spec ps8 pages4 (World.init []) pages4_lt
  simp only [newPanicOps, newPanic, wp_panic] at h

/-- `newDiv` never returns where `newCache_spec` admits no divergence: no instance. -/
theorem newDiv_no_spec {ops : Ops} (sp : Spec ops) (hops : ops = newDivOps) : False := by
  subst hops
  have h := sp.newCache_spec ps8 pages4 (World.init []) pages4_lt
  simp only [newDivOps, newDiv, wp_div] at h

/-- `newAbort` kills the process where `newCache_spec` admits no crash: no instance. -/
theorem newAbort_no_spec {ops : Ops} (sp : Spec ops) (hops : ops = newAbortOps) : False := by
  subst hops
  have h := sp.newCache_spec ps8 pages4 (World.init []) pages4_lt
  simp only [newAbortOps, newAbort, wp_abort] at h

/-- `newPage4096` asked for page size 8 returns a cache of page size 4096, where
`newCache_spec` demands the page size it was given: no instance. -/
theorem newPage4096_no_spec {ops : Ops} (sp : Spec ops) (hops : ops = newPage4096Ops) : False := by
  subst hops
  have h1 : wp (cache.CacheRef.new ps4096 pages4) _ (World.init []) :=
    sp.newCache_spec ps8 pages4 (World.init []) pages4_lt
  have h2 : wp (cache.CacheRef.new ps4096 pages4)
      { ok := fun cr _ => cache.CacheRef.page_size' cr = pure ps4096 } (World.init []) :=
    wp_cacheRef_new ps4096 pages4 pages4_lt (World.init []) fun _ _ _ _ hp => hp
  obtain ⟨cr, w', hp2, hrest⟩ := wp_ok_both h2 h1
  have hp1 : cache.CacheRef.page_size' cr = pure ps8 := hrest.2.1
  have h48 := pure_inj (hp2.symm.trans hp1)
  exact absurd (congrArg (fun x : core.num.nonzero.NonZero U16 => x.val) h48) (by decide)

/-- `newPend` leaves a write in flight in an idle world, where `newCache_spec` demands the
requests in flight as they were: no instance. -/
theorem newPend_no_spec {ops : Ops} (sp : Spec ops) (hops : ops = newPendOps) : False := by
  subst hops
  have hi : (World.init []).pending = [] := rfl
  have h1 : wp (cache.CacheRef.new ps8 pages4 >>= fun cr =>
      (M.issue (.write 0 0 #[9] false) >>= fun _ => pure cr)) _ (World.init []) :=
    sp.newCache_spec ps8 pages4 (World.init []) pages4_lt
  rw [wp_bind] at h1
  have h2 : wp (cache.CacheRef.new ps8 pages4) { ok := fun _ w1 => Frame (World.init []) w1 }
      (World.init []) :=
    wp_cacheRef_new ps8 pages4 pages4_lt (World.init []) fun _ _ hf _ _ => hf
  obtain ⟨cr, w1, hf1, h3⟩ := wp_ok_both h2 h1
  have hi1 : w1.pending = [] := hf1.2.1.trans hi
  obtain ⟨w2, hx, -, hp2⟩ := issue_idle hi1 (.write 0 0 #[9] false) rfl
  rw [Post.bind_ok, wp_bind, wp_issue_of_exec hx, Post.bind_ok, wp_pure] at h3
  have hpend := h3.2.2.2.1
  rw [hp2, hi] at hpend
  cases hpend

end Commonware.Proofs.Interface.Paged.Real
