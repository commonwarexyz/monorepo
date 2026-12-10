import Commonware.Proofs.Interface.PagedWitness

/-!
# The lease premise: met at a real handle, needed by the read laws, refused at the boundary

`Steady` asks that the blob is held by a live open (lease `held`) and that no request in flight
writes, resizes or closes it. It is the premise of `PagedRead.wp_ensure`,
`PagedSealed.ensure_crashSafe` and the `start_read_many` laws, which other tasks run next to.

```text
 exSnap_steady            it holds at the blob of the sealed handle that the generated recovery
                          calls and Writer::try_snapshot of the example return (kernel run)
 released_open_cuts       its lease part is needed: an open of the blob's name, which spares
                          the blob, cuts the log of a released blob and changes what it shows.
                          A held blob refuses that open with BlobAlreadyOpen
 plain_refuses_released   the writer invariant refuses a released lease that meets every fact
                          it recorded before
 fresh_refuses_released   so does the premise Fresh of the interface: a released handle that
                          meets every other fact of it is no fresh handle
```

A Rust `Blob` is one open and is not `Clone`, so a live handle always has a held lease. The
released lease with a live handle of the last two theorems is a world of the model only.
-/

namespace Commonware.Proofs.PagedSealed

open Commonware Commonware.Runtime
open Commonware.Proofs.Interface.Paged.Real

/--
The blob of a sealed handle that a real run returns is `Steady` at the bytes it shows.

Premises: none. The run is the example's: the generated recovery calls, then
`Writer::try_snapshot`, on one empty blob with a page cache of page size 8. Outcome of the run,
computed by the kernel: Ok with a sealed handle `x`, so no Err, panic, crash or divergence.
-/
theorem exSnap_steady :
    ∃ s x w', (exSnap realOps (exCache ⟨0⟩) exOpts).result exW1 = .ok (some (s, x)) w' ∧
      ∃ f, w'.disk.files[x.blobId]? = some f ∧ Steady x.blobId f.visible w' := by
  obtain ⟨a, w', hres, ha⟩ := result_of_chk exSnap_chk
  have hq := wp_ok_of_result (exSnap_wp realSpec exOpts exW1_fresh exW1_cache ex_pageSize) hres
  obtain ⟨⟨s, x⟩, rfl⟩ := Option.isSome_iff_exists.mp ha
  exact ⟨s, x, w', hres, (hq s x rfl).2.1.holds.steady⟩

/-- The file of the lease examples: blob `p/[0]` with no durable byte, one logged write of the
byte 7 without SYNC, and lease `l`. -/
def leaseFile (l : Lease) : File :=
  { name := some ⟨"p", #[0]⟩, version := some 0, durable := #[], log := [.write 0 #[7] false],
    base := 0, link := .settled, tentative := false, lease := l }

/-- A disk whose handle 0 is that file, with its partition. -/
def leaseDisk (l : Lease) : Disk := ⟨[leaseFile l], ["p"]⟩

private theorem leaseDisk_find (l : Lease) :
    (leaseDisk l).find ⟨"p", #[0]⟩ = some (0, leaseFile l) := by
  cases l <;> decide +kernel

private theorem p_valid : validPartition "p" = true := by simp [validPartition]

private theorem p0_fits : namesFit "p" (some #[0]) = true := by
  first | decide | rfl | simp [namesFit]

/--
`Steady` needs the lease: on a released blob, a request that spares it changes what it shows.

Premises: none. Handle 0 of `leaseDisk .released` is the blob `p/[0]` with nothing durable and
one logged write of the byte 7: it shows `[7]`. The request is an open of `p/[0]`. It is no
write, resize or close of handle 0 (`Request.Spares`), so `Steady` lets another task issue
it.

Outcomes of its completion with no failure injected, no request in flight and every oracle
answer 0. Released: Ok, and handle 0 then shows no byte (the open cut the unsynced write as a
crash cuts it). Held: Err `BlobAlreadyOpen` and the disk as it was, so the blob still shows
`[7]` (`Disk.complete_held`). No panic, crash or divergence: one completion of the storage
model.
-/
theorem released_open_cuts :
    (Request.open "p" #[0] 0 0).Spares 0 ∧ (leaseFile .released).visible = #[7] ∧
      (∃ x g, ((leaseDisk .released).complete (.open "p" #[0] 0 0) 0 none [] fun _ => 0).1 =
          .opened (.Ok x) ∧
        ((leaseDisk .released).complete (.open "p" #[0] 0 0) 0 none [] fun _ => 0).2.1.files[0]? =
          some g ∧ g.visible = #[]) ∧
      (leaseDisk .held).complete (.open "p" #[0] 0 0) 0 none [] (fun _ => 0) =
        (.opened (.Err .blobAlreadyOpen), leaseDisk .held, 0) := by
  have hc := reopen_ok (leaseDisk .released) "p" #[0] 0 0 0 [] (fun _ => 0) 0
    (leaseFile .released) 0 (leaseDisk_find .released) rfl (Nat.le_refl _) (Nat.le_refl _)
    (by decide) p_valid p0_fits rfl
  obtain ⟨g, hg, hlog, hdur⟩ := reopen_can_tear (leaseDisk .released) "p" #[0] 0 0 0 []
    (fun _ => 0) 0 (leaseFile .released) 0 (leaseDisk_find .released) rfl (Nat.le_refl _)
    (Nat.le_refl _) (by decide) p_valid p0_fits rfl 0 #[7] rfl
  refine ⟨⟨fun h => (nomatch h), fun h => (nomatch h)⟩, by decide +kernel,
    ⟨(⟨0⟩, ((leaseFile .released).reopen (choiceCuts (fun _ => 0) 0)).durable.size, 0), g,
      by rw [hc], hg, ?_⟩,
    second_open_blobAlreadyOpen _ _ _ 0 0 0 [] _ 0 (leaseFile .held) 0 (leaseDisk_find .held) rfl
      (Nat.le_refl _) (Nat.le_refl _) rfl p_valid p0_fits⟩
  rw [File.visible, hlog, hdur]
  decide +kernel

/--
The invariant of a writer refuses a released lease: handle 0 above meets every fact the
invariant records besides the lease (a blob of this run, linked under its name, settled,
committed), and it is not a plain handle, whose open must be alive.
-/
theorem plain_refuses_released :
    ((leaseDisk .released).handle? 0 = some (leaseFile .released) ∧
      (leaseFile .released).name = some ⟨"p", #[0]⟩ ∧ (leaseFile .released).link = .settled ∧
      (leaseFile .released).tentative = false) ∧
      ¬ Paged.Plain (leaseDisk .released) 0 (leaseFile .released) ⟨"p", #[0]⟩ :=
  ⟨⟨by decide +kernel, rfl, rfl, rfl⟩, fun h => absurd h.held (by decide +kernel)⟩

/-- An idle world whose disk holds, at handle 0, the blob `p/[0]` with nothing durable, nothing
logged and lease `l`. -/
def leaseWorld (l : Lease) : World :=
  { World.init with disk := ⟨[{ leaseFile l with log := [] }], ["p"]⟩ }

/--
The premise `Fresh` of the interface refuses a handle whose open was released.

Premises: none. Handle 0 of `leaseWorld .released` meets every other fact of `Fresh` on the
blob `p/[0]` with no byte and length 0: an idle and fresh world, a well formed disk, a handle of
this run linked under the name, settled, committed, nothing logged, nothing durable.

Outcome: it is no fresh handle, as its lease is released. A Rust caller holds no such handle:
"A blob represents one open" (`Blob`, runtime/src/lib.rs), and the open ends when the blob is
dropped.
-/
theorem fresh_refuses_released :
    ((leaseWorld .released).pending = [] ∧ (leaseWorld .released).Fresh ∧
      (leaseWorld .released).disk.WellFormed ∧
      ∃ f : File, (leaseWorld .released).disk.handle? 0 = some f ∧ f.name = some ⟨"p", #[0]⟩ ∧
        f.link = .settled ∧ f.tentative = false ∧ f.log = [] ∧ f.durable = #[]) ∧
      ¬ Interface.Paged.Fresh ⟨"p", #[0]⟩ #[] ⟨0⟩ 0 (leaseWorld .released) := by
  have hh : (leaseWorld .released).disk.handle? 0 =
      some { leaseFile .released with log := [] } := by decide +kernel
  refine ⟨⟨rfl, ⟨fun x hx => (nomatch hx), fun p hp => (nomatch hp)⟩, ⟨?_, ?_, ?_⟩,
    ⟨_, hh, rfl, rfl, rfl, rfl, rfl⟩⟩, ?_⟩
  · intro i j f g n hf hg _ _
    rw [(PagedOpen.one_file hf).1, (PagedOpen.one_file hg).1]
  · intro id f k hf hl
    rw [(PagedOpen.one_file hf).2] at hl
    cases hl
  · intro i f hf hv
    rw [(PagedOpen.one_file hf).2] at hv
    cases hv
  · rintro ⟨-, -, -, ⟨f, hf, hl, -⟩, -⟩
    rw [hh] at hf
    cases hf
    cases hl

end Commonware.Proofs.PagedSealed
