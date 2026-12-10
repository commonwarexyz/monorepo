import Commonware.Proofs.PagedWriterClientRecover
import Commonware.Proofs.MetadataRealInitOpenable

/-!
# A new run on a crash state: `Storage::open` of the blob

After a crash the process starts again on one of the crash states `d` (`Runtime.reboot`). The
blob is reached again by its name, through `Storage::open`. This file says what that open
returns: a plain handle whose durable bytes are the bytes `d` shows under the name.

```text
 crash state d          bytesAt d nm satisfies P
   reboot d tape        every crash state shows the bytes of d under every name
   Storage::open nm     Ok (b, size): b holds a file named nm, nothing logged,
                        durable bytes satisfy P, size is their length (wrapped to u64)
                        every outcome: every crash state shows bytes under nm that satisfy P
```

With `P = PrefixHeld ps . S` (what `Live` leaves at every crash point, read by name with
`recoverable_bytesAt`) the handle meets the premises of `live_open` on the bytes, so recovery
returns bytes that start with `S` (`recovers_synced`).
-/

namespace Commonware.Proofs.PagedClient

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Paged (Plain)
open Commonware.Proofs.PagedSync (FileIn Held)
open Commonware.Proofs.PagedJournal (PrefixHeld)
open Commonware.Proofs.Metadata (Old)
open Commonware.Proofs.Metadata.Real (bytesAt Ready old_bytes_open old_bytes_cut_open
  crash_reboot_bytes)

/-- The bytes a disk shows under a name are the visible bytes of the file linked under it. -/
theorem bytesAt_of_file {d : Disk} (hnd : d.namesDistinct) {id : Nat} {g : File}
    {nm : BlobName} (hg : d.files[id]? = some g) (hn : g.name = some nm) :
    bytesAt d nm = g.visible := by
  simp [bytesAt, Disk.find_of_named hnd hg hn]

/-- A crash state that satisfies `Recoverable` shows bytes under the name that hold `S`. -/
theorem recoverable_bytesAt {w0 : World} {d : Disk} (hwf : w0.disk.WellFormed)
    (hc : crashStates w0 d) {id : Nat} {nm : BlobName} {ps : Nat} {S : Bytes}
    (h : Recoverable id nm ps S d) : PrefixHeld ps (bytesAt d nm) S := by
  obtain ⟨g, hg, hn, hP⟩ := h
  have hwd := hwf.crashStates hc
  have hlog : g.log = [] := by
    obtain ⟨order, choices, cuts, pick, bare, parts, -, rfl⟩ := hc
    rw [Disk.crash_getElem?, Option.map_eq_some_iff] at hg
    obtain ⟨a, -, rfl⟩ := hg
    exact (Metadata.Real.crash_isSettled _ _).2.1
  rw [bytesAt_of_file hwd.names hg hn]
  simp only [File.visible, hlog, applyLog]
  exact hP

/-- Every crash state of a new run on a crash state shows its bytes under every name. -/
theorem reboot_bytes {w0 : World} {d : Disk} (hc : crashStates w0 d) (tape : Nat → Nat)
    {d2 : Disk} (hd2 : crashStates (reboot d tape) d2) : bytesAt d2 = bytesAt d := by
  have h2 : d.reboot.crashed d2 := (crashStates_idle rfl d2).mp hd2
  obtain ⟨order, choices, cuts, pick, bare, parts, -, rfl⟩ := hc
  obtain ⟨c', p', b', ps', rfl⟩ := h2
  exact crash_reboot_bytes _ _ _ _ _ _ _ _ _

/-- A plain handle with nothing logged in an idle world: some crash state shows its durable
bytes under its name. -/
theorem shows_durable {w : World} (hi : w.pending = []) (hwf : w.disk.WellFormed) {id : Nat}
    {f : File} {nm : BlobName} (hp : Plain w.disk id f nm) (hlog : f.log = []) :
    ∃ d', crashStates w d' ∧ bytesAt d' nm = f.durable := by
  refine ⟨w.disk.crash (fun _ _ => Cut.all) (fun _ => id) (fun _ => false) [],
    (crashStates_idle hi _).mpr ⟨_, _, _, _, rfl⟩, ?_⟩
  obtain ⟨g, hcf, hgn, hgd, hgl⟩ : ∃ g : File,
      (w.disk.crash (fun _ _ => Cut.all) (fun _ => id) (fun _ => false) []).files[id]? =
        some g ∧ g.name = some nm ∧ g.durable = crashLog (fun _ => Cut.all) f.durable f.log ∧
        g.log = [] := by
    refine ⟨Metadata.Real.crashFile nm (fun _ => Cut.all) f, ?_, rfl, rfl, rfl⟩
    rw [Disk.crash_getElem?, hp.file]
    exact congrArg some (File.crash_resolve_settled _ _ _ f nm hp.name hp.settled hp.committed)
  rw [bytesAt_of_file (hwf.crash _ _ _ _).names hcf hgn]
  simp [File.visible, applyLog, hgl, hgd, hlog]

/--
`Storage::open` of the name `nm` in an idle world whose crash states show bytes under `nm`
that satisfy `P`.

Premises: `Ready w` (idle, fresh, well formed), `hP`.
Outcomes.
- Ok `(b, size)`: `b` is a plain handle of a file named `nm` in an idle, fresh, well formed
  world, nothing is logged, its durable bytes satisfy `P` and `size` is their length as a
  `u64`. Every crash state shows bytes under `nm` that satisfy `P`.
- Err: every crash state shows bytes under `nm` that satisfy `P`.
- Panic: never. Crash: as Err. Divergence: never.
-/
theorem wp_open_named {w : World} (h : Ready w) (st : Storage) (nm : BlobName)
    (P : Bytes → Prop) (hP : ∀ d, crashStates w d → P (bytesAt d nm)) :
    wp (openFut st nm.partition nm.name)
      { ok := fun r w' => (∀ d', crashStates w' d' → P (bytesAt d' nm)) ∧
          ∀ b size, r = .Ok (b, size) → ∃ f, Held b.id f nm w' ∧ w'.pending = [] ∧
            f.log = [] ∧ size = f.durable.size.toUInt64 ∧ P f.durable
        crash := fun w' => ∀ d', crashStates w' d' → P (bytesAt d' nm) } w := by
  have hold : ∀ w', Old bytesAt w w' → ∀ d', crashStates w' d' → P (bytesAt d' nm) := by
    intro w' ho d' hd'
    obtain ⟨d1, hd1, he⟩ := ho d' hd'
    rw [he]
    exact hP d1 hd1
  rw [wp_openFut h.idle h.fresh]
  split
  · exact hold _ (old_bytes_cut_open h _ _ _ _)
  · intro r hr
    have hO := hold _ (old_bytes_open h nm.partition nm.name 0 0)
    refine ⟨hO, fun b size hbs => ?_⟩
    cases r with
    | Err e => simp [openResult, resOf] at hbs
    | Ok x =>
      obtain ⟨b', size', v⟩ := x
      simp only [openResult, resOf, core.result.Result.Ok.injEq, Prod.mk.injEq] at hbs
      obtain ⟨rfl, rfl⟩ := hbs
      have hc : w.disk.complete (.open nm.partition nm.name 0 0)
          (w.disk.mark (.open nm.partition nm.name 0 0)) (World.fateOf (w.tape w.pos)) []
          (fun j => w.tape (w.pos + 1 + j)) =
          (.opened (.Ok (b', size', v)), (w.completion (.open nm.partition nm.name 0 0)).2.1,
            (w.completion (.open nm.partition nm.name 0 0)).2.2) := by
        rw [← hr]; rfl
      obtain ⟨-, -, g, hg, hn, hlog, hsz, -, -, -, hlink, htent, hlease⟩ := complete_open_ok hc
      have hR' := h.after (.open nm.partition nm.name 0 0)
      have hplain : Plain (w.after (.open nm.partition nm.name 0 0)).disk b'.id g nm :=
        ⟨by rw [World.after_disk]; simp [Disk.handle?, hg, hlease], hn, hlink, htent, hlease⟩
      obtain ⟨d', hd', hb'⟩ := shows_durable hR'.idle hR'.wf hplain hlog
      refine ⟨g, ⟨hR'.fresh, hR'.wf, hplain⟩, hR'.idle, hlog, by rw [hsz], ?_⟩
      rw [← hb']
      exact hO d' hd'

/--
`Runtime.reboot` on a crash state `d`, then `Storage::open` of the name `nm`: `wp_open_named`
for the bytes `d` shows under `nm`.

Premises: `d` is a crash state of a world with a well formed disk, and `P` holds of the bytes
`d` shows under `nm`. Outcomes: as `wp_open_named`.
-/
theorem reboot_open {w0 : World} {d : Disk} (hwf : w0.disk.WellFormed) (hc : crashStates w0 d)
    (tape : Nat → Nat) (st : Storage) (nm : BlobName) (P : Bytes → Prop)
    (hP : P (bytesAt d nm)) :
    wp (openFut st nm.partition nm.name)
      { ok := fun r w' => (∀ d', crashStates w' d' → P (bytesAt d' nm)) ∧
          ∀ b size, r = .Ok (b, size) → ∃ f, Held b.id f nm w' ∧ w'.pending = [] ∧
            f.log = [] ∧ size = f.durable.size.toUInt64 ∧ P f.durable
        crash := fun w' => ∀ d', crashStates w' d' → P (bytesAt d' nm) } (reboot d tape) :=
  wp_open_named ⟨rfl, World.fresh_reboot d tape, (hwf.crashStates hc).reboot⟩ st nm P
    fun d2 hd2 => by rw [reboot_bytes hc tape hd2]; exact hP

end Commonware.Proofs.PagedClient
