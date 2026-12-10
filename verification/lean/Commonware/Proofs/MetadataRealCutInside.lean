import Commonware.Proofs.MetadataRealShrink
import Commonware.Proofs.Interface.MetadataReal

/-!
# A reset stopped inside the new copy loads some of the committed entries

The least member of the scope disjunct `TornCut` of the Metadata clauses
(`Interface/MetadataSpec.lean`), not a finding: the state is reached only through a checksum
coincidence, out of scope by the owner's rule.

A commit whose new copy is shorter than the copy on its target blob writes the new copy, then
shrinks the blob (storage.rs, `write_next_version`). A crash between the two leaves the new copy
followed by the tail of the old one (`shrinkTorn_torn`). That image fails the checksum, so
the next `init` resets the blob: `resize(0)`, then `sync` (storage.rs, `normalize`). A crash can
stop the resize at any length. Stopped inside the new copy, at the end of an entry whose next
four bytes are the CRC-32C of the bytes before them, the blob holds a copy that verifies,
carries the version of the commit and holds only the entries before the stop. Every later open
loads exactly those.

The run of this file, every byte computed by the kernel:

```text
 step                                 copy 0 (the target)          a reopen loads
 before the commit                    cutOld: v1, keys 1 2 3       cutCur, copy 1: v2 {1:1, 2:2}
 commit of v3 {1:5, K:7}, crash       cutTorn: cutNew, then the    {1:1, 2:2}: cutTorn fails
 after the write, before the resize   tail of cutOld (63 bytes)    the checksum
 init resets copy 0, the resize       cutNew[0..29]: v3, the       {1:5}: neither the synced
 stops at 29 bytes                    entry of key 1, the first    entries nor the commit's
                                      4 bytes of K
 init in the next run                                              a handle of {1:5}
```

K = 0x4ADE24D3_00000000: its first four bytes are the CRC-32C of the 25 bytes before them, the
version 3 and the entry of key 1. A crash at the same point of a commit whose next key has
other first four bytes leaves a prefix that fails the checksum.

What is proved about generated code: the reset (`Inner.normalize.closure_0`) from a world that
holds the two copies, through `normalize_cut_copies`, and the next open through the instance
of the interface (`realSpec.reopen`). The disk before the reset is a crash content of the log
of the shrinking commit (`commitLog`), the bytes the commit's write and resize leave.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Inner)
open Commonware.Std.Collections (lookup)
open Commonware.Proofs.Interface (call)
open Commonware.Proofs.Interface.Metadata (Reopens InitCrash)
open Commonware.Proofs.Interface.Metadata.Real (realSpec)

/-! ## The bytes -/

/-- A key whose first four bytes are the CRC-32C of the version 3 and the entry (1, 5). -/
def cutKey : U64 := 0x4ADE24D300000000

/-- The copy on the target blob before the commit: version 1, keys 1, 2 and 3. -/
def cutOld : Bytes := encCopy 1 [(1, ⟨1⟩), (2, ⟨2⟩), (3, ⟨3⟩)]

/-- The copy at the cursor: version 2, keys 1 and 2. -/
def cutCur : Bytes := encCopy 2 [(1, ⟨1⟩), (2, ⟨2⟩)]

/-- The copy the commit writes: version 3, key 1 with 5 and `cutKey` with 7. -/
def cutNew : Bytes := encCopy 3 [(1, ⟨5⟩), (cutKey, ⟨7⟩)]

/-- The target blob after a crash between the write and the resize of the commit. -/
def cutTorn : Bytes := shrinkTorn cutOld cutNew

/-- The entries of the last commit that completed: those of the copy at the cursor. -/
def cutSynced : Entries U64 V64 := fun k => lookup k ([(1, ⟨1⟩), (2, ⟨2⟩)] : List KV)

/-- The entries of the commit that crashed. -/
def cutStaged : Entries U64 V64 := fun k => lookup k ([(1, ⟨5⟩), (cutKey, ⟨7⟩)] : List KV)

/-- The entries an open loads after the reset stopped at 29 bytes. -/
def cutLoaded : Entries U64 V64 := fun k => lookup k ([(1, ⟨5⟩)] : List KV)

/-- The configuration of the store of the run. -/
def cutCfg : Config Unit := ⟨part0, ()⟩

/-- The commit shrinks the target blob, and the image it leaves is a crash content of its log. -/
theorem cutTorn_crash : cutNew.size < cutOld.size ∧
    crashContents cutOld (commitLog cutOld cutNew) cutTorn :=
  have h : cutNew.size < cutOld.size := by decide +kernel
  ⟨h, shrinkTorn_torn h⟩

/-- The 29 bytes lie inside the new copy and are its first ones. The torn image fails the
checksum, the prefix verifies and carries version 3 and the entry of key 1. -/
theorem cutPrefix_facts : cutTorn.extract 0 29 = cutNew.extract 0 29 ∧ 29 < cutNew.size ∧
    image cutTorn = .invalid ∧ image (cutTorn.extract 0 29) = .valid 3 [(1, ⟨5⟩)] ∧
    image cutCur = .valid 2 [(1, ⟨1⟩), (2, ⟨2⟩)] := by
  decide +kernel

/-- The entries loaded after the stop are neither the synced entries nor the committed ones:
key 2 of the last commit is gone, and so is `cutKey` of the commit that crashed. -/
theorem cutLoaded_neither : cutLoaded ≠ cutSynced ∧ cutLoaded ≠ cutStaged := by
  refine ⟨fun h => ?_, fun h => ?_⟩
  · have := congrFun h 2
    revert this
    decide +kernel
  · have := congrFun h cutKey
    revert this
    decide +kernel

/-! ## The world of the reset -/

/-- Copy `i` of the store, open in this run with nothing logged, holding `bytes`. -/
def cutFile (i : Nat) (bytes : Bytes) : File :=
  { name := some ⟨part0, nameOf i⟩, version := some 0, durable := bytes, log := [], base := 0,
    link := .settled, tentative := false, lease := .held }

/-- The world in which `init` resets copy 0: both copies open and held, nothing in flight,
and the oracle cuts the next request. -/
def cutWorld : World :=
  { World.init [1] with disk := ⟨[cutFile 0 cutTorn, cutFile 1 cutCur], [part0]⟩ }

/-- The files of `cutWorld`: copy 0, then copy 1. -/
theorem cutWorld_file {i : Nat} {f : File} (h : cutWorld.disk.files[i]? = some f) :
    i < 2 ∧ f = cutFile i (if i = 0 then cutTorn else cutCur) := by
  rcases i with _ | _ | i
  · simp only [cutWorld, List.getElem?_cons_zero, Option.some.injEq] at h
    exact ⟨by decide, h.symm⟩
  · simp only [cutWorld, List.getElem?_cons_succ, List.getElem?_cons_zero,
      Option.some.injEq] at h
    exact ⟨by decide, h.symm⟩
  · simp [cutWorld] at h

theorem cutWorld_wf : cutWorld.disk.WellFormed where
  names := by
    intro i j f g n hf hg hfn hgn
    obtain ⟨hi, rfl⟩ := cutWorld_file hf
    obtain ⟨hj, rfl⟩ := cutWorld_file hg
    rw [← hgn] at hfn
    revert hfn
    rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl <;>
      rcases (by omega : j = 0 ∨ j = 1) with rfl | rfl <;> decide
  links := by
    intro id f k hf hl
    obtain ⟨-, rfl⟩ := cutWorld_file hf
    simp [cutFile] at hl
  unfinished := by
    intro i f hf hv
    obtain ⟨-, rfl⟩ := cutWorld_file hf
    simp [cutFile] at hv

theorem cutWorld_ready : Ready cutWorld where
  idle := rfl
  fresh := ⟨by simp [cutWorld, World.init], by simp [cutWorld, World.init]⟩
  wf := cutWorld_wf

/-- Copy `i` of `cutWorld` is held by handle `i` with the bytes of its file. -/
theorem cutWorld_held (i : Nat) (hi : i < 2) :
    Held cutWorld.disk part0 i ⟨i⟩ (if i = 0 then cutTorn else cutCur) := by
  refine ⟨cutFile i (if i = 0 then cutTorn else cutCur), ⟨?_, rfl, rfl, rfl, ?_⟩, rfl, rfl,
    rfl⟩
  · match i, hi with
    | 0, _ => rfl
    | 1, _ => rfl
  · intro j g hj hg
    match i, hi with
    | 0, _ =>
      rcases j with _ | _ | j
      · exact absurd rfl hj
      · simp only [cutWorld, List.getElem?_cons_succ, List.getElem?_cons_zero,
          Option.some.injEq] at hg
        subst hg
        exact ⟨by simp [cutFile, nameOf], by simp [cutFile]⟩
      · simp [cutWorld] at hg
    | 1, _ =>
      rcases j with _ | _ | j
      · simp only [cutWorld, List.getElem?_cons_zero, Option.some.injEq] at hg
        subst hg
        exact ⟨by simp [cutFile, nameOf], by simp [cutFile]⟩
      · exact absurd rfl hj
      · simp [cutWorld] at hg

theorem cutWorld_held0 : Held cutWorld.disk part0 0 ⟨0⟩ cutTorn := cutWorld_held 0 (by decide)

theorem cutWorld_held1 : Held cutWorld.disk part0 1 ⟨1⟩ cutCur := cutWorld_held 1 (by decide)

/-- The world at the crash of the reset is tame: its one pending request names a held blob. -/
theorem cutWorld_tame : Tame (cutWorld.cutAt (.resize 0 0)) where
  disk := cutWorld_wf
  handles := by
    intro p hp id hid
    simp only [World.cutAt_pending, cutWorld, World.init, List.nil_append,
      List.mem_singleton] at hp
    subst hp
    simp only [Request.logs?, Option.some.injEq] at hid
    subst hid
    simp [Disk.handle?, World.cutAt, cutWorld, cutFile]

/-! ## The run -/

/-- Before the reset, every crash state reopens to the synced entries: the torn copy fails the
checksum. -/
theorem cutWorld_before (d : Disk) (hd : crashStates cutWorld d) :
    durableOf part0 d = cutSynced := by
  rw [before_shows cutWorld_ready cutWorld_held0 cutWorld_held1
    (by decide) (by decide) (by decide) hd]
  funext k
  show lookup k (pick (copyOf cutTorn) (copyOf cutCur)) =
    lookup k ([(1, ⟨1⟩), (2, ⟨2⟩)] : List KV)
  have h : pick (copyOf cutTorn) (copyOf cutCur) = [(1, ⟨1⟩), (2, ⟨2⟩)] := by decide +kernel
  rw [h]

/--
A crash part way through a shrinking commit, then a crash of the reset that the next `init`
runs, then `init`: the store opens with some of the committed entries and without others,
and without an entry of the last commit that completed.

Premises: none. The run starts in `cutWorld`, where copy 0 holds what the crashed commit left
(`cutTorn_crash`), copy 1 the copy at the cursor, and a reopen loads the synced entries
(`cutWorld_before`).
- Ok, Err: none. The oracle stops the resize.
- panic, divergence: none.
- crash: at the resize, with a crash state `d'` that reopens to `cutLoaded`, {1:5}: neither
  the synced entries nor the committed ones (`cutLoaded_neither`). `Metadata::init` in the
  next run returns, if Ok, a handle that stands for `cutLoaded`, and if it crashes, leaves cuts
  of the crash states of the next run.
-/
theorem cut_inside_new_run
    (ctx : Storage) (tape : Nat → Nat) :
    wp (Inner.normalize.closure_0 (E := Storage) (K := U64) (V := V64) (.Invalid ⟨0⟩))
      { ok := fun _ _ => False,
        crash := fun w' => ∃ d', crashStates w' d' ∧
          Reopens realSpec.Opens realSpec.load cutCfg cutLoaded d' ∧
          wpv (SafeAt (InitCrash realSpec.Cut cutCfg (reboot d' tape)))
            (call ((realOps Storage U64 V64 Unit).init ctx cutCfg))
            { ok := fun r w'' => ∀ s, r = .Ok s →
                realSpec.Rep ⟨cutCfg, cutLoaded, cutLoaded, realSpec.roomOf cutCfg d'⟩ s w'',
              crash := fun w'' => SafeAt (InitCrash realSpec.Cut cutCfg (reboot d' tape)) w'' }
            (reboot d' tape) } cutWorld := by
  have hm : 29 < cutTorn.size := by decide +kernel
  refine wp_mono (normalize_cut_copies (m := 29) cutWorld_ready cutWorld_held0
    cutWorld_held1 (by decide) (by decide) (by decide) rfl hm (by decide))
    (fun _ _ h => h) id ?_ id
  rintro w' ⟨rfl, d', hd', e0, e1⟩
  have hr : Reopens realSpec.Opens realSpec.load cutCfg cutLoaded d' := by
    show Opens part0 d' ∧ durableOf part0 d' = cutLoaded
    refine ⟨⟨?_, fun i hi => ?_⟩, ?_⟩
    · show reopenOf (copyBytes d' part0 0) (copyBytes d' part0 1) ≠ .corrupt
      rw [e0, e1]
      decide +kernel
    · rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
      · rw [e0]; decide +kernel
      · rw [e1]; decide +kernel
    · funext k
      show lookup k (pick (copyOf (copyBytes d' part0 0)) (copyOf (copyBytes d' part0 1))) = _
      have h : pick (copyOf (cutTorn.extract 0 29)) (copyOf cutCur) = [(1, ⟨5⟩)] := by
        decide +kernel
      rw [e0, e1, h]
      rfl
  exact ⟨d', hd', hr, realSpec.reopen ctx cutCfg cutWorld_tame hd' hr tape⟩

end Commonware.Proofs.Metadata.Real
