import Commonware.Proofs.MetadataRealSyncHealthy
import Commonware.Runtime.ErrorExactLaws

/-!
# `Metadata::init` on a healthy run

`init` of a disk that reopens returns Ok on every healthy run (`M.Healthy`,
`Runtime/Healthy.lean`) when every blob under the names of the store has the default version.
The lemmas here are the healthy twins (`wph`) of the steps of `inner_init_v`
(`MetadataRealInitMain.lean`). They take what a step leaves from its safety lemma at
`V := True`, and add that a healthy run of the step returns Ok.

```text
 step of init            on a healthy run         because
 open left, open right   Ok, a held blob          the wait reads answer 0, the version of
                                                  the blob is 0 or none, no handle is live
 load of a copy          Ok: Valid or Invalid     the read of the whole copy is valid, and
                                                  no copy is corrupt (Opens)
 both copies Invalid     never                    Opens
 reset of an Invalid     Ok                       resize(0), then sync, of a held blob
 copy
 finish                  Ok, or a panic at        no request
                         version u64::MAX
```

`Storage::open` opens only a blob of the default version, so `init` of a disk that holds a
blob of another version under the name of a copy returns `BlobVersionMismatch` on every
healthy run (`init_mismatch_h`). `init_ok_clause` is the clause `init_ok` of `Spec`
(`Interface/MetadataSpec.lean`) at the generated store, with the premise `DefaultVersions`.
-/

namespace Commonware.Proofs.Metadata.Real.Healthy

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Healthy (wph_resizeFut wph_syncFut)
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Inner Wrapper Info Loaded Metadata)

variable {α β : Type} {w : World}

/-! ## Marks in a healthy run -/

theorem healthy_onDrop_iff (c : M Unit) (m : M α) (w : World) :
    (M.onDrop c m).Healthy w ↔ m.Healthy w := by
  rw [← healthy_erase (M.onDrop c m), ← healthy_erase m, M.erase_onDrop]

theorem healthy_withDrop_bind_iff (c : M Unit) (m : M α) (k : α → M β) (w : World) :
    (M.withDrop c m >>= k).Healthy w ↔ (m >>= k).Healthy w := by
  rw [← healthy_erase (M.withDrop c m >>= k), ← healthy_erase (m >>= k)]
  simp only [M.erase_bind, M.erase_withDrop]

/-- The cleanup an await owes is a mark: it changes no healthy run. -/
theorem wph_withDrop_iff (c : M Unit) (m : M α) (Q : Post α) (w : World) :
    wph (M.withDrop c m) Q w ↔ wph m Q w :=
  wph_erase (by rw [M.erase_withDrop]) Q w

/-! ## The opens -/

/-- Every blob of disk `d` under the name `key` has the default version 0 or none, and no live
handle. An open of `key` in a valid partition then replies Ok without an injected failure. -/
def OpenableName (d : Disk) (key : BlobName) : Prop :=
  ∀ f ∈ d.files, f.name = some key → (f.version = none ∨ f.version = some 0) ∧ f.lease ≠ .held

theorem claimFile_version (key : BlobName) (f : File) :
    (claimFile key f).version = f.version := by
  unfold claimFile; split <;> rfl

theorem claimFile_lease (key : BlobName) (f : File) : (claimFile key f).lease = f.lease := by
  unfold claimFile; split <;> rfl

/-- Without an injected failure an open of a name that opens, in a valid partition, replies
Ok. -/
theorem complete_open_ok_of {d : Disk} {p : String} {n : Bytes} (hv : validPartition p = true)
    (hnf : namesFit p (some n) = true) (hn : OpenableName d ⟨p, n⟩) (mark : Nat)
    (choice : Nat → Nat) :
    ∃ x d' u, d.complete (.open p n 0 0) mark none [] choice = (.opened (.Ok x), d', u) := by
  cases hfind : d.find ⟨p, n⟩ with
  | none =>
    exact ⟨_, _, _, by
      simp [Disk.complete, Disk.completeOpen, hv, hnf, hfind]; exact ⟨rfl, rfl, rfl⟩⟩
  | some x =>
    obtain ⟨id, f⟩ := x
    obtain ⟨hf, hnm, -⟩ := Disk.find_some hfind
    obtain ⟨hver, hl⟩ := hn f (List.mem_of_getElem? hf) hnm
    rcases hver with hver | hver
    · exact ⟨_, _, _, by
        simp [Disk.complete, Disk.completeOpen, hv, hnf, hfind, hver]; exact ⟨rfl, rfl, rfl⟩⟩
    · exact ⟨_, _, _, by
        simp [Disk.complete, Disk.completeOpen, hv, hnf, hfind, hver, hl]; exact ⟨rfl, rfl, rfl⟩⟩

/-- An Ok open of `⟨p, n⟩` keeps every other name openable: the opened blob holds the name it
was opened by, and every other blob is claimed, which keeps its name, version and lease. -/
theorem openable_after {d d' : Disk} {p : String} {n : Bytes} {mark used : Nat}
    {choice : Nat → Nat} {b : Blob} {size v : Nat}
    (h : d.complete (.open p n 0 0) mark none [] choice = (.opened (.Ok (b, size, v)), d', used))
    {key : BlobName} (hk : key ≠ ⟨p, n⟩) (hn : OpenableName d key) : OpenableName d' key := by
  intro f hf hfn
  obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hf
  obtain ⟨-, hsh⟩ := open_ok_shape h
  obtain ⟨-, -, g, hg, hgn, -⟩ := complete_open_ok h
  by_cases hjb : j = b.id
  · subst hjb
    rw [hg] at hj
    obtain rfl : g = f := Option.some.inj hj
    rw [hgn] at hfn
    exact absurd (Option.some.inj hfn).symm hk
  · rw [hsh j hjb] at hj
    cases hd : d.files[j]? with
    | none => rw [hd] at hj; cases hj
    | some f0 =>
      rw [hd] at hj
      obtain rfl : claimFile ⟨p, n⟩ f0 = f := Option.some.inj hj
      rw [claimFile_name] at hfn
      obtain ⟨h1, h2⟩ := hn f0 (List.mem_of_getElem? hd) hfn
      exact ⟨by rw [claimFile_version]; exact h1, by rw [claimFile_lease]; exact h2⟩

/-- The open of copy `i` on a healthy run from a world at rest: Ok with a held blob, the blob
of the name or a new one. Premises: a valid partition name, and every blob under the name has
the default version or none and no live handle. Every other name stays openable. -/
theorem wph_open_copy (h : Ready w) (s : Storage) (part : String) (i : Nat)
    (hv : validPartition part = true) (hp : part.utf8ByteSize ≤ 255)
    (hn : OpenableName w.disk ⟨part, nameOf i⟩)
    (Q : Post (RRes (Blob × U64)))
    (hok : ∀ (b : Blob) (bytes : Bytes) (w' : World), Ready w' → Old bytesAt w w' →
      NamesKept w.disk w'.disk → w'.cells = w.cells → Held w'.disk part i b bytes →
      (∀ j b0 bytes0, nameOf j ≠ nameOf i → Held w.disk part j b0 bytes0 →
        Held w'.disk part j b0 bytes0) →
      (∀ key, key ≠ ⟨part, nameOf i⟩ → OpenableName w.disk key → OpenableName w'.disk key) →
      Q.ok (.Ok (b, bytes.size.toUInt64)) w') :
    wph (openFut s part (nameOf i)) Q w := by
  intro hH
  have h0 := tape_zero_open h.idle s part (nameOf i) hH
  rw [wp_openFut h.idle h.fresh]
  simp only [h0, Nat.zero_ne_one, ↓reduceIte]
  intro r hr
  have hc : w.disk.complete (.open part (nameOf i) 0 0)
      (w.disk.mark (.open part (nameOf i) 0 0)) (World.fateOf (w.tape w.pos)) []
      (fun j => w.tape (w.pos + 1 + j)) =
      (.opened r, (w.completion (.open part (nameOf i) 0 0)).2.1,
        (w.completion (.open part (nameOf i) 0 0)).2.2) := by
    rw [← hr]; rfl
  rw [h0, show World.fateOf 0 = none from rfl] at hc
  obtain ⟨x, d', u, hx⟩ :=
    complete_open_ok_of hv (namesFit_nameOf hp i) hn (w.disk.mark (.open part (nameOf i) 0 0))
    (fun j => w.tape (w.pos + 1 + j))
  have hrx : r = .Ok x := by
    rw [hx] at hc
    simp only [Prod.mk.injEq, Reply.opened.injEq] at hc
    exact hc.1.symm
  subst hrx
  obtain ⟨b, size, v⟩ := x
  have hO := old_bytes_open h part (nameOf i) 0 0
  have hK := namesKept_after w (req := .open part (nameOf i) 0 0) fun _ _ h => nomatch h
  obtain ⟨g, hN, hl, hlog, hsz⟩ := named_of_open h.wf hc
  have hq := hok b g.durable _ (h.after _) hO hK rfl ⟨g, hN, hl, hlog, rfl⟩ (by
    intro j b0 bytes0 hne ⟨f, hNf, hfl, hflog, hfd⟩
    exact ⟨f, hNf.open_other hc (by
      intro hk; exact hne (BlobName.mk.inj hk).2.symm), hfl, hflog, hfd⟩)
    (fun key hk hk' => openable_after hc hk hk')
  rw [hsz] at hq
  exact hq

/-! ## The loads -/

/-- On a healthy run a read issued in an idle world is awaited with the oracle answer 0. -/
theorem tape_zero_read (hi : w.pending = []) (b : Blob) (off len : Nat)
    (hH : (b.read_at off len).Healthy w) : w.tape w.pos = 0 := by
  unfold Blob.read_at at hH
  have h2 := M.Healthy.right hH
    (M.result_op_ok.mpr (World.exec_issue_idle hi (.read b.id off len) rfl))
  unfold awaitBytes awaitReply at h2
  exact (World.execOk_wait_single (w := { w with
      pending := [⟨w.next, .read b.id off len, w.disk.mark (.read b.id off len)⟩]
      next := w.next + 1
      trace := w.trace ++ [.issued w.next (.read b.id off len)] }) rfl).mp
    (M.Healthy.op_bind h2.left)

/-- `load` of a held copy on a healthy run returns Ok: the read of the whole copy completes
without an injected failure and is valid, and the copy is not corrupt. Premises: nothing in
flight, the copy is held, shorter than 2^63 bytes, and `image` does not call it corrupt. -/
theorem wph_load_ok {part : String} {i : Nat} {b : Blob} {bytes : Bytes} (hr : Ready w)
    (hh : Held w.disk part i b bytes) (len : U64) (hlen : len.toNat = bytes.size)
    (hsz : bytes.size < 2 ^ 63) (himg : image bytes ≠ .corrupt) (idx : Usize) :
    wph (Inner.load.closure_0 (E := Storage) (K := U64) (V := V64) () idx b len) okRes w := by
  intro hH
  by_cases h0 : len = 0
  · subst h0
    have hbe : bytes = #[] := Array.eq_empty_of_size_eq_zero (by rw [← hlen]; rfl)
    subst hbe
    exact wp_mono (wp_load_empty_ok idx b) (fun _ _ h => h) (fun h => h.elim)
      (fun _ h => h.elim) (fun h => h.elim)
  · have htape : w.tape w.pos = 0 := by
      have hH' := hH
      unfold Inner.load.closure_0 at hH'
      simp only [M.onDrops_singleton, M.withDrops_singleton, M.onDrop_pure_bind,
        healthy_onDrop_iff, healthy_withDrop_bind_iff, bind_assoc, pure_bind,
        core.mem.drop_glue_if, h0, beq_iff_eq, ite_false, core.convert.TryInto.try_into,
        core.convert.TryFrom.try_from, core.result.Result.expect, sblob_read_at_world,
        read_dont_cache] at hH'
      have h1 := hH'.left
      unfold readAtFut at h1
      exact tape_zero_read hr.idle b _ _ h1.left
    have hs := (load_spec_v (InitSteps.true part w) hr trivial hh (Buf.bufs_nil w)
      (Nat.le_refl _) len hlen idx).wp
    obtain ⟨f, hf, hvis, -⟩ := hh.handle
    unfold wp at hs ⊢
    cases hm : (Inner.load.closure_0 (E := Storage) (K := U64) (V := V64) () idx b len).result w
      with
    | ok r w' =>
      rw [hm] at hs
      obtain ⟨-, -, -, -, -, -, hres⟩ := hs
      cases r with
      | Ok ld => exact ⟨ld, rfl⟩
      | Err e =>
        rcases hres with ⟨re, -, -, e', hc⟩ | ⟨hc, -⟩
        · exfalso
          rcases completion_read_err hf hc with ⟨c, hfate, -⟩ | ⟨-, hov⟩ | ⟨-, hshort⟩
          · rw [htape] at hfate; cases hfate
          · unfold u64Max bufMax dataOffset at hov; omega
          · rw [hvis] at hshort; omega
        · exact absurd hc himg
    | crash w' =>
      rw [hm] at hs
      exact absurd (htape.symm.trans hs.2) (by decide)
    | panic => trivial
    | ub => rw [hm] at hs; exact hs
    | div => trivial

/-! ## The reset of a copy that fails validation -/

/-- The reset of a held copy on a healthy run returns Ok: `resize(0)` and `sync` of a held blob
complete without an injected failure, and the empty wrapper is buffer code. -/
theorem wph_normalize_ok {part : String} {i : Nat} {b : Blob} {bytes : Bytes} (hr : Ready w)
    (hi : Held w.disk part i b bytes) :
    wph (Inner.normalize.closure_0 (E := Storage) (K := U64) (V := V64) (.Invalid b)) okRes w := by
  obtain ⟨fi, hNi, hli, -, -⟩ := hi
  have hf : w.disk.handle? b.id = some fi := by simp [Disk.handle?, hNi.file, hli]
  unfold Inner.normalize.closure_0
  simp only [M.onDrops_singleton, M.withDrops_singleton, M.onDrop_pure_bind, wph_onDrop_iff,
    wph_withDrop_bind, pure_bind, sblob_resize]
  refine wph_bind (wph_resizeFut hr.idle hr.fresh hf 0
    (by unfold dataOffset fileMax; decide) _ ?_)
  intro w2 hi2 hf2 hd2 _
  have hz : (0 : U64).toNat = 0 := rfl
  rw [hz] at hd2
  have hNi2 := hNi.logMuts [.resize 0]
  rw [← hd2] at hNi2
  have hh2 : w2.disk.handle? b.id = some { fi with log := fi.log ++ [.resize 0] } := by
    simp [Disk.handle?, hNi2.file, hli]
  simp only [Post.bindH, core.ops.try_trait.Try.branch, pure_bind, wph_withDrop_bind,
    sblob_sync]
  refine wph_bind (wph_syncFut hi2 hf2 hh2 (by rw [hNi.name]; exact fun h => nomatch h) _ ?_)
  intro w3 _ _ _ _
  simp only [Post.bindH, pure_bind, alloc.collections.btree.map.BTreeMap_Global.new,
    Wrapper.empty, std.collections.hash.map.HashMap_RandomState_Global.new,
    alloc.collections.btree.set.BTreeSet_Global.new, bind_assoc, M.unwinding_pure]
  exact wph_bind (wph_of_wp (wp_mono (M.wp_unwinding _ _ _ _ (by exact fun h => False.elim h)
    (Buf.default_mut (Buf.bufs_nil w3)))
    (fun _ _ _ => wph_pure ⟨_, rfl⟩) (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)))

/-! ## The end of `init` -/

/-- The end of `init` returns Ok, or panics when the version of the picked copy is
`u64::MAX`. It makes no request. -/
theorem finishCode_okRes (ctx : Storage) (part : String) (m0 m1 : MapS)
    (wr0 wr1 : Wrapper SBlob U64) : wp (finishCode ctx part m0 m1 wr0 wr1) okRes w := by
  unfold finishCode
  rw [u64_gt]
  by_cases hlt : wr0.version < wr1.version
  · by_cases hroom : wr1.version.toNat + (1 : U64).toNat < 2 ^ 64
    · simp only [hlt, decide_true, ite_true, core.num.U64.checked_add, hroom, pure_bind,
        core.option.Option.expect, alloc.collections.btree.map.BTreeMap.len, wp_pure]
      exact ⟨_, rfl⟩
    · simp only [hlt, decide_true, ite_true, core.num.U64.checked_add, hroom, ite_false,
        pure_bind, core.option.Option.expect, wp_bind, wp_panic]
      trivial
  · by_cases hroom : wr0.version.toNat + (1 : U64).toNat < 2 ^ 64
    · simp only [hlt, decide_false, Bool.false_eq_true, ite_false, core.num.U64.checked_add,
        hroom, ite_true, pure_bind, core.option.Option.expect,
        alloc.collections.btree.map.BTreeMap.len, wp_pure]
      exact ⟨_, rfl⟩
    · simp only [hlt, decide_false, Bool.false_eq_true, ite_false, core.num.U64.checked_add,
        hroom, pure_bind, core.option.Option.expect, wp_bind, wp_panic]
      trivial

/-- A reopen that returns a handle loads no corrupt copy and not two copies that fail
validation. -/
theorem reopenOf_ok {c0 c1 : Bytes} (h : reopenOf c0 c1 ≠ .corrupt) :
    image c0 ≠ .corrupt ∧ image c1 ≠ .corrupt ∧
      ¬(image c0 = .invalid ∧ image c1 = .invalid) := by
  unfold reopenOf at h
  by_cases hc : image c0 = .corrupt ∨ image c1 = .corrupt ∨
      (image c0 = .invalid ∧ image c1 = .invalid)
  · rw [ite_eq_left hc] at h; exact absurd rfl h
  · exact ⟨fun h0 => hc (.inl h0), fun h1 => hc (.inr (.inl h1)), fun hb => hc (.inr (.inr hb))⟩

/-! ## `init` -/

/-- `Inner::init` returns Ok on every healthy run from a world at rest whose crash states
reopen and whose blobs under the two names open. Premises: nothing in flight, a fresh and well
formed world (`Ready`), a valid partition name, each name openable (`OpenableName`), every
crash state reopens (`Opens`). Panic: at version `u64::MAX` only. Crash, divergence and Err:
never on a healthy run. -/
theorem inner_init_h (ctx : Storage) (cfg : Config Unit) (hr : Ready w)
    (hv : validPartition cfg.partition = true) (hp : cfg.partition.utf8ByteSize ≤ 255)
    (hn : ∀ i, i < 2 → OpenableName w.disk ⟨cfg.partition, nameOf i⟩)
    (hop : ∀ d, crashStates w d → Opens cfg.partition d) :
    wph (Inner.init.closure_0 (K := U64) (V := V64) ctx cfg) okRes w := by
  unfold Inner.init.closure_0
  simp only [M.onDrops_pure_bind,
    pure_bind, wph_onDrops_iff, wph_withDrops_bind,
    deref_string, blob_names, index_name0, index_name1,
    storage_open, show Usize.lt 0 2 = true from rfl, show Usize.lt 1 2 = true from rfl,
    massert_true, core.mem.drop_glue_if, Bool.false_eq_true, ite_false,
    ite_true, drop_glue_config, drop_glue_context, drop_glue_blob, drop_glue_loaded, drop_glue_map,
    drop_glue_wrapper, drop_glue_codec_config]
  refine wph_bind (wph_open_copy hr ctx cfg.partition 0 hv hp (hn 0 (by decide)) _ ?_)
  intro b0 bytes0 w1 hr1 hO1 _ _ hH0 _ hn1
  simp only [Post.bindH, core.ops.try_trait.Try.branch, pure_bind, wph_withDrops_bind]
  refine wph_bind (wph_open_copy hr1 ctx cfg.partition 1 hv hp
    (hn1 _ (fun h => nameOf_ne (BlobName.mk.inj h).2.symm) (hn 1 (by decide))) _ ?_)
  intro b1 bytes1 w2 hr2 hO2 _ _ hH1 keep1 _
  have hH0' := keep1 0 b0 bytes0 (by decide) hH0
  have hO : Old bytesAt w w2 := Old.trans hO1 hO2
  obtain ⟨d0, hd0, hb0, hb1⟩ : ∃ d0, crashStates w d0 ∧
      copyBytes d0 cfg.partition 0 = bytes0 ∧ copyBytes d0 cfg.partition 1 = bytes1 := by
    obtain ⟨d2, hd2⟩ := crashed_exists w2.disk
    obtain ⟨d0, hd0, he⟩ := hO d2 ((crashStates_idle hr2.idle _).mpr hd2)
    refine ⟨d0, hd0, ?_, ?_⟩
    · rw [copyBytes_eq_bytesAt, ← he]; exact hH0'.crashed hd2
    · rw [copyBytes_eq_bytesAt, ← he]; exact hH1.crashed hd2
  obtain ⟨hre, hroom⟩ := hop d0 hd0
  rw [hb0, hb1] at hre
  obtain ⟨hc0, hc1, hboth⟩ := reopenOf_ok hre
  have hs0 : bytes0.size < 2 ^ 63 := by rw [← hb0]; exact (hroom 0 (by decide)).1
  have hs1 : bytes1.size < 2 ^ 63 := by rw [← hb1]; exact (hroom 1 (by decide)).1
  have hfit0 : bytes0.size < 2 ^ 64 := Nat.lt_trans hs0 (by decide)
  have hfit1 : bytes1.size < 2 ^ 64 := Nat.lt_trans hs1 (by decide)
  simp only [Post.bindH, wph_withDrops_bind, pure_bind, Inner.load]
  refine wph_bind (wph_mono (wph_and_wp (load_spec_v (InitSteps.true _ w2) hr2 trivial hH0'
    (Buf.bufs_nil w2) (Nat.le_refl _) _ (u64_toNat hfit0) 0).wp
    (wph_load_ok hr2 hH0' _ (u64_toNat hfit0) hs0 hc0 0)) ?_ (fun _ => trivial)
    (fun _ h => h.2.elim) (fun _ => trivial))
  rintro r w3 ⟨⟨hr3, -, -, -, -, -, hres⟩, ld0, rfl⟩
  obtain ⟨hd3, hl0⟩ := hres
  have hH1' : Held w3.disk cfg.partition 1 b1 bytes1 := hd3 ▸ hH1
  simp only [Post.bindH, wph_withDrops_bind, pure_bind]
  refine wph_bind (wph_mono (wph_and_wp (load_spec_v (InitSteps.true _ w3) hr3 trivial hH1'
    (Buf.bufs_nil w3) (Nat.le_refl _) _ (u64_toNat hfit1) 1).wp
    (wph_load_ok hr3 hH1' _ (u64_toNat hfit1) hs1 hc1 1)) ?_ (fun _ => trivial)
    (fun _ h => h.2.elim) (fun _ => trivial))
  rintro r w4 ⟨⟨hr4, -, -, -, -, -, hres⟩, ld1, rfl⟩
  obtain ⟨hd4, hl1⟩ := hres
  have hH0r : Held w4.disk cfg.partition 0 b0 bytes0 := by rw [hd4, hd3]; exact hH0'
  have hH1r : Held w4.disk cfg.partition 1 b1 bytes1 := by rw [hd4]; exact hH1'
  cases ld0 with
  | Invalid b0' =>
    obtain ⟨himg0, rfl⟩ := hl0
    cases ld1 with
    | Invalid b1' =>
      obtain ⟨himg1, -⟩ := hl1
      exact absurd ⟨himg0, himg1⟩ hboth
    | Valid m1 wr1 =>
      simp only [Post.bindH, wph_withDrops_bind, pure_bind, Inner.normalize]
      refine wph_bind (wph_mono (wph_normalize_ok hr4 hH0r) ?_ id (fun _ h => h) id)
      rintro r w5 ⟨⟨m, wr⟩, rfl⟩
      simp only [Post.bindH, wph_withDrops_bind, Future.await, pure_bind, normalize_valid,
        M.onDrop_bind, wph_onDrop_iff]
      exact wph_of_wp (finishCode_okRes ctx cfg.partition m m1 wr wr1)
  | Valid m0 wr0 =>
    cases ld1 with
    | Invalid b1' =>
      obtain ⟨-, rfl⟩ := hl1
      simp only [Post.bindH, wph_withDrops_bind, Future.await, pure_bind, Inner.normalize,
        normalize_valid, M.onDrop_bind, wph_onDrop_iff]
      refine wph_bind (wph_mono (wph_normalize_ok hr4 hH1r) ?_ id (fun _ h => h) id)
      rintro r w5 ⟨⟨m, wr⟩, rfl⟩
      simp only [Post.bindH, pure_bind]
      exact wph_of_wp (finishCode_okRes ctx cfg.partition m0 m wr0 wr)
    | Valid m1 wr1 =>
      simp only [Post.bindH, wph_withDrops_bind, Future.await, pure_bind, Inner.normalize,
        normalize_valid, M.onDrop_bind, wph_onDrop_iff]
      exact wph_of_wp (finishCode_okRes ctx cfg.partition m0 m1 wr0 wr1)

/-- `Metadata::init` returns Ok on every healthy run from a world at rest whose crash states
reopen and whose blobs under the two names open. Premises: as `inner_init_h`. Panic: at
version `u64::MAX` only. Crash, divergence and Err: never on a healthy run. -/
theorem init_wph (ctx : Storage) (cfg : Config Unit) (hr : Ready w)
    (hv : validPartition cfg.partition = true) (hp : cfg.partition.utf8ByteSize ≤ 255)
    (hn : ∀ i, i < 2 → OpenableName w.disk ⟨cfg.partition, nameOf i⟩)
    (hop : ∀ d, crashStates w d → Opens cfg.partition d) :
    wph (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg) okRes w := by
  unfold Metadata.init.closure_0
  simp only [wph_onDrops_iff, M.onDrops_pure_bind,
    Inner.init, pure_bind]
  refine wph_bind (wph_mono (inner_init_h ctx cfg hr hv hp hn hop) ?_ id (fun _ h => h) id)
  rintro r w' ⟨s, rfl⟩
  simp only [Post.bindH, core.ops.try_trait.Try.branch, pure_bind, alloc.boxed.Box_Global.new]
  exact wph_pure ⟨_, rfl⟩

/-! ## A blob of another version -/

/-- On a healthy run the open of a name whose blob has a version other than 0 replies
`BlobVersionMismatch`: `Storage::open` asks for the default version only. -/
theorem wph_open_mismatch (h : Ready w) (s : Storage) (part : String) (n : Bytes)
    (hv : validPartition part = true) (hnf : namesFit part (some n) = true) {idx : Nat}
    {f : File} (hf : w.disk.find ⟨part, n⟩ = some (idx, f)) {v : Nat} (hver : f.version = some v)
    (hv0 : v ≠ 0) (Q : Post (RRes (Blob × U64))) (herr : ∀ e w', Q.ok (.Err e) w') :
    wph (openFut s part n) Q w := by
  intro hH
  have h0 := tape_zero_open h.idle s part n hH
  rw [wp_openFut h.idle h.fresh]
  simp only [h0, Nat.zero_ne_one, ↓reduceIte]
  intro r hr
  cases r with
  | Err e => exact herr _ _
  | Ok x =>
    exfalso
    have hc : w.disk.complete (.open part n 0 0)
        (w.disk.mark (.open part n 0 0)) (World.fateOf (w.tape w.pos)) []
        (fun j => w.tape (w.pos + 1 + j)) =
        (.opened (.Ok x), (w.completion (.open part n 0 0)).2.1,
          (w.completion (.open part n 0 0)).2.2) := by
      rw [← hr]; rfl
    rw [h0, show World.fateOf 0 = none from rfl] at hc
    simp [Disk.complete, Disk.completeOpen, hv, hnf, hf, hver, Nat.pos_of_ne_zero hv0] at hc

/-- What an open that fails leaves: an error. -/
def errRes {T : Type} : Post (core.result.Result T MError) where
  ok r _ := ∃ e, r = .Err e

/-- `Metadata::init` on a healthy run returns an error when the blob under the name of copy 0
has a version other than 0. -/
theorem init_mismatch_h (ctx : Storage) (cfg : Config Unit) (hr : Ready w)
    (hv : validPartition cfg.partition = true) (hp : cfg.partition.utf8ByteSize ≤ 255)
    {idx : Nat} {f : File} (hf : w.disk.find ⟨cfg.partition, nameOf 0⟩ = some (idx, f)) {v : Nat}
    (hver : f.version = some v) (hv0 : v ≠ 0) :
    wph (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg) errRes w := by
  have hinner : wph (Inner.init.closure_0 (K := U64) (V := V64) ctx cfg) errRes w := by
    unfold Inner.init.closure_0
    simp only [M.onDrops_pure_bind,
      pure_bind, wph_onDrops_iff, wph_withDrops_bind,
      deref_string, blob_names, index_name0, index_name1,
      storage_open, show Usize.lt 0 2 = true from rfl, show Usize.lt 1 2 = true from rfl,
      massert_true, core.mem.drop_glue_if, Bool.false_eq_true, ite_false,
      ite_true, drop_glue_config, drop_glue_context, drop_glue_blob, drop_glue_loaded,
      drop_glue_map, drop_glue_wrapper, drop_glue_codec_config]
    refine wph_bind
      (wph_open_mismatch hr ctx cfg.partition (nameOf 0) hv (namesFit_nameOf hp 0) hf hver hv0 _ ?_)
    intro e w'
    simp only [Post.bindH, core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, from_runtime]
    exact wph_pure ⟨_, rfl⟩
  unfold Metadata.init.closure_0
  simp only [wph_onDrops_iff, M.onDrops_pure_bind,
    Inner.init, pure_bind]
  refine wph_bind (wph_mono hinner ?_ id (fun _ h => h) id)
  rintro r w' ⟨e, rfl⟩
  simp only [Post.bindH, core.ops.try_trait.Try.branch, pure_bind, residual_keep]
  exact wph_pure ⟨_, rfl⟩

/-! ## A partition name over 255 bytes -/

/-- On a healthy run the open of names beyond the limits of `Storage`, in a partition of valid
characters, replies the `Error::Io` of the storage: an error. -/
theorem wph_open_refused (h : Ready w) (s : Storage) (part : String) (n : Bytes)
    (hv : validPartition part = true) (hnf : namesFit part (some n) = false)
    (Q : Post (RRes (Blob × U64))) (herr : ∀ e w', Q.ok (.Err e) w') :
    wph (openFut s part n) Q w := by
  intro hH
  have h0 := tape_zero_open h.idle s part n hH
  rw [wp_openFut h.idle h.fresh]
  simp only [h0, Nat.zero_ne_one, ↓reduceIte]
  intro r hr
  cases r with
  | Err e => exact herr _ _
  | Ok x =>
    exfalso
    have hc : w.disk.complete (.open part n 0 0)
        (w.disk.mark (.open part n 0 0)) (World.fateOf (w.tape w.pos)) []
        (fun j => w.tape (w.pos + 1 + j)) =
        (.opened (.Ok x), (w.completion (.open part n 0 0)).2.1,
          (w.completion (.open part n 0 0)).2.2) := by
      rw [← hr]; rfl
    rw [h0, show World.fateOf 0 = none from rfl] at hc
    simp [Disk.complete, Disk.completeOpen, hv, hnf] at hc

/--
`Metadata::init` on a healthy run returns an error when its partition name has valid characters
and more than 255 bytes: "A partition name can have at most 255 bytes" (`Storage`). The first
open, of copy 0, gets the `Error::Io` of the storage, and `init` returns it.

Premises: nothing in flight, a fresh and well formed world, a partition name of valid characters
and more than 255 bytes.
- Ok: never on a healthy run. Err: always there. Panic, crash, divergence: never there.
-/
theorem init_refused_h (ctx : Storage) (cfg : Config Unit) (hr : Ready w)
    (hv : validPartition cfg.partition = true) (hp : 255 < cfg.partition.utf8ByteSize) :
    wph (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg) errRes w := by
  have hnf : namesFit cfg.partition (some (nameOf 0)) = false := by
    simp [namesFit, Nat.not_le.mpr hp]
  have hinner : wph (Inner.init.closure_0 (K := U64) (V := V64) ctx cfg) errRes w := by
    unfold Inner.init.closure_0
    simp only [M.onDrops_pure_bind,
      pure_bind, wph_onDrops_iff, wph_withDrops_bind,
      deref_string, blob_names, index_name0, index_name1,
      storage_open, show Usize.lt 0 2 = true from rfl, show Usize.lt 1 2 = true from rfl,
      massert_true, core.mem.drop_glue_if, Bool.false_eq_true, ite_false,
      ite_true, drop_glue_config, drop_glue_context, drop_glue_blob, drop_glue_loaded,
      drop_glue_map, drop_glue_wrapper, drop_glue_codec_config]
    refine wph_bind (wph_open_refused hr ctx cfg.partition (nameOf 0) hv hnf _ ?_)
    intro e w'
    simp only [Post.bindH, core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, from_runtime]
    exact wph_pure ⟨_, rfl⟩
  unfold Metadata.init.closure_0
  simp only [wph_onDrops_iff, M.onDrops_pure_bind,
    Inner.init, pure_bind]
  refine wph_bind (wph_mono hinner ?_ id (fun _ h => h) id)
  rintro r w' ⟨e, rfl⟩
  simp only [Post.bindH, core.ops.try_trait.Try.branch, pure_bind, residual_keep]
  exact wph_pure ⟨_, rfl⟩

/-- The limit is exact at the generated code. On the valid partition name of 256 bytes
`letters 255` `Metadata::init` returns an error on every healthy run. -/
theorem init_letters255_refused (ctx : Storage) (hr : Ready w) :
    wph (Metadata.init.closure_0 (K := U64) (V := V64) ctx
      { partition := letters 255, codec_config := () }) errRes w :=
  init_refused_h ctx _ hr (letters_valid 255) (by simp [letters_size])

/-- On the valid partition name of 255 bytes `letters 254` `Metadata::init` of a storage with
no file returns Ok on every healthy run. -/
theorem init_letters254_empty (ctx : Storage) (hr : Ready w) (hf0 : w.disk.files = []) :
    wph (Metadata.init.closure_0 (K := U64) (V := V64) ctx
      { partition := letters 254, codec_config := () }) { ok := fun r _ => ∃ s, r = .Ok s } w :=
  init_empty_h_of ctx _ hr hf0 (letters_valid 254) (by simp [letters_size])

end Commonware.Proofs.Metadata.Real.Healthy
