import Commonware.Proofs.MetadataRealClauses

/-!
# Healthy runs of the generated Metadata

The safety clauses of the interface allow an error or a crash at every request, since an
unhealthy oracle can fail any of them. On a healthy run (`M.Healthy`, `Runtime/Healthy.lean`) no
request gets an injected failure and the process does not die, so a call whose requests are
valid returns Ok. The lemmas here are the healthy twins (`wph`) of the steps of
`Metadata::init` in a new run on a storage with no blob, which give the anchor of `Created`:

```text
 step of init              world before         on a healthy run
 open "left"               no blob              Ok: a new blob of no byte, held
 open "right"              only "left"          Ok: a new blob of no byte, held
 load of copy 0, length 0  -                    Ok: Valid, version 0, no entry, no request
 load of copy 1, length 0  -                    Ok: Valid, version 0, no entry, no request
 finish                    -                    Ok: cursor 0, next version 1
```

An open is one request: on a healthy run its wait reads the oracle answer 0 (`tape_zero_open`),
so it completes without injected failure, and an open of a free name in a valid partition
replies Ok (`complete_open_free`). The other steps make no request and cannot fail.

The marks of the generated code (drop scopes of awaits and async bodies) change no run, healthy
or not (`healthy_erase`), so a twin drops them as the safety lemmas do.
-/

namespace Commonware.Proofs.Metadata.Real.Healthy

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Inner Wrapper Info Loaded Metadata)

variable {α β : Type}

/-! ## Marks take no part in a healthy run -/

/-- The marks of a program take no effect: its run is healthy exactly when the run without
them is. -/
theorem stepsOk_erase (p : Prog α) (w : World) : p.erase.StepsOk w ↔ p.StepsOk w := by
  induction p generalizing w with
  | op e k ih =>
    simp only [Prog.erase, Prog.StepsOk]
    constructor
    · rintro ⟨h1, h2⟩
      refine ⟨h1, ?_⟩
      split
      · rename_i r w' hx
        rw [hx] at h2
        exact (ih r w').mp h2
      · trivial
    · rintro ⟨h1, h2⟩
      refine ⟨h1, ?_⟩
      split
      · rename_i r w' hx
        rw [hx] at h2
        exact (ih r w').mpr h2
      · trivial
  | mark m p ih => exact ih w
  | _ => exact Iff.rfl

/-- The marks of a program add no poll that misses. -/
theorem misses_erase (p : Prog α) (w : World) : p.erase.misses w = p.misses w := by
  induction p generalizing w with
  | op e k ih =>
    simp only [Prog.erase, Prog.misses]
    congr 1
    split <;> simp_all
  | mark m p ih => exact ih w
  | _ => rfl

/-- A run is healthy exactly when the run of the program without its marks is. -/
theorem healthy_erase (m : M α) (w : World) : m.erase.Healthy w ↔ m.Healthy w := by
  unfold M.Healthy
  simp only [M.tree_erase, stepsOk_erase, misses_erase]

/-- `wph` sees a program only through its run without marks. -/
theorem wph_erase {m m' : M α} (he : m.erase = m'.erase) (Q : Post α) (w : World) :
    wph m Q w ↔ wph m' Q w := by
  unfold wph
  rw [← healthy_erase m, ← healthy_erase m', he, Commonware.wp_congr_erase he]

/-- The cleanups an await owes are marks: they change no healthy run. -/
theorem wph_withDrops_bind (cs : List (M Unit)) (m : M α) (k : α → M β) (Q : Post β)
    (w : World) : wph (M.withDrops cs m >>= k) Q w ↔ wph (m >>= k) Q w :=
  wph_erase (by simp only [M.erase_bind, M.erase_withDrops]) Q w

/-! ## An open of a free name -/

/-- On a healthy run an open issued in an idle world is awaited with the oracle answer 0. -/
theorem tape_zero_open {w : World} (hi : w.pending = []) (s : Storage) (p : String) (n : Bytes)
    (hH : (openFut s p n).Healthy w) : w.tape w.pos = 0 := by
  have h1 : (s.open p n).Healthy w := hH.left
  have h2 : (s.open_versioned p n 0 0).Healthy w := by
    unfold Storage.open at h1
    exact h1.left
  have h3 : (M.issue (.open p n 0 0) >>= fun t => awaitOpened t).Healthy w := by
    unfold Storage.open_versioned at h2
    simpa using h2
  have h4 := M.Healthy.right h3 (M.result_op_ok.mpr (World.exec_issue_idle hi _ rfl))
  unfold awaitOpened awaitReply at h4
  exact (World.execOk_wait_single (w := { w with
      pending := [⟨w.next, .open p n 0 0, w.disk.mark (.open p n 0 0)⟩]
      next := w.next + 1
      trace := w.trace ++ [.issued w.next (.open p n 0 0)] }) rfl).mp
    (M.Healthy.op_bind h4.left)


/-- Without an injected failure an open of a free name in a valid partition replies Ok: a new
blob with no byte, of version 0. -/
theorem complete_open_free {d : Disk} {p : String} {n : Bytes} (hv : validPartition p = true)
    (hn : namesFit p (some n) = true) (hf : d.find ⟨p, n⟩ = none) (mark : Nat)
    (choice : Nat → Nat) :
    d.complete (.open p n 0 0) mark none [] choice =
      (.opened (.Ok (⟨d.files.length⟩, 0, 0)),
        ((d.claim ⟨p, n⟩).addPart p).addFile (.fresh ⟨p, n⟩ (some 0) .settled false .held),
        1) := by
  simp [Disk.complete, Disk.completeOpen, hv, hn, hf, Nat.mod_one]

variable {w : World}

/-- On a healthy run the open of copy `i` under a free name returns Ok with a held blob of no
byte. The other files are the files before, claimed. -/
theorem wph_open_free (h : Ready w) (s : Storage) (part : String) (i : Nat)
    (hv : validPartition part = true) (hp : part.utf8ByteSize ≤ 255)
    (hfree : w.disk.find ⟨part, nameOf i⟩ = none)
    (Q : Post (RRes (Blob × U64)))
    (hok : ∀ (b : Blob) (w' : World), Ready w' → Old bytesAt w w' →
      NamesKept w.disk w'.disk → w'.cells = w.cells → Held w'.disk part i b #[] →
      (∀ j, j ≠ b.id →
        w'.disk.files[j]? = (w.disk.files[j]?).map (claimFile ⟨part, nameOf i⟩)) →
      (∀ j b0 bytes0, nameOf j ≠ nameOf i → Held w.disk part j b0 bytes0 →
        Held w'.disk part j b0 bytes0) →
      Q.ok (.Ok (b, 0)) w') :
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
  have hc0 := hc
  rw [h0, show World.fateOf 0 = none from rfl, complete_open_free hv (namesFit_nameOf hp i) hfree]
    at hc0
  simp only [Prod.mk.injEq, Reply.opened.injEq] at hc0
  obtain ⟨rfl, hd, -⟩ := hc0
  rw [h0, show World.fateOf 0 = none from rfl] at hc
  have hO := old_bytes_open h part (nameOf i) 0 0
  have hK := namesKept_after w (req := .open part (nameOf i) 0 0) fun _ _ h => nomatch h
  obtain ⟨g, hN, hl, hlog, hsz⟩ := named_of_open h.wf hc
  have hg : g.durable = #[] := Array.eq_empty_of_size_eq_zero hsz
  have hsh := (open_ok_shape hc).2
  show Q.ok (.Ok (⟨w.disk.files.length⟩, (0 : Nat).toUInt64)) _
  exact hok _ _ (h.after _) hO hK rfl ⟨g, hN, hl, hlog, hg⟩ hsh (by
    intro j b0 bytes0 hne ⟨f, hNf, hfl, hflog, hfd⟩
    exact ⟨f, hNf.open_other hc (by
      intro hk; exact hne (BlobName.mk.inj hk).2.symm), hfl, hflog, hfd⟩)


/-- The cleanups an unstarted body owes are marks: they change no healthy run. -/
theorem wph_onDrops_iff (cs : List (M Unit)) (m : M α) (Q : Post α) (w : World) :
    wph (M.onDrops cs m) Q w ↔ wph m Q w :=
  wph_erase (by rw [M.erase_onDrops]) Q w

/-- The cleanup an unstarted body owes is a mark: it changes no healthy run. -/
theorem wph_onDrop_iff (c : M Unit) (m : M α) (Q : Post α) (w : World) :
    wph (M.onDrop c m) Q w ↔ wph m Q w :=
  wph_erase (by rw [M.erase_onDrop]) Q w

/-- The cleanup an await owes is a mark: it changes no healthy run. -/
theorem wph_withDrop_bind (c : M Unit) (m : M α) (k : α → M β) (Q : Post β) (w : World) :
    wph (M.withDrop c m >>= k) Q w ↔ wph (m >>= k) Q w :=
  wph_erase (by simp only [M.erase_bind, M.erase_withDrop]) Q w

/-- The end of `init` from two copies of version 0 returns Ok. -/
theorem finishCode_ok (ctx : Storage) (part : String) {m0 m1 : MapS}
    {wr0 wr1 : Wrapper SBlob U64}
    (h0 : wr0.version = 0) (h1 : wr1.version = 0) :
    ∃ s, finishCode ctx part m0 m1 wr0 wr1 = pure (.Ok s) := by
  unfold finishCode
  rw [u64_gt, h0, h1]
  have hroom : (0 : U64).toNat + (1 : U64).toNat < 2 ^ 64 := by decide
  have hlt : decide ((0 : U64) < 0) = false := by decide
  simp only [hlt, Bool.false_eq_true, ite_false,
    core.num.U64.checked_add, hroom, ite_true, pure_bind, core.option.Option.expect,
    alloc.collections.btree.map.BTreeMap.len]
  exact ⟨_, rfl⟩

/-- `load` of a copy of no byte returns Ok: no request, nothing that can fail. -/
theorem wp_load_empty_ok {w : World} (idx : Usize) (b : Blob) :
    wp (Inner.load.closure_0 (E := Storage) (K := U64) (V := V64) () idx b 0)
      { ok := fun r _ => ∃ ld, r = .Ok ld } w := by
  unfold Inner.load.closure_0
  simp only [M.onDrops_singleton, M.onDrop_pure_bind, wp_onDrop, bind_assoc, pure_bind,
    Wrapper.empty,
    alloc.collections.btree.map.BTreeMap_Global.new,
    std.collections.hash.map.HashMap_RandomState_Global.new,
    alloc.collections.btree.set.BTreeSet_Global.new,
    core.mem.drop_glue_if, beq_self_eq_true, ite_true, Bool.false_eq_true, ite_false, wp_bind,
    M.unwinding_pure]
  refine wp_mono (M.wp_unwinding _ _ _ _ (by exact fun h => False.elim h)
    (Buf.default_mut (Buf.bufs_nil w))) ?_ False.elim (fun _ h => h.elim) False.elim
  intro d w' _
  simp only [Post.bind_ok, wp_pure]
  exact ⟨_, rfl⟩

/-- A new run on a storage with no blob holds no file. -/
theorem files_reboot_empty (τ : Nat → Nat) : (reboot .empty τ).disk.files = [] := by
  simp [reboot, Disk.reboot, Disk.empty, Disk.mapFiles]

/-- A `wp` fact about `m`, then a healthy run of each continuation from where `m` returned,
is a healthy run of `m >>= f`. -/
theorem wph_bind_wp {m : M α} {f : α → M β} {P : Post α} {Q : Post β} {w : World}
    (h : wp m P w) (hk : ∀ a w', P.ok a w' → wph (f a) Q w')
    (hp : P.panic → Q.panic) (hc : ∀ w', P.crash w' → Q.crash w') (hd : P.div → Q.div) :
    wph (m >>= f) Q w :=
  wph_bind (wph_of_wp (wp_mono h (fun a w' ha => hk a w' ha) hp hc hd))

/-- `Inner::init` from a world at rest whose disk holds no file returns Ok on every healthy run.
Premises: nothing in flight, a fresh and well formed world (`Ready`), no file, a valid partition
name. Panic, crash and divergence: none on a healthy run. -/
theorem inner_init_empty_h_of (ctx : Storage) (cfg : Config Unit) {w : World} (hr : Ready w)
    (hf0 : w.disk.files = []) (hv : validPartition cfg.partition = true)
    (hp : cfg.partition.utf8ByteSize ≤ 255) :
    wph (Inner.init.closure_0 (K := U64) (V := V64) ctx cfg)
      { ok := fun r _ => ∃ s, r = .Ok s } w := by
  unfold Inner.init.closure_0
  simp only [M.onDrops_singleton, M.withDrops_singleton, M.onDrops_pure_bind,
    M.onDrop_pure_bind, pure_bind, wph_onDrops_iff, wph_onDrop_iff, wph_withDrops_bind,
    wph_withDrop_bind,
    deref_string, blob_names, index_name0, index_name1,
    storage_open, show Usize.lt 0 2 = true from rfl, show Usize.lt 1 2 = true from rfl,
    massert_true, core.mem.drop_glue_if, Bool.false_eq_true, ite_false,
    ite_true, drop_glue_config, drop_glue_context, drop_glue_blob, drop_glue_loaded, drop_glue_map,
    drop_glue_wrapper, drop_glue_codec_config]
  refine wph_bind (wph_open_free hr ctx cfg.partition 0 hv hp ?_ _ ?_)
  · simp [Disk.find, Disk.lookup, hf0]
  intro b0 w1 hr1 hO1 hK1 hc1 hH0 hsh1 hkeep1
  simp only [Post.bindH, core.ops.try_trait.Try.branch, pure_bind, wph_withDrops_bind]
  refine wph_bind (wph_open_free hr1 ctx cfg.partition 1 hv hp ?_ _ ?_)
  · cases hfind : w1.disk.find ⟨cfg.partition, nameOf 1⟩ with
    | none => rfl
    | some p =>
      exfalso
      obtain ⟨id, fl⟩ := p
      obtain ⟨hf, hn, -⟩ := Disk.find_some hfind
      by_cases hid : id = b0.id
      · subst hid
        obtain ⟨g, hN, -⟩ := hH0
        rw [hN.file] at hf
        cases hf
        rw [hN.name] at hn
        simp [nameOf] at hn
      · rw [hsh1 id hid, hf0] at hf
        simp at hf
  intro b1 w2 hr2 hO2 hK2 hc2 hH1 hsh2 hkeep2
  have hH0' := hkeep2 0 b0 #[] (by decide) hH0
  simp only [Post.bindH, pure_bind, Inner.load, wph_withDrops_bind]
  have hc0 : w2.cells.length ≤ w2.cells.length := Nat.le_refl _
  refine wph_bind_wp (Buf.wp_and
    (load_spec_v (V := fun _ => True) (InitSteps.true _ w2) hr2 trivial hH0'
      (Buf.bufs_nil w2) hc0 0 rfl 0).wp
    (wp_load_empty_ok 0 b0)) ?_ (fun h => h.1) (fun _ h => h.2) (fun h => h.1)
  rintro r w3 ⟨⟨hr3, -, -, hb3, -, -, hres⟩, ld0, rfl⟩
  obtain ⟨hd3, hl0⟩ := hres
  cases ld0 with
  | Invalid b' =>
    obtain ⟨hi, -⟩ := hl0
    rw [image_empty] at hi
    cases hi
  | Valid m0 wr0 =>
  obtain ⟨ver0, raw0, hi0, -, -, hv0, -⟩ := hl0
  rw [image_empty] at hi0
  cases hi0
  simp only [pure_bind, wph_withDrops_bind]
  have hH1' : Held w3.disk cfg.partition 1 b1 #[] := hd3 ▸ hH1
  have hc3 : w3.cells.length ≤ w3.cells.length := Nat.le_refl _
  refine wph_bind_wp (Buf.wp_and
    (load_spec_v (V := fun _ => True) (InitSteps.true _ w3) hr3 trivial hH1'
      hb3 hc3 0 rfl 1).wp
    (wp_load_empty_ok 1 b1)) ?_ (fun h => h.1) (fun _ h => h.2) (fun h => h.1)
  rintro r w4 ⟨⟨hr4, -, -, hb4, -, -, hres⟩, ld1, rfl⟩
  obtain ⟨-, hl1⟩ := hres
  cases ld1 with
  | Invalid b' =>
    obtain ⟨hi, -⟩ := hl1
    rw [image_empty] at hi
    cases hi
  | Valid m1 wr1 =>
  obtain ⟨ver1, raw1, hi1, -, -, hv1, -⟩ := hl1
  rw [image_empty] at hi1
  cases hi1
  simp only [pure_bind, wph_withDrops_bind, Future.await, Inner.normalize, normalize_valid,
    M.onDrop_bind, wph_onDrop_iff, M.onDrops_bind, wph_onDrops_iff]
  obtain ⟨s, hs⟩ := finishCode_ok ctx cfg.partition (m0 := m0) (m1 := m1) hv0 hv1
  show wph (finishCode ctx cfg.partition m0 m1 wr0 wr1) _ w4
  rw [hs]
  exact wph_pure ⟨s, rfl⟩


/-- `Inner::init` in a new run on a storage with no blob returns Ok on every healthy run.
Premise: the partition name is valid. Panic, crash and divergence: none on a healthy run. -/
theorem inner_init_empty_h (ctx : Storage) (cfg : Config Unit) (τ : Nat → Nat)
    (hv : validPartition cfg.partition = true) (hp : cfg.partition.utf8ByteSize ≤ 255) :
    wph (Inner.init.closure_0 (K := U64) (V := V64) ctx cfg)
      { ok := fun r _ => ∃ s, r = .Ok s } (reboot .empty τ) :=
  inner_init_empty_h_of ctx cfg ⟨rfl, World.fresh_reboot .empty τ, by exact Disk.WellFormed.empty⟩
    (files_reboot_empty τ) hv hp

/-- `Metadata::init` from a world at rest whose disk holds no file returns Ok on every healthy
run. Premises: as `inner_init_empty_h_of`. Panic, crash and divergence: none on a healthy run. -/
theorem init_empty_h_of (ctx : Storage) (cfg : Config Unit) {w : World} (hr : Ready w)
    (hf0 : w.disk.files = []) (hv : validPartition cfg.partition = true)
    (hp : cfg.partition.utf8ByteSize ≤ 255) :
    wph (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg)
      { ok := fun r _ => ∃ s, r = .Ok s } w := by
  unfold Metadata.init.closure_0
  simp only [wph_onDrops_iff, M.onDrops_pure_bind, M.onDrop_pure_bind, wph_onDrop_iff,
    Inner.init, pure_bind]
  refine wph_bind (wph_mono (inner_init_empty_h_of ctx cfg hr hf0 hv hp) ?_ id (fun _ h => h) id)
  rintro r w' ⟨s, rfl⟩
  simp only [Post.bindH, core.ops.try_trait.Try.branch, pure_bind, alloc.boxed.Box_Global.new]
  exact wph_pure ⟨_, rfl⟩

/-- `Metadata::init` in a new run on a storage with no blob returns Ok on every healthy run.
Premise: the partition name is valid. Panic, crash and divergence: none on a healthy run. -/
theorem init_empty_h (ctx : Storage) (cfg : Config Unit) (τ : Nat → Nat)
    (hv : validPartition cfg.partition = true) (hp : cfg.partition.utf8ByteSize ≤ 255) :
    wph (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg)
      { ok := fun r _ => ∃ s, r = .Ok s } (reboot .empty τ) := by
  unfold Metadata.init.closure_0
  simp only [wph_onDrops_iff, M.onDrops_pure_bind, M.onDrop_pure_bind, wph_onDrop_iff,
    Inner.init, pure_bind]
  refine wph_bind (wph_mono (inner_init_empty_h ctx cfg τ hv hp) ?_ id (fun _ h => h) id)
  rintro r w' ⟨s, rfl⟩
  simp only [Post.bindH, core.ops.try_trait.Try.branch, pure_bind, alloc.boxed.Box_Global.new]
  exact wph_pure ⟨_, rfl⟩

end Commonware.Proofs.Metadata.Real.Healthy

namespace Commonware.Proofs.Interface.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata (Entries setKey MError Ops realOps)
open Commonware.Proofs.Metadata.Real
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)

/-- `Metadata::init` in a new run on a storage with no blob: on a healthy run Ok, with a handle
of the view of no entry. -/
theorem init_empty_clause (ctx : Storage) (cfg : Config Unit) (τ : Nat → Nat)
    (hv : validPartition cfg.partition = true) (hp : cfg.partition.utf8ByteSize ≤ 255) :
    wp (call ((realOps Storage U64 V64 Unit).init ctx cfg))
      (initEmptyPost RealRep cfg
        (M.Healthy (call ((realOps Storage U64 V64 Unit).init ctx cfg)) (reboot .empty τ)))
      (reboot .empty τ) := by
  have hs := (init_clause ctx cfg (reboot .empty τ) rfl (World.fresh_reboot .empty τ)
    (by exact Disk.WellFormed.empty) fun d hd => opens_of_nil (files_of_reboot_empty hd)).1
  have hh : wph (call ((realOps Storage U64 V64 Unit).init ctx cfg))
      { ok := fun r _ => ∃ s, r = .Ok s } (reboot .empty τ) :=
    Commonware.Proofs.Metadata.Real.Healthy.init_empty_h ctx cfg τ hv hp
  unfold wp at hs ⊢
  cases hm : (call ((realOps Storage U64 V64 Unit).init ctx cfg)).result (reboot .empty τ) with
  | ok r w' =>
    cases r with
    | Ok s =>
      exact ⟨⟨cfg, fun _ => none, fun _ => none, 2 ^ 64 - 2⟩, rfl, rfl, rfl, Nat.le_refl _,
        init_empty_rep ctx cfg τ hm⟩
    | Err e =>
      intro hH
      have h2 := hh hH
      unfold wp at h2
      rw [hm] at h2
      obtain ⟨s, hs'⟩ := h2
      cases hs'
  | panic => rw [hm] at hs; exact hs
  | ub => rw [hm] at hs; exact hs
  | crash w' =>
    intro hH
    have h2 := hh hH
    unfold wp at h2
    rw [hm] at h2
    exact h2
  | div =>
    intro hH
    have h2 := hh hH
    unfold wp at h2
    rw [hm] at h2
    exact h2

/-- A store of one entry fits one commit. -/
theorem fits_one_clause (k : U64) (v : V64) : Fits240 (setKey (fun _ => none) k (some v)) := by
  refine ⟨[k], by simp, fun k' hk => ?_⟩
  by_cases h : k' = k
  · simp [h]
  · exfalso
    apply hk
    rw [Commonware.Proofs.Metadata.setKey_other _ _ _ _ h]

end Commonware.Proofs.Interface.Metadata.Real
