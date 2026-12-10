import Commonware.Proofs.PagedReadTailWitness

/-!
# Wrong readers that leave a request in flight, and the clauses that refuse them

The reader clauses of `Interface/PagedSpec.lean` (`readRange_spec`, `readPast_spec`,
`readTail_spec`, `readTailPast_spec`) state where a call leaves the storage: at a return the
disk as it was and nothing in flight, at a crash the disk as it was and no crash state that the
start does not have. A reader that drops a request it issued meets the disk alone: the request
has not taken effect when the reader returns, and a crash may apply it.

Each wrong reader below stands in for `Writer::read_range` or `Writer::read_tail`, every other
operation generated. It meets its clause's post on the disk alone (the `_disk` lemmas), and no
instance of `Spec` exists at its operations among the instances that accept the cache of the
example whatever the oracle answers:

```text
 wrong reader      what it leaves                            refused by          at
 readPastPend      a write of the blob, then an error        readPast_spec       exR, [1, 4)
 readPastPendRead  a read of the blob, then an error         readPast_spec       exR, [1, 4)
 tailPastPend      a write of the blob, then an error        readTailPast_spec   exR, 4 bytes
 readCrashWrite    dies with a write of the blob in flight   readRange_spec      exR, [0, 3)
 tailCrashResize   dies with a shrink of the blob in flight  readTail_spec       exR, 2 bytes
```

A request issued and not awaited is a Rust future polled once and dropped: the storage may still
complete it (`Runtime/Blob.lean`).
-/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Interface (call)
open Commonware.Proofs.Paged

/-! ## A request issued and left in flight -/

/-- A request issued in an idle world: the world after it has the same disk and that one
request in flight. -/
theorem issue_idle {w : World} (hi : w.pending = []) (req : Request)
    (hr : req.instant = false) :
    ∃ w', w.exec (.issue req) = .next w.next w' ∧ w'.disk = w.disk ∧
      w'.pending = [⟨w.next, req, w.disk.mark req⟩] := by
  have h0 : w.At w.disk [] w.done w.next w.tape w.pos := by
    have h := World.At.refl w
    rw [hi] at h
    exact h
  obtain ⟨w', hx, hat⟩ := h0.issue_idle req hr
  exact ⟨w', hx, hat.disk, hat.pending⟩

/-- The crash states of a world with one request in flight on the disk of `w`: a crash of the
disk after that request took effect in part. -/
theorem crashStates_one {w w' : World} {t m : Nat} {req : Request} (hd : w'.disk = w.disk)
    (hp : w'.pending = [⟨t, req, m⟩]) (d : Disk) :
    crashStates w' d ↔ ∃ choice, (w.disk.interrupt req choice).crashed d := by
  unfold crashStates inflight
  rw [hp, hd]
  exact Disk.crashStates_singleton _ _ _ _

/-- A mutation `mu` of the blob of the fresh world on `exR`, logged by the request in flight:
a crash can leave the blob holding `mu` applied, which no crash of the fresh world leaves when
that differs from `exR`. -/
theorem adds_crash_state {τ : Nat → Nat} {w' : World} {t m : Nat} {req : Request}
    {mu : Mutation} (hd : w'.disk = ((exWc exR).withTape τ).disk)
    (hp : w'.pending = [⟨t, req, m⟩])
    (hint : ∀ f, ((exWc exR).withTape τ).disk.handle? 0 = some f → f.durable = exR →
      f.log = [] → ∃ choice, ((exWc exR).withTape τ).disk.interrupt req choice =
        ((exWc exR).withTape τ).disk.logMuts 0 [mu])
    (hne : applyLog exR [mu] ≠ exR) :
    ∃ d, crashStates w' d ∧ ¬ crashStates ((exWc exR).withTape τ) d := by
  have hf := exWc_fresh exR 20 exR_size64 τ
  obtain ⟨f, hh, -, hn, hl, ht, hlog, hdur⟩ := hf.file
  obtain ⟨choice, hch⟩ := hint f hh hdur hlog
  have hfile := Disk.handle_file hh
  have hlm := Disk.logMuts_file hfile [mu]
  rw [hlog, List.nil_append] at hlm
  have hcc : crashContents f.durable [mu] (applyLog exR [mu]) := by
    rw [hdur]
    exact applyLog_mem_crashContents _ _
  obtain ⟨d2, hcr, h2⟩ := (Disk.crashed_settled_file_iff hlm hn hl ht (applyLog exR [mu])).mpr hcc
  refine ⟨d2, (crashStates_one hd hp d2).mpr ⟨choice, by rw [hch]; exact hcr⟩, fun h0 => ?_⟩
  obtain ⟨c, hc, h3⟩ :=
    Disk.crashed_settled_file ((crashStates_idle hf.idle d2).mp h0) hfile hn hl ht
  rw [hlog, crashContents_nil] at hc
  rw [h2] at h3
  have hdc := congrArg File.durable (Option.some.inj h3)
  simp only at hdc
  exact hne (hdc.trans (hc.trans hdur))

/-- A shrink to nothing of a nonempty blob, interrupted with the first answer 0, logs the shrink
in full. -/
theorem interrupt_resize_zero {d : Disk} {id : Nat} {f : File} (hh : d.handle? id = some f)
    (hv : 0 < f.visible.size) :
    d.interrupt (.resize id 0) (fun _ => 0) = d.logMuts id [.resize 0] := by
  have hne : ¬ (0 = f.visible.size) := by omega
  have hm : ¬ (fileMax < dataOffset) := by unfold dataOffset fileMax; decide
  simp [Disk.interrupt, hh, Nat.zero_mod, hne, hm]

/-! ## The wrong readers -/

/-- `Writer::read_range` that writes a byte to the start of the blob without awaiting the
write, and returns an error. -/
def readPastPend (b : Blob) (_p : core.num.nonzero.NonZero U16) (_off : U64) (_len : Usize)
    (_o : commonware_runtime.ReadOptions) : M (Future (RRes IoBufs)) := do
  let _ ← M.issue (.write b.id 0 #[9] false)
  pure (pure (.Err .BlobInsufficientLength))

/-- `Writer::read_range` that issues a read of the blob without awaiting it, and returns an
error. -/
def readPastPendRead (b : Blob) (_p : core.num.nonzero.NonZero U16) (_off : U64)
    (_len : Usize) (_o : commonware_runtime.ReadOptions) : M (Future (RRes IoBufs)) := do
  let _ ← M.issue (.read b.id 0 20)
  pure (pure (.Err .BlobInsufficientLength))

/-- `Writer::read_tail` that writes a byte to the start of the blob without awaiting the
write, and returns an error. -/
def tailPastPend (b : Blob) (_size : U64) (_p : core.num.nonzero.NonZero U16) (_len : Usize)
    (_o : commonware_runtime.ReadOptions) : M (Future (RRes (U64 × IoBufs))) := do
  let _ ← M.issue (.write b.id 0 #[9] false)
  pure (pure (.Err .BlobInsufficientLength))

/-- `Writer::read_range` that writes a byte to the start of the blob and dies with the write
in flight. -/
def readCrashWrite (b : Blob) (_p : core.num.nonzero.NonZero U16) (_off : U64) (_len : Usize)
    (_o : commonware_runtime.ReadOptions) : M (Future (RRes IoBufs)) := do
  let _ ← M.issue (.write b.id 0 #[9] false)
  M.abort

/-- `Writer::read_tail` that shrinks the blob to nothing and dies with the resize in flight. -/
def tailCrashResize (b : Blob) (_size : U64) (_p : core.num.nonzero.NonZero U16) (_len : Usize)
    (_o : commonware_runtime.ReadOptions) : M (Future (RRes (U64 × IoBufs))) := do
  let _ ← M.issue (.resize b.id 0)
  M.abort

noncomputable def readPastPendOps : Ops := { realOps with readRange := readPastPend }
noncomputable def readPastPendReadOps : Ops := { realOps with readRange := readPastPendRead }
noncomputable def tailPastPendOps : Ops := { realOps with readTail := tailPastPend }
noncomputable def readCrashWriteOps : Ops := { realOps with readRange := readCrashWrite }
noncomputable def tailCrashResizeOps : Ops := { realOps with readTail := tailCrashResize }

/-! ## They meet the posts on the disk alone -/

/-- `readPastPend` from an idle world: an error with the disk as it was. -/
theorem readPastPend_disk {w : World} (hi : w.pending = []) (b : Blob)
    (p : core.num.nonzero.NonZero U16) (off : U64) (len : Usize)
    (o : commonware_runtime.ReadOptions) :
    wp (call (readPastPend b p off len o))
      { ok := fun r w' => w'.disk = w.disk ∧ ∃ e, r = .Err e
        crash := fun w' => w'.disk = w.disk } w := by
  obtain ⟨w', hx, hd, -⟩ := issue_idle hi (.write b.id 0 #[9] false) rfl
  simp only [readPastPend, call, bind_assoc]
  rw [wp_bind, wp_issue_of_exec hx, Post.bind_ok]
  simp only [pure_bind, wp_pure]
  exact ⟨hd, _, rfl⟩

/-- `readPastPendRead` from an idle world: an error with the disk as it was. -/
theorem readPastPendRead_disk {w : World} (hi : w.pending = []) (b : Blob)
    (p : core.num.nonzero.NonZero U16) (off : U64) (len : Usize)
    (o : commonware_runtime.ReadOptions) :
    wp (call (readPastPendRead b p off len o))
      { ok := fun r w' => w'.disk = w.disk ∧ ∃ e, r = .Err e
        crash := fun w' => w'.disk = w.disk } w := by
  obtain ⟨w', hx, hd, -⟩ := issue_idle hi (.read b.id 0 20) rfl
  simp only [readPastPendRead, call, bind_assoc]
  rw [wp_bind, wp_issue_of_exec hx, Post.bind_ok]
  simp only [pure_bind, wp_pure]
  exact ⟨hd, _, rfl⟩

/-- `tailPastPend` from an idle world: an error with the disk as it was. -/
theorem tailPastPend_disk {w : World} (hi : w.pending = []) (b : Blob) (size : U64)
    (p : core.num.nonzero.NonZero U16) (len : Usize) (o : commonware_runtime.ReadOptions) :
    wp (call (tailPastPend b size p len o))
      { ok := fun r w' => w'.disk = w.disk ∧ ∃ e, r = .Err e
        crash := fun w' => w'.disk = w.disk } w := by
  obtain ⟨w', hx, hd, -⟩ := issue_idle hi (.write b.id 0 #[9] false) rfl
  simp only [tailPastPend, call, bind_assoc]
  rw [wp_bind, wp_issue_of_exec hx, Post.bind_ok]
  simp only [pure_bind, wp_pure]
  exact ⟨hd, _, rfl⟩

/-- `readCrashWrite` from an idle world: it never returns, and it dies with the disk as it
was. -/
theorem readCrashWrite_disk {w : World} (hi : w.pending = []) (b : Blob)
    (p : core.num.nonzero.NonZero U16) (off : U64) (len : Usize)
    (o : commonware_runtime.ReadOptions) :
    wp (call (readCrashWrite b p off len o))
      { ok := fun _ _ => False, crash := fun w' => w'.disk = w.disk } w := by
  obtain ⟨w', hx, hd, -⟩ := issue_idle hi (.write b.id 0 #[9] false) rfl
  simp only [readCrashWrite, call, bind_assoc]
  rw [wp_bind, wp_issue_of_exec hx, Post.bind_ok, wp_bind, wp_abort, Post.bind_crash]
  exact hd

/-- `tailCrashResize` from an idle world: it never returns, and it dies with the disk as it
was. -/
theorem tailCrashResize_disk
    {w : World} (hi : w.pending = []) (b : Blob) (size : U64)
    (p : core.num.nonzero.NonZero U16) (len : Usize) (o : commonware_runtime.ReadOptions) :
    wp (call (tailCrashResize b size p len o))
      { ok := fun _ _ => False, crash := fun w' => w'.disk = w.disk } w := by
  obtain ⟨w', hx, hd, -⟩ := issue_idle hi (.resize b.id 0) rfl
  simp only [tailCrashResize, call, bind_assoc]
  rw [wp_bind, wp_issue_of_exec hx, Post.bind_ok, wp_bind, wp_abort, Post.bind_crash]
  exact hd

/-! ## Refutations -/

/-- `readPastPend` leaves a write in flight for `[1, 4)` at `exR`, where `readPast_spec`
demands nothing in flight: no instance. -/
theorem readPastPend_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = readPastPendOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨hf, hp, hl, hpast, hpg⟩ := readPast_premises sp rfl rfl rfl rfl hc (fun _ => 0)
  have h := sp.readPast_spec exName exR ⟨0⟩ 20 _ ps8 1 3 exOpts hf hp hl hpast hpg
  obtain ⟨w', hx, -, hp'⟩ :=
    issue_idle hf.idle (.write (⟨0⟩ : Blob).id 0 #[9] false) rfl
  simp only [readPastPendOps, readPastPend, call, bind_assoc] at h
  rw [wp_bind, wp_issue_of_exec hx, Post.bind_ok] at h
  simp only [pure_bind, wp_pure] at h
  obtain ⟨-, hpend, -⟩ := h
  rw [hp', hf.idle] at hpend
  cases hpend

/-- `readPastPendRead` leaves a read in flight for `[1, 4)` at `exR`, where
`readPast_spec` demands nothing in flight: no instance. -/
theorem readPastPendRead_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = readPastPendReadOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨hf, hp, hl, hpast, hpg⟩ := readPast_premises sp rfl rfl rfl rfl hc (fun _ => 0)
  have h := sp.readPast_spec exName exR ⟨0⟩ 20 _ ps8 1 3 exOpts hf hp hl hpast hpg
  obtain ⟨w', hx, -, hp'⟩ := issue_idle hf.idle (.read (⟨0⟩ : Blob).id 0 20) rfl
  simp only [readPastPendReadOps, readPastPendRead, call, bind_assoc] at h
  rw [wp_bind, wp_issue_of_exec hx, Post.bind_ok] at h
  simp only [pure_bind, wp_pure] at h
  obtain ⟨-, hpend, -⟩ := h
  rw [hp', hf.idle] at hpend
  cases hpend

/-- `tailPastPend` leaves a write in flight for 4 bytes of `exR`, more than recovery keeps,
where `readTailPast_spec` demands nothing in flight: no instance. -/
theorem tailPastPend_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = tailPastPendOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨hf, hp, hpast, hpg⟩ := readTailPast_premises sp rfl rfl rfl rfl hc (fun _ => 0)
  have h := sp.readTailPast_spec exName exR ⟨0⟩ 20 _ ps8 4 exOpts hf hp hpast hpg
  obtain ⟨w', hx, -, hp'⟩ :=
    issue_idle hf.idle (.write (⟨0⟩ : Blob).id 0 #[9] false) rfl
  simp only [tailPastPendOps, tailPastPend, call, bind_assoc] at h
  rw [wp_bind, wp_issue_of_exec hx, Post.bind_ok] at h
  simp only [pure_bind, wp_pure] at h
  obtain ⟨-, hpend, -⟩ := h
  rw [hp', hf.idle] at hpend
  cases hpend

/-- `readCrashWrite` dies with a write of the blob in flight for `[0, 3)` at `exR`: a crash
there can leave the blob with the write applied, where `readRange_spec` demands no crash state
that the start does not have: no instance. -/
theorem readCrashWrite_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = readCrashWriteOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨hf, hp, hl, hl63, hin, -⟩ := readRange_premises sp rfl rfl rfl rfl hc (fun _ => 0)
  have h := sp.readRange_spec exName exR ⟨0⟩ 20 _ ps8 0 3 exOpts hf hp hl hl63 hin
  obtain ⟨w', hx, hd, hp'⟩ :=
    issue_idle hf.idle (.write (⟨0⟩ : Blob).id 0 #[9] false) rfl
  simp only [readCrashWriteOps, readCrashWrite, call, bind_assoc] at h
  rw [wp_bind, wp_issue_of_exec hx, Post.bind_ok, wp_bind, wp_abort, Post.bind_crash] at h
  obtain ⟨d, hcd, hn⟩ := adds_crash_state (mu := .write 0 #[9] false) hd hp'
    (fun f hh _ _ => ⟨fun _ => 0, Disk.interrupt_write_plain hh 0 #[9] false (by decide)
      (by unfold dataOffset fileMax; decide) _⟩) (by decide +kernel)
  exact hn (h.2 d hcd)

/-- `tailCrashResize` dies with a shrink of the blob to nothing in flight for the last 2 bytes
of `exR`: a crash there can leave the blob empty, where `readTail_spec` demands no crash state
that the start does not have: no instance. -/
theorem tailCrashResize_no_spec
    {ops : Ops} (sp : Spec ops) (hops : ops = tailCrashResizeOps)
    (hc : ∀ τ, sp.CacheOk (exCache ⟨0⟩) ((exWc exR).withTape τ)) : False := by
  subst hops
  obtain ⟨hf, hp, hl63, hl, hpg, -⟩ := readTail_premises sp rfl rfl rfl rfl hc (fun _ => 0)
  have h := sp.readTail_spec exName exR ⟨0⟩ 20 _ ps8 2 exOpts hf hp hl63 hl hpg
  obtain ⟨w', hx, hd, hp'⟩ := issue_idle hf.idle (.resize (⟨0⟩ : Blob).id 0) rfl
  simp only [tailCrashResizeOps, tailCrashResize, call, bind_assoc] at h
  rw [wp_bind, wp_issue_of_exec hx, Post.bind_ok, wp_bind, wp_abort, Post.bind_crash] at h
  obtain ⟨d, hcd, hn⟩ := adds_crash_state (mu := .resize 0) hd hp'
    (fun f hh hdur hlog => ⟨fun _ => 0, interrupt_resize_zero hh (by
      show 0 < (applyLog f.durable f.log).size
      rw [hlog, hdur]
      exact exR_size ▸ (by decide))⟩) (by decide +kernel)
  exact hn (h.2 d hcd)

end Commonware.Proofs.Interface.Paged.Real
