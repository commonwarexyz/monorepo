import Commonware.Core.TrustReport
import Commonware.Extracted.commonware_codec.Funs
import Commonware.Extracted.commonware_cryptography.Funs
import Commonware.Extracted.commonware_formatting.Funs
import Commonware.Extracted.commonware_runtime.Funs
import Commonware.Extracted.commonware_storage.Funs
import Commonware.Extracted.commonware_utils.Funs
import Commonware.Proofs.MetadataRealInitLoad
import Commonware.Proofs.PagedWriterScanJournal
import Commonware.Proofs.PagedWriterOpenScan
import Commonware.Proofs.Glue.PagedRead
import Commonware.Proofs.PagedReadWorld
import Commonware.Proofs.ArcBlob
import Commonware.Glue.ReadManyLaws
import Commonware.Glue.ReadLaws
import Commonware.Runtime.BlobErrorLaws
import Commonware.Runtime.ClosureLaws
import Commonware.Runtime.ErrorExactLaws
import Commonware.Runtime.ErrorLaws
import Commonware.Runtime.FrameSteps
import Commonware.Runtime.NamesLaws
import Commonware.Runtime.ReadTicketLaws
import Commonware.Runtime.StorageCrashLaws
import Commonware.Runtime.TapeLocal
import Commonware.Core.KernelSeal

/-!
# No read of the generated code overlaps a mutation of its blob

The contract of `Blob` lets a read that overlaps a write or resize of its blob observe
different stages of that mutation. The model reads the blob at one instant (`readView`). The
two agree on a read that no write or resize of its blob overlaps, and every read the
generated code issues is such a read wherever a theorem covers it:

```text
 rule     theorem a proof applies       premise at the issue       for the read's whole life
 idle     wp_read_at, wp_readAtFut      nothing is pending         the only request in flight
                                                                   (wp_read_at_alone)
 ticket   ReadTicket.of_issue           the blob is Steady, and    no write, resize or close
                                        the code until the reply   of the blob is pending
                                        spares the blob            (ReadTicket.quiet)
```

With no mutation of its blob in flight a read sees exactly the visible bytes
(`complete_read_quiet`). A read with a write of its own blob in flight has neither premise
(`rules_refuse_pending_write`), and a proof that applies a read rule there does not check
(the test at the end of this file).

`#check_read_sites` decides by what Lean records. It fails the build unless:

```text
 modules   every module under Commonware/Extracted on disk is imported here
 sites     readSites lists exactly the generated and directly written functions whose body
           calls a read method: read_at, read_at_buf, start_read_many or read_many of the
           Blob trait or of its impl for Arc<B>. An instance of Blob that only names the
           methods of its impl calls none
 theorem   the statement of the theorem of a site reaches the site through generated code
 rule      the proof of that theorem reaches one of readRules through theorems, unless the
           site calls only methods the model leaves uninterpreted (unmodelled)
```

A rule per site leaves a proof free to apply a rule to one read and take the reply of another
from the model itself. `#check_read_cones` closes that. It checks the cone of every
declaration, of any kind, of every module Lean numbers at or after the module of the model's
read (`mayRead`) and that imports generated code, whatever the module's name: an earlier
module cannot name the read, and a module without generated code states facts of the model
only, which the cone of any declaration that uses one holds. The roots are read off the
modules (`DeclWalk.declsFrom`), and the cone is every declaration they reach through what each
refers to (`DeclWalk.refsAll`: statements, proofs and bodies, also the value of an opaque
constant, constructors and recursors), of the modules `mayRead` accepts. It does not enter a
law of `quietReads`, the model's read (`Disk.completeRead`, `readView`) or a definition of
`readModelDefs`, the model's own users of the read. The check fails the build unless no
declaration of a cone

```text
 mentions   the model's read in its statement, proof or body (Lean records the constant)
 assumes    anything: it is an axiom
 unfolds    it: the kernel rejects it when the model's read is an axiom of the same type (the
            kernel check of Core/KernelSeal.lean), a theorem, definition or opaque constant by
            its value, any other kind by its type. Only a declaration that names the read, a
            law where the cone stops, or such a declaration of the cone can unfold it
            (reachRead), and each of them is checked. So a proof that computes a reply by rfl,
            decide or simp without naming the read fails, also inside an opaque constant
```

The check does not look inside a law. Its kind says why its claim holds of a read that overlaps
a mutation as well:

```text
 kind      the statement of the law                       checked by the shape (lawShape)
 rule      a read rule of the table above                 it is in readRules
 quiet     has the premise that no mutation of the blob   a premise mentions
           is in flight                                   Request.mutationOn
 alone     is about World.completion: the read is the     it mentions World.completion
           only request in flight                         and no read of the model else
 view      states the reply as readView of the requests   the conclusion mentions readView
           in flight, as the model defines it
 noReply   says nothing of the bytes of a reply: the      the conclusion names no reply of
           disk after it, an error, a length, the         read bytes (Reply.bytes (.Ok _))
           oracle answers it takes
```

It runs at the end of `Headlines.lean`, where every proof module is imported, with `stale`:
there a law other than a rule that no proof reaches fails too. It also runs here, over the
modules this file imports. The mutants of this file, with what Lean derives from them, are the only
declarations of the proofs it skips, and each must fail it: one names the read, one unfolds it
by name, one computes a reply by `rfl`, one by `decide +kernel`, one reads through a
definition, one hides a reply in the value of an opaque constant. A command adds an axiom and
an opaque constant of a proposition, each with a theorem that takes a reply from it, and fails
unless the check catches both. The library refuses both kinds anyway (Core/SorryGuard.lean).

`#check_read_sites` decides by what Lean records. The model leaves `read_at_buf` and
`read_many` uninterpreted (`read_at_buf_unmodelled`, `read_many_unmodelled`): a call of either
has no reply a proof can use, so no rule applies to it. The `Blob` impl of `Arc<B>` forwards
each read method to the blob the `Arc` holds (`ArcBlob`), so each forwarder is a site, and the
read it makes at the model blob is the read of the content.
-/

namespace Commonware.Proofs.ReadSites

open Lean Elab Command Commonware.TrustReport Commonware.BundleGuard

/-- The read methods of the impl of `Blob` for `Arc<B>`. -/
def implMethods : List Name :=
  [`commonware_runtime.Arc_Global.Blob.read_at, `commonware_runtime.Arc_Global.Blob.read_at_buf,
    `commonware_runtime.Arc_Global.Blob.start_read_many,
    `commonware_runtime.Arc_Global.Blob.read_many]

/-- The read methods of the `Blob` trait and of its impl for `Arc<B>`, as generated code calls
them. -/
def readMethods : List Name :=
  [`commonware_runtime.Blob.read_at, `commonware_runtime.Blob.read_at_buf,
    `commonware_runtime.Blob.start_read_many, `commonware_runtime.Blob.read_many] ++ implMethods

/-- The rules a read takes its reply from in a proof: idle reads, then started reads. -/
def readRules : List Name :=
  [`Commonware.Glue.wp_read_at, `Commonware.Glue.wp_readAtFut,
    `Commonware.Runtime.ReadTicket.of_issue]

/-- The read methods the model leaves uninterpreted. A site that calls only these needs no
rule. Each is an opaque pick of the model (`read_at_buf_unmodelled`, `read_many_unmodelled`). -/
def unmodelled : List Name :=
  [`commonware_runtime.Blob.read_at_buf, `commonware_runtime.Blob.read_many]

/-! ## The read methods of `Arc<B>` -/

section arc

open Commonware Commonware.Runtime Commonware.Glue

/-- The model leaves `Blob::read_at_buf` uninterpreted: its method is an opaque pick
(`Glue/Instances.lean`). This stops building when the model interprets it. -/
theorem read_at_buf_unmodelled {Impl1 : Type}
    [core.convert.Into Impl1 commonware_runtime.iobuf.bufs.IoBufsMut] :
    commonware_runtime.Blob.read_at_buf (Self := Blob) (Impl1 := Impl1) =
      Commonware.Std.Opaque.pick "Blob::read_at_buf is not modelled" := rfl

/-- The model leaves `Blob::read_many` uninterpreted: its instance keeps the class defaults, an
opaque pick at an uninterpreted type (`Glue/Instances.lean`). This stops building when the model
interprets it. -/
theorem read_many_unmodelled :
    commonware_runtime.Blob.read_many (Self := Blob) =
      Commonware.Std.Opaque.pick "Blob::read_many" := rfl

/--
`read_at` through a counted `Arc` of the model blob, awaited, is the read of the blob the
`Arc` holds (`ArcBlob.read_at_eq`), with the outcomes of `wp_readAtFut`. Premises: nothing in
flight, the world is fresh, the handle of the content is open, and the handles `hs` are
valid. Outcomes: a crash at the cut of the read, an error of the model, or a new buffer that
shows the bytes read. Never a panic or a divergence.
-/
theorem wp_arc_read_at {w : World} (hi : w.pending = []) (hf : w.Fresh) {a : Std.Arc Blob}
    (hh : w.disk.handle? a.val.id ≠ none) (off : U64) (len : Usize)
    (o : commonware_runtime.ReadOptions) {hs : List Buf.Handle} (hb : Buf.Bufs w hs)
    {Q : Post (RRes commonware_runtime.iobuf.bufs.IoBufsMut)}
    (hcrash : w.tape w.pos = 1 → Q.crash (w.cutAt (.read a.val.id off.toNat len.val.toNat)))
    (herr : w.tape w.pos ≠ 1 → ∀ e,
      (w.completion (.read a.val.id off.toNat len.val.toNat)).1 = .bytes (.Err e) →
      Q.ok (.Err (ofModel e)) (w.after (.read a.val.id off.toNat len.val.toNat)))
    (hok : w.tape w.pos ≠ 1 → ∀ bytes,
      (w.completion (.read a.val.id off.toNat len.val.toNat)).1 = .bytes (.Ok bytes) →
      ∀ y w', Buf.Bufs w' (.muts y :: hs) → Buf.view w' (.muts y) = some bytes →
        Buf.Stays [] (w.after (.read a.val.id off.toNat len.val.toNat)) w' →
        Buf.FootFrom [] (w.after (.read a.val.id off.toNat len.val.toNat)) w' [.muts y] →
        Buf.Keeps (Buf.foot (w.after (.read a.val.id off.toNat len.val.toNat)) hs)
          (w.after (.read a.val.id off.toNat len.val.toNat)) w' →
        Buf.Unmoved hs (w.after (.read a.val.id off.toNat len.val.toNat)) w' →
        Q.ok (.Ok y) w') :
    wp (do
      let fut ← commonware_runtime.Blob.read_at a off len o
      Future.await fut) Q w := by
  rw [ArcBlob.read_at_eq, blob_read_at_world, pure_bind]
  exact wp_readAtFut hi hf hh off len hb hcrash herr hok

/--
`start_read_many` through a counted `Arc` of the model blob, awaited, on a steady blob: the
reads of the blob the `Arc` holds (`ArcBlob.start_read_many_eq`). It returns the handle of
tickets whose invariant holds from here on, and the blob stays steady with the same bytes.
Premises: the tickets of the world are well formed, the content's blob is `Steady` with bytes
`v0`, and the ranges share one buffer (`batchFits`: one range, or at most `isize::MAX` bytes in
all). Outcomes: Ok as said. Never a panic, a crash or a divergence.
-/
theorem wp_arc_start_read_many {w : World} {v0 : Bytes} (a : Std.Arc Blob)
    (ranges : Array (U64 × Usize)) (o : commonware_runtime.ReadOptions)
    (hf : batchFits (rangesOf ranges) = true) (ht : w.TicketsOk) (hs : Steady a.val.id v0 w) :
    wp (do
        let fut ← commonware_runtime.Blob.start_read_many a ranges o
        Future.await fut)
      { ok := fun h w' => ∃ ts k, h = readsHandle k ts ∧ w'.TicketsOk ∧ Steady a.val.id v0 w' ∧
          ReadTickets ts a.val.id (rangesOf ranges) v0 w' } w := by
  rw [ArcBlob.start_read_many_eq, blob_start_read_many_await a.val ranges o hf, wp_bind]
  refine wp_mono (wp_startReadTickets a.val (rangesOf ranges) ht hs) ?_ id (fun _ h => h) id
  rintro x w1 ⟨ht1, hs1, hts⟩
  simp only [Post.bind_ok, wp_pure]
  exact ⟨x.1, x.2, rfl, ht1, hs1, hts⟩

end arc

/-- Every read site of the generated code with the theorem that covers it. -/
def readSites : List (Name × Name) := [
  (`commonware_storage.metadata.storage.Inner.load.closure_0,
    `Commonware.Proofs.Metadata.Real.load_spec_v),
  (`commonware_runtime.utils.buffer.paged.writer.Writer.recoverable_prefix_len_at_most.closure_0,
    `Commonware.Proofs.PagedScan.scan_spec),
  (`commonware_runtime.utils.buffer.paged.writer.Writer_Append.read_last_valid_page.closure_0,
    `Commonware.Proofs.PagedOpen.read_last_valid_page_spec),
  (`commonware_runtime.utils.buffer.paged.get_page_with_checksum_from_blob.closure_0,
    `Commonware.Proofs.Glue.Laws.get_page_spec),
  (`commonware_runtime.utils.buffer.paged.read.PageReader.start_batch.closure_0,
    `Commonware.Proofs.PagedRead.wp_start_batch),
  (`commonware_runtime.Arc_Global.Blob.read_at, `Commonware.Proofs.ReadSites.wp_arc_read_at),
  (`commonware_runtime.Arc_Global.Blob.start_read_many,
    `Commonware.Proofs.ReadSites.wp_arc_start_read_many),
  (`commonware_runtime.Arc_Global.Blob.read_at_buf, `Commonware.Proofs.ArcBlob.read_at_buf_eq),
  (`commonware_runtime.Arc_Global.Blob.read_many, `Commonware.Proofs.ArcBlob.read_many_eq)]

/-- The modules under `Commonware/Extracted` on disk. The build runs in `verification/lean`. -/
def extractedOnDisk : IO (Array Name) := do
  let dir : System.FilePath := "Commonware" / "Extracted"
  unless ← dir.isDir do
    throw <| IO.userError s!"{dir} is no directory here: the check runs in verification/lean"
  let mut out := #[]
  for path in ← System.FilePath.walkDir dir do
    unless path.extension == some "lean" do continue
    out := out.push <| (path.withExtension "").components.foldl (fun n s => Name.str n s) .anonymous
  return out

/-- An instance of `Blob` whose value names only read methods of its impl: it calls none. -/
def namesImpl (ci : ConstantInfo) (used : Array Name) : Bool :=
  ci.type.getForallBody.getAppFn.constName? == some `commonware_runtime.Blob &&
    (used.filter readMethods.contains).all implMethods.contains

/-- The generated and directly written functions whose body calls a read method. -/
def readCalls (env : Environment) : NameSet := Id.run do
  let mut out : NameSet := {}
  for h : i in [0:env.header.moduleNames.size] do
    let layer := layerOf env.header.moduleNames[i]
    unless layer == .generated || layer == .direct do continue
    let some data := env.header.moduleData[i]? | continue
    for c in data.constNames do
      let some ci := env.find? c | continue
      let some value := (match ci with
        | .defnInfo v => some v.value
        | .opaqueInfo v => some v.value
        | _ => none) | continue
      let used := value.getUsedConstants
      if used.any readMethods.contains && !namesImpl ci used then out := out.insert c
  return out

/-- The model's read. A theorem that mentions one of these is a law of `quietReads`. -/
def readModel : List Name := [`Commonware.Runtime.Disk.completeRead, `Commonware.Runtime.readView]

/-- The number of the first module that can name the model's read: the module of the read. -/
def readStart (env : Environment) : Nat :=
  (readModel.map (DeclWalk.indexOf env)).min?.getD env.header.moduleNames.size

/-- The declaration belongs to a module that can name the model's read: the module of the read
or one Lean numbers after it (`DeclWalk.indexOf`). A declaration of an earlier module can
neither name nor unfold the read, whatever its kind or module. -/
def mayRead (env : Environment) (c : Name) : Bool :=
  DeclWalk.indexOf env c ≥ readStart env

/-- A theorem that a cone of #check_read_sites reads: one of a module that can name the
model's read (`mayRead`), whatever the module's name, other than a rule. A theorem of an
earlier module cannot reach a rule. -/
def isProofStep (env : Environment) (c : Name) : Bool :=
  env.find? c matches some (.thmInfo _) && !readRules.contains c && mayRead env c

/-- `#check_read_sites` checks `readSites` against what Lean records, see the module doc. -/
elab "#check_read_sites" : command => do
  let env ← getEnv
  let onDisk ← extractedOnDisk
  if onDisk.isEmpty then throwError "no module under Commonware/Extracted on disk"
  for m in onDisk do
    unless env.header.moduleNames.contains m do
      throwError "{m} is on disk and not imported by this file: import it"
  for (m, thm) in [(`commonware_runtime.Blob.read_at_buf, `read_at_buf_unmodelled),
      (`commonware_runtime.Blob.read_many, `read_many_unmodelled)] do
    unless env.contains (`Commonware.Proofs.ReadSites ++ thm) do
      throwError "{m} is listed in unmodelled without the theorem {thm} that it is uninterpreted"
  for r in readRules do
    unless env.contains r do throwError "readRules names {r}, which does not exist"
  for m in unmodelled do
    unless readMethods.contains m do throwError "unmodelled names {m}, which is no read method"
  let calls := readCalls env
  for c in calls do
    unless readSites.any (·.1 == c) do
      throwError "{c} calls a read method of Blob and has no entry in readSites"
  for (site, thm) in readSites do
    unless calls.contains site do
      throwError "readSites names {site}, which calls no read method of Blob"
    let some (.thmInfo v) := env.find? thm
      | throwError "readSites names {thm} for {site}, which is no theorem"
    let reach := closure env false (fun c => layerOf (moduleOf env c) == .generated)
      v.type.getUsedConstants
    unless reach.contains site do
      throwError "the statement of {thm} does not reach {site}"
    let cone := closure env true (isProofStep env) #[thm]
    let some (.defnInfo s) := env.find? site | throwError "{site} is no definition"
    let uninterpreted := (s.value.getUsedConstants.filter readMethods.contains).all
      unmodelled.contains
    unless uninterpreted || readRules.any cone.contains do
      throwError "the proof of {thm} uses no rule of readRules for {site}"

#check_read_sites

/-! ## The laws a proof may take a read from -/

/-- Why the claim of a law of `quietReads` holds of a read that overlaps a mutation as well. -/
inductive ReadKind where
  /-- A rule of `readRules`. -/
  | rule
  /-- The statement has the premise that no mutation of the blob is in flight. -/
  | quiet
  /-- The statement is about `World.completion`: the read is the only request in flight. -/
  | alone
  /-- The statement gives the reply as `readView` of the requests in flight, as the model
  defines it. -/
  | view
  /-- The statement says nothing of the bytes of a reply: the disk after the read, an error, a
  length, the oracle answers the read takes. -/
  | noReply
  deriving BEq

/-- The name of the private declaration `n` of module `m`. -/
def priv (m n : Name) : Name := .num (`_private ++ m) 0 ++ n

/-- The laws a proof may use that mention the model's read, each with its kind. -/
def quietReads : List (Name × ReadKind) := [
  (`Commonware.Glue.wp_read_at, .rule), (`Commonware.Glue.wp_readAtFut, .rule),
  (`Commonware.Runtime.ReadTicket.of_issue, .rule),
  (`Commonware.Runtime.readView_of_quiet, .quiet),
  (`Commonware.Runtime.complete_read_result, .quiet),
  (`Commonware.Runtime.complete_read_ok, .quiet),
  (`Commonware.Glue.completion_read_ok, .alone),
  (`Commonware.Glue.completion_read_err, .alone),
  (priv `Commonware.Runtime.BlobLaws `Commonware.Runtime.read_ok_data, .view),
  -- The disk after a read, the same for any requests in flight.
  (`Commonware.Runtime.complete_read_disk, .noReply),
  (`Commonware.Runtime.Disk.complete_evolves, .noReply),
  (`Commonware.Runtime.Disk.complete_sim, .noReply),
  (`Commonware.Runtime.Disk.linksAgree_complete, .noReply),
  (priv `Commonware.Runtime.NamesLaws `Commonware.Runtime.ev_complete, .noReply),
  -- The same result for oracles that agree on the answers the read takes.
  (`Commonware.Runtime.Disk.completeRead_local, .noReply),
  (`Commonware.Runtime.readView_local, .noReply),
  -- Errors and lengths, decided before the view is taken.
  (`Commonware.Runtime.complete_invalidHandle, .noReply),
  (`Commonware.Runtime.Disk.completeRead_error, .noReply),
  (`Commonware.Runtime.read_offsetOverflow, .noReply),
  (`Commonware.Runtime.read_ok_len, .noReply),
  (`Commonware.Runtime.read_ok_size, .noReply),
  -- An open of a blob that is open already: no read.
  (`Commonware.Runtime.complete_blobAlreadyOpen, .noReply)]

/-- The definitions of the model that mention its read: `Disk.complete` takes a request to its
completion and hands a read to `Disk.completeRead`. A cone does not enter them. -/
def readModelDefs : List Name := [`Commonware.Runtime.Disk.complete]

/-- The declarations of this file that must fail `#check_read_cones`, and the only ones it
skips. -/
def readMutants : List Name :=
  [`Commonware.Proofs.ReadSites.Mutant.names, `Commonware.Proofs.ReadSites.Mutant.unfolds,
    `Commonware.Proofs.ReadSites.Mutant.computes, `Commonware.Proofs.ReadSites.Mutant.decides,
    `Commonware.Proofs.ReadSites.Mutant.wrapRead, `Commonware.Proofs.ReadSites.Mutant.wraps,
    `Commonware.Proofs.ReadSites.Mutant.hides, `Commonware.Proofs.ReadSites.Mutant.unpacks]

/-- What a declaration names, of every kind: its statement, its proof or body (also of an
opaque constant), the constructors of an inductive type, the type of a constructor and the
types and rules of a recursor (`DeclWalk.refsAll`). -/
def refsOf (ci : ConstantInfo) : Array Name := DeclWalk.refsAll ci

/-- Where a cone stops: the laws of `quietReads`, the model's read and `readModelDefs`. -/
def readStops : NameSet :=
  (quietReads.map (·.1) ++ readModel ++ readModelDefs).foldl (·.insert ·) {}

/-- The modules that import generated code, directly or through others, by module index
(`DeclWalk.importsAny`). -/
def importsGenerated (env : Environment) : Array Bool × Bool :=
  DeclWalk.importsAny env DeclWalk.isGeneratedModule

/-- A declaration that `#check_read_cones` checks: one of a module that can name the model's
read (`mayRead`) and that imports generated code (`gen`, from `importsGenerated`), other than a
law where the cones stop and the mutants of this file. -/
def isReadRoot (env : Environment) (gen : Array Bool × Bool) (c : Name) : Bool :=
  mayRead env c && DeclWalk.declImports env gen c && !readStops.contains c &&
    !readMutants.contains (ownerOf env c)

/-- The cones of `roots`: every declaration, of any kind and any module, that the roots reach
through statements, proofs and bodies (also of opaque constants), constructors and recursors,
without entering `stop` or a declaration that `mayRead` rejects. Each with the first root it
was reached from. -/
def coneOf (env : Environment) (stop : NameSet) (roots : Array Name) : Array (Name × Name) :=
    Id.run do
  let mut seen : NameSet := {}
  let mut out := #[]
  let mut stack : Array (Name × Name) := roots.map fun r => (r, r)
  repeat
    let some (c, r) := stack.back? | break
    stack := stack.pop
    if seen.contains c || stop.contains c then continue
    seen := seen.insert c
    unless mayRead env c do continue
    let some ci := env.find? c | continue
    out := out.push (c, r)
    for d in refsOf ci do
      unless seen.contains d do stack := stack.push (d, r)
  return out

/-- The read cones of `roots`: `coneOf` that stops at `readStops`. -/
def readCone (env : Environment) (roots : Array Name) : Array (Name × Name) :=
  coneOf env readStops roots

/-- The declarations of a cone that mention the model's read, and its axioms, each with its root.
An axiom assumes its statement, so the check cannot see whether it states a reply. -/
def readOffenders (env : Environment) (cone : Array (Name × Name)) : Array (Name × Name) :=
  cone.filter fun (c, _) => (env.find? c).any fun ci =>
    ci matches .axiomInfo _ || (refsOf ci).any readModel.contains

/-- The declarations of a cone through which the kernel can reach the model's read: those that
name the read or a declaration the cone stops at, and those that name another such declaration
of the cone. Only these can need the read unfolded. -/
def reachRead (env : Environment) (cone : Array (Name × Name)) : NameSet := Id.run do
  let inCone : NameSet := cone.foldl (fun s (c, _) => s.insert c) {}
  let mut users : Std.HashMap Name (Array Name) := {}
  let mut out : NameSet := {}
  let mut work := #[]
  for (c, _) in cone do
    let some ci := env.find? c | continue
    for d in refsOf ci do
      if readStops.contains d then
        unless out.contains c do
          out := out.insert c
          work := work.push c
      else if inCone.contains d then users := users.insert d ((users.getD d #[]).push c)
  repeat
    let some c := work.back? | break
    work := work.pop
    for u in users.getD c #[] do
      unless out.contains u do
        out := out.insert u
        work := work.push u
  return out

/-- The declarations of a cone that unfold the model's read without naming it: those of
`reachRead` that the kernel rejects when `Disk.completeRead` and `readView` are axioms of the
same type (`Commonware.KernelSeal.sealedKernel`). A theorem, a definition or an opaque constant
is checked by its value, any other kind by its type (`Commonware.KernelSeal.kernelVerdict`).
Each with its root and why the kernel rejects it. -/
def readUnfolders (env : Environment) (cone : Array (Name × Name)) :
    IO (Array (Name × Name × String)) := do
  let ops ← match Commonware.KernelSeal.kernelOps env with
    | .ok ops => pure ops
    | .error e => throw <| IO.userError s!"the read seal cannot build a kernel environment: {e}"
  let ke := Commonware.KernelSeal.sealedKernel ops (← mkEmptyEnvironment).toKernelEnv env
    (readModel.foldl (·.insert ·) {})
  for s in readModel do
    unless (ke.find? s) matches some (.axiomInfo _) do
      throw <| IO.userError s!"the read seal did not replace {s} by an axiom"
  let reach := reachRead env cone
  let targets := cone.filterMap fun (c, _) =>
    if reach.contains c then (env.find? c).map (c, ·) else none
  let rootOf : NameMap Name := cone.foldl (fun m (c, r) => m.insert c r) {}
  let broken ← Commonware.KernelSeal.verdicts ke targets
  return broken.map fun (c, why) => (c, (rootOf.find? c).getD c, why)

/-- The premises and the conclusion of a statement. -/
def telescope : Expr → Array Expr × Expr
  | .forallE _ d b _ => let (ps, c) := telescope b; (#[d] ++ ps, c)
  | .mdata _ b => telescope b
  | e => (#[], e)

/-- The statement of a law of `quietReads` has the shape of its kind: the premise that no
mutation is in flight (quiet), a statement that takes the reply from `World.completion` and
names the model's read nowhere else (alone), a conclusion about `readView` (view), and for a
law that says nothing of the bytes of a reply a conclusion that names no reply of read bytes
(`Reply.bytes (.Ok _)`). A rule is checked against `readRules`. -/
def lawShape (k : ReadKind) (type : Expr) : Bool :=
  let (ps, c) := telescope type
  let inPremise (n : Name) := ps.any (·.getUsedConstants.contains n)
  let inConcl (n : Name) := c.getUsedConstants.contains n
  match k with
  | .rule => false
  | .quiet => inPremise `Commonware.Runtime.Request.mutationOn
  | .alone => (inPremise `World.completion || inConcl `World.completion) &&
      !(readModel ++ readModelDefs).any fun n => inConcl n || inPremise n
  | .view => inConcl `Commonware.Runtime.readView
  | .noReply => (c.find? fun e =>
      e.isAppOfArity `Commonware.Runtime.Reply.bytes 1 &&
        match e.appArg!.getAppFn with
        | .const n _ => n.getString! == "Ok"
        | _ => false).isNone

/-- `#check_read_cones` checks every declaration that can name the model's read against
`quietReads`, see the module doc. With `stale` a law other than a rule that no checked
declaration reaches fails too. -/
elab "#check_read_cones" stale:(&" stale")? : command => do
  let env ← getEnv
  for (n, k) in quietReads do
    let some ci := env.find? n | throwError "quietReads names {n}, which does not exist"
    unless lawShape k ci.type || (k == .rule && readRules.contains n) do
      throwError "the statement of {n} does not have the shape of its kind"
  for d in readModelDefs do
    let some ci@(.defnInfo _) := env.find? d
      | throwError "readModelDefs names {d}, which is no definition"
    unless (refsOf ci).any readModel.contains do
      throwError "readModelDefs names {d}, which does not mention the model's read"
    unless [Layer.direct, .core].contains (layerOf (moduleOf env d)) do
      throwError "readModelDefs names {d}, which is not part of the model"
  for m in readMutants do
    unless env.contains m do throwError "readMutants names {m}, which does not exist"
    let cone := readCone env #[m]
    if (readOffenders env cone).isEmpty && (← readUnfolders env cone).isEmpty then
      throwError "the mutant {m} passes #check_read_cones"
  -- Every declaration that can name the model's read and generated code is a root, of any
  -- kind and module. One that cannot name generated code is a fact of the model, and a root
  -- that uses it reaches it in its cone.
  let gen := importsGenerated env
  let roots := (DeclWalk.declsFrom env (readStart env)).filter (isReadRoot env gen)
  unless roots.any (fun c => layerOf (moduleOf env c) != .proofs) do
    throwError "the roots of #check_read_cones hold no declaration outside the proofs"
  let cone := readCone env roots
  let bad := readOffenders env cone
  unless bad.isEmpty do
    let shown := (bad.extract 0 5).toList.map fun (c, r) => s!"{c} (from {r})"
    throwError "{bad.size} declarations mention Disk.completeRead or readView and are no law of \
      quietReads, or are axioms: {shown}"
  let unfolds ← readUnfolders env cone
  unless unfolds.isEmpty do
    let shown := (unfolds.extract 0 5).toList.map fun (c, r, why) => s!"{c} (from {r}): {why}"
    throwError "{unfolds.size} declarations unfold Disk.completeRead or readView without naming \
      them and are no law of quietReads: {shown}"
  if stale.isSome then
    let reach : NameSet := (coneOf env {} roots).foldl (fun s (c, _) => s.insert c) {}
    for (n, k) in quietReads do
      unless k == .rule || reach.contains n do
        throwError "quietReads names {n}, which no theorem of the proofs reaches"

open Commonware Commonware.Runtime

/-! ## A read with a write of its blob in flight -/

/--
A caller that started a write of blob `b` and did not await it has no rule to read `b`:
the world is not idle and the blob is not steady. Premises: the write was issued on an idle
world and wrote at least one byte or was a resize. Pure: no outcomes.
-/
theorem rules_refuse_pending_write {w w' : World} (hi : w.pending = []) {r : Request}
    {b : Blob} (hr : r.logs? = some b.id) {t : Nat} (hx : w.exec (.issue r) = .next t w')
    (v0 : Bytes) : w'.pending ≠ [] ∧ ¬ Steady b.id v0 w' := by
  rw [World.exec_issue_idle hi r (by cases r <;> simp_all [Request.logs?])] at hx
  cases hx
  exact ⟨(fun h => nomatch h), Steady.not_of_pending hr ⟨_, List.mem_singleton_self _, rfl⟩⟩

/-
A proof about a caller that reads blob `b` while its own write of `b` is pending does not
check: the idle rule needs the world of the read to have nothing pending, and that world has
the write (`rules_refuse_pending_write`).
-/
/--
error: Application type mismatch: The argument
  hi
has type
  w.pending = []
but is expected to have type
  w'.pending = []
in the application
  Glue.wp_read_at hi
---
error: unsolved goals
w w' : World
t : Nat
hi : w.pending = []
hf : w.Fresh
b : Blob
hh : w.disk.handle? b.id ≠ none
bytes : Bytes
off len : Nat
Q : Post (Res Bytes)
hx : World.exec (Eff.issue (Request.write b.id 0 bytes false)) w = Exec.next t w'
⊢ wp (b.read_at off len) Q w'
-/
#guard_msgs in
example {w w' : World} {t : Nat} (hi : w.pending = []) (hf : w.Fresh) {b : Blob}
    (hh : w.disk.handle? b.id ≠ none) (bytes : Bytes) (off len : Nat) (Q : Post (Res Bytes))
    (hx : w.exec (.issue (.write b.id 0 bytes false)) = .next t w') :
    wp (do let _ ← M.issue (.write b.id 0 bytes false); b.read_at off len) Q w := by
  rw [wp_bind, wp_issue_of_exec hx, Post.bind_ok, Glue.wp_read_at (w := w') hi hf hh]


/-! ## Mutants of `#check_read_cones` -/

namespace Mutant

/-- Names the model's read in its statement. -/
theorem names (d : Disk) (id : Nat) (inflight : List Request) (c : Nat → Nat) :
    d.completeRead id 0 0 none inflight c = d.completeRead id 0 0 none inflight c := rfl

/-- Unfolds the model's read in its proof, next to a read rule it never applies. -/
theorem unfolds (d : Disk) (id off len mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    (d.complete (.read id off len) mark fate inflight choice).2.1 = d := by
  have _rule := @Glue.wp_read_at
  simp only [Disk.complete, Disk.completeRead]
  repeat' split
  all_goals rfl

/-- A disk with one blob whose visible bytes are `[1, 2]`. -/
def disk : Disk :=
  ⟨[{ name := some ⟨"p", #[1]⟩, version := some 0, durable := #[1, 2], log := [], base := 2,
      link := .settled, tentative := false, lease := .held }], ["p"]⟩

/-- Computes by `rfl` the reply of a read with a write of its blob in flight, without naming
the read. -/
theorem computes :
    (disk.complete (.read 0 0 2) 0 none [.write 0 0 #[9, 9] false] (fun _ => 0)).1 =
      .bytes (.Ok #[1, 2]) := rfl

/-- Computes the same reply by `decide +kernel`, which only the kernel reduces. -/
theorem decides :
    (disk.complete (.read 0 0 2) 0 none [.write 0 0 #[9, 9] false] (fun _ => 0)).1 =
      .bytes (.Ok #[1, 2]) := by decide +kernel

/-- A definition of the proofs that wraps the model's read. -/
def wrapRead (d : Disk) (id : Nat) (inflight : List Request) (c : Nat → Nat) :=
  d.completeRead id 0 0 none inflight c

/-- Names only the wrapper of the model's read. -/
theorem wraps (d : Disk) (id : Nat) (inflight : List Request) (c : Nat → Nat) :
    wrapRead d id inflight c = wrapRead d id inflight c := rfl

/-- Hides the reply of `computes` in the value of an opaque constant whose type carries it. -/
opaque hides : {_u : Unit // (disk.complete (.read 0 0 2) 0 none [.write 0 0 #[9, 9] false]
    (fun _ => 0)).1 = .bytes (.Ok #[1, 2])} := ⟨(), rfl⟩

/-- Takes the reply from `hides`, naming neither the read nor a computation of it. -/
theorem unpacks :
    (disk.complete (.read 0 0 2) 0 none [.write 0 0 #[9, 9] false] (fun _ => 0)).1 =
      .bytes (.Ok #[1, 2]) := hides.property

end Mutant

/-
An axiom and an opaque constant of a proposition, each with a theorem that takes the reply of
`Mutant.computes` from it. The library declares neither kind (Core/SorryGuard.lean), so they
are added here and removed again in the same command. The cone check must catch both.
-/
run_cmd do
  let computes ← getConstInfo `Commonware.Proofs.ReadSites.Mutant.computes
  let some proof := computes.value? (allowOpaque := true)
    | throwError "Mutant.computes has no proof"
  let base := `Commonware.Proofs.ReadSites.Mutant.probe
  let caught ← withoutModifyingEnv do
    liftCoreM do
      let ty := computes.type
      addDecl (.opaqueDecl ⟨⟨base ++ `hidden, [], ty⟩, proof, false, [base ++ `hidden]⟩)
      addDecl (.axiomDecl ⟨⟨base ++ `assumed, [], ty⟩, false⟩)
      for k in [`hidden, `assumed] do
        addDecl (.thmDecl ⟨⟨base ++ k ++ `use, [], ty⟩, .const (base ++ k) [],
          [base ++ k ++ `use]⟩)
    let env ← getEnv
    [`hidden, `assumed].mapM fun k => do
      let cone := readCone env #[base ++ k ++ `use]
      let unfolds ← readUnfolders env cone
      return (k, !(readOffenders env cone).isEmpty || !unfolds.isEmpty)
  for (k, ok) in caught do
    unless ok do throwError "a theorem that takes a reply from the {k} one passes #check_read_cones"

#check_read_cones

end Commonware.Proofs.ReadSites
