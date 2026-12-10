import Commonware.Proofs.Headlines
import Commonware.Core.BundleWalkTest
import Commonware.Core.DocMentionsTest
import Commonware.Core.CellExample
import Commonware.Core.DynFutTests
import Commonware.Core.Example
import Commonware.Core.FieldDefaultsCheck
import Commonware.Core.FixLaws
import Commonware.Core.LockPoll
import Commonware.Core.MarkFreeCheck
import Commonware.Core.ModelDropsTest
import Commonware.Core.PollDepTests
import Commonware.Core.PollJoinTests
import Commonware.Core.PollMarks
import Commonware.Core.PollUnwindTests
import Commonware.Core.PollSpentTests
import Commonware.Core.PollTests
import Commonware.Core.PositionalCheckTest
import Commonware.Core.FieldTableTest
import Commonware.Core.ProgressLeavesTest
import Commonware.Core.RawCounterexamples
import Commonware.Core.SelectOrderTests
import Commonware.Core.SorryGuardCheck
import Commonware.Core.StatusRender
import Commonware.Core.SyncExample
import Commonware.Core.UniqueInstancesTest
import Commonware.Core.UnwindLaws
import Commonware.Core.UnwindTests
import Commonware.Core.PanicStateTests
import Commonware.Core.WakeTests
import Commonware.Core.WeakForkTests
import Commonware.Core.WeakGenC
import Commonware.Core.WeakGenD
import Commonware.Core.WeakGenK
import Commonware.Core.WeakGenR
import Commonware.Core.WeakGenS
import Commonware.Core.WeakGenT
import Commonware.Core.WeakLitmus
import Commonware.Core.WeakRC11Audit
import Commonware.Core.WeakRC11Owner
import Commonware.Core.WeakTransferTests
import Commonware.Differential.Async
import Commonware.Differential.Clauses
import Commonware.Differential.ClausesCheck
import Commonware.Differential.ClausesPage
import Commonware.Differential.Executed
import Commonware.Differential.Forward
import Commonware.Differential.HandleColl
import Commonware.Differential.IoBufCases
import Commonware.Differential.JoinColl
import Commonware.Differential.Replay
import Commonware.Differential.StdColl
import Commonware.Runtime.CrashRunGap
import Commonware.Runtime.FrameOpenLaws
import Commonware.Runtime.RemovedLaws
import Commonware.Std.ArcRG
import Commonware.Std.ArcTests
import Commonware.Core.RawConcTargets
import Commonware.Core.DepCode
import Commonware.Std.BytesAdapters
import Commonware.Std.BytesMutRaw
import Commonware.Std.VecDrain
import Commonware.Std.VecClone
import Commonware.Std.DropTests
import Commonware.Std.DropSliceLaws
import Commonware.Std.DynFut
import Commonware.Std.HandleDropTests
import Commonware.Std.HandleTests
import Commonware.Std.IterExtendTests
import Commonware.Std.IterPinnedTests
import Commonware.Std.IterRefTests
import Commonware.Std.InventoryTests
import Commonware.Std.ModelShapesAll
import Commonware.Std.ModelShapesTest
import Commonware.Std.ModelTests
import Commonware.Std.RawDrops
import Commonware.Std.TryJoinAllDropTests
import Commonware.Std.UninitView
import Commonware.Std.UnwindModelTests
import Commonware.LawProof.OwnerDropsTests
import Commonware.Std.StdImplTests
import Commonware.Std.FlattenTests
import Commonware.Core.DepCodeTests
import Commonware.Std.VecBufMut

/-!
# The checks of the whole library

Every module of the library builds, and the sorry guard and the positional check run on each
as it builds (Core/SorryGuard.lean). The checks that read declarations across modules see the
modules the file that runs them imports. This module imports every module of the library but
those that `unreadModules` of Core/TrustPage.lean lists with why, which TRUST.md prints, and runs
them over all of it:

```text
 #check_modules      every module on disk is imported here or listed in unreadModules, and
                     each entry names such a module
 #check_read_cones   no declaration takes a read from the model but through a law of
                     quietReads (Proofs/ReadSites.lean)
 #check_bundle_uses  every use of a marked bundle passes the rule of the bundle guard
                     (Core/BundleCheck.lean)
 #check_model_drops  no hand model drops a value of a type its caller chooses with the
                     fallback destructor (Core/ExtractedGuard.lean)
 #check_unique_instances
                     no two instances of a class of the models meet one goal, so the order
                     of the imports chooses no instance (Core/ExtractedGuard.lean)
 #status_page        writes or checks ../STATUS.md from the entries of #headlines and the
                     differential std suite (Core/StatusRender.lean)
 #check_doc_mentions every file, key of targets.toml, declaration and section of DESIGN.md
                     that README.md, DESIGN.md and TRUST.md name exists (Core/DocMentions.lean)
 #check_clause_counts
                     README.md counts the stated clauses that no case judges as the rows of
                     Differential/Clauses.lean do (Differential/ClausesPage.lean)
 #check_open_classes every class that the generated files name as open or of the models is
                     taken from Lean's search by one of them (Core/ExtractedGuard.lean)
 #interface_statements_all
                     what a statement of Proofs/Interface means reaches only generated code
                     that rustc exports, the vocabulary and the runtime boundary
                     (Core/InterfaceGuard.lean)
 #check_progress_leaves
                     the definitions that write a yield, where a run goes on without a wake
                     from outside the task, and the models that reach one at any depth, are
                     the listed ones (Core/ProgressLeaves.lean)
```

Proofs/Headlines.lean runs the read cones over the proofs with `stale`, and the registry runs
the bundle check with its report. The differential harnesses run the generated code on
concrete inputs, so only this module imports them.
-/

#check_modules

#check_read_cones

#check_bundle_uses

#check_model_drops

#check_unique_instances

#status_page

#check_doc_mentions "../README.md" "../DESIGN.md" "../TRUST.md"
#check_clause_counts "../README.md"
#check_doc_parts "../README.md" Commonware.Prog Commonware.Mark Commonware.Eff Commonware.TaskOp
  World Commonware.Post
#check_open_classes

#interface_statements_all

#check_progress_leaves commonware_runtime.utils.handle.Handle.coopYield
  commonware_runtime.utils.handle.Handle.readyFut commonware_runtime.utils.handle.Handle.ready
  Commonware.LawProof.yieldUnit
