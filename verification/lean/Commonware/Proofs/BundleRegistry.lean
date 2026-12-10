import Commonware.Core.BundleCheck
import Commonware.Core.TrustReport
import Commonware.Glue.BusyOps
import Commonware.Glue.Closure
import Commonware.Glue.CrashRunOps
import Commonware.Glue.CrashStep
import Commonware.Glue.Destructors
import Commonware.Glue.Drop
import Commonware.Glue.ErrorConv
import Commonware.Glue.Fresh
import Commonware.Glue.Instances
import Commonware.Glue.Lease
import Commonware.Glue.Model
import Commonware.Glue.OpLaws
import Commonware.Glue.Perform
import Commonware.Glue.Reach
import Commonware.Glue.ReadLaws
import Commonware.Glue.ReadMany
import Commonware.Glue.ReadManyLaws
import Commonware.Glue.StorageBlob
import Commonware.Glue.SyncHandle
import Commonware.Glue.Transport
import Commonware.Glue.WaitSingle
import Commonware.LawProof.OwnerDropsTests
import Commonware.Proofs.ArcBlob
import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.BufAppendLent
import Commonware.Proofs.BufCoalesce
import Commonware.Proofs.BufHolds
import Commonware.Proofs.BufRealClauses
import Commonware.Proofs.Checkpoint
import Commonware.Proofs.CheckpointAsync
import Commonware.Proofs.CheckpointCommit
import Commonware.Proofs.CheckpointCrash
import Commonware.Proofs.CheckpointKeys
import Commonware.Proofs.CheckpointStage
import Commonware.Proofs.Durability
import Commonware.Proofs.DurabilityHandle
import Commonware.Proofs.DurabilityTicket
import Commonware.Proofs.FixedJournalAppend
import Commonware.Proofs.FixedJournalBasic
import Commonware.Proofs.FixedJournalCheckpointScope
import Commonware.Proofs.FixedJournalClearSplice
import Commonware.Proofs.FixedJournalComplete
import Commonware.Proofs.FixedJournalCopyPin
import Commonware.Proofs.FixedJournalEnv
import Commonware.Proofs.FixedJournalLawsDrop
import Commonware.Proofs.FixedJournalLawsFrame
import Commonware.Proofs.FixedJournalLawsFrameRoom
import Commonware.Proofs.FixedJournalLawsReal
import Commonware.Proofs.FixedJournalLawsRealFrame
import Commonware.Proofs.FixedJournalLawsRealOps
import Commonware.Proofs.FixedJournalLawsRealOpsHome
import Commonware.Proofs.FixedJournalLawsRealOpsRest
import Commonware.Proofs.FixedJournalLawsRealOpsSum
import Commonware.Proofs.FixedJournalLawsStep
import Commonware.Proofs.FixedJournalLawsWriterBacked
import Commonware.Proofs.FixedJournalLawsWriterFrame
import Commonware.Proofs.FixedJournalLawsWriterLive
import Commonware.Proofs.FixedJournalLawsWriterNames
import Commonware.Proofs.FixedJournalLawsWriterSize
import Commonware.Proofs.FixedJournalLawsWriterStore
import Commonware.Proofs.FixedJournalLawsWriterSync
import Commonware.Proofs.FixedJournalOpen
import Commonware.Proofs.FixedJournalR3Live
import Commonware.Proofs.FixedJournalR3LiveAlways
import Commonware.Proofs.FixedJournalR3Main
import Commonware.Proofs.FixedJournalR3MainAlways
import Commonware.Proofs.FixedJournalR3Open
import Commonware.Proofs.FixedJournalR3OpenBlobs
import Commonware.Proofs.FixedJournalR3OpenCut
import Commonware.Proofs.FixedJournalR3OpenSteps
import Commonware.Proofs.FixedJournalR3OpenWalk
import Commonware.Proofs.FixedJournalR3OpenModel
import Commonware.Proofs.FixedJournalR3OpenVals
import Commonware.Proofs.FixedJournalR3OpenClear
import Commonware.Proofs.FixedJournalR3OpenLaw
import Commonware.Proofs.FixedJournalR3OpenBytes
import Commonware.Proofs.FixedJournalR3Pub
import Commonware.Proofs.FixedJournalR3PubBusy
import Commonware.Proofs.FixedJournalR3PubCheck
import Commonware.Proofs.FixedJournalR3PubFalse
import Commonware.Proofs.FixedJournalR3PubInit
import Commonware.Proofs.FixedJournalR3PubModel
import Commonware.Proofs.FixedJournalR3PubPending
import Commonware.Proofs.FixedJournalR3PubPendingCheck
import Commonware.Proofs.FixedJournalR3PubPendingJoin
import Commonware.Proofs.FixedJournalR3PubJoinRely
import Commonware.Proofs.FixedJournalR3PubJoinPoll
import Commonware.Proofs.FixedJournalR3PubPublish
import Commonware.Proofs.FixedJournalR3PubRecover
import Commonware.Proofs.FixedJournalR3PubRecoverCheck
import Commonware.Proofs.FixedJournalR3PubRecoverTail
import Commonware.Proofs.FixedJournalR3PubSync
import Commonware.Proofs.FixedJournalR3PubSyncExit
import Commonware.Proofs.FixedJournalR3Reboot
import Commonware.Proofs.FixedJournalR3RebootReopen
import Commonware.Proofs.FixedJournalR3TornDisk
import Commonware.Proofs.FixedJournalR3RebootClose
import Commonware.Proofs.FixedJournalR3RebootCommit
import Commonware.Proofs.FixedJournalR3RebootRecover
import Commonware.Proofs.FixedJournalR3RebootStore
import Commonware.Proofs.FixedJournalR3Repair
import Commonware.Proofs.FixedJournalR3RepairAnchor
import Commonware.Proofs.FixedJournalR3RepairModel
import Commonware.Proofs.FixedJournalR3RepairAlways
import Commonware.Proofs.FixedJournalR3RepairSteps
import Commonware.Proofs.FixedJournalR3RepairVals
import Commonware.Proofs.FixedJournalR3Writer
import Commonware.Proofs.FixedJournalR3WriterFrame
import Commonware.Proofs.FixedJournalR3WriterLocal
import Commonware.Proofs.FixedJournalR3WriterOpen
import Commonware.Proofs.FixedJournalR3WriterStore
import Commonware.Proofs.FixedJournalR3WriterSync
import Commonware.Proofs.FixedJournalRecoverEnv
import Commonware.Proofs.FixedJournalRecoverSize
import Commonware.Proofs.FixedJournalRepairEnv
import Commonware.Proofs.FixedJournalSteps
import Commonware.Proofs.FixedRecoveryBoundary
import Commonware.Proofs.FixedRecoveryBounds
import Commonware.Proofs.FixedRecoveryFill
import Commonware.Proofs.FixedRecoveryHelpers
import Commonware.Proofs.FixedRecoveryUnique
import Commonware.Proofs.FixedRecoveryWalk
import Commonware.Proofs.Glue.CrashRunExample
import Commonware.Proofs.Glue.JournalEnv
import Commonware.Proofs.Glue.JournalModel
import Commonware.Proofs.Glue.JournalModelDrop
import Commonware.Proofs.Glue.JournalModelExample
import Commonware.Proofs.Glue.JournalModelExampleSealed
import Commonware.Proofs.Glue.JournalModelFrame
import Commonware.Proofs.Glue.JournalModelSync
import Commonware.Proofs.Glue.PagedRead
import Commonware.Proofs.Glue.PartitionRemove
import Commonware.Proofs.Interface.BufClauses
import Commonware.Proofs.Interface.BufMutants
import Commonware.Proofs.Interface.BufReal
import Commonware.Proofs.Interface.BufSpec
import Commonware.Proofs.Interface.JournalMutants
import Commonware.Proofs.Interface.JournalReal
import Commonware.Proofs.Interface.JournalSpec
import Commonware.Proofs.Interface.MetadataMutants
import Commonware.Proofs.Interface.MetadataReal
import Commonware.Proofs.Interface.MetadataSpec
import Commonware.Proofs.Interface.PagedMutants
import Commonware.Proofs.Interface.PagedReal
import Commonware.Proofs.Interface.PagedSpec
import Commonware.Proofs.Interface.PagedWitness
import Commonware.Proofs.Interface.StatementGuard
import Commonware.Proofs.JournalFields
import Commonware.Proofs.JournalRealClauses
import Commonware.Proofs.JournalRealHealthy
import Commonware.Proofs.JournalRealInitHealthy
import Commonware.Proofs.JournalRealInitEmpty
import Commonware.Proofs.JournalRealInitEmptyOk
import Commonware.Proofs.JournalRealScope
import Commonware.Proofs.JournalRealCrc
import Commonware.Proofs.JournalRealUpper
import Commonware.Proofs.JournalRealRest
import Commonware.Proofs.JournalRealTorn
import Commonware.Proofs.JournalRealPin
import Commonware.Proofs.JournalRealPinPage
import Commonware.Proofs.JournalRealPinPageWalk
import Commonware.Proofs.JournalRealPinClauses
import Commonware.Proofs.JournalRealPinReset
import Commonware.Proofs.JournalRealOpenPin
import Commonware.Proofs.JournalTornScope
import Commonware.Proofs.JournalRealNames
import Commonware.Proofs.JournalRealScopeRest
import Commonware.Proofs.JournalRealScopeWalk
import Commonware.Proofs.JournalRealInitNames
import Commonware.Proofs.JournalRealInitScope
import Commonware.Proofs.JournalRealInitO3
import Commonware.Proofs.PagedWriterHealthy
import Commonware.Proofs.PagedRealHealthy
import Commonware.Proofs.PagedHandleAwait
import Commonware.Proofs.PagedRecoverHealthy
import Commonware.Proofs.PagedRecoverHealthyScan
import Commonware.Proofs.PagedRecoverHealthyTrunc
import Commonware.Proofs.PagedWitnessShrink
import Commonware.Proofs.MetadataContract
import Commonware.Proofs.MetadataFields
import Commonware.Proofs.MetadataFrame
import Commonware.Proofs.MetadataRealBusy
import Commonware.Proofs.MetadataRealCheckpoint
import Commonware.Proofs.MetadataRealCheckpointAlways
import Commonware.Proofs.MetadataRealCheckpointCrash
import Commonware.Proofs.MetadataRealClauses
import Commonware.Proofs.MetadataRealHealthy
import Commonware.Proofs.MetadataRealCodec
import Commonware.Proofs.MetadataRealCodecCalls
import Commonware.Proofs.MetadataRealCodecLaws
import Commonware.Proofs.MetadataRealCodecLaws2
import Commonware.Proofs.MetadataRealCollision
import Commonware.Proofs.MetadataRealCollisionAffine
import Commonware.Proofs.MetadataRealCopies
import Commonware.Proofs.MetadataRealContract
import Commonware.Proofs.MetadataRealCrash
import Commonware.Proofs.MetadataRealCrashOps
import Commonware.Proofs.MetadataRealCrashSteps
import Commonware.Proofs.MetadataRealCut
import Commonware.Proofs.MetadataRealCutInside
import Commonware.Proofs.MetadataRealRetain
import Commonware.Proofs.MetadataRealDestroyClause
import Commonware.Proofs.MetadataRealOverwriteCrash
import Commonware.Proofs.MetadataRealDestroy
import Commonware.Proofs.MetadataRealDestroyCopy
import Commonware.Proofs.MetadataRealDestroyNames
import Commonware.Proofs.MetadataRealDestroyRun
import Commonware.Proofs.MetadataRealDisk
import Commonware.Proofs.MetadataRealDrops
import Commonware.Proofs.MetadataRealExamples
import Commonware.Proofs.MetadataRealExamplesCrc
import Commonware.Proofs.MetadataRealFrame
import Commonware.Proofs.MetadataRealFrameBufs
import Commonware.Proofs.MetadataRealFrameWitness
import Commonware.Proofs.FixedJournalDropAlways
import Commonware.Proofs.MetadataRealInit
import Commonware.Proofs.MetadataRealInitCrash
import Commonware.Proofs.MetadataRealInitDecode
import Commonware.Proofs.MetadataRealInitFrame
import Commonware.Proofs.MetadataRealInitHeld
import Commonware.Proofs.MetadataRealInitLive
import Commonware.Proofs.MetadataRealInitLoad
import Commonware.Proofs.MetadataRealInitMain
import Commonware.Proofs.MetadataRealInitNorm
import Commonware.Proofs.MetadataRealInitOpen
import Commonware.Proofs.MetadataRealInitOpenable
import Commonware.Proofs.MetadataRealInitOpenableCut
import Commonware.Proofs.MetadataRealInitPick
import Commonware.Proofs.MetadataRealInv
import Commonware.Proofs.MetadataRealLive
import Commonware.Proofs.MetadataRealLiveDestroy
import Commonware.Proofs.MetadataRealMain
import Commonware.Proofs.MetadataRealPubOps
import Commonware.Proofs.MetadataRealPure
import Commonware.Proofs.MetadataRealPure2
import Commonware.Proofs.MetadataRealSafe
import Commonware.Proofs.MetadataRealSafeAlways
import Commonware.Proofs.MetadataRealReopen
import Commonware.Proofs.MetadataRealShrink
import Commonware.Proofs.MetadataRealStart
import Commonware.Proofs.MetadataRealStartRun
import Commonware.Proofs.MetadataRealStore
import Commonware.Proofs.MetadataRealStoreClosed
import Commonware.Proofs.MetadataRealStoreOpen
import Commonware.Proofs.MetadataRealStoreR
import Commonware.Proofs.MetadataRealSync
import Commonware.Proofs.MetadataRealSyncAlways
import Commonware.Proofs.MetadataRealCommitWorlds
import Commonware.Proofs.MetadataRealPin
import Commonware.Proofs.MetadataRealPinV
import Commonware.Proofs.MetadataRealSyncPlan
import Commonware.Proofs.MetadataRealSyncPost
import Commonware.Proofs.MetadataRealSyncHealthy
import Commonware.Proofs.HealthyRules
import Commonware.Proofs.MetadataRealInitHealthy
import Commonware.Proofs.MetadataRealVersions
import Commonware.Proofs.MetadataRealDestroyHealthy
import Commonware.Proofs.MetadataRealDone
import Commonware.Proofs.MetadataRealStarted
import Commonware.Proofs.MetadataRealStartHealthy
import Commonware.Proofs.MetadataRealVarint
import Commonware.Proofs.MetadataRealWait
import Commonware.Proofs.MetadataRealWaitRun
import Commonware.Proofs.MetadataRealWrite
import Commonware.Proofs.MetadataRealWriteBytes
import Commonware.Proofs.MetadataRealWriteFirst
import Commonware.Proofs.MetadataRealWriteLoop
import Commonware.Proofs.MetadataRealWriteOver
import Commonware.Proofs.MetadataRealWritePieces
import Commonware.Proofs.MetadataRealWriteReBlocks
import Commonware.Proofs.MetadataRealWriteReBytes
import Commonware.Proofs.MetadataRealWriteSeal
import Commonware.Proofs.MetadataRealWriteSlice
import Commonware.Proofs.MetadataRealWriteSliceLaws
import Commonware.Proofs.MetadataRealWriteState
import Commonware.Proofs.MetadataWpv
import Commonware.Proofs.PagedArith
import Commonware.Proofs.PagedCodec
import Commonware.Proofs.PagedExamples
import Commonware.Proofs.PagedPartitionOpenSpec
import Commonware.Proofs.FixedJournalR3RecoverParts
import Commonware.Proofs.FixedJournalR3RecoverDrops
import Commonware.Proofs.FixedJournalR3RecoverJoin
import Commonware.Proofs.FixedJournalR3RecoverLoop
import Commonware.Proofs.FixedJournalR3RecoverWalk
import Commonware.Proofs.FixedJournalTailOk
import Commonware.Proofs.FixedJournalNewRun
import Commonware.Proofs.PagedReadArith
import Commonware.Proofs.PagedReadBatch
import Commonware.Proofs.PagedReadBuf
import Commonware.Proofs.PagedReadCursor
import Commonware.Proofs.PagedReadEnv
import Commonware.Proofs.PagedReadFill
import Commonware.Proofs.PagedReadFillBufs
import Commonware.Proofs.PagedReadNew
import Commonware.Proofs.PagedReadRange
import Commonware.Proofs.PagedReadRangeHealthy
import Commonware.Proofs.PagedReadRangePast
import Commonware.Proofs.PagedReadRangeReal
import Commonware.Proofs.PagedReadWitness
import Commonware.Proofs.PagedReadTail
import Commonware.Proofs.PagedReadTailReal
import Commonware.Proofs.PagedReadTailWitness
import Commonware.Proofs.PagedReadTailAbort
import Commonware.Proofs.PagedReadInflight
import Commonware.Proofs.PagedPageLone
import Commonware.Proofs.PagedPageCells
import Commonware.Proofs.PagedReadLoneWitness
import Commonware.Proofs.PagedNewCache
import Commonware.Proofs.PagedNewCacheWitness
import Commonware.Proofs.PagedReadReplay
import Commonware.Proofs.PagedReadWorld
import Commonware.Proofs.PagedSealSpec
import Commonware.Proofs.PagedSnapshot
import Commonware.Proofs.PagedSealedFields
import Commonware.Proofs.PagedSealedBacked
import Commonware.Proofs.PagedSealedSteady
import Commonware.Proofs.PagedReplayReal
import Commonware.Proofs.PagedSealed
import Commonware.Proofs.PagedSealedReplay
import Commonware.Proofs.PagedSealedLaws
import Commonware.Proofs.PagedTipAppend
import Commonware.Proofs.PagedTipDrain
import Commonware.Proofs.PagedTipEnv
import Commonware.Proofs.PagedTipInv
import Commonware.Proofs.PagedTipLaws
import Commonware.Proofs.PagedTipLawsAppend
import Commonware.Proofs.PagedTipLawsDrain
import Commonware.Proofs.PagedTipLawsValue
import Commonware.Proofs.PagedValidate
import Commonware.Proofs.PagedViewLaws
import Commonware.Proofs.PagedViewRead
import Commonware.Proofs.PagedViewSetLen
import Commonware.Proofs.PagedViewSetLenLaws
import Commonware.Proofs.PagedViewTail
import Commonware.Proofs.PagedBufsAlways
import Commonware.Proofs.PagedSyncShapes
import Commonware.Proofs.PagedWriterAlways
import Commonware.Proofs.PagedFrameAlways
import Commonware.Proofs.PagedWriterAlwaysOpen
import Commonware.Proofs.PagedWriterAlwaysTruncate
import Commonware.Proofs.PagedReadAlways
import Commonware.Proofs.PagedReadLastAlways
import Commonware.Proofs.PagedZeroSlotAlways
import Commonware.Proofs.PagedScanAlways
import Commonware.Proofs.PagedSealedAlways
import Commonware.Proofs.PagedWriterAlwaysScan
import Commonware.Proofs.PagedWriterBuild
import Commonware.Proofs.PagedWriterBuildLaws
import Commonware.Proofs.PagedWriterClient
import Commonware.Proofs.PagedWriterClientRecover
import Commonware.Proofs.PagedWriterClientReboot
import Commonware.Proofs.PagedRealClauses
import Commonware.Proofs.PagedFields
import Commonware.Proofs.PagedWriterRoom
import Commonware.Proofs.PagedViewReadAt
import Commonware.Proofs.PagedWriterCrash
import Commonware.Proofs.PagedWriterExamples
import Commonware.Proofs.PagedWriterFlush
import Commonware.Proofs.PagedWriterFoot
import Commonware.Proofs.PagedWriterFootOps
import Commonware.Proofs.PagedWriterFootOpsFlush
import Commonware.Proofs.PagedWriterFootOpsFrame
import Commonware.Proofs.PagedWriterFootOpsOpen
import Commonware.Proofs.PagedWriterFootOpsRead
import Commonware.Proofs.PagedWriterFootOpsScan
import Commonware.Proofs.PagedWriterFootOpsShrink
import Commonware.Proofs.PagedWriterFootOpsTrunc
import Commonware.Proofs.PagedWriterFrames
import Commonware.Proofs.PagedWriterLocal
import Commonware.Proofs.PagedWriterImage
import Commonware.Proofs.PagedWriterInv
import Commonware.Proofs.PagedWriterInvLaws
import Commonware.Proofs.PagedWriterInvPages
import Commonware.Proofs.PagedWriterJournal
import Commonware.Proofs.PagedWriterOpen
import Commonware.Proofs.PagedWriterOpenAgain
import Commonware.Proofs.PagedWriterOpenEq
import Commonware.Proofs.PagedWriterOpenExamples
import Commonware.Proofs.PagedWriterOpenNew
import Commonware.Proofs.PagedWriterOpenPages
import Commonware.Proofs.PagedWriterOpenScan
import Commonware.Proofs.PagedWriterPath
import Commonware.Proofs.PagedWriterPathAppend
import Commonware.Proofs.PagedWriterPathFlush
import Commonware.Proofs.PagedWriterPathFlushLaws
import Commonware.Proofs.PagedWriterPathFlushSpec
import Commonware.Proofs.PagedWriterPathShrink
import Commonware.Proofs.PagedWriterPathShrinkRun
import Commonware.Proofs.PagedWriterPathShrinkTail
import Commonware.Proofs.PagedWriterPathSync
import Commonware.Proofs.PagedWriterPathTruncate
import Commonware.Proofs.PagedWriterPathTruncateSync
import Commonware.Proofs.PagedWriterScan
import Commonware.Proofs.PagedWriterScanJournal
import Commonware.Proofs.PagedWriterScanLoop
import Commonware.Proofs.PagedWriterSession
import Commonware.Proofs.PagedWriterSessionAppend
import Commonware.Proofs.PagedWriterSessionBytes
import Commonware.Proofs.PagedWriterSessionExamples
import Commonware.Proofs.PagedWriterSessionRecovers
import Commonware.Proofs.PagedWriterShrink
import Commonware.Proofs.PagedWriterSync
import Commonware.Proofs.PagedWriterSyncRules
import Commonware.Proofs.PagedWriterSyncLaws
import Commonware.Proofs.PagedWriterTorn
import Commonware.Proofs.ReadSites
import Commonware.Proofs.StatementGuardTest
import Commonware.Proofs.UtilsTryJoinAll
import Commonware.Proofs.UtilsTryJoinAllHandles
import Commonware.Proofs.UtilsTryJoinAllAlways
import Commonware.Proofs.UtilsTryJoinAllRule
import Commonware.Proofs.UtilsTryJoinAllElems
import Commonware.Proofs.UtilsCached

/-!
# Registry of the hypothesis bundles

This file marks every hypothesis bundle of the proofs and runs the check of
`Commonware/Core/BundleGuard.lean`. It is part of the library, so `lake build` runs the check.
`verification/lean/BUNDLES.md` holds the report that the check prints.

```text
 imports      one line for every other module under Commonware/Proofs and Commonware/Glue,
              except Headlines, which imports this file. A module on disk that is not
              imported here fails the build. List them:
              find Commonware/Proofs Commonware/Glue -name '*.lean' | sort |
                sed -e 's/\.lean$//' -e 's#/#.#g' -e 's/^/import /'
 bundles      a new structure, class or definition of a proposition that theorems take as
              an assumption about code is marked here or at its declaration
 exceptions   a constant with a body that a bundle may mention, with the reason
 pending      violations found on the given date, each with its owner. The check warns
              about them. An entry is removed when its fact is a theorem
 instances    one line for each known instance of a bundle: its kind and the theorem or
              definition that builds it. Commonware/Core/TrustReport.lean has the rule
 report       verification/lean/BUNDLES.md. The build fails when it differs from the report
              of the check. verification/lean/reports.sh writes it
 stale        an entry that matches no mention, or names no constant, fails the build
```

A bundle that mentions a constant with a body and has neither an exception nor a pending
entry for it fails the build. Premises about code written inline, without a bundle, are
reported for each headline in verification/HEADLINES.md (Core/PremiseCheck.lean).
-/

/-! ## Bundles -/

bundle_mark
  Commonware.Glue.DropsAs
  Commonware.Std.QuietDrop
  Commonware.Proofs.Metadata.Contract
  Commonware.Proofs.Metadata.OpenRoom
  Commonware.Proofs.Metadata.SyncFrame
  Commonware.Proofs.Metadata.Real.CrcOk
  Commonware.Proofs.Metadata.Real.TornFree
  Commonware.Proofs.Metadata.Real.ResetSafe
  Commonware.Proofs.Metadata.Real.ResetHarmless
  Commonware.Proofs.Interface.Metadata.Safety
  Commonware.Proofs.Interface.Metadata.Created
  Commonware.Proofs.Interface.Metadata.Spec
  Commonware.Proofs.Interface.Metadata.Pinned
  Commonware.Proofs.Interface.Paged.Spec
  Commonware.Proofs.Interface.Buf.Spec
  Commonware.Proofs.Interface.Journal.Live
  Commonware.Proofs.Interface.Journal.Appends
  Commonware.Proofs.Interface.Journal.Fresh
  Commonware.Proofs.Interface.Journal.Spec
  Commonware.Proofs.Interface.Journal.Reads
  Commonware.Proofs.FixedJournal.SyncFrame
  Commonware.Proofs.FixedJournal.CommitRest
  Commonware.Proofs.FixedJournal.ClearLaws
  Commonware.Proofs.FixedJournal.Guards
  Commonware.Proofs.FixedJournal.RepairLaws
  Commonware.Proofs.FixedJournal.Recover.Guards
  Commonware.Proofs.FixedJournal.Recover.OpenLaws
  Commonware.Proofs.FixedJournal.RealOps.ClearOpen
  Commonware.Proofs.FixedJournal.RealOps.RepairOpen
  Commonware.Proofs.FixedRecovery.SizeModel
  Commonware.Proofs.FixedRecovery.WriterSize
  Commonware.Proofs.FixedRecovery.IterModel
  Commonware.Proofs.FixedRecovery.KeysModel
  Commonware.Proofs.FixedRecovery.WalkHyps
  Commonware.Proofs.FixedRecovery.WalkHypsOn
  Commonware.Proofs.FixedRecovery.StrModel
  Commonware.Proofs.PagedShrink.FullBelow
  Commonware.Proofs.PagedShrink.LastCovers
  Commonware.Proofs.PagedInv.BlobDropSafe
  Commonware.Proofs.PagedInv.SyncSpec
  Commonware.Proofs.FixedJournal.R3W.PagedLocal
  Commonware.Proofs.FixedRecovery.SizedIn
  Commonware.Proofs.PagedAlways.BlobDropAlways
  Commonware.LawProof.OwnerDropsRun

/-! ## Wrappers the check looks through -/

bundle_follow core.mem.drop_glue
  "the drop of a value: it calls the destructor of the type, Destruct.drop_glue"
bundle_follow instIntoOfFrom
  "Into from From: into calls From.from"

/-! ## Exceptions

Each entry is a constant with a body that the named bundles may mention, because the premise
is about a value or the constant only states the fact. An entry names the bundles that need
it, so a new bundle that mentions such a constant needs an entry of its own. -/

bundle_exception [Commonware.Proofs.FixedJournal.CommitRest,
    Commonware.Proofs.FixedJournal.Recover.OpenLaws, Commonware.Proofs.FixedJournal.SyncFrame,
    Commonware.Proofs.Metadata.Real.CrcOk, Commonware.Proofs.PagedShrink.FullBelow]
  Commonware.Std.beValue
  "pure functions on bytes: the number that big-endian bytes denote, and back"
bundle_exception [Commonware.Proofs.FixedJournal.CommitRest,
    Commonware.Proofs.FixedJournal.Recover.OpenLaws, Commonware.Proofs.FixedJournal.SyncFrame,
    Commonware.Proofs.Metadata.Real.CrcOk, Commonware.Proofs.PagedShrink.FullBelow]
  Commonware.Std.beBytes
  "pure functions on bytes: the number that big-endian bytes denote, and back"
bundle_exception [Commonware.Proofs.FixedJournal.CommitRest,
    Commonware.Proofs.FixedJournal.SyncFrame,
    Commonware.Proofs.Metadata.Real.ResetHarmless, Commonware.Proofs.Metadata.Real.ResetSafe,
    Commonware.Proofs.Metadata.Real.TornFree, Commonware.Proofs.PagedInv.SyncSpec,
    Commonware.Proofs.PagedShrink.FullBelow, Commonware.Proofs.PagedShrink.LastCovers]
  Commonware.Std.crc32
  "pure function on bytes: the CRC-32C checksum of a byte string"
bundle_exception [Commonware.Proofs.FixedJournal.CommitRest,
    Commonware.Proofs.FixedJournal.SyncFrame]
  Commonware.Std.Collections.find Commonware.Std.Collections.insertEntry
  "pure functions on the entry list of a map or set value: they say what the value holds"
bundle_exception [Commonware.Proofs.FixedJournal.ClearLaws,
    Commonware.Proofs.FixedJournal.CommitRest, Commonware.Proofs.FixedJournal.R3W.PagedLocal,
    Commonware.Proofs.FixedJournal.RealOps.ClearOpen,
    Commonware.Proofs.FixedJournal.RealOps.RepairOpen, Commonware.Proofs.FixedJournal.RepairLaws,
    Commonware.Proofs.FixedJournal.SyncFrame, Commonware.Proofs.Metadata.Contract,
    Commonware.Proofs.PagedInv.SyncSpec]
  Commonware.Buf.readOut Commonware.Buf.ioBytes
  "the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves"
bundle_exception [Commonware.Proofs.FixedJournal.CommitRest,
    Commonware.Proofs.FixedJournal.R3W.PagedLocal, Commonware.Proofs.FixedJournal.SyncFrame,
    Commonware.Proofs.Metadata.Contract, Commonware.Proofs.PagedInv.SyncSpec]
  Commonware.RawBytes.Kind.count? Commonware.RawBytes.instDecidableEqBytes
    Commonware.RawBytes.instDecidableEqKind
  "the representation of a Bytes over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean) that the
    law vocabulary reads (LawProof/Vocab.lean): the bytes a Bytes handle shows, its count"
bundle_exception [Commonware.Proofs.FixedJournal.RepairLaws]
  Commonware.Std.beBytes
  "pure functions on bytes: the number that big-endian bytes denote, and back"
bundle_exception [Commonware.Proofs.Metadata.Contract]
  Commonware.Std.beValue
  "pure functions on bytes: the number that big-endian bytes denote, and back"
bundle_exception [Commonware.Proofs.Metadata.Contract]
  Commonware.Std.crc32
  "pure function on bytes: the CRC-32C checksum of a byte string"
bundle_exception [Commonware.Proofs.Interface.Paged.Spec]
  commonware_runtime.iobuf.bufs.IoBufs.coalesce
    commonware_runtime.iobuf.buf.IoBuf.AsRef_Slice.as_ref
  "the public functions of the buffer types by which a clause names the bytes of a buffer list a
    read returns (Buf.Holds, Interface/BufSpec.lean): what a caller of the list observes"
bundle_exception [Commonware.Proofs.Interface.Paged.Spec]
  commonware_runtime.iobuf.buf.IoBufMut.with_capacity
    commonware_runtime.iobuf.buf.IoBufMut.AsRef_Slice.as_ref
  "the public functions of the buffer type by which a clause of read_up_to makes the buffer the
    read fills (IoBufMut::with_capacity) and names the bytes it returns (Buf.HoldsMut,
    Interface/BufSpec.lean): what a caller of the buffer observes"
bundle_exception [Commonware.Proofs.Interface.Buf.Spec]
  commonware_runtime.iobuf.bufs.IoBufs.coalesce
    commonware_runtime.iobuf.buf.IoBuf.AsRef_Slice.as_ref
  "the public functions of the buffer types by which a clause names the bytes of a held buffer
    (Held.Shows: Buf.HoldsBuf, Buf.Holds, Interface/BufSpec.lean): what a caller observes"
bundle_exception [Commonware.Proofs.FixedRecovery.SizedIn]
  Commonware.Std.BTreeMapModel.lookup
  "pure functions on the entry list of a map or set value: they say what the value holds"
bundle_exception [Commonware.Proofs.Interface.Metadata.Safety]
  Commonware.Std.beValue Commonware.Std.crc32
  "the check of a reopen that the documented format names (metadata/mod.rs, Format): the last
    four bytes of a copy, big-endian, are the CRC-32C of the bytes before them"
bundle_exception [Commonware.Proofs.Interface.Metadata.Pinned]
  Commonware.Std.beValue Commonware.Std.crc32
  "the check of a reopen that the documented format names (metadata/mod.rs, Format), by which
    the bound of each commit names a copy that passes it (CopyTornIn)"
bundle_exception [Commonware.Proofs.Interface.Metadata.Safety]
  commonware_runtime.utils.handle.Handle.await
  "the await of the runtime's Handle (impl Future for Handle<T>), by which a clause names what a
    caller observes of the handle that start_sync returns"
bundle_exception [Commonware.Proofs.Interface.Journal.Live,
    Commonware.Proofs.Interface.Journal.Spec]
  Commonware.Std.beValue Commonware.Std.crc32
  "the check of a reopen that the documented formats name: the last four bytes of a checkpoint
    copy, big-endian, are the CRC-32C of the bytes before them (metadata/mod.rs, Format), and a
    slot of the CRC record of a page holds a length and the CRC-32C of that many leading bytes
    of the page (paged/mod.rs)"
bundle_exception [Commonware.Proofs.Interface.Metadata.Spec]
  commonware_runtime.utils.handle.Handle.await
  "the await of the runtime's Handle (impl Future for Handle<T>), by which start_sync_ok names
    what a caller does with the handle that start_sync returns (startAwait)"
bundle_exception [Commonware.Proofs.Interface.Paged.Spec]
  commonware_runtime.utils.handle.Handle.await
  "the await of the runtime's Handle (impl Future for Handle<T>), by which startSyncAwait_spec
    and sealAwait_spec name what a caller does with the handle that start_sync or seal returns
    (startAwait, sealAwait)"
bundle_exception [Commonware.Proofs.Metadata.Real.CrcOk]
  Commonware.Std.crc32
  "the CRC proviso: no torn image of the next commit passes the CRC-32C check. A premise on disk
    contents, not a fact about code, and false for large commits (not_crcOk_of_affine)"
bundle_exception [Commonware.Proofs.Metadata.Real.ResetHarmless,
    Commonware.Proofs.Metadata.Real.ResetSafe, Commonware.Proofs.Metadata.Real.TornFree,
    Commonware.Proofs.PagedInv.SyncSpec, Commonware.Proofs.PagedShrink.LastCovers]
  Commonware.Std.beValue
  "pure functions on bytes: the number that big-endian bytes denote, and back"
bundle_exception [Commonware.Proofs.Metadata.Real.ResetHarmless]
  Commonware.Std.Collections.lookup Commonware.Std.Collections.insertEntry
  "pure functions on the entry list of a map or set value: they say what the value holds"
bundle_exception [Commonware.Proofs.PagedShrink.FullBelow,
    Commonware.Proofs.PagedShrink.LastCovers]
  Commonware.Std.Collections.lookup
  "pure functions on the entry list of a map or set value: they say what the value holds"

/-! ## Pending, found on 2026-11-29

Each entry is a fact about code with a body that a bundle still assumes. The owner states
it as a theorem and removes the field or the hypothesis, then the entry goes. -/

-- Paged buffer.
bundle_pending Commonware.Proofs.PagedInv.SyncSpec
  commonware_runtime.utils.buffer.paged.writer.Writer.sync.closure_0
  "2026-11-29" "paged"
  "the contract of the generated Writer::sync is a hypothesis: prove it for every Pre used"

-- Metadata store.
bundle_pending Commonware.Proofs.Metadata.Contract
  commonware_storage.metadata.storage.Metadata.init
  commonware_storage.metadata.storage.Metadata.get
  commonware_storage.metadata.storage.Metadata.put
  commonware_storage.metadata.storage.Metadata.remove
  commonware_storage.metadata.storage.Metadata.sync
  commonware_storage.metadata.storage.Metadata.start_sync
  commonware_storage.metadata.storage.Metadata.wait_for_sync
  commonware_storage.metadata.storage.Metadata.destroy
  "2026-11-29" "metadata"
  "theorems take C : Contract (realOps ..): storeContract proves it at the model"

-- Fixed journal.
bundle_pending Commonware.Proofs.FixedJournal.SyncFrame
  commonware_storage.metadata.storage.Metadata.sync.closure_0
  "2026-11-29" "journal" "taken at the real contract: syncFrame_la proves it there"
bundle_pending Commonware.Proofs.FixedJournal.CommitRest
  commonware_storage.metadata.storage.Metadata.sync.closure_0
  "2026-11-29" "journal" "taken at the real contract: prove it there"
bundle_pending Commonware.Proofs.FixedJournal.ClearLaws
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.open
  "2026-11-29" "journal" "writer_open_spec is about the generated Writer::open"
bundle_pending Commonware.Proofs.FixedJournal.RepairLaws
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.open
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate
  commonware_runtime.utils.buffer.paged.writer.Writer.size
  commonware_runtime.utils.buffer.paged.writer.Writer.sync
  "2026-11-29" "journal" "laws about the generated paged writer: prove them from its proofs"
bundle_pending Commonware.Proofs.FixedJournal.Recover.OpenLaws
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.open
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate
  commonware_runtime.utils.buffer.paged.writer.Writer.recoverable_prefix_len_at_most
  "2026-11-29" "journal" "laws about the generated paged writer and a std model with a body"
bundle_pending Commonware.Proofs.FixedJournal.RealOps.ClearOpen
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.open
  "2026-11-29" "journal" "the field of ClearLaws about the generated Writer::open, not proved"
bundle_pending Commonware.Proofs.FixedJournal.RealOps.RepairOpen
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.open
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate
  commonware_runtime.utils.buffer.paged.writer.Writer.sync
  "2026-11-29" "journal" "the fields of RepairLaws about the generated paged writer, not proved"

-- Fixed journal recovery walk.
bundle_pending Commonware.Proofs.FixedRecovery.SizeModel
  commonware_runtime.utils.buffer.paged.writer.Writer.size
  "2026-11-29" "journal" "Writer::size is generated now: prove the size model"
bundle_pending Commonware.Proofs.FixedRecovery.SizedIn
  commonware_runtime.utils.buffer.paged.writer.Writer.size
  "2026-11-29" "journal" "Writer::size is generated now: prove the size model"
bundle_pending Commonware.Proofs.FixedRecovery.IterModel
  core.option.Option_RefT.copied core.ops.range.RangeInclusive.new
  core.iter.traits.collect.IntoIterator.into_iter core.iter.traits.iterator.Iterator.next
  "2026-11-29" "journal" "taken at the Std models as a field of WalkHyps: iter_model proves it"
bundle_pending Commonware.Proofs.FixedRecovery.KeysModel
  alloc.collections.btree.map.BTreeMap.keys core.iter.traits.iterator.Iterator.next
  core.iter.traits.double_ended.DoubleEndedIterator.next_back
  "2026-11-29" "journal" "taken at the Std models as a field of WalkHyps: keys_model proves it"

-- Landing of cache.rs (extractor, 2026-11-29): CacheRef is generated, these have bodies now.
bundle_pending Commonware.Proofs.FixedJournal.ClearLaws
  core.clone.Clone.clone core.marker.Destruct.drop_glue
  "2026-11-29" "journal" "generated from cache.rs now: the fields clone_pure, drop_cache"
bundle_pending Commonware.Proofs.FixedJournal.RealOps.ClearOpen
  core.clone.Clone.clone core.marker.Destruct.drop_glue
  "2026-11-29" "journal" "generated from cache.rs now: the fields clone_pure, drop_cache"

-- Landing of Std bodies (extractor, 2026-11-29): Std defines these operations now.
bundle_pending Commonware.Proofs.FixedJournal.ClearLaws
  core.option.Option.unwrap_or
  "2026-11-29" "journal" "Std defines these now: unwrap_or_eq"
bundle_pending Commonware.Proofs.FixedJournal.RealOps.ClearOpen
  core.option.Option.unwrap_or
  "2026-11-29" "journal" "Std defines these now: unwrap_or_eq"
bundle_pending Commonware.Proofs.FixedJournal.RealOps.RepairOpen
  core.bool.Bool.then_some
  "2026-11-29" "journal" "Std defines these now: then_some_eq"
bundle_pending Commonware.Proofs.FixedJournal.RepairLaws
  core.bool.Bool.then_some
  "2026-11-29" "journal" "Std defines these now: then_some_eq"

-- Counted Arc (2026-12-02): the destructor of Std.Arc moves its count cell and has a body.
bundle_pending Commonware.Proofs.FixedJournal.RepairLaws
  core.marker.Destruct.drop_glue
  "2026-12-02" "journal"
  "drop_blob_spec is the drop of the counted Arc of a blob handle: drop_blob_spec_h proves it at
    the model storage"

-- Landing of the iobuf instances (extractor, 2026-11-29): From<Vec<u8>> for IoBufs has a body.

-- Laws of the round of the published journal and the recovery (FixedJournalR3*.lean). Each
-- is a definition of a proposition about a generated operation that theorems take as a
-- hypothesis.
bundle_pending Commonware.Proofs.FixedJournal.R3W.PagedLocal
  commonware_runtime.utils.buffer.paged.writer.Writer.sync.closure_0
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.open.closure_0
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate.closure_0
  "2026-11-30" "paged"
  "footprint theorems for sync, truncate and open, with nothing pending after an error return"


-- Typed write-backs (2026-11-30): extract_if with the Iterator instance of ExtractIf,
-- Iterator::collect'lend, Extend::extend and the Lends instances of Entry, ExtractIf and Map
-- have bodies in Std.

/-! ## Instances

One line for each known instance of a bundle. `real` is an instance at the operations that
theorems take the bundle at. Its result has to name the bundle. `standin` is an instance at
other operations: it shows that the bundle is consistent and nothing more. The reports of
`Commonware/Proofs/Headlines.lean` print these lines with each bundle. -/

-- Paged writer.
bundle_instance Commonware.Proofs.Interface.Paged.Spec real
  Commonware.Proofs.Interface.Paged.Real.realSpec
  "the generated paged writer on the model storage"

-- The buffer types.
bundle_instance Commonware.Proofs.Interface.Buf.Spec real
  Commonware.Proofs.Interface.Buf.Real.realSpec
  "the generated IoBuf and IoBufs"

-- Metadata store.
bundle_instance Commonware.Proofs.Interface.Metadata.Safety real
  Commonware.Proofs.Interface.Metadata.Real.realSpec
  "the generated Metadata on the model storage"
bundle_instance Commonware.Proofs.Interface.Metadata.Created real
  Commonware.Proofs.Interface.Metadata.Real.realCreated
  "the generated Metadata on the model storage, with the run of init on a storage with no blob"
bundle_instance Commonware.Proofs.Interface.Metadata.Spec real
  Commonware.Proofs.Interface.Metadata.Real.realSpecFull
  "the generated Metadata on the model storage, with healthy init, sync, put_sync, upsert_sync"
bundle_instance Commonware.Proofs.Interface.Metadata.Pinned real
  Commonware.Proofs.Interface.Metadata.Real.realPinned
  "the generated Metadata on the model storage, with the exception of each commit bounded"
bundle_instance Commonware.Proofs.Metadata.Contract real
  Commonware.Proofs.Metadata.Real.realContract
  "the generated Metadata on the model storage"
bundle_instance Commonware.Proofs.Metadata.Contract real
  Commonware.Proofs.Metadata.Real.storeContract
  "realContract with linksAgree in Live and room for n commits asked at open"
bundle_instance Commonware.Proofs.Metadata.OpenRoom real
  Commonware.Proofs.Metadata.Real.storeContract_openRoom
  "the generated store at storeContract n"
bundle_instance Commonware.Proofs.Metadata.OpenRoom real
  Commonware.Proofs.Metadata.Real.openRoom_real_zero
  "the generated store, room for 0 commits"
bundle_instance Commonware.Proofs.Metadata.SyncFrame real
  Commonware.Proofs.Metadata.Contract.syncFrame
  "every contract, at its own partition"
bundle_instance Commonware.Proofs.Metadata.Real.ResetHarmless real
  Commonware.Proofs.Metadata.Real.ResetSafe.harmless
  "from ResetSafe"
bundle_instance Commonware.Proofs.Metadata.Real.ResetSafe standin
  Commonware.Proofs.Metadata.Real.resetSafe_empty
  "an empty disk"
bundle_instance Commonware.Proofs.Metadata.Real.ResetSafe standin
  Commonware.Proofs.Metadata.Real.resetSafe_init
  "the first world"
bundle_instance Commonware.Proofs.Metadata.Real.TornFree standin
  Commonware.Proofs.Metadata.Real.tornFree_same
  "two equal copies"

-- Fixed journal.
bundle_instance Commonware.Proofs.Interface.Journal.Live real
  Commonware.Proofs.Interface.Journal.Real.realLive
  "the generated fixed Journal on the model storage"
bundle_instance Commonware.Proofs.Interface.Journal.Appends real
  Commonware.Proofs.Interface.Journal.Real.realAppends
  "the generated fixed Journal of u64 items on the model storage"
bundle_instance Commonware.Proofs.Interface.Journal.Fresh real
  Commonware.Proofs.Interface.Journal.Real.realFresh
  "the generated fixed Journal of u64 items on the model storage, with the run of init on a \
    storage with no blob and healthy sync, commit, append"
bundle_instance Commonware.Proofs.FixedJournal.SyncFrame standin
  Commonware.Proofs.FixedJournal.syncFrame_satisfiable
  "a backing that holds everywhere"
bundle_instance Commonware.Proofs.FixedJournal.CommitRest real
  Commonware.Proofs.FixedJournal.RealOps.commitRest_la
  "storeContract N, no premise"
bundle_instance Commonware.Proofs.FixedJournal.CommitRest real
  Commonware.Proofs.FixedJournal.RealOps.commitRest_h
  "storeContract N, no premise"
bundle_instance Commonware.Proofs.FixedJournal.CommitRest standin
  Commonware.Proofs.FixedJournal.commitRest_satisfiable
  "a Rest that holds everywhere"
bundle_instance Commonware.Proofs.FixedJournal.ClearLaws real
  Commonware.Proofs.FixedJournal.RealOps.clearLaws_la
  "storeContract N and journalOps on the model storage, from ClearOpen"
bundle_instance Commonware.Proofs.FixedJournal.ClearLaws real
  Commonware.Proofs.FixedJournal.RealOps.clearLaws_h
  "storeContract N and journalOps on the model storage, from ClearOpen"
bundle_instance Commonware.Proofs.FixedJournal.ClearLaws standin
  Commonware.Proofs.FixedJournal.clearLaws_satisfiable
  "idle operations"
bundle_instance Commonware.Proofs.FixedJournal.Guards real
  Commonware.Proofs.FixedJournal.Guards.journal
  "a record of predicates: it states no fact"
bundle_instance Commonware.Proofs.FixedJournal.RepairLaws real
  Commonware.Proofs.FixedJournal.RealOps.repairLaws_journal
  "journalOps on the model storage, from RepairOpen"
bundle_instance Commonware.Proofs.FixedJournal.RepairLaws real
  Commonware.Proofs.FixedJournal.RealOps.repairLaws_h
  "journalOps on the model storage, from RepairOpen"
bundle_instance Commonware.Proofs.FixedJournal.RepairLaws standin
  Commonware.Proofs.FixedJournal.repairLaws_satisfiable
  "idle operations"
bundle_instance Commonware.Proofs.FixedJournal.Recover.Guards real
  Commonware.Proofs.FixedJournal.Recover.Guards.all
  "a record of predicates: it states no fact"
bundle_instance Commonware.Proofs.FixedJournal.Recover.OpenLaws standin
  Commonware.Proofs.FixedJournal.Recover.openLaws_satisfiable
  "idle operations"

-- Fixed journal recovery walk.
bundle_instance Commonware.Proofs.FixedRecovery.IterModel real
  Commonware.Proofs.FixedRecovery.iter_model
  "the Std models"
bundle_instance Commonware.Proofs.FixedRecovery.StrModel real
  Commonware.Proofs.FixedRecovery.str_model
  "the Std model"
bundle_instance Commonware.Proofs.FixedRecovery.KeysModel real
  Commonware.Proofs.FixedRecovery.walkHypsOn
  "the Std models, inside WalkHypsOn"
bundle_instance Commonware.Proofs.FixedRecovery.WalkHyps real
  Commonware.Proofs.FixedRecovery.walkHyps
  "from WriterSize"
bundle_instance Commonware.Proofs.FixedRecovery.WalkHypsOn real
  Commonware.Proofs.FixedRecovery.walkHypsOn
  "from SizedIn"

-- Paged buffer.
bundle_instance Commonware.Proofs.PagedInv.BlobDropSafe real
  Commonware.Proofs.PagedInv.blobDropSafe_close
  "the destructor that closes the blob"
bundle_instance Commonware.Proofs.FixedJournal.R3W.PagedLocal real
  Commonware.Proofs.PagedLocal.pagedLocal
  "proved for sync, truncate and open at Blob.close"
bundle_instance Commonware.Proofs.PagedInv.SyncSpec real Commonware.Proofs.PagedInv.sync_spec
  "the precondition SmallTip"
bundle_instance Commonware.Proofs.PagedShrink.FullBelow real
  Commonware.Proofs.PagedShrink.fullBelow_of_allFull
  "from AllFull"
bundle_instance Commonware.Proofs.PagedShrink.LastCovers real
  Commonware.Proofs.PagedShrink.lastCovers_of_allFull
  "from AllFull"
bundle_instance Commonware.Proofs.PagedShrink.LastCovers real
  Commonware.Proofs.PagedShrink.lastCovers_synced
  "the synced length, from the writer invariant"

-- Glue.
bundle_instance Commonware.Std.QuietDrop real Commonware.Std.instQuietDropU64
  "the destructor of u64 does nothing, by rfl: one of the instances for every type whose destructor is pure ()"
bundle_instance Commonware.Glue.DropsAs standin Commonware.Glue.DropsAs.satisfiable
  "a function of the type of drop_glue, one type at a time"

-- Buffer laws: the destructors of the owners of a Bytes made by from_owner.
bundle_instance Commonware.LawProof.OwnerDropsRun real
  Commonware.LawProof.ownerDrops_run
  "the runtime's generated table, from the premise on callerOwners: a caller's owner types"
bundle_instance Commonware.LawProof.OwnerDropsRun standin
  Commonware.LawProof.ownerDropsOver_quiet_run
  "the runtime's generated table for a caller whose owner types drop nothing"

/-! ## Refuted forms of laws

Each entry names an assumed law and the theorems that show its earlier forms false. The
headline page prints them with every theorem that takes the law. -/

#check_bundles "BUNDLES.md"
