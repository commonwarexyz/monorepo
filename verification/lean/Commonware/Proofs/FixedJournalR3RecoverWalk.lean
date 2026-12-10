import Commonware.Proofs.FixedJournalR3RecoverLoop
import Commonware.Proofs.FixedJournalR3RepairAnchor
import Commonware.Proofs.FixedJournalR3LiveAlways

/-!
# The walk of the generated `Writable::recover`

`recover_walk` walks the generated `Writable.recover.closure_0` (blobs.rs 220-279), and
`recoverThen_wpv` adds the error exit of `publish`: `recoverLaw_of_debug` proves `RecoverLaw`
from it. Each step is proved on the generated code, the join of the sync handles by
`recover_join`, the `Debug` text of an `Option<u64>` by the model of core::fmt
(`Std.Fmt.debug_opt_u64_ofString`).
Both statements are `wpv`: every world the run passes through, also on a run that never
returns, has crash states that back `size` and show old copies of the store (`StopP`).

```text
 blobs.rs                       step                                    proved by
 225-231 newest > tail          drops of the map, Err                   h194e
 232-236 capacities, into_iter  Vec::with_capacity of 8 and 40 bytes    TailExact.len
 237-252 the loop               RecInv: LoopW and the keys processed    loop step below
   239-243 not contiguous       drops, Err (message with Debug)         LoopW.exit, Debug model
   245-246 the tail blob        the writer becomes the tail             LoopW.permU
   248-250 a blob below         seal, push the handles                  LoopW.seal
 253 try_join_all               the sync handles                        recover_join, LoopW.join
 254-257 the tail               the writer taken in the loop            endReady_taken
                                or Partition::open of the tail blob     open_tail
 262-279 oldest index, Ok       the blob set, Holds and Apart           EndReady.ok
```

The walk ends with the objects of the store's partition framed (`FrameOf`) and the cells of the
store's buffers kept. From the two, `FrameOf.live` gives the live checkpoint store that
`RecoverLaw` asks, through the buffer laws.

When no writer holds the tail blob, the open of it needs what the loop and the join keep from
the world of the call: the objects under the tail's name, the plain objects of the writers of
the blobs below the tail (`SyncsOnly`: only syncs of the writers' handles ran), and the weak
memory with the id counter of the page cache (`LoopW.weak`). The open touches no object of
another blob, so every crash state still backs `size`.

In every visited world:

```text
 step                      why StopP holds in each world it passes through
 seal, open of the tail    total: a death inside is the crash of the run of some oracle tape
                           (always_of_tapes), whose crash clause keeps StopP
 try_join_all              ticket reads only (recover_join_always), which keep SafeAt
 drops of the error exits  closes and buffer releases only (R3Always.Calm)
 the rest                  pure computations
```
-/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.Journal.Model
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.FixedRecovery (Wr)
open commonware_runtime.utils.buffer.paged.sealed (Sealed)
open commonware_storage.metadata (Config)
open commonware_storage.journal.contiguous.blobs (Partition Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)

/-! ## The messages of the error exits -/

/-- An argument whose `fmt` on the formatter of a `String` appends some text and returns Ok. -/
def TextArg (a : core.fmt.rt.Argument) : Prop :=
  ∀ s : String, ∃ t : String, a.fmt (core.fmt.Formatter.ofString s) =
    pure (.Ok (), core.fmt.Formatter.ofString (s ++ t))

theorem textArg_ofText (t : String) : TextArg (Commonware.Std.Fmt.ofText t) :=
  fun s => ⟨t, by simp [Commonware.Std.Fmt.ofText]⟩

/-- The `Debug` argument of an `Option<u64>` appends its text (Std/FormatterLaws.lean). -/
theorem textArg_debug (x : Option U64) : TextArg ⟨core.fmt.Debug.fmt x⟩ :=
  fun s => ⟨_, Commonware.Std.Fmt.debug_opt_u64_ofString x s⟩

/-- The steps of `fmt::write` over a `String` with text arguments return Ok with some text. -/
theorem runSteps_textArgs (args : Array core.fmt.rt.Argument) (ha : ∀ a ∈ args, TextArg a) :
    ∀ (ss : List Commonware.Std.Fmt.Step) (s : String),
      (∀ i, Commonware.Std.Fmt.Step.arg i ∈ ss → i < args.size) →
      ∃ s', Commonware.Std.Fmt.runSteps args ss (core.fmt.Formatter.ofString s) =
        pure (.Ok (), core.fmt.Formatter.ofString s')
  | [], s, _ => ⟨s, rfl⟩
  | st :: rest, s, hs => by
    have hr : ∀ i, Commonware.Std.Fmt.Step.arg i ∈ rest → i < args.size :=
      fun i h => hs i (List.mem_cons_of_mem _ h)
    cases st with
    | lit t =>
      obtain ⟨s', h'⟩ := runSteps_textArgs args ha rest (s ++ t) hr
      exact ⟨s', by simp only [Commonware.Std.Fmt.runSteps,
        core.fmt.Formatter.write_str_ofString, pure_bind, h']⟩
    | arg i =>
      have hi : i < args.size := hs i List.mem_cons_self
      obtain ⟨t, ht⟩ := ha args[i] (Array.getElem_mem hi) s
      obtain ⟨s', h'⟩ := runSteps_textArgs args ha rest (s ++ t) hr
      refine ⟨s', ?_⟩
      simp only [Commonware.Std.Fmt.runSteps, Array.getElem?_eq_getElem hi,
        core.fmt.Formatter.withDefaults_ofString, ht, pure_bind,
        core.fmt.Formatter.with_state_ofString, h']

/-- `format!` of a template that decodes, with text arguments, returns some text. -/
theorem format_textArgs (tmpl : Array U8) (args : Array core.fmt.rt.Argument) (k : Nat)
    (ha : ∀ a ∈ args, TextArg a) (hk : args.size = k)
    (h : (Commonware.Std.Fmt.steps tmpl.toList k).isSome) :
    ∃ s, alloc.fmt.format ⟨tmpl, args⟩ = pure s := by
  subst hk
  obtain ⟨ss, hss⟩ := Option.isSome_iff_exists.mp h
  obtain ⟨s', h'⟩ := runSteps_textArgs args ha ss ""
    (Commonware.Std.Fmt.stepsGo_arg_lt _ _ _ _ _ hss)
  refine ⟨core.fmt.Formatter.stringOut (core.fmt.Formatter.ofString s'), ?_⟩
  unfold alloc.fmt.format Commonware.Std.Fmt.fmtWrite
  simp only [hss, h', pure_bind]


/-! ## What the walk keeps -/

/-- What every stop of the walk of `Writable::recover` keeps from the world `w0` where it
starts: every crash state shows the copies of the store that a crash state of `w0` shows, and
backs `size`. -/
def StopP (home : Config Unit) (G : Geom) (lo : Nat) (size : U64) (w0 w : World) : Prop :=
  Old (copiesView home.partition) w0 w ∧ CrashSafe (fun d => Backed G lo d size) w

theorem StopP.quiet {home : Config Unit} {G : Geom} {lo : Nat} {size : U64} {w0 w w' : World}
    (h : StopP home G lo size w0 w) (hq : QuietStep home (Backed G lo) w w') :
    StopP home G lo size w0 w' :=
  ⟨Commonware.Proofs.Journal.Old.trans h.1 hq.1, hq.2 size h.2⟩

theorem stopP_of_shrinks {home : Config Unit} {G : Geom} {lo : Nat} {size : U64} {w0 w : World}
    (hb : CrashSafe (fun d => Backed G lo d size) w0) (h : Runtime.Shrinks w0 w) :
    StopP home G lo size w0 w :=
  ⟨fun d hd => ⟨d, h.2 d hd, rfl⟩, h.crashSafe hb⟩

/-- A step that changed, of the cells of `w`, only cells of `cs` keeps cells of `w` outside `cs`. -/
theorem keeps_of_out {fp cs : List Nat} {w w' : World} (hc : Buf.CellsOut cs w w')
    (hlt : ∀ c ∈ fp, c < w.cells.length) (hd : ∀ c ∈ fp, c ∉ cs) : Buf.Keeps fp w w' :=
  ⟨hc.1, fun c hcf => hc.2 c (hlt c hcf) (hd c hcf)⟩

/-- What the walk of the generated `Writable.recover.closure_0` leaves, between the world `w0`
of the call and a world it stops in. -/
def walkPost
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (cp : Checkpoint Storage)
    (tail size : U64) (w0 : World) : Post (core.result.Result (Writable Storage) JError) where
  ok res w' := Tame w' ∧ StopP home G lo size w0 w' ∧
    Buf.Keeps (Buf.foot w0 ((storeContract n).handles cp.metadata)) w0 w' ∧
    ∀ blobs, res = .Ok blobs → FrameOf home w0 w' ∧ Rest home w' ∧
      Holds G tail.toNat blobs size size w' ∧ Model.Apart cp.metadata blobs w'
  crash w' := StopP home G lo size w0 w'
  div := True

/-- The state of the loop of the generated `Writable.recover.closure_0`. -/
abbrev RecS : Type :=
  Partition Storage × FixedRecovery.Pending Storage × U64 × Option U64 ×
    alloc.vec.Vec SB alloc.alloc.Global × alloc.vec.Vec SyncH alloc.alloc.Global ×
    Option (commonware_runtime.utils.buffer.paged.writer.Writer
      (commonware_runtime.Storage.Blob Storage)
      commonware_runtime.utils.buffer.paged.writer.Append) ×
    Option U64 × alloc.collections.btree.map.IntoIter U64 (Wr Storage) alloc.alloc.Global ×
    Bool × Bool × Bool

/-- The invariant of the loop: the fields that stay, and `LoopW` of the entries processed. -/
def RecInv (home : Config Unit) (hsS : List Buf.Handle) (w0 : World) (L : List (U64 × Wr Storage))
    (part : Partition Storage) (tail : U64) (oldest : Option U64) : RecS → World → Prop
  | (part', _, tail', oldest', sv, hv, tl, exp, it, f227, f228, f229), w =>
    part' = part ∧ tail' = tail ∧ oldest' = oldest ∧ f227 = false ∧ f228 = true ∧ f229 = true ∧
    ∃ (done : List (U64 × Wr Storage)) (tw : Option (U64 × Wr Storage)) (Ls : List (Wr Storage)),
      L = done ++ it.rest ∧ (∀ b, exp = some b → ∀ x ∈ done, x.1 < b) ∧
      (tw = none → ∀ x ∈ done, x.1 ≠ tail) ∧ (∀ x, tw = some x → x ∈ done ∧ x.1 = tail) ∧
      tl = tw.map (fun x => PagedOpen.toAppend x.2) ∧
      LoopW home hsS w0 (L.map (·.2)) (it.rest.map (·.2) ++ tw.toList.map (·.2)) Ls sv.toList
        hv.toList w

/-- `ne` of an `Option<u64>` and `Some(b)`: whether they differ. No hypotheses. -/
theorem ne_opt_some (a : Option U64) (b : U64) :
    core.cmp.PartialEq.ne a (some b) = pure (decide (a ≠ some b)) := by
  cases a with
  | none => rfl
  | some e =>
    show (do pure (!(← (pure (e == b) : M Bool)))) = _
    rw [pure_bind]
    by_cases h : e = b
    · subst h
      simp
    · rw [beq_false_of_ne h]
      simp [h]

/-- `b + 1` of a `u64` that does not overflow is above `b` and every value below it. -/
theorem lt_add_one_u64 {b c : U64} (h : b.toNat + (1 : U64).toNat < 2 ^ 64)
    (hc : c.toNat ≤ b.toNat) :
    c < b + 1 := by
  rw [UInt64.lt_iff_toNat_lt, UInt64.toNat_add, Nat.mod_eq_of_lt h]
  have : (1 : U64).toNat = 1 := rfl
  omega

/-- What `Writer::seal` asks of a writer of the map in the world `w0` where the loop starts. -/
theorem sealReady {G : Geom} {lo : Nat} {part : Partition Storage}
    {p : FixedRecovery.Pending Storage} {tail size : U64} {w0 : World} {home : Config Unit}
    (ht : Tailed G lo part p tail size w0) (hpart : G.part ≠ home.partition)
    {x : U64 × Wr Storage} (hx : x ∈ p.entries) :
    PagedInv.Shape x.2 w0 ∧ PagedInv.SmallTip x.2 ∧ Sealable x.2 ∧
      x.2.buffer.offset.toNat + PagedTip.un x.2.buffer.len < 2 ^ 64 ∧
      ¬ w0.disk.partIdx home.partition x.2.blob.val.id := by
  obtain ⟨⟨g, hi, -, hnm, -⟩, -, hfit, hsm⟩ := ht.writers x hx
  refine ⟨hi.shape, hsm, ht.sealable x hx, ?_, ?_⟩
  · rw [hi.shape.tip_off]
    have h1 : PagedInv.cpOf x.2 * PagedInv.psOf x.2 ≤
        PagedInv.cpOf x.2 * (PagedInv.psOf x.2 + 12) :=
      Nat.mul_le_mul_left _ (Nat.le_add_right _ _)
    have h2 : PagedInv.cpOf x.2 * (PagedInv.psOf x.2 + 12) ≤
        (PagedInv.cpOf x.2 + PagedTip.un x.2.buffer.len / PagedInv.psOf x.2 + 1) *
          (PagedInv.psOf x.2 + 12) :=
      Nat.mul_le_mul_right _ (Nat.le_trans (Nat.le_add_right _ _) (Nat.le_add_right _ _))
    have h3 := PagedInv.psOf_lt x.2
    unfold PagedInv.Fits fileMax at hfit
    unfold PagedInv.SmallTip at hsm
    omega
  · rintro ⟨f, hf, hin⟩
    have hp := hi.held.plain
    rw [hp.file] at hf
    cases hf
    rcases hin with ⟨m, hm, hpm⟩ | ⟨m, hlm, -⟩
    · rw [hp.name, hnm] at hm
      cases hm
      exact hpart hpm
    · rw [hp.settled] at hlm
      cases hlm

/-- The blob handles of writers that meet `WrOf` are open. -/
theorem WrOf.open_ {G : Geom} {b : Nat} {wr : Wr Storage} {D : Nat} {w : World}
    (h : WrOf G b wr D w) : (w.disk.handle? wr.blob.val.id).isSome := by
  obtain ⟨⟨g, hi, -⟩, -⟩ := h
  rw [hi.held.plain.handle]
  rfl


/-- The writer type of the tail of a blob set. -/
abbrev WrA : Type := commonware_runtime.utils.buffer.paged.writer.Writer
  (commonware_runtime.Storage.Blob Storage) commonware_runtime.utils.buffer.paged.writer.Append

/-- What the end of the walk of `Writable::recover` needs of the tail writer `t`, the read handles
`sv` and the world `w` it reaches: a world at rest, the tail holding the items below `size` and
knowing them durable, the read handles able to drop, and the cells of the tail, of the read
handles and of the buffers `hsS` of the store apart. -/
structure EndReady (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (hsS : List Buf.Handle)
    (tail size : U64) (w0 : World) (t : WrA) (sv : alloc.vec.Vec SB alloc.alloc.Global)
    (w : World) : Prop where
  stop : StopP home G lo size w0 w
  store : Buf.Keeps (Buf.foot w0 hsS) w0 w
  frame : FrameOf home w0 w
  rest : Rest home w
  held : SealedHeld sv.toList w
  fits : PagedInv.Fits t
  small : PagedInv.SmallTip t
  tailAt : ∃ g, TailAt G tail.toNat t g size w ∧ Knows G tail.toNat t g size w
  cnt_out : t.blob.strong.id ∉ sealedCells sv.toList ++ pageCells sv.toList w
  tip_out : ∀ c ∈ Buf.foot w (PagedInv.handles t),
    c ∉ sealedCells sv.toList ++ pageCells sv.toList w
  store_cnt : t.blob.strong.id ∉ Buf.foot w0 hsS
  store_tip : ∀ c ∈ Buf.foot w (PagedInv.handles t), c ∉ Buf.foot w0 hsS
  store_sealed : ∀ c ∈ Buf.foot w0 hsS, c ∉ sealedCells sv.toList ++ pageCells sv.toList w
  len : sv.toList.length < 2 ^ 57

/-- The history of a blob set with the read handles `sv` and no snapshot holds its counts and can
drop when the read handles can. -/
theorem historyHeld_of_sealed {part : Partition Storage}
    {m : commonware_storage.journal.contiguous.blobs.Metrics}
    {t : WrA} {idx : U64} {sv : alloc.vec.Vec SB alloc.alloc.Global} {w : World}
    (h : SealedHeld sv.toList w) : HistoryHeld ⟨part, m, t, idx, sv, none, none⟩ w :=
  ⟨h.alive, (fun _ ha => nomatch ha), by simpa [historyCells] using h.nodup, h.pages,
    fun x hx c hc => h.out x hx c (by simpa [historyCells] using hc), h.disj⟩

/-- The Ok outcome of the walk from `EndReady`: the blob set the generated code builds. -/
theorem EndReady.ok
    {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit} {cp : Checkpoint Storage}
    {tail size : U64} {w0 : World} {t : WrA} {sv : alloc.vec.Vec SB alloc.alloc.Global}
    {w : World}
    (h : EndReady n G lo home ((storeContract n).handles cp.metadata) tail size w0 t sv w)
    (hb0 : Buf.Bufs w0 ((storeContract n).handles cp.metadata))
    (part : Partition Storage) (m : commonware_storage.journal.contiguous.blobs.Metrics)
    (idx : U64) :
    (walkPost n G lo home cp tail size w0).ok (.Ok ⟨part, m, t, idx, sv, none, none⟩) w := by
  have htame : Tame w := Tame.of_pending_nil h.rest.wf h.rest.rest.idle
  obtain ⟨g, hta, hkn⟩ := h.tailAt
  have hbt : Buf.Bufs w (PagedInv.handles t) := hta.inv.shape.tip.bufs
  have hfs : Buf.foot w ((storeContract n).handles cp.metadata) =
      Buf.foot w0 ((storeContract n).handles cp.metadata) := Buf.foot_keeps hb0 h.store
  refine ⟨htame, h.stop, h.store, fun blobs hbl => ?_⟩
  cases hbl
  refine ⟨h.frame, h.rest, ⟨rfl, h.fits, h.small, historyHeld_of_sealed h.held, ?_,
    ⟨fun c hc => ?_, fun x hx => ⟨?_, fun c hc => ?_⟩⟩, g, hta, hkn⟩, ?_⟩
  · intro hm
    exact h.cnt_out (List.mem_append_left _ (by simpa [historyCells] using hm))
  · intro hm
    exact h.tip_out c hm (List.mem_append_left _ (by simpa [historyCells] using hc))
  · intro hm
    exact h.cnt_out (List.mem_append_right _ (List.mem_flatMap.mpr ⟨x, hx, hm⟩))
  · intro hm
    exact h.tip_out c hc (List.mem_append_right _ (List.mem_flatMap.mpr ⟨x, hx, hm⟩))
  · refine apart_of_parts (by rw [show (storeContract 0).handles cp.metadata =
      (storeContract n).handles cp.metadata from rfl]; exact (Buf.frame hb0 h.store).1) hbt
      (fun c hc hm => ?_) (fun c hc hm => ?_)
    · change c ∈ Buf.foot w ((storeContract n).handles cp.metadata) at hm
      rw [hfs] at hm
      rcases List.mem_cons.mp hc with rfl | hc
      · exact h.store_cnt hm
      · exact h.store_sealed c hm (List.mem_append_left _ (by simpa [historyCells] using hc))
    · change c ∈ Buf.foot w ((storeContract n).handles cp.metadata) at hm
      rw [hfs] at hm
      rcases List.mem_append.mp hc with hc | hc
      · exact h.store_tip c hc hm
      · exact h.store_sealed c hm (List.mem_append_right _ hc)


/-- The future of `try_join_all` over the sync handles `v`, as `joinHandles` builds it. -/
def joinFut (v : alloc.vec.Vec SyncH alloc.alloc.Global) :
    M (Future (core.result.Result (alloc.vec.Vec Unit alloc.alloc.Global)
      commonware_runtime.Error)) :=
  (letI : core.marker.Destruct Unit := instDestructUnit
   letI : core.marker.Destruct commonware_runtime.Error := commonware_runtime.Error.instDestruct
   letI : core.iter.traits.collect.IntoIterator (alloc.vec.Vec SyncH alloc.alloc.Global) :=
     alloc.vec.instIntoIteratorVec
   commonware_utils.futures.try_join_all.try_join_all (T := Unit)
     (E := commonware_runtime.Error))
  (Commonware.Std.Awaits.mk (D := SyncH) v commonware_runtime.utils.handle.Handle.poll)

/-- The join as the loop's end runs it: the await of `joinFut` under the drops of a cancellation,
then the rest `K`. It meets what `joinHandles` then `K` meets. -/
theorem wp_join_then {β : Type} (v : alloc.vec.Vec SyncH alloc.alloc.Global) (ds : List (M Unit))
    (K : core.result.Result (alloc.vec.Vec Unit alloc.alloc.Global) commonware_runtime.Error →
      M β) (Q : Post β) (w : World) (h : wp (joinHandles v >>= K) Q w) :
    wp (joinFut v >>= fun t128 => M.withDrops ds (Future.await t128) >>= K) Q w := by
  have e : joinHandles v = joinFut v >>= Future.await := rfl
  rw [e, bind_assoc, wp_bind] at h
  rw [wp_bind]
  refine wp_mono h (fun f w' hf => ?_) id (fun _ h => h) id
  rw [Post.bind_ok] at hf ⊢
  rw [wp_bind] at hf ⊢
  simpa only [wp_withDrops] using hf

/-- `EndReady` for the tail writer the loop took from the map: the writer of the entry `x` of the
tail blob, after the join returned Ok. -/
theorem endReady_taken
    {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit}
    {part : Partition Storage} {p : FixedRecovery.Pending Storage} {tail size : U64}
    {cp : Checkpoint Storage} {w0 w w' : World} {Ls : List (Wr Storage)}
    {sv : alloc.vec.Vec SB alloc.alloc.Global} {hv : alloc.vec.Vec SyncH alloc.alloc.Global}
    {x : U64 × Wr Storage} {all : List Nat} (ht : Tailed G lo part p tail size w0)
    (hte : TailExact G p tail size) (hsrt : (p.entries.map Prod.fst).Pairwise (· < ·))
    (hx : x ∈ p.entries) (hxt : x.1 = tail)
    (hs : LoopStart ((storeContract n).handles cp.metadata) w0 (p.entries.map (·.2)))
    (hW : LoopW home ((storeContract n).handles cp.metadata) w0 (p.entries.map (·.2)) [x.2] Ls
      sv.toList hv.toList w)
    (hJK : JoinKeeps home w0 all [x.2.blob.val.id] w') (hco : Buf.CellsOut [] w w')
    (hpend : w'.pending = []) :
    EndReady n G lo home ((storeContract n).handles cp.metadata) tail size w0
      (PagedOpen.toAppend x.2) sv w' := by
  obtain ⟨hsh, hfr, htk, hfk, -⟩ := hJK
  have hx1 : x.2 ∈ [x.2] := List.mem_singleton_self _
  have hxL : x.2 ∈ p.entries.map (·.2) := List.mem_map_of_mem hx
  have hwf : w'.disk.WellFormed := hsh.1.disk
  have hfresh : w'.Fresh := ⟨htk.done, htk.pending⟩
  -- Cells of w are kept: the join changed none.
  have hkw : ∀ fp : List Nat, (∀ c ∈ fp, c < w.cells.length) → Buf.Keeps fp w w' :=
    fun fp hlt => keeps_of_out hco hlt fun _ _ h => nomatch h
  obtain ⟨hU, hfe⟩ := hW.dropU hs
  have hap := hW.apartU hs
  -- The writer of the tail in w0 and its ghost.
  obtain ⟨⟨g, hi, hfull, hnm, hD⟩, hps, hfit, hsm⟩ := ht.writers x hx
  have hst := (ht.sealable x hx).1
  have hk0 : Buf.Keeps (x.2.blob.strong.id :: Buf.foot w0 (PagedInv.handles x.2)) w0 w' :=
    keeps_trans (hW.keep x.2 hx1) (hkw _ fun c hc => Nat.lt_of_lt_of_le (by
      rcases List.mem_cons.mp hc with rfl | hc
      · exact hs.lt_count hxL
      · exact hs.lt_tip hxL c hc) (hW.keep x.2 hx1).1)
  have hfoot : Buf.foot w' (PagedInv.handles x.2) = Buf.foot w0 (PagedInv.handles x.2) :=
    Buf.foot_keeps (hs.drop.bufs x.2 hxL) (Buf.keeps_mono hk0 fun c hc => List.mem_cons_of_mem _ hc)
  have hcnt : PagedInv.CountKept x.2 w0 w' := fun ha ho => by
    obtain ⟨m, l, hm, h1⟩ := ha
    refine ⟨⟨m, l, ?_, h1⟩, by rw [hfoot]; exact ho⟩
    show w'.cells[x.2.blob.strong.id]? = _
    rw [hk0.2 _ List.mem_cons_self]
    exact hm
  have hfile : w'.disk.files[x.2.blob.val.id]? = w0.disk.files[x.2.blob.val.id]? :=
    hfk.1 _ List.mem_cons_self
  have hinv : PagedInv.Inv x.2 w' g :=
    Inv.after_others hi hst (Buf.keeps_mono hk0 fun c hc => List.mem_cons_of_mem _ hc) hcnt
      (held_of_files hi.held hfile hfresh hwf) hpend
  -- The size of the tail writer: the bytes of the items below size.
  have hsz : PagedInv.sizeOf x.2 = G.bytesBelow tail.toNat size.toNat := by
    rcases hte.size with ⟨y, hy, hyt, hys⟩ | ⟨hno, -⟩
    · have hyx : y.2 = x.2 := by
        obtain ⟨k, v⟩ := y
        obtain ⟨k', v'⟩ := x
        simp only at hyt hxt
        subst hyt hxt
        exact R3R.value_unique hsrt hy hx
      rw [← hyx]
      exact hys
    · exact absurd hxt (hno x hx)
  have hnle : size.toNat ≤ (tail.toNat + 1) * G.perBlob := by
    have h1 := ht.tail_eq
    have h2 := Nat.lt_div_mul_add (a := size.toNat) ht.per_blob
    rw [← h1] at h2
    rw [Nat.add_mul, Nat.one_mul]
    omega
  have hta : TailAt G tail.toNat (PagedOpen.toAppend x.2) g size w' :=
    ⟨PagedOpen.inv_toAppend hinv, hfull, by rw [hnm, hxt], hps, hsz, hnle⟩
  -- What the cells of w' keep from w.
  have hss : SealedHeld sv.toList w' ∧
      ∀ y ∈ sv.toList, Buf.foot w' (pageOf y) = Buf.foot w (pageOf y) :=
    hW.held.keep hco (fun _ _ h => nomatch h) fun y hy =>
      ⟨PagedInv.alive_of_cellsOut (hW.held.alive y hy).1 hco (fun h => nomatch h),
        PagedInv.alive_of_cellsOut (hW.held.alive y hy).2 hco (fun h => nomatch h)⟩
  have hpc : pageCells sv.toList w' = pageCells sv.toList w := pageCells_congr hss.2
  have hfw : Buf.foot w (PagedInv.handles x.2) = Buf.foot w0 (PagedInv.handles x.2) := hfe x.2 hx1
  have hLs : Ls.length < 2 ^ 57 := by
    have := hW.perm.length_eq
    simp only [List.length_append, List.length_map, List.length_singleton] at this
    have := hte.len
    omega
  refine
    { stop := stopP_of_shrinks ht.backed hsh
      store := keeps_trans hW.store (hkw _ fun c hc =>
        Nat.lt_of_lt_of_le (Buf.foot_lt hs.store c hc) hW.store.1)
      frame := hfr
      rest := RestJ.empty ⟨hpend, hfresh, hwf.links⟩ hwf
      held := hss.1
      fits := hfit
      small := hsm
      tailAt := ⟨g, hta, hnle, Or.inl (by
        show G.bytesBelow tail.toNat size.toNat ≤ PagedInv.syncedLen (PagedInv.psOf x.2) g
        rw [← hsz]; exact hD)⟩
      cnt_out := by
        rw [hpc]
        exact hap _ (List.mem_flatMap.mpr ⟨x.2, hx1, List.mem_cons_self⟩)
      tip_out := fun c hc => by
        rw [hpc]
        refine hap c (List.mem_flatMap.mpr ⟨x.2, hx1, List.mem_cons_of_mem _ ?_⟩)
        have hc' : c ∈ Buf.foot w' (PagedInv.handles x.2) := hc
        rw [hfoot, ← hfw] at hc'
        exact hc'
      store_cnt := (hs.out x.2 hxL).1
      store_tip := fun c hc => by
        have hc' : c ∈ Buf.foot w' (PagedInv.handles x.2) := hc
        rw [hfoot] at hc'
        exact (hs.out x.2 hxL).2 c hc'
      store_sealed := fun c hc => by
        rw [hpc]
        exact hW.store_out hs c hc
      len := by rw [hW.len_ss]; exact hLs }

/-- The name of blob `z` of the layout is not a name of blob `tail` in any partition, when
`z` is not `tail`: the layout names blob `x` by its eight byte name. -/
theorem name_ne_tail {G : Geom} (hkey : ∀ x : U64, G.key x.toNat = blobKey x) (P : String)
    {z tail : U64} (hne : z ≠ tail) :
    (⟨G.part, G.key z.toNat⟩ : BlobName) ≠ ⟨P, Commonware.Std.beBytes 8 tail.toNat⟩ := by
  intro h
  have hk : G.key z.toNat = Commonware.Std.beBytes 8 tail.toNat := congrArg BlobName.name h
  rw [hkey] at hk
  exact hne (R3R.blobKey_inj hk)

/--
`Partition::open` of the tail blob when no writer holds it (blobs.rs 256), in a world at rest
next to the open checkpoint store, by the frame rule (`R3W.open_recovery_f`).

Premises: a world at rest, a blob partition that is not the store's, the layout that names
blob `x` by its eight byte name, the page size of the layout and not zero, a write buffer
whose page multiple fits in `u64`, room for one more page under the tail's name (`Room`), no
byte in any crash content of an object under it (`Empty`), and the id counter of the page
cache.

Outcomes. Ok or Err: `KeptF`: a world at rest, the objects of the store's partition and the
stored replies kept, every object the open does not touch kept, and no cell of `w` changed.
Ok t: the count cell of the writer and the cells its tip reaches are new, and the writer is
attached to the tail blob with nothing in it: its size is 0, its page size is the layout's, it
fits and buffers less than a page. Panic: never. Crash: `KeptCrash` for the objects the open
touches. Divergence: never.
-/
theorem open_tail [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {n : Nat} {G : Geom} {home : Config Unit} {part : Partition Storage}
    {tail : U64} {w : World} (hkey : ∀ x : U64, G.key x.toNat = blobKey x)
    (hpart : G.part ≠ home.partition) (hname : part.name = G.part)
    (hps : (Commonware.Proofs.PagedBuild.WriterEnv.pageSizeOf part.page_cache).val.toNat = G.ps)
    (hps0 : (Commonware.Proofs.PagedBuild.WriterEnv.pageSizeOf part.page_cache).val ≠ 0)
    (hcap : PagedTip.nextMul (PagedTip.un part.write_buffer.val) G.ps < 2 ^ 64)
    (hr : Rest home w) (hroom : R3W.Room G.ps (R3R.nmOf G tail) w)
    (hempty : R3W.Empty (R3R.nmOf G tail) w)
    {x : U64} (hcnt : w.WeakCounter (PagedOpen.OpenEnv.counter part.page_cache).id x) :
    wp (commonware_storage.journal.contiguous.blobs.Partition.«open».closure_0 part tail)
      { ok := fun r w' => R3W.KeptF (w.disk.partIdx home.partition) (· = G.part) home
            ((Request.open part.name (Commonware.Std.beBytes 8 tail.toNat) 0 0).touches w.disk)
            w w' ∧ Buf.CellsOut [] w w' ∧
          ∀ t, r = .Ok t → w.cells.length ≤ t.blob.strong.id ∧
            Buf.FootFrom [] w w' (PagedInv.handles t) ∧
            ∃ g, PagedInv.Inv t w' g ∧ PagedInv.AllFull t g.f.visible ∧
              g.nm = R3R.nmOf G tail ∧ PagedInv.psOf t = G.ps ∧ PagedInv.sizeOf t = 0 ∧
              PagedInv.Fits t ∧ PagedInv.SmallTip t
        panic := False
        crash := fun w' => R3W.KeptCrash n home
            ((Request.open part.name (Commonware.Std.beBytes 8 tail.toNat) 0 0).touches w.disk)
            w w'
        div := False } w := by
  have hrh : RestH (w.disk.partIdx home.partition) (· = G.part) home w :=
    RestH.init hr.rest hr.wf (fun h => hpart h.symm)
  have hnm : (⟨part.name, Commonware.Std.beBytes 8 tail.toNat⟩ : BlobName) = R3R.nmOf G tail := by
    rw [hname, R3R.nmOf, hkey]
    rfl
  have hcapP : PagedTip.nextMul (PagedTip.un part.write_buffer.val)
      (Commonware.Proofs.PagedBuild.WriterEnv.pageSizeOf part.page_cache).val.toNat < 2 ^ 64 := by
    rw [hps]; exact hcap
  have hroomP : R3W.Room
      (Commonware.Proofs.PagedBuild.WriterEnv.pageSizeOf part.page_cache).val.toNat
      ⟨part.name, Commonware.Std.beBytes 8 tail.toNat⟩ w := by
    rw [hps, hnm]; exact hroom
  refine wp_mono (R3W.wp_partition_open_of part tail
    (R3W.open_recovery_f (n := n) (BlobPart := (· = G.part)) (fun h => hpart h.symm) part hname
      tail hrh hps0 hcapP hroomP hcnt)) ?_ (fun h => h) ?_ (fun h => h)
  · rintro r w' ⟨r0, rfl, hk, -, hok, hcells⟩
    refine ⟨hk, hcells.1, fun t ht => ?_⟩
    cases r0 with
    | Err e => simp [R3W.appendOf] at ht
    | Ok wr =>
      simp only [R3W.appendOf, core.result.Result.Ok.injEq] at ht
      subst ht
      obtain ⟨-, -, -, g, f, hat, hsl, hvis, -, hdur, -⟩ := hok wr rfl
      obtain ⟨hlt, hff⟩ := hcells.2 wr rfl
      have hc0 : f.durable.size = 0 := by
        rcases hdur with h | ⟨j, f0, hf0, hn0, hc0⟩
        · rw [h]; rfl
        · rw [hnm] at hn0
          exact hempty j f0 hf0 hn0 _ hc0
      obtain ⟨hsz, hcp⟩ := R3W.attached_empty hat hsl hvis hc0
      refine ⟨hlt, hff, g, PagedOpen.inv_toAppend hat.inv, fun i hi => ?_, ?_, ?_, hsz, hat.fits,
        hat.small⟩
      · have hcp' : PagedInv.cpOf (PagedOpen.toAppend wr) = 0 := hcp
        rw [hcp'] at hi
        exact absurd hi (Nat.not_lt_zero _)
      · rw [hat.nm_eq, hnm]
      · show PagedInv.psOf wr = G.ps
        rw [hat.ps_eq, hps]
  · rintro w' ⟨hk, -⟩
    exact hk

/-! ## Every visited world of the walk -/

open Commonware.Proofs.FixedJournal.R3Always (Calm calm_pure calm_writer calm_sealed calm_dropSlice
  calm_dropSlice calm_drop_if calm_checkpoint StopD stopD_iff)

section visited

/-- A ticket read issues nothing, so it keeps every crash invariant of a tame world. -/
theorem safeAt_ticketRead_stable (I : Disk → Prop) : World.Stable Eff.TicketRead (SafeAt I) where
  next := fun e he _ _ _ hw hx =>
    hw.exec_next (fun q hq => by subst hq; exact ticketRead_issuesNothing _ he) hx
  crash := fun e he _ _ hw hx =>
    hw.exec_crash (fun q hq => by subst hq; exact ticketRead_issuesNothing _ he) hx

/-- `StopP` in a world is `StopD` in each of its crash states. -/
theorem stopP_iff {home : Config Unit} {G : Geom} {lo : Nat} {size : U64} {w0 w : World} :
    StopP home G lo size w0 w ↔ CrashSafe (StopD G lo home size w0) w :=
  stopD_iff.symm

/-- Code that keeps every crash invariant keeps `StopP` in every world it passes through, from
a tame world. -/
theorem StopP.always_of_calm {α : Type} {m : M α} {home : Config Unit} {G : Geom} {lo : Nat}
    {size : U64} {w0 w : World} (hc : Calm m) (ht : Tame w) (h : StopP home G lo size w0 w) :
    m.Always (StopP home G lo size w0) w :=
  (hc _ w ⟨ht, stopP_iff.mp h⟩).mono fun _ h' => stopP_iff.mpr h'.2

/-- An entry of the map of recovered writers drops its writer: the key drops without effect. -/
theorem calm_entry [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (kv : U64 × Wr Storage) : Calm (core.mem.drop_glue kv) := by
  show Calm (M.dropParts [core.mem.drop_glue kv.1, core.mem.drop_glue kv.2])
  rw [show core.mem.drop_glue kv.1 = (pure () : M Unit) from rfl, M.dropParts_pure_cons,
    M.dropParts_single]
  exact fun I w hs => (calm_writer kv.2 I w hs).erase

/-- The map of recovered writers drops its entries in key order. -/
theorem calm_pending [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (m : FixedRecovery.Pending Storage) : Calm (core.mem.drop_glue m) := by
  show Calm (Commonware.Std.dropSlice m.entries)
  exact calm_dropSlice fun x _ => calm_entry x

/-- An optional writer drops the writer it holds. -/
theorem calm_optWriter [LawProof.OwnerDropsRun RawBytes.callerOwners] {Phase : Type}
    (o : Option (commonware_runtime.utils.buffer.paged.writer.Writer (SBlob Storage) Phase)) :
    Calm (core.mem.drop_glue o) := by
  cases o with
  | none => exact calm_pure ()
  | some x => exact calm_writer x

/-- The sync handles that the seals returned drop without effect (`drop_sealHandles`). -/
theorem calm_sealHandles (v : alloc.vec.Vec SyncH alloc.alloc.Global)
    (h : ∀ hd ∈ v.toList, PagedSync.HandleOf hd .Clean ∨
      ∃ t, PagedSync.HandleOf hd (.Pending (PagedSync.completionOf t))) :
    Calm (core.mem.drop_glue v) := by
  rw [drop_sealHandles v h]
  exact calm_pure ()

/-- Every world a run passes through from a world with a well formed disk has a well formed
disk: an effect changes the disk only through `Disk.complete` (`Glue.stable_wellFormed`). -/
theorem always_wf {α : Type} (m : M α) {w : World} (h : w.disk.WellFormed) :
    M.Always m (fun v => v.disk.WellFormed) w :=
  M.Within.always (A := fun _ => True)
    ⟨fun e _ w _ w' hw hx => by
        have h' := Glue.stable_wellFormed e w hw
        rw [hx] at h'
        exact h',
      fun e _ w w' hw hx => by
        have h' := Glue.stable_wellFormed e w hw
        rw [hx] at h'
        exact h'⟩
    (M.within_true m) h

/--
A `wp` fact at every oracle tape whose return and crash clauses keep a crash invariant gives the
invariant in every world the run passes through. A death at a visited world leaves crash states
that a run with some tape reaches at a return or a crash (`M.crashSafe_of_wp`).

Premises: the fact at every tape, with no panic and no divergence, and a well formed disk at the
start. Outcome: every crash state of every visited world meets `I`.
-/
theorem always_of_tapes {α : Type} {m : M α} {I : Disk → Prop} {w : World}
    {R : (Nat → Nat) → World → Prop}
    (hwp : ∀ τ, wp m { ok := fun _ w' => R τ w', crash := R τ } (w.withTape τ))
    (hR : ∀ τ w', R τ w' → CrashSafe I w') (hwf : w.disk.WellFormed) :
    M.Always m (CrashSafe I) w := fun v hvis =>
  let ⟨_, hv⟩ := hvis
  M.crashSafe_of_wp (Q := { ok := fun _ w' => CrashSafe I w', crash := CrashSafe I })
    (fun τ => wp_mono (hwp τ) (fun _ w' h => hR τ w' h) id (fun w' h => hR τ w' h) id)
    (fun _ _ h => h) (fun _ h => h) id id hv (always_wf m hwf v hvis)

/-- The join of the sync handles as the loop's end runs it, with the worlds it passes through
(`wp_join_then`). -/
theorem wpv_join_then {β : Type} {V : World → Prop} (v : alloc.vec.Vec SyncH alloc.alloc.Global)
    (ds : List (M Unit))
    (K : core.result.Result (alloc.vec.Vec Unit alloc.alloc.Global) commonware_runtime.Error →
      M β) (Q : Post β) (w : World) (h : wpv V (joinHandles v >>= K) Q w) :
    wpv V (joinFut v >>= fun t128 => M.withDrops ds (Future.await t128) >>= K) Q w := by
  have e : joinHandles v = joinFut v >>= Future.await := rfl
  rw [e, bind_assoc, wpv_bind] at h
  rw [wpv_bind]
  refine wpv_mono h (fun f w' hf => ?_) id (fun _ h => h) id (fun _ h => h)
  rw [Post.bindV_ok] at hf ⊢
  exact (wpv_withDrops_bind _ _ _ _ _).mpr hf

@[simp] theorem wpv_await {α : Type} {V : World → Prop} (f : Future α) (Q : Post α) (w : World) :
    wpv V (Future.await f) Q w = wpv V f Q w := rfl

/--
`LoopW.seal` in every visited world: every crash state is one of `w0`, so a crash invariant of
`w0` holds. The seal returns or dies at a step (`PagedSeal.wp_seal_quiet`), so a death inside
it is covered by the run of some oracle tape (`always_of_tapes`).

Premises: those of `LoopW.seal`, and `I` in every crash state of `w0`.
-/
theorem LoopW.seal_always {home : Config Unit} {hsS : List Buf.Handle} {w0 w : World}
    {Lw U Ls : List (Wr Storage)} {ss : List SB} {hl : List SyncH} {u : Wr Storage}
    (h : LoopW home hsS w0 Lw (u :: U) Ls ss hl w) (hs : LoopStart hsS w0 Lw)
    (hsh : PagedInv.Shape u w0) (hsm : PagedInv.SmallTip u) (hsl : Sealable u)
    (hsz : u.buffer.offset.toNat + PagedTip.un u.buffer.len < 2 ^ 64) {I : Disk → Prop}
    (hI : CrashSafe I w0) :
    (commonware_runtime.utils.buffer.paged.writer.Writer_Append.seal.closure_0
      (PagedOpen.toAppend u)).Always (CrashSafe I) w := by
  obtain ⟨hU, -⟩ := h.dropU hs
  have hu : u ∈ u :: U := List.mem_cons_self
  have hku : Buf.Keeps (Buf.foot w0 (PagedInv.handles u)) w0 w :=
    Buf.keeps_mono (h.keep u hu) fun c hc => List.mem_cons_of_mem _ hc
  have hshw := (hsh.frame hku).1
  have hQ : PagedSeal.Quiet (PagedOpen.toAppend u) [] w :=
    ⟨⟨hshw.ps_pos, hshw.tip, hshw.tip_ps, hshw.tip_off, hshw.ds_none⟩, hsm,
      dirtyB_of_flushed hsl.2, hsl.1, hsz, by rw [List.append_nil]; exact hU.bufs u hu,
      hU.held.1 u hu, by rw [List.append_nil]; exact hU.out u hu u hu⟩
  have hsh0 : ∀ τ, Runtime.Shrinks w0 (w.withTape τ) := fun _ =>
    ⟨Tame.congr (w := w) rfl rfl h.shrinks.1, h.shrinks.2⟩
  exact always_of_tapes (R := fun _ w' => Runtime.Shrinks w0 w')
    (fun τ => PagedSeal.wp_seal_quiet (PagedOpen.toAppend u) (hQ.cells (w₁ := w.withTape τ) rfl) _
      (fun _ _ _ _ hio _ _ _ _ _ _ _ hr₁ _ _ _ _ _ _ _ =>
        shrinks_rest (shrinks_sealIO (hsh0 τ) hio) hr₁)
      (fun _ _ _ hio hr₁ => shrinks_rest (shrinks_sealIO (hsh0 τ) hio) hr₁))
    (fun _ _ h' => h'.crashSafe hI) h.shrinks.1.disk

end visited

set_option maxHeartbeats 4000000 in
/--
The generated `Writable.recover.closure_0` meets `walkPost`, and in every world its run passes
through, also on a run that never returns, every crash state backs `size` and shows old copies of
the store (`StopP`). The tail blob is the writer of the map that holds it, or opened when none
does (blobs.rs 256).

Premises: those of `RecoverLaw` but the home of the store.

Outcomes (`walkPost`). Ok or Err: a tame world, every crash state backs `size` and shows old
copies of the store, and the buffers of the store kept their cells. Ok blobs: a world at rest,
the store usable, `Holds` of the blob set with the tail blob, the blob set apart from the store.
Panic: never. Crash: every crash state backs `size` and shows old copies. Divergence: allowed.
Every visited world: `StopP`. The seals and the open of the tail blob return or die at a step,
so a death inside them is covered by the run of some oracle tape (`always_of_tapes`). The join
reads tickets only (`recover_join_always`). The drops of the error exits close blob handles and
release buffers only, which keeps every crash invariant (`R3Always.Calm`).
-/
theorem recover_walk [LawProof.OwnerDropsRun RawBytes.callerOwners] {n : Nat} {G : Geom} {lo : Nat}
    {home : Config Unit}
    (part : Partition Storage) (p : FixedRecovery.Pending Storage) (tail size : U64)
    (cp : Checkpoint Storage) (w0 : World) (hr : Rest home w0)
    (hpart : G.part ≠ home.partition) (ht : Tailed G lo part p tail size w0)
    (hte : TailExact G p tail size) (hl : (storeContract n).Live cp.metadata w0)
    (hap : R3R.WApart p.entries w0) (hco : R3R.CountsOut n cp p.entries w0)
    (hot : R3R.OpenTail G part p tail w0) (hkey : ∀ x : U64, G.key x.toNat = blobKey x)
    (hsrt : (p.entries.map Prod.fst).Pairwise (· < ·)) :
    wpv (StopP home G lo size w0) (Writable.recover.closure_0 part p tail)
      (walkPost n G lo home cp tail size w0) w0 := by
  have hs := loopStart_of ht hap hco hl hkey hsrt
  have hstop0 : StopP home G lo size w0 w0 := ⟨fun d hd => ⟨d, hd, rfl⟩, ht.backed⟩
  have htame0 : Tame w0 := Tame.of_pending_nil hr.wf hr.rest.idle
  unfold Writable.recover.closure_0
  rw [M.onDrops_bind, wpv_onDrops]
  extract_lets bb197 bb194 t228 t227 tl0 bb191 bb190 t213 t214 bb141 bb471 bb474 jp1 bb184 y14
    y13 y12 y11 y10 y9 y8 y7 t81 t80 bb477 bb14 part3 pend4 tail5 t10 t15 y6 y5 y4 y3 y2 y1 y0
    t30 t29 jp0
  -- The drops of the error exits close blob handles and release buffers only.
  have hc194 : ∀ (e : JError) (pm : FixedRecovery.Pending Storage) (f : Bool),
      Calm (bb194 (.Err e) part pm f) := by
    intro e pm f
    simp only [bb194, bb197, Model.partition_glue, pure_bind]
    exact (calm_drop_if (calm_pending pm) f).bind fun _ => calm_pure _
  have hc190 : ∀ (e : JError) (pm : FixedRecovery.Pending Storage)
      (sv : alloc.vec.Vec SB alloc.alloc.Global) (hv : alloc.vec.Vec SyncH alloc.alloc.Global)
      (tl : Option WrA) (f228 f229 : Bool),
      (f228 = true → ∀ hd ∈ hv.toList, PagedSync.HandleOf hd .Clean ∨
        ∃ t, PagedSync.HandleOf hd (.Pending (PagedSync.completionOf t))) →
      Calm (bb190 (.Err e) part pm sv hv tl false f228 f229) := by
    intro e pm sv hv tl f228 f229 hsh
    have hrest : Calm (core.mem.drop_glue_if f228 hv >>= fun _ =>
        core.mem.drop_glue sv >>= fun _ => bb194 (.Err e) part pm false) := by
      refine Calm.bind ?_ fun _ => (calm_dropSlice fun x _ => calm_sealed x).bind fun _ =>
        hc194 e pm false
      cases f228
      · exact calm_pure ()
      · exact calm_sealHandles hv (hsh rfl)
    simp only [bb190, bb191]
    cases tl with
    | none => exact hrest
    | some x =>
      exact Calm.bind (calm_pure x) fun x1 => (calm_drop_if (calm_writer x1) f229).bind fun _ =>
        hrest
  -- The drops of the map and of the partition handle, then the return of an error.
  have h194 : ∀ (e : JError) (pm : FixedRecovery.Pending Storage) (w : World),
      Tame w → StopP home G lo size w0 w →
      Buf.Keeps (Buf.foot w0 ((storeContract n).handles cp.metadata)) w0 w →
      wpv (StopP home G lo size w0) (bb194 (.Err e) part pm false)
        (walkPost n G lo home cp tail size w0) w := by
    intro e pm w htw hsw hkw
    simp only [bb194, bb197, core.mem.drop_glue_if, Bool.false_eq_true, ite_false, pure_bind,
      Model.partition_glue, wpv_pure]
    exact ⟨⟨htw, hsw, hkw, fun _ h => nomatch h⟩, hsw⟩
  -- The exit of the entry check: the drops of the map and of the partition handle.
  have h194e : ∀ (e : JError),
      wpv (StopP home G lo size w0) (bb194 (.Err e) part p true)
        (walkPost n G lo home cp tail size w0) w0 := by
    intro e
    refine ⟨?_, StopP.always_of_calm (hc194 e p true) htame0 hstop0⟩
    simp only [bb194, bb197]
    refine Model.drop_if_then_on (quiet_pending_tame (home := home) (Bk := Backed G lo) p
      (dropCells (p.entries.map (·.2)) w0)) true _ (walkPost n G lo home cp tail size w0)
      (StopP home G lo size w0) (fun _ _ h hq => h.quiet hq) htame0
      (fun _ => ⟨hap, fun _ h => h⟩) hstop0 (fun _ h => h) (fun w' htw' hsw' hc => ?_)
    simp only [Model.partition_glue, pure_bind, wp_pure]
    exact ⟨htw', hsw', keeps_of_out hc (fun c hc' => Buf.foot_lt hs.store c hc')
      (hs.store_apart (fun x hx => hx) (fun _ _ => rfl)), fun _ h => nomatch h⟩
  -- The exit at the contiguity check: the drops of the writer of the entry, the entries left,
  -- the held tail writer, the sync handles and the read handles, then of the partition handle.
  have h184 : ∀ (e : JError) (pm : FixedRecovery.Pending Storage)
      (sv : alloc.vec.Vec SB alloc.alloc.Global) (hv : alloc.vec.Vec SyncH alloc.alloc.Global)
      (cur : Wr Storage) (rest : List (U64 × Wr Storage)) (tw : Option (U64 × Wr Storage))
      (Ls : List (Wr Storage)) (w : World),
      LoopW home ((storeContract n).handles cp.metadata) w0 (p.entries.map (·.2))
        (cur :: (rest.map (·.2) ++ tw.toList.map (·.2))) Ls sv.toList hv.toList w →
      StopP home G lo size w0 w →
      wpv (StopP home G lo size w0) (bb184 (.Err e) part pm sv hv
        (tw.map fun x => PagedOpen.toAppend x.2) ⟨rest⟩ (PagedOpen.toAppend cur) false true true
        true) (walkPost n G lo home cp tail size w0) w := by
    intro e pm sv hv cur rest tw Ls w hW hsw
    refine ⟨?_, StopP.always_of_calm ?_ hW.shrinks.1 hsw⟩
    · simp only [bb184, bb190, bb191, core.mem.drop_glue_if, ite_true]
      have hx := LoopW.exit hW hs sv rfl hv rfl _ (walkPost n G lo home cp tail size w0)
        (StopP home G lo size w0) (fun _ _ h hq => h.quiet hq) hsw (fun _ h => h)
        fun w' htw' hsw' hk' => (h194 e pm w' htw' hsw' hk').1
      cases tw <;> exact hx
    · simp only [bb184]
      exact (calm_drop_if (calm_writer _) true).bind fun _ => (calm_pending ⟨rest⟩).bind fun _ =>
        hc190 e pm sv hv _ true true fun _ hd hm => (hW.handles hd hm).shape
  -- The exit after the join: the held tail writer, then the read handles, then the map and the
  -- partition handle.
  have h190 : ∀ (e : JError) (pm : FixedRecovery.Pending Storage)
      (sv : alloc.vec.Vec SB alloc.alloc.Global) (hv : alloc.vec.Vec SyncH alloc.alloc.Global)
      (tl : Option WrA) (f229 : Bool) (w : World),
      Tame w → StopP home G lo size w0 w →
      Buf.Keeps (Buf.foot w0 ((storeContract n).handles cp.metadata)) w0 w →
      SealedHeld sv.toList w →
      (∀ s, (if f229 then tl else none) = some s → s.blob.Alive w ∧
        Buf.Bufs w (PagedInv.handles s) ∧ s.blob.strong.id ∉ Buf.foot w (PagedInv.handles s) ∧
        ∀ c ∈ s.blob.strong.id :: Buf.foot w (PagedInv.handles s),
          c ∉ sealedCells sv.toList ++ pageCells sv.toList w) →
      (∀ c ∈ Buf.foot w0 ((storeContract n).handles cp.metadata),
        c ∉ sealedCells sv.toList ++ pageCells sv.toList w ∧
        ∀ s, (if f229 then tl else none) = some s →
          c ∉ s.blob.strong.id :: Buf.foot w (PagedInv.handles s)) →
      wpv (StopP home G lo size w0) (bb190 (.Err e) part pm sv hv tl false false f229)
        (walkPost n G lo home cp tail size w0) w := by
    intro e pm sv hv tl f229 w htw hsw hkw hss htl hfp
    refine ⟨?_, StopP.always_of_calm (hc190 e pm sv hv tl false f229 fun h => nomatch h) htw hsw⟩
    have hgoal := exit_tail_sealed (home := home) (Bk := Backed G lo) (if f229 then tl else none)
      sv (bb194 (.Err e) part pm false) (walkPost n G lo home cp tail size w0)
      (StopP home G lo size w0) (fun _ _ h hq => h.quiet hq) htw hsw htl hss (fun _ h => h)
      (Buf.foot w0 ((storeContract n).handles cp.metadata))
      (fun c hc => ⟨Nat.lt_of_lt_of_le (Buf.foot_lt hs.store c hc) hkw.1, (hfp c hc).1,
        (hfp c hc).2⟩)
      fun w' htw' hsw' hk' => (h194 e pm w' htw' hsw' (keeps_trans hkw hk')).1
    cases f229 <;> cases tl <;>
      simp only [bb190, bb191, core.mem.drop_glue_if, Bool.false_eq_true, ite_false, ite_true,
        pure_bind] at hgoal ⊢ <;>
      exact hgoal
  -- The end: the index of the oldest blob, then the blob set or the error exit.
  have h141 : ∀ (pm : FixedRecovery.Pending Storage) (oldest : Option U64)
      (sv : alloc.vec.Vec SB alloc.alloc.Global) (hv : alloc.vec.Vec SyncH alloc.alloc.Global)
      (tl : Option WrA) (t : WrA) (f229 : Bool) (w : World),
      (if f229 then tl else none) = none →
      EndReady n G lo home ((storeContract n).handles cp.metadata) tail size w0 t sv w →
      wpv (StopP home G lo size w0) (bb141 part pm tail oldest sv hv tl t false false f229)
        (walkPost n G lo home cp tail size w0) w := by
    intro pm oldest sv hv tl t f229 w htl0 hR
    -- The computation of the index of the oldest blob returns, as Ok or as an error.
    have hfilt : ∀ o : Option U64, ∃ o', core.option.Option.filter o
        (Writable.recover.closure_0.closure_0 sv oldest) = pure o' := by
      intro o
      cases o with
      | none => exact ⟨none, rfl⟩
      | some v =>
        have hb : ∃ b, Writable.recover.closure_0.closure_0 sv oldest v = pure b := by
          unfold Writable.recover.closure_0.closure_0
          simp only [alloc.vec.Vec.is_empty, pure_bind]
          split
          · exact ⟨true, rfl⟩
          · cases oldest with
            | none => exact ⟨false, rfl⟩
            | some o => exact ⟨v == o, rfl⟩
        obtain ⟨b, hb⟩ := hb
        cases b
        · exact ⟨none, by simp only [core.option.Option.filter, hb, pure_bind]; rfl⟩
        · exact ⟨some v, by simp only [core.option.Option.filter, hb, pure_bind]; rfl⟩
    have hmsg : ∃ m, Writable.recover.closure_0.closure_1 (E := Storage) tail () = pure m := by
      unfold Writable.recover.closure_0.closure_1
      have hf1 : (Commonware.Std.Fmt.steps ((#[37, 114, 101, 116, 97, 105, 110, 101, 100, 32,
          98, 108, 111, 98, 115, 32, 109, 117, 115, 116, 32, 101, 110, 100, 32, 97, 116, 32, 116,
          97, 105, 108, 32, 98, 108, 111, 98, 32, 192, 0] : Array U8)).toList 1).isSome = true := by
        decide
      simp only [Commonware.Std.Fmt.new_display_u64, core.fmt.Arguments.new, pure_bind,
        core.hint.must_use, Commonware.Std.Fmt.format_text1_of _ _ hf1]
      exact ⟨_, rfl⟩
    obtain ⟨m, hm⟩ := hmsg
    have hR' := hR
    simp only [bb141, bb197, alloc.vec.Vec.len, core.num.U64.checked_sub_eq, pure_bind]
    obtain ⟨o', ho'⟩ := hfilt (if (core.slice.raw_len sv).toU64 ≤ tail then
      some (tail - (core.slice.raw_len sv).toU64) else none)
    rw [ho', pure_bind]
    cases o' with
    | some x2 =>
      have hadd : (core.slice.raw_len sv).val.toNat + (1 : Usize).val.toNat < 2 ^ 64 := by
        have h1 := hR.len
        rw [Array.length_toList] at h1
        show (sv.size.toUInt64).toNat + 1 < 2 ^ 64
        have h2 : sv.size.toUInt64.toNat = sv.size := Nat.mod_eq_of_lt (by omega)
        rw [h2]
        omega
      simp only [core.option.Option.ok_or_else, core.ops.try_trait.Try.branch, pure_bind,
        metrics_new_eq, PagedTip.uadd _ _ hadd, t213, t214, wpv_pure]
      exact ⟨hR.ok hs.store part _ x2, hR.stop⟩
    | none =>
      simp only [core.option.Option.ok_or_else, hm, core.ops.try_trait.Try.branch, pure_bind,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
      obtain ⟨g, hta, -⟩ := hR.tailAt
      have htame : Tame w := Tame.of_pending_nil hR.rest.wf hR.rest.rest.idle
      refine ⟨Model.drop_then_on (quiet_wr_tame (home := home) (Bk := Backed G lo) t
        (Buf.foot w (PagedInv.handles t))) _ (walkPost n G lo home cp tail size w0)
        (StopP home G lo size w0) (fun _ _ h hq => h.quiet hq) htame
        ⟨hta.inv.alive, hta.inv.shape.tip.bufs, hta.inv.out, fun _ h => h⟩ hR.stop (fun _ h => h)
        (fun w₁ ht₁ hs₁ hc₁ => ?_), StopP.always_of_calm ((calm_writer t).bind fun _ =>
          hc190 _ pm sv hv tl false f229 fun h => nomatch h) htame hR.stop⟩
      have hnot : ∀ c ∈ sealedCells sv.toList ++ pageCells sv.toList w,
          c ∉ t.blob.strong.id :: Buf.foot w (PagedInv.handles t) := fun c hc hm => by
        rcases List.mem_cons.mp hm with rfl | hm
        · exact hR.cnt_out hc
        · exact hR.tip_out c hm hc
      obtain ⟨hss₁, hpf₁⟩ := hR.held.keep hc₁
        (fun c hc => hnot c (List.mem_append_right _ hc))
        fun y hy => ⟨PagedInv.alive_of_cellsOut (hR.held.alive y hy).1 hc₁
            (hnot _ (List.mem_append_left _ (mem_sealedCells hy).1)),
          PagedInv.alive_of_cellsOut (hR.held.alive y hy).2 hc₁
            (hnot _ (List.mem_append_left _ (mem_sealedCells hy).2))⟩
      refine (h190 _ pm sv hv tl f229 w₁ ht₁ hs₁
        (keeps_trans hR.store (keeps_of_out hc₁
          (fun c hc => Nat.lt_of_lt_of_le (Buf.foot_lt hs.store c hc) hR.store.1)
          fun c hc hm => by
            rcases List.mem_cons.mp hm with he | hm
            · exact hR.store_cnt (he ▸ hc)
            · exact hR.store_tip c hm hc)) hss₁
        (fun s hs' => by rw [htl0] at hs'; cases hs')
        fun c hc => ⟨by rw [pageCells_congr hpf₁]; exact hR.store_sealed c hc,
          fun s hs' => by rw [htl0] at hs'; cases hs'⟩).1
  have hbb14 : wpv (StopP home G lo size w0) (bb14 part3 pend4 tail5)
      (walkPost n G lo home cp tail size w0) w0 := by
    have hlen := hte.len
    have hlen' : p.entries.length.toUInt64.toNat = p.entries.length := by
      simp only [Nat.toUInt64]
      exact Nat.mod_eq_of_lt (by omega)
    have h8 : p.entries.length.toUInt64.toNat * 8 < 2 ^ 63 := by rw [hlen']; omega
    have h40 : p.entries.length.toUInt64.toNat * 40 < 2 ^ 63 := by rw [hlen']; omega
    simp only [bb14, part3, pend4, tail5, alloc.collections.btree.map.BTreeMap.keys,
      core.iter.traits.iterator.Iterator.next, core.option.Option_RefT.copied,
      alloc.collections.btree.map.BTreeMap.len, alloc.vec.Vec_Global.with_capacity,
      core.iter.traits.collect.IntoIterator.into_iter, pure_bind, h8, h40, ite_true]
    refine wpv_rustLoop (RecInv home ((storeContract n).handles cp.metadata) w0 p.entries part tail
      (p.entries.map Prod.fst).head?) trivial ?_ ?_
    · rintro ⟨part', pend', tail', oldest', sv, hv, tl, exp, ⟨rest⟩, f227, f228, f229⟩ w
        ⟨rfl, rfl, rfl, rfl, rfl, rfl, done, tw, Ls, hL, hexp, htw0, htw1, htl, hW⟩
      simp only at hL hW ⊢
      cases rest with
      | nil =>
        simp only [List.head?_nil, List.tail_nil]
        simp only [List.map_nil, List.nil_append, List.append_nil] at hL hW
        subst hL
        have hlenJ : hv.toList.length < 2 ^ 57 := by
          have := hW.perm.length_eq
          simp only [List.length_append, List.length_map] at this
          have := hte.len
          have := hW.len_hl
          omega
        show wpv _ (pure () >>= _) _ w
        rw [pure_bind]
        -- The guard code of the join's cleanups: both variants of tl reach bb474 with tl itself.
        suffices hS : wpv (StopP home G lo size w0)
            (joinFut hv >>= fun t128 =>
              bb474 part' pend' tail' (List.map Prod.fst p.entries).head? sv hv tl t128 false t227
                true tl >>= jp1)
            ((walkPost n G lo home cp tail' size w0).loop
              (RecInv home ((storeContract n).handles cp.metadata) w0 p.entries part' tail'
                (List.map Prod.fst p.entries).head?)) w by
          cases tl <;> simpa only [ite_true, tl0, joinFut] using hS
        simp only [bb474, bind_assoc]
        refine wpv_join_then hv _ _ _ w ?_
        rw [wpv_bind]
        have hAJ : (joinHandles hv).Always (StopP home G lo size w0) w :=
          (recover_join_always hv (SafeAt (StopD G lo home size w0))
            (safeAt_ticketRead_stable _) w
            ⟨hW.shrinks.1, stopP_iff.mp (stopP_of_shrinks ht.backed hW.shrinks)⟩ hlenJ
            hW.handles).mono fun _ h => stopP_iff.mpr h.2
        refine wpv_mono ⟨LoopW.join hW hv rfl hlenJ, hAJ⟩ (fun r w' hr' => ?_) (fun h => h.elim)
          (fun w' h => stopP_of_shrinks ht.backed h) (fun _ => trivial) (fun _ h => h)
        obtain ⟨hJK, hco, hpend⟩ := hr'
        -- What the read handles and the held tail writer keep from w.
        have hkw : ∀ fp : List Nat, (∀ c ∈ fp, c < w.cells.length) → Buf.Keeps fp w w' :=
          fun fp hlt => keeps_of_out hco hlt fun _ _ h => nomatch h
        have hss := hW.held.keep hco (fun _ _ h => nomatch h) fun y hy =>
          ⟨PagedInv.alive_of_cellsOut (hW.held.alive y hy).1 hco (fun h => nomatch h),
            PagedInv.alive_of_cellsOut (hW.held.alive y hy).2 hco (fun h => nomatch h)⟩
        have hpc : pageCells sv.toList w' = pageCells sv.toList w := pageCells_congr hss.2
        have hst' : Buf.Keeps (Buf.foot w0 ((storeContract n).handles cp.metadata)) w0 w' :=
          keeps_trans hW.store (hkw _ fun c hc =>
            Nat.lt_of_lt_of_le (Buf.foot_lt hs.store c hc) hW.store.1)
        cases r with
        | Err e =>
          simp only [Post.bindV_ok, core.ops.try_trait.Try.branch, pure_bind,
            core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
            commonware_storage.journal.Error.From_commonware_runtime_Error.from]
          obtain ⟨hU, hfe⟩ := hW.dropU hs
          have hap := hW.apartU hs
          -- The held tail writer in w': as in w, whose cells the join kept.
          have htf : ∀ s, tl = some s → s.blob.Alive w' ∧ Buf.Bufs w' (PagedInv.handles s) ∧
              s.blob.strong.id ∉ Buf.foot w' (PagedInv.handles s) ∧
              (∀ c ∈ s.blob.strong.id :: Buf.foot w' (PagedInv.handles s),
                c ∉ sealedCells sv.toList ++ pageCells sv.toList w') ∧
              ∀ c ∈ Buf.foot w0 ((storeContract n).handles cp.metadata),
                c ∉ s.blob.strong.id :: Buf.foot w' (PagedInv.handles s) := by
            intro s hs'
            subst htl
            cases tw with
            | none => cases hs'
            | some x =>
              simp only [Option.map_some, Option.some.injEq] at hs'
              subst hs'
              have hx1 : x.2 ∈ ([] : List (Wr Storage)) ++ (some x).toList.map (·.2) := by simp
              have hxL : x.2 ∈ p.entries.map (·.2) := hW.perm.subset (List.mem_append_left _ hx1)
              have hb := hU.bufs x.2 hx1
              have hfw' : Buf.foot w' (PagedInv.handles x.2) = Buf.foot w (PagedInv.handles x.2) :=
                Buf.foot_keeps hb (hkw _ (Buf.foot_lt hb))
              refine ⟨PagedInv.alive_of_cellsOut (hU.held.1 x.2 hx1) hco (fun h => nomatch h),
                (Buf.frame hb (hkw _ (Buf.foot_lt hb))).1,
                by
                  show _ ∉ Buf.foot w' (PagedInv.handles x.2)
                  rw [hfw']
                  exact hU.out x.2 hx1 x.2 hx1,
                fun c hc => ?_, fun c hc hm => ?_⟩
              · rw [hpc]
                refine hap c (List.mem_flatMap.mpr ⟨x.2, hx1, ?_⟩)
                rcases List.mem_cons.mp hc with he | hc
                · exact he ▸ List.mem_cons_self
                · have hc' : c ∈ Buf.foot w' (PagedInv.handles x.2) := hc
                  rw [hfw'] at hc'
                  exact List.mem_cons_of_mem _ hc'
              · rcases List.mem_cons.mp hm with he | hm
                · exact (hs.out x.2 hxL).1 (he ▸ hc)
                · have hm' : c ∈ Buf.foot w' (PagedInv.handles x.2) := hm
                  rw [hfw', hfe x.2 hx1] at hm'
                  exact (hs.out x.2 hxL).2 c hm' hc
          simp only [t227]
          rw [wpv_bind]
          refine wpv_mono (h190 _ pend' sv hv tl true w' hJK.1.1 (stopP_of_shrinks ht.backed hJK.1)
            hst' hss.1 (fun s hs' => let h := htf s (by simpa using hs')
              ⟨h.1, h.2.1, h.2.2.1, h.2.2.2.1⟩)
            fun c hc => ⟨by rw [hpc]; exact hW.store_out hs c hc,
              fun s hs' => (htf s (by simpa using hs')).2.2.2.2 c hc⟩)
            (fun r w'' h => by simpa [Post.bindV_ok, wpv_pure, jp1] using And.intro h h.2.1) id
            (fun _ h => h) id (fun _ h => h)
        | Ok u =>
          simp only [Post.bindV_ok, core.ops.try_trait.Try.branch, pure_bind]
          cases tw with
          | some x =>
            obtain ⟨hxd, hxt⟩ := htw1 x rfl
            subst htl
            simp only [Option.map_some, List.map_cons, List.map_nil, Option.toList_some] at hW ⊢
            simp only [t227]
            rw [wpv_bind]
            refine wpv_mono (h141 pend' (List.map Prod.fst p.entries).head? sv hv
              (some (PagedOpen.toAppend x.2)) (PagedOpen.toAppend x.2) false w' rfl
              (endReady_taken ht hte hsrt hxd hxt hs hW hJK hco (hpend u rfl)))
              (fun r w'' h => by simpa [Post.bindV_ok, wpv_pure, jp1] using And.intro h h.2.1) id
              (fun _ h => h) id (fun _ h => h)
          | none =>
            subst htl
            have hno : ∀ y ∈ p.entries, y.1 ≠ tail' := htw0 rfl
            obtain ⟨hsh, hfr, htk, -, hsy, hwk⟩ := hJK
            have hpend' : w'.pending = [] := hpend u rfl
            have hwf' : w'.disk.WellFormed := hsh.1.disk
            have hrest' : Rest home w' :=
              RestJ.empty ⟨hpend', ⟨htk.done, htk.pending⟩, hwf'.links⟩ hwf'
            have hstopJ : StopP home G lo size w0 w' := stopP_of_shrinks ht.backed hsh
            -- The objects under the tail's name are those of w0: no writer's object has it.
            have hids : ∀ (j : Nat) (f : File), w'.disk.files[j]? = some f →
                f.name = some (R3R.nmOf G tail') →
                w'.disk.files[j]? = w0.disk.files[j]? := by
              intro j f hf hn
              by_cases hj : j ∈ (p.entries.map (·.2)).map (·.blob.val.id)
              · exfalso
                obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hj
                obtain ⟨z, hz, rfl⟩ := List.mem_map.mp hy
                obtain ⟨⟨g, hi, -, hnm, -⟩, -⟩ := ht.writers z hz
                obtain ⟨f', hp'⟩ := hsy.plain _ hj _ _ hi.held.plain
                rw [hp'.file] at hf
                cases hf
                rw [hp'.name, hnm] at hn
                have hk : G.key z.1.toNat = G.key tail'.toNat :=
                  congrArg BlobName.name (Option.some.inj hn)
                rw [hkey, hkey] at hk
                exact hno z hz (R3R.blobKey_inj hk)
              · exact hsy.others j hj
            have hroom' : R3W.Room G.ps (R3R.nmOf G tail') w' :=
              ⟨(hot.room hno).1, fun j f hf hn c hc =>
                (hot.room hno).2 j f (by rw [← hids j f hf hn]; exact hf) hn c hc⟩
            have hempty' : R3W.Empty (R3R.nmOf G tail') w' := fun j f hf hn c hc =>
              hot.empty hno j f (by rw [← hids j f hf hn]; exact hf) hn c hc
            obtain ⟨xc, hxc⟩ := hot.cnt
            have hcnt' : w'.WeakCounter (PagedOpen.OpenEnv.counter part'.page_cache).id xc :=
              hxc.congr (congrArg Prod.fst hwk) (congrArg Prod.snd hwk)
            -- The blobs below the tail: plain objects of their writers, which the open does not
            -- touch, and whose crash contents back what every crash state backed.
            have hback : ∀ b, lo ≤ b → b * G.perBlob < size.toNat →
                ∃ j f, R3W.Linked w'.disk j f ⟨G.part, G.key b⟩ ∧
                  ¬ (Request.open part'.name (Commonware.Std.beBytes 8 tail'.toNat) 0 0).touches
                    w'.disk j ∧
                  ∀ c, PagedSync.Cuts f c →
                    Commonware.Proofs.PagedJournal.ValidPrefix G.ps c
                      (G.bytesBelow b size.toNat) := by
              intro b hlo hlt
              obtain ⟨z, hz, hzb, -⟩ := ht.holds b hlo hlt
              obtain ⟨⟨g, hi, -, hnm, -⟩, -⟩ := ht.writers z hz
              have hj : z.2.blob.val.id ∈ (p.entries.map (·.2)).map (·.blob.val.id) :=
                List.mem_map_of_mem (List.mem_map_of_mem hz)
              obtain ⟨f', hp'⟩ := hsy.plain _ hj _ _ hi.held.plain
              rw [hnm, hzb] at hp'
              refine ⟨_, f', .of_plain hp', R3W.not_touched_open hp' ?_, fun c hc => ?_⟩
              · rw [← hzb]
                exact name_ne_tail hkey _ (fun he => hno z hz he)
              · exact R3W.cuts_of_crashSafe hpend' hwf' (.of_plain hp')
                  (fun d hd => hstopJ.2 d hd b hlo hlt) c hc
            -- Every crash state of a world that shows those objects with their crash contents
            -- backs size.
            have hbk : ∀ w2 : World, (∀ (j : Nat) (f : File) (nm : BlobName),
                  ¬ (Request.open part'.name
                  (Commonware.Std.beBytes 8 tail'.toNat) 0 0).touches w'.disk j →
                  R3W.Linked w'.disk j f nm →
                    CrashSafe (PagedSync.FileIn j nm (PagedSync.Cuts f)) w2) →
                CrashSafe (fun d => Backed G lo d size) w2 := by
              intro w2 hw2 d hd b hlo hlt
              obtain ⟨j, f, hlk, hnt, hcut⟩ := hback b hlo hlt
              obtain ⟨g', hg', hgn, hgc⟩ := hw2 j f _ hnt hlk d hd
              exact ⟨j, g', hg', hgn, hcut _ hgc⟩
            -- The open of the tail blob.
            simp only [Option.map_none,
              commonware_storage.journal.contiguous.blobs.Partition.«open»,
              pure_bind, bb471, bind_assoc]
            rw [wpv_bind]
            simp only [wpv_withDrop, wpv_withDrops, wpv_await]
            -- The open in every visited world, by the runs of every oracle tape.
            have hAo : (commonware_storage.journal.contiguous.blobs.Partition.«open».closure_0
                part' tail').Always (StopP home G lo size w0) w' := by
              refine (always_of_tapes (I := StopD G lo home size w0)
                (R := fun _ w'' => StopP home G lo size w0 w'') (fun τ => ?_)
                (fun _ _ h => stopP_iff.mp h) hwf').mono fun _ h => stopP_iff.mpr h
              have hrτ : Rest home (w'.withTape τ) :=
                ⟨⟨hrest'.rest.idle, ⟨hrest'.rest.fresh.done, hrest'.rest.fresh.pending⟩,
                  hrest'.rest.links⟩, hrest'.wf, hrest'.out⟩
              refine wp_mono (open_tail (n := n) hkey hpart ht.name ht.page hot.page_pos hot.cap
                  hrτ hroom' hempty' hcnt') (fun r w'' hr'' => ?_) id (fun w'' hc => ?_) id
              · obtain ⟨hk, -, -⟩ := hr''
                exact ⟨Commonware.Proofs.Journal.Old.trans hstopJ.1
                    (LawsW.old_of_framed (hrest'.rest.framed home.partition) hk.framed),
                  hbk w'' fun j f nm hj hl => R3W.Linked.crashSafe hk.rest.rest.idle
                    ⟨hk.others j f hj hl.file, hl.name, hl.settled, hl.committed⟩⟩
              · exact ⟨Commonware.Proofs.Journal.Old.trans hstopJ.1 hc.old,
                  hbk w'' fun j f nm hj hl => hc.others j f nm hj hl⟩
            refine wpv_mono ⟨open_tail (n := n) hkey hpart ht.name ht.page hot.page_pos hot.cap
                hrest' hroom' hempty' hcnt', hAo⟩ (fun r w'' hr'' => ?_) (fun h => h.elim)
              (fun w'' hc => ?_) (fun h => h.elim) (fun _ h => h)
            · obtain ⟨hk, hco2, hok⟩ := hr''
              have hkw2 : ∀ fp : List Nat, (∀ c ∈ fp, c < w'.cells.length) → Buf.Keeps fp w' w'' :=
                fun fp hlt => keeps_of_out hco2 hlt fun _ _ h => nomatch h
              have hss2 := hss.1.keep hco2 (fun _ _ h => nomatch h) fun y hy =>
                ⟨PagedInv.alive_of_cellsOut (hss.1.alive y hy).1 hco2 (fun h => nomatch h),
                  PagedInv.alive_of_cellsOut (hss.1.alive y hy).2 hco2 (fun h => nomatch h)⟩
              have hpc2 : pageCells sv.toList w'' = pageCells sv.toList w :=
                (pageCells_congr hss2.2).trans hpc
              have hst2 : Buf.Keeps (Buf.foot w0 ((storeContract n).handles cp.metadata)) w0 w'' :=
                keeps_trans hst' (hkw2 _ fun c hc =>
                  Nat.lt_of_lt_of_le (Buf.foot_lt hs.store c hc) hst'.1)
              have hstop2 : StopP home G lo size w0 w'' :=
                ⟨Commonware.Proofs.Journal.Old.trans hstopJ.1
                    (LawsW.old_of_framed (hrest'.rest.framed home.partition) hk.framed),
                  hbk w'' fun j f nm hj hl => R3W.Linked.crashSafe hk.rest.rest.idle
                    ⟨hk.others j f hj hl.file, hl.name, hl.settled, hl.committed⟩⟩
              rw [Post.bindV_ok]
              cases r with
              | Ok t =>
                obtain ⟨hlt, hff, g, hinv, hfull, hgnm, hps', hsz, hfit, hsm⟩ := hok t rfl
                have hb0 : G.bytesBelow tail'.toNat size.toNat = 0 := by
                  rcases hte.size with ⟨y, hy, hyt, -⟩ | ⟨-, h0⟩
                  · exact absurd hyt (hno y hy)
                  · exact h0
                have hnle : size.toNat ≤ (tail'.toNat + 1) * G.perBlob := by
                  have h1 := ht.tail_eq
                  have h2 := Nat.lt_div_mul_add (a := size.toNat) ht.per_blob
                  rw [← h1] at h2
                  rw [Nat.add_mul, Nat.one_mul]
                  omega
                have hcl : ∀ c ∈ sealedCells sv.toList ++ pageCells sv.toList w'',
                    c < w'.cells.length := by
                  intro c hc
                  rcases List.mem_append.mp hc with hc | hc
                  · obtain ⟨y, hy, hcy⟩ := List.mem_flatMap.mp hc
                    simp only [List.mem_cons, List.not_mem_nil, or_false] at hcy
                    obtain ⟨n1, l1, hn1, -⟩ := (hss.1.alive y hy).1
                    obtain ⟨n2, l2, hn2, -⟩ := (hss.1.alive y hy).2
                    rcases hcy with rfl | rfl
                    · exact PagedSealed.lt_of_holds hn1
                    · exact PagedSealed.lt_of_holds hn2
                  · rw [pageCells_congr hss2.2] at hc
                    obtain ⟨y, hy, hcy⟩ := List.mem_flatMap.mp hc
                    exact Buf.foot_lt (hss.1.pages y hy) c hcy
                have hsl : ∀ c ∈ Buf.foot w0 ((storeContract n).handles cp.metadata),
                    c < w'.cells.length :=
                  fun c hc => Nat.lt_of_lt_of_le (Buf.foot_lt hs.store c hc) hst'.1
                have hLs : Ls.length < 2 ^ 57 := by
                  have := hW.perm.length_eq
                  simp only [List.length_append, List.length_map, Option.toList_none,
                    List.length_nil, Nat.zero_add] at this
                  have := hte.len
                  omega
                simp only [pure_bind, core.ops.try_trait.Try.branch, t227]
                rw [wpv_bind]
                refine wpv_mono (h141 pend' (List.map Prod.fst p.entries).head? sv hv none t true
                  w'' rfl
                  { stop := hstop2
                    store := hst2
                    frame := ⟨R3W.framed_trans hfr.1 hk.framed,
                      fun t' x' h => hk.replies t' x' (hfr.2 t' x' h)⟩
                    rest := hk.rest.restJ
                    held := hss2.1
                    fits := hfit
                    small := hsm
                    tailAt := ⟨g, ⟨hinv, hfull, hgnm, hps', hsz.trans hb0.symm, hnle⟩, hnle,
                      Or.inl (by
                        show G.bytesBelow tail'.toNat size.toNat ≤ _
                        rw [hb0]
                        exact Nat.zero_le _)⟩
                    cnt_out := fun hm => Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (hcl _ hm) hlt)
                    tip_out := fun c hc hm => by
                      rcases hff c hc with h0 | h0
                      · cases h0
                      · exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (hcl c hm) h0)
                    store_cnt := fun hm => Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (hsl _ hm) hlt)
                    store_tip := fun c hc hm => by
                      rcases hff c hc with h0 | h0
                      · cases h0
                      · exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (hsl c hm) h0)
                    store_sealed := fun c hc => by rw [hpc2]; exact hW.store_out hs c hc
                    len := by rw [hW.len_ss]; exact hLs })
                  (fun r w3 h => by simpa [Post.bindV_ok, wpv_pure, jp1] using And.intro h h.2.1)
                  id (fun _ h => h) id (fun _ h => h)
              | Err e =>
                simp only [pure_bind, core.ops.try_trait.Try.branch,
                  core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, t227]
                rw [wpv_bind]
                refine wpv_mono (h190 _ pend' sv hv none true w''
                    (Tame.of_pending_nil hk.rest.wf hk.rest.rest.idle) hstop2 hst2 hss2.1
                    (fun s hs' => by simp at hs')
                    fun c hc => ⟨by rw [hpc2]; exact hW.store_out hs c hc,
                      fun s hs' => by simp at hs'⟩)
                  (fun r w3 h => by simpa [Post.bindV_ok, wpv_pure, jp1] using And.intro h h.2.1)
                  id (fun _ h => h) id (fun _ h => h)
            · exact ⟨Commonware.Proofs.Journal.Old.trans hstopJ.1 hc.old,
                hbk w'' fun j f nm hj hl => hc.others j f nm hj hl⟩
      | cons x rest =>
        simp only [List.head?_cons, List.tail_cons]
        have hxL : x ∈ p.entries := by rw [hL]; simp
        simp only [core.convert.Into.into, core.convert.From.from, PagedOpen.from_eq, pure_bind,
          ne_opt_some]
        by_cases hne : exp = some x.1
        · -- The entry is the one expected.
          have hlt : ∀ y ∈ done, y.1 < x.1 := hexp x.1 hne
          simp only [hne, ne_eq, not_true_eq_false, decide_false, Bool.false_eq_true, ite_false,
            core.num.U64.checked_add_eq, pure_bind]
          -- What the next expected key bounds.
          have hexp' : ∀ b,
              (if x.1.toNat + (1 : U64).toNat < 2 ^ 64 then some (x.1 + 1) else none) =
              some b → ∀ y ∈ done ++ [x], y.1 < b := by
            intro b hb y hy
            split at hb
            · rename_i hov
              cases hb
              rcases List.mem_append.mp hy with hy | hy
              · exact lt_add_one_u64 hov (Nat.le_of_lt (UInt64.lt_iff_toNat_lt.mp (hlt y hy)))
              · rw [List.mem_singleton.mp hy]
                exact lt_add_one_u64 hov (Nat.le_refl _)
            · cases hb
          have hL' : p.entries = (done ++ [x]) ++ rest := by rw [hL]; simp
          by_cases htx : x.1 = tail'
          · -- The entry of the tail blob: it becomes the tail writer.
            have htw : tw = none := by
              cases tw with
              | none => rfl
              | some y =>
                obtain ⟨hy, hyt⟩ := htw1 y rfl
                have h1 := hlt y hy
                rw [hyt, ← htx] at h1
                exact absurd h1 (UInt64.lt_irrefl _)
            subst htw
            simp only [Option.map_none] at htl
            subst htl
            simp only [show (x.fst == tail') = true from beq_iff_eq.mpr htx, ite_true]
            show wpv _ (pure () >>= _) _ w
            rw [pure_bind, wpv_pure]
            refine ⟨⟨rfl, rfl, rfl, rfl, rfl, rfl, done ++ [x], some x, Ls, hL', hexp',
              (fun h => by cases h), fun y hy => ?_, rfl, ?_⟩,
              stopP_of_shrinks ht.backed hW.shrinks⟩
            · cases hy
              exact ⟨by simp, htx⟩
            · refine hW.permU ?_
              simpa using (List.perm_append_singleton x.2 (rest.map (·.2))).symm
          · -- A blob below the tail: its seal.
            obtain ⟨hsh, hsm, hsl, hsz, hnh⟩ := sealReady ht hpart hxL
            have hW1 : LoopW home ((storeContract n).handles cp.metadata) w0 (p.entries.map (·.2))
                (x.2 :: (rest.map (·.2) ++ tw.toList.map (·.2))) Ls sv.toList hv.toList w := by
              simpa only [List.map_cons, List.cons_append] using hW
            have hLs : Ls.length < 2 ^ 57 := by
              have := hW1.perm.length_eq
              simp only [List.length_append, List.length_map] at this
              have := hte.len
              omega
            simp only [beq_iff_eq, htx, ite_false,
              commonware_runtime.utils.buffer.paged.writer.Writer_Append.seal, pure_bind]
            -- The guard code of the seal's cleanups: both variants of tl reach bb477 with tl.
            suffices hS : wpv (StopP home G lo size w0)
                (bb477 part' pend' tail' (List.map Prod.fst p.entries).head? sv hv tl
                  (if UInt64.toNat x.fst + UInt64.toNat 1 < 2 ^ 64 then some (x.fst + 1) else none)
                  { rest := rest } (PagedOpen.toAppend x.snd)
                  (commonware_runtime.utils.buffer.paged.writer.Writer_Append.seal.closure_0
                    (PagedOpen.toAppend x.snd)) false true t227 true tl)
                ((walkPost n G lo home cp tail' size w0).loop
                  (RecInv home ((storeContract n).handles cp.metadata) w0 p.entries part' tail'
                    (List.map Prod.fst p.entries).head?)) w by
              cases tl <;> simpa only [ite_true, tl0] using hS
            simp only [bb477]
            rw [wpv_bind]
            simp only [wpv_withDrop, wpv_withDrops, wpv_await]
            refine wpv_mono ⟨LoopW.seal hW1 hs hsh hsm hsl hsz hnh,
                (LoopW.seal_always hW1 hs hsh hsm hsl hsz (stopP_iff.mp hstop0)).mono
                  fun _ h => stopP_iff.mpr h⟩ (fun r w' hr' => ?_)
              (fun h => h.elim) (fun w' hc => stopP_of_shrinks ht.backed hc) (fun h => h.elim)
              (fun _ h => h)
            cases r with
            | Err e => exact hr'.elim
            | Ok v =>
              obtain ⟨x', hd'⟩ := v
              have hpush1 : hv.size + 1 < 2 ^ 64 := by
                have := hW1.len_hl
                rw [Array.length_toList] at this
                omega
              have hpush2 : sv.size + 1 < 2 ^ 64 := by
                have := hW1.len_ss
                rw [Array.length_toList] at this
                omega
              have hr2 : LoopW home ((storeContract n).handles cp.metadata) w0
                  (p.entries.map (·.2)) (rest.map (·.2) ++ tw.toList.map (·.2)) (Ls ++ [x.2])
                  (sv.toList ++ [x']) (hv.toList ++ [hd']) w' := hr'
              simp only [Post.bindV_ok, core.ops.try_trait.Try.branch, pure_bind,
                alloc.vec.Vec.push, hpush1, hpush2, ite_true, wpv_pure, Post.loop_ok_inl]
              refine ⟨⟨rfl, rfl, rfl, rfl, rfl, rfl, done ++ [x], tw, Ls ++ [x.2], hL', hexp',
                fun h0 y hy => ?_, fun y hy => ?_, htl, ?_⟩,
                stopP_of_shrinks ht.backed hr2.shrinks⟩
              · rcases List.mem_append.mp hy with hy | hy
                · exact htw0 h0 y hy
                · rw [List.mem_singleton.mp hy]
                  exact htx
              · obtain ⟨h1, h2⟩ := htw1 y hy
                exact ⟨List.mem_append_left _ h1, h2⟩
              · simpa only [Array.toList_push] using hr2
        · -- The contiguity check fails: the error exit.
          obtain ⟨msg, hmsg⟩ := format_textArgs t80
            #[⟨core.fmt.Debug.fmt exp⟩,
              Commonware.Std.Fmt.ofText (Commonware.Std.Fmt.Display.text x.1)] 2
            (by
              intro a ha
              simp only [List.mem_toArray, List.mem_cons, List.not_mem_nil, or_false] at ha
              rcases ha with rfl | rfl
              · exact textArg_debug exp
              · exact textArg_ofText _) rfl
            (by simp only [t80, t81, y7, y8, y9, y10, y11, y12, y13, y14]; decide)
          simp only [hne, ne_eq, not_false_eq_true, decide_true, ite_true,
            core.fmt.rt.Argument.new_debug_eq, Commonware.Std.Fmt.new_display_u64,
            core.fmt.Arguments.new, pure_bind, hmsg, core.hint.must_use, t228]
          subst htl
          rw [wpv_bind]
          exact wpv_mono (h184 _ pend' sv hv x.2 rest tw Ls w
              (by simpa only [List.map_cons, List.cons_append] using hW)
              (stopP_of_shrinks ht.backed hW.shrinks))
            (fun r w' h => by simpa [Post.bindV_ok, wpv_pure] using And.intro h h.2.1) id
            (fun _ h => h) id (fun _ h => h)
    · refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, [], none, [], rfl, ?_, ?_, ?_, rfl, ?_⟩
      · intro _ _ _ h
        cases h
      · intro _ _ h
        cases h
      · intro _ h
        cases h
      · have h0 := LoopW.init (home := home) (hsS := (storeContract n).handles cp.metadata)
          (Lw := p.entries.map (·.2)) hr (fun x hx => by
            obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx
            exact (ht.writers y hy).open_)
        simpa using h0
  simp only [t10, pend4, alloc.collections.btree.map.BTreeMap.keys,
    core.iter.traits.double_ended.DoubleEndedIterator.next_back, pure_bind]
  cases hlast : (p.entries.map Prod.fst).getLast? with
  | none => exact hbb14
  | some x14 =>
    simp only [jp0]
    by_cases hgt : U64.gt x14 tail = true
    · simp only [t15, tail5, hgt, ite_true]
      have hf2 : (Commonware.Std.Fmt.steps t29.toList 2).isSome = true := by
        simp only [t29, t30, y0, y1, y2, y3, y4, y5, y6]
        decide
      simp only [Commonware.Std.Fmt.new_display_u64, core.fmt.Arguments.new, core.hint.must_use,
        pure_bind, Commonware.Std.Fmt.format_text2_of t29 _ _ hf2, part3, pend4, t228]
      exact h194e _
    · simp only [t15, tail5, hgt, Bool.false_eq_true, ite_false]
      exact hbb14

/--
`Writable::recover` with the error exit of `publish` (`recoverThen`) meets `recoverApartPost`, and
in every world its run passes through, also on a run that never returns, every crash state
backs `size` and shows old copies of the store (`StopP`): the walk of the generated code
(`recover_walk`), with the tail blob from the map or opened (blobs.rs 256), and the drops of
the error exit, which close blob handles and release buffers only.

Premises: those of `RecoverLaw`: a world at rest, `Tailed`, `TailExact`, a usable store of `home`,
`WApart`, `CountsOut`, `OpenTail`, the key layout, ascending keys.

Outcomes (`recoverApartPost`, the post of `RecoverLaw`). Ok blobs: a world at rest, the
checkpoint store `cp` live, every crash state backs `size` and shows old copies of the store,
`Holds` of the blob set with the tail blob, and the blob set apart from the store. Err: every
crash state backs `size` and shows old copies. Panic: never. Crash: as Err. Divergence:
allowed, where the join polls a handle whose sync the oracle never completes (`recover_join` is
partial). In every visited world, also before a divergence: `StopP`.
-/
theorem recoverThen_wpv [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit}
    (part : Partition Storage) (p : FixedRecovery.Pending Storage) (tail size : U64)
    (ctx : Storage) (cfg : JCfg) (cp : Checkpoint Storage) (w : World) (hr : Rest home w)
    (hpart : G.part ≠ home.partition) (ht : Tailed G lo part p tail size w)
    (hte : TailExact G p tail size) (hl : (storeContract n).Live cp.metadata w)
    (hh : ((storeContract n).abs cp.metadata).home = home) (hap : R3R.WApart p.entries w)
    (hco : R3R.CountsOut n cp p.entries w) (hot : R3R.OpenTail G part p tail w)
    (hkey : ∀ x : U64, G.key x.toNat = blobKey x)
    (hsrt : (p.entries.map Prod.fst).Pairwise (· < ·)) :
    wpv (StopP home G lo size w) (recoverThen part p tail ctx cfg cp)
      (recoverApartPost n G lo home cp tail size w) w := by
  unfold recoverThen
  rw [wpv_bind]
  refine wpv_mono (recover_walk part p tail size cp w hr hpart ht hte hl hap hco hot
    hkey hsrt) (fun res w' h => ?_) (fun h => h.elim) (fun _ h => h) (fun h => h) (fun _ h => h)
  obtain ⟨htw, hsw, hkw, hok⟩ := h
  rw [Post.bindV_ok]
  cases res with
  | Ok blobs =>
    rw [wpv_pure]
    obtain ⟨hfr, hrs, hho, hap'⟩ := hok blobs rfl
    exact ⟨⟨⟨hsw.1, hsw.2, fun b hb => by
      cases hb
      exact ⟨FrameOf.live hr hfr hrs.rest.idle hrs.rest.fresh hrs.rest.links hl hh hkw, hrs,
        hho⟩⟩, fun b hb => by cases hb; exact hap'⟩, hsw⟩
  | Err e =>
    have hctx : core.mem.drop_glue ctx = pure () := rfl
    have hcfg : core.mem.drop_glue cfg = pure () :=
      Commonware.Proofs.PagedInv.PathEnv.drop_cache cfg.page_cache
    simp only [hctx, hcfg, pure_bind]
    have hb0 := R3R.live_bufs hl
    refine ⟨Model.drop_then_on (drop_checkpoint_tame (home := home) (Bk := Backed G lo) cp
      hl.1.valid.two (Buf.foot w' (bufsOf cp.metadata._0))) _
      (recoverApartPost n G lo home cp tail size w) (StopP home G lo size w)
      (fun _ _ h hq => h.quiet hq) htw ⟨(Buf.frame hb0 hkw).1, rfl⟩ hsw (fun _ h => h)
      (fun w'' _ hs'' _ => ?_), StopP.always_of_calm ((calm_checkpoint cp).bind fun _ =>
        calm_pure _) htw hsw⟩
    rw [wp_pure]
    exact ⟨⟨hs''.1, hs''.2, fun _ hb => nomatch hb⟩, fun _ hb => nomatch hb⟩

/--
`Writable::recover` with the error exit of `publish` meets `RecoverLaw`: the outcomes of
`recoverThen_wpv`.

Premises: none. Outcomes: those of `RecoverLaw` (`recoverApartPost`): Ok, Err and Crash as
there, panic never, divergence allowed where the join polls a handle whose sync the oracle never
completes.
-/
theorem recoverLaw_of_debug [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {n : Nat} {G : Geom} {lo : Nat}
    {home : Config Unit} : RecoverLaw n G lo home :=
  fun part p tail size ctx cfg cp w hr hpart ht hte hl hh hap hco hot hkey hsrt =>
    (recoverThen_wpv part p tail size ctx cfg cp w hr hpart ht hte hl hh hap hco hot hkey
      hsrt).1

end Commonware.Proofs.FixedJournal.R3Pub
