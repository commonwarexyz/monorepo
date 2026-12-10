import Commonware.Proofs.FixedJournalTailOk
import Commonware.Proofs.Interface.MetadataSpec

set_option linter.unusedSimpArgs false

/-!
# The record of the tail page of the fixed journal at rest

The recovery of the journal trusts a page of a blob as far as its CRC record claims and its
CRC-32C verifies. Between calls, in every crash state, the record of the page that the
buffered bytes of the tail belong to claims at most those bytes (`RecJ`). A crash inside the
next sync or commit, which rewrites that page, then backs no item past the end of the journal
but for a torn slot (`JournalRealUpper.lean`). Each call that returns keeps `RecJ`:

```text
 call               why RecJ holds when it returns
 sync, commit (Ok)  the started sync of the tail was awaited: a crash shows what a read
                    sees (recJ_of_rest), a page that validates to the flushed checksum with
                    its other slot inert, or no page (recJ_of_cuts)
 append             no I/O, and the buffered bytes only grow (RecordLe.mono)
 init               a premise of repI_of_recovered: on an empty storage the tail holds no byte
```
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedInv Commonware.Proofs.PagedJournal
open Commonware.Proofs.PagedTip (un)

/-! ## Records that claim at most a length -/

/-- Both slots of the CRC record of the physical page `p` claim at most `l` bytes. -/
def RecordLe (l : Nat) (p : Bytes) : Prop :=
  ∀ o : Slot, (slotOf (footer p) o).1.toNat ≤ l

/-- Page `cp` of the bytes `c` is whole or lies past their end: `c` does not end inside it. -/
def PageWhole (ps cp : Nat) (c : Bytes) : Prop :=
  c.size ≤ cp * (ps + 12) ∨ (cp + 1) * (ps + 12) ≤ c.size

/-- Page `cp` of the bytes `c` is whole or lies past their end, and its record claims at most
`l` bytes. -/
def PageGood (ps cp l : Nat) (c : Bytes) : Prop :=
  PageWhole ps cp c ∧ RecordLe l (pageAt ps c cp)

/-- A record that claims at most `l` bytes claims at most every larger length. -/
theorem RecordLe.mono {l l' : Nat} {p : Bytes} (h : RecordLe l p) (hl : l ≤ l') :
    RecordLe l' p :=
  fun o => Nat.le_trans (h o) hl

/-- What `validate_page` returns is the value of a slot that verifies. -/
theorem pageResult_slot {p : Bytes} {x : ActiveChecksum} (h : pageResult p = some x) :
    x = slotChecksum p x.slot ∧ SlotVerifies p x.slot := by
  unfold pageResult at h
  split at h
  · cases h
  · rename_i h12
    split at h
    · rename_i c hc
      cases h
      obtain ⟨rfl, h1, h2, h3⟩ := (checkSlot_some_iff _ _ _ _ _).mp hc
      exact ⟨rfl, by omega, h1, h2, h3⟩
    · obtain ⟨rfl, h1, h2, h3⟩ := (checkSlot_some_iff _ _ _ _ _).mp h
      exact ⟨rfl, by omega, h1, h2, h3⟩

/-- The slot that a page validates to holds the length and the CRC it returns. -/
theorem slotOf_of_pageResult {p : Bytes} {x : ActiveChecksum} (h : pageResult p = some x) :
    slotOf (footer p) x.slot = (x.len, x.crc) := by
  have he := (pageResult_slot h).1
  have h1 : x.len = (slotOf (footer p) x.slot).1 := congrArg ActiveChecksum.len he
  have h2 : x.crc = (slotOf (footer p) x.slot).2 := congrArg ActiveChecksum.crc he
  rw [h1, h2]

/-- The record of a page that validates to `a` with its other slot inert claims at most the
length of `a`. -/
theorem recordLe_of_inert {p : Bytes} {a : ActiveChecksum} (hr : pageResult p = some a)
    (hi : inertB p a = true) : RecordLe a.len.toNat p := by
  have h12 : 12 ≤ p.size := (pageResult_slot hr).2.1
  have hv := slotOf_of_pageResult hr
  intro o
  by_cases ho : o = a.slot
  · subst ho
    rw [hv]
    exact Nat.le_refl _
  · have hoo : o = otherSlot a.slot := by
      cases o <;> cases hs : a.slot <;> simp_all [otherSlot]
    subst hoo
    rcases (inertB_iff p a h12).mp hi with h0 | ⟨-, hle⟩
    · rw [h0]
      simp
    · exact hle

/-- A page that lies past the end of the bytes claims nothing. -/
theorem recordLe_past {ps cp : Nat} {c : Bytes} (h : c.size ≤ cp * (ps + 12)) (l : Nat) :
    RecordLe l (pageAt ps c cp) := by
  have he : pageAt ps c cp = #[] := by
    unfold pageAt
    apply Array.ext_getElem?
    intro i
    rw [Array.getElem?_extract]
    simp
    omega
  intro o
  rw [he]
  cases o <;> simp [footer, decodeRecord, slotOf, Std.beValue]

/-! ## Crash states -/

/-- Every object of a crash state is settled, committed and has no pending mutation. -/
theorem crashStates_clean {w : World} {d : Disk} (hd : crashStates w d) {j : Nat} {f : File}
    (hf : d.files[j]? = some f) : f.log = [] ∧ f.link = .settled ∧ f.tentative = false := by
  obtain ⟨order, choices, cuts, pick, bare, parts, -, rfl⟩ := hd
  rw [Disk.crash_getElem?_crashFile] at hf
  cases hg : (Disk.interruptAll order choices w.disk).files[j]? with
  | none => rw [hg] at hf; cases hf
  | some g =>
    rw [hg, Option.map_some, Option.some.injEq] at hf
    subst hf
    unfold Disk.crashFile
    split <;> exact ⟨rfl, rfl, rfl⟩

/-! ## The tail page of the journal -/

section journal

open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Durability
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.Journal.Model
open commonware_runtime.utils.buffer (SyncState)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.metadata (Config)

variable {G : Geom} {lo : Nat} {home : Config Unit}

/-- Page `current_page` of the tail blob of `blobs`, blob `lo`, is whole or lies past the end of
the blob, and its record claims at most the buffered bytes. -/
def RecJ (G : Geom) (lo : Nat) (blobs : Writable Storage) : Disk → Prop :=
  FileIn blobs.tail.blob.val.id ⟨G.part, G.key lo⟩
    (PageGood G.ps (cpOf blobs.tail) (un blobs.tail.buffer.len))

/-- `RecJ` reads the objects of the blob partition only. -/
theorem recJ_local (G : Geom) (lo : Nat) (blobs : Writable Storage) :
    Disk.LocalTo G.part (RecJ G lo blobs) := by
  rintro d d' hs ⟨g, hg, hn, hq⟩
  exact ⟨g, hs.left _ g hg (.inl ⟨_, hn, rfl⟩), hn, hq⟩

/--
When every crash content of the tail file is what a read sees, every crash state holds a
record of page `current_page` that claims at most the buffered bytes: that page validates to
the flushed checksum with its other slot inert, or lies past the end of the file.

Premises: `TailAt` of the tail, and every crash content of its file is the visible bytes.
-/
theorem recJ_of_cuts {blobs : Writable Storage} {g : Ghost} {n : U64} {w : World}
    (t : TailAt G lo blobs.tail g n w) (hc : ∀ c, Cuts g.f c → c = g.f.visible) :
    CrashSafe (RecJ G lo blobs) w := by
  have hsz := t.inv.shape.tip_size
  have hv := t.inv.vis
  have h := (t.inv.rel.crashSafe_iff t.inv.held.plain
    (P := PageGood G.ps (cpOf blobs.tail) (un blobs.tail.buffer.len))).mpr
    (fun c hc' => by
      rw [hc c hc', ← t.ps]
      have hvs := hv.size
      cases hp : blobs.tail.partial_page_state with
      | none =>
        rw [hp] at hvs
        simp at hvs
        exact ⟨.inl (by omega), recordLe_past (by omega) _⟩
      | some a =>
        rw [hp] at hvs
        simp at hvs
        obtain ⟨hr, -, hi, hle, -⟩ := hv.part a hp
        refine ⟨.inr (by omega), fun o => ?_⟩
        have := recordLe_of_inert hr hi o
        omega)
  rw [t.name] at h
  exact h

/--
At rest, with nothing of the tail blob pending, every crash state holds a record of page
`current_page` that claims at most the buffered bytes (`RecJ`).

Premises: `TailAt` of the tail, and the file of the ghost has no pending mutation (as after an
awaited sync, `Quiesced`).
-/
theorem recJ_of_quiet {blobs : Writable Storage} {g : Ghost} {n : U64} {w : World}
    (t : TailAt G lo blobs.tail g n w) (hl : g.f.log = []) : CrashSafe (RecJ G lo blobs) w :=
  recJ_of_cuts t fun c hc => by
    rw [(cuts_of_log_nil hl c).mp hc]
    simp [File.visible, hl, applyLog]

/--
In a world with no request in flight, a tail whose sync state is not `Dirty` and holds no
failed sync has no crash content but what a read sees: `Clean` logs synced writes only, and
the sync a `Pending` state stores completed with Ok, which empties the log.

Premises: the sync state of the tail describes its file (`SyncRel`), no request is in flight,
the tail holds no failed sync (`TailOk`), and its state is not `Dirty`.
-/
theorem cuts_visible_of_rest {id : Nat} {f : File} {w : World} {s : SyncState}
    (hrel : SyncRel id f w s) (hi : w.pending = []) (htok : TailOk s w) (hnd : s ≠ .Dirty) :
    ∀ c, Cuts f c → c = f.visible := by
  intro c hc
  cases hrel with
  | clean _ hpin => exact cuts_of_pinned hpin hc
  | dirty _ => exact absurd rfl hnd
  | busy t hp _ =>
    rw [hi] at hp
    cases hp
  | done t r _ hr _ hok =>
    obtain ⟨t', ht', hr'⟩ := htok _ rfl
    have htt : t = t' := PagedSync.completionOf_inj ht'
    subst htt
    rw [hr] at hr'
    have hro : r = .Ok () := by
      simp only [Option.some.injEq, Reply.unit.injEq] at hr'
      exact hr'
    have hl := hok hro
    rw [(cuts_of_log_nil hl c).mp hc]
    simp [File.visible, hl, applyLog]

/--
At rest, a tail whose sync state is not `Dirty` and holds no failed sync meets `RecJ` in every
crash state.

Premises: no request is in flight, `TailAt` of the tail, `TailOk` of its sync state, and the
state is not `Dirty`.
-/
theorem recJ_of_rest {blobs : Writable Storage} {g : Ghost} {n : U64} {w : World}
    (hi : w.pending = []) (t : TailAt G lo blobs.tail g n w)
    (htok : TailOk blobs.tail.sync_state w) (hnd : blobs.tail.sync_state ≠ .Dirty) :
    CrashSafe (RecJ G lo blobs) w :=
  recJ_of_cuts t (cuts_visible_of_rest t.inv.rel hi htok hnd)

/--
A tail blob that shows no byte in any crash state meets `RecJ`: its page `current_page` lies
past the end of the file.

Premises: `TailAt` of the tail, and every crash state shows no byte under the name of blob
`lo`.
-/
theorem recJ_of_empty {blobs : Writable Storage} {g : Ghost} {n : U64} {w : World}
    (t : TailAt G lo blobs.tail g n w)
    (he : CrashSafe (fun d => bytesAt d ⟨G.part, G.key lo⟩ = #[]) w) :
    CrashSafe (RecJ G lo blobs) w := by
  intro d hd
  have hnd := Disk.namesDistinct_crashStates t.inv.held.wf.names hd
  obtain ⟨f, hf, hn, -⟩ := t.inv.crashSafe d hd
  rw [t.name] at hn
  have hb : bytesAt d ⟨G.part, G.key lo⟩ = #[] := he d hd
  unfold bytesAt at hb
  rw [Disk.find_of_named hnd hf hn] at hb
  dsimp only at hb
  have hlog := (crashStates_clean hd hf).1
  have hvis : f.visible = f.durable := by simp [File.visible, hlog, applyLog]
  refine ⟨f, hf, hn, ?_⟩
  show PageGood G.ps (cpOf blobs.tail) _ f.durable
  rw [← hvis, hb]
  exact ⟨.inl (by simp), recordLe_past (by simp) _⟩

/-- The handle that `Writable::start_sync` returns is the one of a state that is not `Dirty`. -/
theorem notDirty_of_syncOf
    {st : Store} {blobs : Writable Storage}
    {h : commonware_runtime.utils.handle.Handle Unit} {n k : U64} {w₀ w : World}
    (hs : SyncOf G lo home st blobs h n k w₀ w) : blobs.tail.sync_state ≠ .Dirty := by
  obtain ⟨-, -, -, -, -, ⟨hd, hhd, -⟩, -⟩ := hs
  intro he
  rw [he] at hhd
  exact hhd

/-- The post of a call on a journal state that returns, on Ok, a state whose tail meets `RecJ`
in every crash state. Every other outcome: nothing claimed. -/
def recPost {A : Type} (G : Geom) (lo : Nat) :
    Post (core.result.Result (Inner Storage A) JError) where
  ok r w' := ∀ j', r = .Ok j' → CrashSafe (RecJ G lo j'.blobs) w'
  panic := True
  crash _ := True
  div := True

variable {A : Type}

/--
`Inner::commit` leaves the tail of the state it returns meeting `RecJ` in every crash state: the
await of the handle of its sync returned Ok, so the tail is `Clean` or holds that completed
sync, and a crash shows what a read sees.

Premises: those of `R3Live.commit_model`.
Outcomes. Ok j': `RecJ` of the blobs of `j'` in every crash state. Err, panic, crash,
divergence: nothing claimed here (`commit_model` states them).
-/
theorem commit_rec
    (j : Inner Storage A) (k : U64) {w : World} (hr : Rest home w)
    (hpart : G.part ≠ home.partition) (hh : Holds G lo j.blobs j.bounds.«end» k w)
    (hap : Apart j.checkpoint.metadata j.blobs w)
    (h2 : j.checkpoint.metadata._0.state.blobs.size = 2) :
    wp (Inner.commit.closure_0 j) (recPost G lo) w := by
  have hquiet : ∀ w₂ w₃ : World, True → QuietStep home (Backed G lo) w₂ w₃ → True :=
    fun _ _ _ _ => trivial
  unfold Inner.commit.closure_0
  simp only [M.onDrops_singleton, wp_withDrops, M.onDrop_pure_bind, wp_onDrop, start_sync_call,
    pure_bind, wp_bind, wp_await]
  refine wp_mono (start_sync_spec hpart j.blobs j.bounds.«end» k hr hh j.checkpoint.metadata hap)
    ?_ (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  rintro r w₁ ⟨-, hres⟩
  cases r with
  | Err e =>
    obtain ⟨-, hrest₁, hbuf₁⟩ := hres
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    exact exit_drops _ _ _ false true (fun _ => True) hquiet hrest₁
      (by intro h; cases h) (fun _ => ⟨h2, hbuf₁, by intro h; cases h⟩) trivial _
      (fun _ _ j' hj => by cases hj) (fun _ _ => trivial)
  | Ok x =>
    obtain ⟨blobs', hd⟩ := x
    have hnd := notDirty_of_syncOf hres
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, wp_bind, wp_withDrops]
    refine wp_mono (Journal.wp_and (await_spec hres) (Journal.Model.await_tailOk hres)) ?_
      (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
    rintro r₂ w₂ ⟨⟨-, -, hrest₂, -, -, hholds, hwh₂, hap₂⟩, htok⟩
    cases r₂ with
    | Err e =>
      simp only [Post.bind_ok, pure_bind, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from, commonware_storage.journal.Error.From_commonware_runtime_Error.from]
      exact exit_drops _ _ _ true true (fun _ => True) hquiet hrest₂ (fun _ => hwh₂)
        (fun _ => ⟨h2, bufs_left hap₂.bufs, fun _ => hap₂.out⟩) trivial _
        (fun _ _ j' hj => by cases hj) (fun _ _ => trivial)
    | Ok u =>
      cases u
      simp only [Post.bind_ok, pure_bind, mark_durable_eq, wp_pure]
      intro j' hj
      cases hj
      obtain ⟨-, -, -, -, -, -, g, t, -⟩ := hholds rfl
      exact recJ_of_rest hrest₂.rest.idle t (htok rfl) hnd

/--
`Inner::sync` leaves the tail of the state it returns meeting `RecJ` in every crash state: the
await of the handle of its blob sync returned Ok, and the commit of the checkpoint that follows
writes no blob of the blob partition (`persist_always`).

Premises: `SyncReady`.
Outcomes. Ok j': `RecJ` of the blobs of `j'` in every crash state. Err, panic, crash,
divergence: nothing claimed here (`R3Main.sync_model` states them).
-/
theorem sync_rec
    (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w) :
    wp (Inner.sync.closure_0 j) (recPost G lo) w := by
  have hquiet : ∀ w₂ w₃ : World, True → QuietStep home (Backed G lo) w₂ w₃ → True :=
    fun _ _ _ _ => trivial
  have h2 : j.checkpoint.metadata._0.state.blobs.size = 2 := hr.live.1.valid.two
  unfold Inner.sync.closure_0
  simp only [M.onDrops_singleton, wp_withDrops, M.onDrop_pure_bind, wp_onDrop,
    Journal.Model.start_sync_call, pure_bind, wp_bind, wp_await]
  refine wp_mono (Journal.Model.start_sync_spec hr.part j.blobs j.bounds.«end» k hr.rest
    hr.holds j.checkpoint.metadata hr.apart) ?_ (fun _ => trivial) (fun _ _ => trivial)
    (fun _ => trivial)
  rintro r w₁ ⟨-, hres⟩
  cases r with
  | Err e =>
    obtain ⟨-, hrest₁, hbuf₁⟩ := hres
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    exact Journal.Model.exit_drops _ _ _ false true (fun _ => True) hquiet hrest₁
      (by intro h; cases h) (fun _ => ⟨h2, hbuf₁, by intro h; cases h⟩) trivial _
      (fun _ _ j' hj => by cases hj) (fun _ _ => trivial)
  | Ok x =>
    obtain ⟨blobs', hd⟩ := x
    have hnd := notDirty_of_syncOf hres
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, wp_bind, wp_withDrops]
    refine wp_mono (Journal.wp_and (Journal.Model.await_spec hres)
      (Journal.Model.await_tailOk hres)) ?_ (fun _ => trivial) (fun _ _ => trivial)
      (fun _ => trivial)
    rintro r₂ w₂ ⟨⟨hkept₂, hkeep₂, hrest₂, -, -, hholds, hwh₂, hap₂⟩, htok⟩
    cases r₂ with
    | Err e =>
      simp only [Post.bind_ok, pure_bind,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
        commonware_storage.journal.Error.From_commonware_runtime_Error.from]
      exact Journal.Model.exit_drops _ _ _ true true (fun _ => True) hquiet hrest₂
        (fun _ => hwh₂) (fun _ => ⟨h2, bufs_left hap₂.bufs, fun _ => hap₂.out⟩) trivial _
        (fun _ _ j' hj => by cases hj) (fun _ _ => trivial)
    | Ok u =>
      cases u
      have hlive₂ : (storeContract 0).Live j.checkpoint.metadata w₂ :=
        (hkept₂.liveRest hr.live hr.home hr.rest.rest hrest₂.rest hkeep₂).1
      have hfit := FixedJournal.Real.fits_persist_la hlive₂ hr.keys j.perBlob
        j.bounds.start j.bounds.«end»
      have hrec₂ : CrashSafe (RecJ G lo blobs') w₂ := by
        obtain ⟨-, -, -, -, -, -, g, t, -⟩ := hholds rfl
        exact recJ_of_rest hrest₂.rest.idle t (htok rfl) hnd
      have hkeep := R3Pub.persist_holds (n := 0) hr.part j.checkpoint j.perBlob
        j.bounds.start j.bounds.«end» hlive₂ hr.home hr.room hfit hrest₂ (hholds rfl) hap₂
      have hP := R3Always.persist_always hr.part j.checkpoint j.perBlob j.bounds.start
        j.bounds.«end» hlive₂ hr.home hr.room hr.keys (R3Always.tame_of_rest hrest₂)
        (I := RecJ G lo blobs') (recJ_local G lo blobs') hrec₂
      have hW := Commonware.Proofs.Interface.wpv_withV
        (⟨Journal.wp_and (R3Pub.persist_both_safe (n := 0) (lo := lo) hr.part j.checkpoint
          j.perBlob j.bounds.start j.bounds.«end» hlive₂ hr.home hr.room hfit hrest₂) hkeep, hP⟩ :
          wpv _ _ _ w₂)
      simp only [Post.bind_ok, pure_bind, mark_durable_eq, core.num.nonzero.NonZero.get,
        persist_call, wp_bind, wp_withDrops, wp_await]
      refine wp_mono hW.1 ?_ (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
      rintro r₃ w₃ ⟨⟨⟨-, hrest₃⟩, hholds₃, -⟩, hv₃⟩
      cases r₃ with
      | Ok cp' =>
        simp only [Post.bind_ok, pure_bind, wp_pure]
        intro j' hj
        cases hj
        exact fun d hd => (hv₃.2 d hd).1
      | Err e =>
        simp only [Post.bind_ok, pure_bind,
          core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
        exact Journal.Model.exit_drops _ _ _ _ _ (fun _ => True) hquiet hrest₃
          (fun _ => hholds₃.held) (by intro h; cases h) trivial _
          (fun _ _ j' hj => by cases hj) (fun _ _ => trivial)

end journal

end Commonware.Proofs.Interface.Journal.Real
