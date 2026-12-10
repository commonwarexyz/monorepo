import Commonware.Proofs.MetadataRealPin
import Commonware.Proofs.MetadataRealInitMain
import Commonware.Proofs.MetadataRealStoreOpen
import Commonware.Proofs.FixedJournalR3RebootRecover

/-!
# The reset of a checkpoint copy, pinned to the world of the crash

`Checkpoint::open` opens the checkpoint store, and `Metadata::init` resets a copy that fails
validation: a resize to zero, then a sync (`normalize`, storage.rs). A crash can stop the
resize at any length, so a crash state can show a proper prefix of the copy that verifies
(`ResetStop`). Such a prefix is torn in the world of the crash: no whole crash of that world
leaves it (`TornAt`, Runtime/TornUnit.lean).

```text
 log of the copy after its durable bytes X     what whole crashes leave on the copy
 nothing                                       X
 resizes only (a reset, a failed reset)        X, or no byte
```

A resize that lands on a blob that keeps a byte needs a landed write that covers the blob, and
a log of resizes holds none (`wholeCrashes`). So a crash state whose copy is neither `X` nor
empty is torn (`tornAt_of_resizes`).

`Metadata::init` keeps both copies in that shape in every world it passes through (`ResetOK`,
`init_resetOK`): an open meets the crash states of the world before, a reset logs one resize of
the copy that fails validation, and the sync after it settles that resize. So in every world of
`Checkpoint::open` a crash state that shows a stopped reset (`StopView`, the reset part of the
exception `InitTorn` of the open of the journal) has a copy that verifies and is torn in that
world (`checkpoint_open_stopPin`). The walk needs the sync of `init` to follow a reset that
returned Ok (`InitSteps.sync`): a sync after a failed reset would make its partial resize
durable, and the prefix it leaves would then be whole.
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Buf (CellBlind)
open Commonware.Proofs.Metadata.Real

/-! ## Whole crashes of a copy whose log holds resizes only -/

/-- A request whose interruption logs at most a resize: a resize, a read, a sync or a close. -/
def ResizeOrQuiet (r : Request) : Prop :=
  (∃ id len, r = .resize id len) ∨ (∃ id, r = .sync id) ∨
    (∃ id off len, r = .read id off len) ∨ ∃ id, r = .close id

/-- Every mutation of the log is a resize. -/
def AllResizes (log : List Mutation) : Prop := ∀ m ∈ log, ∃ len, m = .resize len

/-- A log of resizes cut whole leaves the bytes, or one of its resizes landed. -/
theorem crashLog_resizes_whole (κ : Nat → Cut) (c : Bytes) (L : List Mutation)
    (hL : AllResizes L) (hw : ∀ j, (κ j).Whole) :
    crashLog κ c L = c ∨ ∃ j len, L[j]? = some (.resize len) ∧ κ j = Cut.all := by
  induction L generalizing κ c with
  | nil => exact .inl rfl
  | cons m rest ih =>
    obtain ⟨len, rfl⟩ := hL m (List.mem_cons_self ..)
    rcases hw 0 with h0 | h0
    · exact .inr ⟨0, len, rfl, h0⟩
    · rw [crashLog_cons, h0, crash_none_resize]
      rcases ih (fun i => κ (i + 1)) c (fun m' hm' => hL m' (List.mem_cons_of_mem _ hm'))
          (fun j => hw (j + 1)) with h | ⟨j, len', hj, hk⟩
      · exact .inl h
      · exact .inr ⟨j + 1, len', by simpa using hj, hk⟩

/-- Interrupting resizes and quiet requests keeps the blob of copy `i` in place with its durable
bytes, and adds at most resizes to its log. -/
theorem Named.interruptAllWhole {part : String} {i id : Nat} :
    ∀ (order : List Request) (choices : Nat → Nat → Nat) (d : Disk) (f : File),
      (∀ r ∈ order, ResizeOrQuiet r) → Named d part i id f → AllResizes f.log →
      ∃ f', Named (Disk.interruptAllWhole order choices d) part i id f' ∧
        f'.durable = f.durable ∧ AllResizes f'.log
  | [], _, _, f, _, hN, hl => ⟨f, hN, rfl, hl⟩
  | r :: rest, choices, d, f, hr, hN, hl => by
    have hstep : ∃ g, Named (d.interruptWhole r (choices 0)) part i id g ∧
        g.durable = f.durable ∧ AllResizes g.log := by
      rcases hr r (List.mem_cons_self ..) with ⟨id', len, rfl⟩ | ⟨id', rfl⟩ |
        ⟨id', off, len, rfl⟩ | ⟨id', rfl⟩
      · simp only [Disk.interruptWhole]
        split
        · exact ⟨f, hN, rfl, hl⟩
        · split
          · by_cases hid : id' = id
            · subst hid
              refine ⟨_, hN.logMuts _, rfl, fun m hm => ?_⟩
              rcases List.mem_append.mp hm with hm | hm
              · exact hl m hm
              · simp only [List.mem_singleton] at hm
                exact ⟨len, hm⟩
            · exact ⟨f, hN.other_logMuts hid _, rfl, hl⟩
          · exact ⟨f, hN, rfl, hl⟩
      · exact ⟨f, hN, rfl, hl⟩
      · exact ⟨f, hN, rfl, hl⟩
      · exact ⟨f, hN, rfl, hl⟩
    obtain ⟨g, hg, hgd, hgl⟩ := hstep
    obtain ⟨f', h1, h2, h3⟩ := Named.interruptAllWhole rest (fun k => choices (k + 1)) _ g
      (fun r' hr' => hr r' (List.mem_cons_of_mem _ hr')) hg hgl
    exact ⟨f', h1, h2.trans hgd, h3⟩

/-- What a whole crash of world `v` leaves on copy `i`, when the log of its blob holds resizes
only and only resizes and quiet requests are in flight: its durable bytes, or no byte. -/
theorem whole_of_resizes {v : World} {part : String} {i id : Nat} {f : File}
    (hN : Named v.disk part i id f) (hl : AllResizes f.log)
    (hq : ∀ r ∈ (inflight v).map (·.1), ResizeOrQuiet r) {e : Disk}
    (he : wholeCrashes v ⟨⟨part, nameOf i⟩, none⟩ e) :
    copyBytes e part i = f.durable ∨ copyBytes e part i = #[] := by
  obtain ⟨order, choices, cuts, pick, bare, parts, hperm, hwhole, rfl, -, hres⟩ := he
  obtain ⟨f', hN', hd', hl'⟩ := Named.interruptAllWhole order choices v.disk f
    (fun r hr => hq r (hperm.mem_iff.mp hr)) hN hl
  generalize Disk.interruptAllWhole order choices v.disk = D at hN' hres
  have hNe := hN'.crash cuts pick bare parts
  have hcb : copyBytes (D.crash cuts pick bare parts) part i =
      crashLog (cuts id) f'.durable f'.log := by
    rw [hNe.copyBytes]
    rfl
  rcases crashLog_resizes_whole (cuts id) f'.durable f'.log hl' (fun j => hwhole id j) with
    h | ⟨j, len, hj, hk⟩
  · exact .inl (by rw [hcb, h, hd'])
  · by_cases h0 : copyBytes (D.crash cuts pick bare parts) part i = #[]
    · exact .inr h0
    · exfalso
      have hR : (copyBytes (D.crash cuts pick bare parts) part i).size ≠ 0 :=
        fun hs => h0 (Array.eq_empty_of_size_eq_zero hs)
      obtain ⟨k', off, b, sy, hk'l, -, -, -⟩ := hres id j len hNe.lookup'
        (by simp [Disk.logAt, hN'.file, hj]) hk hR
      simp only [Disk.logAt, hN'.file, Option.bind_some] at hk'l
      obtain ⟨len', hlen'⟩ := hl' _ (List.mem_of_getElem? hk'l)
      cases hlen'

/-- A crash state of world `v` whose copy `i` is neither the durable bytes of its blob nor empty
is torn there, when the log of the blob holds resizes only and only resizes and quiet requests
are in flight. -/
theorem tornAt_of_resizes {v : World} {part : String} {i id : Nat} {f : File}
    (hN : Named v.disk part i id f) (hl : AllResizes f.log)
    (hq : ∀ r ∈ (inflight v).map (·.1), ResizeOrQuiet r) {d : Disk} (hd : crashStates v d)
    (h1 : copyBytes d part i ≠ f.durable) (h2 : copyBytes d part i ≠ #[]) :
    TornAt v ⟨⟨part, nameOf i⟩, none⟩ d := by
  refine ⟨hd, fun e he hb => ?_⟩
  have heq0 : e.bytesOf ⟨part, nameOf i⟩ = d.bytesOf ⟨part, nameOf i⟩ := by
    simpa [CheckedUnit.bytes] using hb
  have heq : copyBytes e part i = copyBytes d part i := heq0
  rcases whole_of_resizes hN hl hq he with h | h
  · exact h1 (heq ▸ h)
  · exact h2 (heq ▸ h)


/-! ## The copies through the walk of `Metadata::init` -/

section init

variable {part : String} (c : Nat → Bytes)

/-- Copy `k` of the store in partition `part` in world `u`, with `c k` its bytes before the
open: every crash state shows `c k`, or its blob holds `c k` or no byte durably, its log holds
resizes only, and only resizes and quiet requests are in flight. -/
def CopyOK (part : String) (c : Nat → Bytes) (k : Nat) (u : World) : Prop :=
  CrashSafe (fun d => copyBytes d part k = c k) u ∨
    ∃ id f, Named u.disk part k id f ∧ (f.durable = c k ∨ f.durable = #[]) ∧
      AllResizes f.log ∧ ∀ r ∈ (inflight u).map (·.1), ResizeOrQuiet r

/-- Both copies of the store as the open leaves them (`CopyOK`). -/
def ResetOK (part : String) (c : Nat → Bytes) (u : World) : Prop :=
  CopyOK part c 0 u ∧ CopyOK part c 1 u

theorem copyOK_congr {k : Nat} {u u' : World} (hd : u'.disk = u.disk)
    (hp : u'.pending = u.pending) (h : CopyOK part c k u) : CopyOK part c k u' := by
  have hc : ∀ x, crashStates u' x ↔ crashStates u x := fun x => by
    simp only [Runtime.crashStates, inflight, hd, hp]
  rcases h with h | ⟨id, f, hN, hdur, hl, hq⟩
  · exact .inl fun d hd' => h d ((hc d).mp hd')
  · refine .inr ⟨id, f, hd ▸ hN, hdur, hl, ?_⟩
    simpa only [inflight, hp] using hq

theorem resetOK_cellBlind : CellBlind (ResetOK part c) :=
  fun _ _ hd hp _ _ _ _ h => ⟨copyOK_congr c hd hp h.1, copyOK_congr c hd hp h.2⟩

/-- A crash state of a world where copy `k` meets `CopyOK` and that shows the copy as neither
`c k` nor empty is torn there on that copy. -/
theorem CopyOK.tornAt {k : Nat} {u : World} (h : CopyOK part c k u) {d : Disk}
    (hd : crashStates u d) (h1 : copyBytes d part k ≠ c k) (h2 : copyBytes d part k ≠ #[]) :
    TornAt u ⟨⟨part, nameOf k⟩, none⟩ d := by
  rcases h with h | ⟨id, f, hN, hdur, hl, hq⟩
  · exact absurd (h d hd) h1
  · refine tornAt_of_resizes hN hl hq hd ?_ h2
    rcases hdur with h' | h' <;> rw [h'] <;> assumption

/-- `ResetOK` from the two copies in either order. -/
theorem resetOK_of {i j : Nat} {u : World} (hi2 : i < 2) (hj2 : j < 2) (hij : i ≠ j)
    (hi : CopyOK part c i u) (hj : CopyOK part c j u) : ResetOK part c u := by
  rcases (by omega : (i = 0 ∧ j = 1) ∨ (i = 1 ∧ j = 0)) with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
  · exact ⟨hi, hj⟩
  · exact ⟨hj, hi⟩

/-! ### The disk after one request -/

/-- A resize logs at most one resize of its blob. -/
theorem after_resize_disk (w : World) (id len : Nat) :
    (w.after (.resize id len)).disk = w.disk ∨
      ∃ m, (w.after (.resize id len)).disk = w.disk.logMuts id [.resize m] := by
  simp only [World.after_disk, World.completion, Disk.complete, Disk.completeResize]
  split
  · exact .inl rfl
  · split
    · split
      · exact .inr ⟨_, rfl⟩
      · exact .inl rfl
    · split
      · exact .inl rfl
      · exact .inr ⟨_, rfl⟩


/-- A sync logs nothing: it settles the covered mutations of its blob when it succeeds. -/
theorem after_sync_disk (w : World) (id : Nat) :
    (w.after (.sync id)).disk = w.disk ∨ ∃ g, w.disk.handle? id = some g ∧
      (w.after (.sync id)).disk =
        w.disk.setFile id (g.settle (w.disk.mark (.sync id) - g.base)) := by
  simp only [World.after_disk, World.completion, Disk.complete, Disk.completeSync]
  split
  · exact .inl rfl
  · rename_i g hg
    split
    · exact .inl rfl
    · split
      · split
        · exact .inr ⟨g, hg, rfl⟩
        · exact .inl rfl
      · exact .inr ⟨g, hg, rfl⟩

/-- A close releases the lease of its blob, or changes nothing. -/
theorem closed_disk_cases (w : World) (id : Nat) :
    (w.closed id).disk = w.disk ∨ ∃ g, w.disk.files[id]? = some g ∧
      (w.closed id).disk = w.disk.setFile id { g with lease := .released } := by
  simp only [World.closed_disk, Disk.completeClose]
  split
  · rename_i g hg
    split
    · exact .inr ⟨g, hg, rfl⟩
    · exact .inl rfl
  · exact .inl rfl

/-- A handle names a file of the disk. -/
theorem files_of_handle {d : Disk} {id : Nat} {g : File} (h : d.handle? id = some g) :
    d.files[id]? = some g := by
  unfold Disk.handle? at h
  split at h
  · split at h
    · exact nomatch h
    · rename_i hf _
      cases h
      exact hf
  · exact nomatch h

/-- Resizes to zero leave the bytes or no byte. -/
theorem applyLog_resize0 (c : Bytes) (L : List Mutation) (h : ∀ m ∈ L, m = .resize 0) :
    applyLog c L = c ∨ applyLog c L = #[] := by
  induction L generalizing c with
  | nil => exact .inl rfl
  | cons m rest ih =>
    obtain rfl := h m (List.mem_cons_self ..)
    have h0 : Mutation.apply c (.resize 0) = #[] := by simp [Mutation.apply, applyResize]
    have he : applyLog c (.resize 0 :: rest) = applyLog #[] rest := by
      simp only [applyLog, List.foldl_cons, h0]
    rw [he]
    rcases ih #[] (fun m hm => h m (List.mem_cons_of_mem _ hm)) with h' | h' <;> exact .inr h'

/-- The requests in flight in the cut world of a request of an idle world: that request. -/
theorem inflight_cutAt {w : World} (hi : w.pending = []) (r : Request) :
    (inflight (w.cutAt r)).map (·.1) = [r] := by
  simp [inflight, World.cutAt, hi]

/-- The requests in flight after a request of an idle world: none. -/
theorem inflight_after {w : World} (hi : w.pending = []) (r : Request) :
    (inflight (w.after r)).map (·.1) = [] := by
  simp [inflight, hi]

/-! ### Each request of `init` keeps the copies -/

theorem copyOK_cut_quiet {k : Nat} {w : World} (hr : Ready w) {r : Request}
    (hq : r.leavesNothing = true) (hrq : ResizeOrQuiet r) (h : CopyOK part c k w) :
    CopyOK part c k (w.cutAt r) := by
  rcases h with h | ⟨id, f, hN, hdur, hl, -⟩
  · exact .inl fun d hd => h d (calm_cut_quiet hr hq d hd)
  · refine .inr ⟨id, f, hN, hdur, hl, ?_⟩
    rw [inflight_cutAt hr.idle]
    simpa using hrq

theorem copyOK_after_read {k : Nat} {w : World} (hr : Ready w) (id' off len : Nat)
    (h : CopyOK part c k w) : CopyOK part c k (w.after (.read id' off len)) := by
  rcases h with h | ⟨id, f, hN, hdur, hl, -⟩
  · exact .inl fun d hd => h d (calm_after_quiet hr rfl d hd)
  · refine .inr ⟨id, f, by rw [World.after_disk, completion_read_disk]; exact hN, hdur, hl, ?_⟩
    rw [inflight_after hr.idle]
    simp

/-- A sync of a blob whose log holds resizes to zero only keeps `CopyOK`: the blob of the copy
then holds its bytes or no byte durably, with an empty log. -/
theorem copyOK_after_sync {k : Nat} {w : World} (hr : Ready w) (id' : Nat)
    (hlog : ∀ f, w.disk.handle? id' = some f → ∀ m ∈ f.log, m = .resize 0)
    (h : CopyOK part c k w) : CopyOK part c k (w.after (.sync id')) := by
  rcases h with h | ⟨id, f, hN, hdur, hl, -⟩
  · exact .inl fun d hd => h d (calm_after_quiet hr rfl d hd)
  · have hq : ∀ r ∈ (inflight (w.after (.sync id'))).map (·.1), ResizeOrQuiet r := by
      rw [inflight_after hr.idle]
      simp
    rcases after_sync_disk w id' with hd | ⟨g, hg, hd⟩
    · exact .inr ⟨id, f, hd ▸ hN, hdur, hl, hq⟩
    · have hgf := files_of_handle hg
      by_cases hid : id' = id
      · subst hid
        have hfg : g = f := Option.some.inj (hgf.symm.trans hN.file)
        subst hfg
        have hmark : w.disk.mark (.sync id') = g.base + g.log.length := by
          simp [Disk.mark, hN.file]
        have hN' : Named (w.after (.sync id')).disk part k id' (g.settle g.log.length) := by
          rw [hd, hmark, Nat.add_sub_cancel_left]
          exact hN.setFile rfl hN.link hN.tentative
        refine .inr ⟨id', g.settle g.log.length, hN', ?_, ?_, hq⟩
        · show applyLog g.durable (g.log.take g.log.length) = c k ∨
            applyLog g.durable (g.log.take g.log.length) = #[]
          rw [List.take_length]
          rcases applyLog_resize0 g.durable g.log (hlog g hg) with h' | h'
          · rw [h']
            exact hdur
          · exact .inr h'
        · intro m hm
          simp [File.settle] at hm
      · exact .inr ⟨id, f, hd ▸ hN.other_setFile hid hgf rfl rfl, hdur, hl, hq⟩

/-- A close changes the lease of one blob: it keeps `CopyOK`. -/
theorem copyOK_closed {k : Nat} {w : World} (hi : w.pending = []) (id' : Nat)
    (h : CopyOK part c k w) : CopyOK part c k (w.closed id') := by
  rcases h with h | ⟨id, f, hN, hdur, hl, hq⟩
  · exact .inl fun d hd =>
      h d ((crashStates_after_close hi id' d).mp ((World.crashStates_closed w id' d).mp hd))
  · have hq' : ∀ r ∈ (inflight (w.closed id')).map (·.1), ResizeOrQuiet r := by
      simpa [inflight] using hq
    rcases closed_disk_cases w id' with hd | ⟨g, hg, hd⟩
    · exact .inr ⟨id, f, hd ▸ hN, hdur, hl, hq'⟩
    · by_cases hid : id' = id
      · subst hid
        have hfg : g = f := Option.some.inj (hg.symm.trans hN.file)
        subst hfg
        exact .inr ⟨id', { g with lease := .released },
          hd ▸ hN.setFile rfl hN.link hN.tentative, hdur, hl, hq'⟩
      · exact .inr ⟨id, f, hd ▸ hN.other_setFile hid hg rfl rfl, hdur, hl, hq'⟩


/-- A crash state of a world where both copies meet `ResetOK` that shows copy `k` as neither
`c k` nor empty is torn there on that copy. -/
theorem ResetOK.tornAt {u : World} (h : ResetOK part c u) {k : Nat} (hk : k < 2) {d : Disk}
    (hd : crashStates u d) (h1 : copyBytes d part k ≠ c k) (h2 : copyBytes d part k ≠ #[]) :
    TornAt u ⟨⟨part, nameOf k⟩, none⟩ d := by
  rcases (by omega : k = 0 ∨ k = 1) with rfl | rfl
  · exact h.1.tornAt c hd h1 h2
  · exact h.2.tornAt c hd h1 h2

/-- A read on an idle world: the start, the cut world of the read, and the world the reply
arrives in. -/
theorem always_readAt_V {V : World → Prop} (hV : CellBlind V) {w : World}
    (hi : w.pending = []) (hf : w.Fresh) (b : Blob) (off len : Nat) :
    (b.read_at off len).Always V w ↔
      V w ∧ V (w.cutAt (.read b.id off len)) ∧
        (w.tape w.pos ≠ 1 → V (w.after (.read b.id off len))) := by
  simp only [Blob.read_at, awaitBytes, awaitReply, bind_assoc]
  rw [always_issue_wait_bindV hV hi hf _ _ rfl]
  refine and_congr Iff.rfl (and_congr Iff.rfl (imp_congr_right fun _ => always_within_iff ?_ hV))
  refine M.Within.bind (M.within_ite _ M.within_unreachable (M.within_pure _)) fun y => ?_
  cases y <;> first | exact M.within_pure _ | exact M.within_unreachable

/-- Every request of `Metadata::init` keeps `ResetOK`, with `c` the bytes every crash state of
`w0` shows on the two copies. An open meets the crash states of `w0`. A read, a close and a sync
of a blob whose log holds resets only keep the blob of each copy, and a reset logs one resize of
the copy that fails validation. -/
theorem InitSteps.resetOK {w0 : World}
    (hc0 : ∀ d0, crashStates w0 d0 → ∀ k, k < 2 → copyBytes d0 part k = c k) :
    InitSteps (ResetOK part c) part w0 where
  open_ s i w _ hr hO _ := by
    have hJ : ∀ u, Commonware.Proofs.Metadata.Old bytesAt w0 u →
        CrashSafe (fun d => copyBytes d part 0 = c 0 ∧ copyBytes d part 1 = c 1) u := by
      intro u hu d hd
      obtain ⟨d0, hd0, he⟩ := hu d hd
      refine ⟨?_, ?_⟩
      · rw [copyBytes_eq_bytesAt, he, ← copyBytes_eq_bytesAt]
        exact hc0 d0 hd0 0 (by decide)
      · rw [copyBytes_eq_bytesAt, he, ← copyBytes_eq_bytesAt]
        exact hc0 d0 hd0 1 (by decide)
    have hs : SafeAt (fun d => copyBytes d part 0 = c 0 ∧ copyBytes d part 1 = c 1) w :=
      ⟨Tame.of_pending_nil hr.wf hr.idle, hJ w hO⟩
    exact (Storage.always_open hs fun _ _ hx => (safeAt_issue_idle_iff hr.idle hx).mpr
      (safeAt_cutAt hs ⟨fun _ h => nomatch h⟩
        (hJ _ (Old.trans hO (old_bytes_cut_open hr part (nameOf i) 0 0))))).mono fun _ h =>
      ⟨.inl fun d hd => (h.2 d hd).1, .inl fun d hd => (h.2 d hd).2⟩
  read b off len w hr _ hv :=
    (always_readAt_V (resetOK_cellBlind c) hr.idle hr.fresh b off len).mpr
      ⟨hv, ⟨copyOK_cut_quiet c hr rfl (.inr (.inr (.inl ⟨b.id, off, len, rfl⟩))) hv.1,
          copyOK_cut_quiet c hr rfl (.inr (.inr (.inl ⟨b.id, off, len, rfl⟩))) hv.2⟩,
        fun _ => ⟨copyOK_after_read c hr b.id off len hv.1,
          copyOK_after_read c hr b.id off len hv.2⟩⟩
  close b w hr _ hv := always_close_V hv fun _ w' hx => by
    rw [World.exec_close_idle hr.idle b.id] at hx
    cases hx
    exact ⟨copyOK_closed c hr.idle b.id hv.1, copyOK_closed c hr.idle b.id hv.2⟩
  sync b w hr _ hlog hv := by
    have h := (always_syncFut_V (resetOK_cellBlind c) hr.idle hr.fresh b).mpr
      ⟨hv, ⟨copyOK_cut_quiet c hr rfl (.inr (.inl ⟨b.id, rfl⟩)) hv.1,
          copyOK_cut_quiet c hr rfl (.inr (.inl ⟨b.id, rfl⟩)) hv.2⟩,
        fun _ => ⟨copyOK_after_sync c hr b.id hlog hv.1, copyOK_after_sync c hr b.id hlog hv.2⟩⟩
    exact M.always_bind_pure.mp h
  reset i j b bj bytes bytesj w hr hO hi hj hi2 hj2 hij _ hv := by
    -- The bytes the two held copies show are those every crash state of `w0` shows.
    obtain ⟨d1, hd1⟩ := crashed_exists w.disk
    obtain ⟨d0, hd0, he⟩ := hO d1 ((crashStates_idle hr.idle _).mpr hd1)
    have hci : c i = bytes := by
      rw [← hc0 d0 hd0 i hi2, copyBytes_eq_bytesAt, ← congrFun he]
      exact hi.crashed hd1
    have hcj : c j = bytesj := by
      rw [← hc0 d0 hd0 j hj2, copyBytes_eq_bytesAt, ← congrFun he]
      exact hj.crashed hd1
    obtain ⟨fi, hNi, -, hlogi, hduri⟩ := hi
    obtain ⟨fj, hNj, -, hlogj, hdurj⟩ := hj
    have hne : b.id ≠ bj.id := hNi.id_ne hNj hi2 hj2 hij
    have hli : AllResizes fi.log := by rw [hlogi]; exact fun _ h => nomatch h
    have hlj : AllResizes fj.log := by rw [hlogj]; exact fun _ h => nomatch h
    -- The cut world: the resize in flight.
    have hcut : ResetOK part c (w.cutAt (.resize b.id 0)) := by
      have hq : ∀ r ∈ (inflight (w.cutAt (.resize b.id 0))).map (·.1), ResizeOrQuiet r := by
        rw [inflight_cutAt hr.idle]
        intro r hr'
        rw [List.mem_singleton] at hr'
        subst hr'
        exact .inl ⟨b.id, 0, rfl⟩
      exact resetOK_of c hi2 hj2 hij
        (.inr ⟨b.id, fi, hNi, .inl (hduri.trans hci.symm), hli, hq⟩)
        (.inr ⟨bj.id, fj, hNj, .inl (hdurj.trans hcj.symm), hlj, hq⟩)
    -- The world the reply arrives in: at most one resize logged on copy `i`.
    have hafter : ResetOK part c (w.after (.resize b.id 0)) := by
      have hq : ∀ r ∈ (inflight (w.after (.resize b.id 0))).map (·.1), ResizeOrQuiet r := by
        rw [inflight_after hr.idle]
        simp
      rcases after_resize_disk w b.id 0 with hd | ⟨m, hd⟩
      · exact resetOK_of c hi2 hj2 hij
          (.inr ⟨b.id, fi, hd ▸ hNi, .inl (hduri.trans hci.symm), hli, hq⟩)
          (.inr ⟨bj.id, fj, hd ▸ hNj, .inl (hdurj.trans hcj.symm), hlj, hq⟩)
      · refine resetOK_of c hi2 hj2 hij
          (.inr ⟨b.id, { fi with log := fi.log ++ [.resize m] }, hd ▸ hNi.logMuts [.resize m],
            .inl (hduri.trans hci.symm), ?_, hq⟩)
          (.inr ⟨bj.id, fj, hd ▸ hNj.other_logMuts hne _, .inl (hdurj.trans hcj.symm), hlj,
            hq⟩)
        intro x hx
        rw [hlogi, List.nil_append, List.mem_singleton] at hx
        exact ⟨m, hx⟩
    have h := (always_resizeFut_V (resetOK_cellBlind c) hr.idle hr.fresh b 0).mpr
      ⟨hv, hcut, fun _ => hafter⟩
    exact M.always_bind_pure.mp h
  fresh _ _ _ _ hs hv := ⟨copyOK_congr c hs.1 hs.2.1 hv.1, copyOK_congr c hs.1 hs.2.1 hv.2⟩

/--
`Metadata::init` keeps both copies of its store as `ResetOK` in every world it passes through,
with `c` the bytes every crash state of the world before shows on them: a crash state that shows
a copy as neither those bytes nor empty, which a reset stopped by the crash leaves, is torn in
the world of the crash (`ResetOK.tornAt`).

Premises: a world at rest whose disk is reachable (`Openable`), and `c` the copies of every
crash state of it. Outcomes: the claim covers every visited world of every outcome (Ok, Err,
panic, crash, divergence).
-/
theorem init_resetOK (ctx : Storage) (cfg : commonware_storage.metadata.Config Unit) (w : World)
    (ho : Openable cfg.partition w)
    (hc0 : ∀ d0, crashStates w d0 → ∀ k, k < 2 → copyBytes d0 cfg.partition k = c k) :
    (commonware_storage.metadata.storage.Metadata.init.closure_0 (K := U64) (V := V64) ctx
      cfg).Always (ResetOK cfg.partition c) w :=
  (init_v ctx cfg w ho (InitSteps.resetOK c hc0)
    ⟨.inl fun d hd => hc0 d hd 0 (by decide), .inl fun d hd => hc0 d hd 1 (by decide)⟩).2


end init

/-! ## `Checkpoint::open` -/

section checkpoint

open Commonware.Proofs.Checkpoint (minit_eq)
open Commonware.Proofs.FixedJournal.R3Pub (homeOf StopView)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)

variable (c : Nat → Bytes)

/--
`Checkpoint::open` keeps both copies of the checkpoint store as `ResetOK` in every world it
passes through, with `c` the bytes every crash state of the world before shows on them.

Premises: a world at rest from which the store opens (`Openable`), and `c` the copies of every
crash state of it. Outcomes: the claim covers every visited world of every outcome.
-/
theorem checkpoint_open_resetOK (n : Nat) {p : String} (ctx : Storage) (w : World)
    (ho : (storeContract n).Openable (homeOf p) w)
    (hc0 : ∀ d0, crashStates w d0 → ∀ k, k < 2 → copyBytes d0 (homeOf p).partition k = c k) :
    (Checkpoint.«open».closure_0 ctx p).Always (ResetOK (homeOf p).partition c) w := by
  have hA : ((storeContract n).initF ctx (homeOf p)).Always
      (ResetOK (homeOf p).partition c) w :=
    init_resetOK c ctx (homeOf p) w ho.1 hc0
  unfold Checkpoint.«open».closure_0
  simp only [M.onDrops_pure_bind, M.always_onDrops, Commonware.Std.Fmt.new_display_str,
    core.fmt.Arguments.new, Commonware.Std.Fmt.format_metadata, core.hint.must_use,
    minit_eq (storeContract n), pure_bind, Future.await]
  refine M.always_bind.mpr ⟨hA, fun r w' hr => ?_⟩
  cases r with
  | Ok m => exact M.always_pure.mpr (hA.result_ok hr)
  | Err e => exact M.always_pure.mpr (hA.result_ok hr)

/-- A crash state of a world where both copies meet `ResetOK` that shows a stopped reset of a
copy of a crash state of `w` (`StopView`) has a copy that passes the check of a reopen and is
torn in that world: the stopped reset left a nonempty proper prefix of the copy. -/
theorem ResetOK.stopPin {part : String} {u w : World} (h : ResetOK part c u)
    (hc0 : ∀ d0, crashStates w d0 → ∀ k, k < 2 → copyBytes d0 part k = c k)
    {d : Disk} (hd : crashStates u d) (hs : StopView part w (copiesView part d)) :
    Interface.Metadata.CopyTornIn part u d := by
  obtain ⟨d0, d', hd0, ⟨i, hi, -, m, hm0, hm, hci, hv, -⟩, he⟩ := hs
  have hdi : copyBytes d' part i = copyBytes d part i := by
    rw [← copyIn_copiesView hi, ← copyIn_copiesView hi, he]
  have hc : c i = copyBytes d0 part i := (hc0 d0 hd0 i hi).symm
  have hsz : (copyBytes d part i).size = m := by
    rw [← hdi, hci, Array.size_extract]
    omega
  have hT := h.tornAt c hi hd
    (fun h' => by rw [hc] at h'; rw [h'] at hsz; omega)
    (fun h' => by rw [h'] at hsz; simp at hsz; omega)
  have hv' : Verifies (copyBytes d part i) := hdi ▸ hv
  refine ⟨nameOf i, ?_, hv', hT⟩
  rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl <;>
    simp [nameOf, Interface.Metadata.blobNames]

/--
The exception of `Checkpoint::open` pinned to the world of the crash: in every world it passes
through, every crash state that shows a stopped reset of a copy of a crash state of `w`
(`StopView`) has a copy of the checkpoint that passes the check of a reopen and that no whole
crash of that world leaves (`CopyTornIn`).

Premises: those of `checkpoint_open_resetOK`. Outcomes: the claim covers every visited world of
every outcome (Ok, Err, panic, crash, divergence).
-/
theorem checkpoint_open_stopPin (n : Nat) {p : String} (ctx : Storage) (w : World)
    (ho : (storeContract n).Openable (homeOf p) w)
    (hc0 : ∀ d0, crashStates w d0 → ∀ k, k < 2 → copyBytes d0 (homeOf p).partition k = c k) :
    (Checkpoint.«open».closure_0 ctx p).Always (fun u => ∀ d, crashStates u d →
      StopView (homeOf p).partition w (copiesView (homeOf p).partition d) →
        Interface.Metadata.CopyTornIn (homeOf p).partition u d) w :=
  (checkpoint_open_resetOK c n ctx w ho hc0).mono fun _ h _ hd hs => h.stopPin c hc0 hd hs


/-- The premises of `checkpoint_open_stopPin` hold at the new run of every crash state whose
store meets the store part of the reboot predicate (`StoreD`), with any oracle and any cells:
the store opens there (`reboot_openable`), and every crash state of the new run shows the
copies of the crash state (`sameView_reboot`). -/
theorem checkpoint_open_stopPin_reboot {n : Nat} {p : String} {w₀ : World} {d : Disk}
    (hd : crashStates w₀ d) (hs : FixedJournal.R3Reboot.StoreD n (homeOf p).partition d)
    (tape : Nat → Nat) (cs : FixedJournal.R3Reboot.CallerMem) (ctx : Storage) :
    (Checkpoint.«open».closure_0 ctx p).Always (fun u => ∀ d', crashStates u d' →
      StopView (homeOf p).partition (FixedJournal.R3Reboot.rebootCells d tape cs)
        (copiesView (homeOf p).partition d') →
        Interface.Metadata.CopyTornIn (homeOf p).partition u d')
      (FixedJournal.R3Reboot.rebootCells d tape cs) :=
  checkpoint_open_stopPin (fun k => copyBytes d (homeOf p).partition k) n ctx _
    (FixedJournal.R3Reboot.reboot_openable hd hs tape cs)
    (fun _ hd2 k _ => (FixedJournal.R3Reboot.sameView_reboot (tape := tape) hd hd2).copyBytes _ k)

end checkpoint

end Commonware.Proofs.Interface.Journal.Real
