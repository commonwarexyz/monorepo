import Commonware.Proofs.MetadataRealCrash

/-!
# One request on a linked blob: every outcome

The blob is open and linked under a name, and nothing else is in flight. Each lemma lists
what the request can leave on the disk, for every fate and every answer of the oracle.

```text
 request            Ok                   Err                             interrupted by a crash
 write, not empty   log += the write     nothing, or log += a torn write   nothing, or the write
                                                                           logged without SYNC
 resize to len      log += resize len    nothing, or log += resize r       same as Err
                                         with r between the two lengths
 sync               the log is folded    nothing                           nothing
 close              the lease changes                                      nothing
```

A close changes no crash state and the release of a buffer changes cells only, so dropping the
wrappers of the copies keeps the crash states (`wp_dropWraps_idle`).
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue

variable {d : Disk} {id : Nat} {f : File} {n : BlobName}

/-- Logging twice on a file is logging the two lists in a row. -/
theorem logMuts_logMuts (hf : d.files[id]? = some f) (a b : List Mutation) :
    (d.logMuts id a).logMuts id b = d.logMuts id (a ++ b) := by
  have hlt : id < d.files.length := (List.getElem?_eq_some_iff.mp hf).1
  have h1 := Disk.logMuts_file hf a
  unfold Disk.logMuts at h1 ⊢
  rw [hf] at h1 ⊢
  simp only [h1]
  simp [Disk.setFile, List.append_assoc]

/-- The handle of a held file stays valid when mutations are logged on it. -/
theorem handle_logMuts (hf : d.files[id]? = some f) (hl : f.lease = .held)
    (ms : List Mutation) : (d.logMuts id ms).handle? id = some { f with log := f.log ++ ms } := by
  simp [Disk.handle?, Disk.logMuts_file hf ms, hl]

theorem visible_logged (f : File) (ms : List Mutation) :
    ({ f with log := f.log ++ ms } : File).visible = applyLog f.visible ms := by
  simp [File.visible, applyLog, List.foldl_append]

/-- Every outcome of a nonempty write to a linked blob. -/
theorem write_outcomes (hh : d.handle? id = some f) (hn : f.name = some n) (off : Nat)
    (bytes : Bytes) (sync : Bool) (hb : bytes.size ≠ 0) (mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    ((d.complete (.write id off bytes sync) mark fate inflight choice).1 = .unit (.Ok ()) ∧
      (d.complete (.write id off bytes sync) mark fate inflight choice).2.1 =
        d.logMuts id [.write off bytes sync]) ∨
    ∃ e, (d.complete (.write id off bytes sync) mark fate inflight choice).1 = .unit (.Err e) ∧
      ((d.complete (.write id off bytes sync) mark fate inflight choice).2.1 = d ∨
        ∃ m t, (d.complete (.write id off bytes sync) mark fate inflight choice).2.1 =
          d.logMuts id (failedWrite f.visible off bytes m t)) := by
  simp only [Disk.complete, Disk.completeWrite, hh, hb, hn, ite_false, Option.isNone_some,
    Bool.and_false, Bool.false_eq_true]
  by_cases hr : fileMax < off + dataOffset + bytes.size
  · simp only [hr, ite_true]
    cases fate <;> exact .inr ⟨_, rfl, .inl rfl⟩
  · simp only [hr, ite_false]
    cases fate with
    | none => exact .inl ⟨rfl, rfl⟩
    | some c => exact .inr ⟨_, rfl, .inr ⟨_, _, rfl⟩⟩

/-- What a crash leaves of a nonempty write in flight: nothing, or the write without SYNC. -/
theorem write_interrupt (hh : d.handle? id = some f) (off : Nat) (bytes : Bytes) (sync : Bool)
    (hb : bytes.size ≠ 0) (choice : Nat → Nat) :
    d.interrupt (.write id off bytes sync) choice = d ∨
      d.interrupt (.write id off bytes sync) choice = d.logMuts id [.write off bytes false] := by
  simp only [Disk.interrupt, hh, hb, ite_false]
  split
  · exact .inl rfl
  · exact .inr rfl

/-- What a crash leaves of a resize in flight on a linked blob. -/
theorem resize_interrupt (hh : d.handle? id = some f) (hn : f.name = some n) (len : Nat)
    (choice : Nat → Nat) :
    d.interrupt (.resize id len) choice = d ∨
      ∃ r, d.interrupt (.resize id len) choice = d.logMuts id [.resize r] ∧
        min f.visible.size len ≤ r ∧ r ≤ max f.visible.size len := by
  rcases Disk.interrupt_resize_cases hh len choice with h | ⟨r, h, -, -, h1, h2⟩
  · exact .inl h
  · simp only [hn, Option.isNone_some, Bool.false_eq_true, ite_false] at h1
    exact .inr ⟨r, h, h1, h2⟩

/-- Every outcome of a resize of a linked blob. -/
theorem resize_outcomes (hh : d.handle? id = some f) (hn : f.name = some n) (len mark : Nat)
    (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat) :
    ((d.complete (.resize id len) mark fate inflight choice).1 = .unit (.Ok ()) ∧
      (d.complete (.resize id len) mark fate inflight choice).2.1 = d.logMuts id [.resize len]) ∨
    ∃ e, (d.complete (.resize id len) mark fate inflight choice).1 = .unit (.Err e) ∧
      ((d.complete (.resize id len) mark fate inflight choice).2.1 = d ∨
        ∃ r, (d.complete (.resize id len) mark fate inflight choice).2.1 =
            d.logMuts id [.resize r] ∧
          min f.visible.size len ≤ r ∧ r ≤ max f.visible.size len) := by
  cases fate with
  | none =>
    simp only [Disk.complete, Disk.completeResize, hh]
    split
    · exact .inr ⟨_, rfl, .inl rfl⟩
    · exact .inl ⟨rfl, rfl⟩
  | some c =>
    have hd : (d.complete (.resize id len) mark (some c) inflight choice).2.1 =
        d.interrupt (.resize id len) choice :=
      (Disk.interrupt_resize_eq_failed d id len c choice).symm
    have hr : (d.complete (.resize id len) mark (some c) inflight choice).1 =
        .unit (.Err (.injected c)) := by
      simp only [Disk.complete, Disk.completeResize, hh]
    rw [hd]
    exact .inr ⟨_, hr, resize_interrupt hh hn len choice⟩

/-- Every outcome of a sync of a linked blob that is issued and awaited at once. -/
theorem sync_outcomes (hh : d.handle? id = some f) (hn : f.name = some n) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    ((d.complete (.sync id) (d.mark (.sync id)) fate inflight choice).1 = .unit (.Ok ()) ∧
      (d.complete (.sync id) (d.mark (.sync id)) fate inflight choice).2.1 =
        d.setFile id
          { f with durable := f.visible, log := [], base := f.base + f.log.length }) ∨
    ∃ e, (d.complete (.sync id) (d.mark (.sync id)) fate inflight choice).1 = .unit (.Err e) ∧
      (d.complete (.sync id) (d.mark (.sync id)) fate inflight choice).2.1 = d := by
  cases fate with
  | none =>
    rw [complete_sync_ok hh (by rw [hn]; exact fun h => nomatch h)]
    exact .inl ⟨rfl, rfl⟩
  | some c =>
    rw [failed_sync_changes_nothing hh]
    exact .inr ⟨_, rfl, rfl⟩

/-! ## Close -/

/-- The world after a close has the crash states of the world before it. -/
theorem crashStates_after_close {v : World} (hi : v.pending = []) (id : Nat) (d2 : Disk) :
    crashStates (v.after (.close id)) d2 ↔ crashStates v d2 := by
  rw [crashStates_after hi, crashStates_idle hi]
  simp only [World.completion, Disk.complete, Disk.completeClose]
  split
  · rename_i g hg
    split
    · exact crashed_setLease hg _ d2
    · exact Iff.rfl
  · exact Iff.rfl

/-- Buffer code leaves the crash states: it keeps the disk and what is in flight. -/
theorem crashStates_stays {fp : List Nat} {v v' : World} (h : Buf.Stays fp v v') (d2 : Disk) :
    crashStates v' d2 ↔ crashStates v d2 := by
  simp only [crashStates, inflight, h.1, h.2.1]

/-- Buffer code keeps the tickets fresh. -/
theorem fresh_stays {fp : List Nat} {v v' : World} (hf : v.Fresh) (h : Buf.Stays fp v v') :
    v'.Fresh :=
  ⟨by rw [h.2.2.1, h.2.2.2.1]; exact hf.done, by rw [h.2.1, h.2.2.2.1]; exact hf.pending⟩

/--
Dropping the wrappers `l` in an idle world, first to last: each blob closes and each buffer is
released (`wp_drop_wrap`). No crash state changes, wherever it stops.

Premises: nothing is in flight, the tickets are fresh, and the buffers of `l` are valid with
the handles `hs` of other owners.

- Ok: nothing is in flight, `hs` are valid with their cells and bytes, and of the cells of the
  start only those of the released buffers changed.
- Crash: at a close.
- No panic, no divergence.
-/
theorem wp_dropWraps_idle (l : List Wrap) {v : World} {hs : List Buf.Handle}
    (hi : v.pending = []) (hf : v.Fresh) (hb : Buf.Bufs v (dataOf l ++ hs)) (Q : Post Unit)
    (h : ∀ v', (∀ d2, crashStates v' d2 ↔ crashStates v d2) →
      (v'.pending = [] → Buf.Bufs v' hs → Buf.Keeps (Buf.foot v hs) v v' →
        Buf.Unmoved hs v v' → Buf.CellsOut (Buf.foot v (dataOf l)) v v' → Q.ok () v') ∧
      Q.crash v') :
    wp (dropWraps l) Q v := by
  rw [wp_def, result_dropWraps l hb, ← wp_def]
  induction l generalizing v with
  | nil =>
    simp only [Commonware.Std.dropAll, wp_pure]
    exact (h v fun _ => Iff.rfl).1 hi hb (Buf.keeps_refl _ _) (fun _ _ => rfl)
      (Buf.CellsOut.refl _ _)
  | cons wr rest ih =>
    simp only [Commonware.Std.dropAll]
    rw [wp_bind]
    have hb0 : Buf.Bufs v (.mut wr.data :: (dataOf rest ++ hs)) := hb
    refine wp_drop_wrap wr hi hf hb0 _ ?_
    simp only [Post.bind_ok]
    intro v1 hst hb1 hk1 hu1
    have hc1 : ∀ d2, crashStates v1 d2 ↔ crashStates v d2 := fun d2 =>
      (crashStates_stays hst d2).trans (crashStates_after_close hi _ d2)
    have hi1 : v1.pending = [] := by rw [hst.2.1, World.closed_pending, hi]
    have hf1 : v1.Fresh := fresh_stays (hf.closed _) hst
    have hbr : Buf.Bufs v (dataOf rest ++ hs) := Buf.forget hb0
    have hkh : Buf.Keeps (Buf.foot v hs) v v1 :=
      Buf.keeps_mono hk1 (Buf.foot_mono fun x hx => List.mem_append_right _ hx)
    have hkr : Buf.Keeps (Buf.foot v (dataOf rest)) v v1 :=
      Buf.keeps_mono hk1 (Buf.foot_mono fun x hx => List.mem_append_left _ hx)
    have hfr : Buf.foot v1 (dataOf rest) = Buf.foot v (dataOf rest) :=
      Buf.foot_keeps (bufs_left hbr) hkr
    refine ih hi1 hf1 hb1 fun v' hv' => ?_
    obtain ⟨hok, hcr⟩ := h v' fun d2 => (hv' d2).trans (hc1 d2)
    refine ⟨fun hi' hb' hk' hu' ho' => hok hi' hb' ?_ ?_ ?_, hcr⟩
    · exact Buf.keeps_trans_foot hkh hk'
    · exact fun x hx => (hu' x hx).trans (hu1 x (List.mem_append_right _ hx))
    · rw [hfr] at ho'
      have h01 : Buf.CellsOut (Buf.foot v (dataOf (wr :: rest))) v v1 := by
        obtain ⟨hl, hs'⟩ := Buf.CellsOut.of_stays hst
        rw [World.closed_cells] at hl hs'
        refine ⟨hl, fun c hc hn => hs' c hc fun hm => hn ?_⟩
        exact Buf.foot_mono (fun x hx => by
          rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..) c hm
      exact h01.trans ho' fun c _ hc => Buf.foot_mono (fun x hx =>
        List.mem_cons_of_mem _ hx) c hc

/-- `wpd_drop_wrap` for the drop of the wrappers `l`, first to last: where it has a meaning,
the handles `hs` of other owners stay valid with their cells and bytes, and of the cells of the
start only those of the released buffers changed. -/
theorem wpd_dropWraps (l : List Wrap) {v : World} {hs : List Buf.Handle}
    (hb : Buf.Bufs v (dataOf l ++ hs)) : wpd (dropWraps l) (dropFrame hs v (dataOf l)) v := by
  unfold wpd
  rw [result_dropWraps l hb]
  change wpd (Commonware.Std.dropAll l) _ v
  induction l generalizing v with
  | nil =>
    simp only [Commonware.Std.dropAll]
    rw [wpd_pure]
    exact ⟨hb, Buf.keeps_refl _ _, fun _ _ => rfl, Buf.CellsOut.refl _ _⟩
  | cons wr rest ih =>
    simp only [Commonware.Std.dropAll]
    rw [wpd_bind]
    have hb0 : Buf.Bufs v (.mut wr.data :: (dataOf rest ++ hs)) := hb
    refine wpd_mono (wpd_drop_wrap wr hb0) ?_ (fun h => h) (fun _ h => h) (fun h => h)
    rintro _ v1 ⟨hb1, hk1, hu1, ho1⟩
    have hbr : Buf.Bufs v (dataOf rest ++ hs) := Buf.forget hb0
    have hkh : Buf.Keeps (Buf.foot v hs) v v1 :=
      Buf.keeps_mono hk1 (Buf.foot_mono fun x hx => List.mem_append_right _ hx)
    have hkr : Buf.Keeps (Buf.foot v (dataOf rest)) v v1 :=
      Buf.keeps_mono hk1 (Buf.foot_mono fun x hx => List.mem_append_left _ hx)
    have hfr : Buf.foot v1 (dataOf rest) = Buf.foot v (dataOf rest) :=
      Buf.foot_keeps (bufs_left hbr) hkr
    refine wpd_mono (ih hb1) ?_ (fun h => h) (fun _ h => h) (fun h => h)
    rintro _ v' ⟨hb', hk', hu', ho'⟩
    refine ⟨hb', Buf.keeps_trans_foot hkh hk',
      fun x hx => (hu' x hx).trans (hu1 x (List.mem_append_right _ hx)), ?_⟩
    rw [hfr] at ho'
    have h01 : Buf.CellsOut (Buf.foot v (dataOf (wr :: rest))) v v1 :=
      ho1.mono (Buf.foot_mono fun x hx => by
        rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..)
    exact h01.trans ho' fun c _ hc => Buf.foot_mono (fun x hx => List.mem_cons_of_mem _ hx) c hc

/--
Dropping a store changes, of the cells of the start, only those of the buffers of its two
copies, and the buffer handles `hs` of other owners stay valid with their cells and bytes.

Premises: the store has two copies, and their buffers are valid together with `hs`.

- Ok: `hs` are valid, keep their cells (`Keeps`) and bytes (`Unmoved`), and of the cells of
  the start only those of the copies' buffers changed (`CellsOut`).
- Panic, crash, divergence: nothing is said here.
- Undefined behaviour: nothing is said (`wpd`). `wp_drop_store_idle` rules it out in an idle
  world, where the drop closes the two blobs and does not panic or diverge.
-/
theorem wpd_drop_store (s : Store) {v : World} {hs : List Buf.Handle}
    (h2 : s._0.state.blobs.size = 2) (hb : Buf.Bufs v (bufsOf s._0 ++ hs)) :
    wpd (core.mem.drop_glue s) (dropFrame hs v (bufsOf s._0)) v := by
  rw [drop_glue_store_wraps, ← dataOf_blobs h2]
  rw [← dataOf_blobs h2] at hb
  unfold wpd
  rw [M.result_erase]
  exact wpd_dropWraps _ hb

/--
The drop of a store with two copies in an idle world: `wp_dropWraps_idle` for its two
wrappers, whose buffers are the buffers of its copies.

Premises: the store has two copies, nothing is in flight, the tickets are fresh, and the buffers
of the copies are valid with the handles `hs` of other owners.

- Ok: nothing is in flight, `hs` are valid with their cells and bytes, and of the cells of the
  start only those of the copies' buffers changed.
- Crash: at a close.
- No panic, no divergence.
-/
theorem wp_drop_store_idle (s : Store) {v : World} {hs : List Buf.Handle}
    (h2 : s._0.state.blobs.size = 2) (hi : v.pending = []) (hf : v.Fresh)
    (hb : Buf.Bufs v (bufsOf s._0 ++ hs)) (Q : Post Unit)
    (h : ∀ v', (∀ d2, crashStates v' d2 ↔ crashStates v d2) →
      (v'.pending = [] → Buf.Bufs v' hs → Buf.Keeps (Buf.foot v hs) v v' →
        Buf.Unmoved hs v v' → Buf.CellsOut (Buf.foot v (bufsOf s._0)) v v' → Q.ok () v') ∧
      Q.crash v') :
    wp (core.mem.drop_glue s) Q v := by
  rw [drop_glue_store_wraps, wp_erase]
  rw [← dataOf_blobs h2] at hb h
  exact wp_dropWraps_idle _ hi hf hb Q h

/-- `wp_drop_store_idle` for a post that needs neither the idle world nor the buffers. -/
theorem wp_drop_store (s : Store) {v : World} (h2 : s._0.state.blobs.size = 2)
    (hi : v.pending = []) (hf : v.Fresh) (hb : Buf.Bufs v (bufsOf s._0 ++ [])) (Q : Post Unit)
    (h : ∀ v', (∀ d2, crashStates v' d2 ↔ crashStates v d2) → Q.ok () v' ∧ Q.crash v') :
    wp (core.mem.drop_glue s) Q v :=
  wp_drop_store_idle s h2 hi hf hb Q fun v' hv' =>
    ⟨fun _ _ _ _ _ => (h v' hv').1, (h v' hv').2⟩

end Commonware.Proofs.Metadata.Real
