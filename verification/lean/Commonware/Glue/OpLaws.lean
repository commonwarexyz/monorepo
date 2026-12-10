import Commonware.Glue.Perform
import Commonware.Runtime.BlobLaws
import Commonware.Runtime.BlobErrorLaws
import Commonware.Runtime.StorageLaws
import Commonware.Runtime.ErrorLaws

/-!
# The model operations on an idle world

Each operation of `Runtime/Blob.lean` issues one request and awaits it. On an idle world
that is one step of `wp_issue_wait_bind`:

```text
 wp (Blob.read_at b off len) Q w
   answer 1      Q.crash (w.cutAt req)                      req = read b.id off len
   otherwise     Q.ok r (w.after req)   where (w.completion req).1 = bytes r
                 Q.panic                if the handle is not one of this run
```

`w.completion req` is `Disk.complete` with nothing else in flight, so every law of
`Runtime/BlobLaws.lean`, `BlobErrorLaws.lean`, `StorageLaws.lean` and `ErrorLaws.lean`
applies to it as stated. The shape lemmas say which reply constructor a request gets.
-/

namespace Commonware.Runtime

/-! ## The reply constructor of each request -/

theorem complete_read_shape (d : Disk) (id off len mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    ∃ r, (d.complete (.read id off len) mark fate inflight choice).1 = .bytes r := by
  simp only [Disk.complete, Disk.completeRead]
  repeat' split
  all_goals exact ⟨_, rfl⟩

theorem complete_write_shape (d : Disk) (id off : Nat) (bytes : Bytes) (sync : Bool)
    (mark : Nat) (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat) :
    ∃ r, (d.complete (.write id off bytes sync) mark fate inflight choice).1 = .unit r := by
  simp only [Disk.complete, Disk.completeWrite]
  repeat' split
  all_goals exact ⟨_, rfl⟩

theorem complete_resize_shape (d : Disk) (id len mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    ∃ r, (d.complete (.resize id len) mark fate inflight choice).1 = .unit r := by
  simp only [Disk.complete, Disk.completeResize]
  repeat' split
  all_goals exact ⟨_, rfl⟩

theorem complete_sync_shape (d : Disk) (id mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    ∃ r, (d.complete (.sync id) mark fate inflight choice).1 = .unit r := by
  simp only [Disk.complete, Disk.completeSync]
  repeat' split
  all_goals exact ⟨_, rfl⟩

theorem complete_close_shape (d : Disk) (id mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    (d.complete (.close id) mark fate inflight choice).1 = .unit (.Ok ()) := by
  simp only [Disk.complete, Disk.completeClose]
  repeat' split
  all_goals rfl

theorem complete_open_shape (d : Disk) (p : String) (n : Bytes) (vlo vhi mark : Nat)
    (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat) :
    ∃ r, (d.complete (.open p n vlo vhi) mark fate inflight choice).1 = .opened r := by
  simp only [Disk.complete, Disk.completeOpen]
  repeat' split
  all_goals exact ⟨_, rfl⟩

theorem complete_remove_shape (d : Disk) (p : String) (n : Option Bytes) (mark : Nat)
    (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat) :
    ∃ r, (d.complete (.remove p n) mark fate inflight choice).1 = .unit r := by
  simp only [Disk.complete, Disk.completeRemove]
  repeat' split
  all_goals exact ⟨_, rfl⟩

theorem complete_scan_shape (d : Disk) (p : String) (mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    ∃ r, (d.complete (.scan p) mark fate inflight choice).1 = .names r := by
  simp only [Disk.complete, Disk.completeScan]
  repeat' split
  all_goals exact ⟨_, rfl⟩

end Commonware.Runtime

namespace Commonware.Glue

open Commonware Commonware.Runtime

variable {w : World}

/-! ## Issue and await on an idle world -/

/-- A request never replies `invalidHandle` when the handle it names is one of this run. -/
theorem completion_ne_invalidHandle (req : Request)
    (h : ∀ id, req.blob? = some id → w.disk.handle? id ≠ none) :
    (w.completion req).1.error? ≠ some .invalidHandle := by
  intro he
  obtain ⟨id, hid, hn⟩ := complete_invalidHandle he
  exact h id hid hn

/-- The reply of an awaited ticket: `invalidHandle` is unreachable, see `awaitReply`. -/
theorem wp_issue_awaitReply {α : Type} (hi : w.pending = []) (hf : w.Fresh) (req : Request)
    (f : Reply → M α) (Q : Post α) (hr : req.instant = false := by rfl) :
    wp (do let reply ← awaitReply (← M.issue req); f reply) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt req)
      else if (w.completion req).1.error? = some .invalidHandle then Q.panic
      else wp (f (w.completion req).1) Q (w.after req) := by
  have hm : (do let reply ← awaitReply (← M.issue req); f reply) =
      (do let t ← M.issue req; let reply ← M.wait t
          (if reply.error? = some .invalidHandle then M.unreachable else pure reply) >>= f) := by
    simp only [awaitReply, bind_assoc]
  rw [hm, wp_issue_wait_bind hi hf req _ _ hr]
  by_cases hd : w.tape w.pos = 1
  · simp only [hd, ite_true]
  · simp only [hd, ite_false]
    by_cases he : (w.completion req).1.error? = some .invalidHandle
    · simp only [he, ite_true, wp_bind, wp_unreachable, Post.bind_panic]
    · simp only [he, ite_false, pure_bind]

/-- A request with a unit reply, issued and awaited in an idle world. -/
theorem wp_issue_awaitUnit (hi : w.pending = []) (hf : w.Fresh) (req : Request)
    (Q : Post (Res Unit)) (hr : req.instant = false := by rfl) :
    wp (do awaitUnit (← M.issue req)) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt req)
      else if (w.completion req).1.error? = some .invalidHandle then Q.panic
      else match (w.completion req).1 with
        | .unit r => Q.ok r (w.after req)
        | _ => Q.panic := by
  simp only [awaitUnit]
  rw [wp_issue_awaitReply hi hf req _ _ hr]
  cases (w.completion req).1 <;> simp only [wp_pure, wp_unreachable]

/-- A request with a bytes reply, issued and awaited in an idle world. -/
theorem wp_issue_awaitBytes (hi : w.pending = []) (hf : w.Fresh) (req : Request)
    (Q : Post (Res Bytes)) (hr : req.instant = false := by rfl) :
    wp (do awaitBytes (← M.issue req)) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt req)
      else if (w.completion req).1.error? = some .invalidHandle then Q.panic
      else match (w.completion req).1 with
        | .bytes r => Q.ok r (w.after req)
        | _ => Q.panic := by
  simp only [awaitBytes]
  rw [wp_issue_awaitReply hi hf req _ _ hr]
  cases (w.completion req).1 <;> simp only [wp_pure, wp_unreachable]

/-- An open, issued and awaited in an idle world, with a continuation on its result. -/
theorem wp_issue_awaitOpened {α : Type} (hi : w.pending = []) (hf : w.Fresh) (req : Request)
    (g : Res (Blob × Nat × Nat) → M α) (Q : Post α) (hr : req.instant = false := by rfl) :
    wp (do let r ← awaitOpened (← M.issue req); g r) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt req)
      else if (w.completion req).1.error? = some .invalidHandle then Q.panic
      else match (w.completion req).1 with
        | .opened r => wp (g r) Q (w.after req)
        | _ => Q.panic := by
  simp only [awaitOpened, bind_assoc]
  rw [wp_issue_awaitReply hi hf req _ _ hr]
  cases (w.completion req).1 <;> simp only [pure_bind, wp_bind, wp_unreachable, Post.bind_panic]

/-- A scan, issued and awaited in an idle world. -/
theorem wp_issue_awaitNames (hi : w.pending = []) (hf : w.Fresh) (req : Request)
    (Q : Post (Res (List Bytes))) (hr : req.instant = false := by rfl) :
    wp (do awaitNames (← M.issue req)) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt req)
      else if (w.completion req).1.error? = some .invalidHandle then Q.panic
      else match (w.completion req).1 with
        | .names r => Q.ok r (w.after req)
        | _ => Q.panic := by
  simp only [awaitNames]
  rw [wp_issue_awaitReply hi hf req _ _ hr]
  cases (w.completion req).1 <;> simp only [wp_pure, wp_unreachable]

/-! ## Blob operations through a handle of this run -/

/-- `Blob.read_at` on an idle world. -/
theorem wp_read_at (hi : w.pending = []) (hf : w.Fresh) {b : Blob}
    (hh : w.disk.handle? b.id ≠ none) (off len : Nat) (Q : Post (Res Bytes)) :
    wp (b.read_at off len) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt (.read b.id off len))
      else ∀ r, (w.completion (.read b.id off len)).1 = .bytes r →
        Q.ok r (w.after (.read b.id off len)) := by
  have hne := completion_ne_invalidHandle (w := w) (.read b.id off len)
    (fun id hid => by cases hid; exact hh)
  obtain ⟨r, hr⟩ := complete_read_shape w.disk b.id off len (w.disk.mark (.read b.id off len))
    (World.fateOf (w.tape w.pos)) [] fun j => w.tape (w.pos + 1 + j)
  have hr' : (w.completion (.read b.id off len)).1 = .bytes r := hr
  rw [Blob.read_at, wp_issue_awaitBytes hi hf (.read b.id off len) _ rfl]
  simp only [hne, ite_false]
  simp only [hr', Reply.bytes.injEq, forall_eq']

/-- `Blob.write_at` on an idle world. -/
theorem wp_write_at (hi : w.pending = []) (hf : w.Fresh) {b : Blob}
    (hh : w.disk.handle? b.id ≠ none) (off : Nat) (bytes : Bytes) (sync : Bool)
    (Q : Post (Res Unit)) :
    wp (b.write_at off bytes sync) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt (.write b.id off bytes sync))
      else ∀ r, (w.completion (.write b.id off bytes sync)).1 = .unit r →
        Q.ok r (w.after (.write b.id off bytes sync)) := by
  have hne := completion_ne_invalidHandle (w := w) (.write b.id off bytes sync)
    (fun id hid => by cases hid; exact hh)
  obtain ⟨r, hr⟩ := complete_write_shape w.disk b.id off bytes sync
    (w.disk.mark (.write b.id off bytes sync)) (World.fateOf (w.tape w.pos)) []
    fun j => w.tape (w.pos + 1 + j)
  have hr' : (w.completion (.write b.id off bytes sync)).1 = .unit r := hr
  rw [Blob.write_at, wp_issue_awaitUnit hi hf (.write b.id off bytes sync) _ rfl]
  simp only [hne, ite_false]
  simp only [hr', Reply.unit.injEq, forall_eq']

/-- `Blob.resize` on an idle world. -/
theorem wp_resize (hi : w.pending = []) (hf : w.Fresh) {b : Blob}
    (hh : w.disk.handle? b.id ≠ none) (len : Nat) (Q : Post (Res Unit)) :
    wp (b.resize len) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt (.resize b.id len))
      else ∀ r, (w.completion (.resize b.id len)).1 = .unit r →
        Q.ok r (w.after (.resize b.id len)) := by
  have hne := completion_ne_invalidHandle (w := w) (.resize b.id len)
    (fun id hid => by cases hid; exact hh)
  obtain ⟨r, hr⟩ := complete_resize_shape w.disk b.id len (w.disk.mark (.resize b.id len))
    (World.fateOf (w.tape w.pos)) [] fun j => w.tape (w.pos + 1 + j)
  have hr' : (w.completion (.resize b.id len)).1 = .unit r := hr
  rw [Blob.resize, wp_issue_awaitUnit hi hf (.resize b.id len) _ rfl]
  simp only [hne, ite_false]
  simp only [hr', Reply.unit.injEq, forall_eq']

/-- `Blob.sync` on an idle world. -/
theorem wp_sync (hi : w.pending = []) (hf : w.Fresh) {b : Blob}
    (hh : w.disk.handle? b.id ≠ none) (Q : Post (Res Unit)) :
    wp b.sync Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt (.sync b.id))
      else ∀ r, (w.completion (.sync b.id)).1 = .unit r → Q.ok r (w.after (.sync b.id)) := by
  have hne := completion_ne_invalidHandle (w := w) (.sync b.id)
    (fun id hid => by cases hid; exact hh)
  obtain ⟨r, hr⟩ := complete_sync_shape w.disk b.id (w.disk.mark (.sync b.id))
    (World.fateOf (w.tape w.pos)) [] fun j => w.tape (w.pos + 1 + j)
  have hr' : (w.completion (.sync b.id)).1 = .unit r := hr
  rw [Blob.sync, wp_issue_awaitUnit hi hf (.sync b.id) _ rfl]
  simp only [hne, ite_false]
  simp only [hr', Reply.unit.injEq, forall_eq']

/-- A sync handle that is awaited at once is a sync. -/
theorem start_sync_then_await (b : Blob) :
    (do let fut ← b.start_sync; Future.await fut) = b.sync := by
  simp only [Blob.start_sync, Blob.startSyncTicket, Blob.sync, bind_assoc, pure_bind]

/--
`Blob.close` on an idle world: the lease is released at once. The drop of a handle cannot
suspend: no oracle answer is used and the process cannot die at it.
-/
theorem wp_close (hi : w.pending = []) (_hf : w.Fresh) (b : Blob) (Q : Post Unit) :
    wp b.close Q w = Q.ok () (w.closed b.id) := by
  have hm : b.close = (do let _ ← M.issue (.close b.id); pure ()) := by
    simp only [Blob.close]
  rw [hm, wp_bind]
  show wp (M.lift (.op (.issue (.close b.id)) .ret)) _ w = _
  rw [wp_op, World.exec_close_idle hi b.id]
  simp only [wp_pure, Post.bind_ok]

/-! ## Storage operations -/

/-- A request that names no blob handle never replies `invalidHandle`. -/
theorem completion_ne_invalidHandle_of_no_blob (req : Request) (h : req.blob? = none) :
    (w.completion req).1.error? ≠ some .invalidHandle :=
  completion_ne_invalidHandle req fun id hid => by rw [h] at hid; cases hid

/-- `Storage.open_versioned` on an idle world. An empty version range panics. -/
theorem wp_open_versioned (hi : w.pending = []) (hf : w.Fresh) (s : Storage) (p : String)
    (name : Bytes) (vlo vhi : Nat) (Q : Post (Res (Blob × Nat × Nat))) :
    wp (s.open_versioned p name vlo vhi) Q w =
      if vhi < vlo then Q.panic
      else if w.tape w.pos = 1 then Q.crash (w.cutAt (.open p name vlo vhi))
      else ∀ r, (w.completion (.open p name vlo vhi)).1 = .opened r →
        Q.ok r (w.after (.open p name vlo vhi)) := by
  have hne := completion_ne_invalidHandle_of_no_blob (w := w) (.open p name vlo vhi) rfl
  obtain ⟨r, hr⟩ := complete_open_shape w.disk p name vlo vhi
    (w.disk.mark (.open p name vlo vhi)) (World.fateOf (w.tape w.pos)) []
    fun j => w.tape (w.pos + 1 + j)
  have hr' : (w.completion (.open p name vlo vhi)).1 = .opened r := hr
  unfold Storage.open_versioned
  by_cases hv : vhi < vlo
  · simp only [hv, ite_true, wp_panic]
  · have hg := wp_issue_awaitOpened hi hf (.open p name vlo vhi) pure Q
    simp only [bind_pure] at hg
    simp only [hv, ite_false]
    rw [hg]
    simp only [hne, ite_false]
    simp only [hr', Reply.opened.injEq, forall_eq', wp_pure]

/-- The result of `Storage::open`: the result of `open_versioned` without the version. -/
def openResult : Res (Blob × Nat × Nat) → Res (Blob × Nat)
  | .Ok (blob, size, _) => .Ok (blob, size)
  | .Err e => .Err e

/-- `Storage.open` on an idle world: `open_versioned` with the default version only. -/
theorem wp_open (hi : w.pending = []) (hf : w.Fresh) (s : Storage) (p : String) (name : Bytes)
    (Q : Post (Res (Blob × Nat))) :
    wp (s.open p name) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt (.open p name 0 0))
      else ∀ r, (w.completion (.open p name 0 0)).1 = .opened r →
        Q.ok (openResult r) (w.after (.open p name 0 0)) := by
  unfold Storage.open
  rw [wp_bind, wp_open_versioned hi hf]
  simp only [Nat.lt_irrefl, ite_false, Post.bind_crash, Post.bind_ok]
  by_cases hd : w.tape w.pos = 1
  · simp only [hd, ite_true]
  · simp only [hd, ite_false]
    apply propext
    refine forall_congr' fun r => imp_congr_right fun _ => ?_
    cases r with
    | Ok v => obtain ⟨blob, size, ver⟩ := v; simp only [wp_pure, openResult]
    | Err e => simp only [wp_pure, openResult]

/-- `Storage.remove` on an idle world. -/
theorem wp_remove (hi : w.pending = []) (hf : w.Fresh) (s : Storage) (p : String)
    (name : Option Bytes) (Q : Post (Res Unit)) :
    wp (s.remove p name) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt (.remove p name))
      else ∀ r, (w.completion (.remove p name)).1 = .unit r →
        Q.ok r (w.after (.remove p name)) := by
  have hne := completion_ne_invalidHandle_of_no_blob (w := w) (.remove p name) rfl
  obtain ⟨r, hr⟩ := complete_remove_shape w.disk p name (w.disk.mark (.remove p name))
    (World.fateOf (w.tape w.pos)) [] fun j => w.tape (w.pos + 1 + j)
  have hr' : (w.completion (.remove p name)).1 = .unit r := hr
  rw [Storage.remove, wp_issue_awaitUnit hi hf (.remove p name) _ rfl]
  simp only [hne, ite_false]
  simp only [hr', Reply.unit.injEq, forall_eq']

/-- `Storage.scan` on an idle world. -/
theorem wp_scan (hi : w.pending = []) (hf : w.Fresh) (s : Storage) (p : String)
    (Q : Post (Res (List Bytes))) :
    wp (s.scan p) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt (.scan p))
      else ∀ r, (w.completion (.scan p)).1 = .names r → Q.ok r (w.after (.scan p)) := by
  have hne := completion_ne_invalidHandle_of_no_blob (w := w) (.scan p) rfl
  obtain ⟨r, hr⟩ := complete_scan_shape w.disk p (w.disk.mark (.scan p))
    (World.fateOf (w.tape w.pos)) [] fun j => w.tape (w.pos + 1 + j)
  have hr' : (w.completion (.scan p)).1 = .names r := hr
  rw [Storage.scan, wp_issue_awaitNames hi hf (.scan p) _ rfl]
  simp only [hne, ite_false]
  simp only [hr', Reply.names.injEq, forall_eq']

end Commonware.Glue
