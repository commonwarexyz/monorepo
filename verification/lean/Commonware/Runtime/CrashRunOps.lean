import Commonware.Runtime.NoIssue

/-!
# The model operations and every visited world

Each operation of `Runtime/Blob.lean` issues one request and then only waits. So its debt for
a crash invariant is the world right after that one issue, in every world, idle or busy.

```text
 operation                         debt next to SafeAt I w
 read_at, sync, start_sync,        none: the request leaves nothing when a crash interrupts it
 close, scan
 write_at, resize, remove,         SafeAt I in the world the issue returns
 open, open_versioned              (SafeAt.exec_issue, SafeAt.exec_issue_of_pending_nil)
```
-/

namespace M

open Commonware Commonware.Runtime

variable {α β : Type} {V : World → Prop} {I : Disk → Prop} {w : World}

/-- A computation followed by a pure function of its result passes through the same worlds. -/
theorem always_bind_pure {m : M α} {g : α → β} :
    (m >>= fun a => pure (g a)).Always V w ↔ m.Always V w := by
  rw [always_bind]
  exact ⟨fun h => h.1, fun h => ⟨h, fun _ _ hr => always_pure.mpr (h.result_ok hr)⟩⟩

/-- The second part issues nothing: the debt is the one of the first part. -/
theorem always_safeAt_bind_noIssue {m : M α} {f : α → M β} (hf : ∀ a, (f a).NoIssue) :
    (m >>= f).Always (SafeAt I) w ↔ m.Always (SafeAt I) w := by
  rw [always_bind]
  exact ⟨fun h => h.1, fun h => ⟨h, fun a _ hr => (hf a).always (h.result_ok hr)⟩⟩

/-- One issue, then nothing but waits: a safe start and a safe world right after the issue. -/
theorem always_safeAt_issue_bind {r : Request} {k : Nat → M α} (hk : ∀ t, (k t).NoIssue) :
    (M.issue r >>= k).Always (SafeAt I) w ↔
      SafeAt I w ∧ ∀ t w', w.exec (.issue r) = .next t w' → SafeAt I w' := by
  rw [always_safeAt_bind_noIssue hk, always_safeAt_issue]

/-- One issue of a read, sync, scan or close, then nothing but waits: a safe start. -/
theorem always_safeAt_issue_bind_leavesNothing {r : Request} {k : Nat → M α}
    (hk : ∀ t, (k t).NoIssue) (hr : r.leavesNothing = true) (hs : SafeAt I w) :
    (M.issue r >>= k).Always (SafeAt I) w :=
  (always_safeAt_issue_bind hk).mpr ⟨hs, fun _ _ hx => hs.exec_issue_leavesNothing hr hx⟩

end M

namespace Commonware.Runtime

open Commonware

variable {I : Disk → Prop} {w : World}

theorem noIssue_awaitReply (t : Nat) : (awaitReply t).NoIssue :=
  (M.noIssue_wait t).bind fun _ =>
    M.noIssue_ite (fun _ => M.noIssue_unreachable) (fun _ => M.noIssue_pure _)

theorem noIssue_awaitUnit (t : Nat) : (awaitUnit t).NoIssue :=
  (noIssue_awaitReply t).bind fun x => by
    cases x <;> first | exact M.noIssue_pure _ | exact M.noIssue_unreachable

theorem noIssue_awaitBytes (t : Nat) : (awaitBytes t).NoIssue :=
  (noIssue_awaitReply t).bind fun x => by
    cases x <;> first | exact M.noIssue_pure _ | exact M.noIssue_unreachable

theorem noIssue_awaitOpened (t : Nat) : (awaitOpened t).NoIssue :=
  (noIssue_awaitReply t).bind fun x => by
    cases x <;> first | exact M.noIssue_pure _ | exact M.noIssue_unreachable

theorem noIssue_awaitNames (t : Nat) : (awaitNames t).NoIssue :=
  (noIssue_awaitReply t).bind fun x => by
    cases x <;> first | exact M.noIssue_pure _ | exact M.noIssue_unreachable

theorem noIssue_pollUnit (t : Nat) : (pollUnit t).NoIssue :=
  (M.noIssue_poll t).bind fun x => by
    rcases x with _ | x
    · exact M.noIssue_pure _
    · cases x <;> first | exact M.noIssue_pure _ | exact M.noIssue_unreachable

/-- A read owes nothing. -/
theorem Blob.always_read_at (b : Blob) (off len : Nat) (hs : SafeAt I w) :
    (b.read_at off len).Always (SafeAt I) w :=
  M.always_safeAt_issue_bind_leavesNothing noIssue_awaitBytes rfl hs

/-- A sync owes nothing. -/
theorem Blob.always_sync (b : Blob) (hs : SafeAt I w) : b.sync.Always (SafeAt I) w :=
  M.always_safeAt_issue_bind_leavesNothing noIssue_awaitUnit rfl hs

/-- The issue of a started sync owes nothing. -/
theorem Blob.always_startSyncTicket (b : Blob) (hs : SafeAt I w) :
    b.startSyncTicket.Always (SafeAt I) w :=
  M.always_safeAt_issue.mpr ⟨hs, fun _ _ hx => hs.exec_issue_leavesNothing rfl hx⟩

/-- A started sync owes nothing. -/
theorem Blob.always_start_sync (b : Blob) (hs : SafeAt I w) :
    b.start_sync.Always (SafeAt I) w :=
  M.always_bind_pure.mpr (b.always_startSyncTicket hs)

/-- A close owes nothing. -/
theorem Blob.always_close (b : Blob) (hs : SafeAt I w) : b.close.Always (SafeAt I) w :=
  M.always_safeAt_issue_bind_leavesNothing (fun _ => M.noIssue_pure _) rfl hs

/-- A scan owes nothing. -/
theorem Storage.always_scan (s : Storage) (p : String) (hs : SafeAt I w) :
    (s.scan p).Always (SafeAt I) w :=
  M.always_safeAt_issue_bind_leavesNothing noIssue_awaitNames rfl hs

/-- A write: a safe start and a safe world right after its issue. -/
theorem Blob.always_write_at {b : Blob} {off : Nat} {bytes : Bytes} {sync : Bool} :
    (b.write_at off bytes sync).Always (SafeAt I) w ↔
      SafeAt I w ∧ ∀ t w', w.exec (.issue (.write b.id off bytes sync)) = .next t w' →
        SafeAt I w' :=
  M.always_safeAt_issue_bind noIssue_awaitUnit

/-- A resize: a safe start and a safe world right after its issue. -/
theorem Blob.always_resize {b : Blob} {len : Nat} :
    (b.resize len).Always (SafeAt I) w ↔
      SafeAt I w ∧ ∀ t w', w.exec (.issue (.resize b.id len)) = .next t w' → SafeAt I w' :=
  M.always_safeAt_issue_bind noIssue_awaitUnit

/-- A remove: a safe start and a safe world right after its issue. -/
theorem Storage.always_remove {s : Storage} {p : String} {name : Option Bytes} :
    (s.remove p name).Always (SafeAt I) w ↔
      SafeAt I w ∧ ∀ t w', w.exec (.issue (.remove p name)) = .next t w' → SafeAt I w' :=
  M.always_safeAt_issue_bind noIssue_awaitUnit

/-- An open of a version range: a safe start and a safe world right after its issue. -/
theorem Storage.always_open_versioned {s : Storage} {p : String} {name : Bytes} {vlo vhi : Nat}
    (hs : SafeAt I w)
    (hi : ∀ t w', w.exec (.issue (.open p name vlo vhi)) = .next t w' → SafeAt I w') :
    (s.open_versioned p name vlo vhi).Always (SafeAt I) w := by
  unfold Storage.open_versioned
  by_cases h : vhi < vlo
  · simpa [h] using hs
  · simp only [h, ite_false]
    exact (M.always_safeAt_issue_bind noIssue_awaitOpened).mpr ⟨hs, hi⟩

/-- An open: a safe start and a safe world right after its issue. -/
theorem Storage.always_open {s : Storage} {p : String} {name : Bytes} (hs : SafeAt I w)
    (hi : ∀ t w', w.exec (.issue (.open p name 0 0)) = .next t w' → SafeAt I w') :
    (s.open p name).Always (SafeAt I) w := by
  unfold Storage.open
  refine (M.always_safeAt_bind_noIssue fun x => ?_).mpr (Storage.always_open_versioned hs hi)
  rcases x with ⟨_, _, _⟩ | _ <;> exact M.noIssue_pure _

end Commonware.Runtime
