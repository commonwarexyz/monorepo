import Commonware.Runtime.CrashStateLaws

/-!
# What a crash leaves of blob data

Every law is about a plain handle: a blob of this run that is linked under a name, with a
settled directory entry and a committed version. The crashed file keeps name and version.

```text
 before the crash                         contents of the blob in the crash states
 sync completed Ok                        exactly the visible bytes
 write completed Ok, no SYNC option       any torn write, the old bytes included
 write completed Ok, SYNC option          every written byte is there
 write in flight, with or without SYNC    any torn write, the old bytes included
 resize completed Ok or in flight         any length between the old one and the target
 resize in flight, target past the limit  any length from the old one up to the file limit
 empty write in flight                    as if it were not in flight
 request in flight on another blob        exactly the durable bytes
```

One law is about a blob that a remove unlinked without settling the name. A resize in flight
on it can leave any length between the old one and the target, as on a stored blob, and a
crash can link the blob again at that length (`inflight_resize_of_removed_reaches`).
-/

namespace Commonware.Runtime

/-- The object behind a handle of this run is the file at that index. -/
theorem Disk.handle_file {d : Disk} {id : Nat} {f : File} (h : d.handle? id = some f) :
    d.files[id]? = some f := by
  unfold Disk.handle? at h
  split at h
  · split at h
    · cases h
    · rename_i hf _; rw [hf, h]
  · cases h

/-- Setting the file at a present index puts the new file there. -/
theorem Disk.setFile_file {d : Disk} {id : Nat} {f : File} (hf : d.files[id]? = some f)
    (g : File) : (d.setFile id g).files[id]? = some g := by
  obtain ⟨hlt, _⟩ := List.getElem?_eq_some_iff.mp hf
  simp [Disk.setFile, hlt]

/-- Logging mutations on a present file appends them to its log. -/
theorem Disk.logMuts_file {d : Disk} {id : Nat} {f : File} (hf : d.files[id]? = some f)
    (ms : List Mutation) :
    (d.logMuts id ms).files[id]? = some { f with log := f.log ++ ms } := by
  unfold Disk.logMuts
  rw [hf]
  exact Disk.setFile_file hf _

/-- Logging mutations on one file leaves every other index unchanged. -/
theorem Disk.logMuts_other (d : Disk) {id id2 : Nat} (hne : id2 ≠ id) (ms : List Mutation) :
    (d.logMuts id2 ms).files[id]? = d.files[id]? := by
  unfold Disk.logMuts
  split
  · simp [Disk.setFile, hne]
  · rfl

/-- The crash states of a plain blob after mutations were appended to its log. -/
theorem Disk.logged_crash_iff {d : Disk} {id : Nat} {f : File} {n : BlobName}
    (hf : d.files[id]? = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (ms : List Mutation) (c : Bytes) :
    (∃ d2, (d.logMuts id ms).crashed d2 ∧
      d2.files[id]? = some
        { name := some n, version := f.version, durable := c, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent }) ↔
      crashContents f.durable (f.log ++ ms) c :=
  Disk.crashed_settled_file_iff (f := { f with log := f.log ++ ms }) (Disk.logMuts_file hf ms) hn hl
    ht c

/-- The idle crash states of a plain blob after mutations were appended to its log. -/
theorem Disk.logged_crashStates_iff {d : Disk} {id : Nat} {f : File} {n : BlobName}
    (hf : d.files[id]? = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (ms : List Mutation) (c : Bytes) :
    (∃ d2, (d.logMuts id ms).crashStates [] d2 ∧
      d2.files[id]? = some
        { name := some n, version := f.version, durable := c, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent }) ↔
      crashContents f.durable (f.log ++ ms) c :=
  Disk.crashStates_nil_settled_file_iff (f := { f with log := f.log ++ ms })
    (Disk.logMuts_file hf ms) hn hl ht c

/-- The crash states of a plain blob with one request in flight that appends to its log. -/
theorem Disk.inflight_logged_iff {d : Disk} {id : Nat} {f : File} {n : BlobName}
    (hf : d.files[id]? = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) {req : Request} {ms : List Mutation}
    (hreq : ∀ choice, d.interrupt req choice = d.logMuts id ms) (m : Nat) (c : Bytes) :
    (∃ d2, d.crashStates [(req, m)] d2 ∧
      d2.files[id]? = some
        { name := some n, version := f.version, durable := c, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent }) ↔
      crashContents f.durable (f.log ++ ms) c := by
  rw [← Disk.logged_crash_iff hf hn hl ht ms c]
  constructor
  · rintro ⟨d2, h, h2⟩
    obtain ⟨choice, hc⟩ := (Disk.crashStates_singleton req m d d2).mp h
    rw [hreq] at hc
    exact ⟨d2, hc, h2⟩
  · rintro ⟨d2, hc, h2⟩
    refine ⟨d2, (Disk.crashStates_singleton req m d d2).mpr ⟨fun _ => 0, ?_⟩, h2⟩
    rw [hreq]
    exact hc

/-- A sync of a linked blob that completes Ok at its own mark settles the whole log. -/
theorem Disk.complete_sync_plain {d : Disk} {id : Nat} {f : File} {n : BlobName}
    (hh : d.handle? id = some f) (hn : f.name = some n) (inflight : List Request)
    (choice : Nat → Nat) :
    (d.complete (.sync id) (d.mark (.sync id)) none inflight choice).2.1 =
      d.setFile id (f.settle f.log.length) := by
  simp [Disk.complete, Disk.completeSync, Disk.mark, hh, hn, Disk.handle_file hh]

/-- An in-range nonempty write to a linked blob that completes Ok is logged. -/
theorem Disk.complete_write_plain {d : Disk} {id : Nat} {f : File} {n : BlobName}
    (hh : d.handle? id = some f) (hn : f.name = some n) (off : Nat) (bytes : Bytes) (sync : Bool)
    (hb : bytes.size ≠ 0) (hr : off + dataOffset + bytes.size ≤ fileMax) (mark : Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    (d.complete (.write id off bytes sync) mark none inflight choice).2.1 =
      d.logMuts id [.write off bytes sync] := by
  simp [Disk.complete, Disk.completeWrite, hh, hn, hb, Nat.not_lt.mpr hr]

/-- An in-range nonempty write in flight is logged without the SYNC option. -/
theorem Disk.interrupt_write_plain {d : Disk} {id : Nat} {f : File}
    (hh : d.handle? id = some f) (off : Nat) (bytes : Bytes) (sync : Bool)
    (hb : bytes.size ≠ 0) (hr : off + dataOffset + bytes.size ≤ fileMax) (choice : Nat → Nat) :
    d.interrupt (.write id off bytes sync) choice = d.logMuts id [.write off bytes false] := by
  simp [Disk.interrupt, hh, hb, Nat.not_lt.mpr hr]

/--
A completed sync makes the visible bytes survive every crash. After `Blob::sync` returns Ok a
crash leaves the blob under its name with exactly the bytes a read saw.
-/
theorem synced_bytes_survive_every_crash {d d2 : Disk} {id : Nat} {f : File} {n : BlobName}
    (hh : d.handle? id = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (inflight : List Request) (choice : Nat → Nat)
    (h : (d.complete (.sync id) (d.mark (.sync id)) none inflight choice).2.1.crashStates []
      d2) :
    d2.files[id]? = some
        { name := some n, version := f.version, durable := f.visible, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent } := by
  rw [Disk.complete_sync_plain hh hn] at h
  obtain ⟨c, hc, h2⟩ := Disk.crashStates_nil_settled_file h
    (Disk.setFile_file (Disk.handle_file hh) (f.settle f.log.length)) hn hl ht
  have hc2 : c = f.visible := by
    simpa [File.settle, crashContents_nil, File.visible] using hc
  rw [h2, hc2]
  rfl

/--
A write that returned Ok without the SYNC option can vanish in a crash. Unless a write with
the SYNC option is pending, some crash state holds the old durable bytes.
-/
theorem completed_unsynced_write_can_vanish {d : Disk} {id : Nat} {f : File} {n : BlobName}
    (hh : d.handle? id = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (hp : ∀ m ∈ f.log, m.pinned = false) (off : Nat) (bytes : Bytes)
    (hb : bytes.size ≠ 0) (hr : off + dataOffset + bytes.size ≤ fileMax) (mark : Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    ∃ d2, (d.complete (.write id off bytes false) mark none inflight choice).2.1.crashStates []
        d2 ∧
      d2.files[id]? = some
        { name := some n, version := f.version, durable := f.durable, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent } := by
  rw [Disk.complete_write_plain hh hn off bytes false hb hr]
  apply (Disk.logged_crashStates_iff (Disk.handle_file hh) hn hl ht _ _).mpr
  apply durable_mem_crashContents
  intro m hm
  rcases List.mem_append.mp hm with h | h
  · exact hp m h
  · rw [List.mem_singleton.mp h]; rfl

/--
After a write that returned Ok without the SYNC option, on a blob with nothing else pending,
the crash states of the blob are exactly the torn writes: any subset of the bytes landed.
-/
theorem completed_unsynced_write_crash_states {d : Disk} {id : Nat} {f : File} {n : BlobName}
    (hh : d.handle? id = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (hlog : f.log = []) (off : Nat) (bytes : Bytes)
    (hb : bytes.size ≠ 0) (hr : off + dataOffset + bytes.size ≤ fileMax) (mark : Nat)
    (inflight : List Request) (choice : Nat → Nat) (c : Bytes) :
    (∃ d2,
      (d.complete (.write id off bytes false) mark none inflight choice).2.1.crashStates []
        d2 ∧
      d2.files[id]? = some
        { name := some n, version := f.version, durable := c, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent }) ↔
      ∃ keep tail, c = writeMasked f.durable off bytes keep tail := by
  rw [Disk.complete_write_plain hh hn off bytes false hb hr,
    Disk.logged_crashStates_iff (Disk.handle_file hh) hn hl ht, hlog, List.nil_append,
    crashContents_unsynced_write]

/--
A write that returned Ok with the SYNC option survives every crash: each of its bytes is in
the blob, whatever else was pending.
-/
theorem completed_sync_write_survives {d d2 : Disk} {id : Nat} {f : File} {n : BlobName}
    (hh : d.handle? id = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (off : Nat) (bytes : Bytes) (hb : bytes.size ≠ 0)
    (hr : off + dataOffset + bytes.size ≤ fileMax) (mark : Nat) (inflight : List Request)
    (choice : Nat → Nat)
    (h : (d.complete (.write id off bytes true) mark none inflight choice).2.1.crashStates []
      d2)
    (j : Nat) (hj : j < bytes.size) :
    ∃ g, d2.files[id]? = some g ∧ g.durable[off + j]? = bytes[j]? := by
  rw [Disk.complete_write_plain hh hn off bytes true hb hr] at h
  obtain ⟨c, ⟨cuts, rfl⟩, h2⟩ := Disk.crashStates_nil_settled_file h
    (Disk.logMuts_file (Disk.handle_file hh) _) hn hl ht
  exact ⟨_, h2, synced_write_survives cuts f.durable f.log off bytes j hj⟩

/--
A crash while a write is in flight leaves exactly the torn writes: any subset of its bytes
landed, the old bytes elsewhere. The SYNC option changes nothing before the write returns.
-/
theorem inflight_write_tears {d : Disk} {id : Nat} {f : File} {n : BlobName}
    (hh : d.handle? id = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (hlog : f.log = []) (off : Nat) (bytes : Bytes) (sync : Bool)
    (hb : bytes.size ≠ 0) (hr : off + dataOffset + bytes.size ≤ fileMax) (m : Nat) (c : Bytes) :
    (∃ d2, d.crashStates [(.write id off bytes sync, m)] d2 ∧
      d2.files[id]? = some
        { name := some n, version := f.version, durable := c, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent }) ↔
      ∃ keep tail, c = writeMasked f.durable off bytes keep tail := by
  rw [Disk.inflight_logged_iff (Disk.handle_file hh) hn hl ht
    (Disk.interrupt_write_plain hh off bytes sync hb hr), hlog, List.nil_append,
    crashContents_unsynced_write]

/--
A crash while a resize is in flight, for any target, also one past the file limit. The blob
stops at a length between the old one and the target. A length other than the old one is
within the file limit when the blob grows. When the blob shrinks the target is.
-/
theorem inflight_resize_any_target {d : Disk} {id : Nat} {f : File} {n : BlobName}
    (hh : d.handle? id = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (hlog : f.log = []) (len m : Nat) (c : Bytes) :
    (∃ d2, d.crashStates [(.resize id len, m)] d2 ∧
      d2.files[id]? = some
        { name := some n, version := f.version, durable := c, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent }) ↔
      ∃ r, min f.durable.size len ≤ r ∧ r ≤ max f.durable.size len ∧
        (r = f.durable.size ∨ min r len + dataOffset ≤ fileMax) ∧
        c = applyResize f.durable r := by
  have hvis : f.visible = f.durable := by simp [File.visible, hlog, applyLog]
  have hlow : min f.visible.size len = min f.durable.size len := by rw [hvis]
  have hfile := Disk.handle_file hh
  constructor
  · rintro ⟨d2, h, h2⟩
    obtain ⟨choice, hc⟩ := (Disk.crashStates_singleton _ m d d2).mp h
    rcases Disk.interrupt_resize_between hh len choice with h0 | ⟨r, h0, hne, hfit, hlo, hhi⟩
    · rw [h0] at hc
      obtain ⟨c', hcc, h3⟩ := Disk.crashed_settled_file hc hfile hn hl ht
      rw [hlog, crashContents_nil] at hcc
      have hc' : c = c' := by simpa [h2] using h3
      exact ⟨f.durable.size, by omega, by omega, .inl rfl, by rw [hc', hcc, applyResize_self]⟩
    · rw [h0] at hc
      obtain ⟨c', hcc, h3⟩ := Disk.crashed_settled_file hc (Disk.logMuts_file hfile _) hn hl ht
      simp only [hlog, List.nil_append, crashContents_resize] at hcc
      obtain ⟨q, hq1, hq2, rfl⟩ := hcc
      have hc' : c = applyResize f.durable q := by simpa [h2] using h3
      rw [hlow] at hlo
      rw [hvis] at hne hhi
      exact ⟨q, by omega, by omega, by omega, hc'⟩
  · rintro ⟨q, hq1, hq2, hq3, rfl⟩
    by_cases hqd : q = f.durable.size
    · have hcut : ∀ ms : List Mutation, (∀ x ∈ ms, x.pinned = false) →
          crashContents f.durable (f.log ++ ms) (applyResize f.durable q) := by
        intro ms hms
        rw [hqd, applyResize_self, hlog, List.nil_append]
        exact durable_mem_crashContents _ _ hms
      rcases Disk.interrupt_resize_between hh len (fun _ => 0) with h0 | ⟨r, h0, -⟩
      · obtain ⟨d2, hc, h2⟩ := (Disk.crashed_settled_file_iff hfile hn hl ht _).mpr
          (by simpa using hcut [] (by simp))
        exact ⟨d2, (Disk.crashStates_singleton _ m d d2).mpr ⟨_, h0 ▸ hc⟩, h2⟩
      · obtain ⟨d2, hc, h2⟩ := (Disk.logged_crash_iff hfile hn hl ht [.resize r] _).mpr
          (hcut _ (by simp [Mutation.pinned]))
        exact ⟨d2, (Disk.crashStates_singleton _ m d d2).mpr ⟨_, h0 ▸ hc⟩, h2⟩
    · have hfit : min q len + dataOffset ≤ fileMax := hq3.resolve_left hqd
      have h0 := Disk.interrupt_resize_reach hh len (min q len) (by rw [hlow]; omega)
        (by rw [hvis]; omega) (by rw [hvis]; omega) hfit
      obtain ⟨d2, hc, h2⟩ := (Disk.logged_crash_iff hfile hn hl ht [.resize (min q len)] _).mpr (by
        rw [hlog, List.nil_append, crashContents_resize]
        exact ⟨q, by omega, by omega, rfl⟩)
      exact ⟨d2, (Disk.crashStates_singleton _ m d d2).mpr ⟨_, h0 ▸ hc⟩, h2⟩

/-- An in-range resize that completes Ok is logged. -/
theorem Disk.complete_resize_plain {d : Disk} {id : Nat} {f : File}
    (hh : d.handle? id = some f) (len : Nat) (hr : len + dataOffset ≤ fileMax) (mark : Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    (d.complete (.resize id len) mark none inflight choice).2.1 =
      d.logMuts id [.resize len] := by
  simp [Disk.complete, Disk.completeResize, hh, Nat.not_lt.mpr hr]

/--
A crash while a resize is in flight leaves the blob at any length between the old length and
the target, with the old bytes and zeros past them. A resize is not atomic across a crash.
-/
theorem inflight_resize_stops_between {d : Disk} {id : Nat} {f : File} {n : BlobName}
    (hh : d.handle? id = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (hlog : f.log = []) (len : Nat)
    (hr : len + dataOffset ≤ fileMax) (m : Nat) (c : Bytes) :
    (∃ d2, d.crashStates [(.resize id len, m)] d2 ∧
      d2.files[id]? = some
        { name := some n, version := f.version, durable := c, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent }) ↔
      ∃ r, min f.durable.size len ≤ r ∧ r ≤ max f.durable.size len ∧
        c = applyResize f.durable r := by
  rw [inflight_resize_any_target hh hn hl ht hlog len m c]
  constructor
  · rintro ⟨r, h1, h2, -, rfl⟩
    exact ⟨r, h1, h2, rfl⟩
  · rintro ⟨r, h1, h2, rfl⟩
    exact ⟨r, h1, h2, .inr (by omega), rfl⟩

/--
A resize in flight whose target is past the file limit can still extend the blob. Every
length from the old one up to the file limit is the length of a crash state.
-/
theorem inflight_resize_past_limit_extends {d : Disk} {id : Nat} {f : File} {n : BlobName}
    (hh : d.handle? id = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (hlog : f.log = []) (len : Nat)
    (hr : fileMax < len + dataOffset) (r : Nat) (h1 : f.durable.size ≤ r)
    (h2 : r + dataOffset ≤ fileMax) (m : Nat) :
    ∃ d2, d.crashStates [(.resize id len, m)] d2 ∧
      d2.files[id]? = some
        { name := some n, version := f.version, durable := applyResize f.durable r, log := [],
          base := 0, link := .settled, tentative := false, lease := .absent } :=
  (inflight_resize_any_target hh hn hl ht hlog len m _).mpr
    ⟨r, by omega, by omega, .inr (by omega), rfl⟩

/--
A resize in flight on a removed blob can leave any length between the old one and the
target, as on a stored blob. When the remove left the directory entry unsettled and no other
blob holds the name, a crash links the blob again at that length. Contract of `Storage::remove`:
"[`Blob::resize`] act[s] on the removed blob as [it does] on a stored one". Pure: no outcomes.
-/
theorem inflight_resize_of_removed_reaches {d : Disk} {id : Nat} {f : File} {n : BlobName}
    (hh : d.handle? id = some f) (hl : f.link = .unsettled n)
    (hc : d.claimed n = false) (ht : f.tentative = false) (hlog : f.log = []) (len r : Nat)
    (h0 : min f.durable.size len ≤ r) (h1 : r ≤ max f.durable.size len)
    (h2 : r + dataOffset ≤ fileMax) (m : Nat) :
    ∃ d2, d.crashStates [(.resize id len, m)] d2 ∧
      d2.files[id]? = some
        { name := some n, version := f.version, durable := applyResize f.durable r, log := [],
          base := 0, link := .settled, tentative := false, lease := .absent } := by
  have hvis : f.visible = f.durable := by simp [File.visible, hlog, applyLog]
  have hfile := Disk.handle_file hh
  have hback : ∀ (ms : List Mutation) (choice : Nat → Nat),
      d.interrupt (.resize id len) choice = d.logMuts id ms →
      crashContents f.durable ms (applyResize f.durable r) →
      ∃ d2, d.crashStates [(.resize id len, m)] d2 ∧
        d2.files[id]? = some
          { name := some n, version := f.version, durable := applyResize f.durable r,
            log := [], base := 0, link := .settled, tentative := false, lease := .absent } := by
    intro ms choice h0 hcc
    obtain ⟨d2, hcr, h3⟩ := Disk.crashed_unsettled_file (Disk.logMuts_file hfile ms) hl
      (by rw [Disk.claimed_logMuts]; exact hc) ht (c := applyResize f.durable r)
      (by rw [hlog, List.nil_append]; exact hcc)
    exact ⟨d2, (Disk.crashStates_singleton _ m d d2).mpr ⟨choice, h0 ▸ hcr⟩, h3⟩
  by_cases hrd : r = f.durable.size
  · have hself : applyResize f.durable r = f.durable := by rw [hrd, applyResize_self]
    rcases Disk.interrupt_resize_between hh len (fun _ => 0) with h0 | ⟨q, h0, -⟩
    · exact hback [] _ (h0.trans (Disk.logMuts_nil d id).symm)
        (by rw [hself]; exact (crashContents_nil _ _).mpr rfl)
    · exact hback _ _ h0 (by rw [hself]; exact unsynced_resize_can_vanish _ _)
  · have hr := Disk.interrupt_resize_reach hh len r (by rw [hvis]; exact h0)
      (by rw [hvis]; exact h1) (by rw [hvis]; exact hrd) h2
    exact hback _ _ hr (unsynced_resize_can_land _ _)

/--
A resize that returned Ok is not durable before a sync. A crash leaves the blob at any length
between the old length and the target, exactly as if the resize were still in flight.
-/
theorem completed_resize_stops_between {d : Disk} {id : Nat} {f : File} {n : BlobName}
    (hh : d.handle? id = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (hlog : f.log = []) (len : Nat)
    (hr : len + dataOffset ≤ fileMax) (mark : Nat) (inflight : List Request)
    (choice : Nat → Nat) (c : Bytes) :
    (∃ d2, (d.complete (.resize id len) mark none inflight choice).2.1.crashStates [] d2 ∧
      d2.files[id]? = some
        { name := some n, version := f.version, durable := c, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent }) ↔
      ∃ r, min f.durable.size len ≤ r ∧ r ≤ max f.durable.size len ∧
        c = applyResize f.durable r := by
  rw [Disk.complete_resize_plain hh len hr,
    Disk.logged_crashStates_iff (Disk.handle_file hh) hn hl ht, hlog, List.nil_append,
    crashContents_resize]
/--
An empty write in flight changes nothing at a crash, with or without SYNC and at any offset:
the crash states are those without it. `Blob::write_at`: "An empty write changes nothing,
even past the end of the blob." Pure: no outcomes.
-/
theorem inflight_empty_write_nothing (d : Disk) (id off : Nat) (sync : Bool) (m : Nat)
    (d2 : Disk) : d.crashStates [(.write id off #[] sync, m)] d2 ↔ d.crashStates [] d2 := by
  have hreq : ∀ choice, d.interrupt (.write id off #[] sync) choice = d := by
    intro choice
    simp only [Disk.interrupt]
    split <;> simp
  rw [Disk.crashStates_nil]
  constructor
  · rintro ⟨order, choices, cuts, pick, bare, parts, hp, rfl⟩
    have ho : order = [.write id off #[] sync] := by simpa using hp
    subst ho
    exact ⟨cuts, pick, bare, parts, by simp [Disk.interruptAll, hreq]⟩
  · rintro ⟨cuts, pick, bare, parts, rfl⟩
    exact ⟨[.write id off #[] sync], fun _ _ => 0, cuts, pick, bare, parts, by simp,
      by simp [Disk.interruptAll, hreq]⟩

/-- A request on a blob that a crash interrupts changes no other blob. -/
theorem Disk.interrupt_other {req : Request} {id id2 : Nat} (hreq : req.blob? = some id2)
    (hne : id2 ≠ id) (choice : Nat → Nat) (d : Disk) :
    (d.interrupt req choice).files[id]? = d.files[id]? := by
  cases req with
  | write i off bytes sync =>
    have hi : i = id2 := by simpa [Request.blob?] using hreq
    subst hi
    unfold Disk.interrupt
    simp only
    repeat' split
    all_goals first | rfl | exact Disk.logMuts_other d hne _
  | resize i len =>
    have hi : i = id2 := by simpa [Request.blob?] using hreq
    subst hi
    unfold Disk.interrupt
    simp only
    repeat' split
    all_goals first | rfl | exact Disk.logMuts_other d hne _
  | read _ _ _ => rfl
  | sync _ => rfl
  | close _ => rfl
  | «open» _ _ _ _ => simp [Request.blob?] at hreq
  | remove _ _ => simp [Request.blob?] at hreq
  | scan _ => simp [Request.blob?] at hreq

/--
A request in flight on another blob does not touch this one. With nothing pending on this blob
every crash state holds exactly its durable bytes.
-/
theorem inflight_other_blob_untouched {d d2 : Disk} {id id2 : Nat} {f : File} {n : BlobName}
    (hh : d.handle? id = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (hlog : f.log = []) {req : Request}
    (hreq : req.blob? = some id2) (hne : id2 ≠ id) (m : Nat)
    (h : d.crashStates [(req, m)] d2) :
    d2.files[id]? = some
        { name := some n, version := f.version, durable := f.durable, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent } := by
  obtain ⟨choice, hc⟩ := (Disk.crashStates_singleton req m d d2).mp h
  have hf : (d.interrupt req choice).files[id]? = some f := by
    rw [Disk.interrupt_other hreq hne, Disk.handle_file hh]
  obtain ⟨c, hcc, h2⟩ := Disk.crashed_settled_file hc hf hn hl ht
  rw [hlog, crashContents_nil] at hcc
  rw [h2, hcc]

/-- A write in flight on another blob leaves this blob at its durable bytes in every crash. -/
theorem inflight_other_blob_untouched_write {d d2 : Disk} {id id2 : Nat} {f : File}
    {n : BlobName} (hh : d.handle? id = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (hlog : f.log = []) (hne : id2 ≠ id) (off : Nat) (bytes : Bytes)
    (sync : Bool) (m : Nat) (h : d.crashStates [(.write id2 off bytes sync, m)] d2) :
    d2.files[id]? = some
        { name := some n, version := f.version, durable := f.durable, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent } :=
  inflight_other_blob_untouched hh hn hl ht hlog rfl hne m h

/-- A resize in flight on another blob leaves this blob at its durable bytes in every crash. -/
theorem inflight_other_blob_untouched_resize {d d2 : Disk} {id id2 : Nat} {f : File}
    {n : BlobName} (hh : d.handle? id = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (hlog : f.log = []) (hne : id2 ≠ id) (len : Nat) (m : Nat)
    (h : d.crashStates [(.resize id2 len, m)] d2) :
    d2.files[id]? = some
        { name := some n, version := f.version, durable := f.durable, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent } :=
  inflight_other_blob_untouched hh hn hl ht hlog rfl hne m h

end Commonware.Runtime
