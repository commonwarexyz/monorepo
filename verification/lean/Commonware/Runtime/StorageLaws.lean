import Commonware.Runtime.Complete
import Commonware.Runtime.PermuteLaws

/-!
# Laws of open, remove and scan

Each law is about one completion, `d.complete req mark fate inflight choice = (reply, d', used)`.

```text
 request              reply                      what the law says about d'
 open, name free      Ok (new handle, 0, v)      linked, settled, held, v in [vlo, vhi]
 open, no version     Ok (same handle, 0, v)     the creation is completed by this call
 open, lease held     Err blobAlreadyOpen        unchanged
 open, known blob     Ok (same handle, size, v)  the log is cut, nothing is pending
 remove name          Ok                         the name is free, objects keep their bytes
 remove partition     Ok                         no name left, the partition is gone
 scan                 Ok l                       l is any permutation of the names, d' = d
```

The last section lists every error each request can reply.
-/

namespace Commonware.Runtime

/-! ## Names and handles -/

/-- No blob is linked under the name exactly when no object has it. -/
theorem Disk.storage_lookup_eq_none_iff (d : Disk) (k : BlobName) :
    d.lookup k = none ↔ ∀ (id : Nat) (f : File), d.files[id]? = some f → f.name ≠ some k := by
  unfold Disk.lookup
  rw [List.findIdx?_eq_none_iff]
  constructor
  · intro h id f hf hn
    have := h f (List.mem_of_getElem? hf)
    simp [hn] at this
  · intro h f hf
    obtain ⟨id, hid⟩ := List.getElem?_of_mem hf
    have := h id f hid
    simpa using this

/-- The handle a name resolves to is the first object with that name. -/
theorem Disk.storage_lookup_eq_some_iff (d : Disk) (k : BlobName) (id : Nat) :
    d.lookup k = some id ↔
      (∃ f, d.files[id]? = some f ∧ f.name = some k) ∧
        ∀ (j : Nat) (g : File), j < id → d.files[j]? = some g → g.name ≠ some k := by
  unfold Disk.lookup
  rw [List.findIdx?_eq_some_iff_getElem]
  constructor
  · rintro ⟨hlt, hp, hmin⟩
    refine ⟨⟨d.files[id], List.getElem?_eq_getElem hlt, by simpa using hp⟩, ?_⟩
    intro j g hj hg hn
    have hjl : j < d.files.length := Nat.lt_trans hj hlt
    have := hmin j hj
    rw [List.getElem?_eq_getElem hjl] at hg
    simp only [Option.some.injEq] at hg
    simp [hg, hn] at this
  · rintro ⟨⟨f, hf, hn⟩, hmin⟩
    obtain ⟨hlt, rfl⟩ := List.getElem?_eq_some_iff.mp hf
    refine ⟨hlt, by simp [hn], ?_⟩
    intro j hj
    have hjl : j < d.files.length := Nat.lt_trans hj hlt
    have := hmin j d.files[j] hj (List.getElem?_eq_getElem hjl)
    simpa using this

/-- A found blob is the object behind its handle, it has the name, and the name resolves. -/
theorem Disk.find_some {d : Disk} {k : BlobName} {id : Nat} {f : File}
    (h : d.find k = some (id, f)) :
    d.files[id]? = some f ∧ f.name = some k ∧ d.lookup k = some id := by
  unfold Disk.find at h
  split at h
  · rename_i id' hl
    cases hf : d.files[id']? with
    | none => simp [hf] at h
    | some f' =>
      simp only [hf, Option.map_some, Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      obtain ⟨⟨g, hg, hn⟩, _⟩ := (d.storage_lookup_eq_some_iff k id').mp hl
      rw [hf] at hg
      simp only [Option.some.injEq] at hg
      subst hg
      exact ⟨hf, hn, hl⟩
  · simp at h

/-- A name that is not found is the name of no object. -/
theorem Disk.find_none {d : Disk} {k : BlobName} (h : d.find k = none) :
    ∀ (id : Nat) (f : File), d.files[id]? = some f → f.name ≠ some k := by
  apply (d.storage_lookup_eq_none_iff k).mp
  unfold Disk.find at h
  split at h
  · rename_i id' hl
    obtain ⟨⟨g, hg, _⟩, _⟩ := (d.storage_lookup_eq_some_iff k id').mp hl
    simp [hg] at h
  · assumption

/-- A name that some object has resolves to a handle. -/
theorem Disk.lookup_ne_none {d : Disk} {k : BlobName} {id : Nat} {f : File}
    (hf : d.files[id]? = some f) (hn : f.name = some k) : d.lookup k ≠ none := by
  intro h
  exact (d.storage_lookup_eq_none_iff k).mp h id f hf hn

/-- A name that resolves is found, with the object behind its handle. -/
theorem Disk.storage_find_of_lookup {d : Disk} {k : BlobName} {id : Nat} {f : File}
    (hl : d.lookup k = some id) (hf : d.files[id]? = some f) : d.find k = some (id, f) := by
  simp [Disk.find, hl, hf]

/-! ## Files and partitions after a disk update -/

/-- Adding a partition changes no object. -/
theorem Disk.storage_addPart_files (d : Disk) (p : String) : (d.addPart p).files = d.files := by
  unfold Disk.addPart; split <;> rfl

/-- Settling the entries of a name keeps every index. -/
theorem Disk.storage_claim_length (d : Disk) (key : BlobName) :
    (d.claim key).files.length = d.files.length := by
  simp [Disk.claim, Disk.mapFiles]

/-- Object `i` after the unlinked objects with an unsettled entry for `key` are gone for good. -/
theorem Disk.storage_claim_getElem? (d : Disk) (key : BlobName) (i : Nat) :
    (d.claim key).files[i]? = d.files[i]?.map fun f =>
      if f.name.isNone && f.link == .unsettled key then { f with link := .settled } else f := by
  simp [Disk.claim, Disk.mapFiles]

/-- A partition that was added exists. -/
theorem Disk.storage_hasPartition_addPart (d : Disk) (p : String) :
    (d.addPart p).hasPartition p = true := by
  unfold Disk.addPart Disk.hasPartition
  split
  · simp_all
  · simp

/-- The partition of a linked blob exists. -/
theorem Disk.storage_hasPartition_of_name {d : Disk} {id : Nat} {f : File} {k : BlobName}
    (hf : d.files[id]? = some f) (hn : f.name = some k) : d.hasPartition k.partition = true := by
  have hmem : k.name ∈ d.names k.partition := by
    unfold Disk.names
    rw [List.mem_filterMap]
    exact ⟨f, List.mem_of_getElem? hf, by simp [hn]⟩
  unfold Disk.hasPartition
  cases hl : d.names k.partition with
  | nil => rw [hl] at hmem; cases hmem
  | cons a rest => simp

/-! ## Open -/

/--
An Ok open returns a blob that is linked under the name, with nothing pending, the reported
length and a version of the requested range. No other open holds it.
-/
theorem complete_open_ok {d d' : Disk} {p : String} {n : Bytes} {vlo vhi mark used : Nat}
    {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat} {b : Blob} {size v : Nat}
    (h : d.complete (.open p n vlo vhi) mark fate inflight choice =
      (.opened (.Ok (b, size, v)), d', used)) :
    fate = none ∧ validPartition p = true ∧ ∃ f, d'.files[b.id]? = some f ∧
      f.name = some ⟨p, n⟩ ∧ f.log = [] ∧ f.durable.size = size ∧ f.version = some v ∧
      vlo ≤ v ∧ v ≤ vhi ∧ f.link = .settled ∧ f.tentative = false ∧ f.lease = .held := by
  simp only [Disk.complete, Disk.completeOpen] at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · rename_i hv
      refine ⟨rfl, by simp at hv; exact hv.1, ?_⟩
      split at h
      · split at h
        · simp at h
        · simp only [Prod.mk.injEq, Reply.opened.injEq, core.result.Result.Ok.injEq] at h
          obtain ⟨⟨rfl, rfl, rfl⟩, rfl, -⟩ := h
          refine ⟨.fresh ⟨p, n⟩ (some (vlo + choice 0 % (vhi - vlo + 1))) .settled false .held,
            ?_, rfl, rfl, rfl, rfl, ?_, ?_, rfl, rfl, rfl⟩
          · simp [Disk.addFile, Disk.storage_addPart_files,
              ← Disk.storage_claim_length d ⟨p, n⟩]
          · omega
          · have := Nat.mod_lt (choice 0) (show 0 < vhi - vlo + 1 by omega)
            omega
      · rename_i id f hfind
        have hlt : id < d.files.length :=
          (List.getElem?_eq_some_iff.mp (Disk.find_some hfind).1).1
        split at h
        · split at h
          · simp at h
          · simp only [Prod.mk.injEq, Reply.opened.injEq, core.result.Result.Ok.injEq] at h
            obtain ⟨⟨rfl, rfl, rfl⟩, rfl, -⟩ := h
            refine ⟨.fresh ⟨p, n⟩ (some (vlo + choice 0 % (vhi - vlo + 1))) .settled false .held,
              ?_, rfl, rfl, rfl, rfl, ?_, ?_, rfl, rfl, rfl⟩
            · simp [Disk.setFile, Disk.storage_addPart_files, Disk.storage_claim_length, hlt]
            · omega
            · have := Nat.mod_lt (choice 0) (show 0 < vhi - vlo + 1 by omega)
              omega
        · rename_i v' hver
          split at h
          · simp at h
          · split at h
            · simp at h
            · split at h
              · simp at h
              · simp only [Prod.mk.injEq, Reply.opened.injEq, core.result.Result.Ok.injEq] at h
                obtain ⟨⟨rfl, rfl, rfl⟩, rfl, -⟩ := h
                refine ⟨f.reopen (choiceCuts choice 0), ?_, (Disk.find_some hfind).2.1, rfl, rfl,
                  hver, ?_, ?_, rfl, rfl, rfl⟩
                · simp [Disk.setFile, Disk.storage_claim_length, hlt]
                · omega
                · omega

/-- Opening a free name creates a blob of length 0 with a version of the requested range. -/
theorem open_new_blob (d : Disk) (p : String) (n : Bytes) (vlo vhi mark : Nat)
    (inflight : List Request) (choice : Nat → Nat) (hfind : d.find ⟨p, n⟩ = none)
    (hv : validPartition p = true) (hn : namesFit p (some n) = true) (hr : vlo ≤ vhi) :
    d.complete (.open p n vlo vhi) mark none inflight choice =
      (.opened (.Ok (⟨d.files.length⟩, 0, vlo + choice 0 % (vhi - vlo + 1))),
        ((d.claim ⟨p, n⟩).addPart p).addFile
          (.fresh ⟨p, n⟩ (some (vlo + choice 0 % (vhi - vlo + 1))) .settled false .held), 1) := by
  simp [Disk.complete, Disk.completeOpen, hfind, hv, hn, Nat.not_lt.mpr hr]

/--
A name left without a committed version is initialized by the next open, with a version of
that call's range. The handle is the object that held the name.
-/
theorem open_unfinished_name (d : Disk) (p : String) (n : Bytes) (vlo vhi mark : Nat)
    (inflight : List Request) (choice : Nat → Nat) (id : Nat) (f : File)
    (hfind : d.find ⟨p, n⟩ = some (id, f)) (hver : f.version = none)
    (hv : validPartition p = true) (hn : namesFit p (some n) = true) (hr : vlo ≤ vhi) :
    d.complete (.open p n vlo vhi) mark none inflight choice =
      (.opened (.Ok (⟨id⟩, 0, vlo + choice 0 % (vhi - vlo + 1))),
        ((d.claim ⟨p, n⟩).addPart p).setFile id
          (.fresh ⟨p, n⟩ (some (vlo + choice 0 % (vhi - vlo + 1))) .settled false .held), 1) := by
  simp [Disk.complete, Disk.completeOpen, hfind, hver, hv, hn, Nat.not_lt.mpr hr]

/-- A second open of a blob whose handle is alive fails and changes nothing. -/
theorem second_open_blobAlreadyOpen (d : Disk) (p : String) (n : Bytes) (vlo vhi mark : Nat)
    (inflight : List Request) (choice : Nat → Nat) (id : Nat) (f : File) (v : Nat)
    (hfind : d.find ⟨p, n⟩ = some (id, f)) (hver : f.version = some v) (hlo : vlo ≤ v)
    (hhi : v ≤ vhi) (hlease : f.lease = .held) (hv : validPartition p = true)
    (hn : namesFit p (some n) = true) :
    d.complete (.open p n vlo vhi) mark none inflight choice =
      (.opened (.Err .blobAlreadyOpen), d, 0) := by
  have hrange : ¬(v < vlo ∨ vhi < v) := by omega
  simp [Disk.complete, Disk.completeOpen, hfind, hver, hv, hn, hrange, hlease]

/--
Opening a known blob that no open holds returns the same handle and the committed version.
Every logged mutation is cut like a crash cuts it and the result is durable.
-/
theorem reopen_ok (d : Disk) (p : String) (n : Bytes) (vlo vhi mark : Nat)
    (inflight : List Request) (choice : Nat → Nat) (id : Nat) (f : File) (v : Nat)
    (hfind : d.find ⟨p, n⟩ = some (id, f)) (hver : f.version = some v) (hlo : vlo ≤ v)
    (hhi : v ≤ vhi) (hlease : f.lease ≠ .held) (hv : validPartition p = true)
    (hn : namesFit p (some n) = true)
    (hidle : inflight.any (fun r => r.blob? == some id) = false) :
    d.complete (.open p n vlo vhi) mark none inflight choice =
      (.opened (.Ok (⟨id⟩, (f.reopen (choiceCuts choice 0)).durable.size, v)),
        (d.claim ⟨p, n⟩).setFile id (f.reopen (choiceCuts choice 0)), 2 * f.log.length) := by
  have hrange : ¬(v < vlo ∨ vhi < v) := by omega
  simp only [Disk.complete, Disk.completeOpen, hfind, hver, hv, hn, hrange, hlease, hidle]
  simp

/--
A reopen within a run can tear a successful unsynced write: any subset of its bytes is what the
blob holds afterwards, and nothing is pending.
-/
theorem reopen_can_tear (d : Disk) (p : String) (n : Bytes) (vlo vhi mark : Nat)
    (inflight : List Request) (choice : Nat → Nat) (id : Nat) (f : File) (v : Nat)
    (hfind : d.find ⟨p, n⟩ = some (id, f)) (hver : f.version = some v) (hlo : vlo ≤ v)
    (hhi : v ≤ vhi) (hlease : f.lease ≠ .held) (hv : validPartition p = true)
    (hn : namesFit p (some n) = true)
    (hidle : inflight.any (fun r => r.blob? == some id) = false) (off : Nat) (bytes : Bytes)
    (hlog : f.log = [.write off bytes false]) :
    ∃ g, (d.complete (.open p n vlo vhi) mark none inflight choice).2.1.files[id]? = some g ∧
      g.log = [] ∧
      g.durable = writeMasked f.durable off bytes (fun i => (choice 0).testBit i) (choice 1) := by
  have hlt : id < d.files.length := (List.getElem?_eq_some_iff.mp (Disk.find_some hfind).1).1
  rw [reopen_ok d p n vlo vhi mark inflight choice id f v hfind hver hlo hhi hlease hv hn hidle]
  refine ⟨f.reopen (choiceCuts choice 0), ?_, rfl, ?_⟩
  · simp [Disk.setFile, Disk.storage_claim_length, hlt]
  · simp [File.reopen, hlog, crashLog_cons, Mutation.crash, choiceCuts, Cut.ofNat]

/-- After an Ok open the partition of the blob exists. -/
theorem open_creates_partition {d d' : Disk} {p : String} {n : Bytes} {vlo vhi mark used : Nat}
    {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat} {b : Blob} {size v : Nat}
    (h : d.complete (.open p n vlo vhi) mark fate inflight choice =
      (.opened (.Ok (b, size, v)), d', used)) : d'.hasPartition p = true := by
  obtain ⟨-, -, f, hf, hn, -⟩ := complete_open_ok h
  exact Disk.storage_hasPartition_of_name hf hn

private theorem claim_name {d : Disk} {key : BlobName} {j : Nat} {g : File}
    (hg : (d.claim key).files[j]? = some g) : ∃ g₀, d.files[j]? = some g₀ ∧ g.name = g₀.name := by
  rw [Disk.storage_claim_getElem?, Option.map_eq_some_iff] at hg
  obtain ⟨g₀, hg₀, rfl⟩ := hg
  exact ⟨g₀, hg₀, by split <;> rfl⟩

/-- After an Ok open the name resolves to the returned handle. -/
theorem complete_open_ok_lookup {d d' : Disk} {p : String} {n : Bytes} {vlo vhi mark used : Nat}
    {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat} {b : Blob} {size v : Nat}
    (h : d.complete (.open p n vlo vhi) mark fate inflight choice =
      (.opened (.Ok (b, size, v)), d', used)) : d'.lookup ⟨p, n⟩ = some b.id := by
  obtain ⟨-, -, f, hf, hn, -⟩ := complete_open_ok h
  rw [Disk.storage_lookup_eq_some_iff]
  refine ⟨⟨f, hf, hn⟩, ?_⟩
  simp only [Disk.complete, Disk.completeOpen] at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · split at h
      · rename_i hfind
        split at h
        · simp at h
        · simp only [Prod.mk.injEq, Reply.opened.injEq, core.result.Result.Ok.injEq] at h
          obtain ⟨⟨rfl, -, -⟩, rfl, -⟩ := h
          intro j g hj hg
          have hj' : j < (d.claim ⟨p, n⟩).files.length := by
            rw [Disk.storage_claim_length]; exact hj
          simp only [Disk.addFile, Disk.storage_addPart_files] at hg
          rw [List.getElem?_append_left hj'] at hg
          obtain ⟨g₀, hg₀, hname⟩ := claim_name hg
          rw [hname]
          exact Disk.find_none hfind j g₀ hg₀
      · rename_i id f₀ hfind
        have hmin := ((d.storage_lookup_eq_some_iff _ id).mp (Disk.find_some hfind).2.2).2
        split at h
        · split at h
          · simp at h
          · simp only [Prod.mk.injEq, Reply.opened.injEq, core.result.Result.Ok.injEq] at h
            obtain ⟨⟨rfl, -, -⟩, rfl, -⟩ := h
            intro j g hj hg
            have hne : id ≠ j := by have : j < id := hj; omega
            simp only [Disk.setFile, Disk.storage_addPart_files] at hg
            rw [List.getElem?_set_ne hne] at hg
            obtain ⟨g₀, hg₀, hname⟩ := claim_name hg
            rw [hname]
            exact hmin j g₀ hj hg₀
        · split at h
          · simp at h
          · split at h
            · simp at h
            · split at h
              · simp at h
              · simp only [Prod.mk.injEq, Reply.opened.injEq, core.result.Result.Ok.injEq] at h
                obtain ⟨⟨rfl, -, -⟩, rfl, -⟩ := h
                intro j g hj hg
                have hne : id ≠ j := by have : j < id := hj; omega
                simp only [Disk.setFile] at hg
                rw [List.getElem?_set_ne hne] at hg
                obtain ⟨g₀, hg₀, hname⟩ := claim_name hg
                rw [hname]
                exact hmin j g₀ hj hg₀

/-! ## Remove -/

/-- A remove keeps the bytes, the log and the lease of every object. -/
theorem File.storage_remove_keeps (target : BlobName → Bool) (f : File) :
    (f.remove target).visible = f.visible ∧ (f.remove target).durable = f.durable ∧
      (f.remove target).log = f.log ∧ (f.remove target).lease = f.lease := by
  unfold File.remove File.visible
  split
  · split <;> simp
  · split <;> simp
  · simp

/-- A name that is left after a remove was there before and was not selected. -/
theorem File.storage_remove_name {target : BlobName → Bool} {f : File} {k : BlobName}
    (h : (f.remove target).name = some k) : f.name = some k ∧ target k = false := by
  unfold File.remove at h
  split at h
  · rename_i n _ hn
    split at h
    · simp at h
    · rename_i ht
      rw [hn] at h
      simp only [Option.some.injEq] at h
      subst h
      exact ⟨hn, by simpa using ht⟩
  · rename_i hn _
    split at h <;> simp [hn] at h
  · rename_i hn _
    simp [hn] at h

/-- The disk after an Ok remove of one name: the name was linked and is now durably unlinked. -/
theorem complete_remove_ok_eq {d d' : Disk} {p : String} {nm : Bytes} {mark used : Nat}
    {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat}
    (h : d.complete (.remove p (some nm)) mark fate inflight choice = (.unit (.Ok ()), d', used)) :
    fate = none ∧ validPartition p = true ∧ d.lookup ⟨p, nm⟩ ≠ none ∧
      d' = (d.mapFiles (File.remove (removeTarget p (some nm)))).addPart p := by
  simp only [Disk.complete, Disk.completeRemove] at h
  split at h
  · split at h
    · simp at h
    · split at h <;> simp at h
  · split at h
    · simp at h
    · rename_i hv
      split at h
      · rename_i hl
        simp only [Prod.mk.injEq, true_and] at h
        exact ⟨rfl, by simp at hv; exact hv.1, by simp [hl], h.1.symm⟩
      · simp at h

/-- The disk after an Ok remove of a partition: it existed and all of its names are unlinked. -/
theorem complete_remove_partition_ok_eq {d d' : Disk} {p : String} {mark used : Nat}
    {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat}
    (h : d.complete (.remove p none) mark fate inflight choice = (.unit (.Ok ()), d', used)) :
    fate = none ∧ validPartition p = true ∧ d.hasPartition p = true ∧
      d' = (d.mapFiles (File.remove (removeTarget p none))).dropPart p := by
  simp only [Disk.complete, Disk.completeRemove] at h
  split at h
  · split at h <;> simp at h
  · split at h
    · simp at h
    · rename_i hv
      split at h
      · rename_i hp
        simp only [Prod.mk.injEq, true_and] at h
        exact ⟨rfl, by simp at hv; exact hv.1, hp, h.1.symm⟩
      · simp at h

/-- A partition has no names exactly when no object is linked in it. -/
theorem Disk.storage_names_eq_nil_iff (d : Disk) (p : String) :
    d.names p = [] ↔
      ∀ (id : Nat) (f : File) (k : BlobName), d.files[id]? = some f → f.name = some k →
        k.partition ≠ p := by
  unfold Disk.names
  rw [List.filterMap_eq_nil_iff]
  constructor
  · intro h id f k hf hn hp
    have := h f (List.mem_of_getElem? hf)
    simp [hn, hp] at this
  · intro h f hf
    obtain ⟨id, hid⟩ := List.getElem?_of_mem hf
    cases hn : f.name with
    | none => rfl
    | some k => simpa using h id f k hid hn

private theorem remove_keeps_objects (d : Disk) (target : BlobName → Bool) (id : Nat) (f : File)
    (hf : d.files[id]? = some f) :
    ∃ g, (d.mapFiles (File.remove target)).files[id]? = some g ∧ g.visible = f.visible ∧
      g.durable = f.durable ∧ g.log = f.log ∧ g.lease = f.lease :=
  ⟨f.remove target, by simp [Disk.mapFiles, hf], File.storage_remove_keeps target f⟩

/--
After an Ok remove the name is free and its partition still exists. Every object stays behind
its handle with the same bytes, unsynced ones included, so old handles keep reading.
-/
theorem complete_remove_ok {d d' : Disk} {p : String} {nm : Bytes} {mark used : Nat}
    {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat}
    (h : d.complete (.remove p (some nm)) mark fate inflight choice = (.unit (.Ok ()), d', used)) :
    d'.lookup ⟨p, nm⟩ = none ∧ d'.hasPartition p = true ∧
      ∀ (id : Nat) (f : File), d.files[id]? = some f →
        ∃ g, d'.files[id]? = some g ∧ g.visible = f.visible ∧ g.durable = f.durable ∧
          g.log = f.log ∧ g.lease = f.lease := by
  obtain ⟨-, -, -, rfl⟩ := complete_remove_ok_eq h
  refine ⟨?_, Disk.storage_hasPartition_addPart _ p, ?_⟩
  · rw [Disk.storage_lookup_eq_none_iff]
    intro id g hg hn
    rw [Disk.storage_addPart_files] at hg
    simp only [Disk.mapFiles, List.getElem?_map, Option.map_eq_some_iff] at hg
    obtain ⟨f, -, rfl⟩ := hg
    have := (File.storage_remove_name hn).2
    simp [removeTarget] at this
  · intro id f hf
    rw [Disk.storage_addPart_files]
    exact remove_keeps_objects d _ id f hf

/--
After an Ok remove of a partition it has no names and no longer exists. Every object stays
behind its handle with the same bytes.
-/
theorem complete_remove_partition_ok {d d' : Disk} {p : String} {mark used : Nat}
    {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat}
    (h : d.complete (.remove p none) mark fate inflight choice = (.unit (.Ok ()), d', used)) :
    d'.names p = [] ∧ d'.hasPartition p = false ∧
      ∀ (id : Nat) (f : File), d.files[id]? = some f →
        ∃ g, d'.files[id]? = some g ∧ g.visible = f.visible ∧ g.durable = f.durable ∧
          g.log = f.log ∧ g.lease = f.lease := by
  obtain ⟨-, -, -, rfl⟩ := complete_remove_partition_ok_eq h
  have hnames : ((d.mapFiles (File.remove (removeTarget p none))).dropPart p).names p = [] := by
    rw [Disk.storage_names_eq_nil_iff]
    intro id g k hg hn hp
    simp only [Disk.dropPart, Disk.mapFiles, List.getElem?_map, Option.map_eq_some_iff] at hg
    obtain ⟨f, -, rfl⟩ := hg
    have := (File.storage_remove_name hn).2
    simp [removeTarget, hp] at this
  refine ⟨hnames, ?_, fun id f hf => remove_keeps_objects d _ id f hf⟩
  unfold Disk.hasPartition
  rw [hnames]
  simp [Disk.dropPart]

/-! ## Scan -/

/-- An Ok scan returns the names of the partition in some order and changes nothing. -/
theorem complete_scan_ok {d d' : Disk} {p : String} {mark used : Nat} {fate : Option Nat}
    {inflight : List Request} {choice : Nat → Nat} {l : List Bytes}
    (h : d.complete (.scan p) mark fate inflight choice = (.names (.Ok l), d', used)) :
    fate = none ∧ l.Perm (d.names p) ∧ d' = d := by
  simp only [Disk.complete, Disk.completeScan] at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · split at h
      · simp at h
      · simp only [Prod.mk.injEq, Reply.names.injEq, core.result.Result.Ok.injEq] at h
        obtain ⟨rfl, rfl, -⟩ := h
        exact ⟨rfl, permute_perm _ _, rfl⟩

/-- Every order of the names is the reply of a scan for some oracle answer. -/
theorem scan_every_order (d : Disk) (p : String) (mark : Nat) (inflight : List Request)
    (l' : List Bytes) (hv : validPartition p = true) (hn : namesFit p none = true)
    (hp : d.hasPartition p = true) (hl : l'.Perm (d.names p)) :
    ∃ choice, d.complete (.scan p) mark none inflight choice = (.names (.Ok l'), d, 1) := by
  obtain ⟨code, hcode⟩ := permute_complete (d.names p) l' hl
  exact ⟨fun _ => code, by simp [Disk.complete, Disk.completeScan, hv, hn, hp, hcode]⟩

/-- A scan of an existing partition without names returns the empty list. -/
theorem scan_empty_partition (d : Disk) (p : String) (mark : Nat) (inflight : List Request)
    (choice : Nat → Nat) (hv : validPartition p = true) (hf : namesFit p none = true)
    (hp : d.hasPartition p = true) (hn : d.names p = []) :
    d.complete (.scan p) mark none inflight choice = (.names (.Ok []), d, 1) := by
  simp [Disk.complete, Disk.completeScan, hv, hf, hp, hn, permute]

/-- A scan of a partition that does not exist replies partitionMissing and changes nothing. -/
theorem scan_missing_partition (d : Disk) (p : String) (mark : Nat) (inflight : List Request)
    (choice : Nat → Nat) (hv : validPartition p = true) (hn : namesFit p none = true)
    (hp : d.hasPartition p = false) :
    d.complete (.scan p) mark none inflight choice = (.names (.Err .partitionMissing), d, 0) := by
  simp [Disk.complete, Disk.completeScan, hv, hn, hp]

/-! ## Every error a storage request can reply -/

/-- The error of names the storage refuses: an invalid partition name, or names beyond the
limits with Rust's `Error::Io`. -/
theorem nameError_cases {p : String} {nm : Option Bytes} {e : Error}
    (hv : (!validPartition p || !namesFit p nm) = true) (h : nameError p = e) :
    (validPartition p = false ∧ e = .partitionNameInvalid) ∨
      (validPartition p = true ∧ namesFit p nm = false ∧ e = .injected RustError.io.code) := by
  unfold nameError at h
  cases hp : validPartition p
  · simp only [hp, Bool.false_eq_true, ite_false] at h
    exact .inl ⟨rfl, h.symm⟩
  · simp only [hp, ite_true] at h
    simp only [hp, Bool.not_true, Bool.false_or, Bool.not_eq_eq_eq_not, Bool.not_true] at hv
    exact .inr ⟨rfl, hv, h.symm⟩

/-- A scan fails with an injected error, an invalid partition name, a partition name over 255
bytes (Rust's `Error::Io`), or a missing partition. -/
theorem Disk.completeScan_error {d : Disk} {p : String} {fate : Option Nat} {choice : Nat → Nat}
    {e : Error} (h : (d.completeScan p fate choice).1.error? = some e) :
    (∃ c, fate = some c ∧ e = .injected c) ∨
      (fate = none ∧ validPartition p = false ∧ e = .partitionNameInvalid) ∨
      (fate = none ∧ validPartition p = true ∧ namesFit p none = false ∧
        e = .injected RustError.io.code) ∨
      (fate = none ∧ validPartition p = true ∧ d.hasPartition p = false ∧
        e = .partitionMissing) := by
  unfold Disk.completeScan at h
  split at h
  · rename_i c
    simp only [Reply.error?, Option.some.injEq] at h
    exact .inl ⟨c, rfl, h.symm⟩
  · split at h
    · rename_i hv
      simp only [Reply.error?, Option.some.injEq] at h
      rcases nameError_cases hv h with ⟨h1, h2⟩ | ⟨h1, h2, h3⟩
      · exact .inr (.inl ⟨rfl, h1, h2⟩)
      · exact .inr (.inr (.inl ⟨rfl, h1, h2, h3⟩))
    · rename_i hv
      have hv' : validPartition p = true := by simp at hv; exact hv.1
      split at h
      · rename_i hp
        simp only [Reply.error?, Option.some.injEq] at h
        exact .inr (.inr (.inr ⟨rfl, hv', by simpa using hp, h.symm⟩))
      · simp [Reply.error?] at h

/--
A remove fails with an injected error, with an invalid partition name, with Rust's `Error::Io`
for names beyond the limits, with blobMissing for a name that is not linked, or with
partitionMissing for a whole partition that does not exist.
-/
theorem Disk.completeRemove_error {d : Disk} {p : String} {name : Option Bytes}
    {fate : Option Nat} {choice : Nat → Nat} {e : Error}
    (h : (d.completeRemove p name fate choice).1.error? = some e) :
    (∃ c, fate = some c ∧ e = .injected c) ∨
      (fate = none ∧ validPartition p = false ∧ e = .partitionNameInvalid) ∨
      (fate = none ∧ validPartition p = true ∧ namesFit p name = false ∧
        e = .injected RustError.io.code) ∨
      (fate = none ∧ validPartition p = true ∧
        ∃ nm, name = some nm ∧ d.lookup ⟨p, nm⟩ = none ∧ e = .blobMissing) ∨
      (fate = none ∧ validPartition p = true ∧ name = none ∧ d.hasPartition p = false ∧
        e = .partitionMissing) := by
  unfold Disk.completeRemove at h
  split at h
  · rename_i c
    split at h
    · simp only [Reply.error?, Option.some.injEq] at h
      exact .inl ⟨c, rfl, h.symm⟩
    · split at h
      · split at h <;>
        · simp only [Reply.error?, Option.some.injEq] at h
          exact .inl ⟨c, rfl, h.symm⟩
      · simp only [Reply.error?, Option.some.injEq] at h
        exact .inl ⟨c, rfl, h.symm⟩
  · split at h
    · rename_i hv
      simp only [Reply.error?, Option.some.injEq] at h
      rcases nameError_cases hv h with ⟨h1, h2⟩ | ⟨h1, h2, h3⟩
      · exact .inr (.inl ⟨rfl, h1, h2⟩)
      · exact .inr (.inr (.inl ⟨rfl, h1, h2, h3⟩))
    · rename_i hv
      have hv' : validPartition p = true := by simp at hv; exact hv.1
      split at h
      · rename_i nm
        split at h
        · simp [Reply.error?] at h
        · rename_i hl
          simp only [Reply.error?, Option.some.injEq] at h
          exact .inr (.inr (.inr (.inl ⟨rfl, hv', nm, rfl, hl, h.symm⟩)))
      · split at h
        · simp [Reply.error?] at h
        · rename_i hp
          simp only [Reply.error?, Option.some.injEq] at h
          exact .inr (.inr (.inr (.inr ⟨rfl, hv', rfl, by simpa using hp, h.symm⟩)))

/--
An open fails with an injected error, an invalid partition name, Rust's `Error::Io` for names
beyond the limits, a version outside the requested range, a handle that is still alive, or with
injected 0 for an empty range or a request on the blob that is still in flight.
-/
theorem Disk.completeOpen_error {d : Disk} {p : String} {n : Bytes} {vlo vhi : Nat}
    {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat} {e : Error}
    (h : (d.completeOpen p n vlo vhi fate inflight choice).1.error? = some e) :
    (∃ c, fate = some c ∧ e = .injected c) ∨
      (fate = none ∧ validPartition p = false ∧ e = .partitionNameInvalid) ∨
      (fate = none ∧ validPartition p = true ∧ namesFit p (some n) = false ∧
        e = .injected RustError.io.code) ∨
      (fate = none ∧ ∃ id f v, d.find ⟨p, n⟩ = some (id, f) ∧ f.version = some v ∧
        (v < vlo ∨ vhi < v) ∧ e = .blobVersionMismatch) ∨
      (fate = none ∧ ∃ id f v, d.find ⟨p, n⟩ = some (id, f) ∧ f.version = some v ∧
        vlo ≤ v ∧ v ≤ vhi ∧ f.lease = .held ∧ e = .blobAlreadyOpen) ∨
      (fate = none ∧ e = .injected 0 ∧
        (vhi < vlo ∨ ∃ id f, d.find ⟨p, n⟩ = some (id, f) ∧
          inflight.any (fun r => r.blob? == some id) = true)) := by
  simp only [Disk.completeOpen] at h
  split at h
  · rename_i c
    simp only [Reply.error?, Option.some.injEq] at h
    exact .inl ⟨c, rfl, h.symm⟩
  · split at h
    · rename_i hv
      simp only [Reply.error?, Option.some.injEq] at h
      rcases nameError_cases hv h with ⟨h1, h2⟩ | ⟨h1, h2, h3⟩
      · exact .inr (.inl ⟨rfl, h1, h2⟩)
      · exact .inr (.inr (.inl ⟨rfl, h1, h2, h3⟩))
    · split at h
      · split at h
        · rename_i hr
          simp only [Reply.error?, Option.some.injEq] at h
          exact .inr (.inr (.inr (.inr (.inr ⟨rfl, h.symm, .inl hr⟩))))
        · simp [Reply.error?] at h
      · rename_i id f hfind
        split at h
        · split at h
          · rename_i hr
            simp only [Reply.error?, Option.some.injEq] at h
            exact .inr (.inr (.inr (.inr (.inr ⟨rfl, h.symm, .inl hr⟩))))
          · simp [Reply.error?] at h
        · rename_i v hver
          split at h
          · rename_i hr
            simp only [Reply.error?, Option.some.injEq] at h
            exact .inr (.inr (.inr (.inl ⟨rfl, id, f, v, hfind, hver, hr, h.symm⟩)))
          · rename_i hr
            split at h
            · rename_i hlease
              simp only [Reply.error?, Option.some.injEq] at h
              exact .inr (.inr (.inr (.inr (.inl
                ⟨rfl, id, f, v, hfind, hver, by omega, by omega, hlease, h.symm⟩))))
            · split at h
              · rename_i hbusy
                simp only [Reply.error?, Option.some.injEq] at h
                exact .inr (.inr (.inr (.inr (.inr ⟨rfl, h.symm, .inr ⟨id, f, hfind, hbusy⟩⟩))))
              · simp [Reply.error?] at h

end Commonware.Runtime
