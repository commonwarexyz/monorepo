import Commonware.Runtime.BlobErrorLaws
import Commonware.Runtime.StorageLaws

/-!
# Typed errors are never spurious

Each theorem takes a completion of any request, with any fate, any requests in flight and any
oracle answers, that replied one typed error. It concludes the condition under which the
backends return that error. Recovery code may therefore treat `partitionMissing` as an empty
partition and `blobInsufficientLength` as the end of the data.

```text
 reply                    only when
 partitionMissing         no failure injected, scan or remove of the whole partition, the
                          partition does not exist
 blobInsufficientLength   no failure injected, read of a nonempty range that ends past what it
                          observes
 offsetOverflow           no failure injected, the physical range is not representable
 partitionNameInvalid     no failure injected, the partition name is invalid
 blobVersionMismatch      no failure injected, open of a blob whose version is out of range
 blobAlreadyOpen          no failure injected, open of a blob whose lease is held
 blobMissing              no failure injected, remove of a name that is not linked, or a
                          sync or SYNC write on a removed blob
 invalidHandle            a blob request on an index without a lease of this run
 injected c               fate = some c, or an open that cannot return yet (c = 0), or no
                          failure injected and names beyond the limits (Rust's Io)
```
-/

namespace Commonware.Runtime

variable {d : Disk} {req : Request} {mark : Nat} {fate : Option Nat} {inflight : List Request}
  {choice : Nat → Nat}

/-- A partition that does not exist has no linked blob. -/
theorem Disk.names_of_not_hasPartition {d : Disk} {p : String} (h : d.hasPartition p = false) :
    d.names p = [] := by
  simp only [Disk.hasPartition, Bool.or_eq_false_iff, Bool.not_eq_false'] at h
  simpa using h.2

/--
`partitionMissing` is never spurious: the request is a scan or a remove of a whole partition,
no failure was injected, and the partition does not exist in this run. In particular it holds
no blob.
-/
theorem complete_partitionMissing
    (h : (d.complete req mark fate inflight choice).1.error? = some .partitionMissing) :
    fate = none ∧ ∃ p, validPartition p = true ∧ d.hasPartition p = false ∧ d.names p = [] ∧
      (req = .scan p ∨ req = .remove p none) := by
  match req, h with
  | .read .., h => have := Disk.completeRead_error h; simp at this
  | .write .., h => have := Disk.completeWrite_error h; simp at this
  | .resize .., h => have := Disk.completeResize_error h; simp at this
  | .sync .., h => have := Disk.completeSync_error h; simp at this
  | .close id, h => simp [Disk.complete, Disk.completeClose_error, Reply.error?] at h
  | .open .., h => have := Disk.completeOpen_error h; simp at this
  | .remove p name, h =>
    rcases Disk.completeRemove_error h with ⟨_, _, he⟩ | ⟨_, _, he⟩ | ⟨_, _, _, he⟩ |
        ⟨_, _, _, _, _, he⟩ | ⟨h1, h2, h3, h4, -⟩
    · cases he
    · cases he
    · cases he
    · cases he
    · subst h3
      exact ⟨h1, p, h2, h4, Disk.names_of_not_hasPartition h4, .inr rfl⟩
  | .scan p, h =>
    have := Disk.completeScan_error h
    simp at this
    exact ⟨this.1, p, this.2.1, this.2.2, Disk.names_of_not_hasPartition this.2.2, .inl rfl⟩

/--
`blobInsufficientLength` is never spurious: the request is a read, no failure was injected,
and the range is nonempty and ends past the bytes the read observes. With no mutation of the
blob in flight those are the visible bytes (`read_error_blobInsufficientLength_no_inflight`).
-/
theorem complete_blobInsufficientLength
    (h : (d.complete req mark fate inflight choice).1.error? = some .blobInsufficientLength) :
    fate = none ∧ ∃ id off len f, req = .read id off len ∧ d.handle? id = some f ∧
      len ≠ 0 ∧ (readView f id inflight choice).1.size < off + len := by
  match req, h with
  | .read id off len, h =>
    rcases Disk.completeRead_error h with
      ⟨_, he⟩ | ⟨f, hf, ⟨_, _, he⟩ | ⟨_, _, he⟩ | ⟨h1, h2, ⟨hz, -⟩ | ⟨he, -⟩⟩⟩
    · cases he
    · cases he
    · cases he
    · exact ⟨h1, id, off, len, f, rfl, hf, hz, h2⟩
    · cases he
  | .write .., h => have := Disk.completeWrite_error h; simp at this
  | .resize .., h => have := Disk.completeResize_error h; simp at this
  | .sync .., h => have := Disk.completeSync_error h; simp at this
  | .close id, h => simp [Disk.complete, Disk.completeClose_error, Reply.error?] at h
  | .open .., h => have := Disk.completeOpen_error h; simp at this
  | .remove .., h => have := Disk.completeRemove_error h; simp at this
  | .scan .., h => have := Disk.completeScan_error h; simp at this

/--
`offsetOverflow` is never spurious: no failure was injected, and the physical range of a read
is not representable, or the start of an empty write, the end of a nonempty one or the length of
a resize passes `fileMax`, the largest offset a blob can have. The physical offset is the offset
plus `dataOffset`. A read also replies it for a range that ends past `fileMax`, empty or not.
-/
theorem complete_offsetOverflow
    (h : (d.complete req mark fate inflight choice).1.error? = some .offsetOverflow) :
    fate = none ∧
      ((∃ id off len, req = .read id off len ∧
          (u64Max < off + dataOffset + len ∨ bufMax < len ∨
            fileMax < off + dataOffset + len)) ∨
        (∃ id off bytes sync, req = .write id off bytes sync ∧
          ((bytes.size = 0 ∧ fileMax < off + dataOffset) ∨
            (bytes.size ≠ 0 ∧ fileMax < off + dataOffset + bytes.size))) ∨
        (∃ id len, req = .resize id len ∧ fileMax < len + dataOffset)) := by
  match req, h with
  | .read id off len, h =>
    rcases Disk.completeRead_error h with
      ⟨_, he⟩ | ⟨_, _, ⟨_, _, he⟩ | ⟨hf, hc, _⟩ | ⟨hf, _, ⟨_, he⟩ | ⟨_, hc⟩⟩⟩
    · cases he
    · cases he
    · exact ⟨hf, .inl ⟨id, off, len, rfl, by omega⟩⟩
    · cases he
    · exact ⟨hf, .inl ⟨id, off, len, rfl, .inr (.inr hc)⟩⟩
  | .write id off bytes sync, h =>
    rcases Disk.completeWrite_error h with
      ⟨_, he⟩ | ⟨_, _, ⟨_, _, he⟩ | ⟨hf, _, hc⟩ | ⟨_, he, _⟩⟩
    · cases he
    · cases he
    · exact ⟨hf, .inr (.inl ⟨id, off, bytes, sync, rfl, hc⟩)⟩
    · cases he
  | .resize id len, h =>
    rcases Disk.completeResize_error h with ⟨_, he⟩ | ⟨_, _, ⟨_, _, he⟩ | ⟨hf, hc, _⟩⟩
    · cases he
    · cases he
    · exact ⟨hf, .inr (.inr ⟨id, len, rfl, hc⟩)⟩
  | .sync .., h => have := Disk.completeSync_error h; simp at this
  | .close id, h => simp [Disk.complete, Disk.completeClose_error, Reply.error?] at h
  | .open .., h => have := Disk.completeOpen_error h; simp at this
  | .remove .., h => have := Disk.completeRemove_error h; simp at this
  | .scan .., h => have := Disk.completeScan_error h; simp at this

/-- `partitionNameInvalid` is never spurious: no failure was injected and the name is invalid. -/
theorem complete_partitionNameInvalid
    (h : (d.complete req mark fate inflight choice).1.error? = some .partitionNameInvalid) :
    fate = none ∧ ∃ p, validPartition p = false ∧
      ((∃ n vlo vhi, req = .open p n vlo vhi) ∨ (∃ name, req = .remove p name) ∨
        req = .scan p) := by
  match req, h with
  | .read .., h => have := Disk.completeRead_error h; simp at this
  | .write .., h => have := Disk.completeWrite_error h; simp at this
  | .resize .., h => have := Disk.completeResize_error h; simp at this
  | .sync .., h => have := Disk.completeSync_error h; simp at this
  | .close id, h => simp [Disk.complete, Disk.completeClose_error, Reply.error?] at h
  | .open p n vlo vhi, h =>
    have := Disk.completeOpen_error h
    simp at this
    exact ⟨this.1, p, this.2, .inl ⟨n, vlo, vhi, rfl⟩⟩
  | .remove p name, h =>
    have := Disk.completeRemove_error h
    simp at this
    exact ⟨this.1, p, this.2, .inr (.inl ⟨name, rfl⟩)⟩
  | .scan p, h =>
    have := Disk.completeScan_error h
    simp at this
    exact ⟨this.1, p, this.2, .inr (.inr rfl)⟩

/--
`blobVersionMismatch` is never spurious: no failure was injected and the open names a blob
whose committed version is outside the requested range.
-/
theorem complete_blobVersionMismatch
    (h : (d.complete req mark fate inflight choice).1.error? = some .blobVersionMismatch) :
    fate = none ∧ ∃ p n vlo vhi id f v, req = .open p n vlo vhi ∧
      d.find ⟨p, n⟩ = some (id, f) ∧ f.version = some v ∧ (v < vlo ∨ vhi < v) := by
  match req, h with
  | .read .., h => have := Disk.completeRead_error h; simp at this
  | .write .., h => have := Disk.completeWrite_error h; simp at this
  | .resize .., h => have := Disk.completeResize_error h; simp at this
  | .sync .., h => have := Disk.completeSync_error h; simp at this
  | .close id, h => simp [Disk.complete, Disk.completeClose_error, Reply.error?] at h
  | .open p n vlo vhi, h =>
    have := Disk.completeOpen_error h
    simp at this
    obtain ⟨h1, id, f, hf, v, hv, hr⟩ := this
    exact ⟨h1, p, n, vlo, vhi, id, f, v, rfl, hf, hv, hr⟩
  | .remove .., h => have := Disk.completeRemove_error h; simp at this
  | .scan .., h => have := Disk.completeScan_error h; simp at this

/--
`blobAlreadyOpen` is never spurious: no failure was injected, the open names a blob whose
version is in range, and a handle of an earlier open of that blob is alive.
-/
theorem complete_blobAlreadyOpen
    (h : (d.complete req mark fate inflight choice).1.error? = some .blobAlreadyOpen) :
    fate = none ∧ ∃ p n vlo vhi id f v, req = .open p n vlo vhi ∧
      d.find ⟨p, n⟩ = some (id, f) ∧ f.version = some v ∧ vlo ≤ v ∧ v ≤ vhi ∧
      f.lease = .held := by
  match req, h with
  | .read .., h => have := Disk.completeRead_error h; simp at this
  | .write .., h => have := Disk.completeWrite_error h; simp at this
  | .resize .., h => have := Disk.completeResize_error h; simp at this
  | .sync .., h => have := Disk.completeSync_error h; simp at this
  | .close id, h => simp [Disk.complete, Disk.completeClose_error, Reply.error?] at h
  | .open p n vlo vhi, h =>
    have := Disk.completeOpen_error h
    simp at this
    obtain ⟨h1, id, f, hf, v, hv, h2, h3, h4⟩ := this
    exact ⟨h1, p, n, vlo, vhi, id, f, v, rfl, hf, hv, h2, h3, h4⟩
  | .remove .., h => have := Disk.completeRemove_error h; simp at this
  | .scan .., h => have := Disk.completeScan_error h; simp at this

/--
`blobMissing` comes from a remove of one blob or from a removed blob. For a remove, no
failure was injected and the name is not linked. For a sync or a SYNC write, no failure was
injected and the blob behind the handle is unlinked. Pure: no outcomes.
-/
theorem complete_blobMissing
    (h : (d.complete req mark fate inflight choice).1.error? = some .blobMissing) :
    (∃ p nm, req = .remove p (some nm) ∧ fate = none ∧ d.lookup ⟨p, nm⟩ = none) ∨
      (∃ id f, d.handle? id = some f ∧ f.name = none ∧ fate = none ∧
        (req = .sync id ∨ ∃ off bytes, req = .write id off bytes true)) := by
  match req, h with
  | .read .., h => have := Disk.completeRead_error h; simp at this
  | .write id off bytes sync, h =>
    rcases Disk.completeWrite_error h with
      ⟨_, he⟩ | ⟨f, hf, ⟨c, hc, he⟩ | ⟨_, he, _⟩ | ⟨h0, _, hs, hn⟩⟩
    · cases he
    · cases he
    · cases he
    · subst hs
      exact .inr ⟨id, f, hf, hn, h0, .inr ⟨off, bytes, rfl⟩⟩
  | .resize .., h => have := Disk.completeResize_error h; simp at this
  | .sync id, h =>
    rcases Disk.completeSync_error h with ⟨_, he⟩ | ⟨f, hf, ⟨_, _, he⟩ | ⟨h1, hn, _⟩⟩
    · cases he
    · cases he
    · exact .inr ⟨id, f, hf, hn, h1, .inl rfl⟩
  | .close id, h => simp [Disk.complete, Disk.completeClose_error, Reply.error?] at h
  | .open .., h => have := Disk.completeOpen_error h; simp at this
  | .remove p name, h =>
    rcases Disk.completeRemove_error h with
      ⟨_, _, he⟩ | ⟨_, _, he⟩ | ⟨_, _, _, he⟩ | ⟨hf, _, nm, hn, hl, _⟩ | ⟨_, _, _, _, he⟩
    · cases he
    · cases he
    · cases he
    · subst hn
      exact .inl ⟨p, nm, rfl, hf, hl⟩
    · cases he
  | .scan .., h => have := Disk.completeScan_error h; simp at this

/--
`invalidHandle` only answers a blob request on an index that no open of this run returned.
Code that uses only handles of its own run never sees it.
-/
theorem complete_invalidHandle
    (h : (d.complete req mark fate inflight choice).1.error? = some .invalidHandle) :
    ∃ id, req.blob? = some id ∧ d.handle? id = none := by
  match req, h with
  | .read id _ _, h =>
    rcases Disk.completeRead_error h with
      ⟨hn, _⟩ | ⟨_, _, ⟨_, _, he⟩ | ⟨_, _, he⟩ | ⟨_, _, ⟨_, he⟩ | ⟨he, _⟩⟩⟩
    · exact ⟨id, rfl, hn⟩
    all_goals cases he
  | .write id _ _ _, h =>
    rcases Disk.completeWrite_error h with
      ⟨hn, _⟩ | ⟨_, _, ⟨_, _, he⟩ | ⟨_, he, _⟩ | ⟨_, he, _⟩⟩
    · exact ⟨id, rfl, hn⟩
    all_goals cases he
  | .resize id _, h =>
    rcases Disk.completeResize_error h with ⟨hn, _⟩ | ⟨_, _, ⟨_, _, he⟩ | ⟨_, _, he⟩⟩
    · exact ⟨id, rfl, hn⟩
    all_goals cases he
  | .sync id, h =>
    rcases Disk.completeSync_error h with ⟨hn, _⟩ | ⟨_, _, ⟨_, _, he⟩ | ⟨_, _, he⟩⟩
    · exact ⟨id, rfl, hn⟩
    all_goals cases he
  | .close id, h => simp [Disk.complete, Disk.completeClose_error, Reply.error?] at h
  | .open .., h => have := Disk.completeOpen_error h; simp at this
  | .remove .., h => have := Disk.completeRemove_error h; simp at this
  | .scan .., h => have := Disk.completeScan_error h; simp at this

/--
An injected error is the fate the runtime chose. There are two exceptions. An open that cannot
return Ok yet: an empty version range, or a request of the previous open still in flight. The
interpreter rules out both (`Disk.drains`). And Rust's `Error::Io` for an open, a remove or a
scan of names beyond the limits (`namesFit`), with a valid partition name.
-/
theorem complete_injected {c : Nat}
    (h : (d.complete req mark fate inflight choice).1.error? = some (.injected c)) :
    fate = some c ∨
      (fate = none ∧ c = 0 ∧ ∃ p n vlo vhi, req = .open p n vlo vhi ∧
        (vhi < vlo ∨ ∃ id f, d.find ⟨p, n⟩ = some (id, f) ∧
          inflight.any (fun r => r.blob? == some id) = true)) ∨
      (fate = none ∧ c = RustError.io.code ∧ ∃ p, validPartition p = true ∧
        ((∃ n vlo vhi, req = .open p n vlo vhi ∧ namesFit p (some n) = false) ∨
          (∃ name, req = .remove p name ∧ namesFit p name = false) ∨
          (req = .scan p ∧ namesFit p none = false))) := by
  match req, h with
  | .read .., h =>
    rcases Disk.completeRead_error h with
      ⟨_, he⟩ | ⟨_, _, ⟨_, hc, he⟩ | ⟨_, _, he⟩ | ⟨_, _, ⟨_, he⟩ | ⟨he, _⟩⟩⟩
    · cases he
    · cases he; exact .inl hc
    all_goals cases he
  | .write .., h =>
    rcases Disk.completeWrite_error h with
      ⟨_, he⟩ | ⟨_, _, ⟨_, hc, he⟩ | ⟨_, he, _⟩ | ⟨_, he, _⟩⟩
    · cases he
    · cases he; exact .inl hc
    all_goals cases he
  | .resize .., h =>
    rcases Disk.completeResize_error h with ⟨_, he⟩ | ⟨_, _, ⟨_, hc, he⟩ | ⟨_, _, he⟩⟩
    · cases he
    · cases he; exact .inl hc
    · cases he
  | .sync .., h =>
    rcases Disk.completeSync_error h with ⟨_, he⟩ | ⟨_, _, ⟨_, hc, he⟩ | ⟨_, _, he⟩⟩
    · cases he
    · cases he; exact .inl hc
    · cases he
  | .close id, h => simp [Disk.complete, Disk.completeClose_error, Reply.error?] at h
  | .open p n vlo vhi, h =>
    rcases Disk.completeOpen_error h with
      ⟨_, hc, he⟩ | ⟨_, _, he⟩ | ⟨h1, h2, h3, he⟩ | ⟨_, _, _, _, _, _, _, he⟩ |
        ⟨_, _, _, _, _, _, _, _, _, he⟩ | ⟨h1, he, hr⟩
    · cases he; exact .inl hc
    · cases he
    · cases he; exact .inr (.inr ⟨h1, rfl, p, h2, .inl ⟨n, vlo, vhi, rfl, h3⟩⟩)
    · cases he
    · cases he
    · cases he; exact .inr (.inl ⟨h1, rfl, p, n, vlo, vhi, rfl, hr⟩)
  | .remove p name, h =>
    rcases Disk.completeRemove_error h with
      ⟨_, hc, he⟩ | ⟨_, _, he⟩ | ⟨h1, h2, h3, he⟩ | ⟨_, _, _, _, _, he⟩ | ⟨_, _, _, _, he⟩
    · cases he; exact .inl hc
    · cases he
    · cases he; exact .inr (.inr ⟨h1, rfl, p, h2, .inr (.inl ⟨name, rfl, h3⟩)⟩)
    all_goals cases he
  | .scan p, h =>
    rcases Disk.completeScan_error h with
      ⟨_, hc, he⟩ | ⟨_, _, he⟩ | ⟨h1, h2, h3, he⟩ | ⟨_, _, _, he⟩
    · cases he; exact .inl hc
    · cases he
    · cases he; exact .inr (.inr ⟨h1, rfl, p, h2, .inr (.inr ⟨rfl, h3⟩)⟩)
    · cases he

end Commonware.Runtime
