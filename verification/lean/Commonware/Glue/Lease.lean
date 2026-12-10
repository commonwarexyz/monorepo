import Commonware.Glue.Drop

/-!
# Why the drop of a blob handle must be a close

```text
 open p/n  -> handle b, lease held
     open p/n again, no failure injected      Err blobAlreadyOpen     open_held_already_open
 drop b = Blob.close b                        lease released at once
     open p/n again, any oracle               never blobAlreadyOpen   open_after_close
```

Contract of `Storage::open_versioned`: "An otherwise valid open returns
`Error::BlobAlreadyOpen` if a handle from an earlier open of the blob is still alive". A
translation that dropped a handle without the close would leave every later open of the
blob failing in the model.
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

/-- Replacing an element by one the predicate cannot tell apart keeps the first match. -/
theorem findIdx?_set_of_eq {α : Type} (p : α → Bool) (a : α) :
    ∀ (l : List α) (i : Nat), (∀ b, l[i]? = some b → p a = p b) →
      (l.set i a).findIdx? p = l.findIdx? p
  | [], _, _ => rfl
  | x :: xs, 0, h => by
    simp only [List.set_cons_zero, List.findIdx?_cons, h x rfl]
  | x :: xs, i + 1, h => by
    simp only [List.set_cons_succ, List.findIdx?_cons]
    rw [findIdx?_set_of_eq p a xs i (fun b hb => h b (by simpa using hb))]

/-- Replacing a file object by one with the same name keeps every name lookup. -/
theorem lookup_setFile_of_name {d : Disk} {id : Nat} {f g : File} (hf : d.files[id]? = some f)
    (hn : g.name = f.name) (k : BlobName) : (d.setFile id g).lookup k = d.lookup k := by
  unfold Disk.lookup Disk.setFile
  apply findIdx?_set_of_eq
  intro b hb
  rw [hf] at hb
  cases hb
  rw [hn]

variable {w : World}

/--
While the handle of an open is alive, a second open of the blob with its version in range and
no injected failure replies `blobAlreadyOpen`.
-/
theorem open_held_already_open {p : String} {n : Bytes} {vlo vhi id v : Nat} {f : File}
    (hfind : w.disk.find ⟨p, n⟩ = some (id, f)) (hver : f.version = some v) (hlo : vlo ≤ v)
    (hhi : v ≤ vhi) (hheld : f.lease = .held) (hv : validPartition p = true)
    (hn : namesFit p (some n) = true) (hq : w.tape w.pos = 0) :
    (w.completion (.open p n vlo vhi)).1 = .opened (.Err .blobAlreadyOpen) := by
  unfold World.completion World.fateOf
  simp only [hq, ite_true]
  rw [second_open_blobAlreadyOpen w.disk p n vlo vhi _ [] _ id f v hfind hver hlo hhi hheld hv hn]

/--
After the close of the handle that held the blob, no open of the blob replies
`blobAlreadyOpen`, whatever the oracle answers.
-/
theorem open_after_close {p : String} {n : Bytes} {vlo vhi id : Nat} {f : File}
    (hfind : w.disk.find ⟨p, n⟩ = some (id, f)) (hheld : f.lease = .held) :
    ((w.closed id).completion (.open p n vlo vhi)).1.error? ≠
      some .blobAlreadyOpen := by
  intro he
  obtain ⟨hfile, hname, hlook⟩ := Disk.find_some hfind
  have hdisk : (w.closed id).disk = w.disk.setFile id { f with lease := .released } :=
    closed_disk_held (b := ⟨id⟩) hfile hheld
  obtain ⟨-, p', n', vlo', vhi', id', f', v', hreq, hfind', -, -, -, hheld'⟩ :=
    complete_blobAlreadyOpen he
  cases hreq
  rw [hdisk] at hfind'
  obtain ⟨hfile', -, hlook'⟩ := Disk.find_some hfind'
  rw [lookup_setFile_of_name (g := { f with lease := .released }) hfile rfl, hlook] at hlook'
  cases hlook'
  rw [Disk.files_setFile_self hfile] at hfile'
  cases hfile'
  cases hheld'

/--
The drop of the last handle followed by a new open of the blob: wherever the open stops, it
did not fail with `blobAlreadyOpen`. The world is any idle fresh world, so the statement covers
every oracle: a crash at the open and every injected failure. The drop itself cannot fail,
suspend or die.
-/
theorem drop_then_open (hi : w.pending = []) (hf : w.Fresh) (s : Storage) {p : String}
    {n : Bytes} {b : Blob} {f : File} (hfind : w.disk.find ⟨p, n⟩ = some (b.id, f))
    (hheld : f.lease = .held) :
    wp (do Destruct.drop b; s.open p n)
      { ok := fun r _ => ∀ e, r = .Err e → e ≠ .blobAlreadyOpen
        crash := fun _ => True } w := by
  rw [wp_bind, drop_blob, wp_close hi hf, Post.bind_ok]
  have hi₁ : (w.closed b.id).pending = [] := by rw [World.closed_pending, hi]
  rw [wp_open hi₁ (hf.closed _)]
  by_cases hd₁ : (w.closed b.id).tape (w.closed b.id).pos = 1
  · simp only [hd₁, ite_true]
  · simp only [hd₁, ite_false]
    intro r hr e he hbad
    have hne := open_after_close (vlo := 0) (vhi := 0) hfind hheld
    rw [hr] at hne
    cases r with
    | Ok x => simp [openResult] at he
    | Err e' =>
      simp only [openResult, core.result.Result.Err.injEq] at he
      subst he
      subst hbad
      exact hne rfl

end Commonware.Glue
