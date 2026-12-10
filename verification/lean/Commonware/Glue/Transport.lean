import Commonware.Glue.Model

/-!
# Transport: a trait method of extracted code is a model operation

Each rule turns the await of one future of `Glue/Model.lean` on an idle world into the
completion of its request. It is the rule of `Glue/OpLaws.lean` with the conversions of
arguments and results made explicit.

```text
 wp (readAtFut b off len) Q w              req = read b.id off.toNat len.toNat
   answer 1    Q.crash (w.cutAt req)
   Err e       Q.ok (.Err (ofModel e)) (w.after req)
   Ok bytes    Q.ok (.Ok y) w'    for every new handle y that shows bytes, valid with the
                                  handles hs, in every world w' where after the read only
                                  new cells appeared
```

After such a step the goal talks about `w.completion req`, which is `Disk.complete` with
nothing in flight. The laws of `Runtime/BlobLaws.lean` then say what the reply and the disk
are. The reply of a read is new buffer memory (`Std/BufferLawsIO.lean`), so `wp_readAtFut`
is a rule, not an equation.
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

variable {w : World}

/--
`Blob::read_at` on an idle world: the reply of the read, an Ok reply as a new buffer in
memory. Premises: nothing in flight, the world is fresh, the handle is open, and the handles
`hs` are valid. Outcomes: a crash at the cut of the read (answer 1 of the oracle); an error
of the model as `ofModel e` in the world after the read; for the bytes of an Ok reply, ok with
any new handle `y` valid with `hs` that shows them, in any world `w'` where, after the
read, only new cells appeared, `y` reaches only new cells, and `hs` kept its cells and bytes.
Never a panic or divergence.
-/
theorem wp_readAtFut (hi : w.pending = []) (hf : w.Fresh) {b : Blob}
    (hh : w.disk.handle? b.id ≠ none) (off : U64) (len : Usize) {hs : List Buf.Handle}
    (hb : Buf.Bufs w hs) {Q : Post (RRes commonware_runtime.iobuf.bufs.IoBufsMut)}
    (hcrash : w.tape w.pos = 1 → Q.crash (w.cutAt (.read b.id off.toNat len.val.toNat)))
    (herr : w.tape w.pos ≠ 1 → ∀ e,
      (w.completion (.read b.id off.toNat len.val.toNat)).1 = .bytes (.Err e) →
      Q.ok (.Err (ofModel e)) (w.after (.read b.id off.toNat len.val.toNat)))
    (hok : w.tape w.pos ≠ 1 → ∀ bytes,
      (w.completion (.read b.id off.toNat len.val.toNat)).1 = .bytes (.Ok bytes) →
      ∀ y w', Buf.Bufs w' (.muts y :: hs) → Buf.view w' (.muts y) = some bytes →
        Buf.Stays [] (w.after (.read b.id off.toNat len.val.toNat)) w' →
        Buf.FootFrom [] (w.after (.read b.id off.toNat len.val.toNat)) w' [.muts y] →
        Buf.Keeps (Buf.foot (w.after (.read b.id off.toNat len.val.toNat)) hs)
          (w.after (.read b.id off.toNat len.val.toNat)) w' →
        Buf.Unmoved hs (w.after (.read b.id off.toNat len.val.toNat)) w' →
        Q.ok (.Ok y) w') :
    wp (readAtFut b off len) Q w := by
  unfold readAtFut
  rw [wp_bind, wp_read_at hi hf hh]
  split
  · exact hcrash ‹_›
  · rename_i ht
    intro r hr
    rw [Post.bind_ok]
    cases r with
    | Err e =>
      show wp (pure (.Err (ofModel e))) Q _
      rw [wp_pure]
      exact herr ht e hr
    | Ok bytes =>
      show wp (do let y ← Buf.readOut bytes (readCapacity bytes); pure (.Ok y)) Q _
      rw [wp_bind]
      have hb1 : Buf.Bufs (w.after (.read b.id off.toNat len.val.toNat)) hs :=
        (Buf.frame (w' := w.after (.read b.id off.toNat len.val.toNat)) hb
          (Buf.keeps_of_cells rfl)).1
      refine wp_mono (Buf.wp_and
        (Buf.readOut_spec bytes (readCapacity bytes) hb1 (completion_read_size_lt hr))
        (Buf.readOut_fresh bytes (readCapacity bytes) _)) ?_
        (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
      rintro y w' ⟨⟨h1, h2, h3, h4, h5⟩, hf⟩
      rw [Post.bind_ok, wp_pure]
      have hf' : Buf.FootFrom [] (w.after (.read b.id off.toNat len.val.toNat)) w' [.muts y] := by
        have h := hf
        simp only [Buf.freshPost] at h
        rwa [Buf.foot_nil] at h
      exact hok ht bytes hr y w' h1 h2 h3 hf' h4 h5

theorem wp_writeFut (hi : w.pending = []) (hf : w.Fresh) {b : Blob}
    (hh : w.disk.handle? b.id ≠ none) (off : U64) (bytes : Array U8) (sync : Bool)
    (Q : Post (RRes Unit)) :
    wp (writeFut b off bytes sync) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt (.write b.id off.toNat bytes sync))
      else ∀ r, (w.completion (.write b.id off.toNat bytes sync)).1 = .unit r →
        Q.ok (resOf id r) (w.after (.write b.id off.toNat bytes sync)) := by
  unfold writeFut
  rw [wp_bind, wp_write_at hi hf hh]
  simp only [Post.bind_crash, Post.bind_ok, wp_pure]

theorem wp_resizeFut (hi : w.pending = []) (hf : w.Fresh) {b : Blob}
    (hh : w.disk.handle? b.id ≠ none) (len : U64) (Q : Post (RRes Unit)) :
    wp (resizeFut b len) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt (.resize b.id len.toNat))
      else ∀ r, (w.completion (.resize b.id len.toNat)).1 = .unit r →
        Q.ok (resOf id r) (w.after (.resize b.id len.toNat)) := by
  unfold resizeFut
  rw [wp_bind, wp_resize hi hf hh]
  simp only [Post.bind_crash, Post.bind_ok, wp_pure]

theorem wp_syncFut (hi : w.pending = []) (hf : w.Fresh) {b : Blob}
    (hh : w.disk.handle? b.id ≠ none) (Q : Post (RRes Unit)) :
    wp (syncFut b) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt (.sync b.id))
      else ∀ r, (w.completion (.sync b.id)).1 = .unit r →
        Q.ok (resOf id r) (w.after (.sync b.id)) := by
  unfold syncFut
  rw [wp_bind, wp_sync hi hf hh]
  simp only [Post.bind_crash, Post.bind_ok, wp_pure]

theorem wp_openFut (hi : w.pending = []) (hf : w.Fresh) (s : Storage) (p : String)
    (name : Array U8) (Q : Post (RRes (Blob × U64))) :
    wp (openFut s p name) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt (.open p name 0 0))
      else ∀ r, (w.completion (.open p name 0 0)).1 = .opened r →
        Q.ok (resOf (fun x => (x.1, x.2.toUInt64)) (openResult r))
          (w.after (.open p name 0 0)) := by
  unfold openFut
  rw [wp_bind, wp_open hi hf]
  simp only [Post.bind_crash, Post.bind_ok, wp_pure]

theorem wp_openVersionedFut (hi : w.pending = []) (hf : w.Fresh) (s : Storage) (p : String)
    (name : Array U8) (v : core.ops.range.RangeInclusive commonware_runtime.BlobVersion)
    (Q : Post (RRes (Blob × U64 × commonware_runtime.BlobVersion))) :
    wp (openVersionedFut s p name v) Q w =
      if v.exhausted = true ∨ v.end._0.toNat < v.start._0.toNat then Q.panic
      else if w.tape w.pos = 1 then
        Q.crash (w.cutAt (.open p name v.start._0.toNat v.end._0.toNat))
      else ∀ r, (w.completion (.open p name v.start._0.toNat v.end._0.toNat)).1 = .opened r →
        Q.ok (resOf openedOf r) (w.after (.open p name v.start._0.toNat v.end._0.toNat)) := by
  unfold openVersionedFut
  by_cases he : v.exhausted = true
  · simp only [he, ite_true, wp_panic, true_or]
  · simp only [he, Bool.false_eq_true, ite_false, false_or]
    rw [wp_bind, wp_open_versioned hi hf]
    simp only [Post.bind_crash, Post.bind_ok, Post.bind_panic, wp_pure]

theorem wp_removeFut (hi : w.pending = []) (hf : w.Fresh) (s : Storage) (p : String)
    (name : Option (Array U8)) (Q : Post (RRes Unit)) :
    wp (removeFut s p name) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt (.remove p name))
      else ∀ r, (w.completion (.remove p name)).1 = .unit r →
        Q.ok (resOf id r) (w.after (.remove p name)) := by
  unfold removeFut
  rw [wp_bind, wp_remove hi hf]
  simp only [Post.bind_crash, Post.bind_ok, wp_pure]

theorem wp_scanFut (hi : w.pending = []) (hf : w.Fresh) (s : Storage) (p : String)
    (Q : Post (RRes (Array (Array U8)))) :
    wp (scanFut s p) Q w =
      if w.tape w.pos = 1 then Q.crash (w.cutAt (.scan p))
      else ∀ r, (w.completion (.scan p)).1 = .names r →
        Q.ok (resOf List.toArray r) (w.after (.scan p)) := by
  unfold scanFut
  rw [wp_bind, wp_scan hi hf]
  simp only [Post.bind_crash, Post.bind_ok, wp_pure]

end Commonware.Glue
