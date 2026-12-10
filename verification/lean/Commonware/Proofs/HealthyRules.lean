import Commonware.Runtime.HealthyOracle
import Commonware.Runtime.BlobLaws
import Commonware.Glue.Transport
import Commonware.Core.WpLoop
import Commonware.Std.BufferLawsAlways
import Commonware.LawProof.CloneLawDesc

/-!
# Rules for healthy runs of generated code

`wph m Q w` (`Runtime/Healthy.lean`): `Q` holds on every healthy run of `m` from `w`. A
healthy walk of generated code crosses each call as a `wp` walk does, but it follows one run:
health constrains only the oracle answers that run reads, so each rule hands the rest of the
code the world the run returns with, never every world a law allows.

```text
 rule            crosses                          from
 wph_seq         any first step                   its wp fact
 wph_buf         a buffer call                    its wp law and its Stays companion
 wph_rustLoop    a loop that may run forever      an invariant that every body run keeps
 wph_exit        a loop exit                      a wph fact of the code that exits
 wph_writeFut    Blob::write_at, awaited          nothing in flight, a named handle, a write
 wph_resizeFut   Blob::resize, awaited              that fits the file
 wph_syncFut     Blob::sync, awaited
```

On a healthy run a request issued in an idle world is awaited with the oracle answer 0
(`tape_zero_req`): it completes without injected failure, and a valid request replies Ok.

`Clone for IoBuf` aborts the process when the share count of the record it takes a reference of
is above `MAX_REFCOUNT` (`isize::MAX`) before the increment (owner.rs, `Owner::clone_shared`).
A buffer that is the only handle of its allocation (`Lone`: an empty word, a descriptor, or a
record of count 1, as `IoBufMut::freeze` returns) is far from that bound (`clone_lone`):

```text
 owner word of b    the generated clone                          abort
 empty              a new cell with the empty word               never
 descriptor         promote: a record of count 2 takes the block never (count 1 -> 2)
 record, count 1    fetch_add(1): 1 -> 2                         never (1 <= MAX_REFCOUNT)
```
-/

namespace Commonware.Proofs.Healthy

open Commonware Commonware.Runtime Commonware.Glue

variable {α β : Type}

/-! ## Sequence, buffer calls, loops -/

/-- A `wp` fact of a first step, then a healthy run of the rest from where the step returned. -/
theorem wph_seq {m : M α} {f : α → M β} {P : Post α} {Q : Post β} {w : World}
    (h : wp m P w) (hk : ∀ a w', P.ok a w' → wph (f a) Q w')
    (hp : P.panic → Q.panic) (hc : ∀ w', P.crash w' → Q.crash w') (hd : P.div → Q.div) :
    wph (m >>= f) Q w :=
  wph_bind (wph_of_wp (wp_mono h (fun a w' ha => hk a w' ha) hp hc hd))

/-- A buffer call crossed by its `wp` law and its companion that every world of its run is
`Stays fp` of the start: the rest runs from the world the call returns with. -/
theorem wph_buf {m : M α} {f : α → M β} {fp : List Nat} {w : World} {P : Post α} {Q : Post β}
    (h : wp m P w) (ha : m.Always (Buf.Stays fp w) w)
    (hk : ∀ a w', P.ok a w' → Buf.Stays fp w w' → wph (f a) Q w')
    (hp : P.panic → Q.panic) (hc : ∀ w', P.crash w' → Q.crash w') (hd : P.div → Q.div) :
    wph (m >>= f) Q w :=
  wph_seq (wp_result h) (fun a w' h' => hk a w' h'.1 (ha.result_ok h'.2)) hp hc hd

/-- Every unfolding of `p` lies below some unfolding of `q`: a healthy run of `q` is a healthy
run of `p`. -/
theorem healthy_of_le {p q : M α} {w : World} (hle : ∀ n, ∃ k, (p.tree n).le (q.tree k))
    (h : q.Healthy w) : p.Healthy w := by
  obtain ⟨hs, B, hb⟩ := h
  refine ⟨fun n => ?_, B, fun n => ?_⟩
  · obtain ⟨k, hk⟩ := hle n
    exact Prog.StepsOk.of_le hk (hs k)
  · obtain ⟨k, hk⟩ := hle n
    exact Nat.le_trans (Prog.misses_le_of_le hk w) (hb k)

/-- One iteration of a loop: a healthy run of the loop is a healthy run of its body followed by
the rest of the loop. -/
theorem healthy_unfold {S R : Type} {body : S → M (S ⊕ R)} {init : S} {w : World}
    (h : (rustLoop body init).Healthy w) :
    (do
      match ← body init with
      | .inl s => rustLoop body s
      | .inr r => pure r : M R).Healthy w :=
  healthy_of_le (q := rustLoop body init) (fun n => ⟨n + 1, by
    refine Prog.bind_le ((body init).mono n) fun x => ?_
    cases x with
    | inl s' => exact rustLoop.go_le_fuel body n n s'
    | inr r => exact Prog.le_refl _⟩) h

/-- Invariant rule for a loop on healthy runs. The loop may run forever, so `Q` accepts
divergence. -/
theorem wph_rustLoop {S R : Type} {body : S → M (S ⊕ R)} {Q : Post R}
    (Inv : S → World → Prop) (hdiv : Q.div)
    (hstep : ∀ s w, Inv s w → wph (body s) (Q.loop Inv) w)
    {init : S} {w : World} (h0 : Inv init w) : wph (rustLoop body init) Q w := by
  intro hH
  refine wp_rustLoop (fun s w => Inv s w ∧ (rustLoop body s).Healthy w) hdiv ?_ ⟨h0, hH⟩
  rintro s w ⟨hs, hh⟩
  have hu := healthy_unfold hh
  refine wp_mono (wp_result (hstep s w hs hu.left)) ?_ id (fun _ => id) id
  rintro x w' ⟨hx, hr⟩
  cases x with
  | inl s' => exact ⟨hx, hu.right hr⟩
  | inr r => exact hx

/-- A loop exit that runs `m` and returns its result. -/
theorem wph_exit {S R : Type} {m : M R} {Q : Post R} (Inv : S → World → Prop) {w : World}
    (h : wph m Q w) : wph (do let r ← m; pure (Sum.inr r : S ⊕ R)) (Q.loop Inv) w :=
  wph_bind (wph_mono h (fun _ _ hr => wph_pure hr) id (fun _ => id) id)

/-! ## Requests -/

/-- On a healthy run a request issued in an idle world and then awaited is answered 0: no
injected failure, and the process does not die there. -/
theorem tape_zero_req {w : World} (hi : w.pending = []) (req : Request)
    (hr : req.instant = false) (hH : (M.issue req >>= fun t => awaitUnit t).Healthy w) :
    w.tape w.pos = 0 := by
  have h2 := M.Healthy.right hH (M.result_op_ok.mpr (World.exec_issue_idle hi req hr))
  unfold awaitUnit awaitReply at h2
  exact (World.execOk_wait_single (w := { w with
      pending := [⟨w.next, req, w.disk.mark req⟩]
      next := w.next + 1
      trace := w.trace ++ [.issued w.next req] }) rfl).mp (M.Healthy.op_bind h2.left)

/-- `Blob::write_at` of the bytes `bytes`, awaited, on a healthy run: Ok, and the write is
appended to the log of the blob. Premises: nothing in flight, the world fresh, the handle open on
a file with a name, a nonempty write inside the file limit. -/
theorem wph_writeFut {w : World} {b : Blob} {f : File} (hi : w.pending = []) (hf : w.Fresh)
    (hh : w.disk.handle? b.id = some f) (hn : f.name ≠ none) (off : U64) (bytes : Bytes)
    (hb : bytes.size ≠ 0) (hr : off.toNat + dataOffset + bytes.size ≤ fileMax) (sync : Bool)
    (Q : Post (RRes Unit))
    (hok : ∀ w', w'.pending = [] → w'.Fresh →
      w'.disk = w.disk.logMuts b.id [.write off.toNat bytes sync] → w'.cells = w.cells →
      Q.ok (.Ok ()) w') :
    wph (writeFut b off bytes sync) Q w := by
  intro hH
  have h0 : w.tape w.pos = 0 := tape_zero_req hi (.write b.id off.toNat bytes sync) rfl hH.left
  rw [wp_writeFut hi hf (by rw [hh]; exact fun h => nomatch h)]
  simp only [h0, Nat.zero_ne_one, ite_false]
  intro r hres
  have hc : w.completion (.write b.id off.toNat bytes sync) =
      (.unit (.Ok ()), w.disk.logMuts b.id [.write off.toNat bytes sync], 0) := by
    unfold World.completion
    rw [h0]
    exact complete_write_ok hh hb hr (.inr hn)
  rw [hc] at hres
  cases hres
  exact hok _ (by rw [World.after_pending, hi]) (hf.after _) (by rw [World.after_disk, hc]) rfl

/-- `Blob::resize`, awaited, on a healthy run: Ok, and the resize is appended to the log of the
blob. Premises: nothing in flight, the world fresh, the handle open, a length inside the file
limit. -/
theorem wph_resizeFut {w : World} {b : Blob} {f : File} (hi : w.pending = []) (hf : w.Fresh)
    (hh : w.disk.handle? b.id = some f) (len : U64) (hr : len.toNat + dataOffset ≤ fileMax)
    (Q : Post (RRes Unit))
    (hok : ∀ w', w'.pending = [] → w'.Fresh →
      w'.disk = w.disk.logMuts b.id [.resize len.toNat] → w'.cells = w.cells →
      Q.ok (.Ok ()) w') :
    wph (resizeFut b len) Q w := by
  intro hH
  have h0 : w.tape w.pos = 0 := tape_zero_req hi (.resize b.id len.toNat) rfl hH.left
  rw [wp_resizeFut hi hf (by rw [hh]; exact fun h => nomatch h)]
  simp only [h0, Nat.zero_ne_one, ite_false]
  intro r hres
  have hc : w.completion (.resize b.id len.toNat) =
      (.unit (.Ok ()), w.disk.logMuts b.id [.resize len.toNat], 0) := by
    unfold World.completion
    rw [h0]
    exact complete_resize_ok hh hr
  rw [hc] at hres
  cases hres
  exact hok _ (by rw [World.after_pending, hi]) (hf.after _) (by rw [World.after_disk, hc]) rfl

/-- `Blob::sync`, awaited, on a healthy run: Ok, and the whole log of the blob is durable.
Premises: nothing in flight, the world fresh, the handle open on a file with a name. -/
theorem wph_syncFut {w : World} {b : Blob} {f : File} (hi : w.pending = []) (hf : w.Fresh)
    (hh : w.disk.handle? b.id = some f) (hn : f.name ≠ none) (Q : Post (RRes Unit))
    (hok : ∀ w', w'.pending = [] → w'.Fresh →
      w'.disk = w.disk.setFile b.id
        { f with durable := f.visible, log := [], base := f.base + f.log.length } →
      w'.cells = w.cells → Q.ok (.Ok ()) w') :
    wph (syncFut b) Q w := by
  intro hH
  have h0 : w.tape w.pos = 0 := tape_zero_req hi (.sync b.id) rfl hH.left
  rw [wp_syncFut hi hf (by rw [hh]; exact fun h => nomatch h)]
  simp only [h0, Nat.zero_ne_one, ite_false]
  intro r hres
  have hc : w.completion (.sync b.id) = (.unit (.Ok ()), w.disk.setFile b.id
      { f with durable := f.visible, log := [], base := f.base + f.log.length }, 0) := by
    unfold World.completion
    rw [h0]
    exact complete_sync_ok hh hn
  rw [hc] at hres
  cases hres
  exact hok _ (by rw [World.after_pending, hi]) (hf.after _) (by rw [World.after_disk, hc]) rfl

/-! ## The clone of a buffer that is the only handle of its allocation -/


section clone

open Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes Commonware.LawProof
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The generated clone of a `Lone` buffer never aborts. Premise: `b` is valid with `hs`. -/
theorem clone_lone_noabort {w : World} {b : IoBuf} {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) (hlone : Lone w b) :
    wp (core.clone.Clone.clone b)
      { ok := fun _ _ => True, panic := True, crash := fun _ => False, div := True } w := by
  obtain ⟨⟨i, g, hbg⟩, -⟩ := hb
  obtain ⟨word, hcw, h0 | ⟨d, a, bb, s, o, x, slot, rfl, hp, hd, hd64, hx, hl, hoe, hv, hsl,
    hdec⟩ | ⟨r, rv, u, lk, hrec, hk⟩⟩ := clone_word_cases hbg
  · subst h0
    rw [wp_clone_null hcw]
    trivial
  · rw [wp_clone_desc hp hd hd64 hx hl hoe hv hsl hdec]
    trivial
  · rw [wp_clone_record hcw hrec hk]
    have hu : u.val.toNat = 1 := by
      unfold Lone at hlone
      rw [hcw] at hlone
      obtain ⟨⟨b0, s0, rfl⟩, -, -⟩ := recordAt_spec hrec
      obtain ⟨r', rec, hrec', hc1⟩ := hlone
      rw [hrec] at hrec'
      cases hrec'
      have hcu : cellAs (T := Usize) w rv.refs.id = some u := by
        simp [cellAs, hk, Cell.dec_enc]
      simp only [countAt, hcu, Option.map_some, Option.some.injEq] at hc1
      exact hc1
    have hn : ¬ isizeMax < u.val.toNat := by rw [hu]; decide
    simp only [hn, ite_false]

/-- `Clone for IoBuf` of a `Lone` buffer: the post of `clone_spared` with no crash. A second
handle of the same bytes, the other handles spared. Premises: `b` is valid with `hs` and the only
handle of its allocation. Never a panic, a crash or divergence. -/
theorem clone_lone {w : World} {b : IoBuf} {hs : List Handle} (hb : Bufs w (.buf b :: hs))
    (hlone : Lone w b) :
    wp (core.clone.Clone.clone b)
      { ok := fun c w' => Bufs w' (.buf c :: .buf b :: hs) ∧ view w' (.buf c) = view w (.buf b)
          ∧ Spared hs w w' ∧ Unmoved (.buf b :: hs) w w' } w := by
  have h1 := clone_spared hb
  have h2 := clone_lone_noabort hb hlone
  unfold wp at h1 h2 ⊢
  cases hm : (core.clone.Clone.clone b).result w <;> rw [hm] at h1 h2 <;>
    simp only [Post.holds] at h1 h2 ⊢ <;> first | exact h1 | exact h2.elim | exact h1.elim

end clone

end Commonware.Proofs.Healthy
