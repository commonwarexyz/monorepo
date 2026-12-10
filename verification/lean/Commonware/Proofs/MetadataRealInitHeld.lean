import Commonware.Proofs.MetadataRealInitOpen
import Commonware.Proofs.MetadataWpv
import Commonware.Glue.CrashRunOps

/-!
# The blobs `init` holds, and its requests as rules

```text
 Held d part i b bytes    blob b is copy i: linked, settled, alone under its name, held,
                          nothing logged, durable bytes = bytes
                          so every crash state shows bytes under the name of copy i

 open of copy i           Ok: Held for the new handle, Held of the other copy is kept
                          every outcome: the crash states show bytes that were shown before
 close (drop of a blob)   adds no crash state
```

`InitSteps V part w0` is what a fact `V` about worlds asks of each request of `init`: the
request keeps `V` in every world it passes through, from a world at rest where `V` holds and
with what `init` knows there. The walk of `init` (`inner_init_gen`) keeps every such `V`.
`InitSteps.safeAt` is the instance for a crash invariant.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue

/-- Blob `b` is copy `i` as `init` holds it between its requests. -/
def Held (d : Disk) (part : String) (i : Nat) (b : Blob) (bytes : Bytes) : Prop :=
  ∃ f, Named d part i b.id f ∧ f.lease = .held ∧ f.log = [] ∧ f.durable = bytes

variable {d : Disk} {part : String} {i : Nat} {b : Blob} {bytes : Bytes} {w : World}

/-- A held blob is a valid handle that reads its durable bytes. -/
theorem Held.handle (h : Held d part i b bytes) :
    ∃ f, d.handle? b.id = some f ∧ f.visible = bytes ∧ f.name ≠ none := by
  obtain ⟨f, hN, hl, hlog, hd⟩ := h
  refine ⟨f, ?_, ?_, ?_⟩
  · simp [Disk.handle?, hN.file, hl]
  · simp [File.visible, hlog, hd, applyLog]
  · rw [hN.name]; exact fun hk => nomatch hk

/-- Every crash state shows the bytes of a held blob. -/
theorem Held.crashed (h : Held d part i b bytes) {d2 : Disk} (hc : d.crashed d2) :
    bytesAt d2 ⟨part, nameOf i⟩ = bytes := by
  obtain ⟨f, hN, -, hlog, hd⟩ := h
  have hp : AllPinned f.log := by rw [hlog]; exact fun m hm => nomatch hm
  have := hN.crashed_pinned hp hc
  rw [copyBytes_eq_bytesAt] at this
  rw [this]
  simp [File.visible, hlog, hd, applyLog]

/-- The handle view of a held blob: what `LiveIdle` asks of each copy. -/
theorem Held.holds (h : Held d part i b bytes) {wr : Wrap} (hb : wr.blob = b) :
    ∃ f, HoldsCopy d part i wr bytes f := by
  obtain ⟨f, hN, hl, hlog, hd⟩ := h
  subst hb
  refine ⟨f, hN.file, hN.name, hN.link, hN.tentative, hl, hN.alone, ?_, ?_, .inl hlog⟩
  · simp [File.visible, hlog, hd, applyLog]
  · rw [hlog]; exact fun m hm => nomatch hm

/-! ## Names -/

/-- The object behind index `id` of disk `d` is named in partition `part`. -/
def OwnIdx (part : String) (d : Disk) (id : Nat) : Prop :=
  ∃ (f : File) (n : BlobName), d.files[id]? = some f ∧ f.name = some n ∧ n.partition = part

/-- Every object of `d` that has a name has the same name in `d'`. -/
def NamesKept (d d' : Disk) : Prop :=
  ∀ (id : Nat) (f : File) (n : BlobName), d.files[id]? = some f → f.name = some n →
    ∃ f' : File, d'.files[id]? = some f' ∧ f'.name = some n

theorem NamesKept.refl (d : Disk) : NamesKept d d := fun _ f _ hf hn => ⟨f, hf, hn⟩

theorem NamesKept.trans {d1 d2 d3 : Disk} (h1 : NamesKept d1 d2) (h2 : NamesKept d2 d3) :
    NamesKept d1 d3 := fun id f n hf hn =>
  let ⟨f2, hf2, hn2⟩ := h1 id f n hf hn
  h2 id f2 n hf2 hn2

theorem NamesKept.own {d d' : Disk} {id : Nat} (h : NamesKept d d') (ho : OwnIdx part d id) :
    OwnIdx part d' id :=
  let ⟨f, n, hf, hn, hp⟩ := ho
  let ⟨f', hf', hn'⟩ := h id f n hf hn
  ⟨f', n, hf', hn', hp⟩

theorem Held.own (h : Held d part i b bytes) : OwnIdx part d b.id :=
  let ⟨f, hN, _⟩ := h
  ⟨f, _, hN.file, hN.name, rfl⟩

/-- A request that is not a remove keeps every name once it completed. -/
theorem namesKept_after (w : World) {req : Request} (hreq : ∀ p nm, req ≠ .remove p nm) :
    NamesKept w.disk (w.after req).disk := by
  intro id f n hf hn
  rw [World.after_disk]
  exact Disk.complete_keeps_name hf hn req _ _ _ _ fun p nm h => absurd h (hreq p nm)

/-- The drop of a blob handle on a world at rest: a close, which adds no crash state and
changes no cell. -/
theorem wp_close_calm (h : Ready w) (b : Blob) (Q : Post Unit)
    (_hcrash : ∀ w', Calm w w' → Q.crash w')
    (hok : ∀ w', Ready w' → Calm w w' → NamesKept w.disk w'.disk → w'.cells = w.cells →
      Q.ok () w') :
    wp b.close Q w := by
  rw [wp_close h.idle h.fresh]
  exact hok _ ⟨h.idle, h.fresh.closed _, (h.after (.close b.id)).wf⟩
    (calm_after_quiet h (req := .close b.id) rfl)
    (namesKept_after w (req := .close b.id) fun _ _ h => nomatch h) rfl

/--
The open of copy `i` on a world at rest. Every outcome leaves crash states that show bytes
shown before and changes no cell. Ok returns a held blob with the length of its bytes, and
keeps a held blob under another name.
-/
theorem wp_open_copy (h : Ready w) (s : Storage) (part : String) (i : Nat)
    (Q : Post (RRes (Blob × U64)))
    (hcrash : ∀ w', Old bytesAt w w' → Q.crash w')
    (herr : ∀ e w', Ready w' → Old bytesAt w w' → NamesKept w.disk w'.disk →
      w'.cells = w.cells → Q.ok (.Err e) w')
    (hok : ∀ (b : Blob) (bytes : Bytes) (w' : World), Ready w' → Old bytesAt w w' →
      NamesKept w.disk w'.disk → w'.cells = w.cells → Held w'.disk part i b bytes →
      (∀ j b0 bytes0, nameOf j ≠ nameOf i → Held w.disk part j b0 bytes0 →
        Held w'.disk part j b0 bytes0) →
      Q.ok (.Ok (b, bytes.size.toUInt64)) w') :
    wp (openFut s part (nameOf i)) Q w := by
  rw [wp_openFut h.idle h.fresh]
  split
  · exact hcrash _ (old_bytes_cut_open h _ _ _ _)
  · intro r hr
    have hO := old_bytes_open h part (nameOf i) 0 0
    have hK := namesKept_after w (req := .open part (nameOf i) 0 0) fun _ _ h => nomatch h
    cases r with
    | Err e => exact herr _ _ (h.after _) hO hK rfl
    | Ok x =>
      obtain ⟨b, size, v⟩ := x
      have hc : w.disk.complete (.open part (nameOf i) 0 0)
          (w.disk.mark (.open part (nameOf i) 0 0)) (World.fateOf (w.tape w.pos)) []
          (fun j => w.tape (w.pos + 1 + j)) =
          (.opened (.Ok (b, size, v)), (w.completion (.open part (nameOf i) 0 0)).2.1,
            (w.completion (.open part (nameOf i) 0 0)).2.2) := by
        rw [← hr]; rfl
      obtain ⟨hfate, -⟩ := complete_open_ok hc
      rw [hfate] at hc
      obtain ⟨g, hN, hl, hlog, hsz⟩ := named_of_open h.wf hc
      have hq := hok b g.durable _ (h.after _) hO hK rfl ⟨g, hN, hl, hlog, rfl⟩ (by
        intro j b0 bytes0 hne ⟨f, hNf, hfl, hflog, hfd⟩
        exact ⟨f, hNf.open_other hc (by
          intro hk; exact hne (BlobName.mk.inj hk).2.symm), hfl, hflog, hfd⟩)
      rw [hsz] at hq
      exact hq

/-- A close followed by the return of `ret`. -/
theorem wp_close_ret {α : Type} {w1 : World} (hr1 : Ready w1) (b : Blob) (ret : α)
    (Q : Post α) (hcrash : ∀ w', Calm w1 w' → Q.crash w')
    (hok : ∀ w', Ready w' → Calm w1 w' → NamesKept w1.disk w'.disk → w'.cells = w1.cells →
      Q.ok ret w') :
    wp (Blob.close b) (Q.bind fun _ => pure ret) w1 :=
  wp_close_calm hr1 b _ hcrash (fun w' h1 h2 h3 h4 => by
    rw [Post.bind_ok, wp_pure]; exact hok w' h1 h2 h3 h4)

/-! ## Every visited world -/

section always

variable {J : Disk → Prop} {V : World → Prop}

/-- A world at rest is tame. -/
theorem Ready.tame (h : Ready w) : Tame w := Tame.of_pending_nil h.wf h.idle

/-- A world at rest whose crash states are crash states of a safe world is safe. -/
theorem SafeAt.of_calm {w' : World} (hs : SafeAt J w) (hr : Ready w') (hc : Calm w w') :
    SafeAt J w' :=
  ⟨hr.tame, fun d hd => hs.2 d (hc d hd)⟩

/-- `wp_close_calm` in every visited world: `V` holds where the close returns. -/
theorem wpv_close_calm (h : Ready w) (ha : b.close.Always V w) (Q : Post Unit)
    (hcrash : ∀ w', Calm w w' → Q.crash w')
    (hok : ∀ w', Ready w' → Calm w w' → NamesKept w.disk w'.disk → w'.cells = w.cells → V w' →
      Q.ok () w') :
    wpv V b.close Q w :=
  wpv_of_wp_v ha (wp_close_calm h b _ hcrash fun w' h1 h2 h3 h4 hv => hok w' h1 h2 h3 h4 hv)

/-- `wp_close_ret` in every visited world. -/
theorem wpv_close_ret {α : Type} {w1 : World} (hr1 : Ready w1) (ha : b.close.Always V w1)
    (ret : α) (Q : Post α) (hcrash : ∀ w', Calm w1 w' → Q.crash w')
    (hok : ∀ w', Ready w' → Calm w1 w' → NamesKept w1.disk w'.disk → w'.cells = w1.cells →
      Q.ok ret w') :
    wpv V (Blob.close b) (Q.bindV V fun _ => pure ret) w1 :=
  wpv_close_calm hr1 ha _ hcrash fun w' h1 h2 h3 h4 hv => by
    rw [Post.bindV_ok, wpv_pure]
    exact ⟨hok w' h1 h2 h3 h4, hv⟩

/-- The cut world of the open of copy `i` on a world at rest is safe when every world whose
crash states show bytes shown before is. -/
theorem open_cut_safe (h : Ready w) (hs : SafeAt J w) (part : String) (i : Nat)
    (hJ : ∀ w', Old bytesAt w w' → CrashSafe J w') :
    SafeAt J (w.cutAt (.open part (nameOf i) 0 0)) :=
  safeAt_cutAt hs ⟨fun _ h => nomatch h⟩ (hJ _ (old_bytes_cut_open h _ _ _ _))

/-- `wp_open_copy` in every visited world: `V` holds where the open returns. -/
theorem wpv_open_copy (h : Ready w) (s : Storage) (part : String) (i : Nat)
    (ha : (s.open part (nameOf i)).Always V w)
    (Q : Post (RRes (Blob × U64)))
    (hcrash : ∀ w', Old bytesAt w w' → Q.crash w')
    (herr : ∀ e w', Ready w' → Old bytesAt w w' → NamesKept w.disk w'.disk →
      w'.cells = w.cells → V w' → Q.ok (.Err e) w')
    (hok : ∀ (b : Blob) (bytes : Bytes) (w' : World), Ready w' → Old bytesAt w w' →
      NamesKept w.disk w'.disk → w'.cells = w.cells → V w' → Held w'.disk part i b bytes →
      (∀ j b0 bytes0, nameOf j ≠ nameOf i → Held w.disk part j b0 bytes0 →
        Held w'.disk part j b0 bytes0) →
      Q.ok (.Ok (b, bytes.size.toUInt64)) w') :
    wpv V (openFut s part (nameOf i)) Q w :=
  wpv_of_wp_v (M.always_bind_pure.mpr ha) (wp_open_copy h s part i _ hcrash
    (fun e w' h1 h2 h3 h4 hv => herr e w' h1 h2 h3 h4 hv)
    (fun b bytes w' h1 h2 h3 h4 h5 h6 hv => hok b bytes w' h1 h2 h3 h4 hv h5 h6))

end always

/-! ## What a fact about worlds asks of the requests of `init` -/

/--
What a fact `V` about worlds asks of the steps that `init` makes on the store in partition
`part`, started in world `w0`. Each request field gets a world at rest where `V` holds and
what the walk of `init` knows there, and asks that the request keeps `V` in every world it
passes through. The buffer field asks that `V` survives a buffer call that changes only
cells `w0` did not have: the buffers `init` reads into are new memory.

```text
 open of copy i          every crash state shows bytes a crash state of w0 shows
 read, close             the handle names an object of part
 sync                    the same, and the log of its blob holds resizes to zero only:
                         init syncs a copy only right after it reset it
 reset of copy i         resize(0) of a held copy that fails validation, next to the held
                         copy j, crash states as above
 fresh                   a step that Stays fp, where every cell of fp is new since w0
```
-/
structure InitSteps (V : World → Prop) (part : String) (w0 : World) : Prop where
  open_ : ∀ (s : Storage) (i : Nat) (w : World), i < 2 → Ready w → Old bytesAt w0 w → V w →
    (s.open part (nameOf i)).Always V w
  read : ∀ (b : Blob) (off len : Nat) (w : World), Ready w → OwnIdx part w.disk b.id → V w →
    (b.read_at off len).Always V w
  close : ∀ (b : Blob) (w : World), Ready w → OwnIdx part w.disk b.id → V w →
    b.close.Always V w
  sync : ∀ (b : Blob) (w : World), Ready w → OwnIdx part w.disk b.id →
    (∀ f, w.disk.handle? b.id = some f → ∀ m ∈ f.log, m = .resize 0) → V w →
    b.sync.Always V w
  reset : ∀ (i j : Nat) (b bj : Blob) (bytes bytesj : Bytes) (w : World), Ready w →
    Old bytesAt w0 w → Held w.disk part i b bytes → Held w.disk part j bj bytesj → i < 2 →
    j < 2 → i ≠ j → image bytes = .invalid → V w → (b.resize 0).Always V w
  fresh : ∀ (fp : List Nat) (w w' : World), (∀ c ∈ fp, w0.cells.length ≤ c) →
    Buf.Stays fp w w' → V w → V w'

/-- The trivial fact meets `InitSteps`. -/
theorem InitSteps.true (part : String) (w0 : World) : InitSteps (fun _ => True) part w0 :=
  ⟨by intros; exact fun _ _ => trivial, by intros; exact fun _ _ => trivial,
    by intros; exact fun _ _ => trivial, by intros; exact fun _ _ => trivial,
    by intros; exact fun _ _ => trivial, fun _ _ _ _ _ _ => trivial⟩

/-- A crash invariant `J` meets `InitSteps` when every world with a well formed disk whose
crash states show bytes of a crash state of `w0` meets it, and so does the cut world of a
reset. Reads, closes, syncs and buffer calls add no crash state. -/
theorem InitSteps.safeAt {part : String} {w0 : World}
    (hopen : ∀ w', w'.disk.WellFormed → Old bytesAt w0 w' → CrashSafe J w')
    (hreset : ∀ (i j : Nat) (b bj : Blob) (bytes bytesj : Bytes) (w : World), Ready w →
      Old bytesAt w0 w → Held w.disk part i b bytes → Held w.disk part j bj bytesj → i < 2 →
      j < 2 → i ≠ j → image bytes = .invalid → CrashSafe J (w.cutAt (.resize b.id 0))) :
    InitSteps (SafeAt J) part w0 where
  open_ s i w _ hr hO hs := Storage.always_open hs fun _ _ hx =>
    (safeAt_issue_idle_iff hr.idle hx).mpr
      (safeAt_cutAt hs ⟨fun _ h => nomatch h⟩
        (hopen _ hr.wf (Old.trans hO (old_bytes_cut_open hr part (nameOf i) 0 0))))
  read b off len _ _ _ hs := b.always_read_at off len hs
  close b _ _ _ hs := b.always_close hs
  sync b _ _ _ _ hs := b.always_sync hs
  reset i j b bj bytes bytesj w hr hO hi hj hi2 hj2 hij himg hs := by
    obtain ⟨f, hf, -, -⟩ := hi.handle
    have hiss : Issuable w (.resize b.id 0) := Runtime.issuable_resize (by rw [hf]; rfl) _
    exact Blob.always_resize.mpr ⟨hs, fun _ _ hx => (safeAt_issue_idle_iff hr.idle hx).mpr
      (safeAt_cutAt hs hiss (hreset i j b bj bytes bytesj w hr hO hi hj hi2 hj2 hij himg))⟩
  fresh fp w w' _ h hs := Buf.safeAt_staysStable fp J w w' h hs

/-! ## The buffers `init` holds -/

section bufs

variable {hs own out : List Buf.Handle} {w0 w' : World}

/-- The buffer frame of `init` started in `w0` next to the handles `hs` of other owners, in a
world `w` where `init` holds the handles `own`: all are valid together, no cell of `w0`
changed, and `own` reaches only cells that `w0` did not have. -/
def InitBufs (hs : List Buf.Handle) (w0 : World) (own : List Buf.Handle) (w : World) : Prop :=
  Buf.Bufs w (own ++ hs) ∧ Buf.CellsOut [] w0 w ∧ Buf.FootFrom [] w0 w own

theorem InitBufs.start (hb : Buf.Bufs w0 hs) : InitBufs hs w0 [] w0 :=
  ⟨hb, Buf.CellsOut.refl _ _, Buf.FootFrom.nil _ _ _⟩

/-- A step that changes no cell keeps the frame. -/
theorem InitBufs.cells (h : InitBufs hs w0 own w) (hc : w'.cells = w.cells) :
    InitBufs hs w0 own w' := by
  obtain ⟨hb, ho, hf⟩ := h
  refine ⟨(Buf.frame hb (Buf.keeps_of_cells hc)).1,
    ho.trans (Buf.CellsOut.of_cells hc) fun _ _ h => h, fun c hm => hf c ?_⟩
  rwa [Buf.foot_of_cells (hs := own) hc] at hm

/-- A step that made the handles `out` of new cells next to `own ++ hs` and changed no cell
that existed keeps the frame, with `out` held too. -/
theorem InitBufs.step (h : InitBufs hs w0 own w) (hb : Buf.Bufs w' (out ++ (own ++ hs)))
    (hc : Buf.CellsOut [] w w') (hf : Buf.FootFrom [] w w' out) :
    InitBufs hs w0 (out ++ own) w' := by
  obtain ⟨hb0, ho, hf0⟩ := h
  have hk : Buf.Keeps (Buf.foot w own) w w' :=
    ⟨hc.1, fun i hi => hc.2 i (Buf.foot_lt (bufs_left hb0) i hi) List.not_mem_nil⟩
  refine ⟨by rw [List.append_assoc]; exact hb, ho.trans hc fun _ _ h => h,
    Buf.FootFrom.append (fun c hm => ?_) (Buf.FootFrom.keeps hf0 hk (bufs_left hb0))⟩
  rcases hf c hm with h1 | h1
  · exact .inl h1
  · exact .inr (Nat.le_trans ho.1 h1)

/-- The handles `init` holds may be forgotten. -/
theorem InitBufs.drop (h : InitBufs hs w0 (out ++ own) w) : InitBufs hs w0 own w := by
  obtain ⟨hb, ho, hf⟩ := h
  refine ⟨?_, ho, Buf.FootFrom.mono hf fun x hx => List.mem_append_right _ hx⟩
  rw [List.append_assoc] at hb
  exact bufs_right hb

/-- The order of the handles `init` holds does not matter. -/
theorem InitBufs.perm {own' : List Buf.Handle} (h : InitBufs hs w0 own w) (hp : own.Perm own') :
    InitBufs hs w0 own' w :=
  ⟨Buf.perm h.1 (hp.append_right hs), h.2.1, Buf.FootFrom.mono h.2.2 fun _ hx => hp.mem_iff.mpr hx⟩

/-- A step that changes no cell of `w` keeps the bytes the handles `init` holds show. -/
theorem InitBufs.view (h : InitBufs hs w0 own w) (hc : Buf.CellsOut [] w w') {x : Buf.Handle}
    (hx : x ∈ own) : Buf.view w' x = Buf.view w x := by
  have hk : Buf.Keeps (Buf.foot w (own ++ hs)) w w' :=
    ⟨hc.1, fun i hi => hc.2 i (Buf.foot_lt h.1 i hi) List.not_mem_nil⟩
  exact (Buf.frame h.1 hk).2 x (List.mem_append_left _ hx)

/-- A buffer call on handles `xs` made of cells that `w0` did not have (they are new since a
world `wa` after `w0`) keeps every fact `V` that `InitSteps` admits, in every world it passes
through. -/
theorem InitSteps.buf {V : World → Prop} {part : String} {α : Type} {m : M α} {wa : World}
    (hI : InitSteps V part w0) (h0 : w0.cells.length ≤ wa.cells.length) {xs : List Buf.Handle}
    (hx : Buf.FootFrom [] wa w xs) (hv : V w) (ha : m.Always (Buf.Stays (Buf.foot w xs) w) w) :
    m.Always V w :=
  ha.mono fun w' hs' => hI.fresh _ w w' (fun c hc => by
    rcases hx c hc with h1 | h1
    · exact absurd h1 List.not_mem_nil
    · exact Nat.le_trans h0 h1) hs' hv

/-- A world at rest stays at rest across a buffer call. -/
theorem Ready.stays {fp : List Nat} (h : Ready w) (hs : Buf.Stays fp w w') : Ready w' :=
  ⟨by rw [hs.2.1]; exact h.idle,
    ⟨by rw [hs.2.2.1, hs.2.2.2.1]; exact h.fresh.done,
      by rw [hs.2.1, hs.2.2.2.1]; exact h.fresh.pending⟩,
    by rw [hs.1]; exact h.wf⟩

/-- A buffer call adds no crash state. -/
theorem Calm.stays {fp : List Nat} (hs : Buf.Stays fp w w') : Calm w w' := fun d hd => by
  unfold crashStates inflight at hd ⊢
  rwa [hs.1, hs.2.1] at hd

/-- A frame of the start world as the cells of a later world see it. -/
theorem footFrom_cells {wa : World} {xs : List Buf.Handle}
    (h : Buf.FootFrom [] wa w' xs) (hc : wa.cells = w.cells) : Buf.FootFrom [] w w' xs :=
  fun c hm => (h c hm).imp_right fun h1 => by rw [← hc]; exact h1

end bufs

end Commonware.Proofs.Metadata.Real
