import Commonware.Proofs.MetadataRealInv
import Commonware.Proofs.AwaitMarks

/-!
# The destructors of the real metadata store

The drops the generated code of the metadata store calls, at the model storage. Each holds by
the drop glue the extractor emits (`Types.lean`), the drop models of `Std` and the
destructors of the model storage and blob (`MetadataRealInv.lean`).

```text
 theorem                                    holds by
 drop_glue_lengths, _map, _old_value,       integers, Info, VecU64, HashMap, BTreeMap,
 _modified                                  BTreeSet and Option drop models
 drop_glue_blob, _context, _codec_config    the model blob closes, the model storage and ()
                                            drop without effect
 drop_glue_wrapper, _loaded, _config        the emitted drop glue of Wrapper, Loaded and Config
 wp_drop_wrap, wpd_drop_wrap,               the close of the blob, then the release of the
 within_drop_wrap                           buffer when the glue drops it (Buf.drop_mut)
 drop_glue_blobs_wraps, _state_wraps,       the emitted glue of the array, State, Inner and
 _inner_wraps, _store_wraps                 Metadata, down to the glue of each Wrapper
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Wrapper Info Loaded)

/-- One copy as `load` returns it. -/
abbrev LoadedS := Loaded SBlob U64 V64

/-- The map of a store. -/
abbrev MapS := alloc.collections.btree.map.BTreeMap U64 V64 alloc.alloc.Global

/-- A pair of plain parts drops without effect. -/
theorem pair_drop {A B : Type} [core.marker.Destruct A] [core.marker.Destruct B]
    (ha : ∀ a : A, core.mem.drop_glue a = pure ())
    (hb : ∀ b : B, core.mem.drop_glue b = pure ())
    (p : A × B) : core.mem.drop_glue p = pure () := by
  show M.dropParts [core.mem.drop_glue p.1, core.mem.drop_glue p.2] = pure ()
  exact Commonware.Std.dropParts_two_pure (ha p.1) (hb p.2)

/-- The drop of a `HashMap<u64, Info>`: plain data. -/
theorem drop_glue_lengths : ∀ x : std.collections.hash.map.HashMap U64 Info
    std.hash.random.RandomState alloc.alloc.Global, core.mem.drop_glue x = pure () :=
  fun x => Commonware.Std.dropAll_pure (pair_drop (fun _ => rfl) (fun _ => rfl)) x.entries

/-- The drop of a `BTreeMap<u64, VecU64>`: plain data. -/
theorem drop_glue_map : ∀ x : MapS, core.mem.drop_glue x = pure () :=
  fun x => Commonware.Std.dropSlice_pure (pair_drop (fun _ => rfl) (fun _ => rfl)) x.entries

/-- The drop of the value `BTreeMap::insert` returns: plain data. -/
theorem drop_glue_old_value : ∀ x : Option V64, core.mem.drop_glue x = pure ()
  | none => rfl
  | some _ => rfl

/-- The drop of a `BTreeSet<u64>`: plain data. -/
theorem drop_glue_modified :
    ∀ x : alloc.collections.btree.set.BTreeSet U64 alloc.alloc.Global,
      core.mem.drop_glue x = pure () :=
  fun x => Commonware.Std.dropSlice_pure (fun _ => rfl) x.items

/-- The drop of the last handle of an open blob is `Blob.close` (`Glue/Drop.lean`). -/
theorem drop_glue_blob : ∀ b : SBlob, core.mem.drop_glue b = Blob.close b := fun _ => rfl

/-- The drop of the storage context: the handle carries no state (`Glue/Drop.lean`). -/
theorem drop_glue_context : ∀ x : Storage, core.mem.drop_glue x = pure () := fun _ => rfl

/-- The drop of the codec configuration, the unit type behind `Read::Cfg`. -/
theorem drop_glue_codec_config :
    ∀ x : commonware_codec.codec.Read.Cfg V64, core.mem.drop_glue x = pure () := fun _ => rfl

/-- The drop of a `Config<()>`: a string and a unit. -/
theorem drop_glue_config :
    ∀ x : Config (commonware_codec.codec.Read.Cfg V64), core.mem.drop_glue x = pure () :=
  fun _ => rfl

/-- The drop of a `Wrapper`: its blob closes, then its buffer is released. The lengths map
and the set of modified keys hold integers. The glue drops the fields as one stack entry each
(`M.dropParts`), and the close never panics, so the release follows it as a step. The release
is one entry of the glue, which runs it without the marks of its tree. -/
theorem drop_glue_wrapper (x : Wrapper SBlob U64) :
    core.mem.drop_glue x = (Blob.close x.blob >>= fun _ => (core.mem.drop_glue x.data).erase) := by
  show M.dropParts [core.mem.drop_glue x.blob, core.mem.drop_glue x.lengths,
      core.mem.drop_glue x.modified, core.mem.drop_glue x.data] = _
  rw [drop_glue_lengths, drop_glue_modified, M.dropParts_cons_pure, M.dropParts_cons_pure,
    drop_glue_blob, ← M.dropParts_single]
  exact M.ext fun _ => rfl

/-- The drop of a `Wrapper` carries no mark: its close never panics, so no part of its glue
runs while a panic unwinds. -/
theorem erase_drop_glue_wrapper (x : Wrapper SBlob U64) :
    (core.mem.drop_glue x).erase = core.mem.drop_glue x := by
  rw [drop_glue_wrapper, M.erase_bind]
  simp only [M.erase_erase]
  exact M.ext fun _ => rfl

/-- The world of a close has the cells of the world before it. -/
theorem after_cells (v : World) (r : Request) : (v.after r).cells = v.cells := rfl

/--
The drop of the wrapper of a copy in an idle world: its blob closes, then its buffer is
released.

Premises: nothing is in flight, the tickets are fresh, and the buffer is valid with the handles
`hs` of other owners.

- Ok: in every world `v'` that the release leaves after the world of the close. The release
  changed only cells of the buffer (`Stays`), and `hs` stay valid with their cells and bytes.
- Crash: none. The close takes effect at its issue and the release has no crash point.
- No panic, no divergence.

A proof that drops a wrapper goes through this law and not through the glue.
-/
theorem wp_drop_wrap (x : Wrap) {v : World} {hs : List Buf.Handle} (hi : v.pending = [])
    (hf : v.Fresh) (hb : Buf.Bufs v (.mut x.data :: hs)) (Q : Post Unit)
    (h : ∀ v', Buf.Stays (Buf.foot v [.mut x.data]) (v.closed x.blob.id) v' →
        Buf.Bufs v' hs → Buf.Keeps (Buf.foot v hs) v v' → Buf.Unmoved hs v v' → Q.ok () v') :
    wp (core.mem.drop_glue x) Q v := by
  rw [drop_glue_wrapper, wp_bind, wp_close hi hf, Post.bind_ok, wp_erase]
  have hc := World.closed_cells v x.blob.id
  obtain ⟨hb1, hu1⟩ := Buf.frame hb (Buf.keeps_of_cells hc)
  show wp (core.marker.Destruct.drop_glue x.data) Q _
  refine wp_mono (Buf.wp_and (Buf.drop_mut hb1) (Buf.drop_mut_stays x.data _ hb1))
    (fun _ v' hv => ?_) (fun hp => hp.1.elim) (fun _ hp => hp.1.elim) (fun hp => hp.1.elim)
  obtain ⟨⟨hb', hk', hu'⟩, hst⟩ := hv
  have hfoot : ∀ l : List Buf.Handle, Buf.foot (v.closed x.blob.id) l = Buf.foot v l :=
    fun _ => Buf.foot_of_cells hc
  rw [hfoot] at hst hk'
  refine h v' hst hb' ?_ fun y hy => (hu' y hy).trans (hu1 y (List.mem_cons_of_mem _ hy))
  exact ⟨Nat.le_trans (by rw [hc]; exact Nat.le_refl _) hk'.1, fun i hi' => by
    rw [hk'.2 i hi', hc]⟩

/-- The drop of a `Loaded`: the wrapper of a valid copy drops, the blob of an invalid one
closes. The map is plain data. The glue drops the fields as one stack entry each
(`M.dropParts`). -/
theorem drop_glue_loaded : ∀ x : LoadedS, core.mem.drop_glue x =
    match x with
    | .Valid _ wr => core.mem.drop_glue wr
    | .Invalid b => Blob.close b
  | .Valid m wr => by
    show M.dropParts [core.mem.drop_glue m, core.mem.drop_glue wr] = _
    rw [drop_glue_map, M.dropParts_pure_cons, M.dropParts_single]
    exact erase_drop_glue_wrapper wr
  | .Invalid b => by
    show M.dropParts [core.mem.drop_glue b] = _
    rw [drop_glue_blob]
    exact M.ext fun _ => rfl

/-! ## The drops of a store over the generated glue of its wrappers

The glue of the store, its state and the array of copies reach the wrappers only through
`dropWraps`. What the drop of one wrapper does is `wp_drop_wrap`. -/

/-- Marks have no effect on the outcome of a run or on the worlds it passes through. -/
@[simp] theorem wpv_erase {α : Type} {V : World → Prop} (m : M α) (Q : Post α) (w : World) :
    wpv V m.erase Q w = wpv V m Q w := by
  unfold wpv
  rw [wp_erase, propext M.always_erase]

/-- `drop(blobs)` on `[Wrapper; 2]` (storage.rs:604): the wrappers drop, first to last. -/
theorem drop_glue_blobs_wraps (x : Array (Wrapper SBlob U64)) :
    core.mem.drop_glue x = dropWraps x.toList := rfl

/-- The drop of the state behind a store handle: its two wrappers drop, left first. The context
and the map drop without effect. The state drops as one part of the handle, which runs to its
end, so the marks of its own drop are dropped (`M.dropParts_single`). -/
theorem drop_glue_inner_wraps (x : InnerS) :
    core.mem.drop_glue x = (dropWraps x.state.blobs.toList).erase := by
  show M.dropParts [core.mem.drop_glue x.context, core.mem.drop_glue x.map,
      core.mem.drop_glue x.state] = _
  rw [drop_glue_context, drop_glue_map, M.dropParts_pure_cons, M.dropParts_pure_cons,
    M.dropParts_single]
  rfl

/-- The drop of a store: its two wrappers drop, left first. -/
theorem drop_glue_store_wraps (x : Store) :
    core.mem.drop_glue x = (dropWraps x._0.state.blobs.toList).erase :=
  drop_glue_inner_wraps x._0

/-- The drop of the state of a store: its two wrappers drop, left first. The kept completion
drops without effect. -/
theorem drop_glue_state_wraps (x : commonware_storage.metadata.storage.State SBlob U64) :
    core.mem.drop_glue x = dropWraps x.blobs.toList :=
  drop_glue_blobs_wraps x.blobs

/-! ## The footprint of the drop of a wrapper

`within_drop_wrap`, `wp_drop_wrap` and `wpd_drop_wrap` are the facts about the glue of one
`Wrapper` that the proofs use. Each holds whether the glue releases the buffer or not. -/

/-- Every effect but a cell operation and a weak effect. -/
def NoCell : Eff → Prop
  | .cell _ => False
  | .weak _ _ => False
  | _ => True

theorem noCell_stable (cs : List CellSlot) : World.Stable NoCell (fun w => w.cells = cs) :=
  ⟨fun e he w r w' hw hx => by
      rw [World.exec_cells (fun c hc => by subst hc; exact he) hx]; exact hw,
    fun e _ w w' hw hx => by rw [World.exec_crash_cells hx]; exact hw⟩

/-- A close issues its request, which takes effect at once. -/
theorem within_close {A : Eff → Prop} (b : Blob) (hi : A (.issue (.close b.id)))
    (_hw : ∀ t, A (.wait t)) : b.close.Within A :=
  (M.within_issue hi).bind fun _ => M.within_pure ()

/-- The drop of a wrapper is within every footprint that holds its close (the request and the
wait for its reply) and every effect of buffer code (cell operations and draws,
`Buf.drop_mut_within`). -/
theorem within_drop_wrap [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {A : Eff → Prop} (x : Wrap) (hi : A (.issue (.close x.blob.id)))
    (hw : ∀ t, A (.wait t)) (hbuf : ∀ e, Buf.BufEff e → A e) :
    (core.mem.drop_glue x).Within A := by
  show (M.dropParts [core.mem.drop_glue x.blob, core.mem.drop_glue x.lengths,
      core.mem.drop_glue x.modified, core.mem.drop_glue x.data]).Within A
  refine M.within_dropParts fun c hc => ?_
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl | rfl | rfl
  · rw [drop_glue_blob]
    exact within_close x.blob hi hw
  · rw [drop_glue_lengths]
    exact M.within_pure _
  · rw [drop_glue_modified]
    exact M.within_pure _
  · exact (Buf.drop_mut_within x.data).mono hbuf

/-- A close performs no cell operation. -/
theorem noCell_close (b : Blob) : b.close.Within NoCell :=
  within_close b trivial fun _ => trivial

/-- What a drop leaves where it has a meaning: the handles `hs` of other owners stay valid with
their cells and bytes, and of the cells of the start only those of the handles `own` it
releases changed. Nothing is said about a panic, a crash or divergence. -/
def dropFrame {α : Type} (hs : List Buf.Handle) (v : World) (own : List Buf.Handle) : Post α where
  ok _ v' := Buf.Bufs v' hs ∧ Buf.Keeps (Buf.foot v hs) v v' ∧ Buf.Unmoved hs v v' ∧
    Buf.CellsOut (Buf.foot v own) v v'
  panic := True
  crash _ := True
  div := True

/--
The frame of the drop of a wrapper where it has a meaning: its close changes no cell, and the
release of its buffer changes only the cells of the buffer (`Buf.drop_mut`).

Premise: the buffer is valid with the handles `hs` of other owners.
- Ok: `dropFrame`.
- Undefined behaviour: nothing is said (`wpd`). `wp_drop_wrap` rules it out in an idle world.
-/
theorem wpd_drop_wrap (x : Wrap) {v : World} {hs : List Buf.Handle}
    (hb : Buf.Bufs v (.mut x.data :: hs)) :
    wpd (core.mem.drop_glue x) (dropFrame hs v [.mut x.data]) v := by
  rw [drop_glue_wrapper, wpd_bind]
  refine wpd_mono (wpd_within (noCell_stable v.cells) (noCell_close _) rfl) ?_
    (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  intro _ v1 hc
  obtain ⟨hb1, hu1⟩ := Buf.frame hb (Buf.keeps_of_cells hc)
  refine wpd_of_wp ((wp_erase _ _ _).symm ▸ wp_mono (Buf.wp_and (Buf.drop_mut hb1)
    (Buf.drop_mut_stays x.data _ hb1))
    (fun _ v' hv => ?_) (fun hp => hp.1.elim) (fun _ hp => hp.1.elim) (fun hp => hp.1.elim))
  obtain ⟨⟨hb', hk', hu'⟩, hst⟩ := hv
  have hfoot : ∀ l : List Buf.Handle, Buf.foot v1 l = Buf.foot v l :=
    fun _ => Buf.foot_of_cells hc
  rw [hfoot] at hst hk'
  refine ⟨hb', ⟨Nat.le_trans (by rw [hc]; exact Nat.le_refl _) hk'.1, fun i hi' => by
      rw [hk'.2 i hi', hc]⟩, fun y hy => (hu' y hy).trans (hu1 y (List.mem_cons_of_mem _ hy)),
    (Buf.CellsOut.of_cells hc).trans (Buf.CellsOut.of_stays hst) fun _ _ h => h⟩

/-- The close of a blob never panics: its issue takes effect at once in every world
(`World.exec_issue_close`). -/
theorem close_ne_panic (b : SBlob) (v : World) : b.close.result v ≠ .panic := by
  have hm : b.close = (do let _ ← M.issue (.close b.id); pure ()) := by simp only [Blob.close]
  have h : wp b.close { ok := fun _ _ => True, crash := fun _ => True, div := True } v := by
    rw [hm, wp_bind]
    show wp (M.lift (.op (.issue (.close b.id)) .ret)) _ v
    rw [wp_op, Runtime.exec_issue_close]
    simp only [wp_pure, Post.bind_ok]
  intro e
  rw [wp_def, e] at h
  exact h

/-- The drop of a wrapper whose buffer is valid does not panic: its close never panics and
changes no cell, and the release of a valid buffer does not panic (`Buf.drop_mut`). -/
theorem drop_wrap_ne_panic (x : Wrap) {v : World} {hs : List Buf.Handle}
    (hb : Buf.Bufs v (.mut x.data :: hs)) : (core.mem.drop_glue x).result v ≠ .panic := by
  have hcl := wpd_within (noCell_stable v.cells) (noCell_close x.blob) rfl
  rw [drop_glue_wrapper, M.result_bind]
  cases hc : x.blob.close.result v with
  | ok _ v1 =>
    have hcells : v1.cells = v.cells := by
      have h := hcl (by rw [hc]; intro e; cases e)
      rw [hc] at h
      exact h
    obtain ⟨hb1, -⟩ := Buf.frame hb (Buf.keeps_of_cells hcells)
    show ((core.mem.drop_glue x.data).erase).result v1 ≠ .panic
    rw [M.result_erase]
    intro e
    have hd := Buf.drop_mut hb1
    rw [wp_def] at hd
    change Post.holds _ ((core.mem.drop_glue x.data).result v1) at hd
    rw [e] at hd
    exact hd
  | panic => exact absurd hc (close_ne_panic _ _)
  | ub => intro e; cases e
  | crash _ => intro e; cases e
  | div => intro e; cases e

/-- The loop of drops of wrappers whose buffers are valid together does not panic. -/
theorem dropAll_wraps_ne_panic : ∀ (l : List Wrap) {v : World} {hs : List Buf.Handle},
    Buf.Bufs v (dataOf l ++ hs) → (Commonware.Std.dropAll l).result v ≠ .panic
  | [], v, _, _ => by
    show (pure () : M Unit).result v ≠ .panic
    rw [M.result_pure]
    intro e
    cases e
  | wr :: rest, v, hs, hb => by
    have hb0 : Buf.Bufs v (.mut wr.data :: (dataOf rest ++ hs)) := hb
    have hd := wpd_drop_wrap wr hb0
    rw [show (Commonware.Std.dropAll (wr :: rest)).result v = _ from
      M.result_bind (core.mem.drop_glue wr) (fun _ => Commonware.Std.dropAll rest) v]
    cases hr : (core.mem.drop_glue wr).result v with
    | ok _ v1 =>
      have h1 := hd (by rw [hr]; intro e; cases e)
      rw [hr] at h1
      exact dropAll_wraps_ne_panic rest h1.1
    | panic => exact absurd hr (drop_wrap_ne_panic wr hb0)
    | ub => intro e; cases e
    | crash _ => intro e; cases e
    | div => intro e; cases e

/-- The drop of wrappers whose buffers are valid together ends as the loop of their drops: no
drop of a wrapper panics, so none runs while a panic unwinds (`Std.result_dropSlice_of_dropAll`).
The proofs about the drop of the wrappers go through this. -/
theorem result_dropWraps (l : List Wrap) {v : World} {hs : List Buf.Handle}
    (hb : Buf.Bufs v (dataOf l ++ hs)) :
    (dropWraps l).result v = (Commonware.Std.dropAll l).result v :=
  Commonware.Std.result_dropSlice_of_dropAll (dropAll_wraps_ne_panic l hb)

/-- `within_drop_wrap` for the drop of the wrappers `l`. -/
theorem within_dropWraps [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {A : Eff → Prop} (l : List Wrap)
    (hi : ∀ wr ∈ l, A (.issue (.close wr.blob.id))) (hw : ∀ t, A (.wait t))
    (hbuf : ∀ e, Buf.BufEff e → A e) : (dropWraps l).Within A :=
  Commonware.Std.within_dropSlice fun wr h => within_drop_wrap wr (hi wr h) hw hbuf

/--
The drop of a wrapper from a law of the drop of its blob: the blob closes, then the buffer is
released. The release is the generated drop of `IoBufMut`, used through the law `Buf.drop_mut`.

Premises: the buffer is valid with the handles `hs` of other owners, and the drop of the blob
meets a post whose return is owed in every world `v'` that the release leaves after the world
of the close, where `hs` are valid with their cells and bytes and, of the cells of `v`, only
those of the buffer changed.

- Ok: `Q` in every such world.
- Panic, crash, divergence: those of the drop of the blob.
-/
theorem wp_drop_wrap_of (x : Wrap) {v : World} {hs : List Buf.Handle} {Q : Post Unit}
    (hb : Buf.Bufs v (.mut x.data :: hs))
    (h : wp (core.mem.drop_glue x.blob)
      { ok := fun _ v1 => ∀ v', Buf.Stays (Buf.foot v [.mut x.data]) v1 v' → Buf.Bufs v' hs →
          Buf.Keeps (Buf.foot v hs) v v' → Buf.Unmoved hs v v' →
          Buf.CellsOut (Buf.foot v [.mut x.data]) v v' → Q.ok () v'
        panic := Q.panic
        crash := Q.crash
        div := Q.div } v) :
    wp (core.mem.drop_glue x) Q v := by
  rw [drop_glue_blob] at h
  rw [drop_glue_wrapper, wp_bind]
  refine wp_mono (wp_and_wpd h (wpd_within (noCell_stable v.cells) (noCell_close _) rfl))
    ?_ (fun hp => hp.1) (fun _ hp => hp.1) (fun hp => hp.1)
  rintro _ v1 ⟨hq, hc⟩
  show wp (core.mem.drop_glue x.data).erase Q v1
  rw [wp_erase]
  obtain ⟨hb1, hu1⟩ := Buf.frame hb (Buf.keeps_of_cells hc)
  refine wp_mono (Buf.wp_and (Buf.drop_mut hb1) (Buf.drop_mut_stays x.data _ hb1))
    (fun _ v' hv => ?_) (fun hp => hp.1.elim) (fun _ hp => hp.1.elim) (fun hp => hp.1.elim)
  obtain ⟨⟨hb', hk', hu'⟩, hst⟩ := hv
  have hfoot : ∀ l : List Buf.Handle, Buf.foot v1 l = Buf.foot v l :=
    fun _ => Buf.foot_of_cells hc
  rw [hfoot] at hst hk'
  exact hq v' hst hb' ⟨Nat.le_trans (by rw [hc]; exact Nat.le_refl _) hk'.1, fun i hi' => by
      rw [hk'.2 i hi', hc]⟩ (fun y hy => (hu' y hy).trans (hu1 y (List.mem_cons_of_mem _ hy)))
    ((Buf.CellsOut.of_cells hc).trans (Buf.CellsOut.of_stays hst) fun _ _ h => h)

end Commonware.Proofs.Metadata.Real
