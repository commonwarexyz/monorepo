import Commonware.LawProof.DropMut
import Commonware.LawProof.CloneLawAlways

/-!
# `drop_mut_always` over the generated `IoBufMut::drop`

The drop frees cells whose numbers the code reads from memory: the native block of a record word
is read from the record. A static walk cannot name it, so the run is cut where the record is
read (`always_bind_eq` with the read's `wp` equation), and the rest is walked with the cells it
writes known.

```text
 word        reads                            then writes              walked as
 null        none                             none                     pure
 descriptor  the block (p.sub)                the block                BufIn [a]
 record      the count field, the count,      the native block a,      cuts at the reads,
             the record (three times)         then the record r        then BufIn [a, r]
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## A pointer offset backwards keeps its allocation -/

/-- `p.sub(n)` returns the pointer at offset `o - n` of the same allocation, or does not
return. -/
theorem sub_bind_into {β : Type} (a bs s o n : Nat) (f : Raw.Ptr → M β) :
    Raw.sub (.into a bs s o) n >>= f =
      Raw.sub (.into a bs s o) n >>= fun _ => f (.into a bs s (o - n)) := by
  unfold Raw.sub
  split
  · next h => subst h; rfl
  · show (Raw.load a >>= fun x => if x.live && n ≤ o then pure _ else M.ub) >>= f = _
    rw [bind_assoc, bind_assoc]
    congr 1; funext x
    split <;> rfl

theorem within_sub_bind_into {A : Eff → Prop} {β : Type} {a bs s o n : Nat}
    {f : Raw.Ptr → M β} (hsub : (Raw.sub (.into a bs s o) n).Within A)
    (hf : (f (.into a bs s (o - n))).Within A) : (Raw.sub (.into a bs s o) n >>= f).Within A := by
  rw [sub_bind_into]; exact hsub.bind fun _ => hf

macro_rules | `(tactic| within_leaf) => `(tactic| apply within_sub_bind_into)

/-- `dealloc` of a pointer into allocation `a` writes only cell `a`. -/
theorem dealloc_in (a b s o : Nat) (l : Layout) :
    (Raw.dealloc (.into a b s o) l).Within (BufIn [a]) := by
  unfold Raw.dealloc
  split
  · next heq => cases heq; within_walk
  · exact M.within_ub

theorem dealloc_in_of {fp : List Nat} {a b s o : Nat} {l : Layout} (ha : a ∈ fp) :
    (Raw.dealloc (.into a b s o) l).Within (BufIn fp) :=
  M.Within.mono (fun _ => bufIn_one ha) (dealloc_in a b s o l)

macro_rules | `(tactic| within_leaf) => `(tactic| (apply dealloc_in_of; simp))

/-! ## The release, by owner word -/

/-- The drop of an `IoBufMut` passes through the worlds of its `release_unique` only. -/
theorem always_drop_glue_mut {b : IoBufMut} {V : World → Prop} {w : World}
    (h : (Owner.release_unique b.owner b.ptr b.cap).Always V w) :
    (core.marker.Destruct.drop_glue b).Always V w := by
  show (do let (_, _) ← IoBufMut.Drop.drop b; pure ()).Always V w
  unfold IoBufMut.Drop.drop
  simp only [bind_assoc, pure_bind]
  exact M.always_bind.mpr ⟨h, fun _ _ hr => M.always_pure.mpr (h.result_ok hr)⟩

section Generic

/-! The lemmas of this section hold for every destructor of owners, as the nested release inside
the drop of a share's owner runs with the one that reaches no owner. -/

variable [OD : OwnerDrops]

/-- With a descriptor word the generated `release_unique` writes only the view's block. -/
theorem release_desc_in {d a bb s o : Nat} {e : Usize} (hd : d % 2 = 1) (hd64 : d < 2 ^ 64) :
    (Owner.release_unique ⟨.addr d⟩ (.into a bb s o) e).Within (BufIn [a]) := by
  have hf : Descriptor.fields ⟨addrOf (.addr d)⟩ = pure (fieldsOf d) := by
    have := fields_eq d.toUInt64
    rwa [show d.toUInt64.toNat = d from UInt64.toNat_ofNat_of_lt' hd64] at this
  unfold Owner.release_unique
  simp only [descriptor_eq, Ptr.address, hd, ite_true, pure_bind, bind_pure]
  unfold Descriptor.release Descriptor.base Descriptor.layout
  simp only [hf, pure_bind, bind_assoc]
  within_walk

/-- With a record word whose record counts 1 and keeps a native block, the generated
`release_unique` passes only through worlds that keep every cell of `w` but the block and the
record. -/
theorem release_native_always {w : World} {fp : List Nat} {r b : Nat} {x : Alloc} {val : Val}
    {rg : Record} {lay : Layout} {a : Nat} {xa : Alloc} {p : Ptr} {e : Usize}
    (hx : allocOf w r = some x) (hl : x.live = true) (hb : x.base = b)
    (hc : x.content = .typed recordTag (some val))
    (hd : (Cell.dec val : Option Record) = some rg) (hev : b % 2 = 0) (hb0 : 0 < b)
    (hst : rg.storage = .Native (.into a xa.base lay.size 0) lay)
    (hcnt : cellAs (T := Usize) w rg.refs.id = some ⟨1⟩) (ha : a ∈ fp) (hr : r ∈ fp) :
    (Owner.release_unique ⟨.into r b 40 0⟩ p e).Always (Stays fp w) w := by
  have gf : ∀ Q' : Post (core.sync.atomic.Atomic Usize),
      wp (Ref.get (Ref.field (Ref.ofPtr (R := Record) RECORD_TAG (.into r b 40 0))
        fun v => v.refs)) Q' w = Q'.ok rg.refs w := fun Q' => by
    rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  have gr : ∀ Q' : Post Record,
      wp (Ref.get (Ref.ofPtr (R := Record) RECORD_TAG (.into r b 40 0))) Q' w =
        Q'.ok rg w := fun Q' => by
    rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  have hodd : ¬ (b + 0) % 2 = 1 := by omega
  have hnn : (b + 0 == 0) = false := by simp only [beq_eq_false_iff_ne]; omega
  have hle : Usize.le ⟨1⟩ 1 = true := by decide
  unfold Owner.release_unique
  simp only [descriptor_eq, Ptr.address, hodd, ite_false, pure_bind, bind_pure]
  unfold Owner.release_record
  simp only [Ptr.nonNull?, Ptr.isNull, Ptr.address, hnn, Bool.false_eq_true, ite_false,
    pure_bind, bind_pure]
  refine always_bind_eq (always_stays_read (by within_walk) _ _) gf ?_
  refine always_bind_eq (always_stays_read (by within_walk) _ _)
    (fun Q => wp_load_usize _ hcnt _ rfl Q) ?_
  simp only [hle, ite_true]
  refine always_bind_eq (always_stays_read (by within_walk) _ _) gr ?_
  simp only [hst]
  refine always_bind_eq (always_stays_read (by within_walk) _ _) gr ?_
  simp only [hst]
  have hin : ∀ c ∈ [a, r], c ∈ fp := by
    intro c hc'
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hc'
    rcases hc' with rfl | rfl
    · exact ha
    · exact hr
  exact always_stays_of_within (M.Within.mono (fun _ => bufIn_mono hin) (by within_walk))
    (stays_refl _ w)

end Generic

/-! ## The companion -/

/--
`drop_mut_always` of `Std/BufferLawsAlways.lean` over the generated `IoBufMut::drop`: every
world the drop passes through differs from the start only in the cells of `b`'s foot (the
view's block, the record), new cells and the oracle position.
Premise: `Bufs w (.mut b :: hs)`.
Outcomes: all. The drop returns (`drop_mut`), and every world before its return is such a world.
-/
theorem drop_mut_always {w : World} {hs : List Handle} (b : IoBufMut)
    (hb : Bufs w (.mut b :: hs)) :
    (core.marker.Destruct.drop_glue b).Always (Stays (foot w [.mut b]) w) w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hfoot : ∀ c, c ∈ footH D w (Handle.mut b).h → c ∈ foot w [.mut b] := by
    intro c hc
    simp only [foot, footOf, List.flatMap_cons, List.flatMap_nil, List.append_nil]
    exact hc
  refine always_drop_glue_mut ?_
  have hrep : repMut D (lessOf w g) b.ptr b.len.val.toNat b.cap.val.toNat b.owner._0 = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  have hall : ∀ a, allocOf (lessOf w g) a = allocOf w a := allocOf_cellsLess D w g.over
  have hmem : (Handle.mut b).h ∈ g.handles :=
    List.mem_map.mpr ⟨_, held_of_bufsAt hbg (List.mem_cons_self ..), rfl⟩
  obtain ⟨ptr, len, cap, ⟨word⟩⟩ := b
  match word, hrep, hbg, hmem, hfoot with
  | .addr 0, _, _, _, _ =>
    show (Owner.release_unique ⟨.addr 0⟩ ptr cap).Always _ w
    rw [release_unique_null]
    exact M.always_pure.mpr (stays_refl _ w)
  | .addr (d + 1), hrep, _, _, hfoot =>
    unfold repMut at hrep
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hrep
    obtain ⟨-, hrep⟩ := hrep
    match ptr, hrep, hfoot with
    | .into a bb s o, hrep, hfoot =>
      simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hrep
      obtain ⟨⟨⟨⟨⟨⟨hd, hd64⟩, -⟩, -⟩, -⟩, -⟩, -⟩ := hrep
      have ha := hfoot a (by simp [Handle.h, footH, allocId])
      exact always_stays_of_within
        (M.Within.mono (fun _ => bufIn_one ha) (release_desc_in hd hd64)) (stays_refl _ w)
    | .addr _, hrep, _ => simp at hrep
  | .into r rb rs ro, hrep, hbg, hmem, hfoot =>
    unfold repMut at hrep
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hrep
    obtain ⟨-, hrep⟩ := hrep
    split at hrep
    · rename_i r' refs base l hrec
      simp only [Bool.and_eq_true, beq_iff_eq] at hrep
      obtain ⟨hcnt, hnv⟩ := hrep
      have hrecw : recordAt D w (.into r rb rs ro) = some (r', ⟨refs, .native base l⟩) := by
        rw [← hrec, recordAt_shape hall]
      obtain ⟨b0, s0, x0, hwe, -, -, -, -, -, -, -, hb0, hev⟩ := recordAt_alloc hrecw
      obtain ⟨b1, x, val, rg, hwe', hx, hl, hb, hh, hy, hc, hd, hrefs, hst⟩ := record_val hrecw
      simp only [Ptr.into.injEq] at hwe hwe'
      obtain ⟨rfl, rfl, rfl, rfl⟩ := hwe'
      obtain ⟨-, rfl, -, -⟩ := hwe
      match base, ptr, hnv, hfoot with
      | .into a bb sz 0, .into a' bb' sz' o, hnv, hfoot =>
        unfold nativeView at hnv
        simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hnv
        obtain ⟨⟨⟨⟨⟨⟨⟨hblk, hsz⟩, ha⟩, hbb⟩, hss⟩, -⟩, -⟩, -⟩ := hnv
        subst ha hbb hss hsz
        obtain ⟨xa, bl, hxa, hla, hha, -, hbasea, hya, hza, -, hca, -, -⟩ := heapBlock_spec hblk
        rw [hall] at hxa
        have hraw : countAt w refs = some 1 := by
          have h1 := raw_count_mut hbg.1 hmem hrecw
          simp only at h1
          rw [h1]
          exact hcnt
        have hcnt' : cellAs (T := Usize) w rg.refs.id = some ⟨1⟩ := by
          rw [hrefs]
          unfold countAt at hraw
          cases hu : cellAs (T := Usize) w refs.id with
          | none => rw [hu] at hraw; cases hraw
          | some u =>
            rw [hu] at hraw
            simp only [Option.map_some, Option.some.injEq] at hraw
            rw [usize_ext (x := u) (y := ⟨1⟩) (by rw [hraw]; rfl)]
        have hst' : rg.storage = .Native (.into a' xa.base l.size 0) l := by
          rw [hbasea]
          cases hrs : rg.storage with
          | Native p' l' =>
            rw [hrs] at hst
            simp only [storageV, StorageV.native.injEq] at hst
            rw [hst.1, hst.2]
          | External _ => rw [hrs] at hst; simp [storageV] at hst
        have hev' : rb % 2 = 0 := hev
        have haf := hfoot a' (by simp [Handle.h, footH, allocId])
        refine release_native_always hx hl hb hc hd hev' hb0 hst' hcnt' haf (hfoot _ ?_)
        obtain ⟨-, hro, -⟩ := recordAt_spec hrecw
        simp only [Handle.h, footH, recordId, Option.toList_some, List.flatMap_cons,
          List.flatMap_nil, List.append_nil, List.mem_append]
        refine .inr (mem_recordFoot_of_cells ?_)
        unfold recordCells
        rw [hro]
        exact List.mem_cons_self ..
      | .into _ _ _ (_ + 1), _, hnv, _ => unfold nativeView at hnv; simp at hnv
      | .addr _, _, hnv, _ => unfold nativeView at hnv; simp at hnv
      | .into _ _ _ 0, .addr _, hnv, _ => unfold nativeView at hnv; simp at hnv
    · cases hrep

end Commonware.LawProof
