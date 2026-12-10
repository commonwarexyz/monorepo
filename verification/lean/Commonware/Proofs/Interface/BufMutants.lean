import Commonware.Proofs.Interface.BufReal
import Commonware.Core.InterfaceGuard

/-!
# Wrong buffers have no instance of the buffer interface

Each wrong function below differs from the generated one in one public function, and has no
instance of `Buf.Spec` whatever the instance: from nothing held, the clauses build buffers with
the generated functions, and the clause of the wrong function then says other bytes or another
length than its run shows. The runs of the generated functions are known through `realSpec`.

```text
 wrong call          in place of                what it does               refused by
 copyDropsLast       IoBuf::copy_from_slice     copies all but the last    copy_spec
 lenZero             IoBuf::len                 returns 0                  len_spec
 emptyOneByte        Default for IoBufs         a list of one zero byte    empty_spec
 appendDropsSecond   IoBufs::append             drops the buffer           append_spec
 bufsLenZero         IoBufs::len                returns 0                  bufsLen_spec
```

`own_witness` meets the premises of the clauses at the generated functions: a list and a
buffer held together, built from nothing held.
-/

namespace Commonware.Proofs.Interface.Buf.Real

open Commonware
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-- The premises of the clauses hold at the generated functions: some instance at them (the one
of `BufReal.lean`) holds, from nothing held,
`copy_from_slice` of `[2]` and of `[1]`, then `From<IoBuf> for IoBufs` of the second, give a
list that stands for `[1]` and a buffer that stands for `[2]`, held together. -/
theorem own_witness : ∃ (sp : Spec realOps) (w : World) (b : IoBufs) (c : IoBuf),
    sp.Own [.bufs b #[1], .buf c #[2]] w := by
  obtain ⟨c, w1, h1, -⟩ := copy_both realSpec rfl (realSpec.own_nil World.init)
    (realSpec.own_nil World.init) #[2] (by decide)
  obtain ⟨b0, w2, h3, h4⟩ := copy_both realSpec rfl h1 h1 #[1] (by decide)
  obtain ⟨b, w3, h5, -⟩ := fromBuf_both realSpec rfl h3 h4
  exact ⟨realSpec, w3, b, c, h5⟩

/-! ## The wrong functions -/

/-- `IoBuf::copy_from_slice` that copies all bytes but the last. -/
noncomputable def copyDropsLast (d : Array U8) : M IoBuf := IoBuf.copy_from_slice d.pop

/-- `IoBuf::len` that returns 0. -/
def lenZero (_b : IoBuf) : M Usize := pure 0

/-- `Default for IoBufs` that returns a list of one zero byte. -/
noncomputable def emptyOneByte : M IoBufs := do
  let b ← IoBuf.copy_from_slice #[0]
  core.convert.From.«from» (Self := IoBufs) b

/-- `IoBufs::append` that drops the buffer and keeps the list as it was. -/
noncomputable def appendDropsSecond (b : IoBufs) (c : IoBuf) : M (Unit × IoBufs) := do
  core.marker.Destruct.drop_glue c
  pure ((), b)

/-- `IoBufs::len` that returns 0. -/
def bufsLenZero (_b : IoBufs) : M Usize := pure 0

/-- The generated functions with `copyDropsLast`. -/
noncomputable def copyDropsLastOps : Ops := { realOps with copyFromSlice := copyDropsLast }
/-- The generated functions with `lenZero`. -/
noncomputable def lenZeroOps : Ops := { realOps with len := lenZero }
/-- The generated functions with `emptyOneByte`. -/
noncomputable def emptyOneByteOps : Ops := { realOps with empty := emptyOneByte }
/-- The generated functions with `appendDropsSecond`. -/
noncomputable def appendDropsSecondOps : Ops := { realOps with append := appendDropsSecond }
/-- The generated functions with `bufsLenZero`. -/
noncomputable def bufsLenZeroOps : Ops := { realOps with bufsLen := bufsLenZero }

variable {ops : Ops}

/-- No instance accepts a `copy_from_slice` that drops the last byte: the copy of `[1, 2]`
shows `[1]`. -/
theorem copyDropsLast_no_spec (sp : Spec ops) (hops : ops = copyDropsLastOps) : False := by
  subst hops
  have a1 := sp.copy_spec [] World.init #[1, 2] (sp.own_nil _) (by decide)
  have a2 : wp (copyDropsLastOps.copyFromSlice #[1, 2])
      { ok := fun b w' => realSpec.Own [.buf b #[1]] w' } World.init :=
    realSpec.copy_spec [] World.init #[1] (realSpec.own_nil _) (by decide)
  obtain ⟨b, w', h1, h2⟩ := wp_both a1 a2
  have s1 : HoldsBuf b #[1, 2] w' := sp.own_shows _ _ _ h1 (List.mem_cons_self ..)
  have s2 : HoldsBuf b #[1] w' := realSpec.own_shows _ _ _ h2 (List.mem_cons_self ..)
  exact absurd (holdsBuf_unique s1 s2) (by decide)

/-- No instance accepts an `IoBuf::len` that returns 0: a buffer of one byte has length 1. -/
theorem lenZero_no_spec (sp : Spec ops) (hops : ops = lenZeroOps) : False := by
  subst hops
  obtain ⟨b, w', h1, -⟩ := copy_both sp rfl (sp.own_nil World.init)
    (realSpec.own_nil World.init) #[1] (by decide)
  obtain ⟨n, hn, hx⟩ := sp.len_spec [] w' b #[1] h1
  have h0 : (0 : Usize) = n := by
    have := congrArg (fun m => M.result m World.init) hn
    simpa [lenZeroOps, lenZero] using this
  subst h0
  exact absurd hx (by decide)

/-- No instance accepts a `Default for IoBufs` that returns a list of one byte. -/
theorem emptyOneByte_no_spec (sp : Spec ops) (hops : ops = emptyOneByteOps) : False := by
  subst hops
  have a1 := sp.empty_spec [] World.init (sp.own_nil _)
  have a2 : wp emptyOneByteOps.empty { ok := fun y w' => realSpec.Own [.bufs y #[0]] w' }
      World.init := by
    show wp emptyOneByte _ _
    unfold emptyOneByte
    rw [wp_bind]
    refine wp_mono (realSpec.copy_spec [] World.init #[0] (realSpec.own_nil _) (by decide))
      (fun b w1 h => ?_) id (fun _ h => h) id
    rw [Post.bind_ok]
    exact realSpec.fromBuf_spec [] w1 b #[0] h
  obtain ⟨y, w', h1, h2⟩ := wp_both a1 a2
  have s1 : Holds y #[] w' := sp.own_shows _ _ _ h1 (List.mem_cons_self ..)
  have s2 : Holds y #[0] w' := realSpec.own_shows _ _ _ h2 (List.mem_cons_self ..)
  exact absurd (holds_unique s1 s2) (by decide)

/-- No instance accepts an `IoBufs::append` that drops the buffer: the list of `[1]` with the
buffer of `[2]` appended still shows `[1]`. -/
theorem appendDropsSecond_no_spec (sp : Spec ops) (hops : ops = appendDropsSecondOps) : False := by
  subst hops
  obtain ⟨c, w1, h1, h2⟩ := copy_both sp rfl (sp.own_nil World.init)
    (realSpec.own_nil World.init) #[2] (by decide)
  obtain ⟨b0, w2, h3, h4⟩ := copy_both sp rfl h1 h2 #[1] (by decide)
  obtain ⟨b, w3, h5, h6⟩ := fromBuf_both sp rfl h3 h4
  have a1 := sp.append_spec [] w3 b c #[1] #[2] h5 (by decide)
  have a2 : wp (appendDropsSecondOps.append b c)
      { ok := fun r w' => r.2 = b ∧ realSpec.Own [.bufs b #[1]] w' } w3 := by
    show wp (appendDropsSecond b c) _ _
    unfold appendDropsSecond
    rw [wp_bind]
    have hp : realSpec.Own [.buf c #[2], .bufs b #[1]] w3 :=
      realSpec.own_perm _ _ _ h6 (List.Perm.swap _ _ _)
    refine wp_mono (realSpec.dropBuf_spec _ w3 c #[2] hp) (fun _ w4 h => ?_) id (fun _ h => h) id
    rw [Post.bind_ok, wp_pure]
    exact ⟨rfl, h⟩
  obtain ⟨r, w4, h7, hr, h8⟩ := wp_both a1 a2
  have s1 : Holds r.2 #[1, 2] w4 := sp.own_shows _ _ _ h7 (List.mem_cons_self ..)
  rw [hr] at s1
  have s2 : Holds b #[1] w4 := realSpec.own_shows _ _ _ h8 (List.mem_cons_self ..)
  exact absurd (holds_unique s1 s2) (by decide)

/-- No instance accepts an `IoBufs::len` that returns 0: a list of one byte has length 1. -/
theorem bufsLenZero_no_spec (sp : Spec ops) (hops : ops = bufsLenZeroOps) : False := by
  subst hops
  obtain ⟨b0, w1, h1, h2⟩ := copy_both sp rfl (sp.own_nil World.init)
    (realSpec.own_nil World.init) #[1] (by decide)
  obtain ⟨b, w2, h3, -⟩ := fromBuf_both sp rfl h1 h2
  have a1 := sp.bufsLen_spec [] w2 b #[1] h3
  simp only [bufsLenZeroOps, bufsLenZero, wp_pure] at a1
  exact absurd a1.1 (by decide)

end Commonware.Proofs.Interface.Buf.Real

/-! ## The statements of the buffer interface name no private code -/

#interface_statements
  Commonware.Proofs.Interface.Buf.Spec
  Commonware.Proofs.Interface.Buf.Real.realSpec
  Commonware.Proofs.Interface.Buf.Real.own_witness
  Commonware.Proofs.Interface.Buf.Real.copyDropsLast_no_spec
  Commonware.Proofs.Interface.Buf.Real.lenZero_no_spec
  Commonware.Proofs.Interface.Buf.Real.emptyOneByte_no_spec
  Commonware.Proofs.Interface.Buf.Real.appendDropsSecond_no_spec
  Commonware.Proofs.Interface.Buf.Real.bufsLenZero_no_spec
