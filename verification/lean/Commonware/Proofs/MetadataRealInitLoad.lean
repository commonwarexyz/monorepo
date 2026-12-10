import Commonware.Proofs.AwaitMarks
import Commonware.Std.WrapperLaws
import Commonware.Proofs.MetadataRealInitHeld
import Commonware.Proofs.MetadataRealInitDecode

/-!
# `load` returns what `image` says

```text
 load(blob, len)      len = 0                      Valid, the empty wrapper, no request
                      read of len bytes fails      error, the blob is closed
                      image bytes = invalid        Invalid(blob)
                      image bytes = valid v raw    Valid(insertAll raw, wrapper with data = bytes)
                      image bytes = corrupt        error, the blob is closed
```

The blob is a held copy with bytes `bytes` and `len` is their length. The only requests are
the read and, on an error, the close: neither adds a crash state, and an Ok leaves the disk
as it was. The read hands back new buffer memory, which `load` coalesces and keeps in the
wrapper of a Valid copy, and releases on an Invalid exit. No cell that existed before changes,
and the buffer reaches only new cells, so handles of other owners stay valid next to it.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Wrapper Info Loaded)
open Commonware.Std (beBytes beValue crc32)

/-- What `load` returned for the blob `b` of a copy with bytes `bytes`, in world `w`: the
buffer of a Valid wrapper shows the bytes. They are shorter than 2^63: the read of the whole
copy returned Ok. -/
def LoadedAs (w : World) (b : Blob) (bytes : Bytes) (ld : LoadedS) : Prop :=
  match ld with
  | .Valid m wr => ∃ ver raw, image bytes = .valid ver raw ∧ m.entries = insertAll raw ∧
      wr.blob = b ∧ wr.version = ver ∧ wr.modified.items = [] ∧
      Buf.view w (.mut wr.data) = some bytes ∧ bytes.size < 2 ^ 63
  | .Invalid b' => image bytes = .invalid ∧ b' = b

/-- The buffer handles a result of `load` holds: the buffer of a Valid wrapper. -/
def loadOwn : core.result.Result LoadedS MError → List Buf.Handle
  | .Ok (.Valid _ wr) => [.mut wr.data]
  | _ => []

/-- The post of `load` from world `w`, next to the handles `hs` of other owners. An error is
the error of the read of the whole copy, which the read replied at the oracle answer of `w`, or
`Error::Corruption` for a copy whose checksum matches and whose entries do not decode. No
outcome adds a crash state, and the process dies only at the wait of the read (answer 1). Every
return changes no cell of `w`, and the buffer of a Valid wrapper is made of new cells and valid
with `hs`. -/
def loadPost (w : World) (hs : List Buf.Handle) (b : Blob) (bytes : Bytes) :
    Post (core.result.Result LoadedS MError) where
  ok r w' := Ready w' ∧ Calm w w' ∧ NamesKept w.disk w'.disk ∧
    Buf.Bufs w' (loadOwn r ++ hs) ∧ Buf.CellsOut [] w w' ∧ Buf.FootFrom [] w w' (loadOwn r) ∧
    match r with
    | .Ok ld => w'.disk = w.disk ∧ LoadedAs w' b bytes ld
    | .Err e =>
      (∃ re, e = .Runtime re ∧ w.tape w.pos ≠ 1 ∧
        ∃ e', (w.completion (.read b.id 0 bytes.size)).1 = .bytes (.Err e')) ∨
        (image bytes = .corrupt ∧ ∃ msg, e = .Corruption msg)
  crash w' := Calm w w' ∧ w.tape w.pos = 1

/-- The state of the decode loop. -/
abbrev LoopState := commonware_codec.codec.Read.Cfg V64 × SBlob ×
  commonware_runtime.iobuf.buf.IoBufMut × Array U8 × Usize × U64 × MapS ×
  std.collections.hash.map.HashMap U64 Info std.hash.random.RandomState alloc.alloc.Global ×
  Usize × (commonware_codec.error.Error → M MError) × Bool

/-- The decode loop after the entries `done` over the bytes `data` of the buffer `buf`: the
cursor is behind them, the map holds them, and the rest of the body decodes to the rest of
the entries. -/
def loadInv (w1 : World) (b : Blob) (buf : commonware_runtime.iobuf.buf.IoBufMut) (data : Bytes)
    (s : LoopState) (w' : World) : Prop :=
  w' = w1 ∧ ∃ (done : List KV) (lens : std.collections.hash.map.HashMap U64 Info
      std.hash.random.RandomState alloc.alloc.Global),
    s = ((), b, buf, data, ⟨(data.size - 4).toUInt64⟩,
      UInt64.ofNat (beValue (data.extract 0 8)), ⟨insertAll done⟩, lens,
      ⟨(8 + 17 * done.length).toUInt64⟩,
      Inner.load.closure_0.closure_0 (E := Storage) (K := U64) (V := V64), true) ∧
    8 + 17 * done.length ≤ data.size - 4 ∧
    (decBody (data.extract (8 + 17 * done.length) (data.size - 4))).map (done ++ ·) =
      decBody (data.extract 8 (data.size - 4))

variable {w : World} {part : String} {i : Nat} {b : Blob} {bytes : Bytes}

/-- A close followed by the return of `ret`, in every visited world. A close never crashes, so it
owes no crash clause. -/
theorem wpv_close_ret_quiet {α : Type} {V : World → Prop} {w1 : World} (hr1 : Ready w1)
    (ha : b.close.Always V w1) (ret : α) (Q : Post α)
    (hok : ∀ w', Ready w' → Calm w1 w' → NamesKept w1.disk w'.disk → w'.cells = w1.cells →
      Q.ok ret w') :
    wpv V (Blob.close b) (Q.bindV V fun _ => pure ret) w1 := by
  refine wpv_of_wp_v ha ?_
  rw [wp_close hr1.idle hr1.fresh]
  exact fun hv => by
    rw [Post.bindV_ok, wpv_pure]
    exact ⟨hok _ ⟨hr1.idle, hr1.fresh.closed _, (hr1.after (.close b.id)).wf⟩
      (calm_after_quiet hr1 (req := .close b.id) rfl)
      (namesKept_after w1 (req := .close b.id) fun _ _ h => nomatch h) rfl, hv⟩

/-- The read future of `load` keeps every fact `V` that `InitSteps` admits, in every world it passes
through: the request by the read field, the new buffer of the reply by the buffer field. -/
theorem readAtFut_always {V : World → Prop} {w0 : World} (hI : InitSteps V part w0)
    (hr : Ready w) (ho : OwnIdx part w.disk b.id) (hv : V w) (off : U64) (n : Usize) :
    (readAtFut b off n).Always V w := by
  unfold readAtFut
  have hrd := hI.read b off.toNat n.val.toNat w hr ho hv
  refine M.always_bind.mpr ⟨hrd, fun r w1 hres => ?_⟩
  have hv1 : V w1 := hrd.result_ok hres
  cases r with
  | Err e => exact M.always_pure.mpr hv1
  | Ok bytes =>
    simp only [readRes]
    have hy := (Buf.readOut_always bytes (readCapacity bytes) (Buf.bufs_nil w1)).mono
      fun w' h => hI.fresh _ w1 w' (fun c hc => by
        rw [Buf.foot_nil] at hc; exact absurd hc List.not_mem_nil) h hv1
    exact M.always_bind.mpr ⟨hy, fun _ w2 hres2 => M.always_pure.mpr (hy.result_ok hres2)⟩

/--
`load` on a held copy with bytes `bytes`, called with their length, next to valid handles
`hs` of other owners: it never panics and never diverges, and it returns what `image bytes`
says. Valid carries the version, the map of the stored entries and a wrapper whose buffer
shows the bytes. Invalid carries the blob. An error is the error of the read or
`Error::Corruption`. No return changes a cell of the world before, and the buffer of a Valid
wrapper is made of new cells and valid with `hs`. Every world the run passes through keeps
`V`, given that the cells of `w0` are cells of the world before. An Invalid or corrupt copy
releases the buffer: the generated drop of `IoBufMut`, used through the law `Buf.drop_mut`.
-/
theorem load_spec_v {V : World → Prop} {w0 : World} {hs : List Buf.Handle}
    (hI : InitSteps V part w0) (hr : Ready w) (hv : V w) (hh : Held w.disk part i b bytes)
    (hb : Buf.Bufs w hs) (h0 : w0.cells.length ≤ w.cells.length)
    (len : U64) (hlen : len.toNat = bytes.size) (idx : Usize) :
    wpv V (Inner.load.closure_0 (E := Storage) (K := U64) (V := V64) () idx b len)
      (loadPost w hs b bytes) w := by
  obtain ⟨f, hf, hvis, -⟩ := hh.handle
  have hne : w.disk.handle? b.id ≠ none := by rw [hf]; exact fun h => nomatch h
  unfold Inner.load.closure_0
  by_cases h0' : len = 0
  · subst h0'
    have hbe : bytes = #[] := Array.eq_empty_of_size_eq_zero (by rw [← hlen]; rfl)
    subst hbe
    simp only [M.onDrops_singleton, M.onDrop_pure_bind, wpv_onDrop, bind_assoc, pure_bind,
      Wrapper.empty,
      alloc.collections.btree.map.BTreeMap_Global.new,
      std.collections.hash.map.HashMap_RandomState_Global.new,
      alloc.collections.btree.set.BTreeSet_Global.new,
      core.mem.drop_glue_if, beq_self_eq_true, ite_true, Bool.false_eq_true, ite_false, wpv_bind,
      M.unwinding_pure]
    refine wpv_of_wp (wp_mono (M.wp_unwinding _ _ _ _ (by exact fun h => h.1.1.elim)
      (Buf.wp_and (Buf.wp_and (Buf.default_mut hb)
      (Buf.default_mut_stays w)) (Buf.default_mut_fresh w))) ?_ (fun h => h.1.1.elim)
      (fun _ h => h.1.1.elim) (fun h => h.1.1.elim))
      (hI.buf h0 (Buf.FootFrom.nil _ _ _) hv (Buf.default_mut_always hb))
    rintro d w' ⟨⟨⟨hb', hl0, -, -, -⟩, hst⟩, hfr⟩
    simp only [Buf.staysPost, Buf.freshPost] at hst hfr
    rw [Buf.foot_nil] at hst hfr
    obtain ⟨a, ha⟩ := Option.isSome_iff_exists.mp (Buf.mut_view hb').2.2
    have hsz := Buf.view_size hb' ha
    rw [hl0] at hsz
    have hae : a = #[] := Array.eq_empty_of_size_eq_zero hsz
    subst hae
    simp only [Post.bindV_ok, wpv_pure]
    exact ⟨⟨hr.stays hst, Calm.stays hst, by rw [hst.1]; exact NamesKept.refl _, hb',
      Buf.CellsOut.of_stays hst, hfr, hst.1, 0, [], image_empty, rfl, rfl, rfl, rfl, ha,
      by simp⟩,
      hI.fresh [] w w' (fun _ hc => absurd hc List.not_mem_nil) hst hv⟩
  · simp only [M.onDrops_singleton, M.withDrops_singleton, M.onDrop_pure_bind, wpv_onDrop,
      wpv_withDrop_bind, bind_assoc, pure_bind,
      core.mem.drop_glue_if, h0', beq_iff_eq, ite_false, core.convert.TryInto.try_into,
      core.convert.TryFrom.try_from, core.result.Result.expect,
      sblob_read_at_world, read_dont_cache]
    rw [wpv_bind]
    refine wpv_of_wp_v (readAtFut_always hI hr hh.own hv _ _) ?_
    have hq : (Request.read b.id (0 : U64).toNat
        (⟨len⟩ : Usize).val.toNat).leavesNothing = true := rfl
    have hr1 := hr.after (.read b.id (0 : U64).toNat (⟨len⟩ : Usize).val.toNat)
    have hc1 := calm_after_quiet hr hq
    have hd1 : (w.after (.read b.id (0 : U64).toNat (⟨len⟩ : Usize).val.toNat)).disk =
        w.disk := completion_read_disk _ _ _ _
    have hK1 : NamesKept w.disk
        (w.after (.read b.id (0 : U64).toNat (⟨len⟩ : Usize).val.toNat)).disk := by
      rw [hd1]; exact NamesKept.refl _
    refine Glue.wp_readAtFut hr.idle hr.fresh hne _ _ hb
      (fun ht => ⟨calm_cut_quiet hr hq, ht⟩) ?_ ?_
    · intro ht e hrep hv1
      have hcl : b.close.Always V
          (w.after (.read b.id (0 : U64).toNat (⟨len⟩ : Usize).val.toNat)) :=
        hI.close b _ hr1 (by rw [hd1]; exact hh.own) hv1
      simp only [core.ops.try_trait.Try.branch, pure_bind, wpv_bind,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, ite_true,
        Post.bindV_ok, from_runtime, drop_glue_blob]
      have hrep' : (w.completion (.read b.id 0 bytes.size)).1 = .bytes (.Err e) := by
        rw [← hlen]; exact hrep
      exact wpv_close_ret_quiet hr1 hcl _ _
        (fun w' h1 h2 h3 h4 => ⟨h1, hc1.trans h2, hK1.trans h3,
          (Buf.frame hb (Buf.keeps_of_cells h4)).1, Buf.CellsOut.of_cells h4,
          Buf.FootFrom.nil _ _ _, .inl ⟨_, rfl, ht, e, hrep'⟩⟩)
    · intro _ data hreply y w2 hb2 hview2 hst2 hx2 _ _ hv2
      have hdata : data = bytes := by
        obtain ⟨h1, -⟩ := completion_read_ok hf hreply
        rw [h1, hvis]
        show bytes.extract 0 (0 + len.toNat) = bytes
        rw [hlen, Nat.zero_add]
        simp
      subst hdata
      have hn : data.size < 2 ^ 64 := by rw [← hlen]; exact len.toNat_lt
      have hn63 : data.size < 2 ^ 63 := by
        have := completion_read_len hreply
        rw [← hlen]
        unfold bufMax at this
        exact Nat.lt_of_le_of_lt this (by decide)
      have hn0 : data.size ≠ 0 := by
        rw [← hlen]; intro hz; exact h0' (UInt64.toNat_inj.mp hz)
      have h12 : RInt.toInt (12 : Usize) = 12 := rfl

      -- The coalesce of the reply: one buffer of new cells that shows the bytes read.
      simp only [core.ops.try_trait.Try.branch, pure_bind, Post.bindV_ok, wpv_bind]
      have hnv : ∀ v, Buf.view w2 (.muts y) = some v → v.size < 2 ^ 63 := fun _ hv => by
        rw [hview2] at hv; cases hv; exact hn63
      refine wpv_of_wp (wp_mono (Buf.wp_and (Buf.wp_and (Buf.coalesce hb2 hnv)
        (Buf.coalesce_stays y w2 hb2)) (Buf.coalesce_fresh y w2 hb2)) ?_ (fun h => h.1.1.elim)
        (fun _ h => h.1.1.elim) (fun h => h.1.1.elim))
        (hI.buf h0 hx2 hv2 (Buf.coalesce_always y hb2))
      rintro buf w3 ⟨⟨⟨hb3, hview3, -, -⟩, hst3⟩, hfr3⟩
      simp only [Buf.staysPost, Buf.freshPost] at hst3 hfr3
      have hst13 := hst2.step hx2 hst3
      have hx13 := Buf.FootFrom.trans hx2 hst2.2.2.2.2.2.2.2.2.2.1 hfr3
      have hv3 : V w3 := hI.fresh _ w2 w3 (fun c hc => by
        rcases hx2 c hc with h1 | h1
        · exact absurd h1 List.not_mem_nil
        · exact Nat.le_trans h0 h1) hst3 hv2
      have hview3' : Buf.view w3 (.mut buf) = some data := hview3.trans hview2
      have hlenb : data.size = Buf.len buf := Buf.view_size hb3 hview3'
      have hr3 : Ready w3 := hr1.stays hst13
      have hc13 : Calm w w3 := hc1.trans (Calm.stays hst13)
      have hd3 : w3.disk = w.disk := hst13.1.trans hd1
      have hK3 : NamesKept w.disk w3.disk := by rw [hd3]; exact NamesKept.refl _
      have hco3 : Buf.CellsOut [] w w3 := by have h := Buf.CellsOut.of_stays hst13; exact h
      have hxw3 : Buf.FootFrom [] w w3 [.mut buf] := footFrom_cells hx13 rfl

      -- An Invalid exit releases the buffer. Its cells are new, so no cell of `w` changes.
      have hinv : image data = .invalid →
          wpv V (core.mem.drop_glue buf >>= fun _ => pure (.Ok (Loaded.Invalid b)))
            (loadPost w hs b data) w3 := fun himg =>
        Buf.wpv_buf (Buf.drop_mut hb3) (Buf.drop_mut_always buf hb3)
          (fun w4 w5 hs45 hv4 => hI.fresh _ w4 w5 (fun c hc => (hxw3 c hc).elim
            (fun h1 => absurd h1 List.not_mem_nil) (fun h1 => Nat.le_trans h0 h1)) hs45 hv4) hv3
          (fun _ w4 hp hst4 hv4 => by
            rw [wpv_pure]
            exact ⟨⟨hr3.stays hst4, hc13.trans (Calm.stays hst4), by rw [hst4.1]; exact hK3,
              hp.1, hco3.step hxw3 (Buf.CellsOut.of_stays hst4), Buf.FootFrom.nil _ _ _,
              hst4.1.trans hd3, himg, rfl⟩, hv4⟩)
          (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
      simp only [Post.bindV_ok, Buf.mut_len'_eq, ← hlenb, usize_add_8_4, pure_bind]
      by_cases hshort : data.size < 12
      · have hlt : Usize.lt ⟨data.size.toUInt64⟩ 12 = true := by
          show decide (RInt.toInt (⟨data.size.toUInt64⟩ : Usize) <
            RInt.toInt (12 : Usize)) = true
          rw [usize_toInt hn, h12]; exact decide_eq_true (by omega)
        simp only [hlt, ite_true, Bool.false_eq_true, ite_false, pure_bind]
        exact hinv ((image_invalid_iff _).mpr ⟨hn0, fun hv => by have := hv.1; omega⟩)
      · have hlt : Usize.lt ⟨data.size.toUInt64⟩ 12 = false := by
          show decide (RInt.toInt (⟨data.size.toUInt64⟩ : Usize) <
            RInt.toInt (12 : Usize)) = false
          rw [usize_toInt hn, h12]; exact decide_eq_false (by omega)
        simp only [hlt, Bool.false_eq_true, ite_false, pure_bind, wpv_bind]

        -- The bytes of the buffer, read in place.
        refine wpv_of_wp (wp_mono (Buf.as_ref hb3) ?_ (fun h => h.elim) (fun _ h => h.elim)
          (fun h => h.elim)) (hI.buf h0 hx13 hv3 (Buf.as_ref_always buf hb3))
        rintro a w4 ⟨hw4, ha⟩
        subst w4
        have ha' : data = a := Option.some.inj (hview3'.symm.trans ha)
        subst ha'
        have hci : (data.size - 4) < 2 ^ 64 := by omega
        have h4v : (4 : Usize).val.toNat = 4 := rfl
        have h8v : (8 : Usize).val.toNat = 8 := rfl
        have hsl : (data.extract (data.size - 4)).size = 4 := by
          rw [Array.size_extract]; omega
        have hs8 : (data.extract 0 8).size = 8 := by
          rw [Array.size_extract]; omega
        simp only [Post.bindV_ok, pure_bind,
          usize_sub_nat (c := 4) (4 : Usize) rfl (show 4 ≤ data.size by omega) hn,
          core.ops.index.Index.index, usize_val hci, core.array.try_from_slice, h4v, h8v,
          Nat.sub_le, ite_true, hsl, core.result.Result.unwrap, core.num.U32.from_be_bytes,
          commonware_cryptography.crc32.Crc32.checksum_eq, show 8 ≤ data.size by omega, hs8,
          core.num.U64.from_be_bytes]
        by_cases hcrc : UInt32.ofNat (beValue (data.extract (data.size - 4))) =
            crc32 (data.extract 0 (data.size - 4))
        · have hver : Verifies data := ⟨by omega, hcrc⟩
          simp only [hcrc, bne_self_eq_false, Bool.false_eq_true, ite_false]
          refine wpv_rustLoop_variant (loadInv w3 b buf data)
            (fun s _ => data.size - 4 - s.2.2.2.2.2.2.2.2.1.val.toNat) ?_
            ⟨rfl, [], _, rfl, by simp; omega, by simp⟩
          rintro s w' ⟨rfl, done, lens, rfl, hle, hdec⟩
          have hc64 : 8 + 17 * done.length < 2 ^ 64 := by omega
          dsimp only
          rw [usize_lt hc64 hci]
          have hci' : (data.size - 4).toUInt64.toNat = data.size - 4 := u64_toNat hci
          have hc' : (8 + 17 * done.length).toUInt64.toNat = 8 + 17 * done.length :=
            u64_toNat hc64
          -- A corrupt entry releases the buffer, then closes the blob.
          have hfail : ∀ (I : LoopState → World → Prop) (msg : alloc.string.String),
              decBody (data.extract 8 (data.size - 4)) = none →
              wpv V (do
                  core.mem.drop_glue buf
                  Blob.close b
                  pure (Sum.inr (.Err (.Corruption msg))))
                ((loadPost w hs b data).loop I) w' := fun I msg hnone => by
            have himg : image data = .corrupt := by
              unfold image
              rw [ite_eq_right hn0, ite_eq_left hver, hnone]
            refine Buf.wpv_buf (Buf.drop_mut hb3) (Buf.drop_mut_always buf hb3)
              (fun w4 w5 hs45 hv4 => hI.fresh _ w4 w5 (fun c hc => (hxw3 c hc).elim
                (fun h1 => absurd h1 List.not_mem_nil) (fun h1 => Nat.le_trans h0 h1)) hs45 hv4)
              hv3 (fun _ w4 hp hst4 hv4 => ?_) (fun h => h.elim) (fun _ h => h.elim)
              (fun h => h.elim)
            have hr4 : Ready w4 := hr3.stays hst4
            have hd4 : w4.disk = w.disk := hst4.1.trans hd3
            have hc14 : Calm w w4 := hc13.trans (Calm.stays hst4)
            have hK4 : NamesKept w.disk w4.disk := by rw [hd4]; exact NamesKept.refl _
            have hco4 : Buf.CellsOut [] w w4 := hco3.step hxw3 (Buf.CellsOut.of_stays hst4)
            have hcl4 : b.close.Always V w4 := hI.close b w4 hr4 (by rw [hd4]; exact hh.own) hv4
            rw [wpv_bind]
            exact wpv_close_ret_quiet hr4 hcl4 _ _
              (fun w'' h1 h2 h3 h4 => ⟨h1, hc14.trans h2, hK4.trans h3,
                (Buf.frame hp.1 (Buf.keeps_of_cells h4)).1,
                hco4.trans (Buf.CellsOut.of_cells h4) (fun _ _ h => h), Buf.FootFrom.nil _ _ _,
                .inr ⟨himg, _, rfl⟩⟩)
          by_cases hlt2 : 8 + 17 * done.length < data.size - 4
          · have hrange : 8 + 17 * done.length ≤ data.size - 4 ∧
                data.size - 4 ≤ data.size := ⟨hle, by omega⟩
            simp only [hlt2, decide_true, ite_true, hci', hc', hrange, and_self, pure_bind]
            have hslice : ∀ a, (data.extract a (data.size - 4)).size < 2 ^ 64 := fun a => by
              rw [Array.size_extract]; omega
            obtain ⟨x, hx, hx'⟩ :=
              read_key (data.extract (8 + 17 * done.length) (data.size - 4)) (hslice _)
            simp only [hx, pure_bind]
            have hstep := decBody_step data _ _ hlt2 (by omega : data.size - 4 ≤ data.size)
            by_cases h8 : 8 ≤ (data.extract (8 + 17 * done.length) (data.size - 4)).size
            · rw [ite_eq_left h8] at hx'
              have hs1 : (data.extract (8 + 17 * done.length) (data.size - 4)).size =
                  data.size - 4 - (8 + 17 * done.length) := by rw [Array.size_extract]; omega
              have hadd : 8 + 17 * done.length + 8 < 2 ^ 64 := by omega
              have hrange2 : 8 + 17 * done.length + 8 ≤ data.size - 4 ∧
                  data.size - 4 ≤ data.size := ⟨by omega, by omega⟩
              simp only [hx', core.result.Result.map_err, pure_bind, encode_size_key,
                usize_add_nat (c := 8) (8 : Usize) rfl hadd, usize_val hadd, hrange2,
                and_self, ite_true]
              refine wpv_bind_same (read_value_v (data.extract (8 + 17 * done.length + 8)
                (data.size - 4)) (hslice _) w' hv3) _ _ fun y hy' => ?_
              by_cases hv :
                  9 ≤ (data.extract (8 + 17 * done.length + 8) (data.size - 4)).size ∧
                  (data.extract (8 + 17 * done.length + 8) (data.size - 4)).getD 0 0 = 8
              · rw [ite_eq_left hv] at hy'
                have hs2 : (data.extract (8 + 17 * done.length + 8) (data.size - 4)).size =
                    data.size - 4 - (8 + 17 * done.length + 8) := by
                  rw [Array.size_extract]; omega
                have hadd2 : 8 + 17 * done.length + 8 + 9 < 2 ^ 64 := by omega
                simp only [hy', pure_bind, clone_key,
                  encode_size_val, Info.new, std.collections.hash.map.HashMap.insert_eq,
                  usize_add_nat (c := 9) (⟨9⟩ : Usize) rfl hadd2,
                  alloc.collections.btree.map.BTreeMap.insert_eq, drop_glue_old_value, wpv_pure,
                  Post.loop_ok_inl, usize_val hadd2]
                generalize hk : keyOf (data.extract (8 + 17 * done.length) (data.size - 4)) = k
                  at hstep ⊢
                generalize hvv :
                  valOf (data.extract (8 + 17 * done.length + 8) (data.size - 4)) = v at hstep ⊢
                have e1 : insertAll (done ++ [(k, v)]) =
                    (Std.Collections.insertEntry k v (insertAll done)).2 := by
                  simp [insertAll, List.foldl_append]
                have e2 : 8 + 17 * (done ++ [(k, v)]).length = 8 + 17 * done.length + 8 + 9 := by
                  simp only [List.length_append, List.length_singleton]; omega
                refine ⟨⟨⟨rfl, done ++ [(k, v)],
                  ⟨(Std.Collections.putEntry k
                    ⟨⟨(8 + 17 * done.length + 8).toUInt64⟩, ⟨9⟩⟩ lens.entries).2⟩,
                  ?_, ?_, ?_⟩, by omega⟩, hv3⟩
                · rw [e1, e2]
                · rw [e2]; omega
                · rw [e2, ← hdec, hstep, ite_eq_left ⟨h8, hv⟩, Option.map_map]
                  have e3 : 8 + 17 * done.length + 8 + 9 = 8 + 17 * done.length + 17 := by omega
                  rw [e3]
                  congr 1
                  funext rest
                  simp
              · rw [ite_eq_right hv] at hy'
                obtain ⟨e, he⟩ := hy'
                obtain ⟨m, hm⟩ := corrupt_pure e
                simp only [he, hm, pure_bind, residual_keep,
                  drop_key, drop_glue_lengths, drop_glue_map, drop_glue_blob]
                exact hfail _ m (by
                  rw [← hdec, hstep, ite_eq_right (fun h => hv ⟨h.2.1, h.2.2⟩)]; rfl)
            · rw [ite_eq_right h8] at hx'
              obtain ⟨e, he⟩ := hx'
              obtain ⟨m, hm⟩ := corrupt_pure e
              simp only [he, core.result.Result.map_err, hm, pure_bind, residual_keep,
                drop_glue_lengths, drop_glue_map, drop_glue_blob]
              exact hfail _ m (by rw [← hdec, hstep, ite_eq_right (fun h => h8 h.1)]; rfl)
          · have hc_eq : 8 + 17 * done.length = data.size - 4 := by omega
            simp only [hlt2, decide_false, Bool.false_eq_true, ite_false, Wrapper.new,
              alloc.collections.btree.set.BTreeSet_Global.new, pure_bind, wpv_pure,
              Post.loop_ok_inr]
            have hnil : decBody (data.extract (data.size - 4) (data.size - 4)) = some [] := by
              rw [decBody, ite_eq_left (by rw [Array.size_extract]; omega)]
            rw [hc_eq, hnil] at hdec
            have himg : image data = .valid (UInt64.ofNat (beValue (data.extract 0 8))) done := by
              unfold image
              rw [ite_eq_right hn0, ite_eq_left hver, ← hdec]
              simp
            exact ⟨⟨hr3, hc13, hK3, hb3, hco3, hxw3, hd3, _, done, himg, rfl, rfl, rfl, rfl,
              hview3', hn63⟩, hv3⟩
        · have hbne : (UInt32.ofNat (beValue (data.extract (data.size - 4))) !=
              crc32 (data.extract 0 (data.size - 4))) = true := by simpa using hcrc
          simp only [hbne, ite_true]
          exact hinv ((image_invalid_iff _).mpr ⟨hn0, fun hv => hcrc hv.2⟩)

end Commonware.Proofs.Metadata.Real
