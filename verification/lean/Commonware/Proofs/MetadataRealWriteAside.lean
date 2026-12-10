import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.MetadataRealWriteFirst
import Commonware.Proofs.MetadataRealWriteOver
import Commonware.Proofs.MetadataRealWriteSliceLaws
import Commonware.Std.BufferLawsAlways

/-!
# The rewrite path of `write_next_version` through the buffer laws

The rewrite path builds the new copy in a buffer. The generated `iobuf` keeps its bytes in
the world, so every buffer call passes through worlds of its own. Here each call is crossed by
its law and its companion (`wpv_buf`, `Std/BufferLawsAlways.lean`), and the requests of the
plan are owed in the world the buffer calls leave.

```text
 bb38 (rewrite)   len, capacity, take and clear or with_capacity     bb38_re_laws
 bb209            put version, per entry put key and value,          bb209_laws
                  as_ref, put checksum, freeze
                  clone, write_at, the requests of the plan,         write_at_laws,
                  IoBufMut::from and the seal                        from_seal
```

A world the buffer calls leave is `Aside hs w w1`: nothing but cells and the oracle position
changed, and the handles `hs` the caller holds are valid with their cells and bytes.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue Commonware.Buf
open commonware_storage.metadata.storage (Inner Wrapper Info)
open commonware_runtime.iobuf.buf (IoBufMut IoBuf)
open Commonware.Std (beBytes crc32)
open Commonware.Std.Collections (find putEntry)

/-! ## The buffers of a live idle handle -/

/-- The buffers of the copies of a live idle handle are valid with the target one first, and
the target one is shorter than `2^64` bytes. -/
theorem LiveIdle.tgt_buf {s : Store} {w : World} (hl : LiveIdle s w) :
    Bufs w [.mut (copy s._0 (tgt s._0)).data, .mut (copy s._0 (cur s._0)).data] ∧
      len (copy s._0 (tgt s._0)).data < 2 ^ 64 := by
  have hb : Bufs w [.mut (copy s._0 0).data, .mut (copy s._0 1).data] := hl.shows.bufs
  have hc := hl.valid.cursor
  refine ⟨?_, by
    rw [← hl.shows.size (tgt_lt hc)]
    exact Nat.lt_trans (hl.valid.size _ (tgt_lt hc)) (by decide)⟩
  rcases (by unfold tgt; omega :
      (cur s._0 = 0 ∧ tgt s._0 = 1) ∨ (cur s._0 = 1 ∧ tgt s._0 = 0))
    with ⟨h0, h1⟩ | ⟨h1, h0⟩
  · rw [h0, h1]; exact Buf.perm hb (List.Perm.swap _ _ _)
  · rw [h0, h1]; exact hb

/-! ## The second loop and the frozen copy -/

/-- Closes the error exit of a request: the residual goes to `bb440`, which releases the frozen
copy and returns the residual with the handle as it is. -/
local macro "err_exit " hw:ident hErr:ident hca:ident hT:ident : tactic =>
  `(tactic| (
    simp only [Post.bindV_ok, branch_err, residual_err, pure_bind, wpv_pure, bb440_eq,
      bind_assoc] at $hw:ident ⊢
    exact $hErr _ _ ($hw).1 $hca $hT ($hw).2 fun _ h => h))

/--
The rewrite from the second loop on (storage.rs:527-585), with its buffer calls crossed by the
laws. The block puts the version, the entries and the checksum into `buf`, freezes it, sends the
requests of the plan from the world the buffer calls leave, and seals the target copy.

Premises: those of `bb209_spec`, with `buf` a valid handle with the others `hs`, no
readable byte and room for the new copy. `w` is aside from the world `w0` of the call. `V` is
kept by `Stays fp` for every `fp` and holds in `w`. `Q` accepts a crash in every world that
differs from `w0` only in the cells of the copies' buffers. The plan is owed in every world aside
from `w0` where `V` holds.

* Ok, Err, panic, crash, divergence: as the plan says (`commitPost fr s Q`). The buffer calls add
  none: every put fits the capacity. Every put is a fixed-width encoding, so each slice is far
  below the `2^63` bytes `Buf.put_slice` asks: the 8-byte version and the 4-byte checksum
  (`beBytes_size`), the 8-byte key (`encKey_size`) and the 9-byte value (`encVal_size`).
-/
theorem bb209_laws {lent : List (InnerS → M Unit)} {s s2 : InnerS} {w0 : World} {fr : List Handle}
    (hv : Valid w0 s) (hsm : Small s)
    (hq : s.state.pending = none) (hm : Mid s s2)
    (hmod : (wat s2.state.blobs (tgt s)).modified = ⟨[]⟩) {t : Usize}
    (ht : t.val.toNat = tgt s) (pipelined : Bool) {L : Lengths}
    (hL : L.entries = s.map.entries.map fun e => (e.1, (⟨⟨0⟩, ⟨9⟩⟩ : Info)))
    (old : Usize) {buf : IoBufMut} {V : World → Prop}
    {Q : Post (RRes SyncHandle × InnerS)} {w : World}
    (hk0 : view w0 (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)))
    {td : IoBufMut} (htd : (wat s2.state.blobs (tgt s)).data = td)
    (hb : Bufs w (.mut buf :: .mut td :: .mut (copy s (cur s)).data :: fr)) (hvis : len buf = 0)
    (hlim : 12 + 17 * s.map.entries.length ≤ cap buf)
    (ha : Aside (bufsOf s) (.mut (copy s (cur s)).data :: fr) w0 w)
    (hbF : FootFrom (foot w0 (bufsOf s)) w0 w [.mut buf])
    (htdF : FootFrom (foot w0 (bufsOf s)) w0 w [.mut td])
    (hVs : BufStable V) (hV : V w) (hcr : ∀ w1, Stays (foot w0 (bufsOf s)) w0 w1 → Q.crash w1)
    (h : ∀ w1, Aside (bufsOf s) (.mut (copy s (cur s)).data :: fr) w0 w1 → V w1 →
      if (newBytes s).size < old.val.toNat
      then wpv V (shrinkOps (copy s (tgt s)).blob (newBytes s) pipelined)
        (commitPost fr w0 s Q) w1
      else wpv V (wholeOps (copy s (tgt s)).blob (newBytes s) pipelined)
        (commitPost fr w0 s Q) w1) :
    wpv V (Piece.bb209 lent pipelined s.state.next_version t L old buf s2) Q w := by
  let hs : List Handle := (.mut (copy s (cur s)).data :: fr)
  have hc := hv.cursor
  have ht2 : t.val.toNat < s2.state.blobs.size := by rw [ht, hm.two]; exact tgt_lt hc
  have hsm' : s.map.entries.length ≤ 240 := hsm
  obtain ⟨a0, hv0⟩ := Option.isSome_iff_exists.mp (view_isSome hb)
  have ha0 : a0 = #[] := Array.eq_empty_of_size_eq_zero ((view_size hb hv0).trans hvis)
  subst ha0
  have h8 : (beBytes 8 s.state.next_version.toNat).size = 8 := beBytes_size _ _

  -- The version.
  unfold Piece.bb209
  simp only [put_u64_eq, bind_assoc, pure_bind, hm.map, map_into_iter]
  refine wpv_buf (wp_and (Buf.put_slice _ hb (by rw [h8]; decide))
    (put_fresh _ hb (by rw [h8]; decide)))
    (put_always _ _ hb) (hVs _ _) hV ?_
    (fun hp => absurd hp.1 (by rw [hvis, h8]; omega)) (fun _ h => h.1.elim) (fun h => h.1.elim)
  rintro ⟨⟨⟩, b1⟩ w1 ⟨⟨hb1, hv1, hl1, hc1, hf1, hu1⟩, hfb1⟩ hst1 hV1
  rw [hv0] at hv1
  simp only [Option.map_some, Array.empty_append] at hv1

  -- The loop under its invariant.
  refine wpv_rustLoop_variant
    (fun (st : LoopSt) w' => pipelined = st.1 ∧ s.state.next_version = st.2.1 ∧
      t = st.2.2.1 ∧ old = st.2.2.2.2.1 ∧ s2 = st.2.2.2.2.2.2.2 ∧ V w' ∧ Aside (bufsOf s) hs w0 w' ∧
      ∃ done : List KV, s.map.entries = done ++ st.2.2.2.2.2.2.1.rest ∧
        Bufs w' (.mut st.2.2.2.2.2.1 :: .mut td :: hs) ∧
        view w' (.mut st.2.2.2.2.2.1) =
          some (beBytes 8 s.state.next_version.toNat ++ encBody done) ∧
        len st.2.2.2.2.2.1 = 8 + 17 * done.length ∧ cap st.2.2.2.2.2.1 = cap buf ∧
        LensAt done.length s.map.entries st.2.2.2.1.entries ∧
        FootFrom (foot w0 (bufsOf s)) w0 w' [.mut st.2.2.2.2.2.1] ∧
        FootFrom (foot w0 (bufsOf s)) w0 w' [.mut td])
    (fun st _ => st.2.2.2.2.2.2.1.rest.length) ?_
    ⟨rfl, rfl, rfl, rfl, rfl, hV1, ha.step hbF hst1 (bufs_drop2 hb1) (keeps_tail hf1), [], rfl,
      hb1, by simp only [encBody, Array.append_empty]; exact hv1, by simp [hl1, hvis, h8], hc1,
      by rw [hL]; exact lensAt_zero _, hbF.trans ha.len hfb1,
      footFrom_step htdF (Buf.forget hb) hf1⟩
  rintro ⟨p, nv, t', L', old', b, ⟨rest⟩, s2'⟩ w'
    ⟨rfl, rfl, rfl, rfl, rfl, hVw, haw, done, hes, hbw, hvw, hlw, hcw, hLens, hFw, hTw⟩
  simp only [iter_next, pure_bind] at hes hLens hbw hvw hlw hcw ⊢
  cases rest with
  | cons e rest =>
    -- One more entry: the key, the offset of the value, the value.
    have hlen : s.map.entries.length = done.length + (rest.length + 1) := by
      rw [hes, List.length_append, List.length_cons]
    have he : s.map.entries[done.length]? = some e := by
      rw [hes, List.getElem?_append_right (Nat.le_refl _), Nat.sub_self]; rfl
    simp only [List.head?_cons, List.tail_cons, write_key, bind_assoc, pure_bind]
    refine wpv_buf (wp_and (Buf.put_slice _ hbw (by rw [encKey_size]; decide))
      (put_fresh _ hbw (by rw [encKey_size]; decide)))
      (put_always _ _ hbw) (hVs _ _) hVw ?_
      (fun hp => absurd hp.1 (by rw [hlw, hcw, encKey_size]; omega)) (fun _ h => h.1.elim)
      (fun h => h.1.elim)
    rintro ⟨⟨⟩, b2⟩ w2 ⟨⟨hb2, hv2, hl2, hc2, hf2, hu2⟩, hfb2⟩ hst2 hV2
    have ha2 := haw.step hFw hst2 (bufs_drop2 hb2) (keeps_tail hf2)
    have hT2 := footFrom_step hTw (Buf.forget hbw) hf2
    have hF2 : FootFrom (foot w0 (bufsOf s)) w0 w2 [.mut b2] := hFw.trans haw.len hfb2
    rw [hvw] at hv2
    simp only [Option.map_some] at hv2
    have hl2' : len b2 = 16 + 17 * done.length := by rw [hl2, hlw, encKey_size]; omega
    have h1 : (#[8] : Bytes).size = 1 := rfl
    have h8v : (beBytes 8 e.2._0.toNat).size = 8 := beBytes_size _ _
    simp only [get_mut_eq, hLens.cur he, core.option.Option.expect, mut_len'_eq, hl2', pure_bind,
      write_val_slice, bind_assoc]

    -- The value: its length byte, then its eight bytes.
    refine wpv_buf (wp_and (Buf.put_slice _ hb2 (by rw [h1]; decide))
      (put_fresh _ hb2 (by rw [h1]; decide)))
      (put_always _ _ hb2) (hVs _ _) hV2 ?_
      (fun hp => absurd hp.1 (by rw [hl2', hc2, hcw, h1]; omega))
      (fun _ h => h.1.elim) (fun h => h.1.elim)
    rintro ⟨⟨⟩, b3⟩ w3 ⟨⟨hb3, hv3, hl3, hc3, hf3, hu3⟩, hfb3⟩ hst3 hV3
    have ha3 := ha2.step hF2 hst3 (bufs_drop2 hb3) (keeps_tail hf3)
    have hT3 := footFrom_step hT2 (Buf.forget hb2) hf3
    have hF3 : FootFrom (foot w0 (bufsOf s)) w0 w3 [.mut b3] := hF2.trans ha2.len hfb3
    rw [hv2] at hv3
    simp only [Option.map_some] at hv3
    refine wpv_buf (wp_and (Buf.put_slice _ hb3 (by rw [h8v]; decide))
      (put_fresh _ hb3 (by rw [h8v]; decide)))
      (put_always _ _ hb3) (hVs _ _) hV3 ?_
      (fun hp => absurd hp.1 (by rw [hl3, hl2', hc3, hc2, hcw, h1, h8v]; omega))
      (fun _ h => h.1.elim) (fun h => h.1.elim)
    rintro ⟨⟨⟩, b4⟩ w4 ⟨⟨hb4, hv4, hl4, hc4, hf4, hu4⟩, hfb4⟩ hst4 hV4
    rw [hv3] at hv4
    simp only [Option.map_some] at hv4
    simp only [wpv_pure, Post.loop_ok_inl]
    refine ⟨⟨⟨trivial, trivial, trivial, trivial, trivial, hV4,
      ha3.step hF3 hst4 (bufs_drop2 hb4) (keeps_tail hf4), done ++ [e], ?_, hb4, ?_, ?_,
      by rw [hc4, hc3, hc2, hcw], ?_, hF3.trans ha3.len hfb4,
      footFrom_step hT3 (Buf.forget hb3) hf4⟩, Nat.lt_succ_self _⟩, hV4⟩
    · rw [hes, List.append_assoc]; rfl
    · rw [hv4, encBody_snoc, encVal]; simp only [Array.append_assoc]
    · rw [hl4, hl3, hl2', h1, h8v, List.length_append, List.length_singleton]; omega
    · rw [List.length_append]; exact hLens.step hv.sorted he
  | nil =>
    -- The checksum and the frozen bytes: exactly the new copy.
    obtain rfl : done = s.map.entries := by rw [hes, List.append_nil]
    have hsize : (newBytes s).size < 2 ^ 64 := by
      unfold newBytes; rw [encCopy_size]; unfold Small at hsm; omega
    simp only [List.head?_nil]
    refine wpv_buf (Laws.as_ref_full hbw hvw) (as_ref_always _ hbw) (hVs _ _) hVw ?_
      (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
    rintro r w4 ⟨rfl, rfl⟩ - -
    simp only [commonware_cryptography.crc32.Crc32.checksum_eq, put_u32_eq, bind_assoc,
      pure_bind]
    refine wpv_buf (wp_and (Buf.put_slice _ hbw (by rw [beBytes_size]; decide))
      (put_fresh _ hbw (by rw [beBytes_size]; decide)))
      (put_always _ _ hbw) (hVs _ _) hVw ?_
      (fun hp => absurd hp.1 (by rw [hlw, hcw, beBytes_size]; omega)) (fun _ h => h.1.elim)
      (fun h => h.1.elim)
    rintro ⟨⟨⟩, b5⟩ w5 ⟨⟨hb5, hv5, -, -, hf5, hu5⟩, hfb5⟩ hst5 hV5
    have ha5 := haw.step hFw hst5 (bufs_drop2 hb5) (keeps_tail hf5)
    have hT5 := footFrom_step hTw (Buf.forget hbw) hf5
    have hF5 : FootFrom (foot w0 (bufsOf s)) w0 w5 [.mut b5] := hFw.trans haw.len hfb5
    rw [hvw] at hv5
    simp only [Option.map_some] at hv5
    have hnb : beBytes 8 s.state.next_version.toNat ++ encBody s.map.entries ++
        beBytes 4 (crc32 (beBytes 8 s.state.next_version.toNat ++
          encBody s.map.entries)).toNat = newBytes s := rfl
    rw [hnb] at hv5
    refine wpv_buf (wp_and (Laws.freeze_full hb5 hv5) (freeze_fresh _ _ hb5)) (freeze_always _ hb5)
      (hVs _ _) hV5 ?_ (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
    rintro y w6 ⟨⟨hb6, hv6, hf6, hu6⟩, hfy⟩ hst6 hV6

    -- The requests of the plan, from a world aside from the call, then the seal.
    have hbl : blen y = (newBytes s).size := by
      obtain ⟨a, ha', has⟩ := buf_view hb6
      rw [hv6] at ha'
      rw [← has, ← Option.some.inj ha']
    simp only [buf_len'_eq, hbl, lt_len hsize, pure_bind]
    have ha6 : Aside (bufsOf s) hs w0 w6 := ha5.step hF5 hst6 (bufs_drop2 hb6) (keeps_tail hf6)
    have hT6 := footFrom_step hT5 (Buf.forget hb5) hf6
    have hy6 : FootFrom (foot w0 (bufsOf s)) w0 w6 [.buf y] := hF5.trans ha5.len hfy
    have hk6 : view w6 (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)) := by
      rw [ha6.unmoved _ (List.mem_cons_self ..)]; exact hk0
    have hcr6 : ∀ w', Stays (foot w6 [.buf y]) w6 w' → Q.crash w' :=
      fun w' hst => hcr w' (ha6.stays.step hy6 hst)
    have hblob : (wat s2.state.blobs t.val.toNat).blob = (copy s (tgt s)).blob := by
      rw [ht]; exact hm.blob
    have hmod' : (wat s2.state.blobs t.val.toNat).modified = ⟨[]⟩ := by rw [ht]; exact hmod
    -- What every exit of the requests needs.
    have hOk : ∀ (w7 : World) (sy : Option SyncHandle) (w' : World),
        (keepBufs (commitPost fr w0 s Q) (.buf y :: .mut td :: hs) w7).ok (.Ok sy) w' →
        view w7 (.buf y) = some (newBytes s) →
        view w7 (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)) →
        CellsAt s fr (.buf y) w0 w7 → FootFrom (foot w0 (bufsOf s)) w0 w7 [.mut td] → V w' →
        wpv V (core.convert.From.«from» (Self := IoBufMut) y >>= fun m =>
          core.mem.drop_glue (wat s2.state.blobs t.val.toNat).data >>= fun _ =>
          pure (.Ok (handleOf sy), sealed s2 s.state.next_version t.val.toNat L' m sy)) Q w' := by
      rintro w7 sy w' ⟨hQ, hb', hu', -, hc'⟩ hy7 hk7 hca7 hT7 hV'
      have hu2 : Unmoved hs w7 w' :=
        fun x hx => hu' x (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hx))
      rw [ht, htd]
      exact from_seal hv hsm hq hm hLens.done sy hb'
        (by rw [hu' _ (List.mem_cons_self ..)]; exact hy7)
        (by rw [hu2 _ (List.mem_cons_self ..)]; exact hk7)
        (hca7.cells hc' hu2) (fun c hcm => hT7 c (by rwa [Buf.foot_of_cells hc'] at hcm))
        hVs hV' hQ
    have hErr : ∀ {w7 : World} (e : commonware_runtime.Error) (w' : World) {β : Type} {a : β}
        {Q' : Post β},
        (keepBufs (commitPost fr w0 s Q) (.buf y :: .mut td :: hs) w7).ok (.Err e) w' →
        CellsAt s fr (.buf y) w0 w7 → FootFrom (foot w0 (bufsOf s)) w0 w7 [.mut td] → V w' →
        (∀ w'', Q.ok (.Err e, s2) w'' → Q'.ok a w'') →
        wpv V (core.mem.drop_glue y >>= fun _ => pure a) Q' w' :=
      fun _ _ _ _ _ hw hca7 hT7 hV' hQ' => wpv_drop_buf_ret hw.2.1 hVs hV'
        fun w'' hst hb'' hsp hu'' => hQ' w'' (err_exit_of hv hm htd hT7 hca7 hw hst hb'' hsp hu'')
    -- The plan in a world the clone and the write call leave.
    have hplan : ∀ w7, Aside [.buf y] (.mut td :: hs) w6 w7 →
        FootFrom (foot w6 [.buf y]) w6 w7 [.buf y] → V w7 →
        (if (newBytes s).size < old.val.toNat
        then wpv V (shrinkOps (copy s (tgt s)).blob (newBytes s) pipelined)
          (commitPost fr w0 s Q) w7
        else wpv V (wholeOps (copy s (tgt s)).blob (newBytes s) pipelined)
          (commitPost fr w0 s Q) w7) ∧
        view w7 (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)) ∧
        CellsAt s fr (.buf y) w0 w7 ∧ FootFrom (foot w0 (bufsOf s)) w0 w7 [.mut td] :=
      fun w7 ha7 hf7 hV7 => ⟨h w7 (ha6.trans hy6 ha7.tail) hV7,
        by rw [ha7.unmoved _ (List.mem_cons_of_mem _ (List.mem_cons_self ..))]; exact hk6,
        CellsAt.of_aside (ha6.trans hy6 ha7.tail) (hy6.trans ha6.len hf7),
        footFrom_spared hT6 (ha7.spared.mono fun _ hx => by
            rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..)
          (bufs_left (hs := [_]) ha7.bufs0)⟩
    cases pipelined with
    | true =>
      by_cases hsh : (newBytes s).size < old.val.toNat
      · -- Pipelined and shrinking: write, resize, start_sync.
        simp only [ite_true, index_wrap ht2, dont_cache_eq, pure_bind, hblob, hsh, decide_true]
        refine write_at_laws_owing hb6 hv6 hVs hV6 hcr6 fun w7 ha7 hb7 hy7 hf7 hV7 => ?_
        obtain ⟨h7, hk7, hca7, hT7⟩ := hplan w7 ha7 hf7 hV7
        rw [ite_eq_left hsh] at h7
        have h8 := wpv_noCell (noCell_shrinkOps _ _ _) h7 hb7
        simp only [shrinkOps, wpv_bind, syncBit_dont_cache] at h8 ⊢
        refine wpv_mono_v h8 ?_ id (fun _ => id) id
        intro r w1 hw _
        cases r with
        | Err e => err_exit hw hErr hca7 hT7
        | Ok u =>
          simp only [wpv_withDrops, Post.bindV_ok, branch_ok, pure_bind, sblob_resize, toU64_eq,
            wpv_bind] at hw ⊢
          refine wpv_mono_v hw ?_ id (fun _ => id) id
          intro r w2 hw _
          cases r with
          | Err e => err_exit hw hErr hca7 hT7
          | Ok u =>
            simp only [wpv_withDrops, Post.bindV_ok, branch_ok, pure_bind,
              bb282_eq _ _ _ _ _ ht2 hmod', syncOps, ite_true, wpv_bind, hblob, bind_assoc] at hw ⊢
            refine wpv_mono_v hw ?_ id (fun _ => id) id
            intro hd w3 hw _
            simp only [Post.bindV_ok, wpv_pure] at hw ⊢
            simpa only [bind_assoc, pure_bind] using
              wpv_exit _ (hOk _ _ _ hw.1 hy7 hk7 hca7 hT7 hw.2)
      · -- Pipelined, not shrinking: write, start_sync.
        simp only [ite_true, index_wrap ht2, dont_cache_eq, pure_bind, hblob, hsh, decide_false,
          Bool.false_eq_true, ite_false]
        refine write_at_laws_owing hb6 hv6 hVs hV6 hcr6 fun w7 ha7 hb7 hy7 hf7 hV7 => ?_
        obtain ⟨h7, hk7, hca7, hT7⟩ := hplan w7 ha7 hf7 hV7
        rw [ite_eq_right hsh] at h7
        have h8 := wpv_noCell (noCell_wholeOps _ _ _) h7 hb7
        simp only [wholeOps, wpv_bind, Bool.not_true, syncBit_dont_cache] at h8 ⊢
        refine wpv_mono_v h8 ?_ id (fun _ => id) id
        intro r w1 hw _
        cases r with
        | Err e => err_exit hw hErr hca7 hT7
        | Ok u =>
          simp only [wpv_withDrops, Post.bindV_ok, branch_ok, pure_bind,
            bb282_eq _ _ _ _ _ ht2 hmod', syncOps, ite_true, wpv_bind, hblob, bind_assoc] at hw ⊢
          refine wpv_mono_v hw ?_ id (fun _ => id) id
          intro hd w2 hw _
          simp only [Post.bindV_ok, wpv_pure] at hw ⊢
          simpa only [bind_assoc, pure_bind] using wpv_exit _ (hOk _ _ _ hw.1 hy7 hk7 hca7 hT7 hw.2)
    | false =>
      by_cases hsh : (newBytes s).size < old.val.toNat
      · -- Not pipelined and shrinking: write, resize, sync.
        simp only [Bool.false_eq_true, ite_false, index_wrap ht2, dont_cache_eq, pure_bind,
          hblob, hsh, decide_true, ite_true]
        refine write_at_laws_owing hb6 hv6 hVs hV6 hcr6 fun w7 ha7 hb7 hy7 hf7 hV7 => ?_
        obtain ⟨h7, hk7, hca7, hT7⟩ := hplan w7 ha7 hf7 hV7
        rw [ite_eq_left hsh] at h7
        have h8 := wpv_noCell (noCell_shrinkOps _ _ _) h7 hb7
        simp only [shrinkOps, wpv_bind, syncBit_dont_cache] at h8 ⊢
        refine wpv_mono_v h8 ?_ id (fun _ => id) id
        intro r w1 hw _
        cases r with
        | Err e => err_exit hw hErr hca7 hT7
        | Ok u =>
          simp only [wpv_withDrops, Post.bindV_ok, branch_ok, pure_bind, sblob_resize, toU64_eq,
            wpv_bind] at hw ⊢
          refine wpv_mono_v hw ?_ id (fun _ => id) id
          intro r w2 hw _
          cases r with
          | Err e => err_exit hw hErr hca7 hT7
          | Ok u =>
            simp only [wpv_withDrops, Post.bindV_ok, branch_ok, pure_bind, sblob_sync, wpv_bind,
              Bool.false_eq_true, ite_false] at hw ⊢
            refine wpv_mono_v hw ?_ id (fun _ => id) id
            intro r w3 hw _
            cases r with
            | Err e => err_exit hw hErr hca7 hT7
            | Ok u =>
              simp only [Post.bindV_ok, branch_ok, pure_bind, wpv_pure,
                bb405_eq _ _ _ _ _ _ ht2 hmod'] at hw ⊢
              simpa only [bind_assoc, pure_bind] using
                wpv_exit _ (hOk _ _ _ hw.1 hy7 hk7 hca7 hT7 hw.2)
      · -- Not pipelined, not shrinking: one write with the SYNC option.
        simp only [Bool.false_eq_true, ite_false, index_wrap ht2, sync_eq, dont_cache_eq,
          bitor_eq, pure_bind, hblob, hsh, decide_false]
        refine write_at_laws_owing hb6 hv6 hVs hV6 hcr6 fun w7 ha7 hb7 hy7 hf7 hV7 => ?_
        obtain ⟨h7, hk7, hca7, hT7⟩ := hplan w7 ha7 hf7 hV7
        rw [ite_eq_right hsh] at h7
        have h8 := wpv_noCell (noCell_wholeOps _ _ _) h7 hb7
        simp only [wholeOps, wpv_bind, Bool.not_false, syncBit_sync] at h8 ⊢
        refine wpv_mono_v h8 ?_ id (fun _ => id) id
        intro r w1 hw _
        cases r with
        | Err e => err_exit hw hErr hca7 hT7
        | Ok u =>
          simp only [Post.bindV_ok, branch_ok, pure_bind, wpv_pure, syncOps, Bool.false_eq_true,
            ite_false, bb405_eq _ _ _ _ _ _ ht2 hmod'] at hw ⊢
          simpa only [bind_assoc, pure_bind] using wpv_exit _ (hOk _ _ _ hw.1 hy7 hk7 hca7 hT7 hw.2)

/-! ## The first loop and the buffer of the new copy -/

/--
The rewrite path up to the second loop (storage.rs:502-526), with its buffer calls crossed by
the laws: the modified set is cleared, the first loop sizes the new copy, and the buffer of the
target copy is taken and cleared when its capacity suffices, else a new one is made. Then
`bb209_laws`.

Premises: those of `bb38_re_spec`, the buffer of the target copy valid with the
others `hs` and shorter than `2^64` bytes, `V` kept by `Stays fp` for every `fp` and true in
`w`, a crash accepted in every world that differs from `w` only in the cells of the copies'
buffers, and the plan in every world aside from `w` where `V` holds.

* Ok, Err, panic, crash, divergence: as the plan says (`commitPost fr s Q`). The buffer calls add
  none: `with_capacity` cannot panic, as the new length is at most `12 + 17 * 240`.
-/
theorem bb38_re_laws {lent : List (InnerS → M Unit)} {s s1 : InnerS} {w : World} {fr : List Handle}
    (hv : Valid w s) (hsm : Small s)
    (hq : s.state.pending = none) (hm : Mid s s1) {t : Usize} (ht : t.val.toNat = tgt s)
    (pipelined : Bool) (hdata : (wat s1.state.blobs (tgt s)).data = (copy s (tgt s)).data)
    {V : World → Prop} {Q : Post (RRes SyncHandle × InnerS)}
    (hb : Bufs w (.mut (copy s (tgt s)).data :: .mut (copy s (cur s)).data :: fr))
    (hk : view w (.mut (copy s (cur s)).data) = some (copiesOf w s (cur s)))
    (hlen : len (copy s (tgt s)).data < 2 ^ 64) (hVs : BufStable V) (hV : V w)
    (hcr : ∀ w1, Stays (foot w (bufsOf s)) w w1 → Q.crash w1)
    (h : ∀ w1, Aside (bufsOf s) (.mut (copy s (cur s)).data :: fr) w w1 → V w1 →
      if (newBytes s).size < len (copy s (tgt s)).data
      then wpv V (shrinkOps (copy s (tgt s)).blob (newBytes s) pipelined)
        (commitPost fr w s Q) w1
      else wpv V (wholeOps (copy s (tgt s)).blob (newBytes s) pipelined)
        (commitPost fr w s Q) w1) :
    wpv V (Piece.bb38 lent pipelined s.state.next_version t false s1) Q w := by
  let hs : List Handle := (.mut (copy s (cur s)).data :: fr)
  have hc := hv.cursor
  have hsmall : s.map.entries.length ≤ 240 := hsm
  have hmap : s1.map = s.map := hm.map
  have ht1 : t.val.toNat < s1.state.blobs.size := by rw [ht, hm.two]; exact tgt_lt hc
  have hm2 : Mid s (cleared s1 (tgt s)) := hm.set hc _ hm.blob
  have ht2 : t.val.toNat < (cleared s1 (tgt s)).state.blobs.size := by
    rw [ht, hm2.two]; exact tgt_lt hc
  have hw2 : wat (cleared s1 (tgt s)).state.blobs t.val.toNat =
      { (wat s1.state.blobs (tgt s)) with modified := ⟨[]⟩ } := by
    rw [ht]; exact wat_set_self (hm.two ▸ tgt_lt hc) _
  have hbF0 : FootFrom (foot w (bufsOf s)) w w [.mut (copy s (tgt s)).data] :=
    FootFrom.sub fun _ hx => by
      rw [List.mem_singleton] at hx; subst hx; exact mem_bufsOf (tgt_lt hc)
  generalize (copy s (tgt s)).data = b at hdata h hb hlen hbF0
  have hb0 : Bufs w hs := Buf.forget hb
  have h12 : Usize.add 8 4 = pure ⟨(12 : Nat).toUInt64⟩ := by
    rw [usize_add _ _ (by decide)]; rfl
  unfold Piece.bb38
  simp only [Bool.false_eq_true, ite_false, index_wrap ht1, set_wrap ht1, pure_bind,
    alloc.collections.btree.set.BTreeSet.clear_eq, alloc.collections.btree.map.BTreeMap.len,
    std.collections.hash.map.HashMap_RandomState_Global.with_capacity,
    core.iter.traits.collect.IntoIterator.into_iter, h12]
  rw [ht]
  refine wpv_rustLoop_variant
    (fun st w' => w' = w ∧ ∃ (j : Nat) (ndl : Usize) (L : Lengths),
      st = (pipelined, s.state.next_version, t, L, ndl, ⟨s1.map.entries.drop j⟩,
        cleared s1 (tgt s)) ∧
      ndl.val.toNat = 12 + 17 * j ∧ j ≤ s1.map.entries.length ∧
      L.entries = (s1.map.entries.take j).map zeroInfo)
    (fun st _ => st.2.2.2.2.2.1.rest.length) ?_ ⟨rfl, 0, _, _, rfl, rfl, Nat.zero_le _, rfl⟩
  rintro _ w' ⟨rfl, j, ndl, L, rfl, hndl, hj, hL⟩
  cases hdrop : s1.map.entries.drop j with
  | nil =>
    have hjn : j = s1.map.entries.length := by
      have := List.drop_eq_nil_iff.mp hdrop; omega
    have hLn : L.entries = s.map.entries.map zeroInfo := by
      rw [hL, hjn, List.take_length, hmap]
    rw [hmap] at hjn
    have hold : (⟨(len b).toUInt64⟩ : Usize).val.toNat = len b := toNat_toUInt64 hlen
    have hplan : ∀ w1, Aside (bufsOf s) hs w' w1 → V w1 →
        if (newBytes s).size < (⟨(len b).toUInt64⟩ : Usize).val.toNat
        then wpv V (shrinkOps (copy s (tgt s)).blob (newBytes s) pipelined)
          (commitPost fr w' s Q) w1
        else wpv V (wholeOps (copy s (tgt s)).blob (newBytes s) pipelined)
          (commitPost fr w' s Q) w1 := by
      rw [hold]; exact h
    simp only [core.iter.traits.iterator.Iterator.next, List.head?_nil, pure_bind,
      index_wrap ht2, set_wrap ht2, hw2, hdata, mut_len'_eq, capacity_eq]
    cases hge : Usize.ge ⟨(cap b).toUInt64⟩ ndl with
    | true =>
      -- The buffer of the target copy has room: take it and clear it.
      have hlim : 12 + 17 * s.map.entries.length ≤ cap b := by
        have h1 : (ndl.val.toNat : Int) ≤ (((cap b).toUInt64).toNat : Int) := by
          have := hge
          simp only [Usize.ge, RInt.ge, decide_eq_true_eq] at this
          exact this
        have h2 : ((cap b).toUInt64).toNat = cap b % 2 ^ 64 := UInt64.toNat_ofNat'
        have h3 := Nat.mod_le (cap b) (2 ^ 64)
        omega
      simp only [ite_true, core.mem.take, bind_assoc, pure_bind]
      refine wpv_buf (wp_and (default_mut hb) (default_mut_fresh _)) (default_mut_always hb)
        (hVs _ _) hV ?_ (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
      rintro d w1 ⟨⟨hb1, -, -, hf1, hu1⟩, hdF⟩ hst hV1
      have hbt := truncTo_ok 0 (Buf.perm hb1 (List.Perm.swap _ _ _))
      have ha1 : Aside (bufsOf s) hs w' w1 :=
        (Aside.refl hb0).step (FootFrom.nil _ _ _) hst (Buf.forget hb1) (Buf.keeps_tail hf1)
      have hbF1 : FootFrom (foot w' (bufsOf s)) w' w1 [.mut (truncTo b 0)] :=
        (hbF0.keeps (keeps_mono hf1 (foot_mono fun _ hx => by
          rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..))
          (bufs_left (hs := [_]) hb)).trans ha1.len
          (truncTo_fresh b 0 w1)
      simp only [clear_eq, pure_bind]
      rw [ht]
      have hm3 := hm2.set hc
        { (wat s1.state.blobs (tgt s)) with modified := ⟨[]⟩, data := d } hm.blob
      exact wpv_exit _ (bb209_laws hv hsm hq hm3
        (congrArg (·.modified) (wat_set_self (hm2.two ▸ tgt_lt hc) _)) ht pipelined hLn _ hk
        (congrArg (·.data) (wat_set_self (hm2.two ▸ tgt_lt hc) _))
        hbt.1 (by rw [truncTo_len]; exact Nat.min_zero _) (by rw [truncTo_cap]; exact hlim) ha1
        hbF1 ((FootFrom.nil _ _ _).trans (Nat.le_refl _) hdF) hVs hV1 hcr hplan)
    | false =>
      -- Too small: a new buffer with the capacity of the new copy.
      have hcap : ndl.val.toNat < 2 ^ 63 := by omega
      simp only [Bool.false_eq_true, ite_false]
      refine wpv_buf (wp_and (with_capacity ndl hb) (with_capacity_fresh ndl _))
        (with_capacity_always ndl hb) (hVs _ _) hV ?_
        (fun h => absurd hcap h.1) (fun _ h => h.1.elim) (fun h => h.1.elim)
      rintro d w1 ⟨⟨hb1, hd0, hdc, -, hf1, hu1⟩, hdF⟩ hst hV1
      have htd : (wat (cleared s1 (tgt s)).state.blobs (tgt s)).data = b := by
        have h2 := hw2
        rw [ht] at h2
        rw [h2]
        exact hdata
      exact wpv_exit _ (bb209_laws hv hsm hq hm2
        (congrArg (·.modified) (wat_set_self (hm.two ▸ tgt_lt hc) _)) ht pipelined hLn _ hk htd
        hb1 hd0 (by rw [hdc]; omega)
        ((Aside.refl hb0).step (FootFrom.nil _ _ _) hst (bufs_drop2 hb1) (keeps_tail hf1))
        (hdF.widen fun c hc => by rw [foot_nil] at hc; exact absurd hc List.not_mem_nil)
        (footFrom_step hbF0 hb hf1) hVs hV1 hcr hplan)
  | cons e rest =>
    have hjl : j < s1.map.entries.length := by
      rcases Nat.lt_or_ge j s1.map.entries.length with h1 | h1
      · exact h1
      · rw [List.drop_eq_nil_iff.mpr h1] at hdrop; cases hdrop
    have hej : s1.map.entries[j]? = some e := by
      rw [← List.head?_drop, hdrop]; rfl
    have hrest : rest = s1.map.entries.drop (j + 1) := by
      rw [← List.tail_drop, hdrop]; rfl
    have h17 : Usize.add (8 : Usize) ⟨9⟩ = pure ⟨(17 : Nat).toUInt64⟩ := by
      rw [usize_add _ _ (by decide)]; rfl
    obtain ⟨ndl', hadd, hndl'⟩ : ∃ ndl' : Usize,
        Usize.add ndl ⟨(17 : Nat).toUInt64⟩ = pure ndl' ∧
        ndl'.val.toNat = 12 + 17 * (j + 1) := by
      have h1 : (⟨(17 : Nat).toUInt64⟩ : Usize).val.toNat = 17 := rfl
      rw [hmap] at hjl
      refine ⟨_, usize_add _ _ (by rw [h1, hndl]; omega), ?_⟩
      rw [h1, hndl]
      show ((12 + 17 * j + 17).toUInt64).toNat = _
      rw [toNat_toUInt64 (by omega)]; omega
    simp only [core.iter.traits.iterator.Iterator.next, List.head?_cons, List.tail_cons,
      pure_bind, encode_size_key, encode_size_val, clone_key_eq,
      Info.new, std.collections.hash.map.HashMap.insert_eq, h17, hadd, wpv_pure, Post.loop_ok_inl]
    rw [hrest]
    refine ⟨⟨⟨trivial, j + 1, _, _, rfl, hndl', hjl, ?_⟩, ?_⟩, hV⟩
    · show (putEntry e.1 _ L.entries).2 = _
      rw [hL, putEntry_new _ _ (by
        intro x hx
        obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx
        exact take_keys_ne (hmap ▸ hv.sorted) hej y hy)]
      rw [List.take_add_one, hej, List.map_append]
      rfl
    · rw [← hrest]; exact Nat.lt_succ_self _

/-- The commit after a key change (storage.rs:397-399, 419-422, 502-585), with the buffer calls
of the rewrite path crossed by the laws. Premises and outcomes: as `bb38_re_laws`. -/
theorem bb13_re_laws {lent : List (InnerS → M Unit)} {s : InnerS} {w : World} {fr : List Handle}
    (hv : Valid w s) (hsm : Small s)
    (hq : s.state.pending = none) (hks : ¬keyStable s) (pipelined : Bool) {tc : Usize}
    (htc : tc.val.toNat = tgt s) {nnv : U64}
    (hn : nnv.toNat = s.state.next_version.toNat + 1)
    {V : World → Prop} {Q : Post (RRes SyncHandle × InnerS)}
    (hb : Bufs w (.mut (copy s (tgt s)).data :: .mut (copy s (cur s)).data :: fr))
    (hk : view w (.mut (copy s (cur s)).data) = some (copiesOf w s (cur s)))
    (hlen : len (copy s (tgt s)).data < 2 ^ 64) (hVs : BufStable V) (hV : V w)
    (hcr : ∀ w1, Stays (foot w (bufsOf s)) w w1 → Q.crash w1)
    (h : ∀ w1, Aside (bufsOf s) (.mut (copy s (cur s)).data :: fr) w w1 → V w1 →
      if (newBytes s).size < len (copy s (tgt s)).data
      then wpv V (shrinkOps (copy s (tgt s)).blob (newBytes s) pipelined)
        (commitPost fr w s Q) w1
      else wpv V (wholeOps (copy s (tgt s)).blob (newBytes s) pipelined)
        (commitPost fr w s Q) w1) :
    wpv V (Piece.bb13 lent pipelined s.state.next_version s.state.key_order_changed
      (copy s (cur s)).version nnv tc s) Q w := by
  have hc := hv.cursor
  have hlt2 : Usize.lt tc 2 = true := usize_lt_two (htc ▸ tgt_lt hc)
  have hlt : U64.lt s.state.key_order_changed (copy s (cur s)).version = false :=
    u64_lt_false hks
  unfold Piece.bb13
  simp only [hlt2, massert, ite_true, pure_bind, hlt, Bool.false_eq_true, ite_false]
  exact bb38_re_laws hv hsm hq (mid_start htc hn hv.two) htc pipelined rfl hb hk hlen hVs hV
    hcr h

end Commonware.Proofs.Metadata.Real
