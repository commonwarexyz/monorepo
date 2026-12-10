import Commonware.Proofs.HealthyRules
import Commonware.Proofs.MetadataRealWrite
import Commonware.Proofs.MetadataRealSync
import Commonware.Proofs.MetadataRealHealthy
import Commonware.Proofs.MetadataRealPubOps
import Commonware.Proofs.MetadataRealStart

/-!
# `Metadata::sync` on a healthy run

The safety lemmas of `write_next_version` (`writeRuleV` and the block lemmas of
`MetadataRealWrite*.lean`) owe the requests of a commit in every world aside from the world of
the call: the buffer calls before them draw base addresses, so those worlds sit at other oracle
positions. A healthy run (`M.Healthy`, `Runtime/Healthy.lean`) constrains only the answers the
run itself reads, so it says nothing about the requests from an arbitrary aside world. The
lemmas here are the healthy twins (`wph`) of the block lemmas, for both values of
`pipelined`: each crosses the same buffer calls by the same laws (`wph_buf`), and continues
from the world the run reaches.

```text
 block                     twin of           on a healthy run
 skip                      write_reduce      Ok with the ready handle, no request
 patch loop                bb13_over_laws    every modified value in place (wph_rustLoop)
 version, checksum, freeze bb38_over_laws    the frozen copy is the only handle (freeze_lone)
 clone, write              bb58_laws         the clone does not abort (clone_lone), write Ok
 the sync                  bb123_laws        pipelined: the issue of a sync, not awaited
 first loop, buffer        bb13_re_laws,     the lengths, then the buffer of the new copy
                           bb38_re_laws
 second loop, requests     bb209_laws        write SYNC, or write, resize, sync: each Ok.
                                             Pipelined: write, resize if shrinking, issue
 IoBufMut::from, seal      from_seal         buffer code: the safety lemma at V := True
```

The post `okWp false` asks Ok with the ready handle and no crash. A pipelined commit writes
without the SYNC option and issues a sync it does not await: `okWp true` asks Ok with the ready
handle and no kept completion, or with the handle of that ticket, which is still pending. Panic and
divergence are left to the safety lemma `sync_idle`: `okPost_of_wph` combines the two into the
clause `sync_ok` of `Spec` (`Interface/MetadataSpec.lean`). `put_sync` and `upsert_sync` are
`put` then `sync`.
-/


namespace Commonware.Proofs.Metadata.Real.Healthy

open Commonware Commonware.Runtime Commonware.Glue Commonware.Buf
open Commonware.Proofs.Healthy (wph_buf wph_rustLoop wph_exit wph_writeFut wph_resizeFut
  wph_syncFut clone_lone)
open commonware_storage.metadata.storage (Inner Wrapper Info Metadata)
open commonware_runtime.iobuf.buf (IoBufMut IoBuf)
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Std (beBytes crc32)
open Commonware.Std.Collections (find putEntry)

/-- What a commit leaves on a healthy run, by its flag `pipelined`. Not pipelined (the commit
of `sync`): Ok with the ready handle. Pipelined: Ok with the ready handle and no kept
completion, or with the handle of the sync it issued, which is still pending. Panic and
divergence are left to the safety lemmas. -/
def okWp (pl : Bool) : Post (RRes SyncHandle × InnerS) where
  ok x w := match pl with
    | false => x.1 = .Ok readyHandle
    | true => (x.1 = .Ok readyHandle ∧ x.2.state.pending = none) ∨
      ∃ t, x.1 = .Ok (syncHandle t) ∧ w.pending ≠ []
  panic := True
  crash _ := False
  div := True

/-- Buffer code keeps the pending requests. -/
theorem pending_stays {fp : List Nat} {w w' : World} (h : Stays fp w w') :
    w'.pending = w.pending :=
  h.2.1

/-- The world after the issue of a request has a pending request. -/
theorem issued_pending (v : World) (r : Request) : (issued v r).pending ≠ [] :=
  List.cons_ne_nil _ _

/-- `Blob::start_sync` awaited in an idle world, on a healthy run: the sync is issued, and what
follows runs with the handle of its ticket. -/
theorem wph_startSync {β : Type} {b : Blob} {k : SyncHandle → M β} {Q : Post β} {v : World}
    (hi : v.pending = []) (h : wph (k (syncHandle v.next)) Q (issued v (.sync b.id))) :
    wph (startSyncFut b >>= k) Q v :=
  wph_bind (wph_of_wp (by rw [wp_startSyncFut_idle hi]; exact h))

section requests

variable {s : Store} {w v : World} {ms : List Mutation}

/-- A nonempty write at offset 0 to the target blob during a commit, on a healthy run: Ok, and
the write is logged. No cell changes. -/
theorem write_h (hl : LiveIdle s w) (hc : Commit s w v ms) (bytes : Bytes)
    (hb : bytes.size ≠ 0) (hr : dataOffset + bytes.size ≤ fileMax) (sync : Bool)
    (Q : Post (RRes Unit))
    (hok : ∀ v', Commit s w v' (ms ++ [.write 0 bytes sync]) → v'.cells = v.cells →
      Q.ok (.Ok ()) v') :
    wph (writeFut (copy s._0 (tgt s._0)).blob 0 bytes sync) Q v := by
  obtain ⟨f, n, hf, hn, -, hh⟩ := hc.target hl
  refine wph_writeFut hc.idle hc.fresh hh (by simp [hn]) 0 bytes hb (by simpa using hr) sync Q
    fun v' hi hfr hd hcl => hok v' ⟨hi, hfr, ?_⟩ hcl
  rw [hd, hc.disk, logMuts_logMuts hf]
  rfl

/-- A resize of the target blob during a commit, on a healthy run: Ok, and the resize is
logged. No cell changes. -/
theorem resize_h (hl : LiveIdle s w) (hc : Commit s w v ms) (len : U64)
    (hr : len.toNat + dataOffset ≤ fileMax) (Q : Post (RRes Unit))
    (hok : ∀ v', Commit s w v' (ms ++ [.resize len.toNat]) → v'.cells = v.cells →
      Q.ok (.Ok ()) v') :
    wph (resizeFut (copy s._0 (tgt s._0)).blob len) Q v := by
  obtain ⟨f, n, hf, hn, -, hh⟩ := hc.target hl
  refine wph_resizeFut hc.idle hc.fresh hh len hr Q
    fun v' hi hfr hd hcl => hok v' ⟨hi, hfr, ?_⟩ hcl
  rw [hd, hc.disk, logMuts_logMuts hf]

/-- A sync of the target blob during a commit, on a healthy run: Ok. No cell changes. -/
theorem sync_h (hl : LiveIdle s w) (hc : Commit s w v ms) (Q : Post (RRes Unit))
    (hok : ∀ v', v'.cells = v.cells → Q.ok (.Ok ()) v') :
    wph (syncFut (copy s._0 (tgt s._0)).blob) Q v := by
  obtain ⟨f, n, hf, hn, -, hh⟩ := hc.target hl
  exact wph_syncFut hc.idle hc.fresh hh (by simp [hn]) Q fun v' _ _ _ hcl => hok v' hcl

end requests

/-- The clone of the written buffer and `Blob::write_at` of the clone, up to the write
request, on a healthy run: `write_at_laws` with the clone of a buffer that is the only handle
of its allocation, which never aborts (`clone_lone`). The write and what follows are owed in
the world the run reaches. -/
theorem write_at_h {β : Type} {b : Blob} {off : U64} {y : IoBuf}
    {hs : List Handle} {a : Bytes} {opts : commonware_runtime.WriteOptions} {k : RRes Unit → M β}
    {d : List (M Unit)} {Q : Post β} {w : World}
    (hb : Bufs w (.buf y :: hs)) (hy : view w (.buf y) = some a) (hlone : Lone w y)
    (h : ∀ w1, Aside [.buf y] hs w w1 → Bufs w1 (.buf y :: hs) → view w1 (.buf y) = some a →
      FootFrom (foot w [.buf y]) w w1 [.buf y] →
      wph (writeFut b off a (syncBit opts) >>= k) Q w1) :
    wph (core.clone.Clone.clone y >>= fun c =>
      commonware_runtime.Blob.write_at (Self := SBlob) b off c opts >>= fun f =>
        M.withDrops d (Future.await f) >>= k) Q w := by
  refine (wph_erase (m' := core.clone.Clone.clone y >>= fun c =>
      commonware_runtime.Blob.write_at (Self := SBlob) b off c opts >>= fun f =>
        Future.await f >>= k) (by simp only [M.erase_bind, M.erase_withDrops]) Q w).mpr ?_
  refine wph_buf (wp_and (wp_and (clone_lone hb hlone) (clone_fresh y w hb))
    (clone_foot y w hb)) (clone_always y hb) ?_ (fun h => h.1.1.elim) (fun _ h => h.1.1.elim)
    (fun h => h.1.1.elim)
  rintro c w1 ⟨⟨⟨hb1, hv1, hk1, hu1⟩, hc1⟩, hf1⟩ hst1
  rw [sblob_write_at_world, pure_bind]
  show wph ((core.convert.From.«from» (Self := IoBufs) c >>= fun io =>
    Buf.ioBytes io >>= fun bytes => writeFut b off bytes (syncBit opts)) >>= k) Q w1
  simp only [bind_assoc]
  refine wph_buf (buf_into_bufs hb1) (buf_into_bufs_always c hb1) ?_
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro io w2 ⟨hb2, hv2, hk2, hu2⟩ hst2
  refine wph_buf (ioBytes_spec hb2) (ioBytes_always hb2) ?_
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro bytes w3 ⟨rfl, hv3⟩ -
  have hba : bytes = a := by
    rw [hv2, hv1, hy] at hv3
    exact (Option.some.inj hv3).symm
  subst hba
  have hym : Handle.buf y ∈ Handle.buf y :: hs := List.mem_cons_self ..
  have ha1 : Aside [.buf y] hs w w1 :=
    (Aside.refl (Buf.forget hb)).spare (FootFrom.sub fun _ hx => hx) hst1
      (Buf.forget (Buf.perm hb1 (List.Perm.swap _ _ _))) hk1
      fun x hx => hu1 x (List.mem_cons_of_mem _ hx)
  refine h _ (ha1.step hc1 hst2 (Buf.forget (Buf.perm hb2 (List.Perm.swap _ _ _)))
    (keeps_tail hk2)) (Buf.forget hb2) ?_ (hf1.keeps (keeps_mono hk2 (foot_mono fun _ hx => by
      rw [List.mem_singleton] at hx; subst hx; exact hym))
      (bufs_left (hs := [_]) (Buf.forget hb1)))
  rw [hu2 _ hym, hu1 _ hym, hy]


/-- The write of the whole copy on a healthy run, then `bb123` and the seal. The twin of
`bb58_laws`: the clone of the frozen copy is the only handle of its allocation (`Lone`), so it
does not abort, and the write completes Ok. Not pipelined, the write has the SYNC option and the
handle is the ready one. Pipelined, the write has no SYNC option, the sync is issued and the
handle is the one of its ticket. -/
theorem bb58_h {lent : List (InnerS → M Unit)} {s s2 : InnerS} {w0 : World} {fr : List Handle}
    {pl : Bool}
    (hl : LiveIdle ⟨s⟩ w0) (hsm : Small s) (hm : Mid s s2) {t : Usize}
    (ht : t.val.toNat = tgt s)
    (hL : ∀ (i : Nat) (e : KV), s.map.entries[i]? = some e →
      find e.1 (wat s2.state.blobs (tgt s)).lengths.entries =
        some ⟨⟨(16 + 17 * i).toUInt64⟩, ⟨9⟩⟩)
    (opts : commonware_runtime.WriteOptions) (hopt : syncBit opts = !pl)
    {y : IoBuf} {td : IoBufMut} (htd : (wat s2.state.blobs (tgt s)).data = td)
    {w : World} (hb : Bufs w (.buf y :: .mut td :: .mut (copy s (cur s)).data :: fr))
    (hy : view w (.buf y) = some (newBytes s)) (hlone : Lone w y)
    (hk : view w (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)))
    (ha0 : Aside (bufsOf s) (.mut (copy s (cur s)).data :: fr) w0 w)
    (hyF : FootFrom (foot w0 (bufsOf s)) w0 w [.buf y])
    (htdF : FootFrom (foot w0 (bufsOf s)) w0 w [.mut td]) :
    wph (Piece.bb58 lent pl s.state.next_version t y true opts s2 true) (okWp pl) w := by
  have hv := hl.valid
  have hc := hv.cursor
  have ht2 : t.val.toNat < s2.state.blobs.size := by rw [ht, hm.two]; exact tgt_lt hc
  have hblob : (wat s2.state.blobs t.val.toNat).blob = (copy s (tgt s)).blob := by
    rw [ht]; exact hm.blob
  have hbound : dataOffset + (newBytes s).size ≤ fileMax := by
    have := newBytes_size s
    have h2 : s.map.entries.length ≤ 240 := hsm
    unfold dataOffset fileMax; omega
  unfold Piece.bb58
  simp only [index_wrap ht2, pure_bind, hblob]
  refine write_at_h hb hy hlone fun w1 ha hb1 hy1 hf1 => ?_
  have hg := ha0.trans hyF ha.tail
  have hca : CellsAt s fr (.buf y) w0 w1 := CellsAt.of_aside hg (hyF.trans ha0.len hf1)
  have htd1 : FootFrom (foot w0 (bufsOf s)) w0 w1 [.mut td] :=
    footFrom_spared htdF (ha.spared.mono fun _ hx => by
        rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..)
      (bufs_left (hs := [_]) ha.bufs0)
  rw [hopt]
  refine wph_bind (write_h hl (Commit.of_aside hl hg) (newBytes s) (newBytes_ne _) hbound (!pl) _
    fun v' hcv hcl => ?_)
  show wph _ (okWp pl) v'
  simp only [branch_ok, pure_bind]
  have hk1 : view w1 (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)) := by
    rw [ha.unmoved _ (List.mem_cons_of_mem _ (List.mem_cons_self ..))]; exact hk
  refine wph_of_wp (bb123_laws (V := fun _ => True) hv hsm hl.quiet hm ht hL pl hy1 hk1 htd
    htd1 hca (fun _ _ _ _ _ _ => trivial) ?_).wp
  cases pl with
  | false =>
    simp only [syncOps, Bool.false_eq_true, ite_false, wpv_pure]
    exact ⟨⟨fun _ _ _ _ _ _ _ _ _ => rfl, (Buf.frame hb1 (Buf.keeps_of_cells hcl)).1,
      (Buf.frame hb1 (Buf.keeps_of_cells hcl)).2, Buf.keeps_of_cells hcl, hcl⟩, trivial⟩
  | true =>
    -- The issue of the sync: it stays pending.
    refine ⟨?_, fun _ _ => trivial⟩
    simp only [syncOps, ite_true]
    rw [wp_bind, wp_startSyncFut_idle hcv.idle]
    simp only [Post.bind_ok, wp_pure]
    exact ⟨fun _ _ ⟨_, hst⟩ _ _ _ _ _ _ => .inr ⟨v'.next, rfl, by
        rw [pending_stays hst]; exact issued_pending _ _⟩,
      (Buf.frame hb1 (Buf.keeps_of_cells hcl)).1, (Buf.frame hb1 (Buf.keeps_of_cells hcl)).2,
      Buf.keeps_of_cells hcl, hcl⟩

/-- The overwrite path on a healthy run (storage.rs:425-454): the twin of `bb38_over_laws` for a
commit of either flag. The freeze gives the only handle of the allocation (`freeze_lone`).
Outcome: `okWp` of the flag, no crash. -/
theorem bb38_over_h {lent : List (InnerS → M Unit)} {s s1 : InnerS} {w0 : World}
    {fr : List Handle} {pl : Bool} (hl : LiveIdle ⟨s⟩ w0) (hsm : Small s)
    (hm : Mid s s1) {t : Usize} (ht : t.val.toNat = tgt s)
    {hd tl : Bytes} (h8 : hd.size = 8) (h4 : tl.size = 4)
    (hL : ∀ (i : Nat) (e : KV), s.map.entries[i]? = some e →
      find e.1 (wat s1.state.blobs (tgt s)).lengths.entries =
        some ⟨⟨(16 + 17 * i).toUInt64⟩, ⟨9⟩⟩)
    {w : World}
    (hb : Bufs w (.mut (wat s1.state.blobs (tgt s)).data :: .mut (copy s (cur s)).data :: fr))
    (hdv : view w (.mut (wat s1.state.blobs (tgt s)).data) =
      some (hd ++ encBody s.map.entries ++ tl))
    (hk : view w (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)))
    (ha0 : Aside (bufsOf s) (.mut (copy s (cur s)).data :: fr) w0 w)
    (hBF : FootFrom (foot w0 (bufsOf s)) w0 w [.mut (wat s1.state.blobs (tgt s)).data])
    :
    wph (Piece.bb38 lent pl s.state.next_version t true s1) (okWp pl) w := by
  have hv := hl.valid
  have hc := hv.cursor
  have hlt : tgt s < s1.state.blobs.size := hm.two ▸ tgt_lt hc
  have ht1 : t.val.toNat < s1.state.blobs.size := by rw [ht]; exact hlt
  have hN := framed_size hd tl s.map.entries h8 h4
  have hsmall : s.map.entries.length ≤ 240 := hsm
  have hst : stamp s.state.next_version (hd ++ encBody s.map.entries ++ tl) = newBytes s :=
    stamp_framed _ hd tl _ h8 h4
  generalize hd ++ encBody s.map.entries ++ tl = A at hdv hN hst
  have hBt : (wat s1.state.blobs t.val.toNat).data = (wat s1.state.blobs (tgt s)).data := by
    rw [ht]
  generalize (wat s1.state.blobs (tgt s)).data = B at hb hdv hBt hBF
  have hlB : len B = A.size := (view_size hb hdv).symm

  -- The arrays the code computes with.
  have a1 := index_mut_range A 0 8 ⟨by decide, by show 8 ≤ _; omega⟩
  have a2 := put_whole (A.extract (0 : Usize).val.toNat (8 : Usize).val.toNat)
    (beBytes 8 s.state.next_version.toNat) (by
      rw [beBytes_size, Array.size_extract]; show 8 = min 8 _ - 0; omega)
  have a3 := splice_eq A (0 : Usize).val.toNat (8 : Usize).val.toNat
    (beBytes 8 s.state.next_version.toNat) (by rw [beBytes_size]; rfl)
  have hB1 : (writeAt A (0 : Usize).val.toNat (beBytes 8 s.state.next_version.toNat)).size =
      A.size := writeAt_size (by rw [beBytes_size]; show 0 + 8 ≤ _; omega)
  obtain ⟨ci, b0, hci⟩ : ∃ ci : Usize, Usize.sub ⟨A.size.toUInt64⟩ 4 = pure ci ∧
      ci.val.toNat = A.size - 4 := by
    have h4' : (4 : Usize).val.toNat = 4 := rfl
    have hn : (⟨A.size.toUInt64⟩ : Usize).val.toNat = A.size := toNat_toUInt64 (by omega)
    refine ⟨_, usize_sub _ _ (by rw [h4', hn]; omega), ?_⟩
    rw [h4', hn]; exact toNat_toUInt64 (by omega)
  have b2 := index_to (writeAt A (0 : Usize).val.toNat (beBytes 8 s.state.next_version.toNat)) ci
    (by rw [hci, hB1]; omega)
  have c1 := index_mut_from
    (writeAt A (0 : Usize).val.toNat (beBytes 8 s.state.next_version.toNat)) ci
    (by rw [hci, hB1]; omega)
  have hstB : writeAt (writeAt A (0 : Usize).val.toNat (beBytes 8 s.state.next_version.toNat))
      ci.val.toNat (beBytes 4 (crc32 ((writeAt A (0 : Usize).val.toNat
        (beBytes 8 s.state.next_version.toNat)).extract 0 ci.val.toNat)).toNat) =
      newBytes s := by rw [← hst, hci]; rfl
  generalize hB1d : writeAt A (0 : Usize).val.toNat (beBytes 8 s.state.next_version.toNat) = B1
    at hB1 b2 c1 hstB
  have c2 := put_whole (B1.extract ci.val.toNat B1.size)
    (beBytes 4 (crc32 (B1.extract 0 ci.val.toNat)).toNat) (by
      rw [beBytes_size, Array.size_extract, hci, hB1]; omega)
  have c3 := splice_eq B1 ci.val.toNat B1.size
    (beBytes 4 (crc32 (B1.extract 0 ci.val.toNat)).toNat) (by rw [beBytes_size, hci, hB1]; omega)
  have hB2 : (writeAt B1 ci.val.toNat (beBytes 4 (crc32 (B1.extract 0 ci.val.toNat)).toNat)).size
      = B1.size := by rw [writeAt_size (by rw [beBytes_size, hci, hB1]; omega)]
  have hsize : (newBytes s).size < 2 ^ 64 := by
    unfold newBytes; rw [encCopy_size]; omega
  have hfull : Usize.le ⟨(newBytes s).size.toUInt64⟩ ⟨(4096 : U32).toUInt64⟩ = true := by
    have h1 : ((newBytes s).size.toUInt64).toNat = (newBytes s).size := toNat_toUInt64 hsize
    have h2 : ((4096 : U32).toUInt64).toNat = 4096 := by decide
    have h3 : (newBytes s).size ≤ 4096 := by unfold newBytes; rw [encCopy_size]; omega
    simp only [Usize.le, RInt.le, decide_eq_true_eq]
    show (((newBytes s).size.toUInt64).toNat : Int) ≤ (((4096 : U32).toUInt64).toNat : Int)
    rw [h1, h2]; omega

  -- The version: `as_mut`, the write of eight bytes, the end of the borrow.
  unfold Piece.bb38
  simp only [ite_true, index_wrap ht1, hBt, pure_bind]
  refine wph_buf (wp_and (wp_and (Laws.as_mut_full hb hdv) (as_mut_end hb))
    (as_mut_fresh B w hb))
    (as_mut_always B hb) ?_ (fun h => h.1.1.elim) (fun _ h => h.1.1.elim)
    (fun h => h.1.1.elim)
  rintro ⟨r1, k1⟩ w1 ⟨⟨⟨hw1, hr1, hk1⟩, he1⟩, hfr1⟩ -
  subst w1
  simp only at hr1
  subst hr1
  simp only [a1, a2, a3, _root_.bytes.buf.buf_mut.BufMut.put_u64, pure_bind]
  rw [hB1d]
  refine wph_buf (wp_and (hk1 _ (.mut (copy s (cur s)).data :: fr) B1 hb hB1)
    (hfr1 _ _ B1 hb (hB1.trans hlB.symm)))
    ((he1 B1).2 _ _ hb)
    ?_ (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
  rintro b1 w2 ⟨⟨hb2, hv2, hl2, -, hf2, hu2⟩, hfb1⟩ hst2
  have ha2 := ha0.step hBF hst2 hb2 hf2
  have hF2 : FootFrom (foot w0 (bufsOf s)) w0 w2 [.mut b1] := hBF.trans ha0.len hfb1
  have hlb1 : len b1 = r1.size := hl2.trans hlB

  -- The checksum: the length, `as_ref`, the CRC of all but the last four bytes.
  simp only [set_wrap ht1, index_wrap, Array.size_setIfInBounds, ht1, wat_set_self, mut_len'_eq,
    hlb1, b0, pure_bind]
  refine wph_buf (Laws.as_ref_full hb2 hv2) (as_ref_always b1 hb2) ?_
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro r w3 ⟨rfl, rfl⟩ -
  simp only [b2, commonware_cryptography.crc32.Crc32.checksum_eq, pure_bind]
  refine wph_buf (wp_and (wp_and (Laws.as_mut_full hb2 hv2) (as_mut_end hb2))
    (as_mut_fresh b1 _ hb2)) (as_mut_always b1 hb2) ?_ (fun h => h.1.1.elim)
    (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
  rintro ⟨r4, k4⟩ w4 ⟨⟨⟨rfl, hr4, hk4⟩, he4⟩, hfr4⟩ -
  simp only at hr4
  subst hr4
  simp only [c1, _root_.bytes.buf.buf_mut.BufMut.put_u32, c2, c3, pure_bind]
  refine wph_buf (wp_and (hk4 _ (.mut (copy s (cur s)).data :: fr) _ hb2 hB2)
    (hfr4 _ _ _ hb2 (hB2.trans (view_size hb2 hv2))))
    ((he4 _).2 _ _ hb2)
    ?_ (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
  rintro b2' w5 ⟨⟨hb5, hv5, -, -, hf5, hu5⟩, hfb2⟩ hst5
  have ha5 := ha2.step hF2 hst5 hb5 hf5
  have hF5 : FootFrom (foot w0 (bufsOf s)) w0 w5 [.mut b2'] := hF2.trans ha2.len hfb2

  -- The buffer is taken, `Default` puts an empty one in its place, and it is frozen.
  simp only [set_wrap, index_wrap, Array.size_setIfInBounds, ht1, wat_set_self, core.mem.take,
    pure_bind, bind_assoc, Array.setIfInBounds_setIfInBounds]
  refine wph_buf (wp_and (default_mut hb5) (default_mut_fresh w5)) (default_mut_always hb5)
    ?_ (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
  rintro d w6 ⟨⟨hb6, -, -, hf6, hu6⟩, hdF⟩ hst6
  have hb6' : Bufs w6 (.mut b2' :: .mut (copy s (cur s)).data :: fr) := Buf.forget hb6
  have hb6d : Bufs w6 (.mut b2' :: .mut d :: .mut (copy s (cur s)).data :: fr) :=
    Buf.perm hb6 (List.Perm.swap _ _ _)
  have hv6 : view w6 (.mut b2') = some (newBytes s) := by
    rw [hu6 _ (List.mem_cons_self ..), hv5, hstB]
  have ha6 := ha5.step (FootFrom.nil _ _ _) hst6 hb6' (keeps_tail hf6)
  have hF6 : FootFrom (foot w0 (bufsOf s)) w0 w6 [.mut b2'] := hF5.keeps (keeps_mono hf6
    (foot_mono fun _ hx => by rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..))
    (bufs_left (hs := [_]) hb5)
  have hD6 : FootFrom (foot w0 (bufsOf s)) w0 w6 [.mut d] :=
    (FootFrom.nil _ _ _).trans ha5.len hdF
  refine wph_buf (wp_and (wp_and (Laws.freeze_full hb6d hv6) (freeze_fresh b2' w6 hb6d))
    (freeze_lone hb6d)) (freeze_always b2' hb6d)
    ?_ (fun h => h.1.1.elim) (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
  rintro y w7 ⟨⟨⟨hb7, hv7, hf7, hu7⟩, hfy⟩, hlone⟩ hst7
  have hbl : blen y = (newBytes s).size := by
    obtain ⟨a, ha, has⟩ := buf_view hb7
    rw [hv7] at ha
    rw [← has, ← Option.some.inj ha]
  have hmem : Handle.mut (copy s (cur s)).data ∈ (Handle.mut (copy s (cur s)).data :: fr) :=
    List.mem_cons_self ..
  have hk7 : view w7 (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)) := by
    rw [hu7 _ (List.mem_cons_of_mem _ hmem), hu6 _ (List.mem_cons_of_mem _ hmem), hu5 _ hmem,
      hu2 _ hmem]
    exact hk
  have ha7 := ha6.step hF6 hst7 (Buf.forget (Buf.perm hb7 (List.Perm.swap _ _ _)))
    (keeps_tail hf7)
  have hy7 : FootFrom (foot w0 (bufsOf s)) w0 w7 [.buf y] := hF6.trans ha6.len hfy
  have hD7 : FootFrom (foot w0 (bufsOf s)) w0 w7 [.mut d] := hD6.keeps (keeps_mono hf7
    (foot_mono fun _ hx => by rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..))
    (bufs_left (hs := [_]) hb6)
  have hm' := hm.set hc { wat s1.state.blobs (tgt s) with data := d } hm.blob
  have htd : (wat (s1.state.blobs.setIfInBounds (tgt s)
      { wat s1.state.blobs (tgt s) with data := d }) (tgt s)).data = d := by
    rw [wat_set_self hlt]
  have hL' : ∀ (i : Nat) (e : KV), s.map.entries[i]? = some e →
      find e.1 (wat (s1.state.blobs.setIfInBounds (tgt s)
        { wat s1.state.blobs (tgt s) with data := d }) (tgt s)).lengths.entries =
        some ⟨⟨(16 + 17 * i).toUInt64⟩, ⟨9⟩⟩ := by
    intro i e he; rw [wat_set_self hlt]; exact hL i e he
  simp only [buf_len'_eq, hbl, widen_u32, widen_usize, hfull, ite_true, pure_bind]
  rw [ht]

  -- The write options, then the write of the whole copy.
  cases pl with
  | false =>
    simp only [Bool.false_eq_true, ite_false, sync_eq, dont_cache_eq, bitor_eq, pure_bind]
    exact bb58_h hl hsm hm' ht hL' _ (by decide) htd hb7 hv7 hlone hk7 ha7 hy7 hD7
  | true =>
    simp only [ite_true, dont_cache_eq, pure_bind]
    exact bb58_h hl hsm hm' ht hL' _ (by decide) htd hb7 hv7 hlone hk7 ha7 hy7 hD7


/-- The commit of a key-stable handle on a healthy run (storage.rs:397-500): the twin of
`bb13_over_laws` for a commit that is not pipelined. The patch loop puts every modified value into
the buffer of the target copy in place, then the overwrite path writes it whole. Outcome:
`okWp` of the flag, no crash. Divergence is not excluded here (the safety lemma excludes it). -/
theorem bb13_over_h {lent : List (InnerS → M Unit)} {s : InnerS} {w : World} {pl : Bool}
    (hl : LiveIdle ⟨s⟩ w) (hsm : Small s) (hks : keyStable s) {tc : Usize}
    (htc : tc.val.toNat = tgt s) {nnv : U64}
    (hn : nnv.toNat = s.state.next_version.toNat + 1) :
    wph (Piece.bb13 lent pl s.state.next_version s.state.key_order_changed
      (copy s (cur s)).version nnv tc s) (okWp pl) w := by
  have hv := hl.valid
  have hsh : BufShows w s [] (copiesOf w s) := hl.shows
  have hc := hv.cursor
  have ht2 : tc.val.toNat < s.state.blobs.size := by rw [htc, hv.two]; exact tgt_lt hc
  have hlt2 : Usize.lt tc 2 = true := usize_lt_two (htc ▸ tgt_lt hc)
  have hlt : U64.lt s.state.key_order_changed (copy s (cur s)).version = true :=
    u64_lt_true hks
  have hk0 : view w (.mut (copy s (cur s)).data) = some (copiesOf w s (cur s)) :=
    hsh.shows _ hc
  have hkb : Bufs w [.mut (copy s (cur s)).data] := Buf.forget (hsh.tgt_bufs hc)
  obtain ⟨hd, tl, h8, h4, hP0, hL⟩ := patching_start hv hsh hks htc hn
  unfold Piece.bb13
  simp only [hlt2, massert, ite_true, pure_bind, hlt, index_wrap ht2,
    alloc.collections.btree.set.BTreeSet.iter, core.iter.traits.collect.IntoIterator.into_iter]
  rw [htc]
  refine wph_rustLoop
    (fun st w' => Aside (bufsOf s) [.mut (copy s (cur s)).data] w w' ∧ ∃ rest sj,
      st = (pl, s.state.next_version, tc, true, ⟨rest⟩, sj) ∧
      Patching s hd tl rest sj [] w' ∧
      FootFrom (foot w (bufsOf s)) w w' [.mut (wat sj.state.blobs (tgt s)).data])
    trivial ?_ ⟨Aside.refl hkb, _, _, rfl, hP0,
      FootFrom.sub fun _ hx => by
        rw [List.mem_singleton] at hx; subst hx; rw [← copy_eq_wat]
        exact mem_bufsOf (tgt_lt hc)⟩
  rintro _ w' ⟨ha', rest, sj, rfl, hP, hPF⟩
  have htj : tc.val.toNat < sj.state.blobs.size := by rw [htc, hP.mid.two]; exact tgt_lt hc
  have hk' : view w' (.mut (copy s (cur s)).data) = some (copiesOf w s (cur s)) := by
    rw [ha'.unmoved _ (List.mem_cons_self ..)]; exact hk0
  cases rest with
  | nil =>
    simp only [core.iter.traits.iterator.Iterator.next, List.head?_nil, pure_bind]
    obtain ⟨es, hdata, hkeys, hsame⟩ := hP.data
    have hes : es = s.map.entries :=
      eq_of_same_keys hkeys fun i e hi => hsame i e hi (List.not_mem_nil)
    subst hes
    exact wph_exit _ (bb38_over_h hl hsm hP.mid htc h8 h4
      (fun i e hi => hP.lens ▸ hL i e hi) hP.bufs hdata hk' ha' hPF)
  | cons k rest =>
    obtain ⟨v, st, en, a, f1, f2, f3, hdata, hse, hen, es', hes', hkeys', hsame'⟩ :=
      patch_facts hv hsm h8 h4 hP hL
    have g1 := index_mut_range a st en ⟨by omega, hen⟩
    have g2 := write_val_whole v (a.extract st.val.toNat en.val.toNat) (by
      rw [Array.size_extract]; omega)
    have g3 := splice_eq a st.val.toNat en.val.toNat (#[8] ++ beBytes 8 v._0.toNat) (by
      show _ + (encVal v).size = _
      rw [encVal_size]; exact hse)
    have hsz : (writeAt a st.val.toNat (#[8] ++ beBytes 8 v._0.toNat)).size = a.size :=
      writeAt_size (by show _ + (encVal v).size ≤ _; rw [encVal_size]; omega)
    rw [← htc] at f1 hdata
    have hbj := hP.bufs
    rw [← htc] at hbj
    have hPFj := hPF
    rw [← htc] at hPFj
    simp only [core.iter.traits.iterator.Iterator.next, List.head?_cons, List.tail_cons,
      pure_bind, index_wrap htj, std.collections.hash.map.HashMap.get, f1,
      core.option.Option.expect, alloc.collections.btree.map.BTreeMap.get, f2,
      encode_size_val, beq_self_eq_true, ite_true, f3]
    -- The round writes through `as_mut` and the end of the borrow.
    refine wph_buf (wp_and (wp_and (Laws.as_mut_full hbj hdata) (as_mut_end hbj))
      (as_mut_fresh _ w' hbj)) (as_mut_always _ hbj) ?_ (fun h => h.1.1.elim)
      (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
    rintro ⟨r1, k1⟩ w1 ⟨⟨⟨hw1, hr1, hk1⟩, he1⟩, hfr1⟩ -
    subst w1
    simp only at hr1
    subst hr1
    simp only [g1, g2, g3, pure_bind]
    refine wph_buf (wp_and (hk1 _ [.mut (copy s (cur s)).data] _ hbj hsz)
      (hfr1 _ _ _ hbj (hsz.trans (view_size hbj hdata))))
      ((he1 _).2 _ _ hbj)
      ?_ (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
    rintro b' w2 ⟨⟨hb2, hv2, -, -, hf2, hu2⟩, hfb⟩ hst2
    simp only [set_wrap htj, pure_bind]
    refine wph_pure ?_
    simp only [Post.loop_ok_inl]
    rw [htc]
    have hm2 := hP.mid.set hc { (wat sj.state.blobs (tgt s)) with data := b' } hP.mid.blob
    have hw2 : wat (sj.state.blobs.setIfInBounds (tgt s)
        { (wat sj.state.blobs (tgt s)) with data := b' }) (tgt s) =
        { (wat sj.state.blobs (tgt s)) with data := b' } :=
      wat_set_self (hP.mid.two ▸ tgt_lt hc) _
    refine ⟨ha'.step hPFj hst2 hb2 hf2, _, _, rfl, ⟨hm2, ?_, ?_, ⟨es', ?_, hkeys', hsame'⟩,
      fun k' hk' => hP.keys k' (List.mem_cons_of_mem _ hk')⟩, ?_⟩
    · rw [hw2]; exact hP.lens
    · rw [hw2]; exact hb2
    · rw [hw2]; exact hv2.trans (congrArg some hes')
    · rw [hw2]; exact hPFj.trans ha'.len hfb


/-- The cleanups an await owes are marks: they change no healthy run. -/
theorem wph_withDrops_iff {α : Type} (cs : List (M Unit)) (m : M α) (Q : Post α) (w : World) :
    wph (M.withDrops cs m) Q w ↔ wph m Q w :=
  wph_erase (by rw [M.erase_withDrops]) Q w

/-- The rewrite from the second loop on (storage.rs:527-585) on a healthy run: the twin of
`bb209_laws`, for either flag. The freeze gives the only handle of the allocation, so the clone
does not abort, and every request completes Ok. Outcome: `okWp` of the flag, no crash. -/
theorem bb209_h {lent : List (InnerS → M Unit)} {s s2 : InnerS} {w0 : World} {fr : List Handle}
    {pl : Bool}
    (hl : LiveIdle ⟨s⟩ w0) (hsm : Small s) (hm : Mid s s2)
    (hmod : (wat s2.state.blobs (tgt s)).modified = ⟨[]⟩) {t : Usize}
    (ht : t.val.toNat = tgt s) {L : Lengths}
    (hL : L.entries = s.map.entries.map fun e => (e.1, (⟨⟨0⟩, ⟨9⟩⟩ : Info)))
    (old : Usize) {buf : IoBufMut} {w : World}
    (hk0 : view w0 (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)))
    {td : IoBufMut} (htd : (wat s2.state.blobs (tgt s)).data = td)
    (hb : Bufs w (.mut buf :: .mut td :: .mut (copy s (cur s)).data :: fr)) (hvis : len buf = 0)
    (hlim : 12 + 17 * s.map.entries.length ≤ cap buf)
    (ha : Aside (bufsOf s) (.mut (copy s (cur s)).data :: fr) w0 w)
    (hbF : FootFrom (foot w0 (bufsOf s)) w0 w [.mut buf])
    (htdF : FootFrom (foot w0 (bufsOf s)) w0 w [.mut td])
    :
    wph (Piece.bb209 lent pl s.state.next_version t L old buf s2) (okWp pl) w := by
  let hs : List Handle := (.mut (copy s (cur s)).data :: fr)
  have hv := hl.valid
  have hq := hl.quiet
  have hc := hv.cursor
  have ht2 : t.val.toNat < s2.state.blobs.size := by rw [ht, hm.two]; exact tgt_lt hc
  have hsm' : s.map.entries.length ≤ 240 := hsm
  obtain ⟨a0, hv0⟩ := Option.isSome_iff_exists.mp (view_isSome hb)
  have ha0 : a0 = #[] := Array.eq_empty_of_size_eq_zero ((view_size hb hv0).trans hvis)
  subst ha0
  have h8 : (beBytes 8 s.state.next_version.toNat).size = 8 := beBytes_size _ _

  -- The version.
  unfold Piece.bb209
  simp only [put_u64_eq, pure_bind, hm.map, map_into_iter]
  refine wph_buf (wp_and (Buf.put_slice _ hb (by rw [h8]; decide))
    (put_fresh _ hb (by rw [h8]; decide)))
    (put_always _ _ hb) ?_
    (fun hp => absurd hp.1 (by rw [hvis, h8]; omega)) (fun _ h => h.1.elim) (fun h => h.1.elim)
  rintro ⟨⟨⟩, b1⟩ w1 ⟨⟨hb1, hv1, hl1, hc1, hf1, hu1⟩, hfb1⟩ hst1
  rw [hv0] at hv1
  simp only [Option.map_some, Array.empty_append] at hv1

  -- The loop under its invariant.
  refine wph_rustLoop
    (fun (st : LoopSt) w' => pl = st.1 ∧ s.state.next_version = st.2.1 ∧
      t = st.2.2.1 ∧ old = st.2.2.2.2.1 ∧ s2 = st.2.2.2.2.2.2.2 ∧
      Aside (bufsOf s) hs w0 w' ∧
      ∃ done : List KV, s.map.entries = done ++ st.2.2.2.2.2.2.1.rest ∧
        Bufs w' (.mut st.2.2.2.2.2.1 :: .mut td :: hs) ∧
        view w' (.mut st.2.2.2.2.2.1) =
          some (beBytes 8 s.state.next_version.toNat ++ encBody done) ∧
        len st.2.2.2.2.2.1 = 8 + 17 * done.length ∧ cap st.2.2.2.2.2.1 = cap buf ∧
        LensAt done.length s.map.entries st.2.2.2.1.entries ∧
        FootFrom (foot w0 (bufsOf s)) w0 w' [.mut st.2.2.2.2.2.1] ∧
        FootFrom (foot w0 (bufsOf s)) w0 w' [.mut td])
    trivial ?_
    ⟨rfl, rfl, rfl, rfl, rfl, ha.step hbF hst1 (bufs_drop2 hb1) (keeps_tail hf1), [], rfl,
      hb1, by simp only [encBody, Array.append_empty]; exact hv1, by simp [hl1, hvis, h8], hc1,
      by rw [hL]; exact lensAt_zero _, hbF.trans ha.len hfb1,
      footFrom_step htdF (Buf.forget hb) hf1⟩
  rintro ⟨p, nv, t', L', old', b, ⟨rest⟩, s2'⟩ w'
    ⟨rfl, rfl, rfl, rfl, rfl, haw, done, hes, hbw, hvw, hlw, hcw, hLens, hFw, hTw⟩
  simp only [iter_next, pure_bind] at hes hLens hbw hvw hlw hcw ⊢
  cases rest with
  | cons e rest =>
    -- One more entry: the key, the offset of the value, the value.
    have hlen : s.map.entries.length = done.length + (rest.length + 1) := by
      rw [hes, List.length_append, List.length_cons]
    have he : s.map.entries[done.length]? = some e := by
      rw [hes, List.getElem?_append_right (Nat.le_refl _), Nat.sub_self]; rfl
    simp only [List.head?_cons, List.tail_cons, write_key]
    refine wph_buf (wp_and (Buf.put_slice _ hbw (by rw [encKey_size]; decide))
      (put_fresh _ hbw (by rw [encKey_size]; decide)))
      (put_always _ _ hbw) ?_
      (fun hp => absurd hp.1 (by rw [hlw, hcw, encKey_size]; omega)) (fun _ h => h.1.elim)
      (fun h => h.1.elim)
    rintro ⟨⟨⟩, b2⟩ w2 ⟨⟨hb2, hv2, hl2, hc2, hf2, hu2⟩, hfb2⟩ hst2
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
    refine wph_buf (wp_and (Buf.put_slice _ hb2 (by rw [h1]; decide))
      (put_fresh _ hb2 (by rw [h1]; decide)))
      (put_always _ _ hb2) ?_
      (fun hp => absurd hp.1 (by rw [hl2', hc2, hcw, h1]; omega))
      (fun _ h => h.1.elim) (fun h => h.1.elim)
    rintro ⟨⟨⟩, b3⟩ w3 ⟨⟨hb3, hv3, hl3, hc3, hf3, hu3⟩, hfb3⟩ hst3
    have ha3 := ha2.step hF2 hst3 (bufs_drop2 hb3) (keeps_tail hf3)
    have hT3 := footFrom_step hT2 (Buf.forget hb2) hf3
    have hF3 : FootFrom (foot w0 (bufsOf s)) w0 w3 [.mut b3] := hF2.trans ha2.len hfb3
    rw [hv2] at hv3
    simp only [Option.map_some] at hv3
    refine wph_buf (wp_and (Buf.put_slice _ hb3 (by rw [h8v]; decide))
      (put_fresh _ hb3 (by rw [h8v]; decide)))
      (put_always _ _ hb3) ?_
      (fun hp => absurd hp.1 (by rw [hl3, hl2', hc3, hc2, hcw, h1, h8v]; omega))
      (fun _ h => h.1.elim) (fun h => h.1.elim)
    rintro ⟨⟨⟩, b4⟩ w4 ⟨⟨hb4, hv4, hl4, hc4, hf4, hu4⟩, hfb4⟩ hst4
    rw [hv3] at hv4
    simp only [Option.map_some] at hv4
    refine wph_pure ?_
    simp only [Post.loop_ok_inl]
    refine ⟨trivial, trivial, trivial, trivial, trivial,
      ha3.step hF3 hst4 (bufs_drop2 hb4) (keeps_tail hf4), done ++ [e], ?_, hb4, ?_, ?_,
      by rw [hc4, hc3, hc2, hcw], ?_, hF3.trans ha3.len hfb4,
      footFrom_step hT3 (Buf.forget hb3) hf4⟩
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
    refine wph_buf (Laws.as_ref_full hbw hvw) (as_ref_always _ hbw) ?_
      (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
    rintro r w4 ⟨rfl, rfl⟩ -
    simp only [commonware_cryptography.crc32.Crc32.checksum_eq, put_u32_eq,
      pure_bind]
    refine wph_buf (wp_and (Buf.put_slice _ hbw (by rw [beBytes_size]; decide))
      (put_fresh _ hbw (by rw [beBytes_size]; decide)))
      (put_always _ _ hbw) ?_
      (fun hp => absurd hp.1 (by rw [hlw, hcw, beBytes_size]; omega)) (fun _ h => h.1.elim)
      (fun h => h.1.elim)
    rintro ⟨⟨⟩, b5⟩ w5 ⟨⟨hb5, hv5, -, -, hf5, hu5⟩, hfb5⟩ hst5
    have ha5 := haw.step hFw hst5 (bufs_drop2 hb5) (keeps_tail hf5)
    have hT5 := footFrom_step hTw (Buf.forget hbw) hf5
    have hF5 : FootFrom (foot w0 (bufsOf s)) w0 w5 [.mut b5] := hFw.trans haw.len hfb5
    rw [hvw] at hv5
    simp only [Option.map_some] at hv5
    have hnb : beBytes 8 s.state.next_version.toNat ++ encBody s.map.entries ++
        beBytes 4 (crc32 (beBytes 8 s.state.next_version.toNat ++
          encBody s.map.entries)).toNat = newBytes s := rfl
    rw [hnb] at hv5
    refine wph_buf (wp_and (wp_and (Laws.freeze_full hb5 hv5) (freeze_fresh _ _ hb5))
      (freeze_lone hb5)) (freeze_always _ hb5)
      ?_ (fun h => h.1.1.elim) (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
    rintro y w6 ⟨⟨⟨hb6, hv6, hf6, hu6⟩, hfy⟩, hlone⟩ hst6

    -- The requests of the plan, from the world the buffer calls reach, then the seal.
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
    have hblob : (wat s2.state.blobs t.val.toNat).blob = (copy s (tgt s)).blob := by
      rw [ht]; exact hm.blob
    have hmod' : (wat s2.state.blobs t.val.toNat).modified = ⟨[]⟩ := by rw [ht]; exact hmod
    have hbound : dataOffset + (newBytes s).size ≤ fileMax := by
      have := newBytes_size s
      unfold dataOffset fileMax; omega
    -- What every exit of the requests needs: the seal, a fact of buffer code.
    have hOk : ∀ (sy : Option SyncHandle) (Q : Post (RRes SyncHandle × InnerS)) (w7 : World)
        (w' : World), Bufs w7 (.buf y :: .mut td :: hs) →
        w'.cells = w7.cells → view w7 (.buf y) = some (newBytes s) →
        view w7 (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)) →
        CellsAt s fr (.buf y) w0 w7 → FootFrom (foot w0 (bufsOf s)) w0 w7 [.mut td] →
        (∀ s' w'', (∃ xs, Stays (foot w' xs) w' w'') → Q.ok (.Ok (handleOf sy), s') w'') →
        wph (core.convert.From.«from» (Self := IoBufMut) y >>= fun m =>
          core.mem.drop_glue (wat s2.state.blobs t.val.toNat).data >>= fun _ =>
          pure (.Ok (handleOf sy), sealed s2 s.state.next_version t.val.toNat L' m sy))
          Q w' := by
      intro sy Q w7 w' hb7 hcl hy7 hk7 hca7 hT7 hQ
      have hb' := (Buf.frame hb7 (Buf.keeps_of_cells hcl)).1
      have hu' := (Buf.frame hb7 (Buf.keeps_of_cells hcl)).2
      have hu2 : Unmoved hs w7 w' :=
        fun x hx => hu' x (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hx))
      rw [ht, htd]
      exact wph_of_wp (from_seal (V := fun _ => True) hv hsm hq hm hLens.done sy hb'
        (by rw [hu' _ (List.mem_cons_self ..)]; exact hy7)
        (by rw [hu2 _ (List.mem_cons_self ..)]; exact hk7)
        (hca7.cells hcl hu2) (fun c hcm => hT7 c (by rwa [Buf.foot_of_cells hcl] at hcm))
        (fun _ _ _ _ _ _ => trivial) trivial (fun s' w'' hst _ _ _ _ _ _ => hQ s' w'' hst)).wp
    -- The facts of the plan in a world the clone and the write call leave.
    have hplan : ∀ w7, Aside [.buf y] (.mut td :: hs) w6 w7 →
        FootFrom (foot w6 [.buf y]) w6 w7 [.buf y] →
        Commit ⟨s⟩ w0 w7 [] ∧
        view w7 (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)) ∧
        CellsAt s fr (.buf y) w0 w7 ∧ FootFrom (foot w0 (bufsOf s)) w0 w7 [.mut td] :=
      fun w7 ha7 hf7 => ⟨Commit.of_aside hl (ha6.trans hy6 ha7.tail),
        by rw [ha7.unmoved _ (List.mem_cons_of_mem _ (List.mem_cons_self ..))]; exact hk6,
        CellsAt.of_aside (ha6.trans hy6 ha7.tail) (hy6.trans ha6.len hf7),
        footFrom_spared hT6 (ha7.spared.mono fun _ hx => by
            rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..)
          (bufs_left (hs := [_]) ha7.bufs0)⟩
    have hshr : (newBytes s).size.toUInt64.toNat + dataOffset ≤ fileMax := by
      have h1 := newBytes_size s
      have h2 : s.map.entries.length ≤ 240 := hsm
      have h3 : (newBytes s).size.toUInt64.toNat = (newBytes s).size :=
        toNat_toUInt64 (by omega)
      rw [h3]; unfold dataOffset fileMax; omega
    cases pl with
    | false =>
    by_cases hsh : (newBytes s).size < old.val.toNat
    · -- Shrinking: write, resize, sync.
      simp only [Bool.false_eq_true, ite_false, index_wrap ht2, dont_cache_eq, pure_bind,
        hblob, hsh, decide_true, ite_true]
      refine write_at_h hb6 hv6 hlone fun w7 ha7 hb7 hy7 hf7 => ?_
      obtain ⟨hc7, hk7, hca7, hT7⟩ := hplan w7 ha7 hf7
      simp only [syncBit_dont_cache]
      refine wph_bind (write_h hl hc7 (newBytes s) (newBytes_ne _) hbound false _
        fun v1 hc1 hcl1 => ?_)
      show wph _ _ v1
      simp only [wph_withDrops_bind, branch_ok, pure_bind, sblob_resize, toU64_eq]
      refine wph_bind (resize_h hl hc1 _ hshr _ fun v2 hc2 hcl2 => ?_)
      show wph _ _ v2
      simp only [wph_withDrops_bind, branch_ok, pure_bind, sblob_sync]
      refine wph_bind (sync_h hl hc2 _ fun v3 hcl3 => ?_)
      show wph _ _ v3
      simp only [branch_ok, pure_bind, bb405_eq _ _ _ _ _ _ ht2 hmod']
      simpa only [bind_assoc, pure_bind] using
        wph_exit _ (hOk none (okWp false) w7 v3 hb7 (by rw [hcl3, hcl2, hcl1]) hy7 hk7 hca7 hT7
          fun _ _ _ => rfl)
    · -- Not shrinking: one write with the SYNC option.
      simp only [Bool.false_eq_true, ite_false, index_wrap ht2, sync_eq, dont_cache_eq,
        bitor_eq, pure_bind, hblob, hsh, decide_false]
      refine write_at_h hb6 hv6 hlone fun w7 ha7 hb7 hy7 hf7 => ?_
      obtain ⟨hc7, hk7, hca7, hT7⟩ := hplan w7 ha7 hf7
      simp only [syncBit_sync]
      refine wph_bind (write_h hl hc7 (newBytes s) (newBytes_ne _) hbound true _
        fun v1 hc1 hcl1 => ?_)
      show wph _ _ v1
      simp only [branch_ok, pure_bind, bb405_eq _ _ _ _ _ _ ht2 hmod']
      simpa only [bind_assoc, pure_bind] using
        wph_exit _ (hOk none (okWp false) w7 v1 hb7 hcl1 hy7 hk7 hca7 hT7 fun _ _ _ => rfl)
    | true =>
    by_cases hsh : (newBytes s).size < old.val.toNat
    · -- Pipelined and shrinking: write, resize, then the issue of the sync.
      simp only [ite_true, index_wrap ht2, dont_cache_eq, pure_bind, hblob, hsh, decide_true]
      refine write_at_h hb6 hv6 hlone fun w7 ha7 hb7 hy7 hf7 => ?_
      obtain ⟨hc7, hk7, hca7, hT7⟩ := hplan w7 ha7 hf7
      simp only [syncBit_dont_cache]
      refine wph_bind (write_h hl hc7 (newBytes s) (newBytes_ne _) hbound false _
        fun v1 hc1 hcl1 => ?_)
      show wph _ _ v1
      simp only [wph_withDrops_bind, branch_ok, pure_bind, sblob_resize, toU64_eq]
      refine wph_bind (resize_h hl hc1 _ hshr _ fun v2 hc2 hcl2 => ?_)
      show wph _ _ v2
      simp only [wph_withDrops_bind, branch_ok, pure_bind, bb282_eq _ _ _ _ _ ht2 hmod', hblob,
        bind_assoc]
      refine wph_startSync hc2.idle ?_
      simpa only [bind_assoc, pure_bind] using
        wph_exit _ (hOk (some (syncHandle v2.next)) (okWp true) w7 _ hb7
          (by show v2.cells = w7.cells; rw [hcl2, hcl1]) hy7 hk7 hca7 hT7
          fun _ _ ⟨_, hst⟩ => .inr ⟨v2.next, rfl, by
            rw [pending_stays hst]; exact issued_pending _ _⟩)
    · -- Pipelined, not shrinking: write, then the issue of the sync.
      simp only [ite_true, index_wrap ht2, dont_cache_eq, pure_bind, hblob, hsh, decide_false,
        Bool.false_eq_true, ite_false]
      refine write_at_h hb6 hv6 hlone fun w7 ha7 hb7 hy7 hf7 => ?_
      obtain ⟨hc7, hk7, hca7, hT7⟩ := hplan w7 ha7 hf7
      simp only [syncBit_dont_cache]
      refine wph_bind (write_h hl hc7 (newBytes s) (newBytes_ne _) hbound false _
        fun v1 hc1 hcl1 => ?_)
      show wph _ _ v1
      simp only [wph_withDrops_bind, branch_ok, pure_bind, bb282_eq _ _ _ _ _ ht2 hmod', hblob,
        bind_assoc]
      refine wph_startSync hc1.idle ?_
      simpa only [bind_assoc, pure_bind] using
        wph_exit _ (hOk (some (syncHandle v1.next)) (okWp true) w7 _ hb7
          (by show v1.cells = w7.cells; rw [hcl1]) hy7 hk7 hca7 hT7
          fun _ _ ⟨_, hst⟩ => .inr ⟨v1.next, rfl, by
            rw [pending_stays hst]; exact issued_pending _ _⟩)


/-- The rewrite path up to the second loop (storage.rs:502-526) on a healthy run: the twin of
`bb38_re_laws`, for either flag. Outcome: `okWp` of the flag, no crash. -/
theorem bb38_re_h {lent : List (InnerS → M Unit)} {s s1 : InnerS} {w : World} {fr : List Handle}
    {pl : Bool} (hl : LiveIdle ⟨s⟩ w) (hsm : Small s) (hm : Mid s s1) {t : Usize}
    (ht : t.val.toNat = tgt s)
    (hdata : (wat s1.state.blobs (tgt s)).data = (copy s (tgt s)).data)
    (hb : Bufs w (.mut (copy s (tgt s)).data :: .mut (copy s (cur s)).data :: fr))
    (hk : view w (.mut (copy s (cur s)).data) = some (copiesOf w s (cur s))) :
    wph (Piece.bb38 lent pl s.state.next_version t false s1) (okWp pl) w := by
  let hs : List Handle := (.mut (copy s (cur s)).data :: fr)
  have hv := hl.valid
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
  generalize (copy s (tgt s)).data = b at hdata hb hbF0
  have hb0 : Bufs w hs := Buf.forget hb
  have h12 : Usize.add 8 4 = pure ⟨(12 : Nat).toUInt64⟩ := by
    rw [usize_add _ _ (by decide)]; rfl
  unfold Piece.bb38
  simp only [Bool.false_eq_true, ite_false, index_wrap ht1, set_wrap ht1, pure_bind,
    alloc.collections.btree.set.BTreeSet.clear_eq, alloc.collections.btree.map.BTreeMap.len,
    std.collections.hash.map.HashMap_RandomState_Global.with_capacity,
    core.iter.traits.collect.IntoIterator.into_iter, h12]
  rw [ht]
  refine wph_rustLoop
    (fun st w' => w' = w ∧ ∃ (j : Nat) (ndl : Usize) (L : Lengths),
      st = (pl, s.state.next_version, t, L, ndl, ⟨s1.map.entries.drop j⟩,
        cleared s1 (tgt s)) ∧
      ndl.val.toNat = 12 + 17 * j ∧ j ≤ s1.map.entries.length ∧
      L.entries = (s1.map.entries.take j).map zeroInfo)
    trivial ?_ ⟨rfl, 0, _, _, rfl, rfl, Nat.zero_le _, rfl⟩
  rintro _ w' ⟨rfl, j, ndl, L, rfl, hndl, hj, hL⟩
  cases hdrop : s1.map.entries.drop j with
  | nil =>
    have hjn : j = s1.map.entries.length := by
      have := List.drop_eq_nil_iff.mp hdrop; omega
    have hLn : L.entries = s.map.entries.map zeroInfo := by
      rw [hL, hjn, List.take_length, hmap]
    rw [hmap] at hjn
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
      refine wph_buf (wp_and (default_mut hb) (default_mut_fresh _)) (default_mut_always hb)
        ?_ (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
      rintro d w1 ⟨⟨hb1, -, -, hf1, hu1⟩, hdF⟩ hst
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
      exact wph_exit _ (bb209_h hl hsm hm3
        (congrArg (·.modified) (wat_set_self (hm2.two ▸ tgt_lt hc) _)) ht hLn _ hk
        (congrArg (·.data) (wat_set_self (hm2.two ▸ tgt_lt hc) _))
        hbt.1 (by rw [truncTo_len]; exact Nat.min_zero _) (by rw [truncTo_cap]; exact hlim) ha1
        hbF1 ((FootFrom.nil _ _ _).trans (Nat.le_refl _) hdF))
    | false =>
      -- Too small: a new buffer with the capacity of the new copy.
      have hcap : ndl.val.toNat < 2 ^ 63 := by omega
      simp only [Bool.false_eq_true, ite_false]
      refine wph_buf (wp_and (with_capacity ndl hb) (with_capacity_fresh ndl _))
        (with_capacity_always ndl hb) ?_
        (fun h => absurd hcap h.1) (fun _ h => h.1.elim) (fun h => h.1.elim)
      rintro d w1 ⟨⟨hb1, hd0, hdc, -, hf1, hu1⟩, hdF⟩ hst
      have htd : (wat (cleared s1 (tgt s)).state.blobs (tgt s)).data = b := by
        have h2 := hw2
        rw [ht] at h2
        rw [h2]
        exact hdata
      exact wph_exit _ (bb209_h hl hsm hm2
        (congrArg (·.modified) (wat_set_self (hm.two ▸ tgt_lt hc) _)) ht hLn _ hk htd
        hb1 hd0 (by rw [hdc]; omega)
        ((Aside.refl hb0).step (FootFrom.nil _ _ _) hst (bufs_drop2 hb1) (keeps_tail hf1))
        (hdF.widen fun c hc => by rw [foot_nil] at hc; exact absurd hc List.not_mem_nil)
        (footFrom_step hbF0 hb hf1))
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
      Info.new, std.collections.hash.map.HashMap.insert_eq, h17, hadd]
    refine wph_pure ?_
    simp only [Post.loop_ok_inl]
    rw [hrest]
    refine ⟨trivial, j + 1, _, _, rfl, hndl', hjl, ?_⟩
    · show (putEntry e.1 _ L.entries).2 = _
      rw [hL, putEntry_new _ _ (by
        intro x hx
        obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx
        exact take_keys_ne (hmap ▸ hv.sorted) hej y hy)]
      rw [List.take_add_one, hej, List.map_append]
      rfl

/-- The commit after a key change (storage.rs:397-399, 419-422, 502-585) on a healthy run: the
twin of `bb13_re_laws`, for either flag. -/
theorem bb13_re_h {lent : List (InnerS → M Unit)} {s : InnerS} {w : World} {fr : List Handle}
    {pl : Bool} (hl : LiveIdle ⟨s⟩ w) (hsm : Small s) (hks : ¬keyStable s) {tc : Usize}
    (htc : tc.val.toNat = tgt s) {nnv : U64}
    (hn : nnv.toNat = s.state.next_version.toNat + 1)
    (hb : Bufs w (.mut (copy s (tgt s)).data :: .mut (copy s (cur s)).data :: fr))
    (hk : view w (.mut (copy s (cur s)).data) = some (copiesOf w s (cur s))) :
    wph (Piece.bb13 lent pl s.state.next_version s.state.key_order_changed
      (copy s (cur s)).version nnv tc s) (okWp pl) w := by
  have hv := hl.valid
  have hc := hv.cursor
  have hlt2 : Usize.lt tc 2 = true := usize_lt_two (htc ▸ tgt_lt hc)
  have hlt : U64.lt s.state.key_order_changed (copy s (cur s)).version = false :=
    u64_lt_false hks
  unfold Piece.bb13
  simp only [hlt2, massert, ite_true, pure_bind, hlt, Bool.false_eq_true, ite_false]
  exact bb38_re_h hl hsm (mid_start htc hn hv.two) htc rfl hb hk

/-- `write_next_version` on a healthy run, with either flag: `okWp` of the flag, and no crash.
Not pipelined: Ok with the ready handle. Pipelined: Ok with the ready handle, or with the handle
of the sync it issued, which is still pending. The twin of `writeRuleV`: a skip returns
at once, a key-stable store takes the overwrite path, a store whose keys changed the rewrite
path. Premises: a live idle handle whose store fits one blob page, with room for one more
version. Panic and divergence are not excluded here: `sync_idle` and `start_sync_safe_v`
exclude them. -/
theorem write_wph {lent : List (InnerS → M Unit)} (pl : Bool) (s : InnerS) (w : World)
    (hl : LiveIdle ⟨s⟩ w) (hsm : Small s) (hroom : s.state.next_version.toNat + 1 < 2 ^ 64) :
    wph (Inner.write_next_version.closure_0 s pl lent) (okWp pl) w := by
  have hv := hl.valid
  have hsh : BufShows w s [] (copiesOf w s) := hl.shows
  have hc := hv.cursor
  have hcur2 : Usize.lt s.state.cursor 2 = true := usize_lt_two hc
  have hci : s.state.cursor.val.toNat < s.state.blobs.size := by rw [hv.two]; exact hc
  have hadd : core.num.U64.checked_add s.state.next_version 1 =
      pure (some (s.state.next_version + 1)) := by
    have h1 : (1 : U64).toNat = 1 := rfl
    simp only [core.num.U64.checked_add, h1, hroom, ite_true]
  have hn : (s.state.next_version + 1).toNat = s.state.next_version.toNat + 1 := by
    rw [UInt64.toNat_add]
    show (s.state.next_version.toNat + 1) % 2 ^ 64 = _
    exact Nat.mod_eq_of_lt hroom
  obtain ⟨tc, hsub, htc⟩ : ∃ tc : Usize, Usize.sub 1 s.state.cursor = pure tc ∧
      tc.val.toNat = tgt s := by
    have h1 : (1 : Usize).val.toNat = 1 := rfl
    have h2 : s.state.cursor.val.toNat < 2 := hc
    refine ⟨_, usize_sub _ _ (by rw [h1]; omega), ?_⟩
    show ((1 - s.state.cursor.val.toNat).toUInt64).toNat = 1 - s.state.cursor.val.toNat
    exact toNat_toUInt64 (by omega)
  have ht2 : tc.val.toNat < s.state.blobs.size := by rw [htc, hv.two]; exact tgt_lt hc
  have hlt2 : Usize.lt tc 2 = true := usize_lt_two (htc ▸ tgt_lt hc)
  rw [closure_eq]
  unfold Piece.body
  simp only [M.onDrops_pure_bind, wph_onDrops_iff, hcur2, massert, ite_true, pure_bind,
    index_wrap hci, hadd, core.option.Option.expect, hsub]
  by_cases hks : keyStable s
  · have hlt : U64.lt s.state.key_order_changed
        (wat s.state.blobs s.state.cursor.val.toNat).version = true := u64_lt_true hks
    simp only [hlt, ite_true, hlt2, pure_bind, index_wrap ht2,
      alloc.collections.btree.set.BTreeSet.is_empty]
    rw [htc]
    cases hemp : (wat s.state.blobs (tgt s)).modified.items.isEmpty with
    | true =>
      simp only [ite_true, commonware_runtime.utils.handle.Handle.ready, pure_bind, bb460_eq]
      cases pl
      · exact wph_pure rfl
      · exact wph_pure (.inl ⟨rfl, hl.quiet⟩)
    | false =>
      simp only [Bool.false_eq_true, ite_false]
      exact bb13_over_h hl hsm hks htc hn
  · have hlt : U64.lt s.state.key_order_changed
        (wat s.state.blobs s.state.cursor.val.toNat).version = false := u64_lt_false hks
    simp only [hlt, Bool.false_eq_true, ite_false]
    exact bb13_re_h hl hsm hks htc hn (hsh.tgt_bufs hc) (hsh.shows _ hc)

/-- What a public call leaves on a healthy run: Ok, and no crash. Panic and divergence are left
to the safety lemmas. -/
def okRes {T : Type} : Post (core.result.Result T MError) where
  ok r _ := ∃ t, r = .Ok t
  panic := True
  crash _ := False
  div := True

/--
`Metadata::sync` returns Ok on a healthy run.

Premises: the handle is live with nothing in flight (`LiveIdle`), its store fits one blob page
(at most 240 keys), and the version can grow once more.
- Ok: on every healthy run.
- Err, crash: never on a healthy run. Panic, divergence: not excluded here (`sync_idle`
  excludes both).
-/
theorem sync_wph_idle (s : Store) (w : World) (hl : LiveIdle s w) (hsm : Small s._0)
    (hroom : 0 < (absOf s).headroom) : wph (Metadata.sync.closure_0 s) okRes w := by
  have hr : s._0.state.next_version.toNat + 1 < 2 ^ 64 := by
    simp only [absOf] at hroom
    omega
  unfold Metadata.sync.closure_0 Inner.sync Inner.sync.closure_0 Inner.wait_for_pending
    Inner.write_next_version
  simp only [M.onDrops_bind, wph_onDrops_iff,
    Future.await, bind_assoc, pure_bind, wait_idle _ hl.quiet, branch_ok]
  refine wph_bind (wph_mono (write_wph false s._0 w hl hsm hr) ?_ (fun _ => trivial)
    (fun _ h => h.elim) (fun _ => trivial))
  rintro ⟨r, s'⟩ w' hr'
  simp only [okWp] at hr'
  subst hr'
  show wph _ _ w'
  simp only [branch_ok, pure_bind, readyHandle,
    commonware_runtime.utils.handle.Handle.drop_ready_quiet]
  exact wph_pure ⟨_, rfl⟩


/-- `Metadata::put_sync` is `put` then `sync`: on healthy runs as on every run. -/
theorem put_sync_wph (s : Store) (k : U64) (v : V64) {cb : Copies} (hv : ValidAt s._0 cb)
    {Q : Post (core.result.Result Store MError)} {w : World} :
    wph (Metadata.put_sync.closure_0 s k v) Q w ↔
      wph (Metadata.sync.closure_0 (putS s k v)) Q w := by
  unfold Metadata.put_sync.closure_0 Metadata.sync.closure_0
  simp only [M.onDrops_pure_bind, wph_onDrops_iff, inner_put_eq s k v hv, pure_bind,
    drop_option_v64]

/-- `Metadata::upsert_sync` with a closure that stores `g x` is `put` of `g` of the staged value
(or `V::default()`) then `sync`: on healthy runs as on every run. -/
theorem upsert_sync_wph (s : Store) (k : U64) (g : V64 → V64) (d : M Unit) {cb : Copies}
    (hv : ValidAt s._0 cb) {Q : Post (core.result.Result Store MError)} {w : World} :
    wph (Metadata.upsert_sync.closure_0 s k ⟨fun x => pure ((), g x), d⟩) Q w ↔
      wph (Metadata.sync.closure_0 (putS s k (g ((stagedOf s._0 k).getD ⟨0⟩)))) Q w := by
  unfold Metadata.upsert_sync.closure_0 Metadata.sync.closure_0
  simp only [M.onDrops_pure_bind, wph_onDrops_iff, inner_upsert_eq s k g d hv, pure_bind]

end Commonware.Proofs.Metadata.Real.Healthy

namespace Commonware.Proofs.Interface.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata (Entries setKey MError Ops realOps)
open Commonware.Proofs.Metadata.Real
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)

/-- A safety fact that excludes divergence and a fact on healthy runs that excludes an error and
a crash give `okPost`. -/
theorem okPost_of_wph {T : Type} {m : M (core.result.Result T MError)} {w : World} {P : Post _}
    (hs : wp m P w) (hdiv : ¬ P.div)
    (hh : wph m Commonware.Proofs.Metadata.Real.Healthy.okRes w) :
    wp m (okPost (M.Healthy m w)) w := by
  unfold wp at hs ⊢
  cases hm : m.result w with
  | ok r w' =>
    intro hH
    have h2 := hh hH
    unfold wp at h2
    rw [hm] at h2
    exact h2
  | panic => trivial
  | ub => rw [hm] at hs; exact hs
  | crash w' =>
    intro hH
    have h2 := hh hH
    unfold wp at h2
    rw [hm] at h2
    exact h2
  | div => rw [hm] at hs; exact absurd hs hdiv

/-- `Metadata::sync` from a handle of view `a`, entries that fit and room: Ok on a healthy run. -/
theorem sync_ok_clause
    (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRep a s w)
    (hf : Fits240 a.map) (hr : 0 < a.room) :
    wp (call ((realOps Storage U64 V64 Unit).sync s))
      (okPost (M.Healthy (call ((realOps Storage U64 V64 Unit).sync s)) w)) w :=
  okPost_of_wph (sync_clause a s w h hf hr).1 id
    (Commonware.Proofs.Metadata.Real.Healthy.sync_wph_idle s w h.1
      (small_of_fits h.1.valid (h.2.1 ▸ hf)) (by have := h.2.2.2.1; omega))

/-- `Metadata::put_sync`: Ok on a healthy run. -/
theorem put_sync_ok_clause
    (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64) (v : V64)
    (h : RealRep a s w) (hf : Fits240 (setKey a.map k (some v))) (hr : 0 < a.room) :
    wp (call ((realOps Storage U64 V64 Unit).put_sync s k v))
      (okPost (M.Healthy (call ((realOps Storage U64 V64 Unit).put_sync s k v)) w)) w := by
  have h1 := rep_putS a s w k v h
  refine okPost_of_wph (put_sync_clause a s w k v h hf hr).1 id ?_
  show wph (Metadata.put_sync.closure_0 s k v) _ w
  rw [Commonware.Proofs.Metadata.Real.Healthy.put_sync_wph s k v h.1.valid]
  exact Commonware.Proofs.Metadata.Real.Healthy.sync_wph_idle _ w h1.1
    (small_of_fits h1.1.valid (h1.2.1 ▸ hf))
    (by have := h1.2.2.2.1; simp only [View.step] at this; omega)

/-- `Metadata::upsert_sync`: Ok on a healthy run. -/
theorem upsert_sync_ok_clause
    (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64)
    (g : V64 → V64) (d : M Unit) (h : RealRep a s w)
    (hf : Fits240 (setKey a.map k (some (g ((a.map k).getD ⟨0⟩))))) (hr : 0 < a.room) :
    wp (call ((realOps Storage U64 V64 Unit).upsert_sync s k ⟨fun x => pure ((), g x), d⟩))
      (okPost (M.Healthy (call ((realOps Storage U64 V64 Unit).upsert_sync s k
        ⟨fun x => pure ((), g x), d⟩)) w)) w := by
  have hm : stagedOf s._0 = a.map := h.2.1
  have h1 := rep_putS a s w k (g ((a.map k).getD ⟨0⟩)) h
  refine okPost_of_wph (upsert_sync_clause a s w k g d h hf hr).1 id ?_
  show wph (Metadata.upsert_sync.closure_0 s k _) _ w
  rw [Commonware.Proofs.Metadata.Real.Healthy.upsert_sync_wph s k g d h.1.valid, hm]
  exact Commonware.Proofs.Metadata.Real.Healthy.sync_wph_idle _ w h1.1
    (small_of_fits h1.1.valid (h1.2.1 ▸ hf))
    (by have := h1.2.2.2.1; simp only [View.step] at this; omega)

end Commonware.Proofs.Interface.Metadata.Real
