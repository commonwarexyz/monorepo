import Commonware.Proofs.MetadataRealWriteOver

/-!
# The patch loop of `write_next_version`

When no key changed since both copies were written, the target copy holds the keys of the
map in map order, and the loop over its modified keys writes each staged value in place
(storage.rs:405-417). Each round writes through `as_mut` of the buffer of the target copy, a
buffer call crossed by its law, so the worlds of the loop are aside from the world of the call.

```text
 buffer    | head (8) | entries es | tail (4) |      es has the keys of the map
 round     key k = key of entry i: value of the map at 16 + 17 i, 9 bytes
 invariant es agrees with the map at every key that is not left to patch
 exit      es = map entries, then the overwrite path (bb38 with overwrite = true)
```

Every value of the store encodes in 9 bytes, so the length test of the loop always passes
and the break to a full rewrite is not taken.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue Commonware.Buf
open commonware_storage.metadata.storage (Inner Wrapper Info)
open commonware_runtime.iobuf.buf (IoBufMut IoBuf)
open Commonware.Std (beBytes crc32)
open Commonware.Std.Collections (find lookup)

/-- The state of the patch loop in `w`: the keys still to patch, and the handle. The buffer of
the target copy is valid with that of the kept copy and the handles `fr` held besides, and frames
entries with the keys of the map. -/
structure Patching (s : InnerS) (hd tl : Bytes) (rest : List U64) (sj : InnerS) (fr : List Handle)
    (w : World) :
    Prop where
  mid : Mid s sj
  lens : (wat sj.state.blobs (tgt s)).lengths = (copy s (tgt s)).lengths
  bufs : Bufs w (.mut (wat sj.state.blobs (tgt s)).data :: .mut (copy s (cur s)).data :: fr)
  data : ∃ es : List KV,
    view w (.mut (wat sj.state.blobs (tgt s)).data) = some (hd ++ encBody es ++ tl) ∧
    es.map Prod.fst = s.map.entries.map Prod.fst ∧
    ∀ (i : Nat) (e : KV), s.map.entries[i]? = some e → e.1 ∉ rest → es[i]? = some e
  keys : ∀ k ∈ rest, k ∈ s.map.entries.map Prod.fst

/-- What one round of the patch loop reads and writes (storage.rs:407-415): the offset of the
value of the key, the staged value, and the bytes with the value written in place, which frame
entries that agree with the map at one more key. -/
theorem patch_facts {s sj : InnerS} {w0 w : World} {fr : List Handle} (hv : Valid w0 s)
    (hsm : Small s)
    {hd tl : Bytes} (h8 : hd.size = 8) (h4 : tl.size = 4) {k : U64} {rest : List U64}
    (hP : Patching s hd tl (k :: rest) sj fr w)
    (hL : ∀ (i : Nat) (e : KV), s.map.entries[i]? = some e →
      find e.1 (copy s (tgt s)).lengths.entries = some ⟨⟨(16 + 17 * i).toUInt64⟩, ⟨9⟩⟩) :
    ∃ (v : V64) (st en : Usize) (a : Bytes),
      find k (wat sj.state.blobs (tgt s)).lengths.entries = some ⟨st, ⟨9⟩⟩ ∧
      lookup k sj.map.entries = some v ∧
      Usize.add st ⟨9⟩ = pure en ∧
      view w (.mut (wat sj.state.blobs (tgt s)).data) = some a ∧
      st.val.toNat + 9 = en.val.toNat ∧ en.val.toNat ≤ a.size ∧
      ∃ es : List KV, writeAt a st.val.toNat (#[8] ++ beBytes 8 v._0.toNat) =
          hd ++ encBody es ++ tl ∧
        es.map Prod.fst = s.map.entries.map Prod.fst ∧
        ∀ (i : Nat) (e : KV), s.map.entries[i]? = some e → e.1 ∉ rest → es[i]? = some e := by
  have hc := hv.cursor
  obtain ⟨es, hdata, hkeys, hsame⟩ := hP.data
  obtain ⟨i, v, hi⟩ := getElem_of_key (hP.keys k (List.mem_cons_self))
  obtain ⟨e', he', hek⟩ := key_at hkeys hi
  have hil : i < s.map.entries.length := (List.getElem?_eq_some_iff.mp hi).1
  have hlen : es.length = s.map.entries.length := by
    have := congrArg List.length hkeys; simpa using this
  have hsmall : s.map.entries.length ≤ 240 := hsm
  have hst : ((16 + 17 * i).toUInt64).toNat = 16 + 17 * i := toNat_toUInt64 (by omega)
  have h9 : (⟨9⟩ : Usize).val.toNat = 9 := rfl
  have hN := framed_size hd tl es h8 h4
  have hval := writeAt_value hd tl es h8 he' v
  refine ⟨v, ⟨(16 + 17 * i).toUInt64⟩, ⟨(16 + 17 * i + 9).toUInt64⟩, _, ?_, ?_, ?_, hdata, ?_,
    ?_, es.set i (e'.1, v), ?_, ?_, ?_⟩
  · rw [hP.lens]; exact hL i (k, v) hi
  · rw [hP.mid.map]; exact (lookup_eq_getElem k v hv.sorted).mpr ⟨i, hi⟩
  · rw [usize_add _ _ (by rw [h9]; show ((16 + 17 * i).toUInt64).toNat + 9 < _; omega)]
    show pure (⟨(((16 + 17 * i).toUInt64).toNat + 9).toUInt64⟩ : Usize) = _
    rw [hst]
  · show ((16 + 17 * i).toUInt64).toNat + 9 = ((16 + 17 * i + 9).toUInt64).toNat
    rw [hst, toNat_toUInt64 (by omega)]
  · show ((16 + 17 * i + 9).toUInt64).toNat ≤ _
    rw [toNat_toUInt64 (by omega), hN]; omega
  · show writeAt _ ((16 + 17 * i).toUInt64).toNat (encVal v) = _
    rw [hst, hval]
  · rw [set_keys he', hkeys]
  · intro j e2 hj hnot
    by_cases hij : j = i
    · subst hij
      have : e2 = (k, v) := Option.some.inj (hj.symm.trans hi)
      rw [this, hek, List.getElem?_set_self (by omega)]
    · have hne : e2.1 ≠ k := fun hk => hij (key_inj hv.sorted hj hi hk)
      rw [List.getElem?_set_ne (Ne.symm hij)]
      exact hsame j e2 hj (by
        intro hmem
        rcases List.mem_cons.mp hmem with h1 | h1
        · exact hne h1
        · exact hnot h1)

/-- The buffers of the copies of a handle whose buffers show bytes, the target one first. -/
theorem BufShows.tgt_bufs {s : InnerS} {w : World} {cb : Copies} {fr : List Handle}
    (hb : BufShows w s fr cb) (hc : cur s < 2) :
    Bufs w (.mut (copy s (tgt s)).data :: .mut (copy s (cur s)).data :: fr) := by
  have hb2 : Bufs w (.mut (copy s 0).data :: .mut (copy s 1).data :: fr) := hb.bufs
  rcases (by unfold tgt; omega :
      (cur s = 0 ∧ tgt s = 1) ∨ (cur s = 1 ∧ tgt s = 0)) with ⟨h0, h1⟩ | ⟨h1, h0⟩
  · rw [h0, h1]; exact Buf.perm hb2 (List.Perm.swap _ _ _)
  · rw [h0, h1]; exact hb2

/-- The old target copy of a key-stable handle frames entries with the keys of the map. -/
theorem patching_start {s : InnerS} {w : World} {fr : List Handle} (hv : Valid w s)
    (hsh : BufShows w s fr (copiesOf w s)) (hks : keyStable s) {tc : Usize}
    (htc : tc.val.toNat = tgt s) {nnv : U64}
    (hn : nnv.toNat = s.state.next_version.toNat + 1) :
    ∃ (hd tl : Bytes), hd.size = 8 ∧ tl.size = 4 ∧
      Patching s hd tl (copy s (tgt s)).modified.items
        { s with state := { s.state with cursor := tc, next_version := nnv } } fr w ∧
      ∀ (i : Nat) (e : KV), s.map.entries[i]? = some e →
        find e.1 (copy s (tgt s)).lengths.entries = some ⟨⟨(16 + 17 * i).toUInt64⟩, ⟨9⟩⟩ := by
  have hc := hv.cursor
  have hkt : s.state.key_order_changed ≤ (copy s (tgt s)).version := by
    have h1 := UInt64.lt_iff_toNat_lt.mp hks
    refine UInt64.le_iff_toNat_le.mpr ?_
    rcases hv.step with h2 | h2
    · omega
    · have := UInt64.lt_iff_toNat_lt.mp h2; omega
  obtain ⟨es0, hf⟩ := hv.fresh (tgt s) (tgt_lt hc) hkt
  have hview : view w (.mut (copy s (tgt s)).data) =
      some (encCopy (copy s (tgt s)).version es0) := by
    rw [hsh.shows _ (tgt_lt hc)]; exact congrArg some hf.data
  refine ⟨beBytes 8 (copy s (tgt s)).version.toNat,
    beBytes 4 (crc32 (encPayload (copy s (tgt s)).version es0)).toNat, beBytes_size _ _,
    beBytes_size _ _, ⟨mid_start htc hn hv.two, rfl, hsh.tgt_bufs hc,
      ⟨es0, hview, hf.keys, hf.same⟩, hf.mod⟩, ?_⟩
  intro i e hi
  obtain ⟨e0, he0, hk0⟩ := key_at hf.keys hi
  rw [← hk0]
  exact hf.lens i e0 he0

/--
The commit of a key-stable handle (storage.rs:397-500): the patch loop puts every modified
value into the buffer of the target copy in place, then the overwrite path writes it whole.

Premises: the handle is valid in `w` and its buffers show the bytes of `w`. `V`
is kept by `Stays fp` for every `fp` and holds in `w`. `Q` accepts a crash in every world
that differs from `w` only in the cells of the copies' buffers. In every world aside from `w`
where `V` holds the plan holds.

* Ok, Err, panic, crash, divergence: as the plan says (`commitPost`). The buffer calls add a
  crash in a world that differs from `w` only in the cells of the copies' buffers (the clone of
  the frozen copy) and nothing else.
-/
theorem bb13_over_laws {lent : List (InnerS → M Unit)} {s : InnerS} {w : World} {fr : List Handle}
    (hv : Valid w s) (hsh : BufShows w s fr (copiesOf w s)) (hsm : Small s)
    (hq : s.state.pending = none) (hks : keyStable s) (pipelined : Bool) {tc : Usize}
    (htc : tc.val.toNat = tgt s) {nnv : U64}
    (hn : nnv.toNat = s.state.next_version.toNat + 1)
    {V : World → Prop} (hVs : BufStable V) (hV : V w)
    {Q : Post (RRes SyncHandle × InnerS)}
    (hcr : ∀ w1, Stays (foot w (bufsOf s)) w w1 → Q.crash w1)
    (h : ∀ w1, Aside (bufsOf s) (.mut (copy s (cur s)).data :: fr) w w1 → V w1 →
      wpv V (wholeOps (copy s (tgt s)).blob (newBytes s) pipelined)
        (commitPost fr w s Q) w1) :
    wpv V (Piece.bb13 lent pipelined s.state.next_version s.state.key_order_changed
      (copy s (cur s)).version nnv tc s) Q w := by
  have hc := hv.cursor
  have ht2 : tc.val.toNat < s.state.blobs.size := by rw [htc, hv.two]; exact tgt_lt hc
  have hlt2 : Usize.lt tc 2 = true := usize_lt_two (htc ▸ tgt_lt hc)
  have hlt : U64.lt s.state.key_order_changed (copy s (cur s)).version = true :=
    u64_lt_true hks
  have hk0 : view w (.mut (copy s (cur s)).data) = some (copiesOf w s (cur s)) :=
    hsh.shows _ hc
  have hkb : Bufs w (.mut (copy s (cur s)).data :: fr) := Buf.forget (hsh.tgt_bufs hc)
  obtain ⟨hd, tl, h8, h4, hP0, hL⟩ := patching_start hv hsh hks htc hn
  unfold Piece.bb13
  simp only [hlt2, massert, ite_true, pure_bind, hlt, index_wrap ht2,
    alloc.collections.btree.set.BTreeSet.iter, core.iter.traits.collect.IntoIterator.into_iter]
  rw [htc]
  refine wpv_rustLoop_variant
    (fun st w' => V w' ∧ Aside (bufsOf s) (.mut (copy s (cur s)).data :: fr) w w' ∧ ∃ rest sj,
      st = (pipelined, s.state.next_version, tc, true, ⟨rest⟩, sj) ∧
      Patching s hd tl rest sj fr w' ∧
      FootFrom (foot w (bufsOf s)) w w' [.mut (wat sj.state.blobs (tgt s)).data])
    (fun st _ => st.2.2.2.2.1.rest.length) ?_ ⟨hV, Aside.refl hkb, _, _, rfl, hP0,
      FootFrom.sub fun _ hx => by
        rw [List.mem_singleton] at hx; subst hx; rw [← copy_eq_wat]; exact mem_bufsOf (tgt_lt hc)⟩
  rintro _ w' ⟨hV', ha', rest, sj, rfl, hP, hPF⟩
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
    exact wpv_exit _ (bb38_over_laws hv hsm hq hP.mid htc pipelined h8 h4
      (fun i e hi => hP.lens ▸ hL i e hi) hVs hP.bufs hdata hk' ha' hPF hV' hcr h)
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
      encode_size_val, beq_self_eq_true, ite_true, f3, bind_assoc]
    -- The round writes through `as_mut` and the end of the borrow.
    refine wpv_buf (wp_and (wp_and (Laws.as_mut_full hbj hdata) (as_mut_end hbj))
      (as_mut_fresh _ w' hbj)) (as_mut_always _ hbj) (hVs _ _) hV' ?_ (fun h => h.1.1.elim)
      (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
    rintro ⟨r1, k1⟩ w1 ⟨⟨⟨hw1, hr1, hk1⟩, he1⟩, hfr1⟩ - hV1
    subst w1
    simp only at hr1
    subst hr1
    simp only [g1, g2, g3, pure_bind, bind_assoc]
    refine wpv_buf (wp_and (hk1 _ (.mut (copy s (cur s)).data :: fr) _ hbj hsz)
      (hfr1 _ _ _ hbj (hsz.trans (view_size hbj hdata))))
      ((he1 _).2 _ _ hbj) (hVs _ _)
      hV1 ?_ (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
    rintro b' w2 ⟨⟨hb2, hv2, -, -, hf2, hu2⟩, hfb⟩ hst2 hV2
    simp only [index_wrap htj, set_wrap htj, pure_bind, wpv_pure, Post.loop_ok_inl]
    rw [htc]
    have hm2 := hP.mid.set hc { (wat sj.state.blobs (tgt s)) with data := b' } hP.mid.blob
    have hw2 : wat (sj.state.blobs.setIfInBounds (tgt s)
        { (wat sj.state.blobs (tgt s)) with data := b' }) (tgt s) =
        { (wat sj.state.blobs (tgt s)) with data := b' } :=
      wat_set_self (hP.mid.two ▸ tgt_lt hc) _
    refine ⟨⟨⟨hV2, ha'.step hPFj hst2 hb2 hf2, _, _, rfl, ⟨hm2, ?_, ?_, ⟨es', ?_, hkeys', hsame'⟩,
      fun k' hk' => hP.keys k' (List.mem_cons_of_mem _ hk')⟩, ?_⟩, Nat.lt_succ_self _⟩, hV2⟩
    · rw [hw2]; exact hP.lens
    · rw [hw2]; exact hb2
    · rw [hw2]; exact hv2.trans (congrArg some hes')
    · rw [hw2]; exact hPFj.trans ha'.len hfb

end Commonware.Proofs.Metadata.Real
