import Commonware.Std.BufferLawsGuar
import Commonware.Core.PollLaws

/-!
# The memory side of storage I/O

A storage read hands back a buffer that holds the bytes read, and a storage write sends the
readable bytes of the buffers it is given. Both touch buffer memory: the runtime allocates
the buffer of a read and the operating system fills it, and the system reads the cells of a
write's buffers. The glue of `Glue/Model.lean` and `Glue/ReadMany.lean` reaches buffer
memory only through the two steps of `Std/BufferIO.lean`, whose laws this file states, so a
statement about extracted storage code does not depend on how a buffer keeps its bytes.

```text
 step              Rust                                     Std/BufferIO.lean
 readOut bytes c   IoBufMut::with_capacity(len), the read   the generated with_capacity, the
                   fills it, IoBufsMut::from (runtime)      bytes stored at its pointer, the
                                                            generated set_len and From
 ioBytes io        the cells of the chunks of io, read      the readable cells of each chunk,
                   by the write system call                 laid end to end
```

`LawProof/IO.lean` proves the laws below over the two steps. They use only `Bufs`, `view`,
`foot`, `Keeps` and `Unmoved` of `Std/BufferLaws.lean` and `Stays` and `FootFrom` of
`Std/BufferLawsGuar.lean`, so `rely` keeps their posts when other tasks act.
-/

namespace Commonware.Buf

open Commonware
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/--
The buffer of a read: a new handle, valid with the others, whose readable bytes are `bytes`.
No cell that existed changed and nothing else of the world changed. Premises: the handles
`hs` are valid, `bytes.size < 2 ^ 63` (the length of a slice, so of every read the runtime
hands back). Outcomes: ok as above, never a panic, a crash or divergence.
-/
theorem readOut_spec {w : World} {hs : List Handle} (bytes : Array U8) (capacity : Nat)
    (hb : Bufs w hs) (_hsz : bytes.size < 2 ^ 63) :
    wp (readOut bytes capacity)
      { ok := fun y w' => Bufs w' (.muts y :: hs) ∧ view w' (.muts y) = some bytes
          ∧ Stays [] w w' ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  first
  | exact Commonware.LawProof.readOut_spec_of
  | (apply Commonware.LawProof.readOut_spec_of <;> assumption)
  | (apply Commonware.LawProof.readOut_spec_of; done)

/--
The bytes of a write: the readable bytes of `io`, read in place, the world unchanged.
Premise: `io` is valid with the handles `hs`. Outcomes: ok as above, never a panic, a crash
or divergence.
-/
theorem ioBytes_spec {w : World} {io : IoBufs} {hs : List Handle}
    (_hb : Bufs w (.bufs io :: hs)) :
    wp (ioBytes io) { ok := fun a w' => w' = w ∧ view w (.bufs io) = some a } w := by
  first
  | exact Commonware.LawProof.ioBytes_spec
  | (apply Commonware.LawProof.ioBytes_spec <;> assumption)
  | (apply Commonware.LawProof.ioBytes_spec; done)

/-- The read buffer is a handle of new cells. -/
theorem readOut_fresh (bytes : Array U8) (capacity : Nat) (w : World) :
    wp (readOut bytes capacity) (freshPost (foot w []) w fun y => [.muts y]) w := by
  first
  | exact Commonware.LawProof.readOut_fresh
  | (apply Commonware.LawProof.readOut_fresh <;> assumption)
  | (apply Commonware.LawProof.readOut_fresh; done)

/--
A poll makes the buffer of a read to its end, as an await does, then goes on in `g`: making
it waits for nothing. Premise: the run of `readOut` meets, at each outcome, what the poll of
`g` needs. Outcomes: those of `readOut` (ok only), then those of the poll of `g`. The
generated body has no wait, lock, rlock or yield, so `wp_poll_op_bind` steps through each of
its effects.
-/
theorem readOut_poll_bind {β : Type} {bytes : Array U8} {capacity : Nat}
    {g : IoBufsMut → Future β} {Q : Post (Option β × Future β)} {w : World}
    (h : wp (readOut bytes capacity)
      { ok := fun y w' => wp (Future.poll (g y)) Q w', panic := Q.panic, crash := Q.crash,
        div := Q.div } w) :
    wp (Future.poll (readOut bytes capacity >>= g)) Q w := by
  first
  | exact Commonware.LawProof.readOut_poll_bind
  | (apply Commonware.LawProof.readOut_poll_bind <;> assumption)
  | (apply Commonware.LawProof.readOut_poll_bind; done)

end Commonware.Buf
