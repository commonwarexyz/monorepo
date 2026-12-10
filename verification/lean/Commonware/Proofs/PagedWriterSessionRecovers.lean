import Commonware.Proofs.PagedWriterSession

/-!
# What a crash content recovers to, by running the generated recovery again

A worked example on the fixed session of `PagedWriterSession.lean`. Restarts are quantified
over pre-opened idle worlds and the file limit is a premise of each restart. The per-call
statements of `PagedWriterClient*.lean` replace both for client programs.

`PagedWriterSession.lean` states the session on bytes: after Ok every crash content has valid
data `D0 ++ data`, otherwise every crash content holds `D0` as a recoverable prefix. This file
says what those two predicates mean for the next run, and the one after it, by running the
generated `recover` again on every world a restart can give.

```text
 restart world for c   idle, fresh, well formed, the handle holds a file with durable bytes c
                       and an empty log, the id counter of the cache exists, any capacity,
                       any cache of the same page size, c plus one page inside the file limit
 RecoverStep           recover on every restart world for c never panics and ends.
                       Ok s: a property of the bytes s holds, and one of every crash content.
                       Err or crash: a property of every crash content.
 Starts X k c          k nested RecoverSteps: every Ok result starts with X, and every crash
                       content of every outcome satisfies Starts X (k - 1) again
 Exact X k c           the same with Ok results equal to X, while no recovery failed
```

The invariant on disk contents that closes the induction is `PrefixHeld ps c X`:
`recover_spec` returns `validData c`, which starts with `X`, and leaves crash contents that
hold `validData c`, hence `X`. No premise on the checksum function: where a torn slot could
verify by collision, recovery returns more bytes, never fewer.
-/

namespace Commonware.Proofs.PagedSession

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedBuild
open Commonware.Proofs.PagedJournal (PrefixHeld IsPre)
open Commonware.Proofs.PagedOpen (OpenEnv)
open Commonware.Proofs.PagedTip (un nextMul)

/--
One recovery of the content `c`. On every restart world for `c` the generated `recover` never
panics and ends. If it returns Ok, `okv` holds of the writer and the file its handle holds,
and `NextOk` of every crash content. If it returns Err or the process dies, `NextBad` holds
of every crash content.

The restart world: nothing pending, `b` is a plain handle of a file named `nm` in a fresh,
well formed world, the log of the file is empty and its durable bytes are `c`, the size
argument is their length, the cache has page size `ps` and its id counter is a weak counter, the
capacity rounded to pages fits `usize`, and `c` plus one page is inside the file limit of
the model.
-/
def RecoverStep (nm : BlobName) (ps : Nat)
    (okv : World → Writer Blob Recovering → File → Prop)
    (NextOk NextBad : Bytes → Prop) (c : Bytes) : Prop :=
  ∀ (w : World) (b : Blob) (f : File) (size : U64) (cap : Usize) (cr : cache.CacheRef)
    (x : U64) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions),
    w.pending = [] → Held b.id f nm w → f.log = [] → f.durable = c → size.toNat = c.size →
    psC cr = ps → nextMul (un cap) ps < 2 ^ 64 → c.size + (ps + 12) + dataOffset ≤ fileMax →
    w.WeakCounter (OpenEnv.counter cr).id x →
    wp (recover b size cap cr buf o)
      { ok := fun r w' =>
          match r with
          | .Ok s => (∃ f', w'.disk.handle? s.blob.val.id = some f' ∧ okv w' s f') ∧
              CrashSafe (FileIn b.id nm NextOk) w'
          | .Err _ => CrashSafe (FileIn b.id nm NextBad) w'
        panic := False
        crash := fun w' => CrashSafe (FileIn b.id nm NextBad) w'
        div := False } w

/-- `k` nested recoveries of the content `c` return bytes that start with `X`: each Ok result
starts with `X`, and every crash content any of them leaves recovers that way again. -/
def Starts (nm : BlobName) (ps : Nat) (X : Bytes) : Nat → Bytes → Prop
  | 0 => fun _ => True
  | k + 1 => RecoverStep nm ps (fun w s f' => IsPre X (dataOf w s f')) (Starts nm ps X k)
      (Starts nm ps X k)

/-- `k` nested recoveries of the content `c` return exactly `X` while none fails: an Ok result
is `X` and leaves crash contents that recover exactly again. After an Err or a crash the
crash contents recover to bytes that start with `X` (`Starts`). -/
def Exact (nm : BlobName) (ps : Nat) (X : Bytes) : Nat → Bytes → Prop
  | 0 => fun _ => True
  | k + 1 => RecoverStep nm ps (fun w s f' => dataOf w s f' = X) (Exact nm ps X k)
      (Starts nm ps X k)

/-! ## One recovery -/

/--
One recovery, from `recover_spec`. An Ok result is the valid data of `c`, the crash contents
of the Ok world have the valid data of `c`, and the crash contents of every other outcome
hold the valid data of `c`. So any `okv`, `NextOk`, `NextBad` that follow from these hold.
Premise: the page size is not zero.
-/
theorem recover_step
    {nm : BlobName} {ps : Nat} (hps : 0 < ps) {c : Bytes}
    {okv : World → Writer Blob Recovering → File → Prop} {NextOk NextBad : Bytes → Prop}
    (hok : ∀ w s f', dataOf w s f' = validData ps c → okv w s f')
    (hnok : ∀ c', validData ps c' = validData ps c → NextOk c')
    (hbad : ∀ c', PrefixHeld ps c' (validData ps c) → NextBad c') :
    RecoverStep nm ps okv NextOk NextBad c := by
  intro w b f size cap cr x buf o hi hh hlog hc hsize hpc hcap hlim hid
  subst hc
  subst hpc
  have hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0 := by
    intro h0
    unfold psC at hps
    rw [h0] at hps
    exact absurd hps (by decide)
  refine wp_mono (recover_spec hi hh hlog size hsize cap cr hps0 hcap hlim hid buf o)
    (fun r w' hr => ?_) id (fun w' hr => CrashSafe.file_mono hbad hr) id
  cases r with
  | Err e => exact CrashSafe.file_mono hbad hr
  | Ok s =>
    obtain ⟨⟨g, hinv, -, -, hd⟩, -, -, -, -, hex⟩ := hr
    exact ⟨⟨g.f, hinv.held.plain.handle, hok w' s g.f hd⟩, CrashSafe.file_mono hnok hex⟩

/-! ## Closed under repeated recovery -/

/--
The invariant is closed under repeated recovery. A content that holds `X` as a recoverable
prefix recovers to bytes that start with `X`, and so does every crash content that any
number of nested recoveries leaves, whether they return Ok, return Err or die.
Premise: the page size is not zero. No premise on the checksum function.
-/
theorem starts_of_held
    {nm : BlobName} {ps : Nat} (hps : 0 < ps) {X : Bytes} (k : Nat) :
    ∀ c, PrefixHeld ps c X → Starts nm ps X k c := by
  induction k with
  | zero => exact fun _ _ => trivial
  | succ k ih =>
    intro c h
    refine recover_step hps (fun _ s f' hd => ?_) (fun c' hc' => ih c' ?_)
      (fun c' hc' => ih c' (held_of_valid hps hc' h))
    · rw [hd]
      exact held_pre hps h
    · have := validData_held hps c'
      rw [hc'] at this
      exact held_of_valid hps this h

/--
A content whose valid data is `X` recovers to exactly `X`, and so does the crash content of
every Ok recovery. Once a recovery returns Err or dies, its crash contents recover to bytes
that start with `X` (`starts_of_held`): a torn checksum slot may verify by collision and add
bytes. Premise: the page size is not zero.
-/
theorem exact_of_valid
    {nm : BlobName} {ps : Nat} (hps : 0 < ps) {X : Bytes} (k : Nat) :
    ∀ c, validData ps c = X → Exact nm ps X k c := by
  induction k with
  | zero => exact fun _ _ => trivial
  | succ k ih =>
    intro c h
    subst h
    exact recover_step hps (fun _ s f' hd => hd) (fun c' hc' => ih c' hc')
      (fun c' hc' => starts_of_held hps k c' hc')

/-! ## The headlines -/

/--
Recovery of a paged blob returns the longest valid prefix of its bytes, and no crash or
error on the way loses any of it for the runs that follow.

Premises: an idle, fresh, well formed world in which `b` is a plain handle of a file with an
empty log and ANY durable bytes (`hi`, `hh`, `hlog`). `hsize`: the size argument is their
length. `hps0`, `hcap`: nonzero page size, the capacity rounded to pages fits `usize`.
`hfit`: the file plus one page is inside the file limit of the model. `hid`: the id counter
of the cache exists. No premise on the checksum function. No operation is assumed.

Outcomes, with `D0 = validData` of the durable bytes (`validLen_valid`, `validLen_max`).
- Ok: the writer holds exactly `D0`, and every crash content recovers to exactly `D0` for
  any number of further recoveries (`Exact`). Err: every crash content recovers to bytes that
  start with `D0`, for any number of further recoveries that may fail or die (`Starts`).
- Panic: never.
- Crash, at any wait of `open`, the scan, the drop or `truncate`: as Err.
- Divergence: never.
-/
theorem recover_recovers
    {w : World} {b : Blob} {f : File} {nm : BlobName}
    (hi : w.pending = []) (hh : Held b.id f nm w) (hlog : f.log = []) (size : U64)
    (hsize : size.toNat = f.durable.size) (cap : Usize) (cr : cache.CacheRef)
    (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0) (hcap : nextMul (un cap) (psC cr) < 2 ^ 64)
    (hfit : f.durable.size + (psC cr + 12) + dataOffset ≤ fileMax) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) :
    wp (recover b size cap cr buf o)
      { ok := fun r w' =>
          match r with
          | .Ok s =>
            (∃ f', w'.disk.handle? s.blob.val.id = some f' ∧
              dataOf w' s f' = validData (psC cr) f.durable) ∧
            CrashSafe (FileIn b.id nm fun c =>
              ∀ k, Exact nm (psC cr) (validData (psC cr) f.durable) k c) w'
          | .Err _ => CrashSafe (FileIn b.id nm fun c =>
              ∀ k, Starts nm (psC cr) (validData (psC cr) f.durable) k c) w'
        panic := False
        crash := fun w' => CrashSafe (FileIn b.id nm fun c =>
          ∀ k, Starts nm (psC cr) (validData (psC cr) f.durable) k c) w'
        div := False } w := by
  have hps : 0 < psC cr := Nat.pos_of_ne_zero fun h => hps0 (UInt16.toNat_inj.mp h)
  refine wp_mono (recover_spec hi hh hlog size hsize cap cr hps0 hcap hfit hid buf o)
    (fun r w' hr => ?_) id
    (fun w' hr => CrashSafe.file_mono (fun c hc k => starts_of_held hps k c hc) hr) id
  cases r with
  | Err e => exact CrashSafe.file_mono (fun c hc k => starts_of_held hps k c hc) hr
  | Ok s =>
    obtain ⟨⟨g, hinv, -, -, hd⟩, -, -, -, -, hex⟩ := hr
    exact ⟨⟨g.f, hinv.held.plain.handle, hd⟩,
      CrashSafe.file_mono (fun c hc k => exact_of_valid hps k c hc) hex⟩

/--
A session on a paged blob with ANY durable bytes (recover, convert, append, sync) never
loses a recovered byte: after Ok a restart recovers exactly the recovered bytes followed by
the appended data, and after an error or a crash at any point a restart recovers bytes that
start with the recovered bytes, however often recovery itself fails or dies.

Premises: those of `recover_recovers` (idle, fresh, well formed world, `b` a plain handle of
a file with an empty log and any durable bytes, the size argument their length, nonzero page
size, capacity bound, the file plus one page inside the file limit of the model, the id
counter of the cache exists), and `hdata`: the data leaves less than one page buffered. No
premise on the flush threshold of the tip buffer, none on the checksum function, and no
operation is assumed. The destructor of the blob handle is `Blob.close`.

Outcomes, with `D0 = validData` of the durable bytes, the longest valid prefix.
- Ok: the writer holds exactly `D0 ++ data`. Every crash content recovers to exactly
  `D0 ++ data` (`Exact`: for every restart world and any number of recoveries that return Ok,
  and to bytes that start with `D0 ++ data` once one of them fails or dies).
  Err: every crash content recovers to bytes that start with `D0` (`Starts`: for every
  restart world and any number of recoveries, whether they return Ok, return Err or die).
- Panic: never.
- Crash, at any wait of `open`, the scan, the drop, `truncate` or `sync`: as Err.
- Divergence: never.

On bytes the same statement is `session_spec`: valid data `D0 ++ data` after Ok, `PrefixHeld`
of `D0` otherwise. Covered concurrency: none, the world is idle and the session is its only
task. A restart world inside `Exact` and `Starts` asks again that the content plus one page is
inside the file limit: the crash posts of `truncate` and `sync` give no upper bound on the
length of a crash content.
-/
theorem session_recovers
    {w : World} {b : Blob} {f : File} {nm : BlobName}
    (hi : w.pending = []) (hh : Held b.id f nm w) (hlog : f.log = []) (size : U64)
    (hsize : size.toNat = f.durable.size) (cap : Usize) (cr : cache.CacheRef)
    (hps0 : (WriterEnv.pageSizeOf cr).val ≠ 0) (hcap : nextMul (un cap) (psC cr) < 2 ^ 64)
    (hfit : f.durable.size + (psC cr + 12) + dataOffset ≤ fileMax) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) (data : Array U8)
    (hdata : validLen (psC cr) f.durable % psC cr + data.size < psC cr) :
    wp (session b size cap cr buf o data)
      { ok := fun r w' =>
          match r with
          | .Ok s =>
            (∃ f', w'.disk.handle? s.blob.val.id = some f' ∧
              dataOf w' s f' = validData (psC cr) f.durable ++ data) ∧
            CrashSafe (FileIn b.id nm fun c =>
              ∀ k, Exact nm (psC cr) (validData (psC cr) f.durable ++ data) k c) w'
          | .Err _ => CrashSafe (FileIn b.id nm fun c =>
              ∀ k, Starts nm (psC cr) (validData (psC cr) f.durable) k c) w'
        panic := False
        crash := fun w' => CrashSafe (FileIn b.id nm fun c =>
          ∀ k, Starts nm (psC cr) (validData (psC cr) f.durable) k c) w'
        div := False } w := by
  have hps : 0 < psC cr := Nat.pos_of_ne_zero fun h => hps0 (UInt16.toNat_inj.mp h)
  refine wp_mono
    (session_spec hi hh hlog size hsize cap cr hps0 hcap hfit hid buf o data hdata)
    (fun r w' hr => ?_) id
    (fun w' hr => CrashSafe.file_mono (fun c hc k => starts_of_held hps k c hc) hr) id
  cases r with
  | Err e => exact CrashSafe.file_mono (fun c hc k => starts_of_held hps k c hc) hr
  | Ok s =>
    obtain ⟨⟨g, hinv, -, -, hd⟩, -, -, -, -, hex⟩ := hr
    exact ⟨⟨g.f, hinv.held.plain.handle, hd⟩,
      CrashSafe.file_mono (fun c hc k => exact_of_valid hps k c hc) hex⟩

end Commonware.Proofs.PagedSession
