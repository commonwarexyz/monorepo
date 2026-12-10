# Properties as Rust functions

Every theorem in this tree is one task running a script of public calls. A reviewer asked what
happens with a second task, with a future dropped by `select!`, and how anyone can audit what a
Lean statement really assumes. This page answers with one design. A property is a plain Rust
function that drives the public API and asserts. The Lean side proves one fixed sentence about
every such function: on every tape, the extracted function does not panic.

Each claim below is marked MEASURED (with what was run) or PLANNED.

## 1. What the theorems quantify over today

| Covered | Not covered |
|---|---|
| One caller task. | A second task on the same blob, cache or store. |
| A finite script of public calls, of any length. | A future dropped at an `.await` (by `select!`, a timeout, an aborted task). |
| Every schedule of the caller's own background requests (the oracle tape). | What a dropped future leaves for the next call or for a reopen. |
| Every injected failure and every crash point. | Liveness beyond the "total" statements (panic, divergence: never). |

MEASURED (grep over `verification/HEADLINES.md`): `M.par` 0 hits, `M.both` 0, `spawn` 0,
`cancel` 0. `Core/Wp.lean` says why the left column holds: the world holds the oracle, so a
statement for every world covers every schedule, failure and crash point of the model. The
semantics has the missing parts: `Core/Conc.lean` interleaves tasks one effect at a time
(`both`), `Core/RawConc.lean` has rely-guarantee posts, and `M.cancel` runs the cleanups a
dropped future owes. No headline uses them.

MEASURED (read): the paged headline `PagedSpec.script` also has a scope premise, `ScriptOk`: no
append completes a page, and every read lies in the page that holds the end of the bytes.

```text
 covered today                              not covered
 -------------                              -----------
 task A: open -> append -> sync -> read     task A: append ..await.. X  (dropped by select!)
            ^      ^                        task B:        append -> sync   (same page cache)
            |      |                                                 crash
   background completions of A's own        reopen -> read: what must hold?
   requests interleave at these points
```

## 2. The form

A property is an `async fn` in the crate `verification/properties`. It takes the runtime
context and its inputs, drives the public API (open, append, sync, `select!`, a spawn, a drop,
a crash and a reopen), and asserts. There is no macro, no annotation and no change to
production code. The crate is a workspace of its own, like the other crates under
`verification/`.

```rust
// P1, the run before the crash (verification/properties/src/lib.rs, abridged).
pub async fn p1_before<E: Storage + Clock>(
    context: E, partition: &str, name: &[u8], page_size: NonZeroU16, capacity: usize,
    synced: &[u8], tail: &[u8], dropped: Dropped, wait: Duration,
) -> bool {
    let cache = CacheRef::new(page_size, CACHE_PAGES);
    let Ok((blob, 0)) = context.open(partition, name).await else { return false }; // assumption
    let Ok(writer) = Writer::new(blob, 0, capacity, cache).await else { return false };
    let Ok((writer, _)) = writer.append(synced).await else { return false };
    let Ok(writer) = writer.sync().await else { return false };
    match dropped {
        Dropped::Append => drop_append(&context, writer, tail, wait).await,
        Dropped::Sync => { /* append the tail, then drop_sync(&context, writer, wait) */ }
    }
}

// select! polls in order: the timer wins only after the append returned Pending, so the
// append is dropped at the await it reached. Returns whether it was dropped.
async fn drop_append<E: Clock, B: Blob>(context: &E, writer: Writer<B>, tail: &[u8],
                                        wait: Duration) -> bool {
    select! {
        _ = writer.append(tail) => false,
        _ = context.sleep(wait) => true,
    }
}
```

### The theorem: one sentence for every property

PLANNED. For a property `p` with arguments `args`:

```lean
-- Every outcome is accepted except a panic. No post accepts undefined behaviour.
def Post.noPanic : Post a := { ok := fun _ _ => True, crash := fun _ => True, div := True }

theorem p_holds (args) (w : World) : wp (p ctx args) Post.noPanic w
```

MEASURED (read `Core/Wp.lean`): `Post` has one field per outcome. `panic` defaults to
`False`. `Post.holds` maps `.ub` to `False` for every post, so every `wp` fact already
excludes undefined behaviour. Core has no named post for "anything but a panic" today:
`Post.noPanic` above is PLANNED. Setting `div := False` instead gives the total form: the
property also ends on every tape.

A property that spans a crash is two functions, the run before and the run after. Its
sentence puts the second run into the `ok` field of the first:

```lean
-- d ranges over every disk a crash at w' can leave (Runtime/Storage.lean).
def AfterCrash (w' : World) (m : M Unit) : Prop :=
  forall d t, crashStates w' d -> wp m Post.noPanic (reboot d t)

theorem p1_holds (args) (w : World) :
    wp (p1_before ctx args)
      { ok := fun _ w' => AfterCrash w' (p1_after ctx args), crash := fun _ => True,
        div := True } w
```

A reopen without a crash needs no second sentence: it is one function that calls the two runs
in sequence in the same world, as the native test `p1_reopen` does.

`crashStates` and `reboot` exist (MEASURED, `Runtime/Storage.lean`). A crash the tape picks
inside the first run carries no obligation in this sentence. A property that wants one writes
the cut in Rust: the first run races its body against `context.sleep(cut)` and returns what it
saw, and the second run receives that value (PLANNED).

### Inputs and assumptions

| Written in Rust as | Means in the theorem |
|---|---|
| a function argument | for every value |
| an early `return` (`let Ok(..) = .. else { return }`) | an assumption: the property claims nothing on the runs that take it |
| `assert!`, `assert_eq!`, `expect`, `unwrap` | the claim: no run reaches a failing one |
| `assert!(injected(&e))` on an `Err` | an error is allowed only if storage failed (`Error::Io`) |

So every assumption is a line a reviewer reads in Rust. P1 assumes that the blob opens empty
and that the calls before the `select!` succeed. It does not assume that recovery succeeds:
recovery may fail only with an injected storage failure.

### Crash and reopen, in Rust and in the model

| Event | Deterministic runtime (exists) | Model (exists) |
|---|---|---|
| crash | the root future of `Runner::start_and_recover` ends. Storage keeps the synced bytes and resolves the unsynced writes per `FaultConfig`. `Runner::from(checkpoint)` starts the next run. | `Outcome.crash w'`, then `crashStates w' d` and `reboot d t`. |
| reopen without a crash | drop every handle and `open` again in the same run. The old open's unsynced writes become durable or are discarded (`reopen_flush_rate`). | the next `open` in the same world. |
| a dropped future | its pending storage mutation stays accepted and may land after later calls (`reorder_rate`). | `M.cancel`: the cleanups the future owes, innermost first. |

This is how the differential drivers already crash (`differential/src/storefn/paged.rs`: the
crash ends run 1, `recover` is run 2). What is missing: the deterministic runtime crashes only
at the end of a run (a cut inside a run is the `select!` above, PLANNED). Whether a request of a
cancelled future can still land later in the model, as `reorder_rate` allows in Rust, is not
yet checked (PLANNED: a differential case).

## 3. Two risks and their checks

**Vacuity.** An assert that no run reaches is proved for free. Each property carries two
witnesses. A witness tape reaches each assert. A planted wrong implementation makes it panic.

MEASURED natively for P1 (3000 seeds per case, `cargo test` in `verification/properties`):

| Case | Op dropped while pending | Dropped, and bytes past the synced ones recovered | Panics |
|---|---|---|---|
| reopen in the same run | 795 | 430 | 0 |
| crash, default fault config (no write config: unsynced writes are dropped) | 795 | 0 | 0 |
| crash that keeps part of each unsynced write (retention 1 to 99 %, Prefix or Subset) | 795 | 12 | 0 |
| wrong variant: no sync before the drop, then crash | - | - | 2973 of 3000 |

The second row shows why counting matters. With the default crash, nothing past the synced
bytes survives, so the check of those bytes never runs there. The third row exercises it: in 12
runs bytes of the dropped operation survived the crash, and each time they were a prefix of the
tail.

MEASURED for P2 (section 4): in 3000 of 3000 seeds both tasks reach their read. A planted
shared blob does not make P2 fail: the second task's open finds the blob written and takes the
early return of its assumption (3000 reads in 3000 seeds, one per run). The assumption hides
the interference. A wrong implementation that P2 refuses must be planted in the cache, a lookup
that ignores the blob id, and only `mutants.py` can do that, on the generated code (PLANNED).

In Lean (PLANNED): a witness theorem per assert, by running the generated function on one
fixed tape (`wp_of_run`), and rows in `differential/mutants.py` that edit the generated code
of the operation under test (for P1: drop the blob sync inside `Writer::sync`). A mutant is
caught when the property's run on its witness tape panics.

**The model.** A property function makes the PROPERTY auditable in Rust. It does not make the
environment auditable. The storage model (what a crash keeps, how requests reorder), the
schedule model and a clock model stay in Lean and are listed on `TRUST.md`. The deterministic
runtime is their Rust judge: the same function runs natively over seeds, and the differential
suite compares the storage model with it.

## 4. The first properties

### P1: a paged writer operation dropped at an await, then a crash or a reopen

What the docs promise after a dropped future (MEASURED, read `runtime/src/utils/buffer/paged`):
`Writer` says "Storage-mutating functions consume the writer and return it only on success: an
error (or a dropped future) destroys the handle". So "the same handle used again" cannot be
written: the type system forbids it. Nothing is promised about the next open. The module doc
promises "A partial page's durable prefix remains recoverable while it is rewritten". Finding
for the owner: the docs say nothing about what a reopen sees after a dropped `append` or
`sync`.

So P1 states what recovery must give after the drop: the documented recovery succeeds unless
storage fails, and the bytes it keeps are the synced bytes followed by a prefix of the tail.

```rust
// P1, the run after the crash or the reopen (abridged).
pub async fn p1_after<E: Storage>(context: E, partition: &str, name: &[u8],
                                  page_size: NonZeroU16, capacity: usize,
                                  synced: &[u8], tail: &[u8]) -> Option<u64> {
    let cache = CacheRef::new(page_size, CACHE_PAGES);
    let Ok((blob, size)) = context.open(partition, name).await else { return None };
    let writer = match recover(blob, size, capacity, cache).await {
        Ok(writer) => writer,
        Err(error) => { assert!(injected(&error), "recovery failed"); return None }
    };
    let size = writer.size();
    assert!(synced.len() as u64 <= size && size <= (synced.len() + tail.len()) as u64);
    let bytes = /* writer.read_at(0, size): an Err is allowed only if storage failed */;
    let (head, rest) = bytes.as_ref().split_at(synced.len());
    assert_eq!(head, synced, "the synced bytes changed");
    assert_eq!(rest, &tail[..rest.len()], "the bytes past the synced ones are not the tail");
    Some(size)
}

// Recovery::open checks only the last page, so the recovery then truncates to the longest
// prefix whose pages pass their checksums.
async fn recover<B: Blob>(blob: B, size: u64, capacity: usize, cache: CacheRef)
    -> Result<Writer<B>, Error> {
    let recovery = Recovery::open(blob, size, capacity, cache).await?;
    let prefix = recovery.recoverable_prefix_len(0, SCAN_BUFFER, ReadOptions::default()).await?;
    Ok(recovery.truncate(prefix).await?.into())
}
```

MEASURED (`cargo test` in `verification/properties`, 3000 seeds per case, page sizes 8 to 63,
synced 0 to 3 pages, tail 1 to 8 pages, the drop after 0 to 3 ms of runtime time): the four
cases of section 3 pass, and the wrong variant fails.

**What a first version got wrong, and the finding for the owner (MEASURED).** A first
`p1_after` recovered with `Writer::new` alone, whose doc reads "Open a paged blob, repairing
incomplete tail pages before publishing its writer". Under the crash that keeps part of each
unsynced write it failed in 27 of 6000 runs: a read of the synced bytes returned
`InvalidChecksum`. No future had to be dropped: the first, seed 98, is an append that completed
and a crash before any sync. A scratch test read each page after that recovery:

```text
 seed 98: page 41, 8 synced bytes, then a 218 byte append, then the crash
 physical blob after the crash: 169 bytes = 3 pages of 53 (41 + 12 checksum bytes) + 10 bytes
 Writer::new: the last page (page 2) is valid, so it keeps 3 pages: logical size 123

 page 0  [  0,  41)  8 synced bytes + 33 tail bytes   read: InvalidChecksum
 page 1  [ 41,  82)  tail bytes                       read: ok, the expected bytes
 page 2  [ 82, 123)  tail bytes                       read: ok, the expected bytes
```

The crash kept pages 1 and 2 but not the rewrite that made page 0 full. The docs cover this in
another place: `recoverable_prefix_len` says that `Recovery::open` "cannot detect an earlier
page that was lost or corrupted", and the journals call that forward scan
(`storage/src/journal/segmented/fixed.rs`, `variable.rs`). With the scan and a truncate, as in
`recover` above, P1 passes. A scratch run of `contiguous::fixed::Journal` under the same crash
(3000 seeds, items appended, synced, more appended, crash, reopen, read) lost no synced item.
So this is no data loss in the journals. The finding is in the docs: `Writer::new` and
`Recovery::open` do not warn that after a crash their size can cover pages that fail their
checksum, and the module doc's "A partial page's durable prefix remains recoverable while it is
rewritten" holds only with the forward scan. It is also the reviewer's point in small: the
recovery a property assumes is now a line of Rust that anyone can read.

Lemmas P1 would rest on: `PagedSpec.newCache_then_recover` and `PagedSpec.recover`, whose
recovery is the same composition as `recover` above (open, scan, truncate, into), and
`PagedSpec.script` (scripts of append, sync and reads, with their crash clause). Missing:
appends that complete a page (outside `ScriptOk`, and P1's tail spans up to 8 pages), the
cancel of a writer future at an await, a pending request that outlives its future, and a clock
model.

### P2: two tasks, two blobs, one shared page cache

```rust
// P2 (verification/properties/src/lib.rs, abridged). Returns how many tasks reached the read.
pub async fn p2<E: Storage + Spawner + Supervisor>(context: E, partition: String,
    page_size: NonZeroU16, capacity: usize,
    first: (Vec<u8>, Vec<u8>), second: (Vec<u8>, Vec<u8>)) -> usize {
    let cache = CacheRef::new(page_size, CACHE_PAGES);
    let task = context.child("first").spawn({
        let (partition, cache) = (partition.clone(), cache.clone());
        move |context| write_sync_read(context, partition, first, capacity, cache)
    });
    let other = context.child("second")
        .spawn(move |context| write_sync_read(context, partition, second, capacity, cache));
    let Ok(task) = task.await else { panic!("the first task failed") };
    let Ok(other) = other.await else { panic!("the second task failed") };
    usize::from(task) + usize::from(other)
}
// write_sync_read: open the blob (assumption: empty), append, sync, and
// assert_eq!(read_at(0, len), data). Returns whether it reached the read.
```

MEASURED: native, 3000 seeds (page sizes 8 to 63, each blob 1 to 8 pages): passes, both reads
reached every time. Fed to the extractor: refused at `src/lib.rs:193:16`, "a closure that
captures a value whose destructor can run code is given to `Spawner::spawn`, whose model cannot
run its destructor when it drops it" (rule in `extractor/src/discards.rs`).

Rests on: the paged lemmas above, once per task, and `both` with the rely-guarantee posts of
`Core/RawConc.lean`. The rely of each task: the other task touches only cache slots of its own
blob id. Missing (MEASURED by grep: the Lean tree has instances of `Storage` and `Blob`, none
of `Clock` or `Spawner`): a `Spawner` model that drops what a task captures, a join of two
handles, and a cache law stated per blob id under interference.

### P3: Metadata::sync or put_sync dropped, then a reopen (sketch, not compiled)

```rust
pub async fn p3<E: Context>(context: E, cfg: Config<()>, key: U64, old: u64, new: u64,
                            wait: Duration) {
    let Ok(mut m) = Metadata::<_, U64, u64>::init(context.child("m"), cfg.clone()).await
    else { return };
    m.put(key.clone(), old);
    let Ok(mut m) = m.sync().await else { return };
    m.put(key.clone(), new);
    select! { _ = m.sync() => {}, _ = context.sleep(wait) => {} }
    let Ok(m) = Metadata::<_, U64, u64>::init(context.child("again"), cfg).await else { return };
    let value = m.get(&key).copied();
    assert!(value == Some(old) || value == Some(new), "a dropped sync broke atomicity");
}
```

The docs (MEASURED, read `storage/src/metadata/storage.rs`): `sync` "Atomically commit[s]",
and a dropped future destroys the handle. They do not say what a reopen sees after a dropped
sync. P3 states atomicity: the old value or the new one. Rests on: `MetadataSpec.reopen`,
`MetadataSpec.open_settled`, `MetadataSpec.script`. Missing: the cancel of a sync between its
two blob writes, and the clock model.

### P4: a journal append dropped, then a reopen (sketch, not compiled)

```rust
// contiguous::fixed::Journal, the journal of JournalSpec.
let Ok(j) = j.sync().await else { return };                      // n items durable
select! { _ = j.append(&extra) => {}, _ = context.sleep(wait) => {} }
let Ok(j) = Journal::init(context.child("again"), cfg).await else { return };
assert!(j.size() == n || j.size() == n + 1);                    // then read 0..n back
```

Rests on: `JournalSpec` scripts and recovery. Missing: the journal theorems that still take the
premise `OwnerDropsRun` must lose it, the cancel of an append, and P4 as code with its native
run (PLANNED). A scratch run without the drop already passes under the crash that keeps part of
each unsynced write (MEASURED, section 4).

## 5. What the extractor and the model need (MEASURED for P1 and P2)

How P1 was fed (P2 the same, with the root `p2`), as `extractor/tests/run.sh` feeds
`tests/select`: two `cargo check --lib` passes over the crate with the driver as
`RUSTC_WORKSPACE_WRAPPER`, roots `p1_before` and `p1_after`, and the outputs of the six extracted
crates linked in as upstream, the way `extract.sh` runs its survey. The crate's targets section
reuses the trusted rules of the storage crate, the other client of the paged writer (`memory`,
`cells`, `tickets`, the drop models, the erase lists, `imports`). The extractor stops at the first
refusal, so each refusal was resolved or varied to reach the next. Rows other than 4 and 9 were
met on earlier drafts of the same functions, so the table names the construct.

| # | Where | Refusal (abridged) | Class | Resolution |
|---|---|---|---|---|
| 1 | `p1_after` | `CacheRef` has state that changes behind a shared reference (an atomic): list it under `cells` | configuration: a client crate states its trusted rules | reused the storage crate's rules |
| 2 | the blob name, a `const NAME: &[u8]` | unsupported constant of type `&[u8]` | extractor: constants of slice type | names became arguments (adopted) |
| 3 | `assert!(.., "{error}")` in `p1_after` | `Display` of `commonware_runtime::Error`: no hand model (`exact.rs` `fmt_model`) | std model: formatting a crate's error in a panic message | messages without the error (adopted) |
| 4 | `src/lib.rs:98:13`, `context.sleep(wait)` | the future of a trait method, and the io_uring `Sleep` runs code at its drop | runtime model: no clock, and a timer future dropped by `select!` | open: **the delivered P1 stops here** |
| 5 | variant: `std::future::ready(())` as the timer | no model of `core::future::Ready::poll` | std model | used `async {}` |
| 6 | variant: two `select!` in one function | both `__tokio_select_util::Out` map to one Lean name | extractor naming defect | one `select!` per function (adopted) |
| 7 | variant: the timer passed in as `impl Future` | select over a value of type `impl Future` | extractor: a select branch over an opaque future | the select makes its own timer (adopted) |
| 8 | `assert_eq!` on two `&[u8]` | `PartialEq` of slices: no hand instance | std model | a byte loop in the variant |
| 9 | P2, `src/lib.rs:193:16`, the closure given to `spawn` | a closure that captures a value whose destructor can run code is given to `Spawner::spawn` | runtime model: spawn | open: P2 stops here |

With two edits to the delivered crate, the timer replaced by `async {}` (the operation is then
dropped at its first Pending only, not at every await) and the byte loop for `assert_eq!`, the
crate extracts: `Funs.lean` has 618 lines (79 KB), of which `p1_before` 211, `p1_after` 167,
`recover` 85, the two select helpers 36 each and the byte loop 48. The generated files, joined,
elaborate against the library with `lake env lean`. So does this statement:

```lean
def noPanic {a : Type} : Post a := { ok := fun _ _ => True, crash := fun _ => True, div := True }
def awaitF {a : Type} (m : M (Future a)) : M a := m >>= fun f => f
def AfterCrash {a : Type} (w' : World) (m : M a) : Prop :=
  forall d tape, crashStates w' d -> wp m noPanic (reboot d tape)

theorem p1_holds (st : Storage) (partition : String) (name : Array U8)
    (page_size : core.num.nonzero.NonZero U16) (capacity : Usize) (synced tail : Array U8)
    (dropped : commonware_properties.Dropped) (wait : core.time.Duration) (w : World) :
    wp (awaitF (commonware_properties.p1_before st partition name page_size capacity synced tail
        dropped wait))
      { ok := fun _ w' => AfterCrash w' (awaitF (commonware_properties.p1_after st partition name
          page_size capacity synced tail)),
        crash := fun _ => True, div := True } w
```

`Storage` is the model's storage, with the scoped destructors of `Glue/Destructors.lean`. The
only error in that run was the library's guard refusing the scratch proof `sorry`. No sorry is
in the tree. Not measured: a proof, and the model's run of the generated P1 on a witness tape.

What is needed, in order (PLANNED):

| Need | Owner | For |
|---|---|---|
| a `Clock` model: `sleep` is a timer whose firing the tape picks, and its drop deregisters it | runtime model | P1 to P4 as written |
| the cancel of a dropped storage request: may it still land later, as `reorder_rate` allows | runtime model, differential | P1, P3, P4 |
| standalone models of slice `PartialEq`, `core::future::Ready`, and `Display` of a crate error (or a rule that a panic message is not interpreted) | std models | asserts written naturally |
| distinct Lean names for two `select!` in one function, a select over an opaque future, constants of slice type | extractor | properties written naturally |
| a `Spawner` model and a join of two handles | runtime model | P2 |
| `Post.noPanic` in `Core/Wp.lean`, `AfterCrash` in `Runtime/Storage.lean` | Core | every property |

## 6. How this relates to the interface Specs and the differential

```text
 headline layer (new)     property fns in Rust  --->  "wp p noPanic" for every input and tape
                                   | proved from
 lemma layer (today)      Proofs/Interface/*Spec.lean: clauses and scripts of one handle
                                   | about
 generated code           Commonware/Extracted/*  <---  MIR of the production crates
```

The interface Specs stay. They state each public call of one handle over the exposed
interface, and a property's proof composes them (P1: `PagedSpec.newCache_then_recover`,
`PagedSpec.script`). Property functions become the headlines: `HEADLINES.md` would print the
Rust function and the one sentence (PLANNED).

The differential drivers in `differential/src/storefn/*.rs` are already Rust functions of
nearly this shape (MEASURED, read): they open a blob, draw steps from a seed, crash by ending
run 1, and recover in run 2. They record a trace that the Lean replay must match. A property
asserts instead. A property can take a driver's step generator as its input space.

## Summary

| Claim | Status |
|---|---|
| Today's theorems cover one task, a finite script, every tape of that task. No second task, no dropped future. | MEASURED (grep and read) |
| P1 runs natively and passes 3000 seeds in each of a reopen, the default crash and a crash that keeps part of each unsynced write. A planted missing sync panics in 2973 of 3000. | MEASURED |
| Recovery with `Writer::new` alone leaves synced bytes that fail their checksum after such a crash (27 of 6000 runs). The forward scan the docs name elsewhere fixes it, and the journals use it. `Writer::new` and `Recovery::open` do not warn. | MEASURED, doc finding for the owner |
| The docs promise nothing about a reopen after a dropped `append`, `sync` or Metadata `sync`. The handle is destroyed. | MEASURED (read) |
| P1 is refused at `Clock::sleep`. With two edits it extracts (618 lines) and the generated code and the sentence elaborate. | MEASURED |
| P2 runs natively (3000 seeds, both reads reached each time). A planted shared blob is hidden by P2's own assumption. P2 is refused at `spawn`. | MEASURED |
| The one-sentence theorem, its proof, the clock and spawn models, P3 and P4 as code. | PLANNED |
