//! Checks that memory holds no secret when it is freed.
//!
//! The allocator of the test binary copies every block that it frees. A case runs with several
//! secrets, and a byte of a freed block that changes with the secret holds part of it. The
//! comparison needs no list of the values that a type derives from its secret.
//!
//! ```text
//!     run a case     secret 0    secret 1    ...
//!     freed block    00 00 aa    00 00 aa         no secret
//!     freed block    00 7f aa    00 31 aa         the second byte holds part of it
//! ```
//!
//! Run the checks with `just test -p commonware-cryptography-wiping`. A failure names the size of
//! each block and how many of its bytes hold a secret. To cover a type, add it to
//! `src/owners.rs`.
//!
//! # Rules for a case
//!
//! - A case must free its blocks on its own thread. The log leaves out what other threads free, so
//!   work that a case gives to a thread pool goes unchecked. A block that a pool thread allocated
//!   and the case frees is checked.
//! - A case must free the same blocks with the same contents each time it runs with one secret, and
//!   only addresses may differ. Otherwise it fails as inconclusive. The order of a `HashMap` and
//!   randomness that does not come from the seed break this rule.
//! - The public list of a case may hold only encodings that the protocol publishes, and what anyone
//!   can compute from them.
//!
//! # Limits
//!
//! - The checks do not see the stack, registers or memory that C code allocates.
//! - The secrets of a case are fixed, and most cases have eight. A path that none of them takes goes
//!   unchecked, and so does a value that is the same for all of them.
//! - Eight of the twelve parameter sets of FAEST, and among them all with 256 bits, have few runs
//!   (see `residue::residue_in_few_runs`). The key and the message take eight values each for 256f
//!   and its Even-Mansour form, and two for the others. With two, a flag is often the same for both.
//!   No run is repeated, so a leak that only some runs show can go unseen.
//! - A public value excuses every byte that equals it for all eight secrets, wherever the byte is,
//!   if the public position has at least five different values. The byte need not be a copy of the
//!   public value.
//! - If only some secrets reach a position and the bytes of those that do are all zero, or all
//!   `0xaa`, the position is not reported, even if the case wrote them. The allocator fills new
//!   blocks with `0xaa`.
//! - An aligned word that points into a block that the same run frees, or into its stack, is
//!   compared as its distance from the start of that block or from the low end of the stack. Which
//!   block a word points to is not compared, so a secret that only decides this goes unseen.
//! - The blocks of a run come from a region of 64 MiB and share no memory. A run fails if it needs
//!   more. Only a block that is not smaller than the region comes from the allocator of the system
//!   and can have the memory of an earlier one. So can older blocks and those of other threads.
//!   Several blocks can then hold one address. A word counts as a pointer into the one that was
//!   live when the word was freed. A block that another thread allocated, or that is older than the
//!   run, counts as live from the start of the run. Where one live block ends and another starts,
//!   the address counts as the start. If no block was live, the word outlived its target or the run
//!   does not free it. An address at which any block of the run starts then counts as the start of
//!   a block, and any other one as a pointer into the last block freed before the word that holds
//!   it, or else into the first freed after it. That can be a block that had the memory at another
//!   time, so two such words with different distances can compare as equal, and one that points
//!   inside a block can change with the state of the heap.
//! - The next run gets the same region only if no block of the last one is left. Otherwise its
//!   blocks have other addresses, and a word that holds part of one can change between runs.
//! - A word of data with the value of such an address is treated as one. A word of data can also
//!   equal what an address is compared as, which is the fill bytes combined with its distance.
//! - Any other address counts as data. If it changes between runs, the case is inconclusive.
//!
//! # Blocks with unwritten parts
//!
//! A future and an enum have parts that nothing wrote, and a move to the heap copies what the stack
//! held there. Such a block has addresses, and parts of them, that the recorder does not resolve, so
//! the check above would call the case inconclusive. `residue::residue_in_noise` accepts it and has
//! further limits:
//!
//! - It skips a word that differs between runs with one secret if each value of it is an address, a
//!   small number or the stack guard of the process, if one of its halves never changes, or if each
//!   other value has a half that is public for its secret.
//! - The stack guard is one word of 64 bits per process, 56 of them random, which C code leaves on
//!   the stack. A secret equals it only by chance. A secret choice between the guard and an address
//!   goes unseen.
//! - What a skipped word holds is not checked. A case bounds the number of such words, and not what
//!   they hold. The check finds regressions in the owners of a secret. It is no proof that the skipped
//!   words hold none.
//! - By accident, one skipped word can hide a number of at most 26 bits, six bytes beside the upper
//!   bytes of an address, or the four bytes beside the other half. Bytes that are laid out for it can
//!   carry a whole key.
//! - Four bytes in a row excuse each other if a position of a public value has them for all eight
//!   secrets, and if they have at least five different values.
//!
//! A stable word is compared byte by byte, so a copy of eight aligned bytes and a key with gaps
//! between its words are found. The tests of `src/residue.rs` have controls for a key that comes and
//! goes, that trades places with another block, and that an earlier run or a whole pass left behind.
//!
//! For a field with few values, assert the exact contents of its block, as `src/secret.rs` does.
//!
//! This crate holds only tests, for Linux. Miri cannot run them, because it does not provide
//! `/proc/self/mem`.

#![cfg(all(test, target_os = "linux", not(miri)))]

mod bls;
mod classical;
mod dkg;
mod evrf;
mod faest;
mod fn_dsa;
mod handshake;
mod hashers;
mod ml;
mod owners;
mod quasi;
mod recorder;
mod region;
mod residue;
mod secret;
mod slh_dsa;
mod wots;
mod zk;
