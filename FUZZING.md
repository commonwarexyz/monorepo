# Fuzzing

### Getting Started

The following docs outline how to run the `cargo-fuzz` fuzzer setup in the `codec` crate, but apply to all crates where fuzzing is enabled.

To run the fuzzer, [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) is needed (e.g. `cargo install cargo-fuzz`). 

> [!NOTE]
> With the [`justfile`](./justfile), run all fuzz targets in a directory using
> `just fuzz <dir> <max_time>`.

> [!NOTE]
> `cargo fuzz` sets `RUSTFLAGS` itself, which drops the repository's stability flag.
> Before invoking `cargo fuzz` directly, export `RUSTFLAGS="--cfg commonware_stability_WIP"`. `just fuzz` sets this automatically.

A fuzz target can then be run with:

```bash
# Run with empty starting corpus and default libfuzzer options
$ cd codec/fuzz
$ export RUSTFLAGS="--cfg commonware_stability_WIP"
$ cargo +nightly fuzz run roundtrip

# Run 25 workers with a custom timeout, max input len and pre-specified corpus
$ nohup cargo +nightly fuzz run roundtrip corpus/roundtrip/ -j 25 -a -- -max_len=5000 -timeout=1 -workers=25 &

# Print available fuzzer options
$ cargo +nightly fuzz run roundtrip --help
```

### Coverage

To explore coverage information, install the `llvm-tools-preview` rustup component for `nightly` and add its binaries to `PATH`:

```bash
$ rustup component add --toolchain nightly llvm-tools-preview # Required to generate coverage report data
$ export PATH="$(rustc +nightly --print target-libdir)/../bin:$PATH"
```

> [!NOTE]
> `llvm-tools-preview` installs LLVM utilities under the nightly toolchain's `lib/rustlib/<ARCH>/bin` directory with versions matching that toolchain.
> If you use `llvm-*` binaries from outside rustup, check `--version` on each tool so coverage data formats match.

The coverage report can then be generated with:

```bash
# Run the fuzzer with the given corpus to generate coverage data
$ cargo +nightly fuzz coverage roundtrip corpus/roundtrip/

# Generate a text version output of the coverage data
$ llvm-cov show -instr-profile=coverage/<BIN>/coverage.profdata target/<ARCH>/coverage/<ARCH>/release/<BIN> > coverage.txt
$ llvm-cov show -instr-profile=coverage/roundtrip/coverage.profdata target/x86_64-unknown-linux-gnu/coverage/x86_64-unknown-linux-gnu/release/roundtrip > coverage.txt # Codec roundtrip bin example on ubuntu

# Prints a CLI readable coverage report
$ llvm-cov report -instr-profile=coverage/<BIN>/coverage.profdata target/<ARCH>/coverage/<ARCH>/release/<BIN>
$ llvm-cov report -instr-profile=coverage/roundtrip/coverage.profdata target/x86_64-unknown-linux-gnu/coverage/x86_64-unknown-linux-gnu/release/roundtrip # Codec roundtrip bin example on ubuntu
```

For more information on the available report outputs see:
- [`llvm-cov` docs](https://llvm.org/docs/CommandGuide/llvm-cov.html)
- [Instrumentation Coverage of Rust](https://doc.rust-lang.org/rustc/instrument-coverage.html#installing-llvm-coverage-tools)

### Test Case Minimization

The following commands are exposed directly by `cargo-fuzz`:

```bash
$ cargo +nightly fuzz cmin roundtrip corpus/roundtrip/ # Minimize the corpus discovered so far in `corpus/roundtrip`
$ cargo +nightly fuzz tmin roundtrip mycrashfile # Attempt to minimize a specific crash case called `mycrashfile` for debugging root causes
```
