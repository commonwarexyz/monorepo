# Fuzzing

### Getting Started

The following docs outline how to run the `cargo-fuzz` fuzzer setup in the `codec` crate, but apply to all crates where fuzzing is enabled.

Install [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) with `cargo install cargo-fuzz`.

> [!NOTE]
> To run every fuzz target in a directory for `<max_time>` seconds each, use the [`justfile`](./justfile):
> `just fuzz <dir> <max_time>` (for example, `just fuzz codec/fuzz 60`). `<dir>` is relative to the repository root.

> [!NOTE]
> `cargo fuzz` sets `RUSTFLAGS` itself, so Cargo drops the repository's stability flag.
> Before you run `cargo fuzz` directly, add `--cfg commonware_stability_WIP` to `RUSTFLAGS`. `just fuzz` sets it automatically. If `RUSTFLAGS` already sets another `commonware_stability_*` level, remove it first so `WIP` code stays enabled.

Run the `roundtrip` target from `codec/fuzz`:

```bash
# Run with the default corpus (cargo-fuzz creates it if missing)
$ cd codec/fuzz
$ export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--cfg commonware_stability_WIP"
$ cargo +nightly fuzz run roundtrip

# Run 25 parallel fuzzing processes with a 5000-byte input limit and a 1-second timeout per input
$ nohup cargo +nightly fuzz run roundtrip corpus/roundtrip/ -j 25 -- -max_len=5000 -timeout=1 &

# Print cargo-fuzz run options and common libFuzzer options (use `-- -help=1` for all libFuzzer options)
$ cargo +nightly fuzz run roundtrip --help
```

### Coverage

Install the `llvm-tools-preview` rustup component for `nightly` and add its binaries to `PATH`:

```bash
$ rustup component add --toolchain nightly llvm-tools-preview
$ export PATH="$(rustc +nightly --print target-libdir)/../bin:$PATH"
```

> [!NOTE]
> `llvm-tools-preview` installs LLVM utilities in the nightly toolchain's `lib/rustlib/<host>/bin` directory with versions matching that toolchain.
> If you use `llvm-*` binaries from outside rustup, verify that `--version` on each tool matches the LLVM version reported by `rustc +nightly -vV`.

Run the fuzzer first so `corpus/roundtrip/` contains inputs, then generate coverage reports:

```bash
$ cargo +nightly fuzz coverage roundtrip corpus/roundtrip/
$ host=$(rustc +nightly -vV | sed -n 's/^host: //p')
$ binary="target/$host/coverage/$host/release/roundtrip"
$ profile="coverage/roundtrip/coverage.profdata"

# Generate a text coverage report
$ llvm-cov show -instr-profile="$profile" "$binary" > coverage.txt

# Print a summary coverage report
$ llvm-cov report -instr-profile="$profile" "$binary"
```

For more information on the available report outputs see:
- [`llvm-cov` docs](https://llvm.org/docs/CommandGuide/llvm-cov.html)
- [Instrumentation Coverage of Rust](https://doc.rust-lang.org/rustc/instrument-coverage.html#installing-llvm-coverage-tools)

### Test Case Minimization

Use `cmin` to minimize a corpus or `tmin` to minimize a failing input (`mycrashfile`):

```bash
$ cargo +nightly fuzz cmin roundtrip corpus/roundtrip/
$ cargo +nightly fuzz tmin roundtrip mycrashfile
```
