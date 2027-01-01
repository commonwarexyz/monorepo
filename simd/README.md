# commonware-simd

[![Crates.io](https://img.shields.io/crates/v/commonware-simd.svg)](https://crates.io/crates/commonware-simd)
[![Docs.rs](https://docs.rs/commonware-simd/badge.svg)](https://docs.rs/commonware-simd)

Abstract over SIMD operations.

In order to perform more operations per second, modern CPUs come equipped with
large SIMD (Single Instruction, Multiple Data) units; as the name suggests,
these units can operate on multiple units of data at a time, allowing for
higher throughput.

This crate makes it easy to write algorithms which take advantage of this extra
processing power.
Not only does it provide an abstraction for a subset of operations common to
most platforms, it also provides abstractions over operations only available
on specific platforms, and a means of composing these operations.
This lets you compose portable code and platform-specific code together,
letting you write performant and readable algorithms.

## Backends

This crate does not aim to implement every SIMD instruction that exists.
We focus on instructions that are useful in the rest of the library.
In particular, we don't imagine that floating-point instructions will be useful.

We also don't try to track every possible subset or iteration of particular
instruction sets.
For example, x86 has several iterations of SIMD, such as SSE2, AVX, and AVX-512,
and some specialized instructions like GFNI, SHA-NI, etc. may not be available.
Rather than trying to target all the possible combinations of these, we instead
have a few "frontier" targets, which are platforms that are both widely
available, and have all the gadgets you might want to use.
We also support NEON for platforms such as Apple silicon that lack SVE2.

These platforms are:

- **x86v4c** requires x86-64 with SSE4.2, BMI2, AVX-512F, AVX-512BW, AVX-512CD, AVX-512VL,
  GFNI, AVX-512IFMA, SHA-NI, PCLMULQDQ, VAES and VPCLMULQDQ.
- **NEON**: AArch64 with NEON, SHA2, CRC, and AES with PMULL.
- **Armv9**: The NEON profile plus SHA3 (including SHA-512), SVE and SVE2.

Being on this list means that we expose instructions beyond those which are
supported on every platform.
Algorithms can reasonably be expected to be optimized against these platforms,
and make use of these instructions.

It is nevertheless possible to benefit from SIMD-accelerated algorithms on
other platforms, without modifying those algorithms or this crate.
By implementing the portable subset for your backend of choice, you can benefit
from the cross-platform subset of SIMD, which is substantial!
This does not require modifying the crate at all, or any algorithms written
using the crate!
Such a backend runs through `Simd::execute` rather than `dispatch`, which only
selects the backends defined in this crate, and algorithms may not be aware of
particular instructions they could be using on your platform.

On x86-64 CPUs that lack x86v4c, `dispatch` selects **x86-64-v3** if AVX2,
SSE4.2, and PCLMULQDQ are available. This backend runs `Operation::portable`
with 256-bit vectors. It covers Intel Haswell, Skylake-SP, and Cascade Lake,
as well as AMD Zen 1 through Zen 3.

For a `no_std` build on a baseline x86-64 target, `-C target-feature=+avx2`
alone selects the scalar backend. If the CPU also supports PCLMULQDQ, pass
`-C target-feature=+avx2,+pclmulqdq` to select the 256-bit backend.
Rust enables SSE4.2 with AVX2.

At ALPHA on `wasm32`, building with `-C target-feature=+simd128` selects the
**WebAssembly SIMD128** backend at compile time for both `std` and `no_std`.
Like x86-64-v3, it runs `Operation::portable`, using 128-bit `v128` vectors.
Builds without `simd128` select scalar emulation and emit no SIMD instructions,
so engines without SIMD can load them. BETA builds use scalar dispatch on
WebAssembly even when the compiler can emit SIMD instructions.

## Usage

Algorithms are written against the `Simd` trait, which defines vector types and
operations on them. The associated type `Simd::U64` holds multiple `u64` values,
referred to as "lanes", and operations usually affect each lane independently.

For example, addition wraps independently in each lane:

```rust
use commonware_simd::Simd;

#[inline(always)]
fn add<S: Simd>(simd: S, a: S::U64, b: S::U64) -> S::U64 {
    simd.u64_add(a, b)
}
```

The number of lanes varies by backend. Loads and stores use slices containing
at least `S::U64_LANES` elements; any extra elements are ignored. Process full
vectors and handle the remaining elements separately:

```rust
use commonware_simd::Simd;

#[inline(always)]
fn add_slices<S: Simd>(simd: S, a: &[u64], b: &[u64], output: &mut [u64]) {
    assert_eq!(a.len(), b.len());
    assert_eq!(a.len(), output.len());
    let full = a.len() / S::U64_LANES * S::U64_LANES;
    for i in (0..full).step_by(S::U64_LANES) {
        let sum = simd.u64_add(simd.u64_load(&a[i..]), simd.u64_load(&b[i..]));
        simd.u64_store(sum, &mut output[i..]);
    }
    for i in full..a.len() {
        output[i] = a[i].wrapping_add(b[i]);
    }
}
```

Slices need only their element type's alignment, not vector alignment. Aligning
buffers to vector boundaries can help performance, but is not required for
correctness. Every backend uses the same vector width in bits for `S::U8`,
`S::U16`, `S::U32`, and `S::U64`, so
`S::U8_LANES == 2 * S::U16_LANES == 4 * S::U32_LANES == 8 * S::U64_LANES`.
Still use each type's own lane count for its loads and stores, and do not
assume a particular width.

### Casts

Because the vector types have the same width, a value can be reinterpreted as
another element type without storing it to memory. `u8_as_u16`, `u8_as_u32`,
`u8_as_u64`, `u16_as_u32`, and `u32_as_u64` combine adjacent narrower lanes into
one wider lane, and `u16_as_u8`, `u32_as_u8`, `u32_as_u16`, `u64_as_u8`, and
`u64_as_u32` split them back. Casts only relabel bits, and lanes are
little-endian on every backend, so `u8_as_u32` forms each word from four
consecutive bytes, least significant byte first. Use them to apply a word
operation to byte data and cast back:

```rust
use commonware_simd::Simd;

#[inline(always)]
fn rotate_words<S: Simd>(simd: S, bytes: S::U8) -> S::U8 {
    let words = simd.u8_as_u32(bytes);
    simd.u32_as_u8(simd.u32_rotate_right::<8>(words))
}
```

Permutations take their indices as a vector, one index per lane.
`u32_permute` computes `r[i] = value[indices[i] mod S::U32_LANES]`, and
`u32_permute2` selects from the concatenation of two vectors with indices
reduced modulo `2 * S::U32_LANES`, so every index value is valid. Because the
lane count varies by backend, generic code computes the indices from
`S::U32_LANES`. Build the vector with `u32_load` from an array that holds at
least `S::U32_LANES` elements (the widest backend in this crate has 16 `u32`
lanes), and hoist the load out of loops so the index vector stays in a register:

```rust
use commonware_simd::Simd;

#[inline(always)]
fn reverse_blocks<S: Simd>(simd: S, data: &mut [u32]) {
    // Lane `i` reads lane `S::U32_LANES - 1 - i`. Array elements past the lane
    // count are unused.
    let last = S::U32_LANES as u32 - 1;
    let mut indices = [0; 16];
    for (i, slot) in indices.iter_mut().enumerate() {
        *slot = last.wrapping_sub(i as u32);
    }
    let reverse = simd.u32_load(&indices);
    let full = data.len() / S::U32_LANES * S::U32_LANES;
    for i in (0..full).step_by(S::U32_LANES) {
        let value = simd.u32_permute(simd.u32_load(&data[i..]), reverse);
        simd.u32_store(value, &mut data[i..]);
    }
}
```

Functions that are generic over `Simd` compose naturally. The backend token is
copied into each helper:

```rust
use commonware_simd::Simd;

#[inline(always)]
fn add<S: Simd>(simd: S, a: S::U64, b: S::U64) -> S::U64 {
    simd.u64_add(a, b)
}

#[inline(always)]
fn add_three<S: Simd>(simd: S, a: S::U64, b: S::U64, c: S::U64) -> S::U64 {
    add(simd, add(simd, a, b), c)
}
```

### Byte Operations

Byte-oriented kernels, such as hex encoding and parsing, can use the common
`u8` instructions: wrapping and saturating arithmetic (`u8_add`, `u8_sub`,
`u8_add_saturating`, `u8_sub_saturating`), `u8_min` and `u8_max`, the
bitwise `u8_and`, `u8_or`, and `u8_xor`, lane masks from `u8_eq` and
`u8_gt`, the reductions `u8_movemask`, `u8_any`, and `u8_all`, and
full-vector interleaving with `u8_zip_lo`, `u8_zip_hi`, `u8_unzip_even`, and
`u8_unzip_odd`.

`u8_table_lookup` maps every lane through a 16-entry table and gives zero for
indices of 16 or more. Its table size does not depend on the lane count, so the
same code runs on every backend. Load the table once with `u8_table_load`,
outside any loop, and split bytes into nibbles to index it:

```rust
use commonware_simd::Simd;

/// Hex-encodes `S::U8_LANES` bytes into `2 * S::U8_LANES` characters.
#[inline(always)]
fn hex<S: Simd>(simd: S, input: &[u8], output: &mut [u8]) {
    let table = simd.u8_table_load(b"0123456789abcdef");
    let value = simd.u8_load(input);
    let high = simd.u8_table_lookup(table, simd.u8_shr::<4>(value));
    let low = simd.u8_table_lookup(table, simd.u8_and(value, simd.u8_splat(0x0f)));
    simd.u8_store(simd.u8_zip_lo(high, low), output);
    simd.u8_store(simd.u8_zip_hi(high, low), &mut output[S::U8_LANES..]);
}
```

### 16-bit Lanes

Kernels on 16-bit coefficients, such as number-theoretic transforms, can use the
common `u16` instructions: wrapping `u16_add`, `u16_sub`, and `u16_mul`, the high
half of the unsigned product with `u16_mul_high`, `u16_min`, the bitwise
`u16_and` and `u16_xor`, and the shifts `u16_shl` and `u16_shr`.
`u16_mul_add_pairs` multiplies lanes as signed integers and adds adjacent
products into `u32` lanes, wrapping. The NEON profile, and with it Armv9, adds
`u16_doubling_mul_high` (SQDMULH).

### CRC-32C and carry-less multiplication

Every backend can update a raw CRC-32C register with 1, 2, 4, or 8 bytes at a
time, low byte first. The caller applies the initial and final XOR masks.

`Simd` provides carry-less multiplication of 32-bit and 64-bit words. On
x86v4c, NEON, and Armv9, `ClMul` works on 128-bit blocks. It multiplies one
64-bit word from each input block and returns the full product, low word first.

### Operations

An `Operation` can define equivalent algorithms for different backends.
Implement `portable` using the common instructions, then optionally override
`x86_v4c`, `neon`, or `arm_v9` to use that profile's extra instructions.
`arm_v9` defaults to `neon`, and every other specialized path defaults to
`portable`. Each path must produce the same result. Scalar emulation,
WebAssembly SIMD128, and x86-64-v3 always run `portable`.

Our addition example needs only common instructions. A function returning
`impl Operation<S>` can capture vector values such as `S::U64`:

```rust
use commonware_simd::{Operation, Simd};

fn add<S: Simd>(a: S::U64, b: S::U64) -> impl Operation<S, Output = S::U64> {
    #[inline(always)]
    move |simd: S| simd.u64_add(a, b)
}

fn kernel<S: Simd>(simd: S, a: S::U64, b: S::U64) -> S::U64 {
    simd.execute(add::<S>(a, b))
}
```

`Simd::execute` keeps the supplied backend when executing a child operation.
The operation returned by `add::<S>` above remains tied to `S`, even when
different backends share a register representation.

At the outer boundary, `dispatch` selects a native backend supported by the
host, falling back to scalar emulation. On x86-64 it tries x86v4c and then
x86-64-v3. On AArch64 it tries Armv9 and then NEON. On `wasm32`, ALPHA builds with
`simd128` select WebAssembly SIMD128.
The default `std` feature enables runtime CPU feature detection on x86-64 and
AArch64. Without `std`, native backends require their features to be enabled at
compile time.
Targets whose architecture is supported but which lack a required baseline
feature, such as AArch64 without NEON, build without the native backends and
always dispatch to scalar emulation.

Dispatch requires one operation that implements every candidate backend with a
common output type. Use a struct for this adapter, and return ordinary Rust
values such as `u64` or a buffer, rather than backend-specific vector types:

```rust
use commonware_simd::{Operation, Simd, dispatch};

#[derive(Clone, Copy)]
struct Add(u64, u64);

impl<S: Simd> Operation<S> for Add {
    type Output = u64;

    #[inline(always)]
    fn portable(self, simd: S) -> u64 {
        let sum = simd.u64_add(simd.u64_splat(self.0), simd.u64_splat(self.1));
        simd.u64_extract::<0>(sum)
    }
}

assert_eq!(dispatch(Add(u64::MAX, 1)), 0);
```

`Operation::portable` already runs inside the backend's target-feature scope,
so it does not need another `simd.execute` wrapper around common instructions.

Closures implementing `FnMut(S) -> R` also implement `Operation<S>`. They can
borrow mutable buffers and are called once per execution. A closure with a typed
backend parameter is useful when a generic helper needs to enter a target-feature
scope from outside an `Operation`:

```rust
use commonware_simd::Simd;

fn add_scalar<S: Simd>(simd: S, a: u64, b: u64) -> u64 {
    simd.execute(#[inline(always)] |simd: S| {
        let sum = simd.u64_add(simd.u64_splat(a), simd.u64_splat(b));
        simd.u64_extract::<0>(sum)
    })
}
```

Such a closure implements `Operation` for that particular backend; use the
struct adapter above when runtime dispatch requires several backend
implementations.
Closures that only implement `FnOnce` are not supported.

### Composing Specialized Operations

When most of an algorithm uses common `Simd` instructions and only a small step
differs by profile, avoid defining a bespoke `Kernel` or `Backend` trait.
Instead, isolate each profile-specific step in a child `Operation<S>` and call
it through `simd.execute`. Because `Operation::portable` keeps the concrete
token `S`, the outer operation implements only `portable` while child
operations still take `x86_v4c`, `neon`, or `arm_v9`:

```rust
use commonware_simd::{Operation, Simd, X86V4C, dispatch};

struct Xor3<S: Simd>(S::U32, S::U32, S::U32);

impl<S: Simd> Operation<S> for Xor3<S> {
    type Output = S::U32;

    #[inline(always)]
    fn portable(self, simd: S) -> S::U32 {
        simd.u32_xor(simd.u32_xor(self.0, self.1), self.2)
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> S::U32
    where
        S: X86V4C,
    {
        simd.u32_ternary::<0x96>(self.0, self.1, self.2)
    }
}

struct Combine(u32, u32, u32);

impl<S: Simd> Operation<S> for Combine {
    type Output = u32;

    #[inline(always)]
    fn portable(self, simd: S) -> u32 {
        let a = simd.u32_splat(self.0);
        let b = simd.u32_splat(self.1);
        let c = simd.u32_splat(self.2);
        let mixed = simd.execute(Xor3(a, b, c));
        let mut out = [0; 16];
        simd.u32_store(mixed, &mut out);
        out[0]
    }
}

assert_eq!(dispatch(Combine(1, 2, 4)), 7);
```

Two cases sit outside plain stateless child operations:

- **Profile-dependent `const` widths**: `simd.execute` returns a value, not a
  `const usize`, so it cannot size a stack array such as `[State<S>; L]`. When
  only a compile-time width differs across profiles (for example, interleaved
  stream count `L` or extra scalar lanes on Armv9), override `x86_v4c`, `neon`,
  or `arm_v9` on the outer `Operation` only to forward that `const` into one
  shared `fn run<S: Simd, const L: usize>(...)`. If the width is only a loop
  bound inside a fixed buffer, a child `Operation` returning `usize`
  constant-folds away and needs no outer override. Because that width helper
  returns a backend-specific count, test the enclosing operation with
  `check_consistent` rather than the helper; the enclosing operation must
  produce the same result at every width.
- **Profile-specific live register state**: If profiles keep different lane
  orders in the same `Simd` register type (such as SHA-NI's permuted chaining
  words in `[S::U32x4; 2]`), wrap that type in a private newtype and convert at
  the boundary with `Enter` and `Leave` child operations. If the live register
  type itself differs across profiles (for example, holding two vector lanes
  plus a scalar state across every block on Armv9), keep that loop in the outer
  `Operation`'s profile method.

### Testing

Enable `commonware-simd`'s `test-utils` feature in your dev-dependencies to use
the `ALPHA` helpers `check_consistent`, `check_dispatch`, and `test_dispatch`.
If a fuzz target calls these helpers outside a test build, enable
`commonware-simd/test-utils` in the target's crate as well.

Check that an operation agrees across backends and matches an independent
reference implementation.

Use `check_consistent` in a fuzz test to compare all emulated backends. Using
the `Add` operation above:

```rust
# #[cfg(feature = "test-utils")]
# #[cfg(not(any(
#     commonware_stability_BETA,
#     commonware_stability_GAMMA,
#     commonware_stability_DELTA,
#     commonware_stability_EPSILON,
#     commonware_stability_RESERVED
# )))] // ALPHA
# {
# use commonware_simd::{Operation, Simd};
# #[derive(Clone, Copy)]
# struct Add(u64, u64);
# impl<S: Simd> Operation<S> for Add {
#     type Output = u64;
#     #[inline(always)]
#     fn portable(self, simd: S) -> u64 {
#         let sum = simd.u64_add(simd.u64_splat(self.0), simd.u64_splat(self.1));
#         simd.u64_extract::<0>(sum)
#     }
# }
use commonware_invariants::minifuzz;
use commonware_simd::check_consistent;

minifuzz::test(|u| {
    let a: u64 = u.arbitrary()?;
    let b: u64 = u.arbitrary()?;
    check_consistent(|| Add(a, b));
    Ok(())
});
# }
```

The factory must create equivalent inputs each time, including fresh mutable
buffers. Include observable buffer changes in the output so they are compared.
These checks exercise different lane counts and specialized algorithm paths.
Agreement alone does not prove that the algorithm is correct. `check_consistent`
returns the portable scalar output after all emulated backends agree, so callers
can compare the returned value against a reference without running
`test_dispatch` a second time.

For deterministic unit tests whose input is `Copy` (typically a shared
reference `&Op`), `check_dispatch` runs every emulated backend plus the
backend selected by `dispatch`, asserts that all results match, and returns
the result:

```rust
# #[cfg(feature = "test-utils")]
# #[cfg(not(any(
#     commonware_stability_BETA,
#     commonware_stability_GAMMA,
#     commonware_stability_DELTA,
#     commonware_stability_EPSILON,
#     commonware_stability_RESERVED
# )))] // ALPHA
# {
# use commonware_simd::{Operation, Simd};
# #[derive(Clone, Copy)]
# struct Add(u64, u64);
# impl<S: Simd> Operation<S> for Add {
#     type Output = u64;
#     #[inline(always)]
#     fn portable(self, simd: S) -> u64 {
#         let sum = simd.u64_add(simd.u64_splat(self.0), simd.u64_splat(self.1));
#         simd.u64_extract::<0>(sum)
#     }
# }
use commonware_simd::check_dispatch;

assert_eq!(check_dispatch(Add(u64::MAX, 1)), 0);
# }
```

Use `test_dispatch` to compare the portable scalar result against a reference:

```rust
# #[cfg(feature = "test-utils")]
# #[cfg(not(any(
#     commonware_stability_BETA,
#     commonware_stability_GAMMA,
#     commonware_stability_DELTA,
#     commonware_stability_EPSILON,
#     commonware_stability_RESERVED
# )))] // ALPHA
# {
# use commonware_simd::{Operation, Simd};
# #[derive(Clone, Copy)]
# struct Add(u64, u64);
# impl<S: Simd> Operation<S> for Add {
#     type Output = u64;
#     #[inline(always)]
#     fn portable(self, simd: S) -> u64 {
#         let sum = simd.u64_add(simd.u64_splat(self.0), simd.u64_splat(self.1));
#         simd.u64_extract::<0>(sum)
#     }
# }
use commonware_simd::test_dispatch;

for (a, b) in [(0, 0), (1, 2), (u64::MAX, 1), (u64::MAX, u64::MAX)] {
    assert_eq!(test_dispatch(Add(a, b)), a.wrapping_add(b));
}
# }
```

`test_dispatch` always uses scalar emulation, so consumer test results are
consistent across platforms. Pair it with `check_consistent` or
`check_dispatch` even when an operation uses only common instructions, to cover
different vector sizes. Emulation checks algorithm behavior; this crate's
native tests and fuzz targets check instruction implementations on supported
hardware.

### Performance Footguns

Enter a whole SIMD kernel through `dispatch` or
`simd.execute(#[inline(always)] |simd: S| ...)`. You can also define an
`#[inline(always)]` function returning `impl Operation<S>` and pass its result
to `simd.execute`. Annotate the returned operation's methods with
`#[inline(always)]` as well, as in the `add` and `Xor3` examples above.
Native execution establishes the required CPU target features at this boundary.
Passing a backend token to an ordinary helper does not give that helper the same
target features.

Annotate hot shared SIMD helpers and every closure invoked inside a kernel with
`#[inline(always)]` so they inline into that target-feature scope. Closures
passed to `core::array::from_fn`, `[T; N]::map`, iterator combinators, or
`&closure` adapters (`FnOnce::call_once`) also route through standard-library
wrappers that LLVM can leave out of line with baseline target features even when
the closure itself is `#[inline(always)]`; prefer explicit loops, direct array
initialization, or child `Operation`s in hot paths and verify in release
assembly. Scalar helpers and independently scoped kernels can remain function
calls.

Nested `simd.execute` calls re-enter the backend's `#[target_feature]` entry
point, which is marked `#[inline]`. Because the enclosing `Operation` already
runs with the same target features, LLVM can inline small child operations
directly into the caller when their `Operation` methods are `#[inline(always)]`,
while larger child kernels (such as a full permutation) may stay a single shared
call. For hot loops inside large kernels, check release assembly to confirm
that tiny child operations stay inline.

When an operation's `portable` path runs a large scalar fallback (such as a full
hash compression), keep the scalar helper `#[inline(never)]` so `dispatch`
wrappers stay small and inline into callers instead of duplicating the cold
scalar code.

Pass vector values such as `S::U64` directly between helpers, as in `add_three`.
Avoid storing an intermediate vector to a slice just to load it again in the
next helper. Extract individual lanes or store the final vector when you need
ordinary Rust values or buffer output.

Reuse the backend token for child operations. Call `dispatch` once for the
whole computation, rather than inside a loop, to avoid repeated CPU detection.

Tokens and vector values are `Send` and `Sync`, so a computation can share its
token with worker threads. Target features do not follow a token to another
thread: each worker enters its part of the computation through `simd.execute`.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
