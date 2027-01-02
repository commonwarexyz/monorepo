# commonware

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE-MIT)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE-APACHE)
[![Discussions](https://img.shields.io/github/discussions/commonwarexyz/monorepo?label=Discussions&color=purple)](https://github.com/commonwarexyz/monorepo/discussions)
[![Coverage](https://codecov.io/gh/commonwarexyz/monorepo/graph/badge.svg?token=847TBNH49H)](https://codecov.io/gh/commonwarexyz/monorepo)
[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/commonwarexyz/monorepo)
[![X Follow](https://img.shields.io/twitter/follow/commonwarexyz?style=social)](https://x.com/commonwarexyz)

## Primitives

_Primitives are designed for deployment in adversarial environments. If you find an exploit, please refer to our [security policy](./SECURITY.md) before disclosing it publicly (an exploit may equip a malicious party to attack users of a primitive)._

* [actor](./actor/README.md): Safely coordinate concurrent components.
* [allocator](./allocator/README.md): Allocate and manage memory.
* [broadcast](./broadcast/README.md): Disseminate data over a wide-area network.
* [clearing](./clearing/README.md): Settle actions at scale.
* [codec](./codec/README.md): Serialize structured data.
* [coding](./coding/README.md): Encode data to enable recovery from a subset of fragments.
* [collector](./collector/README.md): Collect responses to committable requests.
* [conformance](./conformance/README.md): Automatically assert the stability of encoding and mechanisms over time.
* [consensus](./consensus/README.md): Order opaque messages in a Byzantine environment.
* [cryptography](./cryptography/README.md): Generate keys, sign arbitrary messages, and deterministically verify signatures.
* [deployer](./deployer/README.md): Deploy infrastructure across cloud providers.
* [evm](./evm/README.md): Execute Ethereum and native account transactions with Simplex consensus.
* [glue](./glue/README.md): Default constructions that span multiple primitives.
* [math](./math/README.md): Create and manipulate mathematical objects.
* [p2p](./p2p/README.md): Communicate with authenticated peers.
* [parallel](./parallel/README.md): Parallelize fold operations with pluggable execution strategies.
* [resolver](./resolver/README.md): Resolve data identified by a fixed-length key.
* [runtime](./runtime/README.md): Execute asynchronous tasks with a configurable scheduler.
* [simd](./simd/README.md): Abstract over SIMD operations.
* [storage](./storage/README.md): Persist and retrieve data from an abstract store.
* [stream](./stream/README.md): Exchange messages over arbitrary transport.

## Examples

_Examples may include insecure code (i.e. deriving keypairs from an integer arguments) to make them easier to run. Examples are not intended to be used directly in production._

* [alto](https://github.com/commonwarexyz/alto): A minimal (and wicked fast) blockchain built with the Commonware Library.
* [battleware](https://github.com/commonwarexyz/battleware): An onchain battle secured by a VRF, Timelock Encryption, and MMRs.
* [bridge](./examples/bridge/README.md): Send succinct consensus certificates between two networks.
* [chat](./examples/chat/README.md): Send encrypted messages to a group of friends.
* [estimator](./examples/estimator/README.md): Simulate mechanism performance under realistic network conditions.
* [evm](./examples/evm/README.md): Finalize WOTS+C payments locally and optionally publish them to Exoware.
* [log](./examples/log/README.md): Commit to a secret log and agree to its hash with Simplex.
* [multilog](./examples/multilog/README.md): Order blocks from independent producers in a single log with Multimmit.
* [upgrade](./examples/upgrade/README.md): Upgrade a running network to new cryptography.

## Miscellaneous

_Sometimes, we opt to maintain software that is neither a primitive nor an example to make it easier to interact with the Commonware Library. Unless otherwise indicated, code in this section is intended to be used in production. Please refer to our [security policy](./SECURITY.md) before disclosing an exploit publicly._

* [docs](./docs): Access information about Commonware at https://commonware.xyz.
* [docker](./docker): Dockerfiles used for cross-compilation and CI.
* [formatting](./formatting/README.md): Format and parse encoded data.
* [invariants](./invariants/README.md): Define and exercise invariants.
* [macros](./macros/README.md): Augment the development of primitives with procedural macros.
* [mcp](./mcp/README.md): Interact with the Commonware Library via MCP at https://mcp.commonware.xyz.
* [pipeline](./pipeline): Mechanisms under development.
* [sol](./sol/README.md): Verify proofs and certificates in Solidity.
* [utils](./utils/README.md): Leverage common functionality across multiple primitives.

## Stability

All public primitives (and primitive dialects) in the Commonware Library are annotated with a stability level:

| Level        | Index | Description                                                                              |
|--------------|-------|------------------------------------------------------------------------------------------|
| **WIP**      | 0     | Under development. Not compiled unless explicitly enabled.                               |
| **ALPHA**    | 1     | Breaking changes expected. No migration path provided.                                   |
| **BETA**     | 2     | Wire and storage formats stable. Breaking changes include a migration path.              |
| **GAMMA**    | 3     | API stable. Extensively tested and fuzzed.                                               |
| **DELTA**    | 4     | Battle-tested. Bug bounty eligible.                                                      |
| **EPSILON**  | 5     | Feature-frozen. Only bug fixes and performance improvements accepted.                    |

_Stability is transitive in the Commonware Library; primitives only depend on primitives with equal or higher stability. All `examples` are considered to be at `WIP` stability: they may use `WIP` primitives, build only inside the monorepo, and are not published._

Users employing the Commonware Library can compile with the `commonware_stability_<level>` configuration flag to both view scoped documentation and enforce their application only depends on primitives of a minimum stability:

```bash
# Generate docs for only code with stability >= BETA (level 2)
RUSTFLAGS="--cfg commonware_stability_BETA" RUSTDOCFLAGS="--cfg commonware_stability_BETA -A rustdoc::broken_intra_doc_links" cargo doc --open

# Check if your application only uses commonware APIs with stability >= BETA
RUSTFLAGS="--cfg commonware_stability_BETA" cargo build -p my-app
```

By default, `WIP` is left out, so published crates give you `ALPHA` and everything above it. `WIP` code is only compiled when the compiler is given `--cfg commonware_stability_WIP` and no other level. This repository passes that flag in [`.cargo/config.toml`](./.cargo/config.toml), so builds, tests and docs run here include `WIP` code. Cargo never reads that file when the crates are a dependency.

If you set `RUSTFLAGS` or `RUSTDOCFLAGS` yourself, Cargo uses yours and drops the repository's flag (target flags, such as `CARGO_TARGET_<TRIPLE>_RUSTFLAGS`, are added to it instead). You then have to add `--cfg commonware_stability_WIP` or `--cfg commonware_stability_ALPHA`, or the build stops with an error that tells you this. Code at `ALPHA` or above must not use `WIP` code because users cannot compile it, so CI builds at `ALPHA` to catch that.

Cargo ignores flags under `[build]` in your own Cargo config when building this repository. Set them under `[target.'cfg(all())']` instead, as an array (`rustflags = ["-C", "target-cpu=native"]`), because Cargo cannot merge a string with the repository's array.

## Platform Compatibility

The Commonware Library supports Linux and macOS, although only Linux is recommended for production use. Select primitives also support `wasm32-unknown-unknown` and `no_std` (for browsers and zkVMs).

x86-64 builds require AVX2, BMI2, and ADX (Intel Broadwell, AMD Zen, or newer). SHA-NI and AVX-512 are detected at runtime. AArch64 builds assume NEON. Only little-endian targets are supported.

_Windows is not a supported target. Running the Commonware Library on Windows may result in undefined behavior._

## Memory Allocation

Commonware primitives allocate through the global allocator, so your binary's choice of allocator affects how fast allocations are served and how much freed memory stays resident. To use [mimalloc](https://github.com/microsoft/mimalloc):

```rust
use commonware_allocator::mimalloc::{Config, MiMalloc, Purge, Reserve};
use std::time::Duration;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc::new(Config {
    purge: Purge::After(Duration::from_secs(10)),
    reserve: Some(Reserve::pinned(2 << 30)),
    ..Config::DEFAULT
});
```

## Licensing

This repository is dual-licensed under both the [Apache 2.0](./LICENSE-APACHE) and [MIT](./LICENSE-MIT) licenses. You may choose either license when employing this code.

## Contributing

We encourage external contributors to submit issues and pull requests to the Commonware Library. To learn more, please refer to our [contributing guidelines](./CONTRIBUTING.md).

All work is coordinated via the [tracker](https://github.com/orgs/commonwarexyz/projects/2). If something in [the backlog](https://github.com/orgs/commonwarexyz/projects/2/views/3) looks particularly useful, leave a comment so we can prioritize it!

## MCP Support (for LLMs)

Make your LLM more effective by connecting to the [Commonware Library MCP server](https://mcp.commonware.xyz). Learn more [here](https://commonware.xyz/mcp).

### Claude Code

```bash
claude mcp add --transport http commonware-library https://mcp.commonware.xyz
```

### Cursor

```json
{
  "mcpServers": {
    "commonware-library": {
      "url": "https://mcp.commonware.xyz"
    }
  }
}
```

## Support

If you have any questions about using the Commonware Library, we encourage you to post in [GitHub Discussions](https://github.com/commonwarexyz/monorepo/discussions). We're happy to help!
