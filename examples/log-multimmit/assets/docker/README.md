# Build the Multimmit log example

Run `just build` from `examples/log-multimmit`. Docker Buildx builds the example with the
workspace lockfile and the `release-with-debug` profile. It writes two binaries to `deploy/`.

| File | Use |
| --- | --- |
| `commonware-log-multimmit` | Deploy this stripped binary to the validators. |
| `commonware-log-multimmit-debug` | Keep this matching binary locally to resolve symbols in profiles. |

The recipe accepts the Linux platform, output directory, and target CPU, in that order. Use the
generic CPU unless every validator supports the features of the selected CPU.

| Validators | Command |
| --- | --- |
| ARM64 | `just build` |
| x86-64 | `just build linux/amd64` |
| Graviton4 with Neoverse V2 instructions | `just build linux/arm64 deploy neoverse-v2` |

The build context is the workspace root. `Dockerfile.dockerignore` excludes local build outputs,
deployment bundles, repository metadata, and editor files. See
[Remote deployment](../../README.md#remote-deployment) for deployment and profiling commands.
