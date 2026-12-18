---
title: "Divide and Verify"
description: "Can we use the fault tolerance of consensus to distribute signature verification across validators? For SLH-DSA-128s, we cut the average download per validator from 7,856 to 3,282 bytes without changing how users sign."
date: "TBD"
published-time: "2026-12-31T00:00:00Z"
modified-time: "2026-12-31T00:00:00Z"
author: "Guru Vamsi Policharla"
author_twitter: "https://x.com/guruvamsip"
url: "https://commonware.xyz/blogs/divide-and-verify"
image: "https://commonware.xyz/imgs/divide-and-verify.png"
katex: true
---

We don't trust a single validator to decide whether a transaction is valid. Yet we give every validator enough information to make that decision independently.

As we migrate from elliptic-curve signatures to PQAI signatures, the cost of replication adds up quickly. For [SLH-DSA-128s](https://csrc.nist.gov/pubs/fips/205/final), the signature alone costs the proposer 7,856 bytes of egress per validator for every transaction.

::: {data-align="center"}
> What if we leverage the fault tolerance assumptions we already make in consensus to reduce the overhead of PQAI signature schemes?
:::

With [*distributed verification*](TODO), we cut the communication from proposer $\to$ validator and verification time, <u>without changing how users sign</u>:

- when $n=5f+1$, each validator receives **3,282 bytes** (**2.4×** smaller) and verification is **2.5×** faster
- when $n=3f+1$, each validator receives **5,365 bytes** (**1.5×** smaller) and verification is **1.5×** faster

## Distributed Verification

Instead of sending the entire signature $\sigma$ to every validator, the proposer splits it into a short shared header and $n$ components:
$$\sigma \to \left(\bar{\sigma}, \sigma_1, \dots, \sigma_n\right).$$
Validator $i$ only downloads the header and its own component, then runs
$$\mathsf{Verify}(i, \mathsf{vk}, \bar{\sigma}, \sigma_i, m) \to \{0,1\}.$$
We relax the unforgeability guarantee as follows: an adversary can fool individual verification checks, but for a message $m$ the user never signed, it is computationally infeasible to produce $\left(\bar{\sigma}, \sigma_1, \dots, \sigma_n\right)$ that passes verification at $t$ or more distinct validators.

## Integrating with Consensus Protocols

As an illustrative example, consider [Simplex](https://eprint.iacr.org/2023/463) with $n$ validators, of which at most $f$ are Byzantine. A notarization requires votes from $n-f$ distinct validators on the same block hash. Even if all $f$ Byzantine validators vote without checking anything, we are guaranteed at least **$t = (n-f)-f = n-2f$ honest votes**.

The proposer has to split the work *before* it knows whose votes will make it into the notarization, so the checks performed by **any $t$ validators** must suffice to establish that the user signed the transaction.

The proposer verifies the signature, includes the transaction $m$ and header $\bar{\sigma}$ in block $B$, and sends each validator its component $\sigma_i$ separately. Each honest validator checks its component before voting on $H(B)$. If the user never signed $m$, the header and the $t$ accepted components would constitute a forgery.

```{=html}
<img src="/imgs/divide-and-verify-simplex.svg" style="display: block; width: 100%; height: auto; margin: 24px auto 6px;" alt="The first five votes on the same block hash include four honest votes and one from Byzantine validator V5. V6 checks its component and votes, but its vote arrives after notarization.">
```

::: {.image-caption}
Figure 1: A notarization with $n = 6$ and $f = 1$. $V_5$ is Byzantine. The vote from $V_6$ arrives after notarization.
:::

## SLH-DSA with Distributed Verification

SLH-DSA is a NIST-standardized (FIPS 205) hash-based signature scheme, and distributed verification does not require any changes to key generation or signing.

We begin by recalling SLH-DSA, which arranges Merkle trees in layers to form a *hypertree*. The message, the public key, and a randomizer $R$ determine the digest $\mu$ and select a path through $d$ layers. The signature is $\sigma = (R, \tau_0, \tau_1, \dots, \tau_d)$:

- **FORS** signs the digest $\mu$. From $\mu$ and $\tau_0$, we recover the FORS public key $r_0$.
- **XMSS** authenticates each root with the next layer's signature: $\tau_1$ maps $r_0$ to $r_1$, $\tau_2$ maps $r_1$ to $r_2$, and so on until $\tau_d$ is checked against the root in the user's public key. Each XMSS signature consists of a one-time signature (WOTS+) and a Merkle authentication path.

```{=html}
<style>
  #slh-figure { --bg: #fff; --panel: #fafafa; --neutral: #eceef2; --ink: #111; --body: #333; --muted: #666; --border: #d6d6d6; --blue: #2424d4; --tint: #f4f4ff; --teal: #0e7490; --teal-tint: #dcf2f7; --green: #0e8f3e; --green-tint: #e9f5ec; --amber: #b45f06; --amber-tint: #fcebd6; --red: #d9251c; margin: 20px auto 10px; }
  #slh-unified .slh-controls { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-bottom: 10px; }
  #slh-unified .slh-tab { padding: 4px 9px; margin: 0; border: 1px solid var(--border); border-radius: 3px; background: var(--panel); color: var(--ink); font-family: monospace; font-size: 0.85em; cursor: pointer; }
  #slh-unified .slh-tab[aria-pressed="true"] { border-color: var(--blue); background: var(--tint); color: var(--blue); font-weight: 700; }
  #slh-unified .slh-stage { cursor: pointer; }
  #slh-unified .slh-stage svg { display: block; height: auto; }
</style>
<div id="slh-figure">
  <div id="slh-unified"></div>
  <noscript>Standard verification walks sequentially through FORS (τ₀) and seven XMSS layers (τ₁…τ₇) to vk.root. Putting the intermediate roots r₀…r₆ into the shared header σ̄ makes all eight checks independent, so the proposer can ship each piece to 2f+1 = 3 validators and any 4 honest voters cover every check.</noscript>
</div>
<script type="module" src="divide-and-verify-slh.js"></script>
```

::: {.image-caption}
Figure 2: Distributed verification for SLH-DSA-128s ($d = 7$) with $n = 6$ and $f = 1$.
:::

In standard verification, checking $\tau_7$ against the public key requires processing $\tau_0$ through $\tau_6$ first to recover $r_0, \dots, r_6$. Because the proposer already verifies the full signature, it lifts those intermediate roots into the shared header $\bar{\sigma} = (R, r_0, \dots, r_6)$. Any validator assigned $\tau_j$ can now check $r_{j-1} \to r_j$ on its own.

To guarantee that at least one honest voter in the notarization checks every piece, the proposer sends each $\tau_j$ to $n-t+1 = 2f+1$ validators. That only excludes $t-1$ validators, so any $t$ accepting validators cover all $d+1$ checks.

FORS is much larger than a single XMSS signature (2,912 bytes vs. 704 bytes in SLH-DSA-128s), so within a single transaction some validators receive more data than others. But a block has many transactions, so we can rotate the assignment across the transactions in a block such that bandwidth and verification work average out across validators.

| SLH-DSA | $d$ | Standard | Distributed $(5f+1)$ | Distributed $(3f+1)$ |
|:--------|---:|---------:|---------------------:|---------------------:|
| 128s | 7 | 7,856 | **3,282** ($2.39\times$) | **5,365** ($1.46\times$) |
| 128f | 22 | 17,088 | **7,237** ($2.36\times$) | **11,772** ($1.45\times$) |
| 192s | 7 | 16,224 | **6,710** ($2.42\times$) | **11,013** ($1.47\times$) |
| 192f | 22 | 35,664 | **14,892** ($2.39\times$) | **24,358** ($1.46\times$) |
| 256s | 8 | 29,792 | **12,262** ($2.43\times$) | **20,167** ($1.48\times$) |
| 256f | 17 | 49,856 | **20,622** ($2.42\times$) | **33,857** ($1.47\times$) |

::: {.image-caption}
Table 1: Average bytes per validator for $n = 256$, including the header. $d$ is the number of XMSS layers.
:::

The savings carry over to CPU time. Across the SLH-DSA parameter sets in Table 1, we measured nearly a **2.5× speedup** in average verification time per validator for $n = 5f+1$ (and about **1.5×** for $n = 3f+1$).



## WOTS with Distributed Verification

Next we turn our attention to Winternitz One-Time Signatures. Despite being stateful, they're a very attractive option due to their small size. While they haven't been standardized, they are used within SLH-DSA as the one-time signature to sign FORS roots, and we are already experimenting with WOTS+C in [Constantinople](https://github.com/commonwarexyz/constantinople/pull/95) for both Simplex votes and wallet transfers. With distributed verification, we cut WOTS+C per-validator download from 272 bytes down to **128 bytes** for $n = 5f+1$ (**2.1×** smaller) and **144 bytes** for $n = 3f+1$ (**1.9×** smaller), with the same hashing work per validator.

A *hash chain* of length $L$ repeatedly hashes a secret start value $x^{(L)}$ down to a public endpoint $x^{(0)} = H^L(x^{(L)})$. In constant-sum WOTS (such as [WOTS+C](https://eprint.iacr.org/2022/778)), a verification key commits to the endpoints of $\ell$ chains. To sign a message $m$, the signer hashes $m$ with a salt $\mu$ to $\ell$ digits $(b_1, \dots, b_\ell)$ with a fixed sum $T$, and reveals the value at depth $b_a$ on each chain. The verifier hashes each revealed value $b_a$ times to recover the endpoints. Because the digits sum to a fixed $T$, lowering one digit forces raising another, which requires inverting a hash chain.

To distribute verification, we partition the $n$ validators into $K$ equal groups. The signer generates $K$ independent, smaller WOTS keys ($\ell$ chains each) and commits to their $K$ verification keys in a Merkle tree whose root is $\mathsf{vk}$. To sign $m$, the signer derives a single salt $\mu$, hashes $(m, \mu, j)$ to a constant-sum digit vector for each group $j$, and sends the salt and all $K\ell$ chain values to the proposer.

The header is just the salt $\mu$. The proposer rebuilds the Merkle tree and sends each validator in group $j$ only its group's $\ell$ chain values and the $\lceil \log_2 K \rceil$ sibling hashes authenticating group $j$'s leaf to $\mathsf{vk}$.

```{=html}
<img src="/imgs/divide-and-verify-wots.svg" style="display: block; width: 100%; height: auto; margin: 24px auto 6px;" alt="Left: standard WOTS+C requires every validator to check all 16 hash chains of length 255 under one verification key (272 bytes). Right: distributed WOTS partitions validators into 8 groups of 4 longer chains committed in a Merkle tree; a Group 3 validator downloads only the 16-byte shared salt, 4 chain values (64 bytes), and 3 sibling hashes (48 bytes), totaling 128 bytes.">
```

::: {.image-caption}
Figure 3: Standard WOTS+C (16 chains, $L = 255$) vs. Distributed WOTS ($K = 8$ groups of 4 chains, $L = 732$, $n = 5f+1$).
:::

Table 2 compares standalone WOTS+C against distributed WOTS with the same verification work per validator ($T = 2{,}040$ chain hashes).

| Scheme | $K$ | $\ell$ | $L$ | To proposer | Per validator |
|:---------------------|---:|---:|---:|-----------:|----------------:|
| WOTS+C | — | 16 | 255 | 272 | 272 |
| Distributed $(5f+1)$ | 2 | 8 | 720 | 272 | **160** ($1.70\times$) |
| Distributed $(5f+1)$ | 8 | 4 | 732 | 528 | **128** ($2.13\times$) |
| Distributed $(3f+1)$ | 8 | 6 | 576 | 784 | **160** ($1.70\times$) |
| Distributed $(3f+1)$ | 16 | 4 | 613 | 1,040 | **144** ($1.89\times$) |

::: {.image-caption}
Table 2: Communication in bytes for $\lambda = 128$, $T = 2{,}040$ chain hashes per validator, and $n \ge 256$.
:::

## Other Results

Unsurprisingly, per-validator bandwidth can be reduced even further by designing signature schemes from the ground up with distributed verification in mind.

For example, a [FAEST-EM-128s signature](https://faest.info/faest-spec-v3.0.pdf#page=15) is about 3.5 KB. With a distributed-verification variant built from hash functions and AES, the signer sends a larger signature (under 15 KB) to the proposer, while each validator downloads under **650 bytes**, less than the 666 bytes of a [Falcon-512 signature](https://falcon-sign.info/).

More generally, in [our paper](TODO), we extend the notion of distributed verification to proof systems and give two compilers for non-interactive zero-knowledge arguments.

- **Public-coin protocols.** Our first compiler applies to constant-round public-coin protocols with special soundness and honest-verifier zero knowledge, including many MPC-in-the-head protocols.
- **Interactive oracle proofs.** Our second compiler applies to public-coin IOPs with round-by-round knowledge soundness and honest-verifier zero knowledge.

We believe this is a promising route to PQAI private payments. For a shielded payment with two inputs and two outputs, frontier models have found a construction where the prover uploads under 140 KB on average, and each validator downloads under **2 KB** of proof data.

Both results are preliminary, and we will share polished write-ups soon.
