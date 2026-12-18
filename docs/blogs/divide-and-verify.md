---
title: "Divide and Verify"
description: "Can we use the fault tolerance of consensus to distribute signature verification across validators? With 256 validators and up to 51 Byzantine faults, we reduce the average SLH-DSA-128s download from 7,856 to 3,282 bytes without changing how users sign."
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

> What if we leverage the fault tolerance assumptions we already make in consensus to design better signature schemes?

As we migrate away from elliptic curve schemes to PQAI signature schemes, naively replacing them imposes a massive penalty on throughput.

Suppose we could instead *divide* the signature into a short header and $n$ components
$$\sigma \to \left(\bar{\sigma}, \sigma_1, \dots, \sigma_n\right),$$
where each validator only had to verify their short component
$$\mathsf{Verify}(\mathsf{vk}, \bar{\sigma}, \sigma_i, m) \to \{0,1\}.$$
For a message the user never signed, it should be computationally infeasible to convince at least $t$ validators to accept under the same header.

When appropriately integrated into a consensus protocol, this could have two benefits:

- the egress bandwidth incurred by the network is lower than naively replicating signatures if $|\bar{\sigma}| + |\sigma_i| < |\sigma|$
- signature components are faster to verify than an entire signature, thereby reducing CPU requirements

As an illustrative example, consider a variant of [Simplex](https://eprint.iacr.org/2023/463) in which a notarisation requires votes from $n-f$ distinct validators. The proposer verifies the signature, includes the transaction and header in the block, and sends each validator its component separately. Each validator checks its component before voting on the block hash. Since at most $f$ votes can be Byzantine, at least **$t = n-2f$ honest validators** must have accepted the transaction under the same header.

This can even come at the cost of larger signatures from users because ingress bandwidth on most cloud providers is free!

All of this sounds great, but is it even possible?

Yes! In our latest paper, we construct signature schemes and, more generally, proof systems with *distributed verification*.

In this post, we show a simple way to distribute verification of (unmodified) SLH-DSA, reducing communication from proposers to validators and verification times by up to $2.5\times$.

## SLH-DSA with Distributed Verification

SLH-DSA arranges Merkle trees in layers, forming a *hypertree*. The message, the public key and a randomizer $R$ determine the digest $\mu$ and select a path through the hypertree.

Consider the two-layer example in Figure 1. The signature is $\sigma = (R, \tau_0, \tau_1, \tau_2)$.

- **FORS** signs the digest $\mu$. From $\mu$ and the FORS signature $\tau_0$, we recover the FORS public key $r_0$.
- **XMSS** authenticates $r_0$ with the lower signature $\tau_1$ and the resulting tree root $r_1$ with the upper signature $\tau_2$. Each XMSS signature consists of a one-time signature (WOTS+) and a Merkle authentication path. The one-time signature lets us recover a leaf, and the path lets us compute the root.

```{=html}
<style>
  #breaking-the-chain { --bg: #fff; --panel: #fafafa; --ink: #111; --muted: #666; --border: #d6d6d6; --blue: #2424d4; --tint: #f4f4ff; --green: #0e8f3e; margin: 24px auto; scroll-margin-top: 16px; }
  #verification-chain { display: block; width: 100%; padding: 0; margin: 0; background: var(--bg); cursor: pointer; }
  #verification-chain svg { display: block; height: auto; }
</style>
<div id="breaking-the-chain">
  <button id="verification-chain" type="button" aria-describedby="chain-caption"></button>
  <noscript>Standard verification recovers r₀ and then r₁. With both values in the header, validators can check the three signatures independently.</noscript>
  <div class="image-caption" id="chain-caption">Figure 1: The header lets all three checks start together. Click to pause or resume.</div>
</div>
<script type="module" src="divide-and-verify-chain.js"></script>
```

Follow $r_1$ in Figure 1. On the left, a validator needs $r_1$ to check $\tau_2$ against the root in the user's public key. To get there, it has to process both $\tau_0$ and $\tau_1$.

The proposer already computes both intermediate values when it verifies the signature. On the right, it includes them in the shared header $\bar{\sigma} = (R, r_0, r_1)$. A validator assigned only $\tau_2$ can now start at $r_1$ without downloading $\tau_0$ or $\tau_1$.

We assign each piece $\tau_j$ to $n-t+1 = 2f+1$ validators. Only $t-1$ validators can skip any given piece, so any $t$ accepting validators cover every check. Since they all used the same header, taking one checked copy of each piece gives a valid SLH-DSA signature.

Balancing the download across validators takes some care. In SLH-DSA-128s, the FORS signature is 2,912 bytes, larger than four XMSS signatures combined (704 bytes each). For $n = 5f+1$, we can assign FORS alone to $2f+1$ validators and distribute the XMSS signatures round-robin among the remaining $3f$.

```{=html}
<img src="/imgs/divide-and-verify-sizes.svg" style="display: block; width: 100%; height: auto; margin: 24px auto 6px;" alt="Average bytes per validator for six SLH-DSA parameter sets. For 128s, the standard signature is 7,856 bytes. Distributed verification requires 3,282 bytes for 51 faults or 5,365 bytes for 85 faults.">
```

::: {.image-caption}
Table 1: Average bytes per validator for $n = 256$, including the header. $d$ is the number of XMSS layers.
:::

## Looking Ahead

In our early explorations with frontier models, we've found that per-validator bandwidth can be reduced even further by designing signature schemes from the ground up with distributed verification in mind.

For example, a [FAEST-EM-128s signature](https://faest.info/faest-spec-v3.0.pdf#page=15) is about 3.5 KB. Our variant uses hash functions and AES. The signer sends a larger signature (under 15 KB) to the proposer, but each validator downloads under **650 bytes**, less than the 666 bytes of a [Falcon-512 signature](https://falcon-sign.info/).

More generally, in our paper, we extend the notion of distributed verification to proof systems and give two compilers for non-interactive zero-knowledge arguments.

- **Public-coin protocols.** Our first compiler applies to constant-round public-coin protocols with special soundness and honest-verifier zero knowledge, including many MPC-in-the-head protocols.
- **Interactive oracle proofs.** Our second compiler applies to public-coin IOPs with round-by-round knowledge soundness and honest-verifier zero knowledge.

We believe this is a promising route to PQAI private payments. For a shielded payment with two inputs and two outputs, frontier models have found a construction where the prover uploads under 140 KB on average, and each validator downloads under **2 KB** of proof data.

Both results are preliminary, and we will share polished writeups soon.
