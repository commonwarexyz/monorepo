---
title: "Return of the MAC"
description: "todo"
date: "December 3rd, 2026"
published-time: "2026-12-03T00:00:00Z"
modified-time: "2026-12-03T00:00:00Z"
author: "Guru Vamsi Policharla"
author_twitter: "https://x.com/guruvamsip"
url: "https://commonware.xyz/blogs/mac"
image: "https://commonware.xyz/imgs/mac.png"
katex: true
---

The main apprehension in transitioning blockchain protocols to the post-quantum setting is the impact on performance due to larger signatures. NIST-standardized schemes such as ML-DSA are $>10\times$ larger than their elliptic-curve counterparts. We also do not have efficient threshold/aggregatable signatures. Concretely, this manifests in three places:

1. signatures exchanged during the consensus protocol between validators
2. signatures on finalized blocks, affecting certificate sizes and light clients
3. signatures by users on the transactions they send

The first two settings have received growing attention in recent years, with lattice-based threshold and multi-signatures and increasingly efficient post-quantum succinct arguments. The third setting has received much less attention, even though it impacts bandwidth requirements the most.

In a modern consensus protocol, a proposer collects $B$ transactions into a block and disseminates it to all $n$ validators, who then exchange signed votes to finalize the block. For every block, each validator receives $B$ user signatures and $O(n)$ validator signatures. Thus validator signatures only account for an $n/(B+n)$ fraction of the signature bandwidth, which is negligible when $B \gg n$. On the surface, there appears to be very little flexibility beyond picking a smaller signature scheme or aggregating user signatures with succinct arguments. 

In [our new paper](TODO-paper-link), we revisit message authentication codes (MACs) in the context of Byzantine consensus protocols to authenticate transactions without signatures. 

Rather than attaching a single large signature that every validator must download and verify, a user shares a secret key with each validator and authenticates a transaction with short **tags**, each only a few bits long. Each validator only ever receives and checks *its own* tag, which is far shorter than an 2,420-byte ML-DSA-44 signature or even a full-length 16-byte MAC. We integrate this idea into Simplex at $n \ge 5f + 1$ without no additional rounds of communication.

Better yet, this is not a compromise on performance. It remains competitive with elliptic curve signatures while providing post-quantum security. On a Constantinople testnet, replacing Ed25519 transaction signatures with short MAC tags cuts validator CPU and bandwidth per finalized transaction roughly in half (`[TODO: -X%]` CPU, `[TODO: -Y%]` bytes), sustaining over `[TODO: ~250K]` TPS on 16-vCPU validators within a few percent of Ed25519 `main` -- and *outperforming* Ed25519 by up to `[TODO: +Z%]` on smaller 4-vCPU validators.
<!-- last sentence need to be said better, will do so once we have the data -->

```{=html}
<img src="/imgs/mac-auth-size.svg" style="display: block; width: 100%; height: auto; margin: 24px auto 6px;" alt="Two logarithmic plots over committee size n from 6 to 1,001 validators at 128-bit security and Q = 2^60. Left: per-validator authentication bytes per transaction, where ML-DSA-44 is 2,420 B, Falcon-512 is 666 B, Ed25519 is 64 B, full MAC is 16 B, short tags drop to 12 bits, and proposer-bound tags drop to 4 bits. Right: user upload bytes to the proposer, where full 128-bit MACs grow to 16 KB while short tags stay at 1,502 B and proposer-bound tags stay at 501 B.">
```

::: {.image-caption}
Figure 1: Authentication overhead per transaction as the committee grows (log-scale axes).
:::

## Our Construction

In our construction, users authenticate transactions using symmetric keys shared with each validator (an approach dating back to [PBFT](https://pmg.csail.mit.edu/papers/osdi99.pdf)). Each user submits a transaction with a row of $n$ short $t$-bit tags, one per validator. The proposer slices the tags by column and sends each validator $p_i$ the unsigned block $b$ alongside only *its own* column $\gamma_i$. Each validator checks its column and attaches a pass/fail report $\rho_i$ to its [Simplex](https://eprint.iacr.org/2023/463) vote at $n \ge 5f + 1$, deciding each transaction from the votes (below, with $n = 6$ and $f = 1$, a transaction needs at least $2f + 1 = 3$ valid reports, so $\mathsf{tr}_3$ is rejected while $\mathsf{tr}_2$ passes).

```{=html}
<style>
  .mac-loop-frame { aspect-ratio: 1040 / 552; margin: 24px auto; }
</style>
<div id="mac-column-slicing-loop" class="mac-loop-frame">
  <noscript>
    <img src="/imgs/mac-column-slicing.svg" style="display: block; width: 100%; height: auto;" alt="Diagram for n = 6 validators (f = 1): users submit rows of 6 short tags to the proposer, which slices the tag matrix into 6 vertical columns and distributes block b with each validator's column. Validators then broadcast check/cross report vectors and reach consensus on which transactions pass.">
  </noscript>
</div>
<script type="module" src="mac.loops.js"></script>
```

**Setup and submissions.** Every user $u$ shares an independent secret key $K_{u,i}$ with each validator $p_i$. In practice, users and validators can publish long-lived public keys and derive $K_{u,i}$ via non-interactive key exchange (fetching the updated validator key list at epoch boundaries), or users can encrypt keys to new validators using public-key encryption in their first transaction of an epoch. To submit a transaction $\mathsf{tr}$ to a leader $p_k$, user $u$ computes a $t$-bit tag for each validator $p_i$:

$$
\mathsf{tg}_i = \mathsf{Trunc}_t\big(\mathsf{PRF}(K_{u,i},\, \mathsf{tr})\big),
$$

and sends $(\mathsf{tr}, \mathsf{tg}_1, \dots, \mathsf{tg}_n)$ to $p_k$.

```{=html}
<style>
  .hl { background: #e8efff; padding: 1px 4px; border-radius: 2px; box-decoration-break: clone; -webkit-box-decoration-break: clone; }
</style>
```

**Protocol (view $h$, leader $p_k$).** Validators run Simplex at <span class="hl">$n \ge 5f + 1$</span>, with <span class="hl">differences</span> shaded below:

- **Propose.** Once $p_k$ holds a notarised chain $c$ of length $h - 1$:
  - Build block $b = (h, H(c), \mathrm{Tr}, R)$ with unsigned transactions $\mathrm{Tr}$ submitted to $p_k$.
  - <span class="hl">Embed a notarisation $R$ ($n - f$ votes) for the last non-dummy block of $c$ inside $b$.</span>
  - <span class="hl">Send each validator $p_j$ its own tag column $\gamma_j$ alongside $b$.</span>
- **Vote.** On receiving a valid $(b, \gamma_i)$ before the $3\Delta$ timeout, validator $p_i$:
  - <span class="hl">Checks each $\mathsf{tr}_j \in \mathrm{Tr}$ against $\gamma_i[j]$ and records $\mathsf{yes}$ or $\mathsf{no}$ in a write-once map $\mathtt{Chk}[k, \mathsf{tr}_j]$ (never overwritten, so each Byzantine leader gets at most one guess per transaction).</span>
  - Disseminates $b$ and its vote $(\text{vote}, h, H(b), \rho)$.
  - <span class="hl">Attaches its report $\rho$ ($\rho[j] = \mathtt{Chk}[k, \mathsf{tr}_j]$) to the vote.</span>
- **Notarise, finalise, and advance.** Unchanged from Simplex: vote for $\bot_h$ on a $3\Delta$ timeout, advance to view $h + 1$ on collecting $n - f$ votes for $b$ or $\bot_h$, and disseminate $(\text{finalise}, h)$ if $b$ was notarised before timing out.
- **Decide.** Once a chain is finalised, each transaction $\mathsf{tr}_j$ of block $b$ is executed if decided $\mathsf{yes}$ and discarded if decided $\mathsf{no}$:
  - <span class="hl">*Fast path:* $n - f$ votes for $b$ agree on entry $j$ -- decided immediately.</span>
  - <span class="hl">*Fallback path:* if votes are split, the notarisation $R$ for $b$ carried in the next non-dummy block decides $\mathsf{yes}$ iff at least $2f + 1$ votes in $R$ say $\mathsf{yes}$.</span>

Requiring $2f + 1$ valid reports at $n \ge 5f + 1$ forces an adversary to guess $f + 1$ independent honest validators' tags at once, which is why each tag only needs to be a few bits long as $n$ grows. An adversary can, however, propose the same transaction *multiple* times across different Byzantine leaders and try to learn the tags one by one. This demands larger tags since the adversary effectively has more guesses available.

If instead we bind each tag to the intended proposer as $\mathsf{tg}_i = \mathsf{Trunc}_t\big(\mathsf{PRF}(K_{u,i},\, (p_k, \mathsf{tr}))\big)$, the tags change whenever the adversary tries a different proposer. This shrinks $t$ even further (the proposer-bound curve in Figure 1), at the cost of having to resubmit if the chosen proposer is malicious. A formal treatment of the protocol, the security model, concrete tag-length parameters, and proposer-bound tags can be found in [our paper](TODO-paper-link).

## Evaluation

We implemented proposer-bound short tags in [Constantinople (`gv/mac-tx`)](https://github.com/commonwarexyz/constantinople/tree/gv/mac-tx) using X25519 for pairwise key agreement and keyed BLAKE3 for tags. Honest reports encode only rejected indices (falling back to a 1-bit-per-tx bitmap only when shorter), so an honest vote's report is ~1 byte regardless of block size.

Because the branch changes more than transaction authentication -- moving to $n \ge 5f + 1$, voting only after full block reconstruction, embedding the parent notarisation, and deferring execution by one block -- we compare three configurations on fresh clusters split across `us-east-1` and `us-west-2`: unmodified `main` (Ed25519), `gv/mac-tx` with Ed25519 signatures (isolating the rest of the branch), and `gv/mac-tx` with MAC tags. We sweep offered block size (accounts per spammer stream) across `c8a.4xlarge` (16 vCPUs) and `m8a.xlarge` (4 vCPUs) validators, and compare 16 against 50 validators.[^proto]

**Per-transaction cost.** At 32,768 accounts per stream (~34,000 transactions per block) on 16-vCPU validators, `gv/mac-tx` with signatures costs the same as `main`, while switching to MACs cuts both validator CPU and outbound bytes per transaction roughly in half:

<div align="center">

| Metric | `main` (Ed25519) | `gv/mac-tx` (Ed25519) | `gv/mac-tx` (MACs) | MACs vs. `main` |
|:--|:--:|:--:|:--:|:--:|
| CPU / tx, 16 validators (µs / node) | `[TODO]` | `[TODO]` | `[TODO]` | `[TODO]` |
| Bytes / tx, 16 validators (B, all nodes) | `[TODO]` | `[TODO]` | `[TODO]` | `[TODO]` |
| CPU / tx, 50 validators (µs / node) | `[TODO]` | `[TODO]` | `[TODO]` | `[TODO]` |
| Bytes / tx, 50 validators (B, all nodes) | `[TODO]` | `[TODO]` | `[TODO]` | `[TODO]` |

</div>

**Throughput and validator sizing.** On 16-vCPU validators, neither build is CPU-bound, and MACs trail `main` only slightly (due to waiting for full-block reconstruction before voting) while matching or beating signatures on the same branch. On smaller 4-vCPU validators, MACs pull well ahead of `main` at every block size:

<div align="center">

| Accounts / stream | 16 vCPUs: `main` (tps) | 16 vCPUs: MACs (tps) | 4 vCPUs: `main` (tps) | 4 vCPUs: MACs (tps) |
|--:|--:|--:|--:|--:|
| 8,192 | `[TODO]` | `[TODO]` | `[TODO]` | `[TODO]` |
| 16,384 | `[TODO]` | `[TODO]` | `[TODO]` | `[TODO]` |
| 32,768 | `[TODO]` | `[TODO]` | `[TODO]` | `[TODO]` |
| 65,536 | `[TODO]` | `[TODO]` | `[TODO]` | `[TODO]` |
| 98,304 | `[TODO]` | `[TODO]` | -- | -- |

</div>

**Scaling from 16 to 50 validators.** Increasing the validator set from 16 to 50 (on 16 vCPUs) changes finalized throughput by only a couple of percent for both builds:

<div align="center">

| Accounts / stream | `main`, 16 vals (tps) | `main`, 50 vals (tps) | MACs, 16 vals (tps) | MACs, 50 vals (tps) |
|--:|--:|--:|--:|--:|
| 4,096 | `[TODO]` | `[TODO]` | `[TODO]` | `[TODO]` |
| 8,192 | `[TODO]` | `[TODO]` | `[TODO]` | `[TODO]` |
| 16,384 | `[TODO]` | `[TODO]` | `[TODO]` | `[TODO]` |
| 32,768 | `[TODO]` | `[TODO]` | `[TODO]` | `[TODO]` |

</div>

> **[Figure 2 Sketch -- Benchmark chart placeholder]**
>
> Two-panel figure modeled on the benchmark report:
>
> - **Left panel (cost per finalized tx):** grouped bars for `main`, `gv/mac-tx` (signatures), and `gv/mac-tx` (MACs) showing CPU µs/node and total bytes/tx at 16 and 50 validators.
> - **Right panel (throughput vs. block size):** finalized TPS curves comparing `main` and MACs on 16-vCPU vs. 4-vCPU validators.

**Tradeoffs.** Moving away from user signatures comes with a few clear costs. Transactions no longer carry per-tx public non-repudiation (authenticity rests on $2f + 1$ validator reports). Consensus requires $n \ge 5f + 1$ instead of $3f + 1$. Validators need the full block before checking tags, adding one round relative to DispersedSimplex. Finally, a sender's first transaction with a validator (or a cache miss) pays one key exchange -- roughly the cost of one signature verification. Even compared against Ed25519, however, symmetric tags cut validator cost, and in the post-quantum setting the bandwidth gap is orders of magnitude larger.

[^proto]: The prototype currently uses $Q = 2^{40}$ with the union-bound formula in `crates/auth/src/tag.rs`, uses classical X25519 for key exchange (a post-quantum deployment would use a PQ NIKE or PKE), and skips the fast path -- deciding every block from the parent notarisation $R$ carried in the next block. In MAC mode, tag checking runs in the engine's report gate rather than the application verify timer, so validator CPU per finalized tx is the apples-to-apples compute metric.
