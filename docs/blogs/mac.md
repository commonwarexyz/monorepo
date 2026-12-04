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

The NSA has advised an [<em>immediate</em>](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) transition to post-quantum cryptography. For blockchains, the biggest hurdle is signature size: standardized schemes like ML-DSA are over $10\times$ larger than elliptic-curve signatures. 
For a block of $B$ transactions among $n$ validators, each validator downloads $B$ user signatures and only $O(n)$ validator signatures, so **user transaction signatures** dominate bandwidth whenever $B \gg n$.

In [our new paper](TODO-paper-link), we avoid user transaction signatures altogether and instead use PRFs for authentication. 
Rather than attaching a single large signature that every validator must download and verify, a user shares a secret key with each validator and authenticates a transaction with **tags** as short as a few bits. Each validator receives and checks only *its own* tag, which is far shorter than a 2,420-byte ML-DSA-44 signature or even a full 16-byte MAC.

Better yet, this is not a compromise on performance: it stays competitive with elliptic-curve signatures while providing post-quantum security. On a 50-validator Constantinople testnet, replacing Ed25519 with short MAC tags cuts validator CPU usage by 49% and outbound bandwidth by 42% at peak throughput (217K TPS, within 3.2% of Ed25519).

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

**Setup and submissions.** Every user $u$ shares an independent secret key $K_{u,i}$ with each validator $p_i$. In practice, users and validators can publish long-lived public keys and derive $K_{u,i}$ via a post-quantum non-interactive key exchange such as [Swoosh](https://eprint.iacr.org/2023/271) (fetching the updated validator key list at epoch boundaries), or users can establish keys with new validators using a key encapsulation mechanism such as [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) in their first transaction of an epoch. To submit a transaction $\mathsf{tr}$ to a leader $p_k$, user $u$ computes a $t$-bit tag for each validator $p_i$:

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

Requiring $2f + 1$ valid reports at $n \ge 5f + 1$ forces an adversary to guess $f + 1$ independent honest validators' tags at once, which is why each tag can be as short as a few bits as $n$ grows. An adversary can, however, propose the same transaction *multiple* times across different Byzantine leaders and try to learn the tags one by one. This demands larger tags since the adversary effectively has more guesses available.

If instead we bind each tag to the intended proposer as $\mathsf{tg}_i = \mathsf{Trunc}_t\big(\mathsf{PRF}(K_{u,i},\, (p_k, \mathsf{tr}))\big)$, the tags change whenever the adversary tries a different proposer. This shrinks $t$ even further (the proposer-bound curve in Figure 1), at the cost of having to resubmit if the chosen proposer is malicious. A formal treatment of the protocol, the security model, concrete tag-length parameters, and proposer-bound tags can be found in [our paper](TODO-paper-link).

## Evaluation

We implemented proposer-bound short tags in [Constantinople](https://github.com/commonwarexyz/constantinople) using keyed BLAKE3 for tags (21-bit tags at 50 validators, ~131 bytes total per transaction). Reports use the shorter of two encodings -- a list of rejected indices or a 1-bit-per-transaction bitmap -- so a report is 1 byte when all tags verify and at most 1 bit per transaction in the worst case. Unlike baseline Constantinople, where validators vote on erasure-coded block commitments before reconstructing the block, our modification waits for the full block before voting because each validator needs every transaction to check its MAC column and produce its report.

We benchmark baseline Constantinople (Ed25519 signatures) against our MAC implementation on fresh 50-validator clusters split evenly across `us-east-1` and `us-west-2`, running on AWS `c8a.4xlarge` validators (16 vCPUs, 32 GiB).

At peak throughput, neither build is CPU-bound. MACs reach 217K TPS (within 3.2% of Ed25519's 225K TPS) and add 5 ms per view -- the cost of waiting for full block reconstruction before voting -- while cutting validator CPU and outbound bandwidth nearly in half:

```{=html}
<style>
  .mac-delta {
    display: inline-block;
    padding: 1px 6px;
    border-radius: 3px;
    font-size: 0.85em;
    font-weight: 700;
  }
  .mac-delta-win { background: #e9f5ec; color: #0e8f3e; }
  .mac-delta-flat { background: #eceef2; color: #555; font-weight: 400; }
</style>
```

<div align="center">

| Metric | Ed25519 | MACs | Change |
|:--|--:|--:|--:|
| Throughput (tps) | 224,709 | 217,473 | <span class="mac-delta mac-delta-flat">-3.2%</span> |
| Latency (ms/view) | 153 | 158 | <span class="mac-delta mac-delta-flat">+3.3%</span> |
| Outbound (Bytes/tx/val) | 444 | 257 | <span class="mac-delta mac-delta-win">-42.1%</span> |
| Avg CPU | 19.0% | 9.7% | <span class="mac-delta mac-delta-win">-48.9%</span> |

</div>

## Tradeoffs

Dropping user signatures changes a few system assumptions compared to signature-based chains:

- **Fault tolerance.** Consensus requires $n \ge 5f + 1$ instead of $3f + 1$, lowering Byzantine fault tolerance from $1/3$ to $1/5$ so that a forger must simultaneously guess $f + 1$ honest tags.
- **No public non-repudiation.** Transactions are no longer individually self-authenticating to an outside observer. Authenticity is attested by the validators ($2f + 1$ reports) rather than a publicly verifiable user signature.
- **Spam filtering.** With signatures, any node can verify a transaction before forwarding or proposing it. With short tags, a proposer can only check its own tag before including a transaction, so a malicious sender could attach a valid tag for the proposer and garbage tags for other validators. A proposer still filters spoofed senders using its own tag (alongside balance and nonce checks) and can locally rate-limit accounts whose transactions are repeatedly rejected by the committee.
- **Full-block voting and key setup.** Validators must reconstruct the full block before checking tags and voting (adding one round relative to dispersed voting), and a user's first transaction in an epoch pays the one-time cost of establishing a shared key with each validator.

Even against Ed25519, these tradeoffs already cut validator CPU and bandwidth nearly in half. Against post-quantum signatures like ML-DSA, the bandwidth savings are orders of magnitude larger.

