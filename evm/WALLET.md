# One address, one spending key, one recovery key

Alice signs two calls from a new WOTS+C wallet. The first contract
reverts. Can Bob still receive the second payment in the same block?

Yes. The first signature authorizes the next spending key before the
contract runs. A revert undoes the contract's writes. The account nonce,
the new key and the gas charge survive.

```text
                              account A                  Bob
                        nonce   next key   recovery    receives
                        -----   --------   --------    --------
fund A                    0      K0*          M0*        0 wei
call a contract           1      K1           M0         0 wei   reverted
send Bob 17 wei           2      K2           M0        17 wei   success

* Alice knows these keys. The chain learns them with the first call.
```

A WOTS+C spending key signs one message. Alice can sign both calls
before the first one lands. The validator must process them in order.

## How Bob can fund Alice before she registers

Alice calls `Wallet::native(seed, chain_id)` with a secret 32-byte seed.
The wallet derives separate keys for each **generation**, starting at
zero. A generation lasts until Alice recovers the wallet. The **opening**
contains its label and two public keys.

```text
                       seed + chain ID
                              |
                         wallet root
                              |
                     generation 0 secret
                              |
               +--------------+--------------+
               v              v              v
          +----------+----------------+--------------+
  opening |  label   |  recovery M0   |  spending K0 |
          +----------+----------------+--------------+
              16 B          16 B            16 B
```

The initial opening determines two stable identifiers. Address `A` holds
the funds. Key ID `I` identifies the credential at the account manager,
the precompile at `0x0201` that stores signing permissions.

```text
                        initial opening
                               |
              +----------------+---------------+
              v                                v
     initial account spec               public key blob
     domain || RLP(spec)          0xefaa01 || 0x30 || opening
              |                                |
          Keccak-256                       Keccak-256
              |                                |
        last 20 bytes                     all 32 bytes
              |                                |
              v                                v
          address A                         key ID I
```

Here `||` joins bytes and RLP is Ethereum's list encoding. The domain is
`_COMMONWARE_EVM_PQ_ADDR_V1`. The specification contains a zero salt,
threshold 1 and one key with type `0x30` (WOTS+C), the opening and weight 1.

Alice gives Bob just the 20-byte address. He sends funds to it like any
other address. The account needs enough for the value and maximum gas
cost of Alice's calls. She can generate the address offline, without
deploying a contract or generating an Ethereum signing key.

## What Alice signs

A **slot** records one signer's authority. The first transaction carries
the initial specification. The validator recomputes the address, checks
that it has nonce zero and no code or existing manager configuration,
and verifies the signature. This activates full-access slot 1.

```text
    native transaction 0x7a        account nonce    signed by    installs
    -----------------------        -------------    ---------    --------
    BootstrapPq  0x02                    0              K0          K1
    Registered   0x00                    1              K1          K2

    nonce_key = 0 for both calls
    sender = A                   A pays gas and appears as msg.sender
```

The transaction digest covers the chain, address, mode, nonce, fees,
call, access list, initial specification and ordered signer slots.
The signature also binds the signing position and next public key.
The witness for a W512 signature is 264 bytes.

```text
    +------------+--------+-----------+--------------------+
    | generation |  step  | next key  |   W512 signature   |
    +------------+--------+-----------+--------------------+
          4 B       4 B       16 B             240 B
    |                     |
    +-- signing cursor ---+     integers are big-endian
```

The **account nonce** orders all full-access transactions. The
**signing cursor** counts uses of one credential. Its high 32 bits hold
the generation and its low 32 bits hold the step. A payment advances
the step. A new generation starts at step zero. Another owner's call
advances the account nonce without using this credential.

```text
    transaction      signed by      account nonce     cursor (generation, step)
    ---------------  ------------   -------------     -------------------------
    pay Bob          WOTS+C              4 -> 5          (0, 2) -> (0, 3)
    edit account     another owner       5 -> 6          (0, 3) -> (0, 3)
    reset keys       recovery key        6 -> 6          (0, 3) -> (1, 0)
    pay Bob          WOTS+C              6 -> 7          (1, 0) -> (1, 1)
```

For `Wallet::payment(tx, slot, cursor, reserve)`, set `tx.nonce` to the
next account nonce. Read the signing cursor with `wots::cursor` on the
word at `wots::slot_head(A, I)`. Account for any payments already signed
locally. An unused native wallet starts with both counters at zero.

## How two payments enter one block

Send the signed bytes in order to the same validator. The pool can use
a verified predecessor's next key while both transactions are queued.
It reserves the maximum costs of both. It cannot credit a transfer or
change permissions based on a contract call that has yet to run.

```text
    Alice                validator pool             proposed block
      |                       |                           |
      |-- nonce 0, K0 -> K1 ->| verify K0, reserve fees   |
      |-- nonce 1, K1 -> K2 ->| verify K1, reserve fees   |
      |                       |---------- both ---------->|
      |                       |                     check K0, install K1
      |                       |                     call reverts
      |                       |                     check K1, install K2
      |                       |                     send Bob 17 wei
```

A missing or invalid predecessor leaves the next payment ineligible.
A rejected transaction consumes no nonce or gas on chain. A reverted
call has a failed receipt and still consumes both. If the first call
already executed on a pending branch, admission can use that block's
state. The next proposer checks the actual parent again.

## Signing safely across retries

A signature may leave the device without ever reaching a validator.
Before signing, the wallet asks the caller to reserve one message for
`(key ID, generation, position)`. The application supplies this durable
journal. Use a single writer across all copies of the wallet.

```text
                   Can I trust the journal?
                              |
       +----------------------+------+
       | no                          | yes
       v                             v
 stop and reset              look up (I, 0, 1)
                 +-------------------+----------------+
                 v                   v                v
               unused           same message  different message
                 |                   |                |
                 v                   v                v
           write + flush      retry same bytes      refuse
                 v
                sign
```

Return true from the reservation callback only after the record is
durable or when it already binds the same message. Changing the fee,
recipient or successor changes the message. Never sign a replacement
with a used key, even if a node rejected or dropped the original.

## Recovering after losing the journal

Alice still has the seed. She restores the wallet and reads the current
generation from finalized state. She calls `Wallet::reset(1, 0)` for slot 1
in generation 0. A funded relayer sends the resulting `resetWots` call
directly to `0x0201` and pays for it.

```text
    Alice's wallet              relayer               0x0201
          |                        |                     |
          |-- signed reset ------->|                     |
          |                        |-- resetWots ------->| verify with M0
          |                        |                     |
    generation 0     K0 --> K1 --> K2     M0             |
    --------------------------------------|--------------+ reset
    generation 1                          +--> new label, M1, K0'
                                                               |
                                                              K1'
```

The recovery key signs a deterministic replacement. The signed message
binds the chain, address, original key ID, generation and entire next
opening. It is independent of the relayer and how many payments landed.
Alice can reproduce that same reset without guessing the last used step.

Wait for a successful finalized reset and read the account nonce before
signing again. Old signatures can still land before the reset takes effect.
Afterward, they cannot spend from the new generation. Earlier transfers
stand. Alice keeps her address, key ID, permissions and remaining balance.
She can start a new journal. Anyone with her seed can derive the replacement
keys too, so keep it secret.

An unused native wallet can also recover. Use generation zero. The manager
checks the original opening against the unused address, installs slot 1
with the replacement keys and sets the account nonce to 1. A reset cannot
restore a revoked key.

## Adding WOTS+C to an existing account

Alice can keep an existing Ethereum address `E`. She derives a separate
credential with `Wallet::registered(seed, chain_id, E, index)` and saves
the index. Use a fresh index for each enrollment. The current owner
authorizes the edit and the incoming signer proves possession.

```text
                     E, slot 0 = Ethereum
                              |
               +--------------+--------------+
        addFullAccessKey                rotateKey(0)
               |                             |
               v                             v
       slot 0 = Ethereum              slot 0 = WOTS+C
       slot 1 = WOTS+C
               |
          revokeKey(0)
               |
               v
        slot 1 = WOTS+C
```

`Wallet::proof` consumes step zero. After successful enrollment, the first
payment uses step one. To recover, derive the registered wallet with the
same address and index and reset the slot holding the credential. A revoked
opening cannot be enrolled again for that account.

## When two signers are required

Suppose slot 1 holds WOTS+C and slot 2 holds ML-DSA-65. Both have weight 1
and the threshold is 2. Select both signer slots before either signs.

```text
               registered transaction, nonce 7
                              |
              +---------------+---------------+
              v                               v
       slot 1, weight 1                slot 2, weight 1
           WOTS+C                         ML-DSA-65
        Wallet::cosign                       sign
              |                               |
              +---------------+---------------+
                              v
                  1 + 1 reaches threshold 2
                              |
                     nonce 7 -> 8
                   next spending key
```

A scoped session uses its slot number as `nonce_key` and has a separate
session nonce. Its one signer can call only its allowed target and
selectors with zero value. The arguments are unrestricted. The account
pays gas and the session's allowance falls by the actual cost. A WOTS+C
session consumes a signing step too.

Bob sees the same sender `A` whether a single key or a quorum authorized
the payment. His 17 wei came from Alice's account.
