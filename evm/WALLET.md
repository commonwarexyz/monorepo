# One address, a new WOTS+C key for every signature

Alice signs two calls from a new WOTS+C wallet. The first contract
reverts. Can Bob still receive the second payment in the same block?

Yes. The first signature authorizes the next spending key before the
contract runs. A revert undoes the contract's writes. The account nonce,
the new key and the gas charge survive.

```text
                             account A             Bob
                         nonce   next key       receives
                         -----   --------       --------
fund A                     0        K0*            0 wei
call a contract            1        K1             0 wei   reverted
send Bob 17 wei            2        K2            17 wei   success

* Alice knows K0. The chain learns it from the first call.
```

The wallet uses Keccak-256 WOTS+C with W512 parameters and SHAKE256 for
secret expansion. A spending key signs one message. Alice can sign both calls
before the first one lands. The validator must process them in order.

## How Bob can fund Alice before she registers

Alice calls `Wallet::native(seed, chain_id)` with a secret 32-byte seed.
The wallet derives a signing seed for this chain. Its **opening** is
the 32 bytes Alice uses to identify the spending chain. The label
distinguishes this chain of signatures from others.

```text
                       seed + chain ID
                              |
                         signing seed
                              |
                  +-----------+-----------+
                  v                       v
             label L --------------> K0 at position 0
                  |                       |
                  v                       v
           +------------------+----------------------+
   opening |      label L     |  first public key K0 |
           +------------------+----------------------+
                   16 B                  16 B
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
    +----------------------+-----------+--------------------+
    | position, big-endian | next key  |   W512 signature   |
    +----------------------+-----------+--------------------+
              8 B               16 B             240 B
```

The **account nonce** orders all full-access transactions. The
**signing cursor** counts uses of one credential. Another owner's call
advances the account nonce without using Alice's spending key.

```text
    transaction      signed by      account nonce     WOTS+C position
    ---------------  ------------   -------------     ---------------
    pay Bob          WOTS+C              4 -> 5            2 -> 3
    edit account     another owner       5 -> 6            3 -> 3
    pay Bob          WOTS+C              6 -> 7            3 -> 4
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
`(key ID, position)`. The application supplies this durable
journal. Use a single writer across all copies of the wallet.

```text
                   Can I trust the journal?
                              |
       +----------------------+------+
       | no                          | yes
       v                             v
 stop signing                 look up (I, 1)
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

## Replacing a lost key

A seed lets Alice derive the keys again. Neither the seed nor the chain
can tell her whether she already signed a payment that never landed.
If she loses the journal, she stops signing with that credential.

She can plan for this by registering an independent owner in advance.
For example, Alice can send her opening transaction to `0x0201` and call
`addFullAccessKey` with a second WOTS+C key and its proof of possession.
She checks the receipt and the registered slot. If the call reverted,
her wallet is active with only its first owner.

```text
           address A, threshold 1             full-access keys
                                            slot 1     slot 2
                                              |          |
    nonce 0   K0 opens A and adds owner B    K0 -> K1   B0 -> B1
                                              |          |
              Alice loses the K journal       X          |
                                                         |
    nonce 1   B1 calls rotateKey(1, C, proof) ------------+
              C0 proves possession           C1         B2
                                              |
    nonce 2   C1 pays Bob                    C2         B2
```

A remaining owner or group must meet the threshold without the lost key.
A second owner of weight 1 at threshold 1 can also spend funds at any
time. Keep its seed and journal separate. A session key cannot edit the
account. With a single lost owner or a two-of-two policy, Alice cannot
replace the key on her own.

Alice waits for the rotation to finalize and checks the new key ID before
using the new slot. The address, slot permissions and funds stay with the
account. A rotation cannot undo a payment that already landed.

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
payment uses step one. Revoking or rotating a key retires its opening
permanently on that account.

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
