# One address, eight WOTS+C payment lanes

Alice signs eight payments from one funded address. The first call
reverts. Can she send another payment before the last of the eight arrives?

Yes. WOTS+C is a one-time signature scheme. A **lane** is a sequence of
keys, each used for one message. Alice's wallet has eight lanes. An
included call spends one position on its lane, even if the contract
reverts. All eight lanes draw on the same account balance.

In this example, time runs to the right. Each `o` sends 17 wei to Bob.
The `x` is a reverted call to a different contract.

```text
                      Block 1             Block 2
            |                          |            |
lane 7  ----+--x                       |--o         |
lane 6  ----+-----o                    |            |
lane 5  ----+--------o                 |            |
lane 4  ----+-----------o              |            |
lane 3  ----+--------------o           |            |
lane 2  ----+-----------------o        |            |
lane 1  ----+--------------------o     |            |
lane 0  ----+---------- held ----------+-------o    |
            |                          |            |
received    0                         102          136 wei
```

Lane 7's second payment reaches Bob before lane 0's first. Bob receives
six payments in block 1 and two in block 2. Alice pays gas for all nine
calls. How does one address authorize them all?

## What Alice backs up

Alice runs `Wallet::native(seed, chain_id)`. She keeps the 32-byte seed
private. The wallet derives a secret for each **generation**, starting at
zero. Each generation starts eight payment lanes and has one maintenance
key. Their initial public keys and a label form the **opening**.

```text
                        seed + chain ID
                               |
                          wallet root
                               |
                      generation 0 secret
                               |
            +--------+-------+-+-+---+---+---+---+---+---+
            |        |       |   |   |   |   |   |   |   |
          label      M0      K0  K1  K2  K3  K4  K5  K6  K7
            v        v       v   v   v   v   v   v   v   v
        +-------+---------+---------------------------------+
opening | label |  maint. |       payment public keys       |
        +-------+---------+---------------------------------+
           16 B     16 B                8 x 16 B
```

The label distinguishes generations. In generation zero, `M0` is the
maintenance public key and `K0` through `K7` are the first payment public
keys. Alice can share the 160-byte opening. She also needs a durable
record of what she has signed. Only included calls appear on chain.

## Where the address comes from

The initial opening determines two stable identifiers. Address `A` holds
the funds. Key ID `I` identifies this WOTS+C credential in the account
manager, the precompile at `0x0201` that stores signing permissions.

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

Anyone can fund `A` before Alice sends a transaction. She needs enough for
the value and maximum gas cost. No wallet contract deployment or Ethereum
signing key is required.

## Which key signs

A **slot** stores one signer's authority. Alice's native wallet starts with
one full-access slot, numbered 1. A lane selects one of that slot's eight
signing sequences. The account still has one owner with weight 1.

```text
A -> slot 1 -> I
               |
               +-- lane 0   K0 --> K8  --> K16 --> ...
               +-- lane 1   K1 --> K9  --> K17 --> ...
               +-- lane 2   K2 --> K10 --> K18 --> ...
               +-- lane 3   K3 --> K11 --> K19 --> ...
               +-- lane 4   K4 --> K12 --> K20 --> ...
               +-- lane 5   K5 --> K13 --> K21 --> ...
               +-- lane 6   K6 --> K14 --> K22 --> ...
               +-- lane 7   K7 --> K15 --> K23 --> ...
               |            ^      ^       ^
               |          step 0  step 1  step 2
               |
               +-- maintenance M0 --> reset only
```

Within a generation, the position is `8 * step + lane`. Alice uses
the secret at position 7 for the first call on lane 7. The signature
commits to `K15`, the next public key on that lane. The other seven
lanes keep their current keys.

## What the wallet signs

In native account abstraction, validators check the account's signing
rules as part of transaction processing. A type `0x7a` transaction in
WOTS+C payment mode (`0x03`) has one signer. Its slot must meet the
threshold alone. The payment can send value or call a contract. To
deploy a contract, use registered mode with the ordinary account nonce.

Alice selects slot 1 and lane 7. The transaction's `nonce_key` is 8
because that field counts lanes from 1. The proof counts from 0.
The lane nonce packs the generation and step into two 32-bit halves, in
that order. The wallet binds the transaction digest to the lane, nonce
and next key, then reserves that message before signing it.

```text
  digest     7      (0,0)       K15
    |        |        |          |
    +--------+--------+----------+----------------+
             |        |          |        reserve position 7
             |        |          |         sign with key 7
             v        v          v                v
         +-------+---------+-----------+---------------------+
         |  lane |  nonce  |  next key |    W512 signature   |
         +-------+---------+-----------+---------------------+
            1 B      8 B        16 B            240 B
```

The wallet uses the W512 profile of WOTS+C. The 265 bytes shown above
are the signer's `signature` field. The enclosing transaction also carries
the slot, call and fees. The digest binds the chain, sender, mode, nonce
fields, fees, gas limit, destination, value, calldata, access list, access
mode, bootstrap specification and signer slots.

For a native wallet, each payment at generation 0, step 0 includes the
initial specification. Any lane can arrive first. Validators recompute
`A`, check the signature and install the opening if the account is still
unused (nonce zero and no code). Later arrivals check the live lane
without reinstalling the keys.

## What happens when a call fails

Validators check the lane nonce and verify the signature with the
current public key. An accepted payment replaces that key before the
EVM call. The contract sees `A` as the caller. A revert rolls back the
contract's writes and value transfer. The key change and gas charge stand.

```text
               lane 7 expects K7 at step 0
                            |
                   check payment proof
          +-----------------+-----------+
          v                             v
       invalid                       accepted
          |                             |
  no receipt or fee               K15 at step 1
  no state change                       |
                                   run the call
                             +----------+----------+
                             v                     v
                          success                revert
                         pay value             undo value
                        gas charged           gas charged
```

The diagram shows what can commit. Validators can run calls while
checking signatures in parallel. A failed signature check invalidates
the proposed block, including any speculative key changes.

In block 1, the first accepted payment also activates the account and
moves its ordinary EVM nonce from 0 to 1. Later mode `0x03` payments
advance only their own lanes. After block 2, the ordinary nonce is
still 1. Lane 7 expects `K23` at step 2. Lane 0 expects `K8` at step 1.

## Why the signer keeps a journal

A signed message may have left Alice's device even if no node has included
it yet. Before signing, the wallet asks its caller to reserve the exact
message for `(key ID, generation, position)`. The application supplies this
journal. Use a single writer across every copy of the wallet.

```text
                   Can I trust the journal?
                              |
       +----------------------+------+
       | no                          | yes
       v                             v
 stop and reset              look up (I, 0, 7)
                 +-------------------+----------------+
                 v                   v                v
               unused           same message  different message
                 |                   |                |
                 v                   v                v
           write + flush      retry same bytes      refuse
                 v
                sign
```

Changing the fee or recipient changes the message. Never sign the change
with the same one-time key, even if a node rejected or dropped the original.
If the journal is lost or rolled back, an empty row proves nothing.

## How one maintenance key recovers all eight lanes

Suppose Alice loses the journal but still has the seed. She restores the
wallet and reads the generation from the high 32 bits of any live lane
nonce. In generation 0 she calls `Wallet::reset(1, 0)` for slot 1.
The wallet derives the next opening and signs it with the maintenance
key. A funded relayer submits the resulting `resetWots` call directly
to `0x0201` and pays the gas.

```text
  Alice's wallet           relayer           0x0201
        |                     |                 |
        |-- signed reset ---->|                 |
        |                     |-- resetWots --->|
        |                     |                 | verify with M0
        |                     |                 |
        |                     |        +--------+--------+
        |                     |        |  generation 0   |
        |                     |        |   8 old keys    |
        |                     |        +--------+--------+
        |                     |                 |
        |                     |        +--------v--------+
        |                     |        |  generation 1   |
        |                     |        |  8 fresh keys   |
        |                     |        |  new label + M1 |
        |                     |        +-----------------+
```

The signature binds the chain, `A`, `I`, the generation and the entire
next opening. It is independent of the relayer and the old lane positions.
A reset transfers no funds, preserves the slot's permissions and cannot
revive a revoked credential. Protect the maintenance secret like a
spending key. It authorizes the next set of payment keys.

A payment changes one lane. It leaves the generation and maintenance
key alone. Even if Alice has lost track of every payment, she can
reproduce the same signed reset from her seed and the current generation.
She can then start a fresh journal. The seed must still be secret.
Anyone who knows it can derive the replacement keys too.

## When the old keys stop working

Suppose Alice restores her wallet after block 2. Lane 7 expects `K23`.
Sending the reset to a validator leaves the keys unchanged. When the
reset executes successfully, all eight lanes switch together.
`R7` is lane 7's first key in the new generation.

```text
                 reset sent      reset succeeds   block finalizes
                      |                |                 |
generation   0   -----+----------------+--> 1   ---------+---->
lane 7       K23 -----+----------------+--> R7  ---------+---->
maintenance  M0  -----+----------------+--> M1  ---------+---->
                      |                |                 |
                old keys live    old keys stale    resume signing
```

Validators check each payment against the keys in effect at its position
in the block. A reset leaves earlier transfers intact. A later payment
signed with an old key fails authorization, even in the same block.
Bob keeps the 136 wei he received in the first two blocks.

Before signing another payment, Alice waits for the successful reset
to finalize. Each lane starts at step 0 with nonce `4294967296` (`1 << 32`).
Alice keeps her address, key ID and remaining balance.

If the native wallet has never activated, use generation 0. The manager
checks the original opening against the unused address, installs slot 1
with the replacement keys and sets the account nonce to 1.

## What changes for an existing Ethereum account

Alice can keep an existing address `E`. She derives a separate credential
with `Wallet::registered(seed, chain_id, E, index)` and saves the enrollment
index. Each new enrollment needs a fresh index. The existing owner
authorizes the edit and the incoming signer proves possession of its key.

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

In either path, `Wallet::proof` uses lane 0 at step 0. After successful
registration, that lane starts at step 1. Lanes 1 through 7 still start
at step 0. To recover, derive the registered wallet with the same address
and index and reset the slot that holds it. A revoked WOTS+C opening
cannot be enrolled again for that account.

## When a payment needs two signers

Return to Alice's native account just after block 2, before any reset.
Its account nonce is 1. Alice makes two edits in registered mode (`0x00`).
She uses WOTS+C lane 1 to add an unrestricted ML-DSA-65 signer in slot 2.
Once that edit finalizes, the new signer sets the threshold to 2. Each
edit consumes one account nonce. Both slots have weight 1.

For the next payment Alice selects both slots before either signs.
Lane 7 still expects `K23`. A valid payment advances both the account
nonce and the WOTS+C lane.

```text
           registered transaction, account nonce 3
                              |
              +---------------+---------------+
              v                               v
       slot 1, weight 1                slot 2, weight 1
        WOTS+C lane 7                     ML-DSA-65
        Wallet::cosign                       sign
              |                               |
              +---------------+---------------+
                              v
                  1 + 1 reaches threshold 2
                              |
              +---------------+---------------+
              v                               v
     account nonce 3 -> 4       lane 7 uses K23, installs K31
```

A scoped session also uses registered mode. Its single signer has a
separate session nonce and can call only its allowed target and selectors
with zero value. The scope leaves arguments unrestricted. The account
pays gas and the session's allowance falls by the actual gas cost. A
WOTS+C session also consumes a lane position.

In block 2 Alice could pay Bob again on lane 7 while the lane 0 payment
was still waiting. The higher threshold adds a second signer to her next
payment. Bob still sees the same sender, `A`.
