# A node that starts from a floor

Status: accepted; contract in [REQUIREMENTS.md](../REQUIREMENTS.md), R19, R20.

## Intent

In the standard Twins target an honest node can join late and start from a finalized block above genesis. Consensus needs only that block. The ring check needs more: the ring state at that block, which is the result of every operation below it. The node never sees those blocks. So the node gets its ring state from an honest node that has it, as a real node takes the state of a finalized checkpoint from a source that it trusts.

## Decisions

- The state is trusted as it is, not checked again (R19). Every operation in it passed the comparison and the ring check when its block was delivered to the source (R6), so a second check would check the same operations again.
- The state is found by the floor block itself, not by its height (R19). So it cannot be the state of another block at that height.
- The node gets its state before it starts (R19). A node that has started can propose and verify at once.
- Above its floor the node applies and checks every operation, as every honest node does (R20).
- The floor block is delivered to the node too. It must be the block of the state that the node started with, and it is not applied (R20).
- Where the state comes from was decided with the contract: [../design/README.md](../design/README.md), choice 6.
