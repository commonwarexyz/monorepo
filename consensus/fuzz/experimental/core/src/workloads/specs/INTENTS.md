# Workloads with built-in checks for marshal fuzzing

Our marshal fuzzers check that honest nodes agree on the blocks they finalize. But the blocks carry no meaning: any block is as good as any other, so a node that accepts a block for the wrong reason can still agree with the others. FoundationDB tests its database with workloads: small programs that do operations with a known meaning and check that a rule still holds after them. This feature adapts FoundationDB's workloads, starting with its Cycle test ([`Cycle.cpp`](https://github.com/apple/foundationdb/blob/9ba2e18bc7bb21ebd025f73c547a65ee2bc3d0c4/fdbserver/workloads/Cycle.cpp)), to marshal fuzzing: every block carries one operation on a ring, and every honest node checks the ring at every delivery. It is for fuzzing only: new fuzz targets run the workload; the existing targets and tests stay as they are. The method will be used in the three modes of marshal: deferred, inline and coding.

## Concepts

- A **workload** is a small program inside a fuzz target that gives the blocks a meaning and checks it. It has three phases: setup, run and check.
- The **ring** is a permutation of its keys, 4 to 32 of them, that is one cycle through all of them: a cyclic permutation. Each key holds the number of the next key; from any key, following the next keys visits every key once and comes back to the start. FoundationDB calls it a cycle.
- A **ring operation** is the change one block makes to the ring: its read set and the values it writes.
- The **read set** of a ring operation is the three keys that it read, each with the value that it found there: in the example below, key 0 held 1, key 1 held 2 and key 2 held 3. A database calls only the keys (0, 1, 2) the read set; here the values belong to it, because the check compares them.
- A block is **valid** when its parent is valid and its read set matches the ring state of its parent block; the genesis block is valid. So whether a block is valid depends on its content.
- A **forged operation** is a ring operation of a Byzantine proposer that does not match the parent's ring state.
- **Deterministic simulation:** our fuzzers run all nodes on a simulated network and clock, so the same input gives the same run. The marshal targets use the deterministic runtime.
- An **honest node** is a node that follows the protocol.
- A **safety check** is a check that no honest node breaks a rule of the protocol, whatever the timing; for example, two honest nodes never finalize different blocks at one height.
- A **planted fault** is an error planted on purpose, to show that a check or a test catches it. It is not a Byzantine fault of the protocol.

## An example

A ring of four keys: 0 → 1 → 2 → 3 → 0. A proposer draws the start key 0, reads the next three links (0 → 1, 1 → 2, 2 → 3) and writes three new ones:

| Key | Before | After |
|---|---|---|
| 0 | 1 | 2 |
| 1 | 2 | 3 |
| 2 | 3 | 1 |
| 3 | 0 | 0 |

The ring is now 0 → 2 → 1 → 3 → 0: still one cycle of four keys. Every honest node applies this operation when the block is delivered and checks that the ring is still one cycle. A block that says "I read 0 → 1" when its parent's ring has 0 → 2 is invalid, and an honest node must refuse it.

## The idea from FoundationDB

FoundationDB's Cycle workload keeps N keys in a ring. Each transaction reads three links in a row and rotates them, so the ring stays one cycle. At the end, a check walks the ring and fails if it is not one cycle of length N. Workloads run in phases (setup, start, check) and can run together with fault workloads, such as clogging, in one test. Sources: [`Cycle.cpp`](https://github.com/apple/foundationdb/blob/9ba2e18bc7bb21ebd025f73c547a65ee2bc3d0c4/fdbserver/workloads/Cycle.cpp) (the ring and its check), [`workloads.h`](https://github.com/apple/foundationdb/blob/9ba2e18bc7bb21ebd025f73c547a65ee2bc3d0c4/fdbserver/tester/include/fdbserver/tester/workloads.h) (the three phases).

Every transaction uses four keys, whatever N is: it reads three keys and writes the same three, and the value of the third names the fourth. N is set by each test file: most often 3,000 or 30,000, also 50,000, and from 30 to 500,000 in all. A test file that sets no N gets the transaction rate, 5,000 by default.

**The core idea.** In permutation theory, swapping two adjacent elements inside a cycle only reorders the loop without ever splitting or shrinking it. Because every valid serializable transaction preserves this single-cycle invariant, any broken or shortened ring at the end proves a bug: a transaction that was applied only in part, or that ran on data that another transaction had already changed. Injected faults, such as network delays, make such bugs show.

**Example (N = 4).**

- Setup: Keys {0, 1, 2, 3} are linked as a single ring: 0 → 1 → 2 → 3 → 0.
- Mutation: A transaction reads three consecutive links (0 → 1 → 2 → 3) and swaps the two middle nodes (1 and 2), rewiring the path to 0 → 2 → 1 → 3.
- Result: The new ring is 0 → 2 → 1 → 3 → 0, still one continuous cycle of length 4.
- Check: Walking from 0 visits all 4 keys (0 → 2 → 1 → 3 → 0) before returning to the start, confirming consistency.

## Why

This ring mechanism is chosen because it checks that transactions are atomic and serializable (the A and the I of ACID) in a distributed database without tracking an external ground-truth state, effortlessly catching subtle concurrency anomalies. Here are the four main reasons why FoundationDB relies on this design:

1. **No external oracle needed.** Instead of recording every committed transaction on the client to compare against the final database state, the test relies on a single mathematical invariant: whether the ring remains intact. If the final walk visits all N keys, no lost or partial update broke the ring. A whole transaction that was lost, and that no later transaction read, leaves one cycle and is not seen.
2. **Detection of isolation anomalies.** A concurrency bug, such as a lost update, makes overlapping transactions overwrite each other's links. This splits the ring into disconnected sub-cycles or dead ends, which the final check finds. Not always: two transactions that start at the same key on the same snapshot write the same values, so a lost update between them leaves one cycle. Write skew cannot happen here, because each transaction writes exactly the keys that it reads.
3. **High key contention.** Because each transaction reads three keys and rewrites the same three, hundreds of concurrent workers constantly collide on overlapping keys. This heavily stress-tests FoundationDB's optimistic concurrency control and distributed conflict resolution.
4. **Ideal for deterministic simulation.** FoundationDB tests itself by simulating thousands of hardware and network faults in accelerated time. The Cycle workload is lightweight, fast, and yields a clear pass or fail signal after extreme chaos.

**Why marshal fuzzing needs it.** A node that certifies one block with the verdict it computed for another block breaks safety. Where every block of a round looks equally valid, a reused verdict is still right, so no check can see the error. When validity depends on content, such a node accepts a block it should refuse, and the comparison or the certification check catches it. One workload module can serve several marshal targets.

## Contract and development

`REQUIREMENTS.md` defines the accepted, observable contract beneath this intent. Executable tests in the fuzz crates give concrete interpretations of that contract, and the implementation delivers it. Differences between these layers require an explicit decision rather than silently changing one to match another.
