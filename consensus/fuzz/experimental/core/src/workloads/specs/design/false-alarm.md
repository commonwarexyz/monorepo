# A false alarm

A false alarm is a check that fails a run on correct code. R23 forbids it, and forbids a weaker check. Where it is removed was decided with the contract ([README.md](README.md), choice 7): in the workload, or by a fault rule, and never in the comparison or the ring check.

No test can run this procedure. Use it when a run fails and no bug of the code under test explains it.

## The steps

1. **Read the rule.** The failure text names the rule that broke ([interface.md](interface.md)). A failure of `comparison`, `redelivery` or `delivery order` is a possible bug of the code under test until the cause is found: the input is kept, never filtered. A failure of the ring check alone points at the workload: on a ring that is one cycle, an operation that passes the comparison keeps one cycle.
2. **Find the cause.** A false alarm has its cause in the code of the workload: the ring code, the ledger, or the marshal side. Choices 16, 18 and 19 of [README.md](README.md) are fixes of this kind: each keeps the certification check from failing on correct code and leaves the check as it is.
3. **Fix it there.** Change the code of the workload. When the cause is a fault of the target under which the ring cannot be judged, the fix is a fault rule: a new clause of the contract, with its reason, decided before the code changes (R11).
4. **Show it.** The failing input passes. The two checks are unchanged, and their tests still pass.

## What is never done

- A delivery or a height that a check skips.
- A tolerance in the comparison or in the ring check.
- A second try after a check failed.
- An input, a switch or a list of inputs that turns a check off.
