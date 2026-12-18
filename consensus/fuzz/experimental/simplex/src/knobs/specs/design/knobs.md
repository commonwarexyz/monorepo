# The knobs

This file names the knobs of the new target and gives the rule for each alternative (R1, R2). It gives the place of each policy and mode of an engine: in the plan, in the scenario, or fixed. It says why every plan is legal (R3), and what to do when an alternative proves wrong (R14). The exact values are in the knob table of the code, not here; the example of [../INTENTS.md](../INTENTS.md) shows three knobs with their values.

## The knobs and their alternatives

The default of a knob is its value in the old target. Both values of a knob are written by hand: the input chooses between them and makes no value. There are eleven knobs, in five groups.

Timeouts:

- **leader timeout.** Alternative: the mean time that a proposal needs to reach a follower in the simulated network. In one run the timeout then fires before the proposal in some views and after it in others.
- **certification gap.** Alternative: very short. The certification deadline then comes right after the leader deadline.

Retry and skip:

- **timeout retry.** Alternative: very short. An engine that is stuck in a view then repeats its nullify vote many times a second.
- **skip policy.** Alternative: disabled, the only other value.
- **skip budget.** Alternative: one skip, a very small limit.
- **skip margin.** Alternative: very short. The skip deadline then comes right after the other two deadlines.

Fetch:

- **fetch timeout.** Alternative: very short. A request can then time out before a slow peer answers.
- **fetch retry delay.** Alternative: the smallest legal value, a retry at once.

Retention and votes:

- **view retention.** Alternative: the smallest legal value, one view.
- **historical-vote tracking.** Alternative: on, the only other value.

Leader election:

- **leader order.** Alternative: the round-robin rotation in an order that one fixed seed shuffles. The default is the order of the participants. The seed is one whose order differs from the default in the cluster of the old target.

No alternative is a long timer: a fault-free run or post-heal recovery tail lasts at most 15 s of simulated time (and a faulted run at most 30 s across lead-in, fault phase and tail), and a timer of several seconds fires once and leaves the run idle.

The code holds the knob table once, in the module `knobs`: each knob with its two values next to each other and its reason in a comment. No other code names an alternative.

## Why every plan is legal

An engine refuses values that break one of its rules. For example, its certification timeout must be above its leader timeout, and its skip timeout above its certification timeout and above its timeout retry. So two knobs are parts of a timeout, and the engine gets the sum:

- certification timeout = leader timeout + certification gap;
- skip timeout = the larger of the certification timeout and the timeout retry, + skip margin.

Both parts are above 0 in both of their values. Each rule of the engine then holds for every mix of defaults and alternatives by how the values are written, not by a later check.

When the skip policy is disabled, the skip budget and the skip margin have no effect on the engine.

The leader order has no rule in the engine: the elector accepts every seed, with every term length.

## Policies and modes

An engine reads timers and limits when it starts, and also policies and modes. FoundationDB's knobs include switched modes. So each policy and mode of the engine configuration is a knob where a legal alternative exists. This is the place of each one.

In the plan, as a knob above:

- the skip policy: enabled or disabled;
- the kind of skip budget: the number of participants, or a fixed number;
- historical-vote tracking: off or on;
- the leader order of the elector: the order of the participants, or a shuffled order.

In the scenario, as in the old target. Its scenario decoder picks each of these from a short list that is written by hand, and the new target adds nothing to that:

- **The forwarding policy.** The decoder picks one of its three values: disabled, to the silent voters, or to a silent leader. The new target uses that decoder unchanged, so its runs get all three. The forwarding policy is not a knob: a knob has one default and one alternative, and the old target has no one value here.
- **Stable leaders and optimistic validation.** The decoder picks the term length (one view, or a few) and the number of views ahead (none, or a few).

Fixed, each with its reason:

- **The kind of elector: round-robin.** The other elector of the engine takes each leader from a threshold signature. The certificate scheme of the new target gives no such signature, so this target has no legal alternative.
- **The parallel strategy: sequential.** The other strategy runs work on a pool of threads, outside the deterministic runtime, and a failed input must replay the same run (R11).
- **The floor: genesis.** The other value starts an engine from a finalized block with its certificate. A run has no finalized block before it starts, so an alternative needs a chain that is made before the run: a new kind of scenario, not a value of an engine.
- **The signature scheme.** It is the protocol type of a fuzz target, not a value of a run. Another scheme is another target.

## A knob that all participants share

The leader order is not a local value. Honest engines that elect different leaders for one view refuse the proposals of each other, and a safety check that judges the proposal of a leader would judge the wrong participant. So the plan gives the leader order to every part of a run that elects a leader:

- One function builds the elector of a run, from the leader order of the plan and from the term length and the views ahead of the scenario.
- Every honest engine gets its elector from that function, and so does the recorder of that engine (R5).
- The safety checks that need the leader of a view get their elector from that function (R7).

A faulty engine needs nothing from the plan. In the run of the old target, a faulty engine is a fuzz actor that sends messages of its own: it has no engine configuration and elects no leader. So no participant holds another leader order than the honest engines, and R5 stays as it is.

## Values that are not knobs

Every other value that an engine reads keeps the value of the old target. For some of them the reason is not plain:

- The certification timeout and the skip timeout are not free values: they are legal only when they follow the leader timeout and the timeout retry.
- The stall timeout keeps its value: the engine needs it above the certification timeout.
- The page size is a part of the stored page layout.
- The epoch, the namespace and the number of participants must be equal on all participants.
- The term length, the views ahead, the mailbox size and the forwarding policy come from the scenario: one value for all honest engines.
- The blocker, the application and the reporter of an engine are parts of the fuzz harness, and the storage partition is a name. They are not values that a plan can hold.
- A plan gives values to the honest engines, their recorders and the safety checks. A faulty engine reads no knob.

## A new alternative

R14 says that an alternative does not make a safety check fail on correct code, and that no safety check is made weaker for an alternative. No test can run this procedure. Use it when a run fails on correct code under one alternative.

1. Confirm the cause: the input fails, and its triage re-run passes ([../features/triage-rerun.md](../features/triage-rerun.md)).
2. Write a new alternative for that knob in the knob table, with its reason. Change no check, no default and no other knob.
3. Show that every plan is still legal, and that the safety checks still catch their planted faults under a plan that holds the new alternative. The files of the check code, named in [README.md](README.md), must be unchanged.
4. Run the failing input again. Its report shows the new alternative for that knob, and the run passes. Keep the input and both reports.

When no legal alternative keeps the check sound, the knob needs a new decision. This design does not remove a knob, and it does not weaken a check.
