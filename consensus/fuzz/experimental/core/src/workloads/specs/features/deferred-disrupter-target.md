# The workload on the Deferred disrupter target

Status: accepted; contract in [REQUIREMENTS.md](../REQUIREMENTS.md), R6, R11, R17.

## Intent

In the Deferred disrupter target the Byzantine node is a disrupter: an actor that sends consensus messages of its own. Standard marshal runs in Deferred mode. The workload gives this target the two checks at the deliveries, under the faults of a disrupter.

## Decisions

- It is a workload target of the list in R17.
- A disrupter builds no block, so no round has two blocks with different validity. The comparison and the ring check still check every delivery of an honest block under the faults of a disrupter (R6, R11).
