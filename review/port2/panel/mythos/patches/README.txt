PDB.patch, PQD.patch, ALT*.patch and ALL4.patch gate the park global branch with has_work(1), which loses a wake (see /workspace/review/port2/LOOM.md). Do not apply them as they are: D gates only end_search.
PS.patch has no deadline cap and phase-locks periodic sleepers to its 500 us pass period (see cand/ARMS.md, X7b).
