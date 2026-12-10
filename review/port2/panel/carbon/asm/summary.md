| Probe | A64-def insns (atomics / fences / br) | Neoverse-V2 insns (atomics / fences / br) | Zen5 x86 insns (atomics / fences / br) |
| --- | --- | --- | --- |
| probe_base_global_take | 230 (ldar,call:__aarch64_cas1_acq,ldar,ldar,ldar,stlr,stlr,call:__aarch64_ldadd1_rel,call:__aarch64_ldadd1_rel / - / 17br) | 228 (ldapr,casab,ldapr,ldapr,ldapr,ldaddlb,ldaddlb / - / 17br) | 265 (lock_cmpxchgb,lock_xaddb,lock_xaddb / - / 18br) |
| probe_base_idle_claim | 55 (call:__aarch64_cas8_rel,call:__aarch64_ldadd4_rel,call:__aarch64_ldclr4_relax,call:__aarch64_ldclr4_relax / - / 7br) | 43 (casl,ldaddl,ldclr,ldclr / - / 7br) | 39 (lock_cmpxchgq,lock_xaddl,lock_btrl,lock_btrl / - / 7br) |
| probe_base_idle_kick | 1 (- / - / 0br) | 1 (- / - / 0br) | 1 (- / - / 0br) |
| probe_base_idle_notify_global | 1 (- / - / 0br) | 1 (- / - / 0br) | 1 (- / - / 0br) |
| probe_base_pool_place_spawn | 3 (- / - / 0br) | 3 (- / - / 0br) | 3 (- / - / 0br) |
| probe_base_pool_place_wake | 3 (- / - / 0br) | 3 (- / - / 0br) | 3 (- / - / 0br) |
| probe_base_queue_claim | 42 (ldar,ldar,ldar,call:__aarch64_cas8_acq_rel / - / 5br) | 31 (ldapr,ldapr,ldapr,casal / - / 5br) | 42 (lock_cmpxchgq / - / 6br) |
| probe_base_queue_is_stealable | 10 (ldar,ldar / - / 0br) | 10 (ldapr,ldapr / - / 0br) | 11 (- / - / 0br) |
| probe_base_queue_pop | 63 (ldar,call:__aarch64_cas8_acq_rel,stlr / - / 7br) | 57 (ldapr,casal / - / 8br) | 59 (lock_cmpxchgq / - / 7br) |
| probe_base_queue_push | 4 (- / - / 0br) | 4 (- / - / 0br) | 6 (- / - / 0br) |
| probe_base_queue_steal_into | 3 (- / - / 0br) | 3 (- / - / 0br) | 3 (- / - / 0br) |
| probe_base_searcher_finish_park | 37 (call:__aarch64_ldclr8_acq / - / 3br) | 33 (ldclra / - / 3br) | 26 (lock_btrq / - / 3br) |
| probe_base_searcher_leave_search | 4 (- / - / 1br) | 4 (- / - / 1br) | 4 (- / - / 1br) |
| probe_base_searcher_prepare_park | 1 (- / - / 0br) | 1 (- / - / 0br) | 1 (- / - / 0br) |
| probe_base_searcher_search | 70 (call:__aarch64_ldadd8_relax / - / 8br) | 65 (ldadd / - / 8br) | 87 (lock_incq / - / 11br) |
| probe_base_shift_step | 81 (ldar,ldar,call:__aarch64_cas8_acq_rel,stlr / - / 8br) | 72 (ldapr,ldapr,casal / - / 9br) | 68 (lock_cmpxchgq / - / 8br) |
| probe_port_domains_near | 46 (ldar / - / 7br) | 46 (ldapr / - / 7br) | 47 (- / - / 7br) |
| probe_port_domains_refresh | 74 (ldar,call:__aarch64_ldclr8_relax,call:__aarch64_ldset8_relax / - / 11br) | 72 (ldapr,ldclr,ldset / - / 11br) | 75 (lock_andq,lock_orq / - / 11br) |
| probe_port_global_take | 243 (ldar,call:__aarch64_cas1_acq,ldar,ldar,ldar,ldar,stlr,stlr,call:__aarch64_ldadd1_rel,call:__aarch64_ldadd1_rel / - / 18br) | 242 (ldapr,casab,ldapr,ldapr,ldapr,ldapr,ldaddlb,ldaddlb / - / 18br) | 282 (lock_cmpxchgb,lock_xaddb,lock_xaddb / - / 21br) |
| probe_port_idle_claim | 60 (call:__aarch64_cas8_rel,call:__aarch64_ldadd4_rel,call:__aarch64_ldclr4_relax,call:__aarch64_ldclr4_relax / - / 7br) | 45 (casl,ldaddl,ldclr,ldclr / - / 7br) | 42 (lock_cmpxchgq,lock_xaddl,lock_btrl,lock_btrl / - / 7br) |
| probe_port_idle_kick | 1 (- / - / 0br) | 1 (- / - / 0br) | 1 (- / - / 0br) |
| probe_port_idle_kick_if | 159 (ldar,ldar,call:__aarch64_cas8_relax,ldar,ldar,call:__aarch64_cas8_relax,call:__aarch64_cas8_rel,call:__aarch64_ldadd8_relax,call:__aarch64_cas8_relax,call:__aarch64_ldadd4_rel,call:__aarch64_ldclr4_relax,call:__aarch64_ldclr4_relax / dmb	ish,dmb	ish / 29br) | 158 (ldapr,ldapr,ldapr,ldapr,cas,casl,ldadd,ldaddl,ldclr,ldclr / dmb	ish,dmb	ish / 27br) | 159 (lock_orl,lock_cmpxchgq,lock_cmpxchgq,lock_decq,lock_orl,lock_xaddl,lock_btrl,lock_btrl / - / 27br) |
| probe_port_idle_notify_global | 1 (- / - / 0br) | 1 (- / - / 0br) | 1 (- / - / 0br) |
| probe_port_pool_place_spawn | 44 (ldar / - / 6br) | 44 (ldapr / - / 6br) | 39 (- / - / 6br) |
| probe_port_pool_place_wake | 43 (- / - / 4br) | 43 (- / - / 4br) | 37 (- / - / 4br) |
| probe_port_queue_claim | 48 (ldar,ldar,ldar,call:__aarch64_cas8_acq_rel / - / 7br) | 35 (ldapr,ldapr,ldapr,casal / - / 7br) | 49 (lock_cmpxchgq / - / 8br) |
| probe_port_queue_is_drained | 8 (ldar,ldar / - / 0br) | 8 (ldapr,ldapr / - / 0br) | 6 (- / - / 0br) |
| probe_port_queue_is_stealable | 16 (ldar,ldar / - / 1br) | 16 (ldapr,ldapr / - / 1br) | 18 (- / - / 1br) |
| probe_port_queue_pop | 2 (- / - / 0br) | 2 (- / - / 0br) | 2 (- / - / 0br) |
| probe_port_queue_push | 4 (- / - / 0br) | 4 (- / - / 0br) | 6 (- / - / 0br) |
| probe_port_queue_push_marked | 4 (- / - / 0br) | 4 (- / - / 0br) | 6 (- / - / 0br) |
| probe_port_queue_steal_into | 3 (- / - / 0br) | 3 (- / - / 0br) | 3 (- / - / 0br) |
| probe_port_queues_has_work | 29 (ldar,ldar,ldar / - / 6br) | 29 (ldapr,ldapr,ldapr / - / 6br) | 32 (- / - / 6br) |
| probe_port_searcher_finish_park | 37 (call:__aarch64_ldclr8_acq / - / 3br) | 33 (ldclra / - / 3br) | 26 (lock_btrq / - / 3br) |
| probe_port_searcher_leave_search | 4 (- / - / 1br) | 4 (- / - / 1br) | 4 (- / - / 1br) |
| probe_port_searcher_prepare_park | 1 (- / - / 0br) | 1 (- / - / 0br) | 1 (- / - / 0br) |
| probe_port_searcher_search | 1 (- / - / 0br) | 1 (- / - / 0br) | 1 (- / - / 0br) |
| probe_port_shift_offer | 6 (- / - / 1br) | 6 (- / - / 1br) | 7 (- / - / 1br) |
| probe_port_shift_step | 36 (ldar / - / 3br) | 35 (ldapr / - / 3br) | 30 (- / - / 3br) |
| probe_shared_parker_observe | 5 (ldar / - / 0br) | 5 (ldapr / - / 0br) | 4 (- / - / 0br) |
| probe_shared_task_finish_pending | 66 (ldar,call:__aarch64_cas8_acq_rel,call:__aarch64_cas8_acq_rel,call:__aarch64_cas8_acq_rel / - / 9br) | 54 (ldapr,casal,casal,casal / - / 9br) | 48 (lock_cmpxchgq,lock_cmpxchgq,lock_cmpxchgq / - / 9br) |
| probe_shared_task_notify_by_ref | 47 (ldar,call:__aarch64_cas8_acq_rel / - / 7br) | 41 (ldapr,casal / - / 7br) | 37 (lock_cmpxchgq / - / 3br) |
| probe_shared_task_start_poll | 23 (ldar,call:__aarch64_cas8_acq_rel / - / 2br) | 14 (ldapr,casal / - / 2br) | 13 (lock_cmpxchgq / - / 2br) |
| probe_shared_unparker_unpark | 27 (call:__aarch64_ldadd4_rel,call:__aarch64_ldclr4_relax,call:__aarch64_ldclr4_relax / - / 4br) | 17 (ldaddl,ldclr,ldclr / - / 4br) | 16 (lock_xaddl,lock_btrl,lock_btrl / - / 4br) |
| _RNvMs0_NtNtCsC03eIcnggN_18carbon_asm_harness4base4idleNtB5_8Searcher10end_search | 25 (call:__aarch64_ldadd8_rel / - / 2br) | 19 (ldaddl / - / 2br) | 0 (- / - / 0br) |
| _RNvMs0_NtNtCsC03eIcnggN_18carbon_asm_harness4port4idleNtB5_8Searcher10end_search | 171 (call:__aarch64_ldadd8_rel,ldar,ldar,ldar,ldar,call:__aarch64_cas8_relax,call:__aarch64_cas8_rel,call:__aarch64_ldadd8_relax,call:__aarch64_ldadd4_rel,call:__aarch64_ldclr4_relax,call:__aarch64_ldclr4_relax / dmb	ish,dmb	ish / 30br) | 186 (ldaddl,ldapr,ldapr,ldapr,ldapr,cas,casl,ldadd,ldaddl,ldclr,ldclr / dmb	ish,dmb	ish / 30br) | 0 (- / - / 0br) |
