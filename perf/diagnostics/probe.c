#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <linux/io_uring.h>
#include <linux/perf_event.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef IORING_SETUP_SQ_REWIND
#define IORING_SETUP_SQ_REWIND (1U << 20)
#endif

static long result(const char *label, long ret)
{
    int error = ret == -1 ? errno : 0;
    if (error)
        printf("%s ret=-1 errno=%d (%s)\n", label, error, strerror(error));
    else
        printf("%s ret=%ld\n", label, ret);
    return ret;
}

static void probe_futex(void)
{
    uint32_t word = 0, other = 0;
    struct timespec deadline;
    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
        perror("clock_gettime");
        exit(1);
    }
    deadline.tv_nsec += 10000000;
    if (deadline.tv_nsec >= 1000000000) {
        deadline.tv_nsec -= 1000000000;
        deadline.tv_sec++;
    }
    const unsigned int flags = FUTEX2_PRIVATE | FUTEX2_SIZE_U32;
    const unsigned long mask = 1;
    struct futex_waitv vectors[2] = {
        { .val = 1, .uaddr = (uintptr_t)&word, .flags = flags },
        { .val = 0, .uaddr = (uintptr_t)&other, .flags = flags },
    };

    printf("syscall numbers futex=%ld waitv=%ld wake=%ld wait=%ld requeue=%ld perf_event_open=%ld\n",
           (long)SYS_futex, (long)SYS_futex_waitv, (long)SYS_futex_wake,
           (long)SYS_futex_wait, (long)SYS_futex_requeue, (long)SYS_perf_event_open);
    result("futex 449 waitv mismatch",
           syscall(SYS_futex_waitv, vectors, 1U, 0U, &deadline, CLOCK_MONOTONIC));
    result("futex 454 wake no waiter",
           syscall(SYS_futex_wake, &word, mask, 1, flags));
    result("futex 455 wait mismatch",
           syscall(SYS_futex_wait, &word, 1UL, mask, flags, &deadline, CLOCK_MONOTONIC));
    result("futex 455 wait matching with bounded timeout",
           syscall(SYS_futex_wait, &word, 0UL, mask, flags, &deadline, CLOCK_MONOTONIC));
    result("futex 456 requeue mismatch",
           syscall(SYS_futex_requeue, vectors, 0U, 1, 1));
    result("legacy futex WAIT_BITSET mismatch",
           syscall(SYS_futex, &word, FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG,
                   1U, &deadline, NULL, (uint32_t)mask));
    result("legacy futex WAIT_BITSET matching with bounded timeout",
           syscall(SYS_futex, &word, FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG,
                   0U, &deadline, NULL, (uint32_t)mask));
    result("legacy futex WAKE_BITSET no waiter",
           syscall(SYS_futex, &word, FUTEX_WAKE_BITSET | FUTEX_PRIVATE_FLAG,
                   1U, NULL, NULL, (uint32_t)mask));
}

static void probe_uring(void)
{
    struct io_uring_params p = {0};
    int fd = (int)result("io_uring_setup default", syscall(SYS_io_uring_setup, 8U, &p));
    if (fd >= 0)
        close(fd);

    const uint32_t setup = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN |
                           IORING_SETUP_NO_SQARRAY | IORING_SETUP_SQ_REWIND;
    p = (struct io_uring_params){ .flags = setup };
    fd = (int)result("io_uring_setup runtime flags", syscall(SYS_io_uring_setup, 8U, &p));
    if (fd < 0)
        return;
    printf("ring flags=%#x features=%#x sq_entries=%u cq_entries=%u\n",
           p.flags, p.features, p.sq_entries, p.cq_entries);
    unsigned char probe_bytes[sizeof(struct io_uring_probe) +
                              128 * sizeof(struct io_uring_probe_op)]
        __attribute__((aligned(8))) = {0};
    struct io_uring_probe *probe = (struct io_uring_probe *)probe_bytes;
    if (result("io_uring_register PROBE",
               syscall(SYS_io_uring_register, fd, IORING_REGISTER_PROBE, probe, 128U)) == 0) {
        printf("probe opcodes:");
        for (unsigned int i = 0; i < probe->ops_len; i++) {
            struct io_uring_probe_op op = probe->ops[i];
            if (op.op == IORING_OP_FUTEX_WAIT || op.op == IORING_OP_FUTEX_WAKE ||
                op.op == IORING_OP_FUTEX_WAITV)
                printf(" %u=%s", op.op, (op.flags & IO_URING_OP_SUPPORTED) ? "supported" : "unsupported");
        }
        putchar('\n');
    }

    size_t rings_len = p.cq_off.cqes + (size_t)p.cq_entries * sizeof(struct io_uring_cqe);
    size_t sqes_len = (size_t)p.sq_entries * sizeof(struct io_uring_sqe);
    char *rings = mmap(NULL, rings_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, IORING_OFF_SQ_RING);
    struct io_uring_sqe *sqe = mmap(NULL, sqes_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, IORING_OFF_SQES);
    if (rings == MAP_FAILED || sqe == MAP_FAILED) {
        perror("ring mmap");
        exit(1);
    }

    uint32_t word = 2;
    const uint32_t right_mask = 2, wrong_mask = 1;
    sqe[0] = (struct io_uring_sqe) {
        .opcode = IORING_OP_FUTEX_WAIT,
        .fd = FUTEX2_PRIVATE | FUTEX2_SIZE_U32,
        .off = word,
        .addr = (uintptr_t)&word,
        .addr3 = right_mask,
        .user_data = 1234,
    };
    long submitted = result("io_uring_enter submit exact-match FUTEX_WAIT",
                            syscall(SYS_io_uring_enter, fd, 1U, 0U, 0U, NULL, 0U));
    if (submitted == 1) {
        result("legacy wake wrong bitset against ring wait",
               syscall(SYS_futex, &word, FUTEX_WAKE_BITSET | FUTEX_PRIVATE_FLAG,
                       1U, NULL, NULL, wrong_mask));
        result("legacy wake matching bitset against ring wait",
               syscall(SYS_futex, &word, FUTEX_WAKE_BITSET | FUTEX_PRIVATE_FLAG,
                       1U, NULL, NULL, right_mask));
        const unsigned int getevents_no_iowait = IORING_ENTER_GETEVENTS | (1U << 7);
        // min_complete = 0 runs deferred task work without an unbounded wait.
        if (result("io_uring_enter GETEVENTS | NO_IOWAIT, min_complete=0",
                   syscall(SYS_io_uring_enter, fd, 0U, 0U, getevents_no_iowait, NULL, 0U)) >= 0) {
            uint32_t tail = __atomic_load_n((uint32_t *)(rings + p.cq_off.tail), __ATOMIC_ACQUIRE);
            if (tail != 0) {
                struct io_uring_cqe *cqe = (void *)(rings + p.cq_off.cqes);
                printf("CQ tail=%u user_data=%llu res=%d\n",
                       tail, (unsigned long long)cqe[0].user_data, cqe[0].res);
            } else {
                puts("CQ empty");
            }
        }
    }
    close(fd);
    munmap(sqe, sqes_len);
    munmap(rings, rings_len);
}

static void probe_perf(void)
{
    for (int event = 0; event < 3; event++) {
        for (int mode = 0; mode < 3; mode++) {
            struct perf_event_attr attr = {
                .type = event == 0 ? PERF_TYPE_SOFTWARE : PERF_TYPE_HARDWARE,
                .size = sizeof(struct perf_event_attr),
                .config = event == 0 ? PERF_COUNT_SW_TASK_CLOCK
                        : event == 1 ? PERF_COUNT_HW_CPU_CYCLES
                                     : PERF_COUNT_HW_INSTRUCTIONS,
                .disabled = 1,
                .exclude_kernel = mode == 0,
                .exclude_hv = mode == 0,
            };
            char desc[128];
            const char *events[] = { "task-clock", "cpu-cycles", "instructions" };
            const char *modes[] = { "self user only", "self user + kernel", "CPU 0 all tasks" };
            snprintf(desc, sizeof(desc), "perf_event_open %s %s", events[event], modes[mode]);
            int fd = (int)result(desc, syscall(SYS_perf_event_open, &attr,
                                               mode == 2 ? -1 : 0, mode == 2 ? 0 : -1,
                                               -1, PERF_FLAG_FD_CLOEXEC));
            if (fd >= 0)
                close(fd);
        }
    }
}

int main(void)
{
    probe_futex();
    probe_uring();
    probe_perf();
}
