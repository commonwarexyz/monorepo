#define _GNU_SOURCE
#include <dlfcn.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <time.h>
#include <ucontext.h>

enum { SAMPLE_CAPACITY = 4096 };
static volatile sig_atomic_t count;
static volatile uintptr_t samples[SAMPLE_CAPACITY];

static void sample_ip(int signal, siginfo_t *info, void *context)
{
    (void)signal;
    (void)info;
    const ucontext_t *uc = context;
    sig_atomic_t index = count;
    if (index < SAMPLE_CAPACITY) {
#if defined(__aarch64__)
        samples[index] = uc->uc_mcontext.pc;
#elif defined(__x86_64__)
        samples[index] = uc->uc_mcontext.gregs[REG_RIP];
#else
#error Add program-counter extraction for this architecture
#endif
        count = index + 1;
    }
}

__attribute__((noinline)) uint64_t hot_first(uint64_t x, int steps)
{
    for (int i = 0; i < steps; i++)
        x = x * 1664525 + 1013904223;
    return x;
}

__attribute__((noinline)) uint64_t hot_second(uint64_t x, int steps)
{
    for (int i = 0; i < steps; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
    }
    return x;
}

static double seconds(struct timespec ts)
{
    return ts.tv_sec + ts.tv_nsec * 0.000000001;
}

static double usage_time(struct timeval tv)
{
    return tv.tv_sec + tv.tv_usec * 0.000001;
}

int main(void)
{
    const struct sigaction action = { .sa_sigaction = sample_ip, .sa_flags = SA_SIGINFO };
    const struct itimerval timer = {
        .it_interval = { .tv_usec = 1000 },
        .it_value = { .tv_usec = 1000 },
    };
    const struct itimerval stop = {0};
    if (sigaction(SIGPROF, &action, NULL) || setitimer(ITIMER_PROF, &timer, NULL)) {
        perror("setup ITIMER_PROF");
        return 1;
    }
    struct rusage before, after;
    struct timespec start, now;
    getrusage(RUSAGE_SELF, &before);
    clock_gettime(CLOCK_MONOTONIC, &start);
    uint64_t checksum = 1;
    do {
        checksum = hot_first(checksum, 2000000);
        checksum = hot_second(checksum, 2000000);
        clock_gettime(CLOCK_MONOTONIC, &now);
    } while (seconds(now) - seconds(start) < 1.0);
    getrusage(RUSAGE_SELF, &after);
    if (setitimer(ITIMER_PROF, &stop, NULL)) {
        perror("stop ITIMER_PROF");
        return 1;
    }

    int first = 0, second = 0, other = 0;
    int total = count;
    for (int i = 0; i < total; i++) {
        Dl_info info = {0};
        dladdr((const void *)samples[i], &info);
        if (info.dli_sname && !strcmp(info.dli_sname, "hot_first"))
            first++;
        else if (info.dli_sname && !strcmp(info.dli_sname, "hot_second"))
            second++;
        else
            other++;
    }
    printf("ITIMER_PROF requested 1 ms; wall %.6f s; user %.6f s; sys %.6f s\n",
           seconds(now) - seconds(start),
           usage_time(after.ru_utime) - usage_time(before.ru_utime),
           usage_time(after.ru_stime) - usage_time(before.ru_stime));
    printf("samples=%d hot_first=%d hot_second=%d other=%d checksum=%llu\n",
           total, first, second, other, (unsigned long long)checksum);
    printf("RUSAGE_SELF delta voluntary_ctxt=%ld involuntary_ctxt=%ld minor_faults=%ld\n",
           after.ru_nvcsw - before.ru_nvcsw, after.ru_nivcsw - before.ru_nivcsw,
           after.ru_minflt - before.ru_minflt);
    return !(first && second);
}
