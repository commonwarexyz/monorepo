#define _GNU_SOURCE
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

__attribute__((noinline)) uint64_t main_hot(uint64_t x)
{
    for (int i = 0; i < 2000000; i++)
        x = x * 1664525 + 1013904223;
    return x;
}

__attribute__((noinline)) uint64_t worker_hot(uint64_t x)
{
    for (int i = 0; i < 2000000; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
    }
    return x;
}

static uint64_t ns(void)
{
    struct timespec time;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &time);
    return (uint64_t)time.tv_sec * 1000000000 + time.tv_nsec;
}

static void *worker(void *output)
{
    pthread_setname_np(pthread_self(), "iouring-pool-1");
    const uint64_t deadline = ns() + 450000000;
    uint64_t value = 1;
    do {
        value = worker_hot(value);
    } while (ns() < deadline);
    *(uint64_t *)output = value;
    return NULL;
}

int main(void)
{
    pthread_t child;
    uint64_t worker_value = 0;
    int error = pthread_create(&child, NULL, worker, &worker_value);
    if (error)
        return 1;
    const uint64_t deadline = ns() + 450000000;
    uint64_t value = 1;
    do {
        value = main_hot(value);
    } while (ns() < deadline);
    error = pthread_join(child, NULL);
    printf("main=%" PRIu64 " worker=%" PRIu64 "\n", value, worker_value);
    return error != 0;
}
