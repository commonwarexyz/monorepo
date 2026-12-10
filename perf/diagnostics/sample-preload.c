#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <link.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

enum { TIMER_COOKIE = 0x406e6f64 };

struct sample {
    uint32_t tid;
    uint32_t overrun;
    uint64_t pc;
};
_Static_assert(sizeof(struct sample) == 16, "record layout");

struct thread_start {
    void *(*func)(void *);
    void *arg;
};

struct thread_timer {
    int enabled;
    timer_t timer;
};

static int (*real_pthread_create)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
static pthread_once_t resolve_once = PTHREAD_ONCE_INIT;
static int samples = -1, modules = -1, threads = -1;
static long interval_us;
static struct thread_timer main_timer;
static __thread uint32_t tid __attribute__((tls_model("initial-exec")));

static void take_sample(int sig, siginfo_t *info, void *context)
{
    (void)sig;
    int saved_errno = errno;
    if (info->si_code == SI_TIMER && info->si_value.sival_int == TIMER_COOKIE) {
        const ucontext_t *uc = context;
#if defined(__aarch64__)
        uint64_t pc = uc->uc_mcontext.pc;
#elif defined(__x86_64__)
        uint64_t pc = uc->uc_mcontext.gregs[REG_RIP];
#else
#error Add program-counter extraction for this architecture
#endif
        const struct sample sample = { tid, (uint32_t)info->si_overrun, pc };
        (void)write(samples, &sample, sizeof(sample));
    }
    errno = saved_errno;
}

static void sample_thread(struct thread_timer *t)
{
    tid = (uint32_t)gettid();
    struct sigevent event = {
        .sigev_notify = SIGEV_THREAD_ID,
        .sigev_signo = SIGPROF,
        .sigev_value.sival_int = TIMER_COOKIE,
        ._sigev_un._tid = tid,
    };
    struct timespec duration = {
        .tv_sec = interval_us / 1000000,
        .tv_nsec = interval_us % 1000000 * 1000,
    };
    struct itimerspec timer = { .it_value = duration, .it_interval = duration };
    if (timer_create(CLOCK_THREAD_CPUTIME_ID, &event, &t->timer) != 0) {
        dprintf(threads, "error\t%" PRIu32 "\ttimer_create\t%d\n", tid, errno);
        return;
    }
    if (timer_settime(t->timer, 0, &timer, NULL) != 0) {
        dprintf(threads, "error\t%" PRIu32 "\ttimer_settime\t%d\n", tid, errno);
        timer_delete(t->timer);
        return;
    }
    t->enabled = 1;
}

static void stop_thread(void *arg)
{
    struct thread_timer *t = arg;
    if (t->enabled)
        timer_delete(t->timer);
    char name[16] = "?";
    (void)pthread_getname_np(pthread_self(), name, sizeof(name));
    dprintf(threads, "%s\t%" PRIu32 "\t%s\n",
            t == &main_timer ? "main" : "name", tid, name);
}

static void *start_thread(void *arg)
{
    const struct thread_start start = *(struct thread_start *)arg;
    free(arg);
    struct thread_timer t = {0};
    void *result;
    sample_thread(&t);
    pthread_cleanup_push(stop_thread, &t);
    result = start.func(start.arg);
    pthread_cleanup_pop(1);
    return result;
}

static void resolve_pthread_create(void)
{
    real_pthread_create = dlsym(RTLD_NEXT, "pthread_create");
}

int pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                   void *(*func)(void *), void *arg)
{
    pthread_once(&resolve_once, resolve_pthread_create);
    if (!real_pthread_create)
        return ENOSYS;
    if (samples < 0)
        return real_pthread_create(thread, attr, func, arg);

    struct thread_start *start = malloc(sizeof(*start));
    if (!start)
        return ENOMEM;
    *start = (struct thread_start){ func, arg };
    int error = real_pthread_create(thread, attr, start_thread, start);
    if (error)
        free(start);
    return error;
}

static int record_module(struct dl_phdr_info *info, size_t size, void *arg)
{
    (void)size;
    const char *path = info->dlpi_name[0] ? info->dlpi_name : arg;
    for (size_t i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *p = &info->dlpi_phdr[i];
        if (p->p_type == PT_LOAD && (p->p_flags & PF_X)) {
            uintptr_t first = info->dlpi_addr + p->p_vaddr;
            uintptr_t end = first + p->p_memsz;
            dprintf(modules, "%" PRIxPTR "\t%" PRIxPTR "\t%" PRIxPTR "\t%s\n",
                    first, end, (uintptr_t)info->dlpi_addr, path);
        }
    }
    return 0;
}

static int open_output(const char *prefix, const char *suffix)
{
    char *path = NULL;
    if (asprintf(&path, "%s.%s", prefix, suffix) < 0)
        return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_CLOEXEC, 0600);
    free(path);
    return fd;
}

__attribute__((constructor)) static void start_sampler(void)
{
    const char *prefix = getenv("DALE_PROFILE_PREFIX");
    if (!prefix)
        return;
    pthread_once(&resolve_once, resolve_pthread_create);
    const char *period = getenv("DALE_PROFILE_US");
    interval_us = period ? strtol(period, NULL, 10) : 20000;
    if (interval_us < 1000 || interval_us > 1000000 || !real_pthread_create)
        return;
    modules = open_output(prefix, "modules");
    threads = open_output(prefix, "threads");
    int fd = open_output(prefix, "samples");
    if (modules < 0 || threads < 0 || fd < 0)
        return;
    struct sigaction old, action = { .sa_sigaction = take_sample, .sa_flags = SA_SIGINFO | SA_RESTART };
    if (sigaction(SIGPROF, NULL, &old) != 0 || old.sa_handler != SIG_DFL ||
        sigaction(SIGPROF, &action, NULL) != 0) {
        dprintf(threads, "error\t0\tSIGPROF unavailable\n");
        return;
    }

    char exe[4096] = "/proc/self/exe";
    ssize_t got = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (got >= 0)
        exe[got] = '\0';
    dl_iterate_phdr(record_module, exe);
    samples = fd;
    sample_thread(&main_timer);
}

__attribute__((destructor)) static void stop_sampler(void)
{
    if (samples >= 0)
        stop_thread(&main_timer);
}
