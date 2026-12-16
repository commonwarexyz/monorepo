#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "faest_128f.h"
#include "faest_em_128f.h"
#include "faest_128s.h"
#include "faest_em_128s.h"
#include "faest_192f.h"
#include "faest_em_192f.h"
#include "faest_192s.h"
#include "faest_em_192s.h"
#include "faest_256f.h"
#include "faest_em_256f.h"
#include "faest_256s.h"
#include "faest_em_256s.h"

static double now_us(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}
static int cmp_d(const void *a, const void *b) {
    double da = *(const double*)a, db = *(const double*)b;
    return (da > db) - (da < db);
}
static void make_msgs(uint8_t msgs[16][32]) {
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 32; j++)
            msgs[i][j] = (uint8_t)((i * 37 + j * 13 + 7) & 0xFF);
}

#define BENCH_VAR(VNAME, PREF, UPREF) static void run_##VNAME(void) { \
    uint8_t pk[UPREF##_PUBLIC_KEY_SIZE], sk[UPREF##_PRIVATE_KEY_SIZE]; \
    uint8_t msgs[16][32]; make_msgs(msgs); \
    uint8_t sigs[16][UPREF##_SIGNATURE_SIZE]; size_t slens[16]; \
    PREF##_unpacked_private_key_t usk; \
    PREF##_keygen(pk, sk); \
    PREF##_unpack_private_key(&usk, sk); \
    for (int i = 0; i < 16; i++) { \
        slens[i] = UPREF##_SIGNATURE_SIZE; \
        PREF##_unpacked_sign(&usk, msgs[i], 32, sigs[i], &slens[i]); \
        if (PREF##_verify(pk, msgs[i], 32, sigs[i], slens[i]) != 0) exit(1); \
    } \
    uint8_t pk_tmp[UPREF##_PUBLIC_KEY_SIZE], sk_tmp[UPREF##_PRIVATE_KEY_SIZE]; \
    double r_kg[5], r_sn[5], r_vf[5]; \
    for (int r = 0; r < 5; r++) { \
        int it = 0; double t0 = now_us(); \
        while (it < 50 || (now_us() - t0) < 150000.0) { PREF##_keygen(pk_tmp, sk_tmp); it++; } \
        r_kg[r] = (now_us() - t0) / it; \
        int calls = 0; t0 = now_us(); \
        while (calls < 1 || (now_us() - t0) < 250000.0) { \
            for (int i = 0; i < 16; i++) { size_t l = UPREF##_SIGNATURE_SIZE; PREF##_unpacked_sign(&usk, msgs[i], 32, sigs[i], &l); } \
            calls++; \
        } \
        r_sn[r] = (now_us() - t0) / (calls * 16.0); \
        calls = 0; t0 = now_us(); \
        while (calls < 1 || (now_us() - t0) < 250000.0) { \
            for (int i = 0; i < 16; i++) { if (PREF##_verify(pk, msgs[i], 32, sigs[i], slens[i]) != 0) exit(2); } \
            calls++; \
        } \
        r_vf[r] = (now_us() - t0) / (calls * 16.0); \
    } \
    qsort(r_kg, 5, sizeof(double), cmp_d); qsort(r_sn, 5, sizeof(double), cmp_d); qsort(r_vf, 5, sizeof(double), cmp_d); \
    printf("{\"variant\":\"%s\",\"keygen_us\":%.3f,\"sign_us\":%.3f,\"verify_us\":%.3f}\n", #VNAME, r_kg[2], r_sn[2], r_vf[2]); \
}

BENCH_VAR(faest_128f, faest_128f, FAEST_128F)
BENCH_VAR(faest_em_128f, faest_em_128f, FAEST_EM_128F)
BENCH_VAR(faest_128s, faest_128s, FAEST_128S)
BENCH_VAR(faest_em_128s, faest_em_128s, FAEST_EM_128S)
BENCH_VAR(faest_192f, faest_192f, FAEST_192F)
BENCH_VAR(faest_em_192f, faest_em_192f, FAEST_EM_192F)
BENCH_VAR(faest_192s, faest_192s, FAEST_192S)
BENCH_VAR(faest_em_192s, faest_em_192s, FAEST_EM_192S)
BENCH_VAR(faest_256f, faest_256f, FAEST_256F)
BENCH_VAR(faest_em_256f, faest_em_256f, FAEST_EM_256F)
BENCH_VAR(faest_256s, faest_256s, FAEST_256S)
BENCH_VAR(faest_em_256s, faest_em_256s, FAEST_EM_256S)

int main(void) {
    run_faest_128f();
    run_faest_em_128f();
    run_faest_128s();
    run_faest_em_128s();
    run_faest_192f();
    run_faest_em_192f();
    run_faest_192s();
    run_faest_em_192s();
    run_faest_256f();
    run_faest_em_256f();
    run_faest_256s();
    run_faest_em_256s();
    return 0;
}
