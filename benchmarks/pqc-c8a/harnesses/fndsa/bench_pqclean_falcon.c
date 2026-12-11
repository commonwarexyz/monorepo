#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

extern int PQCLEAN_FALCON512_AVX2_crypto_sign_keypair(uint8_t *pk, uint8_t *sk);
extern int PQCLEAN_FALCON512_AVX2_crypto_sign_signature(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
extern int PQCLEAN_FALCON512_AVX2_crypto_sign_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

extern int PQCLEAN_FALCON1024_AVX2_crypto_sign_keypair(uint8_t *pk, uint8_t *sk);
extern int PQCLEAN_FALCON1024_AVX2_crypto_sign_signature(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
extern int PQCLEAN_FALCON1024_AVX2_crypto_sign_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}
static int cmp_d(const void *a, const void *b) {
    double da = *(const double*)a, db = *(const double*)b;
    return (da > db) - (da < db);
}

static void bench_512(void) {
    uint8_t pk[897], sk[1281], sig[752];
    uint8_t msg[32] = {0x42};
    size_t slen = sizeof(sig);
    PQCLEAN_FALCON512_AVX2_crypto_sign_keypair(pk, sk);
    PQCLEAN_FALCON512_AVX2_crypto_sign_signature(sig, &slen, msg, 32, sk);
    if (PQCLEAN_FALCON512_AVX2_crypto_sign_verify(sig, slen, msg, 32, pk) != 0) exit(1);
    double r_kg[5], r_sn[5], r_vf[5];
    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 5 || (now_us() - t0) < 250000.0) { PQCLEAN_FALCON512_AVX2_crypto_sign_keypair(pk, sk); it++; }
        r_kg[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 20 || (now_us() - t0) < 250000.0) { slen = sizeof(sig); PQCLEAN_FALCON512_AVX2_crypto_sign_signature(sig, &slen, msg, 32, sk); it++; }
        r_sn[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 200 || (now_us() - t0) < 250000.0) { if (PQCLEAN_FALCON512_AVX2_crypto_sign_verify(sig, slen, msg, 32, pk) != 0) exit(2); it++; }
        r_vf[r] = (now_us() - t0) / it;
    }
    qsort(r_kg, 5, sizeof(double), cmp_d); qsort(r_sn, 5, sizeof(double), cmp_d); qsort(r_vf, 5, sizeof(double), cmp_d);
    printf("{\"variant\":\"falcon_512\",\"keygen_us\":%.3f,\"sign_us\":%.3f,\"verify_us\":%.3f}\n", r_kg[2], r_sn[2], r_vf[2]);
}

static void bench_1024(void) {
    uint8_t pk[1793], sk[2305], sig[1462];
    uint8_t msg[32] = {0x42};
    size_t slen = sizeof(sig);
    PQCLEAN_FALCON1024_AVX2_crypto_sign_keypair(pk, sk);
    PQCLEAN_FALCON1024_AVX2_crypto_sign_signature(sig, &slen, msg, 32, sk);
    if (PQCLEAN_FALCON1024_AVX2_crypto_sign_verify(sig, slen, msg, 32, pk) != 0) exit(3);
    double r_kg[5], r_sn[5], r_vf[5];
    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 5 || (now_us() - t0) < 250000.0) { PQCLEAN_FALCON1024_AVX2_crypto_sign_keypair(pk, sk); it++; }
        r_kg[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 20 || (now_us() - t0) < 250000.0) { slen = sizeof(sig); PQCLEAN_FALCON1024_AVX2_crypto_sign_signature(sig, &slen, msg, 32, sk); it++; }
        r_sn[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 200 || (now_us() - t0) < 250000.0) { if (PQCLEAN_FALCON1024_AVX2_crypto_sign_verify(sig, slen, msg, 32, pk) != 0) exit(4); it++; }
        r_vf[r] = (now_us() - t0) / it;
    }
    qsort(r_kg, 5, sizeof(double), cmp_d); qsort(r_sn, 5, sizeof(double), cmp_d); qsort(r_vf, 5, sizeof(double), cmp_d);
    printf("{\"variant\":\"falcon_1024\",\"keygen_us\":%.3f,\"sign_us\":%.3f,\"verify_us\":%.3f}\n", r_kg[2], r_sn[2], r_vf[2]);
}

int main(void) {
    bench_512();
    bench_1024();
    return 0;
}
