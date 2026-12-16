#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__aarch64__)
#define F512_KG PQCLEAN_FALCON512_AARCH64_crypto_sign_keypair
#define F512_SN PQCLEAN_FALCON512_AARCH64_crypto_sign_signature
#define F512_VF PQCLEAN_FALCON512_AARCH64_crypto_sign_verify
#define F1024_KG PQCLEAN_FALCON1024_AARCH64_crypto_sign_keypair
#define F1024_SN PQCLEAN_FALCON1024_AARCH64_crypto_sign_signature
#define F1024_VF PQCLEAN_FALCON1024_AARCH64_crypto_sign_verify
#else
#define F512_KG PQCLEAN_FALCON512_AVX2_crypto_sign_keypair
#define F512_SN PQCLEAN_FALCON512_AVX2_crypto_sign_signature
#define F512_VF PQCLEAN_FALCON512_AVX2_crypto_sign_verify
#define F1024_KG PQCLEAN_FALCON1024_AVX2_crypto_sign_keypair
#define F1024_SN PQCLEAN_FALCON1024_AVX2_crypto_sign_signature
#define F1024_VF PQCLEAN_FALCON1024_AVX2_crypto_sign_verify
#endif

extern int F512_KG(uint8_t *pk, uint8_t *sk);
extern int F512_SN(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
extern int F512_VF(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
extern int F1024_KG(uint8_t *pk, uint8_t *sk);
extern int F1024_SN(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
extern int F1024_VF(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

static double now_us(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}
static int cmp_d(const void *a, const void *b) {
    double da = *(const double*)a, db = *(const double*)b;
    return (da > db) - (da < db);
}

static void bench_one(const char *name, size_t pk_sz, size_t sk_sz, size_t sig_sz,
    int (*kg)(uint8_t*, uint8_t*),
    int (*sn)(uint8_t*, size_t*, const uint8_t*, size_t, const uint8_t*),
    int (*vf)(const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*)) {
    uint8_t *pk = malloc(pk_sz), *sk = malloc(sk_sz), *sig = malloc(sig_sz);
    uint8_t msg[32]; memset(msg, 0x42, 32);
    size_t slen = sig_sz;
    kg(pk, sk); sn(sig, &slen, msg, 32, sk);
    if (vf(sig, slen, msg, 32, pk) != 0) exit(1);
    double r_kg[5], r_sn[5], r_vf[5];
    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 5 || (now_us() - t0) < 250000.0) { kg(pk, sk); it++; }
        r_kg[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 20 || (now_us() - t0) < 250000.0) { slen = sig_sz; sn(sig, &slen, msg, 32, sk); it++; }
        r_sn[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 200 || (now_us() - t0) < 200000.0) { if (vf(sig, slen, msg, 32, pk) != 0) exit(2); it++; }
        r_vf[r] = (now_us() - t0) / it;
    }
    qsort(r_kg, 5, sizeof(double), cmp_d); qsort(r_sn, 5, sizeof(double), cmp_d); qsort(r_vf, 5, sizeof(double), cmp_d);
    printf("{\"variant\":\"%s\",\"keygen_us\":%.3f,\"sign_us\":%.3f,\"verify_us\":%.3f}\n", name, r_kg[2], r_sn[2], r_vf[2]);
    free(pk); free(sk); free(sig);
}

int main(void) {
    bench_one("falcon_512", 897, 1281, 752, F512_KG, F512_SN, F512_VF);
    bench_one("falcon_1024", 1793, 2305, 1462, F1024_KG, F1024_SN, F1024_VF);
    return 0;
}
