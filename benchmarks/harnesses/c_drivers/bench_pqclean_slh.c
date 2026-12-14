#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__aarch64__)
#define SHA2F_KG  PQCLEAN_SPHINCSSHA2128FSIMPLE_CLEAN_crypto_sign_keypair
#define SHA2F_SN  PQCLEAN_SPHINCSSHA2128FSIMPLE_CLEAN_crypto_sign_signature
#define SHA2F_VF  PQCLEAN_SPHINCSSHA2128FSIMPLE_CLEAN_crypto_sign_verify
#define SHAKEF_KG PQCLEAN_SPHINCSSHAKE128FSIMPLE_AARCH64_crypto_sign_keypair
#define SHAKEF_SN PQCLEAN_SPHINCSSHAKE128FSIMPLE_AARCH64_crypto_sign_signature
#define SHAKEF_VF PQCLEAN_SPHINCSSHAKE128FSIMPLE_AARCH64_crypto_sign_verify
#define SHA2S_KG  PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_keypair
#define SHA2S_SN  PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_signature
#define SHA2S_VF  PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_verify
#else
#define SHA2F_KG  PQCLEAN_SPHINCSSHA2128FSIMPLE_AVX2_crypto_sign_keypair
#define SHA2F_SN  PQCLEAN_SPHINCSSHA2128FSIMPLE_AVX2_crypto_sign_signature
#define SHA2F_VF  PQCLEAN_SPHINCSSHA2128FSIMPLE_AVX2_crypto_sign_verify
#define SHAKEF_KG PQCLEAN_SPHINCSSHAKE128FSIMPLE_AVX2_crypto_sign_keypair
#define SHAKEF_SN PQCLEAN_SPHINCSSHAKE128FSIMPLE_AVX2_crypto_sign_signature
#define SHAKEF_VF PQCLEAN_SPHINCSSHAKE128FSIMPLE_AVX2_crypto_sign_verify
#define SHA2S_KG  PQCLEAN_SPHINCSSHA2128SSIMPLE_AVX2_crypto_sign_keypair
#define SHA2S_SN  PQCLEAN_SPHINCSSHA2128SSIMPLE_AVX2_crypto_sign_signature
#define SHA2S_VF  PQCLEAN_SPHINCSSHA2128SSIMPLE_AVX2_crypto_sign_verify
#endif

extern int SHA2F_KG(uint8_t *pk, uint8_t *sk);
extern int SHA2F_SN(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
extern int SHA2F_VF(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
extern int SHAKEF_KG(uint8_t *pk, uint8_t *sk);
extern int SHAKEF_SN(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
extern int SHAKEF_VF(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
extern int SHA2S_KG(uint8_t *pk, uint8_t *sk);
extern int SHA2S_SN(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
extern int SHA2S_VF(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

static double now_us(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}
static int cmp_d(const void *a, const void *b) {
    double da = *(const double*)a, db = *(const double*)b;
    return (da > db) - (da < db);
}

static void bench_one(const char *name, size_t sig_max,
    int (*kg)(uint8_t*, uint8_t*),
    int (*sn)(uint8_t*, size_t*, const uint8_t*, size_t, const uint8_t*),
    int (*vf)(const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*)) {
    uint8_t pk[32], sk[64];
    uint8_t *sig = malloc(sig_max);
    uint8_t msg[32]; memset(msg, 0x42, 32);
    size_t slen = sig_max;
    kg(pk, sk); sn(sig, &slen, msg, 32, sk);
    if (vf(sig, slen, msg, 32, pk) != 0) exit(1);
    double r_kg[5], r_sn[5], r_vf[5];
    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 3 || (now_us() - t0) < 200000.0) { kg(pk, sk); it++; }
        r_kg[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 3 || (now_us() - t0) < 250000.0) { slen = sig_max; sn(sig, &slen, msg, 32, sk); it++; }
        r_sn[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 5 || (now_us() - t0) < 200000.0) { if (vf(sig, slen, msg, 32, pk) != 0) exit(2); it++; }
        r_vf[r] = (now_us() - t0) / it;
    }
    qsort(r_kg, 5, sizeof(double), cmp_d); qsort(r_sn, 5, sizeof(double), cmp_d); qsort(r_vf, 5, sizeof(double), cmp_d);
    printf("{\"variant\":\"%s\",\"keygen_us\":%.3f,\"sign_us\":%.3f,\"verify_us\":%.3f}\n", name, r_kg[2], r_sn[2], r_vf[2]);
    free(sig);
}

int main(void) {
    bench_one("sha2_128f", 17088, SHA2F_KG, SHA2F_SN, SHA2F_VF);
    bench_one("shake_128f", 17088, SHAKEF_KG, SHAKEF_SN, SHAKEF_VF);
    bench_one("sha2_128s", 7856, SHA2S_KG, SHA2S_SN, SHA2S_VF);
    return 0;
}
