#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__aarch64__)
#include "sphincs-sha2-128f-simple/clean/api.h"
#include "sphincs-shake-128f-simple/aarch64/api.h"
#include "sphincs-sha2-128s-simple/clean/api.h"
#include "sphincs-shake-128s-simple/aarch64/api.h"
#include "sphincs-sha2-192f-simple/clean/api.h"
#include "sphincs-shake-192f-simple/aarch64/api.h"
#include "sphincs-sha2-192s-simple/clean/api.h"
#include "sphincs-shake-192s-simple/aarch64/api.h"
#include "sphincs-sha2-256f-simple/clean/api.h"
#include "sphincs-shake-256f-simple/aarch64/api.h"
#include "sphincs-sha2-256s-simple/clean/api.h"
#include "sphincs-shake-256s-simple/aarch64/api.h"
#else
#include "sphincs-sha2-128f-simple/avx2/api.h"
#include "sphincs-shake-128f-simple/avx2/api.h"
#include "sphincs-sha2-128s-simple/avx2/api.h"
#include "sphincs-shake-128s-simple/avx2/api.h"
#include "sphincs-sha2-192f-simple/avx2/api.h"
#include "sphincs-shake-192f-simple/avx2/api.h"
#include "sphincs-sha2-192s-simple/avx2/api.h"
#include "sphincs-shake-192s-simple/avx2/api.h"
#include "sphincs-sha2-256f-simple/avx2/api.h"
#include "sphincs-shake-256f-simple/avx2/api.h"
#include "sphincs-sha2-256s-simple/avx2/api.h"
#include "sphincs-shake-256s-simple/avx2/api.h"
#endif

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
    uint8_t pk[64], sk[128];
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
#if defined(__aarch64__)
    bench_one("sha2_128f", PQCLEAN_SPHINCSSHA2128FSIMPLE_CLEAN_CRYPTO_BYTES, PQCLEAN_SPHINCSSHA2128FSIMPLE_CLEAN_crypto_sign_keypair, PQCLEAN_SPHINCSSHA2128FSIMPLE_CLEAN_crypto_sign_signature, PQCLEAN_SPHINCSSHA2128FSIMPLE_CLEAN_crypto_sign_verify);
    bench_one("shake_128f", PQCLEAN_SPHINCSSHAKE128FSIMPLE_AARCH64_CRYPTO_BYTES, PQCLEAN_SPHINCSSHAKE128FSIMPLE_AARCH64_crypto_sign_keypair, PQCLEAN_SPHINCSSHAKE128FSIMPLE_AARCH64_crypto_sign_signature, PQCLEAN_SPHINCSSHAKE128FSIMPLE_AARCH64_crypto_sign_verify);
    bench_one("sha2_128s", PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_CRYPTO_BYTES, PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_keypair, PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_signature, PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_verify);
    bench_one("shake_128s", PQCLEAN_SPHINCSSHAKE128SSIMPLE_AARCH64_CRYPTO_BYTES, PQCLEAN_SPHINCSSHAKE128SSIMPLE_AARCH64_crypto_sign_keypair, PQCLEAN_SPHINCSSHAKE128SSIMPLE_AARCH64_crypto_sign_signature, PQCLEAN_SPHINCSSHAKE128SSIMPLE_AARCH64_crypto_sign_verify);
    bench_one("sha2_192f", PQCLEAN_SPHINCSSHA2192FSIMPLE_CLEAN_CRYPTO_BYTES, PQCLEAN_SPHINCSSHA2192FSIMPLE_CLEAN_crypto_sign_keypair, PQCLEAN_SPHINCSSHA2192FSIMPLE_CLEAN_crypto_sign_signature, PQCLEAN_SPHINCSSHA2192FSIMPLE_CLEAN_crypto_sign_verify);
    bench_one("shake_192f", PQCLEAN_SPHINCSSHAKE192FSIMPLE_AARCH64_CRYPTO_BYTES, PQCLEAN_SPHINCSSHAKE192FSIMPLE_AARCH64_crypto_sign_keypair, PQCLEAN_SPHINCSSHAKE192FSIMPLE_AARCH64_crypto_sign_signature, PQCLEAN_SPHINCSSHAKE192FSIMPLE_AARCH64_crypto_sign_verify);
    bench_one("sha2_192s", PQCLEAN_SPHINCSSHA2192SSIMPLE_CLEAN_CRYPTO_BYTES, PQCLEAN_SPHINCSSHA2192SSIMPLE_CLEAN_crypto_sign_keypair, PQCLEAN_SPHINCSSHA2192SSIMPLE_CLEAN_crypto_sign_signature, PQCLEAN_SPHINCSSHA2192SSIMPLE_CLEAN_crypto_sign_verify);
    bench_one("shake_192s", PQCLEAN_SPHINCSSHAKE192SSIMPLE_AARCH64_CRYPTO_BYTES, PQCLEAN_SPHINCSSHAKE192SSIMPLE_AARCH64_crypto_sign_keypair, PQCLEAN_SPHINCSSHAKE192SSIMPLE_AARCH64_crypto_sign_signature, PQCLEAN_SPHINCSSHAKE192SSIMPLE_AARCH64_crypto_sign_verify);
    bench_one("sha2_256f", PQCLEAN_SPHINCSSHA2256FSIMPLE_CLEAN_CRYPTO_BYTES, PQCLEAN_SPHINCSSHA2256FSIMPLE_CLEAN_crypto_sign_keypair, PQCLEAN_SPHINCSSHA2256FSIMPLE_CLEAN_crypto_sign_signature, PQCLEAN_SPHINCSSHA2256FSIMPLE_CLEAN_crypto_sign_verify);
    bench_one("shake_256f", PQCLEAN_SPHINCSSHAKE256FSIMPLE_AARCH64_CRYPTO_BYTES, PQCLEAN_SPHINCSSHAKE256FSIMPLE_AARCH64_crypto_sign_keypair, PQCLEAN_SPHINCSSHAKE256FSIMPLE_AARCH64_crypto_sign_signature, PQCLEAN_SPHINCSSHAKE256FSIMPLE_AARCH64_crypto_sign_verify);
    bench_one("sha2_256s", PQCLEAN_SPHINCSSHA2256SSIMPLE_CLEAN_CRYPTO_BYTES, PQCLEAN_SPHINCSSHA2256SSIMPLE_CLEAN_crypto_sign_keypair, PQCLEAN_SPHINCSSHA2256SSIMPLE_CLEAN_crypto_sign_signature, PQCLEAN_SPHINCSSHA2256SSIMPLE_CLEAN_crypto_sign_verify);
    bench_one("shake_256s", PQCLEAN_SPHINCSSHAKE256SSIMPLE_AARCH64_CRYPTO_BYTES, PQCLEAN_SPHINCSSHAKE256SSIMPLE_AARCH64_crypto_sign_keypair, PQCLEAN_SPHINCSSHAKE256SSIMPLE_AARCH64_crypto_sign_signature, PQCLEAN_SPHINCSSHAKE256SSIMPLE_AARCH64_crypto_sign_verify);
#else
    bench_one("sha2_128f", PQCLEAN_SPHINCSSHA2128FSIMPLE_AVX2_CRYPTO_BYTES, PQCLEAN_SPHINCSSHA2128FSIMPLE_AVX2_crypto_sign_keypair, PQCLEAN_SPHINCSSHA2128FSIMPLE_AVX2_crypto_sign_signature, PQCLEAN_SPHINCSSHA2128FSIMPLE_AVX2_crypto_sign_verify);
    bench_one("shake_128f", PQCLEAN_SPHINCSSHAKE128FSIMPLE_AVX2_CRYPTO_BYTES, PQCLEAN_SPHINCSSHAKE128FSIMPLE_AVX2_crypto_sign_keypair, PQCLEAN_SPHINCSSHAKE128FSIMPLE_AVX2_crypto_sign_signature, PQCLEAN_SPHINCSSHAKE128FSIMPLE_AVX2_crypto_sign_verify);
    bench_one("sha2_128s", PQCLEAN_SPHINCSSHA2128SSIMPLE_AVX2_CRYPTO_BYTES, PQCLEAN_SPHINCSSHA2128SSIMPLE_AVX2_crypto_sign_keypair, PQCLEAN_SPHINCSSHA2128SSIMPLE_AVX2_crypto_sign_signature, PQCLEAN_SPHINCSSHA2128SSIMPLE_AVX2_crypto_sign_verify);
    bench_one("shake_128s", PQCLEAN_SPHINCSSHAKE128SSIMPLE_AVX2_CRYPTO_BYTES, PQCLEAN_SPHINCSSHAKE128SSIMPLE_AVX2_crypto_sign_keypair, PQCLEAN_SPHINCSSHAKE128SSIMPLE_AVX2_crypto_sign_signature, PQCLEAN_SPHINCSSHAKE128SSIMPLE_AVX2_crypto_sign_verify);
    bench_one("sha2_192f", PQCLEAN_SPHINCSSHA2192FSIMPLE_AVX2_CRYPTO_BYTES, PQCLEAN_SPHINCSSHA2192FSIMPLE_AVX2_crypto_sign_keypair, PQCLEAN_SPHINCSSHA2192FSIMPLE_AVX2_crypto_sign_signature, PQCLEAN_SPHINCSSHA2192FSIMPLE_AVX2_crypto_sign_verify);
    bench_one("shake_192f", PQCLEAN_SPHINCSSHAKE192FSIMPLE_AVX2_CRYPTO_BYTES, PQCLEAN_SPHINCSSHAKE192FSIMPLE_AVX2_crypto_sign_keypair, PQCLEAN_SPHINCSSHAKE192FSIMPLE_AVX2_crypto_sign_signature, PQCLEAN_SPHINCSSHAKE192FSIMPLE_AVX2_crypto_sign_verify);
    bench_one("sha2_192s", PQCLEAN_SPHINCSSHA2192SSIMPLE_AVX2_CRYPTO_BYTES, PQCLEAN_SPHINCSSHA2192SSIMPLE_AVX2_crypto_sign_keypair, PQCLEAN_SPHINCSSHA2192SSIMPLE_AVX2_crypto_sign_signature, PQCLEAN_SPHINCSSHA2192SSIMPLE_AVX2_crypto_sign_verify);
    bench_one("shake_192s", PQCLEAN_SPHINCSSHAKE192SSIMPLE_AVX2_CRYPTO_BYTES, PQCLEAN_SPHINCSSHAKE192SSIMPLE_AVX2_crypto_sign_keypair, PQCLEAN_SPHINCSSHAKE192SSIMPLE_AVX2_crypto_sign_signature, PQCLEAN_SPHINCSSHAKE192SSIMPLE_AVX2_crypto_sign_verify);
    bench_one("sha2_256f", PQCLEAN_SPHINCSSHA2256FSIMPLE_AVX2_CRYPTO_BYTES, PQCLEAN_SPHINCSSHA2256FSIMPLE_AVX2_crypto_sign_keypair, PQCLEAN_SPHINCSSHA2256FSIMPLE_AVX2_crypto_sign_signature, PQCLEAN_SPHINCSSHA2256FSIMPLE_AVX2_crypto_sign_verify);
    bench_one("shake_256f", PQCLEAN_SPHINCSSHAKE256FSIMPLE_AVX2_CRYPTO_BYTES, PQCLEAN_SPHINCSSHAKE256FSIMPLE_AVX2_crypto_sign_keypair, PQCLEAN_SPHINCSSHAKE256FSIMPLE_AVX2_crypto_sign_signature, PQCLEAN_SPHINCSSHAKE256FSIMPLE_AVX2_crypto_sign_verify);
    bench_one("sha2_256s", PQCLEAN_SPHINCSSHA2256SSIMPLE_AVX2_CRYPTO_BYTES, PQCLEAN_SPHINCSSHA2256SSIMPLE_AVX2_crypto_sign_keypair, PQCLEAN_SPHINCSSHA2256SSIMPLE_AVX2_crypto_sign_signature, PQCLEAN_SPHINCSSHA2256SSIMPLE_AVX2_crypto_sign_verify);
    bench_one("shake_256s", PQCLEAN_SPHINCSSHAKE256SSIMPLE_AVX2_CRYPTO_BYTES, PQCLEAN_SPHINCSSHAKE256SSIMPLE_AVX2_crypto_sign_keypair, PQCLEAN_SPHINCSSHAKE256SSIMPLE_AVX2_crypto_sign_signature, PQCLEAN_SPHINCSSHAKE256SSIMPLE_AVX2_crypto_sign_verify);
#endif
    return 0;
}
