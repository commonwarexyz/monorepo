#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "faest_128f.h"
#include "faest_128s.h"
#include "faest_em_128f.h"

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}
static int cmp_d(const void *a, const void *b) {
    double da = *(const double*)a, db = *(const double*)b;
    return (da > db) - (da < db);
}

static void run_128f(void) {
    uint8_t pk[FAEST_128F_PUBLIC_KEY_SIZE], sk[FAEST_128F_PRIVATE_KEY_SIZE], sig[FAEST_128F_SIGNATURE_SIZE];
    faest_128f_unpacked_private_key_t usk;
    uint8_t msg[32] = {0x42};
    size_t slen = sizeof(sig);
    faest_128f_keygen(pk, sk);
    faest_128f_unpack_private_key(&usk, sk);
    faest_128f_unpacked_sign(&usk, msg, sizeof(msg), sig, &slen);
    if (faest_128f_verify(pk, msg, sizeof(msg), sig, slen) != 0) exit(1);
    double r_kg[5], r_sn[5], r_usn[5], r_vf[5];
    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 5 || (now_us() - t0) < 200000.0) { faest_128f_keygen(pk, sk); it++; }
        r_kg[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 5 || (now_us() - t0) < 250000.0) { slen = sizeof(sig); faest_128f_unpacked_sign(&usk, msg, sizeof(msg), sig, &slen); it++; }
        r_usn[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 5 || (now_us() - t0) < 250000.0) { slen = sizeof(sig); faest_128f_sign(sk, msg, sizeof(msg), sig, &slen); it++; }
        r_sn[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 5 || (now_us() - t0) < 250000.0) { if (faest_128f_verify(pk, msg, sizeof(msg), sig, slen) != 0) exit(2); it++; }
        r_vf[r] = (now_us() - t0) / it;
    }
    qsort(r_kg, 5, sizeof(double), cmp_d); qsort(r_usn, 5, sizeof(double), cmp_d);
    qsort(r_sn, 5, sizeof(double), cmp_d); qsort(r_vf, 5, sizeof(double), cmp_d);
    printf("{\"variant\":\"faest_128f\",\"keygen_us\":%.3f,\"sign_us\":%.3f,\"sign_packed_us\":%.3f,\"verify_us\":%.3f}\n",
           r_kg[2], r_usn[2], r_sn[2], r_vf[2]);
}

static void run_em_128f(void) {
    uint8_t pk[FAEST_EM_128F_PUBLIC_KEY_SIZE], sk[FAEST_EM_128F_PRIVATE_KEY_SIZE], sig[FAEST_EM_128F_SIGNATURE_SIZE];
    faest_em_128f_unpacked_private_key_t usk;
    uint8_t msg[32] = {0x42};
    size_t slen = sizeof(sig);
    faest_em_128f_keygen(pk, sk);
    faest_em_128f_unpack_private_key(&usk, sk);
    faest_em_128f_unpacked_sign(&usk, msg, sizeof(msg), sig, &slen);
    if (faest_em_128f_verify(pk, msg, sizeof(msg), sig, slen) != 0) exit(3);
    double r_kg[5], r_sn[5], r_usn[5], r_vf[5];
    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 5 || (now_us() - t0) < 200000.0) { faest_em_128f_keygen(pk, sk); it++; }
        r_kg[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 5 || (now_us() - t0) < 250000.0) { slen = sizeof(sig); faest_em_128f_unpacked_sign(&usk, msg, sizeof(msg), sig, &slen); it++; }
        r_usn[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 5 || (now_us() - t0) < 250000.0) { slen = sizeof(sig); faest_em_128f_sign(sk, msg, sizeof(msg), sig, &slen); it++; }
        r_sn[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 5 || (now_us() - t0) < 250000.0) { if (faest_em_128f_verify(pk, msg, sizeof(msg), sig, slen) != 0) exit(4); it++; }
        r_vf[r] = (now_us() - t0) / it;
    }
    qsort(r_kg, 5, sizeof(double), cmp_d); qsort(r_usn, 5, sizeof(double), cmp_d);
    qsort(r_sn, 5, sizeof(double), cmp_d); qsort(r_vf, 5, sizeof(double), cmp_d);
    printf("{\"variant\":\"faest_em_128f\",\"keygen_us\":%.3f,\"sign_us\":%.3f,\"sign_packed_us\":%.3f,\"verify_us\":%.3f}\n",
           r_kg[2], r_usn[2], r_sn[2], r_vf[2]);
}

static void run_128s(void) {
    uint8_t pk[FAEST_128S_PUBLIC_KEY_SIZE], sk[FAEST_128S_PRIVATE_KEY_SIZE], sig[FAEST_128S_SIGNATURE_SIZE];
    faest_128s_unpacked_private_key_t usk;
    uint8_t msg[32] = {0x42};
    size_t slen = sizeof(sig);
    faest_128s_keygen(pk, sk);
    faest_128s_unpack_private_key(&usk, sk);
    faest_128s_unpacked_sign(&usk, msg, sizeof(msg), sig, &slen);
    if (faest_128s_verify(pk, msg, sizeof(msg), sig, slen) != 0) exit(5);
    double r_kg[5], r_sn[5], r_usn[5], r_vf[5];
    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 5 || (now_us() - t0) < 200000.0) { faest_128s_keygen(pk, sk); it++; }
        r_kg[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 5 || (now_us() - t0) < 250000.0) { slen = sizeof(sig); faest_128s_unpacked_sign(&usk, msg, sizeof(msg), sig, &slen); it++; }
        r_usn[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 5 || (now_us() - t0) < 250000.0) { slen = sizeof(sig); faest_128s_sign(sk, msg, sizeof(msg), sig, &slen); it++; }
        r_sn[r] = (now_us() - t0) / it;
        it = 0; t0 = now_us();
        while (it < 5 || (now_us() - t0) < 250000.0) { if (faest_128s_verify(pk, msg, sizeof(msg), sig, slen) != 0) exit(6); it++; }
        r_vf[r] = (now_us() - t0) / it;
    }
    qsort(r_kg, 5, sizeof(double), cmp_d); qsort(r_usn, 5, sizeof(double), cmp_d);
    qsort(r_sn, 5, sizeof(double), cmp_d); qsort(r_vf, 5, sizeof(double), cmp_d);
    printf("{\"variant\":\"faest_128s\",\"keygen_us\":%.3f,\"sign_us\":%.3f,\"sign_packed_us\":%.3f,\"verify_us\":%.3f}\n",
           r_kg[2], r_usn[2], r_sn[2], r_vf[2]);
}

int main(void) {
    run_128f();
    run_em_128f();
    run_128s();
    return 0;
}
