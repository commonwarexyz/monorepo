#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000.0 + ts.tv_nsec / 1000.0;
}

static int cmp(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void bench(const char *name, const EVP_MD *md, int xof, size_t n, size_t k) {
    uint8_t msg[4096], out[1024];
    for (size_t i = 0; i < n; i++) msg[i] = (uint8_t)(i * 37 + 13);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) exit(1);
    double times[5];
    for (int r = -1; r < 5; r++) {
        int it = 0;
        double start = now();
        do {
            for (int i = 0; i < 128; i++) {
                if (!EVP_DigestInit_ex(ctx, md, NULL) || !EVP_DigestUpdate(ctx, msg, n)) exit(2);
                if (!(xof ? EVP_DigestFinalXOF(ctx, out, k) : EVP_DigestFinal_ex(ctx, out, NULL))) exit(3);
            }
            it += 128;
        } while (r >= 0 && now() - start < 200000.0);
        if (r >= 0) times[r] = (now() - start) / it;
    }
    EVP_MD_CTX_free(ctx);
    qsort(times, 5, sizeof(double), cmp);
    printf("{\"algorithm\":\"%s\",\"input\":%zu,\"output\":%zu,\"openssl_us\":%.9f,\"hex\":\"", name, n, k, times[2]);
    for (size_t i = 0; i < k; i++) printf("%02x", out[i]);
    puts("\"}");
}

int main(void) {
    size_t lengths[] = {32, 136, 4096};
    for (int i = 0; i < 3; i++) bench("SHA3-256", EVP_sha3_256(), 0, lengths[i], 32);
    lengths[1] = 72;
    for (int i = 0; i < 3; i++) bench("SHA3-512", EVP_sha3_512(), 0, lengths[i], 64);
    for (int i = 0; i < 3; i++) {
        size_t n = i == 2 ? 4096 : 32, k = i == 1 ? 1024 : 32;
        bench("SHAKE128", EVP_shake128(), 1, n, k);
        bench("SHAKE256", EVP_shake256(), 1, n, k);
    }
    return 0;
}
