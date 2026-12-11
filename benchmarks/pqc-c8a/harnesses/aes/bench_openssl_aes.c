#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}
static int cmp_d(const void *a, const void *b) {
    double da = *(const double*)a, db = *(const double*)b;
    return (da > db) - (da < db);
}

int main(void) {
    uint8_t key128[16], key256[32], iv[16];
    memset(key128, 0x42, 16);
    memset(key256, 0x42, 32);
    memset(iv, 0x11, 16);
    uint8_t *in = calloc(1, 65536);
    uint8_t *out = calloc(1, 65552);
    memset(in, 0x5A, 65536);
    uint8_t batch_keys[256 * 16];
    for (int i = 0; i < 256 * 16; i++) batch_keys[i] = (uint8_t)(i * 31);
    uint8_t zero128[128] = {0};
    uint8_t out128[144];
    int outl = 0;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key128, NULL);
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    for (int i = 0; i < 200; i++) EVP_EncryptUpdate(ctx, out, &outl, in, 65536);
    double r_ecb128[5];
    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 200 || (now_us() - t0) < 250000.0) { EVP_EncryptUpdate(ctx, out, &outl, in, 65536); it++; }
        r_ecb128[r] = (now_us() - t0) / it;
    }

    EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb(), NULL, key256, NULL);
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    for (int i = 0; i < 200; i++) EVP_EncryptUpdate(ctx, out, &outl, in, 65536);
    double r_ecb256[5];
    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 200 || (now_us() - t0) < 250000.0) { EVP_EncryptUpdate(ctx, out, &outl, in, 65536); it++; }
        r_ecb256[r] = (now_us() - t0) / it;
    }

    memset(in, 0, 65536);
    for (int i = 0; i < 200; i++) {
        EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, key128, iv);
        EVP_CIPHER_CTX_set_padding(ctx, 0);
        EVP_EncryptUpdate(ctx, out, &outl, in, 65536);
    }
    double r_ctr128[5];
    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 200 || (now_us() - t0) < 250000.0) {
            EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, key128, iv);
            EVP_CIPHER_CTX_set_padding(ctx, 0);
            EVP_EncryptUpdate(ctx, out, &outl, in, 65536);
            it++;
        }
        r_ctr128[r] = (now_us() - t0) / it;
    }

    for (int i = 0; i < 200; i++) {
        EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key256, iv);
        EVP_CIPHER_CTX_set_padding(ctx, 0);
        EVP_EncryptUpdate(ctx, out, &outl, in, 65536);
    }
    double r_ctr256[5];
    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 200 || (now_us() - t0) < 250000.0) {
            EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key256, iv);
            EVP_CIPHER_CTX_set_padding(ctx, 0);
            EVP_EncryptUpdate(ctx, out, &outl, in, 65536);
            it++;
        }
        r_ctr256[r] = (now_us() - t0) / it;
    }

    double r_batch128[5];
    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 100 || (now_us() - t0) < 250000.0) {
            for (int k = 0; k < 256; k++) {
                uint8_t iv_i[16];
                memcpy(iv_i, iv, 16);
                uint32_t tw;
                memcpy(&tw, iv_i + 12, 4);
                tw += (uint32_t)k;
                memcpy(iv_i + 12, &tw, 4);
                EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, batch_keys + k * 16, iv_i);
                EVP_CIPHER_CTX_set_padding(ctx, 0);
                EVP_EncryptUpdate(ctx, out128, &outl, zero128, 128);
            }
            it++;
        }
        r_batch128[r] = (now_us() - t0) / it;
    }

    qsort(r_ecb128, 5, sizeof(double), cmp_d);
    qsort(r_ecb256, 5, sizeof(double), cmp_d);
    qsort(r_ctr128, 5, sizeof(double), cmp_d);
    qsort(r_ctr256, 5, sizeof(double), cmp_d);
    qsort(r_batch128, 5, sizeof(double), cmp_d);

    printf("{\n");
    printf("  \"aes128_ecb_64kb_us\": %.4f,\n", r_ecb128[2]);
    printf("  \"aes256_ecb_64kb_us\": %.4f,\n", r_ecb256[2]);
    printf("  \"aes128_ctr_64kb_us\": %.4f,\n", r_ctr128[2]);
    printf("  \"aes256_ctr_64kb_us\": %.4f,\n", r_ctr256[2]);
    printf("  \"aes128_batch256x128b_us\": %.4f\n", r_batch128[2]);
    printf("}\n");
    EVP_CIPHER_CTX_free(ctx);
    free(in); free(out);
    return 0;
}
