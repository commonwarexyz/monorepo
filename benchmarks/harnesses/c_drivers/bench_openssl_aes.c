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
    uint8_t key128[16], key192[24], key256[32], iv[16];
    memset(key128, 0x42, 16); memset(key192, 0x42, 24); memset(key256, 0x42, 32); memset(iv, 0x11, 16);
    uint8_t *in = calloc(1, 65536), *out = calloc(1, 65552);
    memset(in, 0x5A, 65536);
    uint8_t bk128[256 * 16], bk192[256 * 24], bk256[256 * 32];
    for (int i = 0; i < 256 * 16; i++) bk128[i] = (uint8_t)(i * 31);
    for (int i = 0; i < 256 * 24; i++) bk192[i] = (uint8_t)(i * 31);
    for (int i = 0; i < 256 * 32; i++) bk256[i] = (uint8_t)(i * 31);
    uint8_t zero128[128] = {0}, out128[144];
    int outl = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    double r_ecb192[5], r_ctr192[5], r_b192[5];
    double r_ecb128[5], r_ecb256[5], r_ctr128[5], r_ctr256[5], r_b128[5], r_b256[5];

    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key128, NULL);
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    for (int i = 0; i < 200; i++) EVP_EncryptUpdate(ctx, out, &outl, in, 65536);
    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 200 || (now_us() - t0) < 250000.0) { EVP_EncryptUpdate(ctx, out, &outl, in, 65536); it++; }
        r_ecb128[r] = (now_us() - t0) / it;
    }

    EVP_EncryptInit_ex(ctx, EVP_aes_192_ecb(), NULL, key192, NULL);
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    for (int i = 0; i < 200; i++) EVP_EncryptUpdate(ctx, out, &outl, in, 65536);
    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 200 || (now_us() - t0) < 250000.0) { EVP_EncryptUpdate(ctx, out, &outl, in, 65536); it++; }
        r_ecb192[r] = (now_us() - t0) / it;
    }

    EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb(), NULL, key256, NULL);
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    for (int i = 0; i < 200; i++) EVP_EncryptUpdate(ctx, out, &outl, in, 65536);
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
        EVP_EncryptInit_ex(ctx, EVP_aes_192_ctr(), NULL, key192, iv);
        EVP_CIPHER_CTX_set_padding(ctx, 0);
        EVP_EncryptUpdate(ctx, out, &outl, in, 65536);
    }
    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 200 || (now_us() - t0) < 250000.0) {
            EVP_EncryptInit_ex(ctx, EVP_aes_192_ctr(), NULL, key192, iv);
            EVP_CIPHER_CTX_set_padding(ctx, 0);
            EVP_EncryptUpdate(ctx, out, &outl, in, 65536);
            it++;
        }
        r_ctr192[r] = (now_us() - t0) / it;
    }

    for (int i = 0; i < 200; i++) {
        EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key256, iv);
        EVP_CIPHER_CTX_set_padding(ctx, 0);
        EVP_EncryptUpdate(ctx, out, &outl, in, 65536);
    }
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

    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 50 || (now_us() - t0) < 250000.0) {
            for (int k = 0; k < 256; k++) {
                uint8_t iv_i[16]; memcpy(iv_i, iv, 16);
                uint32_t tw; memcpy(&tw, iv_i + 12, 4); tw += (uint32_t)k; memcpy(iv_i + 12, &tw, 4);
                EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, bk128 + k * 16, iv_i);
                EVP_CIPHER_CTX_set_padding(ctx, 0);
                EVP_EncryptUpdate(ctx, out128, &outl, zero128, 128);
            }
            it++;
        }
        r_b128[r] = (now_us() - t0) / it;
    }

    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 50 || (now_us() - t0) < 250000.0) {
            for (int k = 0; k < 256; k++) {
                uint8_t iv_i[16]; memcpy(iv_i, iv, 16);
                uint32_t tw; memcpy(&tw, iv_i + 12, 4); tw += (uint32_t)k; memcpy(iv_i + 12, &tw, 4);
                EVP_EncryptInit_ex(ctx, EVP_aes_192_ctr(), NULL, bk192 + k * 24, iv_i);
                EVP_CIPHER_CTX_set_padding(ctx, 0);
                EVP_EncryptUpdate(ctx, out128, &outl, zero128, 128);
            }
            it++;
        }
        r_b192[r] = (now_us() - t0) / it;
    }

    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 50 || (now_us() - t0) < 250000.0) {
            for (int k = 0; k < 256; k++) {
                uint8_t iv_i[16]; memcpy(iv_i, iv, 16);
                uint32_t tw; memcpy(&tw, iv_i + 12, 4); tw += (uint32_t)k; memcpy(iv_i + 12, &tw, 4);
                EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, bk256 + k * 32, iv_i);
                EVP_CIPHER_CTX_set_padding(ctx, 0);
                EVP_EncryptUpdate(ctx, out128, &outl, zero128, 128);
            }
            it++;
        }
        r_b256[r] = (now_us() - t0) / it;
    }

    qsort(r_ecb128, 5, sizeof(double), cmp_d); qsort(r_ecb256, 5, sizeof(double), cmp_d);
    qsort(r_ctr128, 5, sizeof(double), cmp_d); qsort(r_ctr256, 5, sizeof(double), cmp_d);
    qsort(r_b128, 5, sizeof(double), cmp_d);   qsort(r_b256, 5, sizeof(double), cmp_d);

    printf("{\n"
           "  \"aes192_ecb_64kb_us\": %.4f,\n"
           "  \"aes192_ctr_64kb_us\": %.4f,\n"
           "  \"aes192_batch256x128b_us\": %.4f,\n"
           "  \"aes128_ecb_64kb_us\": %.4f,\n"
           "  \"aes256_ecb_64kb_us\": %.4f,\n"
           "  \"aes128_ctr_64kb_us\": %.4f,\n"
           "  \"aes256_ctr_64kb_us\": %.4f,\n"
           "  \"aes128_batch256x128b_us\": %.4f,\n"
           "  \"aes256_batch256x128b_us\": %.4f\n"
           "}\n",
           r_ecb192[2], r_ctr192[2], r_b192[2], r_ecb128[2], r_ecb256[2], r_ctr128[2], r_ctr256[2], r_b128[2], r_b256[2]);
    EVP_CIPHER_CTX_free(ctx); free(in); free(out);
    return 0;
}
