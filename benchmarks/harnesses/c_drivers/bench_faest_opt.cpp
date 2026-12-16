#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <vector>

#include "all.inc"
#include "api.hpp"

static double now_us() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}

template <typename P>
static void run_var(const char* name) {
    using FP = faest::faest_scheme<P>;
    std::array<unsigned char, FP::CRYPTO_PUBLICKEYBYTES> pk{};
    std::array<unsigned char, FP::CRYPTO_SECRETKEYBYTES> sk{};
    unsigned char msgs[16][32];
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 32; j++)
            msgs[i][j] = (unsigned char)((i * 37 + j * 13 + 7) & 0xFF);

    FP::crypto_sign_keypair(pk.data(), sk.data());
    std::vector<std::vector<unsigned char>> sms(16, std::vector<unsigned char>(FP::CRYPTO_BYTES + 32));
    unsigned long long smlens[16];
    unsigned char outm[32];
    unsigned long long outmlen = 0;
    for (int i = 0; i < 16; i++) {
        FP::crypto_sign(sms[i].data(), &smlens[i], msgs[i], 32, sk.data());
        if (FP::crypto_sign_open(outm, &outmlen, sms[i].data(), smlens[i], pk.data()) != 0) std::exit(1);
    }

    double r_kg[5], r_sn[5], r_vf[5];
    for (int r = 0; r < 5; r++) {
        int it = 0; double t0 = now_us();
        while (it < 50 || (now_us() - t0) < 150000.0) { FP::crypto_sign_keypair(pk.data(), sk.data()); it++; }
        r_kg[r] = (now_us() - t0) / it;

        int calls = 0; t0 = now_us();
        while (calls < 1 || (now_us() - t0) < 250000.0) {
            for (int i = 0; i < 16; i++) {
                unsigned long long l = 0;
                FP::crypto_sign(sms[i].data(), &l, msgs[i], 32, sk.data());
            }
            calls++;
        }
        r_sn[r] = (now_us() - t0) / (calls * 16.0);

        calls = 0; t0 = now_us();
        while (calls < 1 || (now_us() - t0) < 250000.0) {
            for (int i = 0; i < 16; i++) {
                if (FP::crypto_sign_open(outm, &outmlen, sms[i].data(), smlens[i], pk.data()) != 0) std::exit(2);
            }
            calls++;
        }
        r_vf[r] = (now_us() - t0) / (calls * 16.0);
    }
    std::sort(r_kg, r_kg + 5); std::sort(r_sn, r_sn + 5); std::sort(r_vf, r_vf + 5);
    std::printf("{\"variant\":\"%s\",\"keygen_us\":%.3f,\"sign_us\":%.3f,\"verify_us\":%.3f}\n", name, r_kg[2], r_sn[2], r_vf[2]);
}

int main() {
    run_var<faest::v3::faest_128_f>("faest_128f");
    run_var<faest::v3::faest_em_128_f>("faest_em_128f");
    run_var<faest::v3::faest_128_s>("faest_128s");
    run_var<faest::v3::faest_em_128_s>("faest_em_128s");
    run_var<faest::v3::faest_192_f>("faest_192f");
    run_var<faest::v3::faest_em_192_f>("faest_em_192f");
    run_var<faest::v3::faest_192_s>("faest_192s");
    run_var<faest::v3::faest_em_192_s>("faest_em_192s");
    run_var<faest::v3::faest_256_f>("faest_256f");
    run_var<faest::v3::faest_em_256_f>("faest_em_256f");
    run_var<faest::v3::faest_256_s>("faest_256s");
    run_var<faest::v3::faest_em_256_s>("faest_em_256s");
    return 0;
}
