            .macro WOTS_SHA256_ROUND a, b, c, d, e, f, g, h, word, koff
            vpaddd zmm8, \h, \word
            vpaddd zmm8, zmm8, dword ptr [r9 + \koff]{{1to16}}

            vprord zmm9, \e, 6
            vprord zmm10, \e, 11
            vprord zmm11, \e, 25
            vpternlogd zmm9, zmm10, zmm11, 0x96
            vpaddd zmm8, zmm8, zmm9

            vmovdqa32 zmm9, \e
            vpternlogd zmm9, \f, \g, 0xca
            vpaddd zmm8, zmm8, zmm9

            vprord zmm9, \a, 2
            vprord zmm10, \a, 13
            vprord zmm11, \a, 22
            vpternlogd zmm9, zmm10, zmm11, 0x96

            vmovdqa32 zmm10, \a
            vpternlogd zmm10, \b, \c, 0xe8
            vpaddd zmm9, zmm9, zmm10

            vpaddd \d, \d, zmm8
            vpaddd \h, zmm8, zmm9
            .endm

            .macro WOTS_SHA256_ROUND_ZERO a, b, c, d, e, f, g, h, koff
            vpaddd zmm8, \h, dword ptr [r9 + \koff]{{1to16}}

            vprord zmm9, \e, 6
            vprord zmm10, \e, 11
            vprord zmm11, \e, 25
            vpternlogd zmm9, zmm10, zmm11, 0x96
            vpaddd zmm8, zmm8, zmm9

            vmovdqa32 zmm9, \e
            vpternlogd zmm9, \f, \g, 0xca
            vpaddd zmm8, zmm8, zmm9

            vprord zmm9, \a, 2
            vprord zmm10, \a, 13
            vprord zmm11, \a, 22
            vpternlogd zmm9, zmm10, zmm11, 0x96

            vmovdqa32 zmm10, \a
            vpternlogd zmm10, \b, \c, 0xe8
            vpaddd zmm9, zmm9, zmm10

            vpaddd \d, \d, zmm8
            vpaddd \h, zmm8, zmm9
            .endm

            .macro WOTS_SCHEDULE dst, w15, w7, w2
            vprord zmm12, \w2, 17
            vprord zmm13, \w2, 19
            vpsrld zmm14, \w2, 10
            vpternlogd zmm12, zmm13, zmm14, 0x96

            vprord zmm13, \w15, 7
            vprord zmm14, \w15, 18
            vpsrld zmm11, \w15, 3
            vpternlogd zmm13, zmm14, zmm11, 0x96

            vpaddd \dst, \dst, \w7
            vpaddd \dst, \dst, zmm12
            vpaddd \dst, \dst, zmm13
            .endm

            // Round 16: w2 = W[14] = 0 -> sigma1(0) = 0
            .macro WOTS_SCHEDULE_ZW2 dst, w15, w7
            vprord zmm13, \w15, 7
            vprord zmm14, \w15, 18
            vpsrld zmm11, \w15, 3
            vpternlogd zmm13, zmm14, zmm11, 0x96
            vpaddd \dst, \dst, \w7
            vpaddd \dst, \dst, zmm13
            .endm

            // Round 17: w2 = W[15] = 0x150 -> sigma1(0x150) = consts[3]
            .macro WOTS_SCHEDULE_CW2 dst, w15, w7
            vprord zmm13, \w15, 7
            vprord zmm14, \w15, 18
            vpsrld zmm11, \w15, 3
            vpternlogd zmm13, zmm14, zmm11, 0x96
            vpaddd \dst, \dst, \w7
            vpaddd \dst, \dst, zmm13
            vpaddd \dst, \dst, dword ptr [{consts} + 12]{{1to16}}
            .endm

            // Rounds 18..21: w7 = W[11..14] = 0
            .macro WOTS_SCHEDULE_ZW7 dst, w15, w2
            vprord zmm12, \w2, 17
            vprord zmm13, \w2, 19
            vpsrld zmm14, \w2, 10
            vpternlogd zmm12, zmm13, zmm14, 0x96

            vprord zmm13, \w15, 7
            vprord zmm14, \w15, 18
            vpsrld zmm11, \w15, 3
            vpternlogd zmm13, zmm14, zmm11, 0x96

            vpaddd \dst, \dst, zmm12
            vpaddd \dst, \dst, zmm13
            .endm

            // Round 26: w15 = W[11] = 0 -> sigma0(0) = 0
            .macro WOTS_SCHEDULE_ZW15 dst, w7, w2
            vprord zmm12, \w2, 17
            vprord zmm13, \w2, 19
            vpsrld zmm14, \w2, 10
            vpternlogd zmm12, zmm13, zmm14, 0x96
            vpaddd \dst, \dst, \w7
            vpaddd \dst, \dst, zmm12
            .endm

            // Rounds 27..29: dst = 0 AND w15 = 0 -> dst = w7 + sigma1(w2)
            .macro WOTS_SCHEDULE_ZDST_ZW15 dst, w7, w2
            vprord zmm12, \w2, 17
            vprord zmm13, \w2, 19
            vpsrld zmm14, \w2, 10
            vpternlogd zmm12, zmm13, zmm14, 0x96
            vpaddd \dst, \w7, zmm12
            .endm

            // Round 30: dst = W[14] = 0 AND w15 = W[15] = 0x150 -> dst = w7 + sigma1(w2) + consts[4]
            .macro WOTS_SCHEDULE_ZDST_CW15 dst, w7, w2
            vprord zmm12, \w2, 17
            vprord zmm13, \w2, 19
            vpsrld zmm14, \w2, 10
            vpternlogd zmm12, zmm13, zmm14, 0x96
            vpaddd \dst, \w7, zmm12
            vpaddd \dst, \dst, dword ptr [{consts} + 16]{{1to16}}
            .endm

            .macro WOTS_SCHEDULE_ROUNDS_16 base
            WOTS_SCHEDULE zmm16, zmm17, zmm25, zmm30
            WOTS_SHA256_ROUND zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm16, (\base + 0)
            WOTS_SCHEDULE zmm17, zmm18, zmm26, zmm31
            WOTS_SHA256_ROUND zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm17, (\base + 4)
            WOTS_SCHEDULE zmm18, zmm19, zmm27, zmm16
            WOTS_SHA256_ROUND zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm18, (\base + 8)
            WOTS_SCHEDULE zmm19, zmm20, zmm28, zmm17
            WOTS_SHA256_ROUND zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm19, (\base + 12)
            WOTS_SCHEDULE zmm20, zmm21, zmm29, zmm18
            WOTS_SHA256_ROUND zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm20, (\base + 16)
            WOTS_SCHEDULE zmm21, zmm22, zmm30, zmm19
            WOTS_SHA256_ROUND zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm21, (\base + 20)
            WOTS_SCHEDULE zmm22, zmm23, zmm31, zmm20
            WOTS_SHA256_ROUND zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm22, (\base + 24)
            WOTS_SCHEDULE zmm23, zmm24, zmm16, zmm21
            WOTS_SHA256_ROUND zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm23, (\base + 28)
            WOTS_SCHEDULE zmm24, zmm25, zmm17, zmm22
            WOTS_SHA256_ROUND zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm24, (\base + 32)
            WOTS_SCHEDULE zmm25, zmm26, zmm18, zmm23
            WOTS_SHA256_ROUND zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm25, (\base + 36)
            WOTS_SCHEDULE zmm26, zmm27, zmm19, zmm24
            WOTS_SHA256_ROUND zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm26, (\base + 40)
            WOTS_SCHEDULE zmm27, zmm28, zmm20, zmm25
            WOTS_SHA256_ROUND zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm27, (\base + 44)
            WOTS_SCHEDULE zmm28, zmm29, zmm21, zmm26
            WOTS_SHA256_ROUND zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm28, (\base + 48)
            WOTS_SCHEDULE zmm29, zmm30, zmm22, zmm27
            WOTS_SHA256_ROUND zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm29, (\base + 52)
            WOTS_SCHEDULE zmm30, zmm31, zmm23, zmm28
            WOTS_SHA256_ROUND zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm30, (\base + 56)
            WOTS_SCHEDULE zmm31, zmm16, zmm24, zmm29
            WOTS_SHA256_ROUND zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm31, (\base + 60)
            .endm

            test {steps}, {steps}
            jz 9f

            // Precompute Rounds 0..5 ONCE from W[0..5] (constant label || counter across all steps).
            vpbroadcastd zmm0, dword ptr [{iv}]
            vpbroadcastd zmm1, dword ptr [{iv} + 4]
            vpbroadcastd zmm2, dword ptr [{iv} + 8]
            vpbroadcastd zmm3, dword ptr [{iv} + 12]
            vpbroadcastd zmm4, dword ptr [{iv} + 16]
            vpbroadcastd zmm5, dword ptr [{iv} + 20]
            vpbroadcastd zmm6, dword ptr [{iv} + 24]
            vpbroadcastd zmm7, dword ptr [{iv} + 28]

            vmovdqa32 zmm16, zmmword ptr [{lanes}]
            vmovdqa32 zmm17, zmmword ptr [{lanes} + 64]
            vmovdqa32 zmm18, zmmword ptr [{lanes} + 128]
            vmovdqa32 zmm19, zmmword ptr [{lanes} + 192]
            vmovdqa32 zmm20, zmmword ptr [{lanes} + 256]
            vmovdqa32 zmm21, zmmword ptr [{lanes} + 320]

            mov r9, {k}
            WOTS_SHA256_ROUND zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm16, 0
            WOTS_SHA256_ROUND zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm17, 4
            WOTS_SHA256_ROUND zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm18, 8
            WOTS_SHA256_ROUND zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm19, 12
            WOTS_SHA256_ROUND zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm20, 16
            WOTS_SHA256_ROUND zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm21, 20

            vmovdqa32 zmmword ptr [{mid}], zmm0
            vmovdqa32 zmmword ptr [{mid} + 64], zmm1
            vmovdqa32 zmmword ptr [{mid} + 128], zmm2
            vmovdqa32 zmmword ptr [{mid} + 192], zmm3
            vmovdqa32 zmmword ptr [{mid} + 256], zmm4
            vmovdqa32 zmmword ptr [{mid} + 320], zmm5
            vmovdqa32 zmmword ptr [{mid} + 384], zmm6
            vmovdqa32 zmmword ptr [{mid} + 448], zmm7

            vmovdqa32 zmm0, zmmword ptr [{lanes} + 448]
            vmovdqa32 zmm1, zmmword ptr [{lanes} + 512]
            vmovdqa32 zmm2, zmmword ptr [{lanes} + 576]
            vmovdqa32 zmm3, zmmword ptr [{lanes} + 640]
            vmovdqa32 zmm15, zmmword ptr [{lanes} + 384]

            jmp 3f
2:
            vmovdqa32 zmm16, zmmword ptr [{lanes}]
            vmovdqa32 zmm17, zmmword ptr [{lanes} + 64]
            vmovdqa32 zmm18, zmmword ptr [{lanes} + 128]
            vmovdqa32 zmm19, zmmword ptr [{lanes} + 192]
            vmovdqa32 zmm20, zmmword ptr [{lanes} + 256]
            vmovdqa32 zmm21, zmmword ptr [{lanes} + 320]
3:
            vpsrld zmm8, zmm0, 16
            vpord zmm22, zmm15, zmm8
            vpaddd zmm15, zmm15, dword ptr [{consts}]{{1to16}}

            vpslld zmm23, zmm0, 16
            vpsrld zmm8, zmm1, 16
            vpord zmm23, zmm23, zmm8

            vpslld zmm24, zmm1, 16
            vpsrld zmm8, zmm2, 16
            vpord zmm24, zmm24, zmm8

            vpslld zmm25, zmm2, 16
            vpsrld zmm8, zmm3, 16
            vpord zmm25, zmm25, zmm8

            vpslld zmm26, zmm3, 16
            vpord zmm26, zmm26, dword ptr [{consts} + 4]{{1to16}}

            // W[11..14] (zmm27..30) are implicitly 0 and never read before Rounds 27..30!
            vpbroadcastd zmm31, dword ptr [{consts} + 8]

            vmovdqa32 zmm0, zmmword ptr [{mid}]
            vmovdqa32 zmm1, zmmword ptr [{mid} + 64]
            vmovdqa32 zmm2, zmmword ptr [{mid} + 128]
            vmovdqa32 zmm3, zmmword ptr [{mid} + 192]
            vmovdqa32 zmm4, zmmword ptr [{mid} + 256]
            vmovdqa32 zmm5, zmmword ptr [{mid} + 320]
            vmovdqa32 zmm6, zmmword ptr [{mid} + 384]
            vmovdqa32 zmm7, zmmword ptr [{mid} + 448]

            // Rounds 6..15
            WOTS_SHA256_ROUND zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm22, 24
            WOTS_SHA256_ROUND zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm23, 28
            WOTS_SHA256_ROUND zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm24, 32
            WOTS_SHA256_ROUND zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm25, 36
            WOTS_SHA256_ROUND zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm26, 40
            WOTS_SHA256_ROUND_ZERO zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, 44
            WOTS_SHA256_ROUND_ZERO zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, 48
            WOTS_SHA256_ROUND_ZERO zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, 52
            WOTS_SHA256_ROUND_ZERO zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, 56
            WOTS_SHA256_ROUND zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm31, 60

            // Rounds 16..31 (specialized for W[11..14]=0 and W[15]=0x0150)
            WOTS_SCHEDULE_ZW2 zmm16, zmm17, zmm25
            WOTS_SHA256_ROUND zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm16, 64
            WOTS_SCHEDULE_CW2 zmm17, zmm18, zmm26
            WOTS_SHA256_ROUND zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm17, 68
            WOTS_SCHEDULE_ZW7 zmm18, zmm19, zmm16
            WOTS_SHA256_ROUND zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm18, 72
            WOTS_SCHEDULE_ZW7 zmm19, zmm20, zmm17
            WOTS_SHA256_ROUND zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm19, 76
            WOTS_SCHEDULE_ZW7 zmm20, zmm21, zmm18
            WOTS_SHA256_ROUND zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm20, 80
            WOTS_SCHEDULE_ZW7 zmm21, zmm22, zmm19
            WOTS_SHA256_ROUND zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm21, 84
            WOTS_SCHEDULE zmm22, zmm23, zmm31, zmm20
            WOTS_SHA256_ROUND zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm22, 88
            WOTS_SCHEDULE zmm23, zmm24, zmm16, zmm21
            WOTS_SHA256_ROUND zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm23, 92
            WOTS_SCHEDULE zmm24, zmm25, zmm17, zmm22
            WOTS_SHA256_ROUND zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm24, 96
            WOTS_SCHEDULE zmm25, zmm26, zmm18, zmm23
            WOTS_SHA256_ROUND zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm25, 100
            WOTS_SCHEDULE_ZW15 zmm26, zmm19, zmm24
            WOTS_SHA256_ROUND zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm5, zmm26, 104
            WOTS_SCHEDULE_ZDST_ZW15 zmm27, zmm20, zmm25
            WOTS_SHA256_ROUND zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm4, zmm27, 108
            WOTS_SCHEDULE_ZDST_ZW15 zmm28, zmm21, zmm26
            WOTS_SHA256_ROUND zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm3, zmm28, 112
            WOTS_SCHEDULE_ZDST_ZW15 zmm29, zmm22, zmm27
            WOTS_SHA256_ROUND zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm2, zmm29, 116
            WOTS_SCHEDULE_ZDST_CW15 zmm30, zmm23, zmm28
            WOTS_SHA256_ROUND zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm1, zmm30, 120
            WOTS_SCHEDULE zmm31, zmm16, zmm24, zmm29
            WOTS_SHA256_ROUND zmm1, zmm2, zmm3, zmm4, zmm5, zmm6, zmm7, zmm0, zmm31, 124

            // Rounds 32..63
            WOTS_SCHEDULE_ROUNDS_16 128
            WOTS_SCHEDULE_ROUNDS_16 192

            // Truncated 16-byte digest: add IV[0..3] to zmm0..zmm3 ONLY!
            vpaddd zmm0, zmm0, dword ptr [{iv}]{{1to16}}
            vpaddd zmm1, zmm1, dword ptr [{iv} + 4]{{1to16}}
            vpaddd zmm2, zmm2, dword ptr [{iv} + 8]{{1to16}}
            vpaddd zmm3, zmm3, dword ptr [{iv} + 12]{{1to16}}

            dec {steps}
            jnz 2b

            vmovdqa32 zmmword ptr [{lanes} + 384], zmm15
            vmovdqa32 zmmword ptr [{lanes} + 448], zmm0
            vmovdqa32 zmmword ptr [{lanes} + 512], zmm1
            vmovdqa32 zmmword ptr [{lanes} + 576], zmm2
            vmovdqa32 zmmword ptr [{lanes} + 640], zmm3
9:
            vzeroupper

            .purgem WOTS_SHA256_ROUND
            .purgem WOTS_SHA256_ROUND_ZERO
            .purgem WOTS_SCHEDULE
            .purgem WOTS_SCHEDULE_ZW2
            .purgem WOTS_SCHEDULE_CW2
            .purgem WOTS_SCHEDULE_ZW7
            .purgem WOTS_SCHEDULE_ZW15
            .purgem WOTS_SCHEDULE_ZDST_ZW15
            .purgem WOTS_SCHEDULE_ZDST_CW15
            .purgem WOTS_SCHEDULE_ROUNDS_16
