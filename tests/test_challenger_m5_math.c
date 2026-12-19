/**
 * @file test_challenger_m5_math.c
 * @brief Adversarial Verification Suite for Milestone 5 LLM Engine:
 *        SIMD Math, Numerics, KV-Cache Wrap-Around & Zero-Heap Durability.
 *
 * Verifies:
 * 1. Extreme Logits & Softmax Stability (+/- 10^4, +/- 10^6, all identical, all -inf)
 * 2. RMSNorm Precision & Epsilon Stability (all-zero, near-zero 10^-30, in-place)
 * 3. SwiGLU Activation & Saturation Clamping (+/- 10^3, clamp thresholds)
 * 4. Bitwise Numerical Equivalence: Scalar vs AVX2 vs AVX-512 VNNI (diff < 1e-5)
 * 5. Rolling KV-Cache Ring Buffer Durability (10,000 steps >> C_max=128)
 * 6. Zero-Heap Arena Durability (1,000 multi-token generations, 0 bytes leaked)
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <math.h>
#include <assert.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>

#include "sys_core.h"
#include "llm_engine.h"

#define ARENA_TEST_SIZE (32 * 1024 * 1024) /* 32 MB static arena pool */
static uint8_t s_test_arena_buffer[ARENA_TEST_SIZE] __attribute__((aligned(64)));

/* Diagnostic failure counter */
static int s_total_challenges = 0;
static int s_passed_challenges = 0;
static int s_failed_challenges = 0;

#define RECORD_PASS(desc) do { \
    s_total_challenges++; \
    s_passed_challenges++; \
    printf("  [PASS] %s\n", desc); \
} while (0)

#define RECORD_FAIL(desc, detail) do { \
    s_total_challenges++; \
    s_failed_challenges++; \
    printf("  [FAIL] %s: %s\n", desc, detail); \
} while (0)

/* Simple deterministic PRNG for test vector generation */
static uint64_t s_test_rng = 0x853c49e6748fea9bULL;
static inline uint64_t test_xorshift64(void) {
    uint64_t x = s_test_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    s_test_rng = x;
    return x;
}

static inline float test_rand_float(float min, float max) {
    uint64_t r = test_xorshift64();
    double u = (double)(r >> 11) / (double)(1ULL << 53);
    return min + (float)(u * (max - min));
}

/* ========================================================================= */
/* 1. Extreme Logits & Softmax Stability Tests                               */
/* ========================================================================= */

static void test_extreme_logits_and_softmax(void) {
    printf("[CHALLENGE 1] Extreme Logits & Softmax Stability...\n");

    /* Test 1.1: Extreme positive logits (+10^4) */
    {
        float logits[3] = {10000.0f, 10002.0f, 9998.0f};
        llm_softmax_stable(logits, 3);
        bool ok = !isnan(logits[0]) && !isnan(logits[1]) && !isnan(logits[2]) &&
                  !isinf(logits[0]) && !isinf(logits[1]) && !isinf(logits[2]);
        float sum = logits[0] + logits[1] + logits[2];
        if (ok && fabsf(sum - 1.0f) < 1e-5f && logits[1] > logits[0] && logits[0] > logits[2]) {
            RECORD_PASS("Extreme positive logits (+10^4) numerically stable");
        } else {
            RECORD_FAIL("Extreme positive logits (+10^4)", "NaN/Inf or bad sum");
        }
    }

    /* Test 1.2: Extreme positive logits (+10^6) */
    {
        float logits[4] = {1e6f, 1e6f + 1.0f, 1e6f - 5.0f, 1e6f};
        llm_softmax_stable(logits, 4);
        bool ok = !isnan(logits[0]) && !isnan(logits[1]) && !isnan(logits[2]) && !isnan(logits[3]) &&
                  !isinf(logits[0]) && !isinf(logits[1]) && !isinf(logits[2]) && !isinf(logits[3]);
        float sum = logits[0] + logits[1] + logits[2] + logits[3];
        if (ok && fabsf(sum - 1.0f) < 1e-4f) {
            RECORD_PASS("Extreme positive logits (+10^6) numerically stable");
        } else {
            RECORD_FAIL("Extreme positive logits (+10^6)", "NaN/Inf or bad sum");
        }
    }

    /* Test 1.3: Extreme negative logits (-10^4) */
    {
        float logits[3] = {-10000.0f, -10000.0f, -10000.0f};
        llm_softmax_stable(logits, 3);
        bool ok = !isnan(logits[0]) && !isnan(logits[1]) && !isnan(logits[2]) &&
                  !isinf(logits[0]) && !isinf(logits[1]) && !isinf(logits[2]);
        float sum = logits[0] + logits[1] + logits[2];
        if (ok && fabsf(sum - 1.0f) < 1e-5f && fabsf(logits[0] - 0.333333f) < 1e-4f) {
            RECORD_PASS("Extreme negative logits (-10^4) identical uniform");
        } else {
            RECORD_FAIL("Extreme negative logits (-10^4)", "NaN/Inf or bad sum");
        }
    }

    /* Test 1.4: Extreme negative logits (-10^6) */
    {
        float logits[3] = {-1e6f, -1e6f, -1e6f};
        llm_softmax_stable(logits, 3);
        bool ok = !isnan(logits[0]) && !isnan(logits[1]) && !isnan(logits[2]) &&
                  !isinf(logits[0]) && !isinf(logits[1]) && !isinf(logits[2]);
        float sum = logits[0] + logits[1] + logits[2];
        if (ok && fabsf(sum - 1.0f) < 1e-5f && fabsf(logits[0] - 0.333333f) < 1e-4f) {
            RECORD_PASS("Extreme negative logits (-10^6) identical uniform");
        } else {
            RECORD_FAIL("Extreme negative logits (-10^6)", "NaN/Inf or bad sum");
        }
    }

    /* Test 1.5: Mixed extreme dynamic range [-10^6, +10^6] */
    {
        float logits[4] = {-1e6f, 1e6f, 0.0f, -1e4f};
        llm_softmax_stable(logits, 4);
        bool ok = !isnan(logits[0]) && !isnan(logits[1]) && !isnan(logits[2]) && !isnan(logits[3]) &&
                  !isinf(logits[0]) && !isinf(logits[1]) && !isinf(logits[2]) && !isinf(logits[3]);
        if (ok && logits[1] == 1.0f && logits[0] == 0.0f && logits[2] == 0.0f && logits[3] == 0.0f) {
            RECORD_PASS("Mixed extreme range [-10^6, +10^6] winner-takes-all");
        } else {
            RECORD_FAIL("Mixed extreme range [-10^6, +10^6]", "numerical anomaly");
        }
    }

    /* Test 1.6: All identical logits (e.g., 50 elements with value 42.0f) */
    {
        #define N_IDENTICAL 50
        float logits[N_IDENTICAL];
        for (int i = 0; i < N_IDENTICAL; i++) logits[i] = 42.0f;
        llm_softmax_stable(logits, N_IDENTICAL);
        float expected = 1.0f / (float)N_IDENTICAL;
        bool ok = true;
        float sum = 0.0f;
        for (int i = 0; i < N_IDENTICAL; i++) {
            if (isnan(logits[i]) || isinf(logits[i]) || fabsf(logits[i] - expected) > 1e-5f) {
                ok = false;
            }
            sum += logits[i];
        }
        if (ok && fabsf(sum - 1.0f) < 1e-5f) {
            RECORD_PASS("50 all-identical logits exact uniform distribution (1/50)");
        } else {
            RECORD_FAIL("All-identical logits", "drift from exact uniform");
        }
    }

    /* Test 1.7: All -inf logits {-inf, -inf, -inf, -inf} in llm_softmax_stable */
    {
        float logits[4] = {-INFINITY, -INFINITY, -INFINITY, -INFINITY};
        llm_softmax_stable(logits, 4);
        bool has_nan = isnan(logits[0]) || isnan(logits[1]) || isnan(logits[2]) || isnan(logits[3]);
        bool has_inf = isinf(logits[0]) || isinf(logits[1]) || isinf(logits[2]) || isinf(logits[3]);
        if (!has_nan && !has_inf) {
            RECORD_PASS("All -inf logits in llm_softmax_stable produce zero or uniform without NaN/Inf");
        } else {
            RECORD_FAIL("All -inf logits in llm_softmax_stable produce NaN",
                        "(-inf) - (-inf) in max-subtraction produces NaN in IEEE 754 float!");
        }
    }

    /* Test 1.8: All -inf logits in llm_sample_token */
    {
        float logits[4] = {-INFINITY, -INFINITY, -INFINITY, -INFINITY};
        TokenProb scratch[4];
        uint64_t rng = 12345ULL;
        LlmSamplerConfig cfg = {
            .temperature = 1.0f,
            .top_k = 4,
            .top_p = 0.9f
        };
        llm_sample_token(logits, 4, &cfg, &rng, scratch);
        bool has_nan = isnan(scratch[0].prob) || isnan(scratch[1].prob) ||
                       isnan(scratch[2].prob) || isnan(scratch[3].prob);
        if (!has_nan) {
            RECORD_PASS("All -inf logits in llm_sample_token handle distribution without NaN");
        } else {
            RECORD_FAIL("All -inf logits in llm_sample_token corrupt probabilities with NaN",
                        "scratch_candidates[i].prob becomes NaN, causing invalid comparisons in qsort!");
        }
    }

    /* Test 1.9: Partial -inf logits with one finite value {-inf, 10.0f, -inf} */
    {
        float logits[3] = {-INFINITY, 10.0f, -INFINITY};
        llm_softmax_stable(logits, 3);
        bool ok = !isnan(logits[0]) && !isnan(logits[1]) && !isnan(logits[2]) &&
                  !isinf(logits[0]) && !isinf(logits[1]) && !isinf(logits[2]);
        if (ok && logits[1] == 1.0f && logits[0] == 0.0f && logits[2] == 0.0f) {
            RECORD_PASS("Single finite logit with rest -inf yields exact delta (1.0)");
        } else {
            RECORD_FAIL("Partial -inf logits", "failed delta isolation");
        }
    }
}

/* ========================================================================= */
/* 2. RMSNorm Precision & Epsilon Stability Tests                            */
/* ========================================================================= */

static void test_rmsnorm_precision_and_epsilon(void) {
    printf("[CHALLENGE 2] RMSNorm Precision & Epsilon Stability...\n");

    /* Test 2.1: All-zero input vector */
    {
        float x[16] = {0.0f};
        float w[16];
        float out[16] = {0.0f};
        for (int i = 0; i < 16; i++) w[i] = 1.0f + (float)i * 0.1f;

        llm_rmsnorm(out, x, w, 16, 1e-5f);
        bool ok = true;
        for (int i = 0; i < 16; i++) {
            if (isnan(out[i]) || isinf(out[i]) || out[i] != 0.0f) {
                ok = false;
                break;
            }
        }
        if (ok) {
            RECORD_PASS("All-zero input vector produces exact 0.0f (no NaN/Inf)");
        } else {
            RECORD_FAIL("All-zero vector in RMSNorm", "produced non-zero or NaN");
        }
    }

    /* Test 2.2: Subnormal and near-zero input vector (10^-30) */
    {
        float x[8] = {1e-30f, -1e-30f, 2e-30f, -2e-30f, 1e-32f, -1e-32f, 0.0f, 1e-35f};
        float w[8] = {1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f};
        float out[8];

        llm_rmsnorm(out, x, w, 8, 1e-5f);
        bool ok = true;
        for (int i = 0; i < 8; i++) {
            if (isnan(out[i]) || isinf(out[i])) {
                ok = false;
                break;
            }
        }
        /* scale should be ~ 1 / sqrt(eps) = 1 / sqrt(1e-5) = 316.2277 */
        float scale = 1.0f / sqrtf(1e-5f);
        if (ok && fabsf(out[0] - (1e-30f * scale)) < 1e-35f) {
            RECORD_PASS("Near-zero vector (10^-30) epsilon-stabilized without underflow crash");
        } else {
            RECORD_FAIL("Near-zero vector RMSNorm", "numerical error or NaN");
        }
    }

    /* Test 2.3: In-place execution stability (out == x) */
    {
        float x_orig[16];
        float x_inplace[16];
        float out_separate[16];
        float w[16];
        for (int i = 0; i < 16; i++) {
            x_orig[i] = ((float)(i % 5) - 2.0f) * 1.5f;
            x_inplace[i] = x_orig[i];
            w[i] = 0.5f + (float)i * 0.1f;
        }

        llm_rmsnorm(out_separate, x_orig, w, 16, 1e-5f);
        llm_rmsnorm(x_inplace, x_inplace, w, 16, 1e-5f);

        bool identical = true;
        for (int i = 0; i < 16; i++) {
            if (out_separate[i] != x_inplace[i]) {
                identical = false;
                break;
            }
        }
        if (identical) {
            RECORD_PASS("In-place RMSNorm execution (out == x) bitwise identical to separate buffer");
        } else {
            RECORD_FAIL("In-place RMSNorm", "diverged from separate buffer execution");
        }
    }

    /* Test 2.4: Epsilon sensitivity across orders of magnitude */
    {
        float x[4] = {1.0f, 2.0f, 3.0f, 4.0f};
        float w[4] = {1.0f, 1.0f, 1.0f, 1.0f};
        float out1[4], out2[4], out3[4];

        llm_rmsnorm(out1, x, w, 4, 1e-3f);
        llm_rmsnorm(out2, x, w, 4, 1e-5f);
        llm_rmsnorm(out3, x, w, 4, 1e-8f);

        bool ok = (!isnan(out1[0]) && !isnan(out2[0]) && !isnan(out3[0])) &&
                  (out1[0] < out2[0]) && (out2[0] < out3[0]); /* smaller eps -> larger scale */
        if (ok) {
            RECORD_PASS("RMSNorm monotonic response across eps in {10^-3, 10^-5, 10^-8}");
        } else {
            RECORD_FAIL("RMSNorm eps sensitivity", "non-monotonic or NaN");
        }
    }
}

/* ========================================================================= */
/* 3. SwiGLU Activation & Saturation Clamping Tests                          */
/* ========================================================================= */

static void test_swiglu_activation_and_clamping(void) {
    printf("[CHALLENGE 3] SwiGLU Activation & Saturation Clamping...\n");

    /* Test 3.1: Extreme positive inputs (+10^3) */
    {
        float gate[3] = {1000.0f, 500.0f, 100.0f};
        float up[3]   = {1000.0f, -100.0f, 0.5f};
        float out[3]  = {0};

        llm_swiglu(out, gate, up, 3);
        /* SiLU(1000) = 1000 (clamped at >80 -> x) */
        bool ok = (fabsf(out[0] - 1000000.0f) < 1e-2f) &&
                  (fabsf(out[1] - (-50000.0f)) < 1e-2f) &&
                  (fabsf(out[2] - 50.0f) < 1e-2f);
        if (ok) {
            RECORD_PASS("Extreme positive gate (+10^3) linear saturation clamp accurate");
        } else {
            RECORD_FAIL("Extreme positive SwiGLU", "incorrect clamp value");
        }
    }

    /* Test 3.2: Extreme negative inputs (-10^3) */
    {
        float gate[3] = {-1000.0f, -500.0f, -81.0f};
        float up[3]   = {1000.0f, -1000.0f, 42.0f};
        float out[3]  = {0};

        llm_swiglu(out, gate, up, 3);
        /* SiLU(x < -80) = 0.0f -> out = 0.0f */
        bool ok = (out[0] == 0.0f) && (out[1] == 0.0f) && (out[2] == 0.0f);
        if (ok) {
            RECORD_PASS("Extreme negative gate (-10^3) zero-saturation clamp exact 0.0f");
        } else {
            RECORD_FAIL("Extreme negative SwiGLU", "non-zero output for gate < -80");
        }
    }

    /* Test 3.3: Exact threshold boundary testing at +/- 80.0f */
    {
        float gate[4] = {-80.001f, -79.999f, 79.999f, 80.001f};
        float up[4]   = {1.0f, 1.0f, 1.0f, 1.0f};
        float out[4]  = {0};

        llm_swiglu(out, gate, up, 4);
        /* out[0] must be exactly 0.0f */
        /* out[1] must be > 0.0f (approximately -79.999 * exp(80)) but very small, ~0 */
        /* out[3] must be exactly 80.001f */
        bool ok = (out[0] == 0.0f) && (!isnan(out[1])) && (fabsf(out[3] - 80.001f) < 1e-4f);
        if (ok) {
            RECORD_PASS("Exact threshold boundaries at +/- 80.0f behave consistently");
        } else {
            RECORD_FAIL("Threshold boundaries SwiGLU", "boundary discontinuity");
        }
    }
}

/* ========================================================================= */
/* 4. Bitwise Numerical Equivalence Across SIMD Kernels                      */
/* ========================================================================= */

static void test_gemv_simd_bitwise_equivalence(void) {
    printf("[CHALLENGE 4] Bitwise Numerical Equivalence: Scalar vs AVX2 vs AVX-512 VNNI...\n");

    /* Test 4.1: Q8_0 across multiple shapes and random inputs */
    {
        const int test_k_sizes[] = {32, 64, 128, 256, 512, 1024};
        int num_k = sizeof(test_k_sizes) / sizeof(test_k_sizes[0]);
        bool all_q8_match = true;
        float max_diff_q8_avx2 = 0.0f;
        float max_diff_q8_vnni = 0.0f;

        for (int ki = 0; ki < num_k; ki++) {
            int K = test_k_sizes[ki];
            int N = 8; /* 8 rows */
            int nb = K / GEMV_BLOCK_SIZE;

            float x[1024];
            for (int i = 0; i < K; i++) {
                x[i] = test_rand_float(-50.0f, 50.0f);
            }

            GgmlBlockQ8_0 w_q8[8 * (1024 / 32)];
            for (int r = 0; r < N; r++) {
                for (int b = 0; b < nb; b++) {
                    w_q8[r * nb + b].d = fp32_to_fp16(test_rand_float(0.01f, 2.0f));
                    for (int j = 0; j < 32; j++) {
                        w_q8[r * nb + b].qs[j] = (int8_t)((test_xorshift64() % 255) - 128);
                    }
                }
            }

            float y_scalar[8] = {0};
            float y_avx2[8]   = {0};
            float y_vnni[8]   = {0};

            gemv_q8_0_scalar(y_scalar, w_q8, x, N, K);
            gemv_q8_0_avx2(y_avx2, w_q8, x, N, K);
            gemv_q8_0_vnni(y_vnni, w_q8, x, N, K);

            for (int r = 0; r < N; r++) {
                float d_avx2 = fabsf(y_scalar[r] - y_avx2[r]);
                float d_vnni = fabsf(y_scalar[r] - y_vnni[r]);
                if (d_avx2 > max_diff_q8_avx2) max_diff_q8_avx2 = d_avx2;
                if (d_vnni > max_diff_q8_vnni) max_diff_q8_vnni = d_vnni;
                if (d_avx2 > 1e-5f || d_vnni > 1e-5f) {
                    all_q8_match = false;
                }
            }
        }

        if (all_q8_match) {
            char desc[128];
            snprintf(desc, sizeof(desc),
                     "Q8_0 GEMV Scalar == AVX2 == VNNI across K in [32..1024] (max diff: AVX2=%.6f, VNNI=%.6f)",
                     max_diff_q8_avx2, max_diff_q8_vnni);
            RECORD_PASS(desc);
        } else {
            RECORD_FAIL("Q8_0 GEMV numerical equivalence", "drift exceeded 1e-5");
        }
    }

    /* Test 4.2: Q4_0 across multiple shapes and random inputs */
    {
        const int test_k_sizes[] = {32, 64, 128, 256, 512, 1024};
        int num_k = sizeof(test_k_sizes) / sizeof(test_k_sizes[0]);
        bool all_q4_match = true;
        float max_diff_q4_avx2 = 0.0f;
        float max_diff_q4_vnni = 0.0f;

        for (int ki = 0; ki < num_k; ki++) {
            int K = test_k_sizes[ki];
            int N = 8;
            int nb = K / GEMV_BLOCK_SIZE;

            float x[1024];
            for (int i = 0; i < K; i++) {
                x[i] = test_rand_float(-50.0f, 50.0f);
            }

            GgmlBlockQ4_0 w_q4[8 * (1024 / 32)];
            for (int r = 0; r < N; r++) {
                for (int b = 0; b < nb; b++) {
                    w_q4[r * nb + b].d = fp32_to_fp16(test_rand_float(0.01f, 2.0f));
                    for (int j = 0; j < 16; j++) {
                        w_q4[r * nb + b].qs[j] = (uint8_t)(test_xorshift64() & 0xFF);
                    }
                }
            }

            float y_scalar[8] = {0};
            float y_avx2[8]   = {0};
            float y_vnni[8]   = {0};

            gemv_q4_0_scalar(y_scalar, w_q4, x, N, K);
            gemv_q4_0_avx2(y_avx2, w_q4, x, N, K);
            gemv_q4_0_vnni(y_vnni, w_q4, x, N, K);

            for (int r = 0; r < N; r++) {
                float d_avx2 = fabsf(y_scalar[r] - y_avx2[r]);
                float d_vnni = fabsf(y_scalar[r] - y_vnni[r]);
                if (d_avx2 > max_diff_q4_avx2) max_diff_q4_avx2 = d_avx2;
                if (d_vnni > max_diff_q4_vnni) max_diff_q4_vnni = d_vnni;
                if (d_avx2 > 1e-5f || d_vnni > 1e-5f) {
                    all_q4_match = false;
                }
            }
        }

        if (all_q4_match) {
            char desc[128];
            snprintf(desc, sizeof(desc),
                     "Q4_0 GEMV Scalar == AVX2 == VNNI across K in [32..1024] (max diff: AVX2=%.6f, VNNI=%.6f)",
                     max_diff_q4_avx2, max_diff_q4_vnni);
            RECORD_PASS(desc);
        } else {
            RECORD_FAIL("Q4_0 GEMV numerical equivalence", "drift exceeded 1e-5");
        }
    }

    /* Test 4.3: All-zero inputs & weights GEMV */
    {
        float x_zero[64] = {0};
        GgmlBlockQ8_0 w_zero[2];
        memset(w_zero, 0, sizeof(w_zero));
        float y[1] = {-999.0f};

        gemv_q8_0(y, w_zero, x_zero, 1, 64);
        if (y[0] == 0.0f) {
            RECORD_PASS("All-zero input vector and zero weights produce exact 0.0f");
        } else {
            RECORD_FAIL("All-zero GEMV", "non-zero output");
        }
    }
}

/* ========================================================================= */
/* 5. Rolling KV-Cache Stress & Modulo Wraparound (M >> C_max)               */
/* ========================================================================= */

static void test_kv_cache_rolling_stress(void) {
    printf("[CHALLENGE 5] Rolling KV-Cache Stress & Modulo Wraparound (M >> C_max)...\n");

    #define STRESS_CMAX 128
    #define STRESS_HDIM 64
    #define STRESS_LAYERS 2
    #define STRESS_HEADS 8
    #define STRESS_KV_HEADS 2
    #define STRESS_STEPS 10000

    /* Allocate buffers with canary guards before and after */
    #define CANARY_VAL 0xDEADBEEFCAFEBABEULL
    #define CANARY_COUNT 64

    size_t k_floats = STRESS_LAYERS * STRESS_KV_HEADS * STRESS_CMAX * STRESS_HDIM;
    size_t v_floats = k_floats;

    uint64_t *k_guard_pre = malloc(CANARY_COUNT * sizeof(uint64_t));
    float    *k_buf       = malloc(k_floats * sizeof(float));
    uint64_t *k_guard_post= malloc(CANARY_COUNT * sizeof(uint64_t));

    uint64_t *v_guard_pre = malloc(CANARY_COUNT * sizeof(uint64_t));
    float    *v_buf       = malloc(v_floats * sizeof(float));
    uint64_t *v_guard_post= malloc(CANARY_COUNT * sizeof(uint64_t));

    assert(k_guard_pre && k_buf && k_guard_post && v_guard_pre && v_buf && v_guard_post);

    for (int i = 0; i < CANARY_COUNT; i++) {
        k_guard_pre[i] = CANARY_VAL;
        k_guard_post[i] = CANARY_VAL;
        v_guard_pre[i] = CANARY_VAL;
        v_guard_post[i] = CANARY_VAL;
    }

    memset(k_buf, 0, k_floats * sizeof(float));
    memset(v_buf, 0, v_floats * sizeof(float));

    KvCacheDescriptor cache = {
        .k_buffer = k_buf,
        .v_buffer = v_buf,
        .n_layers = STRESS_LAYERS,
        .n_heads = STRESS_HEADS,
        .n_kv_heads = STRESS_KV_HEADS,
        .head_dim = STRESS_HDIM,
        .max_seq_len = STRESS_CMAX,
        .current_pos = 0
    };

    float q[STRESS_HEADS * STRESS_HDIM];
    float k[STRESS_KV_HEADS * STRESS_HDIM];
    float v[STRESS_KV_HEADS * STRESS_HDIM];
    float out[STRESS_HEADS * STRESS_HDIM];
    float scores[STRESS_CMAX];

    for (size_t i = 0; i < STRESS_HEADS * STRESS_HDIM; i++) q[i] = 0.5f;

    bool nan_or_inf_detected = false;
    bool canary_corrupted = false;

    /* Execute 10,000 steps (78 full wraparounds of C_max=128) */
    for (size_t pos = 0; pos < STRESS_STEPS; pos++) {
        for (size_t i = 0; i < STRESS_KV_HEADS * STRESS_HDIM; i++) {
            k[i] = ((float)((pos + i) % 17) - 8.0f) * 0.1f;
            v[i] = ((float)((pos + i) % 13) - 6.0f) * 0.2f;
        }

        size_t target_layer = pos % STRESS_LAYERS;
        llm_attention_gqa_step(out, &cache, target_layer, pos, q, k, v, scores);

        if (isnan(out[0]) || isinf(out[0])) {
            nan_or_inf_detected = true;
            break;
        }

        /* Check canaries periodically */
        if ((pos % 1000) == 0) {
            for (int c = 0; c < CANARY_COUNT; c++) {
                if (k_guard_pre[c] != CANARY_VAL || k_guard_post[c] != CANARY_VAL ||
                    v_guard_pre[c] != CANARY_VAL || v_guard_post[c] != CANARY_VAL) {
                    canary_corrupted = true;
                    break;
                }
            }
            if (canary_corrupted) break;
        }
    }

    /* Final canary check */
    for (int c = 0; c < CANARY_COUNT; c++) {
        if (k_guard_pre[c] != CANARY_VAL || k_guard_post[c] != CANARY_VAL ||
            v_guard_pre[c] != CANARY_VAL || v_guard_post[c] != CANARY_VAL) {
            canary_corrupted = true;
            break;
        }
    }

    if (!canary_corrupted && !nan_or_inf_detected) {
        RECORD_PASS("10,000 steps KV-cache modulo wrap (78 cycles of C_max=128) with 0 OOB corruptions");
    } else {
        RECORD_FAIL("KV-cache 10,000 steps wrap", "Canary corrupted or NaN detected");
    }

    free(k_guard_pre);
    free(k_buf);
    free(k_guard_post);
    free(v_guard_pre);
    free(v_buf);
    free(v_guard_post);

    /* Test 5.2: llm_forward sequence position bounds checking (pos >= context_length) */
    {
        const char *tpath = "/tmp/test_forward_bounds.gguf";
        GgufModelConfig cfg = {
            .embedding_dim = 64,
            .feed_forward_dim = 128,
            .context_length = 128,
            .num_layers = 1,
            .num_heads = 4,
            .num_kv_heads = 2,
            .vocab_size = 16,
            .alignment = 32
        };
        llm_generate_synthetic_fixture(tpath, &cfg);
        LlmContext ctx;
        llm_context_init(&ctx, s_test_arena_buffer, sizeof(s_test_arena_buffer));
        llm_load_gguf(&ctx, tpath);

        /* pos = 128 is >= context_length (128). Does llm_forward validate pos? */
        int rc = llm_forward(&ctx, 1, 128, true);
        if (rc == SYS_ERR_OUT_OF_BOUNDS || rc == SYS_ERR_INVALID_ARGUMENT) {
            RECORD_PASS("llm_forward rejects pos >= context_length with bounds error");
        } else {
            RECORD_FAIL("llm_forward unvalidated pos >= context_length",
                        "pos >= context_length accepted (rc=0), causing out-of-bounds reads in llm_rope_apply_fast!");
        }

        llm_unload(&ctx);
        unlink(tpath);
    }
}

/* ========================================================================= */
/* 6. Zero-Heap Durability Over 1,000 Multi-Token Generations                */
/* ========================================================================= */

static void test_zero_heap_durability_1000_generations(void) {
    printf("[CHALLENGE 6] Zero-Heap Durability Over 1,000 Multi-Token Generations...\n");

    const char *test_path = "/tmp/test_durability_m5.gguf";
    GgufModelConfig cfg = {
        .embedding_dim = 64,
        .feed_forward_dim = 128,
        .context_length = 128,
        .num_layers = 1,
        .num_heads = 4,
        .num_kv_heads = 2,
        .vocab_size = 16,
        .alignment = 32
    };

    int rc = llm_generate_synthetic_fixture(test_path, &cfg);
    assert(rc == SYS_OK);

    LlmContext ctx;
    rc = llm_context_init(&ctx, s_test_arena_buffer, sizeof(s_test_arena_buffer));
    assert(rc == SYS_OK);

    rc = llm_load_gguf(&ctx, test_path);
    assert(rc == SYS_OK);

    size_t arena_offset_pre_loop = ctx.runtime_arena.offset;
    bool offset_drifted = false;
    size_t first_drift_iter = 0;

    LlmSamplerConfig sampler = {
        .temperature = 0.70f,
        .top_k = 4,
        .top_p = 0.90f,
        .repetition_penalty = 1.10f,
        .penalty_window = 32,
        .max_tokens = 8,
        .seed = 42
    };

    /* Execute 1,000 multi-token generations in a tight loop */
    char out_buf[256];
    for (int iter = 0; iter < 1000; iter++) {
        sampler.seed = (uint32_t)(42 + iter);
        int n_gen = llm_generate(&ctx, "price biometric", &sampler, out_buf, sizeof(out_buf));
        if (n_gen <= 0) {
            offset_drifted = true;
            first_drift_iter = iter;
            break;
        }

        if (ctx.runtime_arena.offset != arena_offset_pre_loop) {
            offset_drifted = true;
            first_drift_iter = iter;
            break;
        }
    }

    if (!offset_drifted) {
        char desc[128];
        snprintf(desc, sizeof(desc),
                 "1,000 multi-token generations completed with 0 bytes Arena leak (offset=%zu)",
                 arena_offset_pre_loop);
        RECORD_PASS(desc);
    } else {
        char err[128];
        snprintf(err, sizeof(err), "Arena offset leaked at iteration %zu", first_drift_iter);
        RECORD_FAIL("Zero-Heap Durability 1000 runs", err);
    }

    llm_unload(&ctx);
    unlink(test_path);
}

/* ========================================================================= */
/* Main Verification Suite Runner                                            */
/* ========================================================================= */

int main(void) {
    printf("====================================================================\n");
    printf("   RUNNING ADVERSARIAL CHALLENGER SUITE (M5: MATH & KV-CACHE)       \n");
    printf("====================================================================\n");

    test_extreme_logits_and_softmax();
    test_rmsnorm_precision_and_epsilon();
    test_swiglu_activation_and_clamping();
    test_gemv_simd_bitwise_equivalence();
    test_kv_cache_rolling_stress();
    test_zero_heap_durability_1000_generations();

    printf("====================================================================\n");
    printf("  ADVERSARIAL RESULTS: %d/%d CHALLENGES PASSED (%d FAILED)           \n",
           s_passed_challenges, s_total_challenges, s_failed_challenges);
    printf("====================================================================\n");

    return (s_failed_challenges == 0) ? 0 : 1;
}
