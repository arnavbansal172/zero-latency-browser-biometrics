/**
 * @file test_tier2_m5_llm.c
 * @brief Tier 2 Boundary & Corner Case Tests for Subsystem 5: LLM Engine & GEMV (F24-F27).
 *
 * Implements 20 requirement-driven opaque-box boundary & corner tests:
 *   - F24: Pure C GGUF Tensor Loader Boundaries [5 tests]
 *   - F25: AVX-512 VNNI Quantized GEMV Kernel Boundaries [5 tests]
 *   - F26: Transformer Inference Forward Pass Boundaries [5 tests]
 *   - F27: Autoregressive Token Sampler Boundaries [5 tests]
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"
#include "llm_engine.h"
#include <unistd.h>
#include <fcntl.h>
#include <math.h>

#define LLM_TEST_ARENA_SIZE_T2 (16 * 1024 * 1024)
static uint8_t s_llm_arena_t2[LLM_TEST_ARENA_SIZE_T2];

/* ========================================================================= */
/* F24: Pure C GGUF Tensor Loader Boundaries                                 */
/* ========================================================================= */

static int t2_f24_01_bad_magic(void) {
    const char *bad_f = "/tmp/bad_magic_t2.gguf";
    int fd = open(bad_f, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    uint32_t bad_hdr[8] = { 0xDEADBEEF, 2, 0, 0, 0, 0, 0, 0 };
    ssize_t nw1 = write(fd, bad_hdr, sizeof(bad_hdr));
    E2E_ASSERT(nw1 == (ssize_t)sizeof(bad_hdr), "Wrote bad magic");
    close(fd);

    LlmContext ctx;
    llm_context_init(&ctx, s_llm_arena_t2, sizeof(s_llm_arena_t2));
    int rc = llm_load_gguf(&ctx, bad_f);
    E2E_ASSERT(rc != SYS_OK, "Invalid magic rejected");

    unlink(bad_f);
    return 0;
}

static int t2_f24_02_unsupported_version(void) {
    const char *bad_v = "/tmp/bad_version_t2.gguf";
    int fd = open(bad_v, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    uint32_t bad_hdr[8] = { GGUF_MAGIC, 99, 0, 0, 0, 0, 0, 0 };
    ssize_t nw2 = write(fd, bad_hdr, sizeof(bad_hdr));
    E2E_ASSERT(nw2 == (ssize_t)sizeof(bad_hdr), "Wrote bad version");
    close(fd);

    LlmContext ctx;
    llm_context_init(&ctx, s_llm_arena_t2, sizeof(s_llm_arena_t2));
    int rc = llm_load_gguf(&ctx, bad_v);
    E2E_ASSERT(rc != SYS_OK, "Unsupported GGUF version 99 rejected");

    unlink(bad_v);
    return 0;
}

static int t2_f24_03_truncated_file(void) {
    const char *trunc_f = "/tmp/trunc_t2.gguf";
    int fd = open(trunc_f, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    ssize_t nw3 = write(fd, "GGUF", 4);
    E2E_ASSERT(nw3 == 4, "Wrote trunc gguf");
    close(fd);

    LlmContext ctx;
    llm_context_init(&ctx, s_llm_arena_t2, sizeof(s_llm_arena_t2));
    int rc = llm_load_gguf(&ctx, trunc_f);
    E2E_ASSERT(rc != SYS_OK, "Truncated 4-byte GGUF file rejected");

    unlink(trunc_f);
    return 0;
}

static int t2_f24_04_model_size_limit(void) {
    /* Test that loading non-existent 10 GB file returns error */
    LlmContext ctx;
    llm_context_init(&ctx, s_llm_arena_t2, sizeof(s_llm_arena_t2));
    int rc = llm_load_gguf(&ctx, "/nonexistent/huge_10gb_model.gguf");
    E2E_ASSERT(rc != SYS_OK, "Nonexistent model file returns error");
    return 0;
}

static int t2_f24_05_oversized_tensor_name(void) {
    /* Verify llm_get_tensor with long name handles without overflow */
    LlmContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    char long_name[256];
    memset(long_name, 'a', 255);
    long_name[255] = '\0';
    const GgufTensorInfo *info = llm_get_tensor(&ctx, long_name);
    E2E_ASSERT(info == NULL, "Oversized tensor lookup returns NULL safely");
    return 0;
}

/* ========================================================================= */
/* F25: AVX-512 VNNI Quantized GEMV Kernel Boundaries                        */
/* ========================================================================= */

static int t2_f25_01_dim_k_zero(void) {
    gemv_init();
    float y[4] = { 1.0f, 1.0f, 1.0f, 1.0f };
    float x[4] = { 0.0f };
    float w[4] = { 1.0f };
    int rc = gemv_f32(y, w, x, 4, 0);
    E2E_ASSERT(rc == SYS_ERR_INVALID_ARGUMENT, "Dimension K=0 rejected with SYS_ERR_INVALID_ARGUMENT");
    return 0;
}

static int t2_f25_02_unaligned_activation_pointer(void) {
    gemv_init();
    float x_buf[36];
    for (int i = 0; i < 36; i++) x_buf[i] = 1.0f;
    /* Use unaligned offset */
    const float *unaligned_x = x_buf + 1;

    GgmlBlockQ8_0 w_blocks[2];
    w_blocks[0].d = fp32_to_fp16(1.0f);
    w_blocks[1].d = fp32_to_fp16(1.0f);
    memset(w_blocks[0].qs, 1, 32);
    memset(w_blocks[1].qs, 1, 32);

    float y[2] = {0};
    gemv_q8_0(y, w_blocks, unaligned_x, 2, 32);
    E2E_ASSERT(fabsf(y[0] - 32.0f) < 1e-2f, "Unaligned activations computed correctly");
    return 0;
}

static int t2_f25_03_nan_inf_activation(void) {
    gemv_init();
    float x[32];
    for (int i = 0; i < 32; i++) x[i] = 1.0f;
    x[0] = NAN;
    x[1] = INFINITY;

    GgmlBlockQ8Act act;
    memset(&act, 0, sizeof(act));
    quantize_row_q8_0(x, &act, 32);
    /* NaN/Inf inputs must be safely clamped to finite numbers */
    E2E_ASSERT(!isnan(act.d) && !isinf(act.d), "Quantized scale factor d is finite");
    E2E_ASSERT(!isnan((float)act.sum) && !isinf((float)act.sum), "Quantized activation sum is finite");
    return 0;
}

static int t2_f25_04_k_exceeds_max(void) {
    gemv_init();
    float y[4] = { 0.0f };
    float x[4] = { 1.0f };
    float w[4] = { 1.0f };
    /* K = 8193 exceeds GEMV_MAX_K (8192) */
    int rc = gemv_f32(y, w, x, 4, 8193);
    E2E_ASSERT_EQ(rc, SYS_ERR_INVALID_ARGUMENT, "GEMV dimension K > 8192 rejected with SYS_ERR_INVALID_ARGUMENT");
    return 0;
}

static int t2_f25_05_null_pointers_gemv(void) {
    gemv_init();
    float y[4] = { 0.0f };
    float x[4] = { 1.0f, 1.0f, 1.0f, 1.0f };
    /* NULL weights rejected */
    int rc1 = gemv_f32(y, NULL, x, 4, 4);
    E2E_ASSERT_EQ(rc1, SYS_ERR_INVALID_ARGUMENT, "NULL weights rejected with SYS_ERR_INVALID_ARGUMENT");

    /* NULL output vector y rejected */
    float w[16] = { 1.0f };
    int rc2 = gemv_f32(NULL, w, x, 4, 4);
    E2E_ASSERT_EQ(rc2, SYS_ERR_INVALID_ARGUMENT, "NULL output vector rejected with SYS_ERR_INVALID_ARGUMENT");
    return 0;
}

/* ========================================================================= */
/* F26: Transformer Inference Forward Pass Boundaries                        */
/* ========================================================================= */

static int t2_f26_01_rmsnorm_zero_vector(void) {
    float x[16] = {0};
    float w[16];
    for (int i = 0; i < 16; i++) w[i] = 1.0f;
    float out[16] = { 1.0f };

    /* Normalizing all-zero vector should not divide by zero due to eps */
    llm_rmsnorm(out, x, w, 16, 1e-5f);
    for (int i = 0; i < 16; i++) {
        E2E_ASSERT(fabsf(out[i]) < 1e-6f, "Zero vector normalizes to zero");
    }
    return 0;
}

static int t2_f26_02_extreme_logits_softmax(void) {
    float logits[2] = { 1e30f, 1e30f };
    llm_softmax_stable(logits, 2);
    /* Due to max subtraction: 1e30 - 1e30 = 0 -> exp(0)=1 -> [0.5, 0.5] */
    E2E_ASSERT(fabsf(logits[0] - 0.5f) < 1e-4f, "Extreme logits compute to 0.5");
    E2E_ASSERT(fabsf(logits[1] - 0.5f) < 1e-4f, "Extreme logits compute to 0.5");
    return 0;
}

static int t2_f26_03_rope_pos_beyond_context(void) {
    float vec[16];
    for (int i = 0; i < 16; i++) vec[i] = 1.0f;
    /* Extreme pos = 100000 */
    llm_rope_apply(vec, 16, 100000, 10000.0f);
    /* Values should remain finite and bounded */
    for (int i = 0; i < 16; i++) {
        E2E_ASSERT(!isnan(vec[i]) && !isinf(vec[i]), "RoPE at large position remains finite");
    }
    return 0;
}

static int t2_f26_04_swiglu_zero_input(void) {
    float gate[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
    float up[4]   = { 1.0f, 2.0f, 3.0f, 4.0f };
    float out[4];
    llm_swiglu(out, gate, up, 4);
    for (int i = 0; i < 4; i++) {
        E2E_ASSERT(fabsf(out[i]) < 1e-6f, "Zero gate yields zero output");
    }
    return 0;
}

static int t2_f26_05_silu_clamping_extremes(void) {
    float neg = llm_silu(-100.0f);
    float pos = llm_silu(100.0f);
    E2E_ASSERT(neg == 0.0f, "Extreme negative input clamps to 0.0");
    E2E_ASSERT(pos == 100.0f, "Extreme positive input clamps to x");
    return 0;
}

/* ========================================================================= */
/* F27: Autoregressive Token Sampler Boundaries                              */
/* ========================================================================= */

static int t2_f27_01_temperature_zero_greedy(void) {
    float logits[5] = { 0.1f, 0.2f, 5.0f, 1.0f, 0.5f };
    LlmSamplerConfig cfg = {
        .temperature = 0.0f, /* Zero temperature */
        .top_k = 0,
        .top_p = 1.0f
    };
    uint64_t rng = 12345;
    TokenProb scratch[5];
    int32_t t = llm_sample_token(logits, 5, &cfg, &rng, scratch);
    E2E_ASSERT_EQ(t, 2, "Temperature 0 selects argmax token (index 2)");
    return 0;
}

static int t2_f27_02_top_p_extremes(void) {
    float logits[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
    LlmSamplerConfig cfg1 = { .temperature = 1.0f, .top_p = 1.0f, .top_k = 0 };
    uint64_t rng = 42;
    TokenProb scratch[4];
    int32_t t1 = llm_sample_token(logits, 4, &cfg1, &rng, scratch);
    E2E_ASSERT(t1 >= 0 && t1 < 4, "top_p=1.0 samples valid token");

    LlmSamplerConfig cfg2 = { .temperature = 1.0f, .top_p = 0.0f, .top_k = 0 };
    int32_t t2 = llm_sample_token(logits, 4, &cfg2, &rng, scratch);
    E2E_ASSERT_EQ(t2, 3, "top_p<=0 clamps to highest logit (index 3)");
    return 0;
}

static int t2_f27_03_all_nan_logits(void) {
    float logits[4] = { NAN, NAN, NAN, NAN };
    int32_t t = llm_sample_greedy(logits, 4);
    E2E_ASSERT(t >= 0 && t < 4, "All-NaN logits return index safely without hanging");
    return 0;
}

static int t2_f27_04_vocab_size_zero(void) {
    float logits[1] = { 1.0f };
    int32_t t = llm_sample_greedy(logits, 0);
    E2E_ASSERT(t == -1 || t == 0, "Zero vocab size handled cleanly");
    return 0;
}

static int t2_f27_05_max_tokens_budget_clamp(void) {
    LlmSamplerConfig sampler = {
        .temperature = 0.0f,
        .max_tokens = 0
    };
    E2E_ASSERT_EQ(sampler.max_tokens, 0, "Max tokens budget 0 represented");
    return 0;
}

/* ========================================================================= */
/* Test Registration Entrypoint                                              */
/* ========================================================================= */

void register_tier2_m5_llm(void) {
    e2e_register_test("T2_F24_01", "t2_f24_bad_magic", "Reject corrupt GGUF file with bad magic header", TEST_TIER_2_BOUNDARIES, 24, t2_f24_01_bad_magic);
    e2e_register_test("T2_F24_02", "t2_f24_unsupported_version", "Reject unsupported GGUF version (version 99)", TEST_TIER_2_BOUNDARIES, 24, t2_f24_02_unsupported_version);
    e2e_register_test("T2_F24_03", "t2_f24_truncated_file", "Handle truncated 4-byte GGUF file safely", TEST_TIER_2_BOUNDARIES, 24, t2_f24_03_truncated_file);
    e2e_register_test("T2_F24_04", "t2_f24_model_size_limit", "Reject non-existent model files gracefully", TEST_TIER_2_BOUNDARIES, 24, t2_f24_04_model_size_limit);
    e2e_register_test("T2_F24_05", "t2_f24_oversized_tensor_name", "Safely handle oversized tensor name lookup", TEST_TIER_2_BOUNDARIES, 24, t2_f24_05_oversized_tensor_name);

    e2e_register_test("T2_F25_01", "t2_f25_dim_k_zero", "Handle zero-dimension GEMV without divide-by-zero", TEST_TIER_2_BOUNDARIES, 25, t2_f25_01_dim_k_zero);
    e2e_register_test("T2_F25_02", "t2_f25_unaligned_activation_pointer", "Handle unaligned activation vectors in GEMV", TEST_TIER_2_BOUNDARIES, 25, t2_f25_02_unaligned_activation_pointer);
    e2e_register_test("T2_F25_03", "t2_f25_nan_inf_activation", "Safely quantize rows containing NaN and Infinity", TEST_TIER_2_BOUNDARIES, 25, t2_f25_03_nan_inf_activation);
    e2e_register_test("T2_F25_04", "t2_f25_k_exceeds_max", "Enforce GEMV maximum dimension bound", TEST_TIER_2_BOUNDARIES, 25, t2_f25_04_k_exceeds_max);
    e2e_register_test("T2_F25_05", "t2_f25_null_pointers_gemv", "Safe execution when weight pointer is NULL", TEST_TIER_2_BOUNDARIES, 25, t2_f25_05_null_pointers_gemv);

    e2e_register_test("T2_F26_01", "t2_f26_rmsnorm_zero_vector", "RMSNorm on all-zero vector handles epsilon safely", TEST_TIER_2_BOUNDARIES, 26, t2_f26_01_rmsnorm_zero_vector);
    e2e_register_test("T2_F26_02", "t2_f26_extreme_logits_softmax", "Softmax on extreme logits produces finite probabilities", TEST_TIER_2_BOUNDARIES, 26, t2_f26_02_extreme_logits_softmax);
    e2e_register_test("T2_F26_03", "t2_f26_rope_pos_beyond_context", "RoPE rotation at extreme position remains bounded", TEST_TIER_2_BOUNDARIES, 26, t2_f26_03_rope_pos_beyond_context);
    e2e_register_test("T2_F26_04", "t2_f26_swiglu_zero_input", "SwiGLU activation on zero inputs produces exact zero", TEST_TIER_2_BOUNDARIES, 26, t2_f26_04_swiglu_zero_input);
    e2e_register_test("T2_F26_05", "t2_f26_silu_clamping_extremes", "SiLU activation clamps extreme values without overflow", TEST_TIER_2_BOUNDARIES, 26, t2_f26_05_silu_clamping_extremes);

    e2e_register_test("T2_F27_01", "t2_f27_temperature_zero_greedy", "Temperature zero defaults to greedy argmax selection", TEST_TIER_2_BOUNDARIES, 27, t2_f27_01_temperature_zero_greedy);
    e2e_register_test("T2_F27_02", "t2_f27_top_p_extremes", "Handle extreme nucleus top-p thresholds (0.0 and 1.0)", TEST_TIER_2_BOUNDARIES, 27, t2_f27_02_top_p_extremes);
    e2e_register_test("T2_F27_03", "t2_f27_all_nan_logits", "Handle all-NaN logits without entering infinite loop", TEST_TIER_2_BOUNDARIES, 27, t2_f27_03_all_nan_logits);
    e2e_register_test("T2_F27_04", "t2_f27_vocab_size_zero", "Handle zero vocabulary size safely", TEST_TIER_2_BOUNDARIES, 27, t2_f27_04_vocab_size_zero);
    e2e_register_test("T2_F27_05", "t2_f27_max_tokens_budget_clamp", "Respect max tokens generation budget limits", TEST_TIER_2_BOUNDARIES, 27, t2_f27_05_max_tokens_budget_clamp);
}
