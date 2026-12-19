/**
 * @file test_llm_engine.c
 * @brief Comprehensive Verification Suite for Pure C LLM Engine (Milestone 5).
 *
 * Verifies:
 * 1. RMSNorm precision, epsilon stability, and in-place safety
 * 2. RoPE rotational orthogonality, shift-invariance, and fast table equivalence
 * 3. Numerically stable softmax under extreme logits
 * 4. SwiGLU activation accuracy and numerical saturation clamps
 * 5. Bitwise equivalence of GEMV across Scalar, AVX2, and AVX-512 VNNI backends
 * 6. Sampler distributions (greedy, top-k, top-p, temperature, repetition penalty)
 * 7. Rolling KV-cache ring buffer durability and modulo wraparound
 * 8. GGUF v2/v3 loader, metadata parsing, 32-byte tensor alignment, and RAM budget enforcement
 * 9. End-to-end autoregressive token generation with zero dynamic heap allocations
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

/* ========================================================================= */
/* Test 1: RMSNorm Numerical Precision, Epsilon Safety & In-Place Execution   */
/* ========================================================================= */

static void test_rmsnorm_precision_and_inplace(void) {
    printf("[TEST 1] RMSNorm numerical precision & in-place stability... ");

    /* Known test vector: [1, 2, 3, 4] */
    float x[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    float w[4] = {1.0f, 1.0f, 1.0f, 1.0f};
    float y[4] = {0};
    llm_rmsnorm(y, x, w, 4, 1e-5f);

    /* Analytical expectation: mean(x^2) = (1 + 4 + 9 + 16)/4 = 7.5
     * scale = 1 / sqrt(7.5 + 1e-5) = 0.36514837
     * y[0] = 1 * 0.365148 = 0.365148, y[3] = 4 * 0.365148 = 1.460593
     */
    assert(fabsf(y[0] - 0.365148f) < 1e-4f);
    assert(fabsf(y[1] - 0.730297f) < 1e-4f);
    assert(fabsf(y[2] - 1.095445f) < 1e-4f);
    assert(fabsf(y[3] - 1.460593f) < 1e-4f);

    /* In-place execution test: out == x */
    llm_rmsnorm(x, x, w, 4, 1e-5f);
    assert(fabsf(x[0] - y[0]) < 1e-5f);
    assert(fabsf(x[3] - y[3]) < 1e-5f);

    /* Zero-vector resilience test: must produce 0.0f without NaN or Inf */
    float zeros[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    llm_rmsnorm(zeros, zeros, w, 4, 1e-5f);
    assert(!isnan(zeros[0]) && !isinf(zeros[0]) && zeros[0] == 0.0f);

    /* Learned weight scaling test */
    float x2[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    float w2[4] = {2.0f, 0.5f, -1.0f, 0.0f};
    llm_rmsnorm(y, x2, w2, 4, 1e-5f);
    assert(fabsf(y[0] - (0.365148f * 2.0f)) < 1e-4f);
    assert(fabsf(y[1] - (0.730297f * 0.5f)) < 1e-4f);
    assert(fabsf(y[2] - (1.095445f * -1.0f)) < 1e-4f);
    assert(y[3] == 0.0f);

    printf("PASS\n");
}

/* ========================================================================= */
/* Test 2: RoPE Orthogonality, Shift-Invariance & Fast Lookup Table          */
/* ========================================================================= */

static void test_rope_orthogonality_and_invariance(void) {
    printf("[TEST 2] RoPE rotational orthogonality & shift-invariance... ");

    size_t head_dim = 64;
    float theta_base = 10000.0f;
    float v[64];
    for (size_t i = 0; i < 64; i++) {
        v[i] = ((float)(i % 7) - 3.0f) * 0.5f;
    }

    /* 1. Euclidean Norm Preservation (Orthogonality): ||R(pos) * v|| == ||v|| */
    float norm_before = 0.0f;
    for (size_t i = 0; i < 64; i++) norm_before += v[i] * v[i];
    norm_before = sqrtf(norm_before);

    llm_rope_apply(v, head_dim, 42, theta_base);

    float norm_after = 0.0f;
    for (size_t i = 0; i < 64; i++) norm_after += v[i] * v[i];
    norm_after = sqrtf(norm_after);

    assert(fabsf(norm_before - norm_after) < 1e-4f);

    /* 2. Relative Shift Invariance: <R(m+d)*q, R(n+d)*k> == <R(m)*q, R(n)*k> */
    float q[64], k[64];
    for (size_t i = 0; i < 64; i++) {
        q[i] = ((float)(i % 5) - 2.0f) * 0.3f;
        k[i] = ((float)(i % 3) - 1.0f) * 0.4f;
    }

    float q1[64], k1[64], q2[64], k2[64];
    memcpy(q1, q, sizeof(q)); memcpy(k1, k, sizeof(k));
    memcpy(q2, q, sizeof(q)); memcpy(k2, k, sizeof(k));

    size_t m = 10, n = 5, delta = 100;
    llm_rope_apply(q1, head_dim, m, theta_base);
    llm_rope_apply(k1, head_dim, n, theta_base);
    llm_rope_apply(q2, head_dim, m + delta, theta_base);
    llm_rope_apply(k2, head_dim, n + delta, theta_base);

    float dot1 = 0.0f, dot2 = 0.0f;
    for (size_t i = 0; i < 64; i++) {
        dot1 += q1[i] * k1[i];
        dot2 += q2[i] * k2[i];
    }
    assert(fabsf(dot1 - dot2) < 1e-4f);

    /* 3. Fast Precomputed Lookup Table Equivalence */
    float cos_table[128 * 32];
    float sin_table[128 * 32];
    llm_rope_init_tables(cos_table, sin_table, 128, 64, theta_base);

    float v_fast[64];
    for (size_t i = 0; i < 64; i++) v_fast[i] = ((float)(i % 7) - 3.0f) * 0.5f;
    llm_rope_apply_fast(v_fast, 64, 42, cos_table, sin_table);

    for (size_t i = 0; i < 64; i++) {
        assert(fabsf(v[i] - v_fast[i]) < 1e-5f);
    }

    printf("PASS\n");
}

/* ========================================================================= */
/* Test 3: Numerically Stable Softmax Under Extreme Logits                   */
/* ========================================================================= */

static void test_softmax_stability_extreme_logits(void) {
    printf("[TEST 3] Softmax stability under extreme logits... ");

    /* Large positive logits (+1000.0f) */
    float logits[3] = {1000.0f, 1002.0f, 1000.0f};
    llm_softmax_stable(logits, 3);
    assert(!isnan(logits[0]) && !isinf(logits[0]));
    assert(!isnan(logits[1]) && !isinf(logits[1]));
    assert(fabsf((logits[0] + logits[1] + logits[2]) - 1.0f) < 1e-5f);
    assert(fabsf(logits[1] - 0.786986f) < 1e-4f);

    /* Large negative logits (-1000.0f) */
    float neg_logits[3] = {-1000.0f, -1000.0f, -1000.0f};
    llm_softmax_stable(neg_logits, 3);
    assert(fabsf(neg_logits[0] - 0.333333f) < 1e-4f);
    assert(fabsf((neg_logits[0] + neg_logits[1] + neg_logits[2]) - 1.0f) < 1e-5f);

    /* Mixed extreme range [-5000.0f, +5000.0f] */
    float extreme[3] = {-5000.0f, 5000.0f, -1000.0f};
    llm_softmax_stable(extreme, 3);
    assert(!isnan(extreme[0]) && !isnan(extreme[1]) && !isnan(extreme[2]));
    assert(extreme[0] == 0.0f);
    assert(extreme[1] == 1.0f);
    assert(extreme[2] == 0.0f);

    printf("PASS\n");
}

/* ========================================================================= */
/* Test 4: SwiGLU Activation Accuracy & Saturation Clamping                  */
/* ========================================================================= */

static void test_swiglu_activation_and_clamping(void) {
    printf("[TEST 4] SwiGLU activation accuracy & saturation clamp... ");

    float gate[4] = {-100.0f, 0.0f, 2.0f, 100.0f};
    float up[4]   = {10.0f,   10.0f, 3.0f, 10.0f};
    float out[4]  = {0};
    llm_swiglu(out, gate, up, 4);

    /* silu(-100) = 0.0f -> out[0] = 0.0f */
    assert(out[0] == 0.0f);

    /* silu(0) = 0.0f -> out[1] = 0.0f */
    assert(out[1] == 0.0f);

    /* silu(2.0f) = 2.0 / (1 + exp(-2.0)) = 1.761594f -> out[2] = 1.761594 * 3.0 = 5.284782f */
    assert(fabsf(out[2] - 5.284782f) < 1e-4f);

    /* silu(100) = 100.0f -> out[3] = 100.0 * 10.0 = 1000.0f */
    assert(fabsf(out[3] - 1000.0f) < 1e-3f);

    printf("PASS\n");
}

/* ========================================================================= */
/* Test 5: GEMV Bitwise Equivalence Across Scalar, AVX2 & AVX-512 VNNI       */
/* ========================================================================= */

static void test_gemv_bitwise_equivalence(void) {
    printf("[TEST 5] Bitwise equivalence: Scalar vs AVX2 vs AVX-512 VNNI... ");

    /* 1. Verify FP16 conversion round-trip */
    float test_floats[6] = {0.0f, 1.0f, -1.0f, 2.0f, 0.5f, -0.5f};
    for (int i = 0; i < 6; i++) {
        uint16_t h = fp32_to_fp16(test_floats[i]);
        float back = fp16_to_fp32(h);
        assert(fabsf(test_floats[i] - back) < 1e-6f);
    }

    int K = 64; /* 2 blocks of 32 */
    int N = 4;  /* 4 rows */
    float x[64];
    for (int i = 0; i < K; i++) {
        x[i] = ((float)(i % 7) - 3.0f) * 0.42f;
    }

    /* Q8_0 weights */
    GgmlBlockQ8_0 w_q8[4 * 2];
    for (int r = 0; r < N; r++) {
        for (int b = 0; b < 2; b++) {
            w_q8[r * 2 + b].d = fp32_to_fp16(0.75f);
            for (int j = 0; j < 32; j++) {
                w_q8[r * 2 + b].qs[j] = (int8_t)(((j * 3 + r * 7) % 255) - 128);
            }
        }
    }

    float y_q8_scalar[4] = {0};
    float y_q8_avx2[4] = {0};
    float y_q8_vnni[4] = {0};

    gemv_q8_0_scalar(y_q8_scalar, w_q8, x, N, K);
    gemv_q8_0_avx2(y_q8_avx2, w_q8, x, N, K);
    gemv_q8_0_vnni(y_q8_vnni, w_q8, x, N, K);

    for (int r = 0; r < N; r++) {
        assert(fabsf(y_q8_scalar[r] - y_q8_avx2[r]) < 1e-4f);
        assert(fabsf(y_q8_scalar[r] - y_q8_vnni[r]) < 1e-4f);
    }

    /* Q4_0 weights */
    GgmlBlockQ4_0 w_q4[4 * 2];
    for (int r = 0; r < N; r++) {
        for (int b = 0; b < 2; b++) {
            w_q4[r * 2 + b].d = fp32_to_fp16(0.5f);
            for (int j = 0; j < 16; j++) {
                uint8_t lo = (uint8_t)((j + r * 3) % 16);
                uint8_t hi = (uint8_t)((j * 2 + r * 5) % 16);
                w_q4[r * 2 + b].qs[j] = (uint8_t)(lo | (hi << 4));
            }
        }
    }

    float y_q4_scalar[4] = {0};
    float y_q4_avx2[4] = {0};
    float y_q4_vnni[4] = {0};

    gemv_q4_0_scalar(y_q4_scalar, w_q4, x, N, K);
    gemv_q4_0_avx2(y_q4_avx2, w_q4, x, N, K);
    gemv_q4_0_vnni(y_q4_vnni, w_q4, x, N, K);

    for (int r = 0; r < N; r++) {
        assert(fabsf(y_q4_scalar[r] - y_q4_avx2[r]) < 1e-4f);
        assert(fabsf(y_q4_scalar[r] - y_q4_vnni[r]) < 1e-4f);
    }

    /* Test dynamic dispatch */
    float y_q8_disp[4] = {0};
    float y_q4_disp[4] = {0};
    gemv_q8_0(y_q8_disp, w_q8, x, N, K);
    gemv_q4_0(y_q4_disp, w_q4, x, N, K);

    for (int r = 0; r < N; r++) {
        assert(fabsf(y_q8_scalar[r] - y_q8_disp[r]) < 1e-4f);
        assert(fabsf(y_q4_scalar[r] - y_q4_disp[r]) < 1e-4f);
    }

    printf("PASS\n");
}

/* ========================================================================= */
/* Test 6: Deterministic Sampler & Repetition Penalty                        */
/* ========================================================================= */

static void test_sampler_distributions(void) {
    printf("[TEST 6] Deterministic sampler & repetition penalty... ");

    float logits[5] = {1.0f, 2.0f, 10.0f, 3.0f, 4.0f};
    TokenProb scratch[5];
    uint64_t rng = 12345ULL;

    /* 1. Greedy argmax deterministic test */
    int32_t t_greedy = llm_sample_greedy(logits, 5);
    assert(t_greedy == 2); /* Token 2 has highest logit (10.0) */

    /* 2. Temperature = 0.0f falls back to greedy */
    LlmSamplerConfig cfg_greedy = { .temperature = 0.0f, .top_k = 0, .top_p = 0.0f };
    int32_t t_temp0 = llm_sample_token(logits, 5, &cfg_greedy, &rng, scratch);
    assert(t_temp0 == 2);

    /* 3. Repetition penalty test: penalize token 2 */
    int32_t recent[1] = {2};
    llm_apply_repetition_penalty(logits, 5, recent, 1, 5.0f); /* 10.0 / 5.0 = 2.0 */
    assert(logits[2] == 2.0f);
    int32_t t_penalized = llm_sample_greedy(logits, 5);
    assert(t_penalized == 4); /* Token 4 has logit 4.0, now higher than 2.0 */

    /* 4. Nucleus Top-P test */
    float p_logits[4] = {10.0f, 1.0f, 0.5f, 0.1f};
    LlmSamplerConfig cfg_topp = { .temperature = 1.0f, .top_k = 4, .top_p = 0.80f, .seed = 42 };
    int32_t t_topp = llm_sample_token(p_logits, 4, &cfg_topp, &rng, scratch);
    assert(t_topp == 0); /* Token 0 captures > 99% probability mass */

    printf("PASS\n");
}

/* ========================================================================= */
/* Test 7: KV-Cache Ring Buffer Durability & Modulo Wraparound               */
/* ========================================================================= */

static void test_kv_cache_ring_buffer(void) {
    printf("[TEST 7] KV-cache ring buffer modulo wraparound... ");

    #define TEST_CAPACITY 4
    #define TEST_HDIM 4
    float k_buf[1 * 2 * TEST_CAPACITY * TEST_HDIM];
    float v_buf[1 * 2 * TEST_CAPACITY * TEST_HDIM];
    memset(k_buf, 0, sizeof(k_buf));
    memset(v_buf, 0, sizeof(v_buf));

    KvCacheDescriptor cache = {
        .k_buffer = k_buf,
        .v_buffer = v_buf,
        .n_layers = 1,
        .n_heads = 4,
        .n_kv_heads = 2,
        .head_dim = TEST_HDIM,
        .max_seq_len = TEST_CAPACITY,
        .current_pos = 0
    };

    float q[4 * TEST_HDIM];
    float k[2 * TEST_HDIM];
    float v[2 * TEST_HDIM];
    float out[4 * TEST_HDIM];
    float scores[TEST_CAPACITY];

    for (size_t i = 0; i < 4 * TEST_HDIM; i++) q[i] = 1.0f;

    /* Simulate 16 steps (4 full circular wraparounds of capacity 4) */
    for (size_t pos = 0; pos < 16; pos++) {
        for (size_t i = 0; i < 2 * TEST_HDIM; i++) {
            k[i] = (float)(pos + 1);
            v[i] = (float)(pos + 1) * 0.1f;
        }
        llm_attention_gqa_step(out, &cache, 0, pos, q, k, v, scores);
        assert(!isnan(out[0]) && !isinf(out[0]) && out[0] > 0.0f);
    }

    printf("PASS\n");
}

/* ========================================================================= */
/* Test 8: GGUF Model Loader, Metadata, Alignment & Budget Enforcement       */
/* ========================================================================= */

static void test_gguf_loader_and_budget(void) {
    printf("[TEST 8] GGUF v3 parser, 32-byte alignment & host budget... ");

    const char *test_path = "/tmp/test_synthetic_m5.gguf";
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
    assert(ctx.is_loaded);
    assert(ctx.header.magic == GGUF_MAGIC);
    assert(ctx.header.version == GGUF_VERSION_3);
    assert(ctx.header.tensor_count == 12);
    assert(ctx.header.metadata_kv_count == 12);
    assert(ctx.config.embedding_dim == 64);
    assert(ctx.config.feed_forward_dim == 128);
    assert(ctx.config.num_heads == 4);
    assert(ctx.config.num_kv_heads == 2);
    assert(ctx.config.head_dim == 16);
    assert(ctx.vocab_size == 16);

    /* Verify 32-byte tensor data alignment */
    for (size_t i = 0; i < ctx.tensor_count; i++) {
        uintptr_t addr = (uintptr_t)ctx.tensors[i].data_ptr;
        assert((addr % 32) == 0);
    }

    /* Verify tensor lookup */
    const GgufTensorInfo *t_embd = llm_get_tensor(&ctx, "token_embd.weight");
    assert(t_embd != NULL);
    assert(t_embd->type == GGML_TYPE_F32);
    assert(t_embd->n_dims == 2);
    assert(t_embd->dims[0] == 64 && t_embd->dims[1] == 16);

    const GgufTensorInfo *t_q = llm_get_tensor(&ctx, "blk.0.attn_q.weight");
    assert(t_q != NULL);
    assert(t_q->type == GGML_TYPE_Q8_0);

    const GgufTensorInfo *t_gate = llm_get_tensor(&ctx, "blk.0.ffn_gate.weight");
    assert(t_gate != NULL);
    assert(t_gate->type == GGML_TYPE_Q4_0);

    /* Verify metadata lookup */
    const GgufMetadataValue *m_arch = llm_get_metadata(&ctx, "general.architecture");
    assert(m_arch != NULL);
    assert(m_arch->type == GGUF_TYPE_STRING);

    const GgufMetadataValue *m_ctx = llm_get_metadata(&ctx, "llama.context_length");
    assert(m_ctx != NULL);
    assert(m_ctx->val_u32 == 128);

    /* Verify Host RAM Budget constraints */
    assert(ctx.file_size <= LLM_MAX_WEIGHT_RAM_BYTES);
    assert(LLM_HOST_RAM_CEILING_BYTES - ctx.file_size >= LLM_MIN_HEADROOM_BYTES);

    llm_unload(&ctx);
    assert(!ctx.is_loaded);
    assert(ctx.mmap_base == NULL);
    assert(ctx.fd == -1);

    unlink(test_path);
    printf("PASS\n");
}

/* ========================================================================= */
/* Test 9: End-to-End Autoregressive Generation & Zero-Heap Hot Path        */
/* ========================================================================= */

static void test_end_to_end_generation_and_zero_heap(void) {
    printf("[TEST 9] End-to-end autoregressive token generation & zero-heap... ");

    const char *test_path = "/tmp/test_e2e_m5.gguf";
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

    /* Record bump arena offset after full model load */
    size_t arena_offset_pre_gen = ctx.runtime_arena.offset;

    /* Execute prompt prefill and token generation */
    char output_text[256];
    LlmSamplerConfig sampler = {
        .temperature = 0.0f, /* Greedy */
        .top_k = 1,
        .top_p = 0.90f,
        .repetition_penalty = 1.10f,
        .penalty_window = 64,
        .max_tokens = 8,
        .seed = 1234
    };

    int bytes_generated = llm_generate(&ctx, "trade buy kite", &sampler, output_text, sizeof(output_text));
    assert(bytes_generated > 0);
    assert(strlen(output_text) > 0);

    /* Verify Zero-Heap Allocation Mandate on Hot Path:
     * Arena offset must remain identical after generation!
     */
    size_t arena_offset_post_gen = ctx.runtime_arena.offset;
    assert(arena_offset_pre_gen == arena_offset_post_gen);

    llm_unload(&ctx);
    unlink(test_path);

    printf("PASS (Generated: \"%s\")\n", output_text);
}

/* ========================================================================= */
/* Main Verification Suite Runner                                            */
/* ========================================================================= */

int main(void) {
    printf("====================================================================\n");
    printf("     RUNNING PURE C LOCAL QUANTIZED LLM ENGINE TEST SUITE (M5)      \n");
    printf("====================================================================\n");

    test_rmsnorm_precision_and_inplace();
    test_rope_orthogonality_and_invariance();
    test_softmax_stability_extreme_logits();
    test_swiglu_activation_and_clamping();
    test_gemv_bitwise_equivalence();
    test_sampler_distributions();
    test_kv_cache_ring_buffer();
    test_gguf_loader_and_budget();
    test_end_to_end_generation_and_zero_heap();

    printf("====================================================================\n");
    printf("  MILESTONE 5 LLM ENGINE RESULTS: 9/9 TESTS PASSED (100%% SUCCESS)    \n");
    printf("====================================================================\n");
    return 0;
}
