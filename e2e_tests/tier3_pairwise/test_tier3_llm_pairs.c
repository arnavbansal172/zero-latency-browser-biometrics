/**
 * @file test_tier3_llm_pairs.c
 * @brief Tier 3 Pairwise Combinatorial Tests: LLM & GEMV Inference Pairs (P29-P31).
 *
 * Implements 3 requirement-driven opaque-box cross-feature interaction tests:
 *   - P29: F24 GGUF Model Loader <-> F25 Hardware Quantized GEMV Kernel
 *   - P30: F25 Hardware Quantized GEMV Kernel <-> F26 Transformer Layer & Forward Pass
 *   - P31: F26 Transformer Layer & Forward Pass <-> F27 Autoregressive Token Sampler
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"
#include "llm_engine.h"
#include <unistd.h>
#include <math.h>

#define T3_LLM_FIXTURE_PATH "/tmp/t3_p_llm_fixture.gguf"
#define T3_LLM_ARENA_SIZE   (16 * 1024 * 1024)

static uint8_t s_t3_llm_arena[T3_LLM_ARENA_SIZE];

static int ensure_synthetic_fixture(void) {
    GgufModelConfig cfg = {
        .architecture = "llama",
        .alignment = 32,
        .context_length = 128,
        .embedding_dim = 64,
        .feed_forward_dim = 128,
        .num_layers = 2,
        .num_heads = 4,
        .num_kv_heads = 2,
        .head_dim = 16,
        .vocab_size = 256,
        .layer_norm_rms_eps = 1e-5f,
        .rope_freq_base = 10000.0f
    };
    return llm_generate_synthetic_fixture(T3_LLM_FIXTURE_PATH, &cfg);
}

static int t3_p29_gguf_and_gemv(void) {
    int rc = ensure_synthetic_fixture();
    E2E_ASSERT_EQ(rc, SYS_OK, "Synthetic fixture generated");

    LlmContext ctx;
    rc = llm_context_init(&ctx, s_t3_llm_arena, sizeof(s_t3_llm_arena));
    E2E_ASSERT_EQ(rc, SYS_OK, "LLM context initialized");

    rc = llm_load_gguf(&ctx, T3_LLM_FIXTURE_PATH);
    E2E_ASSERT_EQ(rc, SYS_OK, "GGUF model loaded");

    /* Lookup tensor and verify quantized block GEMV operation */
    const GgufTensorInfo *tensor = llm_get_tensor(&ctx, "token_embd.weight");
    E2E_ASSERT_NOT_NULL(tensor, "token_embd.weight located");
    E2E_ASSERT_NOT_NULL(tensor->data_ptr, "Tensor data mapped");

    /* Perform GEMV calculation using mapped weights */
    const int k = 64;
    const int n = 2;
    float x[64];
    for (int i = 0; i < k; i++) {
        x[i] = 1.0f;
    }
    float y[2] = {0};

    if (tensor->type == GGML_TYPE_Q8_0) {
        gemv_q8_0(y, tensor->data_ptr, x, n, k);
    } else if (tensor->type == GGML_TYPE_Q4_0) {
        gemv_q4_0(y, tensor->data_ptr, x, n, k);
    } else {
        gemv_f32(y, (const float *)tensor->data_ptr, x, n, k);
    }

    E2E_ASSERT(!isnan(y[0]) && !isinf(y[0]), "GEMV output row 0 is valid finite number");
    E2E_ASSERT(!isnan(y[1]) && !isinf(y[1]), "GEMV output row 1 is valid finite number");

    llm_unload(&ctx);
    unlink(T3_LLM_FIXTURE_PATH);
    return 0;
}

static int t3_p30_gemv_and_forward(void) {
    int rc = ensure_synthetic_fixture();
    E2E_ASSERT_EQ(rc, SYS_OK, "Synthetic fixture generated");

    LlmContext ctx;
    rc = llm_context_init(&ctx, s_t3_llm_arena, sizeof(s_t3_llm_arena));
    E2E_ASSERT_EQ(rc, SYS_OK, "Context init ok");

    rc = llm_load_gguf(&ctx, T3_LLM_FIXTURE_PATH);
    E2E_ASSERT_EQ(rc, SYS_OK, "GGUF loaded");

    /* Execute single forward pass step for token 42 at position 0 */
    rc = llm_forward(&ctx, 42, 0, true);
    E2E_ASSERT_EQ(rc, SYS_OK, "llm_forward executed cleanly");

    /* Verify logits produced without NaN */
    E2E_ASSERT_NOT_NULL(ctx.scratch.logits, "Logits buffer allocated");
    for (size_t i = 0; i < 16; i++) {
        E2E_ASSERT(!isnan(ctx.scratch.logits[i]), "Logit value not NaN");
    }

    llm_unload(&ctx);
    unlink(T3_LLM_FIXTURE_PATH);
    return 0;
}

static int t3_p31_forward_and_sampler(void) {
    int rc = ensure_synthetic_fixture();
    E2E_ASSERT_EQ(rc, SYS_OK, "Synthetic fixture generated");

    LlmContext ctx;
    rc = llm_context_init(&ctx, s_t3_llm_arena, sizeof(s_t3_llm_arena));
    E2E_ASSERT_EQ(rc, SYS_OK, "Context init ok");

    rc = llm_load_gguf(&ctx, T3_LLM_FIXTURE_PATH);
    E2E_ASSERT_EQ(rc, SYS_OK, "GGUF loaded");

    /* Execute forward step to compute logits */
    rc = llm_forward(&ctx, 10, 0, true);
    E2E_ASSERT_EQ(rc, SYS_OK, "Forward pass ok");

    /* Sample token from produced logits */
    int32_t token = llm_sample_greedy(ctx.scratch.logits, ctx.config.vocab_size);
    E2E_ASSERT(token >= 0 && (size_t)token < ctx.config.vocab_size,
               "Greedy sampler selected valid token within vocabulary bounds");

    /* Also sample with temperature / top-p */
    LlmSamplerConfig sc = {
        .temperature = 0.8f,
        .top_p = 0.9f,
        .top_k = 40,
        .repetition_penalty = 1.1f,
        .max_tokens = 1
    };
    uint64_t rng = 123456789ULL;
    TokenProb scratch_cand[256];
    int32_t token_stoch = llm_sample_token(ctx.scratch.logits, ctx.config.vocab_size, &sc, &rng, scratch_cand);
    E2E_ASSERT(token_stoch >= 0 && (size_t)token_stoch < ctx.config.vocab_size,
               "Stochastic sampler selected valid token within vocabulary bounds");

    llm_unload(&ctx);
    unlink(T3_LLM_FIXTURE_PATH);
    return 0;
}

void register_tier3_llm_pairs(void) {
    e2e_register_test("T3_P29", "GGUF Loader & GEMV Kernel",
                      "Mapped GGUF model weights fed into hardware quantized GEMV kernel",
                      TEST_TIER_3_PAIRWISE, 24, t3_p29_gguf_and_gemv);
    e2e_register_test("T3_P30", "GEMV Kernel & Forward Pass",
                      "GEMV projections feed RoPE and SwiGLU in single forward pass step",
                      TEST_TIER_3_PAIRWISE, 25, t3_p30_gemv_and_forward);
    e2e_register_test("T3_P31", "Forward Pass & Sampler",
                      "Forward pass logits fed to temperature/top-p autoregressive sampler",
                      TEST_TIER_3_PAIRWISE, 26, t3_p31_forward_and_sampler);
}
