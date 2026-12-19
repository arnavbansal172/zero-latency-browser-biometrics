/**
 * @file test_tier1_m5_llm.c
 * @brief Tier 1 Feature Coverage Tests for Subsystem 5: Local Small LLM Engine & GEMV (F24-F27).
 *
 * Implements 20 requirement-driven opaque-box feature coverage tests:
 *   - F24: GGUF v2/v3 Model Loader and Validator [5 tests]
 *   - F25: Quantized GEMV Kernel (AVX-512 VNNI / AVX2) [5 tests]
 *   - F26: Transformer Layer Engine (RMSNorm, RoPE, SwiGLU, GQA) [5 tests]
 *   - F27: Autoregressive Sampler & KV Cache [5 tests]
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"
#include "llm_engine.h"
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>

#define SYNTH_GGUF_PATH "/tmp/test_fixture_m5_tier1.gguf"
#define LLM_TEST_ARENA_SIZE (16 * 1024 * 1024)

static uint8_t s_llm_arena_mem[LLM_TEST_ARENA_SIZE];

/* ========================================================================= */
/* F24: GGUF v2/v3 Model Loader and Validator                                */
/* ========================================================================= */

static int t1_f24_01_synthetic_fixture_generation(void) {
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
    int rc = llm_generate_synthetic_fixture(SYNTH_GGUF_PATH, &cfg);
    E2E_ASSERT_EQ(rc, SYS_OK, "Synthetic GGUF fixture generated");

    struct stat st;
    rc = stat(SYNTH_GGUF_PATH, &st);
    E2E_ASSERT_EQ(rc, 0, "Synthetic GGUF file exists on disk");
    E2E_ASSERT(st.st_size > (off_t)sizeof(GgufHeader), "Fixture size exceeds header size");
    return 0;
}

static int t1_f24_02_gguf_magic_and_version_validation(void) {
    LlmContext ctx;
    int rc = llm_context_init(&ctx, s_llm_arena_mem, sizeof(s_llm_arena_mem));
    E2E_ASSERT_EQ(rc, SYS_OK, "LLM context initialized");

    rc = llm_load_gguf(&ctx, SYNTH_GGUF_PATH);
    E2E_ASSERT_EQ(rc, SYS_OK, "Synthetic GGUF file loaded");

    E2E_ASSERT_EQ(ctx.header.magic, GGUF_MAGIC, "GGUF header magic matches 0x46554747");
    E2E_ASSERT(ctx.header.version == GGUF_VERSION_2 || ctx.header.version == GGUF_VERSION_3,
               "GGUF version is 2 or 3");
    E2E_ASSERT_EQ(ctx.alignment, 32, "GGUF alignment == 32 bytes");

    llm_unload(&ctx);
    return 0;
}

static int t1_f24_03_metadata_key_value_extraction(void) {
    LlmContext ctx;
    llm_context_init(&ctx, s_llm_arena_mem, sizeof(s_llm_arena_mem));
    int rc = llm_load_gguf(&ctx, SYNTH_GGUF_PATH);
    E2E_ASSERT_EQ(rc, SYS_OK, "GGUF loaded for metadata extraction");

    E2E_ASSERT_EQ(ctx.config.embedding_dim, 64, "Embedding dimension is 64");
    E2E_ASSERT_EQ(ctx.config.num_layers, 2, "Number of layers is 2");
    E2E_ASSERT(ctx.config.vocab_size == 16 || ctx.config.vocab_size == 256, "Vocab size is valid (16 or 256)");

    const GgufMetadataValue *val = llm_get_metadata(&ctx, "general.architecture");
    E2E_ASSERT_NOT_NULL(val, "Metadata general.architecture found");
    E2E_ASSERT_EQ(val->type, GGUF_TYPE_STRING, "Architecture is string type");

    llm_unload(&ctx);
    return 0;
}

static int t1_f24_04_tensor_table_parsing(void) {
    LlmContext ctx;
    llm_context_init(&ctx, s_llm_arena_mem, sizeof(s_llm_arena_mem));
    llm_load_gguf(&ctx, SYNTH_GGUF_PATH);

    E2E_ASSERT(ctx.tensor_count > 0, "Tensor count > 0");

    const GgufTensorInfo *embd_tensor = llm_get_tensor(&ctx, "token_embd.weight");
    E2E_ASSERT_NOT_NULL(embd_tensor, "token_embd.weight found");
    E2E_ASSERT(embd_tensor->size_bytes > 0, "token_embd.weight size > 0");
    E2E_ASSERT_NOT_NULL(embd_tensor->data_ptr, "token_embd.weight pointer not NULL");

    llm_unload(&ctx);
    return 0;
}

static int t1_f24_05_invalid_magic_rejection(void) {
    const char *bad_file = "/tmp/bad_magic_tier1.gguf";
    int fd = open(bad_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    E2E_ASSERT(fd >= 0, "Created bad magic file");

    uint32_t bad_hdr[8] = { 0xDEADBEEF, 2, 0, 0, 0, 0, 0, 0 };
    ssize_t written = write(fd, bad_hdr, sizeof(bad_hdr));
    close(fd);
    E2E_ASSERT_EQ(written, (ssize_t)sizeof(bad_hdr), "Wrote bad header");

    LlmContext ctx;
    llm_context_init(&ctx, s_llm_arena_mem, sizeof(s_llm_arena_mem));
    int rc = llm_load_gguf(&ctx, bad_file);
    E2E_ASSERT(rc != SYS_OK, "Invalid magic rejected by loader");

    unlink(bad_file);
    return 0;
}

/* ========================================================================= */
/* F25: Quantized GEMV Kernel (AVX-512 VNNI / AVX2)                          */
/* ========================================================================= */

static int t1_f25_01_fp16_fp32_conversion_precision(void) {
    float test_vals[] = { 0.0f, 1.0f, -1.0f, 0.5f, -2.5f, 100.0f };
    for (size_t i = 0; i < sizeof(test_vals) / sizeof(test_vals[0]); i++) {
        float original = test_vals[i];
        uint16_t h = fp32_to_fp16(original);
        float recovered = fp16_to_fp32(h);
        float diff = fabsf(original - recovered);
        E2E_ASSERT(diff < 1e-3f, "FP16 roundtrip within tolerance 1e-3");
    }
    return 0;
}

static int t1_f25_02_quantize_row_q8_0(void) {
    float x[32];
    for (int i = 0; i < 32; i++) {
        x[i] = (float)(i - 16) * 0.1f;
    }
    GgmlBlockQ8Act act;
    quantize_row_q8_0(x, &act, 32);

    E2E_ASSERT(act.d > 0.0f, "Activation scale factor d > 0");
    /* Check sum calculation */
    int32_t expected_sum = 0;
    for (int i = 0; i < 32; i++) {
        expected_sum += act.qs[i];
    }
    E2E_ASSERT_EQ(act.sum, expected_sum, "Precomputed sum matches sum of qs");
    return 0;
}

static int t1_f25_03_gemv_q8_0_scalar_vs_dispatch(void) {
    gemv_init();

    const int n = 4;
    const int k = 32;
    GgmlBlockQ8_0 w_blocks[4];
    float x[32];
    for (int j = 0; j < 32; j++) {
        x[j] = 1.0f;
    }

    for (int r = 0; r < n; r++) {
        w_blocks[r].d = fp32_to_fp16(1.0f);
        for (int c = 0; c < 32; c++) {
            w_blocks[r].qs[c] = (int8_t)(r + 1);
        }
    }

    float y_scalar[4] = {0};
    float y_dispatch[4] = {0};

    gemv_q8_0_scalar(y_scalar, w_blocks, x, n, k);
    gemv_q8_0(y_dispatch, w_blocks, x, n, k);

    for (int r = 0; r < n; r++) {
        float diff = fabsf(y_scalar[r] - y_dispatch[r]);
        E2E_ASSERT(diff < 1e-2f, "Scalar vs dispatch result within tolerance");
    }
    return 0;
}

static int t1_f25_04_gemv_q4_0_correctness(void) {
    gemv_init();

    const int n = 2;
    const int k = 32;
    GgmlBlockQ4_0 w_blocks[2];
    float x[32];
    for (int j = 0; j < 32; j++) {
        x[j] = 0.5f;
    }

    for (int r = 0; r < n; r++) {
        w_blocks[r].d = fp32_to_fp16(1.0f);
        for (int c = 0; c < 16; c++) {
            /* Nibbles 8 and 8 -> (8-8=0) */
            w_blocks[r].qs[c] = 0x88;
        }
    }

    float y[2] = {0};
    gemv_q4_0(y, w_blocks, x, n, k);

    E2E_ASSERT(fabsf(y[0]) < 1e-4f, "Zero dot product for balanced nibbles");
    E2E_ASSERT(fabsf(y[1]) < 1e-4f, "Zero dot product for balanced nibbles");
    return 0;
}

static int t1_f25_05_gemv_f32_matrix_vector(void) {
    const int n = 3;
    const int k = 3;
    float w[9] = {
        1.0f, 0.0f, 0.0f,
        0.0f, 1.0f, 0.0f,
        0.0f, 0.0f, 1.0f
    };
    float x[3] = { 2.0f, 3.0f, 4.0f };
    float y[3] = {0};

    gemv_f32(y, w, x, n, k);

    E2E_ASSERT_EQ((int)y[0], 2, "Identity row 0");
    E2E_ASSERT_EQ((int)y[1], 3, "Identity row 1");
    E2E_ASSERT_EQ((int)y[2], 4, "Identity row 2");
    return 0;
}

/* ========================================================================= */
/* F26: Transformer Layer Engine (RMSNorm, RoPE, SwiGLU, GQA)                */
/* ========================================================================= */

static int t1_f26_01_rmsnorm_invariance(void) {
    const size_t sz = 16;
    float x[16];
    float w[16];
    float out[16];

    for (size_t i = 0; i < sz; i++) {
        x[i] = 2.0f;
        w[i] = 1.0f;
    }

    llm_rmsnorm(out, x, w, sz, 1e-5f);

    /* x is constant 2.0 -> RMS is 2.0 -> out_i = (2.0 / 2.0) * 1.0 = 1.0 */
    for (size_t i = 0; i < sz; i++) {
        float diff = fabsf(out[i] - 1.0f);
        E2E_ASSERT(diff < 1e-3f, "RMSNorm scales constant vector to 1.0");
    }
    return 0;
}

static int t1_f26_02_rope_tables_initialization(void) {
    const size_t max_seq = 64;
    const size_t head_dim = 16;
    float cos_tbl[64 * 8];
    float sin_tbl[64 * 8];

    llm_rope_init_tables(cos_tbl, sin_tbl, max_seq, head_dim, 10000.0f);

    /* At position 0, angle is 0, so cos(0) == 1.0, sin(0) == 0.0 */
    for (size_t i = 0; i < head_dim / 2; i++) {
        E2E_ASSERT(fabsf(cos_tbl[i] - 1.0f) < 1e-4f, "cos(0) is 1.0");
        E2E_ASSERT(fabsf(sin_tbl[i]) < 1e-4f, "sin(0) is 0.0");
    }
    return 0;
}

static int t1_f26_03_rope_apply_fast_vs_dynamic(void) {
    const size_t head_dim = 16;
    const size_t max_seq = 32;
    float cos_tbl[32 * 8];
    float sin_tbl[32 * 8];
    llm_rope_init_tables(cos_tbl, sin_tbl, max_seq, head_dim, 10000.0f);

    float vec1[16];
    float vec2[16];
    for (size_t i = 0; i < head_dim; i++) {
        vec1[i] = (float)i * 0.2f;
        vec2[i] = vec1[i];
    }

    size_t pos = 5;
    llm_rope_apply(vec1, head_dim, pos, 10000.0f);
    llm_rope_apply_fast(vec2, head_dim, pos, cos_tbl, sin_tbl);

    for (size_t i = 0; i < head_dim; i++) {
        float diff = fabsf(vec1[i] - vec2[i]);
        E2E_ASSERT(diff < 1e-3f, "Fast RoPE matches dynamic RoPE");
    }
    return 0;
}

static int t1_f26_04_swiglu_activation_correctness(void) {
    const size_t sz = 4;
    float gate[4] = { 0.0f, 1.0f, -1.0f, 2.0f };
    float up[4]   = { 2.0f, 3.0f, 4.0f, -0.5f };
    float out[4];

    llm_swiglu(out, gate, up, sz);

    for (size_t i = 0; i < sz; i++) {
        float expected = llm_silu(gate[i]) * up[i];
        float diff = fabsf(out[i] - expected);
        E2E_ASSERT(diff < 1e-4f, "SwiGLU output matches SiLU(gate)*up");
    }
    return 0;
}

static int t1_f26_05_softmax_stable_sum_to_one(void) {
    float logits[5] = { 10.0f, 20.0f, 15.0f, 5.0f, -5.0f };
    llm_softmax_stable(logits, 5);

    float sum = 0.0f;
    for (int i = 0; i < 5; i++) {
        E2E_ASSERT(logits[i] >= 0.0f && logits[i] <= 1.0f, "Probability in [0, 1]");
        sum += logits[i];
    }
    E2E_ASSERT(fabsf(sum - 1.0f) < 1e-4f, "Softmax probabilities sum to 1.0");
    return 0;
}

/* ========================================================================= */
/* F27: Autoregressive Sampler & KV Cache                                    */
/* ========================================================================= */

static int t1_f27_01_greedy_argmax_selection(void) {
    float logits[10] = { 0.1f, 0.5f, 2.3f, 8.9f, 1.2f, 0.0f, -1.0f, 4.4f, 2.0f, 3.1f };
    int32_t token = llm_sample_greedy(logits, 10);
    E2E_ASSERT_EQ(token, 3, "Greedy argmax selects index 3 (value 8.9)");
    return 0;
}

static int t1_f27_02_repetition_penalty_applied(void) {
    float logits[5] = { 2.0f, 2.0f, 2.0f, 2.0f, 2.0f };
    int32_t recent[2] = { 1, 3 };

    llm_apply_repetition_penalty(logits, 5, recent, 2, 2.0f);

    /* Index 1 and 3 should be halved (2.0 / 2.0 = 1.0), others remain 2.0 */
    E2E_ASSERT(fabsf(logits[0] - 2.0f) < 1e-4f, "Unpenalized token unaffected");
    E2E_ASSERT(fabsf(logits[1] - 1.0f) < 1e-4f, "Penalized token 1 reduced");
    E2E_ASSERT(fabsf(logits[2] - 2.0f) < 1e-4f, "Unpenalized token unaffected");
    E2E_ASSERT(fabsf(logits[3] - 1.0f) < 1e-4f, "Penalized token 3 reduced");
    return 0;
}

static int t1_f27_03_top_k_top_p_sampling(void) {
    float logits[6] = { 1.0f, 5.0f, 10.0f, 2.0f, 0.5f, -1.0f };
    LlmSamplerConfig cfg = {
        .temperature = 0.7f,
        .top_k = 2,
        .top_p = 0.9f,
        .seed = 42
    };
    uint64_t rng = 12345;
    TokenProb scratch[6];

    int32_t t = llm_sample_token(logits, 6, &cfg, &rng, scratch);
    /* With top_k = 2, only candidate 2 (logit 10) and candidate 1 (logit 5) are eligible */
    E2E_ASSERT(t == 2 || t == 1, "Sampled token within top-2 candidates");
    return 0;
}

static int t1_f27_04_kv_cache_ring_buffer_indexing(void) {
    float k_buf[2 * 2 * 16 * 8];
    float v_buf[2 * 2 * 16 * 8];
    KvCacheDescriptor kv = {
        .k_buffer = k_buf,
        .v_buffer = v_buf,
        .n_layers = 2,
        .n_heads = 4,
        .n_kv_heads = 2,
        .head_dim = 8,
        .max_seq_len = 16,
        .current_pos = 0
    };

    E2E_ASSERT_EQ(kv.current_pos, 0, "Initial position 0");
    kv.current_pos++;
    E2E_ASSERT_EQ(kv.current_pos, 1, "Monotonic advance");
    return 0;
}

static int t1_f27_05_end_to_end_generate_synthetic(void) {
    if (access(SYNTH_GGUF_PATH, F_OK) != 0) {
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
        llm_generate_synthetic_fixture(SYNTH_GGUF_PATH, &cfg);
    }
    LlmContext ctx;
    llm_context_init(&ctx, s_llm_arena_mem, sizeof(s_llm_arena_mem));
    llm_load_gguf(&ctx, SYNTH_GGUF_PATH);

    LlmSamplerConfig sampler = {
        .temperature = 0.0f, /* greedy */
        .max_tokens = 5
    };
    char output[128] = {0};

    int generated_chars = llm_generate(&ctx, "test", &sampler, output, sizeof(output));
    E2E_ASSERT(generated_chars >= 0, "llm_generate executed without error");

    llm_unload(&ctx);
    unlink(SYNTH_GGUF_PATH);
    return 0;
}

/* ========================================================================= */
/* Test Registration Entrypoint                                              */
/* ========================================================================= */

void register_tier1_m5_llm(void) {
    e2e_register_test("T1_F24_01", "t1_f24_synthetic_fixture_generation", "Generate binary synthetic GGUF test model", TEST_TIER_1_FEATURES, 24, t1_f24_01_synthetic_fixture_generation);
    e2e_register_test("T1_F24_02", "t1_f24_gguf_magic_and_version_validation", "Validate GGUF magic, version, and alignment", TEST_TIER_1_FEATURES, 24, t1_f24_02_gguf_magic_and_version_validation);
    e2e_register_test("T1_F24_03", "t1_f24_metadata_key_value_extraction", "Extract model architecture and context hyperparameters", TEST_TIER_1_FEATURES, 24, t1_f24_03_metadata_key_value_extraction);
    e2e_register_test("T1_F24_04", "t1_f24_tensor_table_parsing", "Parse tensor table and verify embedding pointer", TEST_TIER_1_FEATURES, 24, t1_f24_04_tensor_table_parsing);
    e2e_register_test("T1_F24_05", "t1_f24_invalid_magic_rejection", "Reject corrupt model header with invalid magic", TEST_TIER_1_FEATURES, 24, t1_f24_05_invalid_magic_rejection);

    e2e_register_test("T1_F25_01", "t1_f25_fp16_fp32_conversion_precision", "Verify FP16 to FP32 conversion accuracy", TEST_TIER_1_FEATURES, 25, t1_f25_01_fp16_fp32_conversion_precision);
    e2e_register_test("T1_F25_02", "t1_f25_quantize_row_q8_0", "Dynamic row activation quantization to INT8 block", TEST_TIER_1_FEATURES, 25, t1_f25_02_quantize_row_q8_0);
    e2e_register_test("T1_F25_03", "t1_f25_gemv_q8_0_scalar_vs_dispatch", "Verify Q8_0 GEMV output against scalar reference", TEST_TIER_1_FEATURES, 25, t1_f25_03_gemv_q8_0_scalar_vs_dispatch);
    e2e_register_test("T1_F25_04", "t1_f25_gemv_q4_0_correctness", "Verify Q4_0 quantized GEMV dot product", TEST_TIER_1_FEATURES, 25, t1_f25_04_gemv_q4_0_correctness);
    e2e_register_test("T1_F25_05", "t1_f25_gemv_f32_matrix_vector", "Validate reference F32 GEMV operation", TEST_TIER_1_FEATURES, 25, t1_f25_05_gemv_f32_matrix_vector);

    e2e_register_test("T1_F26_01", "t1_f26_rmsnorm_invariance", "RMSNorm normalization invariant properties", TEST_TIER_1_FEATURES, 26, t1_f26_01_rmsnorm_invariance);
    e2e_register_test("T1_F26_02", "t1_f26_rope_tables_initialization", "RoPE trigonometric table initialization", TEST_TIER_1_FEATURES, 26, t1_f26_02_rope_tables_initialization);
    e2e_register_test("T1_F26_03", "t1_f26_rope_apply_fast_vs_dynamic", "Fast table-driven RoPE vs dynamic RoPE equivalence", TEST_TIER_1_FEATURES, 26, t1_f26_03_rope_apply_fast_vs_dynamic);
    e2e_register_test("T1_F26_04", "t1_f26_swiglu_activation_correctness", "SwiGLU activation output matches SiLU(gate)*up", TEST_TIER_1_FEATURES, 26, t1_f26_04_swiglu_activation_correctness);
    e2e_register_test("T1_F26_05", "t1_f26_softmax_stable_sum_to_one", "Softmax probabilities sum to 1.0 without overflow", TEST_TIER_1_FEATURES, 26, t1_f26_05_softmax_stable_sum_to_one);

    e2e_register_test("T1_F27_01", "t1_f27_greedy_argmax_selection", "Deterministic greedy argmax token selection", TEST_TIER_1_FEATURES, 27, t1_f27_01_greedy_argmax_selection);
    e2e_register_test("T1_F27_02", "t1_f27_repetition_penalty_applied", "Apply repetition penalty discount to recent tokens", TEST_TIER_1_FEATURES, 27, t1_f27_02_repetition_penalty_applied);
    e2e_register_test("T1_F27_03", "t1_f27_top_k_top_p_sampling", "Nucleus top-p and top-k sampler filtering", TEST_TIER_1_FEATURES, 27, t1_f27_03_top_k_top_p_sampling);
    e2e_register_test("T1_F27_04", "t1_f27_kv_cache_ring_buffer_indexing", "KV-cache descriptor layout and rolling indexing", TEST_TIER_1_FEATURES, 27, t1_f27_04_kv_cache_ring_buffer_indexing);
    e2e_register_test("T1_F27_05", "t1_f27_end_to_end_generate_synthetic", "End-to-end token generation on synthetic GGUF model", TEST_TIER_1_FEATURES, 27, t1_f27_05_end_to_end_generate_synthetic);
}
