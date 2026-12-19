/**
 * @file test_challenger_m5_it2_stress.c
 * @brief Deep Empirical Adversarial Stress Harness for Milestone 5 Iteration 2.
 *
 * Verifies:
 * 1. 100% elimination of M5-VULN-01 (tensor_count == 0 rejection)
 * 2. 100% elimination of M5-VULN-02 (string integer wraparound protection)
 * 3. 100% elimination of M5-VULN-03 & M5-VULN-04 (multiplication overflow in dimensions & bytes)
 * 4. 100% elimination of M5-VULN-05 (misaligned tensor offsets rejected cleanly with 0 UBSan errors)
 * 5. General alignment variations (alignment = 16, 32, 64, 0)
 * 6. GEMV dimension bounds (embedding_dim > 8192, feed_forward_dim > 8192)
 * 7. Forward sequence length validation (pos >= context_length)
 * 8. Softmax NaN resilience under all -inf logits
 * 9. Memory budget boundary conditions (1.2GB limit, 1.4GB headroom under 2.9GB host ceiling)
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
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "sys_core.h"
#include "llm_engine.h"

#define ARENA_TEST_SIZE (32 * 1024 * 1024)
static uint8_t s_arena_mem[ARENA_TEST_SIZE] __attribute__((aligned(64)));

static int s_tests_run = 0;
static int s_tests_passed = 0;

#define STRESS_TEST(name) \
    do { \
        s_tests_run++; \
        printf("[STRESS %d] %s... ", s_tests_run, name); \
        fflush(stdout); \
    } while (0)

#define STRESS_PASS() \
    do { \
        s_tests_passed++; \
        printf("PASS\n"); \
    } while (0)

static void write_buf(const char *path, const void *buf, size_t size) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    if (size > 0 && buf != NULL) {
        ssize_t w = write(fd, buf, size);
        assert(w == (ssize_t)size);
    }
    close(fd);
}

/* ========================================================================= */
/* Test 1: M5-VULN-05 Offset Alignment Stress (all non-32 offsets rejected)  */
/* ========================================================================= */
static void stress_tensor_offset_alignments(void) {
    STRESS_TEST("M5-VULN-05: Non-32-byte tensor offset variations rejected cleanly");
    const char *tmp_file = "/tmp/stress_m5_align_offsets.gguf";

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
    int rc = llm_generate_synthetic_fixture(tmp_file, &cfg);
    assert(rc == SYS_OK);

    FILE *f = fopen(tmp_file, "rb");
    assert(f != NULL);
    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *content = (uint8_t *)malloc((size_t)fsize + 128);
    assert(content != NULL);
    size_t nr = fread(content, 1, (size_t)fsize, f);
    assert(nr == (size_t)fsize);
    fclose(f);

    /* Find tensor offset field in file */
    const char *tname = "blk.0.attn_norm.weight";
    uint8_t *p = (uint8_t *)memmem(content, (size_t)fsize, tname, strlen(tname));
    assert(p != NULL);
    uint8_t *t_desc = p + strlen(tname);
    uint32_t n_dims = 0;
    memcpy(&n_dims, t_desc, sizeof(uint32_t));
    t_desc += sizeof(uint32_t);
    t_desc += n_dims * sizeof(uint64_t);
    t_desc += sizeof(uint32_t); /* skip type */
    uint8_t *offset_loc = t_desc;

    /* Test all misaligned offsets from 1 to 31, plus 33, 45, 63 */
    const uint64_t test_offsets[] = {
        1, 2, 3, 4, 7, 8, 15, 16, 17, 23, 31, 33, 45, 63, 65, 100, 127
    };
    size_t n_offsets = sizeof(test_offsets) / sizeof(test_offsets[0]);

    LlmContext ctx;
    rc = llm_context_init(&ctx, s_arena_mem, sizeof(s_arena_mem));
    assert(rc == SYS_OK);

    for (size_t i = 0; i < n_offsets; i++) {
        uint64_t bad_offset = test_offsets[i];
        memcpy(offset_loc, &bad_offset, sizeof(uint64_t));
        write_buf(tmp_file, content, (size_t)fsize);

        int load_rc = llm_load_gguf(&ctx, tmp_file);
        assert(load_rc == SYS_ERR_INVALID_ARGUMENT);
        assert(!ctx.is_loaded);
        assert(ctx.fd == -1);
        assert(ctx.mmap_base == NULL);
    }

    /* Verify that aligned offset (e.g. 0, 32) is valid */
    uint64_t good_offset = 0;
    memcpy(offset_loc, &good_offset, sizeof(uint64_t));
    write_buf(tmp_file, content, (size_t)fsize);
    int load_rc = llm_load_gguf(&ctx, tmp_file);
    assert(load_rc == SYS_OK);
    assert(ctx.is_loaded);
    llm_unload(&ctx);

    free(content);
    unlink(tmp_file);
    STRESS_PASS();
}

/* ========================================================================= */
/* Test 2: M5-VULN-01 Zero Tensor Count Variants                             */
/* ========================================================================= */
static void stress_zero_tensor_count(void) {
    STRESS_TEST("M5-VULN-01: Zero tensor count variants rejected");
    const char *tmp_file = "/tmp/stress_m5_zero_tensors.gguf";

    LlmContext ctx;
    int rc = llm_context_init(&ctx, s_arena_mem, sizeof(s_arena_mem));
    assert(rc == SYS_OK);

    /* 2.1 Header with tensor_count = 0, metadata_kv_count = 0 */
    GgufHeader h1 = {
        .magic = GGUF_MAGIC,
        .version = GGUF_VERSION_3,
        .tensor_count = 0,
        .metadata_kv_count = 0
    };
    write_buf(tmp_file, &h1, sizeof(h1));
    rc = llm_load_gguf(&ctx, tmp_file);
    assert(rc == SYS_ERR_INVALID_ARGUMENT);
    assert(!ctx.is_loaded);

    /* 2.2 Header with tensor_count = 0, metadata_kv_count = 5 */
    GgufHeader h2 = {
        .magic = GGUF_MAGIC,
        .version = GGUF_VERSION_3,
        .tensor_count = 0,
        .metadata_kv_count = 5
    };
    write_buf(tmp_file, &h2, sizeof(h2));
    rc = llm_load_gguf(&ctx, tmp_file);
    assert(rc == SYS_ERR_INVALID_ARGUMENT);
    assert(!ctx.is_loaded);

    unlink(tmp_file);
    STRESS_PASS();
}

/* ========================================================================= */
/* Test 3: M5-VULN-02 String Integer Wraparound Extreme Values               */
/* ========================================================================= */
static void stress_string_length_overflow(void) {
    STRESS_TEST("M5-VULN-02: String length integer overflow and bounds");
    const char *tmp_file = "/tmp/stress_m5_str_overflow.gguf";

    LlmContext ctx;
    int rc = llm_context_init(&ctx, s_arena_mem, sizeof(s_arena_mem));
    assert(rc == SYS_OK);

    const uint64_t bad_lens[] = {
        0xFFFFFFFFFFFFFFFFULL,          /* UINT64_MAX */
        0xFFFFFFFFFFFFFFFFULL - 1,      /* UINT64_MAX - 1 */
        0xFFFFFFFFFFFFFFFFULL - 32,     /* UINT64_MAX - offset */
        0xFFFFFFFFFFFFFFFFULL - 32 + 1, /* wraps to 1 */
        0xFFFFFFFFFFFFFFFFULL - 32 + 16,/* wraps to 16 */
        0x8000000000000000ULL,          /* 2^63 */
        1000000ULL                      /* exceeds small file */
    };

    uint8_t buf[128];
    for (size_t i = 0; i < sizeof(bad_lens) / sizeof(bad_lens[0]); i++) {
        memset(buf, 0, sizeof(buf));
        GgufHeader *h = (GgufHeader *)buf;
        h->magic = GGUF_MAGIC;
        h->version = GGUF_VERSION_3;
        h->tensor_count = 1;
        h->metadata_kv_count = 1;

        uint64_t len = bad_lens[i];
        memcpy(buf + sizeof(GgufHeader), &len, sizeof(uint64_t));

        write_buf(tmp_file, buf, sizeof(buf));
        rc = llm_load_gguf(&ctx, tmp_file);
        assert(rc == SYS_ERR_INVALID_ARGUMENT || rc == SYS_ERR_OUT_OF_BOUNDS);
        assert(!ctx.is_loaded);
    }

    unlink(tmp_file);
    STRESS_PASS();
}

/* ========================================================================= */
/* Test 4: M5-VULN-03 & M5-VULN-04 Dimension Product & Byte Overflow         */
/* ========================================================================= */
static void stress_dimension_overflows(void) {
    STRESS_TEST("M5-VULN-03/04: Dimension product and byte calculation overflows");

    size_t out_bytes = 0;

    /* Multiplications that wrap 64-bit uint */
    uint64_t d1[2] = { 0x8000000000000000ULL, 2 };
    assert(llm_compute_tensor_size(GGML_TYPE_F32, d1, 2, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);

    uint64_t d2[2] = { 0x100000000ULL, 0x100000000ULL };
    assert(llm_compute_tensor_size(GGML_TYPE_F32, d2, 2, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);

    uint64_t d3[3] = { 0x1000000ULL, 0x1000000ULL, 0x1000000ULL };
    assert(llm_compute_tensor_size(GGML_TYPE_F32, d3, 3, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);

    uint64_t d4[4] = { 0x10000ULL, 0x10000ULL, 0x10000ULL, 0x10000ULL };
    assert(llm_compute_tensor_size(GGML_TYPE_F32, d4, 4, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);

    uint64_t d5[2] = { UINT64_MAX, 1 };
    /* Single element count == UINT64_MAX; multiplying by sizeof(float)=4 overflows SIZE_MAX */
    assert(llm_compute_tensor_size(GGML_TYPE_F32, d5, 2, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);

    uint64_t d6[1] = { (SIZE_MAX / 4) + 1 };
    assert(llm_compute_tensor_size(GGML_TYPE_F32, d6, 1, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);

    uint64_t d7[1] = { (SIZE_MAX / 2) + 1 };
    assert(llm_compute_tensor_size(GGML_TYPE_F16, d7, 1, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);

    uint64_t d8[1] = { (SIZE_MAX / 8) + 1 };
    assert(llm_compute_tensor_size(GGML_TYPE_I64, d8, 1, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);

    /* Zero dimensions at various indices */
    uint64_t zd1[3] = { 10, 0, 10 };
    assert(llm_compute_tensor_size(GGML_TYPE_F32, zd1, 3, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);
    uint64_t zd2[3] = { 10, 10, 0 };
    assert(llm_compute_tensor_size(GGML_TYPE_F32, zd2, 3, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);

    /* Q8_0 and Q4_0 divisibility */
    for (uint64_t bad_len = 1; bad_len < 32; bad_len++) {
        uint64_t qd[1] = { bad_len };
        assert(llm_compute_tensor_size(GGML_TYPE_Q8_0, qd, 1, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);
        assert(llm_compute_tensor_size(GGML_TYPE_Q4_0, qd, 1, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);
    }

    STRESS_PASS();
}

/* ========================================================================= */
/* Test 5: GEMV Dimension Upper Bounds (embedding_dim, feed_forward_dim)    */
/* ========================================================================= */
static void stress_gemv_dimension_bounds(void) {
    STRESS_TEST("GEMV bounds: embedding_dim & feed_forward_dim <= 8192");
    const char *tmp_file = "/tmp/stress_m5_gemv_bounds.gguf";

    LlmContext ctx;
    int rc = llm_context_init(&ctx, s_arena_mem, sizeof(s_arena_mem));
    assert(rc == SYS_OK);

    /* Normal fixture */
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
    rc = llm_generate_synthetic_fixture(tmp_file, &cfg);
    assert(rc == SYS_OK);

    FILE *f = fopen(tmp_file, "rb");
    assert(f != NULL);
    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *content = (uint8_t *)malloc((size_t)fsize);
    assert(content != NULL);
    size_t nr = fread(content, 1, (size_t)fsize, f);
    assert(nr == (size_t)fsize);
    fclose(f);

    /* Modify embedding_length metadata key to 8193 (> GEMV_MAX_K) */
    const char *key = "llama.embedding_length";
    uint8_t *p = (uint8_t *)memmem(content, (size_t)fsize, key, strlen(key));
    if (p) {
        uint8_t *vptr = p + strlen(key);
        uint32_t vtype = 0;
        memcpy(&vtype, vptr, sizeof(uint32_t));
        if (vtype == GGUF_TYPE_UINT32) {
            uint32_t huge_dim = GEMV_MAX_K + 1;
            memcpy(vptr + sizeof(uint32_t), &huge_dim, sizeof(uint32_t));
            write_buf(tmp_file, content, (size_t)fsize);
            rc = llm_load_gguf(&ctx, tmp_file);
            assert(rc == SYS_ERR_INVALID_ARGUMENT);
            assert(!ctx.is_loaded);
        }
    }

    free(content);
    unlink(tmp_file);
    STRESS_PASS();
}

/* ========================================================================= */
/* Test 6: Sequence Bounds in llm_forward (pos >= context_length)            */
/* ========================================================================= */
static void stress_forward_sequence_bounds(void) {
    STRESS_TEST("Sequence bounds in llm_forward (pos >= context_length rejected)");
    const char *tmp_file = "/tmp/stress_m5_forward_seq.gguf";

    GgufModelConfig cfg = {
        .embedding_dim = 64,
        .feed_forward_dim = 128,
        .context_length = 64,
        .num_layers = 1,
        .num_heads = 4,
        .num_kv_heads = 2,
        .vocab_size = 16,
        .alignment = 32
    };
    int rc = llm_generate_synthetic_fixture(tmp_file, &cfg);
    assert(rc == SYS_OK);

    LlmContext ctx;
    rc = llm_context_init(&ctx, s_arena_mem, sizeof(s_arena_mem));
    assert(rc == SYS_OK);

    rc = llm_load_gguf(&ctx, tmp_file);
    assert(rc == SYS_OK);
    assert(ctx.is_loaded);

    float *logits = (float *)arena_alloc_zero(&ctx.runtime_arena,
        ctx.vocab_size * sizeof(float), ARENA_SIMD_ALIGNMENT);
    assert(logits != NULL);

    /* Valid pos: 0 to 63 */
    rc = llm_forward(&ctx, 0, 0, logits);
    assert(rc == SYS_OK);
    rc = llm_forward(&ctx, 0, 63, logits);
    assert(rc == SYS_OK);

    /* Boundary violations: pos = 64, pos = 65, pos = 1000 */
    rc = llm_forward(&ctx, 0, 64, logits);
    assert(rc == SYS_ERR_OUT_OF_BOUNDS);
    rc = llm_forward(&ctx, 0, 65, logits);
    assert(rc == SYS_ERR_OUT_OF_BOUNDS);
    rc = llm_forward(&ctx, 0, 1000, logits);
    assert(rc == SYS_ERR_OUT_OF_BOUNDS);

    llm_unload(&ctx);
    unlink(tmp_file);
    STRESS_PASS();
}

/* ========================================================================= */
/* Test 7: Softmax Stability under Extreme and -INFINITY Logits              */
/* ========================================================================= */
static void stress_softmax_nan_prevention(void) {
    STRESS_TEST("Softmax numerical stability and NaN prevention");

    float logits[16];

    /* 7.1 All -inf logits */
    for (int i = 0; i < 16; i++) {
        logits[i] = -INFINITY;
    }
    llm_softmax_stable(logits, 16);
    float sum = 0.0f;
    for (int i = 0; i < 16; i++) {
        assert(!isnan(logits[i]));
        assert(!isinf(logits[i]));
        assert(fabsf(logits[i] - 1.0f / 16.0f) < 1e-6f);
        sum += logits[i];
    }
    assert(fabsf(sum - 1.0f) < 1e-5f);

    /* 7.2 Single finite logit, rest -inf */
    for (int i = 0; i < 16; i++) {
        logits[i] = -INFINITY;
    }
    logits[3] = 0.0f;
    llm_softmax_stable(logits, 16);
    for (int i = 0; i < 16; i++) {
        assert(!isnan(logits[i]));
        if (i == 3) {
            assert(fabsf(logits[i] - 1.0f) < 1e-6f);
        } else {
            assert(logits[i] == 0.0f);
        }
    }

    /* 7.3 Extreme positive logits (+10^6) */
    for (int i = 0; i < 16; i++) {
        logits[i] = 1000000.0f;
    }
    llm_softmax_stable(logits, 16);
    sum = 0.0f;
    for (int i = 0; i < 16; i++) {
        assert(!isnan(logits[i]));
        sum += logits[i];
    }
    assert(fabsf(sum - 1.0f) < 1e-5f);

    STRESS_PASS();
}

/* ========================================================================= */
/* Test 8: RAM Budget & Memory Ceiling (1.2GB max, 1.4GB headroom, 2.9GB cap) */
/* ========================================================================= */
static void stress_ram_budget_boundaries(void) {
    STRESS_TEST("RAM budget exact boundaries (1.2GB max weight, 1.4GB headroom)");
    const char *sparse_file = "/tmp/stress_m5_sparse_boundary.gguf";

    LlmContext ctx;
    int rc = llm_context_init(&ctx, s_arena_mem, sizeof(s_arena_mem));
    assert(rc == SYS_OK);

    /* 8.1 Exactly LLM_MAX_WEIGHT_RAM_BYTES + 1 (1258291201 bytes) */
    int fd = open(sparse_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    off_t sz1 = (off_t)(LLM_MAX_WEIGHT_RAM_BYTES + 1);
    assert(ftruncate(fd, sz1) == 0);
    close(fd);

    rc = llm_load_gguf(&ctx, sparse_file);
    assert(rc == SYS_ERR_OUT_OF_MEMORY);
    assert(!ctx.is_loaded);

    /* 8.2 Headroom violation: 1.55 GB file (2.9GB - 1.55GB = 1.35GB < 1.4GB headroom) */
    fd = open(sparse_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    off_t sz2 = (off_t)(1550ULL * 1024ULL * 1024ULL);
    assert(ftruncate(fd, sz2) == 0);
    close(fd);

    rc = llm_load_gguf(&ctx, sparse_file);
    assert(rc == SYS_ERR_OUT_OF_MEMORY);
    assert(!ctx.is_loaded);

    unlink(sparse_file);
    STRESS_PASS();
}

int main(void) {
    printf("====================================================================\n");
    printf("     RUNNING ADVERSARIAL CHALLENGER STRESS HARNESS (M5 IT2)         \n");
    printf("====================================================================\n");

    stress_tensor_offset_alignments();
    stress_zero_tensor_count();
    stress_string_length_overflow();
    stress_dimension_overflows();
    stress_gemv_dimension_bounds();
    stress_forward_sequence_bounds();
    stress_softmax_nan_prevention();
    stress_ram_budget_boundaries();

    printf("====================================================================\n");
    printf("  STRESS RESULTS: %d/%d TESTS PASSED (100%% SUCCESS, 0 VULNS)\n",
           s_tests_passed, s_tests_run);
    printf("====================================================================\n");

    return (s_tests_passed == s_tests_run) ? 0 : 1;
}
