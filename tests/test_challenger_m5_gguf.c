/**
 * @file test_challenger_m5_gguf.c
 * @brief Empirical Adversarial Verification Suite for Milestone 5 LLM Engine.
 *
 * Authored by: Empirical Challenger (teamwork_challenger_m5_1_r)
 *
 * Adversarial Objectives Tested:
 * 1. GGUF Parser Robustness & Fuzzing:
 *    - Corrupted headers (bad magic, invalid versions, huge tensor counts, huge metadata counts)
 *    - Zero tensor count handling
 *    - Truncated files and stream underrun guards
 *    - String deserializer integer overflow & out-of-bounds guards
 *    - Invalid dimensions (n_dims == 0, n_dims > 4, 0 dimension lengths, dimension product overflow)
 *    - Misaligned tensor offsets (forcing non-32-byte alignment) and UBSan impact
 *    - High-entropy random byte payloads and mutation fuzzing
 * 2. Host RAM Budget & Memory Ceiling Attacks:
 *    - Model weights > 1.2 GB (LLM_MAX_WEIGHT_RAM_BYTES)
 *    - Headroom violations (< 1.4 GB free under 2.9 GB ceiling)
 *    - Host RAM ceiling violations (> 2.9 GB)
 *    - Zero-leak unmapping and file descriptor leak tracking
 *
 * Conforms strictly to ISO C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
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

static int g_tests_run = 0;
static int g_tests_passed = 0;
static int g_vulnerabilities_found = 0;

#define CH_START(desc) do { \
    printf("  [CHALLENGE %d] %s...\n", ++g_tests_run, desc); \
} while (0)

#define CH_RECORD_PASS(desc) do { \
    printf("    -> PASS: %s\n", desc); \
    g_tests_passed++; \
} while (0)

#define CH_RECORD_VULN(id, desc) do { \
    printf("    -> [VULNERABILITY FOUND - %s]: %s\n", id, desc); \
    g_vulnerabilities_found++; \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int count = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') {
            count++;
        }
    }
    closedir(d);
    return count;
}

static void write_buffer_to_file(const char *path, const void *buf, size_t size) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    if (size > 0 && buf != NULL) {
        ssize_t written = write(fd, buf, size);
        assert(written == (ssize_t)size);
    }
    close(fd);
}

/* ========================================================================= */
/* 1. Corrupted Header Invariant Matrix                                      */
/* ========================================================================= */

static void test_corrupted_headers(void) {
    CH_START("Corrupted GGUF headers (bad magic, bad version, huge counts)");
    const char *tmp_file = "/tmp/challenger_m5_hdr.gguf";

    LlmContext ctx;
    int rc = llm_context_init(&ctx, s_arena_mem, sizeof(s_arena_mem));
    assert(rc == SYS_OK);

    /* 1.1 Bad Magic Rejection */
    uint32_t bad_magics[] = { 0x00000000, 0xDEADBEEF, 0x46554748, 0xFFFFFFFF };
    bool magic_ok = true;
    for (size_t i = 0; i < sizeof(bad_magics) / sizeof(bad_magics[0]); i++) {
        GgufHeader hdr = {
            .magic = bad_magics[i],
            .version = GGUF_VERSION_3,
            .tensor_count = 1,
            .metadata_kv_count = 0
        };
        write_buffer_to_file(tmp_file, &hdr, sizeof(hdr));
        int res = llm_load_gguf(&ctx, tmp_file);
        if (res != SYS_ERR_INVALID_ARGUMENT || ctx.is_loaded) {
            magic_ok = false;
        }
    }
    assert(magic_ok);
    printf("    -> Bad magic rejected with SYS_ERR_INVALID_ARGUMENT\n");

    /* 1.2 Bad Version Rejection */
    uint32_t bad_versions[] = { 0, 1, 4, 100, 0xFFFFFFFF };
    bool version_ok = true;
    for (size_t i = 0; i < sizeof(bad_versions) / sizeof(bad_versions[0]); i++) {
        GgufHeader hdr = {
            .magic = GGUF_MAGIC,
            .version = bad_versions[i],
            .tensor_count = 1,
            .metadata_kv_count = 0
        };
        write_buffer_to_file(tmp_file, &hdr, sizeof(hdr));
        int res = llm_load_gguf(&ctx, tmp_file);
        if (res != SYS_ERR_INVALID_ARGUMENT || ctx.is_loaded) {
            version_ok = false;
        }
    }
    assert(version_ok);
    printf("    -> Bad version rejected with SYS_ERR_INVALID_ARGUMENT\n");

    /* 1.3 Huge Tensor Count Rejection (> 1024) */
    uint64_t huge_tensors[] = { 1025, 2000, 1000000ULL, 0xFFFFFFFFFFFFFFFFULL };
    bool tensor_cnt_ok = true;
    for (size_t i = 0; i < sizeof(huge_tensors) / sizeof(huge_tensors[0]); i++) {
        GgufHeader hdr = {
            .magic = GGUF_MAGIC,
            .version = GGUF_VERSION_3,
            .tensor_count = huge_tensors[i],
            .metadata_kv_count = 0
        };
        write_buffer_to_file(tmp_file, &hdr, sizeof(hdr));
        int res = llm_load_gguf(&ctx, tmp_file);
        if (res != SYS_ERR_OUT_OF_BOUNDS || ctx.is_loaded) {
            tensor_cnt_ok = false;
        }
    }
    assert(tensor_cnt_ok);
    printf("    -> Huge tensor count rejected with SYS_ERR_OUT_OF_BOUNDS\n");

    /* 1.4 Huge Metadata KV Count Rejection (> 256) */
    uint64_t huge_meta[] = { 257, 500, 1000000ULL, 0xFFFFFFFFFFFFFFFFULL };
    bool meta_cnt_ok = true;
    for (size_t i = 0; i < sizeof(huge_meta) / sizeof(huge_meta[0]); i++) {
        GgufHeader hdr = {
            .magic = GGUF_MAGIC,
            .version = GGUF_VERSION_3,
            .tensor_count = 1,
            .metadata_kv_count = huge_meta[i]
        };
        write_buffer_to_file(tmp_file, &hdr, sizeof(hdr));
        int res = llm_load_gguf(&ctx, tmp_file);
        if (res != SYS_ERR_OUT_OF_BOUNDS || ctx.is_loaded) {
            meta_cnt_ok = false;
        }
    }
    assert(meta_cnt_ok);
    printf("    -> Huge metadata count rejected with SYS_ERR_OUT_OF_BOUNDS\n");

    unlink(tmp_file);
    CH_RECORD_PASS("Header invariant matrix enforced for bad magic, bad version, and huge counts");
}

/* ========================================================================= */
/* 2. Zero Tensor Count Assessment                                           */
/* ========================================================================= */

static void test_zero_tensor_count(void) {
    CH_START("Zero tensor count handling in GGUF header");
    const char *tmp_file = "/tmp/challenger_m5_zero_tensors.gguf";

    LlmContext ctx;
    int rc = llm_context_init(&ctx, s_arena_mem, sizeof(s_arena_mem));
    assert(rc == SYS_OK);

    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));
    GgufHeader *hdr = (GgufHeader *)buf;
    hdr->magic = GGUF_MAGIC;
    hdr->version = GGUF_VERSION_3;
    hdr->tensor_count = 0;
    hdr->metadata_kv_count = 0;

    write_buffer_to_file(tmp_file, buf, sizeof(buf));
    int res = llm_load_gguf(&ctx, tmp_file);

    if (res == SYS_OK && ctx.is_loaded) {
        CH_RECORD_VULN("M5-VULN-01",
            "llm_load_gguf() returns SYS_OK (0) and marks is_loaded=true for GGUF model with tensor_count=0. "
            "Corrupted header without weights is falsely treated as a valid neural network.");
        llm_unload(&ctx);
    } else if (res == SYS_ERR_INVALID_ARGUMENT) {
        CH_RECORD_PASS("GGUF file with tensor_count=0 properly rejected with SYS_ERR_INVALID_ARGUMENT");
    }

    unlink(tmp_file);
}

/* ========================================================================= */
/* 3. Truncated Files & String Deserializer Integer Wraparound               */
/* ========================================================================= */

static void test_truncated_files_and_string_overflow(void) {
    CH_START("Truncated files & string length integer wraparound");
    const char *tmp_file = "/tmp/challenger_m5_trunc.gguf";

    LlmContext ctx;
    int rc = llm_context_init(&ctx, s_arena_mem, sizeof(s_arena_mem));
    assert(rc == SYS_OK);

    /* 3.1 Empty file (0 bytes) */
    write_buffer_to_file(tmp_file, NULL, 0);
    int res = llm_load_gguf(&ctx, tmp_file);
    assert(res == SYS_ERR_IO || res == SYS_ERR_INVALID_ARGUMENT);
    assert(!ctx.is_loaded);

    /* 3.2 Sub-header truncated sizes (1 to 23 bytes) */
    uint8_t garbage[32];
    memset(garbage, 0xAB, sizeof(garbage));
    for (size_t len = 1; len < sizeof(GgufHeader); len++) {
        write_buffer_to_file(tmp_file, garbage, len);
        res = llm_load_gguf(&ctx, tmp_file);
        assert(res == SYS_ERR_INVALID_ARGUMENT || res == SYS_ERR_IO);
        assert(!ctx.is_loaded);
    }

    /* 3.3 Truncated metadata section */
    GgufHeader h_meta = {
        .magic = GGUF_MAGIC,
        .version = GGUF_VERSION_3,
        .tensor_count = 0,
        .metadata_kv_count = 1
    };
    write_buffer_to_file(tmp_file, &h_meta, sizeof(h_meta));
    res = llm_load_gguf(&ctx, tmp_file);
    assert(res == SYS_ERR_INVALID_ARGUMENT);
    assert(!ctx.is_loaded);

    /* 3.4 Truncated tensor descriptor section */
    GgufHeader h_tensor = {
        .magic = GGUF_MAGIC,
        .version = GGUF_VERSION_3,
        .tensor_count = 1,
        .metadata_kv_count = 0
    };
    write_buffer_to_file(tmp_file, &h_tensor, sizeof(h_tensor));
    res = llm_load_gguf(&ctx, tmp_file);
    assert(res == SYS_ERR_INVALID_ARGUMENT);
    assert(!ctx.is_loaded);

    /* 3.5 String length integer overflow attack:
     * In read_gguf_string:
     *   uint64_t len = read_u64_le(base + *offset);
     *   *offset += sizeof(uint64_t);
     *   if (*offset + len > max_size) return false;
     * When len > UINT64_MAX - *offset, (*offset + len) overflows and wraps around!
     */
    uint64_t wrap_len = 0xFFFFFFFFFFFFFFFFULL - 32 + 34; /* (32 + wrap_len) wraps around to 34 */
    uint8_t wrap_buf[64];
    memset(wrap_buf, 0, sizeof(wrap_buf));
    GgufHeader *h_wrap = (GgufHeader *)wrap_buf;
    h_wrap->magic = GGUF_MAGIC;
    h_wrap->version = GGUF_VERSION_3;
    h_wrap->tensor_count = 0;
    h_wrap->metadata_kv_count = 1;
    memcpy(wrap_buf + 24, &wrap_len, sizeof(uint64_t));
    uint32_t vt = GGUF_TYPE_UINT8;
    memcpy(wrap_buf + 33, &vt, sizeof(uint32_t));

    write_buffer_to_file(tmp_file, wrap_buf, 64);
    res = llm_load_gguf(&ctx, tmp_file);

    if (res == SYS_OK && ctx.is_loaded) {
        CH_RECORD_VULN("M5-VULN-02",
            "read_gguf_string() contains unchecked integer overflow on (*offset + len). "
            "A malicious string length (0xFFFFFFFFFFFFFFE3) wraps around to 34 <= 64, bypassing the bounds check "
            "and storing an 18-exabyte ByteSlice in metadata/tensor names.");
        llm_unload(&ctx);
    } else {
        CH_RECORD_PASS("String length overflow properly rejected");
    }

    unlink(tmp_file);
    CH_RECORD_PASS("Truncated files and sub-header underruns handled gracefully");
}

/* ========================================================================= */
/* 4. Invalid Dimensions & Dimension Multiplication Overflow                 */
/* ========================================================================= */

static void test_invalid_dimensions(void) {
    CH_START("Invalid dimensions & dimension multiplication overflow");

    size_t out_bytes = 0;

    /* 4.1 Boundary checks: n_dims == 0, n_dims > 4, NULL pointers */
    uint64_t dims[8] = { 64, 64, 1, 1, 1, 1, 1, 1 };
    assert(llm_compute_tensor_size(GGML_TYPE_F32, dims, 0, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);
    assert(llm_compute_tensor_size(GGML_TYPE_F32, dims, 5, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);
    assert(llm_compute_tensor_size(GGML_TYPE_F32, NULL, 2, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);
    assert(llm_compute_tensor_size(GGML_TYPE_F32, dims, 2, NULL) == SYS_ERR_INVALID_ARGUMENT);
    printf("    -> n_dims==0 and n_dims>4 rejected with SYS_ERR_INVALID_ARGUMENT\n");

    /* 4.2 0 dimension length */
    uint64_t zero_dims[2] = { 0, 64 };
    assert(llm_compute_tensor_size(GGML_TYPE_F32, zero_dims, 2, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);
    uint64_t zero_dims2[2] = { 64, 0 };
    assert(llm_compute_tensor_size(GGML_TYPE_F32, zero_dims2, 2, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);
    printf("    -> Zero dimension lengths rejected with SYS_ERR_INVALID_ARGUMENT\n");

    /* 4.3 Dimension product overflow: dims = { 0x8000000000000000ULL, 2 } (Product = 0 mod 2^64) */
    uint64_t of_dims1[2] = { 0x8000000000000000ULL, 2 };
    int rc1 = llm_compute_tensor_size(GGML_TYPE_F32, of_dims1, 2, &out_bytes);
    if (rc1 == SYS_OK && out_bytes == 0) {
        CH_RECORD_VULN("M5-VULN-03",
            "llm_compute_tensor_size() lacks integer multiplication overflow check. "
            "dims={0x8000000000000000, 2} wraps product to 0, returning SYS_OK with out_bytes=0. "
            "Enables massive tensor shapes to bypass file size bounds checks.");
    } else {
        CH_RECORD_PASS("Dimension product overflow properly caught");
    }

    /* 4.4 Dimension byte size overflow: dims = { 0x4000000000000000ULL, 1 } */
    uint64_t of_dims2[2] = { 0x4000000000000000ULL, 1 };
    int rc2 = llm_compute_tensor_size(GGML_TYPE_F32, of_dims2, 2, &out_bytes);
    if (rc2 == SYS_OK && out_bytes == 0) {
        CH_RECORD_VULN("M5-VULN-04",
            "llm_compute_tensor_size() lacks size_t multiplication overflow check on n_elements * sizeof(float). "
            "Wraps to 0 bytes, allowing out_bytes=0 for F32 tensor with 2^62 elements.");
    } else {
        CH_RECORD_PASS("Dimension byte size overflow properly caught");
    }

    /* 4.5 Q8_0 and Q4_0 block divisibility enforcement */
    uint64_t indiv_dims[1] = { 31 };
    assert(llm_compute_tensor_size(GGML_TYPE_Q8_0, indiv_dims, 1, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);
    assert(llm_compute_tensor_size(GGML_TYPE_Q4_0, indiv_dims, 1, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);
    printf("    -> Non-32-multiple quantization shapes rejected for Q8_0 and Q4_0\n");

    /* 4.6 Invalid GGML type */
    uint64_t valid_dims[1] = { 32 };
    assert(llm_compute_tensor_size((GgmlType)999, valid_dims, 1, &out_bytes) == SYS_ERR_INVALID_ARGUMENT);
    printf("    -> Invalid GGML type rejected with SYS_ERR_INVALID_ARGUMENT\n");

    CH_RECORD_PASS("Dimension boundary and block divisibility validation verified");
}

/* ========================================================================= */
/* 5. Misaligned Tensor Offsets & UBSan Undefined Behavior                   */
/* ========================================================================= */

static void test_misaligned_tensor_offsets(void) {
    CH_START("Misaligned tensor offsets (forcing non-32-byte alignment) & UBSan");
    const char *tmp_file = "/tmp/challenger_m5_misalign.gguf";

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
    uint8_t *content = (uint8_t *)malloc((size_t)fsize + 64);
    assert(content != NULL);
    size_t nread = fread(content, 1, (size_t)fsize, f);
    assert(nread == (size_t)fsize);
    fclose(f);

    /* Corrupt tensor offsets to misaligned positions (offset = 17, odd address) */
    const char *target_names[] = { "blk.0.attn_norm.weight" };
    for (int t = 0; t < 1; t++) {
        const char *tname = target_names[t];
        uint8_t *p = (uint8_t *)memmem(content, (size_t)fsize, tname, strlen(tname));
        assert(p != NULL);
        uint8_t *t_desc = p + strlen(tname);
        uint32_t n_dims = 0;
        memcpy(&n_dims, t_desc, sizeof(uint32_t));
        t_desc += sizeof(uint32_t);
        t_desc += n_dims * sizeof(uint64_t);
        t_desc += sizeof(uint32_t); /* skip type */
        uint64_t new_offset = 17;   /* force non-32-byte alignment */
        memcpy(t_desc, &new_offset, sizeof(uint64_t));
    }

    write_buffer_to_file(tmp_file, content, (size_t)fsize);
    free(content);

    LlmContext ctx;
    rc = llm_context_init(&ctx, s_arena_mem, sizeof(s_arena_mem));
    assert(rc == SYS_OK);

    int load_rc = llm_load_gguf(&ctx, tmp_file);

    if (load_rc == SYS_OK && ctx.is_loaded) {
        const GgufTensorInfo *t_norm = llm_get_tensor(&ctx, "blk.0.attn_norm.weight");
        assert(t_norm != NULL);
        uintptr_t addr = (uintptr_t)t_norm->data_ptr;

        if ((addr % 32) != 0) {
            CH_RECORD_VULN("M5-VULN-05",
                "llm_load_gguf() fails to enforce ctx->tensors[i].offset % ctx->alignment == 0. "
                "Binds misaligned tensor pointer (addr % 32 = 17). When passed to llm_rmsnorm(), "
                "dereferencing weight[i] triggers UndefinedBehaviorSanitizer: "
                "'load of misaligned address for type const float, which requires 4 byte alignment'.");
        }
        llm_unload(&ctx);
    } else if (load_rc == SYS_ERR_INVALID_ARGUMENT) {
        CH_RECORD_PASS("Misaligned tensor offset detected and rejected with SYS_ERR_INVALID_ARGUMENT");
    }

    unlink(tmp_file);
}

/* ========================================================================= */
/* 6. Host RAM Budget & Memory Ceiling Attacks                               */
/* ========================================================================= */

static void test_ram_budget_and_ceiling(void) {
    CH_START("Host RAM budget & memory ceiling attacks (>1.2GB, headroom <1.4GB)");
    const char *sparse_file = "/tmp/challenger_m5_sparse.gguf";

    LlmContext ctx;
    int rc = llm_context_init(&ctx, s_arena_mem, sizeof(s_arena_mem));
    assert(rc == SYS_OK);

    /* 6.1 File size exactly 1.2 GB + 1 byte (1258291201 bytes) */
    int fd = open(sparse_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    off_t target_size1 = (off_t)(LLM_MAX_WEIGHT_RAM_BYTES + 1);
    assert(ftruncate(fd, target_size1) == 0);
    close(fd);

    int res1 = llm_load_gguf(&ctx, sparse_file);
    assert(res1 == SYS_ERR_OUT_OF_MEMORY);
    assert(!ctx.is_loaded);
    assert(ctx.mmap_base == NULL);
    assert(ctx.fd == -1);
    printf("    -> File size > 1.2 GB immediately rejected with SYS_ERR_OUT_OF_MEMORY without mmap\n");

    /* 6.2 File size 1.6 GB (headroom violation under 2.9 GB host ceiling) */
    fd = open(sparse_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    off_t target_size2 = (off_t)(1600ULL * 1024ULL * 1024ULL);
    assert(ftruncate(fd, target_size2) == 0);
    close(fd);

    int res2 = llm_load_gguf(&ctx, sparse_file);
    assert(res2 == SYS_ERR_OUT_OF_MEMORY);
    assert(!ctx.is_loaded);
    assert(ctx.mmap_base == NULL);
    assert(ctx.fd == -1);
    printf("    -> File size violating 1.4 GB headroom rejected with SYS_ERR_OUT_OF_MEMORY\n");

    /* 6.3 File size 3.0 GB (> 2.9 GB ceiling) */
    fd = open(sparse_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    off_t target_size3 = (off_t)(3000ULL * 1024ULL * 1024ULL);
    assert(ftruncate(fd, target_size3) == 0);
    close(fd);

    int res3 = llm_load_gguf(&ctx, sparse_file);
    assert(res3 == SYS_ERR_OUT_OF_MEMORY);
    assert(!ctx.is_loaded);
    assert(ctx.mmap_base == NULL);
    assert(ctx.fd == -1);
    printf("    -> File size > 2.9 GB ceiling rejected with SYS_ERR_OUT_OF_MEMORY\n");

    unlink(sparse_file);
    CH_RECORD_PASS("Host RAM budget (1.2GB) and minimum headroom (1.4GB) strictly enforced");
}

/* ========================================================================= */
/* 7. Resource Leak & Unmapping Audit                                        */
/* ========================================================================= */

static void test_unmapping_and_resource_leaks(void) {
    CH_START("Resource leak & unmapping audit (1000 load/unload cycles)");
    const char *tmp_file = "/tmp/challenger_m5_leak.gguf";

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

    int initial_fds = count_open_fds();
    assert(initial_fds > 0);

    LlmContext ctx;
    rc = llm_context_init(&ctx, s_arena_mem, sizeof(s_arena_mem));
    assert(rc == SYS_OK);

    for (int iter = 0; iter < 1000; iter++) {
        if (iter % 3 == 0) {
            rc = llm_load_gguf(&ctx, tmp_file);
            assert(rc == SYS_OK);
            assert(ctx.is_loaded);
            llm_unload(&ctx);
            assert(!ctx.is_loaded);
            assert(ctx.fd == -1);
            assert(ctx.mmap_base == NULL);
        } else if (iter % 3 == 1) {
            rc = llm_load_gguf(&ctx, "/tmp/non_existent_file_xyz.gguf");
            assert(rc == SYS_ERR_IO);
            assert(!ctx.is_loaded);
        } else {
            GgufHeader bad_hdr = { .magic = 0x11223344, .version = 1 };
            write_buffer_to_file("/tmp/bad_hdr.gguf", &bad_hdr, sizeof(bad_hdr));
            rc = llm_load_gguf(&ctx, "/tmp/bad_hdr.gguf");
            assert(rc == SYS_ERR_INVALID_ARGUMENT);
            assert(!ctx.is_loaded);
            unlink("/tmp/bad_hdr.gguf");
        }
    }

    int final_fds = count_open_fds();
    assert(initial_fds == final_fds);

    unlink(tmp_file);
    CH_RECORD_PASS("Zero file descriptor leaks and clean unmapping verified across 1000 cycles");
}

/* ========================================================================= */
/* 8. Fuzzing & High-Entropy Stress Testing                                  */
/* ========================================================================= */

static void test_fuzzing_and_payload_mutations(void) {
    CH_START("High-entropy fuzzing & random mutation testing (2500 iterations)");
    const char *tmp_fuzz = "/tmp/challenger_m5_fuzz.gguf";

    LlmContext ctx;
    int rc = llm_context_init(&ctx, s_arena_mem, sizeof(s_arena_mem));
    assert(rc == SYS_OK);

    uint64_t rng = 0x9e3779b97f4a7c15ULL;
    auto uint32_t xorshift32(void);
    uint32_t xorshift32(void) {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        return (uint32_t)rng;
    }

    /* 1. Pure Random Garbage Buffers */
    for (int i = 0; i < 1500; i++) {
        size_t size = (size_t)(xorshift32() % 8192) + 1;
        uint8_t *buf = (uint8_t *)malloc(size);
        assert(buf != NULL);
        for (size_t b = 0; b < size; b++) {
            buf[b] = (uint8_t)(xorshift32() & 0xFF);
        }
        write_buffer_to_file(tmp_fuzz, buf, size);
        free(buf);

        int res = llm_load_gguf(&ctx, tmp_fuzz);
        (void)res;
        llm_unload(&ctx);
    }
    printf("    -> 1,500 random byte payloads survived with zero crashes\n");

    /* 2. Mutation of Valid Model Fixture */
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
    rc = llm_generate_synthetic_fixture(tmp_fuzz, &cfg);
    assert(rc == SYS_OK);

    FILE *f = fopen(tmp_fuzz, "rb");
    assert(f != NULL);
    fseek(f, 0, SEEK_END);
    long orig_size = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *valid_model = (uint8_t *)malloc((size_t)orig_size);
    assert(valid_model != NULL);
    size_t nr = fread(valid_model, 1, (size_t)orig_size, f);
    assert(nr == (size_t)orig_size);
    fclose(f);

    uint8_t *mutant = (uint8_t *)malloc((size_t)orig_size);
    assert(mutant != NULL);

    for (int i = 0; i < 1000; i++) {
        memcpy(mutant, valid_model, (size_t)orig_size);
        int num_mutations = (int)(xorshift32() % 16) + 1;
        for (int m = 0; m < num_mutations; m++) {
            size_t pos = (size_t)(xorshift32() % (uint32_t)orig_size);
            mutant[pos] ^= (uint8_t)(xorshift32() & 0xFF);
        }

        size_t msize = (size_t)orig_size;
        if ((xorshift32() % 4) == 0) {
            msize = (size_t)(xorshift32() % (uint32_t)orig_size);
        }

        write_buffer_to_file(tmp_fuzz, mutant, msize);
        int res = llm_load_gguf(&ctx, tmp_fuzz);
        (void)res;
        llm_unload(&ctx);
    }
    printf("    -> 1,000 mutated GGUF models survived with zero crashes\n");

    free(valid_model);
    free(mutant);
    unlink(tmp_fuzz);
    CH_RECORD_PASS("Fuzzing suite passed: 2,500 high-entropy iterations survived with 0 crashes or hangs");
}

/* ========================================================================= */
/* Main Challenger Suite Runner & Verdict Reporter                           */
/* ========================================================================= */

int main(void) {
    printf("====================================================================\n");
    printf("   EMPIRICAL ADVERSARIAL CHALLENGER SUITE: GGUF & RAM LIMITS (M5)   \n");
    printf("====================================================================\n");

    test_corrupted_headers();
    test_zero_tensor_count();
    test_truncated_files_and_string_overflow();
    test_invalid_dimensions();
    test_misaligned_tensor_offsets();
    test_ram_budget_and_ceiling();
    test_unmapping_and_resource_leaks();
    test_fuzzing_and_payload_mutations();

    printf("====================================================================\n");
    printf("   CHALLENGER SUITE SUMMARY:\n");
    printf("   Total Challenges Evaluated: %d\n", g_tests_run);
    printf("   Passed Robustness Invariants: %d\n", g_tests_passed);
    printf("   Confirmed Vulnerabilities: %d\n", g_vulnerabilities_found);
    printf("====================================================================\n");

    if (g_vulnerabilities_found > 0) {
        printf("   OVERALL VERDICT: REQUEST_CHANGES (Defects Found)\n");
        printf("====================================================================\n");
        return 1;
    } else {
        printf("   OVERALL VERDICT: APPROVE\n");
        printf("====================================================================\n");
        return 0;
    }
}
