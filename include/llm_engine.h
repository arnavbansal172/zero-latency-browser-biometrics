/**
 * @file llm_engine.h
 * @brief Pure C GGUF v2/v3 Model Loader, Hardware Quantized GEMV & Transformer Engine.
 * @version 1.0.0
 *
 * Conforms strictly to ISO C11 (ISO/IEC 9899:2011), POSIX.1-2008,
 * SEI CERT C (MEM35-C, ARR30-C, STR31-C, INT30-C, FIO03-C, FLP30-C), and MISRA C:2012.
 * Engineered for zero dynamic heap allocation on hot paths and AVX-512 VNNI / AVX2 acceleration.
 */

#ifndef LLM_ENGINE_H
#define LLM_ENGINE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <sys/types.h>
#include <math.h>
#include "sys_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. GGUF Wire Protocol Constants & Enums                                   */
/* ========================================================================= */

#define GGUF_MAGIC                  0x46554747U /* "GGUF" in Little Endian */
#define GGUF_VERSION_2              2U
#define GGUF_VERSION_3              3U
#define GGUF_DEFAULT_ALIGNMENT      32U
#define GGUF_MAX_DIMS               4U
#define GGUF_MAX_NAME_LEN           128U
#define GGUF_MAX_TENSORS            1024U
#define GGUF_MAX_METADATA_ENTRIES   256U
#define GGUF_MAX_VOCAB_SIZE         320000U

/* Strict Host RAM Budget Ceilings */
#define LLM_MAX_WEIGHT_RAM_BYTES    (1200ULL * 1024ULL * 1024ULL) /* 1.2 GB */
#define LLM_HOST_RAM_CEILING_BYTES  (2900ULL * 1024ULL * 1024ULL) /* 2.9 GB */
#define LLM_MIN_HEADROOM_BYTES      (1400ULL * 1024ULL * 1024ULL) /* 1.4 GB */

#define GEMV_BLOCK_SIZE             32
#define GEMV_MAX_K                  8192

/**
 * @enum GgufValueType
 * @brief Metadata value types supported in GGUF v2/v3 specification.
 */
typedef enum {
    GGUF_TYPE_UINT8   = 0,
    GGUF_TYPE_INT8    = 1,
    GGUF_TYPE_UINT16  = 2,
    GGUF_TYPE_INT16   = 3,
    GGUF_TYPE_UINT32  = 4,
    GGUF_TYPE_INT32   = 5,
    GGUF_TYPE_FLOAT32 = 6,
    GGUF_TYPE_BOOL    = 7,
    GGUF_TYPE_STRING  = 8,
    GGUF_TYPE_ARRAY   = 9,
    GGUF_TYPE_UINT64  = 10,
    GGUF_TYPE_INT64   = 11,
    GGUF_TYPE_FLOAT64 = 12,
    GGUF_TYPE_COUNT
} GgufValueType;

/**
 * @enum GgmlType
 * @brief GGML quantization and tensor numeric types.
 */
typedef enum {
    GGML_TYPE_F32  = 0,
    GGML_TYPE_F16  = 1,
    GGML_TYPE_Q4_0 = 2,
    GGML_TYPE_Q4_1 = 3,
    GGML_TYPE_Q5_0 = 6,
    GGML_TYPE_Q5_1 = 7,
    GGML_TYPE_Q8_0 = 8,
    GGML_TYPE_Q8_1 = 9,
    GGML_TYPE_Q2_K = 10,
    GGML_TYPE_Q3_K = 11,
    GGML_TYPE_Q4_K = 12,
    GGML_TYPE_Q5_K = 13,
    GGML_TYPE_Q6_K = 14,
    GGML_TYPE_Q8_K = 15,
    GGML_TYPE_I8   = 16,
    GGML_TYPE_I16  = 17,
    GGML_TYPE_I32  = 18,
    GGML_TYPE_I64  = 19,
    GGML_TYPE_F64  = 20,
    GGML_TYPE_BF16 = 29,
    GGML_TYPE_COUNT
} GgmlType;

/* ========================================================================= */
/* 2. Quantized Block Data Structures                                        */
/* ========================================================================= */

#define QK4_0 32
typedef struct __attribute__((packed)) {
    uint16_t d;             /**< FP16 scale delta */
    uint8_t  qs[QK4_0 / 2]; /**< 32 nibbles (16 bytes) */
} GgmlBlockQ4_0;

#define QK8_0 32
typedef struct __attribute__((packed)) {
    uint16_t d;             /**< FP16 scale delta */
    int8_t   qs[QK8_0];     /**< 32 int8 weights (32 bytes) */
} GgmlBlockQ8_0;

/**
 * @struct GgmlBlockQ8Act
 * @brief Dynamic INT8 activation quantization block for AVX-512 VNNI / AVX2.
 */
typedef struct {
    float   d;              /**< FP32 scale factor (amax / 127.0f) */
    int8_t  qs[32];         /**< Signed INT8 quantized activations */
    uint8_t qu[32];         /**< Unsigned UINT8 quantized activations (qs[i] + 128) */
    int32_t sum;            /**< Precomputed sum of qs[0..31] */
} GgmlBlockQ8Act;

/* ========================================================================= */
/* 3. GGUF File Header & Metadata Types                                      */
/* ========================================================================= */

/**
 * @struct GgufHeader
 * @brief 24-byte wire header for GGUF v2/v3 file.
 */
typedef struct __attribute__((packed)) {
    uint32_t magic;             /**< 0x46554747 ("GGUF") */
    uint32_t version;           /**< GGUF version (2 or 3) */
    uint64_t tensor_count;      /**< Total tensor count in file */
    uint64_t metadata_kv_count; /**< Total metadata KV count in file */
} GgufHeader;

/**
 * @struct GgufMetadataValue
 * @brief Decoded metadata value representation.
 */
typedef struct {
    GgufValueType type;
    union {
        uint8_t   val_u8;
        int8_t    val_i8;
        uint16_t  val_u16;
        int16_t   val_i16;
        uint32_t  val_u32;
        int32_t   val_i32;
        float     val_f32;
        bool      val_bool;
        ByteSlice val_str;
        uint64_t  val_u64;
        int64_t   val_i64;
        double    val_f64;
        struct {
            GgufValueType elem_type;
            uint64_t      length;
            const void   *raw_data;
        } val_array;
    };
} GgufMetadataValue;

/**
 * @struct GgufMetadataEntry
 * @brief Key-value pair in GGUF metadata section.
 */
typedef struct {
    ByteSlice         key;
    GgufMetadataValue value;
} GgufMetadataEntry;

/**
 * @struct GgufTensorInfo
 * @brief In-memory tensor descriptor entry.
 */
typedef struct {
    char        name[GGUF_MAX_NAME_LEN];
    uint32_t    n_dims;
    uint64_t    dims[GGUF_MAX_DIMS];
    GgmlType    type;
    uint64_t    offset;        /**< Byte offset relative to tensor data base */
    size_t      size_bytes;    /**< Total byte length in memory mapping */
    const void *data_ptr;      /**< Absolute pointer inside mmap region */
} GgufTensorInfo;

/**
 * @struct GgufModelConfig
 * @brief Extracted transformer hyperparameters from metadata.
 */
typedef struct {
    char     architecture[32];     /**< e.g., "llama", "qwen2" */
    uint32_t alignment;            /**< Tensor data byte alignment (default 32) */
    uint32_t context_length;       /**< Maximum sequence / context length */
    uint32_t embedding_dim;        /**< Hidden dimension (d_model) */
    uint32_t feed_forward_dim;     /**< FFN intermediate dimension (d_ffn) */
    uint32_t num_layers;           /**< Number of transformer blocks (block_count) */
    uint32_t num_heads;            /**< Number of attention query heads */
    uint32_t num_kv_heads;         /**< Number of KV heads (for GQA) */
    uint32_t head_dim;             /**< Dimension per head (embedding_dim / num_heads) */
    uint32_t vocab_size;           /**< Vocabulary size */
    float    layer_norm_rms_eps;   /**< RMSNorm epsilon (e.g. 1e-5f) */
    float    rope_freq_base;       /**< RoPE base frequency (e.g. 10000.0f) */
} GgufModelConfig;

/* ========================================================================= */
/* 4. Sampler, KV-Cache & Scratchpad Layout Specifications                   */
/* ========================================================================= */

/**
 * @struct TokenProb
 * @brief Token probability pair for sorting and top-k / top-p filtering.
 */
typedef struct {
    int32_t token_id;
    float   prob;
} TokenProb;

/**
 * @struct LlmSamplerConfig
 * @brief Hyperparameters for autoregressive token generation.
 */
typedef struct {
    float    temperature;        /**< Sampling temperature (0.0f = greedy argmax) */
    uint32_t top_k;              /**< Top-K candidate cutoff (0 or 1 = greedy, e.g. 40) */
    float    top_p;              /**< Nucleus sampling threshold (e.g. 0.90f) */
    float    repetition_penalty; /**< Discount factor for recent tokens (>1.0f, e.g. 1.10f) */
    uint32_t penalty_window;     /**< Number of historical tokens to penalize (e.g. 64) */
    uint32_t max_tokens;         /**< Maximum output tokens to generate */
    uint32_t seed;               /**< PRNG seed for deterministic sampling */
} LlmSamplerConfig;

/**
 * @struct KvCacheDescriptor
 * @brief Layout descriptor for the contiguous rolling KV-cache ring buffer.
 *
 * Memory layout: [layer][kv_head][slot][head_dim]
 * Total floats: n_layers * n_kv_heads * max_seq_len * head_dim
 */
typedef struct {
    float   *k_buffer;      /**< Contiguous key cache buffer */
    float   *v_buffer;      /**< Contiguous value cache buffer */
    size_t   n_layers;      /**< Number of transformer layers */
    size_t   n_heads;       /**< Number of query attention heads */
    size_t   n_kv_heads;    /**< Number of KV attention heads */
    size_t   head_dim;      /**< Head vector dimension */
    size_t   max_seq_len;   /**< Maximum sliding window sequence capacity (C_max) */
    size_t   current_pos;   /**< Current monotonic sequence position */
} KvCacheDescriptor;

/**
 * @struct ScratchpadBuffers
 * @brief Pre-allocated scratchpad buffers for forward pass execution.
 * Backed by caller-supplied Arena from sys_core.h; zero dynamic malloc/free.
 */
typedef struct {
    float     *x;           /**< [embedding_dim] Hidden state activation vector */
    float     *x_res;       /**< [embedding_dim] Residual activation backup */
    float     *x_norm;      /**< [embedding_dim] RMSNorm normalized activation */
    float     *q;           /**< [num_heads * head_dim] Query projections */
    float     *k;           /**< [num_kv_heads * head_dim] Key projections */
    float     *v;           /**< [num_kv_heads * head_dim] Value projections */
    float     *att_out;     /**< [num_heads * head_dim] Attention output heads */
    float     *att_scores;  /**< [context_length] Attention score scratchpad */
    float     *h_gate;      /**< [feed_forward_dim] SwiGLU gate projection */
    float     *h_up;        /**< [feed_forward_dim] SwiGLU up projection */
    float     *h_act;       /**< [feed_forward_dim] SwiGLU activated hidden state */
    float     *h_down;      /**< [embedding_dim] SwiGLU down projection */
    float     *logits;      /**< [vocab_size] Output vocabulary logits */
    TokenProb *candidates;  /**< [vocab_size] Sampler candidate sorting buffer */
} ScratchpadBuffers;

/**
 * @struct LlmContext
 * @brief Zero-heap container managing memory-mapped GGUF weights, static KV cache,
 *        and Arena-backed activation scratchpads.
 */
typedef struct {
    /* Memory Mapping */
    int                fd;
    size_t             file_size;
    const uint8_t     *mmap_base;
    const uint8_t     *tensor_data_base;
    uint32_t           alignment;

    /* Parsed GGUF Structures */
    GgufHeader         header;
    GgufModelConfig    config;
    size_t             tensor_count;
    GgufTensorInfo    *tensors;
    size_t             metadata_count;
    GgufMetadataEntry *metadata;

    /* Memory Management (Zero Dynamic Heap) */
    Arena              runtime_arena;
    uint8_t           *arena_buffer;
    size_t             arena_capacity;

    /* KV Cache Layout */
    KvCacheDescriptor  kv_cache_desc;
    float             *kv_cache;
    size_t             kv_cache_tokens;
    size_t             kv_cache_capacity;

    /* Precomputed RoPE Tables */
    float             *cos_table;   /**< [context_length * (head_dim / 2)] */
    float             *sin_table;   /**< [context_length * (head_dim / 2)] */

    /* Activation Scratchpads */
    ScratchpadBuffers  scratch;

    /* Vocabulary & Tokenizer */
    ByteSlice         *vocab_tokens; /**< Array of token strings [vocab_size] */
    size_t             vocab_size;

    /* Model Status */
    bool               is_loaded;
} LlmContext;

/* ========================================================================= */
/* 5. Quantized GEMV Kernels & Numerical Primitives                          */
/* ========================================================================= */

/* FP16 Conversion Primitives */
float fp16_to_fp32(uint16_t h);
uint16_t fp32_to_fp16(float f);

/* Dynamic Activation Quantization */
void quantize_row_q8_0(const float *x, GgmlBlockQ8Act *out, int k);

/* Function Pointer Signature for GEMV */
typedef int (*gemv_kernel_fn)(float *y, const void *vx, const float *x, int n, int k);

/* Explicit Kernel Implementations */
int gemv_q8_0_scalar(float *y, const void *vx, const float *x, int n, int k);
int gemv_q4_0_scalar(float *y, const void *vx, const float *x, int n, int k);

int gemv_q8_0_avx2(float *y, const void *vx, const float *x, int n, int k);
int gemv_q4_0_avx2(float *y, const void *vx, const float *x, int n, int k);

int gemv_q8_0_vnni(float *y, const void *vx, const float *x, int n, int k);
int gemv_q4_0_vnni(float *y, const void *vx, const float *x, int n, int k);

/* Runtime Dispatch Init & Fast Invocation */
void gemv_init(void);
int gemv_q8_0(float *y, const void *vx, const float *x, int n, int k);
int gemv_q4_0(float *y, const void *vx, const float *x, int n, int k);
int gemv_f32(float *y, const float *w, const float *x, int n, int k);

/* ========================================================================= */
/* 6. Transformer Architecture & Layer Mathematics                           */
/* ========================================================================= */

/**
 * @brief Root Mean Square Normalization (RMSNorm).
 *
 * Computes: y_i = (x_i / sqrt(mean(x^2) + eps)) * weight_i.
 * Supports in-place normalization when out == x.
 */
void llm_rmsnorm(float *out, const float *x, const float *weight, size_t size, float eps);

/**
 * @brief Dynamic RoPE application.
 */
void llm_rope_apply(float *vec, size_t head_dim, size_t pos, float theta_base);

/**
 * @brief Precompute RoPE trigonometric tables.
 */
void llm_rope_init_tables(float *cos_table, float *sin_table,
                          size_t max_seq_len, size_t head_dim, float theta_base);

/**
 * @brief Fast RoPE application using precomputed lookup tables.
 */
void llm_rope_apply_fast(float *vec, size_t head_dim, size_t pos,
                         const float *cos_table, const float *sin_table);

/**
 * @brief Sigmoid Linear Unit (SiLU / Swish) activation with clamping.
 */
static inline float llm_silu(float x) {
    if (x < -80.0f) return 0.0f;
    if (x > 80.0f) return x;
    return x / (1.0f + expf(-x));
}

/**
 * @brief SwiGLU Gated Feed-Forward Activation.
 * Computes: out[i] = SiLU(gate[i]) * up[i].
 */
void llm_swiglu(float *out, const float *gate, const float *up, size_t size);

/**
 * @brief Numerically stable in-place Softmax with max-subtraction.
 */
void llm_softmax_stable(float *x, size_t size);

/**
 * @brief Grouped-Query Attention (GQA) & Multi-Head Attention (MHA) step.
 */
void llm_attention_gqa_step(float *out, KvCacheDescriptor *cache,
                            size_t layer, size_t pos,
                            const float *q, const float *k, const float *v,
                            float *scratch_scores);

/* ========================================================================= */
/* 7. Token Sampler & Distribution Filtering                                 */
/* ========================================================================= */

/**
 * @brief Apply repetition penalty to logits based on recent token history.
 */
void llm_apply_repetition_penalty(float *logits, size_t vocab_size,
                                  const int32_t *recent_tokens, size_t n_tokens,
                                  float penalty);

/**
 * @brief Greedy argmax token selection (deterministic, zero allocation).
 */
int32_t llm_sample_greedy(const float *logits, size_t vocab_size);

/**
 * @brief Sample next token using temperature, top-k, and nucleus top-p.
 */
int32_t llm_sample_token(float *logits, size_t vocab_size,
                         const LlmSamplerConfig *config,
                         uint64_t *rng_state,
                         TokenProb *scratch_candidates);

/* ========================================================================= */
/* 8. GGUF Loader, Model Execution & Generation API                          */
/* ========================================================================= */

/**
 * @brief Initialize an LLM Context with caller-provided static backing memory.
 */
int llm_context_init(LlmContext *ctx, uint8_t *arena_buffer, size_t arena_capacity);

/**
 * @brief Memory-map and parse a GGUF model file into the context.
 */
int llm_load_gguf(LlmContext *ctx, const char *model_path);

/**
 * @brief Look up a tensor descriptor by name.
 */
const GgufTensorInfo *llm_get_tensor(const LlmContext *ctx, const char *name);

/**
 * @brief Look up a metadata entry by key string.
 */
const GgufMetadataValue *llm_get_metadata(const LlmContext *ctx, const char *key);

/**
 * @brief Compute tensor element count and byte size given shape and GGML type.
 */
int llm_compute_tensor_size(GgmlType type, const uint64_t *dims, uint32_t n_dims, size_t *out_bytes);

/**
 * @brief Run a single forward pass step for a single token.
 *
 * @param ctx Loaded context.
 * @param token Input token ID.
 * @param pos Sequence position.
 * @param compute_logits Whether to compute vocabulary logits (can be false during prefill).
 * @return SYS_OK on success, negative error code on failure.
 */
int llm_forward(LlmContext *ctx, int32_t token, size_t pos, bool compute_logits);

/**
 * @brief Autoregressive token generation using local model.
 */
int llm_generate(LlmContext *ctx, const char *prompt, const LlmSamplerConfig *sampler, char *out_buf, size_t out_max_len);

/**
 * @brief Unload model and release memory mapping.
 */
void llm_unload(LlmContext *ctx);

/**
 * @brief Generate an ultra-compact binary GGUF test fixture for deterministic unit testing.
 */
int llm_generate_synthetic_fixture(const char *file_path, const GgufModelConfig *cfg);

#ifdef __cplusplus
}
#endif

#endif /* LLM_ENGINE_H */
