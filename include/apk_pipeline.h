/**
 * @file apk_pipeline.h
 * @brief Ultra-Lightweight Android APK Packaging & Verification Engine.
 *
 * Implements low-memory (<350 MB RAM) packaging orchestration, 4-byte ZIP alignment
 * verification, Dalvik bytecode inspection, and APK Signature Scheme v2/v3 block parsing
 * in pure C11.
 *
 * Conforms to ISO C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#ifndef APK_PIPELINE_H
#define APK_PIPELINE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define APK_MAX_PATH               512
#define APK_MEMORY_CEILING_MB      350
#define APK_SIG_BLOCK_MAGIC_LEN    16
#define APK_SIG_BLOCK_MAGIC_STR    "APK Sig Block 42"
#define APK_SIG_SCHEME_V2_BLOCK_ID 0x7109871aU
#define APK_SIG_SCHEME_V3_BLOCK_ID 0xf05368c0U

typedef enum {
    APK_STATUS_SUCCESS                 =  0,
    APK_STATUS_ERR_INVALID_ARG         = -1,
    APK_STATUS_ERR_TOOL_MISSING        = -2,
    APK_STATUS_ERR_COMPILE_FAILED      = -3,
    APK_STATUS_ERR_MEMORY_EXCEEDED     = -4,
    APK_STATUS_ERR_ALIGNMENT_FAILED    = -5,
    APK_STATUS_ERR_SIGNATURE_MISSING   = -6,
    APK_STATUS_ERR_CORRUPT_ARCHIVE     = -7,
    APK_STATUS_ERR_IO                  = -8
} ApkStatus;

typedef enum {
    APK_STAGE_INIT = 0,
    APK_STAGE_AAPT2_COMPILE,
    APK_STAGE_AAPT2_LINK,
    APK_STAGE_JAVAC,
    APK_STAGE_D8,
    APK_STAGE_ZIP_INJECT,
    APK_STAGE_ZIPALIGN,
    APK_STAGE_APKSIGNER,
    APK_STAGE_VERIFY_COMPLETE,
    APK_STAGE_COUNT
} ApkStage;

typedef struct {
    char sdk_root[APK_MAX_PATH];
    char android_jar[APK_MAX_PATH];
    char aapt2_bin[APK_MAX_PATH];
    char d8_bin[APK_MAX_PATH];
    char javac_bin[APK_MAX_PATH];
    char zipalign_bin[APK_MAX_PATH];
    char apksigner_bin[APK_MAX_PATH];
    char keytool_bin[APK_MAX_PATH];
    char keystore_path[APK_MAX_PATH];
    char keystore_pass[64];
    char key_alias[64];
    char app_source_dir[APK_MAX_PATH];
    char output_apk_path[APK_MAX_PATH];
    uint32_t memory_ceiling_mb; /**< Default 350 */
    bool verbose;
} ApkPipelineConfig;

typedef struct {
    ApkStage stage;
    uint64_t duration_us;
    uint32_t peak_rss_kb;
    int exit_code;
} ApkStageMetrics;

typedef struct {
    ApkStatus status;
    ApkStage failed_stage;
    uint32_t total_stages_executed;
    uint64_t total_wall_time_us;
    uint32_t max_peak_rss_kb;
    uint64_t output_file_size_bytes;
    bool is_4byte_aligned;
    bool has_v2_signature;
    bool has_v3_signature;
    char error_detail[256];
    ApkStageMetrics stages[APK_STAGE_COUNT];
} ApkBuildReport;

typedef struct {
    bool has_classes_dex;
    bool has_android_manifest;
    bool has_resources_arsc;
    bool is_4byte_aligned;
    bool has_v2_signature;
    bool has_v3_signature;
    uint32_t total_zip_entries;
    uint64_t archive_size_bytes;
} ApkInspectionResult;

/**
 * @brief Initialize configuration struct with standard platform defaults.
 */
void apk_pipeline_init_defaults(ApkPipelineConfig *cfg);

/**
 * @brief Verify tool availability on system PATH or configured directories.
 */
ApkStatus apk_pipeline_check_tools(const ApkPipelineConfig *cfg, bool *all_tools_present);

/**
 * @brief Execute full 8-step build pipeline enforcing <350 MB RAM ceiling.
 */
ApkStatus apk_pipeline_build(const ApkPipelineConfig *cfg, ApkBuildReport *report);

/**
 * @brief In-depth pure C inspection of APK archive alignment and signatures.
 */
ApkStatus apk_pipeline_inspect(const char *apk_path, ApkInspectionResult *result);

/**
 * @brief Generate self-contained, 4-byte aligned, signed synthetic mock APK
 *        for offline automated testing environments.
 */
ApkStatus apk_pipeline_synthesize_mock_apk(const char *out_apk_path);

/**
 * @brief Generate synthetic mock APK with intentionally unaligned entries for testing.
 */
ApkStatus apk_pipeline_synthesize_unaligned_apk(const char *out_apk_path);

/**
 * @brief Generate synthetic mock APK lacking APK Signature Scheme v2 block for testing.
 */
ApkStatus apk_pipeline_synthesize_unsigned_apk(const char *out_apk_path);

/**
 * @brief Convert status code to human-readable string.
 */
const char *apk_status_str(ApkStatus status);

/**
 * @brief Convert pipeline stage to human-readable name.
 */
const char *apk_stage_name(ApkStage stage);

#ifdef __cplusplus
}
#endif

#endif /* APK_PIPELINE_H */
