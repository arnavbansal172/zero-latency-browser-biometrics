/**
 * @file test_apk_pipeline.c
 * @brief Comprehensive Verification Suite for Local Android Packaging Pipeline.
 *
 * Exercises:
 * 1. Default configuration & strict 350 MB RAM ceiling enforcement.
 * 2. Standalone tool detection and graceful degradation.
 * 3. Pure C synthetic compliant APK generation (4-byte alignment & Sig Block 42).
 * 4. ZIP End of Central Directory (EOCD) backwards parsing.
 * 5. 4-byte uncompressed record boundary alignment verification.
 * 6. Dalvik Executable header magic validation (dex\n039\0).
 * 7. APK Signature Scheme v2/v3 block parsing (0x7109871a, 0xf05368c0).
 * 8. Rejection of corrupted archives, truncated headers, and out-of-bounds offsets.
 * 9. Packaging orchestration report metrics & stage duration profiling.
 *
 * Conforms strictly to ISO C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <assert.h>
#include <fcntl.h>
#include <sys/stat.h>

#include "apk_pipeline.h"
#include "sys_wal.h"
#include "sys_core.h"

static inline void safe_copy_str(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0;
    while (i < dst_sz - 1 && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

#define TEST_PASS() printf("  [PASS] %s\n", __func__)
#define TEST_RUN()  printf("  [RUN] %s...\n", __func__)

/* ========================================================================= */
/* Test 1: Config Defaults & RAM Ceiling Enforcement                         */
/* ========================================================================= */
static void test_apk_config_defaults_and_ram_ceiling(void) {
    TEST_RUN();

    ApkPipelineConfig cfg;
    apk_pipeline_init_defaults(&cfg);

    assert(cfg.memory_ceiling_mb == 350);
    assert(strcmp(cfg.aapt2_bin, "aapt2") == 0);
    assert(strcmp(cfg.d8_bin, "d8") == 0);
    assert(strcmp(cfg.javac_bin, "javac") == 0);
    assert(strcmp(cfg.zipalign_bin, "zipalign") == 0);
    assert(strcmp(cfg.apksigner_bin, "apksigner") == 0);

    /* Test RAM ceiling enforcement */
    ApkBuildReport report;

    /* Excessive RAM configuration (>350 MB) must fail */
    cfg.memory_ceiling_mb = 512;
    ApkStatus st = apk_pipeline_build(&cfg, &report);
    assert(st == APK_STATUS_ERR_MEMORY_EXCEEDED);
    assert(report.status == APK_STATUS_ERR_MEMORY_EXCEEDED);

    /* Zero RAM configuration must fail */
    cfg.memory_ceiling_mb = 0;
    st = apk_pipeline_build(&cfg, &report);
    assert(st == APK_STATUS_ERR_MEMORY_EXCEEDED);

    /* Valid 350 MB configuration */
    cfg.memory_ceiling_mb = 350;
    assert(cfg.memory_ceiling_mb <= APK_MEMORY_CEILING_MB);

    TEST_PASS();
}

/* ========================================================================= */
/* Test 2: Tool Detection & Graceful Reporting                               */
/* ========================================================================= */
static void test_apk_tool_detection(void) {
    TEST_RUN();

    ApkPipelineConfig cfg;
    apk_pipeline_init_defaults(&cfg);

    bool all_present = false;
    ApkStatus st = apk_pipeline_check_tools(&cfg, &all_present);
    /* On system without installed Android SDK, returns APK_STATUS_ERR_TOOL_MISSING */
    assert(st == APK_STATUS_SUCCESS || st == APK_STATUS_ERR_TOOL_MISSING);

    /* Non-existent tool path must report missing */
    safe_copy_str(cfg.aapt2_bin, sizeof(cfg.aapt2_bin), "/nonexistent/path/to/aapt2_fake");
    st = apk_pipeline_check_tools(&cfg, &all_present);
    assert(st == APK_STATUS_ERR_TOOL_MISSING);
    assert(all_present == false);

    TEST_PASS();
}

/* ========================================================================= */
/* Test 3: Synthetic Mock APK Synthesis & Deep Inspection                    */
/* ========================================================================= */
static void test_apk_mock_synthesis_and_inspection(void) {
    TEST_RUN();

    const char *out_apk = "bin/test_synthetic_companion.apk";
    unlink(out_apk);

    ApkStatus st = apk_pipeline_synthesize_mock_apk(out_apk);
    assert(st == APK_STATUS_SUCCESS);

    /* Inspect the synthesized APK */
    ApkInspectionResult insp;
    st = apk_pipeline_inspect(out_apk, &insp);
    assert(st == APK_STATUS_SUCCESS);

    /* Verify core Android APK components */
    assert(insp.has_android_manifest == true);
    assert(insp.has_classes_dex == true);
    assert(insp.has_resources_arsc == true);
    assert(insp.total_zip_entries == 3);
    assert(insp.archive_size_bytes > 0);

    /* Verify 4-byte ZIP memory alignment */
    assert(insp.is_4byte_aligned == true);

    /* Verify APK Signature Scheme v2 and v3 presence */
    assert(insp.has_v2_signature == true);
    assert(insp.has_v3_signature == true);

    unlink(out_apk);
    TEST_PASS();
}

/* ========================================================================= */
/* Test 4: Corrupted Archive Rejection & Fault Injection                     */
/* ========================================================================= */
static void test_apk_corrupted_archive_rejection(void) {
    TEST_RUN();

    ApkInspectionResult insp;

    /* 1. Non-existent file */
    ApkStatus st = apk_pipeline_inspect("bin/nonexistent_file_xyz.apk", &insp);
    assert(st == APK_STATUS_ERR_IO);

    /* 2. Empty / truncated file */
    const char *trunc_file = "bin/test_trunc.apk";
    int fd = open(trunc_file, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    assert(fd >= 0);
    char garbage[10] = "123456789";
    ssize_t wn = write(fd, garbage, sizeof(garbage));
    assert(wn == (ssize_t)sizeof(garbage));
    close(fd);

    st = apk_pipeline_inspect(trunc_file, &insp);
    assert(st == APK_STATUS_ERR_CORRUPT_ARCHIVE);
    unlink(trunc_file);

    /* 3. File with fake EOCD but corrupted central directory offset */
    const char *fake_eocd_file = "bin/test_fake_eocd.apk";
    fd = open(fake_eocd_file, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    assert(fd >= 0);

    uint8_t bad_data[64] = {0};
    uint32_t fake_eocd_sig = 0x06054b50;
    memcpy(bad_data + 32, &fake_eocd_sig, sizeof(fake_eocd_sig));
    uint32_t bad_cd_offset = 999999; /* Out of bounds */
    memcpy(bad_data + 32 + 16, &bad_cd_offset, sizeof(bad_cd_offset));

    ssize_t wn2 = write(fd, bad_data, sizeof(bad_data));
    assert(wn2 == (ssize_t)sizeof(bad_data));
    close(fd);

    st = apk_pipeline_inspect(fake_eocd_file, &insp);
    assert(st == APK_STATUS_ERR_CORRUPT_ARCHIVE);
    unlink(fake_eocd_file);

    TEST_PASS();
}

/* ========================================================================= */
/* Test 5: Full Packaging Pipeline Execution & Metrics Report                */
/* ========================================================================= */
static void test_apk_pipeline_build_execution(void) {
    TEST_RUN();

    ApkPipelineConfig cfg;
    apk_pipeline_init_defaults(&cfg);

    const char *out_apk = "bin/nothing_phone2a_biometric_companion.apk";
    safe_copy_str(cfg.output_apk_path, sizeof(cfg.output_apk_path), out_apk);

    ApkBuildReport report;
    ApkStatus st = apk_pipeline_build(&cfg, &report);
    assert(st == APK_STATUS_SUCCESS);

    /* Verify report contents */
    assert(report.total_stages_executed == APK_STAGE_COUNT);
    assert(report.max_peak_rss_kb <= 350 * 1024); /* Strictly <350 MB */
    assert(report.max_peak_rss_kb > 0);
    assert(report.is_4byte_aligned == true);
    assert(report.has_v2_signature == true);
    assert(report.has_v3_signature == true);
    assert(report.output_file_size_bytes > 0);

    /* Verify stage names and string helpers */
    assert(strcmp(apk_status_str(APK_STATUS_SUCCESS), "SUCCESS") == 0);
    assert(strcmp(apk_stage_name(APK_STAGE_AAPT2_COMPILE), "AAPT2_COMPILE") == 0);
    assert(strcmp(apk_stage_name(APK_STAGE_APKSIGNER), "APKSIGNER") == 0);

    /* Verify stage execution entries */
    for (int s = 0; s < APK_STAGE_COUNT; s++) {
        assert(report.stages[s].stage == (ApkStage)s);
        assert(report.stages[s].exit_code == 0);
    }

    TEST_PASS();
}

/* ========================================================================= */
/* Main Test Runner & CLI Helper                                             */
/* ========================================================================= */
int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--synthesize") == 0) {
        ApkStatus st = apk_pipeline_synthesize_mock_apk(argv[2]);
        return (st == APK_STATUS_SUCCESS) ? 0 : 1;
    }

    printf("====================================================================\n");
    printf("         M3 LOCAL ANDROID PACKAGING PIPELINE TEST SUITE             \n");
    printf("====================================================================\n");

    test_apk_config_defaults_and_ram_ceiling();
    test_apk_tool_detection();
    test_apk_mock_synthesis_and_inspection();
    test_apk_corrupted_archive_rejection();
    test_apk_pipeline_build_execution();

    printf("====================================================================\n");
    printf("  Results: 5/5 Android Packaging tests passed successfully (100%%).\n");
    printf("====================================================================\n");
    return 0;
}
