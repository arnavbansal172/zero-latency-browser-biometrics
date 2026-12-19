/**
 * @file e2e_test_harness.h
 * @brief Unified Test Harness, Assertions, and Registry for Dual Track Opaque-Box E2E Suite.
 *
 * Implements a strict requirement-driven opaque-box testing framework covering all 32 features
 * across Tiers 1 through 4 (362 tests total) with nanosecond-resolution timing, TAP v13 reporting,
 * and zero-dynamic-heap execution dispatch.
 *
 * Conforms to ISO C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#ifndef E2E_TEST_HARNESS_H
#define E2E_TEST_HARNESS_H

#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <assert.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MAX_E2E_REGISTERED_TESTS 512
#define MAX_TEST_NAME_LEN        128
#define MAX_TEST_DESC_LEN        256
#define MAX_DIAGNOSTIC_MSG_LEN   512

typedef enum {
    TEST_TIER_1_FEATURES   = 1,
    TEST_TIER_2_BOUNDARIES = 2,
    TEST_TIER_3_PAIRWISE   = 3,
    TEST_TIER_4_SCENARIOS  = 4
} E2ETestTier;

typedef enum {
    TEST_STATUS_PENDING = 0,
    TEST_STATUS_PASSED  = 1,
    TEST_STATUS_FAILED  = 2,
    TEST_STATUS_SKIPPED = 3
} E2ETestStatus;

typedef int (*E2ETestFunction)(void);

typedef struct {
    char            id[32];                    /* e.g., "T1_F01_01" */
    char            name[MAX_TEST_NAME_LEN];   /* e.g., "t1_f01_pipe_spawn_and_handshake" */
    char            description[MAX_TEST_DESC_LEN];
    E2ETestTier     tier;
    uint8_t         feature_id;                /* 1 to 32 */
    E2ETestFunction func;
    E2ETestStatus   status;
    uint64_t        duration_ns;
    char            diagnostic[MAX_DIAGNOSTIC_MSG_LEN];
} E2ETestCase;

typedef struct {
    E2ETestCase     tests[MAX_E2E_REGISTERED_TESTS];
    size_t          count;
    size_t          passed;
    size_t          failed;
    size_t          skipped;
    uint64_t        total_duration_ns;
} E2ETestRegistry;

typedef struct {
    bool            run_all;
    int             filter_tier;               /* 0 = any, 1..4 */
    int             filter_feature;            /* 0 = any, 1..32 */
    bool            tap_output;
    bool            verbose;
    bool            bail_on_first_error;
    bool            list_only;
} E2ERunnerConfig;

/* High-Resolution Monotonic Timing Helper */
static inline uint64_t e2e_get_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

/* Diagnostic error storage */
extern char g_e2e_last_error[MAX_DIAGNOSTIC_MSG_LEN];

/* Opaque-Box Test Assertion Macros */
#define E2E_ASSERT(cond, msg) do { \
    if (!(cond)) { \
        snprintf(g_e2e_last_error, sizeof(g_e2e_last_error), \
                 "ASSERTION FAILED [%s:%d]: %s (Condition: %s)", \
                 __FILE__, __LINE__, (msg), #cond); \
        return -1; \
    } \
} while (0)

#define E2E_ASSERT_EQ(a, b, msg) do { \
    if ((a) != (b)) { \
        snprintf(g_e2e_last_error, sizeof(g_e2e_last_error), \
                 "ASSERTION FAILED [%s:%d]: %s (Expected %ld, got %ld)", \
                 __FILE__, __LINE__, (msg), (long)(b), (long)(a)); \
        return -1; \
    } \
} while (0)

#define E2E_ASSERT_NOT_NULL(ptr, msg) do { \
    if ((ptr) == NULL) { \
        snprintf(g_e2e_last_error, sizeof(g_e2e_last_error), \
                 "ASSERTION FAILED [%s:%d]: %s (Pointer %s is NULL)", \
                 __FILE__, __LINE__, (msg), #ptr); \
        return -1; \
    } \
} while (0)

#define E2E_ASSERT_STR_CONTAINS(haystack, needle, msg) do { \
    const char *_e2e_h = (const char *)(haystack); \
    const char *_e2e_n = (const char *)(needle); \
    if (!_e2e_h || !_e2e_n || strstr(_e2e_h, _e2e_n) == NULL) { \
        snprintf(g_e2e_last_error, sizeof(g_e2e_last_error), \
                 "ASSERTION FAILED [%s:%d]: %s (Expected substring '%s' not found)", \
                 __FILE__, __LINE__, (msg), (_e2e_n) ? (_e2e_n) : "NULL"); \
        return -1; \
    } \
} while (0)

/* Test Registration API */
void e2e_register_test(const char *id,
                       const char *name,
                       const char *desc,
                       E2ETestTier tier,
                       uint8_t feature_id,
                       E2ETestFunction func);

/* Tier Registration Functions */
void register_all_tier1_tests(void);
void register_all_tier2_tests(void);
void register_all_tier3_tests(void);
void register_all_tier4_tests(void);

/* Tier 1 Modules */
void register_tier1_m1_cdp(void);
void register_tier1_m2_kite(void);
void register_tier1_m3_biometric(void);
void register_tier1_m4_sandbox(void);
void register_tier1_m5_llm(void);
void register_tier1_m6_cli(void);

/* Tier 2 Modules */
void register_tier2_m1_cdp(void);
void register_tier2_m2_kite(void);
void register_tier2_m3_biometric(void);
void register_tier2_m4_sandbox(void);
void register_tier2_m5_llm(void);
void register_tier2_m6_cli(void);

/* Tier 3 Modules */
void register_tier3_pipe_pairs(void);
void register_tier3_kite_pairs(void);
void register_tier3_crypto_pairs(void);
void register_tier3_system_pairs(void);
void register_tier3_llm_pairs(void);
void register_tier3_audit_pairs(void);

/* Tier 4 Scenarios */
void register_tier4_scenarios(void);

#ifdef __cplusplus
}
#endif

#endif /* E2E_TEST_HARNESS_H */
