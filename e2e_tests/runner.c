/**
 * @file runner.c
 * @brief Native Pure C11 E2E Test Runner for Dual Track Opaque-Box Test Suite.
 *
 * Implements test registration dispatch, TAP v13 formatting, nanosecond timing,
 * and command-line filtering for all 362 requirement-driven verification tests.
 *
 * Conforms to ISO C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"

static E2ETestRegistry g_registry = {0};
char g_e2e_last_error[MAX_DIAGNOSTIC_MSG_LEN] = {0};

void e2e_register_test(const char *id, const char *name, const char *desc,
                       E2ETestTier tier, uint8_t feature_id, E2ETestFunction func) {
    if (g_registry.count >= MAX_E2E_REGISTERED_TESTS) {
        fprintf(stderr, "FATAL: Test registry capacity exceeded (%zu)\n", g_registry.count);
        exit(2);
    }
    E2ETestCase *tc = &g_registry.tests[g_registry.count++];
    strncpy(tc->id, id, sizeof(tc->id) - 1);
    strncpy(tc->name, name, sizeof(tc->name) - 1);
    strncpy(tc->description, desc, sizeof(tc->description) - 1);
    tc->tier = tier;
    tc->feature_id = feature_id;
    tc->func = func;
    tc->status = TEST_STATUS_PENDING;
}

void register_all_tier1_tests(void) {
    register_tier1_m1_cdp();
    register_tier1_m2_kite();
    register_tier1_m3_biometric();
    register_tier1_m4_sandbox();
    register_tier1_m5_llm();
    register_tier1_m6_cli();
}

void register_all_tier2_tests(void) {
    register_tier2_m1_cdp();
    register_tier2_m2_kite();
    register_tier2_m3_biometric();
    register_tier2_m4_sandbox();
    register_tier2_m5_llm();
    register_tier2_m6_cli();
}

void register_all_tier3_tests(void) {
    register_tier3_pipe_pairs();
    register_tier3_kite_pairs();
    register_tier3_crypto_pairs();
    register_tier3_system_pairs();
    register_tier3_llm_pairs();
    register_tier3_audit_pairs();
}

void register_all_tier4_tests(void) {
    register_tier4_scenarios();
}

static void print_usage(const char *prog) {
    printf("Usage: %s [OPTIONS]\n\n", prog);
    printf("Options:\n");
    printf("  --all                 Execute all test tiers (Tiers 1-4, 362 tests)\n");
    printf("  --tier <1-4>          Filter execution by tier (1: Features, 2: Bounds, 3: Pairwise, 4: Scenarios)\n");
    printf("  --feature <1-32>      Filter execution by feature ID (1 through 32)\n");
    printf("  --tap                 Output structured Test Anything Protocol (TAP v13) stream\n");
    printf("  --verbose             Enable verbose logging and diagnostic output\n");
    printf("  --bail                Halt immediately on first failed assertion\n");
    printf("  --list                Display catalog of all registered test cases\n");
    printf("  --help                Display this help documentation and exit\n");
}

int main(int argc, char **argv) {
    if (access("bin/main_cli", F_OK) != 0) {
        if (chdir("/home/randombro/teamwork_projects/zero_latency_browser_biometrics") != 0) {
            /* ignore if already in project or not found */
        }
    }

    E2ERunnerConfig cfg = {0};
    cfg.run_all = true;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--all") == 0) {
            cfg.run_all = true;
        } else if (strcmp(argv[i], "--tier") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --tier requires an argument (1-4)\n");
                return 2;
            }
            cfg.filter_tier = atoi(argv[++i]);
            if (cfg.filter_tier < 1 || cfg.filter_tier > 4) {
                fprintf(stderr, "Error: Invalid tier %d (must be 1-4)\n", cfg.filter_tier);
                return 2;
            }
            cfg.run_all = false;
        } else if (strcmp(argv[i], "--feature") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --feature requires an argument (1-32)\n");
                return 2;
            }
            cfg.filter_feature = atoi(argv[++i]);
            if (cfg.filter_feature < 1 || cfg.filter_feature > 32) {
                fprintf(stderr, "Error: Invalid feature %d (must be 1-32)\n", cfg.filter_feature);
                return 2;
            }
            cfg.run_all = false;
        } else if (strcmp(argv[i], "--tap") == 0) {
            cfg.tap_output = true;
        } else if (strcmp(argv[i], "--verbose") == 0) {
            cfg.verbose = true;
        } else if (strcmp(argv[i], "--bail") == 0) {
            cfg.bail_on_first_error = true;
        } else if (strcmp(argv[i], "--list") == 0) {
            cfg.list_only = true;
        } else if (strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Error: Unknown argument '%s'\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

    /* Register all modular test suites */
    register_all_tier1_tests();
    register_all_tier2_tests();
    register_all_tier3_tests();
    register_all_tier4_tests();

    if (cfg.list_only) {
        printf("====================================================================\n");
        printf(" REGISTERED E2E TEST CATALOG (%zu Total Tests)\n", g_registry.count);
        printf("====================================================================\n");
        for (size_t i = 0; i < g_registry.count; i++) {
            E2ETestCase *tc = &g_registry.tests[i];
            printf("[%s] (Tier %d, F%02d) %-42s : %s\n",
                   tc->id, tc->tier, tc->feature_id, tc->name, tc->description);
        }
        return 0;
    }

    /* Count planned tests */
    size_t planned = 0;
    for (size_t i = 0; i < g_registry.count; i++) {
        E2ETestCase *tc = &g_registry.tests[i];
        if (cfg.filter_tier > 0 && (int)tc->tier != cfg.filter_tier) continue;
        if (cfg.filter_feature > 0 && (int)tc->feature_id != cfg.filter_feature) continue;
        planned++;
    }

    if (planned == 0) {
        fprintf(stderr, "Error: No tests matched specified filters\n");
        return 2;
    }

    if (cfg.tap_output) {
        printf("TAP version 13\n");
        printf("1..%zu\n", planned);
    } else {
        printf("====================================================================\n");
        printf(" ZERO-LATENCY BIOMETRICS DUAL-TRACK E2E TEST RUNNER\n");
        printf(" Executing %zu planned tests (Total catalog: %zu)\n", planned, g_registry.count);
        printf("====================================================================\n");
    }

    size_t tap_idx = 1;
    for (size_t i = 0; i < g_registry.count; i++) {
        E2ETestCase *tc = &g_registry.tests[i];
        if (cfg.filter_tier > 0 && (int)tc->tier != cfg.filter_tier) continue;
        if (cfg.filter_feature > 0 && (int)tc->feature_id != cfg.filter_feature) continue;

        memset(g_e2e_last_error, 0, sizeof(g_e2e_last_error));
        uint64_t t0 = e2e_get_time_ns();
        int rc = tc->func();
        uint64_t t1 = e2e_get_time_ns();
        tc->duration_ns = t1 - t0;
        g_registry.total_duration_ns += tc->duration_ns;

        if (rc == 0) {
            tc->status = TEST_STATUS_PASSED;
            g_registry.passed++;
            if (cfg.tap_output) {
                printf("ok %zu - [%s] %s (%.2f ms)\n",
                       tap_idx++, tc->id, tc->name, (double)tc->duration_ns / 1e6);
            } else {
                printf("  [PASS] [%s] %s (%.2f ms)\n",
                       tc->id, tc->name, (double)tc->duration_ns / 1e6);
            }
        } else {
            tc->status = TEST_STATUS_FAILED;
            g_registry.failed++;
            snprintf(tc->diagnostic, sizeof(tc->diagnostic), "%s", g_e2e_last_error);
            if (cfg.tap_output) {
                printf("not ok %zu - [%s] %s\n", tap_idx++, tc->id, tc->name);
                printf("  ---\n");
                printf("  message: \"%s\"\n", tc->diagnostic);
                printf("  duration_ms: %.2f\n", (double)tc->duration_ns / 1e6);
                printf("  ...\n");
            } else {
                fprintf(stderr, "  [FAIL] [%s] %s\n         Diagnostic: %s\n",
                        tc->id, tc->name, tc->diagnostic);
            }
            if (cfg.bail_on_first_error) {
                if (cfg.tap_output) printf("Bail out! Terminating immediately on failure\n");
                else fprintf(stderr, "\n[BAIL OUT] Terminating on first failure.\n");
                return 1;
            }
        }
    }

    if (!cfg.tap_output) {
        printf("====================================================================\n");
        printf(" EXECUTION SUMMARY\n");
        printf(" Planned: %zu | Passed: %zu | Failed: %zu | Duration: %.2f s\n",
               planned, g_registry.passed, g_registry.failed, (double)g_registry.total_duration_ns / 1e9);
        printf(" Result:  %s\n", (g_registry.failed == 0) ? "ALL TESTS PASSED (100%)" : "FAILED");
        printf("====================================================================\n");
    }

    return (g_registry.failed == 0) ? 0 : 1;
}
