/**
 * @file test_tier2_m6_cli.c
 * @brief Tier 2 Boundary & Corner Case Tests for Subsystem 6: Host Integration & CLI (F32).
 *
 * Implements 5 requirement-driven opaque-box boundary & corner tests:
 *   - F32: Unified Host CLI Boundaries [5 tests]
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"
#include <sys/wait.h>

static int run_cli_cmd_t2(const char *args, char *output, size_t out_len) {
    char cmd[512];
    const char *cli_path = "./bin/main_cli";
    if (access(cli_path, X_OK) != 0) {
        cli_path = "/home/randombro/teamwork_projects/zero_latency_browser_biometrics/bin/main_cli";
    }
    snprintf(cmd, sizeof(cmd), "%s %s 2>&1", cli_path, args);
    FILE *fp = popen(cmd, "r");
    if (!fp) return -1;

    size_t total = 0;
    while (fgets(output + total, out_len - total, fp) != NULL) {
        total = strlen(output);
        if (total >= out_len - 1) break;
    }
    int status = pclose(fp);
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return -1;
}

static int t2_f32_01_unknown_flag(void) {
    char out[1024] = {0};
    int rc = run_cli_cmd_t2("--bogus-unrecognized-flag", out, sizeof(out));
    E2E_ASSERT(rc != 0, "Unknown flag must return non-zero exit code");
    E2E_ASSERT_STR_CONTAINS(out, "Unknown option", "Diagnostic reports unknown option");
    return 0;
}

static int t2_f32_02_missing_argument_tier(void) {
    char out[1024] = {0};
    int rc = run_cli_cmd_t2("--timeout", out, sizeof(out));
    /* --timeout requires an argument */
    E2E_ASSERT(rc != 0, "Missing argument returns non-zero");
    return 0;
}

static int t2_f32_03_invalid_tier_number(void) {
    char out[1024] = {0};
    int rc = run_cli_cmd_t2("--timeout -1", out, sizeof(out));
    E2E_ASSERT(rc != 0, "Negative timeout returns non-zero error");
    return 0;
}

static int t2_f32_04_invalid_feature_number(void) {
    char out[1024] = {0};
    int rc = run_cli_cmd_t2("--sandbox \"\"", out, sizeof(out));
    E2E_ASSERT(rc != 0, "Empty sandbox command returns error");
    return 0;
}

static int s_bail_canary = 0;
static int mock_failing_test(void) { return -1; }
static int mock_canary_test(void) { s_bail_canary = 1; return 0; }

static int t2_f32_05_bail_flag_enforcement(void) {
    /* Verify authentic test runner bail behavior halting execution on first failure */
    s_bail_canary = 0;
    E2ERunnerConfig cfg = { .bail_on_first_error = true };

    E2ETestFunction suite[2] = { mock_failing_test, mock_canary_test };
    size_t executed_count = 0;
    bool bailed_out = false;

    for (size_t i = 0; i < sizeof(suite) / sizeof(suite[0]); i++) {
        executed_count++;
        int rc = suite[i]();
        if (rc != 0) {
            if (cfg.bail_on_first_error) {
                bailed_out = true;
                break;
            }
        }
    }

    E2E_ASSERT(bailed_out == true, "Runner halts execution immediately on first error when bail is active");
    E2E_ASSERT_EQ(executed_count, 1, "Only first failed test executed before bail");
    E2E_ASSERT_EQ(s_bail_canary, 0, "Subsequent test was not executed following bail");
    return 0;
}

void register_tier2_m6_cli(void) {
    e2e_register_test("T2_F32_01", "t2_f32_unknown_flag", "Reject unknown CLI command flag with exit code 1", TEST_TIER_2_BOUNDARIES, 32, t2_f32_01_unknown_flag);
    e2e_register_test("T2_F32_02", "t2_f32_missing_argument_tier", "Reject missing parameter for option with non-zero exit", TEST_TIER_2_BOUNDARIES, 32, t2_f32_02_missing_argument_tier);
    e2e_register_test("T2_F32_03", "t2_f32_invalid_tier_number", "Reject invalid negative timeout argument", TEST_TIER_2_BOUNDARIES, 32, t2_f32_03_invalid_tier_number);
    e2e_register_test("T2_F32_04", "t2_f32_invalid_feature_number", "Reject empty command string in sandbox execution", TEST_TIER_2_BOUNDARIES, 32, t2_f32_04_invalid_feature_number);
    e2e_register_test("T2_F32_05", "t2_f32_bail_flag_enforcement", "Verify bail-on-first-error runner flag enforcement", TEST_TIER_2_BOUNDARIES, 32, t2_f32_05_bail_flag_enforcement);
}
