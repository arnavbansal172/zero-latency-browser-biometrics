/**
 * @file test_tier1_m6_cli.c
 * @brief Tier 1 Feature Coverage Tests for Subsystem 6: Unified Host CLI (F32).
 *
 * Implements 5 requirement-driven opaque-box feature coverage tests:
 *   - F32: Unified Host CLI & Hardened Toolchain [5 tests]
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"
#include <sys/wait.h>

static int run_cli_cmd(const char *args, char *output, size_t out_len) {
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

static int t1_f32_01_cli_help_flag(void) {
    char out[2048] = {0};
    int rc = run_cli_cmd("--help", out, sizeof(out));
    E2E_ASSERT_EQ(rc, 0, "CLI --help returned exit code 0");
    E2E_ASSERT_STR_CONTAINS(out, "USAGE:", "Contains USAGE header");
    E2E_ASSERT_STR_CONTAINS(out, "main_cli", "Contains main_cli in USAGE");
    E2E_ASSERT_STR_CONTAINS(out, "--trade", "Contains --trade option");
    E2E_ASSERT_STR_CONTAINS(out, "--biometric", "Contains --biometric option");
    E2E_ASSERT_STR_CONTAINS(out, "--all", "Contains --all option");
    return 0;
}

static int t1_f32_02_cli_version_json(void) {
    char out[2048] = {0};
    int rc = run_cli_cmd("--version --json", out, sizeof(out));
    E2E_ASSERT_EQ(rc, 0, "CLI --version --json returned exit code 0");
    E2E_ASSERT_STR_CONTAINS(out, "\"version\":", "Contains version JSON key");
    E2E_ASSERT_STR_CONTAINS(out, "\"compiler\":", "Contains compiler JSON key");
    E2E_ASSERT_STR_CONTAINS(out, "\"c_standard\":", "Contains c_standard JSON key");
    return 0;
}

static int t1_f32_03_cli_trade_golden_boundary(void) {
    char out[4096] = {0};
    int rc = run_cli_cmd("--trade", out, sizeof(out));
    E2E_ASSERT_EQ(rc, 0, "CLI --trade returned exit code 0");
    E2E_ASSERT_STR_CONTAINS(out, "GOLDEN BOUNDARY SAFETY GATE", "Golden Boundary safety gate activated");
    E2E_ASSERT_STR_CONTAINS(out, "ENFORCED", "Golden Boundary enforced");
    return 0;
}

static int t1_f32_04_cli_all_subsystems_tap(void) {
    char out[8192] = {0};
    int rc = run_cli_cmd("--all", out, sizeof(out));
    E2E_ASSERT_EQ(rc, 0, "CLI --all returned exit code 0");
    E2E_ASSERT_STR_CONTAINS(out, "TAP version 13", "Contains TAP version 13 header");
    E2E_ASSERT_STR_CONTAINS(out, "1..6", "Contains TAP 1..6 plan");
    E2E_ASSERT_STR_CONTAINS(out, "ok 1 - Platform Version", "TAP stream contains ok 1");
    E2E_ASSERT_STR_CONTAINS(out, "ok 6 - Local Small LLM Engine", "TAP stream contains ok 6");
    return 0;
}

static int t1_f32_05_cli_invalid_argument_error(void) {
    char out[1024] = {0};
    int rc = run_cli_cmd("--invalid-unknown-flag", out, sizeof(out));
    E2E_ASSERT(rc != 0, "CLI exits with non-zero on invalid option");
    E2E_ASSERT_STR_CONTAINS(out, "Unknown option", "CLI reports unknown option error");
    return 0;
}

void register_tier1_m6_cli(void) {
    e2e_register_test("T1_F32_01", "t1_f32_cli_help_flag", "Verify CLI --help outputs complete options table", TEST_TIER_1_FEATURES, 32, t1_f32_01_cli_help_flag);
    e2e_register_test("T1_F32_02", "t1_f32_cli_version_json", "Verify CLI --version --json structured output", TEST_TIER_1_FEATURES, 32, t1_f32_02_cli_version_json);
    e2e_register_test("T1_F32_03", "t1_f32_cli_trade_golden_boundary", "Verify CLI --trade halts at Golden Boundary", TEST_TIER_1_FEATURES, 32, t1_f32_03_cli_trade_golden_boundary);
    e2e_register_test("T1_F32_04", "t1_f32_cli_all_subsystems_tap", "Verify CLI --all produces clean 6-phase TAP stream", TEST_TIER_1_FEATURES, 32, t1_f32_04_cli_all_subsystems_tap);
    e2e_register_test("T1_F32_05", "t1_f32_cli_invalid_argument_error", "Verify CLI rejects invalid flags with exit code 1", TEST_TIER_1_FEATURES, 32, t1_f32_05_cli_invalid_argument_error);
}
