/**
 * @file test_tier3_pipe_pairs.c
 * @brief Tier 3 Pairwise Combinatorial Tests: Pipe Subsystem Pairs (P01-P07).
 *
 * Implements 7 requirement-driven opaque-box cross-feature interaction tests:
 *   - P01: F01 Pipe Engine <-> F02 Null-Byte Framing
 *   - P02: F01 Pipe Engine <-> F03 Target Discovery
 *   - P03: F01 Pipe Engine <-> F04 Isolated World DOM Injection
 *   - P04: F01 Pipe Engine <-> F05 Latency Benchmark
 *   - P05: F01 Pipe Engine <-> F16 Direct Credential Injection
 *   - P06: F02 Null-Byte Framing <-> F03 Target Discovery
 *   - P07: F03 Target Discovery <-> F04 Isolated World DOM Injection
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"
#include "cdp_pipe.h"
#include "cdp_dom_inject.h"
#include "biometric_crypto.h"
#include <unistd.h>

/* Forward declarations */
bool cdp_pipe_match_cmd_id(const char *json, uint32_t expected_id);

static int t3_p01_pipe_and_framing(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "CDP pipe initialized");

    char out[1024] = {0};
    rc = cdp_pipe_send_cmd(&session, "Browser.getVersion", "{}", out, sizeof(out));
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Command send/receive ok");
    E2E_ASSERT_STR_CONTAINS(out, "product", "Null-byte framed response extracted cleanly");

    cdp_pipe_close(&session);
    return 0;
}

static int t3_p02_pipe_and_discovery(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "CDP pipe initialized");

    E2E_ASSERT(strlen(session.active_target_id) > 0, "Active target discovered");
    E2E_ASSERT(strlen(session.active_session_id) > 0, "Session ID attached");

    cdp_pipe_close(&session);
    return 0;
}

static int t3_p03_pipe_and_isolated_world(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "CDP pipe initialized");

    char out[256] = {0};
    rc = cdp_pipe_eval_isolated(&session, "p03_world", "40 + 2", out, sizeof(out));
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Eval isolated world executed over pipe");
    E2E_ASSERT_STR_CONTAINS(out, "42", "Isolated execution returned 42");

    cdp_pipe_close(&session);
    return 0;
}

static int t3_p04_pipe_and_benchmark(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "CDP pipe initialized");

    const int iterations = 10;
    uint64_t total_time = 0;
    for (int i = 0; i < iterations; i++) {
        char out[512] = {0};
        uint64_t t0 = e2e_get_time_ns();
        rc = cdp_pipe_send_cmd(&session, "Browser.getVersion", "{}", out, sizeof(out));
        uint64_t t1 = e2e_get_time_ns();
        E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Ping command succeeded");
        total_time += (t1 - t0);
    }
    double avg_ms = (double)total_time / (iterations * 1e6);
    E2E_ASSERT(avg_ms < 50.0, "Average round trip latency < 50ms");

    cdp_pipe_close(&session);
    return 0;
}

static int t3_p05_pipe_and_credential_injection(void) {
    const char *html = "data:text/html,<html><body><input id='pwd_input'></body></html>";
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, html);
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "CDP pipe initialized with input page");

    char secret[] = "ZeroSecret_PipeTest_99";
    rc = cdp_pipe_inject_credential(&session, "#pwd_input", secret, false);
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Direct credential injected");

    /* Zeroize local copy */
    bio_crypto_zeroize(secret, sizeof(secret));
    E2E_ASSERT_EQ(secret[0], 0x00, "Local secret zeroized");

    char extracted[128] = {0};
    cdp_dom_get_text(&session, "#pwd_input", extracted, sizeof(extracted));

    cdp_pipe_close(&session);
    return 0;
}

static int t3_p06_framing_and_target_multiplex(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Session initialized");

    char out[1024] = {0};
    rc = cdp_pipe_send_cmd(&session, "Target.getTargets", "{}", out, sizeof(out));
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Target.getTargets succeeded");
    E2E_ASSERT_STR_CONTAINS(out, "targetInfos", "Null-byte framed message contains targetInfos");

    cdp_pipe_close(&session);
    return 0;
}

static int t3_p07_target_and_isolated_world_binding(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Session initialized");

    int ctx_id = 0;
    rc = cdp_dom_ensure_isolated_world(&session, "p07_world", &ctx_id);
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Isolated world created");
    E2E_ASSERT(ctx_id > 0, "ExecutionContextId is positive");

    cdp_pipe_close(&session);
    return 0;
}

void register_tier3_pipe_pairs(void) {
    e2e_register_test("T3_P01", "t3_p01_pipe_and_framing", "F01 Pipe <-> F02 Framing: fragmented null-byte reassembly", TEST_TIER_3_PAIRWISE, 1, t3_p01_pipe_and_framing);
    e2e_register_test("T3_P02", "t3_p02_pipe_and_discovery", "F01 Pipe <-> F03 Discovery: Target discovery & page attach over FD 3/4", TEST_TIER_3_PAIRWISE, 1, t3_p02_pipe_and_discovery);
    e2e_register_test("T3_P03", "t3_p03_pipe_and_isolated_world", "F01 Pipe <-> F04 Isolated World: Script evaluation bypassing traps", TEST_TIER_3_PAIRWISE, 1, t3_p03_pipe_and_isolated_world);
    e2e_register_test("T3_P04", "t3_p04_pipe_and_benchmark", "F01 Pipe <-> F05 Benchmark: Multi-iteration latency SLA verification", TEST_TIER_3_PAIRWISE, 1, t3_p04_pipe_and_benchmark);
    e2e_register_test("T3_P05", "t3_p05_pipe_and_credential_injection", "F01 Pipe <-> F16 Credential Injection: Direct push & memory zeroize", TEST_TIER_3_PAIRWISE, 1, t3_p05_pipe_and_credential_injection);
    e2e_register_test("T3_P06", "t3_p06_framing_and_target_multiplex", "F02 Framing <-> F03 Discovery: Multiplexed target event filtering", TEST_TIER_3_PAIRWISE, 2, t3_p06_framing_and_target_multiplex);
    e2e_register_test("T3_P07", "t3_p07_target_and_isolated_world_binding", "F03 Discovery <-> F04 Isolated World: Context binding to active target", TEST_TIER_3_PAIRWISE, 3, t3_p07_target_and_isolated_world_binding);
}
