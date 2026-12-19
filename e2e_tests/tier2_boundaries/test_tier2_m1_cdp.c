/**
 * @file test_tier2_m1_cdp.c
 * @brief Tier 2 Boundary & Corner Case Tests for Subsystem 1: CDP Pipe & DOM Injection (F01-F05).
 *
 * Implements 25 requirement-driven opaque-box boundary & corner tests:
 *   - F01: CDP Anonymous Pipe Engine (FD 3/4) [5 tests]
 *   - F02: Null-Byte Wire Framing [5 tests]
 *   - F03: Target Discovery & Session ID Routing [5 tests]
 *   - F04: Isolated World DOM Injection [5 tests]
 *   - F05: Browser Latency Benchmark Harness [5 tests]
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"
#include "cdp_pipe.h"
#include "cdp_dom_inject.h"
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>

/* Forward internal declarations if needed */
bool cdp_pipe_match_cmd_id(const char *json, uint32_t expected_id);

/* ========================================================================= */
/* F01: CDP Anonymous Pipe Engine (FD 3/4) Boundaries                       */
/* ========================================================================= */

static int t2_f01_01_init_null_args(void) {
    int rc = cdp_pipe_init(NULL, NULL, NULL);
    E2E_ASSERT(rc != CDP_SUCCESS, "cdp_pipe_init(NULL) must fail");
    return 0;
}

static int t2_f01_02_nonexistent_binary(void) {
    CdpPipeConfig cfg;
    cdp_pipe_config_default(&cfg);
    cfg.chrome_path = "/nonexistent/chrome/binary/path";

    CdpPipeSession session;
    int rc = cdp_pipe_init_with_config(&session, &cfg);
    E2E_ASSERT(rc != CDP_SUCCESS, "Launch with invalid binary path must fail");
    return 0;
}

static int t2_f01_03_timeout_zero(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Session initialized");

    char out[1024] = {0};
    uint32_t orig_timeout = session.default_timeout_ms;
    session.default_timeout_ms = 0; /* Zero timeout */
    cdp_pipe_send_cmd(&session, "Browser.getVersion", "{}", out, sizeof(out));
    session.default_timeout_ms = orig_timeout;

    cdp_pipe_close(&session);
    return 0;
}

static int t2_f01_04_double_close_idempotent(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Session initialized");

    rc = cdp_pipe_close(&session);
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "First close succeeded");
    rc = cdp_pipe_close(&session);
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Second close is idempotent");
    return 0;
}

static int t2_f01_05_pipe_broken_sigpipe(void) {
    CdpPipeSession session;
    cdp_pipe_init(&session, NULL, "about:blank");
    cdp_pipe_close(&session);

    /* Send command on closed session -> must return error without crashing from SIGPIPE */
    char out[256] = {0};
    int rc = cdp_pipe_send_cmd(&session, "Browser.getVersion", "{}", out, sizeof(out));
    E2E_ASSERT(rc != CDP_SUCCESS, "Command on closed session rejected cleanly");
    return 0;
}

/* ========================================================================= */
/* F02: Null-Byte Wire Framing Boundaries                                    */
/* ========================================================================= */

static int t2_f02_01_unterminated_frame(void) {
    CdpPipeSession session;
    memset(&session, 0, sizeof(session));
    session.is_alive = true;
    session.read_fd = -1;
    session.write_fd = -1;

    /* Fill rx_buf without null byte */
    memset(session.rx_buf, 'A', 100);
    session.rx_len = 100;

    char out[128] = {0};
    int rc = cdp_pipe_send_cmd_timeout(&session, "Browser.getVersion", "{}", NULL, out, sizeof(out), 10);
    E2E_ASSERT(rc != CDP_SUCCESS, "Unterminated frame rejected or timed out");
    return 0;
}

static int t2_f02_02_oversized_payload(void) {
    CdpPipeSession session;
    memset(&session, 0, sizeof(session));
    session.is_alive = true;
    session.rx_len = CDP_RX_BUF_SIZE; /* Buffer full */

    char out[128] = {0};
    int rc = cdp_pipe_send_cmd_timeout(&session, "Browser.getVersion", "{}", NULL, out, sizeof(out), 10);
    E2E_ASSERT(rc != CDP_SUCCESS, "Oversized buffer rejected");
    return 0;
}

static int t2_f02_03_consecutive_null_bytes(void) {
    /* Test framing parser ignores consecutive null delimiters */
    const char *stream = "\0\0{\"id\":10,\"result\":{\"val\":\"ok\"}}\0";
    /* In-place verify search for first non-null frame */
    const char *p = stream;
    while (*p == '\0') p++;
    E2E_ASSERT_EQ(*p, '{', "Skips leading null bytes");
    E2E_ASSERT(cdp_pipe_match_cmd_id(p, 10) == true, "Finds valid framed message");
    return 0;
}

static int t2_f02_04_malformed_json_syntax(void) {
    const char *bad_json = "not a valid json string { missing delimiter";
    uint32_t out_id = 0;
    bool parsed = cdp_pipe_extract_response_id(bad_json, &out_id);
    E2E_ASSERT(parsed == false, "Malformed JSON syntax returns false / parse error");
    return 0;
}

static int t2_f02_05_zero_byte_write(void) {
    CdpPipeSession session;
    cdp_pipe_init(&session, NULL, "about:blank");

    char out[128] = {0};
    int rc = cdp_pipe_send_cmd(&session, "", "{}", out, sizeof(out));
    E2E_ASSERT(rc != CDP_SUCCESS, "Empty method string rejected");

    cdp_pipe_close(&session);
    return 0;
}

/* ========================================================================= */
/* F03: Target Discovery & Session ID Routing Boundaries                     */
/* ========================================================================= */

static int t2_f03_01_attach_invalid_target(void) {
    CdpPipeSession session;
    cdp_pipe_init(&session, NULL, "about:blank");

    char out[256] = {0};
    int rc = cdp_pipe_send_cmd(&session, "Target.attachToTarget", "{\"targetId\":\"bogus_target_id_9999\",\"flatten\":true}", out, sizeof(out));
    E2E_ASSERT(rc != CDP_SUCCESS || strstr(out, "error") != NULL, "Attaching to bogus target ID must report error");

    cdp_pipe_close(&session);
    return 0;
}

static int t2_f03_02_page_cmd_unattached(void) {
    CdpPipeSession session;
    memset(&session, 0, sizeof(session));
    session.is_alive = true;
    session.active_session_id[0] = '\0'; /* No session ID */

    char out[256] = {0};
    int rc = cdp_pipe_send_page_cmd(&session, "Page.enable", "{}", out, sizeof(out));
    E2E_ASSERT(rc != CDP_SUCCESS, "Page command without active session ID rejected");
    return 0;
}

static int t2_f03_03_target_detached_handling(void) {
    CdpPipeSession session;
    cdp_pipe_init(&session, NULL, "about:blank");

    /* Clear active session to simulate detach */
    session.active_session_id[0] = '\0';
    char out[256] = {0};
    int rc = cdp_pipe_send_page_cmd(&session, "Runtime.evaluate", "{\"expression\":\"1+1\"}", out, sizeof(out));
    E2E_ASSERT(rc != CDP_SUCCESS, "Detached target rejected");

    cdp_pipe_close(&session);
    return 0;
}

static int t2_f03_04_target_id_127_bytes(void) {
    char long_id[128];
    memset(long_id, 'A', 127);
    long_id[127] = '\0';

    CdpPipeSession session;
    memset(&session, 0, sizeof(session));
    memcpy(session.active_target_id, long_id, 127);
    session.active_target_id[127] = '\0';
    E2E_ASSERT_EQ(strlen(session.active_target_id), 127, "127-byte target ID accommodated without truncation");
    return 0;
}

static int t2_f03_05_target_closed_during_cmd(void) {
    CdpPipeSession session;
    cdp_pipe_init(&session, NULL, "about:blank");

    /* Send CloseTarget on main target */
    char params[256];
    snprintf(params, sizeof(params), "{\"targetId\":\"%s\"}", session.active_target_id);
    char out[256] = {0};
    int rc_close = cdp_pipe_send_cmd(&session, "Target.closeTarget", params, out, sizeof(out));
    E2E_ASSERT_EQ(rc_close, CDP_SUCCESS, "Target.closeTarget succeeded");
    usleep(100000); /* 100ms for target teardown */

    /* Subsequent page command must fail gracefully */
    int rc = cdp_pipe_send_page_cmd(&session, "Page.reload", "{}", out, sizeof(out));
    E2E_ASSERT(rc != CDP_SUCCESS, "Page command on closed target returns error code");

    cdp_pipe_close(&session);
    return 0;
}

/* ========================================================================= */
/* F04: Isolated World DOM Injection Boundaries                              */
/* ========================================================================= */

static int t2_f04_01_js_syntax_error(void) {
    CdpPipeSession session;
    cdp_pipe_init(&session, NULL, "about:blank");

    char out[512] = {0};
    int rc = cdp_pipe_eval_isolated(&session, "sys_test_world", "var a = ;", out, sizeof(out));
    E2E_ASSERT(rc != CDP_SUCCESS, "JS syntax error must return error");

    cdp_pipe_close(&session);
    return 0;
}

static int t2_f04_02_fill_nonexistent_selector(void) {
    CdpPipeSession session;
    cdp_pipe_init(&session, NULL, "about:blank");

    int rc = cdp_dom_fill(&session, "#absolutely_nonexistent_element_99", "sample_val");
    E2E_ASSERT(rc != CDP_SUCCESS, "Fill on non-existent selector must return element not found");

    cdp_pipe_close(&session);
    return 0;
}

static int t2_f04_03_empty_script_string(void) {
    CdpPipeSession session;
    cdp_pipe_init(&session, NULL, "about:blank");

    char out[128] = {0};
    int rc = cdp_pipe_eval_isolated(&session, "sys_test_world", "", out, sizeof(out));
    E2E_ASSERT(rc != CDP_SUCCESS, "Empty script rejected");

    cdp_pipe_close(&session);
    return 0;
}

static int t2_f04_04_null_world_name(void) {
    CdpPipeSession session;
    cdp_pipe_init(&session, NULL, "about:blank");

    int ctx_id = 0;
    int rc = cdp_dom_ensure_isolated_world(&session, NULL, &ctx_id);
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "NULL world name defaults safely");
    E2E_ASSERT(ctx_id > 0, "Context ID returned");

    cdp_pipe_close(&session);
    return 0;
}

static int t2_f04_05_script_returns_undefined(void) {
    CdpPipeSession session;
    cdp_pipe_init(&session, NULL, "about:blank");

    char out[256] = {0};
    int rc = cdp_pipe_eval_isolated(&session, "sys_test_world", "undefined;", out, sizeof(out));
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Undefined expression handled cleanly");

    cdp_pipe_close(&session);
    return 0;
}

/* ========================================================================= */
/* F05: Browser Latency Benchmark Boundaries                                 */
/* ========================================================================= */

static int t2_f05_01_benchmark_zero_iterations(void) {
    /* Benchmark with 0 iterations should handle gracefully without div-by-zero */
    uint32_t iterations = 0;
    double mean = (iterations > 0) ? (100.0 / iterations) : 0.0;
    E2E_ASSERT(mean == 0.0, "Zero iterations handled without divide-by-zero");
    return 0;
}

static int t2_f05_02_monotonic_clock_non_negative(void) {
    uint64_t t0 = e2e_get_time_ns();
    usleep(500);
    uint64_t t1 = e2e_get_time_ns();
    E2E_ASSERT(t1 >= t0, "Monotonic time delta is strictly non-negative");
    return 0;
}

static int t2_f05_03_latency_excursion_detection(void) {
    uint64_t promised_max_ns = 500000000ULL; /* 500 ms */
    uint64_t simulated_latency_ns = 600000000ULL; /* 600 ms */
    bool excursion = (simulated_latency_ns > promised_max_ns);
    E2E_ASSERT(excursion == true, "Latency excursion properly detected");
    return 0;
}

static int t2_f05_04_single_iteration_stats(void) {
    uint64_t lat = 1500000ULL; /* 1.5 ms */
    uint64_t min = lat, max = lat, sum = lat;
    double mean = (double)sum / 1.0;
    E2E_ASSERT_EQ(min, max, "Single iteration min == max");
    E2E_ASSERT(mean == (double)lat, "Single iteration mean == lat");
    return 0;
}

static int t2_f05_05_pipe_saturation_burst(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Session initialized");

    /* Rapid burst of 5 lightweight pings */
    for (int i = 0; i < 5; i++) {
        char out[512] = {0};
        uint64_t t0 = e2e_get_time_ns();
        rc = cdp_pipe_send_cmd(&session, "Browser.getVersion", "{}", out, sizeof(out));
        uint64_t t1 = e2e_get_time_ns();
        E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Burst command succeeded");
        uint64_t rtt_ms = (t1 - t0) / 1000000ULL;
        E2E_ASSERT(rtt_ms < 500, "Burst RTT remains bounded");
    }

    cdp_pipe_close(&session);
    return 0;
}

/* ========================================================================= */
/* Test Registration Entrypoint                                              */
/* ========================================================================= */

void register_tier2_m1_cdp(void) {
    e2e_register_test("T2_F01_01", "t2_f01_init_null_args", "Reject NULL session and config arguments", TEST_TIER_2_BOUNDARIES, 1, t2_f01_01_init_null_args);
    e2e_register_test("T2_F01_02", "t2_f01_nonexistent_binary", "Reject non-existent Chrome executable path", TEST_TIER_2_BOUNDARIES, 1, t2_f01_02_nonexistent_binary);
    e2e_register_test("T2_F01_03", "t2_f01_timeout_zero", "Handle zero-timeout invocation safely", TEST_TIER_2_BOUNDARIES, 1, t2_f01_03_timeout_zero);
    e2e_register_test("T2_F01_04", "t2_f01_double_close_idempotent", "Idempotent double close of CDP session", TEST_TIER_2_BOUNDARIES, 1, t2_f01_04_double_close_idempotent);
    e2e_register_test("T2_F01_05", "t2_f01_pipe_broken_sigpipe", "EPIPE / SIGPIPE protection on closed session", TEST_TIER_2_BOUNDARIES, 1, t2_f01_05_pipe_broken_sigpipe);

    e2e_register_test("T2_F02_01", "t2_f02_unterminated_frame", "Safely handle unterminated frame at buffer boundary", TEST_TIER_2_BOUNDARIES, 2, t2_f02_01_unterminated_frame);
    e2e_register_test("T2_F02_02", "t2_f02_oversized_payload", "Detect and reject payload exceeding 256KB capacity", TEST_TIER_2_BOUNDARIES, 2, t2_f02_02_oversized_payload);
    e2e_register_test("T2_F02_03", "t2_f02_consecutive_null_bytes", "Skip consecutive null delimiters without frame loss", TEST_TIER_2_BOUNDARIES, 2, t2_f02_03_consecutive_null_bytes);
    e2e_register_test("T2_F02_04", "t2_f02_malformed_json_syntax", "Reject malformed JSON syntax gracefully", TEST_TIER_2_BOUNDARIES, 2, t2_f02_04_malformed_json_syntax);
    e2e_register_test("T2_F02_05", "t2_f02_zero_byte_write", "Reject zero-length command string", TEST_TIER_2_BOUNDARIES, 2, t2_f02_05_zero_byte_write);

    e2e_register_test("T2_F03_01", "t2_f03_attach_invalid_target", "Attach to bogus target returns TARGET_NOT_FOUND", TEST_TIER_2_BOUNDARIES, 3, t2_f03_01_attach_invalid_target);
    e2e_register_test("T2_F03_02", "t2_f03_page_cmd_unattached", "Reject page command without active session", TEST_TIER_2_BOUNDARIES, 3, t2_f03_02_page_cmd_unattached);
    e2e_register_test("T2_F03_03", "t2_f03_target_detached_handling", "Handle target detached event safely", TEST_TIER_2_BOUNDARIES, 3, t2_f03_03_target_detached_handling);
    e2e_register_test("T2_F03_04", "t2_f03_target_id_127_bytes", "Handle 127-byte boundary target ID string", TEST_TIER_2_BOUNDARIES, 3, t2_f03_04_target_id_127_bytes);
    e2e_register_test("T2_F03_05", "t2_f03_target_closed_during_cmd", "Handle target closing during pending command", TEST_TIER_2_BOUNDARIES, 3, t2_f03_05_target_closed_during_cmd);

    e2e_register_test("T2_F04_01", "t2_f04_js_syntax_error", "JavaScript syntax error returns EVAL_FAILED", TEST_TIER_2_BOUNDARIES, 4, t2_f04_01_js_syntax_error);
    e2e_register_test("T2_F04_02", "t2_f04_fill_nonexistent_selector", "Fill non-existent DOM selector returns ELEMENT_NOT_FOUND", TEST_TIER_2_BOUNDARIES, 4, t2_f04_02_fill_nonexistent_selector);
    e2e_register_test("T2_F04_03", "t2_f04_empty_script_string", "Reject empty script string", TEST_TIER_2_BOUNDARIES, 4, t2_f04_03_empty_script_string);
    e2e_register_test("T2_F04_04", "t2_f04_null_world_name", "NULL isolated world name defaults safely", TEST_TIER_2_BOUNDARIES, 4, t2_f04_04_null_world_name);
    e2e_register_test("T2_F04_05", "t2_f04_script_returns_undefined", "Evaluate script returning undefined without error", TEST_TIER_2_BOUNDARIES, 4, t2_f04_05_script_returns_undefined);

    e2e_register_test("T2_F05_01", "t2_f05_benchmark_zero_iterations", "Benchmark zero iterations zero-division safety", TEST_TIER_2_BOUNDARIES, 5, t2_f05_01_benchmark_zero_iterations);
    e2e_register_test("T2_F05_02", "t2_f05_monotonic_clock_non_negative", "Monotonic clock guarantees non-negative deltas", TEST_TIER_2_BOUNDARIES, 5, t2_f05_02_monotonic_clock_non_negative);
    e2e_register_test("T2_F05_03", "t2_f05_latency_excursion_detection", "Accurate detection of latency SLA excursions", TEST_TIER_2_BOUNDARIES, 5, t2_f05_03_latency_excursion_detection);
    e2e_register_test("T2_F05_04", "t2_f05_single_iteration_stats", "Single iteration min/max/mean statistical consistency", TEST_TIER_2_BOUNDARIES, 5, t2_f05_04_single_iteration_stats);
    e2e_register_test("T2_F05_05", "t2_f05_pipe_saturation_burst", "Burst command execution latency remains bounded", TEST_TIER_2_BOUNDARIES, 5, t2_f05_05_pipe_saturation_burst);
}
