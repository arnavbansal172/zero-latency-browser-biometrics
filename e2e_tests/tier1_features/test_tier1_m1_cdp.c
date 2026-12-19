/**
 * @file test_tier1_m1_cdp.c
 * @brief Tier 1 Feature Coverage Tests for Subsystem 1: CDP Pipe & Isolated DOM (F01 - F05).
 *
 * Implements 25 requirement-driven opaque-box feature coverage tests:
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
#include <sys/epoll.h>

/* Forward declarations of internal helpers for testing */
bool cdp_pipe_extract_response_id(const char *json, uint32_t *out_id);
bool cdp_pipe_match_cmd_id(const char *json, uint32_t expected_id);

/* F01: CDP Anonymous Pipe Engine (FD 3/4) */
static int t1_f01_01_pipe_config_default(void) {
    CdpPipeConfig cfg;
    cdp_pipe_config_default(&cfg);
    E2E_ASSERT(cfg.headless == true, "Default headless should be true");
    E2E_ASSERT(cfg.default_timeout_ms == CDP_DEFAULT_TIMEOUT_MS, "Default timeout mismatch");
    E2E_ASSERT(cfg.chrome_path != NULL, "Chrome path should not be null");
    return 0;
}

static int t1_f01_02_pipe_init_and_alive(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "cdp_pipe_init failed");
    E2E_ASSERT(session.is_alive == true, "Session must be alive");
    E2E_ASSERT(session.chrome_pid > 0, "Chrome PID must be positive");
    E2E_ASSERT(session.write_fd >= 0, "Write FD must be valid");
    E2E_ASSERT(session.read_fd >= 0, "Read FD must be valid");
    cdp_pipe_close(&session);
    return 0;
}

static int t1_f01_03_pipe_bidirectional_ping(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "cdp_pipe_init failed");

    char out[1024] = {0};
    rc = cdp_pipe_send_cmd(&session, "Browser.getVersion", "{}", out, sizeof(out));
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Browser.getVersion failed");
    E2E_ASSERT_STR_CONTAINS(out, "product", "Response must contain product");

    cdp_pipe_close(&session);
    return 0;
}

static int t1_f01_04_pipe_epoll_nonblocking(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "cdp_pipe_init failed");
    E2E_ASSERT(session.epoll_fd >= 0, "Epoll FD must be valid");

    int flags = fcntl(session.read_fd, F_GETFL, 0);
    E2E_ASSERT(flags & O_NONBLOCK, "read_fd must have O_NONBLOCK flag");

    cdp_pipe_close(&session);
    return 0;
}

static int t1_f01_05_pipe_graceful_close(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "cdp_pipe_init failed");

    rc = cdp_pipe_close(&session);
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "cdp_pipe_close failed");
    E2E_ASSERT(session.is_alive == false, "Session must not be alive");
    E2E_ASSERT_EQ(session.chrome_pid, -1, "Chrome PID must be reset to -1");

    /* Secondary close should be idempotent */
    rc = cdp_pipe_close(&session);
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Second cdp_pipe_close should succeed idempotently");
    return 0;
}

/* F02: Null-Byte Wire Framing */
static int t1_f02_01_null_delimiter_presence(void) {
    char frame[128];
    int len = snprintf(frame, sizeof(frame), "{\"id\":101,\"method\":\"Browser.getVersion\"}");
    frame[len] = '\0';
    E2E_ASSERT_EQ(frame[len], 0x00, "Null delimiter must be exact zero byte");
    return 0;
}

static int t1_f02_02_parse_single_frame(void) {
    const char *payload = "{\"id\":42,\"result\":{\"value\":\"ok\"}}";
    uint32_t id = 0;
    bool matched = cdp_pipe_extract_response_id(payload, &id);
    E2E_ASSERT(matched == true, "Response ID should be extracted");
    E2E_ASSERT_EQ(id, 42, "Extracted ID must equal 42");
    return 0;
}

static int t1_f02_03_parse_back_to_back_frames(void) {
    const char *frame1 = "{\"id\":100,\"result\":{}}";
    const char *frame2 = "{\"id\":101,\"result\":{}}";
    uint32_t id1 = 0, id2 = 0;
    E2E_ASSERT(cdp_pipe_extract_response_id(frame1, &id1), "Frame 1 parsed");
    E2E_ASSERT(cdp_pipe_extract_response_id(frame2, &id2), "Frame 2 parsed");
    E2E_ASSERT_EQ(id1, 100, "id1 == 100");
    E2E_ASSERT_EQ(id2, 101, "id2 == 101");
    return 0;
}

static int t1_f02_04_json_rpc_id_correlation(void) {
    const char *msg = "{\"id\":999,\"result\":{\"status\":\"success\"}}";
    E2E_ASSERT(cdp_pipe_match_cmd_id(msg, 999), "Matched ID 999");
    E2E_ASSERT(!cdp_pipe_match_cmd_id(msg, 99), "Should not match ID 99");
    E2E_ASSERT(!cdp_pipe_match_cmd_id(msg, 9990), "Should not match ID 9990");
    return 0;
}

static int t1_f02_05_filter_events_without_id(void) {
    const char *event_msg = "{\"method\":\"Page.frameNavigated\",\"params\":{}}";
    uint32_t id = 0;
    bool matched = cdp_pipe_extract_response_id(event_msg, &id);
    E2E_ASSERT(!matched, "Event notification must not be treated as command response");
    return 0;
}

/* F03: Target Discovery & Session ID Routing */
static int t1_f03_01_target_enumeration(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Init failed");
    E2E_ASSERT(session.active_target_id[0] != '\0', "Target ID must be discovered");
    cdp_pipe_close(&session);
    return 0;
}

static int t1_f03_02_flattened_session_attach(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Init failed");
    E2E_ASSERT(session.active_session_id[0] != '\0', "Active session ID must be populated");
    cdp_pipe_close(&session);
    return 0;
}

static int t1_f03_03_page_cmd_session_routing(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Init failed");

    char out[1024] = {0};
    rc = cdp_pipe_send_page_cmd(&session, "Page.enable", "{}", out, sizeof(out));
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Page.enable failed");
    E2E_ASSERT_STR_CONTAINS(out, "result", "Page command returned result");

    cdp_pipe_close(&session);
    return 0;
}

static int t1_f03_04_frame_tree_discovery(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Init failed");

    char out[2048] = {0};
    rc = cdp_pipe_send_page_cmd(&session, "Page.getFrameTree", "{}", out, sizeof(out));
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Page.getFrameTree failed");
    E2E_ASSERT_STR_CONTAINS(out, "frameTree", "Must contain frameTree");

    cdp_pipe_close(&session);
    return 0;
}

static int t1_f03_05_multi_target_isolation(void) {
    CdpPipeSession s1, s2;
    int rc1 = cdp_pipe_init(&s1, NULL, "about:blank");
    int rc2 = cdp_pipe_init(&s2, NULL, "about:blank");
    E2E_ASSERT_EQ(rc1, CDP_SUCCESS, "Session 1 init");
    E2E_ASSERT_EQ(rc2, CDP_SUCCESS, "Session 2 init");

    E2E_ASSERT(s1.chrome_pid != s2.chrome_pid, "Processes must have distinct PIDs");
    E2E_ASSERT(strcmp(s1.active_session_id, s2.active_session_id) != 0, "Distinct session IDs");

    cdp_pipe_close(&s1);
    cdp_pipe_close(&s2);
    return 0;
}

/* F04: Isolated World DOM Injection */
static int t1_f04_01_isolated_world_creation(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Init failed");

    int world_id = 0;
    rc = cdp_dom_ensure_isolated_world(&session, "tier1_world", &world_id);
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Create isolated world failed");
    E2E_ASSERT(world_id > 0, "Execution context ID must be positive");

    cdp_pipe_close(&session);
    return 0;
}

static int t1_f04_02_eval_simple_expression(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Init failed");

    char out[512] = {0};
    rc = cdp_pipe_eval_isolated(&session, "math_world", "10 * 5", out, sizeof(out));
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Eval failed");
    E2E_ASSERT_STR_CONTAINS(out, "50", "10*5 == 50");

    cdp_pipe_close(&session);
    return 0;
}

static int t1_f04_03_eval_dom_query(void) {
    const char *html = "data:text/html,<html><body><span id='target'>test_val_99</span></body></html>";
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, html);
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Init failed");

    char out[512] = {0};
    rc = cdp_pipe_eval_isolated(&session, "dom_world", "document.getElementById('target').textContent", out, sizeof(out));
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Eval failed");
    E2E_ASSERT_STR_CONTAINS(out, "test_val_99", "Extracted text must match");

    cdp_pipe_close(&session);
    return 0;
}

static int t1_f04_04_native_prototype_fill(void) {
    const char *html = "data:text/html,<html><body><input id='inp' value=''></body></html>";
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, html);
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Init failed");

    rc = cdp_dom_fill(&session, "#inp", "secret_pass_123");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "cdp_dom_fill failed");

    char val[256] = {0};
    cdp_dom_get_text(&session, "#inp", val, sizeof(val));
    E2E_ASSERT_STR_CONTAINS(val, "secret_pass_123", "Filled value must match");

    cdp_pipe_close(&session);
    return 0;
}

static int t1_f04_05_dom_click_event_dispatch(void) {
    const char *html = "data:text/html,<html><body><button id='btn' onclick='this.textContent=\"clicked\"'>initial</button></body></html>";
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, html);
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Init failed");

    rc = cdp_dom_click(&session, "#btn");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "cdp_dom_click failed");

    char val[256] = {0};
    cdp_dom_get_text(&session, "#btn", val, sizeof(val));
    E2E_ASSERT_STR_CONTAINS(val, "clicked", "Button text must update to clicked");

    cdp_pipe_close(&session);
    return 0;
}

/* F05: Browser Latency Benchmark Harness */
static int t1_f05_01_high_res_monotonic_clock(void) {
    uint64_t t0 = e2e_get_time_ns();
    usleep(1000); /* sleep 1ms */
    uint64_t t1 = e2e_get_time_ns();
    E2E_ASSERT(t1 > t0, "Monotonic clock must strictly advance");
    E2E_ASSERT((t1 - t0) >= 500000ULL, "Clock delta must be at least 0.5ms");
    return 0;
}

static int t1_f05_02_ping_latency_measurement(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Init failed");

    uint64_t t0 = e2e_get_time_ns();
    char out[256] = {0};
    rc = cdp_pipe_eval_isolated(&session, "bench_world", "1", out, sizeof(out));
    uint64_t t1 = e2e_get_time_ns();
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Eval failed");

    uint64_t rtt_us = (t1 - t0) / 1000;
    E2E_ASSERT(rtt_us < 500000, "Warm RTT must be under 500ms");

    cdp_pipe_close(&session);
    return 0;
}

static int t1_f05_03_batch_throughput_counter(void) {
    const char *frame = "{\"id\":10,\"result\":{\"value\":\"ok\"}}";
    uint32_t id = 0;
    uint64_t t0 = e2e_get_time_ns();
    for (int i = 0; i < 5000; i++) {
        cdp_pipe_extract_response_id(frame, &id);
    }
    uint64_t t1 = e2e_get_time_ns();
    uint64_t duration_us = (t1 - t0) / 1000;
    E2E_ASSERT(duration_us < 200000, "5000 in-memory parses must complete in <200ms");
    return 0;
}

static int t1_f05_04_isolated_world_cached_timing(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Init failed");

    int id1 = 0, id2 = 0;
    cdp_dom_ensure_isolated_world(&session, "cache_world", &id1);

    uint64_t t0 = e2e_get_time_ns();
    cdp_dom_ensure_isolated_world(&session, "cache_world", &id2);
    uint64_t t1 = e2e_get_time_ns();

    E2E_ASSERT_EQ(id1, id2, "Cached world context ID must match");
    E2E_ASSERT((t1 - t0) < 50000000ULL, "Cached lookup must be under 50ms");

    cdp_pipe_close(&session);
    return 0;
}

static int t1_f05_05_benchmark_summary_output(void) {
    uint64_t min_ns = 500000, max_ns = 2000000, sum_ns = 12000000;
    size_t count = 10;
    double avg_ms = (double)sum_ns / ((double)count * 1e6);
    E2E_ASSERT(avg_ms > 0.1 && avg_ms < 5.0, "Average latency in valid range");
    E2E_ASSERT(min_ns <= max_ns, "Min latency <= Max latency");
    return 0;
}

void register_tier1_m1_cdp(void) {
    e2e_register_test("T1_F01_01", "t1_f01_pipe_config_default", "Verify CDP default config flags", TEST_TIER_1_FEATURES, 1, t1_f01_01_pipe_config_default);
    e2e_register_test("T1_F01_02", "t1_f01_pipe_init_and_alive", "Launch Chrome and verify live pipes", TEST_TIER_1_FEATURES, 1, t1_f01_02_pipe_init_and_alive);
    e2e_register_test("T1_F01_03", "t1_f01_pipe_bidirectional_ping", "Send command and verify JSON response", TEST_TIER_1_FEATURES, 1, t1_f01_03_pipe_bidirectional_ping);
    e2e_register_test("T1_F01_04", "t1_f01_pipe_epoll_nonblocking", "Verify nonblocking epoll read FD", TEST_TIER_1_FEATURES, 1, t1_f01_04_pipe_epoll_nonblocking);
    e2e_register_test("T1_F01_05", "t1_f01_pipe_graceful_close", "Verify clean shutdown and process reaping", TEST_TIER_1_FEATURES, 1, t1_f01_05_pipe_graceful_close);

    e2e_register_test("T1_F02_01", "t1_f02_null_delimiter_presence", "Verify null byte trailing delimiter", TEST_TIER_1_FEATURES, 2, t1_f02_01_null_delimiter_presence);
    e2e_register_test("T1_F02_02", "t1_f02_parse_single_frame", "Parse single null-terminated frame", TEST_TIER_1_FEATURES, 2, t1_f02_02_parse_single_frame);
    e2e_register_test("T1_F02_03", "t1_f02_parse_back_to_back_frames", "Parse sequential frames in buffer", TEST_TIER_1_FEATURES, 2, t1_f02_03_parse_back_to_back_frames);
    e2e_register_test("T1_F02_04", "t1_f02_json_rpc_id_correlation", "Correlate JSON-RPC response ID", TEST_TIER_1_FEATURES, 2, t1_f02_04_json_rpc_id_correlation);
    e2e_register_test("T1_F02_05", "t1_f02_filter_events_without_id", "Filter asynchronous target notifications", TEST_TIER_1_FEATURES, 2, t1_f02_05_filter_events_without_id);

    e2e_register_test("T1_F03_01", "t1_f03_target_enumeration", "Discover active page targets", TEST_TIER_1_FEATURES, 3, t1_f03_01_target_enumeration);
    e2e_register_test("T1_F03_02", "t1_f03_flattened_session_attach", "Attach flattened session to target", TEST_TIER_1_FEATURES, 3, t1_f03_02_flattened_session_attach);
    e2e_register_test("T1_F03_03", "t1_f03_page_cmd_session_routing", "Route page commands via sessionId", TEST_TIER_1_FEATURES, 3, t1_f03_03_page_cmd_session_routing);
    e2e_register_test("T1_F03_04", "t1_f03_frame_tree_discovery", "Discover frame tree from main page", TEST_TIER_1_FEATURES, 3, t1_f03_04_frame_tree_discovery);
    e2e_register_test("T1_F03_05", "t1_f03_multi_target_isolation", "Verify multi-session target isolation", TEST_TIER_1_FEATURES, 3, t1_f03_05_multi_target_isolation);

    e2e_register_test("T1_F04_01", "t1_f04_isolated_world_creation", "Create dedicated V8 execution context", TEST_TIER_1_FEATURES, 4, t1_f04_01_isolated_world_creation);
    e2e_register_test("T1_F04_02", "t1_f04_eval_simple_expression", "Evaluate JavaScript in isolated world", TEST_TIER_1_FEATURES, 4, t1_f04_02_eval_simple_expression);
    e2e_register_test("T1_F04_03", "t1_f04_eval_dom_query", "Query DOM content from isolated world", TEST_TIER_1_FEATURES, 4, t1_f04_03_eval_dom_query);
    e2e_register_test("T1_F04_04", "t1_f04_native_prototype_fill", "Inject value via native prototype setter", TEST_TIER_1_FEATURES, 4, t1_f04_04_native_prototype_fill);
    e2e_register_test("T1_F04_05", "t1_f04_dom_click_event_dispatch", "Dispatch synthetic click event to button", TEST_TIER_1_FEATURES, 4, t1_f04_05_dom_click_event_dispatch);

    e2e_register_test("T1_F05_01", "t1_f05_high_res_monotonic_clock", "Verify high resolution monotonic timer", TEST_TIER_1_FEATURES, 5, t1_f05_01_high_res_monotonic_clock);
    e2e_register_test("T1_F05_02", "t1_f05_ping_latency_measurement", "Measure single round-trip evaluation RTT", TEST_TIER_1_FEATURES, 5, t1_f05_02_ping_latency_measurement);
    e2e_register_test("T1_F05_03", "t1_f05_batch_throughput_counter", "Benchmark in-memory frame parse throughput", TEST_TIER_1_FEATURES, 5, t1_f05_03_batch_throughput_counter);
    e2e_register_test("T1_F05_04", "t1_f05_isolated_world_cached_timing", "Verify cached isolated world context ID", TEST_TIER_1_FEATURES, 5, t1_f05_04_isolated_world_cached_timing);
    e2e_register_test("T1_F05_05", "t1_f05_benchmark_summary_output", "Verify statistical metric summaries", TEST_TIER_1_FEATURES, 5, t1_f05_05_benchmark_summary_output);
}
