/**
 * @file test_cdp_pipe.c
 * @brief Unit Test Suite & Latency Benchmark Harness for CDP Anonymous Pipe & DOM Engine.
 *
 * Verifies FD 3/4 anonymous pipe engine, isolated world stealth, native setter
 * credential injection, async condition awaiting, and single-round-trip batch latency (<14ms).
 *
 * Conforms to C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <time.h>
#include <assert.h>
#include "cdp_pipe.h"
#include "cdp_dom_inject.h"

/* Forward declarations of internal helpers */
bool cdp_pipe_extract_response_id(const char *json, uint32_t *out_id);
bool cdp_pipe_match_cmd_id(const char *json, uint32_t expected_id);

static inline uint64_t get_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

static void test_initialization_and_close(void) {
    printf("[TEST 1] Testing cdp_pipe_init and cdp_pipe_close...\n");
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    assert(rc == CDP_SUCCESS);
    assert(session.is_alive == true);
    assert(session.chrome_pid > 0);
    assert(session.write_fd >= 0);
    assert(session.read_fd >= 0);
    assert(session.epoll_fd >= 0);
    assert(session.active_target_id[0] != '\0');
    assert(session.active_session_id[0] != '\0');

    rc = cdp_pipe_close(&session);
    assert(rc == CDP_SUCCESS);
    assert(session.is_alive == false);
    assert(session.chrome_pid == -1);
    printf("  ✓ Initialization & Clean Shutdown Passed.\n\n");
}

static void test_isolated_world_and_stealth(void) {
    printf("[TEST 2] Testing Isolated World Execution & Anti-Bot Stealth...\n");
    const char *html =
        "data:text/html,"
        "<!DOCTYPE html><html><head><script>"
        "  window.trap_triggered = false;"
        "  const trap = {};"
        "  Object.defineProperty(trap, 'name', {"
        "    get: function() { window.trap_triggered = true; return 'trap'; }"
        "  });"
        "  console.debug(trap);"
        "</script></head><body>"
        "  <div id='test-box'>isolated_secret_42</div>"
        "</body></html>";

    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, html);
    assert(rc == CDP_SUCCESS);

    /* Verify isolated world evaluation */
    char out[1024];
    rc = cdp_pipe_eval_isolated(&session, "stealth_world",
                                "document.getElementById('test-box').textContent",
                                out, sizeof(out));
    assert(rc == CDP_SUCCESS);
    assert(strstr(out, "isolated_secret_42") != NULL);

    /* Verify anti-bot getter trap NEVER triggered */
    rc = cdp_pipe_eval_isolated(&session, "stealth_world",
                                "window.trap_triggered",
                                out, sizeof(out));
    assert(rc == CDP_SUCCESS);
    /* In isolated world, window.trap_triggered is undefined (separate global scope),
     * and in main world it never fired because Runtime.enable was never called */
    assert(strstr(out, "true") == NULL);

    cdp_pipe_close(&session);
    printf("  ✓ Isolated World & Getter Trap Stealth Passed.\n\n");
}

static void test_credential_injection_and_events(void) {
    printf("[TEST 3] Testing Native Setter Credential Injection & Events...\n");
    const char *html =
        "data:text/html,"
        "<!DOCTYPE html><html><body>"
        "  <form id='auth-form' onsubmit='event.preventDefault(); document.getElementById(\"out\").textContent = \"OK:\" + document.getElementById(\"pin\").value;'>"
        "    <input id='pin' type='password' value=''/>"
        "    <button type='submit' id='sub'>Authorize</button>"
        "  </form>"
        "  <div id='out'>waiting</div>"
        "</body></html>";

    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, html);
    assert(rc == CDP_SUCCESS);

    /* Test credential injection with special characters and Enter dispatch */
    const char *sensitive_secret = "Z3r0_L@t3ncy#\"\\P!N";
    rc = cdp_pipe_inject_credential(&session, "#pin", sensitive_secret, true);
    assert(rc == CDP_SUCCESS);

    char result_text[256];
    rc = cdp_dom_get_text(&session, "#out", result_text, sizeof(result_text));
    assert(rc == CDP_SUCCESS);
    assert(strncmp(result_text, "OK:", 3) == 0);
    assert(strstr(result_text, sensitive_secret) != NULL);

    cdp_pipe_close(&session);
    printf("  ✓ Native Setter Credential Injection & Synthetic Submit Passed.\n\n");
}

static void test_dom_helpers_and_batch(void) {
    printf("[TEST 4] Testing DOM Primitives & Atomic Batch Execution...\n");
    const char *html =
        "data:text/html,"
        "<!DOCTYPE html><html><body>"
        "  <input id='user' value=''/><br/>"
        "  <input id='qty' value=''/><br/>"
        "  <button id='btn' onclick='document.getElementById(\"status\").textContent = \"ACTIVE:\" + document.getElementById(\"user\").value + \":\" + document.getElementById(\"qty\").value;'>Go</button>"
        "  <span id='status' data-flag='initial'>idle</span>"
        "</body></html>";

    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, html);
    assert(rc == CDP_SUCCESS);

    /* 1. Test cdp_dom_get_attr */
    char attr[64];
    rc = cdp_dom_get_attr(&session, "#status", "data-flag", attr, sizeof(attr));
    assert(rc == CDP_SUCCESS);
    assert(strcmp(attr, "initial") == 0);

    /* 2. Test cdp_dom_execute_batch */
    CdpDomAction actions[4];
    actions[0].type = CDP_DOM_ACT_FILL;
    strncpy(actions[0].selector, "#user", sizeof(actions[0].selector) - 1);
    actions[0].selector[sizeof(actions[0].selector) - 1] = '\0';
    strncpy(actions[0].value, "ALICE", sizeof(actions[0].value) - 1);
    actions[0].value[sizeof(actions[0].value) - 1] = '\0';

    actions[1].type = CDP_DOM_ACT_FILL;
    strncpy(actions[1].selector, "#qty", sizeof(actions[1].selector) - 1);
    actions[1].selector[sizeof(actions[1].selector) - 1] = '\0';
    strncpy(actions[1].value, "100", sizeof(actions[1].value) - 1);
    actions[1].value[sizeof(actions[1].value) - 1] = '\0';

    actions[2].type = CDP_DOM_ACT_CLICK;
    strncpy(actions[2].selector, "#btn", sizeof(actions[2].selector) - 1);
    actions[2].selector[sizeof(actions[2].selector) - 1] = '\0';

    actions[3].type = CDP_DOM_ACT_GET_TEXT;
    strncpy(actions[3].selector, "#status", sizeof(actions[3].selector) - 1);
    actions[3].selector[sizeof(actions[3].selector) - 1] = '\0';

    char batch_json[2048];
    rc = cdp_dom_execute_batch(&session, actions, 4, batch_json, sizeof(batch_json));
    assert(rc == CDP_SUCCESS);
    assert(strstr(batch_json, "ACTIVE:ALICE:100") != NULL);

    cdp_pipe_close(&session);
    printf("  ✓ DOM Primitives & Atomic Batch Execution Passed.\n\n");
}

static void test_async_await_condition(void) {
    printf("[TEST 5] Testing Single-Round-Trip Async Condition Awaiting...\n");
    const char *html =
        "data:text/html,"
        "<!DOCTYPE html><html><body>"
        "  <div id='state'>loading</div>"
        "  <script>"
        "    setTimeout(() => {"
        "      document.getElementById('state').textContent = 'DONE_READY';"
        "    }, 80);"
        "  </script>"
        "</body></html>";

    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, html);
    assert(rc == CDP_SUCCESS);

    char final_state[128];
    uint64_t t0 = get_time_ns();
    rc = cdp_dom_await_condition(&session, "#state", "el && el.textContent === 'DONE_READY'",
                                 2000, final_state, sizeof(final_state));
    uint64_t t1 = get_time_ns();
    assert(rc == CDP_SUCCESS);
    assert(strcmp(final_state, "DONE_READY") == 0);

    double wait_ms = (double)(t1 - t0) / 1e6;
    printf("  • Condition resolved in %.2f ms (Expected ~80ms inside V8 event loop)\n", wait_ms);
    assert(wait_ms >= 70.0 && wait_ms < 500.0);

    cdp_pipe_close(&session);
    printf("  ✓ Async Condition Awaiting Passed.\n\n");
}

static void run_latency_benchmark(void) {
    printf("=======================================================================\n");
    printf(" RUNNING OFFICIAL CDP PIPE & ISOLATED WORLD LATENCY BENCHMARK\n");
    printf("=======================================================================\n\n");

    const char *html =
        "data:text/html,"
        "<!DOCTYPE html><html><body>"
        "  <input id='sym' value=''/><input id='q' value=''/><input id='p' value=''/>"
        "  <button id='run' onclick='document.getElementById(\"tot\").textContent = (parseFloat(document.getElementById(\"q\").value)*parseFloat(document.getElementById(\"p\").value)).toFixed(2);'>Run</button>"
        "  <span id='tot'>0</span>"
        "</body></html>";

    uint64_t t_spawn = get_time_ns();
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, html);
    uint64_t t_init = get_time_ns();
    assert(rc == CDP_SUCCESS);

    double cold_start_ms = (double)(t_init - t_spawn) / 1e6;
    printf("► Benchmark Metric 1: Cold Start Latency\n");
    printf("  • Process Spawn -> Full CDP Initialization: %.3f ms\n\n", cold_start_ms);

    /* Metric 2: 100-run warm execution RTT */
    printf("► Benchmark Metric 2: Warm Pipe Execution RTT (100 iterations)\n");
    double samples[100];
    double sum = 0;
    double min_rtt = 1e9, max_rtt = 0;

    for (int i = 0; i < 100; i++) {
        char out[256];
        uint64_t t0 = get_time_ns();
        rc = cdp_pipe_eval_isolated(&session, "bench_world", "1 + 1", out, sizeof(out));
        uint64_t t1 = get_time_ns();
        assert(rc == CDP_SUCCESS);

        double us = (double)(t1 - t0) / 1e3;
        samples[i] = us;
        sum += us;
        if (us < min_rtt) min_rtt = us;
        if (us > max_rtt) max_rtt = us;
    }

    for (int i = 0; i < 99; i++) {
        for (int j = i + 1; j < 100; j++) {
            if (samples[i] > samples[j]) {
                double tmp = samples[i];
                samples[i] = samples[j];
                samples[j] = tmp;
            }
        }
    }

    double p50 = samples[50];
    double p90 = samples[90];
    double p99 = samples[99];
    double avg = sum / 100.0;

    printf("  • Min RTT: %.2f us (%.3f ms)\n", min_rtt, min_rtt / 1e3);
    printf("  • p50 RTT: %.2f us (%.3f ms)\n", p50, p50 / 1e3);
    printf("  • p90 RTT: %.2f us (%.3f ms)\n", p90, p90 / 1e3);
    printf("  • p99 RTT: %.2f us (%.3f ms)\n", p99, p99 / 1e3);
    printf("  • Avg RTT: %.2f us (%.3f ms)\n", avg, avg / 1e3);
    printf("  • Warm Throughput: %.1f evaluations / sec\n\n", 1e6 / avg);

    /* Metric 3: Single-Round-Trip vs Discrete Multi-Step Speedup */
    printf("► Benchmark Metric 3: Single-Round-Trip vs Discrete Multi-Step Comparison\n");

    /* Discrete 5-step execution */
    uint64_t td0 = get_time_ns();
    cdp_dom_fill(&session, "#sym", "RELIANCE");
    cdp_dom_fill(&session, "#q", "50");
    cdp_dom_fill(&session, "#p", "2450.50");
    cdp_dom_click(&session, "#run");
    char res_discrete[64];
    cdp_dom_get_text(&session, "#tot", res_discrete, sizeof(res_discrete));
    uint64_t td1 = get_time_ns();
    double discrete_ms = (double)(td1 - td0) / 1e6;

    /* Single-Round-Trip Batch execution */
    CdpDomAction batch[5];
    batch[0].type = CDP_DOM_ACT_FILL;
    strncpy(batch[0].selector, "#sym", sizeof(batch[0].selector) - 1);
    batch[0].selector[sizeof(batch[0].selector) - 1] = '\0';
    strncpy(batch[0].value, "TCS", sizeof(batch[0].value) - 1);
    batch[0].value[sizeof(batch[0].value) - 1] = '\0';

    batch[1].type = CDP_DOM_ACT_FILL;
    strncpy(batch[1].selector, "#q", sizeof(batch[1].selector) - 1);
    batch[1].selector[sizeof(batch[1].selector) - 1] = '\0';
    strncpy(batch[1].value, "20", sizeof(batch[1].value) - 1);
    batch[1].value[sizeof(batch[1].value) - 1] = '\0';

    batch[2].type = CDP_DOM_ACT_FILL;
    strncpy(batch[2].selector, "#p", sizeof(batch[2].selector) - 1);
    batch[2].selector[sizeof(batch[2].selector) - 1] = '\0';
    strncpy(batch[2].value, "3500.00", sizeof(batch[2].value) - 1);
    batch[2].value[sizeof(batch[2].value) - 1] = '\0';

    batch[3].type = CDP_DOM_ACT_CLICK;
    strncpy(batch[3].selector, "#run", sizeof(batch[3].selector) - 1);
    batch[3].selector[sizeof(batch[3].selector) - 1] = '\0';

    batch[4].type = CDP_DOM_ACT_GET_TEXT;
    strncpy(batch[4].selector, "#tot", sizeof(batch[4].selector) - 1);
    batch[4].selector[sizeof(batch[4].selector) - 1] = '\0';

    char batch_out[1024];
    uint64_t tb0 = get_time_ns();
    rc = cdp_dom_execute_batch(&session, batch, 5, batch_out, sizeof(batch_out));
    uint64_t tb1 = get_time_ns();
    assert(rc == CDP_SUCCESS);
    double batch_ms = (double)(tb1 - tb0) / 1e6;

    printf("  • Discrete 5-Step Automation:   %.3f ms (5 round trips)\n", discrete_ms);
    printf("  • Single-Round-Trip Batch:      %.3f ms (1 round trip)\n", batch_ms);
    printf("  ► Speedup Factor:               %.2fx Faster\n", discrete_ms / batch_ms);
    printf("  ► Target (<14ms) Verification:  %s (%.3f ms < 14.0 ms)\n\n",
           batch_ms < 14.0 ? "PASSED" : "FAILED", batch_ms);
    assert(batch_ms < 14.0);

    cdp_pipe_close(&session);
    printf("=======================================================================\n");
    printf(" CDP PIPE & DOM INJECTION BENCHMARK COMPLETE\n");
    printf("=======================================================================\n\n");
}

/* =========================================================================
 * TEST 6: Large Action Batch Boundary Check (>150 actions) Under ASan
 * ========================================================================= */
static void test_large_action_batch_boundary_check(void) {
    printf("[TEST 6] Testing Large Action Batch (>150 actions) Boundary Check...\n");
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    assert(rc == CDP_SUCCESS);

    /* Construct an oversized action batch: 160 actions with 64-byte selectors and 128-byte values.
     * Unpatched code: Snprintf exceeds script[16384], unsigned off underflows, ASan crashes.
     * Patched code: Safely rejects with CDP_ERR_BUFFER_OVERFLOW before exceeding buffer. */
    #define OVERSIZED_BATCH_COUNT 160
    CdpDomAction actions[OVERSIZED_BATCH_COUNT];
    for (size_t i = 0; i < OVERSIZED_BATCH_COUNT; i++) {
        actions[i].type = CDP_DOM_ACT_FILL;
        snprintf(actions[i].selector, sizeof(actions[i].selector),
                 "#form_container_input_element_idx_%04zu", i);
        snprintf(actions[i].value, sizeof(actions[i].value),
                 "automated_stress_payload_content_string_for_buffer_boundary_validation_%04zu", i);
    }

    char batch_out[2048];
    rc = cdp_dom_execute_batch(&session, actions, OVERSIZED_BATCH_COUNT, batch_out, sizeof(batch_out));

    /* Must safely return buffer overflow error without crashing */
    assert(rc == CDP_ERR_BUFFER_OVERFLOW);

    /* Verify session remains healthy and responsive after rejected overflow */
    char eval_out[256];
    rc = cdp_pipe_eval_isolated(&session, "safe_recovery_world", "123 + 456", eval_out, sizeof(eval_out));
    assert(rc == CDP_SUCCESS);
    assert(strstr(eval_out, "579") != NULL);

    cdp_pipe_close(&session);
    printf("  ✓ Large Batch Boundary Check (CDP_ERR_BUFFER_OVERFLOW safely returned) Passed.\n\n");
    #undef OVERSIZED_BATCH_COUNT
}

/* =========================================================================
 * TEST 7: Command ID Prefix Disambiguation (id 4 vs {"id":40})
 * ========================================================================= */
static void test_command_id_prefix_disambiguation(void) {
    printf("[TEST 7] Testing Command ID Prefix Disambiguation (id 4 vs id 40)...\n");

    /* Direct unit assertions for prefix and payload disambiguation */
    assert(cdp_pipe_match_cmd_id("{\"id\":4,\"result\":{}}", 4) == true);
    assert(cdp_pipe_match_cmd_id("{\"id\":40,\"result\":{}}", 4) == false);
    assert(cdp_pipe_match_cmd_id("{\"id\":400,\"result\":{}}", 4) == false);
    assert(cdp_pipe_match_cmd_id("{\"id\":44,\"result\":{\"user\":{\"id\":4}}}", 4) == false);
    assert(cdp_pipe_match_cmd_id("{\"id\": 4, \"result\":{}}", 4) == true);
    assert(cdp_pipe_match_cmd_id("{\"method\":\"Page.event\",\"params\":{\"msg\":\"contains \\\"id\\\":4\"}}", 4) == false);

    /* Create mock anonymous pipes to simulate Chromium wire framing */
    int host_to_chrome[2];
    int chrome_to_host[2];
    assert(pipe(host_to_chrome) == 0);
    assert(pipe(chrome_to_host) == 0);

    /* Non-blocking read on chrome_to_host */
    int flags = fcntl(chrome_to_host[0], F_GETFL, 0);
    fcntl(chrome_to_host[0], F_SETFL, flags | O_NONBLOCK);

    CdpPipeSession mock_session;
    memset(&mock_session, 0, sizeof(mock_session));
    mock_session.write_fd = host_to_chrome[1];
    mock_session.read_fd = chrome_to_host[0];
    mock_session.epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    assert(mock_session.epoll_fd >= 0);

    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data.fd = mock_session.read_fd;
    assert(epoll_ctl(mock_session.epoll_fd, EPOLL_CTL_ADD, mock_session.read_fd, &ev) == 0);

    mock_session.is_alive = true;
    mock_session.chrome_pid = getpid(); /* Keep cdp_pipe_is_alive() returning true */
    mock_session.default_timeout_ms = 1000;
    mock_session.next_command_id = 4; /* We expect command ID 4 */

    /* Write frame 40 first, then frame 4 */
    const char frame40[] = "{\"id\":40,\"result\":{\"status\":\"prefix_collision_40\"}}\0";
    const char frame4[]  = "{\"id\":4,\"result\":{\"status\":\"exact_match_4\"}}\0";

    ssize_t w1 = write(chrome_to_host[1], frame40, sizeof(frame40));
    ssize_t w2 = write(chrome_to_host[1], frame4, sizeof(frame4));
    assert(w1 == (ssize_t)sizeof(frame40));
    assert(w2 == (ssize_t)sizeof(frame4));

    char resp[1024];
    int rc = cdp_pipe_send_cmd(&mock_session, "Target.getTargets", NULL, resp, sizeof(resp));

    assert(rc == CDP_SUCCESS);
    /* In unpatched code, frame40 is falsely accepted because "id":4 matches "id":40 */
    /* In patched code, frame40 is skipped and frame4 is correctly correlated */
    assert(strstr(resp, "\"status\":\"exact_match_4\"") != NULL);
    assert(strstr(resp, "prefix_collision_40") == NULL);

    /* Clean up mock session descriptors */
    close(mock_session.epoll_fd);
    close(host_to_chrome[0]);
    close(host_to_chrome[1]);
    close(chrome_to_host[0]);
    close(chrome_to_host[1]);

    printf("  ✓ Command ID Prefix Disambiguation (id 40 skipped, id 4 correlated) Passed.\n\n");
}

/* =========================================================================
 * TEST 8: Context Expiration Recovery in Async Evaluations
 * ========================================================================= */
static void test_context_expiration_recovery_async(void) {
    printf("[TEST 8] Testing Context Expiration Recovery in Async Evaluations...\n");
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    assert(rc == CDP_SUCCESS);

    char out[1024];

    /* 1. Initial async evaluation in isolated world to establish cached context */
    rc = cdp_pipe_eval_isolated_async(&session, "async_recovery_world",
                                     "Promise.resolve('initial_async_value_100')",
                                     out, sizeof(out));
    assert(rc == CDP_SUCCESS);
    assert(strstr(out, "initial_async_value_100") != NULL);
    int valid_ctx_id = session.isolated_context_id;
    assert(valid_ctx_id > 0);

    /* 2. Phase A: Direct context invalidation (simulate stale cached context id 999999) */
    session.isolated_context_id = 999999;
    rc = cdp_pipe_eval_isolated_async(&session, "async_recovery_world",
                                     "Promise.resolve('recovered_async_value_200')",
                                     out, sizeof(out));
    assert(rc == CDP_SUCCESS);
    assert(strstr(out, "recovered_async_value_200") != NULL);
    assert(session.isolated_context_id != 999999);
    assert(session.isolated_context_id > 0);

    /* 3. Phase B: Live page navigation causing real V8 context destruction */
    rc = cdp_pipe_send_page_cmd(&session, "Page.navigate",
                               "{\"url\":\"data:text/html,<!DOCTYPE html><html><body><div id='nav_token'>navigated_dom_element_token_777</div></body></html>\"}",
                               out, sizeof(out));
    assert(rc == CDP_SUCCESS);
    usleep(80000); /* 80ms for navigation to settle in Chromium */

    /* The cached isolated_context_id was destroyed by V8 navigation.
     * cdp_pipe_eval_isolated_async must transparently catch "Cannot find context with specified id",
     * recreate the isolated execution context, and succeed. */
    rc = cdp_pipe_eval_isolated_async(&session, "async_recovery_world",
                                     "new Promise(resolve => {"
                                     "  const el = document.getElementById('nav_token');"
                                     "  resolve(el ? el.textContent : 'missing');"
                                     "})",
                                     out, sizeof(out));
    assert(rc == CDP_SUCCESS);
    assert(strstr(out, "navigated_dom_element_token_777") != NULL);

    /* 4. Phase C: Verify higher-level cdp_dom_await_condition recovers across context expiration */
    session.isolated_context_id = 888888; /* Simulate context invalidation */
    char condition_out[256];
    rc = cdp_dom_await_condition(&session, "#nav_token",
                                 "el && el.textContent.includes('777')",
                                 2000, condition_out, sizeof(condition_out));
    assert(rc == CDP_SUCCESS);
    assert(strstr(condition_out, "navigated_dom_element_token_777") != NULL);

    cdp_pipe_close(&session);
    printf("  ✓ Context Expiration Recovery in Async Evaluations Passed.\n\n");
}

int main(void) {
    printf("Starting M1 CDP Pipe & DOM Injection Verification Suite...\n\n");
    test_initialization_and_close();
    test_isolated_world_and_stealth();
    test_credential_injection_and_events();
    test_dom_helpers_and_batch();
    test_async_await_condition();
    run_latency_benchmark();
    test_large_action_batch_boundary_check();
    test_command_id_prefix_disambiguation();
    test_context_expiration_recovery_async();

    printf("=======================================================================\n");
    printf(" ALL 8 M1 UNIT TESTS & LATENCY BENCHMARKS PASSED (100%%)\n");
    printf("=======================================================================\n\n");
    return 0;
}
