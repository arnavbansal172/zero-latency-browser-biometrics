/**
 * @file stress_test_cdp.c
 * @brief Empirical Stress-Test & Resilience Verification Harness for CDP Pipe Engine.
 *
 * Evaluates:
 * 1. High-frequency burst test: 1,000 consecutive commands across FD 3/4.
 *    - Measures tail latency (min, p50, p90, p99, max), throughput (ops/sec), and memory (VmRSS, VmSize).
 * 2. Rapid connect, navigation, and clean shutdown cycles (5 consecutive runs).
 *    - Validates target discovery, navigation, PID reaping, and profile excision.
 * 3. Handling of broken pipe:
 *    - Abrupt SIGKILL of Chrome root process.
 *    - Detection of EPIPE / closed descriptors without host termination or SIGPIPE abort.
 *    - Immediate re-initialization and recovery after broken pipe.
 *    - Idempotency of shutdown calls.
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
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <assert.h>

#include "cdp_pipe.h"
#include "cdp_dom_inject.h"

#define BURST_COUNT 1000
#define CYCLE_COUNT 5

static inline uint64_t get_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

static void get_process_memory(long *out_vm_rss_kb, long *out_vm_size_kb) {
    *out_vm_rss_kb = 0;
    *out_vm_size_kb = 0;
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            sscanf(line + 6, "%ld", out_vm_rss_kb);
        } else if (strncmp(line, "VmSize:", 7) == 0) {
            sscanf(line + 7, "%ld", out_vm_size_kb);
        }
    }
    fclose(f);
}

static int compare_doubles(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    if (da < db) return -1;
    if (da > db) return 1;
    return 0;
}

/**
 * @brief Stress Test 1: 1,000 Consecutive Command Burst across FD 3/4.
 */
static void run_burst_stress_test(void) {
    printf("=======================================================================\n");
    printf(" STRESS TEST 1: HIGH-FREQUENCY BURST (1,000 COMMANDS ACROSS FD 3/4)\n");
    printf("=======================================================================\n");

    const char *html =
        "data:text/html,"
        "<!DOCTYPE html><html><body>"
        "  <div id='cnt'>0</div>"
        "  <script>window.acc = 0;</script>"
        "</body></html>";

    long rss_before = 0, size_before = 0;
    get_process_memory(&rss_before, &size_before);

    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, html);
    assert(rc == CDP_SUCCESS);
    assert(session.is_alive == true);

    /* Warm-up: 5 iterations */
    char warmup_buf[256];
    for (int w = 0; w < 5; w++) {
        rc = cdp_pipe_eval_isolated(&session, "stress_world", "1 + 1", warmup_buf, sizeof(warmup_buf));
        assert(rc == CDP_SUCCESS);
    }

    double latencies[BURST_COUNT];
    double sum_latencies = 0.0;
    double min_lat = 1e9;
    double max_lat = 0.0;

    printf("Executing %d consecutive commands over anonymous pipe...\n", BURST_COUNT);
    uint64_t t_burst_start = get_time_ns();

    for (int i = 0; i < BURST_COUNT; i++) {
        char cmd[128];
        snprintf(cmd, sizeof(cmd), "window.acc = %d; window.acc * 2;", i + 1);

        char out_resp[512];
        uint64_t t0 = get_time_ns();
        rc = cdp_pipe_eval_isolated(&session, "stress_world", cmd, out_resp, sizeof(out_resp));
        uint64_t t1 = get_time_ns();

        if (rc != CDP_SUCCESS) {
            fprintf(stderr, "FATAL: Iteration %d failed with code %d (%s)\n",
                    i, rc, cdp_strerror(rc));
            assert(rc == CDP_SUCCESS);
        }

        /* Verify output correctness */
        int expected_val = (i + 1) * 2;
        char exp_str[32];
        snprintf(exp_str, sizeof(exp_str), "%d", expected_val);
        assert(strstr(out_resp, exp_str) != NULL);

        double us = (double)(t1 - t0) / 1e3;
        latencies[i] = us;
        sum_latencies += us;
        if (us < min_lat) min_lat = us;
        if (us > max_lat) max_lat = us;
    }

    uint64_t t_burst_end = get_time_ns();
    double total_burst_ms = (double)(t_burst_end - t_burst_start) / 1e6;

    long rss_after = 0, size_after = 0;
    get_process_memory(&rss_after, &size_after);

    /* Sort latencies for percentiles */
    qsort(latencies, BURST_COUNT, sizeof(double), compare_doubles);

    double p50 = latencies[(int)(BURST_COUNT * 0.50)];
    double p90 = latencies[(int)(BURST_COUNT * 0.90)];
    double p95 = latencies[(int)(BURST_COUNT * 0.95)];
    double p99 = latencies[(int)(BURST_COUNT * 0.99)];
    double avg = sum_latencies / (double)BURST_COUNT;
    double ops_per_sec = ((double)BURST_COUNT / total_burst_ms) * 1000.0;

    printf("\n► High-Frequency Burst Results (%d commands):\n", BURST_COUNT);
    printf("  • Total Elapsed Time:   %.2f ms (%.3f seconds)\n", total_burst_ms, total_burst_ms / 1000.0);
    printf("  • Throughput:           %.1f operations / sec\n", ops_per_sec);
    printf("  • Min Latency:          %.2f µs (%.3f ms)\n", min_lat, min_lat / 1e3);
    printf("  • p50 (Median) Latency: %.2f µs (%.3f ms)\n", p50, p50 / 1e3);
    printf("  • p90 Latency:          %.2f µs (%.3f ms)\n", p90, p90 / 1e3);
    printf("  • p95 Latency:          %.2f µs (%.3f ms)\n", p95, p95 / 1e3);
    printf("  • p99 Tail Latency:     %.2f µs (%.3f ms)\n", p99, p99 / 1e3);
    printf("  • Max Latency:          %.2f µs (%.3f ms)\n", max_lat, max_lat / 1e3);
    printf("  • Mean Latency:         %.2f µs (%.3f ms)\n", avg, avg / 1e3);

    printf("\n► Process Memory Footprint (Host Engine):\n");
    printf("  • VmRSS:   Before = %ld KB, After = %ld KB (Delta = %+ld KB)\n",
           rss_before, rss_after, rss_after - rss_before);
    printf("  • VmSize:  Before = %ld KB, After = %ld KB (Delta = %+ld KB)\n",
           size_before, size_after, size_after - size_before);

    rc = cdp_pipe_close(&session);
    assert(rc == CDP_SUCCESS);
    assert(session.is_alive == false);

    /* Assertions: p99 must be under 100ms, throughput must be > 300 ops/sec */
    assert(p99 < 100000.0); /* < 100 ms */
    assert(ops_per_sec >= 300.0);
    printf("  ✓ Stress Test 1 Passed: 1,000 commands executed with zero failures.\n\n");
}

/**
 * @brief Stress Test 2: Rapid Connect, Navigation, and Clean Shutdown Cycles (5 runs).
 */
static void run_rapid_cycle_test(void) {
    printf("=======================================================================\n");
    printf(" STRESS TEST 2: RAPID CONNECT, NAVIGATE & SHUTDOWN CYCLES (%d RUNS)\n", CYCLE_COUNT);
    printf("=======================================================================\n");

    for (int cycle = 1; cycle <= CYCLE_COUNT; cycle++) {
        uint64_t t0 = get_time_ns();
        char url[512];
        snprintf(url, sizeof(url),
                 "data:text/html,<!DOCTYPE html><html><body>"
                 "<h1 id='title'>Cycle_%d_Payload</h1>"
                 "<span id='marker'>MARKER_%d</span>"
                 "</body></html>",
                 cycle, cycle * 111);

        CdpPipeSession session;
        int rc = cdp_pipe_init(&session, NULL, url);
        assert(rc == CDP_SUCCESS);
        assert(session.is_alive == true);
        assert(session.chrome_pid > 0);

        pid_t spawned_pid = session.chrome_pid;
        char saved_profile[256];
        snprintf(saved_profile, sizeof(saved_profile), "%s", session.profile_dir);

        /* Verify active DOM content */
        char marker_text[128];
        rc = cdp_dom_get_text(&session, "#marker", marker_text, sizeof(marker_text));
        assert(rc == CDP_SUCCESS);

        char expected_marker[64];
        snprintf(expected_marker, sizeof(expected_marker), "MARKER_%d", cycle * 111);
        assert(strcmp(marker_text, expected_marker) == 0);

        /* Clean shutdown */
        rc = cdp_pipe_close(&session);
        assert(rc == CDP_SUCCESS);
        assert(session.is_alive == false);
        assert(session.chrome_pid == -1);

        /* Verify process has been reaped */
        int status = 0;
        pid_t wp = waitpid(spawned_pid, &status, WNOHANG);
        assert(wp == -1 && errno == ECHILD);

        /* Verify profile directory has been cleanly excised */
        assert(access(saved_profile, F_OK) != 0);

        uint64_t t1 = get_time_ns();
        double cycle_ms = (double)(t1 - t0) / 1e6;
        printf("  [Cycle %d/%d] Spawn -> Navigate -> Verify -> Close: %.2f ms (PID: %d, Profile: %s excised)\n",
               cycle, CYCLE_COUNT, cycle_ms, (int)spawned_pid, saved_profile);
    }

    printf("  ✓ Stress Test 2 Passed: %d rapid lifecycle iterations clean.\n\n", CYCLE_COUNT);
}

/**
 * @brief Stress Test 3: Broken Pipe Resilience & Signal Safety.
 */
static void run_broken_pipe_test(void) {
    printf("=======================================================================\n");
    printf(" STRESS TEST 3: BROKEN PIPE RESILIENCE & ADVERSARIAL SIGNAL SAFETY\n");
    printf("=======================================================================\n");

    /* Sub-test 3.1: Abrupt external SIGKILL while session is active */
    printf("► Sub-test 3.1: Simulating abrupt Chrome process termination (SIGKILL)...\n");
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    assert(rc == CDP_SUCCESS);
    assert(session.is_alive == true);

    char out_buf[256];
    rc = cdp_pipe_eval_isolated(&session, "surv_world", "21 * 2", out_buf, sizeof(out_buf));
    assert(rc == CDP_SUCCESS);
    assert(strstr(out_buf, "42") != NULL);

    pid_t target_pid = session.chrome_pid;
    printf("  • Active Chrome PID: %d. Sending external SIGKILL...\n", target_pid);

    /* Kill Chrome root process group with SIGKILL */
    kill(-session.chrome_pgid, SIGKILL);

    /* Wait briefly for OS to signal and terminate */
    usleep(50000); /* 50 ms */

    /* Attempt to send command over now-broken pipe */
    printf("  • Attempting cdp_pipe_eval_isolated over broken pipe...\n");
    rc = cdp_pipe_eval_isolated(&session, "surv_world", "1 + 1", out_buf, sizeof(out_buf));

    /* Must NOT crash or trigger SIGPIPE abort! Must return an error */
    printf("  • Result code: %d (%s) [Expected negative error]\n", rc, cdp_strerror(rc));
    assert(rc != CDP_SUCCESS);
    assert(rc == CDP_ERR_PIPE_IO || rc == CDP_ERR_NOT_CONNECTED);

    /* Liveness check must report false */
    bool alive = cdp_pipe_is_alive(&session);
    printf("  • cdp_pipe_is_alive() reports: %s\n", alive ? "TRUE" : "FALSE");
    assert(alive == false);

    /* Clean shutdown must execute safely even after child died */
    rc = cdp_pipe_close(&session);
    assert(rc == CDP_SUCCESS);
    assert(session.is_alive == false);
    printf("  ✓ Sub-test 3.1 Passed: Graceful recovery from abrupt SIGKILL.\n\n");

    /* Sub-test 3.2: Re-connection immediately following a broken pipe */
    printf("► Sub-test 3.2: Immediate re-connection and session creation after crash...\n");
    CdpPipeSession session2;
    rc = cdp_pipe_init(&session2, NULL, "about:blank");
    assert(rc == CDP_SUCCESS);
    assert(session2.is_alive == true);

    rc = cdp_pipe_eval_isolated(&session2, "fresh_world", "'reconnected_ok'", out_buf, sizeof(out_buf));
    assert(rc == CDP_SUCCESS);
    assert(strstr(out_buf, "reconnected_ok") != NULL);

    rc = cdp_pipe_close(&session2);
    assert(rc == CDP_SUCCESS);
    printf("  ✓ Sub-test 3.2 Passed: Immediate recovery & clean session execution.\n\n");

    /* Sub-test 3.3: Idempotency of cdp_pipe_close */
    printf("► Sub-test 3.3: Testing cdp_pipe_close idempotency (multiple calls)...\n");
    rc = cdp_pipe_close(&session2);
    assert(rc == CDP_SUCCESS);
    rc = cdp_pipe_close(&session2);
    assert(rc == CDP_SUCCESS);
    printf("  ✓ Sub-test 3.3 Passed: Multiple close calls are fully idempotent.\n\n");

    /* Sub-test 3.4: Host-side closed descriptor write */
    printf("► Sub-test 3.4: Testing host-side closed descriptor handling...\n");
    CdpPipeSession session3;
    rc = cdp_pipe_init(&session3, NULL, "about:blank");
    assert(rc == CDP_SUCCESS);

    /* Artificially close write descriptor */
    close(session3.write_fd);
    session3.write_fd = -1;

    /* Raw command should return CDP_ERR_NOT_CONNECTED */
    rc = cdp_pipe_send_cmd(&session3, "Browser.getVersion", NULL, out_buf, sizeof(out_buf));
    assert(rc == CDP_ERR_NOT_CONNECTED);

    /* Evaluation should also fail safely */
    rc = cdp_pipe_eval_isolated(&session3, "test_world", "1 + 1", out_buf, sizeof(out_buf));
    assert(rc < 0);

    rc = cdp_pipe_close(&session3);
    assert(rc == CDP_SUCCESS);
    printf("  ✓ Sub-test 3.4 Passed: Invalid descriptor safely rejected.\n\n");

    printf("  ✓ Stress Test 3 Passed: Broken pipe resilience fully verified.\n\n");
}

int main(void) {
    printf("=======================================================================\n");
    printf(" RUNNING CDP PIPE ENGINE ADVERSARIAL STRESS TEST & BENCHMARK HARNESS\n");
    printf("=======================================================================\n\n");

    run_burst_stress_test();
    run_rapid_cycle_test();
    run_broken_pipe_test();

    printf("=======================================================================\n");
    printf(" ALL ADVERSARIAL STRESS TESTS COMPLETED SUCCESSFULLY (100%% PASS)\n");
    printf("=======================================================================\n");
    return 0;
}
