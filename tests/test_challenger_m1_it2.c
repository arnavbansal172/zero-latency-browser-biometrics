/**
 * @file test_challenger_m1_it2.c
 * @brief Independent Challenger Empirical Stress, Latency & Resilience Verification Suite.
 *
 * Authored by: Challenger 1 (M1 It2 Stress & Latency Challenger)
 * Tests:
 * 1. 1,500-command high-frequency burst across anonymous pipe (throughput >4,000 ops/s, warm RTT <1.0 ms).
 * 2. Rapid connect/disconnect cycles (10 cycles) with strict FD leak & zombie process auditing.
 * 3. Adversarial broken pipe simulation (SIGKILL, closed write/read FDs, SIGPIPE immunity, multi-close idempotency).
 * 4. JSON parser depth-disambiguation and batch buffer overflow safety boundaries.
 *
 * Conforms to C11, POSIX.1-2008.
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
#include <dirent.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <assert.h>

#include "cdp_pipe.h"
#include "cdp_dom_inject.h"

extern bool cdp_pipe_extract_response_id(const char *json, uint32_t *out_id);
extern bool cdp_pipe_match_cmd_id(const char *json, uint32_t expected_id);

#define BURST_COUNT 1500
#define RAPID_CYCLES 10

static inline uint64_t get_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

static int count_open_fds(void) {
    int count = 0;
    DIR *dir = opendir("/proc/self/fd");
    if (!dir) return -1;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (de->d_name[0] != '.') {
            count++;
        }
    }
    closedir(dir);
    return count;
}

static void get_process_memory(long *rss_kb, long *size_kb) {
    *rss_kb = 0;
    *size_kb = 0;
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            sscanf(line + 6, "%ld", rss_kb);
        } else if (strncmp(line, "VmSize:", 7) == 0) {
            sscanf(line + 7, "%ld", size_kb);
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

/* ------------------------------------------------------------------------- */
/* CHALLENGE TEST 1: 1,500-COMMAND BURST & LATENCY SLA VERIFICATION         */
/* ------------------------------------------------------------------------- */
static void challenge_burst_and_latency(void) {
    printf("=======================================================================\n");
    printf(" [CHALLENGER TEST 1] 1,500-COMMAND BURST & LATENCY SLA VERIFICATION\n");
    printf("=======================================================================\n");

    const char *html =
        "data:text/html,"
        "<!DOCTYPE html><html><body>"
        "  <div id='val'>0</div>"
        "  <script>window.acc = 0;</script>"
        "</body></html>";

    long rss_start = 0, size_start = 0;
    get_process_memory(&rss_start, &size_start);

    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, html);
    assert(rc == CDP_SUCCESS);
    assert(session.is_alive == true);

    /* Warm-up 10 evaluations */
    char warm_buf[256];
    for (int w = 0; w < 10; w++) {
        rc = cdp_pipe_eval_isolated(&session, "bench_world", "1 + 1", warm_buf, sizeof(warm_buf));
        assert(rc == CDP_SUCCESS);
    }

    double *latencies = (double *)calloc(BURST_COUNT, sizeof(double));
    assert(latencies != NULL);

    double sum_us = 0.0;
    double min_us = 1e9;
    double max_us = 0.0;

    printf("Executing burst of %d commands over CDP pipe...\n", BURST_COUNT);
    uint64_t t_burst_start = get_time_ns();

    for (int i = 0; i < BURST_COUNT; i++) {
        char cmd[128];
        snprintf(cmd, sizeof(cmd), "window.acc = %d; window.acc * 3;", i + 1);

        char out_resp[512];
        uint64_t t0 = get_time_ns();
        rc = cdp_pipe_eval_isolated(&session, "bench_world", cmd, out_resp, sizeof(out_resp));
        uint64_t t1 = get_time_ns();

        if (rc != CDP_SUCCESS) {
            fprintf(stderr, "FATAL: Burst iteration %d failed: code %d (%s)\n",
                    i, rc, cdp_strerror(rc));
            assert(rc == CDP_SUCCESS);
        }

        int expected = (i + 1) * 3;
        char exp_str[32];
        snprintf(exp_str, sizeof(exp_str), "%d", expected);
        assert(strstr(out_resp, exp_str) != NULL);

        double us = (double)(t1 - t0) / 1000.0;
        latencies[i] = us;
        sum_us += us;
        if (us < min_us) min_us = us;
        if (us > max_us) max_us = us;
    }

    uint64_t t_burst_end = get_time_ns();
    double total_ms = (double)(t_burst_end - t_burst_start) / 1e6;
    double ops_sec = ((double)BURST_COUNT / total_ms) * 1000.0;

    qsort(latencies, BURST_COUNT, sizeof(double), compare_doubles);
    double p50 = latencies[(int)(BURST_COUNT * 0.50)];
    double p90 = latencies[(int)(BURST_COUNT * 0.90)];
    double p95 = latencies[(int)(BURST_COUNT * 0.95)];
    double p99 = latencies[(int)(BURST_COUNT * 0.99)];
    double mean = sum_us / (double)BURST_COUNT;

    long rss_end = 0, size_end = 0;
    get_process_memory(&rss_end, &size_end);

    printf("  • Commands Executed:    %d\n", BURST_COUNT);
    printf("  • Total Burst Time:     %.2f ms (%.3f s)\n", total_ms, total_ms / 1000.0);
    printf("  • Throughput:           %.1f ops/sec (SLA: > 4,000 ops/sec)\n", ops_sec);
    printf("  • Min Latency:          %.2f µs (%.3f ms)\n", min_us, min_us / 1000.0);
    printf("  • p50 Median RTT:       %.2f µs (%.3f ms) (SLA: < 1.0 ms)\n", p50, p50 / 1000.0);
    printf("  • p90 RTT:              %.2f µs (%.3f ms)\n", p90, p90 / 1000.0);
    printf("  • p95 RTT:              %.2f µs (%.3f ms)\n", p95, p95 / 1000.0);
    printf("  • p99 Tail RTT:         %.2f µs (%.3f ms)\n", p99, p99 / 1000.0);
    printf("  • Mean RTT:             %.2f µs (%.3f ms) (SLA: < 1.0 ms)\n", mean, mean / 1000.0);
    printf("  • Max RTT:              %.2f µs (%.3f ms)\n", max_us, max_us / 1000.0);
    printf("  • Memory VmRSS Delta:   %+ld KB (From %ld to %ld KB)\n", rss_end - rss_start, rss_start, rss_end);

    rc = cdp_pipe_close(&session);
    assert(rc == CDP_SUCCESS);
    free(latencies);

    /* Enforce SLA Gates */
    if (ops_sec < 4000.0) {
        fprintf(stderr, "ASSERTION FAILED: Throughput %.1f ops/sec < SLA 4000.0 ops/sec\n", ops_sec);
        assert(ops_sec >= 4000.0);
    }
    if (p50 > 1000.0) {
        fprintf(stderr, "ASSERTION FAILED: Median RTT %.2f µs > SLA 1000.0 µs\n", p50);
        assert(p50 <= 1000.0);
    }
    if (mean > 1000.0) {
        fprintf(stderr, "ASSERTION FAILED: Mean RTT %.2f µs > SLA 1000.0 µs\n", mean);
        assert(mean <= 1000.0);
    }

    printf("  ✓ [CHALLENGER TEST 1 PASSED]: Throughput %.1f ops/s (>4000) and p50 %.2f µs (<1.0ms) verified!\n\n",
           ops_sec, p50);
}

/* ------------------------------------------------------------------------- */
/* CHALLENGE TEST 2: RAPID CONNECT/DISCONNECT & LEAK AUDIT                   */
/* ------------------------------------------------------------------------- */
static void challenge_rapid_connect_disconnect_leak_audit(void) {
    printf("=======================================================================\n");
    printf(" [CHALLENGER TEST 2] RAPID CONNECT/DISCONNECT & RESOURCE LEAK AUDIT (%d CYCLES)\n", RAPID_CYCLES);
    printf("=======================================================================\n");

    int initial_fds = count_open_fds();
    printf("  • Baseline open file descriptors in host process: %d\n", initial_fds);

    for (int i = 1; i <= RAPID_CYCLES; i++) {
        char url[256];
        snprintf(url, sizeof(url), "data:text/html,<html><body><h1 id='c'>CYCLE_%d</h1></body></html>", i);

        CdpPipeSession session;
        int rc = cdp_pipe_init(&session, NULL, url);
        assert(rc == CDP_SUCCESS);
        assert(session.is_alive == true);
        assert(session.chrome_pid > 0);

        pid_t child_pid = session.chrome_pid;
        pid_t child_pgid = session.chrome_pgid;
        char profile_dir[256];
        snprintf(profile_dir, sizeof(profile_dir), "%s", session.profile_dir);

        /* Evaluate quick assertion */
        char text[64];
        rc = cdp_dom_get_text(&session, "#c", text, sizeof(text));
        assert(rc == CDP_SUCCESS);
        char exp[64];
        snprintf(exp, sizeof(exp), "CYCLE_%d", i);
        assert(strcmp(text, exp) == 0);

        /* Clean close */
        rc = cdp_pipe_close(&session);
        assert(rc == CDP_SUCCESS);
        assert(session.is_alive == false);
        assert(session.chrome_pid == -1);

        /* Process reaping check: waitpid on child_pid must return -1 with ECHILD */
        int st = 0;
        pid_t wr = waitpid(child_pid, &st, WNOHANG);
        assert(wr == -1 && errno == ECHILD);

        /* Profile excision check: directory must no longer exist */
        assert(access(profile_dir, F_OK) != 0);

        /* Process group check: Chrome sub-processes (zygote/crashpad) may take a few ms to finish exit */
        bool pgid_cleared = false;
        for (int k = 0; k < 25; k++) {
            int kr = kill(-child_pgid, 0);
            if (kr == -1 && errno == ESRCH) {
                pgid_cleared = true;
                break;
            }
            usleep(10000); /* 10 ms */
        }
        assert(pgid_cleared == true);

        /* File descriptor audit */
        int current_fds = count_open_fds();
        if (current_fds != initial_fds) {
            fprintf(stderr, "FATAL: File descriptor leak detected in cycle %d! Initial=%d, Current=%d\n",
                    i, initial_fds, current_fds);
            assert(current_fds == initial_fds);
        }

        printf("  [Cycle %d/%d] Verified: Child %d reaped, profile deleted, FD count %d == %d.\n",
               i, RAPID_CYCLES, (int)child_pid, current_fds, initial_fds);
    }

    printf("  ✓ [CHALLENGER TEST 2 PASSED]: 0 FD leaks, 0 zombie processes, 0 leftover temp dirs.\n\n");
}

/* ------------------------------------------------------------------------- */
/* CHALLENGE TEST 3: BROKEN PIPE & ADVERSARIAL SIGNAL RESILIENCE             */
/* ------------------------------------------------------------------------- */
static void challenge_broken_pipe_and_signals(void) {
    printf("=======================================================================\n");
    printf(" [CHALLENGER TEST 3] BROKEN PIPE & ADVERSARIAL SIGNAL RESILIENCE\n");
    printf("=======================================================================\n");

    /* Subtest 3.1: Abrupt SIGKILL to running Chrome */
    {
        printf("► Subtest 3.1: External SIGKILL of Chrome process group...\n");
        CdpPipeSession session;
        int rc = cdp_pipe_init(&session, NULL, "about:blank");
        assert(rc == CDP_SUCCESS);

        pid_t pgid = session.chrome_pgid;
        assert(pgid > 0);

        /* Kill child process group */
        kill(-pgid, SIGKILL);
        usleep(40000); /* 40ms */

        /* Attempt evaluate on broken pipe before isolated world creation */
        char out_buf[256];
        rc = cdp_pipe_eval_isolated(&session, "dead_world", "1 + 1", out_buf, sizeof(out_buf));
        printf("  • Broken pipe eval (cold) rc: %d (%s) [Safe error return]\n", rc, cdp_strerror(rc));
        assert(rc < 0);

        /* Liveness check */
        assert(cdp_pipe_is_alive(&session) == false);

        /* Close cleanup */
        rc = cdp_pipe_close(&session);
        assert(rc == CDP_SUCCESS);
        printf("  ✓ Subtest 3.1 passed: Handled cold SIGKILL safely without SIGPIPE crash.\n");
    }

    /* Subtest 3.1b: Abrupt SIGKILL during warm active session */
    {
        printf("► Subtest 3.1b: External SIGKILL of warm active Chrome session...\n");
        CdpPipeSession session;
        int rc = cdp_pipe_init(&session, NULL, "about:blank");
        assert(rc == CDP_SUCCESS);

        char out_buf[256];
        rc = cdp_pipe_eval_isolated(&session, "warm_world", "10 + 20", out_buf, sizeof(out_buf));
        assert(rc == CDP_SUCCESS);
        assert(strstr(out_buf, "30") != NULL);

        pid_t pgid = session.chrome_pgid;
        kill(-pgid, SIGKILL);
        usleep(40000); /* 40ms */

        rc = cdp_pipe_eval_isolated(&session, "warm_world", "1 + 1", out_buf, sizeof(out_buf));
        printf("  • Broken pipe eval (warm) rc: %d (%s) [Safe error return]\n", rc, cdp_strerror(rc));
        assert(rc == CDP_ERR_PIPE_IO || rc == CDP_ERR_NOT_CONNECTED);
        assert(cdp_pipe_is_alive(&session) == false);

        rc = cdp_pipe_close(&session);
        assert(rc == CDP_SUCCESS);
        printf("  ✓ Subtest 3.1b passed: Handled warm SIGKILL safely without SIGPIPE crash.\n");
    }

    /* Subtest 3.2: Immediate re-init after crash */
    {
        printf("► Subtest 3.2: Immediate re-init and command dispatch after crash...\n");
        CdpPipeSession session;
        int rc = cdp_pipe_init(&session, NULL, "about:blank");
        assert(rc == CDP_SUCCESS);

        char out[128];
        rc = cdp_pipe_eval_isolated(&session, "revive_world", "40 + 2", out, sizeof(out));
        assert(rc == CDP_SUCCESS);
        assert(strstr(out, "42") != NULL);

        rc = cdp_pipe_close(&session);
        assert(rc == CDP_SUCCESS);
        printf("  ✓ Subtest 3.2 passed: Recovery session operating normally.\n");
    }

    /* Subtest 3.3: Close idempotency (10 repeated calls) */
    {
        printf("► Subtest 3.3: 10 repeated close calls on same session...\n");
        CdpPipeSession session;
        int rc = cdp_pipe_init(&session, NULL, "about:blank");
        assert(rc == CDP_SUCCESS);

        for (int c = 0; c < 10; c++) {
            rc = cdp_pipe_close(&session);
            assert(rc == CDP_SUCCESS);
        }
        printf("  ✓ Subtest 3.3 passed: 10 consecutive close() invocations idempotent.\n");
    }

    /* Subtest 3.4: Host closed write descriptor */
    {
        printf("► Subtest 3.4: Write descriptor closed before command send...\n");
        CdpPipeSession session;
        int rc = cdp_pipe_init(&session, NULL, "about:blank");
        assert(rc == CDP_SUCCESS);

        close(session.write_fd);
        session.write_fd = -1;

        char out[128];
        rc = cdp_pipe_send_cmd(&session, "Browser.getVersion", NULL, out, sizeof(out));
        assert(rc == CDP_ERR_NOT_CONNECTED);

        rc = cdp_pipe_close(&session);
        assert(rc == CDP_SUCCESS);
        printf("  ✓ Subtest 3.4 passed: Invalid write descriptor safely handled.\n");
    }

    /* Subtest 3.5: Host closed read descriptor */
    {
        printf("► Subtest 3.5: Read descriptor closed before command receive...\n");
        CdpPipeSession session;
        int rc = cdp_pipe_init(&session, NULL, "about:blank");
        assert(rc == CDP_SUCCESS);

        close(session.read_fd);
        session.read_fd = -1;

        char out[128];
        rc = cdp_pipe_eval_isolated(&session, "w", "1", out, sizeof(out));
        assert(rc < 0);

        rc = cdp_pipe_close(&session);
        assert(rc == CDP_SUCCESS);
        printf("  ✓ Subtest 3.5 passed: Invalid read descriptor safely handled.\n");
    }

    printf("  ✓ [CHALLENGER TEST 3 PASSED]: Broken pipe & signal resilience verified.\n\n");
}

/* ------------------------------------------------------------------------- */
/* CHALLENGE TEST 4: PARSER DISAMBIGUATION & BATCH OVERFLOW EDGES            */
/* ------------------------------------------------------------------------- */
static void challenge_parser_and_batch_boundaries(void) {
    printf("=======================================================================\n");
    printf(" [CHALLENGER TEST 4] JSON DISAMBIGUATION & BATCH OVERFLOW BOUNDARIES\n");
    printf("=======================================================================\n");

    /* Subtest 4.1: Prefix Disambiguation */
    {
        uint32_t id = 0;
        assert(cdp_pipe_extract_response_id("{\"id\":4,\"result\":{}}", &id) && id == 4);
        assert(cdp_pipe_extract_response_id("{\"id\":40,\"result\":{}}", &id) && id == 40);
        assert(cdp_pipe_extract_response_id("{\"id\":400,\"result\":{}}", &id) && id == 400);

        /* Match helper */
        assert(cdp_pipe_match_cmd_id("{\"id\":4,\"result\":{}}", 4) == true);
        assert(cdp_pipe_match_cmd_id("{\"id\":40,\"result\":{}}", 4) == false);
        assert(cdp_pipe_match_cmd_id("{\"id\":400,\"result\":{}}", 4) == false);
        printf("  ✓ Subtest 4.1 passed: Root ID prefix disambiguation confirmed.\n");
    }

    /* Subtest 4.2: Nested ID in String Literal */
    {
        const char *nested_in_str =
            "{\"desc\":\"This string mentions \\\"id\\\":4 explicitly\",\"id\":42}";
        uint32_t id = 0;
        bool ok = cdp_pipe_extract_response_id(nested_in_str, &id);
        assert(ok == true);
        assert(id == 42);
        assert(cdp_pipe_match_cmd_id(nested_in_str, 4) == false);
        assert(cdp_pipe_match_cmd_id(nested_in_str, 42) == true);
        printf("  ✓ Subtest 4.2 passed: Escaped quotes and nested string keys ignored.\n");
    }

    /* Subtest 4.3: Batch buffer boundary overflow check */
    {
        CdpDomAction actions[180];
        for (int i = 0; i < 180; i++) {
            actions[i].type = CDP_DOM_ACT_FILL;
            snprintf(actions[i].selector, sizeof(actions[i].selector), "#button_action_item_%04d_test", i);
            snprintf(actions[i].value, sizeof(actions[i].value), "stress_test_val_%04d", i);
            actions[i].timeout_ms = 0;
        }

        CdpPipeSession session;
        int rc = cdp_pipe_init(&session, NULL, "about:blank");
        assert(rc == CDP_SUCCESS);

        char batch_out[1024];
        rc = cdp_dom_execute_batch(&session, actions, 180, batch_out, sizeof(batch_out));
        printf("  • 180-action batch returned: %d (%s) [Expected %d: Buffer Overflow]\n",
               rc, cdp_strerror(rc), CDP_ERR_BUFFER_OVERFLOW);
        assert(rc == CDP_ERR_BUFFER_OVERFLOW);

        /* Session must remain healthy */
        char out[64];
        rc = cdp_pipe_eval_isolated(&session, "check_world", "7 * 6", out, sizeof(out));
        assert(rc == CDP_SUCCESS);
        assert(strstr(out, "42") != NULL);

        rc = cdp_pipe_close(&session);
        assert(rc == CDP_SUCCESS);
        printf("  ✓ Subtest 4.3 passed: Batch buffer overflow safely rejected with clean session.\n");
    }

    printf("  ✓ [CHALLENGER TEST 4 PASSED]: Parser & batch overflow edge cases verified.\n\n");
}

int main(void) {
    printf("=======================================================================\n");
    printf(" STARTING INDEPENDENT CHALLENGER EMPIRICAL VERIFICATION HARNESS\n");
    printf(" Target: M1 CDP Anonymous Pipe Engine & DOM Injector\n");
    printf("=======================================================================\n\n");

    challenge_burst_and_latency();
    challenge_rapid_connect_disconnect_leak_audit();
    challenge_broken_pipe_and_signals();
    challenge_parser_and_batch_boundaries();

    printf("=======================================================================\n");
    printf(" ALL INDEPENDENT CHALLENGER TESTS PASSED EMPIRICALLY (100%% PASS)\n");
    printf("=======================================================================\n");
    return 0;
}
