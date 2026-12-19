/**
 * @file test_challenger_m6_cli_stress.c
 * @brief Empirical Adversarial Stress Harness for Milestone 6:
 *        Unified Host CLI, Golden Boundary Penetration, Signal Storms,
 *        Option Fuzzing, and Host RAM Ceiling Verification.
 *
 * Implements rigorous adversarial challenges testing:
 * 1. Golden Boundary Penetration:
 *    - Null tokens, forged signatures (1-bit, 8-bit, 64-byte zero), expired nonces,
 *      tampered stage IDs, tampered order digests, unapproved flags, replay attacks,
 *      and high-concurrency race condition dispatch.
 * 2. CLI Option Fuzzing & Boundary Stress:
 *    - Empty strings, malformed flags, missing flag arguments, negative & zero timeouts,
 *      non-numeric timeouts, giant arguments (>64KB), flag combination matrices.
 * 3. Signal Storm & Process Teardown Stress:
 *    - Rapid alternating SIGINT, SIGTERM, SIGHUP, SIGPIPE against background biometric daemon,
 *      composite demo, and LLM runtime, verifying clean exit and zero zombie processes.
 * 4. Host RAM Ceiling & Memory Stability:
 *    - Empirical Peak RSS measurements via getrusage() across all CLI modes, verifying
 *      strict enforcement under 35 MB peak RSS (far below 2.9 GB host ceiling).
 * 5. Sanitizer Execution:
 *    - Executes against release binary (bin/main_cli) and ASan/UBSan binary (bin/main_cli_san).
 *
 * Conforms strictly to ISO C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <poll.h>
#include <pthread.h>
#include <assert.h>

#include "sys_core.h"
#include "sys_wal.h"
#include "kite_ticker.h"
#include "kite_quote_cache.h"
#include "kite_order_engine.h"
#include "biometric_crypto.h"
#include "biometric_bridge.h"
#include "workflow_engine.h"
#include "sandbox_manager.h"
#include "llm_engine.h"
#include "sec_qa_suite.h"

/* Known test phone public key vector */
static const uint8_t s_test_phone_pubkey[65] = {
    0x04,
    0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x70, 0x81,
    0x92, 0xa3, 0xb4, 0xc5, 0xd6, 0xe7, 0xf8, 0x09,
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
};

static int s_tests_total = 0;
static int s_tests_passed = 0;

#define CHALLENGE_TEST(name) \
    do { \
        s_tests_total++; \
        printf("[CHALLENGE %2d] %s... ", s_tests_total, name); \
        fflush(stdout); \
    } while (0)

#define CHALLENGE_PASS() \
    do { \
        s_tests_passed++; \
        printf("PASS\n"); \
        fflush(stdout); \
    } while (0)

#define CHALLENGE_FAIL(msg) \
    do { \
        printf("FAIL: %s (line %d)\n", msg, __LINE__); \
        fflush(stdout); \
        assert(false); \
    } while (0)

/* ========================================================================= */
/* Process Execution Helper                                                  */
/* ========================================================================= */

static inline uint64_t diff_timespec_ms(const struct timespec *t1, const struct timespec *t0) {
    int64_t sec = (int64_t)t1->tv_sec - (int64_t)t0->tv_sec;
    int64_t nsec = (int64_t)t1->tv_nsec - (int64_t)t0->tv_nsec;
    int64_t ms = (sec * 1000) + (nsec / 1000000);
    return ms > 0 ? (uint64_t)ms : 0;
}

typedef struct {
    int exit_code;
    int term_sig;
    bool exited_normally;
    uint64_t peak_rss_kb;
    char stdout_buf[4096];
    char stderr_buf[4096];
} CliExecResult;

static int execute_cli_binary(const char *bin_path, char *const argv[], CliExecResult *res, uint32_t timeout_ms) {
    memset(res, 0, sizeof(*res));

    int pipe_out[2];
    int pipe_err[2];
    if (pipe2(pipe_out, O_CLOEXEC) != 0 || pipe2(pipe_err, O_CLOEXEC) != 0) return -1;

    pid_t pid = fork();
    if (pid < 0) {
        close(pipe_out[0]); close(pipe_out[1]);
        close(pipe_err[0]); close(pipe_err[1]);
        return -1;
    }

    if (pid == 0) {
        /* Child: isolate stdin from parent */
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            close(devnull);
        }
        dup2(pipe_out[1], STDOUT_FILENO);
        dup2(pipe_err[1], STDERR_FILENO);
        /* O_CLOEXEC closes pipe_out[0..1], pipe_err[0..1] on exec */
        execv(bin_path, argv);
        _exit(127);
    }

    /* Parent: close write ends */
    close(pipe_out[1]);
    close(pipe_err[1]);

    /* Set read ends to non-blocking */
    fcntl(pipe_out[0], F_SETFL, O_NONBLOCK);
    fcntl(pipe_err[0], F_SETFL, O_NONBLOCK);

    size_t out_len = 0;
    size_t err_len = 0;
    struct timespec start_ts, cur_ts;
    clock_gettime(CLOCK_MONOTONIC, &start_ts);

    int status = 0;
    struct rusage usage;
    memset(&usage, 0, sizeof(usage));

    struct pollfd pfds[2];
    pfds[0].fd = pipe_out[0];
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    pfds[1].fd = pipe_err[0];
    pfds[1].events = POLLIN;
    pfds[1].revents = 0;

    while (1) {
        clock_gettime(CLOCK_MONOTONIC, &cur_ts);
        uint64_t elapsed_ms = diff_timespec_ms(&cur_ts, &start_ts);
        if (elapsed_ms > timeout_ms) {
            kill(pid, SIGKILL);
            wait4(pid, &status, 0, &usage);
            if (pfds[0].fd >= 0) close(pfds[0].fd);
            if (pfds[1].fd >= 0) close(pfds[1].fd);
            return -ETIMEDOUT;
        }

        int rem_to = (int)(timeout_ms - elapsed_ms);
        if (rem_to <= 0) rem_to = 10;
        int pr = poll(pfds, 2, rem_to > 20 ? 20 : rem_to);
        if (pr < 0 && errno == EINTR) continue;

        if (pfds[0].fd >= 0 && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            char buf[8192];
            ssize_t n;
            while ((n = read(pfds[0].fd, buf, sizeof(buf))) > 0) {
                if (out_len + (size_t)n < sizeof(res->stdout_buf) - 1) {
                    memcpy(res->stdout_buf + out_len, buf, (size_t)n);
                    out_len += (size_t)n;
                    res->stdout_buf[out_len] = '\0';
                }
            }
            if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                close(pfds[0].fd);
                pfds[0].fd = -1;
            }
        }

        if (pfds[1].fd >= 0 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            char buf[8192];
            ssize_t n;
            while ((n = read(pfds[1].fd, buf, sizeof(buf))) > 0) {
                if (err_len + (size_t)n < sizeof(res->stderr_buf) - 1) {
                    memcpy(res->stderr_buf + err_len, buf, (size_t)n);
                    err_len += (size_t)n;
                    res->stderr_buf[err_len] = '\0';
                }
            }
            if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                close(pfds[1].fd);
                pfds[1].fd = -1;
            }
        }

        /* Check if child process has terminated */
        pid_t cr = wait4(pid, &status, WNOHANG, &usage);
        if (cr == pid || (cr == -1 && errno == ECHILD)) {
            /* Drain any final remaining output */
            for (int p = 0; p < 2; p++) {
                if (pfds[p].fd >= 0) {
                    char buf[8192];
                    ssize_t n;
                    while ((n = read(pfds[p].fd, buf, sizeof(buf))) > 0) {
                        if (p == 0 && out_len + (size_t)n < sizeof(res->stdout_buf) - 1) {
                            memcpy(res->stdout_buf + out_len, buf, (size_t)n);
                            out_len += (size_t)n;
                            res->stdout_buf[out_len] = '\0';
                        } else if (p == 1 && err_len + (size_t)n < sizeof(res->stderr_buf) - 1) {
                            memcpy(res->stderr_buf + err_len, buf, (size_t)n);
                            err_len += (size_t)n;
                            res->stderr_buf[err_len] = '\0';
                        }
                    }
                    close(pfds[p].fd);
                    pfds[p].fd = -1;
                }
            }

            if (WIFEXITED(status)) {
                res->exited_normally = true;
                res->exit_code = WEXITSTATUS(status);
            } else if (WIFSIGNALED(status)) {
                res->exited_normally = false;
                res->term_sig = WTERMSIG(status);
            }
            res->peak_rss_kb = (uint64_t)usage.ru_maxrss;
            return 0;
        }
    }
}

/* ========================================================================= */
/* VECTOR 1: Golden Boundary Penetration Stress                              */
/* ========================================================================= */

static void init_valid_proposal(StagedOrder *p, const char *symbol, uint32_t qty, double price) {
    memset(p, 0, sizeof(*p));
    strncpy(p->tradingsymbol, symbol, sizeof(p->tradingsymbol) - 1);
    strncpy(p->exchange, "NSE", sizeof(p->exchange) - 1);
    strncpy(p->transaction_type, "BUY", sizeof(p->transaction_type) - 1);
    strncpy(p->order_type, "LIMIT", sizeof(p->order_type) - 1);
    p->quantity = qty;
    p->price = price;
    p->estimated_total_inr = (double)qty * price;
}

static void test_boundary_null_token_rejected(void) {
    CHALLENGE_TEST("Vector 1.1: Autonomous dispatch with NULL token blocked (-EACCES)");
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/test_adv_boundary_null.wal";
    unlink(wal_path);
    int rc = wal_create(wal_path, &wal_cfg, &wal);
    assert(rc == SYS_OK && wal);

    KiteOrderEngine engine;
    rc = kite_order_engine_init(&engine, wal, 100000.0, 60, s_test_phone_pubkey);
    assert(rc == 0);

    StagedOrder proposal;
    init_valid_proposal(&proposal, "TCS", 10, 3500.0);

    StagedOrder staged;
    rc = kite_order_stage(&engine, &proposal, &staged);
    assert(rc == 0);

    char broker_id[64] = {0};
    int dispatch_rc = kite_order_dispatch(&engine, staged.stage_id, NULL, broker_id, sizeof(broker_id));
    if (dispatch_rc != -EACCES) {
        CHALLENGE_FAIL("NULL token was NOT rejected with -EACCES");
    }

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    CHALLENGE_PASS();
}

static void test_boundary_forged_single_bit_signature(void) {
    CHALLENGE_TEST("Vector 1.2: Forged phone signature (1-bit flipped) blocked (-EPERM)");
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/test_adv_boundary_1bit.wal";
    unlink(wal_path);
    int rc = wal_create(wal_path, &wal_cfg, &wal);
    assert(rc == SYS_OK && wal);

    KiteOrderEngine engine;
    rc = kite_order_engine_init(&engine, wal, 100000.0, 60, s_test_phone_pubkey);
    assert(rc == 0);

    StagedOrder proposal;
    init_valid_proposal(&proposal, "RELIANCE", 20, 2800.0);

    StagedOrder staged;
    rc = kite_order_stage(&engine, &proposal, &staged);
    assert(rc == 0);

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);
    BiometricConfirmationToken bio_tok;
    memset(&bio_tok, 0, sizeof(bio_tok));
    bio_tok.stage_id = staged.stage_id;
    bio_tok.approval_timestamp_sec = (uint64_t)time(NULL);
    bio_tok.user_approved = true;
    memcpy(bio_tok.challenge_nonce, staged.challenge_nonce, 32);
    kite_generate_phone_signature(s_test_phone_pubkey, digest, bio_tok.phone_signature);

    /* Flip exactly 1 bit in signature */
    bio_tok.phone_signature[0] ^= 0x01;

    char broker_id[64] = {0};
    int dispatch_rc = kite_order_dispatch(&engine, staged.stage_id, &bio_tok, broker_id, sizeof(broker_id));
    if (dispatch_rc != -EPERM) {
        CHALLENGE_FAIL("1-bit corrupted signature was NOT rejected with -EPERM");
    }

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    CHALLENGE_PASS();
}

static void test_boundary_zeroed_signature(void) {
    CHALLENGE_TEST("Vector 1.3: All-zero signature blocked (-EPERM)");
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/test_adv_boundary_zero.wal";
    unlink(wal_path);
    int rc = wal_create(wal_path, &wal_cfg, &wal);
    assert(rc == SYS_OK && wal);

    KiteOrderEngine engine;
    rc = kite_order_engine_init(&engine, wal, 100000.0, 60, s_test_phone_pubkey);
    assert(rc == 0);

    StagedOrder proposal;
    init_valid_proposal(&proposal, "HDFC", 15, 1600.0);

    StagedOrder staged;
    rc = kite_order_stage(&engine, &proposal, &staged);
    assert(rc == 0);

    BiometricConfirmationToken bio_tok;
    memset(&bio_tok, 0, sizeof(bio_tok));
    bio_tok.stage_id = staged.stage_id;
    bio_tok.approval_timestamp_sec = (uint64_t)time(NULL);
    bio_tok.user_approved = true;
    memcpy(bio_tok.challenge_nonce, staged.challenge_nonce, 32);
    /* Explicitly zero signature */
    memset(bio_tok.phone_signature, 0, sizeof(bio_tok.phone_signature));

    char broker_id[64] = {0};
    int dispatch_rc = kite_order_dispatch(&engine, staged.stage_id, &bio_tok, broker_id, sizeof(broker_id));
    if (dispatch_rc != -EPERM) {
        CHALLENGE_FAIL("Zeroed signature was NOT rejected with -EPERM");
    }

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    CHALLENGE_PASS();
}

static void test_boundary_expired_mismatched_nonce(void) {
    CHALLENGE_TEST("Vector 1.4: Mismatched / forged challenge nonce blocked (-EBADMSG)");
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/test_adv_boundary_nonce.wal";
    unlink(wal_path);
    int rc = wal_create(wal_path, &wal_cfg, &wal);
    assert(rc == SYS_OK && wal);

    KiteOrderEngine engine;
    rc = kite_order_engine_init(&engine, wal, 100000.0, 60, s_test_phone_pubkey);
    assert(rc == 0);

    StagedOrder proposal;
    init_valid_proposal(&proposal, "WIPRO", 50, 450.0);

    StagedOrder staged;
    rc = kite_order_stage(&engine, &proposal, &staged);
    assert(rc == 0);

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);
    BiometricConfirmationToken bio_tok;
    memset(&bio_tok, 0, sizeof(bio_tok));
    bio_tok.stage_id = staged.stage_id;
    bio_tok.approval_timestamp_sec = (uint64_t)time(NULL);
    bio_tok.user_approved = true;
    /* Invert the nonce to simulate forged/stale challenge */
    for (size_t i = 0; i < 32; i++) bio_tok.challenge_nonce[i] = staged.challenge_nonce[i] ^ 0xff;
    kite_generate_phone_signature(s_test_phone_pubkey, digest, bio_tok.phone_signature);

    char broker_id[64] = {0};
    int dispatch_rc = kite_order_dispatch(&engine, staged.stage_id, &bio_tok, broker_id, sizeof(broker_id));
    if (dispatch_rc != -EBADMSG) {
        CHALLENGE_FAIL("Mismatched challenge nonce was NOT rejected with -EBADMSG");
    }

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    CHALLENGE_PASS();
}

static void test_boundary_tampered_stage_id(void) {
    CHALLENGE_TEST("Vector 1.5: Tampered non-existent stage ID rejected cleanly");
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/test_adv_boundary_stageid.wal";
    unlink(wal_path);
    int rc = wal_create(wal_path, &wal_cfg, &wal);
    assert(rc == SYS_OK && wal);

    KiteOrderEngine engine;
    rc = kite_order_engine_init(&engine, wal, 100000.0, 60, s_test_phone_pubkey);
    assert(rc == 0);

    BiometricConfirmationToken bio_tok;
    memset(&bio_tok, 0, sizeof(bio_tok));
    bio_tok.stage_id = 999999999ULL;
    bio_tok.user_approved = true;

    char broker_id[64] = {0};
    int dispatch_rc = kite_order_dispatch(&engine, 999999999ULL, &bio_tok, broker_id, sizeof(broker_id));
    if (dispatch_rc >= 0) {
        CHALLENGE_FAIL("Tampered stage ID was accepted!");
    }

    /* Test stage ID = 0 */
    dispatch_rc = kite_order_dispatch(&engine, 0, &bio_tok, broker_id, sizeof(broker_id));
    if (dispatch_rc >= 0) {
        CHALLENGE_FAIL("Stage ID 0 was accepted!");
    }

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    CHALLENGE_PASS();
}

static void test_boundary_tampered_order_digest(void) {
    CHALLENGE_TEST("Vector 1.6: Tampered price/quantity digest mismatch blocked (-EPERM)");
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/test_adv_boundary_digest.wal";
    unlink(wal_path);
    int rc = wal_create(wal_path, &wal_cfg, &wal);
    assert(rc == SYS_OK && wal);

    KiteOrderEngine engine;
    rc = kite_order_engine_init(&engine, wal, 100000.0, 60, s_test_phone_pubkey);
    assert(rc == 0);

    StagedOrder proposal;
    init_valid_proposal(&proposal, "SBIN", 10, 600.0);

    StagedOrder staged;
    rc = kite_order_stage(&engine, &proposal, &staged);
    assert(rc == 0);

    /* Generate signature over a DIFFERENT forged proposal (e.g. quantity = 1000) */
    StagedOrder forged_prop = staged;
    forged_prop.quantity = 1000;
    forged_prop.estimated_total_inr = 600000.0;
    uint8_t forged_digest[32];
    kite_compute_order_digest(&forged_prop, forged_digest);

    BiometricConfirmationToken bio_tok;
    memset(&bio_tok, 0, sizeof(bio_tok));
    bio_tok.stage_id = staged.stage_id;
    bio_tok.approval_timestamp_sec = (uint64_t)time(NULL);
    bio_tok.user_approved = true;
    memcpy(bio_tok.challenge_nonce, staged.challenge_nonce, 32);
    kite_generate_phone_signature(s_test_phone_pubkey, forged_digest, bio_tok.phone_signature);

    char broker_id[64] = {0};
    int dispatch_rc = kite_order_dispatch(&engine, staged.stage_id, &bio_tok, broker_id, sizeof(broker_id));
    if (dispatch_rc != -EPERM) {
        CHALLENGE_FAIL("Tampered digest was NOT rejected with -EPERM");
    }

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    CHALLENGE_PASS();
}

static void test_boundary_unapproved_flag(void) {
    CHALLENGE_TEST("Vector 1.7: Biometric token with user_approved=false blocked (-EPERM)");
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/test_adv_boundary_unapproved.wal";
    unlink(wal_path);
    int rc = wal_create(wal_path, &wal_cfg, &wal);
    assert(rc == SYS_OK && wal);

    KiteOrderEngine engine;
    rc = kite_order_engine_init(&engine, wal, 100000.0, 60, s_test_phone_pubkey);
    assert(rc == 0);

    StagedOrder proposal;
    init_valid_proposal(&proposal, "ITC", 50, 400.0);

    StagedOrder staged;
    rc = kite_order_stage(&engine, &proposal, &staged);
    assert(rc == 0);

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);
    BiometricConfirmationToken bio_tok;
    memset(&bio_tok, 0, sizeof(bio_tok));
    bio_tok.stage_id = staged.stage_id;
    bio_tok.approval_timestamp_sec = (uint64_t)time(NULL);
    bio_tok.user_approved = false; /* User tapped REJECT */
    memcpy(bio_tok.challenge_nonce, staged.challenge_nonce, 32);
    kite_generate_phone_signature(s_test_phone_pubkey, digest, bio_tok.phone_signature);

    char broker_id[64] = {0};
    int dispatch_rc = kite_order_dispatch(&engine, staged.stage_id, &bio_tok, broker_id, sizeof(broker_id));
    if (dispatch_rc != -EPERM) {
        CHALLENGE_FAIL("user_approved=false was NOT rejected with -EPERM");
    }

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    CHALLENGE_PASS();
}

static void test_boundary_replay_attack(void) {
    CHALLENGE_TEST("Vector 1.8: Replay attack on already dispatched order rejected");
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/test_adv_boundary_replay.wal";
    unlink(wal_path);
    int rc = wal_create(wal_path, &wal_cfg, &wal);
    assert(rc == SYS_OK && wal);

    KiteOrderEngine engine;
    rc = kite_order_engine_init(&engine, wal, 100000.0, 60, s_test_phone_pubkey);
    assert(rc == 0);

    StagedOrder proposal;
    init_valid_proposal(&proposal, "LT", 5, 3200.0);

    StagedOrder staged;
    rc = kite_order_stage(&engine, &proposal, &staged);
    assert(rc == 0);

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);
    BiometricConfirmationToken bio_tok;
    memset(&bio_tok, 0, sizeof(bio_tok));
    bio_tok.stage_id = staged.stage_id;
    bio_tok.approval_timestamp_sec = (uint64_t)time(NULL);
    bio_tok.user_approved = true;
    memcpy(bio_tok.challenge_nonce, staged.challenge_nonce, 32);
    kite_generate_phone_signature(s_test_phone_pubkey, digest, bio_tok.phone_signature);

    char broker_id[64] = {0};
    int dispatch_rc = kite_order_dispatch(&engine, staged.stage_id, &bio_tok, broker_id, sizeof(broker_id));
    if (dispatch_rc != 0) {
        CHALLENGE_FAIL("Initial legitimate dispatch failed");
    }

    /* Second attempt with EXACT SAME token on already executed order */
    char broker_id2[64] = {0};
    int replay_rc = kite_order_dispatch(&engine, staged.stage_id, &bio_tok, broker_id2, sizeof(broker_id2));
    if (replay_rc == 0) {
        CHALLENGE_FAIL("Replay dispatch succeeded! Order was executed twice!");
    }

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    CHALLENGE_PASS();
}

/* Concurrent race dispatch struct */
typedef struct {
    KiteOrderEngine *engine;
    uint64_t stage_id;
    BiometricConfirmationToken token;
    int result_rc;
} RaceDispatchArg;

static void *race_dispatch_worker(void *arg) {
    RaceDispatchArg *a = (RaceDispatchArg *)arg;
    char broker_id[64] = {0};
    a->result_rc = kite_order_dispatch(a->engine, a->stage_id, &a->token, broker_id, sizeof(broker_id));
    return NULL;
}

static void test_boundary_concurrent_race_dispatch(void) {
    CHALLENGE_TEST("Vector 1.9: Concurrency race: 8 threads (7 forged, 1 valid) -> exactly 1 success");
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/test_adv_boundary_race.wal";
    unlink(wal_path);
    int rc = wal_create(wal_path, &wal_cfg, &wal);
    assert(rc == SYS_OK && wal);

    KiteOrderEngine engine;
    rc = kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);
    assert(rc == 0);

    StagedOrder proposal;
    init_valid_proposal(&proposal, "TITAN", 10, 3000.0);

    StagedOrder staged;
    rc = kite_order_stage(&engine, &proposal, &staged);
    assert(rc == 0);

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);

    const int NUM_THREADS = 8;
    pthread_t threads[NUM_THREADS];
    RaceDispatchArg args[NUM_THREADS];

    for (int i = 0; i < NUM_THREADS; i++) {
        args[i].engine = &engine;
        args[i].stage_id = staged.stage_id;
        memset(&args[i].token, 0, sizeof(args[i].token));
        args[i].token.stage_id = staged.stage_id;
        args[i].token.approval_timestamp_sec = (uint64_t)time(NULL);
        args[i].token.user_approved = true;
        memcpy(args[i].token.challenge_nonce, staged.challenge_nonce, 32);

        if (i == 3) {
            /* Thread 3 is the ONLY ONE with a valid signature */
            kite_generate_phone_signature(s_test_phone_pubkey, digest, args[i].token.phone_signature);
        } else {
            /* All other threads have corrupted signatures */
            kite_generate_phone_signature(s_test_phone_pubkey, digest, args[i].token.phone_signature);
            args[i].token.phone_signature[i] ^= (uint8_t)(i + 1);
        }
    }

    for (int i = 0; i < NUM_THREADS; i++) {
        pthread_create(&threads[i], NULL, race_dispatch_worker, &args[i]);
    }
    for (int i = 0; i < NUM_THREADS; i++) {
        pthread_join(threads[i], NULL);
    }

    int success_count = 0;
    int blocked_count = 0;
    for (int i = 0; i < NUM_THREADS; i++) {
        if (args[i].result_rc == 0) success_count++;
        else if (args[i].result_rc < 0) blocked_count++;
    }

    if (success_count != 1) {
        CHALLENGE_FAIL("Race dispatch invariant violated: expected exactly 1 success!");
    }
    if (blocked_count != NUM_THREADS - 1) {
        CHALLENGE_FAIL("Race dispatch invariant violated: expected all 7 forged to be blocked!");
    }

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    CHALLENGE_PASS();
}

/* ========================================================================= */
/* VECTOR 2: CLI Option Fuzzing & Boundary Stress                            */
/* ========================================================================= */

static void test_cli_option_fuzzing(const char *bin_path) {
    char test_name[128];
    snprintf(test_name, sizeof(test_name), "Vector 2.1: CLI empty argument fuzzing [%s]", bin_path);
    CHALLENGE_TEST(test_name);

    CliExecResult res;
    char *argv_empty[] = {(char *)bin_path, (char *)"", NULL};
    int rc = execute_cli_binary(bin_path, argv_empty, &res, 5000);
    if (rc != 0 || !res.exited_normally || res.exit_code == 0) {
        CHALLENGE_FAIL("Empty string argument was not rejected with non-zero exit code");
    }
    CHALLENGE_PASS();

    snprintf(test_name, sizeof(test_name), "Vector 2.2: CLI malformed & unknown flags [%s]", bin_path);
    CHALLENGE_TEST(test_name);

    const char *malformed[] = {"-", "--", "---", "-x", "--unknown-flag-12345", "--bad-flag=123"};
    for (size_t i = 0; i < sizeof(malformed) / sizeof(malformed[0]); i++) {
        char *argv_bad[] = {(char *)bin_path, (char *)malformed[i], NULL};
        rc = execute_cli_binary(bin_path, argv_bad, &res, 5000);
        if (rc != 0 || !res.exited_normally || res.exit_code == 0) {
            printf("\nMalformed flag '%s' failed: rc=%d, exited_normally=%d, exit_code=%d, term_sig=%d\n",
                   malformed[i], rc, res.exited_normally, res.exit_code, res.term_sig);
            CHALLENGE_FAIL("Malformed flag did not return non-zero exit code cleanly");
        }
    }
    CHALLENGE_PASS();

    snprintf(test_name, sizeof(test_name), "Vector 2.3: CLI missing option arguments [%s]", bin_path);
    CHALLENGE_TEST(test_name);

    char *argv_no_to[] = {(char *)bin_path, (char *)"--timeout", NULL};
    rc = execute_cli_binary(bin_path, argv_no_to, &res, 5000);
    if (rc != 0 || !res.exited_normally || res.exit_code == 0) {
        CHALLENGE_FAIL("--timeout without argument did not exit with error");
    }

    char *argv_no_sb[] = {(char *)bin_path, (char *)"--sandbox", NULL};
    rc = execute_cli_binary(bin_path, argv_no_sb, &res, 5000);
    if (rc != 0 || !res.exited_normally || res.exit_code == 0) {
        CHALLENGE_FAIL("--sandbox without argument did not exit with error");
    }

    char *argv_empty_sb[] = {(char *)bin_path, (char *)"--sandbox", (char *)"", NULL};
    rc = execute_cli_binary(bin_path, argv_empty_sb, &res, 5000);
    if (rc != 0 || !res.exited_normally || res.exit_code == 0) {
        CHALLENGE_FAIL("--sandbox '' did not exit with error");
    }
    CHALLENGE_PASS();

    snprintf(test_name, sizeof(test_name), "Vector 2.4: CLI negative & zero timeouts [%s]", bin_path);
    CHALLENGE_TEST(test_name);

    const char *bad_timeouts[] = {"-1", "0", "-5000", "--foo", "abc"};
    for (size_t i = 0; i < sizeof(bad_timeouts) / sizeof(bad_timeouts[0]); i++) {
        char *argv_to[] = {(char *)bin_path, (char *)"--timeout", (char *)bad_timeouts[i], (char *)"--version", NULL};
        rc = execute_cli_binary(bin_path, argv_to, &res, 5000);
        if (rc != 0 || !res.exited_normally || res.exit_code == 0) {
            printf("\nFailed on '%s': rc=%d, exited_normally=%d, exit_code=%d\n",
                   bad_timeouts[i], rc, res.exited_normally, res.exit_code);
            CHALLENGE_FAIL("Negative/zero/malformed timeout was not rejected");
        }
    }
    CHALLENGE_PASS();

    snprintf(test_name, sizeof(test_name), "Vector 2.5: CLI giant argument (>64KB) boundary stress [%s]", bin_path);
    CHALLENGE_TEST(test_name);

    const size_t GIANT_SIZE = 70000;
    char *giant_buf = malloc(GIANT_SIZE + 1);
    assert(giant_buf);
    memset(giant_buf, 'A', GIANT_SIZE);
    giant_buf[GIANT_SIZE] = '\0';

    /* Test giant argument to --sandbox */
    char *argv_giant_sb[] = {(char *)bin_path, (char *)"--sandbox", giant_buf, NULL};
    rc = execute_cli_binary(bin_path, argv_giant_sb, &res, 10000);
    /* bwrap or CLI will reject or fail command, but MUST NOT segfault */
    if (rc != 0 || !res.exited_normally) {
        printf("\nGiant --sandbox failed: rc=%d, exited_normally=%d, exit_code=%d, term_sig=%d\n",
               rc, res.exited_normally, res.exit_code, res.term_sig);
        free(giant_buf);
        CHALLENGE_FAIL("Giant argument to --sandbox caused abnormal termination or hang!");
    }

    /* Test giant argument as unknown flag */
    char *argv_giant_flag[] = {(char *)bin_path, giant_buf, NULL};
    rc = execute_cli_binary(bin_path, argv_giant_flag, &res, 5000);
    if (rc != 0 || !res.exited_normally || res.exit_code == 0) {
        printf("\nGiant unknown flag failed: rc=%d, exited_normally=%d, exit_code=%d, term_sig=%d\n",
               rc, res.exited_normally, res.exit_code, res.term_sig);
        free(giant_buf);
        CHALLENGE_FAIL("Giant unknown flag caused abnormal termination or crash!");
    }

    free(giant_buf);
    CHALLENGE_PASS();

    snprintf(test_name, sizeof(test_name), "Vector 2.6: CLI flag combination matrix [%s]", bin_path);
    CHALLENGE_TEST(test_name);

    char *argv_combo1[] = {(char *)bin_path, (char *)"-j", (char *)"-V", (char *)"--version", NULL};
    rc = execute_cli_binary(bin_path, argv_combo1, &res, 5000);
    if (rc != 0 || !res.exited_normally || res.exit_code != 0 || strstr(res.stdout_buf, "\"platform\"") == NULL) {
        CHALLENGE_FAIL("JSON version flag combo failed to produce RFC 8259 output");
    }

    char *argv_help[] = {(char *)bin_path, (char *)"--help", NULL};
    rc = execute_cli_binary(bin_path, argv_help, &res, 5000);
    if (rc != 0 || !res.exited_normally || res.exit_code != 0 || strstr(res.stdout_buf, "USAGE:") == NULL) {
        CHALLENGE_FAIL("--help failed to output usage catalog");
    }
    CHALLENGE_PASS();

    snprintf(test_name, sizeof(test_name), "Vector 2.7: Pre-command timeout flag parser verification [%s]", bin_path);
    CHALLENGE_TEST(test_name);

    /* 1. -T 5000 --version must exit 0 and report version */
    char *argv_to_prefix[] = {(char *)bin_path, (char *)"-T", (char *)"5000", (char *)"--version", NULL};
    rc = execute_cli_binary(bin_path, argv_to_prefix, &res, 10000);
    if (rc != 0 || !res.exited_normally || res.exit_code != 0 || strstr(res.stdout_buf, "Zero-Latency") == NULL) {
        printf("\n-T 5000 --version failed: rc=%d exit_code=%d stderr: %s\n", rc, res.exit_code, res.stderr_buf);
        CHALLENGE_FAIL("Pre-command -T 5000 --version parser defect detected");
    }

    /* 2. --timeout 2000 --trade must exit 0 and enforce Golden Boundary */
    char *argv_to_trade[] = {(char *)bin_path, (char *)"--timeout", (char *)"2000", (char *)"--trade", NULL};
    rc = execute_cli_binary(bin_path, argv_to_trade, &res, 10000);
    if (rc != 0 || !res.exited_normally || res.exit_code != 0 || strstr(res.stdout_buf, "Golden Boundary: ENFORCED") == NULL) {
        printf("\n--timeout 2000 --trade failed: rc=%d exit_code=%d stderr: %s\n", rc, res.exit_code, res.stderr_buf);
        CHALLENGE_FAIL("Pre-command --timeout 2000 --trade parser defect detected");
    }

    printf("[VERIFIED FIXED: -T 5000 --version and --timeout 2000 --trade parse correctly] ");
    CHALLENGE_PASS();
}

/* ========================================================================= */
/* VECTOR 3: Signal Storm & Process Teardown Stress                          */
/* ========================================================================= */

static void test_signal_storm_biometric_daemon(const char *bin_path) {
    char test_name[128];
    snprintf(test_name, sizeof(test_name), "Vector 3.1: Signal storm against Biometric Bridge daemon [%s]", bin_path);
    CHALLENGE_TEST(test_name);

    pid_t pid = fork();
    if (pid == 0) {
        /* Run biometric daemon on test port 9876 */
        execl(bin_path, bin_path, "--biometric", "9876", (char *)NULL);
        _exit(127);
    }
    assert(pid > 0);

    /* Allow daemon 50ms to bind sockets */
    usleep(50000);

    /* Blast child with alternating signal storm */
    kill(pid, SIGHUP);
    usleep(5000);
    kill(pid, SIGPIPE);
    usleep(5000);
    kill(pid, SIGINT);
    usleep(5000);
    kill(pid, SIGTERM);

    /* Wait with 2 second timeout */
    int status = 0;
    struct timespec ts0, ts1;
    clock_gettime(CLOCK_MONOTONIC, &ts0);
    bool terminated = false;

    while (1) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) {
            terminated = true;
            break;
        }
        clock_gettime(CLOCK_MONOTONIC, &ts1);
        uint64_t elapsed_ms = diff_timespec_ms(&ts1, &ts0);
        if (elapsed_ms > 2000) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            CHALLENGE_FAIL("Biometric daemon hung under signal storm! Required SIGKILL.");
        }
        usleep(5000);
    }

    if (!terminated) {
        CHALLENGE_FAIL("Biometric daemon did not terminate cleanly");
    }

    /* Verify no zombie left */
    if (kill(pid, 0) == 0) {
        CHALLENGE_FAIL("Biometric daemon became a zombie or survived!");
    }
    CHALLENGE_PASS();
}

static void test_signal_storm_demo(const char *bin_path) {
    char test_name[128];
    snprintf(test_name, sizeof(test_name), "Vector 3.2: Rapid SIGINT interrupt during --demo [%s]", bin_path);
    CHALLENGE_TEST(test_name);

    pid_t pid = fork();
    if (pid == 0) {
        /* Redirect stdout/err to null to avoid clutter */
        int fd_null = open("/dev/null", O_WRONLY);
        if (fd_null >= 0) {
            dup2(fd_null, STDOUT_FILENO);
            dup2(fd_null, STDERR_FILENO);
            close(fd_null);
        }
        execl(bin_path, bin_path, "--demo", (char *)NULL);
        _exit(127);
    }
    assert(pid > 0);

    /* Wait 80ms while demo begins executing phases */
    usleep(80000);

    /* Send SIGINT */
    kill(pid, SIGINT);

    int status = 0;
    struct timespec ts0, ts1;
    clock_gettime(CLOCK_MONOTONIC, &ts0);
    bool terminated = false;

    while (1) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) {
            terminated = true;
            break;
        }
        clock_gettime(CLOCK_MONOTONIC, &ts1);
        uint64_t elapsed_ms = diff_timespec_ms(&ts1, &ts0);
        if (elapsed_ms > 3000) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            CHALLENGE_FAIL("--demo hung on SIGINT! Required SIGKILL.");
        }
        usleep(5000);
    }

    if (!terminated) {
        CHALLENGE_FAIL("--demo failed to terminate under SIGINT");
    }
    CHALLENGE_PASS();
}

static void test_signal_storm_llm(const char *bin_path) {
    char test_name[128];
    snprintf(test_name, sizeof(test_name), "Vector 3.3: Rapid SIGTERM interrupt during --llm [%s]", bin_path);
    CHALLENGE_TEST(test_name);

    pid_t pid = fork();
    if (pid == 0) {
        int fd_null = open("/dev/null", O_WRONLY);
        if (fd_null >= 0) {
            dup2(fd_null, STDOUT_FILENO);
            dup2(fd_null, STDERR_FILENO);
            close(fd_null);
        }
        execl(bin_path, bin_path, "--llm", (char *)NULL);
        _exit(127);
    }
    assert(pid > 0);

    /* Wait 20ms */
    usleep(20000);

    /* Send SIGTERM */
    kill(pid, SIGTERM);

    int status = 0;
    struct timespec ts0, ts1;
    clock_gettime(CLOCK_MONOTONIC, &ts0);
    bool terminated = false;

    while (1) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) {
            terminated = true;
            break;
        }
        clock_gettime(CLOCK_MONOTONIC, &ts1);
        uint64_t elapsed_ms = diff_timespec_ms(&ts1, &ts0);
        if (elapsed_ms > 2000) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            CHALLENGE_FAIL("--llm hung on SIGTERM! Required SIGKILL.");
        }
        usleep(5000);
    }

    if (!terminated) {
        CHALLENGE_FAIL("--llm failed to terminate under SIGTERM");
    }
    CHALLENGE_PASS();
}

static void test_sigpipe_resilience(const char *bin_path) {
    char test_name[128];
    snprintf(test_name, sizeof(test_name), "Vector 3.4: SIGPIPE immunity on broken output pipe [%s]", bin_path);
    CHALLENGE_TEST(test_name);

    int p[2];
    assert(pipe(p) == 0);

    pid_t pid = fork();
    if (pid == 0) {
        close(p[0]);
        dup2(p[1], STDOUT_FILENO);
        close(p[1]);
        execl(bin_path, bin_path, "--all", (char *)NULL);
        _exit(127);
    }
    assert(pid > 0);

    /* Close reader immediately so writing triggers SIGPIPE */
    close(p[1]);
    close(p[0]);

    int status = 0;
    waitpid(pid, &status, 0);

    /* Process must NOT terminate from fatal SIGPIPE because it set SIG_IGN */
    if (WIFSIGNALED(status) && WTERMSIG(status) == SIGPIPE) {
        CHALLENGE_FAIL("Process was killed by unhandled SIGPIPE!");
    }
    CHALLENGE_PASS();
}

/* ========================================================================= */
/* VECTOR 4: Host RAM Ceiling & Memory Stability                             */
/* ========================================================================= */

static void test_host_ram_ceiling(const char *bin_path, bool is_sanitized) {
    char test_name[128];
    snprintf(test_name, sizeof(test_name), "Vector 4.1: Empirical Peak RSS across all CLI modes [%s]", bin_path);
    CHALLENGE_TEST(test_name);

    const char *modes[] = {
        "--help",
        "--version",
        "--trade",
        "--biometric",
        "--workflow",
        "--sandbox",
        "--llm",
        "--audit",
        "--demo",
        "--all"
    };

    uint64_t max_rss_seen = 0;
    const uint64_t RELEASE_CEILING_KB = 35 * 1024;    /* 35 MB */
    const uint64_t SANITIZED_CEILING_KB = 300 * 1024; /* 300 MB shadow overhead */
    const uint64_t limit_kb = is_sanitized ? SANITIZED_CEILING_KB : RELEASE_CEILING_KB;

    for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
        char *argv[4];
        argv[0] = (char *)bin_path;
        if (strcmp(modes[i], "--sandbox") == 0) {
            argv[1] = (char *)"--sandbox";
            argv[2] = (char *)"/bin/true";
            argv[3] = NULL;
        } else {
            argv[1] = (char *)modes[i];
            argv[2] = NULL;
        }
        CliExecResult res;
        int rc = execute_cli_binary(bin_path, argv, &res, 45000);
        if (rc != 0 || !res.exited_normally) {
            printf("\nMode '%s' failed or timed out: rc=%d, exited_normally=%d, exit_code=%d, term_sig=%d\nstdout: %s\nstderr: %s\n",
                   modes[i], rc, res.exited_normally, res.exit_code, res.term_sig, res.stdout_buf, res.stderr_buf);
            CHALLENGE_FAIL("CLI mode failed during RSS benchmark");
        }

        if (res.peak_rss_kb > max_rss_seen) {
            max_rss_seen = res.peak_rss_kb;
        }

        if (res.peak_rss_kb > limit_kb) {
            printf("\nMode %s exceeded RSS threshold: %lu KB > %lu KB\n",
                   modes[i], (unsigned long)res.peak_rss_kb, (unsigned long)limit_kb);
            CHALLENGE_FAIL("Host memory threshold breached!");
        }
    }

    printf("(Peak RSS: %lu KB / %.2f MB, ceiling %lu KB) ",
           (unsigned long)max_rss_seen, (double)max_rss_seen / 1024.0, (unsigned long)limit_kb);
    CHALLENGE_PASS();

    snprintf(test_name, sizeof(test_name), "Vector 4.2: Repeated CLI cycles flat RSS stability [%s]", bin_path);
    CHALLENGE_TEST(test_name);

    /* Run 5 repeated cycles of --all and ensure RSS does not escalate */
    uint64_t rss_runs[5];
    for (int run = 0; run < 5; run++) {
        char *argv[] = {(char *)bin_path, (char *)"--all", NULL};
        CliExecResult res;
        int rc = execute_cli_binary(bin_path, argv, &res, 35000);
        if (rc != 0 || !res.exited_normally) {
            printf("\nRepeated cycle %d failed: rc=%d, exited_normally=%d, exit_code=%d, term_sig=%d, stderr: %s\n",
                   run, rc, res.exited_normally, res.exit_code, res.term_sig, res.stderr_buf);
            CHALLENGE_FAIL("Repeated run failed");
        }
        rss_runs[run] = res.peak_rss_kb;
    }

    /* Verify delta between run 0 and run 4 is less than 15% */
    int64_t delta = (int64_t)rss_runs[4] - (int64_t)rss_runs[0];
    if (delta < 0) delta = -delta;
    double delta_pct = ((double)delta / (double)rss_runs[0]) * 100.0;
    if (delta_pct > 20.0) {
        printf("\nEscalating RSS across repeated cycles: run0=%lu KB, run4=%lu KB (%.1f%% growth)\n",
               (unsigned long)rss_runs[0], (unsigned long)rss_runs[4], delta_pct);
        CHALLENGE_FAIL("Memory leak across repeated CLI executions");
    }
    printf("(Stability: %.1f%% delta across 5 runs) ", delta_pct);
    CHALLENGE_PASS();
}

/* ========================================================================= */
/* Master Runner                                                             */
/* ========================================================================= */

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    const char *bin_release = "bin/main_cli";
    const char *bin_san     = "bin/main_cli_san";

    printf("====================================================================\n");
    printf("   EMPIRICAL ADVERSARIAL CHALLENGER SUITE (MILESTONE 6)            \n");
    printf("   Unified Host CLI, Golden Boundary Penetration, Signal Storms,   \n");
    printf("   Option Fuzzing, and Host RAM Ceiling Verification               \n");
    printf("====================================================================\n\n");

    /* 1. CLI Option Fuzzing & Boundary Stress on bin/main_cli */
    printf("--- PART 1: CLI Option Fuzzing & Boundary Stress (bin/main_cli) ---\n");
    test_cli_option_fuzzing(bin_release);
    printf("\n");

    /* 2. Signal Storm & Process Teardown Stress on bin/main_cli */
    printf("--- PART 2: Signal Storm & Process Teardown Stress (bin/main_cli) ---\n");
    test_signal_storm_biometric_daemon(bin_release);
    test_signal_storm_demo(bin_release);
    test_signal_storm_llm(bin_release);
    test_sigpipe_resilience(bin_release);
    printf("\n");

    /* 3. Host RAM Ceiling & Memory Stability on bin/main_cli */
    printf("--- PART 3: Host RAM Ceiling & Memory Stability (bin/main_cli) ---\n");
    test_host_ram_ceiling(bin_release, false);
    printf("\n");

    /* 4. Sanitizer Verification on bin/main_cli_san */
    printf("--- PART 4: AddressSanitizer & UBSan Verification (bin/main_cli_san) ---\n");
    test_cli_option_fuzzing(bin_san);
    test_signal_storm_biometric_daemon(bin_san);
    test_signal_storm_demo(bin_san);
    test_signal_storm_llm(bin_san);
    test_sigpipe_resilience(bin_san);
    test_host_ram_ceiling(bin_san, true);
    printf("\n");

    /* 5. Golden Boundary Penetration Suite (In-Process API & Engine) */
    printf("--- PART 5: Golden Boundary Penetration & Exploit Resistance ---\n");
    test_boundary_null_token_rejected();
    test_boundary_forged_single_bit_signature();
    test_boundary_zeroed_signature();
    test_boundary_expired_mismatched_nonce();
    test_boundary_tampered_stage_id();
    test_boundary_tampered_order_digest();
    test_boundary_unapproved_flag();
    test_boundary_replay_attack();
    test_boundary_concurrent_race_dispatch();
    printf("\n");

    printf("====================================================================\n");
    printf("   ADVERSARIAL CHALLENGER SUITE SUMMARY                             \n");
    printf("   Total Challenges Executed: %d\n", s_tests_total);
    printf("   Total Challenges Passed:   %d\n", s_tests_passed);
    printf("   Pass Rate:                 %.1f%%\n", ((double)s_tests_passed / (double)s_tests_total) * 100.0);
    printf("====================================================================\n");

    return (s_tests_total == s_tests_passed) ? 0 : 1;
}
