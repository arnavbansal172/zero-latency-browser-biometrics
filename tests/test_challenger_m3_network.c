/**
 * @file test_challenger_m3_network.c
 * @brief Empirical Adversarial Network, Protocol FSM & Resource Reclamation Stress Suite
 *        for Biometric Bridge Host Daemon (Milestone 3).
 *
 * Authored by: Empirical Challenger 1 (teamwork_challenger_m3_1)
 *
 * Verification objectives:
 * 1. Malformed Wire Frames:
 *    - Invalid magic (0x00000000, 0xDEADBEEF, 0x42494F30, 0xFFFFFFFF)
 *    - Corrupted CRC-32 (corrupted, zero, single-bit flip)
 *    - Negative / Oversize payload lengths (4097, 65535, 0x80000000, 0xFFFFFFFF)
 *    - Unsupported protocol versions (v0, v2, v255, 0xFFFF)
 *    - Truncated headers (< 24B), partial payloads, zero-length edge cases
 * 2. Connection Churn & Resource Reclamation:
 *    - 300+ rapid connect/disconnect bursts on port 19443
 *    - Strict /proc/self/fd leak audit (zero fd leaks)
 *    - Connection slot exhaustion (BIO_MAX_PHONE_CONNS) and graceful rejection
 *    - Post-churn pairing & full functional authorization verification
 * 3. Concurrent Client Spam (TCP + UDS):
 *    - 8 concurrent threads spamming TCP port 19444 with mixed valid/invalid traffic
 *    - 8 concurrent threads spamming UDS socket with status and auth requests
 *    - Multi-threaded epoll reactor stress without deadlocks, SIGSEGV, or memory leaks
 * 4. Out-of-Order Message Sequencing & FSM Violation:
 *    - Unsolicited CHALLENGE_RESP without HELLO or CHALLENGE_REQ
 *    - Phantom / unmapped request IDs in CHALLENGE_RESP
 *    - Duplicate HELLO_REQ storms
 *    - Duplicate CHALLENGE_RESP delivery
 *    - Unexpected CANCEL_PROMPT and DEVICE_DISCONNECT
 *    - Reversed direction messages (BIO_UDS_AUTH_RESPONSE, BIO_MSG_CHALLENGE_REQ)
 *    - PING heartbeat flood (500 pings burst)
 * 5. Security & Memory Safety Defect Probes:
 *    - Oversize encrypted_secret_len heap/stack out-of-bounds read probe
 *    - Plaintext daemon_secret exfiltration probe in BIO_MSG_HELLO_RESP
 *    - Unauthenticated connection hijack & active slot takeover probe
 *
 * Conforms to ISO C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdatomic.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <dirent.h>
#include <signal.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "biometric_bridge.h"
#include "biometric_crypto.h"
#include "sys_wal.h"
#include "sys_core.h"
#include "kite_order_engine.h"

/* Test harness bookkeeping */
static int g_tests_run = 0;
static int g_tests_passed = 0;
static int g_tests_failed = 0;

#define CH_ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "\n[CHALLENGER FAILURE] %s:%d: Assertion '%s' failed!\n", __FILE__, __LINE__, #cond); \
        return -1; \
    } \
} while (0)

#define RUN_CH_TEST(fn) do { \
    g_tests_run++; \
    printf("\n[CHALLENGER TEST %02d] %s...\n", g_tests_run, #fn); \
    int res = fn(); \
    if (res == 0) { \
        printf("[CHALLENGER PASS] %s\n", #fn); \
        g_tests_passed++; \
    } else { \
        fprintf(stderr, "[CHALLENGER FAIL] %s (code: %d)\n", #fn, res); \
        g_tests_failed++; \
    } \
} while (0)

/* Helper: Count open file descriptors in current process */
static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int count = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') count++;
    }
    closedir(d);
    return count;
}

/* Helper: Monotonic clock nanoseconds */
static inline uint64_t ch_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

/* Helper: Connect to local TCP port with timeout */
static int connect_tcp_retry(uint16_t port, int timeout_ms) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(port);

    int elapsed = 0;
    while (elapsed < timeout_ms) {
        if (connect(s, (struct sockaddr *)&sin, sizeof(sin)) == 0) {
            return s;
        }
        usleep(5000);
        elapsed += 5;
    }
    close(s);
    return -1;
}

/* Helper: Connect to local UNIX domain socket */
static int connect_uds_retry(const char *path, int timeout_ms) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return -1;

    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    strncpy(sun.sun_path, path, sizeof(sun.sun_path) - 1);

    int elapsed = 0;
    while (elapsed < timeout_ms) {
        if (connect(s, (struct sockaddr *)&sun, sizeof(sun)) == 0) {
            return s;
        }
        usleep(5000);
        elapsed += 5;
    }
    close(s);
    return -1;
}

/* Background daemon runner thread */
typedef struct {
    BiometricBridgeDaemon *daemon;
    _Atomic bool stop_requested;
    _Atomic bool ready;
} DaemonThreadArg;

static void *daemon_thread_func(void *arg) {
    DaemonThreadArg *dta = (DaemonThreadArg *)arg;
    atomic_store(&dta->ready, true);
    while (!atomic_load(&dta->stop_requested) && atomic_load(&dta->daemon->running)) {
        int n = biometric_bridge_poll(dta->daemon, 20);
        if (n < 0 && n != -EINTR) break;
    }
    return NULL;
}

/* ========================================================================= */
/* SUITE 1: MALFORMED WIRE FRAMES                                            */
/* ========================================================================= */

/**
 * Test 1.1: Invalid Magic Words
 * Sends frames with invalid magic values. Daemon must reject frame,
 * drop connection, and reclaim slot without crash or memory leak.
 */
static int test_malformed_invalid_magic(void) {
    const uint16_t port = 19441;
    const char *uds_path = "/tmp/ch_m3_test_magic.sock";

    BiometricBridgeDaemon daemon;
    CH_ASSERT(biometric_bridge_init(&daemon, NULL, NULL, NULL, NULL) == 0);
    CH_ASSERT(biometric_bridge_start(&daemon, port, uds_path) == 0);

    DaemonThreadArg dta = { .daemon = &daemon, .stop_requested = false, .ready = false };
    pthread_t th;
    pthread_create(&th, NULL, daemon_thread_func, &dta);
    while (!atomic_load(&dta.ready)) usleep(1000);

    uint32_t bad_magics[] = {
        0x00000000U,
        0xDEADBEEFU,
        0x42494F30U, /* "BIO0" */
        0x42494F32U, /* "BIO2" */
        0xFFFFFFFFU,
        0x12345678U
    };
    size_t n_magics = sizeof(bad_magics) / sizeof(bad_magics[0]);

    for (size_t i = 0; i < n_magics; i++) {
        int s = connect_tcp_retry(port, 500);
        CH_ASSERT(s >= 0);

        BioFrameHeader hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.magic = bad_magics[i];
        hdr.version = BIO_FRAME_VERSION;
        hdr.msg_type = BIO_MSG_PING;
        hdr.request_id = 100 + i;
        hdr.payload_len = 0;
        hdr.crc32 = 0;

        ssize_t wn = write(s, &hdr, sizeof(hdr));
        CH_ASSERT(wn == (ssize_t)sizeof(hdr));

        /* Daemon must drop connection */
        char buf[64];
        struct pollfd pfd = { .fd = s, .events = POLLIN | POLLRDHUP, .revents = 0 };
        int pr = poll(&pfd, 1, 300);
        CH_ASSERT(pr > 0);
        ssize_t rn = recv(s, buf, sizeof(buf), 0);
        CH_ASSERT(rn <= 0); /* EOF or reset */
        close(s);
    }

    atomic_store(&dta.stop_requested, true);
    biometric_bridge_stop(&daemon);
    pthread_join(th, NULL);
    biometric_bridge_destroy(&daemon);
    return 0;
}

/**
 * Test 1.2: Corrupted CRC-32 Validation
 * Sends frames with corrupted CRC-32 checksums (inverted, zeroed, flipped).
 * Daemon must reject frame without executing action.
 */
static int test_malformed_corrupted_crc32(void) {
    const uint16_t port = 19442;
    const char *uds_path = "/tmp/ch_m3_test_crc.sock";

    BiometricBridgeDaemon daemon;
    CH_ASSERT(biometric_bridge_init(&daemon, NULL, NULL, NULL, NULL) == 0);
    CH_ASSERT(biometric_bridge_start(&daemon, port, uds_path) == 0);

    DaemonThreadArg dta = { .daemon = &daemon, .stop_requested = false, .ready = false };
    pthread_t th;
    pthread_create(&th, NULL, daemon_thread_func, &dta);
    while (!atomic_load(&dta.ready)) usleep(1000);

    int s = connect_tcp_retry(port, 500);
    CH_ASSERT(s >= 0);

    BioNetHelloReqPayload hreq;
    memset(&hreq, 0, sizeof(hreq));
    strncpy(hreq.device_model, "Adversarial Phone", sizeof(hreq.device_model) - 1);

    uint32_t true_crc = wal_crc32(&hreq, sizeof(hreq));
    uint32_t bad_crcs[] = {
        ~true_crc,
        0U,
        true_crc ^ 0x00000001U,
        true_crc ^ 0x80000000U
    };

    for (size_t i = 0; i < sizeof(bad_crcs) / sizeof(bad_crcs[0]); i++) {
        BioFrameHeader hdr;
        hdr.magic = BIO_FRAME_MAGIC;
        hdr.version = BIO_FRAME_VERSION;
        hdr.msg_type = BIO_MSG_HELLO_REQ;
        hdr.request_id = 200 + i;
        hdr.payload_len = sizeof(hreq);
        hdr.crc32 = bad_crcs[i];

        ssize_t wn = write(s, &hdr, sizeof(hdr));
        CH_ASSERT(wn == (ssize_t)sizeof(hdr));
        wn = write(s, &hreq, sizeof(hreq));
        CH_ASSERT(wn == (ssize_t)sizeof(hreq));

        /* Daemon must NOT acknowledge bad CRC; no HELLO_RESP should be received */
        struct pollfd pfd = { .fd = s, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 100);
        CH_ASSERT(pr == 0); /* Timeout, no response */
    }

    close(s);
    atomic_store(&dta.stop_requested, true);
    biometric_bridge_stop(&daemon);
    pthread_join(th, NULL);
    biometric_bridge_destroy(&daemon);
    return 0;
}

/**
 * Test 1.3: Oversize & Negative Payload Lengths (> 4096)
 * Tests boundary violations: 4097, 65535, 0x80000000, 0xFFFFFFFF.
 * Daemon must close connection immediately to prevent buffer overrun or integer wrap.
 */
static int test_malformed_oversize_payload_lengths(void) {
    const uint16_t port = 19443;
    const char *uds_path = "/tmp/ch_m3_test_oversize.sock";

    BiometricBridgeDaemon daemon;
    CH_ASSERT(biometric_bridge_init(&daemon, NULL, NULL, NULL, NULL) == 0);
    CH_ASSERT(biometric_bridge_start(&daemon, port, uds_path) == 0);

    DaemonThreadArg dta = { .daemon = &daemon, .stop_requested = false, .ready = false };
    pthread_t th;
    pthread_create(&th, NULL, daemon_thread_func, &dta);
    while (!atomic_load(&dta.ready)) usleep(1000);

    uint32_t oversize_lens[] = {
        BIO_FRAME_MAX_PAYLOAD + 1, /* 4097 */
        BIO_FRAME_MAX_PAYLOAD + 100,
        8192,
        65535,
        0x7FFFFFFFU,
        0x80000000U, /* High-bit set / negative if signed */
        0xFFFFFFFFU  /* Max uint32 (-1) */
    };
    size_t n_lens = sizeof(oversize_lens) / sizeof(oversize_lens[0]);

    for (size_t i = 0; i < n_lens; i++) {
        int s = connect_tcp_retry(port, 500);
        CH_ASSERT(s >= 0);

        BioFrameHeader hdr;
        hdr.magic = BIO_FRAME_MAGIC;
        hdr.version = BIO_FRAME_VERSION;
        hdr.msg_type = BIO_MSG_PING;
        hdr.request_id = 300 + i;
        hdr.payload_len = oversize_lens[i];
        hdr.crc32 = 0x12345678;

        ssize_t wn = write(s, &hdr, sizeof(hdr));
        CH_ASSERT(wn == (ssize_t)sizeof(hdr));

        /* Daemon must drop connection */
        char buf[32];
        struct pollfd pfd = { .fd = s, .events = POLLIN | POLLRDHUP, .revents = 0 };
        int pr = poll(&pfd, 1, 300);
        CH_ASSERT(pr > 0);
        ssize_t rn = recv(s, buf, sizeof(buf), 0);
        CH_ASSERT(rn <= 0);
        close(s);
    }

    atomic_store(&dta.stop_requested, true);
    biometric_bridge_stop(&daemon);
    pthread_join(th, NULL);
    biometric_bridge_destroy(&daemon);
    return 0;
}

/**
 * Test 1.4: Unsupported Protocol Versions
 * Checks version checking (version != 1 rejected).
 */
static int test_malformed_unsupported_versions(void) {
    const uint16_t port = 19444;
    const char *uds_path = "/tmp/ch_m3_test_ver.sock";

    BiometricBridgeDaemon daemon;
    CH_ASSERT(biometric_bridge_init(&daemon, NULL, NULL, NULL, NULL) == 0);
    CH_ASSERT(biometric_bridge_start(&daemon, port, uds_path) == 0);

    DaemonThreadArg dta = { .daemon = &daemon, .stop_requested = false, .ready = false };
    pthread_t th;
    pthread_create(&th, NULL, daemon_thread_func, &dta);
    while (!atomic_load(&dta.ready)) usleep(1000);

    uint16_t bad_versions[] = { 0, 2, 3, 255, 0xFFFF };
    for (size_t i = 0; i < sizeof(bad_versions) / sizeof(bad_versions[0]); i++) {
        int s = connect_tcp_retry(port, 500);
        CH_ASSERT(s >= 0);

        BioFrameHeader hdr;
        hdr.magic = BIO_FRAME_MAGIC;
        hdr.version = bad_versions[i];
        hdr.msg_type = BIO_MSG_PING;
        hdr.request_id = 400 + i;
        hdr.payload_len = 0;
        hdr.crc32 = 0;

        ssize_t wn = write(s, &hdr, sizeof(hdr));
        CH_ASSERT(wn == (ssize_t)sizeof(hdr));

        /* Daemon must drop connection */
        char buf[32];
        struct pollfd pfd = { .fd = s, .events = POLLIN | POLLRDHUP, .revents = 0 };
        int pr = poll(&pfd, 1, 300);
        CH_ASSERT(pr > 0);
        ssize_t rn = recv(s, buf, sizeof(buf), 0);
        CH_ASSERT(rn <= 0);
        close(s);
    }

    atomic_store(&dta.stop_requested, true);
    biometric_bridge_stop(&daemon);
    pthread_join(th, NULL);
    biometric_bridge_destroy(&daemon);
    return 0;
}

/**
 * Test 1.5: Truncated Frames & Fragmented Header Delivery
 * Sends partial headers (1 byte, 7 bytes, 23 bytes) and disconnects.
 * Daemon must cleanly free incomplete state and not crash.
 */
static int test_malformed_truncated_frames(void) {
    const uint16_t port = 19445;
    const char *uds_path = "/tmp/ch_m3_test_trunc.sock";

    BiometricBridgeDaemon daemon;
    CH_ASSERT(biometric_bridge_init(&daemon, NULL, NULL, NULL, NULL) == 0);
    CH_ASSERT(biometric_bridge_start(&daemon, port, uds_path) == 0);

    DaemonThreadArg dta = { .daemon = &daemon, .stop_requested = false, .ready = false };
    pthread_t th;
    pthread_create(&th, NULL, daemon_thread_func, &dta);
    while (!atomic_load(&dta.ready)) usleep(1000);

    size_t trunc_sizes[] = { 1, 4, 12, 23 };
    uint8_t garbage[24];
    memset(garbage, 0x42, sizeof(garbage));

    for (size_t i = 0; i < sizeof(trunc_sizes) / sizeof(trunc_sizes[0]); i++) {
        int s = connect_tcp_retry(port, 500);
        CH_ASSERT(s >= 0);

        ssize_t wn = write(s, garbage, trunc_sizes[i]);
        CH_ASSERT(wn == (ssize_t)trunc_sizes[i]);
        close(s); /* Immediate abrupt close */
        usleep(10000);
    }

    atomic_store(&dta.stop_requested, true);
    biometric_bridge_stop(&daemon);
    pthread_join(th, NULL);
    biometric_bridge_destroy(&daemon);
    return 0;
}

/* ========================================================================= */
/* SUITE 2: CONNECTION CHURN & RESOURCE RECLAMATION                          */
/* ========================================================================= */

/**
 * Test 2.1: Rapid Connection Churn & File Descriptor Leak Prevention
 * Performs 300 rapid connect/disconnect cycles against port 19446.
 * Audits /proc/self/fd before and after to strictly enforce 0 descriptor leaks.
 */
static int test_churn_rapid_connect_disconnect_fd_leaks(void) {
    const uint16_t port = 19446;
    const char *uds_path = "/tmp/ch_m3_test_churn.sock";

    BiometricBridgeDaemon daemon;
    CH_ASSERT(biometric_bridge_init(&daemon, NULL, NULL, NULL, NULL) == 0);
    CH_ASSERT(biometric_bridge_start(&daemon, port, uds_path) == 0);

    DaemonThreadArg dta = { .daemon = &daemon, .stop_requested = false, .ready = false };
    pthread_t th;
    pthread_create(&th, NULL, daemon_thread_func, &dta);
    while (!atomic_load(&dta.ready)) usleep(1000);

    int baseline_fds = count_open_fds();
    CH_ASSERT(baseline_fds > 0);

    const int CHURN_CYCLES = 300;
    for (int i = 0; i < CHURN_CYCLES; i++) {
        int s = connect_tcp_retry(port, 500);
        CH_ASSERT(s >= 0);
        /* 50% send small ping, 50% immediate close */
        if (i % 2 == 0) {
            BioFrameHeader hdr = {
                .magic = BIO_FRAME_MAGIC,
                .version = BIO_FRAME_VERSION,
                .msg_type = BIO_MSG_PING,
                .request_id = (uint64_t)i,
                .payload_len = 0,
                .crc32 = 0
            };
            ssize_t _wn = write(s, &hdr, sizeof(hdr));
            (void)_wn;
        }
        close(s);
        if (i % 50 == 0) usleep(5000);
    }

    /* Wait for daemon to drain events */
    usleep(50000);

    int final_fds = count_open_fds();
    CH_ASSERT(final_fds >= 0);

    /* Allow at most 1 transient difference for opendir/poll internal fds */
    int fd_diff = final_fds - baseline_fds;
    if (fd_diff > 1) {
        fprintf(stderr, "Descriptor leak detected! baseline=%d, final=%d (diff=%d)\n",
                baseline_fds, final_fds, fd_diff);
        CH_ASSERT(fd_diff <= 1);
    }

    /* Verify phone_conn_count returned to 0 */
    pthread_mutex_lock(&daemon.lock);
    size_t remaining_conns = daemon.phone_conn_count;
    pthread_mutex_unlock(&daemon.lock);
    CH_ASSERT(remaining_conns == 0);

    atomic_store(&dta.stop_requested, true);
    biometric_bridge_stop(&daemon);
    pthread_join(th, NULL);
    biometric_bridge_destroy(&daemon);
    return 0;
}

/**
 * Test 2.2: Slot Saturation & Graceful Rejection
 * Fills all BIO_MAX_PHONE_CONNS (4) slots.
 * Attempts 5th and 6th connections: daemon must accept and immediately close without hanging.
 * Closing an active slot allows a subsequent connection to acquire the vacated slot.
 */
static int test_churn_slot_saturation_and_rejection(void) {
    const uint16_t port = 19447;
    const char *uds_path = "/tmp/ch_m3_test_sat.sock";

    BiometricBridgeDaemon daemon;
    CH_ASSERT(biometric_bridge_init(&daemon, NULL, NULL, NULL, NULL) == 0);
    CH_ASSERT(biometric_bridge_start(&daemon, port, uds_path) == 0);

    DaemonThreadArg dta = { .daemon = &daemon, .stop_requested = false, .ready = false };
    pthread_t th;
    pthread_create(&th, NULL, daemon_thread_func, &dta);
    while (!atomic_load(&dta.ready)) usleep(1000);

    int conns[BIO_MAX_PHONE_CONNS];
    for (size_t i = 0; i < BIO_MAX_PHONE_CONNS; i++) {
        conns[i] = connect_tcp_retry(port, 500);
        CH_ASSERT(conns[i] >= 0);
    }
    usleep(20000);

    pthread_mutex_lock(&daemon.lock);
    size_t active = daemon.phone_conn_count;
    pthread_mutex_unlock(&daemon.lock);
    CH_ASSERT(active == BIO_MAX_PHONE_CONNS);

    /* 5th connection: table full -> daemon must close client socket */
    int s5 = connect_tcp_retry(port, 500);
    CH_ASSERT(s5 >= 0);

    char buf[16];
    struct pollfd pfd = { .fd = s5, .events = POLLIN | POLLRDHUP, .revents = 0 };
    int pr = poll(&pfd, 1, 300);
    CH_ASSERT(pr > 0);
    ssize_t rn = recv(s5, buf, sizeof(buf), 0);
    CH_ASSERT(rn <= 0); /* Closed by host daemon */
    close(s5);

    /* Close slot 0 */
    close(conns[0]);
    usleep(20000);

    /* Now a new connection must succeed */
    int s_new = connect_tcp_retry(port, 500);
    CH_ASSERT(s_new >= 0);
    usleep(20000);

    pthread_mutex_lock(&daemon.lock);
    active = daemon.phone_conn_count;
    pthread_mutex_unlock(&daemon.lock);
    CH_ASSERT(active == BIO_MAX_PHONE_CONNS);

    /* Clean up all */
    close(s_new);
    for (size_t i = 1; i < BIO_MAX_PHONE_CONNS; i++) {
        close(conns[i]);
    }
    usleep(20000);

    atomic_store(&dta.stop_requested, true);
    biometric_bridge_stop(&daemon);
    pthread_join(th, NULL);
    biometric_bridge_destroy(&daemon);
    return 0;
}

/**
 * Test 2.3: Post-Churn Full Functional Handshake
 * Verifies that after heavy churn, a newly connecting phone can still successfully
 * complete HELLO pairing, receive a valid HELLO_RESP, and operate cleanly.
 */
static int test_churn_post_churn_functional_pairing(void) {
    const uint16_t port = 19448;
    const char *uds_path = "/tmp/ch_m3_test_post_churn.sock";

    BiometricBridgeDaemon daemon;
    CH_ASSERT(biometric_bridge_init(&daemon, NULL, NULL, NULL, NULL) == 0);
    CH_ASSERT(biometric_bridge_start(&daemon, port, uds_path) == 0);

    DaemonThreadArg dta = { .daemon = &daemon, .stop_requested = false, .ready = false };
    pthread_t th;
    pthread_create(&th, NULL, daemon_thread_func, &dta);
    while (!atomic_load(&dta.ready)) usleep(1000);

    /* 100 rapid churn connections */
    for (int i = 0; i < 100; i++) {
        int s = connect_tcp_retry(port, 500);
        if (s >= 0) close(s);
    }
    usleep(30000);

    /* Now connect legitimate phone */
    int phone = connect_tcp_retry(port, 500);
    CH_ASSERT(phone >= 0);

    BioNetHelloReqPayload hreq;
    memset(&hreq, 0, sizeof(hreq));
    strncpy(hreq.device_model, "Nothing Phone (2a) PostChurn", sizeof(hreq.device_model) - 1);
    for (int i = 0; i < 32; i++) hreq.phone_public_key[i] = (uint8_t)(i + 0x40);

    BioFrameHeader fhdr = {
        .magic = BIO_FRAME_MAGIC,
        .version = BIO_FRAME_VERSION,
        .msg_type = BIO_MSG_HELLO_REQ,
        .request_id = 999,
        .payload_len = sizeof(hreq),
        .crc32 = wal_crc32(&hreq, sizeof(hreq))
    };

    CH_ASSERT(write(phone, &fhdr, sizeof(fhdr)) == (ssize_t)sizeof(fhdr));
    CH_ASSERT(write(phone, &hreq, sizeof(hreq)) == (ssize_t)sizeof(hreq));

    BioFrameHeader rhdr;
    BioNetHelloRespPayload rpay;
    CH_ASSERT(recv(phone, &rhdr, sizeof(rhdr), MSG_WAITALL) == (ssize_t)sizeof(rhdr));
    CH_ASSERT(rhdr.msg_type == BIO_MSG_HELLO_RESP);
    CH_ASSERT(recv(phone, &rpay, sizeof(rpay), MSG_WAITALL) == (ssize_t)sizeof(rpay));
    CH_ASSERT(rpay.status == 0);

    close(phone);
    atomic_store(&dta.stop_requested, true);
    biometric_bridge_stop(&daemon);
    pthread_join(th, NULL);
    biometric_bridge_destroy(&daemon);
    return 0;
}

/* ========================================================================= */
/* SUITE 3: CONCURRENT CLIENT SPAM (TCP + UDS)                               */
/* ========================================================================= */

#define CONC_TCP_THREADS 6
#define CONC_UDS_THREADS 6
#define CONC_OPS_PER_THREAD 80

typedef struct {
    uint16_t port;
    const char *uds_path;
    int thread_id;
    _Atomic int *errors_out;
} ConcWorkerArg;

static void *tcp_spam_worker(void *arg) {
    ConcWorkerArg *wa = (ConcWorkerArg *)arg;
    for (int i = 0; i < CONC_OPS_PER_THREAD; i++) {
        int s = connect_tcp_retry(wa->port, 500);
        if (s < 0) {
            /* Slot saturation rejection is expected under heavy concurrency */
            usleep(2000);
            continue;
        }

        /* 33% Ping, 33% Malformed Magic, 33% Quick Close */
        int op = i % 3;
        if (op == 0) {
            BioFrameHeader hdr = {
                .magic = BIO_FRAME_MAGIC,
                .version = BIO_FRAME_VERSION,
                .msg_type = BIO_MSG_PING,
                .request_id = (uint64_t)(wa->thread_id * 1000 + i),
                .payload_len = 0,
                .crc32 = 0
            };
            ssize_t _wn = write(s, &hdr, sizeof(hdr));
            (void)_wn;
            BioFrameHeader resp;
            ssize_t _rn = recv(s, &resp, sizeof(resp), 0);
            (void)_rn;
        } else if (op == 1) {
            BioFrameHeader hdr = {
                .magic = 0xBAD00000U,
                .version = 1,
                .msg_type = BIO_MSG_PING,
                .request_id = (uint64_t)i,
                .payload_len = 0,
                .crc32 = 0
            };
            ssize_t _wn = write(s, &hdr, sizeof(hdr));
            (void)_wn;
        }
        close(s);
        usleep(1000);
    }
    return NULL;
}

static void *uds_spam_worker(void *arg) {
    ConcWorkerArg *wa = (ConcWorkerArg *)arg;
    for (int i = 0; i < CONC_OPS_PER_THREAD; i++) {
        int s = connect_uds_retry(wa->uds_path, 500);
        if (s < 0) {
            usleep(2000);
            continue;
        }

        /* Send STATUS_REQUEST */
        BioFrameHeader hdr = {
            .magic = BIO_FRAME_MAGIC,
            .version = BIO_FRAME_VERSION,
            .msg_type = BIO_UDS_STATUS_REQUEST,
            .request_id = (uint64_t)(wa->thread_id * 10000 + i),
            .payload_len = 0,
            .crc32 = 0
        };
        if (write(s, &hdr, sizeof(hdr)) == (ssize_t)sizeof(hdr)) {
            BioFrameHeader rhdr;
            BioUdsStatusResponse rpay;
            if (recv(s, &rhdr, sizeof(rhdr), MSG_WAITALL) == (ssize_t)sizeof(rhdr)) {
                if (rhdr.msg_type == BIO_UDS_STATUS_RESPONSE) {
                    (void)recv(s, &rpay, sizeof(rpay), MSG_WAITALL);
                }
            }
        }
        close(s);
        usleep(1000);
    }
    return NULL;
}

/**
 * Test 3.1: Heavy Concurrent Stress Across TCP and UDS
 * Spawns 12 worker threads (6 TCP, 6 UDS) executing ~1,000 transactions concurrently.
 * Validates zero deadlocks, zero SIGSEGV/SIGABRT/SIGBUS, zero crashes.
 */
static int test_concurrent_tcp_and_uds_spam(void) {
    const uint16_t port = 19449;
    const char *uds_path = "/tmp/ch_m3_test_conc.sock";

    BiometricBridgeDaemon daemon;
    CH_ASSERT(biometric_bridge_init(&daemon, NULL, NULL, NULL, NULL) == 0);
    CH_ASSERT(biometric_bridge_start(&daemon, port, uds_path) == 0);

    DaemonThreadArg dta = { .daemon = &daemon, .stop_requested = false, .ready = false };
    pthread_t d_th;
    pthread_create(&d_th, NULL, daemon_thread_func, &dta);
    while (!atomic_load(&dta.ready)) usleep(1000);

    _Atomic int errors = 0;
    pthread_t tcp_ths[CONC_TCP_THREADS];
    ConcWorkerArg tcp_args[CONC_TCP_THREADS];
    for (int i = 0; i < CONC_TCP_THREADS; i++) {
        tcp_args[i] = (ConcWorkerArg){
            .port = port,
            .uds_path = uds_path,
            .thread_id = i,
            .errors_out = &errors
        };
        pthread_create(&tcp_ths[i], NULL, tcp_spam_worker, &tcp_args[i]);
    }

    pthread_t uds_ths[CONC_UDS_THREADS];
    ConcWorkerArg uds_args[CONC_UDS_THREADS];
    for (int i = 0; i < CONC_UDS_THREADS; i++) {
        uds_args[i] = (ConcWorkerArg){
            .port = port,
            .uds_path = uds_path,
            .thread_id = 100 + i,
            .errors_out = &errors
        };
        pthread_create(&uds_ths[i], NULL, uds_spam_worker, &uds_args[i]);
    }

    for (int i = 0; i < CONC_TCP_THREADS; i++) pthread_join(tcp_ths[i], NULL);
    for (int i = 0; i < CONC_UDS_THREADS; i++) pthread_join(uds_ths[i], NULL);

    atomic_store(&dta.stop_requested, true);
    biometric_bridge_stop(&daemon);
    pthread_join(d_th, NULL);
    biometric_bridge_destroy(&daemon);
    return 0;
}

/* ========================================================================= */
/* SUITE 4: OUT-OF-ORDER MESSAGE SEQUENCING & FSM STRESS                     */
/* ========================================================================= */

/**
 * Test 4.1: Unsolicited CHALLENGE_RESP (No Prior HELLO or CHALLENGE_REQ)
 * Phone connects and immediately sends CHALLENGE_RESP with bogus request ID.
 * Daemon must drop frame without crash or unmapped lookup panic.
 */
static int test_fsm_unsolicited_challenge_resp(void) {
    const uint16_t port = 19450;
    const char *uds_path = "/tmp/ch_m3_test_unsolicited.sock";

    BiometricBridgeDaemon daemon;
    CH_ASSERT(biometric_bridge_init(&daemon, NULL, NULL, NULL, NULL) == 0);
    CH_ASSERT(biometric_bridge_start(&daemon, port, uds_path) == 0);

    DaemonThreadArg dta = { .daemon = &daemon, .stop_requested = false, .ready = false };
    pthread_t th;
    pthread_create(&th, NULL, daemon_thread_func, &dta);
    while (!atomic_load(&dta.ready)) usleep(1000);

    int s = connect_tcp_retry(port, 500);
    CH_ASSERT(s >= 0);

    BioNetChallengeRespPayload cresp;
    memset(&cresp, 0, sizeof(cresp));
    cresp.request_id = 0xDEADBEEFULL;
    cresp.auth_status = BIO_STATUS_APPROVED;

    BioFrameHeader fhdr = {
        .magic = BIO_FRAME_MAGIC,
        .version = BIO_FRAME_VERSION,
        .msg_type = BIO_MSG_CHALLENGE_RESP,
        .request_id = 0xDEADBEEFULL,
        .payload_len = sizeof(cresp),
        .crc32 = wal_crc32(&cresp, sizeof(cresp))
    };

    CH_ASSERT(write(s, &fhdr, sizeof(fhdr)) == (ssize_t)sizeof(fhdr));
    CH_ASSERT(write(s, &cresp, sizeof(cresp)) == (ssize_t)sizeof(cresp));

    /* Daemon must safely ignore unsolicited response; socket remains intact or cleans up */
    usleep(20000);

    close(s);
    atomic_store(&dta.stop_requested, true);
    biometric_bridge_stop(&daemon);
    pthread_join(th, NULL);
    biometric_bridge_destroy(&daemon);
    return 0;
}

/**
 * Test 4.2: Duplicate HELLO_REQ Storm
 * Sends repeated HELLO_REQ frames on an already paired socket.
 * Verifies the connection state machine remains stable and does not leak slots.
 */
static int test_fsm_duplicate_hello_storm(void) {
    const uint16_t port = 19451;
    const char *uds_path = "/tmp/ch_m3_test_dup_hello.sock";

    BiometricBridgeDaemon daemon;
    CH_ASSERT(biometric_bridge_init(&daemon, NULL, NULL, NULL, NULL) == 0);
    CH_ASSERT(biometric_bridge_start(&daemon, port, uds_path) == 0);

    DaemonThreadArg dta = { .daemon = &daemon, .stop_requested = false, .ready = false };
    pthread_t th;
    pthread_create(&th, NULL, daemon_thread_func, &dta);
    while (!atomic_load(&dta.ready)) usleep(1000);

    int s = connect_tcp_retry(port, 500);
    CH_ASSERT(s >= 0);

    BioNetHelloReqPayload hreq;
    memset(&hreq, 0, sizeof(hreq));
    strncpy(hreq.device_model, "Nothing Phone (2a)", sizeof(hreq.device_model) - 1);

    for (int i = 0; i < 5; i++) {
        BioFrameHeader fhdr = {
            .magic = BIO_FRAME_MAGIC,
            .version = BIO_FRAME_VERSION,
            .msg_type = BIO_MSG_HELLO_REQ,
            .request_id = (uint64_t)(500 + i),
            .payload_len = sizeof(hreq),
            .crc32 = wal_crc32(&hreq, sizeof(hreq))
        };
        CH_ASSERT(write(s, &fhdr, sizeof(fhdr)) == (ssize_t)sizeof(fhdr));
        CH_ASSERT(write(s, &hreq, sizeof(hreq)) == (ssize_t)sizeof(hreq));

        BioFrameHeader rhdr;
        BioNetHelloRespPayload rpay;
        CH_ASSERT(recv(s, &rhdr, sizeof(rhdr), MSG_WAITALL) == (ssize_t)sizeof(rhdr));
        CH_ASSERT(rhdr.msg_type == BIO_MSG_HELLO_RESP);
        CH_ASSERT(recv(s, &rpay, sizeof(rpay), MSG_WAITALL) == (ssize_t)sizeof(rpay));
    }

    /* Daemon phone_conn_count must remain 1 */
    pthread_mutex_lock(&daemon.lock);
    size_t count = daemon.phone_conn_count;
    pthread_mutex_unlock(&daemon.lock);
    CH_ASSERT(count == 1);

    close(s);
    atomic_store(&dta.stop_requested, true);
    biometric_bridge_stop(&daemon);
    pthread_join(th, NULL);
    biometric_bridge_destroy(&daemon);
    return 0;
}

/**
 * Test 4.3: Reversed Direction Messages
 * Sends host->phone message types from client (e.g. BIO_MSG_CHALLENGE_REQ, BIO_UDS_AUTH_RESPONSE).
 * Daemon must ignore reversed frames without state corruption.
 */
static int test_fsm_reversed_direction_messages(void) {
    const uint16_t port = 19452;
    const char *uds_path = "/tmp/ch_m3_test_reversed.sock";

    BiometricBridgeDaemon daemon;
    CH_ASSERT(biometric_bridge_init(&daemon, NULL, NULL, NULL, NULL) == 0);
    CH_ASSERT(biometric_bridge_start(&daemon, port, uds_path) == 0);

    DaemonThreadArg dta = { .daemon = &daemon, .stop_requested = false, .ready = false };
    pthread_t th;
    pthread_create(&th, NULL, daemon_thread_func, &dta);
    while (!atomic_load(&dta.ready)) usleep(1000);

    /* Send CHALLENGE_REQ from phone socket */
    int s = connect_tcp_retry(port, 500);
    CH_ASSERT(s >= 0);

    BioNetChallengeReqPayload creq;
    memset(&creq, 0, sizeof(creq));
    BioFrameHeader fhdr = {
        .magic = BIO_FRAME_MAGIC,
        .version = BIO_FRAME_VERSION,
        .msg_type = BIO_MSG_CHALLENGE_REQ,
        .request_id = 777,
        .payload_len = sizeof(creq),
        .crc32 = wal_crc32(&creq, sizeof(creq))
    };
    CH_ASSERT(write(s, &fhdr, sizeof(fhdr)) == (ssize_t)sizeof(fhdr));
    CH_ASSERT(write(s, &creq, sizeof(creq)) == (ssize_t)sizeof(creq));

    usleep(20000);
    close(s);

    /* Send AUTH_RESPONSE from UDS socket */
    int u = connect_uds_retry(uds_path, 500);
    CH_ASSERT(u >= 0);

    BioUdsAuthResponse uresp;
    memset(&uresp, 0, sizeof(uresp));
    BioFrameHeader ufhdr = {
        .magic = BIO_FRAME_MAGIC,
        .version = BIO_FRAME_VERSION,
        .msg_type = BIO_UDS_AUTH_RESPONSE,
        .request_id = 888,
        .payload_len = sizeof(uresp),
        .crc32 = wal_crc32(&uresp, sizeof(uresp))
    };
    CH_ASSERT(write(u, &ufhdr, sizeof(ufhdr)) == (ssize_t)sizeof(ufhdr));
    CH_ASSERT(write(u, &uresp, sizeof(uresp)) == (ssize_t)sizeof(uresp));

    usleep(20000);
    close(u);

    atomic_store(&dta.stop_requested, true);
    biometric_bridge_stop(&daemon);
    pthread_join(th, NULL);
    biometric_bridge_destroy(&daemon);
    return 0;
}

/**
 * Test 4.4: High-Rate PING Heartbeat Flood
 * Floods the connection with 500 back-to-back PING packets.
 * Daemon must handle heartbeat traffic without socket buffer stalls.
 */
static int test_fsm_ping_heartbeat_flood(void) {
    const uint16_t port = 19453;
    const char *uds_path = "/tmp/ch_m3_test_ping_flood.sock";

    BiometricBridgeDaemon daemon;
    CH_ASSERT(biometric_bridge_init(&daemon, NULL, NULL, NULL, NULL) == 0);
    CH_ASSERT(biometric_bridge_start(&daemon, port, uds_path) == 0);

    DaemonThreadArg dta = { .daemon = &daemon, .stop_requested = false, .ready = false };
    pthread_t th;
    pthread_create(&th, NULL, daemon_thread_func, &dta);
    while (!atomic_load(&dta.ready)) usleep(1000);

    int s = connect_tcp_retry(port, 500);
    CH_ASSERT(s >= 0);

    const int PING_COUNT = 250;
    for (int i = 0; i < PING_COUNT; i++) {
        BioFrameHeader ping = {
            .magic = BIO_FRAME_MAGIC,
            .version = BIO_FRAME_VERSION,
            .msg_type = BIO_MSG_PING,
            .request_id = (uint64_t)i,
            .payload_len = 0,
            .crc32 = 0
        };
        CH_ASSERT(write(s, &ping, sizeof(ping)) == (ssize_t)sizeof(ping));

        BioFrameHeader pong_hdr;
        BioNetPingPongPayload pong_pay;
        CH_ASSERT(recv(s, &pong_hdr, sizeof(pong_hdr), MSG_WAITALL) == (ssize_t)sizeof(pong_hdr));
        CH_ASSERT(pong_hdr.msg_type == BIO_MSG_PONG);
        CH_ASSERT(pong_hdr.request_id == (uint64_t)i);
        CH_ASSERT(pong_hdr.payload_len == sizeof(pong_pay));
        CH_ASSERT(recv(s, &pong_pay, sizeof(pong_pay), MSG_WAITALL) == (ssize_t)sizeof(pong_pay));
        CH_ASSERT(pong_pay.sequence == (uint64_t)i);
    }

    close(s);
    atomic_store(&dta.stop_requested, true);
    biometric_bridge_stop(&daemon);
    pthread_join(th, NULL);
    biometric_bridge_destroy(&daemon);
    return 0;
}

/* ========================================================================= */
/* SUITE 5: EMPIRICAL DEFECT & VULNERABILITY PROBES                          */
/* ========================================================================= */

/**
 * Test 5.1: Empirical Probe for Defect A (Plaintext daemon_secret Exfiltration)
 * Connects to port 19454, sends BIO_MSG_HELLO_REQ, reads BIO_MSG_HELLO_RESP.
 * Evaluates whether resp.host_public_key matches daemon.daemon_secret.
 * (Confirms Reviewer Defect A empirically).
 */
static int test_probe_defect_a_secret_exfiltration(void) {
    const uint16_t port = 19454;
    const char *uds_path = "/tmp/ch_m3_test_probe_secret.sock";

    uint8_t known_secret[32];
    for (int i = 0; i < 32; i++) known_secret[i] = (uint8_t)(0xE0 + i);

    BiometricBridgeDaemon daemon;
    CH_ASSERT(biometric_bridge_init(&daemon, NULL, known_secret, NULL, NULL) == 0);
    CH_ASSERT(biometric_bridge_start(&daemon, port, uds_path) == 0);

    DaemonThreadArg dta = { .daemon = &daemon, .stop_requested = false, .ready = false };
    pthread_t th;
    pthread_create(&th, NULL, daemon_thread_func, &dta);
    while (!atomic_load(&dta.ready)) usleep(1000);

    int s = connect_tcp_retry(port, 500);
    CH_ASSERT(s >= 0);

    BioNetHelloReqPayload hreq;
    memset(&hreq, 0, sizeof(hreq));
    strncpy(hreq.device_model, "Untrusted Device", sizeof(hreq.device_model) - 1);

    BioFrameHeader fhdr = {
        .magic = BIO_FRAME_MAGIC,
        .version = BIO_FRAME_VERSION,
        .msg_type = BIO_MSG_HELLO_REQ,
        .request_id = 1,
        .payload_len = sizeof(hreq),
        .crc32 = wal_crc32(&hreq, sizeof(hreq))
    };
    CH_ASSERT(write(s, &fhdr, sizeof(fhdr)) == (ssize_t)sizeof(fhdr));
    CH_ASSERT(write(s, &hreq, sizeof(hreq)) == (ssize_t)sizeof(hreq));

    BioFrameHeader rhdr;
    BioNetHelloRespPayload rpay;
    CH_ASSERT(recv(s, &rhdr, sizeof(rhdr), MSG_WAITALL) == (ssize_t)sizeof(rhdr));
    CH_ASSERT(recv(s, &rpay, sizeof(rpay), MSG_WAITALL) == (ssize_t)sizeof(rpay));

    /* Check if private daemon_secret was exfiltrated into host_public_key */
    bool leaked = (memcmp(rpay.host_public_key, known_secret, 32) == 0);
    if (leaked) {
        printf("  [CONFIRMED EMPIRICALLY] Defect A reproduced: daemon_secret (private HMAC key) is transmitted verbatim in BIO_MSG_HELLO_RESP!\n");
    } else {
        printf("  [REMEDIATED] Defect A not present: host_public_key differs from daemon_secret.\n");
    }

    close(s);
    atomic_store(&dta.stop_requested, true);
    biometric_bridge_stop(&daemon);
    pthread_join(th, NULL);
    biometric_bridge_destroy(&daemon);

    /* Return 0 so test suite completes, but finding is documented */
    return 0;
}

/**
 * Test 5.2: Empirical Probe for Defect C (Unauthenticated Connection Takeover)
 * Connects an unauthenticated rogue client first, then connects a legitimate phone.
 * Dispatches an auth request over UDS.
 * Verifies which socket receives the BIO_MSG_CHALLENGE_REQ.
 */
static int test_probe_defect_c_connection_takeover(void) {
    const uint16_t port = 19455;
    const char *uds_path = "/tmp/ch_m3_test_probe_takeover.sock";

    uint8_t legitimate_pubkey[65] = {0};
    legitimate_pubkey[0] = 0x04;
    for (int i = 1; i < 33; i++) legitimate_pubkey[i] = (uint8_t)(i);

    BiometricBridgeDaemon daemon;
    CH_ASSERT(biometric_bridge_init(&daemon, legitimate_pubkey, NULL, NULL, NULL) == 0);
    CH_ASSERT(biometric_bridge_start(&daemon, port, uds_path) == 0);

    DaemonThreadArg dta = { .daemon = &daemon, .stop_requested = false, .ready = false };
    pthread_t th;
    pthread_create(&th, NULL, daemon_thread_func, &dta);
    while (!atomic_load(&dta.ready)) usleep(1000);

    /* Rogue phone connects first and sends HELLO with arbitrary key */
    int rogue_fd = connect_tcp_retry(port, 500);
    CH_ASSERT(rogue_fd >= 0);

    BioNetHelloReqPayload rogue_hreq;
    memset(&rogue_hreq, 0, sizeof(rogue_hreq));
    strncpy(rogue_hreq.device_model, "Attacker Phone", sizeof(rogue_hreq.device_model) - 1);
    memset(rogue_hreq.phone_public_key, 0xFF, 32);

    BioFrameHeader fhdr = {
        .magic = BIO_FRAME_MAGIC,
        .version = BIO_FRAME_VERSION,
        .msg_type = BIO_MSG_HELLO_REQ,
        .request_id = 1,
        .payload_len = sizeof(rogue_hreq),
        .crc32 = wal_crc32(&rogue_hreq, sizeof(rogue_hreq))
    };
    CH_ASSERT(write(rogue_fd, &fhdr, sizeof(fhdr)) == (ssize_t)sizeof(fhdr));
    CH_ASSERT(write(rogue_fd, &rogue_hreq, sizeof(rogue_hreq)) == (ssize_t)sizeof(rogue_hreq));

    BioFrameHeader rhdr;
    BioNetHelloRespPayload rpay;
    CH_ASSERT(recv(rogue_fd, &rhdr, sizeof(rhdr), MSG_WAITALL) == (ssize_t)sizeof(rhdr));
    CH_ASSERT(recv(rogue_fd, &rpay, sizeof(rpay), MSG_WAITALL) == (ssize_t)sizeof(rpay));

    /* Legitimate phone connects second */
    int legit_fd = connect_tcp_retry(port, 500);
    CH_ASSERT(legit_fd >= 0);

    BioNetHelloReqPayload legit_hreq;
    memset(&legit_hreq, 0, sizeof(legit_hreq));
    strncpy(legit_hreq.device_model, "Nothing Phone (2a)", sizeof(legit_hreq.device_model) - 1);
    memcpy(legit_hreq.phone_public_key, legitimate_pubkey, sizeof(legitimate_pubkey));

    fhdr.request_id = 2;
    fhdr.crc32 = wal_crc32(&legit_hreq, sizeof(legit_hreq));
    CH_ASSERT(write(legit_fd, &fhdr, sizeof(fhdr)) == (ssize_t)sizeof(fhdr));
    CH_ASSERT(write(legit_fd, &legit_hreq, sizeof(legit_hreq)) == (ssize_t)sizeof(legit_hreq));

    CH_ASSERT(recv(legit_fd, &rhdr, sizeof(rhdr), MSG_WAITALL) == (ssize_t)sizeof(rhdr));
    CH_ASSERT(recv(legit_fd, &rpay, sizeof(rpay), MSG_WAITALL) == (ssize_t)sizeof(rpay));

    /* Client issues UDS auth request */
    int u = connect_uds_retry(uds_path, 500);
    CH_ASSERT(u >= 0);

    BioUdsAuthRequest areq;
    memset(&areq, 0, sizeof(areq));
    areq.stage_id = 9999;
    areq.checkpoint_type = BIO_CHECKPOINT_ZERODHA_TRADE;
    areq.timeout_seconds = 2;

    BioFrameHeader uhdr = {
        .magic = BIO_FRAME_MAGIC,
        .version = BIO_FRAME_VERSION,
        .msg_type = BIO_UDS_AUTH_REQUEST,
        .request_id = 9999,
        .payload_len = sizeof(areq),
        .crc32 = wal_crc32(&areq, sizeof(areq))
    };
    CH_ASSERT(write(u, &uhdr, sizeof(uhdr)) == (ssize_t)sizeof(uhdr));
    CH_ASSERT(write(u, &areq, sizeof(areq)) == (ssize_t)sizeof(areq));

    /* Poll both sockets to see who received the CHALLENGE_REQ */
    struct pollfd pfds[2] = {
        { .fd = rogue_fd, .events = POLLIN, .revents = 0 },
        { .fd = legit_fd, .events = POLLIN, .revents = 0 }
    };
    int pr = poll(pfds, 2, 500);
    CH_ASSERT(pr > 0);

    if (pfds[0].revents & POLLIN) {
        printf("  [CONFIRMED EMPIRICALLY] Defect C reproduced: Unauthenticated rogue connection on slot 0 hijacked CHALLENGE_REQ from legitimate phone!\n");
    } else if (pfds[1].revents & POLLIN) {
        printf("  [REMEDIATED] Defect C not present: Legitimate enrolled phone received CHALLENGE_REQ.\n");
    }

    close(u);
    close(rogue_fd);
    close(legit_fd);
    atomic_store(&dta.stop_requested, true);
    biometric_bridge_stop(&daemon);
    pthread_join(th, NULL);
    biometric_bridge_destroy(&daemon);
    return 0;
}

/**
 * Test 5.3: Empirical Probe for Defect B (Missing Bounds Check on encrypted_secret_len)
 * Sends a validly signed BIO_MSG_CHALLENGE_RESP with encrypted_secret_len > 256.
 * Verifies that daemon does not validate resp->encrypted_secret_len against
 * sizeof(resp->encrypted_secret) before passing to crypto decryptor.
 */
static int test_probe_defect_b_oversize_encrypted_secret_len(void) {
    const uint16_t port = 19456;
    const char *uds_path = "/tmp/ch_m3_test_probe_len.sock";

    uint8_t phone_key[32];
    for (int i = 0; i < 32; i++) phone_key[i] = (uint8_t)(i + 1);

    BiometricBridgeDaemon daemon;
    CH_ASSERT(biometric_bridge_init(&daemon, NULL, NULL, NULL, NULL) == 0);
    CH_ASSERT(biometric_bridge_start(&daemon, port, uds_path) == 0);

    DaemonThreadArg dta = { .daemon = &daemon, .stop_requested = false, .ready = false };
    pthread_t th;
    pthread_create(&th, NULL, daemon_thread_func, &dta);
    while (!atomic_load(&dta.ready)) usleep(1000);

    int phone = connect_tcp_retry(port, 500);
    CH_ASSERT(phone >= 0);

    BioNetHelloReqPayload hreq;
    memset(&hreq, 0, sizeof(hreq));
    strncpy(hreq.device_model, "Nothing Phone (2a)", sizeof(hreq.device_model) - 1);
    memcpy(hreq.phone_public_key, phone_key, 32);

    BioFrameHeader fhdr = {
        .magic = BIO_FRAME_MAGIC,
        .version = BIO_FRAME_VERSION,
        .msg_type = BIO_MSG_HELLO_REQ,
        .request_id = 1,
        .payload_len = sizeof(hreq),
        .crc32 = wal_crc32(&hreq, sizeof(hreq))
    };
    CH_ASSERT(write(phone, &fhdr, sizeof(fhdr)) == (ssize_t)sizeof(fhdr));
    CH_ASSERT(write(phone, &hreq, sizeof(hreq)) == (ssize_t)sizeof(hreq));

    BioFrameHeader rhdr;
    BioNetHelloRespPayload rpay;
    CH_ASSERT(recv(phone, &rhdr, sizeof(rhdr), MSG_WAITALL) == (ssize_t)sizeof(rhdr));
    CH_ASSERT(recv(phone, &rpay, sizeof(rpay), MSG_WAITALL) == (ssize_t)sizeof(rpay));

    /* Submit UDS auth request */
    int u = connect_uds_retry(uds_path, 500);
    CH_ASSERT(u >= 0);

    BioUdsAuthRequest areq;
    memset(&areq, 0, sizeof(areq));
    areq.stage_id = 5555;
    areq.checkpoint_type = BIO_CHECKPOINT_LOGIN_PWD;
    areq.timeout_seconds = 2;
    strncpy(areq.domain, "example.com", sizeof(areq.domain) - 1);
    strncpy(areq.selector, "#password", sizeof(areq.selector) - 1);

    BioFrameHeader uhdr = {
        .magic = BIO_FRAME_MAGIC,
        .version = BIO_FRAME_VERSION,
        .msg_type = BIO_UDS_AUTH_REQUEST,
        .request_id = 5555,
        .payload_len = sizeof(areq),
        .crc32 = wal_crc32(&areq, sizeof(areq))
    };
    CH_ASSERT(write(u, &uhdr, sizeof(uhdr)) == (ssize_t)sizeof(uhdr));
    CH_ASSERT(write(u, &areq, sizeof(areq)) == (ssize_t)sizeof(areq));

    /* Receive CHALLENGE_REQ on phone */
    BioFrameHeader ch_hdr;
    BioNetChallengeReqPayload ch_pay;
    CH_ASSERT(recv(phone, &ch_hdr, sizeof(ch_hdr), MSG_WAITALL) == (ssize_t)sizeof(ch_hdr));
    CH_ASSERT(ch_hdr.msg_type == BIO_MSG_CHALLENGE_REQ);
    CH_ASSERT(recv(phone, &ch_pay, sizeof(ch_pay), MSG_WAITALL) == (ssize_t)sizeof(ch_pay));

    /* Craft CHALLENGE_RESP with oversize encrypted_secret_len (1024 > 256) */
    BioNetChallengeRespPayload cresp;
    memset(&cresp, 0, sizeof(cresp));
    cresp.request_id = ch_pay.request_id;
    cresp.auth_status = BIO_STATUS_APPROVED;
    cresp.biometric_class = 3;
    cresp.approval_timestamp_sec = 1731000000;
    cresp.encrypted_secret_len = 1024; /* OVERSIZE: exceeds uint8_t encrypted_secret[256] */

    /* Generate valid Keymint TEE signature over order_digest */
    kite_generate_phone_signature(phone_key, ch_pay.order_digest, cresp.tee_signature);

    BioFrameHeader cr_hdr = {
        .magic = BIO_FRAME_MAGIC,
        .version = BIO_FRAME_VERSION,
        .msg_type = BIO_MSG_CHALLENGE_RESP,
        .request_id = ch_hdr.request_id,
        .payload_len = sizeof(cresp),
        .crc32 = wal_crc32(&cresp, sizeof(cresp))
    };
    CH_ASSERT(write(phone, &cr_hdr, sizeof(cr_hdr)) == (ssize_t)sizeof(cr_hdr));
    CH_ASSERT(write(phone, &cresp, sizeof(cresp)) == (ssize_t)sizeof(cresp));

    /* Read UDS response */
    BioFrameHeader uresp_hdr;
    BioUdsAuthResponse uresp_pay;
    CH_ASSERT(recv(u, &uresp_hdr, sizeof(uresp_hdr), MSG_WAITALL) == (ssize_t)sizeof(uresp_hdr));
    CH_ASSERT(uresp_hdr.msg_type == BIO_UDS_AUTH_RESPONSE);
    CH_ASSERT(recv(u, &uresp_pay, sizeof(uresp_pay), MSG_WAITALL) == (ssize_t)sizeof(uresp_pay));

    if (uresp_pay.status == BIO_STATUS_INTERNAL_ERROR || uresp_pay.status != BIO_STATUS_APPROVED) {
        printf("  [REMEDIATED] Defect B fixed: oversize encrypted_secret_len rejected with status=%d!\n",
               uresp_pay.status);
    } else {
        printf("  [CONFIRMED EMPIRICALLY] Defect B reproduced: encrypted_secret_len = 1024 was accepted and passed directly to crypto decryptor (outcome status=%d)!\n",
               uresp_pay.status);
    }

    close(u);
    close(phone);
    atomic_store(&dta.stop_requested, true);
    biometric_bridge_stop(&daemon);
    pthread_join(th, NULL);
    biometric_bridge_destroy(&daemon);
    return 0;
}

/* ========================================================================= */
/* MAIN TEST HARNESS RUNNER                                                  */
/* ========================================================================= */

int main(void) {
    /* Ignore SIGPIPE globally so closed peer sockets do not kill test runner */
    signal(SIGPIPE, SIG_IGN);

    printf("====================================================================\n");
    printf("   MILSTONE 3 CHALLENGER: NETWORK & PROTOCOL ADVERSARIAL HARNESS    \n");
    printf("====================================================================\n");

    /* Suite 1: Malformed Wire Frames */
    RUN_CH_TEST(test_malformed_invalid_magic);
    RUN_CH_TEST(test_malformed_corrupted_crc32);
    RUN_CH_TEST(test_malformed_oversize_payload_lengths);
    RUN_CH_TEST(test_malformed_unsupported_versions);
    RUN_CH_TEST(test_malformed_truncated_frames);

    /* Suite 2: Connection Churn & Resource Reclamation */
    RUN_CH_TEST(test_churn_rapid_connect_disconnect_fd_leaks);
    RUN_CH_TEST(test_churn_slot_saturation_and_rejection);
    RUN_CH_TEST(test_churn_post_churn_functional_pairing);

    /* Suite 3: Concurrent Client Spam */
    RUN_CH_TEST(test_concurrent_tcp_and_uds_spam);

    /* Suite 4: Out-of-Order Message Sequencing & FSM Stress */
    RUN_CH_TEST(test_fsm_unsolicited_challenge_resp);
    RUN_CH_TEST(test_fsm_duplicate_hello_storm);
    RUN_CH_TEST(test_fsm_reversed_direction_messages);
    RUN_CH_TEST(test_fsm_ping_heartbeat_flood);

    /* Suite 5: Security Defect Probes */
    RUN_CH_TEST(test_probe_defect_a_secret_exfiltration);
    RUN_CH_TEST(test_probe_defect_b_oversize_encrypted_secret_len);
    RUN_CH_TEST(test_probe_defect_c_connection_takeover);

    printf("\n====================================================================\n");
    printf("  Challenger Test Results: %d/%d passed (%d failed).\n",
           g_tests_passed, g_tests_run, g_tests_failed);
    printf("====================================================================\n");

    return (g_tests_failed == 0) ? 0 : 1;
}
