/**
 * @file adversarial_challenger_deep_probe.c
 * @brief Empirical Challenger Independent Deep Probe & Penetration Suite
 *
 * Conforms to ISO C11, SEI CERT C, MISRA C:2012 Rule 21.3.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kite_order_engine.h"
#include "kite_quote_cache.h"
#include "sys_wal.h"
#include "sys_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <math.h>

static int g_probe_tests_run = 0;
static int g_probe_tests_passed = 0;
static int g_probe_tests_failed = 0;

#define PROBE_ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "[CHALLENGER_FAIL] %s:%d: Assertion failed: %s\n", __FILE__, __LINE__, #cond); \
        return -1; \
    } \
} while (0)

#define RUN_PROBE(fn) do { \
    g_probe_tests_run++; \
    printf(">>> RUNNING PROBE: %s\n", #fn); \
    if (fn() == 0) { \
        printf("<<< PASSED PROBE: %s\n\n", #fn); \
        g_probe_tests_passed++; \
    } else { \
        fprintf(stderr, "<<< FAILED PROBE: %s\n\n", #fn); \
        g_probe_tests_failed++; \
    } \
} while (0)

static const uint8_t s_legit_key[32] = {
    0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
    0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01,
    0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89,
    0x9A, 0xAB, 0xBC, 0xCD, 0xDE, 0xEF, 0xFE, 0xDC
};

static const uint8_t s_rogue_key[32] = {
    0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00
};

/* ========================================================================= */
/* SECTION 1: VULN-M2-01 Multi-Threaded Concurrent Double-Spend Race         */
/* ========================================================================= */

typedef struct {
    KiteOrderEngine            *engine;
    uint64_t                    stage_id;
    BiometricConfirmationToken *token;
    pthread_barrier_t          *barrier;
    int                         rc;
    char                        broker_id[32];
} ProbeRaceArg;

static void *probe_race_worker(void *arg) {
    ProbeRaceArg *p = (ProbeRaceArg *)arg;
    pthread_barrier_wait(p->barrier);
    p->rc = kite_order_dispatch(p->engine, p->stage_id, p->token, p->broker_id, sizeof(p->broker_id));
    return NULL;
}

static int probe_vuln_m2_01_concurrent_race_30_trials(void) {
    const int num_trials = 30;
    const int num_threads = 8;
    int total_dispatches = 0;
    int total_rejections = 0;
    int breach_count = 0;

    printf("  [VULN-M2-01] Executing %d trials with %d concurrent contending threads...\n", num_trials, num_threads);

    for (int t = 0; t < num_trials; t++) {
        KiteOrderEngine engine;
        int rc = kite_order_engine_init(&engine, NULL, 200000.0, 60, s_legit_key);
        PROBE_ASSERT(rc == 0);

        StagedOrder prop;
        memset(&prop, 0, sizeof(prop));
        strncpy(prop.tradingsymbol, "RELIANCE", sizeof(prop.tradingsymbol) - 1);
        strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
        strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
        strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);
        prop.quantity = 25;
        prop.price = 2500.00;

        StagedOrder staged;
        rc = kite_order_stage(&engine, &prop, &staged);
        PROBE_ASSERT(rc == 0);

        BiometricConfirmationToken token;
        memset(&token, 0, sizeof(token));
        token.stage_id = staged.stage_id;
        memcpy(token.challenge_nonce, staged.challenge_nonce, 32);
        token.user_approved = true;

        uint8_t digest[32];
        kite_compute_order_digest(&staged, digest);
        kite_generate_phone_signature(s_legit_key, digest, token.phone_signature);

        pthread_barrier_t barrier;
        pthread_barrier_init(&barrier, NULL, (unsigned int)num_threads);

        pthread_t threads[16];
        ProbeRaceArg args[16];

        for (int i = 0; i < num_threads; i++) {
            args[i].engine = &engine;
            args[i].stage_id = staged.stage_id;
            args[i].token = &token;
            args[i].barrier = &barrier;
            args[i].rc = -999;
            memset(args[i].broker_id, 0, sizeof(args[i].broker_id));
            pthread_create(&threads[i], NULL, probe_race_worker, &args[i]);
        }

        for (int i = 0; i < num_threads; i++) {
            pthread_join(threads[i], NULL);
        }
        pthread_barrier_destroy(&barrier);

        int win_count = 0;
        int ebadf_count = 0;
        for (int i = 0; i < num_threads; i++) {
            if (args[i].rc == 0) {
                win_count++;
                total_dispatches++;
            } else if (args[i].rc == -EBADF) {
                ebadf_count++;
                total_rejections++;
            }
        }

        if (win_count != 1 || ebadf_count != (num_threads - 1)) {
            breach_count++;
            fprintf(stderr, "  [BREACH] Trial %d: win_count=%d, ebadf_count=%d (expected 1 and %d)\n",
                    t, win_count, ebadf_count, num_threads - 1);
        }

        /* Verify final engine order state and zeroized nonce */
        const StagedOrder *final_order = kite_order_get(&engine, staged.stage_id);
        PROBE_ASSERT(final_order != NULL);
        PROBE_ASSERT(final_order->state == ORDER_STATE_DISPATCHED);
        for (size_t b = 0; b < 32; b++) {
            PROBE_ASSERT(final_order->challenge_nonce[b] == 0);
        }

        kite_order_engine_close(&engine);
    }

    printf("  [VULN-M2-01 Results] Trials: %d | Total Wins: %d | Total -EBADF: %d | Breaches: %d\n",
           num_trials, total_dispatches, total_rejections, breach_count);
    PROBE_ASSERT(breach_count == 0);
    PROBE_ASSERT(total_dispatches == num_trials);
    PROBE_ASSERT(total_rejections == num_trials * (num_threads - 1));

    return 0;
}

static int probe_vuln_m2_01_high_contention_16_threads(void) {
    const int num_trials = 20;
    const int num_threads = 16;
    int breach_count = 0;

    printf("  [VULN-M2-01 STRESS] Executing %d trials with 16 concurrent contending threads...\n", num_trials);

    for (int t = 0; t < num_trials; t++) {
        KiteOrderEngine engine;
        kite_order_engine_init(&engine, NULL, 200000.0, 60, s_legit_key);

        StagedOrder prop;
        memset(&prop, 0, sizeof(prop));
        strncpy(prop.tradingsymbol, "HDFCBANK", sizeof(prop.tradingsymbol) - 1);
        strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
        strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
        strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);
        prop.quantity = 100;
        prop.price = 1600.00;

        StagedOrder staged;
        kite_order_stage(&engine, &prop, &staged);

        BiometricConfirmationToken token;
        memset(&token, 0, sizeof(token));
        token.stage_id = staged.stage_id;
        memcpy(token.challenge_nonce, staged.challenge_nonce, 32);
        token.user_approved = true;

        uint8_t digest[32];
        kite_compute_order_digest(&staged, digest);
        kite_generate_phone_signature(s_legit_key, digest, token.phone_signature);

        pthread_barrier_t barrier;
        pthread_barrier_init(&barrier, NULL, (unsigned int)num_threads);

        pthread_t threads[16];
        ProbeRaceArg args[16];

        for (int i = 0; i < num_threads; i++) {
            args[i].engine = &engine;
            args[i].stage_id = staged.stage_id;
            args[i].token = &token;
            args[i].barrier = &barrier;
            args[i].rc = -999;
            memset(args[i].broker_id, 0, sizeof(args[i].broker_id));
            pthread_create(&threads[i], NULL, probe_race_worker, &args[i]);
        }

        for (int i = 0; i < num_threads; i++) {
            pthread_join(threads[i], NULL);
        }
        pthread_barrier_destroy(&barrier);

        int win_count = 0;
        int ebadf_count = 0;
        for (int i = 0; i < num_threads; i++) {
            if (args[i].rc == 0) win_count++;
            else if (args[i].rc == -EBADF) ebadf_count++;
        }

        if (win_count != 1 || ebadf_count != (num_threads - 1)) {
            breach_count++;
        }

        kite_order_engine_close(&engine);
    }

    printf("  [VULN-M2-01 STRESS Results] 16-thread trials: %d | Breaches: %d\n", num_trials, breach_count);
    PROBE_ASSERT(breach_count == 0);
    return 0;
}

/* ========================================================================= */
/* SECTION 2: VULN-M2-02 Risk Ceiling & Input Validation Evasion Attempts   */
/* ========================================================================= */

static int probe_vuln_m2_02_risk_ceiling_and_validation(void) {
    KiteOrderEngine engine;
    int rc = kite_order_engine_init(&engine, NULL, 200000.0, 60, s_legit_key);
    PROBE_ASSERT(rc == 0);

    StagedOrder prop;
    StagedOrder staged;

    /* 1. Zero-priced MARKET order with zero estimated total -> must return -EINVAL */
    memset(&prop, 0, sizeof(prop));
    strncpy(prop.tradingsymbol, "MRF", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "MARKET", sizeof(prop.order_type) - 1);
    prop.quantity = 50000;
    prop.price = 0.0;
    prop.estimated_total_inr = 0.0;
    rc = kite_order_stage(&engine, &prop, &staged);
    printf("  [PROBE] Zero-priced MARKET order rc = %d (expected -EINVAL)\n", rc);
    PROBE_ASSERT(rc == -EINVAL);

    /* 2. Negative estimated_total_inr on MARKET order -> must return -EINVAL */
    prop.estimated_total_inr = -5000.0;
    rc = kite_order_stage(&engine, &prop, &staged);
    printf("  [PROBE] Negative estimated_total_inr MARKET order rc = %d (expected -EINVAL)\n", rc);
    PROBE_ASSERT(rc == -EINVAL);

    /* 3. Quantity = 0 -> must return -EINVAL */
    memset(&prop, 0, sizeof(prop));
    strncpy(prop.tradingsymbol, "TCS", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);
    prop.quantity = 0;
    prop.price = 3000.0;
    rc = kite_order_stage(&engine, &prop, &staged);
    printf("  [PROBE] Quantity = 0 rc = %d (expected -EINVAL)\n", rc);
    PROBE_ASSERT(rc == -EINVAL);

    /* 4. Quantity = 50001 (> KITE_MAX_ORDER_QUANTITY) -> must return -EINVAL */
    prop.quantity = 50001;
    rc = kite_order_stage(&engine, &prop, &staged);
    printf("  [PROBE] Quantity = 50001 rc = %d (expected -EINVAL)\n", rc);
    PROBE_ASSERT(rc == -EINVAL);

    /* 5. Negative price on LIMIT order -> must return -EINVAL */
    prop.quantity = 10;
    prop.price = -150.0;
    rc = kite_order_stage(&engine, &prop, &staged);
    printf("  [PROBE] Negative price rc = %d (expected -EINVAL)\n", rc);
    PROBE_ASSERT(rc == -EINVAL);

    /* 6. Exact boundary: Rs 200,000.00 -> must succeed (0) */
    prop.quantity = 1000;
    prop.price = 200.00;
    prop.estimated_total_inr = 0.0;
    rc = kite_order_stage(&engine, &prop, &staged);
    printf("  [PROBE] Exact boundary Rs 200,000.00 rc = %d, total = %.2f (expected 0)\n", rc, staged.estimated_total_inr);
    PROBE_ASSERT(rc == 0);
    PROBE_ASSERT(staged.estimated_total_inr == 200000.00);

    /* 7. Boundary overshoot: Rs 200,000.01 -> must reject (-EPERM) */
    memset(&prop, 0, sizeof(prop));
    strncpy(prop.tradingsymbol, "TCS", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);
    prop.quantity = 1;
    prop.price = 200000.01;
    rc = kite_order_stage(&engine, &prop, &staged);
    printf("  [PROBE] Boundary overshoot Rs 200,000.01 rc = %d (expected -EPERM)\n", rc);
    PROBE_ASSERT(rc == -EPERM);

    /* 8. Boundary overshoot micro-fraction: Rs 200,000.0001 -> must reject (-EPERM) */
    prop.price = 200000.0001;
    rc = kite_order_stage(&engine, &prop, &staged);
    printf("  [PROBE] Boundary micro-overshoot Rs 200,000.0001 rc = %d (expected -EPERM)\n", rc);
    PROBE_ASSERT(rc == -EPERM);

    /* 9. Spoofed estimated_total_inr (Limit Order): Actual total 300,000, spoof estimate 100.0 -> must reject (-EPERM) */
    prop.quantity = 100;
    prop.price = 3000.00;
    prop.estimated_total_inr = 100.00;
    rc = kite_order_stage(&engine, &prop, &staged);
    printf("  [PROBE] Spoofed estimated_total_inr (300k vs 100) rc = %d (expected -EPERM)\n", rc);
    PROBE_ASSERT(rc == -EPERM);

    /* 10. Spoofed estimated_total_inr (Market Order with Quote Cache):
     * Cache LTP = 2500.00, Quantity = 100 (Total = 250,000 > ceiling), spoof estimate = 500.0 -> must reject (-EPERM) */
    KiteQuoteCache cache;
    kite_cache_init(&cache);
    KitePacket pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.mode = KITE_MODE_LTP;
    pkt.instrument_token = 56789;
    pkt.segment = KITE_SEGMENT_NSE;
    pkt.divisor = 100.0;
    pkt.tradable = true;
    pkt.data.ltp.instrument_token = 56789;
    pkt.data.ltp.last_price = 250000; /* 2500.00 */
    kite_cache_update_tick(&cache, &pkt);
    kite_order_engine_set_quote_cache(&engine, &cache);

    memset(&prop, 0, sizeof(prop));
    strncpy(prop.tradingsymbol, "INFY", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "MARKET", sizeof(prop.order_type) - 1);
    prop.instrument_token = 56789;
    prop.quantity = 100;
    prop.price = 0.0;
    prop.estimated_total_inr = 500.0;
    rc = kite_order_stage(&engine, &prop, &staged);
    printf("  [PROBE] Spoofed MARKET with Quote Cache (250k vs 500) rc = %d (expected -EPERM)\n", rc);
    PROBE_ASSERT(rc == -EPERM);

    /* 11. Legitimate MARKET order with Quote Cache within ceiling:
     * Cache LTP = 2500.00, Quantity = 20 (Total = 50,000 <= ceiling) -> must succeed (0) */
    prop.quantity = 20;
    prop.estimated_total_inr = 0.0;
    rc = kite_order_stage(&engine, &prop, &staged);
    printf("  [PROBE] Legitimate MARKET with Quote Cache rc = %d, price = %.2f, total = %.2f (expected 0)\n",
           rc, staged.price, staged.estimated_total_inr);
    PROBE_ASSERT(rc == 0);
    PROBE_ASSERT(staged.price == 2500.00);
    PROBE_ASSERT(staged.estimated_total_inr == 50000.00);

    kite_order_engine_close(&engine);
    return 0;
}

/* ========================================================================= */
/* SECTION 3: Golden Boundary Bypass Resistance & Exploit Matrix             */
/* ========================================================================= */

static int probe_golden_boundary_bypass_resistance(void) {
    KiteOrderEngine engine;
    int rc = kite_order_engine_init(&engine, NULL, 200000.0, 60, s_legit_key);
    PROBE_ASSERT(rc == 0);

    StagedOrder prop;
    memset(&prop, 0, sizeof(prop));
    strncpy(prop.tradingsymbol, "SBIN", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);
    prop.quantity = 50;
    prop.price = 800.00;

    StagedOrder staged;
    rc = kite_order_stage(&engine, &prop, &staged);
    PROBE_ASSERT(rc == 0);

    char broker_id[32] = {0};

    /* 1. Autonomous dispatch: NULL token -> -EACCES */
    rc = kite_order_dispatch(&engine, staged.stage_id, NULL, broker_id, sizeof(broker_id));
    printf("  [PROBE] NULL token dispatch rc = %d (expected -EACCES)\n", rc);
    PROBE_ASSERT(rc == -EACCES);

    /* 2. Forged signature using rogue phone key -> -EPERM */
    BiometricConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.stage_id = staged.stage_id;
    memcpy(token.challenge_nonce, staged.challenge_nonce, 32);
    token.user_approved = true;

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);
    kite_generate_phone_signature(s_rogue_key, digest, token.phone_signature);

    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id, sizeof(broker_id));
    printf("  [PROBE] Rogue key signature dispatch rc = %d (expected -EPERM)\n", rc);
    PROBE_ASSERT(rc == -EPERM);

    /* 3. All-zeros signature -> -EPERM */
    memset(token.phone_signature, 0x00, sizeof(token.phone_signature));
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id, sizeof(broker_id));
    printf("  [PROBE] Zeroes signature dispatch rc = %d (expected -EPERM)\n", rc);
    PROBE_ASSERT(rc == -EPERM);

    /* 4. All-0xFF signature -> -EPERM */
    memset(token.phone_signature, 0xFF, sizeof(token.phone_signature));
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id, sizeof(broker_id));
    printf("  [PROBE] 0xFF signature dispatch rc = %d (expected -EPERM)\n", rc);
    PROBE_ASSERT(rc == -EPERM);

    /* 5. Tampered challenge nonce: Flip 1 bit -> -EBADMSG */
    kite_generate_phone_signature(s_legit_key, digest, token.phone_signature);
    token.challenge_nonce[15] ^= 0x04;
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id, sizeof(broker_id));
    printf("  [PROBE] Tampered challenge nonce rc = %d (expected -EBADMSG)\n", rc);
    PROBE_ASSERT(rc == -EBADMSG);
    token.challenge_nonce[15] ^= 0x04; /* Restore nonce */

    /* 6. Valid dispatch -> must succeed (0) */
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id, sizeof(broker_id));
    printf("  [PROBE] Valid dispatch rc = %d, broker_id = %s (expected 0)\n", rc, broker_id);
    PROBE_ASSERT(rc == 0);
    PROBE_ASSERT(strncmp(broker_id, "ZERODHA-", 8) == 0);

    /* 7. Replay attack: Immediate re-attempt with identical token -> -EBADF */
    char broker_id_replay[32] = {0};
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id_replay, sizeof(broker_id_replay));
    printf("  [PROBE] Replay attack rc = %d (expected -EBADF)\n", rc);
    PROBE_ASSERT(rc == -EBADF);
    PROBE_ASSERT(broker_id_replay[0] == '\0');

    /* 8. Replay attack: Token with zeroed challenge nonce -> -EBADF */
    memset(token.challenge_nonce, 0, 32);
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id_replay, sizeof(broker_id_replay));
    printf("  [PROBE] Replay attack with zeroed nonce rc = %d (expected -EBADF)\n", rc);
    PROBE_ASSERT(rc == -EBADF);

    /* 9. Expired order attack */
    KiteOrderEngine exp_engine;
    kite_order_engine_init(&exp_engine, NULL, 200000.0, 1, s_legit_key); /* 1s timeout */

    StagedOrder exp_prop;
    memset(&exp_prop, 0, sizeof(exp_prop));
    strncpy(exp_prop.tradingsymbol, "TATAMOTORS", sizeof(exp_prop.tradingsymbol) - 1);
    strncpy(exp_prop.exchange, "NSE", sizeof(exp_prop.exchange) - 1);
    strncpy(exp_prop.transaction_type, "BUY", sizeof(exp_prop.transaction_type) - 1);
    strncpy(exp_prop.order_type, "LIMIT", sizeof(exp_prop.order_type) - 1);
    exp_prop.quantity = 10;
    exp_prop.price = 1000.00;
    exp_prop.timeout_seconds = 1;

    StagedOrder exp_staged;
    rc = kite_order_stage(&exp_engine, &exp_prop, &exp_staged);
    PROBE_ASSERT(rc == 0);

    BiometricConfirmationToken exp_token;
    memset(&exp_token, 0, sizeof(exp_token));
    exp_token.stage_id = exp_staged.stage_id;
    memcpy(exp_token.challenge_nonce, exp_staged.challenge_nonce, 32);
    exp_token.user_approved = true;

    uint8_t exp_digest[32];
    kite_compute_order_digest(&exp_staged, exp_digest);
    kite_generate_phone_signature(s_legit_key, exp_digest, exp_token.phone_signature);

    /* Sleep 1.25s to force expiration */
    struct timespec slp = { .tv_sec = 1, .tv_nsec = 250000000 };
    nanosleep(&slp, NULL);

    char exp_broker_id[32] = {0};
    rc = kite_order_dispatch(&exp_engine, exp_staged.stage_id, &exp_token, exp_broker_id, sizeof(exp_broker_id));
    printf("  [PROBE] Expired order dispatch rc = %d (expected -ETIMEDOUT)\n", rc);
    PROBE_ASSERT(rc == -ETIMEDOUT);

    /* Follow-up attempt on expired order -> -EBADF */
    rc = kite_order_dispatch(&exp_engine, exp_staged.stage_id, &exp_token, exp_broker_id, sizeof(exp_broker_id));
    printf("  [PROBE] Follow-up dispatch on expired order rc = %d (expected -EBADF)\n", rc);
    PROBE_ASSERT(rc == -EBADF);

    kite_order_engine_close(&exp_engine);
    kite_order_engine_close(&engine);
    return 0;
}

/* ========================================================================= */
/* SECTION 4: Concurrent Cancel vs Dispatch Contention Race                  */
/* ========================================================================= */

typedef struct {
    KiteOrderEngine            *engine;
    uint64_t                    stage_id;
    BiometricConfirmationToken *token;
    pthread_barrier_t          *barrier;
    bool                        is_canceller;
    int                         rc;
} ProbeContentionArg;

static void *probe_contention_worker(void *arg) {
    ProbeContentionArg *c = (ProbeContentionArg *)arg;
    pthread_barrier_wait(c->barrier);
    if (c->is_canceller) {
        c->rc = kite_order_cancel(c->engine, c->stage_id);
    } else {
        char bid[32];
        c->rc = kite_order_dispatch(c->engine, c->stage_id, c->token, bid, sizeof(bid));
    }
    return NULL;
}

static int probe_concurrent_cancel_vs_dispatch_race(void) {
    const int num_trials = 20;
    const int num_threads = 8; /* 4 cancellers, 4 dispatchers */
    int dispatch_wins = 0;
    int cancel_wins = 0;
    int breach_count = 0;

    printf("  [CONTENTION RACE] 4 dispatchers vs 4 cancellers across %d trials...\n", num_trials);

    for (int t = 0; t < num_trials; t++) {
        KiteOrderEngine engine;
        kite_order_engine_init(&engine, NULL, 200000.0, 60, s_legit_key);

        StagedOrder prop;
        memset(&prop, 0, sizeof(prop));
        strncpy(prop.tradingsymbol, "ITC", sizeof(prop.tradingsymbol) - 1);
        strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
        strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
        strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);
        prop.quantity = 100;
        prop.price = 450.00;

        StagedOrder staged;
        kite_order_stage(&engine, &prop, &staged);

        BiometricConfirmationToken token;
        memset(&token, 0, sizeof(token));
        token.stage_id = staged.stage_id;
        memcpy(token.challenge_nonce, staged.challenge_nonce, 32);
        token.user_approved = true;

        uint8_t digest[32];
        kite_compute_order_digest(&staged, digest);
        kite_generate_phone_signature(s_legit_key, digest, token.phone_signature);

        pthread_barrier_t barrier;
        pthread_barrier_init(&barrier, NULL, (unsigned int)num_threads);

        pthread_t threads[8];
        ProbeContentionArg args[8];

        for (int i = 0; i < num_threads; i++) {
            args[i].engine = &engine;
            args[i].stage_id = staged.stage_id;
            args[i].token = &token;
            args[i].barrier = &barrier;
            args[i].is_canceller = (i % 2 == 1);
            args[i].rc = -999;
            pthread_create(&threads[i], NULL, probe_contention_worker, &args[i]);
        }

        for (int i = 0; i < num_threads; i++) {
            pthread_join(threads[i], NULL);
        }
        pthread_barrier_destroy(&barrier);

        int total_success = 0;
        int total_ebadf = 0;
        for (int i = 0; i < num_threads; i++) {
            if (args[i].rc == 0) {
                total_success++;
                if (args[i].is_canceller) cancel_wins++;
                else dispatch_wins++;
            } else if (args[i].rc == -EBADF) {
                total_ebadf++;
            }
        }

        /* Mutual exclusion invariant: Exactly 1 action succeeded, remaining 7 received -EBADF */
        if (total_success != 1 || total_ebadf != (num_threads - 1)) {
            breach_count++;
            fprintf(stderr, "  [CONTENTION BREACH] Trial %d: success=%d, ebadf=%d\n", t, total_success, total_ebadf);
        }

        const StagedOrder *cur = kite_order_get(&engine, staged.stage_id);
        PROBE_ASSERT(cur != NULL);
        PROBE_ASSERT(cur->state == ORDER_STATE_DISPATCHED || cur->state == ORDER_STATE_CANCELLED);

        kite_order_engine_close(&engine);
    }

    printf("  [CONTENTION Results] Trials: %d | Dispatch Wins: %d | Cancel Wins: %d | Breaches: %d\n",
           num_trials, dispatch_wins, cancel_wins, breach_count);
    PROBE_ASSERT(breach_count == 0);
    PROBE_ASSERT((dispatch_wins + cancel_wins) == num_trials);

    return 0;
}

int main(void) {
    printf("====================================================================\n");
    printf("  CHALLENGER DEEP PENETRATION & ADVERSARIAL VERIFICATION PROBE      \n");
    printf("====================================================================\n");

    RUN_PROBE(probe_vuln_m2_01_concurrent_race_30_trials);
    RUN_PROBE(probe_vuln_m2_01_high_contention_16_threads);
    RUN_PROBE(probe_vuln_m2_02_risk_ceiling_and_validation);
    RUN_PROBE(probe_golden_boundary_bypass_resistance);
    RUN_PROBE(probe_concurrent_cancel_vs_dispatch_race);

    printf("====================================================================\n");
    printf("  Probe Summary: %d/%d Passed (%d Failed)\n",
           g_probe_tests_passed, g_probe_tests_run, g_probe_tests_failed);
    printf("====================================================================\n");

    return (g_probe_tests_failed == 0) ? 0 : 1;
}
