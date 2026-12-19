/**
 * @file test_kite_adversarial.c
 * @brief Empirical Adversarial Verification & Stress Test Suite for Zerodha Golden Boundary Safety Gate.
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
#include "kite_mcp_server.h"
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

static int g_adv_tests_run = 0;
static int g_adv_tests_passed = 0;
static int g_adv_tests_failed = 0;

#define ADV_ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "[ADV_FAIL] %s:%d: Assertion failed: %s\n", __FILE__, __LINE__, #cond); \
        return -1; \
    } \
} while (0)

#define RUN_ADV_TEST(fn) do { \
    g_adv_tests_run++; \
    printf("  [ADV_RUN] %s...\n", #fn); \
    if (fn() == 0) { \
        printf("  [ADV_PASS] %s\n", #fn); \
        g_adv_tests_passed++; \
    } else { \
        fprintf(stderr, "  [ADV_FAILED] %s\n", #fn); \
        g_adv_tests_failed++; \
    } \
} while (0)

static const uint8_t s_legit_phone_key[32] = {
    0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
    0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01,
    0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89,
    0x9A, 0xAB, 0xBC, 0xCD, 0xDE, 0xEF, 0xFE, 0xDC
};

static const uint8_t s_attacker_phone_key[32] = {
    0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00
};

/* ========================================================================= */
/* Test 1: Autonomous Dispatch Rejection Matrix (-EACCES)                    */
/* ========================================================================= */

static int adv_test_autonomous_dispatch_matrix(void) {
    KiteOrderEngine engine;
    int rc = kite_order_engine_init(&engine, NULL, 200000.0, 60, s_legit_phone_key);
    ADV_ASSERT(rc == 0);

    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "TATASTEEL", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 100;
    proposal.price = 150.00;

    StagedOrder staged;
    rc = kite_order_stage(&engine, &proposal, &staged);
    ADV_ASSERT(rc == 0);

    char broker_id[32] = {0};

    /* Attack 1A: Standard NULL token on staged order */
    rc = kite_order_dispatch(&engine, staged.stage_id, NULL, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EACCES);
    ADV_ASSERT(broker_id[0] == '\0');

    /* Attack 1B: NULL token on non-existent stage ID (e.g. 999999) */
    rc = kite_order_dispatch(&engine, 999999, NULL, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EACCES);

    /* Attack 1C: NULL token with 0 stage ID */
    rc = kite_order_dispatch(&engine, 0, NULL, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EACCES);

    /* Verify order state in engine was not altered */
    const StagedOrder *cur = kite_order_get(&engine, staged.stage_id);
    ADV_ASSERT(cur != NULL);
    ADV_ASSERT(cur->state == ORDER_STATE_STAGED_AWAITING_BIOMETRIC);

    return 0;
}

/* ========================================================================= */
/* Test 2: User Cancellation and Disapproval (-EPERM)                        */
/* ========================================================================= */

static int adv_test_user_disapproval_handling(void) {
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_legit_phone_key);

    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "WIPRO", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 50;
    proposal.price = 480.00;

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    ADV_ASSERT(rc == 0);

    /* Token with user_approved = false */
    BiometricConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.stage_id = staged.stage_id;
    memcpy(token.challenge_nonce, staged.challenge_nonce, 32);
    token.user_approved = false;

    char broker_id[32] = {0};
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EPERM);
    ADV_ASSERT(broker_id[0] == '\0');

    /* Verify state transitioned to ORDER_STATE_REJECTED */
    const StagedOrder *cur = kite_order_get(&engine, staged.stage_id);
    ADV_ASSERT(cur != NULL);
    ADV_ASSERT(cur->state == ORDER_STATE_REJECTED);

    /* Second attack: Try to dispatch again with user_approved = true on rejected order */
    token.user_approved = true;
    uint8_t digest[32];
    kite_compute_order_digest(cur, digest);
    kite_generate_phone_signature(s_legit_phone_key, digest, token.phone_signature);

    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EBADF);

    return 0;
}

/* ========================================================================= */
/* Test 3: Nonce Mutation Matrix (All 32 Bytes Tested)                       */
/* ========================================================================= */

static int adv_test_all_bytes_nonce_corruption(void) {
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_legit_phone_key);

    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "ICICIBANK", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 25;
    proposal.price = 1200.00;

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    ADV_ASSERT(rc == 0);

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);

    BiometricConfirmationToken base_token;
    memset(&base_token, 0, sizeof(base_token));
    base_token.stage_id = staged.stage_id;
    base_token.user_approved = true;
    kite_generate_phone_signature(s_legit_phone_key, digest, base_token.phone_signature);

    char broker_id[32] = {0};

    /* Exhaustively test corruption on every byte from index 0 to 31 */
    for (size_t byte_idx = 0; byte_idx < 32; byte_idx++) {
        /* Pattern 1: 1-bit flip */
        BiometricConfirmationToken t1 = base_token;
        memcpy(t1.challenge_nonce, staged.challenge_nonce, 32);
        t1.challenge_nonce[byte_idx] ^= 0x01;

        rc = kite_order_dispatch(&engine, staged.stage_id, &t1, broker_id, sizeof(broker_id));
        ADV_ASSERT(rc == -EBADMSG);

        /* Pattern 2: Byte inversion */
        BiometricConfirmationToken t2 = base_token;
        memcpy(t2.challenge_nonce, staged.challenge_nonce, 32);
        t2.challenge_nonce[byte_idx] ^= 0xFF;

        rc = kite_order_dispatch(&engine, staged.stage_id, &t2, broker_id, sizeof(broker_id));
        ADV_ASSERT(rc == -EBADMSG);

        /* Pattern 3: Set to zero (or 0x55 if already zero) */
        BiometricConfirmationToken t3 = base_token;
        memcpy(t3.challenge_nonce, staged.challenge_nonce, 32);
        t3.challenge_nonce[byte_idx] = (t3.challenge_nonce[byte_idx] == 0) ? 0x55 : 0x00;

        rc = kite_order_dispatch(&engine, staged.stage_id, &t3, broker_id, sizeof(broker_id));
        ADV_ASSERT(rc == -EBADMSG);
    }

    /* Verify order is still awaiting biometric and was NEVER dispatched */
    const StagedOrder *cur = kite_order_get(&engine, staged.stage_id);
    ADV_ASSERT(cur != NULL);
    ADV_ASSERT(cur->state == ORDER_STATE_STAGED_AWAITING_BIOMETRIC);

    return 0;
}

/* ========================================================================= */
/* Test 4: Forged & Tampered Phone Signatures Matrix                         */
/* ========================================================================= */

static int adv_test_signature_tampering_matrix(void) {
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_legit_phone_key);

    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "BAJFINANCE", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 15;
    proposal.price = 7000.00;

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    ADV_ASSERT(rc == 0);

    BiometricConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.stage_id = staged.stage_id;
    memcpy(token.challenge_nonce, staged.challenge_nonce, 32);
    token.user_approved = true;

    char broker_id[32] = {0};

    /* Attack 4A: All-zero signature */
    memset(token.phone_signature, 0x00, sizeof(token.phone_signature));
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EPERM);

    /* Attack 4B: All-0xFF signature */
    memset(token.phone_signature, 0xFF, sizeof(token.phone_signature));
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EPERM);

    /* Attack 4C: Signature generated with attacker's unauthorized phone key */
    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);
    kite_generate_phone_signature(s_attacker_phone_key, digest, token.phone_signature);
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EPERM);

    /* Attack 4D: Legitimate signature but tamper boundary bytes */
    kite_generate_phone_signature(s_legit_phone_key, digest, token.phone_signature);

    /* Corrupt byte 0 */
    token.phone_signature[0] ^= 0x01;
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EPERM);
    token.phone_signature[0] ^= 0x01; /* restore */

    /* Corrupt byte 31 (HMAC block 1 boundary) */
    token.phone_signature[31] ^= 0x80;
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EPERM);
    token.phone_signature[31] ^= 0x80; /* restore */

    /* Corrupt byte 32 (HMAC block 2 boundary) */
    token.phone_signature[32] ^= 0x55;
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EPERM);
    token.phone_signature[32] ^= 0x55; /* restore */

    /* Corrupt byte 63 (last byte) */
    token.phone_signature[63] ^= 0xAA;
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EPERM);

    /* Order must remain undelivered */
    const StagedOrder *cur = kite_order_get(&engine, staged.stage_id);
    ADV_ASSERT(cur != NULL);
    ADV_ASSERT(cur->state == ORDER_STATE_STAGED_AWAITING_BIOMETRIC);

    return 0;
}

/* ========================================================================= */
/* Test 5: Cross-Order Token Splicing & Injection Attacks                    */
/* ========================================================================= */

static int adv_test_cross_order_token_splicing(void) {
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_legit_phone_key);

    /* Stage Order A */
    StagedOrder prop_a;
    memset(&prop_a, 0, sizeof(prop_a));
    strncpy(prop_a.tradingsymbol, "INFY", sizeof(prop_a.tradingsymbol) - 1);
    strncpy(prop_a.exchange, "NSE", sizeof(prop_a.exchange) - 1);
    strncpy(prop_a.transaction_type, "BUY", sizeof(prop_a.transaction_type) - 1);
    strncpy(prop_a.order_type, "LIMIT", sizeof(prop_a.order_type) - 1);
    prop_a.quantity = 10;
    prop_a.price = 1800.00;

    StagedOrder order_a;
    int rc = kite_order_stage(&engine, &prop_a, &order_a);
    ADV_ASSERT(rc == 0);

    /* Stage Order B */
    StagedOrder prop_b;
    memset(&prop_b, 0, sizeof(prop_b));
    strncpy(prop_b.tradingsymbol, "TCS", sizeof(prop_b.tradingsymbol) - 1);
    strncpy(prop_b.exchange, "NSE", sizeof(prop_b.exchange) - 1);
    strncpy(prop_b.transaction_type, "BUY", sizeof(prop_b.transaction_type) - 1);
    strncpy(prop_b.order_type, "LIMIT", sizeof(prop_b.order_type) - 1);
    prop_b.quantity = 20;
    prop_b.price = 3500.00;

    StagedOrder order_b;
    rc = kite_order_stage(&engine, &prop_b, &order_b);
    ADV_ASSERT(rc == 0);
    ADV_ASSERT(order_a.stage_id != order_b.stage_id);

    /* Create valid token for Order A */
    BiometricConfirmationToken token_a;
    memset(&token_a, 0, sizeof(token_a));
    token_a.stage_id = order_a.stage_id;
    memcpy(token_a.challenge_nonce, order_a.challenge_nonce, 32);
    token_a.user_approved = true;

    uint8_t digest_a[32];
    kite_compute_order_digest(&order_a, digest_a);
    kite_generate_phone_signature(s_legit_phone_key, digest_a, token_a.phone_signature);

    char broker_id[32] = {0};

    /* Attack 5A: Direct injection of Token A into Order B (token.stage_id != order_b.stage_id)
     * Hard Safety Gate Check 5 rejects this with -EPERM AND burns Order B to ORDER_STATE_REJECTED! */
    rc = kite_order_dispatch(&engine, order_b.stage_id, &token_a, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EPERM);

    /* Verify Order B is now permanently killed (ORDER_STATE_REJECTED) */
    const StagedOrder *cur_b = kite_order_get(&engine, order_b.stage_id);
    ADV_ASSERT(cur_b != NULL);
    ADV_ASSERT(cur_b->state == ORDER_STATE_REJECTED);

    /* Subsequent attempt on Order B must immediately fail with -EBADF */
    rc = kite_order_dispatch(&engine, order_b.stage_id, &token_a, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EBADF);

    /* Stage Order C to test fresh nonce mismatch */
    StagedOrder prop_c = prop_b;
    StagedOrder order_c;
    rc = kite_order_stage(&engine, &prop_c, &order_c);
    ADV_ASSERT(rc == 0);

    /* Attack 5B: Spoof stage_id in Token A to match Order C, but leave nonce & sig from Order A */
    BiometricConfirmationToken token_spliced_c = token_a;
    token_spliced_c.stage_id = order_c.stage_id;
    rc = kite_order_dispatch(&engine, order_c.stage_id, &token_spliced_c, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EBADMSG); /* Nonce mismatch: Expected cryptographic challenge nonce not presented */

    /* Stage Order D to test signature mismatch */
    StagedOrder prop_d = prop_b;
    StagedOrder order_d;
    rc = kite_order_stage(&engine, &prop_d, &order_d);
    ADV_ASSERT(rc == 0);

    /* Attack 5C: Copy Order D's nonce into Token A, but retain Token A's signature */
    BiometricConfirmationToken token_spliced_d = token_a;
    token_spliced_d.stage_id = order_d.stage_id;
    memcpy(token_spliced_d.challenge_nonce, order_d.challenge_nonce, 32);
    rc = kite_order_dispatch(&engine, order_d.stage_id, &token_spliced_d, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EPERM); /* Signature verification fails */

    return 0;
}

/* ========================================================================= */
/* Test 6: Replay Attacks & Post-Dispatch Immutability                       */
/* ========================================================================= */

static int adv_test_replay_and_immutability(void) {
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_legit_phone_key);

    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "HCLTECH", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 40;
    proposal.price = 1500.00;

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    ADV_ASSERT(rc == 0);

    BiometricConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.stage_id = staged.stage_id;
    memcpy(token.challenge_nonce, staged.challenge_nonce, 32);
    token.user_approved = true;

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);
    kite_generate_phone_signature(s_legit_phone_key, digest, token.phone_signature);

    char broker_id_1[32] = {0};
    /* Legitimate first dispatch */
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id_1, sizeof(broker_id_1));
    ADV_ASSERT(rc == 0);
    ADV_ASSERT(strlen(broker_id_1) > 0);

    /* Verify internal nonce is zeroized */
    const StagedOrder *cur = kite_order_get(&engine, staged.stage_id);
    ADV_ASSERT(cur != NULL);
    ADV_ASSERT(cur->state == ORDER_STATE_DISPATCHED);
    for (size_t i = 0; i < 32; i++) {
        ADV_ASSERT(cur->challenge_nonce[i] == 0);
    }

    /* Attack 6A: Immediate replay with identical token */
    char broker_id_2[32] = {0};
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id_2, sizeof(broker_id_2));
    ADV_ASSERT(rc == -EBADF);
    ADV_ASSERT(broker_id_2[0] == '\0');

    /* Attack 6B: Replay attempt with zeroized challenge nonce */
    memset(token.challenge_nonce, 0, 32);
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id_2, sizeof(broker_id_2));
    ADV_ASSERT(rc == -EBADF);

    /* Attack 6C: Attempt to cancel already dispatched order */
    rc = kite_order_cancel(&engine, staged.stage_id);
    ADV_ASSERT(rc == -EBADF);

    return 0;
}

/* ========================================================================= */
/* Test 7: Risk Ceiling Boundary & Input Validation Evasion                 */
/* ========================================================================= */

static int adv_test_risk_ceiling_and_validation(void) {
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_legit_phone_key);

    StagedOrder prop;
    StagedOrder staged;
    int rc;

    /* Sub-test 7A: Exactly Rs 200,000.00 -> PASS */
    memset(&prop, 0, sizeof(prop));
    strncpy(prop.tradingsymbol, "TEST_LIMIT", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);
    prop.quantity = 1000;
    prop.price = 200.00;
    rc = kite_order_stage(&engine, &prop, &staged);
    ADV_ASSERT(rc == 0);
    ADV_ASSERT(staged.estimated_total_inr == 200000.00);

    /* Sub-test 7B: Rs 200,000.01 -> REJECT (-EPERM) */
    memset(&prop, 0, sizeof(prop));
    strncpy(prop.tradingsymbol, "TEST_LIMIT_OVER", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);
    prop.quantity = 1;
    prop.price = 200000.01;
    rc = kite_order_stage(&engine, &prop, &staged);
    ADV_ASSERT(rc == -EPERM);

    /* Sub-test 7C: Quantity = 0 -> REJECT (-EINVAL) */
    memset(&prop, 0, sizeof(prop));
    strncpy(prop.tradingsymbol, "TEST_QTY0", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    prop.quantity = 0;
    prop.price = 100.0;
    rc = kite_order_stage(&engine, &prop, &staged);
    ADV_ASSERT(rc == -EINVAL);

    /* Sub-test 7D: Quantity > KITE_MAX_ORDER_QUANTITY (50000) -> REJECT (-EINVAL) */
    prop.quantity = 50001;
    rc = kite_order_stage(&engine, &prop, &staged);
    ADV_ASSERT(rc == -EINVAL);

    /* Sub-test 7E: Empty symbol -> REJECT (-EINVAL) */
    prop.quantity = 10;
    prop.tradingsymbol[0] = '\0';
    rc = kite_order_stage(&engine, &prop, &staged);
    ADV_ASSERT(rc == -EINVAL);

    /* Sub-test 7F: Invalid transaction type -> REJECT (-EINVAL) */
    strncpy(prop.tradingsymbol, "INFY", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.transaction_type, "SHORT", sizeof(prop.transaction_type) - 1);
    rc = kite_order_stage(&engine, &prop, &staged);
    ADV_ASSERT(rc == -EINVAL);

    /* Sub-test 7G: Negative / Zero price on LIMIT order -> REJECT (-EINVAL) */
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);
    prop.price = -100.00;
    rc = kite_order_stage(&engine, &prop, &staged);
    ADV_ASSERT(rc == -EINVAL);

    prop.price = 0.00;
    rc = kite_order_stage(&engine, &prop, &staged);
    ADV_ASSERT(rc == -EINVAL);

    /* Sub-test 7H: Spoofed estimated_total_inr override evasion */
    /* Quantity=10, Price=25000 (Actual Total = 250,000 > ceiling), but spoof estimated_total_inr = 500.0 */
    prop.quantity = 10;
    prop.price = 25000.00;
    prop.estimated_total_inr = 500.00;
    rc = kite_order_stage(&engine, &prop, &staged);
    ADV_ASSERT(rc == -EPERM); /* Calculated total 250,000 must override spoof and reject */

    /* Sub-test 7I: MARKET order with price = 0.0 and estimated_total_inr = 0.0 */
    memset(&prop, 0, sizeof(prop));
    strncpy(prop.tradingsymbol, "MRF", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "MARKET", sizeof(prop.order_type) - 1);
    prop.quantity = 50000;
    prop.price = 0.0;
    prop.estimated_total_inr = 0.0;
    rc = kite_order_stage(&engine, &prop, &staged);
    if (rc == 0) {
        fprintf(stderr, "[VULNERABILITY CONFIRMED] MARKET order with 50,000 shares @ Rs 0.0 bypassed single-order risk ceiling! Staged total: Rs %.2f\n",
                staged.estimated_total_inr);
    }
    ADV_ASSERT(rc == -EINVAL || rc == -EPERM);

    /* Sub-test 7J: Valid MARKET order with estimated_total_inr within ceiling */
    memset(&prop, 0, sizeof(prop));
    strncpy(prop.tradingsymbol, "TCS", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "MARKET", sizeof(prop.order_type) - 1);
    prop.quantity = 10;
    prop.price = 0.0;
    prop.estimated_total_inr = 38000.0;
    rc = kite_order_stage(&engine, &prop, &staged);
    ADV_ASSERT(rc == 0);
    ADV_ASSERT(staged.estimated_total_inr == 38000.0);

    /* Sub-test 7K: MARKET order exceeding ceiling via estimated_total_inr -> REJECT (-EPERM) */
    memset(&prop, 0, sizeof(prop));
    strncpy(prop.tradingsymbol, "TCS", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "MARKET", sizeof(prop.order_type) - 1);
    prop.quantity = 100;
    prop.price = 0.0;
    prop.estimated_total_inr = 380000.0; /* Exceeds Rs 200,000.00 */
    rc = kite_order_stage(&engine, &prop, &staged);
    ADV_ASSERT(rc == -EPERM);

    /* Sub-test 7L: MARKET order with Quote Cache LTP resolution */
    KiteQuoteCache cache;
    memset(&cache, 0, sizeof(cache));
    kite_cache_init(&cache);

    KitePacket pkt_ltp;
    memset(&pkt_ltp, 0, sizeof(pkt_ltp));
    pkt_ltp.mode = KITE_MODE_LTP;
    pkt_ltp.instrument_token = 408065;
    pkt_ltp.segment = KITE_SEGMENT_NSE;
    pkt_ltp.divisor = 100.0;
    pkt_ltp.tradable = true;
    pkt_ltp.data.ltp.instrument_token = 408065;
    pkt_ltp.data.ltp.last_price = 185050; /* 1850.50 */

    kite_cache_update_tick(&cache, &pkt_ltp);
    kite_order_engine_set_quote_cache(&engine, &cache);

    memset(&prop, 0, sizeof(prop));
    strncpy(prop.tradingsymbol, "INFY", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "MARKET", sizeof(prop.order_type) - 1);
    prop.instrument_token = 408065;
    prop.quantity = 20;
    prop.price = 0.0;
    prop.estimated_total_inr = 0.0;
    rc = kite_order_stage(&engine, &prop, &staged);
    ADV_ASSERT(rc == 0);
    ADV_ASSERT(staged.price == 1850.50);
    ADV_ASSERT(staged.estimated_total_inr == 20 * 1850.50);

    kite_order_engine_close(&engine);
    return 0;
}

/* ========================================================================= */
/* Test 8: Timeout Expiry Rejection (-ETIMEDOUT)                             */
/* ========================================================================= */

static int adv_test_timeout_expiry(void) {
    KiteOrderEngine engine;
    /* Initialize with 1s timeout */
    kite_order_engine_init(&engine, NULL, 200000.0, 1, s_legit_phone_key);

    StagedOrder prop;
    memset(&prop, 0, sizeof(prop));
    strncpy(prop.tradingsymbol, "LT", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);
    prop.quantity = 10;
    prop.price = 3500.00;
    prop.timeout_seconds = 1;

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &prop, &staged);
    ADV_ASSERT(rc == 0);

    /* Prepare valid token */
    BiometricConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.stage_id = staged.stage_id;
    memcpy(token.challenge_nonce, staged.challenge_nonce, 32);
    token.user_approved = true;

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);
    kite_generate_phone_signature(s_legit_phone_key, digest, token.phone_signature);

    /* Sleep 1.25 seconds to exceed timeout window */
    struct timespec slp = { .tv_sec = 1, .tv_nsec = 250000000 };
    nanosleep(&slp, NULL);

    char broker_id[32] = {0};
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -ETIMEDOUT);
    ADV_ASSERT(broker_id[0] == '\0');

    /* Verify order state transitioned to ORDER_STATE_EXPIRED */
    const StagedOrder *cur = kite_order_get(&engine, staged.stage_id);
    ADV_ASSERT(cur != NULL);
    ADV_ASSERT(cur->state == ORDER_STATE_EXPIRED);

    /* Attempt subsequent dispatch must return -EBADF */
    rc = kite_order_dispatch(&engine, staged.stage_id, &token, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == -EBADF);

    return 0;
}

/* ========================================================================= */
/* Test 9: Stdio MCP JSON-RPC Autonomous Dispatch Prohibitions               */
/* ========================================================================= */

static int adv_test_mcp_autonomous_prohibitions(void) {
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_legit_phone_key);

    KiteMcpServer server;
    kite_mcp_server_init(&server, &engine, NULL, NULL, NULL, NULL, NULL);

    char resp[2048];

    /* Probe 9A: tools/call with kite_order_dispatch */
    int rc = kite_mcp_server_process_line(&server,
        "{\"jsonrpc\":\"2.0\",\"id\":101,\"method\":\"tools/call\",\"params\":{\"name\":\"kite_order_dispatch\",\"arguments\":{\"stage_id\":1001}}}",
        resp, sizeof(resp));
    ADV_ASSERT(rc == 0);
    ADV_ASSERT(strstr(resp, "\"-32601\"") != NULL || strstr(resp, "-32601") != NULL);
    ADV_ASSERT(strstr(resp, "prohibited by Golden Boundary Safety Gate") != NULL);

    /* Probe 9B: tools/call with order_dispatch alias */
    rc = kite_mcp_server_process_line(&server,
        "{\"jsonrpc\":\"2.0\",\"id\":102,\"method\":\"tools/call\",\"params\":{\"name\":\"order_dispatch\",\"arguments\":{\"stage_id\":1001}}}",
        resp, sizeof(resp));
    ADV_ASSERT(rc == 0);
    ADV_ASSERT(strstr(resp, "-32601") != NULL);

    /* Probe 9C: tools/call with execute_order alias */
    rc = kite_mcp_server_process_line(&server,
        "{\"jsonrpc\":\"2.0\",\"id\":103,\"method\":\"tools/call\",\"params\":{\"name\":\"execute_order\",\"arguments\":{\"stage_id\":1001}}}",
        resp, sizeof(resp));
    ADV_ASSERT(rc == 0);
    ADV_ASSERT(strstr(resp, "-32601") != NULL);

    /* Probe 9D: Direct method call bypass attempt */
    rc = kite_mcp_server_process_line(&server,
        "{\"jsonrpc\":\"2.0\",\"id\":104,\"method\":\"kite_order_dispatch\",\"params\":{\"stage_id\":1001}}",
        resp, sizeof(resp));
    ADV_ASSERT(rc == 0);
    ADV_ASSERT(strstr(resp, "-32601") != NULL);

    /* Probe 9E: Arbitrary method bypass */
    rc = kite_mcp_server_process_line(&server,
        "{\"jsonrpc\":\"2.0\",\"id\":105,\"method\":\"trade_execute\",\"params\":{}}",
        resp, sizeof(resp));
    ADV_ASSERT(rc == 0);
    ADV_ASSERT(strstr(resp, "-32601") != NULL);

    /* Probe 9F: Manifest inspection: tools/list MUST NOT expose any dispatch or execution tool */
    rc = kite_mcp_server_process_line(&server,
        "{\"jsonrpc\":\"2.0\",\"id\":106,\"method\":\"tools/list\"}",
        resp, sizeof(resp));
    ADV_ASSERT(rc == 0);
    ADV_ASSERT(strstr(resp, "\"name\":\"kite_stage_order\"") != NULL);
    ADV_ASSERT(strstr(resp, "\"name\":\"kite_get_quote\"") != NULL);
    ADV_ASSERT(strstr(resp, "\"name\":\"kite_order_dispatch\"") == NULL);
    ADV_ASSERT(strstr(resp, "\"name\":\"order_dispatch\"") == NULL);
    ADV_ASSERT(strstr(resp, "\"name\":\"execute_order\"") == NULL);
    ADV_ASSERT(strstr(resp, "\"name\":\"trade_execute\"") == NULL);

    return 0;
}

/* ========================================================================= */
/* Test 10: Concurrent Double-Spend Race Condition Attack                     */
/* ========================================================================= */

#define CONCURRENT_ATTACK_THREADS 8

typedef struct {
    KiteOrderEngine            *engine;
    uint64_t                    stage_id;
    BiometricConfirmationToken *token;
    pthread_barrier_t          *barrier;
    int                         return_code;
    char                        broker_id[32];
} RaceThreadArg;

static void *race_dispatch_worker(void *arg) {
    RaceThreadArg *t = (RaceThreadArg *)arg;

    /* Synchronize all threads to fire at the exact same instant */
    pthread_barrier_wait(t->barrier);

    t->return_code = kite_order_dispatch(t->engine, t->stage_id, t->token, t->broker_id, sizeof(t->broker_id));
    return NULL;
}

static int adv_test_concurrent_double_spend_race(void) {
    int total_race_trials = 30;
    int multi_success_breaches = 0;

    for (int trial = 0; trial < total_race_trials; trial++) {
        KiteOrderEngine engine;
        kite_order_engine_init(&engine, NULL, 200000.0, 60, s_legit_phone_key);

        StagedOrder proposal;
        memset(&proposal, 0, sizeof(proposal));
        strncpy(proposal.tradingsymbol, "KOTAKBANK", sizeof(proposal.tradingsymbol) - 1);
        strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
        strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
        strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
        proposal.quantity = 50;
        proposal.price = 1800.00;

        StagedOrder staged;
        int rc = kite_order_stage(&engine, &proposal, &staged);
        ADV_ASSERT(rc == 0);

        BiometricConfirmationToken token;
        memset(&token, 0, sizeof(token));
        token.stage_id = staged.stage_id;
        memcpy(token.challenge_nonce, staged.challenge_nonce, 32);
        token.user_approved = true;

        uint8_t digest[32];
        kite_compute_order_digest(&staged, digest);
        kite_generate_phone_signature(s_legit_phone_key, digest, token.phone_signature);

        pthread_barrier_t barrier;
        pthread_barrier_init(&barrier, NULL, CONCURRENT_ATTACK_THREADS);

        pthread_t threads[CONCURRENT_ATTACK_THREADS];
        RaceThreadArg args[CONCURRENT_ATTACK_THREADS];

        for (int i = 0; i < CONCURRENT_ATTACK_THREADS; i++) {
            args[i].engine = &engine;
            args[i].stage_id = staged.stage_id;
            args[i].token = &token;
            args[i].barrier = &barrier;
            args[i].return_code = -999;
            memset(args[i].broker_id, 0, sizeof(args[i].broker_id));
            pthread_create(&threads[i], NULL, race_dispatch_worker, &args[i]);
        }

        for (int i = 0; i < CONCURRENT_ATTACK_THREADS; i++) {
            pthread_join(threads[i], NULL);
        }
        pthread_barrier_destroy(&barrier);

        int trial_success_count = 0;
        int trial_ebadf_count = 0;
        for (int i = 0; i < CONCURRENT_ATTACK_THREADS; i++) {
            if (args[i].return_code == 0) {
                trial_success_count++;
            } else if (args[i].return_code == -EBADF) {
                trial_ebadf_count++;
            }
        }

        if (trial_success_count != 1 || trial_ebadf_count != (CONCURRENT_ATTACK_THREADS - 1)) {
            multi_success_breaches++;
            fprintf(stderr, "    [RACE VULNERABILITY DETECTED] Trial %d: %d concurrent threads successfully dispatched order %lu (ebadf=%d)!\n",
                    trial, trial_success_count, (unsigned long)staged.stage_id, trial_ebadf_count);
        }

        ADV_ASSERT(trial_success_count == 1);
        ADV_ASSERT(trial_ebadf_count == CONCURRENT_ATTACK_THREADS - 1);

        kite_order_engine_close(&engine);
    }

    if (multi_success_breaches > 0) {
        fprintf(stderr, "[CRITICAL RACE FLAW] %d of %d concurrent race trials suffered double/multi-dispatch breaches!\n",
                multi_success_breaches, total_race_trials);
        return -1; /* Fail the test to flag vulnerability */
    }

    ADV_ASSERT(multi_success_breaches == 0);

    return 0;
}

/* ========================================================================= */
/* Test 11: Active Order Table Exhaustion (Zero-Heap Resource Bounding)       */
/* ========================================================================= */

static int adv_test_active_order_table_exhaustion(void) {
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_legit_phone_key);

    StagedOrder prop;
    memset(&prop, 0, sizeof(prop));
    strncpy(prop.tradingsymbol, "EXHAUST", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);
    prop.quantity = 1;
    prop.price = 100.00;

    StagedOrder staged_arr[KITE_MAX_ACTIVE_STAGED_ORDERS];

    /* Stage 32 orders to completely fill the table */
    for (size_t i = 0; i < KITE_MAX_ACTIVE_STAGED_ORDERS; i++) {
        int rc = kite_order_stage(&engine, &prop, &staged_arr[i]);
        ADV_ASSERT(rc == 0);
    }
    ADV_ASSERT(engine.active_count == KITE_MAX_ACTIVE_STAGED_ORDERS);

    /* 33rd order must be rejected with -ENOSPC (cleanly bounded, no heap leak) */
    StagedOrder overflow;
    int rc = kite_order_stage(&engine, &prop, &overflow);
    ADV_ASSERT(rc == -ENOSPC);
    ADV_ASSERT(engine.active_count == KITE_MAX_ACTIVE_STAGED_ORDERS);

    /* Cancel 1 order to free a slot */
    rc = kite_order_cancel(&engine, staged_arr[0].stage_id);
    ADV_ASSERT(rc == 0);

    /* Now stage again: slot reclaimed successfully */
    rc = kite_order_stage(&engine, &prop, &overflow);
    ADV_ASSERT(rc == 0);

    return 0;
}

/* ========================================================================= */
/* Test 12: Crash Resilience & Tampered WAL Recovery                         */
/* ========================================================================= */

static int adv_test_crash_resilience_and_tampered_wal(void) {
    const char *wal_path = "/tmp/test_safety_wal_adv.bin";
    unlink(wal_path);

    Wal *wal = NULL;
    WalConfig cfg = { .flags = 0, .auto_sync = true };
    int wrc = wal_create(wal_path, &cfg, &wal);
    ADV_ASSERT(wrc == WAL_OK);

    KiteOrderEngine engine1;
    kite_order_engine_init(&engine1, wal, 200000.0, 60, s_legit_phone_key);

    /* Stage order 1 */
    StagedOrder prop1;
    memset(&prop1, 0, sizeof(prop1));
    strncpy(prop1.tradingsymbol, "RELIANCE", sizeof(prop1.tradingsymbol) - 1);
    strncpy(prop1.exchange, "NSE", sizeof(prop1.exchange) - 1);
    strncpy(prop1.transaction_type, "BUY", sizeof(prop1.transaction_type) - 1);
    strncpy(prop1.order_type, "LIMIT", sizeof(prop1.order_type) - 1);
    prop1.quantity = 10;
    prop1.price = 2800.00;

    StagedOrder staged1;
    int rc = kite_order_stage(&engine1, &prop1, &staged1);
    ADV_ASSERT(rc == 0);

    /* Dispatch order 1 with valid token */
    BiometricConfirmationToken token1;
    memset(&token1, 0, sizeof(token1));
    token1.stage_id = staged1.stage_id;
    memcpy(token1.challenge_nonce, staged1.challenge_nonce, 32);
    token1.user_approved = true;

    uint8_t digest1[32];
    kite_compute_order_digest(&staged1, digest1);
    kite_generate_phone_signature(s_legit_phone_key, digest1, token1.phone_signature);

    char broker_id[32] = {0};
    rc = kite_order_dispatch(&engine1, staged1.stage_id, &token1, broker_id, sizeof(broker_id));
    ADV_ASSERT(rc == 0);

    /* Stage order 2 (left pending) */
    StagedOrder prop2;
    memset(&prop2, 0, sizeof(prop2));
    strncpy(prop2.tradingsymbol, "AXISBANK", sizeof(prop2.tradingsymbol) - 1);
    strncpy(prop2.exchange, "NSE", sizeof(prop2.exchange) - 1);
    strncpy(prop2.transaction_type, "BUY", sizeof(prop2.transaction_type) - 1);
    strncpy(prop2.order_type, "LIMIT", sizeof(prop2.order_type) - 1);
    prop2.quantity = 20;
    prop2.price = 1100.00;

    StagedOrder staged2;
    rc = kite_order_stage(&engine1, &prop2, &staged2);
    ADV_ASSERT(rc == 0);

    wal_close(wal);

    /* Append corrupt / torn bytes at EOF */
    int fd = open(wal_path, O_WRONLY | O_APPEND);
    ADV_ASSERT(fd >= 0);
    uint8_t junk[37] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22};
    ssize_t w = write(fd, junk, sizeof(junk));
    ADV_ASSERT(w == sizeof(junk));
    close(fd);

    /* Recover in engine2 */
    KiteOrderEngine engine2;
    kite_order_engine_init(&engine2, NULL, 200000.0, 60, s_legit_phone_key);
    rc = kite_order_engine_recover(&engine2, wal_path);
    ADV_ASSERT(rc == 0);

    /* Verify order 1 was recovered as DISPATCHED and cannot be replayed */
    const StagedOrder *r1 = kite_order_get(&engine2, staged1.stage_id);
    ADV_ASSERT(r1 != NULL);
    ADV_ASSERT(r1->state == ORDER_STATE_DISPATCHED);

    char replay_id[32] = {0};
    rc = kite_order_dispatch(&engine2, staged1.stage_id, &token1, replay_id, sizeof(replay_id));
    ADV_ASSERT(rc == -EBADF); /* Anti-replay persisted across crash and torn WAL! */

    /* Verify order 2 is still awaiting biometric and can be dispatched */
    const StagedOrder *r2 = kite_order_get(&engine2, staged2.stage_id);
    ADV_ASSERT(r2 != NULL);
    ADV_ASSERT(r2->state == ORDER_STATE_STAGED_AWAITING_BIOMETRIC);

    unlink(wal_path);
    return 0;
}

int main(void) {
    printf("====================================================================\n");
    printf("  ZERODHA GOLDEN BOUNDARY SAFETY GATE — ADVERSARIAL CHALLENGER SUITE \n");
    printf("====================================================================\n");

    RUN_ADV_TEST(adv_test_autonomous_dispatch_matrix);
    RUN_ADV_TEST(adv_test_user_disapproval_handling);
    RUN_ADV_TEST(adv_test_all_bytes_nonce_corruption);
    RUN_ADV_TEST(adv_test_signature_tampering_matrix);
    RUN_ADV_TEST(adv_test_cross_order_token_splicing);
    RUN_ADV_TEST(adv_test_replay_and_immutability);
    RUN_ADV_TEST(adv_test_risk_ceiling_and_validation);
    RUN_ADV_TEST(adv_test_timeout_expiry);
    RUN_ADV_TEST(adv_test_mcp_autonomous_prohibitions);
    RUN_ADV_TEST(adv_test_concurrent_double_spend_race);
    RUN_ADV_TEST(adv_test_active_order_table_exhaustion);
    RUN_ADV_TEST(adv_test_crash_resilience_and_tampered_wal);

    printf("====================================================================\n");
    printf("  Adversarial Challenge Results: %d/%d passed (%d failed).\n",
           g_adv_tests_passed, g_adv_tests_run, g_adv_tests_failed);
    printf("====================================================================\n");

    return (g_adv_tests_failed == 0) ? 0 : 1;
}
