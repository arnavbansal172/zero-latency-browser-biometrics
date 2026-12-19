/**
 * @file test_kite_safety_gate.c
 * @brief Comprehensive 10-Point Test Suite for Golden Boundary Hard Safety Gate & WAL Persistence.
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

static int g_tests_run = 0;
static int g_tests_passed = 0;

#define TEST_ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: Assertion failed: %s\n", __FILE__, __LINE__, #cond); \
        return -1; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    g_tests_run++; \
    printf("  [RUN] %s...\n", #fn); \
    if (fn() == 0) { \
        printf("  [PASS] %s\n", #fn); \
        g_tests_passed++; \
    } else { \
        fprintf(stderr, "  [FAILED] %s\n", #fn); \
        return 1; \
    } \
} while (0)

static const uint8_t s_test_phone_key[32] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20
};

/* ========================================================================= */
/* Test 1: Autonomous Dispatch Rejection (-EACCES)                           */
/* ========================================================================= */

static int test_autonomous_dispatch_rejection(void) {
    KiteOrderEngine engine;
    int rc = kite_order_engine_init(&engine, NULL, 200000.0, 60, s_test_phone_key);
    TEST_ASSERT(rc == 0);

    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "INFY", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 20;
    proposal.price = 1820.00;

    StagedOrder staged;
    rc = kite_order_stage(&engine, &proposal, &staged);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(staged.state == ORDER_STATE_STAGED_AWAITING_BIOMETRIC);

    /* Autonomous dispatch attempt without biometric token must return -EACCES */
    char broker_order_id[32] = {0};
    rc = kite_order_dispatch(&engine, staged.stage_id, NULL, broker_order_id, sizeof(broker_order_id));
    TEST_ASSERT(rc == -EACCES);

    /* Verify order state remains un-dispatched */
    const StagedOrder *cur = kite_order_get(&engine, staged.stage_id);
    TEST_ASSERT(cur != NULL);
    TEST_ASSERT(cur->state == ORDER_STATE_STAGED_AWAITING_BIOMETRIC);

    return 0;
}

/* ========================================================================= */
/* Test 2: User Cancellation Rejection (-EPERM)                              */
/* ========================================================================= */

static int test_user_cancellation_rejection(void) {
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_test_phone_key);

    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "TCS", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 10;
    proposal.price = 3500.00;

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    TEST_ASSERT(rc == 0);

    /* Present token where user rejected on phone */
    BiometricConfirmationToken bio_token;
    memset(&bio_token, 0, sizeof(bio_token));
    bio_token.stage_id = staged.stage_id;
    memcpy(bio_token.challenge_nonce, staged.challenge_nonce, 32);
    bio_token.user_approved = false; /* User tapped REJECT on Nothing Phone */

    char broker_order_id[32] = {0};
    rc = kite_order_dispatch(&engine, staged.stage_id, &bio_token, broker_order_id, sizeof(broker_order_id));
    TEST_ASSERT(rc == -EPERM);

    const StagedOrder *cur = kite_order_get(&engine, staged.stage_id);
    TEST_ASSERT(cur != NULL);
    TEST_ASSERT(cur->state == ORDER_STATE_REJECTED);

    return 0;
}

/* ========================================================================= */
/* Test 3: Tampered Nonce Rejection (-EBADMSG)                               */
/* ========================================================================= */

static int test_tampered_nonce_rejection(void) {
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_test_phone_key);

    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "RELIANCE", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 15;
    proposal.price = 2500.00;

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    TEST_ASSERT(rc == 0);

    BiometricConfirmationToken bio_token;
    memset(&bio_token, 0, sizeof(bio_token));
    bio_token.stage_id = staged.stage_id;
    memcpy(bio_token.challenge_nonce, staged.challenge_nonce, 32);
    bio_token.challenge_nonce[5] ^= 0xFF; /* Tamper 1 byte of challenge nonce */
    bio_token.user_approved = true;

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);
    kite_generate_phone_signature(s_test_phone_key, digest, bio_token.phone_signature);

    char broker_order_id[32] = {0};
    rc = kite_order_dispatch(&engine, staged.stage_id, &bio_token, broker_order_id, sizeof(broker_order_id));
    TEST_ASSERT(rc == -EBADMSG);

    const StagedOrder *cur = kite_order_get(&engine, staged.stage_id);
    TEST_ASSERT(cur != NULL);
    TEST_ASSERT(cur->state == ORDER_STATE_STAGED_AWAITING_BIOMETRIC);

    return 0;
}

/* ========================================================================= */
/* Test 4: Invalid Cryptographic Signature Rejection (-EPERM)                */
/* ========================================================================= */

static int test_invalid_signature_rejection(void) {
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_test_phone_key);

    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "HDFCBANK", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 50;
    proposal.price = 1600.00;

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    TEST_ASSERT(rc == 0);

    BiometricConfirmationToken bio_token;
    memset(&bio_token, 0, sizeof(bio_token));
    bio_token.stage_id = staged.stage_id;
    memcpy(bio_token.challenge_nonce, staged.challenge_nonce, 32);
    bio_token.user_approved = true;

    /* Fill phone signature with forged / corrupt bytes */
    memset(bio_token.phone_signature, 0xDE, sizeof(bio_token.phone_signature));

    char broker_order_id[32] = {0};
    rc = kite_order_dispatch(&engine, staged.stage_id, &bio_token, broker_order_id, sizeof(broker_order_id));
    TEST_ASSERT(rc == -EPERM);

    const StagedOrder *cur = kite_order_get(&engine, staged.stage_id);
    TEST_ASSERT(cur != NULL);
    TEST_ASSERT(cur->state == ORDER_STATE_STAGED_AWAITING_BIOMETRIC);

    return 0;
}

/* ========================================================================= */
/* Test 5: Timeout Expiry Rejection (-ETIMEDOUT)                             */
/* ========================================================================= */

static int test_timeout_expiry(void) {
    KiteOrderEngine engine;
    /* Initialize with short 1-second timeout */
    kite_order_engine_init(&engine, NULL, 200000.0, 1, s_test_phone_key);

    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "SBIN", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 100;
    proposal.price = 800.00;
    proposal.timeout_seconds = 1;

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    TEST_ASSERT(rc == 0);

    /* Sleep 1.2 seconds to exceed timeout window */
    struct timespec slp = { .tv_sec = 1, .tv_nsec = 200000000 };
    nanosleep(&slp, NULL);

    BiometricConfirmationToken bio_token;
    memset(&bio_token, 0, sizeof(bio_token));
    bio_token.stage_id = staged.stage_id;
    memcpy(bio_token.challenge_nonce, staged.challenge_nonce, 32);
    bio_token.user_approved = true;

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);
    kite_generate_phone_signature(s_test_phone_key, digest, bio_token.phone_signature);

    char broker_order_id[32] = {0};
    rc = kite_order_dispatch(&engine, staged.stage_id, &bio_token, broker_order_id, sizeof(broker_order_id));
    TEST_ASSERT(rc == -ETIMEDOUT);

    const StagedOrder *cur = kite_order_get(&engine, staged.stage_id);
    TEST_ASSERT(cur != NULL);
    TEST_ASSERT(cur->state == ORDER_STATE_EXPIRED);

    return 0;
}

/* ========================================================================= */
/* Test 6: Risk Ceiling Overflow Rejection (-EPERM)                          */
/* ========================================================================= */

static int test_risk_ceiling_overflow_rejection(void) {
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_test_phone_key);

    /* Attempt to stage MRF: 10 shares @ Rs 140,000 = Rs 1,400,000.00 */
    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "MRF", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 10;
    proposal.price = 140000.00;

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    TEST_ASSERT(rc == -EPERM);
    TEST_ASSERT(engine.active_count == 0);

    return 0;
}

/* ========================================================================= */
/* Test 7: Risk Ceiling Boundary Precision Check                             */
/* ========================================================================= */

static int test_risk_ceiling_boundary(void) {
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_test_phone_key);

    /* Case A: Exactly Rs 200,000.00 (100 shares @ Rs 2000.00) -> Must SUCCEED */
    StagedOrder proposal_exact;
    memset(&proposal_exact, 0, sizeof(proposal_exact));
    strncpy(proposal_exact.tradingsymbol, "INFY", sizeof(proposal_exact.tradingsymbol) - 1);
    strncpy(proposal_exact.exchange, "NSE", sizeof(proposal_exact.exchange) - 1);
    strncpy(proposal_exact.transaction_type, "BUY", sizeof(proposal_exact.transaction_type) - 1);
    strncpy(proposal_exact.order_type, "LIMIT", sizeof(proposal_exact.order_type) - 1);
    proposal_exact.quantity = 100;
    proposal_exact.price = 2000.00;

    StagedOrder staged_exact;
    int rc = kite_order_stage(&engine, &proposal_exact, &staged_exact);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(staged_exact.estimated_total_inr == 200000.00);

    /* Case B: Rs 200,000.05 (1 share @ Rs 200000.05) -> Must REJECT with -EPERM */
    StagedOrder proposal_over;
    memset(&proposal_over, 0, sizeof(proposal_over));
    strncpy(proposal_over.tradingsymbol, "MRF", sizeof(proposal_over.tradingsymbol) - 1);
    strncpy(proposal_over.exchange, "NSE", sizeof(proposal_over.exchange) - 1);
    strncpy(proposal_over.transaction_type, "BUY", sizeof(proposal_over.transaction_type) - 1);
    strncpy(proposal_over.order_type, "LIMIT", sizeof(proposal_over.order_type) - 1);
    proposal_over.quantity = 1;
    proposal_over.price = 200000.05;

    StagedOrder staged_over;
    rc = kite_order_stage(&engine, &proposal_over, &staged_over);
    TEST_ASSERT(rc == -EPERM);

    return 0;
}

/* ========================================================================= */
/* Test 8: Valid Biometric Approval Order Dispatch (Success)                 */
/* ========================================================================= */

static int test_valid_biometric_approval_dispatch(void) {
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_test_phone_key);

    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "TCS", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 10;
    proposal.price = 3500.00;

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    TEST_ASSERT(rc == 0);

    /* Construct matching biometric confirmation token */
    BiometricConfirmationToken bio_token;
    memset(&bio_token, 0, sizeof(bio_token));
    bio_token.stage_id = staged.stage_id;
    memcpy(bio_token.challenge_nonce, staged.challenge_nonce, 32);
    bio_token.user_approved = true;

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);
    kite_generate_phone_signature(s_test_phone_key, digest, bio_token.phone_signature);

    char broker_order_id[32] = {0};
    rc = kite_order_dispatch(&engine, staged.stage_id, &bio_token, broker_order_id, sizeof(broker_order_id));
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(strncmp(broker_order_id, "ZERODHA-", 8) == 0);

    const StagedOrder *cur = kite_order_get(&engine, staged.stage_id);
    TEST_ASSERT(cur != NULL);
    TEST_ASSERT(cur->state == ORDER_STATE_DISPATCHED);

    /* Verify challenge nonce was zeroized in engine table */
    for (size_t i = 0; i < 32; i++) {
        TEST_ASSERT(cur->challenge_nonce[i] == 0);
    }

    return 0;
}

/* ========================================================================= */
/* Test 9: Anti-Replay Prevention (-EBADF)                                   */
/* ========================================================================= */

static int test_anti_replay_prevention(void) {
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_test_phone_key);

    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "INFY", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 10;
    proposal.price = 1800.00;

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    TEST_ASSERT(rc == 0);

    BiometricConfirmationToken bio_token;
    memset(&bio_token, 0, sizeof(bio_token));
    bio_token.stage_id = staged.stage_id;
    memcpy(bio_token.challenge_nonce, staged.challenge_nonce, 32);
    bio_token.user_approved = true;

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);
    kite_generate_phone_signature(s_test_phone_key, digest, bio_token.phone_signature);

    char broker_order_id[32] = {0};
    /* First dispatch succeeds */
    rc = kite_order_dispatch(&engine, staged.stage_id, &bio_token, broker_order_id, sizeof(broker_order_id));
    TEST_ASSERT(rc == 0);

    /* Second identical dispatch attempt must be blocked with -EBADF */
    char second_broker_id[32] = {0};
    rc = kite_order_dispatch(&engine, staged.stage_id, &bio_token, second_broker_id, sizeof(second_broker_id));
    TEST_ASSERT(rc == -EBADF);

    return 0;
}

/* ========================================================================= */
/* Test 10: WAL Synchronous Logging & Torn-Record Auto-Recovery              */
/* ========================================================================= */

static int test_wal_persistence_and_torn_recovery(void) {
    const char *wal_path = "/tmp/test_kite_wal_torn.bin";
    unlink(wal_path);

    Wal *wal = NULL;
    WalConfig cfg = { .flags = 0, .auto_sync = true };
    int wrc = wal_create(wal_path, &cfg, &wal);
    TEST_ASSERT(wrc == WAL_OK);
    TEST_ASSERT(wal != NULL);

    KiteOrderEngine engine1;
    kite_order_engine_init(&engine1, wal, 200000.0, 60, s_test_phone_key);

    /* Stage Order 1 */
    StagedOrder prop1;
    memset(&prop1, 0, sizeof(prop1));
    strncpy(prop1.tradingsymbol, "INFY", sizeof(prop1.tradingsymbol) - 1);
    strncpy(prop1.exchange, "NSE", sizeof(prop1.exchange) - 1);
    strncpy(prop1.transaction_type, "BUY", sizeof(prop1.transaction_type) - 1);
    strncpy(prop1.order_type, "LIMIT", sizeof(prop1.order_type) - 1);
    prop1.quantity = 20;
    prop1.price = 1800.00;

    StagedOrder staged1;
    int rc = kite_order_stage(&engine1, &prop1, &staged1);
    TEST_ASSERT(rc == 0);

    /* Stage Order 2 */
    StagedOrder prop2;
    memset(&prop2, 0, sizeof(prop2));
    strncpy(prop2.tradingsymbol, "TCS", sizeof(prop2.tradingsymbol) - 1);
    strncpy(prop2.exchange, "NSE", sizeof(prop2.exchange) - 1);
    strncpy(prop2.transaction_type, "BUY", sizeof(prop2.transaction_type) - 1);
    strncpy(prop2.order_type, "LIMIT", sizeof(prop2.order_type) - 1);
    prop2.quantity = 10;
    prop2.price = 3500.00;

    StagedOrder staged2;
    rc = kite_order_stage(&engine1, &prop2, &staged2);
    TEST_ASSERT(rc == 0);

    /* Close WAL */
    wal_close(wal);

    /* Test Recovery Clean State in Engine 2 */
    KiteOrderEngine engine2;
    kite_order_engine_init(&engine2, NULL, 200000.0, 60, s_test_phone_key);
    rc = kite_order_engine_recover(&engine2, wal_path);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(engine2.active_count == 2);

    const StagedOrder *rec1 = kite_order_get(&engine2, staged1.stage_id);
    TEST_ASSERT(rec1 != NULL);
    TEST_ASSERT(strcmp(rec1->tradingsymbol, "INFY") == 0);
    TEST_ASSERT(rec1->quantity == 20);

    const StagedOrder *rec2 = kite_order_get(&engine2, staged2.stage_id);
    TEST_ASSERT(rec2 != NULL);
    TEST_ASSERT(strcmp(rec2->tradingsymbol, "TCS") == 0);
    TEST_ASSERT(rec2->quantity == 10);

    /* Simulate abrupt mains power drop: Append 23 partial torn bytes to WAL EOF */
    int fd = open(wal_path, O_WRONLY | O_APPEND);
    TEST_ASSERT(fd >= 0);
    uint8_t torn_bytes[23] = {
        0x52, 0x45, 0x43, 0x31, 0x01, 0x00, 0xAA, 0xBB,
        0xCC, 0xDD, 0xEE, 0xFF, 0x12, 0x34, 0x56, 0x78
    };
    ssize_t written = write(fd, torn_bytes, sizeof(torn_bytes));
    TEST_ASSERT(written == sizeof(torn_bytes));
    close(fd);

    /* Verify Engine 3 recovery excises torn bytes and preserves valid orders */
    KiteOrderEngine engine3;
    kite_order_engine_init(&engine3, NULL, 200000.0, 60, s_test_phone_key);
    rc = kite_order_engine_recover(&engine3, wal_path);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(engine3.active_count == 2);

    const StagedOrder *r3_1 = kite_order_get(&engine3, staged1.stage_id);
    TEST_ASSERT(r3_1 != NULL);
    TEST_ASSERT(strcmp(r3_1->tradingsymbol, "INFY") == 0);

    const StagedOrder *r3_2 = kite_order_get(&engine3, staged2.stage_id);
    TEST_ASSERT(r3_2 != NULL);
    TEST_ASSERT(strcmp(r3_2->tradingsymbol, "TCS") == 0);

    unlink(wal_path);
    return 0;
}

/* ========================================================================= */
/* Test 11: MCP Server Golden Boundary & Tool Manifest Audit                 */
/* ========================================================================= */

static int test_mcp_server_safety_gate(void) {
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_test_phone_key);

    KiteQuoteCache cache;
    kite_cache_init(&cache);

    /* Seed cache with INFY quote */
    KitePacket pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.mode = KITE_MODE_LTP;
    pkt.instrument_token = 408065;
    pkt.divisor = 100.0;
    pkt.data.ltp.instrument_token = 408065;
    pkt.data.ltp.last_price = 182050;
    kite_cache_update_tick(&cache, &pkt);

    KiteMcpServer server;
    kite_mcp_server_init(&server, &engine, &cache, NULL, NULL, NULL, NULL);

    char resp[2048];

    /* 1. Audit tools/list manifest: Must ONLY advertise kite_get_quote and kite_stage_order */
    int rc = kite_mcp_server_process_line(&server, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}", resp, sizeof(resp));
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(strstr(resp, "\"name\":\"kite_get_quote\"") != NULL);
    TEST_ASSERT(strstr(resp, "\"name\":\"kite_stage_order\"") != NULL);
    TEST_ASSERT(strstr(resp, "kite_order_dispatch") == NULL);
    TEST_ASSERT(strstr(resp, "execute_order") == NULL);

    /* 2. Audit tools/call with kite_get_quote */
    rc = kite_mcp_server_process_line(&server,
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"kite_get_quote\",\"arguments\":{\"instrument_token\":408065}}}",
        resp, sizeof(resp));
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(strstr(resp, "1820.50") != NULL);

    /* 3. Audit tools/call with prohibited kite_order_dispatch: MUST fail with -32601 */
    rc = kite_mcp_server_process_line(&server,
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"kite_order_dispatch\",\"arguments\":{\"stage_id\":1001}}}",
        resp, sizeof(resp));
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(strstr(resp, "-32601") != NULL);
    TEST_ASSERT(strstr(resp, "prohibited by Golden Boundary Safety Gate") != NULL);

    /* 4. Audit tools/call with kite_stage_order exceeding limit */
    rc = kite_mcp_server_process_line(&server,
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"kite_stage_order\",\"arguments\":{\"tradingsymbol\":\"MRF\",\"exchange\":\"NSE\",\"transaction_type\":\"BUY\",\"order_type\":\"LIMIT\",\"quantity\":10,\"price\":150000.0}}}",
        resp, sizeof(resp));
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(strstr(resp, "ceiling exceeded") != NULL);

    /* 5. Audit tools/call with valid kite_stage_order */
    rc = kite_mcp_server_process_line(&server,
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"kite_stage_order\",\"arguments\":{\"tradingsymbol\":\"INFY\",\"exchange\":\"NSE\",\"transaction_type\":\"BUY\",\"order_type\":\"LIMIT\",\"quantity\":10,\"price\":1800.0}}}",
        resp, sizeof(resp));
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(strstr(resp, "STAGED_AWAITING_BIOMETRIC") != NULL);

    return 0;
}

int main(void) {
    printf("====================================================================\n");
    printf("       ZERODHA GOLDEN BOUNDARY HARD SAFETY GATE TEST SUITE          \n");
    printf("====================================================================\n");

    RUN_TEST(test_autonomous_dispatch_rejection);
    RUN_TEST(test_user_cancellation_rejection);
    RUN_TEST(test_tampered_nonce_rejection);
    RUN_TEST(test_invalid_signature_rejection);
    RUN_TEST(test_timeout_expiry);
    RUN_TEST(test_risk_ceiling_overflow_rejection);
    RUN_TEST(test_risk_ceiling_boundary);
    RUN_TEST(test_valid_biometric_approval_dispatch);
    RUN_TEST(test_anti_replay_prevention);
    RUN_TEST(test_wal_persistence_and_torn_recovery);
    RUN_TEST(test_mcp_server_safety_gate);

    printf("====================================================================\n");
    printf("  Results: %d/%d tests passed successfully (100%%).\n", g_tests_passed, g_tests_run);
    printf("====================================================================\n");

    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
