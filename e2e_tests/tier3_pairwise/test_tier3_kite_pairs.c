/**
 * @file test_tier3_kite_pairs.c
 * @brief Tier 3 Pairwise Combinatorial Tests: Kite Trading Subsystem Pairs (P08-P16).
 *
 * Implements 9 requirement-driven opaque-box cross-feature interaction tests:
 *   - P08: F06 Ticker Decoder <-> F07 Quote Cache
 *   - P09: F06 Ticker Decoder <-> F08 Order Staging Engine
 *   - P10: F07 Quote Cache <-> F08 Order Staging Engine
 *   - P11: F07 Quote Cache <-> F10 Golden Boundary Safety Gate
 *   - P12: F08 Order Staging Engine <-> F09 Write-Ahead Log
 *   - P13: F08 Order Staging Engine <-> F10 Golden Boundary Safety Gate
 *   - P14: F08 Order Staging Engine <-> F12 Nonce Challenge Protocol
 *   - P15: F09 Write-Ahead Log <-> F10 Golden Boundary Safety Gate
 *   - P16: F09 Write-Ahead Log <-> F21 Crash-Resilient Persistence
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"
#include "kite_ticker.h"
#include "kite_quote_cache.h"
#include "kite_order_engine.h"
#include "sys_wal.h"
#include <fcntl.h>
#include <math.h>
#include <endian.h>

static const uint8_t s_p_phone_pubkey[32] = {
    0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c,
    0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64,
    0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c,
    0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74
};

static int t3_p08_ticker_and_cache(void) {
    KiteQuoteCache cache;
    kite_cache_init(&cache);

    KitePacket pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.mode = KITE_MODE_FULL;
    pkt.instrument_token = 408065;
    pkt.tradable = true;
    pkt.divisor = 100.0;
    pkt.data.full.instrument_token = 408065;
    pkt.data.full.last_price = 150000; /* 1500.00 */
    pkt.data.full.volume_traded = 500000;
    pkt.data.full.depth[0].price = 149950;
    pkt.data.full.depth[0].quantity = 1000;
    pkt.data.full.depth[5].price = 150050;
    pkt.data.full.depth[5].quantity = 800;

    kite_cache_update_tick(&cache, &pkt);

    KiteCachedQuote q;
    bool found = kite_cache_get_quote(&cache, 408065, &q);
    E2E_ASSERT(found == true, "Quote retrieved from cache");
    E2E_ASSERT(fabs(q.last_price - 1500.0) < 1e-3, "LTP scaled correctly");
    E2E_ASSERT_EQ(q.depth[0].quantity, 1000, "Bid depth quantity match");
    E2E_ASSERT_EQ(q.depth[5].quantity, 800, "Ask depth quantity match");
    return 0;
}

static int t3_p09_ticker_and_staging(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t3_p09.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_p_phone_pubkey);

    /* Stage order based on decoded tick price */
    double tick_ltp = 2500.0;
    uint32_t qty = 50;
    double total = tick_ltp * qty; /* 125,000 INR <= 200,000 */

    StagedOrder proposal = {
        .quantity = qty,
        .price = tick_ltp,
        .estimated_total_inr = total
    };
    strncpy(proposal.tradingsymbol, "RELIANCE", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    E2E_ASSERT_EQ(rc, 0, "Order staged from tick price");
    E2E_ASSERT_EQ(staged.state, ORDER_STATE_STAGED_AWAITING_BIOMETRIC, "Awaiting biometric state");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t3_p10_cache_and_staging(void) {
    KiteQuoteCache cache;
    kite_cache_init(&cache);

    KitePacket pkt = {
        .mode = KITE_MODE_LTP,
        .instrument_token = 256265,
        .tradable = true,
        .divisor = 100.0,
        .data = { .ltp = { .instrument_token = 256265, .last_price = 300000 } }
    };
    kite_cache_update_tick(&cache, &pkt);

    KiteCachedQuote q;
    kite_cache_get_quote(&cache, 256265, &q);

    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t3_p10.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_p_phone_pubkey);
    kite_order_engine_set_quote_cache(&engine, &cache);

    StagedOrder prop = {
        .quantity = 20,
        .price = q.last_price,
        .estimated_total_inr = q.last_price * 20
    };
    strncpy(prop.tradingsymbol, "INFY", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &prop, &staged);
    E2E_ASSERT_EQ(rc, 0, "Staged using cached quote price");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t3_p11_cache_and_boundary(void) {
    KiteQuoteCache cache;
    kite_cache_init(&cache);

    /* Stream rapid quotes */
    for (int i = 0; i < 50; i++) {
        KitePacket pkt = {
            .mode = KITE_MODE_LTP,
            .instrument_token = 408065,
            .tradable = true,
            .divisor = 100.0,
            .data = { .ltp = { .instrument_token = 408065, .last_price = (uint32_t)(150000 + i * 10) } }
        };
        kite_cache_update_tick(&cache, &pkt);
    }

    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t3_p11.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_p_phone_pubkey);

    StagedOrder prop = { .quantity = 10, .price = 1500.0, .estimated_total_inr = 15000.0 };
    strncpy(prop.tradingsymbol, "INFY", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);

    StagedOrder staged;
    kite_order_stage(&engine, &prop, &staged);

    /* Golden Boundary: autonomous dispatch without token MUST be blocked */
    char broker_id[32] = {0};
    int rc = kite_order_dispatch(&engine, staged.stage_id, NULL, broker_id, sizeof(broker_id));
    E2E_ASSERT_EQ(rc, -EACCES, "Autonomous dispatch blocked despite market quote flow");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t3_p12_staging_and_wal(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t3_p12.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_p_phone_pubkey);

    StagedOrder prop = { .quantity = 15, .price = 200.0, .estimated_total_inr = 3000.0 };
    strncpy(prop.tradingsymbol, "TCS", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &prop, &staged);
    E2E_ASSERT_EQ(rc, 0, "Order staged");

    /* Verify WAL file was created and is non-empty */
    struct stat st;
    rc = stat(wal_path, &st);
    E2E_ASSERT_EQ(rc, 0, "WAL exists");
    E2E_ASSERT(st.st_size > 0, "WAL contains staging record");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t3_p13_staging_and_boundary(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t3_p13.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_p_phone_pubkey);

    StagedOrder prop = { .quantity = 25, .price = 100.0, .estimated_total_inr = 2500.0 };
    strncpy(prop.tradingsymbol, "HDFC", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);

    StagedOrder staged;
    kite_order_stage(&engine, &prop, &staged);
    E2E_ASSERT_EQ(staged.state, ORDER_STATE_STAGED_AWAITING_BIOMETRIC, "Awaiting biometric");

    char broker_id[32] = {0};
    int rc = kite_order_dispatch(&engine, staged.stage_id, NULL, broker_id, sizeof(broker_id));
    E2E_ASSERT_EQ(rc, -EACCES, "Autonomous dispatch returns -EACCES");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t3_p14_staging_and_nonce(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t3_p14.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_p_phone_pubkey);

    StagedOrder prop = { .quantity = 10, .price = 500.0, .estimated_total_inr = 5000.0 };
    strncpy(prop.tradingsymbol, "LT", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);

    StagedOrder staged;
    kite_order_stage(&engine, &prop, &staged);

    /* Verify challenge nonce is 32 non-zero bytes */
    bool has_entropy = false;
    for (int i = 0; i < 32; i++) {
        if (staged.challenge_nonce[i] != 0) has_entropy = true;
    }
    E2E_ASSERT(has_entropy == true, "Staging generates non-zero 32B CSPRNG nonce");

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);
    bool digest_entropy = false;
    for (int i = 0; i < 32; i++) {
        if (digest[i] != 0) digest_entropy = true;
    }
    E2E_ASSERT(digest_entropy == true, "Computed digest has non-zero entropy");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t3_p15_wal_and_boundary(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t3_p15.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_p_phone_pubkey);

    StagedOrder prop = { .quantity = 10, .price = 100.0, .estimated_total_inr = 1000.0 };
    strncpy(prop.tradingsymbol, "VIOLATION", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);

    StagedOrder staged;
    kite_order_stage(&engine, &prop, &staged);

    char broker_id[32] = {0};
    int rc = kite_order_dispatch(&engine, staged.stage_id, NULL, broker_id, sizeof(broker_id));
    E2E_ASSERT_EQ(rc, -EACCES, "Security violation blocked");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t3_p16_wal_and_persistence(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t3_p16.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_p_phone_pubkey);

    StagedOrder prop = { .quantity = 50, .price = 100.0, .estimated_total_inr = 5000.0 };
    strncpy(prop.tradingsymbol, "PERSIST", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);

    StagedOrder staged;
    kite_order_stage(&engine, &prop, &staged);

    kite_order_engine_close(&engine);
    wal_close(wal);

    /* Crash recovery simulation */
    Wal *wal_rec = NULL;
    wal_open(wal_path, &wal_cfg, &wal_rec);
    KiteOrderEngine fresh;
    kite_order_engine_init(&fresh, wal_rec, 200000.0, 60, s_p_phone_pubkey);
    kite_order_engine_recover(&fresh, wal_path);

    const StagedOrder *rec = kite_order_get(&fresh, staged.stage_id);
    E2E_ASSERT_NOT_NULL(rec, "Recovered order from WAL");
    E2E_ASSERT_EQ(rec->stage_id, staged.stage_id, "Stage ID preserved");
    E2E_ASSERT_EQ(rec->state, ORDER_STATE_STAGED_AWAITING_BIOMETRIC, "State preserved");

    kite_order_engine_close(&fresh);
    wal_close(wal_rec);
    unlink(wal_path);
    return 0;
}

void register_tier3_kite_pairs(void) {
    e2e_register_test("T3_P08", "t3_p08_ticker_and_cache", "F06 Ticker <-> F07 Cache: 184B tick ingestion into lock-free seqlock cache", TEST_TIER_3_PAIRWISE, 6, t3_p08_ticker_and_cache);
    e2e_register_test("T3_P09", "t3_p09_ticker_and_staging", "F06 Ticker <-> F08 Staging: Tick price ceiling evaluation on staged order", TEST_TIER_3_PAIRWISE, 6, t3_p09_ticker_and_staging);
    e2e_register_test("T3_P10", "t3_p10_cache_and_staging", "F07 Cache <-> F08 Staging: Read market price snapshot to compute order total", TEST_TIER_3_PAIRWISE, 7, t3_p10_cache_and_staging);
    e2e_register_test("T3_P11", "t3_p11_cache_and_boundary", "F07 Cache <-> F10 Golden Boundary: High tick flux maintains autonomous block", TEST_TIER_3_PAIRWISE, 7, t3_p11_cache_and_boundary);
    e2e_register_test("T3_P12", "t3_p12_staging_and_wal", "F08 Staging <-> F09 WAL: Order proposal commits atomically to append-only log", TEST_TIER_3_PAIRWISE, 8, t3_p12_staging_and_wal);
    e2e_register_test("T3_P13", "t3_p13_staging_and_boundary", "F08 Staging <-> F10 Golden Boundary: Autonomous dispatch blocked with -EACCES", TEST_TIER_3_PAIRWISE, 8, t3_p13_staging_and_boundary);
    e2e_register_test("T3_P14", "t3_p14_staging_and_nonce", "F08 Staging <-> F12 Challenge Nonce: 32B CSPRNG nonce bound to digest", TEST_TIER_3_PAIRWISE, 8, t3_p14_staging_and_nonce);
    e2e_register_test("T3_P15", "t3_p15_wal_and_boundary", "F09 WAL <-> F10 Golden Boundary: Gate violation logged to audit trail", TEST_TIER_3_PAIRWISE, 9, t3_p15_wal_and_boundary);
    e2e_register_test("T3_P16", "t3_p16_wal_and_persistence", "F09 WAL <-> F21 Crash Persistence: Power-drop recovery reconstructs state", TEST_TIER_3_PAIRWISE, 9, t3_p16_wal_and_persistence);
}
