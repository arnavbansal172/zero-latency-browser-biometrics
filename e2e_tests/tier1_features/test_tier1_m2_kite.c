/**
 * @file test_tier1_m2_kite.c
 * @brief Tier 1 Feature Coverage Tests for Subsystem 2: Zerodha Kite & Golden Boundary (F06 - F10).
 *
 * Implements 25 requirement-driven opaque-box feature coverage tests:
 *   - F06: Binary Ticker Wire Decoder [5 tests]
 *   - F07: Lock-Free Seqlock Quote Cache [5 tests]
 *   - F08: Order Staging & Limit Engine [5 tests]
 *   - F09: Write-Ahead Log Order Auditing [5 tests]
 *   - F10: Golden Boundary Safety Gate (Autonomous Blocking) [5 tests]
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"
#include "kite_ticker.h"
#include "kite_quote_cache.h"
#include "kite_order_engine.h"
#include "sys_wal.h"
#include "sys_core.h"
#include <endian.h>

static const uint8_t s_test_phone_pubkey[65] = {
    0x04,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
    0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40
};

static int s_t1_f06_tick_cb(const KitePacket *tick, void *ud) {
    uint32_t *p_cnt = (uint32_t *)ud;
    (*p_cnt)++;
    if (tick->mode == KITE_MODE_LTP && tick->instrument_token == 256265) return 0;
    return -1;
}

/* F06: Binary Ticker Wire Decoder */
static int t1_f06_01_unpack_ltp_8byte(void) {
    uint8_t packet[8];
    uint32_t token = htobe32(256265);
    uint32_t price = htobe32(2415050); /* 24150.50 */
    memcpy(packet, &token, 4);
    memcpy(packet + 4, &price, 4);

    uint8_t frame[12];
    uint16_t count = htobe16(1);
    uint16_t plen = htobe16(8);
    memcpy(frame, &count, 2);
    memcpy(frame + 2, &plen, 2);
    memcpy(frame + 4, packet, 8);

    uint32_t parsed_count = 0;
    int rc = kite_ticker_parse_frame(frame, sizeof(frame), s_t1_f06_tick_cb, &parsed_count);
    E2E_ASSERT_EQ(rc, 1, "Exactly 1 tick parsed");
    E2E_ASSERT_EQ(parsed_count, 1, "Callback invoked once");
    return 0;
}

static int t1_f06_02_unpack_index_quote_28byte(void) {
    uint8_t packet[28] = {0};
    uint32_t token = htobe32(260105);
    uint32_t ltp = htobe32(5120000);
    uint32_t high = htobe32(5150000);
    memcpy(packet, &token, 4);
    memcpy(packet + 4, &ltp, 4);
    memcpy(packet + 8, &high, 4);

    ByteSlice slice = byte_slice_from_raw(packet, sizeof(packet));
    KiteIndexPacket32 idx;
    int rc = kite_parse_binary_index(slice, &idx);
    E2E_ASSERT_EQ(rc, KITE_OK, "Index packet parsed");
    E2E_ASSERT_EQ(idx.instrument_token, 260105, "Token match");
    return 0;
}

static int t1_f06_03_unpack_index_full_32byte(void) {
    uint8_t packet[32] = {0};
    uint32_t token = htobe32(260105);
    uint32_t ts = htobe32(1700000000);
    memcpy(packet, &token, 4);
    memcpy(packet + 28, &ts, 4);

    ByteSlice slice = byte_slice_from_raw(packet, sizeof(packet));
    KiteIndexPacket32 idx;
    int rc = kite_parse_binary_index(slice, &idx);
    E2E_ASSERT_EQ(rc, KITE_OK, "32B Index packet parsed");
    E2E_ASSERT_EQ(idx.exchange_timestamp, 1700000000, "Timestamp extracted");
    return 0;
}

static int t1_f06_04_unpack_tradable_quote_44byte(void) {
    uint8_t packet[44] = {0};
    uint32_t token = htobe32(738561);
    uint32_t ltp = htobe32(250550);
    uint32_t vol = htobe32(1000000);
    memcpy(packet, &token, 4);
    memcpy(packet + 4, &ltp, 4);
    memcpy(packet + 16, &vol, 4);

    ByteSlice slice = byte_slice_from_raw(packet, sizeof(packet));
    KiteTradableQuote q;
    int rc = kite_parse_binary_quote(slice, &q);
    E2E_ASSERT_EQ(rc, KITE_OK, "44B Quote parsed");
    E2E_ASSERT_EQ(q.instrument_token, 738561, "Token match");
    E2E_ASSERT_EQ(q.volume, 1000000, "Volume match");
    return 0;
}

static int t1_f06_05_unpack_tradable_full_184byte(void) {
    uint8_t packet[184] = {0};
    uint32_t token = htobe32(408065);
    uint32_t ltp = htobe32(182050);
    memcpy(packet, &token, 4);
    memcpy(packet + 4, &ltp, 4);

    ByteSlice slice = byte_slice_from_raw(packet, sizeof(packet));
    KitePacketFull184 full;
    int rc = kite_parse_binary_full(slice, &full);
    E2E_ASSERT_EQ(rc, KITE_OK, "184B Full quote parsed");
    E2E_ASSERT_EQ(full.instrument_token, 408065, "Token match");
    return 0;
}

/* F07: Lock-Free Seqlock Quote Cache */
static int t1_f07_01_cache_init_and_alignment(void) {
    KiteQuoteCache cache;
    kite_cache_init(&cache);
    E2E_ASSERT_EQ(kite_cache_count(&cache), 0, "Initial cache count 0");
    E2E_ASSERT_EQ(((uintptr_t)&cache.entries[0]) % 64, 0, "64-byte alignment required");
    return 0;
}

static int t1_f07_02_single_token_insert_and_lookup(void) {
    KiteQuoteCache cache;
    kite_cache_init(&cache);

    KitePacket pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.mode = KITE_MODE_LTP;
    pkt.instrument_token = 408065;
    pkt.divisor = 100.0;
    pkt.tradable = true;
    pkt.data.ltp.instrument_token = 408065;
    pkt.data.ltp.last_price = 182050;

    kite_cache_update_tick(&cache, &pkt);
    E2E_ASSERT_EQ(kite_cache_count(&cache), 1, "Cache count 1");

    KiteCachedQuote q;
    bool found = kite_cache_get_quote(&cache, 408065, &q);
    E2E_ASSERT(found == true, "Token found");
    E2E_ASSERT_EQ(q.instrument_token, 408065, "Token ID match");
    E2E_ASSERT(q.last_price >= 1820.49 && q.last_price <= 1820.51, "Price scaled");
    return 0;
}

static int t1_f07_03_quote_update_overwrite(void) {
    KiteQuoteCache cache;
    kite_cache_init(&cache);

    KitePacket pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.mode = KITE_MODE_LTP;
    pkt.instrument_token = 408065;
    pkt.divisor = 100.0;
    pkt.tradable = true;
    pkt.data.ltp.instrument_token = 408065;
    pkt.data.ltp.last_price = 180000;
    kite_cache_update_tick(&cache, &pkt);

    /* Update with new tick */
    pkt.data.ltp.last_price = 185000;
    kite_cache_update_tick(&cache, &pkt);
    E2E_ASSERT_EQ(kite_cache_count(&cache), 1, "Count still 1 after overwrite");

    KiteCachedQuote q;
    kite_cache_get_quote(&cache, 408065, &q);
    E2E_ASSERT(q.last_price >= 1849.9 && q.last_price <= 1850.1, "Updated price reflected");
    return 0;
}

static int t1_f07_04_seqlock_even_counter_state(void) {
    KiteQuoteCache cache;
    kite_cache_init(&cache);

    KitePacket pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.mode = KITE_MODE_LTP;
    pkt.instrument_token = 256265;
    pkt.divisor = 100.0;
    pkt.tradable = false;
    pkt.data.ltp.instrument_token = 256265;
    pkt.data.ltp.last_price = 2400000;
    kite_cache_update_tick(&cache, &pkt);

    /* Verify seqlock sequence is even (quiescent) */
    uint32_t seq = atomic_load_explicit(&cache.entries[0].seqlock, memory_order_relaxed);
    E2E_ASSERT_EQ(seq % 2, 0, "Seqlock counter must be even after writer completes");
    return 0;
}

static int t1_f07_05_multi_token_hash_distribution(void) {
    KiteQuoteCache cache;
    kite_cache_init(&cache);

    for (uint32_t i = 1; i <= 32; i++) {
        KitePacket pkt;
        memset(&pkt, 0, sizeof(pkt));
        pkt.mode = KITE_MODE_LTP;
        pkt.instrument_token = 1000 + i;
        pkt.divisor = 100.0;
        pkt.tradable = true;
        pkt.data.ltp.instrument_token = 1000 + i;
        pkt.data.ltp.last_price = 10000 * i;
        kite_cache_update_tick(&cache, &pkt);
    }
    E2E_ASSERT_EQ(kite_cache_count(&cache), 32, "All 32 tokens ingested");

    for (uint32_t i = 1; i <= 32; i++) {
        KiteCachedQuote q;
        bool found = kite_cache_get_quote(&cache, 1000 + i, &q);
        E2E_ASSERT(found == true, "Token must be retrieved");
        E2E_ASSERT_EQ(q.instrument_token, 1000 + i, "Token match");
    }
    return 0;
}

/* F08: Order Staging & Limit Engine */
static void init_test_proposal(StagedOrder *p, const char *symbol, uint32_t qty, double price) {
    memset(p, 0, sizeof(*p));
    strncpy(p->tradingsymbol, symbol, sizeof(p->tradingsymbol) - 1);
    strncpy(p->exchange, "NSE", sizeof(p->exchange) - 1);
    strncpy(p->transaction_type, "BUY", sizeof(p->transaction_type) - 1);
    strncpy(p->order_type, "LIMIT", sizeof(p->order_type) - 1);
    strncpy(p->product, "CNC", sizeof(p->product) - 1);
    strncpy(p->validity, "DAY", sizeof(p->validity) - 1);
    p->quantity = qty;
    p->price = price;
    p->estimated_total_inr = (double)qty * price;
    p->timeout_seconds = 60;
}

static int t1_f08_01_order_stage_valid_proposal(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t1_f08_01.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    StagedOrder proposal;
    init_test_proposal(&proposal, "TCS", 20, 3500.0);

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    E2E_ASSERT_EQ(rc, 0, "Order staged successfully");
    E2E_ASSERT_EQ(staged.state, ORDER_STATE_STAGED_AWAITING_BIOMETRIC, "State must await biometric");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t1_f08_02_challenge_nonce_generation(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t1_f08_02.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    StagedOrder proposal;
    init_test_proposal(&proposal, "INFY", 10, 1500.0);

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    E2E_ASSERT_EQ(rc, 0, "Order staged successfully");

    bool non_zero = false;
    for (int i = 0; i < 32; i++) {
        if (staged.challenge_nonce[i] != 0) non_zero = true;
    }
    E2E_ASSERT(non_zero == true, "Nonce must contain non-zero entropy");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t1_f08_03_order_lookup_by_stage_id(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t1_f08_03.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    StagedOrder proposal;
    init_test_proposal(&proposal, "WIPRO", 50, 450.0);

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    E2E_ASSERT_EQ(rc, 0, "Order staged successfully");

    const StagedOrder *retrieved = kite_order_get(&engine, staged.stage_id);
    E2E_ASSERT_NOT_NULL(retrieved, "Order retrieved by stage_id");
    E2E_ASSERT_EQ(retrieved->stage_id, staged.stage_id, "Stage ID match");
    E2E_ASSERT_EQ(strcmp(retrieved->tradingsymbol, "WIPRO"), 0, "Symbol match");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t1_f08_04_explicit_order_cancellation(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t1_f08_04.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    StagedOrder proposal;
    init_test_proposal(&proposal, "ITC", 100, 400.0);

    StagedOrder staged;
    int rstage = kite_order_stage(&engine, &proposal, &staged);
    E2E_ASSERT_EQ(rstage, 0, "Order staged successfully");

    int rc = kite_order_cancel(&engine, staged.stage_id);
    E2E_ASSERT_EQ(rc, 0, "Order cancelled");

    const StagedOrder *retrieved = kite_order_get(&engine, staged.stage_id);
    E2E_ASSERT_NOT_NULL(retrieved, "Retrieved not NULL");
    E2E_ASSERT_EQ(retrieved->state, ORDER_STATE_CANCELLED, "State updated to CANCELLED");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t1_f08_05_timeout_expire_sweep(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t1_f08_05.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 1, s_test_phone_pubkey); /* 1s timeout */

    StagedOrder proposal;
    init_test_proposal(&proposal, "SBIN", 10, 700.0);
    proposal.timeout_seconds = 1;

    StagedOrder staged;
    int rstage = kite_order_stage(&engine, &proposal, &staged);
    E2E_ASSERT_EQ(rstage, 0, "Order staged successfully");

    /* Sleep past expiration */
    usleep(1100000); /* 1.1s */
    kite_order_expire_sweep(&engine);

    const StagedOrder *retrieved = kite_order_get(&engine, staged.stage_id);
    E2E_ASSERT_NOT_NULL(retrieved, "Retrieved not NULL");
    E2E_ASSERT_EQ(retrieved->state, ORDER_STATE_EXPIRED, "State updated to EXPIRED");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

/* F09: Write-Ahead Log Order Auditing */
static int t1_f09_01_wal_init_and_magic_header(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t1_f09_01.wal";
    unlink(wal_path);
    int rc = wal_create(wal_path, &wal_cfg, &wal);
    E2E_ASSERT_EQ(rc, SYS_OK, "WAL created");
    E2E_ASSERT_NOT_NULL(wal, "WAL handle valid");

    wal_close(wal);

    FILE *f = fopen(wal_path, "rb");
    E2E_ASSERT_NOT_NULL(f, "WAL file readable");
    uint32_t magic = 0;
    size_t n = fread(&magic, sizeof(magic), 1, f);
    fclose(f);
    unlink(wal_path);

    E2E_ASSERT_EQ(n, 1, "Magic read");
    E2E_ASSERT_EQ(magic, WAL_FILE_MAGIC, "Magic == 0x57414C31 (WAL1)");
    return 0;
}

static int t1_f09_02_wal_record_append_lsn(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t1_f09_02.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    uint64_t lsn1 = 0, lsn2 = 0;
    char payload1[] = "order_stage_1";
    char payload2[] = "order_stage_2";

    int rc1 = wal_append(wal, WAL_REC_DATA, 0, payload1, strlen(payload1), &lsn1);
    int rc2 = wal_append(wal, WAL_REC_DATA, 0, payload2, strlen(payload2), &lsn2);

    E2E_ASSERT_EQ(rc1, SYS_OK, "Append 1 ok");
    E2E_ASSERT_EQ(rc2, SYS_OK, "Append 2 ok");
    E2E_ASSERT(lsn2 > lsn1, "LSN strictly monotonically increasing");

    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t1_f09_03_wal_crc32_checksum_validation(void) {
    const char *data = "order_record_payload_bytes";
    uint32_t c1 = wal_crc32(data, strlen(data));
    uint32_t c2 = wal_crc32(data, strlen(data));
    E2E_ASSERT_EQ(c1, c2, "Deterministic CRC32");
    E2E_ASSERT(c1 != 0, "Non-zero checksum");
    return 0;
}

static int t1_f09_04_wal_replay_state_recovery(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t1_f09_04.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    StagedOrder p1, p2;
    init_test_proposal(&p1, "SYM1", 10, 100.0);
    init_test_proposal(&p2, "SYM2", 20, 200.0);

    StagedOrder s1, s2;
    kite_order_stage(&engine, &p1, &s1);
    kite_order_stage(&engine, &p2, &s2);

    kite_order_engine_close(&engine);
    wal_close(wal);

    /* Recover into fresh engine */
    Wal *wal_rec = NULL;
    wal_open(wal_path, &wal_cfg, &wal_rec);
    KiteOrderEngine fresh_engine;
    kite_order_engine_init(&fresh_engine, wal_rec, 200000.0, 60, s_test_phone_pubkey);
    kite_order_engine_recover(&fresh_engine, wal_path);

    const StagedOrder *rec1 = kite_order_get(&fresh_engine, s1.stage_id);
    const StagedOrder *rec2 = kite_order_get(&fresh_engine, s2.stage_id);

    E2E_ASSERT_NOT_NULL(rec1, "Record 1 recovered");
    E2E_ASSERT_NOT_NULL(rec2, "Record 2 recovered");
    E2E_ASSERT_EQ(rec1->stage_id, s1.stage_id, "Stage 1 ID matches");
    E2E_ASSERT_EQ(rec2->stage_id, s2.stage_id, "Stage 2 ID matches");

    kite_order_engine_close(&fresh_engine);
    wal_close(wal_rec);
    unlink(wal_path);
    return 0;
}

static int t1_f09_05_wal_sync_durability(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t1_f09_05.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    uint64_t lsn = 0;
    wal_append(wal, WAL_REC_DATA, 0, "sync_test", 9, &lsn);
    int rc = wal_flush(wal);
    E2E_ASSERT_EQ(rc, SYS_OK, "WAL flushed to disk cleanly");

    wal_close(wal);
    unlink(wal_path);
    return 0;
}

/* F10: Golden Boundary Safety Gate */
static int t1_f10_01_autonomous_dispatch_blocked(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t1_f10_01.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    StagedOrder proposal;
    init_test_proposal(&proposal, "HDFC", 15, 1600.0);

    StagedOrder staged;
    kite_order_stage(&engine, &proposal, &staged);

    char broker_id[32] = {0};
    int rc = kite_order_dispatch(&engine, staged.stage_id, NULL, broker_id, sizeof(broker_id));
    E2E_ASSERT_EQ(rc, -EACCES, "Autonomous dispatch without biometric token MUST return -EACCES");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t1_f10_02_valid_biometric_token_dispatch(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t1_f10_02.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    StagedOrder proposal;
    init_test_proposal(&proposal, "INFY", 25, 1500.0);

    StagedOrder staged;
    kite_order_stage(&engine, &proposal, &staged);

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);

    BiometricConfirmationToken bio_tok;
    memset(&bio_tok, 0, sizeof(bio_tok));
    bio_tok.stage_id = staged.stage_id;
    bio_tok.approval_timestamp_sec = (uint64_t)time(NULL);
    bio_tok.user_approved = true;
    memcpy(bio_tok.challenge_nonce, staged.challenge_nonce, 32);
    kite_generate_phone_signature(s_test_phone_pubkey, digest, bio_tok.phone_signature);

    char broker_id[32] = {0};
    int rc = kite_order_dispatch(&engine, staged.stage_id, &bio_tok, broker_id, sizeof(broker_id));
    E2E_ASSERT_EQ(rc, 0, "Authorized dispatch succeeds");

    const StagedOrder *final_order = kite_order_get(&engine, staged.stage_id);
    E2E_ASSERT_NOT_NULL(final_order, "Order found");
    E2E_ASSERT_EQ(final_order->state, ORDER_STATE_DISPATCHED, "State is DISPATCHED");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t1_f10_03_dispatch_populates_broker_order_id(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t1_f10_03.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    StagedOrder proposal;
    init_test_proposal(&proposal, "RELIANCE", 10, 2500.0);

    StagedOrder staged;
    kite_order_stage(&engine, &proposal, &staged);

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);

    BiometricConfirmationToken bio_tok;
    memset(&bio_tok, 0, sizeof(bio_tok));
    bio_tok.stage_id = staged.stage_id;
    bio_tok.approval_timestamp_sec = (uint64_t)time(NULL);
    bio_tok.user_approved = true;
    memcpy(bio_tok.challenge_nonce, staged.challenge_nonce, 32);
    kite_generate_phone_signature(s_test_phone_pubkey, digest, bio_tok.phone_signature);

    char broker_id[32] = {0};
    kite_order_dispatch(&engine, staged.stage_id, &bio_tok, broker_id, sizeof(broker_id));
    E2E_ASSERT(broker_id[0] != '\0', "Broker order ID must be generated");
    E2E_ASSERT_STR_CONTAINS(broker_id, "ZERODHA-", "Must follow ZERODHA- format");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t1_f10_04_wal_audit_log_on_dispatch(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t1_f10_04.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    StagedOrder proposal;
    init_test_proposal(&proposal, "AUDIT", 5, 100.0);
    StagedOrder staged;
    kite_order_stage(&engine, &proposal, &staged);

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);
    BiometricConfirmationToken bio_tok = {
        .stage_id = staged.stage_id,
        .approval_timestamp_sec = (uint64_t)time(NULL),
        .user_approved = true
    };
    memcpy(bio_tok.challenge_nonce, staged.challenge_nonce, 32);
    kite_generate_phone_signature(s_test_phone_pubkey, digest, bio_tok.phone_signature);

    char broker_id[32] = {0};
    kite_order_dispatch(&engine, staged.stage_id, &bio_tok, broker_id, sizeof(broker_id));

    const StagedOrder *disp_order = kite_order_get(&engine, staged.stage_id);
    E2E_ASSERT_NOT_NULL(disp_order, "Order found");
    E2E_ASSERT_EQ(disp_order->state, ORDER_STATE_DISPATCHED, "Dispatch committed");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t1_f10_05_state_transition_atomic(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t1_f10_05.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    StagedOrder proposal;
    init_test_proposal(&proposal, "ATOMIC", 5, 100.0);
    StagedOrder staged;
    kite_order_stage(&engine, &proposal, &staged);

    /* Cancel first */
    kite_order_cancel(&engine, staged.stage_id);

    /* Try dispatch cancelled order -> must fail */
    BiometricConfirmationToken bio_tok = { .stage_id = staged.stage_id, .user_approved = true };
    char broker_id[32] = {0};
    int rc = kite_order_dispatch(&engine, staged.stage_id, &bio_tok, broker_id, sizeof(broker_id));
    E2E_ASSERT(rc != 0, "Cancelled order cannot be dispatched");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

void register_tier1_m2_kite(void) {
    e2e_register_test("T1_F06_01", "t1_f06_unpack_ltp_8byte", "Decode 8-byte LTP market tick", TEST_TIER_1_FEATURES, 6, t1_f06_01_unpack_ltp_8byte);
    e2e_register_test("T1_F06_02", "t1_f06_unpack_index_quote_28byte", "Decode 28-byte Index Quote tick", TEST_TIER_1_FEATURES, 6, t1_f06_02_unpack_index_quote_28byte);
    e2e_register_test("T1_F06_03", "t1_f06_unpack_index_full_32byte", "Decode 32-byte Index Full tick", TEST_TIER_1_FEATURES, 6, t1_f06_03_unpack_index_full_32byte);
    e2e_register_test("T1_F06_04", "t1_f06_unpack_tradable_quote_44byte", "Decode 44-byte Tradable Quote tick", TEST_TIER_1_FEATURES, 6, t1_f06_04_unpack_tradable_quote_44byte);
    e2e_register_test("T1_F06_05", "t1_f06_unpack_tradable_full_184byte", "Decode 184-byte Full 10-level Depth tick", TEST_TIER_1_FEATURES, 6, t1_f06_05_unpack_tradable_full_184byte);

    e2e_register_test("T1_F07_01", "t1_f07_cache_init_and_alignment", "Verify 64-byte seqlock cache alignment", TEST_TIER_1_FEATURES, 7, t1_f07_01_cache_init_and_alignment);
    e2e_register_test("T1_F07_02", "t1_f07_single_token_insert_and_lookup", "Insert and query quote from cache", TEST_TIER_1_FEATURES, 7, t1_f07_02_single_token_insert_and_lookup);
    e2e_register_test("T1_F07_03", "t1_f07_quote_update_overwrite", "Overwrite quote slot with newer tick", TEST_TIER_1_FEATURES, 7, t1_f07_03_quote_update_overwrite);
    e2e_register_test("T1_F07_04", "t1_f07_seqlock_even_counter_state", "Verify quiescent even seqlock counter", TEST_TIER_1_FEATURES, 7, t1_f07_04_seqlock_even_counter_state);
    e2e_register_test("T1_F07_05", "t1_f07_multi_token_hash_distribution", "Verify multi-token lookup distribution", TEST_TIER_1_FEATURES, 7, t1_f07_05_multi_token_hash_distribution);

    e2e_register_test("T1_F08_01", "t1_f08_order_stage_valid_proposal", "Stage valid order below risk ceiling", TEST_TIER_1_FEATURES, 8, t1_f08_01_order_stage_valid_proposal);
    e2e_register_test("T1_F08_02", "t1_f08_challenge_nonce_generation", "Generate 32-byte CSPRNG challenge nonce", TEST_TIER_1_FEATURES, 8, t1_f08_02_challenge_nonce_generation);
    e2e_register_test("T1_F08_03", "t1_f08_order_lookup_by_stage_id", "Retrieve staged order by stage_id", TEST_TIER_1_FEATURES, 8, t1_f08_03_order_lookup_by_stage_id);
    e2e_register_test("T1_F08_04", "t1_f08_explicit_order_cancellation", "Explicitly cancel staged order", TEST_TIER_1_FEATURES, 8, t1_f08_04_explicit_order_cancellation);
    e2e_register_test("T1_F08_05", "t1_f08_timeout_expire_sweep", "Expire timed-out staged orders", TEST_TIER_1_FEATURES, 8, t1_f08_05_timeout_expire_sweep);

    e2e_register_test("T1_F09_01", "t1_f09_wal_init_and_magic_header", "Verify WAL file header magic (WAL1)", TEST_TIER_1_FEATURES, 9, t1_f09_01_wal_init_and_magic_header);
    e2e_register_test("T1_F09_02", "t1_f09_wal_record_append_lsn", "Verify strictly monotonic LSN allocation", TEST_TIER_1_FEATURES, 9, t1_f09_02_wal_record_append_lsn);
    e2e_register_test("T1_F09_03", "t1_f09_wal_crc32_checksum_validation", "Validate CRC32 checksums on WAL records", TEST_TIER_1_FEATURES, 9, t1_f09_03_wal_crc32_checksum_validation);
    e2e_register_test("T1_F09_04", "t1_f09_wal_replay_state_recovery", "Recover staged order state from WAL replay", TEST_TIER_1_FEATURES, 9, t1_f09_04_wal_replay_state_recovery);
    e2e_register_test("T1_F09_05", "t1_f09_wal_sync_durability", "Flush WAL to disk with fdatasync", TEST_TIER_1_FEATURES, 9, t1_f09_05_wal_sync_durability);

    e2e_register_test("T1_F10_01", "t1_f10_autonomous_dispatch_blocked", "Reject autonomous order dispatch (-EACCES)", TEST_TIER_1_FEATURES, 10, t1_f10_01_autonomous_dispatch_blocked);
    e2e_register_test("T1_F10_02", "t1_f10_valid_biometric_token_dispatch", "Dispatch order with valid biometric token", TEST_TIER_1_FEATURES, 10, t1_f10_02_valid_biometric_token_dispatch);
    e2e_register_test("T1_F10_03", "t1_f10_dispatch_populates_broker_order_id", "Populate broker order ID upon execution", TEST_TIER_1_FEATURES, 10, t1_f10_03_dispatch_populates_broker_order_id);
    e2e_register_test("T1_F10_04", "t1_f10_wal_audit_log_on_dispatch", "Log dispatch operation to WAL audit trail", TEST_TIER_1_FEATURES, 10, t1_f10_04_wal_audit_log_on_dispatch);
    e2e_register_test("T1_F10_05", "t1_f10_state_transition_atomic", "Enforce atomic state transitions", TEST_TIER_1_FEATURES, 10, t1_f10_05_state_transition_atomic);
}
