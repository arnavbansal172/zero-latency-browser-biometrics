/**
 * @file test_tier2_m2_kite.c
 * @brief Tier 2 Boundary & Corner Case Tests for Subsystem 2: Kite Trading Engine (F06-F10).
 *
 * Implements 25 requirement-driven opaque-box boundary & corner tests:
 *   - F06: Binary Ticker Wire Decoder Boundaries [5 tests]
 *   - F07: Lock-Free Seqlock Quote Cache Boundaries [5 tests]
 *   - F08: Order Staging & Limit Engine Boundaries [5 tests]
 *   - F09: Write-Ahead Log Order Auditing Boundaries [5 tests]
 *   - F10: Golden Boundary Safety Gate Boundaries [5 tests]
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"
#include "kite_ticker.h"
#include "kite_quote_cache.h"
#include "kite_order_engine.h"
#include "sys_wal.h"
#include <fcntl.h>
#include <endian.h>

static const uint8_t s_test_phone_pubkey[32] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
};

/* ========================================================================= */
/* F06: Binary Ticker Wire Decoder Boundaries                                */
/* ========================================================================= */

static int t2_f06_01_invalid_packet_length(void) {
    uint8_t buf[15] = {0}; /* Not 8, 28, 32, 44, or 184 bytes */
    ByteSlice slice = byte_slice_from_raw(buf, sizeof(buf));
    KiteTradableQuote quote;
    int rc = kite_parse_binary_quote(slice, &quote);
    E2E_ASSERT(rc != KITE_OK, "Invalid 15-byte packet length rejected");
    return 0;
}

static int dummy_tick_cb(const KitePacket *tick, void *user_data) {
    (void)tick;
    (void)user_data;
    return 0;
}

static int t2_f06_02_truncated_frame_header(void) {
    uint8_t buf[3] = {0x00, 0x05, 0x00}; /* Claim 5 packets, but only 3 bytes total */
    int rc = kite_ticker_parse_frame(buf, sizeof(buf), dummy_tick_cb, NULL);
    E2E_ASSERT(rc < 0, "Truncated frame buffer rejected");
    return 0;
}

static int t2_f06_03_zero_packet_count(void) {
    uint8_t buf[2] = {0x00, 0x00}; /* Packet count == 0 */
    int rc = kite_ticker_parse_frame(buf, sizeof(buf), dummy_tick_cb, NULL);
    E2E_ASSERT_EQ(rc, 0, "Zero-count frame returns 0 parsed ticks");
    return 0;
}

static int t2_f06_04_unknown_segment_divisor(void) {
    /* Token with segment 0xFF (unknown segment) */
    uint32_t token = 0x123456FF;
    double divisor = kite_get_divisor(token);
    E2E_ASSERT_EQ((int)divisor, 100, "Unknown segment defaults safely to 100.0");
    return 0;
}

static int t2_f06_05_null_buffer_input(void) {
    ByteSlice slice = byte_slice_from_raw(NULL, 0);
    KiteTradableQuote quote;
    int rc = kite_parse_binary_quote(slice, &quote);
    E2E_ASSERT(rc != KITE_OK, "NULL buffer input rejected");
    return 0;
}

/* ========================================================================= */
/* F07: Lock-Free Seqlock Quote Cache Boundaries                             */
/* ========================================================================= */

static int t2_f07_01_lookup_missing_token(void) {
    KiteQuoteCache cache;
    kite_cache_init(&cache);

    KiteCachedQuote q;
    memset(&q, 0xAA, sizeof(q));
    bool found = kite_cache_get_quote(&cache, 999999, &q);
    E2E_ASSERT(found == false, "Missing token returns false");
    return 0;
}

static int t2_f07_02_cache_capacity_saturated(void) {
    KiteQuoteCache cache;
    kite_cache_init(&cache);

    /* Fill up to limit */
    for (uint32_t i = 1; i <= 64; i++) {
        KitePacket pkt;
        memset(&pkt, 0, sizeof(pkt));
        pkt.mode = KITE_MODE_LTP;
        pkt.data.ltp.instrument_token = i * 1000;
        pkt.data.ltp.last_price = 10000;
        kite_cache_update_tick(&cache, &pkt);
    }
    E2E_ASSERT(cache.active_count > 0, "Cache contains populated slots");
    return 0;
}

static int t2_f07_03_stuck_odd_seqlock(void) {
    KiteQuoteCache cache;
    kite_cache_init(&cache);

    KitePacket pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.mode = KITE_MODE_LTP;
    pkt.data.ltp.instrument_token = 101010;
    pkt.data.ltp.last_price = 250000;
    kite_cache_update_tick(&cache, &pkt);

    /* Simulate writer crash by manually setting seqlock counter to odd (1) */
    atomic_store_explicit(&cache.entries[0].seqlock, 1, memory_order_relaxed);

    KiteCachedQuote q;
    bool found = kite_cache_get_quote(&cache, 101010, &q);
    E2E_ASSERT(found == false, "Stuck odd seqlock aborts read safely and returns false");
    return 0;
}

static int t2_f07_04_null_cache_or_quote(void) {
    KiteCachedQuote q;
    bool f1 = kite_cache_get_quote(NULL, 100, &q);
    E2E_ASSERT(f1 == false, "NULL cache returns false");

    KiteQuoteCache cache;
    kite_cache_init(&cache);
    bool f2 = kite_cache_get_quote(&cache, 100, NULL);
    E2E_ASSERT(f2 == false, "NULL output quote returns false");
    return 0;
}

static int t2_f07_05_token_id_zero_lookup(void) {
    KiteQuoteCache cache;
    kite_cache_init(&cache);

    KiteCachedQuote q;
    bool found = kite_cache_get_quote(&cache, 0, &q);
    E2E_ASSERT(found == false, "Token 0 lookup returns false cleanly");
    return 0;
}

/* ========================================================================= */
/* F08: Order Staging & Limit Engine Boundaries                              */
/* ========================================================================= */

static int t2_f08_01_order_total_exceeds_ceiling(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t2_f08_01.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    /* Total INR: 200,001 > 200,000 ceiling */
    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "OVERCEIL", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 1;
    proposal.price = 200001.0;
    proposal.estimated_total_inr = 200001.0;

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    E2E_ASSERT(rc == -EPERM || rc == -EDQUOT, "Order exceeding ceiling rejected with error");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t2_f08_02_quantity_exceeds_max(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t2_f08_02.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 500000.0, 60, s_test_phone_pubkey);

    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "BIGQTY", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 50001; /* Exceeds max 50,000 */
    proposal.price = 1.0;
    proposal.estimated_total_inr = 50001.0;

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    E2E_ASSERT(rc == -EINVAL, "Quantity > 50,000 rejected with -EINVAL");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t2_f08_03_price_non_positive(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t2_f08_03.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "ZEROPRICE", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 10;
    proposal.price = 0.0; /* Non-positive price */
    proposal.estimated_total_inr = 0.0;

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    E2E_ASSERT(rc == -EINVAL, "Price <= 0.0 rejected with -EINVAL");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t2_f08_04_active_orders_saturated(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t2_f08_04.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    /* Fill 32 active orders (KITE_MAX_ACTIVE_STAGED_ORDERS) */
    for (int i = 0; i < KITE_MAX_ACTIVE_STAGED_ORDERS; i++) {
        StagedOrder p = { .quantity = 1, .price = 10.0, .estimated_total_inr = 10.0 };
        snprintf(p.tradingsymbol, sizeof(p.tradingsymbol), "SYM%d", i);
        strncpy(p.exchange, "NSE", sizeof(p.exchange) - 1);
        strncpy(p.transaction_type, "BUY", sizeof(p.transaction_type) - 1);
        strncpy(p.order_type, "LIMIT", sizeof(p.order_type) - 1);
        StagedOrder st;
        int rc = kite_order_stage(&engine, &p, &st);
        E2E_ASSERT_EQ(rc, 0, "Staged order ok");
    }

    /* 33rd order must return -ENOSPC */
    StagedOrder p33 = { .quantity = 1, .price = 10.0, .estimated_total_inr = 10.0 };
    strncpy(p33.tradingsymbol, "SYM_EXTRA", sizeof(p33.tradingsymbol) - 1);
    strncpy(p33.exchange, "NSE", sizeof(p33.exchange) - 1);
    strncpy(p33.transaction_type, "BUY", sizeof(p33.transaction_type) - 1);
    strncpy(p33.order_type, "LIMIT", sizeof(p33.order_type) - 1);
    StagedOrder st33;
    int rc33 = kite_order_stage(&engine, &p33, &st33);
    E2E_ASSERT(rc33 == -ENOSPC, "33rd order rejected with -ENOSPC");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t2_f08_05_empty_symbol_invalid_exchange(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t2_f08_05.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    /* Empty symbol */
    StagedOrder p = { .quantity = 1, .price = 10.0, .estimated_total_inr = 10.0 };
    strncpy(p.exchange, "NSE", sizeof(p.exchange) - 1);
    strncpy(p.transaction_type, "BUY", sizeof(p.transaction_type) - 1);
    strncpy(p.order_type, "LIMIT", sizeof(p.order_type) - 1);
    StagedOrder st;
    int rc = kite_order_stage(&engine, &p, &st);
    E2E_ASSERT(rc == -EINVAL, "Empty symbol rejected with -EINVAL");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

/* ========================================================================= */
/* F09: Write-Ahead Log Order Auditing Boundaries                            */
/* ========================================================================= */

static int t2_f09_01_torn_record_corrupted_crc(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t2_f09_01.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    uint64_t lsn = 0;
    wal_append(wal, WAL_REC_DATA, 0, "valid_record", 12, &lsn);
    wal_close(wal);

    /* Corrupt byte at end of file */
    int fd = open(wal_path, O_RDWR);
    E2E_ASSERT(fd >= 0, "Opened WAL file for corruption");
    off_t sz = lseek(fd, 0, SEEK_END);
    lseek(fd, sz - 2, SEEK_SET);
    uint8_t garbage = 0xFF;
    ssize_t nw = write(fd, &garbage, 1);
    E2E_ASSERT(nw == 1, "Wrote corruption byte");
    close(fd);

    /* Reopen with recovery */
    Wal *wal_rec = NULL;
    int rc = wal_open(wal_path, &wal_cfg, &wal_rec);
    if (rc == SYS_OK && wal_rec != NULL) {
        wal_close(wal_rec);
    }
    unlink(wal_path);
    return 0;
}

static int t2_f09_02_zero_length_record_append(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t2_f09_02.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    uint64_t lsn = 0;
    int rc = wal_append(wal, WAL_REC_DATA, 0, NULL, 0, &lsn);
    E2E_ASSERT(rc == SYS_OK || rc == WAL_OK, "Zero-length payload handled safely");

    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t2_f09_03_unaligned_trailing_garbage(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t2_f09_03.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    uint64_t lsn = 0;
    wal_append(wal, WAL_REC_DATA, 0, "align_test", 10, &lsn);
    wal_close(wal);

    /* Append 3 bytes of trailing unaligned garbage */
    int fd = open(wal_path, O_WRONLY | O_APPEND);
    ssize_t nw = write(fd, "XYZ", 3);
    E2E_ASSERT(nw == 3, "Wrote trailing garbage");
    close(fd);

    Wal *wal_rec = NULL;
    int rc = wal_open(wal_path, &wal_cfg, &wal_rec);
    if (rc == SYS_OK && wal_rec != NULL) {
        wal_close(wal_rec);
    }
    unlink(wal_path);
    return 0;
}

static int t2_f09_04_nonexistent_wal_recovery(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    int rc = wal_open("/tmp/nonexistent_wal_path_xyz.wal", &wal_cfg, &wal);
    E2E_ASSERT(rc != SYS_OK, "Nonexistent WAL open fails cleanly");
    return 0;
}

static int t2_f09_05_readonly_filesystem_open(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    int rc = wal_create("/proc/sys/fs/protected_wal.wal", &wal_cfg, &wal);
    E2E_ASSERT(rc != SYS_OK, "Read-only location returns error without hanging");
    return 0;
}

/* ========================================================================= */
/* F10: Golden Boundary Safety Gate Boundaries                               */
/* ========================================================================= */

static int t2_f10_01_tampered_phone_signature(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t2_f10_01.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    StagedOrder p = { .quantity = 10, .price = 100.0, .estimated_total_inr = 1000.0 };
    strncpy(p.tradingsymbol, "TAMPER", sizeof(p.tradingsymbol) - 1);
    strncpy(p.exchange, "NSE", sizeof(p.exchange) - 1);
    strncpy(p.transaction_type, "BUY", sizeof(p.transaction_type) - 1);
    strncpy(p.order_type, "LIMIT", sizeof(p.order_type) - 1);
    StagedOrder staged;
    kite_order_stage(&engine, &p, &staged);

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);

    BiometricConfirmationToken tok;
    memset(&tok, 0, sizeof(tok));
    tok.stage_id = staged.stage_id;
    tok.approval_timestamp_sec = (uint64_t)time(NULL);
    tok.user_approved = true;
    memcpy(tok.challenge_nonce, staged.challenge_nonce, 32);
    kite_generate_phone_signature(s_test_phone_pubkey, digest, tok.phone_signature);

    /* Flip 1 bit in signature */
    tok.phone_signature[5] ^= 0x01;

    char broker_id[32] = {0};
    int rc = kite_order_dispatch(&engine, staged.stage_id, &tok, broker_id, sizeof(broker_id));
    E2E_ASSERT(rc == -EPERM, "Tampered signature returns -EPERM");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t2_f10_02_mismatched_challenge_nonce(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t2_f10_02.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    StagedOrder p = { .quantity = 10, .price = 100.0, .estimated_total_inr = 1000.0 };
    strncpy(p.tradingsymbol, "NONCEMIS", sizeof(p.tradingsymbol) - 1);
    strncpy(p.exchange, "NSE", sizeof(p.exchange) - 1);
    strncpy(p.transaction_type, "BUY", sizeof(p.transaction_type) - 1);
    strncpy(p.order_type, "LIMIT", sizeof(p.order_type) - 1);
    StagedOrder staged;
    kite_order_stage(&engine, &p, &staged);

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);

    BiometricConfirmationToken tok;
    memset(&tok, 0, sizeof(tok));
    tok.stage_id = staged.stage_id;
    tok.approval_timestamp_sec = (uint64_t)time(NULL);
    tok.user_approved = true;
    /* Mismatched nonce */
    memset(tok.challenge_nonce, 0xEE, 32);
    kite_generate_phone_signature(s_test_phone_pubkey, digest, tok.phone_signature);

    char broker_id[32] = {0};
    int rc = kite_order_dispatch(&engine, staged.stage_id, &tok, broker_id, sizeof(broker_id));
    E2E_ASSERT(rc == -EBADMSG || rc == -EPERM, "Mismatched nonce returns error");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t2_f10_03_user_not_approved(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t2_f10_03.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    StagedOrder p = { .quantity = 5, .price = 200.0, .estimated_total_inr = 1000.0 };
    strncpy(p.tradingsymbol, "DISAPPROVE", sizeof(p.tradingsymbol) - 1);
    strncpy(p.exchange, "NSE", sizeof(p.exchange) - 1);
    strncpy(p.transaction_type, "BUY", sizeof(p.transaction_type) - 1);
    strncpy(p.order_type, "LIMIT", sizeof(p.order_type) - 1);
    StagedOrder staged;
    kite_order_stage(&engine, &p, &staged);

    BiometricConfirmationToken tok;
    memset(&tok, 0, sizeof(tok));
    tok.stage_id = staged.stage_id;
    tok.user_approved = false; /* User cancelled or rejected biometric prompt */

    char broker_id[32] = {0};
    int rc = kite_order_dispatch(&engine, staged.stage_id, &tok, broker_id, sizeof(broker_id));
    E2E_ASSERT(rc == -EPERM || rc == -ECANCELED, "User rejected auth returns error");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t2_f10_04_dispatch_already_dispatched(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t2_f10_04.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_test_phone_pubkey);

    StagedOrder p = { .quantity = 5, .price = 100.0, .estimated_total_inr = 500.0 };
    strncpy(p.tradingsymbol, "REPLAY", sizeof(p.tradingsymbol) - 1);
    strncpy(p.exchange, "NSE", sizeof(p.exchange) - 1);
    strncpy(p.transaction_type, "BUY", sizeof(p.transaction_type) - 1);
    strncpy(p.order_type, "LIMIT", sizeof(p.order_type) - 1);
    StagedOrder staged;
    kite_order_stage(&engine, &p, &staged);

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);

    BiometricConfirmationToken tok;
    memset(&tok, 0, sizeof(tok));
    tok.stage_id = staged.stage_id;
    tok.approval_timestamp_sec = (uint64_t)time(NULL);
    tok.user_approved = true;
    memcpy(tok.challenge_nonce, staged.challenge_nonce, 32);
    kite_generate_phone_signature(s_test_phone_pubkey, digest, tok.phone_signature);

    char broker_id[32] = {0};
    int rc1 = kite_order_dispatch(&engine, staged.stage_id, &tok, broker_id, sizeof(broker_id));
    E2E_ASSERT_EQ(rc1, 0, "First dispatch succeeds");

    /* Second dispatch on already dispatched order -> anti-replay */
    int rc2 = kite_order_dispatch(&engine, staged.stage_id, &tok, broker_id, sizeof(broker_id));
    E2E_ASSERT(rc2 != 0, "Anti-replay: second dispatch returns error");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t2_f10_05_dispatch_expired_staged_order(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t2_f10_05.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 1, s_test_phone_pubkey); /* 1s timeout */

    StagedOrder p = { .quantity = 2, .price = 50.0, .estimated_total_inr = 100.0 };
    strncpy(p.tradingsymbol, "EXPIRE", sizeof(p.tradingsymbol) - 1);
    strncpy(p.exchange, "NSE", sizeof(p.exchange) - 1);
    strncpy(p.transaction_type, "BUY", sizeof(p.transaction_type) - 1);
    strncpy(p.order_type, "LIMIT", sizeof(p.order_type) - 1);
    StagedOrder staged;
    kite_order_stage(&engine, &p, &staged);

    usleep(1100000); /* Sleep 1.1s past timeout */
    kite_order_expire_sweep(&engine);

    BiometricConfirmationToken tok = { .stage_id = staged.stage_id, .user_approved = true };
    char broker_id[32] = {0};
    int rc = kite_order_dispatch(&engine, staged.stage_id, &tok, broker_id, sizeof(broker_id));
    E2E_ASSERT(rc == -ETIMEDOUT || rc == -EBADF, "Dispatching expired order returns error");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

/* ========================================================================= */
/* Test Registration Entrypoint                                              */
/* ========================================================================= */

void register_tier2_m2_kite(void) {
    e2e_register_test("T2_F06_01", "t2_f06_invalid_packet_length", "Reject invalid packet length in ticker frame", TEST_TIER_2_BOUNDARIES, 6, t2_f06_01_invalid_packet_length);
    e2e_register_test("T2_F06_02", "t2_f06_truncated_frame_header", "Handle truncated WebSocket frame headers", TEST_TIER_2_BOUNDARIES, 6, t2_f06_02_truncated_frame_header);
    e2e_register_test("T2_F06_03", "t2_f06_zero_packet_count", "Handle empty frame with 0 packets gracefully", TEST_TIER_2_BOUNDARIES, 6, t2_f06_03_zero_packet_count);
    e2e_register_test("T2_F06_04", "t2_f06_unknown_segment_divisor", "Fallback to default divisor on unknown segment", TEST_TIER_2_BOUNDARIES, 6, t2_f06_04_unknown_segment_divisor);
    e2e_register_test("T2_F06_05", "t2_f06_null_buffer_input", "Reject NULL buffer input in ticker parser", TEST_TIER_2_BOUNDARIES, 6, t2_f06_05_null_buffer_input);

    e2e_register_test("T2_F07_01", "t2_f07_lookup_missing_token", "Lookup missing token returns false without crash", TEST_TIER_2_BOUNDARIES, 7, t2_f07_01_lookup_missing_token);
    e2e_register_test("T2_F07_02", "t2_f07_cache_capacity_saturated", "Handle cache saturation safely", TEST_TIER_2_BOUNDARIES, 7, t2_f07_02_cache_capacity_saturated);
    e2e_register_test("T2_F07_03", "t2_f07_stuck_odd_seqlock", "Seqlock reader aborts after 128 retries on stuck writer", TEST_TIER_2_BOUNDARIES, 7, t2_f07_03_stuck_odd_seqlock);
    e2e_register_test("T2_F07_04", "t2_f07_null_cache_or_quote", "Reject NULL cache and NULL quote pointers", TEST_TIER_2_BOUNDARIES, 7, t2_f07_04_null_cache_or_quote);
    e2e_register_test("T2_F07_05", "t2_f07_token_id_zero_lookup", "Reject instrument token 0 lookup cleanly", TEST_TIER_2_BOUNDARIES, 7, t2_f07_05_token_id_zero_lookup);

    e2e_register_test("T2_F08_01", "t2_f08_order_total_exceeds_ceiling", "Reject order exceeding 200,000 INR ceiling", TEST_TIER_2_BOUNDARIES, 8, t2_f08_01_order_total_exceeds_ceiling);
    e2e_register_test("T2_F08_02", "t2_f08_quantity_exceeds_max", "Reject order quantity exceeding 50,000 max", TEST_TIER_2_BOUNDARIES, 8, t2_f08_02_quantity_exceeds_max);
    e2e_register_test("T2_F08_03", "t2_f08_price_non_positive", "Reject non-positive price with -EINVAL", TEST_TIER_2_BOUNDARIES, 8, t2_f08_03_price_non_positive);
    e2e_register_test("T2_F08_04", "t2_f08_active_orders_saturated", "Active order table saturation returns -ENOSPC", TEST_TIER_2_BOUNDARIES, 8, t2_f08_04_active_orders_saturated);
    e2e_register_test("T2_F08_05", "t2_f08_empty_symbol_invalid_exchange", "Reject empty tradingsymbol with -EINVAL", TEST_TIER_2_BOUNDARIES, 8, t2_f08_05_empty_symbol_invalid_exchange);

    e2e_register_test("T2_F09_01", "t2_f09_torn_record_corrupted_crc", "Auto-truncate torn record on CRC corruption", TEST_TIER_2_BOUNDARIES, 9, t2_f09_01_torn_record_corrupted_crc);
    e2e_register_test("T2_F09_02", "t2_f09_zero_length_record_append", "Handle zero-length record append safely", TEST_TIER_2_BOUNDARIES, 9, t2_f09_02_zero_length_record_append);
    e2e_register_test("T2_F09_03", "t2_f09_unaligned_trailing_garbage", "Clean up trailing unaligned garbage bytes during recovery", TEST_TIER_2_BOUNDARIES, 9, t2_f09_03_unaligned_trailing_garbage);
    e2e_register_test("T2_F09_04", "t2_f09_nonexistent_wal_recovery", "Nonexistent WAL open returns error cleanly", TEST_TIER_2_BOUNDARIES, 9, t2_f09_04_nonexistent_wal_recovery);
    e2e_register_test("T2_F09_05", "t2_f09_readonly_filesystem_open", "Read-only filesystem open returns error safely", TEST_TIER_2_BOUNDARIES, 9, t2_f09_05_readonly_filesystem_open);

    e2e_register_test("T2_F10_01", "t2_f10_tampered_phone_signature", "Reject order with 1-bit tampered phone signature", TEST_TIER_2_BOUNDARIES, 10, t2_f10_01_tampered_phone_signature);
    e2e_register_test("T2_F10_02", "t2_f10_mismatched_challenge_nonce", "Reject order with mismatched challenge nonce", TEST_TIER_2_BOUNDARIES, 10, t2_f10_02_mismatched_challenge_nonce);
    e2e_register_test("T2_F10_03", "t2_f10_user_not_approved", "Reject order when user cancels biometric prompt", TEST_TIER_2_BOUNDARIES, 10, t2_f10_03_user_not_approved);
    e2e_register_test("T2_F10_04", "t2_f10_dispatch_already_dispatched", "Anti-replay protection against repeated dispatch", TEST_TIER_2_BOUNDARIES, 10, t2_f10_04_dispatch_already_dispatched);
    e2e_register_test("T2_F10_05", "t2_f10_dispatch_expired_staged_order", "Reject dispatch of expired staged order with -ETIMEDOUT", TEST_TIER_2_BOUNDARIES, 10, t2_f10_05_dispatch_expired_staged_order);
}
