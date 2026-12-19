/**
 * @file test_kite_ticker.c
 * @brief Comprehensive Test Suite for Zerodha Kite REST Auth & Binary Ticker Parser.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kite_ticker.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <endian.h>
#include <assert.h>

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

static void write_be16(uint8_t *p, uint16_t v) {
    uint16_t be = htobe16(v);
    memcpy(p, &be, 2);
}

static void write_be32(uint8_t *p, uint32_t v) {
    uint32_t be = htobe32(v);
    memcpy(p, &be, 4);
}


/* ========================================================================= */
/* 1. REST API Checksum Tests                                                */
/* ========================================================================= */

static int test_kite_auth_checksum_known_vector(void) {
    char hex[65];
    int ret = kite_compute_checksum("test_api_key123", "test_request_token456", "test_api_secret789", hex);
    TEST_ASSERT(ret == KITE_OK);
    TEST_ASSERT(strcmp(hex, "3e9a477c6d8d29a8299825d2848a77eece5130fa91e170f084a8d1fe40717fcf") == 0);

    /* Verify alias function kite_generate_auth_checksum */
    char hex_alias[65];
    ret = kite_generate_auth_checksum("test_api_key123", "test_request_token456", "test_api_secret789", hex_alias);
    TEST_ASSERT(ret == KITE_OK);
    TEST_ASSERT(strcmp(hex_alias, hex) == 0);

    /* Verify e2e tier1 vector */
    ret = kite_compute_checksum("kite_api_key_001", "req_tok_12345", "api_sec_67890", hex);
    TEST_ASSERT(ret == KITE_OK);
    TEST_ASSERT(strlen(hex) == 64);

    return 0;
}

static int test_kite_auth_checksum_invalid_inputs(void) {
    char hex[65];
    TEST_ASSERT(kite_compute_checksum(NULL, "tok", "sec", hex) == KITE_ERR_INVALID_ARGUMENT);
    TEST_ASSERT(kite_compute_checksum("key", NULL, "sec", hex) == KITE_ERR_INVALID_ARGUMENT);
    TEST_ASSERT(kite_compute_checksum("key", "tok", NULL, hex) == KITE_ERR_INVALID_ARGUMENT);
    TEST_ASSERT(kite_compute_checksum("key", "tok", "sec", NULL) == KITE_ERR_INVALID_ARGUMENT);
    TEST_ASSERT(kite_compute_checksum("", "tok", "sec", hex) == KITE_ERR_INVALID_ARGUMENT);
    return 0;
}


/* ========================================================================= */
/* 2. Binary Ticker Mode Unpacking Tests                                     */
/* ========================================================================= */

/* Callback record structure */
typedef struct {
    int count;
    KitePacket packets[8];
} CallbackCollector;

static int tick_collector_cb(const KitePacket *tick, void *user_data) {
    CallbackCollector *c = (CallbackCollector *)user_data;
    if (c->count < 8) {
        c->packets[c->count] = *tick;
        c->count++;
    }
    return 0;
}

static int test_kite_ltp_packet_unpack(void) {
    /* 1 packet of LTP (8 bytes) */
    uint8_t frame[12];
    write_be16(frame + 0, 1); /* 1 packet */
    write_be16(frame + 2, 8); /* length 8 */
    write_be32(frame + 4, 256265); /* Token: Nifty 50 (segment 9) */
    write_be32(frame + 8, 2450050); /* LTP: 24500.50 */

    CallbackCollector c;
    memset(&c, 0, sizeof(c));

    int ret = kite_ticker_parse_frame(frame, sizeof(frame), tick_collector_cb, &c);
    TEST_ASSERT(ret == 1);
    TEST_ASSERT(c.count == 1);
    TEST_ASSERT(c.packets[0].mode == KITE_MODE_LTP);
    TEST_ASSERT(c.packets[0].instrument_token == 256265);
    TEST_ASSERT(c.packets[0].segment == KITE_SEGMENT_INDICES);
    TEST_ASSERT(c.packets[0].tradable == false);
    TEST_ASSERT(c.packets[0].divisor == 100.0);
    TEST_ASSERT(c.packets[0].data.ltp.last_price == 2450050);

    return 0;
}

static int test_kite_index_quote_packet_unpack(void) {
    /* Index Quote (28 bytes) */
    uint8_t frame[32];
    write_be16(frame + 0, 1);
    write_be16(frame + 2, 28);
    write_be32(frame + 4, 256265);  /* Token */
    write_be32(frame + 8, 2450000); /* LTP */
    write_be32(frame + 12, 2460000);/* High */
    write_be32(frame + 16, 2440000);/* Low */
    write_be32(frame + 20, 2445000);/* Open */
    write_be32(frame + 24, 2448000);/* Close */
    write_be32(frame + 28, (uint32_t)-2000); /* Negative net change: -20.00 */

    CallbackCollector c;
    memset(&c, 0, sizeof(c));

    int ret = kite_ticker_parse_frame(frame, sizeof(frame), tick_collector_cb, &c);
    TEST_ASSERT(ret == 1);
    TEST_ASSERT(c.packets[0].mode == KITE_MODE_INDEX_QUOTE);
    TEST_ASSERT(c.packets[0].data.index.high == 2460000);
    TEST_ASSERT(c.packets[0].data.index.price_change == -2000);
    TEST_ASSERT(c.packets[0].data.index.exchange_timestamp == 0);

    /* Index Full (32 bytes with timestamp) */
    uint8_t frame32[36];
    write_be16(frame32 + 0, 1);
    write_be16(frame32 + 2, 32);
    memcpy(frame32 + 4, frame + 4, 28);
    write_be32(frame32 + 32, 1700000000); /* Timestamp */

    memset(&c, 0, sizeof(c));
    ret = kite_ticker_parse_frame(frame32, sizeof(frame32), tick_collector_cb, &c);
    TEST_ASSERT(ret == 1);
    TEST_ASSERT(c.packets[0].mode == KITE_MODE_INDEX_FULL);
    TEST_ASSERT(c.packets[0].data.index.exchange_timestamp == 1700000000);

    return 0;
}

static int test_kite_tradable_quote_packet_unpack(void) {
    /* Tradable Quote (44 bytes) */
    uint8_t packet[44];
    write_be32(packet + 0, 738561);   /* Token: Reliance (segment 1 = NSE) */
    write_be32(packet + 4, 250000);   /* LTP: 2500.00 */
    write_be32(packet + 8, 100);      /* Last Qty */
    write_be32(packet + 12, 249800);  /* ATP: 2498.00 */
    write_be32(packet + 16, 1500000); /* Volume */
    write_be32(packet + 20, 200000);  /* Buy Qty */
    write_be32(packet + 24, 180000);  /* Sell Qty */
    write_be32(packet + 28, 249000);  /* Open */
    write_be32(packet + 32, 252000);  /* High */
    write_be32(packet + 36, 248500);  /* Low */
    write_be32(packet + 40, 249500);  /* Close */

    KiteTradableQuote quote;
    int ret = kite_parse_binary_packet(byte_slice_from_raw(packet, sizeof(packet)), &quote);
    TEST_ASSERT(ret == KITE_OK);
    TEST_ASSERT(quote.instrument_token == 738561);
    TEST_ASSERT(quote.last_price == 250000);
    TEST_ASSERT(quote.last_quantity == 100);
    TEST_ASSERT(quote.avg_trade_price == 249800);
    TEST_ASSERT(quote.volume == 1500000);
    TEST_ASSERT(quote.open == 249000);
    TEST_ASSERT(quote.high == 252000);
    TEST_ASSERT(quote.low == 248500);
    TEST_ASSERT(quote.close == 249500);

    /* Verify e2e alias kite_parse_binary_quote */
    KiteTradableQuote quote_alias;
    TEST_ASSERT(kite_parse_binary_quote(byte_slice_from_raw(packet, sizeof(packet)), &quote_alias) == 0);
    TEST_ASSERT(memcmp(&quote, &quote_alias, sizeof(quote)) == 0);

    return 0;
}

static int test_kite_full_quote_with_market_depth(void) {
    /* Tradable Full Mode (184 bytes) */
    uint8_t packet[184];
    memset(packet, 0, sizeof(packet));

    write_be32(packet + 0, 408065);   /* Token: Infosys (segment 1) */
    write_be32(packet + 4, 150000);   /* LTP: 1500.00 */
    write_be32(packet + 8, 50);       /* Last Qty */
    write_be32(packet + 12, 149900);  /* ATP */
    write_be32(packet + 16, 500000);  /* Volume */
    write_be32(packet + 20, 100000);  /* Buy Qty */
    write_be32(packet + 24, 120000);  /* Sell Qty */
    write_be32(packet + 28, 149500);  /* Open */
    write_be32(packet + 32, 151000);  /* High */
    write_be32(packet + 36, 149000);  /* Low */
    write_be32(packet + 40, 149800);  /* Close */
    write_be32(packet + 44, 1700000000); /* Last trade time */
    write_be32(packet + 48, 25000);   /* OI */
    write_be32(packet + 52, 26000);   /* OI Day High */
    write_be32(packet + 56, 24000);   /* OI Day Low */
    write_be32(packet + 60, 1700000005); /* Exchange timestamp */

    /* 10 Market depth entries (5 buy + 5 sell) at offset 64 */
    for (size_t i = 0; i < 10; i++) {
        size_t p = 64 + i * 12;
        write_be32(packet + p + 0, (uint32_t)(1000 + i * 100)); /* Qty */
        write_be32(packet + p + 4, (uint32_t)(150000 + i * 50));/* Price */
        write_be16(packet + p + 8, (uint16_t)(10 + i));         /* Orders */
        write_be16(packet + p + 10, 0);                         /* Reserved */
    }

    KitePacketFull184 full;
    int ret = kite_parse_binary_full(byte_slice_from_raw(packet, sizeof(packet)), &full);
    TEST_ASSERT(ret == 0);
    TEST_ASSERT(full.instrument_token == 408065);
    TEST_ASSERT(full.last_price == 150000);
    TEST_ASSERT(full.open_interest == 25000);
    TEST_ASSERT(full.exchange_timestamp == 1700000005);
    TEST_ASSERT(full.depth[0].quantity == 1000);
    TEST_ASSERT(full.depth[0].price == 150000);
    TEST_ASSERT(full.depth[0].orders == 10);
    TEST_ASSERT(full.depth[9].quantity == 1900);
    TEST_ASSERT(full.depth[9].price == 150450);
    TEST_ASSERT(full.depth[9].orders == 19);

    return 0;
}

static int test_kite_multi_packet_binary_frame(void) {
    /* 3 packets in one frame: LTP (8B), Quote (44B), Full (184B) */
    /* Total frame: 2 + (2+8) + (2+44) + (2+184) = 244 bytes */
    uint8_t frame[244];
    memset(frame, 0, sizeof(frame));

    write_be16(frame + 0, 3); /* 3 packets */

    /* Packet 1: LTP (8B) */
    size_t off = 2;
    write_be16(frame + off, 8);
    off += 2;
    write_be32(frame + off, 256265);
    write_be32(frame + off + 4, 2450050);
    off += 8;

    /* Packet 2: Quote (44B) */
    write_be16(frame + off, 44);
    off += 2;
    write_be32(frame + off, 738561);
    write_be32(frame + off + 4, 250000);
    off += 44;

    /* Packet 3: Full (184B) */
    write_be16(frame + off, 184);
    off += 2;
    write_be32(frame + off, 408065);
    write_be32(frame + off + 4, 150000);
    off += 184;

    TEST_ASSERT(off == 244);

    CallbackCollector c;
    memset(&c, 0, sizeof(c));

    int ret = kite_ticker_parse_frame(frame, sizeof(frame), tick_collector_cb, &c);
    TEST_ASSERT(ret == 3);
    TEST_ASSERT(c.count == 3);
    TEST_ASSERT(c.packets[0].mode == KITE_MODE_LTP);
    TEST_ASSERT(c.packets[0].instrument_token == 256265);
    TEST_ASSERT(c.packets[1].mode == KITE_MODE_QUOTE);
    TEST_ASSERT(c.packets[1].instrument_token == 738561);
    TEST_ASSERT(c.packets[2].mode == KITE_MODE_FULL);
    TEST_ASSERT(c.packets[2].instrument_token == 408065);

    return 0;
}

static int test_kite_segment_divisors(void) {
    /* Segment 1: NSE Equity */
    TEST_ASSERT(kite_get_divisor(0x000B4501) == 100.0);
    /* Segment 3: CDS Currency */
    TEST_ASSERT(kite_get_divisor(0x00010203) == 10000000.0);
    /* Segment 6: BCD */
    TEST_ASSERT(kite_get_divisor(0x00010206) == 10000.0);
    /* Segment 12: NCO */
    TEST_ASSERT(kite_get_divisor(0x0001020C) == 10000.0);
    /* Segment 9: Indices */
    TEST_ASSERT(kite_get_divisor(0x0003E909) == 100.0);
    return 0;
}

static int halting_tick_cb(const KitePacket *tick, void *user_data) {
    (void)tick;
    int *call_count = (int *)user_data;
    (*call_count)++;
    if (*call_count == 2) {
        return 1; /* Halt on 2nd tick */
    }
    return 0;
}

static int test_kite_error_and_boundary_cases(void) {
    /* Empty frame / heartbeat */
    CallbackCollector c;
    memset(&c, 0, sizeof(c));
    TEST_ASSERT(kite_ticker_parse_frame(NULL, 0, tick_collector_cb, &c) == KITE_ERR_INVALID_ARGUMENT);
    uint8_t zero_frame[2] = {0, 0};
    TEST_ASSERT(kite_ticker_parse_frame(zero_frame, 2, tick_collector_cb, &c) == 0);
    TEST_ASSERT(kite_ticker_parse_frame(zero_frame, 1, tick_collector_cb, &c) == 0);

    /* Truncated frame header (num_packets = 1, but frame ends) */
    uint8_t trunc_frame[2];
    write_be16(trunc_frame, 1);
    TEST_ASSERT(kite_ticker_parse_frame(trunc_frame, 2, tick_collector_cb, &c) == KITE_ERR_TRUNCATED_FRAME);

    /* Truncated packet payload (declares length 44, only 20 bytes provided) */
    uint8_t trunc_pkt[24];
    write_be16(trunc_pkt + 0, 1);  /* 1 packet */
    write_be16(trunc_pkt + 2, 44); /* declared 44B */
    TEST_ASSERT(kite_ticker_parse_frame(trunc_pkt, sizeof(trunc_pkt), tick_collector_cb, &c) == KITE_ERR_TRUNCATED_FRAME);

    /* Invalid packet length (e.g. 50 bytes) */
    uint8_t bad_len_frame[54];
    write_be16(bad_len_frame + 0, 1);
    write_be16(bad_len_frame + 2, 50);
    TEST_ASSERT(kite_ticker_parse_frame(bad_len_frame, sizeof(bad_len_frame), tick_collector_cb, &c) == KITE_ERR_INVALID_PACKET_LEN);

    /* Callback early halting test */
    uint8_t multi[24];
    write_be16(multi + 0, 2); /* 2 LTP packets */
    write_be16(multi + 2, 8);
    write_be32(multi + 4, 100); write_be32(multi + 8, 200);
    write_be16(multi + 12, 8);
    write_be32(multi + 14, 101); write_be32(multi + 18, 201);
    int call_count = 0;
    TEST_ASSERT(kite_ticker_parse_frame(multi, sizeof(multi), halting_tick_cb, &call_count) == KITE_ERR_CALLBACK_HALTED);
    TEST_ASSERT(call_count == 2);

    /* Slice parser boundary tests */
    uint8_t quote_raw[45];
    KiteTradableQuote quote;
    /* 43 bytes rejected */
    TEST_ASSERT(kite_parse_binary_quote(byte_slice_from_raw(quote_raw, 43), &quote) == -1);
    /* 45 bytes rejected */
    TEST_ASSERT(kite_parse_binary_quote(byte_slice_from_raw(quote_raw, 45), &quote) == -1);
    /* NULL quote */
    TEST_ASSERT(kite_parse_binary_quote(byte_slice_from_raw(quote_raw, 44), NULL) == -1);

    /* 183 bytes rejected for full quote */
    uint8_t full_raw[184];
    KitePacketFull184 full;
    TEST_ASSERT(kite_parse_binary_full(byte_slice_from_raw(full_raw, 183), &full) == -1);

    /* Index packet invalid length */
    KiteIndexPacket32 idx;
    TEST_ASSERT(kite_parse_binary_index(byte_slice_from_raw(quote_raw, 30), &idx) == -1);

    return 0;
}


/* ========================================================================= */
/* Main Test Runner                                                          */
/* ========================================================================= */

int main(void) {
    printf("====================================================================\n");
    printf("             M3 KITE TICKER & REST AUTH TEST SUITE                  \n");
    printf("====================================================================\n");

    RUN_TEST(test_kite_auth_checksum_known_vector);
    RUN_TEST(test_kite_auth_checksum_invalid_inputs);

    RUN_TEST(test_kite_ltp_packet_unpack);
    RUN_TEST(test_kite_index_quote_packet_unpack);
    RUN_TEST(test_kite_tradable_quote_packet_unpack);
    RUN_TEST(test_kite_full_quote_with_market_depth);
    RUN_TEST(test_kite_multi_packet_binary_frame);
    RUN_TEST(test_kite_segment_divisors);
    RUN_TEST(test_kite_error_and_boundary_cases);

    printf("====================================================================\n");
    printf("  Results: %d/%d tests passed successfully (100%%).\n", g_tests_passed, g_tests_run);
    printf("====================================================================\n");

    return 0;
}
