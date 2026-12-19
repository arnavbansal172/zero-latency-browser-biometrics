/**
 * @file test_kite_quote_cache.c
 * @brief Comprehensive Test Suite for Lock-Free Seqlock Quote Cache & SPSC Ingestion.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kite_quote_cache.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#include <assert.h>
#include <endian.h>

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

/* ========================================================================= */
/* Test 1: Geometry & Memory Layout Assertions                               */
/* ========================================================================= */

static int test_cache_geometry_and_alignment(void) {
    TEST_ASSERT(sizeof(KiteCachedQuote) == 256);
    TEST_ASSERT(alignof(KiteCachedQuote) == 64);
    TEST_ASSERT(sizeof(KiteQuoteCache) >= 4096 * 256);
    TEST_ASSERT(sizeof(KiteQuoteCache) <= (4096 * 256) + 64);
    return 0;
}

/* ========================================================================= */
/* Test 2: Basic Initialization & Empty Cache Lookups                       */
/* ========================================================================= */

static int test_cache_init_and_empty_lookup(void) {
    static KiteQuoteCache cache;
    kite_cache_init(&cache);

    TEST_ASSERT(kite_cache_count(&cache) == 0);

    KiteCachedQuote quote;
    TEST_ASSERT(!kite_cache_get_quote(&cache, 738561, &quote));
    TEST_ASSERT(!kite_cache_get_quote(&cache, 256265, &quote));
    TEST_ASSERT(!kite_cache_get_quote(NULL, 738561, &quote));
    TEST_ASSERT(!kite_cache_get_quote(&cache, 738561, NULL));

    return 0;
}

/* ========================================================================= */
/* Test 3: All 5 Zerodha Tick Packet Modes Ingestion                         */
/* ========================================================================= */

static int test_cache_all_5_modes_ingestion(void) {
    static KiteQuoteCache cache;
    kite_cache_init(&cache);

    /* 1. Mode: LTP (token 256265, NIFTY 50 index) */
    KitePacket pkt_ltp;
    memset(&pkt_ltp, 0, sizeof(pkt_ltp));
    pkt_ltp.mode = KITE_MODE_LTP;
    pkt_ltp.instrument_token = 256265;
    pkt_ltp.segment = KITE_SEGMENT_INDICES;
    pkt_ltp.divisor = 100.0;
    pkt_ltp.tradable = false;
    pkt_ltp.data.ltp.instrument_token = 256265;
    pkt_ltp.data.ltp.last_price = 2415050; /* 24150.50 */

    kite_cache_update_tick(&cache, &pkt_ltp);
    TEST_ASSERT(kite_cache_count(&cache) == 1);

    KiteCachedQuote q;
    TEST_ASSERT(kite_cache_get_quote(&cache, 256265, &q));
    TEST_ASSERT(q.instrument_token == 256265);
    TEST_ASSERT(q.last_price == 24150.50);
    TEST_ASSERT(q.mode == KITE_MODE_LTP);
    TEST_ASSERT(!q.tradable);

    /* 2. Mode: Index Quote (token 260105, BANKNIFTY) */
    KitePacket pkt_idx;
    memset(&pkt_idx, 0, sizeof(pkt_idx));
    pkt_idx.mode = KITE_MODE_INDEX_QUOTE;
    pkt_idx.instrument_token = 260105;
    pkt_idx.segment = KITE_SEGMENT_INDICES;
    pkt_idx.divisor = 100.0;
    pkt_idx.tradable = false;
    pkt_idx.data.index.instrument_token = 260105;
    pkt_idx.data.index.last_price = 5120000;
    pkt_idx.data.index.high = 5150000;
    pkt_idx.data.index.low = 5100000;
    pkt_idx.data.index.open = 5110000;
    pkt_idx.data.index.close = 5105000;
    pkt_idx.data.index.price_change = 15000;

    kite_cache_update_tick(&cache, &pkt_idx);
    TEST_ASSERT(kite_cache_count(&cache) == 2);

    TEST_ASSERT(kite_cache_get_quote(&cache, 260105, &q));
    TEST_ASSERT(q.last_price == 51200.00);
    TEST_ASSERT(q.high == 51500.00);
    TEST_ASSERT(q.low == 51000.00);
    TEST_ASSERT(q.open == 51100.00);
    TEST_ASSERT(q.close == 51050.00);
    TEST_ASSERT(q.net_change == 150.00);

    /* 3. Mode: Tradable Quote (token 738561, RELIANCE) */
    KitePacket pkt_quote;
    memset(&pkt_quote, 0, sizeof(pkt_quote));
    pkt_quote.mode = KITE_MODE_QUOTE;
    pkt_quote.instrument_token = 738561;
    pkt_quote.segment = KITE_SEGMENT_NSE;
    pkt_quote.divisor = 100.0;
    pkt_quote.tradable = true;
    pkt_quote.data.quote.instrument_token = 738561;
    pkt_quote.data.quote.last_price = 250550; /* 2505.50 */
    pkt_quote.data.quote.last_quantity = 50;
    pkt_quote.data.quote.avg_trade_price = 250000;
    pkt_quote.data.quote.volume = 1200000;
    pkt_quote.data.quote.buy_quantity = 30000;
    pkt_quote.data.quote.sell_quantity = 40000;
    pkt_quote.data.quote.open = 249000;
    pkt_quote.data.quote.high = 252000;
    pkt_quote.data.quote.low = 248500;
    pkt_quote.data.quote.close = 249500;

    kite_cache_update_tick(&cache, &pkt_quote);
    TEST_ASSERT(kite_cache_count(&cache) == 3);

    TEST_ASSERT(kite_cache_get_quote(&cache, 738561, &q));
    TEST_ASSERT(q.last_price == 2505.50);
    TEST_ASSERT(q.last_quantity == 50);
    TEST_ASSERT(q.avg_trade_price == 2500.00);
    TEST_ASSERT(q.volume == 1200000);
    TEST_ASSERT(q.total_buy_quantity == 30000);
    TEST_ASSERT(q.total_sell_quantity == 40000);
    TEST_ASSERT(q.open == 2490.00);
    TEST_ASSERT(q.high == 2520.00);
    TEST_ASSERT(q.low == 2485.00);
    TEST_ASSERT(q.close == 2495.00);
    TEST_ASSERT(q.net_change == 10.50);

    /* 4. Mode: Tradable Full (token 408065, INFY with 10-level depth) */
    KitePacket pkt_full;
    memset(&pkt_full, 0, sizeof(pkt_full));
    pkt_full.mode = KITE_MODE_FULL;
    pkt_full.instrument_token = 408065;
    pkt_full.segment = KITE_SEGMENT_NSE;
    pkt_full.divisor = 100.0;
    pkt_full.tradable = true;
    pkt_full.data.full.instrument_token = 408065;
    pkt_full.data.full.last_price = 182050; /* 1820.50 */
    pkt_full.data.full.last_traded_quantity = 25;
    pkt_full.data.full.average_traded_price = 181500;
    pkt_full.data.full.volume_traded = 850000;
    pkt_full.data.full.total_buy_quantity = 15000;
    pkt_full.data.full.total_sell_quantity = 25000;
    pkt_full.data.full.open = 180000;
    pkt_full.data.full.high = 183000;
    pkt_full.data.full.low = 179500;
    pkt_full.data.full.close = 181000;
    pkt_full.data.full.open_interest = 3400000;
    pkt_full.data.full.oi_day_high = 3500000;
    pkt_full.data.full.oi_day_low = 3300000;
    pkt_full.data.full.exchange_timestamp = 1700000000;

    for (int k = 0; k < 10; k++) {
        pkt_full.data.full.depth[k].quantity = 100 * (k + 1);
        pkt_full.data.full.depth[k].price = 182000 + k * 50;
        pkt_full.data.full.depth[k].orders = k + 1;
    }

    kite_cache_update_tick(&cache, &pkt_full);
    TEST_ASSERT(kite_cache_count(&cache) == 4);

    TEST_ASSERT(kite_cache_get_quote(&cache, 408065, &q));
    TEST_ASSERT(q.last_price == 1820.50);
    TEST_ASSERT(q.open_interest == 3400000);
    TEST_ASSERT(q.oi_day_high == 3500000);
    TEST_ASSERT(q.oi_day_low == 3300000);
    TEST_ASSERT(q.exchange_timestamp == 1700000000);
    TEST_ASSERT(q.depth[0].quantity == 100);
    TEST_ASSERT(q.depth[0].price == 182000);
    TEST_ASSERT(q.depth[9].quantity == 1000);

    /* 5. Currency Segment Divisor Verification (CDS token) */
    KitePacket pkt_cds;
    memset(&pkt_cds, 0, sizeof(pkt_cds));
    pkt_cds.mode = KITE_MODE_LTP;
    pkt_cds.instrument_token = 0x00010000 | KITE_SEGMENT_CDS; /* Token ending in 0x03 */
    pkt_cds.segment = KITE_SEGMENT_CDS;
    pkt_cds.divisor = 10000000.0;
    pkt_cds.tradable = true;
    pkt_cds.data.ltp.instrument_token = pkt_cds.instrument_token;
    pkt_cds.data.ltp.last_price = 835250000; /* 83.5250000 */

    kite_cache_update_tick(&cache, &pkt_cds);
    TEST_ASSERT(kite_cache_get_quote(&cache, pkt_cds.instrument_token, &q));
    TEST_ASSERT(q.last_price > 83.52 && q.last_price < 83.53);

    return 0;
}

/* ========================================================================= */
/* Test 4: SPSC RingBuffer Integration & Batch Draining                     */
/* ========================================================================= */

static int test_spsc_ring_buffer_drain(void) {
    static RingBuffer rb;
    static KitePacket rb_storage[128];
    static KiteQuoteCache cache;

    kite_cache_init(&cache);
    bool rbi = ring_buffer_init(&rb, rb_storage, sizeof(KitePacket), 128);
    TEST_ASSERT(rbi);

    for (uint32_t i = 1; i <= 50; i++) {
        KitePacket p;
        memset(&p, 0, sizeof(p));
        p.mode = KITE_MODE_LTP;
        p.instrument_token = 1000 + i;
        p.divisor = 100.0;
        p.data.ltp.instrument_token = 1000 + i;
        p.data.ltp.last_price = i * 1000;
        bool ok = ring_buffer_push(&rb, &p);
        TEST_ASSERT(ok);
    }

    TEST_ASSERT(ring_buffer_count(&rb) == 50);

    size_t drained = kite_cache_drain_ring(&rb, &cache, 30);
    TEST_ASSERT(drained == 30);
    TEST_ASSERT(ring_buffer_count(&rb) == 20);
    TEST_ASSERT(kite_cache_count(&cache) == 30);

    drained = kite_cache_drain_ring(&rb, &cache, 64);
    TEST_ASSERT(drained == 20);
    TEST_ASSERT(ring_buffer_count(&rb) == 0);
    TEST_ASSERT(kite_cache_count(&cache) == 50);

    KiteCachedQuote q;
    TEST_ASSERT(kite_cache_get_quote(&cache, 1025, &q));
    TEST_ASSERT(q.last_price == 250.0);

    return 0;
}

/* ========================================================================= */
/* Test 5: Multi-Threaded Concurrency Stress & Torn Read Audit               */
/* ========================================================================= */

typedef struct {
    KiteQuoteCache cache;
    atomic_bool running;
    atomic_uint_least64_t total_writes;
    atomic_uint_least64_t total_reads;
    atomic_uint_least64_t torn_reads;
    atomic_uint_least64_t retries;
} ConcurrencyContext;

#define STRESS_TOKEN_COUNT 8
static const uint32_t s_stress_tokens[STRESS_TOKEN_COUNT] = {
    738561, 408065, 256265, 260105, 895745, 341249, 1270529, 345601
};

static void *stress_writer_thread(void *arg) {
    ConcurrencyContext *ctx = (ConcurrencyContext *)arg;
    uint64_t iteration = 0;

    while (atomic_load_explicit(&ctx->running, memory_order_relaxed)) {
        for (int i = 0; i < STRESS_TOKEN_COUNT; i++) {
            uint32_t token = s_stress_tokens[i];
            uint32_t v = (uint32_t)((iteration & 0x7FFFU) * STRESS_TOKEN_COUNT + (uint64_t)i + 1);

            KitePacket p;
            memset(&p, 0, sizeof(p));
            p.mode = KITE_MODE_FULL;
            p.instrument_token = token;
            p.segment = KITE_SEGMENT_NSE;
            p.divisor = 100.0;
            p.tradable = true;

            p.data.full.instrument_token = token;
            p.data.full.last_price = v * 100;
            p.data.full.last_traded_quantity = v;
            p.data.full.average_traded_price = v * 100;
            p.data.full.volume_traded = v * 10;
            p.data.full.open = v * 100 + 100;
            p.data.full.high = v * 100 + 200;
            p.data.full.low = v * 100 - 100;
            p.data.full.close = v * 100;
            p.data.full.open_interest = v * 2;

            for (int k = 0; k < 10; k++) {
                p.data.full.depth[k].quantity = v + (uint32_t)k;
                p.data.full.depth[k].price = v * 100 + (uint32_t)k;
                p.data.full.depth[k].orders = (uint16_t)k;
            }

            kite_cache_update_tick(&ctx->cache, &p);
            atomic_fetch_add_explicit(&ctx->total_writes, 1, memory_order_relaxed);
        }
        iteration++;
    }
    return NULL;
}

static void *stress_reader_thread(void *arg) {
    ConcurrencyContext *ctx = (ConcurrencyContext *)arg;
    KiteCachedQuote q;

    while (atomic_load_explicit(&ctx->running, memory_order_relaxed)) {
        for (int i = 0; i < STRESS_TOKEN_COUNT; i++) {
            uint32_t token = s_stress_tokens[i];
            if (kite_cache_get_quote(&ctx->cache, token, &q)) {
                atomic_fetch_add_explicit(&ctx->total_reads, 1, memory_order_relaxed);

                /* Invariant verification: all fields must belong to same write generation v */
                uint64_t v = q.last_quantity;
                double exp_lp = (double)v;
                double exp_open = exp_lp + 1.0;
                double exp_high = exp_lp + 2.0;
                double exp_low = exp_lp - 1.0;
                double exp_close = exp_lp;
                uint32_t exp_oi = (uint32_t)(v * 2);

                if (q.last_price != exp_lp ||
                    q.open != exp_open ||
                    q.high != exp_high ||
                    q.low != exp_low ||
                    q.close != exp_close ||
                    q.open_interest != exp_oi) {
                    atomic_fetch_add_explicit(&ctx->torn_reads, 1, memory_order_relaxed);
                }

                for (int k = 0; k < 10; k++) {
                    if (q.depth[k].quantity != (uint32_t)(v + k) ||
                        q.depth[k].orders != (uint16_t)k) {
                        atomic_fetch_add_explicit(&ctx->torn_reads, 1, memory_order_relaxed);
                        break;
                    }
                }
            }
        }
    }
    return NULL;
}

static int test_multithreaded_concurrency_stress(void) {
    static ConcurrencyContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    kite_cache_init(&ctx.cache);
    ctx.running = true;

    pthread_t writer;
    pthread_t readers[4];

    pthread_create(&writer, NULL, stress_writer_thread, &ctx);
    for (int i = 0; i < 4; i++) {
        pthread_create(&readers[i], NULL, stress_reader_thread, &ctx);
    }

    struct timespec ts = { .tv_sec = 1, .tv_nsec = 500000000 }; /* 1.5 seconds */
    nanosleep(&ts, NULL);

    atomic_store_explicit(&ctx.running, false, memory_order_release);

    pthread_join(writer, NULL);
    for (int i = 0; i < 4; i++) {
        pthread_join(readers[i], NULL);
    }

    uint64_t tw = atomic_load(&ctx.total_writes);
    uint64_t tr = atomic_load(&ctx.total_reads);
    uint64_t torn = atomic_load(&ctx.torn_reads);

    printf("    [Stress Metrics] Writes: %lu (%.2fM/s), Reads: %lu (%.2fM/s), Torn: %lu\n",
           tw, (double)tw / 1.5 / 1e6, tr, (double)tr / 1.5 / 1e6, torn);

    TEST_ASSERT(torn == 0);
    TEST_ASSERT(tw > 500000);
    TEST_ASSERT(tr > 1000000);

    return 0;
}

int main(void) {
    printf("=== Running Comprehensive Kite Quote Cache Test Suite ===\n");

    RUN_TEST(test_cache_geometry_and_alignment);
    RUN_TEST(test_cache_init_and_empty_lookup);
    RUN_TEST(test_cache_all_5_modes_ingestion);
    RUN_TEST(test_spsc_ring_buffer_drain);
    RUN_TEST(test_multithreaded_concurrency_stress);

    printf("\n=== Summary: %d/%d Tests Passed ===\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
