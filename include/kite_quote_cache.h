/**
 * @file kite_quote_cache.h
 * @brief Lock-Free In-Memory Seqlock Real-Time Quote Cache for Zerodha Kite.
 *
 * Implements:
 * - Fixed-size zero-heap cache (KITE_MAX_CACHE_TOKENS = 4096).
 * - Cache-line aligned (alignas(64)) slots of exactly 256 bytes to prevent false sharing.
 * - C11 <stdatomic.h> Seqlock mechanism for lock-free, sub-microsecond snapshot reads.
 * - Uniform token mapping using Fibonacci multiplicative hashing and open addressing.
 * - Ingestion integration with Single-Producer Single-Consumer (SPSC) RingBuffer.
 * - Support for all 5 Zerodha packet modes (LTP, Index Quote, Index Full, Tradable Quote, Tradable Full).
 *
 * Conforms strictly to C11, SEI CERT C, and MISRA C:2012 Rule 21.3.
 */

#ifndef KITE_QUOTE_CACHE_H
#define KITE_QUOTE_CACHE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdalign.h>

#include "kite_ticker.h"
#include "sys_core.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KITE_MAX_CACHE_TOKENS 4096
#define KITE_CACHE_LINE_SIZE   64
#define KITE_SEQLOCK_MAX_RETRIES 128

/**
 * @struct KiteCachedQuote
 * @brief 256-byte cache-line aligned quote structure protected by Seqlock.
 *
 * Exact 4-cache-line layout (256 bytes):
 * - Line 1 (bytes 0..63):   Seqlock counter, instrument token, metadata, LTP, volume, ATP, timestamp.
 * - Line 2 (bytes 64..127):  OHLC statistics, net change, open interest, depth totals.
 * - Line 3 & 4 (bytes 128..255): 10-level order book depth (5 bids + 5 asks) + padding.
 */
typedef struct {
    /* Cache Line 1: Hot Reader Path & Seqlock (64 bytes) */
    alignas(KITE_CACHE_LINE_SIZE) atomic_uint_least32_t seqlock; /**< Seqlock: even=quiescent, odd=writing */
    uint32_t instrument_token; /**< Zerodha 32-bit token */
    uint8_t  segment;          /**< Exchange segment (token & 0xFF) */
    bool     tradable;         /**< Tradable equity/fno (true) vs index (false) */
    bool     active;           /**< Slot occupied flag */
    uint8_t  mode;             /**< Last packet mode (KitePacketMode: LTP, QUOTE, FULL) */
    uint8_t  pad0[4];          /**< Explicit alignment padding */
    double   divisor;          /**< Segment price divisor (100.0, 10000.0, 10000000.0) */
    double   last_price;       /**< Scaled Last Traded Price (LTP) */
    uint32_t last_quantity;    /**< Volume of last traded tick */
    uint32_t volume;           /**< Cumulative day volume */
    double   avg_trade_price;  /**< Scaled Average Traded Price (ATP) */
    uint64_t last_update_ns;   /**< CLOCK_MONOTONIC_RAW timestamp in nanoseconds */
    uint8_t  pad_hot[8];       /**< Padding to exactly 64 bytes */

    /* Cache Line 2: OHLC & Statistics (64 bytes) */
    double   open;             /**< Day Open */
    double   high;             /**< Day High */
    double   low;              /**< Day Low */
    double   close;            /**< Previous Day Close */
    double   net_change;       /**< Absolute price change (last_price - close) */
    uint32_t open_interest;    /**< Current Open Interest (OI) */
    uint32_t oi_day_high;      /**< Day High OI */
    uint32_t oi_day_low;       /**< Day Low OI */
    uint32_t exchange_timestamp; /**< Exchange Unix epoch seconds */
    uint32_t total_buy_quantity;  /**< Total market buy depth quantity */
    uint32_t total_sell_quantity; /**< Total market sell depth quantity */

    /* Cache Lines 3 & 4: 10-Level Market Depth (128 bytes) */
    KiteDepthLevel depth[10];  /**< Order depth: [0..4] 5 Bids, [5..9] 5 Asks */
    uint8_t        depth_pad[8]; /**< Padding to exactly 128 bytes */
} __attribute__((aligned(KITE_CACHE_LINE_SIZE))) KiteCachedQuote;

_Static_assert(sizeof(KiteCachedQuote) == 256, "KiteCachedQuote must be exactly 256 bytes (4 cache lines)");
_Static_assert(alignof(KiteCachedQuote) == 64, "KiteCachedQuote must be aligned to 64 bytes");

/**
 * @struct KiteQuoteCache
 * @brief Fixed-size zero-heap cache holding 4096 instrument quote slots (1 MiB total).
 */
typedef struct {
    KiteCachedQuote entries[KITE_MAX_CACHE_TOKENS];
    atomic_uint_least32_t active_count;
} KiteQuoteCache;

/* ========================================================================= */
/* Cache Management & Snapshot API                                           */
/* ========================================================================= */

/**
 * @brief Initialize quote cache in pre-allocated memory.
 * @param cache Pointer to KiteQuoteCache structure.
 */
void kite_cache_init(KiteQuoteCache *cache);

/**
 * @brief Update cache entry from demultiplexed tick packet (Single Writer thread).
 *
 * Implements Seqlock writer protocol: odd sequence before write, memory release
 * fence, even sequence after write. Auto-allocates slot for newly seen tokens.
 *
 * @param cache Pointer to KiteQuoteCache.
 * @param tick Decoded tick packet from WebSocket stream.
 */
void kite_cache_update_tick(KiteQuoteCache *cache, const KitePacket *tick);

/**
 * @brief Lock-free quote reader snapshot (Concurrent Reader threads).
 *
 * Implements Seqlock reader protocol: checks even sequence, reads snapshot,
 * verifies sequence unchanged with acquire memory barriers. Retries up to
 * KITE_SEQLOCK_MAX_RETRIES on torn-read detection.
 *
 * @param cache Pointer to KiteQuoteCache.
 * @param token 32-bit instrument token.
 * @param out_quote Destination pointer for snapshot quote.
 * @return true if consistent snapshot retrieved, false if token not found or retries exhausted.
 */
bool kite_cache_get_quote(const KiteQuoteCache *cache, uint32_t token, KiteCachedQuote *out_quote);

/**
 * @brief Query number of active instrument tokens registered in cache.
 * @param cache Pointer to KiteQuoteCache.
 * @return Number of active tokens (0..4096).
 */
uint32_t kite_cache_count(const KiteQuoteCache *cache);

/**
 * @brief Reset all cache entries and clear active count.
 * @param cache Pointer to KiteQuoteCache.
 */
void kite_cache_reset(KiteQuoteCache *cache);

/**
 * @brief Ingest a batch of ticks from SPSC RingBuffer into Quote Cache.
 *
 * @param rb SPSC RingBuffer containing KitePacket elements.
 * @param cache Pointer to KiteQuoteCache.
 * @param max_batch Maximum number of ticks to drain in this call (e.g. 64 or 256).
 * @return Number of ticks successfully applied to cache.
 */
size_t kite_cache_drain_ring(RingBuffer *rb, KiteQuoteCache *cache, size_t max_batch);

#ifdef __cplusplus
}
#endif

#endif /* KITE_QUOTE_CACHE_H */
