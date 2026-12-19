/**
 * @file kite_quote_cache.c
 * @brief Lock-Free In-Memory Seqlock Real-Time Quote Cache Implementation.
 *
 * Conforms strictly to C11, SEI CERT C, and MISRA C:2012 Rule 21.3.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kite_quote_cache.h"

#include <string.h>
#include <time.h>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

/* Monotonic nanosecond timestamp */
static inline uint64_t kite_monotonic_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

/* Fibonacci multiplicative hash for uniform 32-bit token distribution */
static inline uint32_t kite_token_hash(uint32_t token) {
    return ((token * 2654435761U) ^ (token >> 13)) & (KITE_MAX_CACHE_TOKENS - 1);
}

/* ========================================================================= */
/* Seqlock Memory Ordering Protocols                                         */
/* ========================================================================= */

/**
 * @brief Begin Seqlock write sequence.
 * Increments seqlock from even to odd and issues memory_order_release barrier.
 */
static inline void kite_seqlock_write_begin(KiteCachedQuote *slot) {
    uint32_t seq = atomic_load_explicit(&slot->seqlock, memory_order_relaxed);
    atomic_store_explicit(&slot->seqlock, seq + 1, memory_order_release);
    atomic_thread_fence(memory_order_release);
}

/**
 * @brief End Seqlock write sequence.
 * Issues memory_order_release barrier and increments seqlock from odd to even.
 */
static inline void kite_seqlock_write_end(KiteCachedQuote *slot) {
    uint32_t seq = atomic_load_explicit(&slot->seqlock, memory_order_relaxed);
    atomic_thread_fence(memory_order_release);
    atomic_store_explicit(&slot->seqlock, seq + 1, memory_order_release);
}

/**
 * @brief Attempt lock-free snapshot copy from slot.
 * Checks for even start sequence, snapshots payload, and verifies end sequence.
 * @return true if consistent snapshot obtained, false on write-in-progress or torn read.
 */
static inline bool kite_seqlock_read_try(const KiteCachedQuote *slot, KiteCachedQuote *out_quote) {
    uint32_t seq1 = atomic_load_explicit(&slot->seqlock, memory_order_acquire);
    if ((seq1 & 1U) != 0U) {
        return false; /* Write in progress */
    }

    atomic_thread_fence(memory_order_acquire);

    /* Snapshot entire 256-byte cache slot */
    *out_quote = *slot;

    atomic_thread_fence(memory_order_acquire);
    uint32_t seq2 = atomic_load_explicit(&slot->seqlock, memory_order_acquire);

    if (seq1 != seq2 || (seq2 & 1U) != 0U) {
        return false; /* Read was torn or writer overlapped */
    }
    return true;
}

/* ========================================================================= */
/* Open-Addressing Slot Lookup & Allocation                                   */
/* ========================================================================= */

static int kite_cache_find_or_insert_slot(KiteQuoteCache *cache, uint32_t token, uint32_t *out_idx) {
    uint32_t h = kite_token_hash(token);
    uint32_t first_empty = UINT32_MAX;

    for (uint32_t step = 0; step < KITE_MAX_CACHE_TOKENS; step++) {
        uint32_t idx = (h + step) & (KITE_MAX_CACHE_TOKENS - 1);
        KiteCachedQuote *slot = &cache->entries[idx];

        if (slot->active) {
            if (slot->instrument_token == token) {
                *out_idx = idx;
                return 0; /* Existing active slot */
            }
        } else {
            if (first_empty == UINT32_MAX) {
                first_empty = idx;
            }
            /* In open addressing without deletions, first empty ends search */
            break;
        }
    }

    if (first_empty != UINT32_MAX) {
        *out_idx = first_empty;
        atomic_fetch_add_explicit(&cache->active_count, 1, memory_order_relaxed);
        return 1; /* Allocated new slot */
    }

    return -1; /* Cache table full (all 4096 slots occupied) */
}

/* ========================================================================= */
/* Public API Implementation                                                 */
/* ========================================================================= */

void kite_cache_init(KiteQuoteCache *cache) {
    if (!cache) {
        return;
    }
    memset(cache, 0, sizeof(*cache));
}

void kite_cache_reset(KiteQuoteCache *cache) {
    if (!cache) {
        return;
    }
    memset(cache, 0, sizeof(*cache));
}

uint32_t kite_cache_count(const KiteQuoteCache *cache) {
    if (!cache) {
        return 0;
    }
    return atomic_load_explicit(&cache->active_count, memory_order_relaxed);
}

void kite_cache_update_tick(KiteQuoteCache *cache, const KitePacket *tick) {
    if (!cache || !tick) {
        return;
    }

    uint32_t slot_idx = 0;
    if (kite_cache_find_or_insert_slot(cache, tick->instrument_token, &slot_idx) < 0) {
        return; /* Cache capacity exhausted */
    }

    KiteCachedQuote *slot = &cache->entries[slot_idx];

    kite_seqlock_write_begin(slot);

    slot->instrument_token = tick->instrument_token;
    slot->segment          = tick->segment;
    slot->divisor          = tick->divisor;
    slot->tradable         = tick->tradable;
    slot->mode             = (uint8_t)tick->mode;
    slot->last_update_ns   = kite_monotonic_now_ns();
    slot->active           = true;

    double div = (tick->divisor > 0.0) ? tick->divisor : 100.0;

    switch (tick->mode) {
        case KITE_MODE_LTP:
            slot->last_price = (double)tick->data.ltp.last_price / div;
            if (slot->close > 0.0) {
                slot->net_change = slot->last_price - slot->close;
            }
            break;

        case KITE_MODE_INDEX_QUOTE:
        case KITE_MODE_INDEX_FULL:
            slot->last_price = (double)tick->data.index.last_price / div;
            slot->high       = (double)tick->data.index.high / div;
            slot->low        = (double)tick->data.index.low / div;
            slot->open       = (double)tick->data.index.open / div;
            slot->close      = (double)tick->data.index.close / div;
            slot->net_change = (double)tick->data.index.price_change / div;
            if (tick->mode == KITE_MODE_INDEX_FULL) {
                slot->exchange_timestamp = tick->data.index.exchange_timestamp;
            }
            break;

        case KITE_MODE_QUOTE:
        case KITE_MODE_FULL: {
            const KiteQuote *q = (tick->mode == KITE_MODE_QUOTE) ?
                                 &tick->data.quote : (const KiteQuote *)&tick->data.full;
            slot->last_price          = (double)q->last_price / div;
            slot->last_quantity       = q->last_quantity;
            slot->avg_trade_price     = (double)q->avg_trade_price / div;
            slot->volume              = q->volume;
            slot->total_buy_quantity  = q->buy_quantity;
            slot->total_sell_quantity = q->sell_quantity;
            slot->open                = (double)q->open / div;
            slot->high                = (double)q->high / div;
            slot->low                 = (double)q->low / div;
            slot->close               = (double)q->close / div;
            if (slot->close > 0.0) {
                slot->net_change = slot->last_price - slot->close;
            }

            if (tick->mode == KITE_MODE_FULL) {
                slot->open_interest      = tick->data.full.open_interest;
                slot->oi_day_high        = tick->data.full.oi_day_high;
                slot->oi_day_low         = tick->data.full.oi_day_low;
                slot->exchange_timestamp = tick->data.full.exchange_timestamp;
                memcpy(slot->depth, tick->data.full.depth, sizeof(slot->depth));
            }
            break;
        }

        default:
            break;
    }

    kite_seqlock_write_end(slot);
}

bool kite_cache_get_quote(const KiteQuoteCache *cache, uint32_t token, KiteCachedQuote *out_quote) {
    if (!cache || !out_quote) {
        return false;
    }

    uint32_t h = kite_token_hash(token);

    for (uint32_t step = 0; step < KITE_MAX_CACHE_TOKENS; step++) {
        uint32_t idx = (h + step) & (KITE_MAX_CACHE_TOKENS - 1);
        const KiteCachedQuote *slot = &cache->entries[idx];

        if (!slot->active) {
            return false; /* Token not present */
        }

        if (slot->instrument_token == token) {
            /* Found candidate slot: read under seqlock retry loop */
            for (uint32_t retry = 0; retry < KITE_SEQLOCK_MAX_RETRIES; retry++) {
                if (kite_seqlock_read_try(slot, out_quote)) {
                    return (out_quote->active && out_quote->instrument_token == token);
                }
                #if defined(__x86_64__) || defined(__i386__)
                _mm_pause();
                #endif
            }
            return false; /* Retries exhausted due to severe contention */
        }
    }

    return false;
}

size_t kite_cache_drain_ring(RingBuffer *rb, KiteQuoteCache *cache, size_t max_batch) {
    if (!rb || !cache) {
        return 0;
    }

    KitePacket tick;
    size_t drained = 0;

    while (drained < max_batch && ring_buffer_pop(rb, &tick)) {
        kite_cache_update_tick(cache, &tick);
        drained++;
    }

    return drained;
}
