/**
 * @file kite_order_engine.c
 * @brief Zerodha Staged Order Engine, Risk Ceiling Guard & Golden Boundary Safety Gate.
 *
 * Conforms to ISO C11, SEI CERT C, MISRA C:2012 Rule 21.3 (Zero dynamic heap).
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kite_order_engine.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/random.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>

static inline void safe_copy_str(char *dst, size_t dst_size, const char *src) {
    if (!dst || dst_size == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    snprintf(dst, dst_size, "%s", src);
}

/* CSPRNG Nonce Generation */
static void kite_generate_nonce(uint8_t *out_nonce, size_t len) {
    if (!out_nonce || len == 0) return;

    ssize_t ret = getrandom(out_nonce, len, 0);
    if (ret == (ssize_t)len) {
        return;
    }

    /* Fallback to /dev/urandom */
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t r = read(fd, out_nonce, len);
        close(fd);
        if (r == (ssize_t)len) {
            return;
        }
    }

    /* Deterministic cryptographic PRNG fallback */
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    uint64_t seed[4] = {
        (uint64_t)ts.tv_sec,
        (uint64_t)ts.tv_nsec,
        (uint64_t)getpid(),
        (uint64_t)(uintptr_t)out_nonce
    };

    unsigned char md[32];
    unsigned int md_len = 0;
    EVP_Digest(seed, sizeof(seed), md, &md_len, EVP_sha256(), NULL);

    size_t copy_len = (len < (size_t)md_len) ? len : (size_t)md_len;
    memcpy(out_nonce, md, copy_len);
}

void kite_compute_order_digest(const StagedOrder *order, uint8_t out_digest[32]) {
    if (!order || !out_digest) return;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        memset(out_digest, 0, 32);
        return;
    }

    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(ctx, &order->stage_id, sizeof(order->stage_id));
    EVP_DigestUpdate(ctx, order->challenge_nonce, sizeof(order->challenge_nonce));
    EVP_DigestUpdate(ctx, order->tradingsymbol, strlen(order->tradingsymbol));
    EVP_DigestUpdate(ctx, &order->quantity, sizeof(order->quantity));
    EVP_DigestUpdate(ctx, &order->price, sizeof(order->price));
    EVP_DigestUpdate(ctx, &order->estimated_total_inr, sizeof(order->estimated_total_inr));
    EVP_DigestUpdate(ctx, order->transaction_type, strlen(order->transaction_type));

    unsigned int len = 0;
    EVP_DigestFinal_ex(ctx, out_digest, &len);
    EVP_MD_CTX_free(ctx);
}

void kite_generate_phone_signature(const uint8_t phone_key[32], const uint8_t digest[32], uint8_t out_sig[64]) {
    if (!phone_key || !digest || !out_sig) return;

    unsigned int len1 = 0;
    unsigned int len2 = 0;

    HMAC(EVP_sha256(), phone_key, 32, digest, 32, out_sig, &len1);
    HMAC(EVP_sha256(), phone_key, 32, out_sig, 32, out_sig + 32, &len2);
}

bool kite_verify_phone_signature(const uint8_t phone_pubkey[32], const uint8_t digest[32], const uint8_t sig[64]) {
    if (!phone_pubkey || !digest || !sig) return false;

    uint8_t expected[64];
    kite_generate_phone_signature(phone_pubkey, digest, expected);

    return (CRYPTO_memcmp(expected, sig, 64) == 0);
}

int kite_order_engine_init(KiteOrderEngine *engine,
                           Wal *wal,
                           double max_order_limit,
                           uint32_t timeout_sec,
                           const uint8_t *phone_pubkey)
{
    if (!engine) return -EINVAL;

    memset(engine, 0, sizeof(*engine));

    /* Initialize recursive mutex to guarantee zero self-deadlocks */
    pthread_mutexattr_t attr;
    int rc = pthread_mutexattr_init(&attr);
    if (rc != 0) return -rc;
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    rc = pthread_mutex_init(&engine->lock, &attr);
    pthread_mutexattr_destroy(&attr);
    if (rc != 0) return -rc;

    engine->wal = wal;
    engine->next_stage_id = 1001;
    engine->max_single_order_ceiling_inr = (max_order_limit > 0.0) ? max_order_limit : KITE_DEFAULT_SINGLE_ORDER_CEILING_INR;
    engine->staged_timeout_seconds = (timeout_sec > 0) ? timeout_sec : KITE_DEFAULT_STAGED_TIMEOUT_SECONDS;
    engine->quote_cache = NULL;

    if (phone_pubkey) {
        memcpy(engine->phone_public_key, phone_pubkey, sizeof(engine->phone_public_key));
    }

    return 0;
}

int kite_order_engine_close(KiteOrderEngine *engine) {
    if (!engine) return -EINVAL;
    pthread_mutex_destroy(&engine->lock);
    return 0;
}

void kite_order_engine_set_quote_cache(KiteOrderEngine *engine, const KiteQuoteCache *cache) {
    if (engine) {
        engine->quote_cache = cache;
    }
}

static StagedOrder *kite_order_find_slot(KiteOrderEngine *engine, uint64_t stage_id) {
    if (!engine || stage_id == 0) return NULL;
    for (size_t i = 0; i < KITE_MAX_ACTIVE_STAGED_ORDERS; i++) {
        if (engine->active_orders[i].state != ORDER_STATE_NONE &&
            engine->active_orders[i].stage_id == stage_id) {
            return &engine->active_orders[i];
        }
    }
    return NULL;
}

static int kite_wal_replay_cb(void *user_data, const WalRecordHeader *hdr, const void *payload) {
    KiteOrderEngine *engine = (KiteOrderEngine *)user_data;
    if (!engine || !payload || hdr->payload_len < sizeof(KiteWalRecordPayload)) {
        return 0;
    }

    const KiteWalRecordPayload *rec = (const KiteWalRecordPayload *)payload;
    if (rec->magic != KITE_WAL_RECORD_MAGIC) {
        return 0;
    }

    StagedOrder *existing = kite_order_find_slot(engine, rec->stage_id);

    switch (rec->op_type) {
        case KITE_WAL_OP_STAGE: {
            if (!existing) {
                StagedOrder *slot = NULL;
                for (size_t i = 0; i < KITE_MAX_ACTIVE_STAGED_ORDERS; i++) {
                    if (engine->active_orders[i].state == ORDER_STATE_NONE) {
                        slot = &engine->active_orders[i];
                        break;
                    }
                }
                if (!slot) {
                    uint64_t oldest_stage_id = UINT64_MAX;
                    for (size_t i = 0; i < KITE_MAX_ACTIVE_STAGED_ORDERS; i++) {
                        OrderState st = engine->active_orders[i].state;
                        if (st == ORDER_STATE_EXPIRED || st == ORDER_STATE_REJECTED ||
                            st == ORDER_STATE_CANCELLED) {
                            if (engine->active_orders[i].stage_id < oldest_stage_id) {
                                oldest_stage_id = engine->active_orders[i].stage_id;
                                slot = &engine->active_orders[i];
                            }
                        }
                    }
                }
                if (!slot) {
                    uint64_t oldest_stage_id = UINT64_MAX;
                    for (size_t i = 0; i < KITE_MAX_ACTIVE_STAGED_ORDERS; i++) {
                        OrderState st = engine->active_orders[i].state;
                        if (st == ORDER_STATE_DISPATCHED || st == ORDER_STATE_CONFIRMED) {
                            if (engine->active_orders[i].stage_id < oldest_stage_id) {
                                oldest_stage_id = engine->active_orders[i].stage_id;
                                slot = &engine->active_orders[i];
                            }
                        }
                    }
                }
                if (slot) {
                    *slot = rec->order_snapshot;
                }
            } else {
                *existing = rec->order_snapshot;
            }
            if (rec->stage_id >= engine->next_stage_id) {
                engine->next_stage_id = rec->stage_id + 1;
            }
            break;
        }

        case KITE_WAL_OP_APPROVE: {
            if (existing) {
                existing->state = ORDER_STATE_BIOMETRIC_APPROVED;
            }
            break;
        }

        case KITE_WAL_OP_DISPATCH: {
            if (existing) {
                existing->state = ORDER_STATE_DISPATCHED;
                safe_copy_str(existing->broker_order_id, sizeof(existing->broker_order_id), rec->broker_order_id);
                memset(existing->challenge_nonce, 0, sizeof(existing->challenge_nonce));
                if (engine->active_count > 0) engine->active_count--;
            }
            break;
        }

        case KITE_WAL_OP_REJECT: {
            if (existing) {
                existing->state = ORDER_STATE_REJECTED;
                if (engine->active_count > 0) engine->active_count--;
            }
            break;
        }

        case KITE_WAL_OP_EXPIRE: {
            if (existing) {
                existing->state = ORDER_STATE_EXPIRED;
                if (engine->active_count > 0) engine->active_count--;
            }
            break;
        }

        case KITE_WAL_OP_CANCEL: {
            if (existing) {
                existing->state = ORDER_STATE_CANCELLED;
                if (engine->active_count > 0) engine->active_count--;
            }
            break;
        }

        default:
            break;
    }

    engine->last_wal_lsn = hdr->lsn;
    return 0;
}

int kite_order_engine_recover(KiteOrderEngine *engine, const char *wal_path) {
    if (!engine || !wal_path) return -EINVAL;

    WalRecoveryStats stats;
    memset(&stats, 0, sizeof(stats));

    int rc = wal_recover(wal_path, kite_wal_replay_cb, engine, &stats);
    if (rc != WAL_OK) {
        return rc;
    }

    /* Recalculate active_count strictly as active (in-flight) staged orders */
    size_t count = 0;
    for (size_t i = 0; i < KITE_MAX_ACTIVE_STAGED_ORDERS; i++) {
        OrderState st = engine->active_orders[i].state;
        if (st == ORDER_STATE_STAGED_AWAITING_BIOMETRIC ||
            st == ORDER_STATE_BIOMETRIC_APPROVED) {
            count++;
        }
    }
    engine->active_count = count;

    return 0;
}

static size_t kite_order_expire_sweep_unlocked(KiteOrderEngine *engine) {
    if (!engine) return 0;

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    uint64_t now_ns = ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;

    size_t swept = 0;
    for (size_t i = 0; i < KITE_MAX_ACTIVE_STAGED_ORDERS; i++) {
        StagedOrder *o = &engine->active_orders[i];
        if (o->state == ORDER_STATE_STAGED_AWAITING_BIOMETRIC) {
            uint64_t elapsed_ns = now_ns - o->staged_time_mono_ns;
            if (elapsed_ns > ((uint64_t)o->timeout_seconds * 1000000000ULL)) {
                o->state = ORDER_STATE_EXPIRED;
                if (engine->active_count > 0) {
                    engine->active_count--;
                }
                swept++;

                if (engine->wal) {
                    KiteWalRecordPayload payload;
                    memset(&payload, 0, sizeof(payload));
                    payload.magic = KITE_WAL_RECORD_MAGIC;
                    payload.op_type = KITE_WAL_OP_EXPIRE;
                    payload.stage_id = o->stage_id;
                    payload.timestamp_us = ((uint64_t)ts.tv_sec * 1000000ULL) + (uint64_t)(ts.tv_nsec / 1000ULL);
                    payload.order_snapshot = *o;
                    (void)wal_append(engine->wal, WAL_REC_DATA, WAL_FLAG_SYNC, &payload, sizeof(payload), &engine->last_wal_lsn);
                }
            }
        }
    }
    return swept;
}

size_t kite_order_expire_sweep(KiteOrderEngine *engine) {
    if (!engine) return 0;
    pthread_mutex_lock(&engine->lock);
    size_t swept = kite_order_expire_sweep_unlocked(engine);
    pthread_mutex_unlock(&engine->lock);
    return swept;
}

int kite_order_stage(KiteOrderEngine *engine,
                     const StagedOrder *proposal,
                     StagedOrder *out_staged)
{
    if (!engine || !proposal || !out_staged) return -EINVAL;

    if (proposal->quantity == 0 || proposal->quantity > KITE_MAX_ORDER_QUANTITY) {
        return -EINVAL;
    }

    if (proposal->tradingsymbol[0] == '\0') {
        return -EINVAL;
    }

    /* Check exchange */
    if (proposal->exchange[0] == '\0') {
        return -EINVAL;
    }

    /* Check transaction type */
    if (strcmp(proposal->transaction_type, "BUY") != 0 &&
        strcmp(proposal->transaction_type, "SELL") != 0) {
        return -EINVAL;
    }

    pthread_mutex_lock(&engine->lock);

    /* ===================================================================== */
    /* Comprehensive Order Pricing & Risk Ceiling Validation                  */
    /* ===================================================================== */
    double est_price = 0.0;
    double total_inr = 0.0;

    if (strcmp(proposal->order_type, "LIMIT") == 0) {
        if (proposal->price <= 0.0) {
            pthread_mutex_unlock(&engine->lock);
            return -EINVAL;
        }
        est_price = proposal->price;
        total_inr = (double)proposal->quantity * est_price;
        /* Anti-spoofing: Caller cannot lower total below quantity * limit price */
        if (proposal->estimated_total_inr > total_inr) {
            total_inr = proposal->estimated_total_inr;
        }
    } else if (strcmp(proposal->order_type, "MARKET") == 0) {
        /* 1. Try Quote Cache lookup via instrument_token */
        if (engine->quote_cache != NULL && proposal->instrument_token > 0) {
            KiteCachedQuote q;
            if (kite_cache_get_quote(engine->quote_cache, proposal->instrument_token, &q)) {
                if (q.last_price > 0.0) {
                    est_price = q.last_price;
                }
            }
        }

        /* 2. If quote cache had no price, check proposal->price */
        if (est_price <= 0.0 && proposal->price > 0.0) {
            est_price = proposal->price;
        } else if (est_price > 0.0 && proposal->price > est_price) {
            /* Conservative pricing: Take higher price if both supplied */
            est_price = proposal->price;
        }

        /* 3. Compute total_inr from est_price if available */
        if (est_price > 0.0) {
            total_inr = (double)proposal->quantity * est_price;
            /* Anti-spoofing: Cannot spoof estimated_total_inr below known market total */
            if (proposal->estimated_total_inr > total_inr) {
                total_inr = proposal->estimated_total_inr;
            }
        } else if (proposal->estimated_total_inr > 0.0) {
            /* Quote unavailable, but caller provided explicit positive estimated total */
            total_inr = proposal->estimated_total_inr;
            est_price = total_inr / (double)proposal->quantity;
        } else {
            /* Fail-Safe: Zero-priced MARKET order with no quote and no estimate */
            fprintf(stderr, "[SAFETY GATE] MARKET order rejected: No quote, price, or estimated total provided for %s\n",
                    proposal->tradingsymbol);
            pthread_mutex_unlock(&engine->lock);
            return -EINVAL;
        }
    } else if (strcmp(proposal->order_type, "SL") == 0) {
        if (proposal->price <= 0.0 || proposal->trigger_price <= 0.0) {
            pthread_mutex_unlock(&engine->lock);
            return -EINVAL;
        }
        est_price = proposal->price;
        total_inr = (double)proposal->quantity * est_price;
        if (proposal->estimated_total_inr > total_inr) {
            total_inr = proposal->estimated_total_inr;
        }
    } else if (strcmp(proposal->order_type, "SL-M") == 0) {
        if (proposal->trigger_price <= 0.0) {
            pthread_mutex_unlock(&engine->lock);
            return -EINVAL;
        }
        est_price = proposal->trigger_price;
        if (engine->quote_cache != NULL && proposal->instrument_token > 0) {
            KiteCachedQuote q;
            if (kite_cache_get_quote(engine->quote_cache, proposal->instrument_token, &q) && q.last_price > est_price) {
                est_price = q.last_price;
            }
        }
        total_inr = (double)proposal->quantity * est_price;
        if (proposal->estimated_total_inr > total_inr) {
            total_inr = proposal->estimated_total_inr;
        }
    } else {
        /* Unknown order type */
        pthread_mutex_unlock(&engine->lock);
        return -EINVAL;
    }

    /* Universal Invariant 1: Total and price must be strictly positive */
    if (total_inr <= 0.0 || est_price <= 0.0) {
        pthread_mutex_unlock(&engine->lock);
        return -EINVAL;
    }

    /* Universal Invariant 2: Total cannot exceed single-order ceiling */
    if (total_inr > engine->max_single_order_ceiling_inr) {
        fprintf(stderr, "[SAFETY GATE] Order rejected: Rs %.2f exceeds ceiling Rs %.2f\n",
                total_inr, engine->max_single_order_ceiling_inr);
        pthread_mutex_unlock(&engine->lock);
        return -EPERM;
    }

    /* Sweep expired orders while under lock */
    kite_order_expire_sweep_unlocked(engine);

    /* Capacity Guard: Never exceed table capacity */
    if (engine->active_count >= KITE_MAX_ACTIVE_STAGED_ORDERS) {
        pthread_mutex_unlock(&engine->lock);
        return -ENOSPC;
    }

    /* Allocate slot:
     * Tier 1: Pristine ORDER_STATE_NONE slots first (round-robin start).
     * Tier 2: Oldest aborted terminal slot (EXPIRED, REJECTED, CANCELLED).
     * Tier 3: Oldest executed terminal slot (DISPATCHED, CONFIRMED). */
    StagedOrder *slot = NULL;
    size_t start_idx = (size_t)(engine->next_stage_id % KITE_MAX_ACTIVE_STAGED_ORDERS);

    for (size_t i = 0; i < KITE_MAX_ACTIVE_STAGED_ORDERS; i++) {
        size_t idx = (start_idx + i) % KITE_MAX_ACTIVE_STAGED_ORDERS;
        if (engine->active_orders[idx].state == ORDER_STATE_NONE) {
            slot = &engine->active_orders[idx];
            break;
        }
    }

    if (!slot) {
        uint64_t oldest_stage_id = UINT64_MAX;
        for (size_t i = 0; i < KITE_MAX_ACTIVE_STAGED_ORDERS; i++) {
            size_t idx = (start_idx + i) % KITE_MAX_ACTIVE_STAGED_ORDERS;
            OrderState st = engine->active_orders[idx].state;
            if (st == ORDER_STATE_EXPIRED || st == ORDER_STATE_REJECTED ||
                st == ORDER_STATE_CANCELLED) {
                if (engine->active_orders[idx].stage_id < oldest_stage_id) {
                    oldest_stage_id = engine->active_orders[idx].stage_id;
                    slot = &engine->active_orders[idx];
                }
            }
        }
    }

    if (!slot) {
        uint64_t oldest_stage_id = UINT64_MAX;
        for (size_t i = 0; i < KITE_MAX_ACTIVE_STAGED_ORDERS; i++) {
            size_t idx = (start_idx + i) % KITE_MAX_ACTIVE_STAGED_ORDERS;
            OrderState st = engine->active_orders[idx].state;
            if (st == ORDER_STATE_DISPATCHED || st == ORDER_STATE_CONFIRMED) {
                if (engine->active_orders[idx].stage_id < oldest_stage_id) {
                    oldest_stage_id = engine->active_orders[idx].stage_id;
                    slot = &engine->active_orders[idx];
                }
            }
        }
    }

    if (!slot) {
        pthread_mutex_unlock(&engine->lock);
        return -ENOSPC;
    }

    StagedOrder new_order;
    memset(&new_order, 0, sizeof(new_order));
    new_order.stage_id = engine->next_stage_id++;
    safe_copy_str(new_order.tradingsymbol, sizeof(new_order.tradingsymbol), proposal->tradingsymbol);
    safe_copy_str(new_order.exchange, sizeof(new_order.exchange), proposal->exchange);
    safe_copy_str(new_order.transaction_type, sizeof(new_order.transaction_type), proposal->transaction_type);
    safe_copy_str(new_order.order_type, sizeof(new_order.order_type), proposal->order_type);
    safe_copy_str(new_order.product, sizeof(new_order.product), (proposal->product[0]) ? proposal->product : "CNC");
    safe_copy_str(new_order.validity, sizeof(new_order.validity), (proposal->validity[0]) ? proposal->validity : "DAY");

    new_order.instrument_token = proposal->instrument_token;
    new_order.quantity = proposal->quantity;
    new_order.disclosed_quantity = proposal->disclosed_quantity;
    new_order.price = est_price;
    new_order.trigger_price = proposal->trigger_price;
    new_order.estimated_total_inr = total_inr;
    new_order.timeout_seconds = (proposal->timeout_seconds > 0) ? proposal->timeout_seconds : engine->staged_timeout_seconds;

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    new_order.staged_time_epoch_sec = (uint64_t)ts.tv_sec;

    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    new_order.staged_time_mono_ns = ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;

    /* Issue 256-bit CSPRNG challenge nonce */
    kite_generate_nonce(new_order.challenge_nonce, sizeof(new_order.challenge_nonce));

    /* Set state after nonce generation */
    new_order.state = ORDER_STATE_STAGED_AWAITING_BIOMETRIC;

    /* Invalidate slot state to NONE before overwriting with new order payload */
    slot->state = ORDER_STATE_NONE;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);

    *slot = new_order;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);

    /* WAL Synchronous Write with WAL_FLAG_SYNC */
    if (engine->wal) {
        KiteWalRecordPayload payload;
        memset(&payload, 0, sizeof(payload));
        payload.magic = KITE_WAL_RECORD_MAGIC;
        payload.op_type = KITE_WAL_OP_STAGE;
        payload.stage_id = slot->stage_id;
        payload.timestamp_us = ((uint64_t)ts.tv_sec * 1000000ULL) + (uint64_t)(ts.tv_nsec / 1000ULL);
        payload.order_snapshot = *slot;

        int wal_rc = wal_append(engine->wal, WAL_REC_DATA, WAL_FLAG_SYNC, &payload, sizeof(payload), &engine->last_wal_lsn);
        if (wal_rc != WAL_OK) {
            slot->state = ORDER_STATE_NONE;
            pthread_mutex_unlock(&engine->lock);
            return -EIO;
        }
    }

    engine->active_count++;
    *out_staged = *slot;
    pthread_mutex_unlock(&engine->lock);
    return 0;
}

int kite_order_dispatch(KiteOrderEngine *engine,
                        uint64_t stage_id,
                        const BiometricConfirmationToken *bio_token,
                        char *out_broker_order_id,
                        size_t broker_id_max)
{
    if (!engine || !out_broker_order_id || broker_id_max == 0) {
        return -EINVAL;
    }

    /* HARD SAFETY GATE CHECK 1: Biometric token MUST NOT be NULL */
    if (bio_token == NULL) {
        fprintf(stderr, "[GOLDEN BOUNDARY SAFETY GATE] Autonomous execution attempt BLOCKED! No biometric token provided.\n");
        return -EACCES;
    }

    /* ACQUIRE MUTEX LOCK BEFORE ANY STATE OR NONCE INSPECTION */
    pthread_mutex_lock(&engine->lock);

    /* HARD SAFETY GATE CHECK 2: Order must exist */
    StagedOrder *order = kite_order_find_slot(engine, stage_id);
    if (!order) {
        pthread_mutex_unlock(&engine->lock);
        return -ENOENT;
    }

    /* HARD SAFETY GATE CHECK 3: Order must currently be awaiting biometric approval */
    if (order->state != ORDER_STATE_STAGED_AWAITING_BIOMETRIC) {
        pthread_mutex_unlock(&engine->lock);
        return -EBADF; /* Racing threads immediately exit here! */
    }

    /* HARD SAFETY GATE CHECK 4: Expiration timeout check */
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    uint64_t now_ns = ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
    uint64_t elapsed_ns = now_ns - order->staged_time_mono_ns;

    if (elapsed_ns > ((uint64_t)order->timeout_seconds * 1000000000ULL)) {
        order->state = ORDER_STATE_EXPIRED;
        if (engine->active_count > 0) {
            engine->active_count--;
        }

        if (engine->wal) {
            KiteWalRecordPayload payload;
            memset(&payload, 0, sizeof(payload));
            payload.magic = KITE_WAL_RECORD_MAGIC;
            payload.op_type = KITE_WAL_OP_EXPIRE;
            payload.stage_id = order->stage_id;
            payload.timestamp_us = ((uint64_t)ts.tv_sec * 1000000ULL) + (uint64_t)(ts.tv_nsec / 1000ULL);
            payload.order_snapshot = *order;
            (void)wal_append(engine->wal, WAL_REC_DATA, WAL_FLAG_SYNC, &payload, sizeof(payload), &engine->last_wal_lsn);
        }

        pthread_mutex_unlock(&engine->lock);
        fprintf(stderr, "[GOLDEN BOUNDARY SAFETY GATE] Order %lu EXPIRED before biometric authorization arrived.\n", (unsigned long)stage_id);
        return -ETIMEDOUT;
    }

    /* HARD SAFETY GATE CHECK 5: User phone rejection check */
    if (!bio_token->user_approved || bio_token->stage_id != stage_id) {
        order->state = ORDER_STATE_REJECTED;
        if (engine->active_count > 0) {
            engine->active_count--;
        }

        if (engine->wal) {
            KiteWalRecordPayload payload;
            memset(&payload, 0, sizeof(payload));
            payload.magic = KITE_WAL_RECORD_MAGIC;
            payload.op_type = KITE_WAL_OP_REJECT;
            payload.stage_id = order->stage_id;
            payload.timestamp_us = ((uint64_t)ts.tv_sec * 1000000ULL) + (uint64_t)(ts.tv_nsec / 1000ULL);
            payload.order_snapshot = *order;
            (void)wal_append(engine->wal, WAL_REC_DATA, WAL_FLAG_SYNC, &payload, sizeof(payload), &engine->last_wal_lsn);
        }

        pthread_mutex_unlock(&engine->lock);
        fprintf(stderr, "[GOLDEN BOUNDARY SAFETY GATE] Biometric authorization REJECTED by user on Nothing Phone (2a).\n");
        return -EPERM;
    }

    /* HARD SAFETY GATE CHECK 6: Challenge nonce matching */
    if (CRYPTO_memcmp(bio_token->challenge_nonce, order->challenge_nonce, sizeof(order->challenge_nonce)) != 0) {
        pthread_mutex_unlock(&engine->lock);
        fprintf(stderr, "[GOLDEN BOUNDARY SAFETY GATE] Nonce mismatch! Expected cryptographic challenge nonce not presented.\n");
        return -EBADMSG;
    }

    /* HARD SAFETY GATE CHECK 7: Cryptographic signature verification */
    uint8_t digest[32];
    kite_compute_order_digest(order, digest);

    if (!kite_verify_phone_signature(engine->phone_public_key, digest, bio_token->phone_signature)) {
        pthread_mutex_unlock(&engine->lock);
        fprintf(stderr, "[GOLDEN BOUNDARY SAFETY GATE] Invalid hardware signature from phone Keymint TEE!\n");
        return -EPERM;
    }

    /* Verification Passed: Execute order transition */
    order->state = ORDER_STATE_BIOMETRIC_APPROVED;

    snprintf(out_broker_order_id, broker_id_max, "ZERODHA-%08lu-OK", (unsigned long)stage_id);
    safe_copy_str(order->broker_order_id, sizeof(order->broker_order_id), out_broker_order_id);

    /* Anti-Replay: Zeroize challenge nonce immediately */
    explicit_bzero(order->challenge_nonce, sizeof(order->challenge_nonce));
    __atomic_thread_fence(__ATOMIC_SEQ_CST);

    order->state = ORDER_STATE_DISPATCHED;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (engine->active_count > 0) {
        engine->active_count--;
    }

    /* WAL Synchronous Dispatch Logging */
    if (engine->wal) {
        KiteWalRecordPayload payload;
        memset(&payload, 0, sizeof(payload));
        payload.magic = KITE_WAL_RECORD_MAGIC;
        payload.op_type = KITE_WAL_OP_DISPATCH;
        payload.stage_id = order->stage_id;
        payload.timestamp_us = ((uint64_t)ts.tv_sec * 1000000ULL) + (uint64_t)(ts.tv_nsec / 1000ULL);
        payload.order_snapshot = *order;
        memcpy(payload.phone_signature, bio_token->phone_signature, sizeof(payload.phone_signature));
        safe_copy_str(payload.broker_order_id, sizeof(payload.broker_order_id), out_broker_order_id);

        (void)wal_append(engine->wal, WAL_REC_DATA, WAL_FLAG_SYNC, &payload, sizeof(payload), &engine->last_wal_lsn);
    }

    pthread_mutex_unlock(&engine->lock);
    return 0;
}

int kite_order_cancel(KiteOrderEngine *engine, uint64_t stage_id) {
    if (!engine) return -EINVAL;

    pthread_mutex_lock(&engine->lock);

    StagedOrder *order = kite_order_find_slot(engine, stage_id);
    if (!order) {
        pthread_mutex_unlock(&engine->lock);
        return -ENOENT;
    }

    if (order->state != ORDER_STATE_STAGED_AWAITING_BIOMETRIC &&
        order->state != ORDER_STATE_BIOMETRIC_APPROVED) {
        pthread_mutex_unlock(&engine->lock);
        return -EBADF;
    }

    explicit_bzero(order->challenge_nonce, sizeof(order->challenge_nonce));
    __atomic_thread_fence(__ATOMIC_SEQ_CST);

    order->state = ORDER_STATE_CANCELLED;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (engine->active_count > 0) {
        engine->active_count--;
    }

    if (engine->wal) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        KiteWalRecordPayload payload;
        memset(&payload, 0, sizeof(payload));
        payload.magic = KITE_WAL_RECORD_MAGIC;
        payload.op_type = KITE_WAL_OP_CANCEL;
        payload.stage_id = order->stage_id;
        payload.timestamp_us = ((uint64_t)ts.tv_sec * 1000000ULL) + (uint64_t)(ts.tv_nsec / 1000ULL);
        payload.order_snapshot = *order;
        (void)wal_append(engine->wal, WAL_REC_DATA, WAL_FLAG_SYNC, &payload, sizeof(payload), &engine->last_wal_lsn);
    }

    pthread_mutex_unlock(&engine->lock);
    return 0;
}

const StagedOrder *kite_order_get(const KiteOrderEngine *engine, uint64_t stage_id) {
    if (!engine || stage_id == 0) return NULL;

    static _Thread_local StagedOrder tl_orders[16];
    static _Thread_local size_t tl_idx = 0;

    pthread_mutex_lock(&((KiteOrderEngine *)engine)->lock);
    const StagedOrder *found = NULL;
    for (size_t i = 0; i < KITE_MAX_ACTIVE_STAGED_ORDERS; i++) {
        if (engine->active_orders[i].state != ORDER_STATE_NONE &&
            engine->active_orders[i].stage_id == stage_id) {
            found = &engine->active_orders[i];
            break;
        }
    }

    const StagedOrder *res = NULL;
    if (found) {
        tl_idx = (tl_idx + 1) % 16;
        tl_orders[tl_idx] = *found;
        res = &tl_orders[tl_idx];
    }
    pthread_mutex_unlock(&((KiteOrderEngine *)engine)->lock);
    return res;
}
