/**
 * @file kite_order_engine.h
 * @brief Zerodha Staged Order Engine, Risk Ceiling Guard & Golden Boundary Safety Gate.
 *
 * Conforms to ISO C11, SEI CERT C, MISRA C:2012 Rule 21.3 (Zero dynamic heap).
 */

#ifndef KITE_ORDER_ENGINE_H
#define KITE_ORDER_ENGINE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <errno.h>
#include <pthread.h>
#include "sys_wal.h"
#include "sys_core.h"
#include "kite_quote_cache.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KITE_MAX_ACTIVE_STAGED_ORDERS          32
#define KITE_DEFAULT_SINGLE_ORDER_CEILING_INR  200000.0   /* Rs 2,00,000.00 */
#define KITE_ABSOLUTE_MAX_ORDER_CEILING_INR    500000.0   /* Rs 5,00,000.00 */
#define KITE_DEFAULT_STAGED_TIMEOUT_SECONDS    60         /* 60 seconds */
#define KITE_MAX_ORDER_QUANTITY                50000
#define KITE_WAL_RECORD_MAGIC                  0x4B545731U /* "KTW1" */

typedef enum {
    ORDER_STATE_NONE                      = 0,
    ORDER_STATE_STAGED_AWAITING_BIOMETRIC = 1,
    ORDER_STATE_BIOMETRIC_APPROVED        = 2,
    ORDER_STATE_DISPATCHED                = 3,
    ORDER_STATE_CONFIRMED                 = 4,
    ORDER_STATE_REJECTED                  = 5,
    ORDER_STATE_EXPIRED                   = 6,
    ORDER_STATE_CANCELLED                 = 7
} OrderState;

typedef struct {
    uint64_t   stage_id;
    char       tradingsymbol[32];
    char       exchange[8];           /* "NSE", "BSE", "NFO", "MCX", "CDS" */
    char       transaction_type[8];   /* "BUY", "SELL" */
    char       order_type[8];         /* "LIMIT", "MARKET", "SL", "SL-M" */
    char       product[8];            /* "CNC", "MIS", "NRML" */
    char       validity[8];           /* "DAY", "IOC" */
    uint32_t   instrument_token;      /* Zerodha 32-bit instrument token */
    uint32_t   quantity;
    uint32_t   disclosed_quantity;
    double     price;
    double     trigger_price;
    double     estimated_total_inr;
    uint64_t   staged_time_epoch_sec;
    uint64_t   staged_time_mono_ns;
    uint32_t   timeout_seconds;
    uint8_t    challenge_nonce[32];
    OrderState state;
    char       broker_order_id[32];
} StagedOrder;

typedef StagedOrder KiteOrderProposal;

typedef struct {
    uint64_t stage_id;
    uint8_t  challenge_nonce[32];
    uint8_t  phone_signature[64];     /* Hardware-backed signature from Nothing Phone (2a) */
    uint64_t approval_timestamp_sec;
    bool     user_approved;
} BiometricConfirmationToken;

typedef enum {
    KITE_WAL_OP_STAGE    = 1,
    KITE_WAL_OP_APPROVE  = 2,
    KITE_WAL_OP_DISPATCH = 3,
    KITE_WAL_OP_CONFIRM  = 4,
    KITE_WAL_OP_REJECT   = 5,
    KITE_WAL_OP_EXPIRE   = 6,
    KITE_WAL_OP_CANCEL   = 7
} KiteWalOp;

#pragma pack(push, 1)
typedef struct {
    uint32_t    magic;                /* KITE_WAL_RECORD_MAGIC */
    uint16_t    op_type;              /* KiteWalOp */
    uint16_t    reserved;
    uint64_t    stage_id;
    uint64_t    timestamp_us;
    StagedOrder order_snapshot;
    uint8_t     phone_signature[64];
    char        broker_order_id[32];
} KiteWalRecordPayload;
#pragma pack(pop)

typedef struct {
    pthread_mutex_t       lock;                 /**< Mutex protecting active orders, nonces, and WAL logging */
    StagedOrder           active_orders[KITE_MAX_ACTIVE_STAGED_ORDERS];
    size_t                active_count;
    uint64_t              next_stage_id;
    double                max_single_order_ceiling_inr;
    uint32_t              staged_timeout_seconds;
    uint8_t               phone_public_key[32];
    Wal                  *wal;
    uint64_t              last_wal_lsn;
    const KiteQuoteCache *quote_cache;          /**< Reference to live seqlock quote cache */
} KiteOrderEngine;

/* Engine Initialization & Setup */
int kite_order_engine_init(KiteOrderEngine *engine,
                           Wal *wal,
                           double max_order_limit,
                           uint32_t timeout_sec,
                           const uint8_t *phone_pubkey);

/* Engine Shutdown & Resource Deallocation */
int kite_order_engine_close(KiteOrderEngine *engine);
static inline void kite_order_engine_destroy(KiteOrderEngine *engine) {
    (void)kite_order_engine_close(engine);
}

/* Quote Cache Binding */
void kite_order_engine_set_quote_cache(KiteOrderEngine *engine, const KiteQuoteCache *cache);

/* WAL Crash Recovery & State Reconstruction */
int kite_order_engine_recover(KiteOrderEngine *engine, const char *wal_path);

/* Safe Order Staging (Callable by AI Agent MCP Tool). NEVER executes trades. */
int kite_order_stage(KiteOrderEngine *engine,
                     const StagedOrder *proposal,
                     StagedOrder *out_staged);

/* Restricted Order Dispatch Daemon.
 * Golden Boundary Safety Gate: Demands valid BiometricConfirmationToken.
 * Returns -EACCES if bio_token == NULL, -EPERM if rejected/tampered, -ETIMEDOUT if expired.
 */
int kite_order_dispatch(KiteOrderEngine *engine,
                        uint64_t stage_id,
                        const BiometricConfirmationToken *bio_token,
                        char *out_broker_order_id,
                        size_t broker_id_max);

/* Explicit Cancellation & Housekeeping */
int kite_order_cancel(KiteOrderEngine *engine, uint64_t stage_id);
size_t kite_order_expire_sweep(KiteOrderEngine *engine);
const StagedOrder *kite_order_get(const KiteOrderEngine *engine, uint64_t stage_id);

/* Cryptographic Order Digest & Signature Helpers */
void kite_compute_order_digest(const StagedOrder *order, uint8_t out_digest[32]);
void kite_generate_phone_signature(const uint8_t phone_key[32], const uint8_t digest[32], uint8_t out_sig[64]);
bool kite_verify_phone_signature(const uint8_t phone_pubkey[32], const uint8_t digest[32], const uint8_t sig[64]);

#ifdef __cplusplus
}
#endif

#endif /* KITE_ORDER_ENGINE_H */
