/**
 * @file workflow_engine.h
 * @brief Deterministic Workflow Engine with Golden Boundary Safety Gate,
 *        Transactional WAL Logging, and Power-Safe Atomic State Snapshots.
 * @version 1.0.0
 *
 * Conforms strictly to ISO C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 * Zero-heap execution model backed by Arena allocators and ByteSlice.
 */

#ifndef WORKFLOW_ENGINE_H
#define WORKFLOW_ENGINE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <pthread.h>

#include "sys_core.h"
#include "sys_wal.h"
#include "biometric_bridge.h"
#include "biometric_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. Constants & Static Geometries                                          */
/* ========================================================================= */

#define WORKFLOW_MAX_STEPS          64U
#define WORKFLOW_MAX_VARS           32U
#define WORKFLOW_MAX_NAME_LEN       64U
#define WORKFLOW_MAX_DESC_LEN       128U
#define WORKFLOW_MAX_SELECTOR_LEN   128U
#define WORKFLOW_MAX_VALUE_LEN      256U
#define WORKFLOW_MAX_VAR_KEY_LEN    32U
#define WORKFLOW_MAX_VAR_VAL_LEN    128U
#define WORKFLOW_WAL_RECORD_MAGIC   0x57465731U /* "WFW1" */
#define WORKFLOW_SNAPSHOT_MAGIC     0x57465353U /* "WFSS" */
#define WORKFLOW_SNAPSHOT_VERSION   1U

/* ========================================================================= */
/* 2. States & Events Enumerations                                           */
/* ========================================================================= */

typedef enum {
    WORKFLOW_STATE_UNINITIALIZED    = 0, /**< Unallocated or uninitialized context */
    WORKFLOW_STATE_INIT             = 1, /**< Initialized, steps registered, awaiting start */
    WORKFLOW_STATE_RUNNING          = 2, /**< Actively executing deterministic steps */
    WORKFLOW_STATE_CHECKPOINT_HALT  = 3, /**< Halted at Golden Boundary safety gate */
    WORKFLOW_STATE_BIOMETRIC_VERIFY = 4, /**< BioConfirmationToken submitted; verifying signature, nonce & HMAC */
    WORKFLOW_STATE_DISPATCHING      = 5, /**< Authorization verified; dispatching sensitive action */
    WORKFLOW_STATE_COMPLETED        = 6, /**< All steps executed successfully (terminal state) */
    WORKFLOW_STATE_ABORTED          = 7, /**< Explicitly aborted by user, cancellation, or rejection (terminal state) */
    WORKFLOW_STATE_ERROR            = 8  /**< Fatal error, security tampering, or execution failure (terminal state) */
} WorkflowState;

typedef enum {
    WORKFLOW_EVENT_START            = 1,  /**< Start workflow execution (INIT -> RUNNING) */
    WORKFLOW_EVENT_STEP_NEXT        = 2,  /**< Advance to next step (RUNNING -> RUNNING) */
    WORKFLOW_EVENT_GATE_REACHED     = 3,  /**< Safety gate reached (RUNNING -> CHECKPOINT_HALT) */
    WORKFLOW_EVENT_TOKEN_SUBMITTED  = 4,  /**< Biometric token received (CHECKPOINT_HALT -> BIOMETRIC_VERIFY) */
    WORKFLOW_EVENT_TOKEN_VALID      = 5,  /**< Token validated (BIOMETRIC_VERIFY -> DISPATCHING) */
    WORKFLOW_EVENT_TOKEN_INVALID    = 6,  /**< Token failed/rejected (BIOMETRIC_VERIFY -> ABORTED/ERROR) */
    WORKFLOW_EVENT_DISPATCH_SUCCESS = 7,  /**< Dispatch succeeded (DISPATCHING -> RUNNING or COMPLETED) */
    WORKFLOW_EVENT_DISPATCH_FAIL    = 8,  /**< Dispatch failed (DISPATCHING -> ERROR) */
    WORKFLOW_EVENT_FINISH           = 9,  /**< All steps completed (RUNNING -> COMPLETED) */
    WORKFLOW_EVENT_ABORT            = 10, /**< Explicit cancellation or user reject (ANY -> ABORTED) */
    WORKFLOW_EVENT_FAIL             = 11, /**< Unrecoverable error (ANY -> ERROR) */
    WORKFLOW_EVENT_RECOVER          = 12  /**< Crash recovery replay event */
} WorkflowEvent;

typedef enum {
    GATE_NONE              = 0,
    GATE_ZERODHA_TRADE     = 1, /**< Zerodha Kite staged order dispatch */
    GATE_LOGIN_CREDENTIAL  = 2, /**< Master portal login credential injection */
    GATE_LOGIN_TOTP        = 3, /**< Dynamic TOTP injection */
    GATE_BANKING_OTP       = 4, /**< Banking OTP injection */
    GATE_CHECKOUT_PAYMENT  = 5, /**< E-commerce cart payment approval */
    GATE_CUSTOM_APPROVAL   = 6  /**< General human-in-the-loop approval */
} DecisionGateType;

typedef enum {
    WORKFLOW_ACTION_NONE               = 0,
    WORKFLOW_ACTION_NAVIGATE           = 1, /**< Browser navigation to URL */
    WORKFLOW_ACTION_CLICK              = 2, /**< Click DOM selector */
    WORKFLOW_ACTION_FILL               = 3, /**< Fill form input */
    WORKFLOW_ACTION_EXTRACT            = 4, /**< Extract text/attribute from DOM into variable */
    WORKFLOW_ACTION_EVALUATE           = 5, /**< Execute JS in CDP isolated world */
    WORKFLOW_ACTION_HALT_GATE          = 6, /**< Explicit safety gate halting for biometric authorization */
    WORKFLOW_ACTION_DISPATCH           = 7, /**< Dispatch privileged action */
    WORKFLOW_ACTION_WAIT_FOR_SELECTOR  = 8, /**< Wait for DOM element */
    WORKFLOW_ACTION_ASSERT             = 9  /**< Assert variable or condition */
} WorkflowActionType;

/* ========================================================================= */
/* 3. Packed Wire & Persistence Records (#pragma pack(push, 1))              */
/* ========================================================================= */

#pragma pack(push, 1)

typedef struct {
    char key[WORKFLOW_MAX_VAR_KEY_LEN];
    char val[WORKFLOW_MAX_VAR_VAL_LEN];
    bool in_use;
} WorkflowVar;

typedef struct {
    uint64_t             checkpoint_id;
    uint8_t              gate_type;           /**< DecisionGateType */
    uint8_t              reserved[3];
    char                 description[WORKFLOW_MAX_DESC_LEN];
    uint8_t              challenge_nonce[32];
    uint8_t              order_digest[32];
    uint64_t             halt_timestamp_sec;
    uint32_t             timeout_seconds;
    uint32_t             payload_len;
    uint8_t              payload[512];
    BioConfirmationToken token;
    uint8_t              token_verified;
    uint8_t              reserved2[7];
} WorkflowCheckpoint;

typedef enum {
    WORKFLOW_WAL_OP_INIT       = 1,
    WORKFLOW_WAL_OP_START      = 2,
    WORKFLOW_WAL_OP_STEP       = 3,
    WORKFLOW_WAL_OP_HALT       = 4,
    WORKFLOW_WAL_OP_RESUME     = 5,
    WORKFLOW_WAL_OP_DISPATCH   = 6,
    WORKFLOW_WAL_OP_COMPLETE   = 7,
    WORKFLOW_WAL_OP_ABORT      = 8,
    WORKFLOW_WAL_OP_ERROR      = 9,
    WORKFLOW_WAL_OP_CHECKPOINT = 10
} WorkflowWalOp;

typedef struct {
    uint32_t magic;              /**< WORKFLOW_WAL_RECORD_MAGIC */
    uint16_t op_type;            /**< WorkflowWalOp */
    uint16_t reserved;
    uint32_t wf_id;
    uint32_t step_index;
    uint8_t  state_before;       /**< WorkflowState */
    uint8_t  state_after;        /**< WorkflowState */
    uint16_t reserved2;
    uint64_t timestamp_us;
    uint8_t  challenge_nonce[32];
    uint8_t  phone_signature[64];
    char     details[128];
} WorkflowWalRecordPayload;

typedef struct {
    uint32_t           magic;               /**< WORKFLOW_SNAPSHOT_MAGIC */
    uint16_t           version;             /**< WORKFLOW_SNAPSHOT_VERSION */
    uint16_t           reserved;
    uint32_t           wf_id;
    uint8_t            state;               /**< WorkflowState */
    uint8_t            reserved2[3];
    uint32_t           current_step_index;
    uint32_t           total_steps;
    uint64_t           last_wal_lsn;
    uint64_t           snapshot_epoch_us;
    WorkflowCheckpoint checkpoint;
    uint32_t           var_count;
    WorkflowVar        vars[WORKFLOW_MAX_VARS];
    uint32_t           crc32;               /**< CRC-32 checksum of preceding bytes */
} WorkflowSnapshot;

#pragma pack(pop)

/* ========================================================================= */
/* 4. Step and Execution Context Data Structures                             */
/* ========================================================================= */

typedef struct {
    uint32_t           step_id;
    WorkflowActionType action;
    char               name[WORKFLOW_MAX_NAME_LEN];
    char               selector[WORKFLOW_MAX_SELECTOR_LEN];
    char               value[WORKFLOW_MAX_VALUE_LEN];
    DecisionGateType   gate_type;
    uint32_t           timeout_ms;
    bool               optional;
} WorkflowStep;

typedef struct {
    uint32_t step_id;
    int      status;          /**< 0 on success, negative on error */
    uint64_t duration_us;
    char     output[256];
    bool     gate_triggered;
} WorkflowStepResult;

typedef struct WorkflowContext WorkflowContext;

typedef int (*WorkflowActionHandler)(void *user_data, const WorkflowStep *step, WorkflowStepResult *out_res);
typedef int (*WorkflowDispatchHandler)(void *user_data, const WorkflowCheckpoint *gate, const BioConfirmationToken *token);

struct WorkflowContext {
    uint32_t                wf_id;
    WorkflowState           state;
    pthread_mutex_t         lock;
    uint8_t                 phone_public_key[65];
    size_t                  phone_pubkey_len;
    uint8_t                 daemon_secret[32];
    bool                    has_daemon_secret;

    /* Step Sequence */
    WorkflowStep            steps[WORKFLOW_MAX_STEPS];
    size_t                  step_count;
    size_t                  current_step_index;

    /* Variables Table */
    struct {
        WorkflowVar vars[WORKFLOW_MAX_VARS];
        size_t      count;
    } vars;

    /* Active Checkpoint Gate */
    WorkflowCheckpoint      current_gate;

    /* Persistence Subsystems */
    Wal                    *wal;
    uint64_t                last_wal_lsn;
    Arena                  *arena;

    /* Callbacks */
    WorkflowActionHandler   action_handler;
    void                   *action_handler_ud;
    WorkflowDispatchHandler dispatch_handler;
    void                   *dispatch_handler_ud;

    /* Telemetry */
    uint64_t                start_time_mono_ns;
    uint64_t                end_time_mono_ns;
    uint32_t                steps_executed;
    uint32_t                gates_encountered;
    uint32_t                tokens_verified;
    int                     last_error_code;
    char                    last_error_msg[128];
};

/* ========================================================================= */
/* 5. Public API Contracts                                                   */
/* ========================================================================= */

/**
 * @brief Initialize the workflow engine context with full configuration.
 *
 * @param ctx Pointer to uninitialized WorkflowContext.
 * @param wf_id Unique workflow execution identifier.
 * @param phone_pubkey Optional Nothing Phone (2a) SEC-1 public key (65 bytes or NULL).
 * @param phone_pubkey_len Length of phone_pubkey (65 or 0).
 * @param daemon_secret Optional 32-byte host daemon HMAC secret (or NULL).
 * @param wal Optional pointer to active Write-Ahead Log instance (or NULL).
 * @param arena Optional pointer to memory arena for dynamic scratchpad (or NULL).
 * @return 0 on success, or negative errno on invalid argument.
 */
int workflow_init(WorkflowContext *ctx, uint32_t wf_id,
                  const uint8_t *phone_pubkey, size_t phone_pubkey_len,
                  const uint8_t *daemon_secret, Wal *wal, Arena *arena);

/**
 * @brief Simplified initialization matching PROJECT.md signature.
 */
int workflow_init_simple(WorkflowContext *ctx, uint32_t wf_id,
                         const uint8_t *phone_pubkey, Wal *wal, Arena *arena);

/**
 * @brief Register a step in the workflow sequence prior to execution start.
 *
 * Must be called while state is WORKFLOW_STATE_INIT.
 *
 * @param ctx Pointer to initialized WorkflowContext.
 * @param step Pointer to WorkflowStep definition to copy.
 * @return 0 on success, -EBUSY if already running, -ENOSPC if step limit reached.
 */
int workflow_step_register(WorkflowContext *ctx, const WorkflowStep *step);

/**
 * @brief Trigger a state machine transition event.
 *
 * Thread-safe transition dispatcher. Enforces legal state machine transitions,
 * logs event to Write-Ahead Log, and updates context state.
 *
 * @param ctx Pointer to WorkflowContext.
 * @param event Transition event to fire.
 * @param data Optional event payload (or NULL).
 * @param len Byte length of event payload.
 * @return 0 on success, -EPERM on illegal transition, negative errno on error.
 */
int workflow_trigger_event(WorkflowContext *ctx, WorkflowEvent event, const void *data, size_t len);

/**
 * @brief Halt execution at a Golden Boundary safety checkpoint awaiting biometric approval.
 *
 * Generates 32-byte CSPRNG challenge nonce, computes SHA-256 digest bound to parameters,
 * transitions to WORKFLOW_STATE_CHECKPOINT_HALT, and syncs to WAL.
 *
 * @param ctx Pointer to WorkflowContext.
 * @param gate Decision gate type category.
 * @param desc Human-readable prompt description.
 * @param payload Binary payload bound to authorization (e.g. staged order).
 * @param len Byte length of payload.
 * @return 0 on success, -EBUSY if not in RUNNING state, negative errno on failure.
 */
int workflow_checkpoint_halt(WorkflowContext *ctx, DecisionGateType gate,
                             const char *desc, const void *payload, size_t len);

/**
 * @brief Submit BioConfirmationToken to Golden Boundary gate to authorize privileged action.
 *
 * Strictly validates:
 * 1. Non-null token pointer (-EACCES if NULL).
 * 2. User fingerprint approval status (-EPERM if rejected/timeout).
 * 3. Constant-time challenge nonce match (-EBADMSG if tampered).
 * 4. Token expiration (-ETIMEDOUT if expired).
 * 5. Host daemon HMAC-SHA256 signature (-EACCES if forged).
 * 6. Phone Keymint TEE ECDSA P-256 signature (-EACCES if forged).
 *
 * @param ctx Pointer to WorkflowContext (must be in CHECKPOINT_HALT state).
 * @param token Pointer to BioConfirmationToken received from biometric bridge.
 * @return 0 on successful validation and dispatch, negative errno on rejection.
 */
int workflow_resume_with_token(WorkflowContext *ctx, const BioConfirmationToken *token);

/**
 * @brief Deterministically execute the next pending step in sequence.
 *
 * If next step is WORKFLOW_ACTION_HALT_GATE, enters CHECKPOINT_HALT and signals gate.
 * Otherwise invokes registered action handler, advances step index, and logs to WAL.
 *
 * @param ctx Pointer to WorkflowContext.
 * @param out_result Output parameter receiving execution metrics and status.
 * @return 0 on success (including gate halt), negative errno on execution error.
 */
int workflow_step_execute_next(WorkflowContext *ctx, WorkflowStepResult *out_result);

/**
 * @brief Save power-safe atomic snapshot of workflow context.
 *
 * Uses atomic_write_rename with temporary file, directory fsync, and CRC-32 checksum.
 *
 * @param ctx Pointer to WorkflowContext.
 * @param snapshot_path Filesystem path for destination snapshot.
 * @return 0 on success, negative errno on failure.
 */
int workflow_snapshot_save(const WorkflowContext *ctx, const char *snapshot_path);

/**
 * @brief Recover workflow context from power-safe snapshot and replay WAL logs.
 *
 * Restores state from snapshot, validates CRC-32, and replays all subsequent WAL
 * records logged after snapshot LSN to achieve microsecond crash resilience.
 *
 * @param ctx Pointer to WorkflowContext to populate.
 * @param snapshot_path Path to snapshot file (may be NULL if recovering from WAL only).
 * @param wal_path Path to WAL file for transaction replay (may be NULL).
 * @param arena Optional memory arena.
 * @param wal Optional active WAL handle for ongoing logging.
 * @return 0 on success, -EBADMSG on CRC corruption, negative errno on error.
 */
int workflow_snapshot_recover(WorkflowContext *ctx, const char *snapshot_path,
                              const char *wal_path, Arena *arena, Wal *wal);

/**
 * @brief Set or update a workflow context variable.
 */
int workflow_set_variable(WorkflowContext *ctx, const char *key, const char *val);

/**
 * @brief Get workflow context variable value by key.
 */
const char *workflow_get_variable(const WorkflowContext *ctx, const char *key);

/**
 * @brief Query current state of the workflow machine in a thread-safe manner.
 */
WorkflowState workflow_get_state(const WorkflowContext *ctx);

/**
 * @brief Return string representation of a WorkflowState.
 */
const char *workflow_state_to_str(WorkflowState state);

/**
 * @brief Return string representation of a WorkflowEvent.
 */
const char *workflow_event_to_str(WorkflowEvent event);

/**
 * @brief Cleanly terminate and release resources of a workflow context.
 */
int workflow_close(WorkflowContext *ctx);

#ifdef __cplusplus
}
#endif

#endif /* WORKFLOW_ENGINE_H */
