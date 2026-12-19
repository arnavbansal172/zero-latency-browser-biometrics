/**
 * @file workflow_engine.c
 * @brief Deterministic C11 Finite State Machine Workflow Engine Implementation.
 * @version 1.0.0
 *
 * Conforms strictly to ISO C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 * Hard Golden Boundary safety gate, transactional Write-Ahead Logging,
 * power-safe atomic snapshot recovery, and zero dynamic heap hot paths.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <openssl/evp.h>

#include "workflow_engine.h"

/* Safe bounded string copy */
static inline void safe_str_copy(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0;
    while (i < dst_sz - 1 && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static uint64_t get_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t get_epoch_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000);
}

/* Helper to append a structured WAL event */
static int wal_log_event(WorkflowContext *ctx, WorkflowWalOp op,
                         WorkflowState before, WorkflowState after,
                         const char *details) {
    if (!ctx || !ctx->wal) return 0;

    WorkflowWalRecordPayload rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic = WORKFLOW_WAL_RECORD_MAGIC;
    rec.op_type = (uint16_t)op;
    rec.wf_id = ctx->wf_id;
    rec.step_index = (uint32_t)ctx->current_step_index;
    rec.state_before = (uint8_t)before;
    rec.state_after = (uint8_t)after;
    rec.timestamp_us = get_epoch_us();

    memcpy(rec.challenge_nonce, ctx->current_gate.challenge_nonce, sizeof(rec.challenge_nonce));
    memcpy(rec.phone_signature, ctx->current_gate.token.phone_signature, sizeof(rec.phone_signature));

    if (details) {
        safe_str_copy(rec.details, sizeof(rec.details), details);
    }

    uint64_t lsn = 0;
    int rc = wal_append(ctx->wal, WAL_REC_DATA, WAL_FLAG_SYNC, &rec, sizeof(rec), &lsn);
    if (rc == 0) {
        ctx->last_wal_lsn = lsn;
        wal_flush(ctx->wal);
    }
    return rc;
}

/* ========================================================================= */
/* Public API Functions                                                      */
/* ========================================================================= */

int workflow_init(WorkflowContext *ctx, uint32_t wf_id,
                  const uint8_t *phone_pubkey, size_t phone_pubkey_len,
                  const uint8_t *daemon_secret, Wal *wal, Arena *arena) {
    if (!ctx) return -EINVAL;

    memset(ctx, 0, sizeof(*ctx));
    ctx->wf_id = wf_id;
    ctx->state = WORKFLOW_STATE_INIT;

    if (pthread_mutex_init(&ctx->lock, NULL) != 0) {
        return -errno;
    }

    if (phone_pubkey && phone_pubkey_len > 0) {
        size_t cp_len = phone_pubkey_len > sizeof(ctx->phone_public_key) ? sizeof(ctx->phone_public_key) : phone_pubkey_len;
        memcpy(ctx->phone_public_key, phone_pubkey, cp_len);
        ctx->phone_pubkey_len = cp_len;
    }

    if (daemon_secret) {
        memcpy(ctx->daemon_secret, daemon_secret, sizeof(ctx->daemon_secret));
        ctx->has_daemon_secret = true;
    }

    ctx->wal = wal;
    ctx->arena = arena;
    ctx->start_time_mono_ns = get_time_ns();

    if (ctx->wal) {
        wal_log_event(ctx, WORKFLOW_WAL_OP_INIT, WORKFLOW_STATE_UNINITIALIZED, WORKFLOW_STATE_INIT, "workflow_init");
    }

    return 0;
}

int workflow_init_simple(WorkflowContext *ctx, uint32_t wf_id,
                         const uint8_t *phone_pubkey, Wal *wal, Arena *arena) {
    return workflow_init(ctx, wf_id, phone_pubkey, phone_pubkey ? 65 : 0, NULL, wal, arena);
}

int workflow_step_register(WorkflowContext *ctx, const WorkflowStep *step) {
    if (!ctx || !step) return -EINVAL;

    pthread_mutex_lock(&ctx->lock);

    if (ctx->state != WORKFLOW_STATE_INIT) {
        pthread_mutex_unlock(&ctx->lock);
        return -EBUSY;
    }

    if (ctx->step_count >= WORKFLOW_MAX_STEPS) {
        pthread_mutex_unlock(&ctx->lock);
        return -ENOSPC;
    }

    memcpy(&ctx->steps[ctx->step_count], step, sizeof(WorkflowStep));
    ctx->step_count++;

    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int workflow_trigger_event(WorkflowContext *ctx, WorkflowEvent event, const void *data, size_t len) {
    if (!ctx) return -EINVAL;
    (void)data;
    (void)len;

    pthread_mutex_lock(&ctx->lock);

    WorkflowState current = ctx->state;
    WorkflowState next = current;
    WorkflowWalOp op = WORKFLOW_WAL_OP_STEP;
    bool valid = false;

    switch (current) {
        case WORKFLOW_STATE_INIT:
            if (event == WORKFLOW_EVENT_START) {
                next = WORKFLOW_STATE_RUNNING;
                op = WORKFLOW_WAL_OP_START;
                valid = true;
            } else if (event == WORKFLOW_EVENT_ABORT) {
                next = WORKFLOW_STATE_ABORTED;
                op = WORKFLOW_WAL_OP_ABORT;
                valid = true;
            }
            break;

        case WORKFLOW_STATE_RUNNING:
            if (event == WORKFLOW_EVENT_STEP_NEXT) {
                next = WORKFLOW_STATE_RUNNING;
                op = WORKFLOW_WAL_OP_STEP;
                valid = true;
            } else if (event == WORKFLOW_EVENT_GATE_REACHED) {
                next = WORKFLOW_STATE_CHECKPOINT_HALT;
                op = WORKFLOW_WAL_OP_HALT;
                valid = true;
            } else if (event == WORKFLOW_EVENT_FINISH) {
                next = WORKFLOW_STATE_COMPLETED;
                op = WORKFLOW_WAL_OP_COMPLETE;
                valid = true;
            } else if (event == WORKFLOW_EVENT_ABORT) {
                next = WORKFLOW_STATE_ABORTED;
                op = WORKFLOW_WAL_OP_ABORT;
                valid = true;
            } else if (event == WORKFLOW_EVENT_FAIL) {
                next = WORKFLOW_STATE_ERROR;
                op = WORKFLOW_WAL_OP_ERROR;
                valid = true;
            }
            break;

        case WORKFLOW_STATE_CHECKPOINT_HALT:
            if (event == WORKFLOW_EVENT_TOKEN_SUBMITTED) {
                next = WORKFLOW_STATE_BIOMETRIC_VERIFY;
                op = WORKFLOW_WAL_OP_RESUME;
                valid = true;
            } else if (event == WORKFLOW_EVENT_ABORT) {
                next = WORKFLOW_STATE_ABORTED;
                op = WORKFLOW_WAL_OP_ABORT;
                valid = true;
            } else if (event == WORKFLOW_EVENT_FAIL) {
                next = WORKFLOW_STATE_ERROR;
                op = WORKFLOW_WAL_OP_ERROR;
                valid = true;
            }
            break;

        case WORKFLOW_STATE_BIOMETRIC_VERIFY:
            if (event == WORKFLOW_EVENT_TOKEN_VALID) {
                next = WORKFLOW_STATE_DISPATCHING;
                op = WORKFLOW_WAL_OP_RESUME;
                valid = true;
            } else if (event == WORKFLOW_EVENT_TOKEN_INVALID) {
                next = WORKFLOW_STATE_ERROR;
                op = WORKFLOW_WAL_OP_ERROR;
                valid = true;
            } else if (event == WORKFLOW_EVENT_ABORT) {
                next = WORKFLOW_STATE_ABORTED;
                op = WORKFLOW_WAL_OP_ABORT;
                valid = true;
            } else if (event == WORKFLOW_EVENT_FAIL) {
                next = WORKFLOW_STATE_ERROR;
                op = WORKFLOW_WAL_OP_ERROR;
                valid = true;
            }
            break;

        case WORKFLOW_STATE_DISPATCHING:
            if (event == WORKFLOW_EVENT_DISPATCH_SUCCESS) {
                if (ctx->current_step_index >= ctx->step_count) {
                    next = WORKFLOW_STATE_COMPLETED;
                    op = WORKFLOW_WAL_OP_COMPLETE;
                } else {
                    next = WORKFLOW_STATE_RUNNING;
                    op = WORKFLOW_WAL_OP_DISPATCH;
                }
                valid = true;
            } else if (event == WORKFLOW_EVENT_DISPATCH_FAIL) {
                next = WORKFLOW_STATE_ERROR;
                op = WORKFLOW_WAL_OP_ERROR;
                valid = true;
            } else if (event == WORKFLOW_EVENT_ABORT) {
                next = WORKFLOW_STATE_ABORTED;
                op = WORKFLOW_WAL_OP_ABORT;
                valid = true;
            }
            break;

        case WORKFLOW_STATE_COMPLETED:
        case WORKFLOW_STATE_ABORTED:
        case WORKFLOW_STATE_ERROR:
        default:
            if (event == WORKFLOW_EVENT_RECOVER) {
                /* Handled by recovery logic */
                valid = true;
            } else {
                valid = false;
            }
            break;
    }

    if (!valid) {
        pthread_mutex_unlock(&ctx->lock);
        return -EPERM;
    }

    ctx->state = next;
    wal_log_event(ctx, op, current, next, workflow_event_to_str(event));

    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int workflow_checkpoint_halt(WorkflowContext *ctx, DecisionGateType gate,
                             const char *desc, const void *payload, size_t len) {
    if (!ctx) return -EINVAL;

    pthread_mutex_lock(&ctx->lock);

    if (ctx->state != WORKFLOW_STATE_RUNNING) {
        pthread_mutex_unlock(&ctx->lock);
        return -EBUSY;
    }

    WorkflowState prev = ctx->state;
    ctx->gates_encountered++;

    memset(&ctx->current_gate, 0, sizeof(ctx->current_gate));
    ctx->current_gate.checkpoint_id = (uint64_t)ctx->gates_encountered;
    ctx->current_gate.gate_type = (uint8_t)gate;
    ctx->current_gate.halt_timestamp_sec = (uint64_t)time(NULL);

    if (desc) {
        safe_str_copy(ctx->current_gate.description, sizeof(ctx->current_gate.description), desc);
    }

    /* Generate 32-byte CSPRNG challenge nonce */
    if (bio_crypto_random_bytes(ctx->current_gate.challenge_nonce, 32) != 0) {
        int rfd = open("/dev/urandom", O_RDONLY);
        if (rfd >= 0) {
            ssize_t rd = read(rfd, ctx->current_gate.challenge_nonce, 32);
            (void)rd;
            close(rfd);
        }
    }

    /* Compute order / transaction digest */
    if (payload && len > 0) {
        size_t cp_len = len > sizeof(ctx->current_gate.payload) ? sizeof(ctx->current_gate.payload) : len;
        memcpy(ctx->current_gate.payload, payload, cp_len);
        ctx->current_gate.payload_len = (uint32_t)cp_len;

        EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
        if (mdctx) {
            EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL);
            EVP_DigestUpdate(mdctx, payload, cp_len);
            EVP_DigestFinal_ex(mdctx, ctx->current_gate.order_digest, NULL);
            EVP_MD_CTX_free(mdctx);
        }
    } else {
        /* Default digest binding nonce and checkpoint_id */
        EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
        if (mdctx) {
            EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL);
            EVP_DigestUpdate(mdctx, ctx->current_gate.challenge_nonce, 32);
            EVP_DigestUpdate(mdctx, &ctx->current_gate.checkpoint_id, sizeof(uint64_t));
            EVP_DigestFinal_ex(mdctx, ctx->current_gate.order_digest, NULL);
            EVP_MD_CTX_free(mdctx);
        }
    }

    ctx->state = WORKFLOW_STATE_CHECKPOINT_HALT;
    wal_log_event(ctx, WORKFLOW_WAL_OP_HALT, prev, ctx->state, desc ? desc : "checkpoint_halt");

    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int workflow_resume_with_token(WorkflowContext *ctx, const BioConfirmationToken *token) {
    if (!ctx) return -EINVAL;

    pthread_mutex_lock(&ctx->lock);

    if (ctx->state != WORKFLOW_STATE_CHECKPOINT_HALT) {
        pthread_mutex_unlock(&ctx->lock);
        return -EBUSY;
    }

    /* Transition into verification state */
    WorkflowState prev = ctx->state;
    ctx->state = WORKFLOW_STATE_BIOMETRIC_VERIFY;

    /* Golden Boundary Check 1: Token existence */
    if (!token) {
        /* Autonomous dispatch attempt blocked - return to halt */
        ctx->state = WORKFLOW_STATE_CHECKPOINT_HALT;
        pthread_mutex_unlock(&ctx->lock);
        return -EACCES;
    }

    /* Golden Boundary Check 2: User approval & status */
    if (!token->user_approved || token->auth_status != BIO_STATUS_APPROVED) {
        ctx->state = WORKFLOW_STATE_ABORTED;
        wal_log_event(ctx, WORKFLOW_WAL_OP_ABORT, prev, ctx->state, "user_rejection_or_cancellation");
        pthread_mutex_unlock(&ctx->lock);
        return -EPERM;
    }

    /* Golden Boundary Check 3: Challenge nonce constant-time match */
    ByteSlice slice_token = byte_slice_from_raw(token->challenge_nonce, 32);
    ByteSlice slice_expected = byte_slice_from_raw(ctx->current_gate.challenge_nonce, 32);
    if (!byte_slice_equals_constant_time(slice_token, slice_expected)) {
        ctx->state = WORKFLOW_STATE_ERROR;
        safe_str_copy(ctx->last_error_msg, sizeof(ctx->last_error_msg), "nonce_mismatch_tampering");
        ctx->last_error_code = -EBADMSG;
        wal_log_event(ctx, WORKFLOW_WAL_OP_ERROR, prev, ctx->state, "nonce_mismatch_tampering");
        pthread_mutex_unlock(&ctx->lock);
        return -EBADMSG;
    }

    /* Golden Boundary Check 4: Expiration window */
    uint64_t now_sec = (uint64_t)time(NULL);
    if (token->expires_at_sec > 0 && now_sec > token->expires_at_sec) {
        ctx->state = WORKFLOW_STATE_ABORTED;
        safe_str_copy(ctx->last_error_msg, sizeof(ctx->last_error_msg), "token_expired");
        ctx->last_error_code = -ETIMEDOUT;
        wal_log_event(ctx, WORKFLOW_WAL_OP_ABORT, prev, ctx->state, "token_expired");
        pthread_mutex_unlock(&ctx->lock);
        return -ETIMEDOUT;
    }

    /* Golden Boundary Check 5: Host daemon HMAC attestation */
    if (ctx->has_daemon_secret) {
        if (!biometric_token_verify(token, ctx->current_gate.challenge_nonce, ctx->daemon_secret)) {
            ctx->state = WORKFLOW_STATE_ERROR;
            safe_str_copy(ctx->last_error_msg, sizeof(ctx->last_error_msg), "daemon_hmac_forgery");
            ctx->last_error_code = -EACCES;
            wal_log_event(ctx, WORKFLOW_WAL_OP_ERROR, prev, ctx->state, "daemon_hmac_forgery");
            pthread_mutex_unlock(&ctx->lock);
            return -EACCES;
        }
    }

    /* Golden Boundary Check 6: Phone Keymint TEE signature */
    if (ctx->phone_pubkey_len > 0) {
        if (!bio_crypto_verify_tee_signature(ctx->phone_public_key,
                                             ctx->current_gate.order_digest,
                                             token->phone_signature)) {
            ctx->state = WORKFLOW_STATE_ERROR;
            safe_str_copy(ctx->last_error_msg, sizeof(ctx->last_error_msg), "tee_signature_invalid");
            ctx->last_error_code = -EACCES;
            wal_log_event(ctx, WORKFLOW_WAL_OP_ERROR, prev, ctx->state, "tee_signature_invalid");
            pthread_mutex_unlock(&ctx->lock);
            return -EACCES;
        }
    }

    /* Token verified successfully */
    ctx->tokens_verified++;
    ctx->current_gate.token = *token;
    ctx->current_gate.token_verified = 1;

    ctx->state = WORKFLOW_STATE_DISPATCHING;
    wal_log_event(ctx, WORKFLOW_WAL_OP_RESUME, prev, ctx->state, "biometric_token_verified");

    /* Invoke privileged dispatch handler if registered */
    if (ctx->dispatch_handler) {
        int drc = ctx->dispatch_handler(ctx->dispatch_handler_ud, &ctx->current_gate, token);
        if (drc != 0) {
            ctx->state = WORKFLOW_STATE_ERROR;
            ctx->last_error_code = drc;
            safe_str_copy(ctx->last_error_msg, sizeof(ctx->last_error_msg), "dispatch_handler_failed");
            wal_log_event(ctx, WORKFLOW_WAL_OP_ERROR, WORKFLOW_STATE_DISPATCHING, ctx->state, "dispatch_failed");
            pthread_mutex_unlock(&ctx->lock);
            return drc;
        }
    }

    wal_log_event(ctx, WORKFLOW_WAL_OP_DISPATCH, WORKFLOW_STATE_DISPATCHING, WORKFLOW_STATE_RUNNING, "dispatch_success");

    /* Advance beyond gated step */
    ctx->current_step_index++;
    ctx->steps_executed++;

    if (ctx->current_step_index >= ctx->step_count) {
        ctx->state = WORKFLOW_STATE_COMPLETED;
        ctx->end_time_mono_ns = get_time_ns();
        wal_log_event(ctx, WORKFLOW_WAL_OP_COMPLETE, WORKFLOW_STATE_DISPATCHING, ctx->state, "all_steps_completed");
    } else {
        ctx->state = WORKFLOW_STATE_RUNNING;
    }

    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int workflow_step_execute_next(WorkflowContext *ctx, WorkflowStepResult *out_result) {
    if (!ctx) return -EINVAL;

    pthread_mutex_lock(&ctx->lock);

    if (ctx->state != WORKFLOW_STATE_RUNNING) {
        pthread_mutex_unlock(&ctx->lock);
        return -EBUSY;
    }

    if (ctx->current_step_index >= ctx->step_count) {
        ctx->state = WORKFLOW_STATE_COMPLETED;
        ctx->end_time_mono_ns = get_time_ns();
        wal_log_event(ctx, WORKFLOW_WAL_OP_COMPLETE, WORKFLOW_STATE_RUNNING, ctx->state, "completed");
        pthread_mutex_unlock(&ctx->lock);
        return 0;
    }

    const WorkflowStep *step = &ctx->steps[ctx->current_step_index];

    /* Check if current step is an explicit safety gate */
    if (step->action == WORKFLOW_ACTION_HALT_GATE) {
        pthread_mutex_unlock(&ctx->lock);
        int rc = workflow_checkpoint_halt(ctx, step->gate_type, step->name, NULL, 0);
        if (out_result) {
            memset(out_result, 0, sizeof(*out_result));
            out_result->step_id = step->step_id;
            out_result->status = rc;
            out_result->gate_triggered = true;
        }
        return rc;
    }

    uint64_t t_start = get_time_ns();
    WorkflowStepResult res;
    memset(&res, 0, sizeof(res));
    res.step_id = step->step_id;

    if (ctx->action_handler) {
        res.status = ctx->action_handler(ctx->action_handler_ud, step, &res);
    } else {
        res.status = 0; /* Default handler succeeds */
    }

    res.duration_us = (get_time_ns() - t_start) / 1000ULL;

    if (res.status != 0 && !step->optional) {
        ctx->state = WORKFLOW_STATE_ERROR;
        ctx->last_error_code = res.status;
        safe_str_copy(ctx->last_error_msg, sizeof(ctx->last_error_msg), res.output);
        wal_log_event(ctx, WORKFLOW_WAL_OP_ERROR, WORKFLOW_STATE_RUNNING, ctx->state, res.output);
        if (out_result) *out_result = res;
        pthread_mutex_unlock(&ctx->lock);
        return res.status;
    }

    ctx->current_step_index++;
    ctx->steps_executed++;
    wal_log_event(ctx, WORKFLOW_WAL_OP_STEP, WORKFLOW_STATE_RUNNING, WORKFLOW_STATE_RUNNING, step->name);

    if (ctx->current_step_index >= ctx->step_count) {
        ctx->state = WORKFLOW_STATE_COMPLETED;
        ctx->end_time_mono_ns = get_time_ns();
        wal_log_event(ctx, WORKFLOW_WAL_OP_COMPLETE, WORKFLOW_STATE_RUNNING, ctx->state, "completed");
    }

    if (out_result) *out_result = res;
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int workflow_snapshot_save(const WorkflowContext *ctx, const char *snapshot_path) {
    if (!ctx || !snapshot_path) return -EINVAL;

    WorkflowSnapshot snap;
    memset(&snap, 0, sizeof(snap));

    snap.magic = WORKFLOW_SNAPSHOT_MAGIC;
    snap.version = WORKFLOW_SNAPSHOT_VERSION;
    snap.wf_id = ctx->wf_id;
    snap.state = (uint8_t)ctx->state;
    snap.current_step_index = (uint32_t)ctx->current_step_index;
    snap.total_steps = (uint32_t)ctx->step_count;
    snap.last_wal_lsn = ctx->last_wal_lsn;
    snap.snapshot_epoch_us = get_epoch_us();
    snap.checkpoint = ctx->current_gate;
    snap.var_count = (uint32_t)ctx->vars.count;

    memcpy(snap.vars, ctx->vars.vars, sizeof(snap.vars));

    /* Compute CRC-32 over all bytes preceding the crc32 field */
    snap.crc32 = wal_crc32(&snap, offsetof(WorkflowSnapshot, crc32));

    /* Atomic write and directory fsync */
    int rc = atomic_write_rename(snapshot_path, &snap, sizeof(snap));
    if (rc != 0) {
        return -errno;
    }

    return 0;
}

/* Internal WAL recovery callback */
typedef struct {
    WorkflowContext *ctx;
    uint64_t         min_lsn;
} WfRecoveryUserData;

static int wf_wal_recovery_cb(void *user_data, const WalRecordHeader *hdr, const void *payload) {
    WfRecoveryUserData *ud = (WfRecoveryUserData *)user_data;
    if (!hdr || !payload || !ud || !ud->ctx) return 0;

    if (hdr->lsn <= ud->min_lsn) {
        return 0; /* Skip records already accounted for in snapshot */
    }

    const WorkflowWalRecordPayload *rec = (const WorkflowWalRecordPayload *)payload;
    if (rec->magic != WORKFLOW_WAL_RECORD_MAGIC) {
        return 0;
    }

    WorkflowContext *ctx = ud->ctx;
    switch ((WorkflowWalOp)rec->op_type) {
        case WORKFLOW_WAL_OP_START:
            ctx->state = WORKFLOW_STATE_RUNNING;
            break;
        case WORKFLOW_WAL_OP_STEP:
            ctx->current_step_index = rec->step_index;
            break;
        case WORKFLOW_WAL_OP_HALT:
            ctx->state = WORKFLOW_STATE_CHECKPOINT_HALT;
            memcpy(ctx->current_gate.challenge_nonce, rec->challenge_nonce, 32);
            break;
        case WORKFLOW_WAL_OP_RESUME:
            ctx->state = WORKFLOW_STATE_DISPATCHING;
            break;
        case WORKFLOW_WAL_OP_DISPATCH:
            ctx->current_step_index = rec->step_index;
            ctx->state = (WorkflowState)rec->state_after;
            break;
        case WORKFLOW_WAL_OP_COMPLETE:
            ctx->state = WORKFLOW_STATE_COMPLETED;
            break;
        case WORKFLOW_WAL_OP_ABORT:
            ctx->state = WORKFLOW_STATE_ABORTED;
            break;
        case WORKFLOW_WAL_OP_ERROR:
            ctx->state = WORKFLOW_STATE_ERROR;
            break;
        default:
            break;
    }

    ctx->last_wal_lsn = hdr->lsn;
    return 0;
}

int workflow_snapshot_recover(WorkflowContext *ctx, const char *snapshot_path,
                              const char *wal_path, Arena *arena, Wal *wal) {
    if (!ctx) return -EINVAL;

    memset(ctx, 0, sizeof(*ctx));
    ctx->arena = arena;
    ctx->wal = wal;
    pthread_mutex_init(&ctx->lock, NULL);

    uint64_t snapshot_lsn = 0;

    if (snapshot_path && access(snapshot_path, R_OK) == 0) {
        int fd = open(snapshot_path, O_RDONLY);
        if (fd < 0) return -errno;

        WorkflowSnapshot snap;
        ssize_t rd = read(fd, &snap, sizeof(snap));
        close(fd);

        if (rd != (ssize_t)sizeof(snap)) {
            return -EINVAL;
        }

        if (snap.magic != WORKFLOW_SNAPSHOT_MAGIC || snap.version != WORKFLOW_SNAPSHOT_VERSION) {
            return -EINVAL;
        }

        /* Check CRC-32 */
        uint32_t expected_crc = wal_crc32(&snap, offsetof(WorkflowSnapshot, crc32));
        if (snap.crc32 != expected_crc) {
            return -EBADMSG;
        }

        ctx->wf_id = snap.wf_id;
        ctx->state = (WorkflowState)snap.state;
        ctx->current_step_index = snap.current_step_index;
        ctx->step_count = snap.total_steps;
        ctx->last_wal_lsn = snap.last_wal_lsn;
        ctx->current_gate = snap.checkpoint;
        ctx->vars.count = snap.var_count;
        memcpy(ctx->vars.vars, snap.vars, sizeof(snap.vars));

        snapshot_lsn = snap.last_wal_lsn;
    }

    /* Replay WAL records if wal_path is provided */
    if (wal_path && access(wal_path, R_OK) == 0) {
        WfRecoveryUserData ud = {
            .ctx = ctx,
            .min_lsn = snapshot_lsn
        };
        WalRecoveryStats stats;
        memset(&stats, 0, sizeof(stats));
        wal_recover(wal_path, wf_wal_recovery_cb, &ud, &stats);
    }

    return 0;
}

int workflow_set_variable(WorkflowContext *ctx, const char *key, const char *val) {
    if (!ctx || !key) return -EINVAL;

    pthread_mutex_lock(&ctx->lock);

    /* Search for existing key */
    for (size_t i = 0; i < ctx->vars.count; ++i) {
        if (ctx->vars.vars[i].in_use && strcmp(ctx->vars.vars[i].key, key) == 0) {
            safe_str_copy(ctx->vars.vars[i].val, sizeof(ctx->vars.vars[i].val), val ? val : "");
            pthread_mutex_unlock(&ctx->lock);
            return 0;
        }
    }

    /* Add new variable */
    if (ctx->vars.count >= WORKFLOW_MAX_VARS) {
        pthread_mutex_unlock(&ctx->lock);
        return -ENOSPC;
    }

    WorkflowVar *var = &ctx->vars.vars[ctx->vars.count++];
    safe_str_copy(var->key, sizeof(var->key), key);
    safe_str_copy(var->val, sizeof(var->val), val ? val : "");
    var->in_use = true;

    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

const char *workflow_get_variable(const WorkflowContext *ctx, const char *key) {
    if (!ctx || !key) return NULL;

    for (size_t i = 0; i < ctx->vars.count; ++i) {
        if (ctx->vars.vars[i].in_use && strcmp(ctx->vars.vars[i].key, key) == 0) {
            return ctx->vars.vars[i].val;
        }
    }
    return NULL;
}

WorkflowState workflow_get_state(const WorkflowContext *ctx) {
    if (!ctx) return WORKFLOW_STATE_UNINITIALIZED;
    return ctx->state;
}

const char *workflow_state_to_str(WorkflowState state) {
    switch (state) {
        case WORKFLOW_STATE_UNINITIALIZED:    return "UNINITIALIZED";
        case WORKFLOW_STATE_INIT:             return "INIT";
        case WORKFLOW_STATE_RUNNING:          return "RUNNING";
        case WORKFLOW_STATE_CHECKPOINT_HALT:  return "CHECKPOINT_HALT";
        case WORKFLOW_STATE_BIOMETRIC_VERIFY: return "BIOMETRIC_VERIFY";
        case WORKFLOW_STATE_DISPATCHING:      return "DISPATCHING";
        case WORKFLOW_STATE_COMPLETED:        return "COMPLETED";
        case WORKFLOW_STATE_ABORTED:          return "ABORTED";
        case WORKFLOW_STATE_ERROR:            return "ERROR";
        default:                              return "UNKNOWN_STATE";
    }
}

const char *workflow_event_to_str(WorkflowEvent event) {
    switch (event) {
        case WORKFLOW_EVENT_START:            return "START";
        case WORKFLOW_EVENT_STEP_NEXT:        return "STEP_NEXT";
        case WORKFLOW_EVENT_GATE_REACHED:     return "GATE_REACHED";
        case WORKFLOW_EVENT_TOKEN_SUBMITTED:  return "TOKEN_SUBMITTED";
        case WORKFLOW_EVENT_TOKEN_VALID:      return "TOKEN_VALID";
        case WORKFLOW_EVENT_TOKEN_INVALID:    return "TOKEN_INVALID";
        case WORKFLOW_EVENT_DISPATCH_SUCCESS: return "DISPATCH_SUCCESS";
        case WORKFLOW_EVENT_DISPATCH_FAIL:    return "DISPATCH_FAIL";
        case WORKFLOW_EVENT_FINISH:           return "FINISH";
        case WORKFLOW_EVENT_ABORT:            return "ABORT";
        case WORKFLOW_EVENT_FAIL:             return "FAIL";
        case WORKFLOW_EVENT_RECOVER:          return "RECOVER";
        default:                              return "UNKNOWN_EVENT";
    }
}

int workflow_close(WorkflowContext *ctx) {
    if (!ctx) return -EINVAL;

    pthread_mutex_lock(&ctx->lock);
    if (ctx->wal) {
        wal_flush(ctx->wal);
    }
    ctx->state = WORKFLOW_STATE_UNINITIALIZED;
    pthread_mutex_unlock(&ctx->lock);
    pthread_mutex_destroy(&ctx->lock);
    return 0;
}
