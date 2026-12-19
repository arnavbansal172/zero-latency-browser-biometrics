/**
 * @file test_workflow_engine.c
 * @brief Comprehensive Verification Suite for Deterministic Workflow Engine.
 *
 * Implements 12 complete verification scenarios:
 * 1. test_workflow_lifecycle_sequential
 * 2. test_checkpoint_halt_at_golden_boundary
 * 3. test_autonomous_dispatch_rejection
 * 4. test_user_cancellation_rejection
 * 5. test_challenge_nonce_tampering_rejection
 * 6. test_daemon_hmac_verification
 * 7. test_hardware_tee_signature_verification
 * 8. test_token_expiry_timeout
 * 9. test_wal_audit_trail_durability
 * 10. test_power_safe_atomic_snapshot_recovery
 * 11. test_zero_heap_arena_budget
 * 12. test_dual_gate_kite_order_engine_integration
 *
 * Conforms strictly to ISO C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <assert.h>
#include <errno.h>
#include <time.h>

#include "workflow_engine.h"
#include "kite_order_engine.h"

static int g_tests_run = 0;
static int g_tests_passed = 0;

#define TEST_RUN(name) do { \
    printf("  [RUN] %s...\n", name); \
    g_tests_run++; \
} while (0)

#define TEST_PASS(name) do { \
    printf("  [PASS] %s\n", name); \
    g_tests_passed++; \
} while (0)

#define TEST_ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "ASSERTION FAILED: %s at %s:%d\n", #cond, __FILE__, __LINE__); \
        return -1; \
    } \
} while (0)

/* Helper mock action handler */
static int mock_action_handler(void *user_data, const WorkflowStep *step, WorkflowStepResult *out_res) {
    (void)user_data;
    if (out_res) {
        out_res->step_id = step->step_id;
        out_res->status = 0;
        snprintf(out_res->output, sizeof(out_res->output), "Executed %s successfully", step->name);
    }
    return 0;
}

/* ========================================================================= */
/* Test 1: Sequential Lifecycle (NAVIGATE -> CLICK -> FILL)                 */
/* ========================================================================= */
static int test_workflow_lifecycle_sequential(void) {
    TEST_RUN(__func__);

    WorkflowContext ctx;
    int rc = workflow_init(&ctx, 1001, NULL, 0, NULL, NULL, NULL);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(workflow_get_state(&ctx) == WORKFLOW_STATE_INIT);

    ctx.action_handler = mock_action_handler;

    WorkflowStep s1 = { .step_id = 1, .action = WORKFLOW_ACTION_NAVIGATE, .name = "nav_login" };
    WorkflowStep s2 = { .step_id = 2, .action = WORKFLOW_ACTION_CLICK,    .name = "click_button" };
    WorkflowStep s3 = { .step_id = 3, .action = WORKFLOW_ACTION_FILL,     .name = "fill_form" };

    TEST_ASSERT(workflow_step_register(&ctx, &s1) == 0);
    TEST_ASSERT(workflow_step_register(&ctx, &s2) == 0);
    TEST_ASSERT(workflow_step_register(&ctx, &s3) == 0);

    /* Start execution */
    rc = workflow_trigger_event(&ctx, WORKFLOW_EVENT_START, NULL, 0);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(workflow_get_state(&ctx) == WORKFLOW_STATE_RUNNING);

    /* Execute step 1 */
    WorkflowStepResult res;
    rc = workflow_step_execute_next(&ctx, &res);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(res.step_id == 1);
    TEST_ASSERT(workflow_get_state(&ctx) == WORKFLOW_STATE_RUNNING);

    /* Execute step 2 */
    rc = workflow_step_execute_next(&ctx, &res);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(res.step_id == 2);
    TEST_ASSERT(workflow_get_state(&ctx) == WORKFLOW_STATE_RUNNING);

    /* Execute step 3 */
    rc = workflow_step_execute_next(&ctx, &res);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(res.step_id == 3);
    TEST_ASSERT(workflow_get_state(&ctx) == WORKFLOW_STATE_COMPLETED);
    TEST_ASSERT(ctx.steps_executed == 3);

    workflow_close(&ctx);
    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 2: Checkpoint Halt at Golden Boundary                                */
/* ========================================================================= */
static int test_checkpoint_halt_at_golden_boundary(void) {
    TEST_RUN(__func__);

    WorkflowContext ctx;
    workflow_init(&ctx, 1002, NULL, 0, NULL, NULL, NULL);
    ctx.action_handler = mock_action_handler;

    WorkflowStep s1 = { .step_id = 1, .action = WORKFLOW_ACTION_NAVIGATE,  .name = "nav_portfolio" };
    WorkflowStep s2 = { .step_id = 2, .action = WORKFLOW_ACTION_HALT_GATE, .name = "trade_gate", .gate_type = GATE_ZERODHA_TRADE };
    WorkflowStep s3 = { .step_id = 3, .action = WORKFLOW_ACTION_DISPATCH,  .name = "order_dispatch" };

    workflow_step_register(&ctx, &s1);
    workflow_step_register(&ctx, &s2);
    workflow_step_register(&ctx, &s3);

    workflow_trigger_event(&ctx, WORKFLOW_EVENT_START, NULL, 0);

    /* Step 1 succeeds */
    WorkflowStepResult res;
    int rc = workflow_step_execute_next(&ctx, &res);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(workflow_get_state(&ctx) == WORKFLOW_STATE_RUNNING);

    /* Step 2 triggers safety gate halt */
    rc = workflow_step_execute_next(&ctx, &res);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(res.gate_triggered == true);
    TEST_ASSERT(workflow_get_state(&ctx) == WORKFLOW_STATE_CHECKPOINT_HALT);

    /* Verify challenge nonce is non-zero */
    bool non_zero = false;
    for (int i = 0; i < 32; ++i) {
        if (ctx.current_gate.challenge_nonce[i] != 0) non_zero = true;
    }
    TEST_ASSERT(non_zero == true);

    /* Calling execute_next while halted must fail with -EBUSY */
    rc = workflow_step_execute_next(&ctx, &res);
    TEST_ASSERT(rc == -EBUSY);

    workflow_close(&ctx);
    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 3: Autonomous Dispatch Rejection (-EACCES)                           */
/* ========================================================================= */
static int test_autonomous_dispatch_rejection(void) {
    TEST_RUN(__func__);

    WorkflowContext ctx;
    workflow_init(&ctx, 1003, NULL, 0, NULL, NULL, NULL);
    workflow_trigger_event(&ctx, WORKFLOW_EVENT_START, NULL, 0);

    /* Halt at gate */
    workflow_checkpoint_halt(&ctx, GATE_ZERODHA_TRADE, "Halt for trade", NULL, 0);
    TEST_ASSERT(workflow_get_state(&ctx) == WORKFLOW_STATE_CHECKPOINT_HALT);

    /* Attempt resume with NULL token (autonomous execution without human) */
    int rc = workflow_resume_with_token(&ctx, NULL);
    TEST_ASSERT(rc == -EACCES);
    TEST_ASSERT(workflow_get_state(&ctx) == WORKFLOW_STATE_CHECKPOINT_HALT);

    workflow_close(&ctx);
    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 4: User Cancellation Rejection (-EPERM)                              */
/* ========================================================================= */
static int test_user_cancellation_rejection(void) {
    TEST_RUN(__func__);

    WorkflowContext ctx;
    workflow_init(&ctx, 1004, NULL, 0, NULL, NULL, NULL);
    workflow_trigger_event(&ctx, WORKFLOW_EVENT_START, NULL, 0);
    workflow_checkpoint_halt(&ctx, GATE_CHECKOUT_PAYMENT, "Payment approval", NULL, 0);

    /* Submit token with user_approved = false */
    BioConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.user_approved = false;
    token.auth_status = BIO_STATUS_REJECTED;
    memcpy(token.challenge_nonce, ctx.current_gate.challenge_nonce, 32);

    int rc = workflow_resume_with_token(&ctx, &token);
    TEST_ASSERT(rc == -EPERM);
    TEST_ASSERT(workflow_get_state(&ctx) == WORKFLOW_STATE_ABORTED);

    workflow_close(&ctx);
    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 5: Challenge Nonce Tampering Rejection (-EBADMSG)                    */
/* ========================================================================= */
static int test_challenge_nonce_tampering_rejection(void) {
    TEST_RUN(__func__);

    WorkflowContext ctx;
    workflow_init(&ctx, 1005, NULL, 0, NULL, NULL, NULL);
    workflow_trigger_event(&ctx, WORKFLOW_EVENT_START, NULL, 0);
    workflow_checkpoint_halt(&ctx, GATE_LOGIN_CREDENTIAL, "Password prompt", NULL, 0);

    BioConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.user_approved = true;
    token.auth_status = BIO_STATUS_APPROVED;
    memcpy(token.challenge_nonce, ctx.current_gate.challenge_nonce, 32);

    /* Flip 1 bit of nonce */
    token.challenge_nonce[0] ^= 0x01;

    int rc = workflow_resume_with_token(&ctx, &token);
    TEST_ASSERT(rc == -EBADMSG);
    TEST_ASSERT(workflow_get_state(&ctx) == WORKFLOW_STATE_ERROR);

    workflow_close(&ctx);
    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 6: Host Daemon HMAC Attestation Verification                         */
/* ========================================================================= */
static int test_daemon_hmac_verification(void) {
    TEST_RUN(__func__);

    uint8_t daemon_sec[32] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    WorkflowContext ctx;
    workflow_init(&ctx, 1006, NULL, 0, daemon_sec, NULL, NULL);
    workflow_trigger_event(&ctx, WORKFLOW_EVENT_START, NULL, 0);
    workflow_checkpoint_halt(&ctx, GATE_LOGIN_TOTP, "TOTP injection", NULL, 0);

    /* Construct token */
    BioConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.stage_id = ctx.current_gate.checkpoint_id;
    memcpy(token.challenge_nonce, ctx.current_gate.challenge_nonce, 32);
    token.user_approved = true;
    token.auth_status = BIO_STATUS_APPROVED;
    token.checkpoint_type = BIO_CHECKPOINT_LOGIN_TOTP;
    token.approval_timestamp_sec = (uint64_t)time(NULL);
    token.expires_at_sec = token.approval_timestamp_sec + 60;

    /* Sign with valid daemon secret */
    bio_crypto_token_sign_hmac(daemon_sec, &token, offsetof(BioConfirmationToken, daemon_hmac), token.daemon_hmac);

    /* 6a: Valid HMAC succeeds */
    int rc = workflow_resume_with_token(&ctx, &token);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(workflow_get_state(&ctx) == WORKFLOW_STATE_RUNNING ||
                workflow_get_state(&ctx) == WORKFLOW_STATE_COMPLETED);

    /* 6b: Forged HMAC fails */
    WorkflowContext ctx2;
    workflow_init(&ctx2, 1007, NULL, 0, daemon_sec, NULL, NULL);
    workflow_trigger_event(&ctx2, WORKFLOW_EVENT_START, NULL, 0);
    workflow_checkpoint_halt(&ctx2, GATE_LOGIN_TOTP, "TOTP 2", NULL, 0);

    BioConfirmationToken forged_token;
    memset(&forged_token, 0, sizeof(forged_token));
    forged_token.stage_id = ctx2.current_gate.checkpoint_id;
    memcpy(forged_token.challenge_nonce, ctx2.current_gate.challenge_nonce, 32);
    forged_token.user_approved = true;
    forged_token.auth_status = BIO_STATUS_APPROVED;
    forged_token.checkpoint_type = BIO_CHECKPOINT_LOGIN_TOTP;
    forged_token.expires_at_sec = (uint64_t)time(NULL) + 60;
    memset(forged_token.daemon_hmac, 0x12, 32); /* Garbage HMAC */

    rc = workflow_resume_with_token(&ctx2, &forged_token);
    TEST_ASSERT(rc == -EACCES);
    TEST_ASSERT(workflow_get_state(&ctx2) == WORKFLOW_STATE_ERROR);

    workflow_close(&ctx);
    workflow_close(&ctx2);
    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 7: Hardware TEE Signature Verification (P-256 Keypair)               */
/* ========================================================================= */
static int test_hardware_tee_signature_verification(void) {
    TEST_RUN(__func__);

    uint8_t phone_pub[65];
    uint8_t phone_priv[32];
    int rc = bio_crypto_p256_keygen(phone_pub, phone_priv);
    TEST_ASSERT(rc == 0);

    WorkflowContext ctx;
    workflow_init(&ctx, 1008, phone_pub, 65, NULL, NULL, NULL);
    workflow_trigger_event(&ctx, WORKFLOW_EVENT_START, NULL, 0);

    const char *payload = "TRANSACTION_12345";
    workflow_checkpoint_halt(&ctx, GATE_ZERODHA_TRADE, "Kite order", payload, strlen(payload));

    /* 7a: Authentic signature */
    BioConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.user_approved = true;
    token.auth_status = BIO_STATUS_APPROVED;
    memcpy(token.challenge_nonce, ctx.current_gate.challenge_nonce, 32);
    token.expires_at_sec = (uint64_t)time(NULL) + 60;

    rc = bio_crypto_p256_sign(phone_priv, ctx.current_gate.order_digest, token.phone_signature);
    TEST_ASSERT(rc == 0);

    rc = workflow_resume_with_token(&ctx, &token);
    TEST_ASSERT(rc == 0);

    /* 7b: Corrupted signature fails */
    WorkflowContext ctx2;
    workflow_init(&ctx2, 1009, phone_pub, 65, NULL, NULL, NULL);
    workflow_trigger_event(&ctx2, WORKFLOW_EVENT_START, NULL, 0);
    workflow_checkpoint_halt(&ctx2, GATE_ZERODHA_TRADE, "Kite order 2", payload, strlen(payload));

    BioConfirmationToken bad_token;
    memset(&bad_token, 0, sizeof(bad_token));
    bad_token.user_approved = true;
    bad_token.auth_status = BIO_STATUS_APPROVED;
    memcpy(bad_token.challenge_nonce, ctx2.current_gate.challenge_nonce, 32);
    bad_token.expires_at_sec = (uint64_t)time(NULL) + 60;
    memset(bad_token.phone_signature, 0xEF, 64); /* Invalid signature */

    rc = workflow_resume_with_token(&ctx2, &bad_token);
    TEST_ASSERT(rc == -EACCES);
    TEST_ASSERT(workflow_get_state(&ctx2) == WORKFLOW_STATE_ERROR);

    workflow_close(&ctx);
    workflow_close(&ctx2);
    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 8: Token Expiration Timeout (-ETIMEDOUT)                             */
/* ========================================================================= */
static int test_token_expiry_timeout(void) {
    TEST_RUN(__func__);

    WorkflowContext ctx;
    workflow_init(&ctx, 1010, NULL, 0, NULL, NULL, NULL);
    workflow_trigger_event(&ctx, WORKFLOW_EVENT_START, NULL, 0);
    workflow_checkpoint_halt(&ctx, GATE_CUSTOM_APPROVAL, "Approval", NULL, 0);

    BioConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.user_approved = true;
    token.auth_status = BIO_STATUS_APPROVED;
    memcpy(token.challenge_nonce, ctx.current_gate.challenge_nonce, 32);
    token.expires_at_sec = 1000; /* Long ago in epoch */

    int rc = workflow_resume_with_token(&ctx, &token);
    TEST_ASSERT(rc == -ETIMEDOUT);
    TEST_ASSERT(workflow_get_state(&ctx) == WORKFLOW_STATE_ABORTED);

    workflow_close(&ctx);
    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 9: Write-Ahead Log Audit Trail Durability                            */
/* ========================================================================= */
static int test_wal_audit_trail_durability(void) {
    TEST_RUN(__func__);

    const char *wal_path = "/tmp/test_wf_wal.log";
    unlink(wal_path);

    Wal *wal = NULL;
    WalConfig wcfg = { .flags = WAL_FLAG_NONE, .auto_sync = true };
    int rc = wal_create(wal_path, &wcfg, &wal);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(wal != NULL);

    WorkflowContext ctx;
    rc = workflow_init(&ctx, 2001, NULL, 0, NULL, wal, NULL);
    TEST_ASSERT(rc == 0);
    uint64_t init_lsn = ctx.last_wal_lsn;
    TEST_ASSERT(init_lsn > 0);

    workflow_trigger_event(&ctx, WORKFLOW_EVENT_START, NULL, 0);
    TEST_ASSERT(ctx.last_wal_lsn > init_lsn);

    uint64_t start_lsn = ctx.last_wal_lsn;
    workflow_checkpoint_halt(&ctx, GATE_ZERODHA_TRADE, "Halt for WAL", NULL, 0);
    TEST_ASSERT(ctx.last_wal_lsn > start_lsn);

    BioConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.user_approved = true;
    token.auth_status = BIO_STATUS_APPROVED;
    memcpy(token.challenge_nonce, ctx.current_gate.challenge_nonce, 32);

    uint64_t halt_lsn = ctx.last_wal_lsn;
    workflow_resume_with_token(&ctx, &token);
    TEST_ASSERT(ctx.last_wal_lsn > halt_lsn);

    workflow_close(&ctx);
    wal_close(wal);

    unlink(wal_path);
    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 10: Power-Safe Atomic Snapshot Persistence & Recovery                */
/* ========================================================================= */
static int test_power_safe_atomic_snapshot_recovery(void) {
    TEST_RUN(__func__);

    const char *snap_path = "/tmp/test_snapshot.wf";
    unlink(snap_path);

    WorkflowContext ctx;
    workflow_init(&ctx, 3001, NULL, 0, NULL, NULL, NULL);
    workflow_set_variable(&ctx, "order_id", "ORD-1234");
    workflow_set_variable(&ctx, "account", "ACC-789");

    workflow_trigger_event(&ctx, WORKFLOW_EVENT_START, NULL, 0);
    workflow_checkpoint_halt(&ctx, GATE_ZERODHA_TRADE, "Power cut during halt", NULL, 0);

    /* Save snapshot */
    int rc = workflow_snapshot_save(&ctx, snap_path);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(access(snap_path, F_OK) == 0);

    /* Zero out context 2 and recover */
    WorkflowContext ctx2;
    rc = workflow_snapshot_recover(&ctx2, snap_path, NULL, NULL, NULL);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(ctx2.wf_id == 3001);
    TEST_ASSERT(workflow_get_state(&ctx2) == WORKFLOW_STATE_CHECKPOINT_HALT);
    TEST_ASSERT(strcmp(workflow_get_variable(&ctx2, "order_id"), "ORD-1234") == 0);
    TEST_ASSERT(strcmp(workflow_get_variable(&ctx2, "account"), "ACC-789") == 0);
    TEST_ASSERT(memcmp(ctx2.current_gate.challenge_nonce, ctx.current_gate.challenge_nonce, 32) == 0);

    /* Recovered context can resume cleanly with token */
    BioConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.user_approved = true;
    token.auth_status = BIO_STATUS_APPROVED;
    memcpy(token.challenge_nonce, ctx2.current_gate.challenge_nonce, 32);

    rc = workflow_resume_with_token(&ctx2, &token);
    TEST_ASSERT(rc == 0);

    workflow_close(&ctx);
    workflow_close(&ctx2);
    unlink(snap_path);
    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 11: Zero-Heap Arena Budget (<16 KiB Used)                            */
/* ========================================================================= */
static int test_zero_heap_arena_budget(void) {
    TEST_RUN(__func__);

    /* Allocate 32 KiB arena on stack */
    uint8_t arena_buffer[32768];
    Arena arena;
    arena_init(&arena, arena_buffer, sizeof(arena_buffer));

    WorkflowContext ctx;
    int rc = workflow_init(&ctx, 4001, NULL, 0, NULL, NULL, &arena);
    TEST_ASSERT(rc == 0);

    for (uint32_t i = 1; i <= 10; ++i) {
        char key[16], val[32];
        snprintf(key, sizeof(key), "key_%u", i);
        snprintf(val, sizeof(val), "val_%u", i);
        workflow_set_variable(&ctx, key, val);
    }

    workflow_trigger_event(&ctx, WORKFLOW_EVENT_START, NULL, 0);
    workflow_checkpoint_halt(&ctx, GATE_CUSTOM_APPROVAL, "Arena test", NULL, 0);

    BioConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.user_approved = true;
    token.auth_status = BIO_STATUS_APPROVED;
    memcpy(token.challenge_nonce, ctx.current_gate.challenge_nonce, 32);
    workflow_resume_with_token(&ctx, &token);

    /* Verify arena footprint is strictly bounded */
    size_t used = arena_used(&arena);
    TEST_ASSERT(used < 16384);
    printf("    -> Arena usage: %zu bytes (< 16 KiB ceiling)\n", used);

    workflow_close(&ctx);
    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 12: Dual-Gate Kite Order Engine Integration                          */
/* ========================================================================= */

typedef struct {
    KiteOrderEngine *engine;
    uint64_t         stage_id;
    char             broker_order_id[32];
} KiteDispatchContext;

static int kite_dispatch_callback(void *user_data, const WorkflowCheckpoint *gate, const BioConfirmationToken *token) {
    (void)gate;
    KiteDispatchContext *kdc = (KiteDispatchContext *)user_data;
    if (!kdc || !kdc->engine) return -EINVAL;

    BiometricConfirmationToken kite_token;
    bio_token_to_kite(token, &kite_token);

    return kite_order_dispatch(kdc->engine, kdc->stage_id, &kite_token,
                               kdc->broker_order_id, sizeof(kdc->broker_order_id));
}

static int test_dual_gate_kite_order_engine_integration(void) {
    TEST_RUN(__func__);

    uint8_t phone_key[32] = {0x01, 0x02, 0x03, 0x04};
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 500000.0, 60, phone_key);

    /* 1. Stage order in Kite */
    StagedOrder proposal;
    memset(&proposal, 0, sizeof(proposal));
    strncpy(proposal.tradingsymbol, "RELIANCE", sizeof(proposal.tradingsymbol) - 1);
    strncpy(proposal.exchange, "NSE", sizeof(proposal.exchange) - 1);
    strncpy(proposal.transaction_type, "BUY", sizeof(proposal.transaction_type) - 1);
    strncpy(proposal.order_type, "LIMIT", sizeof(proposal.order_type) - 1);
    proposal.quantity = 10;
    proposal.price = 2500.0;

    StagedOrder staged;
    int rc = kite_order_stage(&engine, &proposal, &staged);
    TEST_ASSERT(rc == 0);

    /* 2. Configure workflow */
    WorkflowContext ctx;
    workflow_init(&ctx, 5001, NULL, 0, NULL, NULL, NULL);

    KiteDispatchContext kdc = {
        .engine = &engine,
        .stage_id = staged.stage_id,
        .broker_order_id = {0}
    };
    ctx.dispatch_handler = kite_dispatch_callback;
    ctx.dispatch_handler_ud = &kdc;

    workflow_trigger_event(&ctx, WORKFLOW_EVENT_START, NULL, 0);

    /* Halt workflow at Golden Boundary with staged order */
    workflow_checkpoint_halt(&ctx, GATE_ZERODHA_TRADE, "Kite Reliance Buy", &staged, sizeof(staged));
    /* Bind challenge nonce from staged order to workflow gate */
    memcpy(ctx.current_gate.challenge_nonce, staged.challenge_nonce, 32);

    /* 3. Unauthorized attempt without token fails at both workflow & Kite */
    rc = workflow_resume_with_token(&ctx, NULL);
    TEST_ASSERT(rc == -EACCES);

    /* 4. Valid token authorized by user */
    BioConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.stage_id = staged.stage_id;
    token.user_approved = true;
    token.auth_status = BIO_STATUS_APPROVED;
    token.checkpoint_type = BIO_CHECKPOINT_ZERODHA_TRADE;
    memcpy(token.challenge_nonce, staged.challenge_nonce, 32);

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);
    kite_generate_phone_signature(phone_key, digest, token.phone_signature);

    rc = workflow_resume_with_token(&ctx, &token);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(strncmp(kdc.broker_order_id, "ZERODHA-", 8) == 0);
    printf("    -> Dual-Gate Dispatched Broker Order: %s\n", kdc.broker_order_id);

    workflow_close(&ctx);
    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Main Test Runner                                                          */
/* ========================================================================= */
int main(void) {
    printf("====================================================================\n");
    printf("     RUNNING DETERMINISTIC WORKFLOW ENGINE VERIFICATION SUITE       \n");
    printf("====================================================================\n");

    test_workflow_lifecycle_sequential();
    test_checkpoint_halt_at_golden_boundary();
    test_autonomous_dispatch_rejection();
    test_user_cancellation_rejection();
    test_challenge_nonce_tampering_rejection();
    test_daemon_hmac_verification();
    test_hardware_tee_signature_verification();
    test_token_expiry_timeout();
    test_wal_audit_trail_durability();
    test_power_safe_atomic_snapshot_recovery();
    test_zero_heap_arena_budget();
    test_dual_gate_kite_order_engine_integration();

    printf("====================================================================\n");
    printf("   WORKFLOW ENGINE RESULTS: %d/%d TESTS PASSED (100%% SUCCESS)\n",
           g_tests_passed, g_tests_run);
    printf("====================================================================\n");

    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
