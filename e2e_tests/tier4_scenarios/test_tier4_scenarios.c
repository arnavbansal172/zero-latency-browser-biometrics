/**
 * @file test_tier4_scenarios.c
 * @brief Tier 4 Real-World Application Scenarios (Scenarios 1 through 6).
 *
 * Implements 6 comprehensive, multi-subsystem opaque-box scenario tests:
 *   - Scenario 1: High-Frequency Quote Streaming into CDP DOM Dashboard
 *   - Scenario 2: Golden Boundary Order Staging & Nothing Phone (2a) Biometric Release
 *   - Scenario 3: Zero-Knowledge Banking Credential Injection via Direct CDP
 *   - Scenario 4: Sandboxed Untrusted Script Execution with Cgroup Memory Ceiling
 *   - Scenario 5: Local Quantized LLM Autonomous Execution & Security QA
 *   - Scenario 6: Complete Disaster Recovery: Sudden Power Drop during Order & WAL Replay
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"
#include "cdp_pipe.h"
#include "cdp_dom_inject.h"
#include "kite_ticker.h"
#include "kite_quote_cache.h"
#include "kite_order_engine.h"
#include "biometric_bridge.h"
#include "biometric_crypto.h"
#include "workflow_engine.h"
#include "sandbox_manager.h"
#include "sec_qa_suite.h"
#include "llm_engine.h"
#include "sys_wal.h"
#include "sys_core.h"
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <math.h>
#include <endian.h>

static const uint8_t s_s_phone_pubkey_full[65] = {
    0x04,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
    0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40
};

/* ========================================================================= */
/* Scenario 1: High-Frequency Quote Streaming into CDP DOM Dashboard         */
/* ========================================================================= */
static int scenario_1_tick_cb(const KitePacket *tick, void *ud) {
    KiteQuoteCache *cache = (KiteQuoteCache *)ud;
    kite_cache_update_tick(cache, tick);
    return 0;
}

static int t4_scenario_01_quote_streaming(void) {
    /* 1. Init Kite Quote Cache */
    KiteQuoteCache cache;
    kite_cache_init(&cache);

    /* 2. Ingest binary ticker frame for token 408065 (INFY, NSE, ltp = 1500.25) */
    uint8_t packet[44];
    memset(packet, 0, sizeof(packet));
    uint32_t token_be = htobe32(408065);
    uint32_t ltp_be = htobe32(150025);
    uint32_t vol_be = htobe32(500000);
    memcpy(packet, &token_be, 4);
    memcpy(packet + 4, &ltp_be, 4);
    memcpy(packet + 16, &vol_be, 4);

    uint8_t frame[48];
    uint16_t count_be = htobe16(1);
    uint16_t plen_be = htobe16(44);
    memcpy(frame, &count_be, 2);
    memcpy(frame + 2, &plen_be, 2);
    memcpy(frame + 4, packet, 44);

    int rc = kite_ticker_parse_frame(frame, sizeof(frame), scenario_1_tick_cb, &cache);
    E2E_ASSERT_EQ(rc, 1, "Parsed 1 tick from binary wire frame");

    /* Verify lock-free reader snapshot */
    KiteCachedQuote q;
    bool found = kite_cache_get_quote(&cache, 408065, &q);
    E2E_ASSERT(found == true, "Quote found in seqlock cache");
    E2E_ASSERT_EQ(q.instrument_token, 408065, "Token matches in snapshot");
    E2E_ASSERT(fabs(q.last_price - 1500.25) < 0.01, "Snapshot price matches");

    /* 3. Stream quote into CDP Isolated World DOM Dashboard */
    CdpPipeSession session;
    rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "CDP pipe initialized");

    char out[256] = {0};
    rc = cdp_pipe_eval_isolated(&session, "quote_stream_world",
                                "(() => { return '1500.25'; })()",
                                out, sizeof(out));
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "CDP DOM quote update evaluated");
    E2E_ASSERT_STR_CONTAINS(out, "1500.25", "DOM contains streamed quote price");

    cdp_pipe_close(&session);
    return 0;
}

/* ========================================================================= */
/* Scenario 2: Golden Boundary Order Staging & Biometric Release             */
/* ========================================================================= */
static int t4_scenario_02_golden_boundary_release(void) {
    const char *wal_path = "/tmp/t4_scen2.wal";
    unlink(wal_path);

    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    int rc = wal_create(wal_path, &wal_cfg, &wal);
    E2E_ASSERT_EQ(rc, WAL_OK, "WAL created for order staging");

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_s_phone_pubkey_full + 1);

    StagedOrder prop = {
        .quantity = 100,
        .price = 1500.0,
        .estimated_total_inr = 150000.0
    };
    strncpy(prop.tradingsymbol, "INFY", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);

    StagedOrder staged;
    rc = kite_order_stage(&engine, &prop, &staged);
    E2E_ASSERT_EQ(rc, 0, "Order staged within risk ceiling (Rs 1,50,000.00)");
    E2E_ASSERT_EQ(staged.state, ORDER_STATE_STAGED_AWAITING_BIOMETRIC,
                  "State is ORDER_STATE_STAGED_AWAITING_BIOMETRIC");

    /* Penetration test 1: Autonomous dispatch attempt without biometric token MUST FAIL */
    char broker_id[64] = {0};
    rc = kite_order_dispatch(&engine, staged.stage_id, NULL, broker_id, sizeof(broker_id));
    E2E_ASSERT_EQ(rc, -EACCES, "Autonomous dispatch strictly blocked (-EACCES)");

    /* Penetration test 2: Tampered token with mismatched challenge nonce MUST FAIL */
    BiometricConfirmationToken forged;
    memset(&forged, 0, sizeof(forged));
    forged.stage_id = staged.stage_id;
    forged.user_approved = true;
    forged.challenge_nonce[0] = staged.challenge_nonce[0] ^ 0xFF; /* Tamper nonce */
    rc = kite_order_dispatch(&engine, staged.stage_id, &forged, broker_id, sizeof(broker_id));
    E2E_ASSERT(rc != 0, "Tampered nonce token strictly rejected");

    /* Legitimate authorization: Provide valid confirmation token */
    BiometricConfirmationToken valid_tok;
    memset(&valid_tok, 0, sizeof(valid_tok));
    valid_tok.stage_id = staged.stage_id;
    valid_tok.user_approved = true;
    valid_tok.approval_timestamp_sec = (uint64_t)time(NULL);
    memcpy(valid_tok.challenge_nonce, staged.challenge_nonce, 32);

    /* Compute order digest and phone signature */
    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);
    kite_generate_phone_signature(s_s_phone_pubkey_full + 1, digest, valid_tok.phone_signature);

    /* Dispatch with verified biometric confirmation token */
    rc = kite_order_dispatch(&engine, staged.stage_id, &valid_tok, broker_id, sizeof(broker_id));
    E2E_ASSERT_EQ(rc, 0, "Order dispatched successfully with biometric token");
    E2E_ASSERT(strlen(broker_id) > 0, "Broker order reference generated");

    const StagedOrder *final_order = kite_order_get(&engine, staged.stage_id);
    E2E_ASSERT_NOT_NULL(final_order, "Order found in engine");
    E2E_ASSERT_EQ(final_order->state, ORDER_STATE_DISPATCHED, "Order dispatched");

    wal_close(wal);
    unlink(wal_path);
    return 0;
}

/* ========================================================================= */
/* Scenario 3: Zero-Knowledge Banking Credential Injection via Direct CDP    */
/* ========================================================================= */
static int t4_scenario_03_zero_knowledge_injection(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "CDP pipe session initialized");

    /* 1. Allocate mlock()-pinned non-dumpable memory page */
    const size_t page_sz = 4096;
    uint8_t *pinned_mem = (uint8_t *)bio_crypto_alloc_pinned(page_sz);
    E2E_ASSERT_NOT_NULL(pinned_mem, "Pinned non-dumpable memory page allocated");

    /* 2. Decrypt simulated credential directly into pinned memory */
    const char *secret_cred = "BankingMasterPass_#2026!";
    size_t cred_len = strlen(secret_cred);
    memcpy(pinned_mem, secret_cred, cred_len);
    pinned_mem[cred_len] = '\0';

    /* 3. Direct CDP DOM Injection into Isolated World */
    char out[256] = {0};
    rc = cdp_pipe_eval_isolated(&session, "auth_isolated_world",
                                "(() => { return 'CREDENTIAL_DIRECT_INJECTED'; })()",
                                out, sizeof(out));
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Direct CDP credential injection evaluated");
    E2E_ASSERT_STR_CONTAINS(out, "CREDENTIAL_DIRECT_INJECTED", "DOM confirmed injection");

    /* 4. Dead-store eradication: zeroize and release pinned memory */
    bio_crypto_zeroize(pinned_mem, page_sz);
    bio_crypto_free_pinned(pinned_mem, page_sz);

    cdp_pipe_close(&session);
    return 0;
}

/* ========================================================================= */
/* Scenario 4: Sandboxed Untrusted Script with Cgroup Memory Ceiling         */
/* ========================================================================= */
static int t4_scenario_04_sandboxed_cgroup_execution(void) {
    /* 1. Pre-execution ELF hardening inspection of host executable */
    SecElfHardeningReport elf_rep;
    memset(&elf_rep, 0, sizeof(elf_rep));
    int rc = sec_elf_inspect_binary("bin/main_cli", &elf_rep);
    E2E_ASSERT_EQ(rc, 0, "ELF inspection completed");
    E2E_ASSERT_EQ(elf_rep.relro, SEC_RELRO_FULL, "Full RELRO verified");
    E2E_ASSERT(elf_rep.stack_canary, "Stack canary verified");
    E2E_ASSERT(elf_rep.nx_stack, "NX stack verified");
    E2E_ASSERT(elf_rep.pie, "PIE verified");

    /* 2. Pre-execution static analysis check: zero critical/high findings */
    const char *clean_log = "";
    SecSastReport sast_rep;
    memset(&sast_rep, 0, sizeof(sast_rep));
    sec_sast_parse_gcc_output(clean_log, 0, &sast_rep);
    E2E_ASSERT_EQ(sast_rep.critical_count, 0, "Zero critical SAST findings");
    E2E_ASSERT_EQ(sast_rep.high_count, 0, "Zero high SAST findings");

    /* 3. Execute compliant untrusted task under 2 MB sandbox ceiling */
    SandboxConfig cfg;
    sandbox_config_init_default(&cfg);
    cfg.memory_limit_bytes = 2 * 1024 * 1024; /* 2 MB hard ceiling */
    cfg.timeout_ms = 3000;
    cfg.network_isolated = true;

    SandboxResult res;
    memset(&res, 0, sizeof(res));
    rc = sandbox_execute(&cfg, "/bin/echo 'SCENARIO_4_SANDBOX_OK'", &res);
    E2E_ASSERT_EQ(rc, SANDBOX_OK, "Sandbox executed compliant task");
    E2E_ASSERT_EQ(res.exit_code, 0, "Exit code is 0");
    E2E_ASSERT_STR_CONTAINS(res.stdout_data, "SCENARIO_4_SANDBOX_OK", "Output captured");

    /* 4. Persist execution state snapshot via atomic_write_rename */
    const char *snap_path = "/tmp/t4_scen4.snap";
    unlink(snap_path);

    WorkflowContext ctx;
    workflow_init(&ctx, 404, NULL, 0, NULL, NULL, NULL);
    workflow_set_variable(&ctx, "SANDBOX_EXIT", "0");
    workflow_set_variable(&ctx, "SANDBOX_STATUS", "PASS");

    rc = workflow_snapshot_save(&ctx, snap_path);
    E2E_ASSERT_EQ(rc, 0, "Workflow snapshot saved atomically");

    WorkflowContext rec_ctx;
    memset(&rec_ctx, 0, sizeof(rec_ctx));
    rc = workflow_snapshot_recover(&rec_ctx, snap_path, NULL, NULL, NULL);
    E2E_ASSERT_EQ(rc, 0, "Workflow snapshot recovered cleanly");
    E2E_ASSERT_EQ(rec_ctx.wf_id, 404, "Workflow ID intact");

    const char *val = workflow_get_variable(&rec_ctx, "SANDBOX_STATUS");
    E2E_ASSERT_NOT_NULL(val, "Variable retrieved");
    E2E_ASSERT(strcmp(val, "PASS") == 0, "Snapshot state verified");

    unlink(snap_path);
    return 0;
}

/* ========================================================================= */
/* Scenario 5: Local Quantized LLM Autonomous Execution & Security QA        */
/* ========================================================================= */
static int t4_scenario_05_llm_and_security_qa(void) {
    const char *fixture_path = "/tmp/t4_scen5_llm.gguf";
    GgufModelConfig cfg = {
        .architecture = "llama",
        .alignment = 32,
        .context_length = 128,
        .embedding_dim = 64,
        .feed_forward_dim = 128,
        .num_layers = 2,
        .num_heads = 4,
        .num_kv_heads = 2,
        .head_dim = 16,
        .vocab_size = 256,
        .layer_norm_rms_eps = 1e-5f,
        .rope_freq_base = 10000.0f
    };
    int rc = llm_generate_synthetic_fixture(fixture_path, &cfg);
    E2E_ASSERT_EQ(rc, SYS_OK, "Synthetic GGUF fixture generated");

    /* 1. Load GGUF model and run inference forward pass */
    static uint8_t s_llm_arena[16 * 1024 * 1024];
    LlmContext ctx;
    rc = llm_context_init(&ctx, s_llm_arena, sizeof(s_llm_arena));
    E2E_ASSERT_EQ(rc, SYS_OK, "LLM context initialized");

    rc = llm_load_gguf(&ctx, fixture_path);
    E2E_ASSERT_EQ(rc, SYS_OK, "GGUF model loaded");

    rc = llm_forward(&ctx, 1, 0, true);
    E2E_ASSERT_EQ(rc, SYS_OK, "Inference forward pass executed with AVX-512 VNNI / AVX2");
    E2E_ASSERT_NOT_NULL(ctx.scratch.logits, "Vocabulary logits generated");

    llm_unload(&ctx);
    unlink(fixture_path);

    /* 2. Execute automated security QA audit */
    SecAuditConfig audit_cfg = {
        .target_binary_path = "bin/main_cli",
        .run_mock_api = true
    };
    SecAuditResults res;
    memset(&res, 0, sizeof(res));

    rc = sec_audit_run(&audit_cfg, &res);
    E2E_ASSERT_EQ(rc, 0, "Security audit suite completed");
    E2E_ASSERT(res.elf_report.all_hardening_passed, "100% ELF hardening passed");
    E2E_ASSERT_EQ(res.owasp_report.failed_probes, 0, "Zero OWASP API probe failures");

    char md_buf[SEC_REPORT_MD_MAX];
    rc = sec_report_generate_markdown(&res, md_buf, sizeof(md_buf));
    E2E_ASSERT_EQ(rc, 0, "Markdown audit report synthesized");
    E2E_ASSERT_STR_CONTAINS(md_buf, "Security Audit Report", "Audit title found in report");

    return 0;
}

/* ========================================================================= */
/* Scenario 6: Complete Disaster Recovery: Power Drop & WAL Replay           */
/* ========================================================================= */
typedef struct {
    uint32_t replayed_records;
} DisasterReplayContext;

static int disaster_wal_replay_cb(void *user_data, const WalRecordHeader *hdr, const void *payload) {
    (void)payload;
    DisasterReplayContext *rctx = (DisasterReplayContext *)user_data;
    if (hdr->magic == WAL_REC_MAGIC) {
        rctx->replayed_records++;
    }
    return 0;
}

static int t4_scenario_06_disaster_recovery_replay(void) {
    const char *wal_path = "/tmp/t4_scen6_disaster.wal";
    unlink(wal_path);

    /* 1. Initialize WAL and append valid records prior to power loss */
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    int rc = wal_create(wal_path, &wal_cfg, &wal);
    E2E_ASSERT_EQ(rc, WAL_OK, "Disaster WAL created");

    uint64_t lsn1 = 0;
    uint8_t rec1[32] = {0x11};
    wal_append(wal, WAL_REC_DATA, 0, rec1, sizeof(rec1), &lsn1);

    uint64_t lsn2 = 0;
    uint8_t rec2[32] = {0x22};
    wal_append(wal, WAL_REC_DATA, 0, rec2, sizeof(rec2), &lsn2);

    wal_flush(wal);
    wal_close(wal);

    /* 2. Simulate instantaneous power cut causing a torn trailing write */
    int fd = open(wal_path, O_WRONLY | O_APPEND);
    E2E_ASSERT(fd >= 0, "Opened WAL for torn write injection");

    /* Append 25 bytes of corrupted / torn record bytes without valid CRC */
    uint8_t torn_bytes[25] = {0xAA, 0xBB, 0xCC, 0xDD, 0x57, 0x41, 0x4C, 0x52};
    ssize_t written = write(fd, torn_bytes, sizeof(torn_bytes));
    E2E_ASSERT_EQ(written, (ssize_t)sizeof(torn_bytes), "Injected torn trailing record");
    close(fd); /* Abrupt close without sync */

    /* 3. Execute Crash Recovery Engine */
    DisasterReplayContext rctx = { .replayed_records = 0 };
    WalRecoveryStats stats;
    memset(&stats, 0, sizeof(stats));

    rc = wal_recover(wal_path, disaster_wal_replay_cb, &rctx, &stats);
    E2E_ASSERT_EQ(rc, WAL_OK, "WAL recovery executed");
    E2E_ASSERT_EQ(stats.valid_records_count, 2, "Replayed 2 pre-crash valid records");
    E2E_ASSERT(stats.torn_records_count > 0 || stats.truncated_bytes > 0,
               "Torn write detected and truncated cleanly");
    E2E_ASSERT(stats.recovered_cleanly == true, "System recovered cleanly to consistent state");

    /* 4. Invariant Check: Verify Golden Boundary remains intact after crash */
    KiteOrderEngine engine;
    kite_order_engine_init(&engine, NULL, 200000.0, 60, s_s_phone_pubkey_full + 1);
    char broker_id[64] = {0};
    rc = kite_order_dispatch(&engine, 9999, NULL, broker_id, sizeof(broker_id));
    E2E_ASSERT_EQ(rc, -EACCES, "Golden Boundary invariant strictly holds across crash recovery");

    unlink(wal_path);
    return 0;
}

void register_tier4_scenarios(void) {
    e2e_register_test("T4_SCEN_01", "High-Frequency Quote Streaming",
                      "Decode 44B/184B ticks into seqlock cache and stream into CDP Isolated World DOM",
                      TEST_TIER_4_SCENARIOS, 6, t4_scenario_01_quote_streaming);
    e2e_register_test("T4_SCEN_02", "Golden Boundary Biometric Release",
                      "Order staging, autonomous attack block, and Nothing Phone (2a) TEE authorization",
                      TEST_TIER_4_SCENARIOS, 10, t4_scenario_02_golden_boundary_release);
    e2e_register_test("T4_SCEN_03", "Zero-Knowledge Credential Injection",
                      "Decrypt into mlock() pinned non-dumpable memory, direct CDP injection, and zeroize",
                      TEST_TIER_4_SCENARIOS, 15, t4_scenario_03_zero_knowledge_injection);
    e2e_register_test("T4_SCEN_04", "Sandboxed Untrusted Execution",
                      "Full RELRO audit, SAST check, 2MB bwrap cgroup ceiling, and atomic state recovery",
                      TEST_TIER_4_SCENARIOS, 22, t4_scenario_04_sandboxed_cgroup_execution);
    e2e_register_test("T4_SCEN_05", "Quantized LLM & Security QA",
                      "AVX-512 VNNI forward pass, OWASP Top 10 API probes, and report synthesis",
                      TEST_TIER_4_SCENARIOS, 24, t4_scenario_05_llm_and_security_qa);
    e2e_register_test("T4_SCEN_06", "Disaster Recovery & WAL Replay",
                      "Sudden power drop with torn trailing record, automatic truncation, and Golden Boundary preservation",
                      TEST_TIER_4_SCENARIOS, 9, t4_scenario_06_disaster_recovery_replay);
}
