/**
 * @file test_tier3_audit_pairs.c
 * @brief Tier 3 Pairwise Combinatorial Tests: Audit & System Integration Pairs (P32-P36).
 *
 * Implements 5 requirement-driven opaque-box cross-feature interaction tests:
 *   - P32: F28 SAST 19 MITRE CWE Scanner <-> F31 Security Audit Report Generator
 *   - P33: F29 ELF Binary Hardening Inspector <-> F31 Security Audit Report Generator
 *   - P34: F30 Dynamic OWASP Top 10 API Auditor <-> F31 Security Audit Report Generator
 *   - P35: F10 Golden Boundary Safety Gate <-> F20 Deterministic Workflow State Machine
 *   - P36: F01 Chromium Anonymous Pipe Engine <-> F20 Deterministic Workflow State Machine
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"
#include "sec_qa_suite.h"
#include "workflow_engine.h"
#include "cdp_pipe.h"
#include "cdp_dom_inject.h"
#include <unistd.h>
#include <string.h>

static int t3_p32_sast_and_report(void) {
    SecAuditResults res;
    memset(&res, 0, sizeof(res));

    /* Populate SAST report findings */
    const char *log =
        "src/main.c:45:10: warning: use after free [CWE-416] [-Wanalyzer-use-after-free]\n"
        "src/order.c:88:5: warning: double free [CWE-415] [-Wanalyzer-double-free]\n";
    int rc = sec_sast_parse_gcc_output(log, strlen(log), &res.sast_report);
    E2E_ASSERT_EQ(rc, 0, "SAST output parsed");

    char json_buf[SEC_REPORT_JSON_MAX];
    rc = sec_report_generate_json(&res, json_buf, sizeof(json_buf));
    E2E_ASSERT_EQ(rc, 0, "JSON report generated");
    E2E_ASSERT_STR_CONTAINS(json_buf, "416", "JSON contains CWE-416 finding");
    E2E_ASSERT_STR_CONTAINS(json_buf, "MEM30-C", "JSON contains CERT C rule MEM30-C");

    char md_buf[SEC_REPORT_MD_MAX];
    rc = sec_report_generate_markdown(&res, md_buf, sizeof(md_buf));
    E2E_ASSERT_EQ(rc, 0, "Markdown report generated");
    E2E_ASSERT_STR_CONTAINS(md_buf, "Security Audit Report", "Markdown title present");

    return 0;
}

static int t3_p33_elf_and_report(void) {
    SecAuditResults res;
    memset(&res, 0, sizeof(res));

    int rc = sec_elf_inspect_binary("bin/main_cli", &res.elf_report);
    E2E_ASSERT_EQ(rc, 0, "ELF binary inspected");
    E2E_ASSERT(res.elf_report.is_elf64, "Target is valid ELF64");

    char md_buf[SEC_REPORT_MD_MAX];
    rc = sec_report_generate_markdown(&res, md_buf, sizeof(md_buf));
    E2E_ASSERT_EQ(rc, 0, "Markdown report generated");
    E2E_ASSERT_STR_CONTAINS(md_buf, "Hardening", "Markdown contains binary hardening section");

    return 0;
}

static int t3_p34_owasp_and_report(void) {
    SecAuditConfig cfg = {
        .target_binary_path = "bin/main_cli",
        .run_mock_api = true
    };
    SecAuditResults res;
    memset(&res, 0, sizeof(res));

    int rc = sec_owasp_run_all_probes(&cfg, &res.owasp_report);
    E2E_ASSERT_EQ(rc, 0, "OWASP probes executed");
    E2E_ASSERT(res.owasp_report.total_probes > 0, "Probes evaluated");

    char json_buf[SEC_REPORT_JSON_MAX];
    rc = sec_report_generate_json(&res, json_buf, sizeof(json_buf));
    E2E_ASSERT_EQ(rc, 0, "JSON report generated");
    E2E_ASSERT_STR_CONTAINS(json_buf, "owasp_probes", "JSON contains owasp_probes key");

    return 0;
}

static int t3_p35_golden_boundary_and_workflow(void) {
    WorkflowContext ctx;
    int rc = workflow_init(&ctx, 3501, NULL, 0, NULL, NULL, NULL);
    E2E_ASSERT_EQ(rc, 0, "Workflow initialized");

    rc = workflow_trigger_event(&ctx, WORKFLOW_EVENT_START, NULL, 0);
    E2E_ASSERT_EQ(rc, 0, "Workflow started");

    /* Workflow encounters GATE_ZERODHA_TRADE */
    uint8_t order_bytes[32] = {0xAA};
    rc = workflow_checkpoint_halt(&ctx, GATE_ZERODHA_TRADE, "Confirm Zerodha Trade", order_bytes, sizeof(order_bytes));
    E2E_ASSERT_EQ(rc, 0, "Checkpoint halt succeeded");
    E2E_ASSERT_EQ(ctx.state, WORKFLOW_STATE_CHECKPOINT_HALT, "State is CHECKPOINT_HALT");

    /* Adversarial attempt: autonomous dispatch without biometric confirmation token */
    rc = workflow_resume_with_token(&ctx, NULL);
    E2E_ASSERT_EQ(rc, -EACCES, "Autonomous dispatch without token rejected with -EACCES");
    E2E_ASSERT_EQ(ctx.state, WORKFLOW_STATE_CHECKPOINT_HALT, "Workflow strictly remains at Golden Boundary halt");

    return 0;
}

static int t3_p36_cdp_pipe_and_workflow(void) {
    CdpPipeSession session;
    int rc = cdp_pipe_init(&session, NULL, "about:blank");
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "CDP pipe session opened for workflow");

    WorkflowContext ctx;
    workflow_init(&ctx, 3601, NULL, 0, NULL, NULL, NULL);

    char eval_out[256] = {0};
    rc = cdp_pipe_eval_isolated(&session, "wf_world", "1 + 1", eval_out, sizeof(eval_out));
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Workflow DOM evaluation executed over pipe");
    E2E_ASSERT_STR_CONTAINS(eval_out, "2", "Evaluation output is 2");

    rc = workflow_set_variable(&ctx, "CDP_STATUS", "ATTACHED");
    E2E_ASSERT_EQ(rc, 0, "Workflow variable recorded");

    const char *v = workflow_get_variable(&ctx, "CDP_STATUS");
    E2E_ASSERT_NOT_NULL(v, "Retrieved workflow variable");
    E2E_ASSERT(strcmp(v, "ATTACHED") == 0, "Variable matches");

    cdp_pipe_close(&session);
    return 0;
}

void register_tier3_audit_pairs(void) {
    e2e_register_test("T3_P32", "SAST & Security Report",
                      "GCC fanalyzer findings passed to structured report generator",
                      TEST_TIER_3_PAIRWISE, 28, t3_p32_sast_and_report);
    e2e_register_test("T3_P33", "ELF Hardening & Report",
                      "Binary inspection findings formatted into audit report",
                      TEST_TIER_3_PAIRWISE, 29, t3_p33_elf_and_report);
    e2e_register_test("T3_P34", "OWASP Probes & Report",
                      "Dynamic API audit probe findings formatted into audit report",
                      TEST_TIER_3_PAIRWISE, 30, t3_p34_owasp_and_report);
    e2e_register_test("T3_P35", "Golden Boundary & Workflow",
                      "Workflow encounters trade gate, halts at Golden Boundary, blocks autonomous call",
                      TEST_TIER_3_PAIRWISE, 10, t3_p35_golden_boundary_and_workflow);
    e2e_register_test("T3_P36", "CDP Pipe & Workflow",
                      "Workflow executes DOM evaluation and updates state over active CDP pipe",
                      TEST_TIER_3_PAIRWISE, 1, t3_p36_cdp_pipe_and_workflow);
}
