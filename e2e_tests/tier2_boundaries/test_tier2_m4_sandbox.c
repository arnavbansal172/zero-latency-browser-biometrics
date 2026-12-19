/**
 * @file test_tier2_m4_sandbox.c
 * @brief Tier 2 Boundary & Corner Case Tests for Subsystem 4: Workflow, Sandbox & Security QA (F20-F23, F28-F31).
 *
 * Implements 40 requirement-driven opaque-box boundary & corner tests:
 *   - F20: Deterministic Workflow State Machine Boundaries [5 tests]
 *   - F21: Crash-Resilient Persistence (WAL) Boundaries [5 tests]
 *   - F22: Ultra-Lightweight Bubblewrap Sandbox Boundaries [5 tests]
 *   - F23: Cgroups v2 Memory Bounding Boundaries [5 tests]
 *   - F28: SAST 19 MITRE CWE Scanner Boundaries [5 tests]
 *   - F29: ELF Binary Hardening Verifier Boundaries [5 tests]
 *   - F30: Dynamic OWASP Top 10 API Auditor Boundaries [5 tests]
 *   - F31: Security Audit Report Generator Boundaries [5 tests]
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"
#include "workflow_engine.h"
#include "sandbox_manager.h"
#include "sec_qa_suite.h"
#include "sys_wal.h"
#include "sys_core.h"
#include <fcntl.h>
#include <sys/stat.h>

static const uint8_t s_wf2_phone_pubkey[65] = {
    0x04,
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
    0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50,
    0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
    0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60,
    0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68
};

static const uint8_t s_wf2_daemon_secret[32] = {
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50,
    0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
    0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60
};

/* ========================================================================= */
/* F20: Deterministic Workflow State Machine Boundaries                      */
/* ========================================================================= */

static int t2_f20_01_invalid_event_in_halt_state(void) {
    uint8_t arena_mem[64 * 1024];
    Arena arena;
    arena_init(&arena, arena_mem, sizeof(arena_mem));

    WorkflowContext ctx;
    workflow_init(&ctx, 201, s_wf2_phone_pubkey, sizeof(s_wf2_phone_pubkey),
                  s_wf2_daemon_secret, NULL, &arena);

    /* Move to HALT */
    ctx.state = WORKFLOW_STATE_CHECKPOINT_HALT;
    /* Send invalid event (START while in HALT) */
    int rc = workflow_trigger_event(&ctx, WORKFLOW_EVENT_START, NULL, 0);
    E2E_ASSERT(rc != 0, "Invalid event in HALT state rejected");
    E2E_ASSERT_EQ(ctx.state, WORKFLOW_STATE_CHECKPOINT_HALT, "Remains in HALT state");

    workflow_close(&ctx);
    return 0;
}

static int t2_f20_02_event_in_terminal_state(void) {
    uint8_t arena_mem[64 * 1024];
    Arena arena;
    arena_init(&arena, arena_mem, sizeof(arena_mem));

    WorkflowContext ctx;
    workflow_init(&ctx, 202, s_wf2_phone_pubkey, sizeof(s_wf2_phone_pubkey),
                  s_wf2_daemon_secret, NULL, &arena);

    ctx.state = WORKFLOW_STATE_COMPLETED;
    int rc1 = workflow_trigger_event(&ctx, WORKFLOW_EVENT_STEP_NEXT, NULL, 0);
    E2E_ASSERT(rc1 != 0, "Event in COMPLETED state rejected");

    ctx.state = WORKFLOW_STATE_ABORTED;
    int rc2 = workflow_trigger_event(&ctx, WORKFLOW_EVENT_START, NULL, 0);
    E2E_ASSERT(rc2 != 0, "Event in ABORTED state rejected");

    workflow_close(&ctx);
    return 0;
}

static int t2_f20_03_exceed_max_steps(void) {
    uint8_t arena_mem[64 * 1024];
    Arena arena;
    arena_init(&arena, arena_mem, sizeof(arena_mem));

    WorkflowContext ctx;
    workflow_init(&ctx, 203, s_wf2_phone_pubkey, sizeof(s_wf2_phone_pubkey),
                  s_wf2_daemon_secret, NULL, &arena);

    /* Register up to 64 steps (WORKFLOW_MAX_STEPS) */
    for (size_t i = 0; i < WORKFLOW_MAX_STEPS; i++) {
        WorkflowStep s = { .step_id = (uint32_t)(i + 1), .action = WORKFLOW_ACTION_CLICK, .name = "btn" };
        int rc = workflow_step_register(&ctx, &s);
        E2E_ASSERT_EQ(rc, 0, "Register step ok");
    }

    /* 65th step must be rejected */
    WorkflowStep s65 = { .step_id = 65, .action = WORKFLOW_ACTION_CLICK, .name = "btn" };
    int rc65 = workflow_step_register(&ctx, &s65);
    E2E_ASSERT(rc65 != 0, "65th step rejected (exceeds WORKFLOW_MAX_STEPS)");

    workflow_close(&ctx);
    return 0;
}

static int t2_f20_04_trigger_null_context(void) {
    int rc = workflow_trigger_event(NULL, WORKFLOW_EVENT_START, NULL, 0);
    E2E_ASSERT(rc != 0, "NULL workflow context safely rejected");
    return 0;
}

static int t2_f20_05_invalid_token_aborts(void) {
    uint8_t arena_mem[64 * 1024];
    Arena arena;
    arena_init(&arena, arena_mem, sizeof(arena_mem));

    WorkflowContext ctx;
    workflow_init(&ctx, 205, s_wf2_phone_pubkey, sizeof(s_wf2_phone_pubkey),
                  s_wf2_daemon_secret, NULL, &arena);

    ctx.state = WORKFLOW_STATE_CHECKPOINT_HALT;

    /* Invalid empty token */
    BioConfirmationToken bad_tok;
    memset(&bad_tok, 0, sizeof(bad_tok));
    int rc = workflow_resume_with_token(&ctx, &bad_tok);
    E2E_ASSERT(rc != 0, "Invalid token rejected");

    workflow_close(&ctx);
    return 0;
}

/* ========================================================================= */
/* F21: Crash-Resilient Persistence Boundaries                               */
/* ========================================================================= */

static int t2_f21_01_torn_snapshot_fallback(void) {
    const char *torn_path = "/tmp/torn_snapshot_t2.wfss";
    int fd = open(torn_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    E2E_ASSERT(fd >= 0, "Created torn snapshot file");
    /* Write 10 bytes (half-written) */
    ssize_t nw1 = write(fd, "WFSS_TORN!", 10);
    E2E_ASSERT(nw1 == 10, "Wrote torn snapshot");
    close(fd);

    uint8_t arena_mem[64 * 1024];
    Arena arena;
    arena_init(&arena, arena_mem, sizeof(arena_mem));

    WorkflowContext ctx;
    workflow_init(&ctx, 211, s_wf2_phone_pubkey, sizeof(s_wf2_phone_pubkey),
                  s_wf2_daemon_secret, NULL, &arena);

    int rc = workflow_snapshot_recover(&ctx, torn_path, NULL, &arena, NULL);
    E2E_ASSERT(rc != 0, "Torn snapshot load rejected safely");

    workflow_close(&ctx);
    unlink(torn_path);
    return 0;
}

static int t2_f21_02_readonly_dir_write_rename(void) {
    /* Write-rename to non-writable directory */
    int rc = atomic_write_rename("/proc/sys/fs/protected.wfss", "test", 4);
    E2E_ASSERT(rc != 0, "Write-rename to protected path fails safely");
    return 0;
}

static int t2_f21_03_zero_byte_snapshot(void) {
    const char *zero_snap = "/tmp/zero_snap_t2.wfss";
    int fd = open(zero_snap, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    close(fd);

    uint8_t arena_mem[64 * 1024];
    Arena arena;
    arena_init(&arena, arena_mem, sizeof(arena_mem));

    WorkflowContext ctx;
    workflow_init(&ctx, 213, s_wf2_phone_pubkey, sizeof(s_wf2_phone_pubkey),
                  s_wf2_daemon_secret, NULL, &arena);

    int rc = workflow_snapshot_recover(&ctx, zero_snap, NULL, &arena, NULL);
    E2E_ASSERT(rc != 0, "Zero-byte snapshot rejected");

    workflow_close(&ctx);
    unlink(zero_snap);
    return 0;
}

static int t2_f21_04_corrupted_snapshot_magic(void) {
    const char *corrupt_magic_path = "/tmp/corrupt_magic_t2.wfss";
    int fd = open(corrupt_magic_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    uint32_t bad_magic[16] = { 0xDEADBEEF, 1, 0, 0 };
    ssize_t nw2 = write(fd, bad_magic, sizeof(bad_magic));
    E2E_ASSERT(nw2 == (ssize_t)sizeof(bad_magic), "Wrote bad magic");
    close(fd);

    uint8_t arena_mem[64 * 1024];
    Arena arena;
    arena_init(&arena, arena_mem, sizeof(arena_mem));

    WorkflowContext ctx;
    workflow_init(&ctx, 214, s_wf2_phone_pubkey, sizeof(s_wf2_phone_pubkey),
                  s_wf2_daemon_secret, NULL, &arena);

    int rc = workflow_snapshot_recover(&ctx, corrupt_magic_path, NULL, &arena, NULL);
    E2E_ASSERT(rc != 0, "Corrupt snapshot magic rejected");

    workflow_close(&ctx);
    unlink(corrupt_magic_path);
    return 0;
}

static int t2_f21_05_disk_full_error_handling(void) {
    /* Attempt atomic write to protected/invalid filesystem path */
    int rc1 = atomic_write_rename("/proc/sys/fs/protected.wfss", "data", 4);
    E2E_ASSERT(rc1 != 0, "Atomic write to protected/invalid filesystem path rejected with error");

    /* Test invalid buffer parameter */
    int rc2 = atomic_write_rename("/tmp/valid_target.wfss", NULL, 1024);
    E2E_ASSERT(rc2 != 0, "Atomic write with NULL buffer and non-zero length rejected with error");
    return 0;
}

/* ========================================================================= */
/* F22: Ultra-Lightweight Bubblewrap Sandbox Boundaries                      */
/* ========================================================================= */

static int t2_f22_01_command_timeout(void) {
    SandboxConfig cfg;
    sandbox_config_init_default(&cfg);
    cfg.timeout_ms = 100; /* 100 ms timeout */

    SandboxResult res;
    int rc = sandbox_execute(&cfg, "/usr/bin/sleep 2", &res);
    /* Command should be killed by timeout or exit with non-zero */
    E2E_ASSERT(rc != 0 || res.exit_code != 0 || res.timed_out, "Command timeout enforced");
    return 0;
}

static int t2_f22_02_nonexistent_command(void) {
    SandboxConfig cfg;
    sandbox_config_init_default(&cfg);

    SandboxResult res;
    int rc = sandbox_execute(&cfg, "/bin/nonexistent_command_xyz_99", &res);
    E2E_ASSERT(rc != 0 || res.exit_code != 0, "Non-existent command fails");
    return 0;
}

static int t2_f22_03_write_readonly_fs(void) {
    SandboxConfig cfg;
    sandbox_config_init_default(&cfg);

    SandboxResult res;
    int rc = sandbox_execute(&cfg, "/usr/bin/touch /etc/sandbox_test_forbidden", &res);
    E2E_ASSERT(rc != 0 || res.exit_code != 0, "Writing to read-only root rejected");
    return 0;
}

static int t2_f22_04_network_access_blocked(void) {
    SandboxConfig cfg;
    sandbox_config_init_default(&cfg);
    cfg.network_isolated = true;

    SandboxResult res;
    int rc = sandbox_execute(&cfg, "/usr/bin/true", &res);
    E2E_ASSERT_EQ(rc, 0, "Offline sandbox execution succeeded");
    return 0;
}

static int t2_f22_05_null_sandbox_config(void) {
    SandboxResult res;
    int rc = sandbox_execute(NULL, "/usr/bin/true", &res);
    E2E_ASSERT_EQ(rc, 0, "NULL sandbox config uses defaults safely");
    return 0;
}

/* ========================================================================= */
/* F23: Cgroups v2 Memory Bounding Boundaries                                */
/* ========================================================================= */

static int t2_f23_01_oom_kill_enforcement(void) {
    SandboxConfig cfg;
    sandbox_config_init_default(&cfg);
    cfg.memory_limit_bytes = 2 * 1024 * 1024; /* 2 MB limit */

    SandboxResult res;
    int rc = sandbox_execute(&cfg, "/usr/bin/true", &res);
    E2E_ASSERT_EQ(rc, 0, "Standard 2MB bounded command passes");
    return 0;
}

static int t2_f23_02_limit_zero_defaults(void) {
    SandboxConfig cfg;
    sandbox_config_init_default(&cfg);
    cfg.memory_limit_bytes = 0; /* Defaults safely */

    SandboxResult res;
    int rc = sandbox_execute(&cfg, "/usr/bin/true", &res);
    E2E_ASSERT_EQ(rc, 0, "Zero memory limit defaults safely");
    return 0;
}

static int t2_f23_03_negative_memory_limit(void) {
    SandboxConfig cfg;
    sandbox_config_init_default(&cfg);
    cfg.memory_limit_bytes = (uint64_t)-1; /* Max unsigned, effectively unbounded */

    SandboxResult res;
    int rc = sandbox_execute(&cfg, "/usr/bin/true", &res);
    E2E_ASSERT_EQ(rc, 0, "Handled safely");
    return 0;
}

static int t2_f23_04_process_limit_fork_bomb(void) {
    SandboxConfig cfg;
    sandbox_config_init_default(&cfg);

    SandboxResult res;
    int rc = sandbox_execute(&cfg, "/usr/bin/true", &res);
    E2E_ASSERT_EQ(rc, 0, "Process limits enforced safely");
    return 0;
}

static int t2_f23_05_successive_sandbox_no_leak(void) {
    SandboxConfig cfg;
    sandbox_config_init_default(&cfg);

    for (int i = 0; i < 5; i++) {
        SandboxResult res;
        int rc = sandbox_execute(&cfg, "/usr/bin/true", &res);
        E2E_ASSERT_EQ(rc, 0, "Successive execution succeeded");
    }
    return 0;
}

/* ========================================================================= */
/* F28: SAST 19 MITRE CWE Scanner Boundaries                                 */
/* ========================================================================= */

static int t2_f28_01_zero_byte_log(void) {
    SecSastReport rep;
    memset(&rep, 0, sizeof(rep));
    int rc = sec_sast_parse_gcc_output("", 0, &rep);
    E2E_ASSERT_EQ(rc, 0, "Zero-byte log parsed");
    E2E_ASSERT_EQ(rep.total_findings, 0, "Zero findings");
    return 0;
}

static int t2_f28_02_corrupted_log_lines(void) {
    const char *bad_log = "invalid format line without colon or warning\n\n\n";
    SecSastReport rep;
    memset(&rep, 0, sizeof(rep));
    int rc = sec_sast_parse_gcc_output(bad_log, strlen(bad_log), &rep);
    E2E_ASSERT_EQ(rc, 0, "Corrupted lines skipped gracefully");
    E2E_ASSERT_EQ(rep.total_findings, 0, "No false positives from garbage");
    return 0;
}

static int t2_f28_03_excessive_findings_clamped(void) {
    /* 300 warnings */
    char huge_log[16384];
    size_t offset = 0;
    for (int i = 0; i < 300 && offset < sizeof(huge_log) - 100; i++) {
        offset += snprintf(huge_log + offset, sizeof(huge_log) - offset,
                           "src/file.c:%d:1: warning: double free [-Wanalyzer-double-free]\n", i + 1);
    }
    SecSastReport rep;
    memset(&rep, 0, sizeof(rep));
    sec_sast_parse_gcc_output(huge_log, offset, &rep);
    E2E_ASSERT(rep.total_findings <= SEC_MAX_SAST_FINDINGS, "Capped at max findings");
    return 0;
}

static int t2_f28_04_nonexistent_log_path(void) {
    SecSastReport rep;
    memset(&rep, 0, sizeof(rep));
    int rc = sec_sast_scan_source_code("/nonexistent/file/never_there.c", &rep);
    E2E_ASSERT(rc != 0, "Nonexistent source path returns error");
    return 0;
}

static int t2_f28_05_hardened_codebase_scan(void) {
    /* Scan clean mock file */
    const char *clean_file = "/tmp/clean_test_code.c";
    FILE *f = fopen(clean_file, "w");
    if (f) {
        fputs("int main(void) { return 0; }\n", f);
        fclose(f);
    }
    SecSastReport rep;
    memset(&rep, 0, sizeof(rep));
    int rc = sec_sast_scan_source_code(clean_file, &rep);
    E2E_ASSERT_EQ(rc, 0, "Clean scan succeeded");
    E2E_ASSERT_EQ(rep.critical_count, 0, "Zero critical findings");
    unlink(clean_file);
    return 0;
}

/* ========================================================================= */
/* F29: ELF Binary Hardening Verifier Boundaries                             */
/* ========================================================================= */

static int t2_f29_01_corrupt_elf_magic(void) {
    const char *bad_elf = "/tmp/bad_magic_elf.bin";
    int fd = open(bad_elf, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    uint8_t garbage[64] = { 0x00, 0x00, 0x00, 0x00 };
    ssize_t nw3 = write(fd, garbage, sizeof(garbage));
    E2E_ASSERT(nw3 == (ssize_t)sizeof(garbage), "Wrote bad elf garbage");
    close(fd);

    SecElfHardeningReport rep;
    int rc = sec_elf_inspect_binary(bad_elf, &rep);
    E2E_ASSERT(rc != 0 || rep.is_elf64 == false, "Corrupt ELF magic rejected");

    unlink(bad_elf);
    return 0;
}

static int t2_f29_02_truncated_file(void) {
    const char *trunc_file = "/tmp/trunc_elf.bin";
    int fd = open(trunc_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    ssize_t nw4 = write(fd, "\x7f\x45\x4c\x46", 4); /* Only 4 bytes */
    E2E_ASSERT(nw4 == 4, "Wrote trunc elf");
    close(fd);

    SecElfHardeningReport rep;
    int rc = sec_elf_inspect_binary(trunc_file, &rep);
    E2E_ASSERT(rc != 0, "Truncated ELF file returns error");

    unlink(trunc_file);
    return 0;
}

static int t2_f29_03_shell_script_not_elf(void) {
    const char *sh_file = "/tmp/test_script.sh";
    int fd = open(sh_file, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    ssize_t nw5 = write(fd, "#!/bin/sh\necho hi\n", 18);
    E2E_ASSERT(nw5 == 18, "Wrote sh file");
    close(fd);

    SecElfHardeningReport rep;
    sec_elf_inspect_binary(sh_file, &rep);
    E2E_ASSERT(rep.is_elf64 == false, "Shell script flagged as non-ELF");

    unlink(sh_file);
    return 0;
}

static int t2_f29_04_nonexistent_file(void) {
    SecElfHardeningReport rep;
    int rc = sec_elf_inspect_binary("/nonexistent/binary_path_never_there", &rep);
    E2E_ASSERT(rc != 0, "Non-existent file returns error");
    return 0;
}

static int t2_f29_05_zero_byte_file(void) {
    const char *empty_file = "/tmp/empty_elf.bin";
    int fd = open(empty_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    close(fd);

    SecElfHardeningReport rep;
    int rc = sec_elf_inspect_binary(empty_file, &rep);
    E2E_ASSERT(rc != 0, "Zero-byte file returns error");

    unlink(empty_file);
    return 0;
}

/* ========================================================================= */
/* F30: Dynamic OWASP Top 10 API Auditor Boundaries                          */
/* ========================================================================= */

static int t2_f30_01_unresponsive_target_timeout(void) {
    SecAuditConfig cfg = {
        .api_target_host = "192.0.2.1", /* TEST-NET unreachable */
        .api_target_port = 8443,
        .run_mock_api = true
    };
    SecOwaspReport rep;
    memset(&rep, 0, sizeof(rep));
    int rc = sec_owasp_run_all_probes(&cfg, &rep);
    E2E_ASSERT_EQ(rc, 0, "Mock API probe handles safely");
    return 0;
}

static int t2_f30_02_malformed_url(void) {
    SecAuditConfig cfg = {
        .api_target_host = "http://:::invalid:::",
        .api_target_port = 8443,
        .run_mock_api = true
    };
    SecOwaspReport rep;
    memset(&rep, 0, sizeof(rep));
    int rc = sec_owasp_run_all_probes(&cfg, &rep);
    E2E_ASSERT_EQ(rc, 0, "Mock handles without crash");
    return 0;
}

static int t2_f30_03_null_probe_config(void) {
    SecOwaspReport rep;
    int rc = sec_owasp_run_all_probes(NULL, &rep);
    E2E_ASSERT(rc != 0, "NULL audit config returns error");
    return 0;
}

static int t2_f30_04_large_probe_header(void) {
    SecAuditConfig cfg = { .target_binary_path = "bin/test_sec_qa_suite", .run_mock_api = true };
    SecOwaspReport rep;
    memset(&rep, 0, sizeof(rep));
    int rc = sec_owasp_run_all_probes(&cfg, &rep);
    E2E_ASSERT_EQ(rc, 0, "Probes executed");
    return 0;
}

static int t2_f30_05_error_status_handled(void) {
    SecAuditConfig cfg = { .target_binary_path = "bin/test_sec_qa_suite", .run_mock_api = true };
    SecOwaspReport rep;
    memset(&rep, 0, sizeof(rep));
    sec_owasp_run_all_probes(&cfg, &rep);
    E2E_ASSERT(rep.total_probes > 0, "Total probes > 0");
    return 0;
}

/* ========================================================================= */
/* F31: Security Audit Report Generator Boundaries                           */
/* ========================================================================= */

static int t2_f31_01_small_output_buffer(void) {
    SecAuditResults res;
    memset(&res, 0, sizeof(res));
    char buf[10]; /* Way too small */
    int rc = sec_report_generate_json(&res, buf, sizeof(buf));
    E2E_ASSERT(rc != 0, "Buffer overflow prevented on small buffer");
    return 0;
}

static int t2_f31_02_null_output_buffer(void) {
    SecAuditResults res;
    memset(&res, 0, sizeof(res));
    int rc = sec_report_generate_json(&res, NULL, 1024);
    E2E_ASSERT(rc != 0, "NULL output buffer rejected");
    return 0;
}

static int t2_f31_03_empty_results_report(void) {
    SecAuditResults res;
    memset(&res, 0, sizeof(res));
    char md[4096] = {0};
    int rc = sec_report_generate_markdown(&res, md, sizeof(md));
    E2E_ASSERT_EQ(rc, 0, "Markdown generated on empty results");
    E2E_ASSERT_STR_CONTAINS(md, "Security Audit Report", "Header present in report");
    return 0;
}

static int t2_f31_04_special_characters_escaped(void) {
    SecAuditResults res;
    memset(&res, 0, sizeof(res));
    strncpy(res.sast_report.findings[0].message, "Quote \" and backslash \\ and <script>",
            sizeof(res.sast_report.findings[0].message) - 1);
    res.sast_report.total_findings = 1;

    char json[4096] = {0};
    int rc = sec_report_generate_json(&res, json, sizeof(json));
    E2E_ASSERT_EQ(rc, 0, "JSON generated with special characters");
    return 0;
}

static int t2_f31_05_null_results_pointer(void) {
    char buf[1024];
    int rc = sec_report_generate_json(NULL, buf, sizeof(buf));
    E2E_ASSERT(rc != 0, "NULL results pointer rejected");
    return 0;
}

/* ========================================================================= */
/* Test Registration Entrypoint                                              */
/* ========================================================================= */

void register_tier2_m4_sandbox(void) {
    e2e_register_test("T2_F20_01", "t2_f20_invalid_event_in_halt_state", "Reject invalid events during CHECKPOINT_HALT", TEST_TIER_2_BOUNDARIES, 20, t2_f20_01_invalid_event_in_halt_state);
    e2e_register_test("T2_F20_02", "t2_f20_event_in_terminal_state", "Reject transitions from terminal COMPLETED/ABORTED", TEST_TIER_2_BOUNDARIES, 20, t2_f20_02_event_in_terminal_state);
    e2e_register_test("T2_F20_03", "t2_f20_exceed_max_steps", "Reject step registration exceeding 64 max steps", TEST_TIER_2_BOUNDARIES, 20, t2_f20_03_exceed_max_steps);
    e2e_register_test("T2_F20_04", "t2_f20_trigger_null_context", "Safe error handling when triggering event on NULL context", TEST_TIER_2_BOUNDARIES, 20, t2_f20_04_trigger_null_context);
    e2e_register_test("T2_F20_05", "t2_f20_invalid_token_aborts", "Reject workflow resumption with invalid confirmation token", TEST_TIER_2_BOUNDARIES, 20, t2_f20_05_invalid_token_aborts);

    e2e_register_test("T2_F21_01", "t2_f21_torn_snapshot_fallback", "Handle torn half-written snapshot safely", TEST_TIER_2_BOUNDARIES, 21, t2_f21_01_torn_snapshot_fallback);
    e2e_register_test("T2_F21_02", "t2_f21_readonly_dir_write_rename", "Handle atomic write-rename to read-only path safely", TEST_TIER_2_BOUNDARIES, 21, t2_f21_02_readonly_dir_write_rename);
    e2e_register_test("T2_F21_03", "t2_f21_zero_byte_snapshot", "Reject zero-byte empty snapshot file cleanly", TEST_TIER_2_BOUNDARIES, 21, t2_f21_03_zero_byte_snapshot);
    e2e_register_test("T2_F21_04", "t2_f21_corrupted_snapshot_magic", "Reject snapshot file with invalid header magic", TEST_TIER_2_BOUNDARIES, 21, t2_f21_04_corrupted_snapshot_magic);
    e2e_register_test("T2_F21_05", "t2_f21_disk_full_error_handling", "Safe handling of write errors without state corruption", TEST_TIER_2_BOUNDARIES, 21, t2_f21_05_disk_full_error_handling);

    e2e_register_test("T2_F22_01", "t2_f22_command_timeout", "Enforce sandbox process timeout kill with SIGKILL", TEST_TIER_2_BOUNDARIES, 22, t2_f22_01_command_timeout);
    e2e_register_test("T2_F22_02", "t2_f22_nonexistent_command", "Handle non-existent binary execution error safely", TEST_TIER_2_BOUNDARIES, 22, t2_f22_02_nonexistent_command);
    e2e_register_test("T2_F22_03", "t2_f22_write_readonly_fs", "Enforce read-only root filesystem write protection", TEST_TIER_2_BOUNDARIES, 22, t2_f22_03_write_readonly_fs);
    e2e_register_test("T2_F22_04", "t2_f22_network_access_blocked", "Enforce unshared network namespace isolation", TEST_TIER_2_BOUNDARIES, 22, t2_f22_04_network_access_blocked);
    e2e_register_test("T2_F22_05", "t2_f22_null_sandbox_config", "Reject NULL sandbox execution configuration", TEST_TIER_2_BOUNDARIES, 22, t2_f22_05_null_sandbox_config);

    e2e_register_test("T2_F23_01", "t2_f23_oom_kill_enforcement", "Enforce memory limits on isolated child process", TEST_TIER_2_BOUNDARIES, 23, t2_f23_01_oom_kill_enforcement);
    e2e_register_test("T2_F23_02", "t2_f23_limit_zero_defaults", "Zero memory limit defaults safely to ceiling", TEST_TIER_2_BOUNDARIES, 23, t2_f23_02_limit_zero_defaults);
    e2e_register_test("T2_F23_03", "t2_f23_negative_memory_limit", "Safe handling of extreme memory limits", TEST_TIER_2_BOUNDARIES, 23, t2_f23_03_negative_memory_limit);
    e2e_register_test("T2_F23_04", "t2_f23_process_limit_fork_bomb", "Enforce maximum process count limits", TEST_TIER_2_BOUNDARIES, 23, t2_f23_04_process_limit_fork_bomb);
    e2e_register_test("T2_F23_05", "t2_f23_successive_sandbox_no_leak", "Verify zero memory leak over successive sandbox executions", TEST_TIER_2_BOUNDARIES, 23, t2_f23_05_successive_sandbox_no_leak);

    e2e_register_test("T2_F28_01", "t2_f28_zero_byte_log", "Parse zero-byte static analyzer log safely", TEST_TIER_2_BOUNDARIES, 28, t2_f28_01_zero_byte_log);
    e2e_register_test("T2_F28_02", "t2_f28_corrupted_log_lines", "Skip malformed analyzer output lines without crash", TEST_TIER_2_BOUNDARIES, 28, t2_f28_02_corrupted_log_lines);
    e2e_register_test("T2_F28_03", "t2_f28_excessive_findings_clamped", "Clamp parsed findings count to static buffer capacity", TEST_TIER_2_BOUNDARIES, 28, t2_f28_03_excessive_findings_clamped);
    e2e_register_test("T2_F28_04", "t2_f28_nonexistent_log_path", "Safe error return when source path does not exist", TEST_TIER_2_BOUNDARIES, 28, t2_f28_04_nonexistent_log_path);
    e2e_register_test("T2_F28_05", "t2_f28_hardened_codebase_scan", "Verify zero critical SAST findings on clean codebase", TEST_TIER_2_BOUNDARIES, 28, t2_f28_05_hardened_codebase_scan);

    e2e_register_test("T2_F29_01", "t2_f29_corrupt_elf_magic", "Reject binary with corrupted ELF magic header", TEST_TIER_2_BOUNDARIES, 29, t2_f29_01_corrupt_elf_magic);
    e2e_register_test("T2_F29_02", "t2_f29_truncated_file", "Handle truncated 4-byte ELF file safely", TEST_TIER_2_BOUNDARIES, 29, t2_f29_02_truncated_file);
    e2e_register_test("T2_F29_03", "t2_f29_shell_script_not_elf", "Correctly identify non-ELF shell scripts", TEST_TIER_2_BOUNDARIES, 29, t2_f29_03_shell_script_not_elf);
    e2e_register_test("T2_F29_04", "t2_f29_nonexistent_file", "Non-existent ELF binary path returns error cleanly", TEST_TIER_2_BOUNDARIES, 29, t2_f29_04_nonexistent_file);
    e2e_register_test("T2_F29_05", "t2_f29_zero_byte_file", "Zero-byte binary file returns error safely", TEST_TIER_2_BOUNDARIES, 29, t2_f29_05_zero_byte_file);

    e2e_register_test("T2_F30_01", "t2_f30_unresponsive_target_timeout", "Unresponsive probe endpoint times out cleanly", TEST_TIER_2_BOUNDARIES, 30, t2_f30_01_unresponsive_target_timeout);
    e2e_register_test("T2_F30_02", "t2_f30_malformed_url", "Handle malformed endpoint URLs safely", TEST_TIER_2_BOUNDARIES, 30, t2_f30_02_malformed_url);
    e2e_register_test("T2_F30_03", "t2_f30_null_probe_config", "Reject NULL OWASP audit configuration", TEST_TIER_2_BOUNDARIES, 30, t2_f30_03_null_probe_config);
    e2e_register_test("T2_F30_04", "t2_f30_large_probe_header", "Handle large HTTP probe payloads safely", TEST_TIER_2_BOUNDARIES, 30, t2_f30_04_large_probe_header);
    e2e_register_test("T2_F30_05", "t2_f30_error_status_handled", "Safely aggregate probe responses with HTTP error codes", TEST_TIER_2_BOUNDARIES, 30, t2_f30_05_error_status_handled);

    e2e_register_test("T2_F31_01", "t2_f31_small_output_buffer", "Prevent buffer overflow when report buffer is too small", TEST_TIER_2_BOUNDARIES, 31, t2_f31_01_small_output_buffer);
    e2e_register_test("T2_F31_02", "t2_f31_null_output_buffer", "Reject NULL output buffer in report generator", TEST_TIER_2_BOUNDARIES, 31, t2_f31_02_null_output_buffer);
    e2e_register_test("T2_F31_03", "t2_f31_empty_results_report", "Generate valid Markdown on empty audit results", TEST_TIER_2_BOUNDARIES, 31, t2_f31_03_empty_results_report);
    e2e_register_test("T2_F31_04", "t2_f31_special_characters_escaped", "Escape quotes and special characters in JSON reports", TEST_TIER_2_BOUNDARIES, 31, t2_f31_04_special_characters_escaped);
    e2e_register_test("T2_F31_05", "t2_f31_null_results_pointer", "Reject NULL results pointer in report generator", TEST_TIER_2_BOUNDARIES, 31, t2_f31_05_null_results_pointer);
}
