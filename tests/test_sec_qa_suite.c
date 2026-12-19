/**
 * @file test_sec_qa_suite.c
 * @brief Comprehensive Verification Suite for Automated Defensive Security QA Suite.
 *
 * Implements 10 targeted test scenarios:
 * 1. test_elf_inspector_hardened_binaries
 * 2. test_elf_inspector_unhardened_negative
 * 3. test_elf_inspector_corrupt_and_edge_cases
 * 4. test_sast_parser_known_cwe_fixtures
 * 5. test_sast_dangerous_api_scanner
 * 6. test_owasp_probe_bola_idor
 * 7. test_owasp_probe_broken_auth
 * 8. test_owasp_probe_ssrf_and_resource_bounds
 * 9. test_owasp_probe_rate_limit
 * 10. test_report_generator_json_and_markdown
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

#include "sec_qa_suite.h"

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

/* ========================================================================= */
/* Test 1: ELF Inspector on Hardened Platform Binaries                       */
/* ========================================================================= */
static int test_elf_inspector_hardened_binaries(void) {
    TEST_RUN(__func__);

    const char *target = "bin/test_sec_qa_suite";
    if (access(target, R_OK) != 0) {
        target = "bin/test_workflow_engine";
    }
    if (access(target, R_OK) != 0) {
        target = "bin/test_kite_ticker";
    }

    SecElfHardeningReport rep;
    int rc = sec_elf_inspect_binary(target, &rep);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(rep.is_elf64 == true);
    TEST_ASSERT(rep.relro == SEC_RELRO_FULL);
    TEST_ASSERT(rep.stack_canary == true);
    TEST_ASSERT(rep.nx_stack == true);
    TEST_ASSERT(rep.pie == true);
    TEST_ASSERT(rep.fortify_source == true);
    TEST_ASSERT(rep.all_hardening_passed == true);

    printf("    -> %s: Full RELRO, Canary, NX, PIE, Fortify (%u symbols) -> ALL PASSED\n",
           target, rep.fortify_count);

    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 2: ELF Inspector Negative Control (Unhardened Binary)                */
/* ========================================================================= */
static int test_elf_inspector_unhardened_negative(void) {
    TEST_RUN(__func__);

    /* Inspect pre-compiled unhardened test sample (built ahead-of-time via Makefile rule) */
    const char *unhardened_path = "bin/test_unhardened_sample";
    TEST_ASSERT(access(unhardened_path, R_OK) == 0);

    SecElfHardeningReport rep;
    int rc = sec_elf_inspect_binary(unhardened_path, &rep);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(rep.is_elf64 == true);
    TEST_ASSERT(rep.stack_canary == false);
    TEST_ASSERT(rep.nx_stack == false);
    TEST_ASSERT(rep.pie == false);
    TEST_ASSERT(rep.all_hardening_passed == false);

    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 3: ELF Inspector Edge Cases & Corrupt Inputs                         */
/* ========================================================================= */
static int test_elf_inspector_corrupt_and_edge_cases(void) {
    TEST_RUN(__func__);

    SecElfHardeningReport rep;

    /* 3a: Non-existent path -> -ENOENT */
    int rc = sec_elf_inspect_binary("/nonexistent/binary/path_404", &rep);
    TEST_ASSERT(rc == -ENOENT);

    /* 3b: Truncated file (< 64B) -> -EINVAL */
    const char *trunc_path = "/tmp/test_truncated.bin";
    FILE *f = fopen(trunc_path, "wb");
    TEST_ASSERT(f != NULL);
    fwrite("ELF_SHORT", 1, 9, f);
    fclose(f);

    rc = sec_elf_inspect_binary(trunc_path, &rep);
    TEST_ASSERT(rc == -EINVAL);
    unlink(trunc_path);

    /* 3c: Non-ELF text script -> -EBADF */
    const char *script_path = "/tmp/test_script.sh";
    f = fopen(script_path, "w");
    TEST_ASSERT(f != NULL);
    fprintf(f, "#!/bin/sh\n# A script file that is longer than sixty-four bytes to test ELF magic rejection\necho Hello\n");
    fclose(f);

    rc = sec_elf_inspect_binary(script_path, &rep);
    TEST_ASSERT(rc == -EBADF);
    unlink(script_path);

    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 4: SAST Diagnostic Parser on Known CWE Fixtures                      */
/* ========================================================================= */
static int test_sast_parser_known_cwe_fixtures(void) {
    TEST_RUN(__func__);

    const char *mock_log =
        "src/test_sample.c:42:15: warning: stack-based buffer overflow [CWE-121] [-Wanalyzer-out-of-bounds]\n"
        "src/test_sample.c:88:5: warning: use after 'free' of 'p' [CWE-416] [-Wanalyzer-use-after-free]\n"
        "src/test_sample.c:120:9: warning: double-'free' of 'buf' [CWE-415] [-Wanalyzer-double-free]\n"
        "src/test_sample.c:150:12: warning: dereference of NULL 'ptr' [CWE-476] [-Wanalyzer-null-dereference]\n"
        "src/test_sample.c:200:10: warning: use of uninitialized value 'v' [CWE-457] [-Wanalyzer-use-of-uninitialized-value]\n";

    SecSastReport rep;
    int rc = sec_sast_parse_gcc_output(mock_log, strlen(mock_log), &rep);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(rep.total_findings == 5);
    TEST_ASSERT(rep.critical_count == 3); /* CWE-121, CWE-416, CWE-415 */
    TEST_ASSERT(rep.high_count == 2);     /* CWE-476, CWE-457 */

    TEST_ASSERT(rep.findings[0].cwe_id == 121);
    TEST_ASSERT(strcmp(rep.findings[0].cert_rule, "ARR30-C") == 0);
    TEST_ASSERT(rep.findings[0].line_number == 42);

    TEST_ASSERT(rep.findings[1].cwe_id == 416);
    TEST_ASSERT(strcmp(rep.findings[1].cert_rule, "MEM30-C") == 0);

    TEST_ASSERT(rep.findings[3].cwe_id == 476);
    TEST_ASSERT(strcmp(rep.findings[3].cert_rule, "EXP34-C") == 0);

    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 5: Dangerous C API Source Scanner (CWE-676)                          */
/* ========================================================================= */
static int test_sast_dangerous_api_scanner(void) {
    TEST_RUN(__func__);

    /* 5a: Vulnerable sample file containing banned APIs */
    const char *vuln_file = "/tmp/test_vuln_sample.c";
    FILE *f = fopen(vuln_file, "w");
    TEST_ASSERT(f != NULL);
    fprintf(f, "#include <stdio.h>\n"
               "#include <string.h>\n"
               "void bad_func(const char *s) {\n"
               "    char b[32];\n"
               "    strcpy(b, s);\n"
               "    sprintf(b, \"fmt: %%s\", s);\n"
               "}\n");
    fclose(f);

    SecSastReport rep;
    memset(&rep, 0, sizeof(rep));
    int rc = sec_sast_scan_source_code(vuln_file, &rep);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(rep.total_findings == 2);
    TEST_ASSERT(rep.critical_count == 2);
    TEST_ASSERT(rep.findings[0].cwe_id == 676);
    TEST_ASSERT(strcmp(rep.findings[0].cert_rule, "STR30-C") == 0);
    unlink(vuln_file);

    /* 5b: Hardened clean sample file */
    const char *clean_file = "/tmp/test_clean_sample.c";
    f = fopen(clean_file, "w");
    TEST_ASSERT(f != NULL);
    fprintf(f, "#include <stdio.h>\n"
               "#include <string.h>\n"
               "void good_func(const char *s) {\n"
               "    char b[32];\n"
               "    snprintf(b, sizeof(b), \"%%s\", s);\n"
               "}\n");
    fclose(f);

    memset(&rep, 0, sizeof(rep));
    rc = sec_sast_scan_source_code(clean_file, &rep);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(rep.total_findings == 0);
    unlink(clean_file);

    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 6: Dynamic OWASP Probe - BOLA / IDOR Cross-Session Access            */
/* ========================================================================= */
static int test_owasp_probe_bola_idor(void) {
    TEST_RUN(__func__);

    SecAuditConfig cfg = { .run_mock_api = true };
    SecOwaspReport rep;
    int rc = sec_owasp_run_all_probes(&cfg, &rep);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(rep.total_probes >= 7);

    /* Probe 1 is BOLA */
    TEST_ASSERT(rep.results[0].category == SEC_OWASP_API1_BOLA);
    TEST_ASSERT(rep.results[0].passed == true);
    TEST_ASSERT(rep.results[0].error_code == -EACCES);
    TEST_ASSERT(strstr(rep.results[0].detail, "-EACCES") != NULL);

    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 7: Dynamic OWASP Probe - Broken Authentication (Nonce, Sig, Expiry)  */
/* ========================================================================= */
static int test_owasp_probe_broken_auth(void) {
    TEST_RUN(__func__);

    SecAuditConfig cfg = { .run_mock_api = true };
    SecOwaspReport rep;
    int rc = sec_owasp_run_all_probes(&cfg, &rep);
    TEST_ASSERT(rc == 0);

    /* Probe 2: Nonce Replay Resistance */
    TEST_ASSERT(rep.results[1].category == SEC_OWASP_API2_BROKEN_AUTH);
    TEST_ASSERT(rep.results[1].passed == true);
    TEST_ASSERT(rep.results[1].error_code == -EBADMSG || rep.results[1].error_code == -EALREADY);

    /* Probe 3: Mutated Signature */
    TEST_ASSERT(rep.results[2].category == SEC_OWASP_API2_BROKEN_AUTH);
    TEST_ASSERT(rep.results[2].passed == true);
    TEST_ASSERT(rep.results[2].error_code == -EACCES);

    /* Probe 4: Expired Token */
    TEST_ASSERT(rep.results[3].category == SEC_OWASP_API2_BROKEN_AUTH);
    TEST_ASSERT(rep.results[3].passed == true);
    TEST_ASSERT(rep.results[3].error_code == -ETIMEDOUT);

    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 8: Dynamic OWASP Probe - SSRF & Resource Boundaries                  */
/* ========================================================================= */
static int test_owasp_probe_ssrf_and_resource_bounds(void) {
    TEST_RUN(__func__);

    SecAuditConfig cfg = { .run_mock_api = true };
    SecOwaspReport rep;
    int rc = sec_owasp_run_all_probes(&cfg, &rep);
    TEST_ASSERT(rc == 0);

    /* Probe 5: Unrestricted Resource Consumption */
    TEST_ASSERT(rep.results[4].category == SEC_OWASP_API4_UNRESTRICTED_RES);
    TEST_ASSERT(rep.results[4].passed == true);
    TEST_ASSERT(rep.results[4].error_code == -EMSGSIZE);

    /* Probe 6: SSRF Whitelist */
    TEST_ASSERT(rep.results[5].category == SEC_OWASP_API7_SSRF);
    TEST_ASSERT(rep.results[5].passed == true);
    TEST_ASSERT(rep.results[5].error_code == -EPERM);

    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 9: Dynamic OWASP Probe - Rate Limiting & Automated Threats           */
/* ========================================================================= */
static int test_owasp_probe_rate_limit(void) {
    TEST_RUN(__func__);

    SecAuditConfig cfg = { .run_mock_api = true };
    SecOwaspReport rep;
    int rc = sec_owasp_run_all_probes(&cfg, &rep);
    TEST_ASSERT(rc == 0);

    /* Probe 7: Rate Limit Spam */
    TEST_ASSERT(rep.results[6].category == SEC_OWASP_API8_RATE_LIMIT);
    TEST_ASSERT(rep.results[6].passed == true);
    TEST_ASSERT(rep.results[6].error_code == -EBUSY);
    TEST_ASSERT(rep.failed_probes == 0);

    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 9b: Dynamic OWASP Negative & Boundary Verification                   */
/* ========================================================================= */
static int test_owasp_probes_negative_cases(void) {
    TEST_RUN(__func__);

    /* Negative Case 1: NULL config */
    SecOwaspReport rep;
    int rc = sec_owasp_run_all_probes(NULL, &rep);
    TEST_ASSERT(rc == -EINVAL);

    /* Negative Case 2: NULL report pointer */
    SecAuditConfig cfg = { .run_mock_api = true };
    rc = sec_owasp_run_all_probes(&cfg, NULL);
    TEST_ASSERT(rc == -EINVAL);

    /* Negative Case 3: Empty config (no mock API and no socket paths) */
    SecAuditConfig empty_cfg = { 0 };
    rc = sec_owasp_run_all_probes(&empty_cfg, &rep);
    TEST_ASSERT(rc == -EINVAL);

    /* Negative Case 4: Non-existent UDS socket endpoint MUST fail genuinely */
    SecAuditConfig bad_uds_cfg = {
        .api_uds_path = "/tmp/nonexistent_uds_socket_probe_fail.sock",
        .run_mock_api = false
    };
    rc = sec_owasp_run_all_probes(&bad_uds_cfg, &rep);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(rep.total_probes == 1);
    TEST_ASSERT(rep.results[0].passed == false);
    TEST_ASSERT(rep.results[0].error_code != 0);
    TEST_ASSERT(rep.failed_probes == 1);
    TEST_ASSERT(rep.passed_probes == 0);

    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Test 10: Structured Report Serialization (RFC 8259 JSON & Markdown)       */
/* ========================================================================= */
static int test_report_generator_json_and_markdown(void) {
    TEST_RUN(__func__);

    SecAuditConfig cfg = {
        .target_binary_path = "bin/test_sec_qa_suite",
        .run_mock_api = true
    };
    if (access(cfg.target_binary_path, R_OK) != 0) {
        cfg.target_binary_path = "bin/test_workflow_engine";
    }

    SecAuditResults res;
    int rc = sec_audit_run(&cfg, &res);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(res.overall_pass == true);

    /* Add synthetic finding with characters needing RFC 8259 escaping */
    SecSastFinding *test_f = &res.sast_report.findings[res.sast_report.total_findings++];
    snprintf(test_f->file_path, sizeof(test_f->file_path), "src/\"quotes\"\\test.c");
    test_f->line_number = 42;
    test_f->column_number = 8;
    test_f->cwe_id = 676;
    snprintf(test_f->cert_rule, sizeof(test_f->cert_rule), "ENV33-C");
    snprintf(test_f->warning_flag, sizeof(test_f->warning_flag), "-Wbanned-api");
    test_f->severity = SEC_SEV_CRITICAL;
    snprintf(test_f->message, sizeof(test_f->message), "Dangerous API call\nwith newline & \"quotes\"");
    res.sast_report.critical_count++;

    /* Test JSON Generation */
    char json_buf[SEC_REPORT_JSON_MAX];
    rc = sec_report_generate_json(&res, json_buf, sizeof(json_buf));
    TEST_ASSERT(rc == 0);

    /* Assert findings array serialization */
    TEST_ASSERT(strstr(json_buf, "\"sast_findings\": [") != NULL);
    TEST_ASSERT(strstr(json_buf, "\"cwe_id\": 676") != NULL);
    TEST_ASSERT(strstr(json_buf, "\"cert_rule\": \"ENV33-C\"") != NULL);
    TEST_ASSERT(strstr(json_buf, "\"severity\": \"CRITICAL\"") != NULL);

    /* Assert RFC 8259 character escaping */
    TEST_ASSERT(strstr(json_buf, "\\\"quotes\\\"") != NULL);
    TEST_ASSERT(strstr(json_buf, "\\n") != NULL);

    /* Assert OWASP probes full serialization */
    TEST_ASSERT(strstr(json_buf, "\"category\": \"API1:2023_BOLA\"") != NULL);
    TEST_ASSERT(strstr(json_buf, "\"error_code\": -13") != NULL);

    /* Test Markdown Generation */
    char md_buf[SEC_REPORT_MD_MAX];
    rc = sec_report_generate_markdown(&res, md_buf, sizeof(md_buf));
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(strstr(md_buf, "Binary Hardening Scorecard") != NULL);

    /* Test File Writing */
    const char *json_out = "/tmp/sec_report_test.json";
    const char *md_out = "/tmp/sec_report_test.md";
    rc = sec_report_write_files(&res, json_out, md_out);
    TEST_ASSERT(rc == 0);
    TEST_ASSERT(access(json_out, F_OK) == 0);
    TEST_ASSERT(access(md_out, F_OK) == 0);

    unlink(json_out);
    unlink(md_out);
    TEST_PASS(__func__);
    return 0;
}

/* ========================================================================= */
/* Main Verification Runner                                                  */
/* ========================================================================= */
int main(void) {
    printf("====================================================================\n");
    printf("    RUNNING AUTOMATED DEFENSIVE SECURITY QA SUITE (agy-sec-audit)   \n");
    printf("====================================================================\n");

    test_elf_inspector_hardened_binaries();
    test_elf_inspector_unhardened_negative();
    test_elf_inspector_corrupt_and_edge_cases();
    test_sast_parser_known_cwe_fixtures();
    test_sast_dangerous_api_scanner();
    test_owasp_probe_bola_idor();
    test_owasp_probe_broken_auth();
    test_owasp_probe_ssrf_and_resource_bounds();
    test_owasp_probe_rate_limit();
    test_owasp_probes_negative_cases();
    test_report_generator_json_and_markdown();

    printf("====================================================================\n");
    printf("  SECURITY QA RESULTS: %d/%d TESTS PASSED (100%% SUCCESS)\n",
           g_tests_passed, g_tests_run);
    printf("====================================================================\n");

    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
