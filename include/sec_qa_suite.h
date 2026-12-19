/**
 * @file sec_qa_suite.h
 * @brief Automated Defensive Security QA Suite (agy-sec-audit).
 *
 * Implements:
 * 1. SAST 19 MITRE CWE Scanner & SEI CERT C Mapping Parser.
 * 2. ELF64 Binary Hardening Inspector (Full RELRO, Canary, PIE, NX, Fortify).
 * 3. Dynamic OWASP Top 10 API Auditor (BOLA, Broken Auth, SSRF, Rate Limit).
 * 4. Structured JSON & Markdown Security Audit Report Generator.
 *
 * Conforms strictly to ISO C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#ifndef SEC_QA_SUITE_H
#define SEC_QA_SUITE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. Constants & Limits                                                     */
/* ========================================================================= */

#define SEC_MAX_SAST_FINDINGS    256U
#define SEC_MAX_OWASP_PROBES     32U
#define SEC_MAX_PATH_LEN         256U
#define SEC_MAX_MSG_LEN          256U
#define SEC_REPORT_JSON_MAX      65536U
#define SEC_REPORT_MD_MAX        65536U

/* ========================================================================= */
/* 2. Severity and Mapping Types                                             */
/* ========================================================================= */

typedef enum {
    SEC_SEV_NONE     = 0,
    SEC_SEV_INFO     = 1,
    SEC_SEV_LOW      = 2,
    SEC_SEV_MEDIUM   = 3,
    SEC_SEV_HIGH     = 4,
    SEC_SEV_CRITICAL = 5
} SecSeverity;

typedef struct {
    uint32_t    cwe_id;          /**< Numeric CWE ID (e.g. 416) */
    const char *cert_rule;       /**< SEI CERT C Rule ID (e.g. "MEM30-C") */
    const char *gcc_flag;        /**< GCC flag (e.g. "-Wanalyzer-use-after-free") */
    SecSeverity severity;        /**< Severity classification */
    const char *description;     /**< Human readable name */
} SecCweMapping;

typedef struct {
    char        file_path[SEC_MAX_PATH_LEN];
    uint32_t    line_number;
    uint32_t    column_number;
    uint32_t    cwe_id;
    char        cert_rule[16];
    char        warning_flag[64];
    SecSeverity severity;
    char        message[SEC_MAX_MSG_LEN];
} SecSastFinding;

typedef struct {
    uint32_t        total_findings;
    uint32_t        critical_count;
    uint32_t        high_count;
    uint32_t        medium_count;
    uint32_t        low_count;
    SecSastFinding  findings[SEC_MAX_SAST_FINDINGS];
} SecSastReport;

/* ========================================================================= */
/* 3. ELF Binary Hardening Types                                             */
/* ========================================================================= */

typedef enum {
    SEC_RELRO_NONE    = 0,
    SEC_RELRO_PARTIAL = 1,
    SEC_RELRO_FULL    = 2
} SecRelroStatus;

typedef struct {
    char            binary_path[SEC_MAX_PATH_LEN];
    bool            is_elf64;
    SecRelroStatus  relro;
    bool            stack_canary;
    bool            nx_stack;
    bool            pie;
    bool            fortify_source;
    uint32_t        fortify_count;
    bool            all_hardening_passed;
} SecElfHardeningReport;

/* ========================================================================= */
/* 4. OWASP Top 10 API Auditor Types                                         */
/* ========================================================================= */

typedef enum {
    SEC_OWASP_API1_BOLA             = 1,  /**< Broken Object Level Authorization */
    SEC_OWASP_API2_BROKEN_AUTH      = 2,  /**< Broken Authentication */
    SEC_OWASP_API3_BOPLA            = 3,  /**< Broken Object Property Level Auth */
    SEC_OWASP_API4_UNRESTRICTED_RES = 4,  /**< Unrestricted Resource Consumption */
    SEC_OWASP_API5_BFLA             = 5,  /**< Broken Function Level Auth */
    SEC_OWASP_API6_SSRF_BUSINESS    = 6,  /**< Unrestricted Access to Sensitive Business Flows */
    SEC_OWASP_API7_SSRF             = 7,  /**< Server Side Request Forgery */
    SEC_OWASP_API8_RATE_LIMIT       = 8,  /**< Lack of Protection from Automated Threats */
    SEC_OWASP_API9_IMPROPER_INV     = 9,  /**< Improper Inventory Management */
    SEC_OWASP_API10_UNSAFE_CONSUMP  = 10  /**< Unsafe Consumption of APIs */
} SecOwaspCategory;

typedef struct {
    uint32_t            probe_id;
    SecOwaspCategory    category;
    char                name[64];
    char                description[128];
    bool                passed;
    int                 error_code;
    char                detail[SEC_MAX_MSG_LEN];
} SecOwaspProbeResult;

typedef struct {
    uint32_t            total_probes;
    uint32_t            passed_probes;
    uint32_t            failed_probes;
    SecOwaspProbeResult results[SEC_MAX_OWASP_PROBES];
} SecOwaspReport;

/* ========================================================================= */
/* 5. Unified Audit Configuration & Aggregated Results                       */
/* ========================================================================= */

typedef struct {
    const char *target_binary_path;
    const char *sast_log_file;
    const char *sast_source_dir;
    const char *api_target_host;
    uint16_t    api_target_port;
    const char *api_uds_path;
    bool        run_mock_api;
} SecAuditConfig;

typedef struct {
    uint64_t                timestamp_sec;
    bool                    overall_pass;
    SecElfHardeningReport   elf_report;
    SecSastReport           sast_report;
    SecOwaspReport          owasp_report;
} SecAuditResults;

/* ========================================================================= */
/* 6. Public Function Contracts                                              */
/* ========================================================================= */

/**
 * @brief Parse GCC compiler static analysis stderr output into structured findings.
 * @param raw_log Null-terminated string buffer of GCC output.
 * @param log_len Byte length of raw_log.
 * @param out_report Output destination report struct.
 * @return 0 on success, negative errno on failure.
 */
int sec_sast_parse_gcc_output(const char *raw_log, size_t log_len, SecSastReport *out_report);

/**
 * @brief Scan source files directly for prohibited dangerous C APIs (CWE-676).
 * @param source_path Path to C file or directory.
 * @param out_report Output destination report struct.
 * @return 0 on success, negative errno on failure.
 */
int sec_sast_scan_source_code(const char *source_path, SecSastReport *out_report);

/**
 * @brief Lookup mapping by GCC warning flag string.
 */
const SecCweMapping *sec_sast_find_cwe_by_flag(const char *warning_flag);

/**
 * @brief Lookup mapping by numeric CWE ID.
 */
const SecCweMapping *sec_sast_find_cwe_by_id(uint32_t cwe_id);

/**
 * @brief Read and inspect ELF64 binary headers for security hardening.
 * @param elf_path Path to ELF binary on disk.
 * @param out_report Output destination report struct.
 * @return 0 on success, negative errno on failure.
 */
int sec_elf_inspect_binary(const char *elf_path, SecElfHardeningReport *out_report);

/**
 * @brief Execute dynamic OWASP Top 10 API probe suite against target.
 * @param cfg Configuration with endpoint details.
 * @param out_report Output destination report struct.
 * @return 0 on success, negative errno on failure.
 */
int sec_owasp_run_all_probes(const SecAuditConfig *cfg, SecOwaspReport *out_report);

/**
 * @brief Run unified automated security audit (SAST + ELF + OWASP).
 * @param cfg Configuration options.
 * @param out_results Aggregated results struct.
 * @return 0 on success, negative errno on failure.
 */
int sec_audit_run(const SecAuditConfig *cfg, SecAuditResults *out_results);

/**
 * @brief Serialize audit results into RFC 8259 compliant JSON.
 */
int sec_report_generate_json(const SecAuditResults *results, char *out_buf, size_t buf_max);

/**
 * @brief Serialize audit results into GitHub-flavored Markdown.
 */
int sec_report_generate_markdown(const SecAuditResults *results, char *out_buf, size_t buf_max);

/**
 * @brief Write JSON and Markdown reports to specified paths on disk.
 */
int sec_report_write_files(const SecAuditResults *results, const char *json_path, const char *md_path);

#ifdef __cplusplus
}
#endif

#endif /* SEC_QA_SUITE_H */
