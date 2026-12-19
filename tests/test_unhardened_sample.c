/**
 * @file test_unhardened_sample.c
 * @brief Standalone unhardened binary sample for security ELF inspector QA testing.
 *
 * Compiled with: -fno-stack-protector -z execstack -no-pie -D_FORTIFY_SOURCE=0 -O0
 * Inspected by test_elf_inspector_unhardened_negative() in test_sec_qa_suite.c
 * to verify detection of unhardened binaries without calling system().
 */

int main(void) {
    return 0;
}
