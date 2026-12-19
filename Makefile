CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O2 -pthread \
          -D_FORTIFY_SOURCE=3 -fstack-protector-strong \
          -ftrivial-auto-var-init=zero -fstack-clash-protection \
          -fPIE -pie -Wl,-z,relro,-z,now
INCLUDES = -Iinclude
LDFLAGS = -lcrypto -pthread -Wl,-z,noexecstack

SAN_CFLAGS = -std=c11 -Wall -Wextra -Werror -O2 -pthread \
             -fsanitize=address,undefined -fno-omit-frame-pointer \
             -fPIE -pie

TSAN_CFLAGS = -std=c11 -Wall -Wextra -Werror -O2 \
              -fsanitize=thread -fno-omit-frame-pointer \
              -fPIE -pie

# Milestone 1 Sources
M1_SRCS = src/cdp_pipe.c src/cdp_dom_inject.c
M1_OBJS = build/cdp_pipe.o build/cdp_dom_inject.o
M1_TEST_SRC = tests/test_cdp_pipe.c
M1_TEST_BIN = bin/test_cdp_pipe
M1_SAN_BIN = bin/test_cdp_pipe_san
STRESS_SRC = tests/stress_test_cdp.c
STRESS_BIN = bin/stress_test_cdp
STRESS_SAN_BIN = bin/stress_test_cdp_san
ADV_SRC = tests/adversarial_test_stealth.c
ADV_BIN = bin/adversarial_test_stealth
ADV_SAN_BIN = bin/adversarial_test_stealth_san

# Milestone 2 Sources & Core Primitives
CORE_SRCS = src/sys_core.c src/sys_wal.c
M2_SRCS = src/kite_ticker.c src/kite_quote_cache.c src/kite_order_engine.c src/kite_mcp_server.c $(CORE_SRCS)
M2_OBJS = build/kite_ticker.o build/kite_quote_cache.o build/kite_order_engine.o build/kite_mcp_server.o build/sys_core.o build/sys_wal.o

TICKER_TEST_SRC = tests/test_kite_ticker.c
TICKER_TEST_BIN = bin/test_kite_ticker
TICKER_SAN_BIN = bin/test_kite_ticker_san

CACHE_TEST_SRC = tests/test_kite_quote_cache.c
CACHE_TEST_BIN = bin/test_kite_quote_cache
CACHE_SAN_BIN = bin/test_kite_quote_cache_san

ADV_CACHE_SRC = tests/adversarial_quote_cache_stress.c
ADV_CACHE_BIN = bin/adversarial_quote_cache_stress
ADV_CACHE_SAN_BIN = bin/adversarial_quote_cache_stress_san
ADV_CACHE_TSAN_BIN = bin/adversarial_quote_cache_stress_tsan

SAFETY_TEST_SRC = tests/test_kite_safety_gate.c
SAFETY_TEST_BIN = bin/test_kite_safety_gate
SAFETY_SAN_BIN = bin/test_kite_safety_gate_san

ADV_SAFETY_SRC = tests/test_kite_adversarial.c
ADV_SAFETY_BIN = bin/test_kite_adversarial
ADV_SAFETY_SAN_BIN = bin/test_kite_adversarial_san

ADV_CONCURRENCY_SRC = tests/test_challenger_m2_concurrency.c
ADV_CONCURRENCY_BIN = bin/test_challenger_m2_concurrency
ADV_CONCURRENCY_SAN_BIN = bin/test_challenger_m2_concurrency_san

# Milestone 3 Sources & Testing Primitives
M3_SRCS = src/biometric_crypto.c src/biometric_bridge.c src/apk_pipeline.c
M3_OBJS = build/biometric_crypto.o build/biometric_bridge.o build/apk_pipeline.o

BIO_TEST_SRC = tests/test_biometric_bridge.c
BIO_TEST_BIN = bin/test_biometric_bridge
BIO_SAN_BIN = bin/test_biometric_bridge_san

APK_TEST_SRC = tests/test_apk_pipeline.c
APK_TEST_BIN = bin/test_apk_pipeline
APK_SAN_BIN = bin/test_apk_pipeline_san

ADV_M3_NETWORK_SRC = tests/test_challenger_m3_network.c
ADV_M3_NETWORK_BIN = bin/test_challenger_m3_network
ADV_M3_NETWORK_SAN_BIN = bin/test_challenger_m3_network_san

ADV_M3_CRYPTO_SRC = tests/test_crypto_adversarial.c
ADV_M3_CRYPTO_BIN = bin/test_crypto_adversarial
ADV_M3_CRYPTO_SAN_BIN = bin/test_crypto_adversarial_san

ADV_M3_DEEP_CRYPTO_SRC = tests/test_challenger_m3_deep_crypto.c
ADV_M3_DEEP_CRYPTO_BIN = bin/test_challenger_m3_deep_crypto
ADV_M3_DEEP_CRYPTO_SAN_BIN = bin/test_challenger_m3_deep_crypto_san

ADV_M4_WORKFLOW_SRC = tests/test_challenger_m4_workflow.c
ADV_M4_WORKFLOW_BIN = bin/test_challenger_m4_workflow
ADV_M4_WORKFLOW_SAN_BIN = bin/test_challenger_m4_workflow_san

ADV_M4_SANDBOX_SEC_SRC = tests/test_challenger_m4_sandbox_sec.c
ADV_M4_SANDBOX_SEC_BIN = bin/test_challenger_m4_sandbox_sec
ADV_M4_SANDBOX_SEC_SAN_BIN = bin/test_challenger_m4_sandbox_sec_san

# Milestone 4 Sources & Targets
M4_SRCS = src/workflow_engine.c src/sandbox_manager.c src/sec_qa_suite.c
M4_OBJS = build/workflow_engine.o build/sandbox_manager.o build/sec_qa_suite.o

WORKFLOW_TEST_SRC = tests/test_workflow_engine.c
WORKFLOW_TEST_BIN = bin/test_workflow_engine
WORKFLOW_SAN_BIN  = bin/test_workflow_engine_san

SANDBOX_TEST_SRC = tests/test_sandbox_manager.c
SANDBOX_TEST_BIN = bin/test_sandbox_manager
SANDBOX_SAN_BIN  = bin/test_sandbox_manager_san

SEC_QA_TEST_SRC = tests/test_sec_qa_suite.c
SEC_QA_TEST_BIN = bin/test_sec_qa_suite
SEC_QA_SAN_BIN  = bin/test_sec_qa_suite_san

# Milestone 5 Sources & Targets
M5_SRCS = src/llm_engine.c
M5_OBJS = build/llm_engine.o
LLM_TEST_SRC = tests/test_llm_engine.c
LLM_TEST_BIN = bin/test_llm_engine
LLM_SAN_BIN  = bin/test_llm_engine_san
ADV_M5_GGUF_SRC = tests/test_challenger_m5_gguf.c
ADV_M5_GGUF_BIN = bin/test_challenger_m5_gguf
ADV_M5_GGUF_SAN_BIN = bin/test_challenger_m5_gguf_san
ADV_M5_MATH_SRC = tests/test_challenger_m5_math.c
ADV_M5_MATH_BIN = bin/test_challenger_m5_math
ADV_M5_MATH_SAN_BIN = bin/test_challenger_m5_math_san

UNHARDENED_SAMPLE_SRC = tests/test_unhardened_sample.c
UNHARDENED_SAMPLE_BIN = bin/test_unhardened_sample

# Milestone 6 Unified Host CLI
CLI_SRC = src/main_cli.c
CLI_BIN = bin/main_cli
CLI_SAN_BIN = bin/main_cli_san

# Milestone 6 Dual Track Opaque-Box E2E Test Suite
E2E_SRCS = e2e_tests/runner.c \
           e2e_tests/tier1_features/test_tier1_m1_cdp.c \
           e2e_tests/tier1_features/test_tier1_m2_kite.c \
           e2e_tests/tier1_features/test_tier1_m3_biometric.c \
           e2e_tests/tier1_features/test_tier1_m4_sandbox.c \
           e2e_tests/tier1_features/test_tier1_m5_llm.c \
           e2e_tests/tier1_features/test_tier1_m6_cli.c \
           e2e_tests/tier2_boundaries/test_tier2_m1_cdp.c \
           e2e_tests/tier2_boundaries/test_tier2_m2_kite.c \
           e2e_tests/tier2_boundaries/test_tier2_m3_biometric.c \
           e2e_tests/tier2_boundaries/test_tier2_m4_sandbox.c \
           e2e_tests/tier2_boundaries/test_tier2_m5_llm.c \
           e2e_tests/tier2_boundaries/test_tier2_m6_cli.c \
           e2e_tests/tier3_pairwise/test_tier3_pipe_pairs.c \
           e2e_tests/tier3_pairwise/test_tier3_kite_pairs.c \
           e2e_tests/tier3_pairwise/test_tier3_crypto_pairs.c \
           e2e_tests/tier3_pairwise/test_tier3_system_pairs.c \
           e2e_tests/tier3_pairwise/test_tier3_llm_pairs.c \
           e2e_tests/tier3_pairwise/test_tier3_audit_pairs.c \
           e2e_tests/tier4_scenarios/test_tier4_scenarios.c

E2E_ALL_OBJS = build/cdp_pipe.o build/cdp_dom_inject.o \
               build/kite_ticker.o build/kite_quote_cache.o build/kite_order_engine.o build/kite_mcp_server.o \
               build/biometric_crypto.o build/biometric_bridge.o build/apk_pipeline.o \
               build/workflow_engine.o build/sandbox_manager.o build/sec_qa_suite.o \
               build/llm_engine.o build/sys_core.o build/sys_wal.o

E2E_TEST_BIN = bin/e2e_test_runner
E2E_SAN_BIN  = bin/e2e_test_runner_san

ALL_TEST_BINS = $(M1_TEST_BIN) $(TICKER_TEST_BIN) $(CACHE_TEST_BIN) $(SAFETY_TEST_BIN) $(BIO_TEST_BIN) $(APK_TEST_BIN) $(WORKFLOW_TEST_BIN) $(SANDBOX_TEST_BIN) $(SEC_QA_TEST_BIN) $(UNHARDENED_SAMPLE_BIN) $(LLM_TEST_BIN) $(CLI_BIN) $(E2E_TEST_BIN)
ALL_SAN_BINS = $(M1_SAN_BIN) $(TICKER_SAN_BIN) $(CACHE_SAN_BIN) $(SAFETY_SAN_BIN) $(BIO_SAN_BIN) $(APK_SAN_BIN) $(WORKFLOW_SAN_BIN) $(SANDBOX_SAN_BIN) $(SEC_QA_SAN_BIN) $(LLM_SAN_BIN) $(CLI_SAN_BIN) $(E2E_SAN_BIN)

.PHONY: all test test-m1 test-m2 test-m3 test-m4 test-m5 test-ticker test-cache test-safety test-bio test-apk test-workflow test-sandbox test-sec-qa test-e2e test-e2e-tap sanitize sanitize-m1 sanitize-m2 sanitize-m3 sanitize-m4 sanitize-m5 sanitize-e2e stress stress-san adversarial adversarial-san adv-cache adv-cache-san adv-cache-tsan adv-safety adv-safety-san adv-concurrency adv-concurrency-san adv-m3-network adv-m3-network-san adv-m3-crypto adv-m3-crypto-san adv-m3-deep adv-m3-deep-san adv-m4-workflow adv-m4-workflow-san adv-m4-sandbox-sec adv-m4-sandbox-sec-san adv-m5-gguf adv-m5-gguf-san adv-m5-math adv-m5-math-san adv-all check check-dongle-safety sast clean

all: $(ALL_TEST_BINS)

build/%.o: src/%.c | build
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Milestone 1 Binaries
$(M1_TEST_BIN): $(M1_OBJS) $(M1_TEST_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) $(M1_OBJS) $(M1_TEST_SRC) -o $@

$(STRESS_BIN): $(M1_OBJS) $(STRESS_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) $(M1_OBJS) $(STRESS_SRC) -o $@

$(ADV_BIN): $(M1_OBJS) $(ADV_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) $(M1_OBJS) $(ADV_SRC) -o $@

# Milestone 2 Binaries
$(TICKER_TEST_BIN): build/kite_ticker.o build/sys_core.o $(TICKER_TEST_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) build/kite_ticker.o build/sys_core.o $(TICKER_TEST_SRC) $(LDFLAGS) -o $@

$(CACHE_TEST_BIN): build/kite_quote_cache.o build/kite_ticker.o build/sys_core.o $(CACHE_TEST_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) build/kite_quote_cache.o build/kite_ticker.o build/sys_core.o $(CACHE_TEST_SRC) $(LDFLAGS) -o $@

$(ADV_CACHE_BIN): build/kite_quote_cache.o build/kite_ticker.o build/sys_core.o $(ADV_CACHE_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) build/kite_quote_cache.o build/kite_ticker.o build/sys_core.o $(ADV_CACHE_SRC) $(LDFLAGS) -o $@ -lm

$(SAFETY_TEST_BIN): $(M2_OBJS) $(SAFETY_TEST_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) $(M2_OBJS) $(SAFETY_TEST_SRC) $(LDFLAGS) -o $@

$(ADV_SAFETY_BIN): $(M2_OBJS) $(ADV_SAFETY_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) $(M2_OBJS) $(ADV_SAFETY_SRC) $(LDFLAGS) -o $@

$(ADV_CONCURRENCY_BIN): $(M2_OBJS) $(ADV_CONCURRENCY_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) $(M2_OBJS) $(ADV_CONCURRENCY_SRC) $(LDFLAGS) -o $@

# Milestone 3 Binaries
$(BIO_TEST_BIN): build/biometric_crypto.o build/biometric_bridge.o build/sys_core.o build/sys_wal.o build/cdp_pipe.o build/cdp_dom_inject.o build/kite_order_engine.o build/kite_quote_cache.o build/kite_ticker.o $(BIO_TEST_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) build/biometric_crypto.o build/biometric_bridge.o build/sys_core.o build/sys_wal.o build/cdp_pipe.o build/cdp_dom_inject.o build/kite_order_engine.o build/kite_quote_cache.o build/kite_ticker.o $(BIO_TEST_SRC) $(LDFLAGS) -o $@

$(APK_TEST_BIN): build/apk_pipeline.o build/sys_core.o build/sys_wal.o $(APK_TEST_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) build/apk_pipeline.o build/sys_core.o build/sys_wal.o $(APK_TEST_SRC) $(LDFLAGS) -o $@

$(ADV_M3_NETWORK_BIN): build/biometric_crypto.o build/biometric_bridge.o build/sys_core.o build/sys_wal.o build/cdp_pipe.o build/cdp_dom_inject.o build/kite_order_engine.o build/kite_quote_cache.o build/kite_ticker.o $(ADV_M3_NETWORK_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) build/biometric_crypto.o build/biometric_bridge.o build/sys_core.o build/sys_wal.o build/cdp_pipe.o build/cdp_dom_inject.o build/kite_order_engine.o build/kite_quote_cache.o build/kite_ticker.o $(ADV_M3_NETWORK_SRC) $(LDFLAGS) -o $@

$(ADV_M3_CRYPTO_BIN): build/biometric_crypto.o build/biometric_bridge.o build/sys_core.o build/sys_wal.o build/cdp_pipe.o build/cdp_dom_inject.o build/kite_order_engine.o build/kite_quote_cache.o build/kite_ticker.o $(ADV_M3_CRYPTO_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) build/biometric_crypto.o build/biometric_bridge.o build/sys_core.o build/sys_wal.o build/cdp_pipe.o build/cdp_dom_inject.o build/kite_order_engine.o build/kite_quote_cache.o build/kite_ticker.o $(ADV_M3_CRYPTO_SRC) $(LDFLAGS) -o $@

$(ADV_M3_DEEP_CRYPTO_BIN): build/biometric_crypto.o build/biometric_bridge.o build/sys_core.o build/sys_wal.o build/cdp_pipe.o build/cdp_dom_inject.o build/kite_order_engine.o build/kite_quote_cache.o build/kite_ticker.o $(ADV_M3_DEEP_CRYPTO_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) build/biometric_crypto.o build/biometric_bridge.o build/sys_core.o build/sys_wal.o build/cdp_pipe.o build/cdp_dom_inject.o build/kite_order_engine.o build/kite_quote_cache.o build/kite_ticker.o $(ADV_M3_DEEP_CRYPTO_SRC) $(LDFLAGS) -o $@

# Milestone 4 Binaries
$(WORKFLOW_TEST_BIN): build/workflow_engine.o build/biometric_crypto.o build/biometric_bridge.o build/kite_order_engine.o build/kite_quote_cache.o build/kite_ticker.o build/cdp_pipe.o build/cdp_dom_inject.o build/sys_core.o build/sys_wal.o $(WORKFLOW_TEST_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) $^ $(LDFLAGS) -o $@

$(SANDBOX_TEST_BIN): build/sandbox_manager.o build/sys_core.o $(SANDBOX_TEST_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) $^ $(LDFLAGS) -o $@

$(UNHARDENED_SAMPLE_BIN): $(UNHARDENED_SAMPLE_SRC) | bin
	$(CC) -O0 -fno-stack-protector -z execstack -no-pie -D_FORTIFY_SOURCE=0 $< -o $@

$(SEC_QA_TEST_BIN): build/sec_qa_suite.o build/workflow_engine.o build/biometric_crypto.o build/biometric_bridge.o build/kite_order_engine.o build/kite_quote_cache.o build/kite_ticker.o build/cdp_pipe.o build/cdp_dom_inject.o build/sys_core.o build/sys_wal.o $(SEC_QA_TEST_SRC) $(UNHARDENED_SAMPLE_BIN) | bin
	$(CC) $(CFLAGS) $(INCLUDES) build/sec_qa_suite.o build/workflow_engine.o build/biometric_crypto.o build/biometric_bridge.o build/kite_order_engine.o build/kite_quote_cache.o build/kite_ticker.o build/cdp_pipe.o build/cdp_dom_inject.o build/sys_core.o build/sys_wal.o $(SEC_QA_TEST_SRC) $(LDFLAGS) -o $@

$(ADV_M4_WORKFLOW_BIN): build/workflow_engine.o build/biometric_crypto.o build/biometric_bridge.o build/kite_order_engine.o build/kite_quote_cache.o build/kite_ticker.o build/cdp_pipe.o build/cdp_dom_inject.o build/sys_core.o build/sys_wal.o $(ADV_M4_WORKFLOW_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) $^ $(LDFLAGS) -o $@

$(ADV_M4_SANDBOX_SEC_BIN): build/sandbox_manager.o build/sec_qa_suite.o build/workflow_engine.o build/biometric_crypto.o build/biometric_bridge.o build/kite_order_engine.o build/kite_quote_cache.o build/kite_ticker.o build/cdp_pipe.o build/cdp_dom_inject.o build/sys_core.o build/sys_wal.o $(ADV_M4_SANDBOX_SEC_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) $^ $(LDFLAGS) -o $@

# Milestone 5 Binaries
$(LLM_TEST_BIN): build/llm_engine.o build/sys_core.o $(LLM_TEST_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) $^ -lm -o $@

$(ADV_M5_GGUF_BIN): build/llm_engine.o build/sys_core.o $(ADV_M5_GGUF_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) $^ -lm -o $@

$(ADV_M5_MATH_BIN): build/llm_engine.o build/sys_core.o $(ADV_M5_MATH_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) $^ -lm -o $@

# Test Targets
test: $(ALL_TEST_BINS)
	./$(M1_TEST_BIN)
	./$(TICKER_TEST_BIN)
	./$(CACHE_TEST_BIN)
	./$(SAFETY_TEST_BIN)
	./$(BIO_TEST_BIN)
	./$(APK_TEST_BIN)
	./$(WORKFLOW_TEST_BIN)
	./$(SANDBOX_TEST_BIN)
	./$(SEC_QA_TEST_BIN)
	./$(LLM_TEST_BIN)

test-m1: $(M1_TEST_BIN)
	./$(M1_TEST_BIN)

test-m2: $(TICKER_TEST_BIN) $(CACHE_TEST_BIN) $(SAFETY_TEST_BIN)
	./$(TICKER_TEST_BIN)
	./$(CACHE_TEST_BIN)
	./$(SAFETY_TEST_BIN)

test-m3: $(BIO_TEST_BIN) $(APK_TEST_BIN) $(ADV_M3_NETWORK_BIN) $(ADV_M3_CRYPTO_BIN) $(ADV_M3_DEEP_CRYPTO_BIN)
	./$(BIO_TEST_BIN)
	./$(APK_TEST_BIN)
	./$(ADV_M3_NETWORK_BIN)
	./$(ADV_M3_CRYPTO_BIN)
	./$(ADV_M3_DEEP_CRYPTO_BIN)

test-m4: $(WORKFLOW_TEST_BIN) $(SANDBOX_TEST_BIN) $(SEC_QA_TEST_BIN)
	./$(WORKFLOW_TEST_BIN)
	./$(SANDBOX_TEST_BIN)
	./$(SEC_QA_TEST_BIN)

test-m5: $(LLM_TEST_BIN)
	./$(LLM_TEST_BIN)

test-workflow: $(WORKFLOW_TEST_BIN)
	./$(WORKFLOW_TEST_BIN)

test-sandbox: $(SANDBOX_TEST_BIN)
	./$(SANDBOX_TEST_BIN)

test-sec-qa: $(SEC_QA_TEST_BIN)
	./$(SEC_QA_TEST_BIN)

test-bio: $(BIO_TEST_BIN)
	./$(BIO_TEST_BIN)

test-apk: $(APK_TEST_BIN)
	./$(APK_TEST_BIN)

test-ticker: $(TICKER_TEST_BIN)
	./$(TICKER_TEST_BIN)

test-cache: $(CACHE_TEST_BIN)
	./$(CACHE_TEST_BIN)

test-safety: $(SAFETY_TEST_BIN)
	./$(SAFETY_TEST_BIN)

# Sanitizer Binaries
$(M1_SAN_BIN): $(M1_SRCS) $(M1_TEST_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) $(M1_SRCS) $(M1_TEST_SRC) -o $@

$(TICKER_SAN_BIN): src/kite_ticker.c src/sys_core.c $(TICKER_TEST_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) src/kite_ticker.c src/sys_core.c $(TICKER_TEST_SRC) $(LDFLAGS) -o $@

$(CACHE_SAN_BIN): src/kite_quote_cache.c src/kite_ticker.c src/sys_core.c $(CACHE_TEST_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) src/kite_quote_cache.c src/kite_ticker.c src/sys_core.c $(CACHE_TEST_SRC) $(LDFLAGS) -o $@

$(ADV_CACHE_SAN_BIN): src/kite_quote_cache.c src/kite_ticker.c src/sys_core.c $(ADV_CACHE_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) src/kite_quote_cache.c src/kite_ticker.c src/sys_core.c $(ADV_CACHE_SRC) $(LDFLAGS) -o $@ -lm

$(ADV_CACHE_TSAN_BIN): src/kite_quote_cache.c src/kite_ticker.c src/sys_core.c $(ADV_CACHE_SRC) | bin
	$(CC) $(TSAN_CFLAGS) $(INCLUDES) src/kite_quote_cache.c src/kite_ticker.c src/sys_core.c $(ADV_CACHE_SRC) $(LDFLAGS) -o $@ -lm

adv-cache: $(ADV_CACHE_BIN)
	./$(ADV_CACHE_BIN)

adv-cache-san: $(ADV_CACHE_SAN_BIN)
	./$(ADV_CACHE_SAN_BIN)

adv-cache-tsan: $(ADV_CACHE_TSAN_BIN)
	./$(ADV_CACHE_TSAN_BIN)

$(SAFETY_SAN_BIN): $(M2_SRCS) $(SAFETY_TEST_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) $(M2_SRCS) $(SAFETY_TEST_SRC) $(LDFLAGS) -o $@

$(ADV_SAFETY_SAN_BIN): $(M2_SRCS) $(ADV_SAFETY_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) $(M2_SRCS) $(ADV_SAFETY_SRC) $(LDFLAGS) -o $@

$(ADV_CONCURRENCY_SAN_BIN): $(M2_SRCS) $(ADV_CONCURRENCY_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) $(M2_SRCS) $(ADV_CONCURRENCY_SRC) $(LDFLAGS) -o $@

$(BIO_SAN_BIN): src/biometric_crypto.c src/biometric_bridge.c src/sys_core.c src/sys_wal.c src/cdp_pipe.c src/cdp_dom_inject.c src/kite_order_engine.c src/kite_quote_cache.c src/kite_ticker.c $(BIO_TEST_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) src/biometric_crypto.c src/biometric_bridge.c src/sys_core.c src/sys_wal.c src/cdp_pipe.c src/cdp_dom_inject.c src/kite_order_engine.c src/kite_quote_cache.c src/kite_ticker.c $(BIO_TEST_SRC) $(LDFLAGS) -o $@

$(APK_SAN_BIN): src/apk_pipeline.c src/sys_core.c src/sys_wal.c $(APK_TEST_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) src/apk_pipeline.c src/sys_core.c src/sys_wal.c $(APK_TEST_SRC) $(LDFLAGS) -o $@

$(ADV_M3_NETWORK_SAN_BIN): src/biometric_crypto.c src/biometric_bridge.c src/sys_core.c src/sys_wal.c src/cdp_pipe.c src/cdp_dom_inject.c src/kite_order_engine.c src/kite_quote_cache.c src/kite_ticker.c $(ADV_M3_NETWORK_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) src/biometric_crypto.c src/biometric_bridge.c src/sys_core.c src/sys_wal.c src/cdp_pipe.c src/cdp_dom_inject.c src/kite_order_engine.c src/kite_quote_cache.c src/kite_ticker.c $(ADV_M3_NETWORK_SRC) $(LDFLAGS) -o $@

$(ADV_M3_CRYPTO_SAN_BIN): src/biometric_crypto.c src/biometric_bridge.c src/sys_core.c src/sys_wal.c src/cdp_pipe.c src/cdp_dom_inject.c src/kite_order_engine.c src/kite_quote_cache.c src/kite_ticker.c $(ADV_M3_CRYPTO_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) src/biometric_crypto.c src/biometric_bridge.c src/sys_core.c src/sys_wal.c src/cdp_pipe.c src/cdp_dom_inject.c src/kite_order_engine.c src/kite_quote_cache.c src/kite_ticker.c $(ADV_M3_CRYPTO_SRC) $(LDFLAGS) -o $@

$(ADV_M3_DEEP_CRYPTO_SAN_BIN): src/biometric_crypto.c src/biometric_bridge.c src/sys_core.c src/sys_wal.c src/cdp_pipe.c src/cdp_dom_inject.c src/kite_order_engine.c src/kite_quote_cache.c src/kite_ticker.c $(ADV_M3_DEEP_CRYPTO_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) src/biometric_crypto.c src/biometric_bridge.c src/sys_core.c src/sys_wal.c src/cdp_pipe.c src/cdp_dom_inject.c src/kite_order_engine.c src/kite_quote_cache.c src/kite_ticker.c $(ADV_M3_DEEP_CRYPTO_SRC) $(LDFLAGS) -o $@

adv-m3-crypto: $(ADV_M3_CRYPTO_BIN)
	./$(ADV_M3_CRYPTO_BIN)

adv-m3-crypto-san: $(ADV_M3_CRYPTO_SAN_BIN)
	./$(ADV_M3_CRYPTO_SAN_BIN)

adv-m3-deep: $(ADV_M3_DEEP_CRYPTO_BIN)
	./$(ADV_M3_DEEP_CRYPTO_BIN)

adv-m3-deep-san: $(ADV_M3_DEEP_CRYPTO_SAN_BIN)
	./$(ADV_M3_DEEP_CRYPTO_SAN_BIN)

adv-m3-network: $(ADV_M3_NETWORK_BIN)
	./$(ADV_M3_NETWORK_BIN)

adv-m3-network-san: $(ADV_M3_NETWORK_SAN_BIN)
	./$(ADV_M3_NETWORK_SAN_BIN)

adv-safety: $(ADV_SAFETY_BIN)
	./$(ADV_SAFETY_BIN)

adv-safety-san: $(ADV_SAFETY_SAN_BIN)
	./$(ADV_SAFETY_SAN_BIN)

adv-concurrency: $(ADV_CONCURRENCY_BIN)
	./$(ADV_CONCURRENCY_BIN)

adv-concurrency-san: $(ADV_CONCURRENCY_SAN_BIN)
	./$(ADV_CONCURRENCY_SAN_BIN)

adv-all: adv-cache adv-safety adv-concurrency adv-m3-network adv-m3-crypto adv-m3-deep adv-m4-workflow adv-m4-sandbox-sec

check: check-dongle-safety test adv-cache adv-safety adv-concurrency adv-m3-network adv-m3-crypto adv-m3-deep adv-m4-workflow adv-m4-sandbox-sec sanitize adv-cache-san adv-safety-san adv-concurrency-san adv-m3-network-san adv-m3-crypto-san adv-m3-deep-san adv-m4-workflow-san adv-m4-sandbox-sec-san test-e2e sanitize-e2e

check-dongle-safety:
	@echo "Auditing codebase against forbidden flash/MTD write commands..."
	@! grep -rnE "AT\^GODLOAD|AT\^NVWREX|AT\^FLASH|DATALOCK|/dev/mtd" src/ include/ e2e_tests/ || (echo "FATAL: Forbidden dongle flashing command detected!" && exit 1)
	@echo "PASS: Zero dangerous flash/MTD write commands detected."

sast: $(CLI_BIN)
	./$(CLI_BIN) --audit

# Milestone 4 Sanitizer Binaries
$(WORKFLOW_SAN_BIN): src/workflow_engine.c src/biometric_crypto.c src/biometric_bridge.c src/kite_order_engine.c src/kite_quote_cache.c src/kite_ticker.c src/cdp_pipe.c src/cdp_dom_inject.c src/sys_core.c src/sys_wal.c $(WORKFLOW_TEST_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) $^ $(LDFLAGS) -o $@

$(SANDBOX_SAN_BIN): src/sandbox_manager.c src/sys_core.c $(SANDBOX_TEST_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) $^ $(LDFLAGS) -o $@

$(SEC_QA_SAN_BIN): src/sec_qa_suite.c src/workflow_engine.c src/biometric_crypto.c src/biometric_bridge.c src/kite_order_engine.c src/kite_quote_cache.c src/kite_ticker.c src/cdp_pipe.c src/cdp_dom_inject.c src/sys_core.c src/sys_wal.c $(SEC_QA_TEST_SRC) $(UNHARDENED_SAMPLE_BIN) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) src/sec_qa_suite.c src/workflow_engine.c src/biometric_crypto.c src/biometric_bridge.c src/kite_order_engine.c src/kite_quote_cache.c src/kite_ticker.c src/cdp_pipe.c src/cdp_dom_inject.c src/sys_core.c src/sys_wal.c $(SEC_QA_TEST_SRC) $(LDFLAGS) -o $@

$(ADV_M4_WORKFLOW_SAN_BIN): src/workflow_engine.c src/biometric_crypto.c src/biometric_bridge.c src/kite_order_engine.c src/kite_quote_cache.c src/kite_ticker.c src/cdp_pipe.c src/cdp_dom_inject.c src/sys_core.c src/sys_wal.c $(ADV_M4_WORKFLOW_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) $^ $(LDFLAGS) -o $@

$(ADV_M4_SANDBOX_SEC_SAN_BIN): src/sandbox_manager.c src/sec_qa_suite.c src/workflow_engine.c src/biometric_crypto.c src/biometric_bridge.c src/kite_order_engine.c src/kite_quote_cache.c src/kite_ticker.c src/cdp_pipe.c src/cdp_dom_inject.c src/sys_core.c src/sys_wal.c $(ADV_M4_SANDBOX_SEC_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) $^ $(LDFLAGS) -o $@

# Milestone 5 Sanitizer Binaries
$(LLM_SAN_BIN): src/llm_engine.c src/sys_core.c $(LLM_TEST_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) $^ -lm -o $@

$(ADV_M5_GGUF_SAN_BIN): src/llm_engine.c src/sys_core.c $(ADV_M5_GGUF_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) $^ -lm -o $@

$(ADV_M5_MATH_SAN_BIN): src/llm_engine.c src/sys_core.c $(ADV_M5_MATH_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) $^ -lm -o $@

adv-m5-gguf: $(ADV_M5_GGUF_BIN)
	./$(ADV_M5_GGUF_BIN)

adv-m5-gguf-san: $(ADV_M5_GGUF_SAN_BIN)
	./$(ADV_M5_GGUF_SAN_BIN)

adv-m5-math: $(ADV_M5_MATH_BIN)
	./$(ADV_M5_MATH_BIN)

adv-m5-math-san: $(ADV_M5_MATH_SAN_BIN)
	./$(ADV_M5_MATH_SAN_BIN)

build/bin/gcc: | build
	@mkdir -p build/bin
	@printf '#!/bin/sh\nexec /usr/bin/gcc -fno-builtin-malloc "$$@"\n' > $@
	@chmod +x $@

adv-m4-workflow: $(ADV_M4_WORKFLOW_BIN)
	./$(ADV_M4_WORKFLOW_BIN)

adv-m4-workflow-san: $(ADV_M4_WORKFLOW_SAN_BIN)
	./$(ADV_M4_WORKFLOW_SAN_BIN)

adv-m4-sandbox-sec: $(ADV_M4_SANDBOX_SEC_BIN) build/bin/gcc
	PATH="$(CURDIR)/build/bin:$$PATH" ./$(ADV_M4_SANDBOX_SEC_BIN)

adv-m4-sandbox-sec-san: $(ADV_M4_SANDBOX_SEC_SAN_BIN) build/bin/gcc
	PATH="$(CURDIR)/build/bin:$$PATH" ./$(ADV_M4_SANDBOX_SEC_SAN_BIN)

sanitize: $(ALL_SAN_BINS)
	./$(M1_SAN_BIN)
	./$(TICKER_SAN_BIN)
	./$(CACHE_SAN_BIN)
	./$(SAFETY_SAN_BIN)
	./$(BIO_SAN_BIN)
	./$(APK_SAN_BIN)
	./$(WORKFLOW_SAN_BIN)
	./$(SANDBOX_SAN_BIN)
	./$(SEC_QA_SAN_BIN)
	./$(LLM_SAN_BIN)

sanitize-m1: $(M1_SAN_BIN)
	./$(M1_SAN_BIN)

sanitize-m2: $(TICKER_SAN_BIN) $(CACHE_SAN_BIN) $(SAFETY_SAN_BIN)
	./$(TICKER_SAN_BIN)
	./$(CACHE_SAN_BIN)
	./$(SAFETY_SAN_BIN)

sanitize-m3: $(BIO_SAN_BIN) $(APK_SAN_BIN) $(ADV_M3_NETWORK_SAN_BIN) $(ADV_M3_CRYPTO_SAN_BIN) $(ADV_M3_DEEP_CRYPTO_SAN_BIN)
	./$(BIO_SAN_BIN)
	./$(APK_SAN_BIN)
	./$(ADV_M3_NETWORK_SAN_BIN)
	./$(ADV_M3_CRYPTO_SAN_BIN)
	./$(ADV_M3_DEEP_CRYPTO_SAN_BIN)

sanitize-m4: $(WORKFLOW_SAN_BIN) $(SANDBOX_SAN_BIN) $(SEC_QA_SAN_BIN)
	./$(WORKFLOW_SAN_BIN)
	./$(SANDBOX_SAN_BIN)
	./$(SEC_QA_SAN_BIN)

sanitize-m5: $(LLM_SAN_BIN)
	./$(LLM_SAN_BIN)

stress: $(STRESS_BIN)
	./$(STRESS_BIN)

stress-san: $(M1_SRCS) $(STRESS_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) $(M1_SRCS) $(STRESS_SRC) -o $(STRESS_SAN_BIN)
	./$(STRESS_SAN_BIN)

adversarial: $(ADV_BIN)
	./$(ADV_BIN)

adversarial-san: $(M1_SRCS) $(ADV_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) $(M1_SRCS) $(ADV_SRC) -o $(ADV_SAN_BIN)
	./$(ADV_SAN_BIN)

# Milestone 6 Binaries & Test Targets
$(CLI_BIN): $(E2E_ALL_OBJS) $(CLI_SRC) | bin
	$(CC) $(CFLAGS) $(INCLUDES) $^ $(LDFLAGS) -lm -o $@

$(CLI_SAN_BIN): $(M1_SRCS) $(M2_SRCS) $(M3_SRCS) $(M4_SRCS) $(M5_SRCS) $(CLI_SRC) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) $^ $(LDFLAGS) -lm -o $@

$(E2E_TEST_BIN): $(E2E_ALL_OBJS) $(E2E_SRCS) | bin
	$(CC) $(CFLAGS) $(INCLUDES) -Ie2e_tests $(E2E_ALL_OBJS) $(E2E_SRCS) $(LDFLAGS) -lm -o $@

$(E2E_SAN_BIN): $(M1_SRCS) $(M2_SRCS) $(M3_SRCS) $(M4_SRCS) $(M5_SRCS) $(E2E_SRCS) | bin
	$(CC) $(SAN_CFLAGS) $(INCLUDES) -Ie2e_tests $^ $(LDFLAGS) -lm -o $@

test-e2e: $(E2E_TEST_BIN)
	./$(E2E_TEST_BIN) --all

test-e2e-tap: $(E2E_TEST_BIN)
	./$(E2E_TEST_BIN) --all --tap

sanitize-e2e: $(E2E_SAN_BIN)
	./$(E2E_SAN_BIN) --all

build:
	mkdir -p build

bin:
	mkdir -p bin

clean:
	rm -rf build bin /tmp/cdp_pipe_* /tmp/test_kite_wal* /tmp/test_safety_wal* /tmp/test_bio_bridge_*
