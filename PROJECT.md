# Project: Zero-Latency Browser Automation & Smartphone Biometric Security Platform

## Architecture
The platform is an ultra-low latency, privacy-preserving systems engineering architecture built entirely in pure C11. It couples direct hardware-level browser control (CDP anonymous pipes) with a hardware-backed smartphone biometric authorization bridge (Nothing Phone 2a), a deterministic workflow engine, lightweight Linux sandboxing, a local small quantized LLM runtime, and an automated defensive security QA suite.

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ LINUX HOST (Core i3-1125G4 Tiger Lake @ 2.0GHz, ~2.6 GB Avail RAM, No Battery Mains)   │
├────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                        │
│  [ Unified Host CLI & Orchestration Engine: bin/main_cli ]                             │
│       │                                                                                │
│       ├── [ M1: CDP Pipe & DOM Engine ] ──────► Google Chrome (--remote-debugging-pipe)│
│       │     • FD 3/4 anonymous pipes (4.0µs RTT)                                       │
│       │     • Single-shot Isolated World DOM Injection                                 │
│       │                                                                                │
│       ├── [ M2: Zerodha Kite Trading Engine ]                                          │
│       │     • Binary ticker parser (8B/28B/44B/184B) & Seqlock quote cache             │
│       │     • Staged order book & Write-Ahead Log (WAL)                                │
│       │     • Golden Boundary Gate: Autonomous dispatch blocked (-EACCES)             │
│       │                                                                                │
│       ├── [ M3: Zero-Knowledge Biometric Bridge ] ◄──► [ Nothing Phone (2a) ]          │
│       │     • Dual transport: USB ADB reverse / local Wi-Fi 6 (port 8443)              │
│       │     • Keymint TEE optical fingerprint sign + X25519 ECDH                       │
│       │     • mlock() locked buffer -> direct CDP injection -> sodium_memzero()        │
│       │     • Local Android build pipeline (CLI aapt2/d8 or C builder)                 │
│       │                                                                                │
│       ├── [ M4: Workflow Engine, Sandbox & Security QA ]                               │
│       │     • Deterministic C11 state machine + checkpoint gates + WAL audit trail     │
│       │     • Bubblewrap (bwrap) unprivileged container + cgroup v2 MemoryMax (<2MB)   │
│       │     • agy-sec-audit: SAST 19 CWEs + ELF hardening + OWASP Top 10 API probes    │
│       │                                                                                │
│       └── [ M5: Local Small LLM Engine ]                                               │
│             • Pure C GGUF tensor runtime (<1.2 GB RAM, 1.4 GB headroom)                │
│             • AVX-512 VNNI quantized INT8 GEMV acceleration (Qwen2.5-1.5B / Llama-3.2) │
│             • Zero-heap mmap, RMSNorm, RoPE, SwiGLU, autoregressive generator          │
│                                                                                        │
│       └── [ M6: Dual Track E2E Test Suite & Adversarial Hardening ]                    │
│             • 100% pass across Tiers 1-4 requirement-driven opaque-box tests           │
│             • Tier 5 white-box adversarial testing & bug fixes                         │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

## Feature Inventory
| # | Feature | Description | Milestone | Source |
|---|---|---|---|---|
| 1 | CDP Anonymous Pipe Engine | Direct Chromium `--remote-debugging-pipe` on FD 3/4 with 4.0 µs RTT | M1 | Survey R1 |
| 2 | Null-Byte Wire Framing | Bidirectional JSON-RPC stream parser with null-byte (`\0`) delimiters | M1 | Survey R1 |
| 3 | Target Discovery & Session Multiplexing | Browser target enumeration and `sessionId` page attachment routing | M1 | Survey R1 |
| 4 | Isolated World DOM Injection | Aggregated JavaScript IIFE injection in isolated execution world | M1 | Survey R1 |
| 5 | Browser Latency Benchmark Harness | High-resolution microbenchmark measuring RTT, throughput, and syscalls | M1 | Survey R1 |
| 6 | Binary Ticker Wire Decoder | In-place big-endian decoding of 8B, 28B, 32B, 44B, 184B packets | M2 | Survey R1 |
| 7 | Lock-Free Seqlock Quote Cache | Multi-producer single-consumer lock-free quote store for sub-µs reads | M2 | Survey R1 |
| 8 | Order Staging & Limit Engine | Risk ceiling validation and order staging state machine | M2 | Survey R1 |
| 9 | Write-Ahead Log Order Auditing | Monotonic LSN transaction logging with CRC-32 and torn-record excision | M2 | Survey R1 |
| 10 | Golden Boundary Safety Gate | Physical and logical rejection of autonomous execution (-EACCES) | M2 | Survey R1 |
| 11 | Dual-Mode Biometric Transport | TCP listener on 0.0.0.0:8443 supporting both USB ADB reverse and Wi-Fi 6 | M3 | Survey R2 |
| 12 | Nonce Challenge-Response Protocol | 32-byte CSPRNG challenge bound to transaction digest | M3 | Survey R2 |
| 13 | Android Keymint TEE Biometric Sign | Hardware optical fingerprint signing via `BIOMETRIC_STRONG` Keymint | M3 | Survey R2 |
| 14 | Ephemeral X25519 & ChaCha20-Poly1305 | Ephemeral session key derivation and credential encryption | M3 | Survey R2 |
| 15 | Pinned Memory Credential Decryption | Decryption inside `mlock()`-pinned memory preventing swap/disk leaks | M3 | Survey R2 |
| 16 | Direct CDP Credential Injection | Direct injection into DOM via CDP socket bypassing AI process memory | M3 | Survey R2 |
| 17 | Dead-Store Zeroization Sanitizer | Guaranteed `sodium_memzero()` eradication of plaintext credentials | M3 | Survey R2 |
| 18 | Biometric Confirmation Token Issuance | Signed confirmation token with daemon HMAC for AI workflow resumption | M3 | Survey R2 |
| 19 | Local Android Packaging Pipeline | Low-memory headless Android CLI build script (<350MB) and C packager | M3 | Survey R3 |
| 20 | Deterministic Workflow State Machine | Switch-driven C11 state machine with hard human approval gates | M4 | Survey R3 |
| 21 | Crash-Resilient State Snapshots | `atomic_write_rename` and WAL recovery for mains-powered durability | M4 | Survey R3 |
| 22 | Ultra-Lightweight Bubblewrap Sandbox | Zero-daemon unprivileged namespace sandbox (`bwrap`, <2MB overhead) | M4 | Survey R3 |
| 23 | Cgroups v2 Memory Bounding | Kernel-enforced user cgroup `MemoryMax` and `MemoryHigh` constraints | M4 | Survey R3 |
| 24 | Pure C GGUF Tensor Loader | Zero-heap memory-mapped GGUF model loader and metadata parser | M5 | Survey R4 |
| 25 | AVX-512 VNNI Quantized GEMV Kernel | Hardware `VPDPBUSD` dot-product acceleration for Q4_K_M weights | M5 | Survey R4 |
| 26 | Transformer Inference Forward Pass | RMSNorm, rotary position embeddings (RoPE), SwiGLU, and stable softmax | M5 | Survey R4 |
| 27 | Autoregressive Token Sampler | Temperature and nucleus (top-p) sampling under strict memory budget | M5 | Survey R4 |
| 28 | SAST 19 MITRE CWE Scanner | Automated scanner mapping GCC `-fanalyzer` logs to CWEs and CERT C | M4 | Survey R4 |
| 29 | ELF Binary Hardening Verifier | Automated inspection of Full RELRO, Stack Canary, PIE, and NX stack | M4 | Survey R4 |
| 30 | Dynamic OWASP Top 10 API Auditor | Automated probe suite for BOLA, broken auth, SSRF, and rate-limits | M4 | Survey R4 |
| 31 | Security Audit Report Generator | Structured Markdown and JSON audit report generator | M4 | Survey R4 |
| 32 | Unified Host CLI & Quality Gate | Pure C unified CLI and quality gate enforcing `-Wall -Wextra -Werror` | M6 | Survey R5 |

## Milestones
| # | Name | Scope | Dependencies | Status |
|---|---|---|---|---|
| M1 | Low-Latency Browser Automation & CDP Engine | CDP anonymous pipe (FD 3/4), null-byte framing, target discovery, isolated-world DOM injection, latency benchmark harness | none | DONE |
| M2 | Zerodha Kite Trading Engine & Golden Boundary Safety Gate | Binary ticker wire decoder (8B/28B/44B/184B), lock-free seqlock quote cache, staged order book, WAL auditing, Golden Boundary safety gate | none | DONE |
| M3 | Zero-Knowledge Biometric Bridge & Android Pipeline | Nothing Phone (2a) biometric bridge daemon, dual-mode TCP/ADB, challenge-response, mlock/zeroize, direct CDP injection, confirmation token, local Android build pipeline | M1 | DONE |
| M4 | Deterministic Workflow Engine, Sandboxing & Security QA Suite | Pure C workflow state machine, WAL audit trail, bubblewrap + cgroup v2 sandbox manager, agy-sec-audit SAST + ELF hardening + OWASP Top 10 API suite | none | DONE |
| M5 | Local Small LLM Inference Engine (Pure C AVX-512 VNNI) | Pure C GGUF loader, AVX-512 VNNI INT8 GEMV kernel, RMSNorm, RoPE, SwiGLU, autoregressive sampler (<1.2 GB RAM) | none | DONE |
| M6 | System Integration, 100% E2E Test Suite Pass & Adversarial Hardening | Unified host CLI (`main_cli`), integration of all components, 100% pass on Dual Track E2E suite (Tiers 1-4), Tier 5 adversarial hardening | M1, M2, M3, M4, M5, TEST_READY | IN_PROGRESS |

## Interface Contracts

### M1 ↔ Host / M3 (CDP Pipe & DOM Injector)
- `int cdp_pipe_init(CdpPipeSession *session, const char *chrome_path, const char *initial_url)`: Launches Chrome, binds FD 3/4, attaches to target.
- `int cdp_pipe_send_cmd(CdpPipeSession *session, const char *method, const char *params_json, char *out_buf, size_t buf_max)`: Sends JSON-RPC command.
- `int cdp_pipe_eval_isolated(CdpPipeSession *session, const char *world_name, const char *js_script, char *out_result, size_t max_len)`: Executes script in isolated world.
- `int cdp_pipe_inject_credential(CdpPipeSession *session, const char *selector, const char *credential, bool press_enter)`: Direct DOM credential injection over private socket.
- `int cdp_pipe_close(CdpPipeSession *session)`: Shuts down browser cleanly.

### M2 ↔ Host / AI Agent (Zerodha Kite & Golden Boundary)
- `void kite_cache_update_tick(KiteQuoteCache *cache, const KitePacket *tick)`: Decodes and writes tick into seqlock quote cache.
- `bool kite_cache_get_quote(const KiteQuoteCache *cache, uint32_t token, KiteCachedQuote *out_quote)`: Lock-free reader.
- `int kite_order_stage(KiteOrderEngine *engine, const StagedOrder *proposal, StagedOrder *out_staged)`: AI-accessible staging; writes WAL, returns challenge nonce.
- `int kite_order_dispatch(KiteOrderEngine *engine, uint64_t stage_id, const BiometricConfirmationToken *bio_token, char *out_broker_order_id, size_t max_len)`: Restricted execution; requires verified biometric token or returns `-EACCES`.

### M3 ↔ M2 / M4 (Biometric Bridge & Token Verification)
- `int biometric_bridge_start(BiometricBridgeDaemon *daemon, uint16_t port, const char *uds_path)`: Starts daemon.
- `int biometric_bridge_request_auth(uint8_t checkpoint_type, uint64_t amount_paisa, const char *symbol, const char *domain, const char *selector, BioConfirmationToken *out_token)`: Triggers phone prompt, decrypts secret in mlock buffer, injects into CDP, returns token.
- `bool biometric_token_verify(const BioConfirmationToken *token, const uint8_t *expected_nonce, const uint8_t *daemon_secret)`: Cryptographically verifies token validity.

### M4 ↔ Host / Modules (Workflow & Sandbox Engine)
- `int workflow_init(WorkflowContext *ctx, uint32_t wf_id, const uint8_t *phone_pubkey, Wal *wal, Arena *arena)`: Initializes state machine.
- `int workflow_trigger_event(WorkflowContext *ctx, WorkflowEvent event, const void *data, size_t len)`: Transitions state machine.
- `int workflow_checkpoint_halt(WorkflowContext *ctx, DecisionGateType gate, const char *desc, const void *payload, size_t len)`: Enters halt state awaiting biometric token.
- `int sandbox_execute(const SandboxConfig *cfg, const char *command_line, SandboxResult *result)`: Executes command in bubblewrap cgroup v2 sandbox.
- `int sec_audit_run(const SecAuditConfig *cfg, SecAuditResults *out_results)`: Runs SAST and OWASP API audit.

### M5 ↔ Host / AI Agent (Local Small LLM Engine)
- `int llm_load_gguf(LlmContext *ctx, const char *model_path)`: Memory-maps GGUF model weights.
- `int llm_generate(LlmContext *ctx, const char *prompt, const LlmSamplerConfig *sampler, char *out_buf, size_t out_max_len)`: Generates tokens locally.
- `void llm_unload(LlmContext *ctx)`: Unmaps memory.

## Code Layout
```
/home/randombro/teamwork_projects/zero_latency_browser_biometrics/
├── Makefile                          # Unified native GCC C11 build system (-Wall -Wextra -Werror -O2)
├── README.md                         # Comprehensive architecture & operational documentation
├── include/
│   ├── sys_core.h                    # Arena, ByteSlice, RingBuffer, atomic_write_rename
│   ├── sys_wal.h                     # Crash-safe Write-Ahead Logging
│   ├── cdp_pipe.h                    # Low-latency CDP anonymous pipe engine (FD 3/4)
│   ├── cdp_dom_inject.h              # Isolated World JS injection and DOM manipulation
│   ├── kite_ticker.h                 # Zerodha binary WebSocket ticker decoder
│   ├── kite_quote_cache.h            # Lock-free seqlock in-memory real-time quote cache
│   ├── kite_order_engine.h           # Staging engine & Golden Boundary trade safety gate
│   ├── biometric_bridge.h            # Nothing Phone (2a) biometric bridge & FSM
│   ├── biometric_crypto.h            # Keymint TEE signature verification, X25519 ECDH, mlock/zeroize
│   ├── apk_pipeline.h                # Local Android packaging contracts
│   ├── workflow_engine.h             # Deterministic workflow state machine & audit trails
│   ├── sandbox_manager.h             # Bubblewrap + cgroup-v2 sandbox controller
│   ├── llm_engine.h                  # Pure C GGUF / AVX-512 VNNI small LLM runtime
│   └── sec_qa_suite.h                # SAST 19 CWE scanner & OWASP Top 10 API verification
├── src/
│   ├── sys_core.c
│   ├── sys_wal.c
│   ├── cdp_pipe.c
│   ├── cdp_dom_inject.c
│   ├── kite_ticker.c
│   ├── kite_quote_cache.c
│   ├── kite_order_engine.c
│   ├── biometric_bridge.c
│   ├── biometric_crypto.c
│   ├── apk_pipeline.c
│   ├── workflow_engine.c
│   ├── sandbox_manager.c
│   ├── llm_engine.c
│   ├── sec_qa_suite.c
│   └── main_cli.c                    # Unified host CLI
├── tools/
│   ├── build_apk.sh                  # Headless Android build script (<350MB RAM)
│   └── run_sandbox.sh                # Bubblewrap cgroup-v2 execution wrapper
├── tests/
│   ├── test_sys_core.c
│   ├── test_cdp_pipe.c
│   ├── test_kite_ticker.c
│   ├── test_kite_quote_cache.c
│   ├── test_kite_safety_gate.c
│   ├── test_biometric_bridge.c
│   ├── test_apk_pipeline.c
│   ├── test_workflow_engine.c
│   ├── test_sandbox_manager.c
│   ├── test_llm_engine.c
│   └── test_sec_qa_suite.c
├── e2e_tests/                        # Dual Track Opaque-Box E2E Test Suite
│   ├── runner.c                      # Native C E2E test runner (Tiers 1-4)
│   ├── tier1_features/
│   ├── tier2_boundaries/
│   ├── tier3_pairwise/
│   └── tier4_scenarios/
└── reports/                          # Generated security & benchmark reports
```
