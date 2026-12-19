# E2E Test Infra: zero_latency_browser_biometrics

## Test Philosophy
- **Opaque-Box & Requirement-Driven**: Derived strictly from `ORIGINAL_REQUEST.md` and user-facing requirements, completely independent of internal implementation code.
- **Methodology**: Systematic 4-tier testing hierarchy (Category-Partition, Boundary Value Analysis, Pairwise Combinatorial, and Real-World Application Scenarios).
- **Progressive Testability**: Verification mechanisms do NOT require features more complex than what they verify. Early tiers provide clean pass/fail signals.

## Feature Inventory Coverage Matrix
| # | Feature | Requirement | Tier 1 | Tier 2 | Tier 3 | Tier 4 |
|---|---|---|:---:|:---:|:---:|:---:|
| 1 | Low-Latency CDP Pipe (FD 3/4) | R1 | 5 | 5 | ✓ | ✓ |
| 2 | Null-Byte JSON-RPC Framing | R1 | 5 | 5 | ✓ | ✓ |
| 3 | Target Discovery & Session ID Routing | R1 | 5 | 5 | ✓ | ✓ |
| 4 | Single-Shot Isolated World DOM Injection | R1 | 5 | 5 | ✓ | ✓ |
| 5 | Browser Latency Benchmark Harness | R1 | 5 | 5 | ✓ | ✓ |
| 6 | Zerodha Binary Ticker Decoder (8B/28B/44B/184B) | R1 | 5 | 5 | ✓ | ✓ |
| 7 | Lock-Free Seqlock Quote Cache | R1 | 5 | 5 | ✓ | ✓ |
| 8 | Order Staging & Risk Ceiling Engine | R1 | 5 | 5 | ✓ | ✓ |
| 9 | Write-Ahead Log Order Auditing | R1 | 5 | 5 | ✓ | ✓ |
| 10 | Golden Boundary Safety Gate (Autonomous Blocking) | R1 | 5 | 5 | ✓ | ✓ |
| 11 | Dual-Mode Biometric Transport (TCP/ADB 8443) | R2 | 5 | 5 | ✓ | ✓ |
| 12 | Nonce Challenge-Response Protocol | R2 | 5 | 5 | ✓ | ✓ |
| 13 | Android Keystore/Keymint Biometric Sign | R2 | 5 | 5 | ✓ | ✓ |
| 14 | Ephemeral X25519 & ChaCha20-Poly1305 Encryption | R2 | 5 | 5 | ✓ | ✓ |
| 15 | Pinned Memory Credential Decryption (mlock) | R2 | 5 | 5 | ✓ | ✓ |
| 16 | Direct CDP Credential Injection (AI Isolation) | R2 | 5 | 5 | ✓ | ✓ |
| 17 | Dead-Store Zeroization Sanitizer (sodium_memzero) | R2 | 5 | 5 | ✓ | ✓ |
| 18 | Biometric Confirmation Token Issuance | R2 | 5 | 5 | ✓ | ✓ |
| 19 | Local Android Packaging Pipeline | R3 | 5 | 5 | ✓ | ✓ |
| 20 | Deterministic Workflow State Machine | R3 | 5 | 5 | ✓ | ✓ |
| 21 | Crash-Resilient Persistence (atomic_write_rename/WAL)| R3 | 5 | 5 | ✓ | ✓ |
| 22 | Ultra-Lightweight Bubblewrap Sandbox | R3 | 5 | 5 | ✓ | ✓ |
| 23 | Cgroups v2 Memory Bounding | R3 | 5 | 5 | ✓ | ✓ |
| 24 | Pure C GGUF Tensor Loader | R4 | 5 | 5 | ✓ | ✓ |
| 25 | AVX-512 VNNI Quantized GEMV Kernel | R4 | 5 | 5 | ✓ | ✓ |
| 26 | Transformer Inference Forward Pass | R4 | 5 | 5 | ✓ | ✓ |
| 27 | Autoregressive Token Sampler | R4 | 5 | 5 | ✓ | ✓ |
| 28 | SAST 19 MITRE CWE Scanner | R4 | 5 | 5 | ✓ | ✓ |
| 29 | ELF Binary Hardening Verifier | R4 | 5 | 5 | ✓ | ✓ |
| 30 | Dynamic OWASP Top 10 API Auditor | R4 | 5 | 5 | ✓ | ✓ |
| 31 | Security Audit Report Generator | R4 | 5 | 5 | ✓ | ✓ |
| 32 | Unified Host CLI & Quality Gate | R5 | 5 | 5 | ✓ | ✓ |

## Test Architecture
- **Test Runner**: Native pure C test runner compiled to `bin/e2e_test_runner`.
- **Command**: `./bin/e2e_test_runner --all`
- **Output**: TAP / structured exit codes (0 = all pass, non-zero = failure with diagnostic output).
- **Directory Layout**:
  - `e2e_tests/runner.c`: Unified test harness with timing and memory bounds.
  - `e2e_tests/tier1_features/`: Isolated feature verification tests.
  - `e2e_tests/tier2_boundaries/`: Boundary conditions, negative inputs, OOM limits.
  - `e2e_tests/tier3_pairwise/`: Cross-feature interactions and state transitions.
  - `e2e_tests/tier4_scenarios/`: End-to-end full application workflows.

## Real-World Application Scenarios (Tier 4)
| # | Scenario | Features Exercised | Complexity |
|---|---|---|---|
| 1 | High-Frequency Real-Time Quote Streaming into CDP DOM Dashboard | F1, F2, F3, F6, F7 | High |
| 2 | Golden Boundary Order Staging & Nothing Phone (2a) Biometric Release | F8, F9, F10, F11, F12, F13, F14, F18 | High |
| 3 | Zero-Knowledge Banking Credential Injection via Direct CDP | F1, F4, F11, F15, F16, F17, F18, F20 | Critical |
| 4 | Sandboxed Untrusted Script Execution with Cgroup Memory Ceiling | F20, F21, F22, F23, F28, F29 | High |
| 5 | Local Quantized LLM Autonomous Task Execution & QA Security Audit | F24, F25, F26, F27, F28, F29, F30, F31 | High |
| 6 | Complete Disaster Recovery: Sudden Power Drop during Order & WAL Replay | F9, F10, F20, F21 | Critical |

## Coverage Thresholds
- Total features N = 32
- Tier 1: ≥ 5 × 32 = 160 tests
- Tier 2: ≥ 5 × 32 = 160 tests
- Tier 3: ≥ 32 pairwise interaction tests
- Tier 4: ≥ 6 realistic application scenarios
- **Total Minimum Test Count: ≥ 358 tests**
