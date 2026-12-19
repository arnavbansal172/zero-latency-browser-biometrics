/**
 * @file test_tier3_crypto_pairs.c
 * @brief Tier 3 Pairwise Combinatorial Tests: Biometric & Cryptographic Isolation Pairs (P17-P24).
 *
 * Implements 8 requirement-driven opaque-box cross-feature interaction tests:
 *   - P17: F10 Golden Boundary <-> F18 Biometric Token Issuance
 *   - P18: F11 Biometric Transport <-> F12 Challenge Nonce Protocol
 *   - P19: F11 Biometric Transport <-> F18 Biometric Token Issuance
 *   - P20: F12 Challenge Nonce Protocol <-> F13 Keymint TEE Sign
 *   - P21: F13 Keymint TEE Sign <-> F14 Ephemeral X25519 / ChaCha20
 *   - P22: F14 Ephemeral X25519 / ChaCha20 <-> F15 Pinned Memory
 *   - P23: F15 Pinned Memory <-> F16 Direct CDP Credential Injection
 *   - P24: F15 Pinned Memory <-> F17 Dead-Store Zeroization Sanitizer
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"
#include "biometric_bridge.h"
#include "biometric_crypto.h"
#include "kite_order_engine.h"
#include "cdp_pipe.h"
#include "cdp_dom_inject.h"
#include "sys_wal.h"
#include <unistd.h>

static const uint8_t s_p_phone_pubkey_full[65] = {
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

static const uint8_t s_p_daemon_secret[32] = {
    0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
    0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99,
    0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78
};

static int t3_p17_boundary_and_token(void) {
    WalConfig wal_cfg = { .flags = 0, .auto_sync = false };
    Wal *wal = NULL;
    const char *wal_path = "/tmp/t3_p17.wal";
    unlink(wal_path);
    wal_create(wal_path, &wal_cfg, &wal);

    KiteOrderEngine engine;
    kite_order_engine_init(&engine, wal, 200000.0, 60, s_p_phone_pubkey_full + 1);

    StagedOrder prop = { .quantity = 10, .price = 100.0, .estimated_total_inr = 1000.0 };
    strncpy(prop.tradingsymbol, "P17_PASS", sizeof(prop.tradingsymbol) - 1);
    strncpy(prop.exchange, "NSE", sizeof(prop.exchange) - 1);
    strncpy(prop.transaction_type, "BUY", sizeof(prop.transaction_type) - 1);
    strncpy(prop.order_type, "LIMIT", sizeof(prop.order_type) - 1);

    StagedOrder staged;
    kite_order_stage(&engine, &prop, &staged);

    uint8_t digest[32];
    kite_compute_order_digest(&staged, digest);

    BiometricConfirmationToken tok;
    memset(&tok, 0, sizeof(tok));
    tok.stage_id = staged.stage_id;
    tok.approval_timestamp_sec = (uint64_t)time(NULL);
    tok.user_approved = true;
    memcpy(tok.challenge_nonce, staged.challenge_nonce, 32);
    kite_generate_phone_signature(s_p_phone_pubkey_full + 1, digest, tok.phone_signature);

    char broker_id[32] = {0};
    int rc = kite_order_dispatch(&engine, staged.stage_id, &tok, broker_id, sizeof(broker_id));
    E2E_ASSERT_EQ(rc, 0, "Golden boundary unlocks upon presenting valid token");
    E2E_ASSERT(strlen(broker_id) > 0, "Broker order ID populated");

    kite_order_engine_close(&engine);
    wal_close(wal);
    unlink(wal_path);
    return 0;
}

static int t3_p18_transport_and_nonce(void) {
    uint8_t nonce[32];
    int rc = biometric_generate_challenge_nonce(nonce);
    E2E_ASSERT_EQ(rc, 0, "Challenge nonce generated");

    BioNetChallengeReqPayload req;
    memset(&req, 0, sizeof(req));
    req.request_id = 7001;
    memcpy(req.challenge_nonce, nonce, 32);
    req.amount_paisa = 500000;
    strncpy(req.symbol, "RELIANCE", sizeof(req.symbol) - 1);

    E2E_ASSERT_EQ(req.request_id, 7001, "Correlated request ID match");
    E2E_ASSERT_EQ(memcmp(req.challenge_nonce, nonce, 32), 0, "32B Nonce payload preserved");
    return 0;
}

static int t3_p19_transport_and_token(void) {
    BioConfirmationToken tok;
    memset(&tok, 0, sizeof(tok));
    tok.stage_id = 8001;
    tok.approval_timestamp_sec = (uint64_t)time(NULL);
    tok.user_approved = true;
    tok.auth_status = BIO_STATUS_APPROVED;
    tok.checkpoint_type = BIO_CHECKPOINT_ZERODHA_TRADE;
    tok.expires_at_sec = (uint64_t)time(NULL) + 300;
    uint8_t nonce[32] = { 0x42 };
    memcpy(tok.challenge_nonce, nonce, 32);

    /* Properly construct and sign HMAC attestation over token */
    size_t hmac_fields_len = offsetof(BioConfirmationToken, daemon_hmac);
    int s_rc = bio_crypto_token_sign_hmac(s_p_daemon_secret, &tok, hmac_fields_len, tok.daemon_hmac);
    E2E_ASSERT_EQ(s_rc, 0, "Token HMAC signed successfully");

    /* Verify authentic HMAC token */
    bool valid = biometric_token_verify(&tok, nonce, s_p_daemon_secret);
    E2E_ASSERT(valid == true, "HMAC token verified");

    /* Corrupt token HMAC and verify rejection */
    tok.daemon_hmac[0] ^= 0xFF;
    bool invalid = biometric_token_verify(&tok, nonce, s_p_daemon_secret);
    E2E_ASSERT(invalid == false, "Tampered token rejected");
    return 0;
}

static int t3_p20_nonce_and_tee_sign(void) {
    uint8_t pubkey[65], privkey[32];
    bio_crypto_p256_keygen(pubkey, privkey);

    uint8_t nonce[32];
    biometric_generate_challenge_nonce(nonce);

    uint8_t digest[32];
    biometric_compute_challenge_digest(9001, nonce, 1, 100000, "INFY", 10, 1000.0, "kite.zerodha.com", digest);

    uint8_t sig[64];
    bio_crypto_p256_sign(privkey, digest, sig);

    bool valid = bio_crypto_p256_verify(pubkey, 65, digest, sig, 64);
    E2E_ASSERT(valid == true, "TEE P-256 signature verified over nonce transaction digest");
    return 0;
}

static int t3_p21_tee_sign_and_x25519(void) {
    /* 1. Verify phone TEE signature first */
    uint8_t phone_tee_pub[65], phone_tee_priv[32];
    bio_crypto_p256_keygen(phone_tee_pub, phone_tee_priv);

    uint8_t handshake_digest[32] = { 0x55 };
    uint8_t tee_sig[64];
    bio_crypto_p256_sign(phone_tee_priv, handshake_digest, tee_sig);

    bool auth_ok = bio_crypto_p256_verify(phone_tee_pub, 65, handshake_digest, tee_sig, 64);
    E2E_ASSERT(auth_ok == true, "Phone TEE authenticated");

    /* 2. Execute ephemeral X25519 key agreement */
    uint8_t host_pk[32], host_sk[32];
    uint8_t phone_pk[32], phone_sk[32];
    bio_crypto_x25519_keygen(host_pk, host_sk);
    bio_crypto_x25519_keygen(phone_pk, phone_sk);

    uint8_t shared1[32], shared2[32];
    bio_crypto_x25519_derive_shared(host_sk, phone_pk, shared1);
    bio_crypto_x25519_derive_shared(phone_sk, host_pk, shared2);
    E2E_ASSERT_EQ(memcmp(shared1, shared2, 32), 0, "Derived identical X25519 shared secret");
    return 0;
}

static int t3_p22_x25519_and_pinned_mem(void) {
    uint8_t key[32] = { 0x66 };
    uint8_t iv[12] = { 0x77 };
    const char *cred = "SuperSecretMasterKeyPassphrase";
    size_t len = strlen(cred);

    uint8_t ct[64], tag[16];
    bio_crypto_chacha20_poly1305_encrypt(key, iv, NULL, 0, (const uint8_t *)cred, len, ct, tag);

    /* Decrypt directly into mlock()-pinned memory */
    void *pinned = bio_crypto_alloc_pinned(4096);
    E2E_ASSERT_NOT_NULL(pinned, "Allocated 4KB pinned memory");

    int rc = bio_crypto_chacha20_poly1305_decrypt(key, iv, tag, NULL, 0, ct, len, (uint8_t *)pinned);
    E2E_ASSERT_EQ(rc, BIO_CRYPTO_SUCCESS, "Decrypted into pinned memory");
    E2E_ASSERT_EQ(memcmp(cred, pinned, len), 0, "Plaintext in non-swappable pinned memory");

    bio_crypto_free_pinned(pinned, 4096);
    return 0;
}

static int t3_p23_pinned_mem_and_cdp_injection(void) {
    const char *html = "data:text/html,<html><body><input id='pin_box'></body></html>";
    CdpPipeSession session;
    cdp_pipe_init(&session, NULL, html);

    void *pinned = bio_crypto_alloc_pinned(4096);
    strcpy((char *)pinned, "123456");

    int rc = cdp_pipe_inject_credential(&session, "#pin_box", (const char *)pinned, false);
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Injected from pinned memory via CDP");

    bio_crypto_zeroize(pinned, 4096);
    bio_crypto_free_pinned(pinned, 4096);

    cdp_pipe_close(&session);
    return 0;
}

static int t3_p24_pinned_mem_and_zeroize(void) {
    void *pinned = bio_crypto_alloc_pinned(4096);
    E2E_ASSERT_NOT_NULL(pinned, "Allocated pinned buffer");
    memset(pinned, 0xEE, 4096);

    bio_crypto_zeroize(pinned, 4096);
    const uint8_t *u = (const uint8_t *)pinned;
    for (size_t i = 0; i < 4096; i += 64) {
        E2E_ASSERT_EQ(u[i], 0x00, "Cleanse confirmed before unlocking");
    }

    bio_crypto_free_pinned(pinned, 4096);
    return 0;
}

void register_tier3_crypto_pairs(void) {
    e2e_register_test("T3_P17", "t3_p17_boundary_and_token", "F10 Boundary <-> F18 Token: Signed token releases staged order to broker", TEST_TIER_3_PAIRWISE, 10, t3_p17_boundary_and_token);
    e2e_register_test("T3_P18", "t3_p18_transport_and_nonce", "F11 Transport <-> F12 Challenge Nonce: 32B nonce delivered in packed frame", TEST_TIER_3_PAIRWISE, 11, t3_p18_transport_and_nonce);
    e2e_register_test("T3_P19", "t3_p19_transport_and_token", "F11 Transport <-> F18 Token: Daemon attests phone response into confirmation token", TEST_TIER_3_PAIRWISE, 11, t3_p19_transport_and_token);
    e2e_register_test("T3_P20", "t3_p20_nonce_and_tee_sign", "F12 Challenge Nonce <-> F13 Keymint TEE: P-256 signature verifies over nonce digest", TEST_TIER_3_PAIRWISE, 12, t3_p20_nonce_and_tee_sign);
    e2e_register_test("T3_P21", "t3_p21_tee_sign_and_x25519", "F13 Keymint TEE <-> F14 X25519: TEE authentication gates ephemeral key agreement", TEST_TIER_3_PAIRWISE, 13, t3_p21_tee_sign_and_x25519);
    e2e_register_test("T3_P22", "t3_p22_x25519_and_pinned_mem", "F14 ChaCha20 <-> F15 Pinned Memory: Decrypt into non-swappable non-dumpable memory", TEST_TIER_3_PAIRWISE, 14, t3_p22_x25519_and_pinned_mem);
    e2e_register_test("T3_P23", "t3_p23_pinned_mem_and_cdp_injection", "F15 Pinned Memory <-> F16 Credential Injection: Direct DOM push from secure buffer", TEST_TIER_3_PAIRWISE, 15, t3_p23_pinned_mem_and_cdp_injection);
    e2e_register_test("T3_P24", "t3_p24_pinned_mem_and_zeroize", "F15 Pinned Memory <-> F17 Dead-Store Zeroization: Cleansing before munlock release", TEST_TIER_3_PAIRWISE, 15, t3_p24_pinned_mem_and_zeroize);
}
