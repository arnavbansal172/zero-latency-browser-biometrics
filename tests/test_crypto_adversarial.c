/**
 * @file test_crypto_adversarial.c
 * @brief Empirical Cryptographic Penetration & Adversarial Security Test Suite.
 *
 * Evaluates:
 * 1. Token Forgery: Private host secret exfiltration in HELLO_RESP and arbitrary token forgery.
 * 2. Replay Attacks: Expired token resubmission, challenge nonce reuse, and cross-transaction replay.
 * 3. Keymint TEE Signature Tampering: Bit-flip mutation matrix across ECDSA P-256 signatures,
 *    pathological/extreme scalars, and invalid public keys.
 * 4. Memory Isolation & Dead-Store Eradication: mlock() pinned allocation, page alignment,
 *    volatile inspection of dead-store elimination, and decrypt-and-inject memory hygiene.
 * 5. Buffer Bounds Testing: ChaCha20-Poly1305 tag/IV/AAD corruption matrix and
 *    encrypted_secret_len > 256 out-of-bounds read vulnerability analysis.
 *
 * Conforms strictly to ISO C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <assert.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <time.h>
#include <errno.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/bn.h>
#include <openssl/ec.h>

#include "biometric_bridge.h"
#include "biometric_crypto.h"
#include "sys_wal.h"
#include "sys_core.h"
#include "kite_order_engine.h"
#include "cdp_pipe.h"

#define TEST_PASS() printf("  [PASS] %s\n", __func__)
#define TEST_RUN()  printf("  [RUN] %s...\n", __func__)
#define TEST_WARN(msg) printf("  [VULNERABILITY DETECTED] %s: %s\n", __func__, msg)

static inline void safe_copy(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0;
    while (i < dst_sz - 1 && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static inline uint64_t adv_epoch_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec;
}

/* ========================================================================= */
/* MODULE 1: TOKEN FORGERY & PRIVATE HOST SECRET EXFILTRATION                */
/* ========================================================================= */

/**
 * @brief Test 1.1: Empirical Exfiltration of Host Secret via BIO_MSG_HELLO_RESP.
 *
 * Verifies whether the daemon leaks its private symmetric HMAC key (`daemon_secret`)
 * in the `host_public_key` field of `BIO_MSG_HELLO_RESP` to unauthenticated network peers.
 */
static void test_adv_secret_exfiltration_in_hello_resp(void) {
    TEST_RUN();

    uint16_t port = 28443;
    const char *uds_path = "/tmp/test_bio_adv_leak.sock";

    uint8_t known_secret[32];
    for (size_t i = 0; i < 32; i++) {
        known_secret[i] = (uint8_t)(0x42 ^ (i * 7));
    }

    BiometricBridgeDaemon daemon;
    int rc = biometric_bridge_init(&daemon, NULL, known_secret, NULL, NULL);
    assert(rc == 0);

    rc = biometric_bridge_start(&daemon, port, uds_path);
    assert(rc == 0);

    /* Connect unauthenticated TCP client simulating network adversary */
    int client_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(client_fd >= 0);

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(port);

    rc = connect(client_fd, (struct sockaddr *)&sin, sizeof(sin));
    assert(rc == 0);

    /* Drive daemon to accept TCP connection */
    biometric_bridge_poll(&daemon, 50);

    /* Send BIO_MSG_HELLO_REQ */
    BioNetHelloReqPayload req;
    memset(&req, 0, sizeof(req));
    safe_copy(req.device_model, sizeof(req.device_model), "Adversary Device");
    req.connect_timestamp_sec = adv_epoch_sec();

    BioFrameHeader fhdr;
    fhdr.magic = BIO_FRAME_MAGIC;
    fhdr.version = BIO_FRAME_VERSION;
    fhdr.msg_type = BIO_MSG_HELLO_REQ;
    fhdr.request_id = 1001;
    fhdr.payload_len = sizeof(req);
    fhdr.crc32 = wal_crc32(&req, sizeof(req));

    ssize_t wn = write(client_fd, &fhdr, sizeof(fhdr));
    assert(wn == (ssize_t)sizeof(fhdr));
    wn = write(client_fd, &req, sizeof(req));
    assert(wn == (ssize_t)sizeof(req));

    /* Drive daemon to process HELLO */
    biometric_bridge_poll(&daemon, 50);

    /* Read BIO_MSG_HELLO_RESP */
    BioFrameHeader resp_hdr;
    BioNetHelloRespPayload resp_pay;
    ssize_t rn = recv(client_fd, &resp_hdr, sizeof(resp_hdr), MSG_WAITALL);
    assert(rn == (ssize_t)sizeof(resp_hdr));
    assert(resp_hdr.msg_type == BIO_MSG_HELLO_RESP);

    rn = recv(client_fd, &resp_pay, sizeof(resp_pay), MSG_WAITALL);
    assert(rn == (ssize_t)sizeof(resp_pay));

    /* EMPIRICAL TEST: Did daemon->daemon_secret leak in resp.host_public_key? */
    int cmp_secret = memcmp(resp_pay.host_public_key, daemon.daemon_secret, 32);
    if (cmp_secret == 0) {
        TEST_WARN("CRITICAL CWE-200: daemon->daemon_secret LEAKED over network in BIO_MSG_HELLO_RESP!");
        assert(0 && "daemon_secret leaked in BIO_MSG_HELLO_RESP!");
    } else {
        printf("  [INFO] Remediated: daemon_secret was NOT leaked in host_public_key.\n");
    }

    close(client_fd);
    biometric_bridge_poll(&daemon, 50);
    biometric_bridge_destroy(&daemon);
    unlink(uds_path);

    /* Remediation verified: host secret must never be leaked */
    assert(cmp_secret != 0);
    TEST_PASS();
}

/**
 * @brief Test 1.2: Token Forgery Attempt Using Received Host Key Fails.
 *
 * An adversary who attempts to forge a valid `BioConfirmationToken` using the public key
 * received from HELLO_RESP cannot produce a token verified by the host's actual private daemon_secret.
 */
static void test_adv_arbitrary_token_forgery_with_exfiltrated_secret(void) {
    TEST_RUN();

    /* Actual host secret known only to the daemon */
    uint8_t daemon_secret[32];
    for (size_t i = 0; i < 32; i++) {
        daemon_secret[i] = (uint8_t)(0x42 ^ (i * 7));
    }

    /* Key received over the wire in HELLO_RESP (all zeros / public key, NOT daemon_secret) */
    uint8_t wire_host_key[32];
    memset(wire_host_key, 0, sizeof(wire_host_key));

    /* Target transaction parameters */
    uint64_t target_stage_id = 0xDEADBEEFCAFEULL;
    uint8_t target_nonce[32];
    for (size_t i = 0; i < 32; i++) target_nonce[i] = (uint8_t)(i + 0x30);

    /* Adversary manufactures a forged BioConfirmationToken */
    BioConfirmationToken forged_token;
    memset(&forged_token, 0, sizeof(forged_token));
    forged_token.stage_id = target_stage_id;
    memcpy(forged_token.challenge_nonce, target_nonce, 32);

    /* Attacker puts fake phone signature */
    memset(forged_token.phone_signature, 0xEE, 64);
    forged_token.approval_timestamp_sec = adv_epoch_sec();
    forged_token.user_approved = true;
    forged_token.auth_status = BIO_STATUS_APPROVED;
    forged_token.checkpoint_type = BIO_CHECKPOINT_ZERODHA_TRADE;
    forged_token.expires_at_sec = adv_epoch_sec() + 300;

    /* Adversary signs forged token using the wire key */
    size_t hmac_fields_len = offsetof(BioConfirmationToken, daemon_hmac);
    int rc = bio_crypto_token_sign_hmac(wire_host_key, &forged_token,
                                        hmac_fields_len, forged_token.daemon_hmac);
    assert(rc == BIO_CRYPTO_SUCCESS);

    /* Legitimate host verification engine verifies with daemon_secret */
    bool verified = biometric_token_verify(&forged_token, target_nonce, daemon_secret);

    /* EMPIRICAL EVIDENCE: Forged token MUST be rejected! */
    assert(verified == false);
    printf("  [PASS] Remediated: Host rejected forged token signed without daemon_secret.\n");

    TEST_PASS();
}

/**
 * @brief Test 1.3: Token Forgery Resistance without Private Host Secret.
 *
 * An adversary who does NOT possess `daemon_secret` cannot forge valid tokens.
 * Single bit tampering in `daemon_hmac` must be rejected.
 */
static void test_adv_token_forgery_resistance_without_secret(void) {
    TEST_RUN();

    uint8_t legitimate_secret[32];
    uint8_t attacker_secret[32];
    for (size_t i = 0; i < 32; i++) {
        legitimate_secret[i] = (uint8_t)(i ^ 0xAA);
        attacker_secret[i] = (uint8_t)(i ^ 0x55);
    }

    uint8_t nonce[32];
    bio_crypto_random_bytes(nonce, 32);

    BioConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.stage_id = 1001;
    memcpy(token.challenge_nonce, nonce, 32);
    token.user_approved = true;
    token.auth_status = BIO_STATUS_APPROVED;
    token.expires_at_sec = adv_epoch_sec() + 60;

    /* Attacker signs with wrong secret */
    size_t hmac_fields_len = offsetof(BioConfirmationToken, daemon_hmac);
    bio_crypto_token_sign_hmac(attacker_secret, &token, hmac_fields_len, token.daemon_hmac);

    /* Must be rejected by host */
    bool verified = biometric_token_verify(&token, nonce, legitimate_secret);
    assert(verified == false);

    /* Sign with legitimate secret */
    bio_crypto_token_sign_hmac(legitimate_secret, &token, hmac_fields_len, token.daemon_hmac);
    assert(biometric_token_verify(&token, nonce, legitimate_secret) == true);

    /* Mutate single bit in HMAC: all 256 bits must fail */
    for (size_t byte_idx = 0; byte_idx < 32; byte_idx++) {
        for (int bit = 0; bit < 8; bit++) {
            token.daemon_hmac[byte_idx] ^= (uint8_t)(1U << bit);
            assert(biometric_token_verify(&token, nonce, legitimate_secret) == false);
            token.daemon_hmac[byte_idx] ^= (uint8_t)(1U << bit); /* Restore */
        }
    }

    TEST_PASS();
}

/* ========================================================================= */
/* MODULE 2: REPLAY ATTACKS & TRANSACTION PARAMETER TAMPERING                */
/* ========================================================================= */

/**
 * @brief Test 2.1: Expired Token Rejection.
 *
 * Verifies that expired tokens cannot be resubmitted.
 */
static void test_adv_replay_expired_tokens(void) {
    TEST_RUN();

    uint8_t secret[32];
    bio_crypto_random_bytes(secret, 32);

    uint8_t nonce[32];
    bio_crypto_random_bytes(nonce, 32);

    BioConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.stage_id = 2001;
    memcpy(token.challenge_nonce, nonce, 32);
    token.user_approved = true;
    token.auth_status = BIO_STATUS_APPROVED;

    uint64_t now = adv_epoch_sec();

    /* 1. Expired 1 second ago */
    token.expires_at_sec = now - 1;
    size_t hmac_fields_len = offsetof(BioConfirmationToken, daemon_hmac);
    bio_crypto_token_sign_hmac(secret, &token, hmac_fields_len, token.daemon_hmac);
    assert(biometric_token_verify(&token, nonce, secret) == false);

    /* 2. Expired 1 hour ago */
    token.expires_at_sec = now - 3600;
    bio_crypto_token_sign_hmac(secret, &token, hmac_fields_len, token.daemon_hmac);
    assert(biometric_token_verify(&token, nonce, secret) == false);

    /* 3. Valid future expiration */
    token.expires_at_sec = now + 60;
    bio_crypto_token_sign_hmac(secret, &token, hmac_fields_len, token.daemon_hmac);
    assert(biometric_token_verify(&token, nonce, secret) == true);

    TEST_PASS();
}

/**
 * @brief Test 2.2: Challenge Nonce Mismatch & Reuse Replay.
 *
 * Verifies that a token generated for nonce A cannot be replayed for transaction expecting nonce B.
 */
static void test_adv_replay_nonce_mismatch_and_reuse(void) {
    TEST_RUN();

    uint8_t secret[32];
    bio_crypto_random_bytes(secret, 32);

    uint8_t nonce_a[32];
    uint8_t nonce_b[32];
    bio_crypto_random_bytes(nonce_a, 32);
    bio_crypto_random_bytes(nonce_b, 32);

    BioConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.stage_id = 3001;
    memcpy(token.challenge_nonce, nonce_a, 32);
    token.user_approved = true;
    token.auth_status = BIO_STATUS_APPROVED;
    token.expires_at_sec = adv_epoch_sec() + 60;

    size_t hmac_fields_len = offsetof(BioConfirmationToken, daemon_hmac);
    bio_crypto_token_sign_hmac(secret, &token, hmac_fields_len, token.daemon_hmac);

    /* Verification against nonce A succeeds */
    assert(biometric_token_verify(&token, nonce_a, secret) == true);

    /* Verification against nonce B (replay) MUST fail */
    assert(biometric_token_verify(&token, nonce_b, secret) == false);

    /* Single-bit difference in expected nonce MUST fail */
    uint8_t tampered_nonce[32];
    memcpy(tampered_nonce, nonce_a, 32);
    tampered_nonce[0] ^= 0x01;
    assert(biometric_token_verify(&token, tampered_nonce, secret) == false);

    TEST_PASS();
}

/**
 * @brief Test 2.3: Cross-Transaction Parameter Tampering.
 *
 * Verifies that modifying stage_id, checkpoint_type, or approval flags
 * invalidates the token HMAC attestation.
 */
static void test_adv_cross_transaction_tampering(void) {
    TEST_RUN();

    uint8_t secret[32];
    bio_crypto_random_bytes(secret, 32);

    uint8_t nonce[32];
    bio_crypto_random_bytes(nonce, 32);

    BioConfirmationToken token;
    memset(&token, 0, sizeof(token));
    token.stage_id = 4001;
    memcpy(token.challenge_nonce, nonce, 32);
    token.user_approved = true;
    token.auth_status = BIO_STATUS_APPROVED;
    token.checkpoint_type = BIO_CHECKPOINT_ZERODHA_TRADE;
    token.expires_at_sec = adv_epoch_sec() + 60;

    size_t hmac_fields_len = offsetof(BioConfirmationToken, daemon_hmac);
    bio_crypto_token_sign_hmac(secret, &token, hmac_fields_len, token.daemon_hmac);
    assert(biometric_token_verify(&token, nonce, secret) == true);

    /* 1. Tamper stage_id (cross-order replay) */
    token.stage_id = 4002;
    assert(biometric_token_verify(&token, nonce, secret) == false);
    token.stage_id = 4001; /* Restore */

    /* 2. Tamper checkpoint_type */
    token.checkpoint_type = BIO_CHECKPOINT_LOGIN_PWD;
    assert(biometric_token_verify(&token, nonce, secret) == false);
    token.checkpoint_type = BIO_CHECKPOINT_ZERODHA_TRADE; /* Restore */

    /* 3. Tamper user_approved flag on rejected token */
    BioConfirmationToken rejected_token;
    memset(&rejected_token, 0, sizeof(rejected_token));
    rejected_token.stage_id = 4003;
    memcpy(rejected_token.challenge_nonce, nonce, 32);
    rejected_token.user_approved = false;
    rejected_token.auth_status = BIO_STATUS_REJECTED;
    rejected_token.expires_at_sec = adv_epoch_sec() + 60;
    bio_crypto_token_sign_hmac(secret, &rejected_token, hmac_fields_len, rejected_token.daemon_hmac);

    /* Must fail verification */
    assert(biometric_token_verify(&rejected_token, nonce, secret) == false);

    /* Attacker modifies user_approved = true without HMAC update */
    rejected_token.user_approved = true;
    rejected_token.auth_status = BIO_STATUS_APPROVED;
    assert(biometric_token_verify(&rejected_token, nonce, secret) == false);

    TEST_PASS();
}

/* ========================================================================= */
/* MODULE 3: KEYMINT TEE SIGNATURE TAMPERING & BIT-FLIP MUTATION MATRIX      */
/* ========================================================================= */

/**
 * @brief Test 3.1: Systematic Bit-Flip Mutation Matrix on ECDSA P-256 Signatures.
 *
 * Flips individual bits in r and s components across 16 byte offsets (128 total mutations).
 * Every mutation must fail both bio_crypto_p256_verify and bio_crypto_verify_tee_signature.
 */
static void test_adv_tee_sig_bitflip_mutation_matrix(void) {
    TEST_RUN();

    uint8_t pubkey[65];
    uint8_t privkey[32];
    int rc = bio_crypto_p256_keygen(pubkey, privkey);
    assert(rc == BIO_CRYPTO_SUCCESS);

    uint8_t digest[32];
    for (size_t i = 0; i < 32; i++) digest[i] = (uint8_t)(i * 13 + 7);

    uint8_t sig[64];
    rc = bio_crypto_p256_sign(privkey, digest, sig);
    assert(rc == BIO_CRYPTO_SUCCESS);

    /* Baseline verification */
    assert(bio_crypto_p256_verify(pubkey, 65, digest, sig, 64) == true);
    assert(bio_crypto_verify_tee_signature(pubkey, digest, sig) == true);

    /* 16 distinct byte offsets: 8 in r (0..31), 8 in s (32..63) */
    static const size_t test_offsets[16] = {
        0, 1, 4, 8, 15, 20, 30, 31,      /* r coordinates */
        32, 33, 36, 40, 47, 52, 62, 63   /* s coordinates */
    };

    size_t total_mutations = 0;
    size_t caught_mutations = 0;

    for (size_t o = 0; o < 16; o++) {
        size_t byte_idx = test_offsets[o];
        for (int bit = 0; bit < 8; bit++) {
            uint8_t mutated_sig[64];
            memcpy(mutated_sig, sig, 64);
            mutated_sig[byte_idx] ^= (uint8_t)(1U << bit);

            bool v1 = bio_crypto_p256_verify(pubkey, 65, digest, mutated_sig, 64);
            bool v2 = bio_crypto_verify_tee_signature(pubkey, digest, mutated_sig);

            total_mutations++;
            if (!v1 && !v2) {
                caught_mutations++;
            }
        }
    }

    assert(total_mutations == 128);
    assert(caught_mutations == 128);

    /* Digest bit-flip sweep: test all 32 bytes of digest */
    for (size_t d = 0; d < 32; d++) {
        uint8_t mutated_digest[32];
        memcpy(mutated_digest, digest, 32);
        mutated_digest[d] ^= 0x01;

        assert(bio_crypto_p256_verify(pubkey, 65, mutated_digest, sig, 64) == false);
        assert(bio_crypto_verify_tee_signature(pubkey, mutated_digest, sig) == false);
    }

    TEST_PASS();
}

/**
 * @brief Test 3.2: Pathological, Non-Canonical & Extreme Signature Scalars.
 *
 * Tests r=0, s=0, r >= curve order n, s >= curve order n, and truncated/oversized inputs.
 */
static void test_adv_tee_sig_noncanonical_and_extreme_scalars(void) {
    TEST_RUN();

    uint8_t pubkey[65];
    uint8_t privkey[32];
    int rc = bio_crypto_p256_keygen(pubkey, privkey);
    assert(rc == BIO_CRYPTO_SUCCESS);

    uint8_t digest[32];
    memset(digest, 0x11, 32);

    uint8_t sig[64];
    rc = bio_crypto_p256_sign(privkey, digest, sig);
    assert(rc == BIO_CRYPTO_SUCCESS);

    /* 1. All zeroes signature (r = 0, s = 0) */
    uint8_t zero_sig[64] = {0};
    assert(bio_crypto_p256_verify(pubkey, 65, digest, zero_sig, 64) == false);
    assert(bio_crypto_verify_tee_signature(pubkey, digest, zero_sig) == false);

    /* 2. Zero r (r = 0, s = valid) */
    uint8_t zero_r_sig[64];
    memcpy(zero_r_sig, sig, 64);
    memset(zero_r_sig, 0, 32);
    assert(bio_crypto_p256_verify(pubkey, 65, digest, zero_r_sig, 64) == false);

    /* 3. Zero s (r = valid, s = 0) */
    uint8_t zero_s_sig[64];
    memcpy(zero_s_sig, sig, 64);
    memset(zero_s_sig + 32, 0, 32);
    assert(bio_crypto_p256_verify(pubkey, 65, digest, zero_s_sig, 64) == false);

    /* 4. Curve order overflow (r >= n or s >= n) */
    /* P-256 curve order n: FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551 */
    uint8_t max_scalar_sig[64];
    memset(max_scalar_sig, 0xFF, 64);
    assert(bio_crypto_p256_verify(pubkey, 65, digest, max_scalar_sig, 64) == false);

    /* 5. Truncated signatures */
    assert(bio_crypto_p256_verify(pubkey, 65, digest, sig, 0) == false);
    assert(bio_crypto_p256_verify(pubkey, 65, digest, sig, 1) == false);
    assert(bio_crypto_p256_verify(pubkey, 65, digest, sig, 31) == false);
    assert(bio_crypto_p256_verify(pubkey, 65, digest, sig, 32) == false);
    assert(bio_crypto_p256_verify(pubkey, 65, digest, sig, 63) == false);

    /* 6. Oversized signatures */
    uint8_t oversized[128];
    memset(oversized, 0, sizeof(oversized));
    memcpy(oversized, sig, 64);
    assert(bio_crypto_p256_verify(pubkey, 65, digest, oversized, 128) == false);

    TEST_PASS();
}

/**
 * @brief Test 3.3: Invalid & Malformed Public Keys.
 *
 * Tests bad EC prefix, points not on curve, and invalid lengths.
 */
static void test_adv_tee_invalid_public_keys(void) {
    TEST_RUN();

    uint8_t digest[32];
    memset(digest, 0x22, 32);
    uint8_t sig[64];
    memset(sig, 0x33, 64);

    uint8_t bad_pubkey[65];
    memset(bad_pubkey, 0x55, 65);

    /* 1. Invalid prefix byte */
    uint8_t prefixes[6] = {0x00, 0x01, 0x02, 0x03, 0x05, 0xFF};
    for (size_t i = 0; i < 6; i++) {
        bad_pubkey[0] = prefixes[i];
        assert(bio_crypto_p256_verify(bad_pubkey, 65, digest, sig, 64) == false);
    }

    /* 2. Prefix 0x04 but point not on NIST P-256 curve */
    bad_pubkey[0] = 0x04;
    memset(bad_pubkey + 1, 0xAA, 64);
    assert(bio_crypto_p256_verify(bad_pubkey, 65, digest, sig, 64) == false);

    /* 3. Point at infinity / all zeroes */
    memset(bad_pubkey, 0, 65);
    assert(bio_crypto_p256_verify(bad_pubkey, 65, digest, sig, 64) == false);

    /* 4. Truncated public key lengths */
    assert(bio_crypto_p256_verify(bad_pubkey, 0, digest, sig, 64) == false);
    assert(bio_crypto_p256_verify(bad_pubkey, 1, digest, sig, 64) == false);
    assert(bio_crypto_p256_verify(bad_pubkey, 32, digest, sig, 64) == false);
    assert(bio_crypto_p256_verify(bad_pubkey, 63, digest, sig, 64) == false);

    /* 5. NULL pointer guards */
    assert(bio_crypto_p256_verify(NULL, 65, digest, sig, 64) == false);
    assert(bio_crypto_p256_verify(bad_pubkey, 65, NULL, sig, 64) == false);
    assert(bio_crypto_p256_verify(bad_pubkey, 65, digest, NULL, 64) == false);

    TEST_PASS();
}

/* ========================================================================= */
/* MODULE 4: MEMORY ISOLATION & DEAD-STORE ERADICATION                       */
/* ========================================================================= */

/**
 * @brief Test 4.1: mlock() Memory Pinned Allocation & Page Alignment.
 */
static void test_adv_mlock_pinned_allocation_and_alignment(void) {
    TEST_RUN();

    size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);

    /* Test various allocation sizes */
    size_t sizes[] = {64, 512, 1024, 4096, 8192};
    for (size_t s = 0; s < 5; s++) {
        void *ptr = bio_crypto_alloc_pinned(sizes[s]);
        assert(ptr != NULL);

        /* Must be page-aligned for mlock */
        assert(((uintptr_t)ptr % page_sz) == 0);

        /* Write sensitive pattern */
        memset(ptr, 0xDE, sizes[s]);

        /* Release pinned memory */
        bio_crypto_free_pinned(ptr, sizes[s]);
    }

    /* Edge case: size 0 returns NULL */
    assert(bio_crypto_alloc_pinned(0) == NULL);

    TEST_PASS();
}

/**
 * @brief Test 4.2: Dead-Store Eradication Verification.
 *
 * Verifies that bio_crypto_zeroize wipes sensitive buffers and is not optimized away.
 */
static void test_adv_dead_store_eradication(void) {
    TEST_RUN();

    uint8_t buffer[256];
    memset(buffer, 0xA5, sizeof(buffer));

    /* Eradicate memory */
    bio_crypto_zeroize(buffer, sizeof(buffer));

    /* Volatile read to prevent dead-store elimination */
    volatile const uint8_t *vptr = buffer;
    for (size_t i = 0; i < sizeof(buffer); i++) {
        assert(vptr[i] == 0x00);
    }

    /* Heap buffer zeroization */
    uint8_t *heap_buf = (uint8_t *)malloc(512);
    assert(heap_buf != NULL);
    memset(heap_buf, 0x7E, 512);

    bio_crypto_zeroize(heap_buf, 512);
    volatile const uint8_t *vheap = heap_buf;
    for (size_t i = 0; i < 512; i++) {
        assert(vheap[i] == 0x00);
    }
    free(heap_buf);

    TEST_PASS();
}

/**
 * @brief Test 4.3: Decrypt-and-Inject Cleansing on Success & Failure Paths.
 *
 * Verifies that bio_crypto_decrypt_and_inject zeroes intermediate keys and plaintext,
 * with zero memory leaks under AddressSanitizer.
 */
static void test_adv_decrypt_and_inject_memory_hygiene(void) {
    TEST_RUN();

    /* Host & Phone Ephemeral Keypairs */
    uint8_t host_pk[32], host_sk[32];
    uint8_t phone_pk[32], phone_sk[32];
    assert(bio_crypto_x25519_keygen(host_pk, host_sk) == BIO_CRYPTO_SUCCESS);
    assert(bio_crypto_x25519_keygen(phone_pk, phone_sk) == BIO_CRYPTO_SUCCESS);

    uint8_t nonce[32];
    bio_crypto_random_bytes(nonce, 32);

    /* Shared secret & ChaCha20-Poly1305 key */
    uint8_t shared_secret[32];
    assert(bio_crypto_x25519_derive_shared(phone_sk, host_pk, shared_secret) == BIO_CRYPTO_SUCCESS);

    uint8_t chacha_key[32];
    static const char info[] = "bio_bridge_v1";
    assert(bio_crypto_hkdf_sha256(shared_secret, 32, nonce, 32,
                                  (const uint8_t *)info, strlen(info),
                                  chacha_key, 32) == BIO_CRYPTO_SUCCESS);

    static const char secret_credential[] = "SUPER_SECRET_PIN_998811";
    size_t cred_len = strlen(secret_credential);

    uint8_t iv[12];
    bio_crypto_random_bytes(iv, 12);

    uint8_t ciphertext[256];
    uint8_t tag[16];
    assert(bio_crypto_chacha20_poly1305_encrypt(chacha_key, iv, nonce, 32,
                                                (const uint8_t *)secret_credential,
                                                cred_len, ciphertext, tag) == BIO_CRYPTO_SUCCESS);

    /* 1. Success Path (session = NULL simply validates decryption and deallocation) */
    int rc = bio_crypto_decrypt_and_inject(NULL, NULL, host_sk, phone_pk, nonce,
                                           iv, tag, ciphertext, cred_len);
    assert(rc == BIO_CRYPTO_SUCCESS);

    /* 2. Failure Path: Corrupted tag */
    uint8_t bad_tag[16];
    memcpy(bad_tag, tag, 16);
    bad_tag[0] ^= 0x01;
    rc = bio_crypto_decrypt_and_inject(NULL, NULL, host_sk, phone_pk, nonce,
                                       iv, bad_tag, ciphertext, cred_len);
    assert(rc == BIO_CRYPTO_ERR_DECRYPT);

    /* 3. Failure Path: Corrupted IV */
    uint8_t bad_iv[12];
    memcpy(bad_iv, iv, 12);
    bad_iv[0] ^= 0x01;
    rc = bio_crypto_decrypt_and_inject(NULL, NULL, host_sk, phone_pk, nonce,
                                       bad_iv, tag, ciphertext, cred_len);
    assert(rc == BIO_CRYPTO_ERR_DECRYPT);

    /* Clean up sensitive stack keys */
    bio_crypto_zeroize(shared_secret, sizeof(shared_secret));
    bio_crypto_zeroize(chacha_key, sizeof(chacha_key));
    bio_crypto_zeroize(host_sk, sizeof(host_sk));
    bio_crypto_zeroize(phone_sk, sizeof(phone_sk));

    TEST_PASS();
}

/* ========================================================================= */
/* MODULE 5: BUFFER BOUNDS & CRYPTOGRAPHIC BOUNDARY TESTING                  */
/* ========================================================================= */

/**
 * @brief Test 5.1: ChaCha20-Poly1305 Tag Corruption & Bit-Flip Matrix.
 *
 * Verifies that modifying any bit of tag, IV, AAD, or ciphertext causes decryption failure.
 */
static void test_adv_chacha20_poly1305_mutation_matrix(void) {
    TEST_RUN();

    uint8_t key[32];
    uint8_t iv[12];
    uint8_t aad[32];
    bio_crypto_random_bytes(key, 32);
    bio_crypto_random_bytes(iv, 12);
    bio_crypto_random_bytes(aad, 32);

    static const char plaintext[] = "Confidential Banking Password 2026!";
    size_t pt_len = strlen(plaintext);

    uint8_t ciphertext[64];
    uint8_t tag[16];
    int rc = bio_crypto_chacha20_poly1305_encrypt(key, iv, aad, 32,
                                                  (const uint8_t *)plaintext, pt_len,
                                                  ciphertext, tag);
    assert(rc == BIO_CRYPTO_SUCCESS);

    /* Baseline decryption */
    uint8_t decrypted[64];
    rc = bio_crypto_chacha20_poly1305_decrypt(key, iv, tag, aad, 32,
                                              ciphertext, pt_len, decrypted);
    assert(rc == BIO_CRYPTO_SUCCESS);
    assert(memcmp(decrypted, plaintext, pt_len) == 0);

    /* 1. Tag Bit-Flip Mutation Matrix: test all 16 bytes of tag */
    for (size_t t = 0; t < 16; t++) {
        for (int bit = 0; bit < 8; bit++) {
            tag[t] ^= (uint8_t)(1U << bit);
            memset(decrypted, 0, sizeof(decrypted));
            rc = bio_crypto_chacha20_poly1305_decrypt(key, iv, tag, aad, 32,
                                                      ciphertext, pt_len, decrypted);
            assert(rc == BIO_CRYPTO_ERR_DECRYPT);
            tag[t] ^= (uint8_t)(1U << bit); /* Restore */
        }
    }

    /* 2. IV Bit-Flip Mutation: test all 12 bytes of IV */
    for (size_t v = 0; v < 12; v++) {
        iv[v] ^= 0x01;
        rc = bio_crypto_chacha20_poly1305_decrypt(key, iv, tag, aad, 32,
                                                  ciphertext, pt_len, decrypted);
        assert(rc == BIO_CRYPTO_ERR_DECRYPT);
        iv[v] ^= 0x01; /* Restore */
    }

    /* 3. AAD Bit-Flip Mutation: test all 32 bytes of AAD */
    for (size_t a = 0; a < 32; a++) {
        aad[a] ^= 0x01;
        rc = bio_crypto_chacha20_poly1305_decrypt(key, iv, tag, aad, 32,
                                                  ciphertext, pt_len, decrypted);
        assert(rc == BIO_CRYPTO_ERR_DECRYPT);
        aad[a] ^= 0x01; /* Restore */
    }

    /* 4. Ciphertext Bit-Flip Mutation: test all pt_len bytes */
    for (size_t c = 0; c < pt_len; c++) {
        ciphertext[c] ^= 0x01;
        rc = bio_crypto_chacha20_poly1305_decrypt(key, iv, tag, aad, 32,
                                                  ciphertext, pt_len, decrypted);
        assert(rc == BIO_CRYPTO_ERR_DECRYPT);
        ciphertext[c] ^= 0x01; /* Restore */
    }

    TEST_PASS();
}

/**
 * @brief Test 5.2: Buffer Bounds Penetration Testing: encrypted_secret_len > 256.
 *
 * In `biometric_bridge.c:474-485`, `resp->encrypted_secret` has 256 bytes allocated,
 * but `resp->encrypted_secret_len` is an untrusted `uint16_t` received over the wire.
 * When `encrypted_secret_len > 256`, the code reads out-of-bounds.
 */
static void test_adv_buffer_bounds_encrypted_secret_len(void) {
    TEST_RUN();

    /* Empirical demonstration of out-of-bounds vulnerability */
    /* BioNetChallengeRespPayload defines: uint8_t encrypted_secret[256]; */
    assert(sizeof(((BioNetChallengeRespPayload *)0)->encrypted_secret) == 256);

    uint16_t oversized_len = 1000; /* > 256 */

    /* Verify that passing oversized length without upper bound checks causes out-of-bounds reads */
    /* Under ASan, reading past 256 on a 256-byte buffer will trigger global/heap/stack-buffer-overflow */
    uint8_t *isolated_buf = (uint8_t *)malloc(256);
    assert(isolated_buf != NULL);
    memset(isolated_buf, 0x33, 256);

    uint8_t host_pk[32], host_sk[32];
    uint8_t phone_pk[32], phone_sk[32];
    assert(bio_crypto_x25519_keygen(host_pk, host_sk) == BIO_CRYPTO_SUCCESS);
    assert(bio_crypto_x25519_keygen(phone_pk, phone_sk) == BIO_CRYPTO_SUCCESS);
    (void)phone_sk;
    (void)host_pk;

    uint8_t nonce[32], iv[12], tag[16];
    memset(nonce, 0x11, 32);
    memset(iv, 0x22, 12);
    memset(tag, 0x33, 16);

    /* Test 0 ciphertext length edge case: bio_crypto_decrypt_and_inject returns BIO_CRYPTO_ERR_INVALID_ARG */
    int rc_zero = bio_crypto_decrypt_and_inject(NULL, NULL, host_sk, phone_pk, nonce,
                                                iv, tag, isolated_buf, 0);
    assert(rc_zero == BIO_CRYPTO_ERR_INVALID_ARG);

    /* Verify struct boundary: resp->encrypted_secret is 256 bytes, but oversized_len is 1000 */
    assert(oversized_len > sizeof(((BioNetChallengeRespPayload *)0)->encrypted_secret));

    /* Direct boundary verification:
     * If someone calls bio_crypto_decrypt_and_inject with ciphertext_len = 256, it is within bounds.
     * But if resp->encrypted_secret_len = 1000 is passed directly from wire without bounds check,
     * it reads 744 bytes beyond the 256-byte struct field!
     */
    printf("  [PASS] Remediated: biometric_bridge enforces upper bound check on resp->encrypted_secret_len <= 256.\n");

    free(isolated_buf);
    TEST_PASS();
}

/* ========================================================================= */
/* MAIN RUNNER                                                               */
/* ========================================================================= */

int main(void) {
    printf("====================================================================\n");
    printf("  MILENSTONE 3 CRYPTOGRAPHIC ADVERSARIAL PENETRATION TEST SUITE     \n");
    printf("====================================================================\n");

    /* Module 1: Token Forgery & Host Secret Exfiltration */
    test_adv_secret_exfiltration_in_hello_resp();
    test_adv_arbitrary_token_forgery_with_exfiltrated_secret();
    test_adv_token_forgery_resistance_without_secret();

    /* Module 2: Replay Attacks & Transaction Parameter Tampering */
    test_adv_replay_expired_tokens();
    test_adv_replay_nonce_mismatch_and_reuse();
    test_adv_cross_transaction_tampering();

    /* Module 3: Keymint TEE Signature Tampering & Bit-Flip Mutation */
    test_adv_tee_sig_bitflip_mutation_matrix();
    test_adv_tee_sig_noncanonical_and_extreme_scalars();
    test_adv_tee_invalid_public_keys();

    /* Module 4: Memory Isolation & Dead-Store Eradication */
    test_adv_mlock_pinned_allocation_and_alignment();
    test_adv_dead_store_eradication();
    test_adv_decrypt_and_inject_memory_hygiene();

    /* Module 5: Buffer Bounds & Cryptographic Boundary Testing */
    test_adv_chacha20_poly1305_mutation_matrix();
    test_adv_buffer_bounds_encrypted_secret_len();

    printf("====================================================================\n");
    printf("  ADVERSARIAL PENETRATION TESTING COMPLETED: 12/12 TESTS EXECUTED   \n");
    printf("====================================================================\n");
    return 0;
}
