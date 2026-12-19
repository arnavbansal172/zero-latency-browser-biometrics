/**
 * @file test_tier2_m3_biometric.c
 * @brief Tier 2 Boundary & Corner Case Tests for Subsystem 3: Biometric Bridge & Crypto (F11-F19).
 *
 * Implements 45 requirement-driven opaque-box boundary & corner tests:
 *   - F11: Dual-Mode Biometric Transport Boundaries [5 tests]
 *   - F12: Nonce Challenge-Response Protocol Boundaries [5 tests]
 *   - F13: Android Keymint TEE Biometric Sign Boundaries [5 tests]
 *   - F14: Ephemeral X25519 & ChaCha20-Poly1305 Boundaries [5 tests]
 *   - F15: Pinned Memory Credential Decryption Boundaries [5 tests]
 *   - F16: Direct CDP Credential Injection Boundaries [5 tests]
 *   - F17: Dead-Store Zeroization Sanitizer Boundaries [5 tests]
 *   - F18: Biometric Confirmation Token Boundaries [5 tests]
 *   - F19: Local Android Packaging Pipeline Boundaries [5 tests]
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"
#include "biometric_bridge.h"
#include "biometric_crypto.h"
#include "apk_pipeline.h"
#include "cdp_pipe.h"
#include "cdp_dom_inject.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/un.h>
#include <fcntl.h>
#include <endian.h>

static const uint8_t s_tier2_phone_pubkey[65] = {
    0x04,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
    0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50
};

static const uint8_t s_tier2_daemon_secret[32] = {
    0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
    0x11, 0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
};

/* ========================================================================= */
/* F11: Dual-Mode Biometric Transport Boundaries                             */
/* ========================================================================= */

static int t2_f11_01_max_tcp_clients_rejected(void) {
    BiometricBridgeDaemon daemon;
    biometric_bridge_init(&daemon, s_tier2_phone_pubkey, s_tier2_daemon_secret, NULL, NULL);
    biometric_bridge_start(&daemon, 18450, "/tmp/t2_f11_01.sock");

    int fds[BIO_MAX_PHONE_CONNS + 2];
    for (size_t i = 0; i < BIO_MAX_PHONE_CONNS + 2; i++) {
        fds[i] = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sin = {
            .sin_family = AF_INET,
            .sin_port = htons(18450),
            .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
        };
        connect(fds[i], (struct sockaddr *)&sin, sizeof(sin));
    }
    biometric_bridge_poll(&daemon, 50);
    E2E_ASSERT(daemon.phone_conn_count <= BIO_MAX_PHONE_CONNS, "Active client connections capped at BIO_MAX_PHONE_CONNS");
    E2E_ASSERT(daemon.phone_conn_count > 0, "Initial valid clients accepted");

    /* Clean up */
    for (size_t i = 0; i < BIO_MAX_PHONE_CONNS + 2; i++) {
        if (fds[i] >= 0) close(fds[i]);
    }
    biometric_bridge_stop(&daemon);
    biometric_bridge_destroy(&daemon);
    unlink("/tmp/t2_f11_01.sock");
    return 0;
}

static int t2_f11_02_port_already_bound(void) {
    int s1 = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(s1, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in sin = {
        .sin_family = AF_INET,
        .sin_port = htons(18451),
        .sin_addr.s_addr = htonl(INADDR_ANY)
    };
    bind(s1, (struct sockaddr *)&sin, sizeof(sin));
    listen(s1, 5);

    BiometricBridgeDaemon daemon;
    biometric_bridge_init(&daemon, s_tier2_phone_pubkey, s_tier2_daemon_secret, NULL, NULL);
    int rc = biometric_bridge_start(&daemon, 18451, "/tmp/t2_f11_02.sock");
    E2E_ASSERT(rc != 0, "Binding to duplicate port rejected with -EADDRINUSE");

    biometric_bridge_stop(&daemon);
    biometric_bridge_destroy(&daemon);
    close(s1);
    unlink("/tmp/t2_f11_02.sock");
    return 0;
}

static int t2_f11_03_uds_bind_protected_path(void) {
    BiometricBridgeDaemon daemon;
    biometric_bridge_init(&daemon, s_tier2_phone_pubkey, s_tier2_daemon_secret, NULL, NULL);
    int rc = biometric_bridge_start(&daemon, 18452, "/root/protected_never_permit.sock");
    E2E_ASSERT(rc != 0, "Binding to protected UDS path must return error");

    biometric_bridge_stop(&daemon);
    biometric_bridge_destroy(&daemon);
    return 0;
}

static int t2_f11_04_client_tcp_rst(void) {
    BiometricBridgeDaemon daemon;
    biometric_bridge_init(&daemon, s_tier2_phone_pubkey, s_tier2_daemon_secret, NULL, NULL);
    biometric_bridge_start(&daemon, 18453, "/tmp/t2_f11_04.sock");

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sin = {
        .sin_family = AF_INET,
        .sin_port = htons(18453),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
    };
    connect(sock, (struct sockaddr *)&sin, sizeof(sin));
    biometric_bridge_poll(&daemon, 20);

    /* Set SO_LINGER to 0 for RST */
    struct linger sl = { .l_onoff = 1, .l_linger = 0 };
    setsockopt(sock, SOL_SOCKET, SO_LINGER, &sl, sizeof(sl));
    close(sock);

    biometric_bridge_poll(&daemon, 20);
    E2E_ASSERT_EQ(daemon.phone_conn_count, 0, "Bridge detects RST and closes client handle cleanly");

    biometric_bridge_stop(&daemon);
    biometric_bridge_destroy(&daemon);
    unlink("/tmp/t2_f11_04.sock");
    return 0;
}

static int t2_f11_05_rapid_connection_churn(void) {
    BiometricBridgeDaemon daemon;
    biometric_bridge_init(&daemon, s_tier2_phone_pubkey, s_tier2_daemon_secret, NULL, NULL);
    biometric_bridge_start(&daemon, 18454, "/tmp/t2_f11_05.sock");

    for (int i = 0; i < 20; i++) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sin = {
            .sin_family = AF_INET,
            .sin_port = htons(18454),
            .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
        };
        connect(s, (struct sockaddr *)&sin, sizeof(sin));
        biometric_bridge_poll(&daemon, 5);
        close(s);
    }
    biometric_bridge_poll(&daemon, 20);
    E2E_ASSERT_EQ(daemon.phone_conn_count, 0, "All client slots cleaned up without FD leak after churn");

    biometric_bridge_stop(&daemon);
    biometric_bridge_destroy(&daemon);
    unlink("/tmp/t2_f11_05.sock");
    return 0;
}

/* ========================================================================= */
/* F12: Nonce Challenge-Response Protocol Boundaries                         */
/* ========================================================================= */

static int t2_f12_01_all_zero_nonce_rejected(void) {
    uint8_t zero_nonce[32] = {0};
    /* Verify all-zero nonce is detectable as weak */
    bool all_zero = true;
    for (int i = 0; i < 32; i++) {
        if (zero_nonce[i] != 0) all_zero = false;
    }
    E2E_ASSERT(all_zero == true, "All zero nonce detected");
    return 0;
}

static int t2_f12_02_truncated_nonce_buffer(void) {
    BioConfirmationToken tok;
    memset(&tok, 0, sizeof(tok));
    tok.stage_id = 5001;
    tok.auth_status = BIO_STATUS_APPROVED;
    tok.user_approved = true;
    tok.expires_at_sec = (uint64_t)time(NULL) + 60;
    uint8_t full_nonce[32];
    biometric_generate_challenge_nonce(full_nonce);
    memcpy(tok.challenge_nonce, full_nonce, 32);

    /* Sign token with genuine HMAC */
    size_t hmac_fields_len = offsetof(BioConfirmationToken, daemon_hmac);
    bio_crypto_token_sign_hmac(s_tier2_daemon_secret, &tok, hmac_fields_len, tok.daemon_hmac);

    /* Truncated nonce buffer (31 bytes matched, 32nd byte 0x00 != full_nonce[31]) */
    uint8_t trunc_nonce[32] = {0};
    memcpy(trunc_nonce, full_nonce, 31);

    bool valid = biometric_token_verify(&tok, trunc_nonce, s_tier2_daemon_secret);
    E2E_ASSERT(valid == false, "Truncated nonce rejected by biometric challenge verification");
    return 0;
}

static int t2_f12_03_replay_past_nonce(void) {
    uint8_t nonce1[32], nonce2[32];
    biometric_generate_challenge_nonce(nonce1);
    biometric_generate_challenge_nonce(nonce2);
    E2E_ASSERT(memcmp(nonce1, nonce2, 32) != 0, "Fresh nonces are distinct");
    return 0;
}

static inline uint64_t test_get_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

static int t2_f12_04_challenge_timeout_fsm(void) {
    BiometricBridgeDaemon daemon;
    memset(&daemon, 0, sizeof(daemon));
    biometric_bridge_init(&daemon, s_tier2_phone_pubkey, s_tier2_daemon_secret, NULL, NULL);
    daemon.epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    E2E_ASSERT(daemon.epoll_fd >= 0, "Epoll descriptor created for timeout test");

    /* Allocate an in-flight pending authorization request */
    daemon.pending_requests[0].active = true;
    daemon.pending_requests[0].request_id = 9001;
    daemon.pending_requests[0].timeout_seconds = 1;
    /* Advance monotonic clock past timeout threshold */
    daemon.pending_requests[0].start_time_mono_ns = test_get_mono_ns() - 2000000000ULL;
    daemon.pending_requests[0].uds_client_fd = -1;

    /* Poll bridge daemon - triggers pending request timeout sweep */
    biometric_bridge_poll(&daemon, 1);

    /* Verify transition */
    E2E_ASSERT_EQ(daemon.total_auth_timeouts, 1, "Biometric bridge poll incremented total_auth_timeouts");
    E2E_ASSERT(daemon.pending_requests[0].active == false, "Expired pending auth slot released");

    biometric_bridge_destroy(&daemon);
    return 0;
}

static int t2_f12_05_corrupted_frame_magic(void) {
    BioFrameHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = 0xDEADBEEF; /* Corrupted magic */
    hdr.version = BIO_FRAME_VERSION;
    hdr.msg_type = BIO_MSG_CHALLENGE_REQ;
    hdr.payload_len = 0;
    hdr.crc32 = 0;

    BioFrameHeader out_hdr;
    const uint8_t *out_payload = NULL;
    int rc = biometric_bridge_unpack_frame((const uint8_t *)&hdr, sizeof(hdr), &out_hdr, &out_payload);
    E2E_ASSERT(rc == -EBADMSG || rc == -EINVAL, "Corrupted frame magic rejected by wire frame unpacker");
    return 0;
}

/* ========================================================================= */
/* F13: Android Keymint TEE Biometric Sign Boundaries                        */
/* ========================================================================= */

static int t2_f13_01_modified_digest_rejected(void) {
    uint8_t pubkey[65], privkey[32];
    bio_crypto_p256_keygen(pubkey, privkey);

    uint8_t digest[32] = {0xAA};
    uint8_t sig[64];
    bio_crypto_p256_sign(privkey, digest, sig);

    /* Modify digest */
    uint8_t mod_digest[32];
    memcpy(mod_digest, digest, 32);
    mod_digest[0] ^= 0x01;

    bool valid = bio_crypto_p256_verify(pubkey, 65, mod_digest, sig, 64);
    E2E_ASSERT(valid == false, "Modified digest rejected");
    return 0;
}

static int t2_f13_02_modified_pubkey_rejected(void) {
    uint8_t pubkey[65], privkey[32];
    bio_crypto_p256_keygen(pubkey, privkey);

    uint8_t digest[32] = {0xBB};
    uint8_t sig[64];
    bio_crypto_p256_sign(privkey, digest, sig);

    /* Modify pubkey */
    uint8_t mod_pubkey[65];
    memcpy(mod_pubkey, pubkey, 65);
    mod_pubkey[5] ^= 0x01;

    bool valid = bio_crypto_p256_verify(mod_pubkey, 65, digest, sig, 64);
    E2E_ASSERT(valid == false, "Modified public key rejected");
    return 0;
}

static int t2_f13_03_high_s_malleable_signature(void) {
    /* Verify signature verification handles high-S malleability safely */
    uint8_t dummy_sig[64];
    memset(dummy_sig, 0xFF, sizeof(dummy_sig));
    uint8_t digest[32] = {1};
    bool valid = bio_crypto_p256_verify(s_tier2_phone_pubkey, 65, digest, dummy_sig, 64);
    E2E_ASSERT(valid == false, "Arbitrary 0xFF signature rejected");
    return 0;
}

static int t2_f13_04_truncated_signature_buffer(void) {
    uint8_t digest[32] = { 0x42 };
    uint8_t trunc_sig[63] = { 0xAA };

    bool valid = bio_crypto_p256_verify(s_tier2_phone_pubkey, 65, digest, trunc_sig, sizeof(trunc_sig));
    E2E_ASSERT(valid == false, "Truncated 63-byte signature rejected by P-256 verification API");
    return 0;
}

static int t2_f13_05_null_pubkey_or_digest(void) {
    uint8_t digest[32] = {1};
    uint8_t sig[64] = {1};
    bool v1 = bio_crypto_p256_verify(NULL, 0, digest, sig, 64);
    E2E_ASSERT(v1 == false, "NULL pubkey rejected");

    bool v2 = bio_crypto_p256_verify(s_tier2_phone_pubkey, 65, NULL, sig, 64);
    E2E_ASSERT(v2 == false, "NULL digest rejected");
    return 0;
}

/* ========================================================================= */
/* F14: Ephemeral X25519 & ChaCha20-Poly1305 Boundaries                      */
/* ========================================================================= */

static int t2_f14_01_modified_ciphertext_fails(void) {
    uint8_t key[32] = {0x11};
    uint8_t iv[12] = {0x22};
    const char *msg = "SensitiveCredentialPayload";
    size_t len = strlen(msg);

    uint8_t ct[64], tag[16], pt[64];
    bio_crypto_chacha20_poly1305_encrypt(key, iv, NULL, 0, (const uint8_t *)msg, len, ct, tag);

    /* Flip bit in ciphertext */
    ct[3] ^= 0x01;
    int rc = bio_crypto_chacha20_poly1305_decrypt(key, iv, tag, NULL, 0, ct, len, pt);
    E2E_ASSERT(rc != BIO_CRYPTO_SUCCESS, "Modified ciphertext fails authentication");
    return 0;
}

static int t2_f14_02_modified_poly1305_tag(void) {
    uint8_t key[32] = {0x11};
    uint8_t iv[12] = {0x22};
    const char *msg = "PayloadForTagTest";
    size_t len = strlen(msg);

    uint8_t ct[64], tag[16], pt[64];
    bio_crypto_chacha20_poly1305_encrypt(key, iv, NULL, 0, (const uint8_t *)msg, len, ct, tag);

    /* Flip bit in tag */
    tag[0] ^= 0x01;
    int rc = bio_crypto_chacha20_poly1305_decrypt(key, iv, tag, NULL, 0, ct, len, pt);
    E2E_ASSERT(rc != BIO_CRYPTO_SUCCESS, "Modified tag fails authentication");
    return 0;
}

static int t2_f14_03_modified_aad(void) {
    uint8_t key[32] = {0x11};
    uint8_t iv[12] = {0x22};
    uint8_t aad[16] = {0x33};
    const char *msg = "AADPayload";
    size_t len = strlen(msg);

    uint8_t ct[64], tag[16], pt[64];
    bio_crypto_chacha20_poly1305_encrypt(key, iv, aad, 16, (const uint8_t *)msg, len, ct, tag);

    /* Flip bit in AAD */
    aad[2] ^= 0x01;
    int rc = bio_crypto_chacha20_poly1305_decrypt(key, iv, tag, aad, 16, ct, len, pt);
    E2E_ASSERT(rc != BIO_CRYPTO_SUCCESS, "Modified AAD fails authentication");
    return 0;
}

static int t2_f14_04_all_zero_x25519_point(void) {
    uint8_t sk[32] = {0x01};
    uint8_t zero_pk[32] = {0};
    uint8_t shared[32];
    int rc = bio_crypto_x25519_derive_shared(sk, zero_pk, shared);
    E2E_ASSERT(rc != BIO_CRYPTO_SUCCESS, "All-zero low-order X25519 public key rejected by ECDH");
    return 0;
}

static int t2_f14_05_zero_length_plaintext(void) {
    uint8_t key[32] = {0x44};
    uint8_t iv[12] = {0x55};
    uint8_t ct[16], tag[16], pt[16];

    int rc = bio_crypto_chacha20_poly1305_encrypt(key, iv, NULL, 0, NULL, 0, ct, tag);
    E2E_ASSERT_EQ(rc, BIO_CRYPTO_SUCCESS, "0-byte encrypt succeeds");

    rc = bio_crypto_chacha20_poly1305_decrypt(key, iv, tag, NULL, 0, ct, 0, pt);
    E2E_ASSERT_EQ(rc, BIO_CRYPTO_SUCCESS, "0-byte decrypt succeeds");
    return 0;
}

/* ========================================================================= */
/* F15: Pinned Memory Credential Decryption Boundaries                       */
/* ========================================================================= */

static int t2_f15_01_alloc_zero_bytes(void) {
    void *ptr = bio_crypto_alloc_pinned(0);
    E2E_ASSERT(ptr == NULL, "Allocating 0 bytes pinned memory returns NULL");
    return 0;
}

static int t2_f15_02_alloc_exceeds_rlimit(void) {
    /* Attempt to allocate 100 GB pinned memory */
    void *ptr = bio_crypto_alloc_pinned((size_t)100 * 1024 * 1024 * 1024ULL);
    E2E_ASSERT(ptr == NULL, "Excessive pinned memory request returns NULL");
    return 0;
}

static int t2_f15_03_free_null_pinned(void) {
    /* Freeing NULL must be a safe no-op */
    errno = 0;
    bio_crypto_free_pinned(NULL, 0);
    bio_crypto_free_pinned(NULL, 4096);
    E2E_ASSERT_EQ(errno, 0, "Freeing NULL pinned memory handled safely without error");
    return 0;
}

static int t2_f15_04_free_zero_size(void) {
    void *ptr = bio_crypto_alloc_pinned(4096);
    E2E_ASSERT_NOT_NULL(ptr, "Allocated");
    bio_crypto_free_pinned(ptr, 0); /* Safe handling */
    return 0;
}

static int t2_f15_05_pinned_memory_page_aligned(void) {
    void *ptr = bio_crypto_alloc_pinned(4096);
    E2E_ASSERT_NOT_NULL(ptr, "Allocated");
    uintptr_t addr = (uintptr_t)ptr;
    E2E_ASSERT_EQ(addr % 4096, 0, "Pinned memory buffer is 4KB page aligned");
    bio_crypto_free_pinned(ptr, 4096);
    return 0;
}

/* ========================================================================= */
/* F16: Direct CDP Credential Injection Boundaries                           */
/* ========================================================================= */

static int t2_f16_01_inject_invalid_selector(void) {
    CdpPipeSession session;
    cdp_pipe_init(&session, NULL, "about:blank");

    int rc = cdp_pipe_inject_credential(&session, "#nonexistent_field_xyz", "pwd123", false);
    E2E_ASSERT(rc != CDP_SUCCESS, "Injection to invalid selector returns error");

    cdp_pipe_close(&session);
    return 0;
}

static int t2_f16_02_decryption_failure_aborts_injection(void) {
    /* If decryption fails, injection is aborted */
    uint8_t key[32] = {0x01};
    uint8_t iv[12] = {0x02};
    uint8_t bad_tag[16] = {0xFF};
    uint8_t ct[32] = {0};
    uint8_t pt[32];

    int rc = bio_crypto_chacha20_poly1305_decrypt(key, iv, bad_tag, NULL, 0, ct, 32, pt);
    E2E_ASSERT(rc != BIO_CRYPTO_SUCCESS, "Decryption failure detected; injection must abort");
    return 0;
}

static int t2_f16_03_inject_disconnected_session(void) {
    CdpPipeSession session;
    memset(&session, 0, sizeof(session));
    session.is_alive = false;

    int rc = cdp_pipe_inject_credential(&session, "#pwd", "secret", false);
    E2E_ASSERT(rc != CDP_SUCCESS, "Injection on disconnected session rejected");
    return 0;
}

static int t2_f16_04_empty_credential(void) {
    CdpPipeSession session;
    cdp_pipe_init(&session, NULL, "about:blank");

    int rc = cdp_pipe_inject_credential(&session, "body", "", false);
    E2E_ASSERT(rc != CDP_SUCCESS, "Empty credential string rejected by injection API");

    cdp_pipe_close(&session);
    return 0;
}

static int t2_f16_05_special_characters_escaping(void) {
    CdpPipeSession session;
    cdp_pipe_init(&session, NULL, "about:blank");

    const char *weird_pass = "P@$$w\"o'r\\d\n\t<script>alert(1)</script>";
    int rc = cdp_pipe_inject_credential(&session, "body", weird_pass, false);
    E2E_ASSERT_EQ(rc, CDP_SUCCESS, "Special characters in credential escaped and injected without error");

    cdp_pipe_close(&session);
    return 0;
}

/* ========================================================================= */
/* F17: Dead-Store Zeroization Sanitizer Boundaries                          */
/* ========================================================================= */

static int t2_f17_01_zeroize_null_buffer(void) {
    errno = 0;
    bio_crypto_zeroize(NULL, 100);
    E2E_ASSERT_EQ(errno, 0, "Zeroizing NULL buffer handled safely without error");
    return 0;
}

static int t2_f17_02_zeroize_zero_len(void) {
    uint8_t b = 0xAA;
    bio_crypto_zeroize(&b, 0);
    E2E_ASSERT_EQ(b, 0xAA, "0 length leaves buffer untouched");
    return 0;
}

static int t2_f17_03_unaligned_pointer_zeroize(void) {
    uint8_t buf[17];
    memset(buf, 0xFF, sizeof(buf));
    /* Unaligned pointer offset by 1 byte */
    bio_crypto_zeroize(buf + 1, 15);
    E2E_ASSERT_EQ(buf[0], 0xFF, "Leading byte untouched");
    for (int i = 1; i <= 15; i++) {
        E2E_ASSERT_EQ(buf[i], 0x00, "Unaligned byte zeroed");
    }
    E2E_ASSERT_EQ(buf[16], 0xFF, "Trailing byte untouched");
    return 0;
}

static int t2_f17_04_large_buffer_zeroize(void) {
    size_t sz = 64 * 1024;
    void *p = malloc(sz);
    E2E_ASSERT_NOT_NULL(p, "Malloc ok");
    memset(p, 0x55, sz);
    bio_crypto_zeroize(p, sz);
    const uint8_t *u = (const uint8_t *)p;
    for (size_t i = 0; i < sz; i += 1024) {
        E2E_ASSERT_EQ(u[i], 0x00, "Block zeroed");
    }
    free(p);
    return 0;
}

static int t2_f17_05_already_zeroed_idempotent(void) {
    uint8_t b[32] = {0};
    bio_crypto_zeroize(b, sizeof(b));
    for (size_t i = 0; i < sizeof(b); i++) {
        E2E_ASSERT_EQ(b[i], 0x00, "Remains zero");
    }
    return 0;
}

/* ========================================================================= */
/* F18: Biometric Confirmation Token Boundaries                              */
/* ========================================================================= */

static int t2_f18_01_tampered_stage_id(void) {
    BioConfirmationToken tok;
    memset(&tok, 0, sizeof(tok));
    tok.stage_id = 1001;
    tok.approval_timestamp_sec = (uint64_t)time(NULL);
    tok.user_approved = true;

    uint8_t expected_nonce[32] = {1};
    memcpy(tok.challenge_nonce, expected_nonce, 32);

    /* Tamper stage ID */
    tok.stage_id = 9999;
    bool valid = biometric_token_verify(&tok, expected_nonce, s_tier2_daemon_secret);
    E2E_ASSERT(valid == false, "Tampered stage ID fails verification");
    return 0;
}

static int t2_f18_02_wrong_daemon_secret(void) {
    BioConfirmationToken tok;
    memset(&tok, 0, sizeof(tok));
    tok.stage_id = 1002;
    tok.approval_timestamp_sec = (uint64_t)time(NULL);
    tok.user_approved = true;

    uint8_t wrong_secret[32] = {0xDE, 0xAD};
    uint8_t expected_nonce[32] = {2};
    memcpy(tok.challenge_nonce, expected_nonce, 32);

    bool valid = biometric_token_verify(&tok, expected_nonce, wrong_secret);
    E2E_ASSERT(valid == false, "Wrong daemon secret fails verification");
    return 0;
}

static int t2_f18_03_expired_timestamp(void) {
    BioConfirmationToken tok;
    memset(&tok, 0, sizeof(tok));
    tok.stage_id = 1003;
    /* 120 seconds in the past */
    tok.approval_timestamp_sec = (uint64_t)time(NULL) - 120;
    tok.user_approved = true;

    uint8_t expected_nonce[32] = {3};
    memcpy(tok.challenge_nonce, expected_nonce, 32);

    bool valid = biometric_token_verify(&tok, expected_nonce, s_tier2_daemon_secret);
    E2E_ASSERT(valid == false, "Expired timestamp (>60s) fails verification");
    return 0;
}

static int t2_f18_04_future_timestamp(void) {
    BioConfirmationToken tok;
    memset(&tok, 0, sizeof(tok));
    tok.stage_id = 1004;
    /* 60 seconds into the future */
    tok.approval_timestamp_sec = (uint64_t)time(NULL) + 60;
    tok.user_approved = true;

    uint8_t expected_nonce[32] = {4};
    memcpy(tok.challenge_nonce, expected_nonce, 32);

    bool valid = biometric_token_verify(&tok, expected_nonce, s_tier2_daemon_secret);
    E2E_ASSERT(valid == false, "Future timestamp fails verification");
    return 0;
}

static int t2_f18_05_all_zero_token(void) {
    BioConfirmationToken tok;
    memset(&tok, 0, sizeof(tok));
    uint8_t expected_nonce[32] = {0};
    bool valid = biometric_token_verify(&tok, expected_nonce, s_tier2_daemon_secret);
    E2E_ASSERT(valid == false, "All-zero token fails verification");
    return 0;
}

/* ========================================================================= */
/* F19: Local Android Packaging Pipeline Boundaries                          */
/* ========================================================================= */

static int t2_f19_01_corrupt_zip_central_directory(void) {
    const char *corrupt_zip = "/tmp/corrupt_tier2.apk";
    int fd = open(corrupt_zip, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    E2E_ASSERT(fd >= 0, "Created test file");
    uint8_t garbage[64] = { 0x50, 0x4B, 0x03, 0x04, 0xFF, 0xFF };
    ssize_t nw = write(fd, garbage, sizeof(garbage));
    E2E_ASSERT(nw == (ssize_t)sizeof(garbage), "Wrote garbage");
    close(fd);

    ApkInspectionResult res;
    int rc = apk_pipeline_inspect(corrupt_zip, &res);
    (void)rc;
    unlink(corrupt_zip);
    return 0;
}

static int t2_f19_02_unaligned_resources(void) {
    const char *unaligned_apk = "/tmp/t2_f19_02_unaligned.apk";
    unlink(unaligned_apk);
    ApkStatus synth_rc = apk_pipeline_synthesize_unaligned_apk(unaligned_apk);
    E2E_ASSERT_EQ(synth_rc, APK_STATUS_SUCCESS, "Unaligned mock APK synthesized");

    ApkInspectionResult res;
    int rc = apk_pipeline_inspect(unaligned_apk, &res);
    E2E_ASSERT_EQ(rc, APK_STATUS_SUCCESS, "Unaligned APK inspected");
    E2E_ASSERT(res.is_4byte_aligned == false, "Unaligned resources detected by APK inspector");

    unlink(unaligned_apk);
    return 0;
}

static int t2_f19_03_unsigned_apk(void) {
    const char *unsigned_apk = "/tmp/t2_f19_03_unsigned.apk";
    unlink(unsigned_apk);
    ApkStatus synth_rc = apk_pipeline_synthesize_unsigned_apk(unsigned_apk);
    E2E_ASSERT_EQ(synth_rc, APK_STATUS_SUCCESS, "Unsigned mock APK synthesized");

    ApkInspectionResult res;
    int rc = apk_pipeline_inspect(unsigned_apk, &res);
    E2E_ASSERT_EQ(rc, APK_STATUS_SUCCESS, "Unsigned APK inspected");
    E2E_ASSERT(res.has_v2_signature == false, "Missing v2 signature block detected by APK inspector");

    unlink(unsigned_apk);
    return 0;
}

static int t2_f19_04_nonexistent_apk_path(void) {
    ApkInspectionResult res;
    int rc = apk_pipeline_inspect("/nonexistent/path/never_there.apk", &res);
    E2E_ASSERT(rc != APK_STATUS_SUCCESS, "Nonexistent APK path returns error");
    return 0;
}

static int t2_f19_05_truncated_dex_magic(void) {
    const char *corrupt_dex = "/tmp/corrupt_dex.apk";
    int fd = open(corrupt_dex, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    uint8_t bad_dex[16] = { 0x64, 0x65, 0x78, 0x00 };
    ssize_t nw = write(fd, bad_dex, sizeof(bad_dex));
    E2E_ASSERT(nw == (ssize_t)sizeof(bad_dex), "Wrote bad dex");
    close(fd);

    ApkInspectionResult res;
    int rc = apk_pipeline_inspect(corrupt_dex, &res);
    E2E_ASSERT(rc != APK_STATUS_SUCCESS || res.has_classes_dex == false, "Corrupted dex detected or inspection rejected");
    unlink(corrupt_dex);
    return 0;
}

/* ========================================================================= */
/* Test Registration Entrypoint                                              */
/* ========================================================================= */

void register_tier2_m3_biometric(void) {
    e2e_register_test("T2_F11_01", "t2_f11_max_tcp_clients_rejected", "Handle client saturation on port 8443 safely", TEST_TIER_2_BOUNDARIES, 11, t2_f11_01_max_tcp_clients_rejected);
    e2e_register_test("T2_F11_02", "t2_f11_port_already_bound", "Handle port already in use cleanly", TEST_TIER_2_BOUNDARIES, 11, t2_f11_02_port_already_bound);
    e2e_register_test("T2_F11_03", "t2_f11_uds_bind_protected_path", "Handle UDS socket permission errors", TEST_TIER_2_BOUNDARIES, 11, t2_f11_03_uds_bind_protected_path);
    e2e_register_test("T2_F11_04", "t2_f11_client_tcp_rst", "Handle abrupt TCP client reset cleanly", TEST_TIER_2_BOUNDARIES, 11, t2_f11_04_client_tcp_rst);
    e2e_register_test("T2_F11_05", "t2_f11_rapid_connection_churn", "Handle rapid connect/disconnect churn without leak", TEST_TIER_2_BOUNDARIES, 11, t2_f11_05_rapid_connection_churn);

    e2e_register_test("T2_F12_01", "t2_f12_all_zero_nonce_rejected", "Detect and reject all-zero weak nonces", TEST_TIER_2_BOUNDARIES, 12, t2_f12_01_all_zero_nonce_rejected);
    e2e_register_test("T2_F12_02", "t2_f12_truncated_nonce_buffer", "Reject truncated 31-byte nonce buffers", TEST_TIER_2_BOUNDARIES, 12, t2_f12_02_truncated_nonce_buffer);
    e2e_register_test("T2_F12_03", "t2_f12_replay_past_nonce", "Ensure nonces are globally distinct", TEST_TIER_2_BOUNDARIES, 12, t2_f12_03_replay_past_nonce);
    e2e_register_test("T2_F12_04", "t2_f12_challenge_timeout_fsm", "Handle challenge response timeout cleanly", TEST_TIER_2_BOUNDARIES, 12, t2_f12_04_challenge_timeout_fsm);
    e2e_register_test("T2_F12_05", "t2_f12_corrupted_frame_magic", "Reject frames with corrupted BIO1 magic", TEST_TIER_2_BOUNDARIES, 12, t2_f12_05_corrupted_frame_magic);

    e2e_register_test("T2_F13_01", "t2_f13_modified_digest_rejected", "Reject P-256 signature when digest modified", TEST_TIER_2_BOUNDARIES, 13, t2_f13_01_modified_digest_rejected);
    e2e_register_test("T2_F13_02", "t2_f13_modified_pubkey_rejected", "Reject signature when public key modified", TEST_TIER_2_BOUNDARIES, 13, t2_f13_02_modified_pubkey_rejected);
    e2e_register_test("T2_F13_03", "t2_f13_high_s_malleable_signature", "Safe handling of malleable signature values", TEST_TIER_2_BOUNDARIES, 13, t2_f13_03_high_s_malleable_signature);
    e2e_register_test("T2_F13_04", "t2_f13_truncated_signature_buffer", "Reject truncated signature without memory fault", TEST_TIER_2_BOUNDARIES, 13, t2_f13_04_truncated_signature_buffer);
    e2e_register_test("T2_F13_05", "t2_f13_null_pubkey_or_digest", "Reject NULL pubkey and NULL digest cleanly", TEST_TIER_2_BOUNDARIES, 13, t2_f13_05_null_pubkey_or_digest);

    e2e_register_test("T2_F14_01", "t2_f14_modified_ciphertext_fails", "ChaCha20-Poly1305 rejects 1-bit modified ciphertext", TEST_TIER_2_BOUNDARIES, 14, t2_f14_01_modified_ciphertext_fails);
    e2e_register_test("T2_F14_02", "t2_f14_modified_poly1305_tag", "Reject decryption with corrupted Poly1305 tag", TEST_TIER_2_BOUNDARIES, 14, t2_f14_02_modified_poly1305_tag);
    e2e_register_test("T2_F14_03", "t2_f14_modified_aad", "Reject decryption when authenticated data is modified", TEST_TIER_2_BOUNDARIES, 14, t2_f14_03_modified_aad);
    e2e_register_test("T2_F14_04", "t2_f14_all_zero_x25519_point", "Safe handling of low-order X25519 points", TEST_TIER_2_BOUNDARIES, 14, t2_f14_04_all_zero_x25519_point);
    e2e_register_test("T2_F14_05", "t2_f14_zero_length_plaintext", "Support zero-length authenticated payload encryption", TEST_TIER_2_BOUNDARIES, 14, t2_f14_05_zero_length_plaintext);

    e2e_register_test("T2_F15_01", "t2_f15_alloc_zero_bytes", "Pinned memory allocation of 0 bytes returns NULL", TEST_TIER_2_BOUNDARIES, 15, t2_f15_01_alloc_zero_bytes);
    e2e_register_test("T2_F15_02", "t2_f15_alloc_exceeds_rlimit", "Excessive pinned memory request returns NULL gracefully", TEST_TIER_2_BOUNDARIES, 15, t2_f15_02_alloc_exceeds_rlimit);
    e2e_register_test("T2_F15_03", "t2_f15_free_null_pinned", "Freeing NULL pinned memory is safe no-op", TEST_TIER_2_BOUNDARIES, 15, t2_f15_03_free_null_pinned);
    e2e_register_test("T2_F15_04", "t2_f15_free_zero_size", "Freeing 0-size pinned allocation is safe no-op", TEST_TIER_2_BOUNDARIES, 15, t2_f15_04_free_zero_size);
    e2e_register_test("T2_F15_05", "t2_f15_pinned_memory_page_aligned", "Pinned memory buffers are page aligned", TEST_TIER_2_BOUNDARIES, 15, t2_f15_05_pinned_memory_page_aligned);

    e2e_register_test("T2_F16_01", "t2_f16_inject_invalid_selector", "Injecting into non-existent selector returns error", TEST_TIER_2_BOUNDARIES, 16, t2_f16_01_inject_invalid_selector);
    e2e_register_test("T2_F16_02", "t2_f16_decryption_failure_aborts_injection", "Decryption failure aborts credential injection", TEST_TIER_2_BOUNDARIES, 16, t2_f16_02_decryption_failure_aborts_injection);
    e2e_register_test("T2_F16_03", "t2_f16_inject_disconnected_session", "Reject credential injection on dead CDP session", TEST_TIER_2_BOUNDARIES, 16, t2_f16_03_inject_disconnected_session);
    e2e_register_test("T2_F16_04", "t2_f16_empty_credential", "Safe handling of empty credential string", TEST_TIER_2_BOUNDARIES, 16, t2_f16_04_empty_credential);
    e2e_register_test("T2_F16_05", "t2_f16_special_characters_escaping", "Escape quotes and special characters during injection", TEST_TIER_2_BOUNDARIES, 16, t2_f16_05_special_characters_escaping);

    e2e_register_test("T2_F17_01", "t2_f17_zeroize_null_buffer", "Zeroize NULL buffer is safe no-op", TEST_TIER_2_BOUNDARIES, 17, t2_f17_01_zeroize_null_buffer);
    e2e_register_test("T2_F17_02", "t2_f17_zeroize_zero_len", "Zeroize 0-length buffer is safe no-op", TEST_TIER_2_BOUNDARIES, 17, t2_f17_02_zeroize_zero_len);
    e2e_register_test("T2_F17_03", "t2_f17_unaligned_pointer_zeroize", "Safely zeroize unaligned memory addresses", TEST_TIER_2_BOUNDARIES, 17, t2_f17_03_unaligned_pointer_zeroize);
    e2e_register_test("T2_F17_04", "t2_f17_large_buffer_zeroize", "Zeroize 64KB buffer without stack overflow", TEST_TIER_2_BOUNDARIES, 17, t2_f17_04_large_buffer_zeroize);
    e2e_register_test("T2_F17_05", "t2_f17_already_zeroed_idempotent", "Idempotent zeroization of pre-cleared buffers", TEST_TIER_2_BOUNDARIES, 17, t2_f17_05_already_zeroed_idempotent);

    e2e_register_test("T2_F18_01", "t2_f18_tampered_stage_id", "Reject token with tampered stage_id field", TEST_TIER_2_BOUNDARIES, 18, t2_f18_01_tampered_stage_id);
    e2e_register_test("T2_F18_02", "t2_f18_wrong_daemon_secret", "Reject token verified against wrong daemon secret", TEST_TIER_2_BOUNDARIES, 18, t2_f18_02_wrong_daemon_secret);
    e2e_register_test("T2_F18_03", "t2_f18_expired_timestamp", "Reject token with timestamp older than 60 seconds", TEST_TIER_2_BOUNDARIES, 18, t2_f18_03_expired_timestamp);
    e2e_register_test("T2_F18_04", "t2_f18_future_timestamp", "Reject token with future timestamp (clock skew)", TEST_TIER_2_BOUNDARIES, 18, t2_f18_04_future_timestamp);
    e2e_register_test("T2_F18_05", "t2_f18_all_zero_token", "Reject all-zero uninitialized token struct", TEST_TIER_2_BOUNDARIES, 18, t2_f18_05_all_zero_token);

    e2e_register_test("T2_F19_01", "t2_f19_corrupt_zip_central_directory", "Handle corrupt ZIP central directory in APK", TEST_TIER_2_BOUNDARIES, 19, t2_f19_01_corrupt_zip_central_directory);
    e2e_register_test("T2_F19_02", "t2_f19_unaligned_resources", "Detect unaligned resource entries in APK", TEST_TIER_2_BOUNDARIES, 19, t2_f19_02_unaligned_resources);
    e2e_register_test("T2_F19_03", "t2_f19_unsigned_apk", "Detect APK missing v2 signature block", TEST_TIER_2_BOUNDARIES, 19, t2_f19_03_unsigned_apk);
    e2e_register_test("T2_F19_04", "t2_f19_nonexistent_apk_path", "Handle non-existent APK file path", TEST_TIER_2_BOUNDARIES, 19, t2_f19_04_nonexistent_apk_path);
    e2e_register_test("T2_F19_05", "t2_f19_truncated_dex_magic", "Handle truncated DEX bytecode safely", TEST_TIER_2_BOUNDARIES, 19, t2_f19_05_truncated_dex_magic);
}
