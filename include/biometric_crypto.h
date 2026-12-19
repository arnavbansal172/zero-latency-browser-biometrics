/**
 * @file biometric_crypto.h
 * @brief Zero-Knowledge Biometric Bridge Cryptographic Primitives & Isolation.
 *
 * Provides:
 * - Hardware Keymint TEE signature verification (ECDSA P-256 with SHA-256,
 *   raw 64-byte r||s and DER, plus HMAC compatibility verification).
 * - Ephemeral X25519 ECDH key generation and shared secret derivation.
 * - HKDF-SHA256 authenticated key derivation.
 * - ChaCha20-Poly1305 authenticated encryption and decryption.
 * - mlock()-pinned memory allocation with MADV_DONTDUMP and guaranteed dead-store eradication.
 * - CSPRNG challenge nonce generation bound to transaction parameters.
 * - HMAC-SHA256 BiometricConfirmationToken generation and verification.
 * - Direct credential decryption into pinned memory and injection via CDP pipe.
 *
 * Conforms strictly to ISO C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#ifndef BIOMETRIC_CRYPTO_H
#define BIOMETRIC_CRYPTO_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#include "cdp_pipe.h"

#define BIO_CRYPTO_NONCE_LEN       32U
#define BIO_CRYPTO_DIGEST_LEN      32U
#define BIO_CRYPTO_KEY_LEN         32U
#define BIO_CRYPTO_SIG_RAW_LEN     64U
#define BIO_CRYPTO_P256_PUB_LEN    65U /* 0x04 || X (32B) || Y (32B) */
#define BIO_CRYPTO_P256_PRIV_LEN   32U
#define BIO_CRYPTO_X25519_PUB_LEN  32U
#define BIO_CRYPTO_X25519_PRIV_LEN 32U
#define BIO_CRYPTO_CHACHA_IV_LEN   12U
#define BIO_CRYPTO_POLY1305_TAG_LEN 16U
#define BIO_CRYPTO_HMAC_LEN        32U

/* Error Codes */
#define BIO_CRYPTO_SUCCESS          0
#define BIO_CRYPTO_ERR_INVALID_ARG -1
#define BIO_CRYPTO_ERR_RNG         -2
#define BIO_CRYPTO_ERR_KEYGEN      -3
#define BIO_CRYPTO_ERR_DERIVE      -4
#define BIO_CRYPTO_ERR_ENCRYPT     -5
#define BIO_CRYPTO_ERR_DECRYPT     -6
#define BIO_CRYPTO_ERR_SIGN        -7
#define BIO_CRYPTO_ERR_VERIFY      -8
#define BIO_CRYPTO_ERR_MEMLOCK     -9
#define BIO_CRYPTO_ERR_CDP_INJECT  -10

/* ========================================================================= */
/* 1. CSPRNG & Transaction Digest Computation                                */
/* ========================================================================= */

/**
 * @brief Generate cryptographically secure random bytes using getrandom(2) with RAND_bytes fallback.
 */
int bio_crypto_random_bytes(uint8_t *buf, size_t len);

/**
 * @brief Compute deterministic SHA-256 digest bound to transaction parameters.
 *
 * Digest binds: req_id || nonce || checkpoint_type || amount_paisa || symbol || qty || price || domain.
 */
void bio_crypto_compute_digest(uint64_t req_id,
                               const uint8_t nonce[32],
                               uint8_t cp_type,
                               uint64_t amount_paisa,
                               const char *symbol,
                               uint32_t qty,
                               double price,
                               const char *domain,
                               uint8_t out_digest[32]);

/**
 * @brief Compute exact SHA-256 digest matching kite_compute_order_digest() in M2.
 *
 * Binds: stage_id || nonce || tradingsymbol || quantity || price || estimated_total_inr || transaction_type.
 */
void bio_crypto_compute_kite_order_digest(uint64_t stage_id,
                                          const uint8_t challenge_nonce[32],
                                          const char *tradingsymbol,
                                          uint32_t quantity,
                                          double price,
                                          double estimated_total_inr,
                                          const char *transaction_type,
                                          uint8_t out_digest[32]);

/* ========================================================================= */
/* 2. Keymint TEE ECDSA P-256 & Signature Verification                       */
/* ========================================================================= */

/**
 * @brief Generate an ECDSA P-256 keypair for hardware TEE simulation / testing.
 *
 * @param out_pubkey 65-byte uncompressed public key (0x04 || X || Y).
 * @param out_privkey 32-byte big-endian private key scalar.
 * @return BIO_CRYPTO_SUCCESS on success, negative error code on failure.
 */
int bio_crypto_p256_keygen(uint8_t out_pubkey[65], uint8_t out_privkey[32]);

/**
 * @brief Sign a 32-byte digest using an ECDSA P-256 private key, outputting raw 64-byte (r, s).
 *
 * @param privkey 32-byte private key.
 * @param digest 32-byte digest to sign.
 * @param out_raw_rs 64-byte buffer receiving (r [32 bytes] || s [32 bytes]).
 * @return BIO_CRYPTO_SUCCESS on success, negative error code on failure.
 */
int bio_crypto_p256_sign(const uint8_t privkey[32],
                         const uint8_t digest[32],
                         uint8_t out_raw_rs[64]);

/**
 * @brief Verify an ECDSA P-256 signature (raw 64-byte r||s or DER) over a 32-byte digest.
 *
 * @param pubkey 65-byte uncompressed public key (or 64-byte X||Y).
 * @param pubkey_len Length of public key (64 or 65 bytes).
 * @param digest 32-byte digest.
 * @param sig Raw 64-byte (r, s) or ASN.1 DER signature.
 * @param sig_len Length of signature.
 * @return true if valid signature, false otherwise.
 */
bool bio_crypto_p256_verify(const uint8_t *pubkey,
                            size_t pubkey_len,
                            const uint8_t digest[32],
                            const uint8_t *sig,
                            size_t sig_len);

/**
 * @brief Universal TEE signature verification supporting both ECDSA P-256 and HMAC test vectors.
 *
 * @param pubkey 32-byte or 64/65-byte enrolled device public key.
 * @param digest 32-byte transaction digest.
 * @param signature 64-byte signature from phone.
 * @return true if signature is valid, false otherwise.
 */
bool bio_crypto_verify_tee_signature(const uint8_t *pubkey,
                                     const uint8_t digest[32],
                                     const uint8_t signature[64]);

/* ========================================================================= */
/* 3. Ephemeral X25519 Key Exchange & HKDF Key Derivation                    */
/* ========================================================================= */

/**
 * @brief Generate ephemeral X25519 keypair.
 */
int bio_crypto_x25519_keygen(uint8_t out_pubkey[32], uint8_t out_privkey[32]);

/**
 * @brief Derive X25519 ECDH shared secret.
 */
int bio_crypto_x25519_derive_shared(const uint8_t my_privkey[32],
                                    const uint8_t peer_pubkey[32],
                                    uint8_t out_shared_secret[32]);

/**
 * @brief HKDF-SHA256 Extract-and-Expand key derivation.
 */
int bio_crypto_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                           const uint8_t *salt, size_t salt_len,
                           const uint8_t *info, size_t info_len,
                           uint8_t *okm, size_t okm_len);

/* ========================================================================= */
/* 4. Authenticated Encryption / Decryption with ChaCha20-Poly1305           */
/* ========================================================================= */

/**
 * @brief Encrypt plaintext using ChaCha20-Poly1305.
 */
int bio_crypto_chacha20_poly1305_encrypt(const uint8_t key[32],
                                         const uint8_t iv[12],
                                         const uint8_t *aad, size_t aad_len,
                                         const uint8_t *plaintext, size_t plaintext_len,
                                         uint8_t *out_ciphertext,
                                         uint8_t out_tag[16]);

/**
 * @brief Decrypt and authenticate ciphertext using ChaCha20-Poly1305.
 */
int bio_crypto_chacha20_poly1305_decrypt(const uint8_t key[32],
                                         const uint8_t iv[12],
                                         const uint8_t tag[16],
                                         const uint8_t *aad, size_t aad_len,
                                         const uint8_t *ciphertext, size_t ciphertext_len,
                                         uint8_t *out_plaintext);

/* ========================================================================= */
/* 5. Memory-Pinned Allocation & Dead-Store Zeroization                      */
/* ========================================================================= */

/**
 * @brief Allocate mlock()-pinned, non-swappable, non-dumpable memory buffer.
 */
void *bio_crypto_alloc_pinned(size_t size);

/**
 * @brief Cleanse with OPENSSL_cleanse(), unlock, and release pinned memory.
 */
void bio_crypto_free_pinned(void *ptr, size_t size);

/**
 * @brief Eradicate memory buffer using OPENSSL_cleanse() / explicit_bzero().
 */
void bio_crypto_zeroize(void *ptr, size_t size);

/* ========================================================================= */
/* 6. Biometric Confirmation Token HMAC Generation & Verification            */
/* ========================================================================= */

/**
 * @brief Compute HMAC-SHA256 over token fields with host daemon secret.
 */
int bio_crypto_token_sign_hmac(const uint8_t secret[32],
                               const void *token_data,
                               size_t len,
                               uint8_t out_hmac[32]);

/**
 * @brief Verify HMAC-SHA256 in constant time.
 */
bool bio_crypto_token_verify_hmac(const uint8_t secret[32],
                                  const void *token_data,
                                  size_t len,
                                  const uint8_t expected_hmac[32]);

/* ========================================================================= */
/* 7. Credential Decryption and Direct CDP DOM Injection                     */
/* ========================================================================= */

/**
 * @brief Decrypt credential directly into pinned memory, inject via CDP pipe,
 *        and eradicate from memory immediately.
 */
int bio_crypto_decrypt_and_inject(CdpPipeSession *session,
                                  const char *selector,
                                  const uint8_t ephem_host_sk[32],
                                  const uint8_t ephem_phone_pk[32],
                                  const uint8_t challenge_nonce[32],
                                  const uint8_t iv[12],
                                  const uint8_t tag[16],
                                  const uint8_t *ciphertext,
                                  size_t ciphertext_len);

#ifdef __cplusplus
}
#endif

#endif /* BIOMETRIC_CRYPTO_H */
