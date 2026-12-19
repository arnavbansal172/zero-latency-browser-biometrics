/**
 * @file biometric_bridge.h
 * @brief Zero-Knowledge Smartphone Biometric Authorization Bridge Host Daemon.
 *
 * Provides dual-mode network transport (USB ADB reverse & Wi-Fi 6 subnet)
 * on TCP port 8443, non-blocking epoll reactor, zero-dynamic-heap binary wire
 * protocol, 32-byte CSPRNG challenge nonce generation and transaction binding,
 * deterministic FSM lifecycle, mlock() pinned-memory credential isolation,
 * direct browser CDP injection, and verifiable confirmation token issuance.
 *
 * Conforms strictly to ISO C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#ifndef BIOMETRIC_BRIDGE_H
#define BIOMETRIC_BRIDGE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/un.h>
#include <sys/epoll.h>
#include <pthread.h>
#include <stdatomic.h>

#include "sys_core.h"
#include "sys_wal.h"
#include "kite_order_engine.h"
#include "cdp_pipe.h"
#include "biometric_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. Protocol Constants and Limits                                          */
/* ========================================================================= */

#define BIO_DEFAULT_PORT               8443U
#define BIO_DEFAULT_UDS_PATH           "/tmp/biometric_bridge.sock"
#define BIO_FRAME_MAGIC                0x42494F31U /* "BIO1" in ASCII / hex */
#define BIO_FRAME_VERSION              1U
#define BIO_FRAME_MAX_PAYLOAD          4096U
#define BIO_BUF_CAPACITY               8192U
#define BIO_MAX_PHONE_CONNS            4U
#define BIO_MAX_UDS_CLIENTS            8U
#define BIO_MAX_PENDING_REQUESTS       8U
#define BIO_DEFAULT_TIMEOUT_SEC        60U
#define BIO_KEEPALIVE_INTERVAL_SEC     5U
#define BIO_KEEPALIVE_TIMEOUT_SEC      15U
#define BIO_WAL_RECORD_MAGIC           0x42495731U /* "BIW1" */

/* ========================================================================= */
/* 2. Enumerations and State Codes                                           */
/* ========================================================================= */

/**
 * @brief Wire protocol message types.
 */
typedef enum {
    /* Phone <-> Host Network Wire Messages */
    BIO_MSG_HELLO_REQ            = 0x0001, /**< Phone -> Host: Announce device ID, Keymint pubkey */
    BIO_MSG_HELLO_RESP           = 0x0002, /**< Host -> Phone: Acknowledge enrollment / pairing */
    BIO_MSG_CHALLENGE_REQ        = 0x0010, /**< Host -> Phone: Transaction prompt & challenge nonce */
    BIO_MSG_CHALLENGE_RESP       = 0x0011, /**< Phone -> Host: Fingerprint auth & TEE signature */
    BIO_MSG_PING                 = 0x0020, /**< Heartbeat ping (bidirectional) */
    BIO_MSG_PONG                 = 0x0021, /**< Heartbeat pong (bidirectional) */
    BIO_MSG_CANCEL_PROMPT        = 0x0030, /**< Host -> Phone: Cancel active prompt on screen */
    BIO_MSG_DEVICE_DISCONNECT    = 0x0040, /**< Clean connection termination */

    /* Host CLI / MCP Server <-> Host Daemon UDS Messages */
    BIO_UDS_AUTH_REQUEST         = 0x0101, /**< Client -> Daemon: Trigger biometric authorization */
    BIO_UDS_AUTH_RESPONSE        = 0x0102, /**< Daemon -> Client: Authorization result & token */
    BIO_UDS_STATUS_REQUEST       = 0x0103, /**< Client -> Daemon: Query bridge & phone link state */
    BIO_UDS_STATUS_RESPONSE      = 0x0104, /**< Daemon -> Client: Active transports & paired device */
    BIO_UDS_CANCEL_REQUEST       = 0x0105  /**< Client -> Daemon: Cancel pending authorization */
} BioMsgType;

/**
 * @brief Checkpoint authorization domain categories.
 */
typedef enum {
    BIO_CHECKPOINT_ZERODHA_TRADE = 1, /**< Zerodha Kite staged order dispatch sign-off */
    BIO_CHECKPOINT_LOGIN_PWD     = 2, /**< Portal master login password injection */
    BIO_CHECKPOINT_LOGIN_TOTP    = 3, /**< Dynamic 6-digit TOTP (RFC 6238) injection */
    BIO_CHECKPOINT_BANKING_OTP   = 4, /**< Netbanking / Card SMS OTP injection */
    BIO_CHECKPOINT_CHECKOUT_PAY  = 5  /**< E-commerce checkout payment approval */
} BioCheckpointType;

/**
 * @brief Biometric authorization outcome status codes.
 */
typedef enum {
    BIO_STATUS_NONE              = 0,
    BIO_STATUS_APPROVED          = 1, /**< User verified optical fingerprint successfully */
    BIO_STATUS_REJECTED          = 2, /**< User pressed cancel or dismissed prompt */
    BIO_STATUS_TIMEOUT           = 3, /**< Authorization timed out waiting for biometric */
    BIO_STATUS_SIG_INVALID       = 4, /**< Keymint TEE hardware signature failed verification */
    BIO_STATUS_PHONE_OFFLINE     = 5, /**< Nothing Phone (2a) is not connected via ADB or Wi-Fi */
    BIO_STATUS_CDP_INJECT_FAILED = 6, /**< Direct DOM credential injection failed over CDP */
    BIO_STATUS_INTERNAL_ERROR    = 7  /**< Cryptographic or system internal failure */
} BioAuthStatus;

/**
 * @brief Incoming network transport channel.
 */
typedef enum {
    BIO_TRANSPORT_NONE    = 0,
    BIO_TRANSPORT_USB_ADB = 1, /**< Loopback 127.0.0.1 via 'adb reverse tcp:8443 tcp:8443' */
    BIO_TRANSPORT_WIFI_6  = 2  /**< Direct Wi-Fi 6 LAN connection (e.g. 192.168.0.x:8443) */
} BioTransportType;

/**
 * @brief Connection lifecycle state for phone sockets.
 */
typedef enum {
    BIO_CONN_FREE         = 0, /**< Inactive / available connection slot */
    BIO_CONN_TCP_ACCEPTED = 1, /**< TCP accepted, awaiting pairing HELLO */
    BIO_CONN_PAIRED_IDLE  = 2, /**< Authenticated device, idle keepalive loop */
    BIO_CONN_CHALLENGE    = 3, /**< Biometric prompt displayed on phone screen */
    BIO_CONN_CLOSING      = 4  /**< Draining buffers and closing socket */
} BioConnState;

/**
 * @brief Protocol Finite State Machine (FSM) events.
 */
typedef enum {
    BIO_EVENT_TCP_ACCEPT        = 1,
    BIO_EVENT_HELLO_RECEIVED    = 2,
    BIO_EVENT_AUTH_REQ_SUBMIT   = 3,
    BIO_EVENT_CHALLENGE_SENT    = 4,
    BIO_EVENT_RESP_RECEIVED     = 5,
    BIO_EVENT_PING_RECEIVED     = 6,
    BIO_EVENT_PONG_RECEIVED     = 7,
    BIO_EVENT_TIMEOUT_TICK      = 8,
    BIO_EVENT_CANCEL_RECEIVED   = 9,
    BIO_EVENT_SOCKET_ERROR      = 10,
    BIO_EVENT_SOCKET_CLOSE      = 11
} BioEvent;

/* ========================================================================= */
/* 3. Packed Wire Protocol Structs (#pragma pack(push, 1))                   */
/* ========================================================================= */

#pragma pack(push, 1)

/**
 * @struct BioFrameHeader
 * @brief Common 24-byte binary framing header for TCP and UDS streams.
 */
typedef struct {
    uint32_t magic;         /**< BIO_FRAME_MAGIC (0x42494F31 = "BIO1") */
    uint16_t version;       /**< BIO_FRAME_VERSION (1) */
    uint16_t msg_type;      /**< BioMsgType message identifier */
    uint64_t request_id;    /**< Monotonic correlation sequence ID */
    uint32_t payload_len;   /**< Payload length in bytes (0 <= len <= 4096) */
    uint32_t crc32;         /**< IEEE 802.3 CRC-32 checksum of payload */
} BioFrameHeader;

/**
 * @struct BioNetHelloReqPayload
 * @brief Device pairing announcement sent by Nothing Phone (2a) upon connect.
 */
typedef struct {
    char     device_model[32];      /**< "Nothing Phone (2a) A065" */
    uint8_t  phone_public_key[65];  /**< Hardware Keymint TEE P-256 public key (or raw) */
    uint8_t  reserved[31];
    uint64_t connect_timestamp_sec; /**< Phone epoch timestamp */
    uint8_t  signature[64];         /**< TEE signature over connect timestamp */
} BioNetHelloReqPayload;

/**
 * @struct BioNetHelloRespPayload
 * @brief Host acknowledgement of phone pairing.
 */
typedef struct {
    uint8_t  status;                /**< 0 = Paired OK, 1 = Unknown Device / Rejected */
    uint8_t  reserved[3];
    uint64_t host_timestamp_sec;   /**< Host epoch timestamp */
    uint8_t  host_public_key[32];   /**< Host daemon public key */
} BioNetHelloRespPayload;

/**
 * @struct BioNetChallengeReqPayload
 * @brief Challenge issued by host daemon to Nothing Phone (2a).
 */
typedef struct {
    uint64_t request_id;              /**< Unique transaction request ID */
    uint8_t  challenge_nonce[32];     /**< 32-byte CSPRNG random challenge nonce */
    uint8_t  order_digest[32];        /**< Cryptographic digest bound to transaction */
    uint8_t  ephemeral_host_pk[32];   /**< Host Ephemeral X25519 Public Key */
    uint64_t timestamp_sec;           /**< Host timestamp */
    uint32_t timeout_seconds;         /**< Prompt timeout duration */
    uint8_t  checkpoint_type;         /**< BioCheckpointType */
    uint8_t  reserved[3];
    uint64_t amount_paisa;            /**< Value in paise (1 INR = 100 paise) */
    char     symbol[32];              /**< Trading symbol or instrument */
    uint32_t quantity;                /**< Order quantity */
    double   price;                   /**< Price */
    char     domain[64];              /**< Target portal domain */
    char     selector[64];            /**< DOM target selector for CDP injection */
    char     display_text[128];       /**< User-facing prompt rendered on phone display */
} BioNetChallengeReqPayload;

/**
 * @struct BioNetChallengeRespPayload
 * @brief Biometric authorization response sent by Nothing Phone (2a).
 */
typedef struct {
    uint64_t request_id;              /**< Matches Challenge request_id */
    uint8_t  auth_status;             /**< BioAuthStatus (BIO_STATUS_APPROVED, etc.) */
    uint8_t  biometric_class;         /**< 3 = Class 3 BIOMETRIC_STRONG (TEE optical fingerprint) */
    uint16_t reserved;
    uint64_t approval_timestamp_sec;  /**< Phone epoch timestamp at biometric scan */
    uint8_t  ephemeral_phone_pk[32];  /**< Phone Ephemeral X25519 Public Key */
    uint8_t  tee_signature[64];       /**< Hardware Keymint TEE signature over order_digest */
    uint8_t  chacha_iv[12];           /**< 96-bit ChaCha20-Poly1305 IV */
    uint8_t  poly1305_tag[16];        /**< 128-bit authentication tag */
    uint16_t encrypted_secret_len;    /**< Length of ciphertext (0 if no secret) */
    uint8_t  encrypted_secret[256];   /**< Encrypted PIN, Password, or OTP */
} BioNetChallengeRespPayload;

/**
 * @struct BioNetPingPongPayload
 * @brief Heartbeat payload for link health monitoring.
 */
typedef struct {
    uint64_t sequence;                /**< Monotonic heartbeat sequence */
    uint64_t timestamp_mono_ns;       /**< Monotonic timestamp in nanoseconds */
} BioNetPingPongPayload;

/**
 * @struct BioUdsAuthRequest
 * @brief Local IPC request submitted by Host CLI / MCP Server to daemon.
 */
typedef struct {
    uint64_t stage_id;                /**< Staged Order ID or Workflow Request ID */
    uint8_t  checkpoint_type;         /**< BioCheckpointType */
    uint8_t  has_order_digest;        /**< 1 if caller provided precomputed order_digest */
    uint8_t  has_challenge_nonce;     /**< 1 if caller provided challenge_nonce from staging */
    uint8_t  reserved;
    uint8_t  challenge_nonce[32];     /**< Challenge nonce (if pre-generated by Kite staging) */
    uint8_t  order_digest[32];        /**< Pre-computed digest matching kite_compute_order_digest() */
    char     transaction_type[16];    /**< "BUY" or "SELL" for Zerodha trade */
    uint32_t timeout_seconds;         /**< Timeout for authorization */
    uint64_t amount_paisa;            /**< Transaction amount in paise */
    char     symbol[32];              /**< Trading symbol */
    uint32_t quantity;                /**< Quantity */
    double   price;                   /**< Price */
    char     domain[64];              /**< Domain */
    char     selector[64];            /**< Target DOM selector */
    char     prompt_text[128];        /**< Prompt description */
} BioUdsAuthRequest;

/**
 * @struct BioConfirmationToken
 * @brief Hardware-signed and daemon-attested biometric confirmation token.
 */
typedef struct {
    /* 1:1 match with kite_order_engine.h BiometricConfirmationToken */
    uint64_t stage_id;                /**< Associated Stage ID or Request ID */
    uint8_t  challenge_nonce[32];     /**< 32-byte CSPRNG challenge nonce */
    uint8_t  phone_signature[64];     /**< Hardware Keymint TEE signature */
    uint64_t approval_timestamp_sec;  /**< Timestamp when approved */
    bool     user_approved;           /**< True if user scanned fingerprint */

    /* Extended token metadata for host verification and audit */
    uint8_t  auth_status;             /**< BioAuthStatus */
    uint8_t  checkpoint_type;         /**< BioCheckpointType */
    uint16_t reserved;
    uint64_t expires_at_sec;          /**< Token expiration epoch timestamp */
    uint8_t  daemon_hmac[32];         /**< HMAC-SHA256(daemon_secret, token_fields) */
} BioConfirmationToken;

/**
 * @struct BioUdsAuthResponse
 * @brief Local IPC response delivered by daemon to waiting client.
 */
typedef struct {
    uint64_t             request_id;  /**< Correlated request ID */
    uint8_t              status;      /**< BioAuthStatus */
    uint8_t              reserved[7]; /**< Pad to 8-byte alignment for token */
    BioConfirmationToken token;       /**< Cryptographically verifiable token */
} BioUdsAuthResponse;

/**
 * @struct BioUdsStatusResponse
 * @brief Daemon status reported over UDS.
 */
typedef struct {
    uint8_t  daemon_state;            /**< Running state */
    uint8_t  phone_connected;         /**< 1 if phone link active, 0 otherwise */
    uint8_t  active_transport;        /**< BioTransportType */
    uint8_t  reserved;
    uint32_t pending_requests_count;  /**< In-flight authorization requests */
    char     phone_device_model[32];  /**< Connected device model */
    char     phone_ip[32];            /**< Peer IP address */
    uint64_t last_heartbeat_epoch;    /**< Last ping/pong epoch */
} BioUdsStatusResponse;

#pragma pack(pop)

/* ========================================================================= */
/* 4. Daemon Connection and Internal Context Structures                      */
/* ========================================================================= */

/**
 * @struct BioConnection
 * @brief Non-blocking connection state descriptor for accepted phone sockets.
 */
typedef struct {
    int              fd;                             /**< Socket file descriptor */
    BioConnState     state;                          /**< Connection lifecycle state */
    BioTransportType transport;                      /**< USB ADB or Wi-Fi 6 */
    struct sockaddr_in peer_addr;                   /**< Peer IPv4 socket address */
    char             peer_ip_str[INET_ADDRSTRLEN];   /**< String IP for audit logging */
    uint64_t         last_rx_mono_ns;               /**< Monotonic timestamp of last frame */
    uint64_t         last_tx_mono_ns;               /**< Monotonic timestamp of last send */

    /* Zero-dynamic-heap contiguous framing buffers */
    uint8_t          rx_buf[BIO_BUF_CAPACITY];       /**< Incoming TCP stream buffer */
    size_t           rx_len;                         /**< Current buffered byte count */
    uint8_t          tx_buf[BIO_BUF_CAPACITY];       /**< Outgoing TCP write buffer */
    size_t           tx_len;                         /**< Pending bytes to transmit */
    size_t           tx_sent;                        /**< Bytes already flushed */
} BioConnection;

/**
 * @struct BioUdsClient
 * @brief State descriptor for local CLI / MCP UDS clients.
 */
typedef struct {
    int              fd;                             /**< UDS socket descriptor */
    bool             active;                         /**< Slot in-use flag */
    uint64_t         request_id;                     /**< Bound pending request ID */
    uint8_t          rx_buf[BIO_BUF_CAPACITY];       /**< Incoming UDS request buffer */
    size_t           rx_len;
    uint8_t          tx_buf[BIO_BUF_CAPACITY];       /**< Outgoing UDS response buffer */
    size_t           tx_len;
    size_t           tx_sent;
} BioUdsClient;

/**
 * @struct BioPendingAuth
 * @brief Context for an in-flight authorization prompt awaiting phone fingerprint.
 */
typedef struct {
    bool             active;                         /**< In-flight slot flag */
    uint64_t         request_id;                     /**< Unique request ID */
    uint64_t         stage_id;                       /**< Staged Order / Workflow ID */
    uint8_t          checkpoint_type;                /**< BioCheckpointType */
    uint8_t          challenge_nonce[32];            /**< 32-byte CSPRNG nonce */
    uint8_t          order_digest[32];               /**< Bound transaction digest */
    uint8_t          ephem_host_sk[32];              /**< Host Ephemeral X25519 Private Key */
    uint8_t          ephem_host_pk[32];              /**< Host Ephemeral X25519 Public Key */
    uint64_t         start_time_mono_ns;             /**< Start time for timeout checking */
    uint32_t         timeout_seconds;                /**< Timeout duration */
    char             domain[64];                     /**< Target domain */
    char             selector[64];                   /**< DOM target selector */
    int              uds_client_fd;                  /**< Requesting UDS client fd */
} BioPendingAuth;

/**
 * @struct BiometricBridgeDaemon
 * @brief Primary host daemon structure managing transport, FSM, and crypto.
 */
typedef struct {
    pthread_mutex_t  lock;                           /**< Mutex protecting table lookups */
    _Atomic bool     running;                        /**< Daemon run-loop active flag */
    uint16_t         tcp_port;                       /**< Network listening port (8443) */
    int              tcp_listen_fd;                  /**< Dual-mode 0.0.0.0:8443 listener */
    int              uds_listen_fd;                  /**< Local UDS listener socket */
    int              epoll_fd;                       /**< Linux epoll reactor instance */
    char             uds_path[108];                  /**< Path to UNIX domain socket */

    /* Connected phone sockets (USB ADB reverse + Wi-Fi 6) */
    BioConnection    phone_conns[BIO_MAX_PHONE_CONNS];
    size_t           phone_conn_count;

    /* Connected UDS clients (CLI, MCP server, Workflow Engine) */
    BioUdsClient     uds_clients[BIO_MAX_UDS_CLIENTS];

    /* In-flight transaction authorization prompts */
    BioPendingAuth   pending_requests[BIO_MAX_PENDING_REQUESTS];
    uint64_t         next_request_id;

    /* Enrolled Device Security Profile & Daemon Secrets */
    uint8_t          enrolled_phone_pubkey[65];      /**< Enrolled Nothing Phone (2a) Keymint pubkey */
    uint8_t          daemon_secret[32];              /**< Host-local secret for token HMAC attestation */
    char             enrolled_model[32];             /**< Enrolled device model string */

    /* External Subsystem References */
    Wal             *wal;                            /**< Write-Ahead Log for crash-safe audit */
    uint64_t         last_wal_lsn;                   /**< Last written WAL LSN */
    CdpPipeSession  *cdp_session;                    /**< Direct CDP pipe session for DOM injection */

    /* Operational Telemetry */
    uint64_t         total_auth_requests;
    uint64_t         total_auth_approved;
    uint64_t         total_auth_rejected;
    uint64_t         total_auth_timeouts;
} BiometricBridgeDaemon;

/* ========================================================================= */
/* 5. Public API Declarations                                                */
/* ========================================================================= */

/**
 * @brief Initialize Biometric Bridge Daemon resources and crypto credentials.
 */
int biometric_bridge_init(BiometricBridgeDaemon *daemon,
                          const uint8_t *phone_pubkey,
                          const uint8_t *daemon_secret,
                          Wal *wal,
                          CdpPipeSession *cdp_session);

/**
 * @brief Start dual-mode TCP listener (0.0.0.0:port) and local UDS server.
 */
int biometric_bridge_start(BiometricBridgeDaemon *daemon, uint16_t port, const char *uds_path);

/**
 * @brief Perform a single non-blocking iteration of the daemon epoll event loop.
 */
int biometric_bridge_poll(BiometricBridgeDaemon *daemon, int timeout_ms);

/**
 * @brief Run daemon reactor loop continuously until stopped.
 */
int biometric_bridge_run(BiometricBridgeDaemon *daemon);

/**
 * @brief Signal daemon reactor loop to stop cleanly.
 */
int biometric_bridge_stop(BiometricBridgeDaemon *daemon);

/**
 * @brief Tear down listening sockets, close active connections, and release resources.
 */
void biometric_bridge_destroy(BiometricBridgeDaemon *daemon);

/* ========================================================================= */
/* 6. High-Level Client & Integration APIs (CLI / MCP / Workflow)            */
/* ========================================================================= */

/**
 * @brief Client API: Request biometric authorization via local UDS socket.
 */
int biometric_bridge_request_auth(uint8_t checkpoint_type,
                                  uint64_t amount_paisa,
                                  const char *symbol,
                                  const char *domain,
                                  const char *selector,
                                  BioConfirmationToken *out_token);

/**
 * @brief Extended client API supporting custom UDS path and full request parameters.
 */
int biometric_bridge_request_auth_ex(const char *uds_path,
                                     const BioUdsAuthRequest *req,
                                     BioConfirmationToken *out_token);

/* ========================================================================= */
/* 7. Cryptographic & Security Primitives                                    */
/* ========================================================================= */

/**
 * @brief Cryptographically verify BioConfirmationToken authenticity.
 */
bool biometric_token_verify(const BioConfirmationToken *token,
                            const uint8_t *expected_nonce,
                            const uint8_t *daemon_secret);

/**
 * @brief Generate a cryptographically secure 32-byte random challenge nonce.
 */
int biometric_generate_challenge_nonce(uint8_t out_nonce[32]);

/**
 * @brief Compute deterministic SHA-256 digest bound to transaction parameters.
 */
void biometric_compute_challenge_digest(uint64_t req_id,
                                        const uint8_t nonce[32],
                                        uint8_t cp_type,
                                        uint64_t amount_paisa,
                                        const char *symbol,
                                        uint32_t qty,
                                        double price,
                                        const char *domain,
                                        uint8_t out_digest[32]);

/**
 * @brief Verify hardware Keymint TEE signature over transaction digest.
 */
bool biometric_verify_signature(const uint8_t pubkey[32],
                                const uint8_t digest[32],
                                const uint8_t signature[64]);

/**
 * @brief Decrypt ephemeral credential payload into pinned memory and inject via CDP.
 */
int biometric_decrypt_and_inject_credential(CdpPipeSession *cdp_session,
                                            const char *selector,
                                            const uint8_t ephem_host_sk[32],
                                            const uint8_t ephem_phone_pk[32],
                                            const uint8_t challenge_nonce[32],
                                            const uint8_t iv[12],
                                            const uint8_t tag[16],
                                            const uint8_t *ciphertext,
                                            size_t ciphertext_len);

/**
 * @brief Unpack and validate a raw binary frame from serialized wire bytes.
 *
 * Checks magic (BIO_FRAME_MAGIC), version (BIO_FRAME_VERSION), bounds, and CRC-32.
 *
 * @param buf Pointer to raw byte buffer.
 * @param len Total length of buffer in bytes.
 * @param out_hdr Output pointer for parsed header (optional).
 * @param out_payload Output pointer to start of payload within buf (optional).
 * @return 0 on success, -EINVAL on NULL or truncated buffer, -EBADMSG on bad magic/CRC, -EMSGSIZE on oversized payload.
 */
int biometric_bridge_unpack_frame(const uint8_t *buf,
                                  size_t len,
                                  BioFrameHeader *out_hdr,
                                  const uint8_t **out_payload);

/* ========================================================================= */
/* 8. Conversion & Diagnostic Utilities                                      */
/* ========================================================================= */

/**
 * @brief Export BioConfirmationToken to KiteOrderEngine's BiometricConfirmationToken.
 */
static inline void bio_token_to_kite(const BioConfirmationToken *src,
                                     BiometricConfirmationToken *dst) {
    if (!src || !dst) return;
    dst->stage_id = src->stage_id;
    for (size_t i = 0; i < 32; i++) {
        dst->challenge_nonce[i] = src->challenge_nonce[i];
    }
    for (size_t i = 0; i < 64; i++) {
        dst->phone_signature[i] = src->phone_signature[i];
    }
    dst->approval_timestamp_sec = src->approval_timestamp_sec;
    dst->user_approved = src->user_approved;
}

/**
 * @brief String representation of transport type.
 */
const char *biometric_transport_name(BioTransportType transport);

/**
 * @brief String representation of authorization status.
 */
const char *biometric_status_name(BioAuthStatus status);

/**
 * @brief String representation of checkpoint type.
 */
const char *biometric_checkpoint_name(BioCheckpointType cp_type);

#ifdef __cplusplus
}
#endif

#endif /* BIOMETRIC_BRIDGE_H */
