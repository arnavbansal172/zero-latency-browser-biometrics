/**
 * @file kite_ticker.h
 * @brief Zerodha Kite Connect v3 REST API Authentication & High-Frequency
 *        Binary WebSocket Ticker Engine in Pure C11.
 *
 * Implements:
 * - SHA-256 request checksum generation for Kite REST API v3 handshake.
 * - Zero-allocation high-frequency binary WebSocket ticker parser.
 * - Complete unpacking for all 5 modes:
 *     1. LTP Mode (8 bytes)
 *     2. Index Quote Mode (28 bytes)
 *     3. Index Full Mode (32 bytes)
 *     4. Tradable Quote Mode (44 bytes)
 *     5. Tradable Full Quote Mode (184 bytes with 120-byte 10-level depth)
 * - Exchange segment detection and dynamic price divisor calculation (100.0, 10000.0, 10000000.0).
 * - Big-endian decoding via <endian.h> hardware instructions (movbe on x86_64).
 *
 * Conforms strictly to C11, SEI CERT C, and MISRA C:2012 Rule 21.3.
 */

#ifndef KITE_TICKER_H
#define KITE_TICKER_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "sys_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Status Codes */
typedef enum {
    KITE_OK                     =  0,
    KITE_ERR_INVALID_ARGUMENT   = -1,
    KITE_ERR_OUT_OF_BOUNDS      = -2,
    KITE_ERR_INVALID_PACKET_LEN = -3,
    KITE_ERR_TRUNCATED_FRAME    = -4,
    KITE_ERR_CRYPTO_FAILED      = -5,
    KITE_ERR_CALLBACK_HALTED    = -6
} KiteStatus;

/* Packet Modes */
typedef enum {
    KITE_MODE_UNKNOWN     = 0,
    KITE_MODE_LTP         = 1, /* 8-byte packet */
    KITE_MODE_INDEX_QUOTE = 2, /* 28-byte packet */
    KITE_MODE_INDEX_FULL  = 3, /* 32-byte packet */
    KITE_MODE_QUOTE       = 4, /* 44-byte packet */
    KITE_MODE_FULL        = 5  /* 184-byte packet with 5-level depth */
} KitePacketMode;

/* Exchange Segments */
typedef enum {
    KITE_SEGMENT_NSE     = 1,
    KITE_SEGMENT_NFO     = 2,
    KITE_SEGMENT_CDS     = 3,
    KITE_SEGMENT_BSE     = 4,
    KITE_SEGMENT_BFO     = 5,
    KITE_SEGMENT_BCD     = 6,
    KITE_SEGMENT_MCX     = 7,
    KITE_SEGMENT_MCXSX   = 8,
    KITE_SEGMENT_INDICES = 9,
    KITE_SEGMENT_NCO     = 12
} KiteSegment;

#pragma pack(push, 1)

/**
 * @struct KiteDepthLevel
 * @brief Market depth order book entry (12 bytes).
 */
typedef struct {
    uint32_t quantity; /**< Aggregated volume resting at price */
    uint32_t price;    /**< Raw price (divide by segment divisor) */
    uint16_t orders;   /**< Number of active orders */
    uint16_t reserved; /**< Wire alignment padding / reserved */
} KiteDepthLevel;
typedef KiteDepthLevel KiteDepthEntry;

/**
 * @struct KiteTradableQuote
 * @brief Standard Tradable Quote packet (44 bytes).
 */
typedef struct {
    uint32_t instrument_token;
    uint32_t last_price;       /**< Last Traded Price (LTP) */
    uint32_t last_quantity;    /**< Volume of last trade */
    uint32_t avg_trade_price;  /**< Average Traded Price (ATP) */
    uint32_t volume;           /**< Volume traded today */
    uint32_t buy_quantity;     /**< Total buy quantity */
    uint32_t sell_quantity;    /**< Total sell quantity */
    uint32_t open;             /**< Day Open price */
    uint32_t high;             /**< Day High price */
    uint32_t low;              /**< Day Low price */
    uint32_t close;            /**< Previous Day Close price */
} KiteTradableQuote;
typedef KiteTradableQuote KiteQuote;

/**
 * @struct KiteIndexPacket32
 * @brief Index Quote packet (32 bytes with timestamp, or 28 bytes without).
 */
typedef struct {
    uint32_t instrument_token;
    uint32_t last_price;         /**< Index value */
    uint32_t high;               /**< Day High */
    uint32_t low;                /**< Day Low */
    uint32_t open;               /**< Day Open */
    uint32_t close;              /**< Previous Day Close */
    int32_t  price_change;       /**< Signed net price change */
    uint32_t exchange_timestamp; /**< Unix epoch seconds (0 for 28B mode) */
} KiteIndexPacket32;
typedef KiteIndexPacket32 KiteIndexQuote;

/**
 * @struct KitePacketFull184
 * @brief Full Tradable Quote with Open Interest and 10-level Depth (184 bytes).
 */
typedef struct {
    uint32_t       instrument_token;
    uint32_t       last_price;
    uint32_t       last_traded_quantity;
    uint32_t       average_traded_price;
    uint32_t       volume_traded;
    uint32_t       total_buy_quantity;
    uint32_t       total_sell_quantity;
    uint32_t       open;
    uint32_t       high;
    uint32_t       low;
    uint32_t       close;
    uint32_t       last_trade_time;     /**< Unix epoch seconds of last trade */
    uint32_t       open_interest;       /**< Current Open Interest (OI) */
    uint32_t       oi_day_high;         /**< Day High Open Interest */
    uint32_t       oi_day_low;          /**< Day Low Open Interest */
    uint32_t       exchange_timestamp;  /**< Exchange timestamp */
    KiteDepthLevel depth[10];           /**< 5 Buy levels [0..4] + 5 Sell levels [5..9] */
} KitePacketFull184;
typedef KitePacketFull184 KiteFullQuote;

#pragma pack(pop)

/**
 * @struct KitePacket
 * @brief Demultiplexed market tick packet with exchange metadata.
 */
typedef struct {
    KitePacketMode mode;             /**< Packet subscription mode */
    uint32_t       instrument_token; /**< Instrument Token identifier */
    uint8_t        segment;          /**< Exchange segment (token & 0xFF) */
    double         divisor;          /**< Segment price divisor (100.0, 10000.0, 10000000.0) */
    bool           tradable;         /**< True for tradeable equities/derivatives, false for indices */
    union {
        struct {
            uint32_t instrument_token;
            uint32_t last_price;
        } ltp;
        KiteIndexQuote index;
        KiteQuote      quote;
        KiteFullQuote  full;
    } data;
} KitePacket;

/**
 * @brief Callback invoked for each tick extracted from a WebSocket frame.
 * @param tick Pointer to decoded stack tick packet.
 * @param user_data User-supplied context pointer.
 * @return 0 to continue parsing remaining packets, non-zero to halt parsing early.
 */
typedef int (*KiteTickCallback)(const KitePacket *tick, void *user_data);

/* ========================================================================= */
/* API Function Prototypes                                                   */
/* ========================================================================= */

/**
 * @brief Compute Zerodha Kite Connect v3 REST API authentication checksum.
 *
 * Formula: SHA256(api_key + request_token + api_secret) formatted as 64 lowercase hex chars.
 *
 * @param api_key Application API key (non-null, null-terminated).
 * @param request_token Session request token (non-null, null-terminated).
 * @param api_secret Application API secret (non-null, null-terminated).
 * @param out_hex_sig Destination buffer (must have capacity >= 65 bytes).
 * @return KITE_OK (0) on success, or negative KiteStatus error code.
 */
int kite_compute_checksum(const char *api_key,
                          const char *request_token,
                          const char *api_secret,
                          char *out_hex_sig);

/**
 * @brief Alias for kite_compute_checksum (e2e oracle test compatibility).
 */
int kite_generate_auth_checksum(const char *api_key,
                                const char *request_token,
                                const char *api_secret,
                                char *out_hex64);

/**
 * @brief Parse a raw binary WebSocket frame containing multiple concatenated tick packets.
 *
 * Zero dynamic heap allocations. Unpacks big-endian integers using endian.h / hardware movbe,
 * checks frame and packet bounds defensively, and invokes on_tick callback.
 *
 * @param data Pointer to raw WebSocket binary frame payload.
 * @param len Total length of binary frame in bytes.
 * @param on_tick Callback invoked per parsed tick.
 * @param user_data Caller context passed directly to on_tick.
 * @return Number of ticks successfully parsed (>= 0), or negative KiteStatus error code.
 */
int kite_ticker_parse_frame(const uint8_t *data,
                            size_t len,
                            KiteTickCallback on_tick,
                            void *user_data);

/**
 * @brief Bounded ByteSlice wrapper for parsing WebSocket frames.
 *
 * @param slice Length-prefixed ByteSlice containing the binary payload.
 * @param on_tick Callback invoked per parsed tick.
 * @param user_data Caller context passed to on_tick.
 * @return Number of ticks parsed (>= 0), or negative KiteStatus error code.
 */
int kite_ticker_parse_slice(ByteSlice slice,
                            KiteTickCallback on_tick,
                            void *user_data);

/**
 * @brief Parse a single binary packet into a tradable quote struct (PROJECT.md contract).
 *
 * @param slice ByteSlice containing a 44-byte or 184-byte packet.
 * @param out_quote Destination pointer for unpacked quote data.
 * @return KITE_OK (0) on success, or negative KiteStatus error code.
 */
int kite_parse_binary_packet(ByteSlice slice, KiteTradableQuote *out_quote);

/**
 * @brief Parse a 44-byte binary quote packet (e2e oracle test compatibility).
 */
int kite_parse_binary_quote(ByteSlice slice, KiteTradableQuote *out_quote);

/**
 * @brief Parse a 184-byte full quote packet with market depth (e2e oracle test compatibility).
 */
int kite_parse_binary_full(ByteSlice slice, KitePacketFull184 *out_full);

/**
 * @brief Parse a 28-byte or 32-byte index packet (e2e oracle test compatibility).
 */
int kite_parse_binary_index(ByteSlice slice, KiteIndexPacket32 *out_index);

/**
 * @brief Determine segment divisor for an instrument token.
 *
 * @param instrument_token 32-bit token.
 * @return Divisor value (100.0, 10000.0, or 10000000.0).
 */
double kite_get_divisor(uint32_t instrument_token);

#ifdef __cplusplus
}
#endif

#endif /* KITE_TICKER_H */
