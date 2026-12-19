/**
 * @file kite_ticker.c
 * @brief Zerodha Kite Connect v3 REST API Auth & High-Frequency Binary WebSocket Ticker Engine.
 *
 * Conforms strictly to C11, SEI CERT C, and MISRA C:2012 Rule 21.3.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kite_ticker.h"

#include <stdio.h>
#include <string.h>
#include <endian.h>
#include <openssl/evp.h>

/* Fast inline unaligned big-endian readers */
static inline uint16_t kite_read_be16(const uint8_t *p) {
    uint16_t raw;
    memcpy(&raw, p, sizeof(raw));
    return be16toh(raw);
}

static inline uint32_t kite_read_be32(const uint8_t *p) {
    uint32_t raw;
    memcpy(&raw, p, sizeof(raw));
    return be32toh(raw);
}

static inline int32_t kite_read_be32_signed(const uint8_t *p) {
    uint32_t raw;
    memcpy(&raw, p, sizeof(raw));
    return (int32_t)be32toh(raw);
}

double kite_get_divisor(uint32_t instrument_token) {
    uint8_t segment = (uint8_t)(instrument_token & 0xFFU);
    switch (segment) {
        case KITE_SEGMENT_CDS:
            return 10000000.0;
        case KITE_SEGMENT_BCD:
        case KITE_SEGMENT_NCO:
            return 10000.0;
        default:
            return 100.0;
    }
}

int kite_compute_checksum(const char *api_key,
                          const char *request_token,
                          const char *api_secret,
                          char *out_hex_sig)
{
    if (!api_key || !request_token || !api_secret || !out_hex_sig) {
        return KITE_ERR_INVALID_ARGUMENT;
    }

    size_t klen = strlen(api_key);
    size_t tlen = strlen(request_token);
    size_t slen = strlen(api_secret);

    if (klen == 0 || tlen == 0 || slen == 0) {
        return KITE_ERR_INVALID_ARGUMENT;
    }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        return KITE_ERR_CRYPTO_FAILED;
    }

    unsigned char md[32];
    unsigned int md_len = 0;

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, api_key, klen) != 1 ||
        EVP_DigestUpdate(ctx, request_token, tlen) != 1 ||
        EVP_DigestUpdate(ctx, api_secret, slen) != 1 ||
        EVP_DigestFinal_ex(ctx, md, &md_len) != 1 ||
        md_len != 32) {
        EVP_MD_CTX_free(ctx);
        return KITE_ERR_CRYPTO_FAILED;
    }
    EVP_MD_CTX_free(ctx);

    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++) {
        out_hex_sig[i * 2]     = hex[(md[i] >> 4) & 0x0FU];
        out_hex_sig[i * 2 + 1] = hex[md[i] & 0x0FU];
    }
    out_hex_sig[64] = '\0';

    return KITE_OK;
}

int kite_generate_auth_checksum(const char *api_key,
                                const char *request_token,
                                const char *api_secret,
                                char *out_hex64)
{
    return kite_compute_checksum(api_key, request_token, api_secret, out_hex64);
}

int kite_ticker_parse_frame(const uint8_t *data,
                            size_t len,
                            KiteTickCallback on_tick,
                            void *user_data)
{
    if (!data || !on_tick) {
        return KITE_ERR_INVALID_ARGUMENT;
    }

    /* Frames shorter than 2 bytes indicate keepalives or empty messages */
    if (len < 2) {
        return 0;
    }

    uint16_t num_packets = kite_read_be16(data);
    size_t offset = 2;
    int parsed_ticks = 0;

    for (uint16_t i = 0; i < num_packets; i++) {
        /* Verify packet length header can be read */
        if (offset + 2 > len) {
            return KITE_ERR_TRUNCATED_FRAME;
        }

        uint16_t pkt_len = kite_read_be16(data + offset);
        offset += 2;

        /* Verify packet payload is fully available within frame bounds */
        if ((size_t)pkt_len > len - offset) {
            return KITE_ERR_TRUNCATED_FRAME;
        }

        const uint8_t *pkt = data + offset;
        offset += pkt_len;

        if (pkt_len < 4) {
            return KITE_ERR_INVALID_PACKET_LEN;
        }

        KitePacket packet;
        memset(&packet, 0, sizeof(packet));

        uint32_t token = kite_read_be32(pkt);
        uint8_t segment = (uint8_t)(token & 0xFFU);

        packet.instrument_token = token;
        packet.segment          = segment;
        packet.divisor          = kite_get_divisor(token);
        packet.tradable         = (segment != KITE_SEGMENT_INDICES);

        if (pkt_len == 8) {
            /* LTP Mode (8 Bytes) */
            packet.mode = KITE_MODE_LTP;
            packet.data.ltp.instrument_token = token;
            packet.data.ltp.last_price       = kite_read_be32(pkt + 4);
        } else if (pkt_len == 28 || pkt_len == 32) {
            /* Index Modes (28B Quote, 32B Full) */
            packet.mode = (pkt_len == 28) ? KITE_MODE_INDEX_QUOTE : KITE_MODE_INDEX_FULL;
            packet.data.index.instrument_token   = token;
            packet.data.index.last_price         = kite_read_be32(pkt + 4);
            packet.data.index.high               = kite_read_be32(pkt + 8);
            packet.data.index.low                = kite_read_be32(pkt + 12);
            packet.data.index.open               = kite_read_be32(pkt + 16);
            packet.data.index.close              = kite_read_be32(pkt + 20);
            packet.data.index.price_change       = kite_read_be32_signed(pkt + 24);

            if (pkt_len == 32) {
                packet.data.index.exchange_timestamp = kite_read_be32(pkt + 28);
            } else {
                packet.data.index.exchange_timestamp = 0;
            }
        } else if (pkt_len == 44 || pkt_len == 184) {
            /* Tradable Modes (44B Quote, 184B Full) */
            packet.mode = (pkt_len == 44) ? KITE_MODE_QUOTE : KITE_MODE_FULL;
            KiteQuote *q = (pkt_len == 44) ? &packet.data.quote : (KiteQuote *)&packet.data.full;

            q->instrument_token = token;
            q->last_price       = kite_read_be32(pkt + 4);
            q->last_quantity    = kite_read_be32(pkt + 8);
            q->avg_trade_price  = kite_read_be32(pkt + 12);
            q->volume           = kite_read_be32(pkt + 16);
            q->buy_quantity     = kite_read_be32(pkt + 20);
            q->sell_quantity    = kite_read_be32(pkt + 24);
            q->open             = kite_read_be32(pkt + 28);
            q->high             = kite_read_be32(pkt + 32);
            q->low              = kite_read_be32(pkt + 36);
            q->close            = kite_read_be32(pkt + 40);

            if (pkt_len == 184) {
                packet.data.full.last_trade_time     = kite_read_be32(pkt + 44);
                packet.data.full.open_interest       = kite_read_be32(pkt + 48);
                packet.data.full.oi_day_high         = kite_read_be32(pkt + 52);
                packet.data.full.oi_day_low          = kite_read_be32(pkt + 56);
                packet.data.full.exchange_timestamp  = kite_read_be32(pkt + 60);

                /* Market Depth: 10 levels of 12 bytes each (64..184) */
                const uint8_t *depth_p = pkt + 64;
                for (size_t k = 0; k < 10; k++) {
                    size_t p = k * 12;
                    packet.data.full.depth[k].quantity = kite_read_be32(depth_p + p);
                    packet.data.full.depth[k].price    = kite_read_be32(depth_p + p + 4);
                    packet.data.full.depth[k].orders   = kite_read_be16(depth_p + p + 8);
                    packet.data.full.depth[k].reserved = kite_read_be16(depth_p + p + 10);
                }
            }
        } else {
            return KITE_ERR_INVALID_PACKET_LEN;
        }

        /* Invoke callback */
        int cb_ret = on_tick(&packet, user_data);
        if (cb_ret != 0) {
            return KITE_ERR_CALLBACK_HALTED;
        }
        parsed_ticks++;
    }

    return parsed_ticks;
}

int kite_ticker_parse_slice(ByteSlice slice, KiteTickCallback on_tick, void *user_data) {
    if (slice.length == 0 || !slice.data) {
        return 0;
    }
    return kite_ticker_parse_frame(slice.data, slice.length, on_tick, user_data);
}

int kite_parse_binary_packet(ByteSlice slice, KiteTradableQuote *out_quote) {
    if (!slice.data || !out_quote) {
        return KITE_ERR_INVALID_ARGUMENT;
    }
    if (slice.length != 44 && slice.length != 184) {
        return KITE_ERR_INVALID_PACKET_LEN;
    }

    const uint8_t *pkt = slice.data;
    out_quote->instrument_token = kite_read_be32(pkt);
    out_quote->last_price       = kite_read_be32(pkt + 4);
    out_quote->last_quantity    = kite_read_be32(pkt + 8);
    out_quote->avg_trade_price  = kite_read_be32(pkt + 12);
    out_quote->volume           = kite_read_be32(pkt + 16);
    out_quote->buy_quantity     = kite_read_be32(pkt + 20);
    out_quote->sell_quantity    = kite_read_be32(pkt + 24);
    out_quote->open             = kite_read_be32(pkt + 28);
    out_quote->high             = kite_read_be32(pkt + 32);
    out_quote->low              = kite_read_be32(pkt + 36);
    out_quote->close            = kite_read_be32(pkt + 40);

    return KITE_OK;
}

int kite_parse_binary_quote(ByteSlice slice, KiteTradableQuote *out_quote) {
    if (slice.length != 44 || !slice.data || !out_quote) {
        return -1;
    }
    return (kite_parse_binary_packet(slice, out_quote) == KITE_OK) ? 0 : -1;
}

int kite_parse_binary_full(ByteSlice slice, KitePacketFull184 *out_full) {
    if (slice.length != 184 || !slice.data || !out_full) {
        return -1;
    }

    const uint8_t *pkt = slice.data;
    out_full->instrument_token     = kite_read_be32(pkt);
    out_full->last_price           = kite_read_be32(pkt + 4);
    out_full->last_traded_quantity = kite_read_be32(pkt + 8);
    out_full->average_traded_price = kite_read_be32(pkt + 12);
    out_full->volume_traded        = kite_read_be32(pkt + 16);
    out_full->total_buy_quantity   = kite_read_be32(pkt + 20);
    out_full->total_sell_quantity  = kite_read_be32(pkt + 24);
    out_full->open                 = kite_read_be32(pkt + 28);
    out_full->high                 = kite_read_be32(pkt + 32);
    out_full->low                  = kite_read_be32(pkt + 36);
    out_full->close                = kite_read_be32(pkt + 40);

    out_full->last_trade_time      = kite_read_be32(pkt + 44);
    out_full->open_interest        = kite_read_be32(pkt + 48);
    out_full->oi_day_high          = kite_read_be32(pkt + 52);
    out_full->oi_day_low           = kite_read_be32(pkt + 56);
    out_full->exchange_timestamp   = kite_read_be32(pkt + 60);

    const uint8_t *depth_p = pkt + 64;
    for (size_t k = 0; k < 10; k++) {
        size_t p = k * 12;
        out_full->depth[k].quantity = kite_read_be32(depth_p + p);
        out_full->depth[k].price    = kite_read_be32(depth_p + p + 4);
        out_full->depth[k].orders   = kite_read_be16(depth_p + p + 8);
        out_full->depth[k].reserved = kite_read_be16(depth_p + p + 10);
    }

    return 0;
}

int kite_parse_binary_index(ByteSlice slice, KiteIndexPacket32 *out_index) {
    if ((slice.length != 28 && slice.length != 32) || !slice.data || !out_index) {
        return -1;
    }

    const uint8_t *pkt = slice.data;
    out_index->instrument_token   = kite_read_be32(pkt);
    out_index->last_price         = kite_read_be32(pkt + 4);
    out_index->high               = kite_read_be32(pkt + 8);
    out_index->low                = kite_read_be32(pkt + 12);
    out_index->open               = kite_read_be32(pkt + 16);
    out_index->close              = kite_read_be32(pkt + 20);
    out_index->price_change       = kite_read_be32_signed(pkt + 24);

    if (slice.length == 32) {
        out_index->exchange_timestamp = kite_read_be32(pkt + 28);
    } else {
        out_index->exchange_timestamp = 0;
    }

    return 0;
}
