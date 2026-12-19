/**
 * @file kite_mcp_server.c
 * @brief stdio JSON-RPC 2.0 Model Context Protocol (MCP) Server for Zerodha Kite.
 *
 * Conforms strictly to C11, SEI CERT C, and MISRA C:2012 Rule 21.3.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kite_mcp_server.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* Simple, safe JSON token extraction helpers */
static const char *json_find_key(const char *json, const char *key) {
    if (!json || !key) return NULL;
    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *p = strstr(json, pattern);
    if (!p) return NULL;
    p += strlen(pattern);
    while (*p && (*p == ' ' || *p == '\t' || *p == ':' || *p == '\r' || *p == '\n')) {
        p++;
    }
    return p;
}

static bool json_extract_string(const char *json, const char *key, char *out, size_t out_max) {
    if (!out || out_max == 0) return false;
    out[0] = '\0';
    const char *p = json_find_key(json, key);
    if (!p || *p != '"') return false;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < out_max) {
        if (*p == '\\' && *(p + 1)) {
            p++;
        }
        out[i++] = *p++;
    }
    out[i] = '\0';
    return true;
}

static bool json_extract_uint64(const char *json, const char *key, uint64_t *out_val) {
    if (!out_val) return false;
    const char *p = json_find_key(json, key);
    if (!p) return false;
    char *end = NULL;
    unsigned long long v = strtoull(p, &end, 10);
    if (end == p) return false;
    *out_val = (uint64_t)v;
    return true;
}

static bool json_extract_double(const char *json, const char *key, double *out_val) {
    if (!out_val) return false;
    const char *p = json_find_key(json, key);
    if (!p) return false;
    char *end = NULL;
    double v = strtod(p, &end);
    if (end == p) return false;
    *out_val = v;
    return true;
}

int kite_mcp_server_init(KiteMcpServer *server,
                         KiteOrderEngine *order_engine,
                         KiteQuoteCache *quote_cache,
                         FILE *in_stream,
                         FILE *out_stream,
                         FILE *log_stream,
                         Arena *scratch_arena)
{
    if (!server) return -EINVAL;

    memset(server, 0, sizeof(*server));
    server->order_engine = order_engine;
    server->quote_cache = quote_cache;
    server->in_stream = in_stream ? in_stream : stdin;
    server->out_stream = out_stream ? out_stream : stdout;
    server->log_stream = log_stream ? log_stream : stderr;
    server->scratch_arena = scratch_arena;
    server->running = false;

    if (order_engine && quote_cache) {
        kite_order_engine_set_quote_cache(order_engine, quote_cache);
    }

    return 0;
}

int kite_mcp_server_process_line(KiteMcpServer *server,
                                 const char *request_json,
                                 char *out_response,
                                 size_t response_max)
{
    if (!server || !request_json || !out_response || response_max == 0) {
        return -EINVAL;
    }

    out_response[0] = '\0';

    /* Extract JSON-RPC ID */
    char id_str[64] = "null";
    const char *id_p = json_find_key(request_json, "id");
    if (id_p) {
        size_t i = 0;
        if (*id_p == '"') {
            id_p++;
            while (*id_p && *id_p != '"' && i + 1 < sizeof(id_str)) {
                id_str[i++] = *id_p++;
            }
            id_str[i] = '\0';
        } else {
            while (*id_p && *id_p != ',' && *id_p != '}' && !isspace((unsigned char)*id_p) && i + 1 < sizeof(id_str)) {
                id_str[i++] = *id_p++;
            }
            id_str[i] = '\0';
        }
    }

    /* Extract method */
    char method[64] = {0};
    if (!json_extract_string(request_json, "method", method, sizeof(method))) {
        snprintf(out_response, response_max,
                 "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32600,\"message\":\"Invalid Request: Missing method\"}}",
                 id_str);
        return 0;
    }

    /* Method: initialize */
    if (strcmp(method, "initialize") == 0) {
        snprintf(out_response, response_max,
                 "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{"
                 "\"protocolVersion\":\"2024-11-05\","
                 "\"capabilities\":{\"tools\":{}},"
                 "\"serverInfo\":{\"name\":\"kite-trade-safety-server\",\"version\":\"1.0.0\"}"
                 "}}",
                 id_str);
        return 0;
    }

    /* Method: tools/list */
    if (strcmp(method, "tools/list") == 0) {
        snprintf(out_response, response_max,
                 "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":["
                 "{"
                   "\"name\":\"kite_get_quote\","
                   "\"description\":\"Retrieve real-time market quote from local seqlock quote cache.\","
                   "\"inputSchema\":{"
                     "\"type\":\"object\","
                     "\"properties\":{\"instrument_token\":{\"type\":\"integer\",\"description\":\"Zerodha 32-bit token\"}},"
                     "\"required\":[\"instrument_token\"]"
                   "}"
                 "},"
                 "{"
                   "\"name\":\"kite_stage_order\","
                   "\"description\":\"Stage an order proposal subject to human biometric authorization. Does NOT execute trades.\","
                   "\"inputSchema\":{"
                     "\"type\":\"object\","
                     "\"properties\":{"
                       "\"tradingsymbol\":{\"type\":\"string\"},"
                       "\"exchange\":{\"type\":\"string\"},"
                       "\"transaction_type\":{\"type\":\"string\",\"enum\":[\"BUY\",\"SELL\"]},"
                       "\"order_type\":{\"type\":\"string\",\"enum\":[\"LIMIT\",\"MARKET\"]},"
                       "\"quantity\":{\"type\":\"integer\"},"
                       "\"price\":{\"type\":\"number\"},"
                       "\"instrument_token\":{\"type\":\"integer\",\"description\":\"Zerodha 32-bit token\"},"
                       "\"estimated_total_inr\":{\"type\":\"number\",\"description\":\"Estimated trade liability in INR\"}"
                     "},"
                     "\"required\":[\"tradingsymbol\",\"exchange\",\"transaction_type\",\"order_type\",\"quantity\",\"price\"]"
                   "}"
                 "}"
                 "]}}",
                 id_str);
        return 0;
    }

    /* Method: tools/call */
    if (strcmp(method, "tools/call") == 0) {
        char tool_name[64] = {0};
        if (!json_extract_string(request_json, "name", tool_name, sizeof(tool_name))) {
            snprintf(out_response, response_max,
                     "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32602,\"message\":\"Invalid params: Missing tool name\"}}",
                     id_str);
            return 0;
        }

        /* HARD SAFETY GATE: Autonomous dispatch is strictly prohibited */
        if (strcmp(tool_name, "kite_order_dispatch") == 0 ||
            strcmp(tool_name, "order_dispatch") == 0 ||
            strcmp(tool_name, "execute_order") == 0) {
            snprintf(out_response, response_max,
                     "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32601,\"message\":\"Method not found: Autonomous order execution tools are prohibited by Golden Boundary Safety Gate.\"}}",
                     id_str);
            return 0;
        }

        if (strcmp(tool_name, "kite_get_quote") == 0) {
            uint64_t token = 0;
            if (!json_extract_uint64(request_json, "instrument_token", &token) || token == 0) {
                snprintf(out_response, response_max,
                         "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32602,\"message\":\"Missing or invalid instrument_token\"}}",
                         id_str);
                return 0;
            }

            if (!server->quote_cache) {
                snprintf(out_response, response_max,
                         "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32000,\"message\":\"Quote cache unavailable\"}}",
                         id_str);
                return 0;
            }

            KiteCachedQuote q;
            if (!kite_cache_get_quote(server->quote_cache, (uint32_t)token, &q)) {
                snprintf(out_response, response_max,
                         "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"Quote not found in cache for token %lu\"}]}}",
                         id_str, (unsigned long)token);
                return 0;
            }

            snprintf(out_response, response_max,
                     "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":"
                     "\"{\\\"instrument_token\\\":%u,\\\"last_price\\\":%.2f,\\\"volume\\\":%u,\\\"open\\\":%.2f,\\\"high\\\":%.2f,\\\"low\\\":%.2f,\\\"close\\\":%.2f,\\\"net_change\\\":%.2f}\"}]}}",
                     id_str, q.instrument_token, q.last_price, q.volume, q.open, q.high, q.low, q.close, q.net_change);
            return 0;
        }

        if (strcmp(tool_name, "kite_stage_order") == 0) {
            if (!server->order_engine) {
                snprintf(out_response, response_max,
                         "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32000,\"message\":\"Order engine unavailable\"}}",
                         id_str);
                return 0;
            }

            StagedOrder proposal;
            memset(&proposal, 0, sizeof(proposal));

            json_extract_string(request_json, "tradingsymbol", proposal.tradingsymbol, sizeof(proposal.tradingsymbol));
            json_extract_string(request_json, "exchange", proposal.exchange, sizeof(proposal.exchange));
            json_extract_string(request_json, "transaction_type", proposal.transaction_type, sizeof(proposal.transaction_type));
            json_extract_string(request_json, "order_type", proposal.order_type, sizeof(proposal.order_type));

            uint64_t token = 0;
            if (json_extract_uint64(request_json, "instrument_token", &token)) {
                proposal.instrument_token = (uint32_t)token;
            }

            uint64_t qty = 0;
            json_extract_uint64(request_json, "quantity", &qty);
            proposal.quantity = (uint32_t)qty;

            json_extract_double(request_json, "price", &proposal.price);

            double est_tot = 0.0;
            if (json_extract_double(request_json, "estimated_total_inr", &est_tot)) {
                proposal.estimated_total_inr = est_tot;
            }

            StagedOrder staged;
            int stage_rc = kite_order_stage(server->order_engine, &proposal, &staged);

            if (stage_rc == -EPERM) {
                snprintf(out_response, response_max,
                         "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":"
                         "\"[SAFETY GATE ALERT] Order rejected: Single-order risk ceiling exceeded (Max limit: Rs %.2f).\"}]}}",
                         id_str, server->order_engine->max_single_order_ceiling_inr);
                return 0;
            } else if (stage_rc != 0) {
                snprintf(out_response, response_max,
                         "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":"
                         "\"[SAFETY GATE ALERT] Order staging failed with error code %d.\"}]}}",
                         id_str, stage_rc);
                return 0;
            }

            snprintf(out_response, response_max,
                     "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":"
                     "\"Order staged successfully (Stage ID: %lu, Symbol: %s, Qty: %u, Price: %.2f, Total: Rs %.2f). "
                     "Status: STAGED_AWAITING_BIOMETRIC. Challenge nonce issued. "
                     "User fingerprint approval on Nothing Phone (2a) required for dispatch.\"}]}}",
                     id_str, (unsigned long)staged.stage_id, staged.tradingsymbol, staged.quantity, staged.price, staged.estimated_total_inr);
            return 0;
        }

        /* Unknown tool */
        snprintf(out_response, response_max,
                 "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32601,\"message\":\"Unknown tool name: %s\"}}",
                 id_str, tool_name);
        return 0;
    }

    /* Unknown method */
    snprintf(out_response, response_max,
             "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}",
             id_str);
    return 0;
}

int kite_mcp_server_run(KiteMcpServer *server) {
    if (!server || !server->in_stream || !server->out_stream) return -EINVAL;

    server->running = true;
    char line_buf[4096];
    char resp_buf[4096];

    while (server->running && fgets(line_buf, sizeof(line_buf), server->in_stream)) {
        size_t len = strlen(line_buf);
        while (len > 0 && (line_buf[len - 1] == '\r' || line_buf[len - 1] == '\n')) {
            line_buf[--len] = '\0';
        }
        if (len == 0) continue;

        int rc = kite_mcp_server_process_line(server, line_buf, resp_buf, sizeof(resp_buf));
        if (rc == 0 && resp_buf[0]) {
            fprintf(server->out_stream, "%s\n", resp_buf);
            fflush(server->out_stream);
        }
    }

    return 0;
}

void kite_mcp_server_stop(KiteMcpServer *server) {
    if (server) {
        server->running = false;
    }
}
