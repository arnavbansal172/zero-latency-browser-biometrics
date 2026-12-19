/**
 * @file kite_mcp_server.h
 * @brief stdio JSON-RPC 2.0 Model Context Protocol (MCP) Server for Zerodha Kite.
 *
 * Exposes safe tools (kite_get_quote, kite_stage_order) with zero execution tools.
 */

#ifndef KITE_MCP_SERVER_H
#define KITE_MCP_SERVER_H

#include <stdio.h>
#include <stdbool.h>
#include "kite_order_engine.h"
#include "kite_quote_cache.h"
#include "sys_core.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    KiteOrderEngine *order_engine;
    KiteQuoteCache  *quote_cache;
    FILE            *in_stream;
    FILE            *out_stream;
    FILE            *log_stream;
    bool             running;
    Arena           *scratch_arena;
} KiteMcpServer;

int kite_mcp_server_init(KiteMcpServer *server,
                         KiteOrderEngine *order_engine,
                         KiteQuoteCache *quote_cache,
                         FILE *in_stream,
                         FILE *out_stream,
                         FILE *log_stream,
                         Arena *scratch_arena);

/* Single JSON-RPC request line processor */
int kite_mcp_server_process_line(KiteMcpServer *server,
                                 const char *request_json,
                                 char *out_response,
                                 size_t response_max);

/* stdio Event Loop */
int kite_mcp_server_run(KiteMcpServer *server);
void kite_mcp_server_stop(KiteMcpServer *server);

#ifdef __cplusplus
}
#endif

#endif /* KITE_MCP_SERVER_H */
