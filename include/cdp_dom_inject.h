/**
 * @file cdp_dom_inject.h
 * @brief Isolated World DOM Script Injection & Anti-Bot Stealth Primitives.
 *
 * Implements high-performance, single-round-trip DOM manipulation patterns
 * executing exclusively within V8 Isolated Execution Worlds. Completely avoids
 * CDP Runtime.enable to evade anti-bot getter traps (DataDome, Cloudflare Turnstile).
 * Provides atomic form filling, event dispatch, text extraction, asynchronous
 * condition awaiting, and credential injection in a single CDP round trip (<14 ms).
 *
 * Conforms to C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#ifndef CDP_DOM_INJECT_H
#define CDP_DOM_INJECT_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "cdp_pipe.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CDP_DOM_DEFAULT_WORLD     "sys_automation_world"
#define CDP_DOM_MAX_SELECTOR_LEN  256
#define CDP_DOM_MAX_VALUE_LEN     1024

/**
 * @brief DOM Action Type Enumeration for batch execution.
 */
typedef enum {
    CDP_DOM_ACT_FILL = 1,          /**< Set element value via native prototype setter */
    CDP_DOM_ACT_CLICK = 2,         /**< Scroll element into view and dispatch click events */
    CDP_DOM_ACT_GET_TEXT = 3,      /**< Extract textContent or innerText */
    CDP_DOM_ACT_GET_VALUE = 4,     /**< Extract input.value */
    CDP_DOM_ACT_GET_ATTR = 5,      /**< Extract specific HTML attribute */
    CDP_DOM_ACT_AWAIT_SELECTOR = 6 /**< Await element existence / condition */
} CdpDomActionType;

/**
 * @brief Specification for a single DOM operation in a batch.
 */
typedef struct {
    CdpDomActionType type;
    char selector[CDP_DOM_MAX_SELECTOR_LEN];
    char value[CDP_DOM_MAX_VALUE_LEN];       /**< Value for fill, or attr name */
    uint32_t timeout_ms;                     /**< Timeout for await actions */
    bool optional;                           /**< If true, failure does not abort batch */
} CdpDomAction;

/**
 * @brief Ensure target frame has an active Isolated World; retrieve or create context ID.
 *
 * Checks if session->isolated_context_id is valid. If not, queries Page.getFrameTree
 * and calls Page.createIsolatedWorld with grantUniversalAccess: true.
 *
 * @param session Pointer to active CdpPipeSession.
 * @param world_name World identifier (NULL for CDP_DOM_DEFAULT_WORLD).
 * @param out_context_id Pointer to receive executionContextId.
 * @return CDP_SUCCESS on success, negative error code on failure.
 */
int cdp_dom_ensure_isolated_world(CdpPipeSession *session,
                                  const char *world_name,
                                  int *out_context_id);

/**
 * @brief Fill input or textarea element in a single round-trip.
 *
 * Uses native prototype setter to bypass React/Vue synthetic state trackers,
 * updates _valueTracker if present, and dispatches synthetic input and change events.
 *
 * @param session Pointer to active CdpPipeSession.
 * @param selector CSS query selector for element.
 * @param value Text value to set.
 * @return CDP_SUCCESS on success, negative error code on failure.
 */
int cdp_dom_fill(CdpPipeSession *session, const char *selector, const char *value);

/**
 * @brief Click element in a single round-trip.
 *
 * Scrolls element into view, dispatches pointerdown, mousedown, pointerup, mouseup,
 * and click events.
 *
 * @param session Pointer to active CdpPipeSession.
 * @param selector CSS query selector for element.
 * @return CDP_SUCCESS on success, negative error code on failure.
 */
int cdp_dom_click(CdpPipeSession *session, const char *selector);

/**
 * @brief Extract textContent from element in a single round-trip.
 *
 * @param session Pointer to active CdpPipeSession.
 * @param selector CSS query selector for element.
 * @param out_text Buffer to receive extracted text.
 * @param max_len Capacity of out_text.
 * @return CDP_SUCCESS on success, negative error code on failure.
 */
int cdp_dom_get_text(CdpPipeSession *session,
                     const char *selector,
                     char *out_text,
                     size_t max_len);

/**
 * @brief Extract attribute from element in a single round-trip.
 *
 * @param session Pointer to active CdpPipeSession.
 * @param selector CSS query selector for element.
 * @param attr_name Name of HTML attribute.
 * @param out_attr Buffer to receive attribute value.
 * @param max_len Capacity of out_attr.
 * @return CDP_SUCCESS on success, negative error code on failure.
 */
int cdp_dom_get_attr(CdpPipeSession *session,
                     const char *selector,
                     const char *attr_name,
                     char *out_attr,
                     size_t max_len);

/**
 * @brief Await DOM condition in Chromium's V8 event loop (Single CDP round-trip).
 *
 * Dispatches a JavaScript Promise with awaitPromise: true. Chromium holds the
 * CDP response until condition resolves or timeout expires, completely eliminating
 * pipe polling loops.
 *
 * @param session Pointer to active CdpPipeSession.
 * @param selector CSS query selector.
 * @param predicate_js JavaScript boolean expression evaluated against element (e.g. "el.value !== ''").
 * @param timeout_ms Maximum time to wait in milliseconds.
 * @param out_result Buffer to receive final element text or state (optional, can be NULL).
 * @param max_len Capacity of out_result.
 * @return CDP_SUCCESS on success, CDP_ERR_TIMEOUT if timed out, negative error code on failure.
 */
int cdp_dom_await_condition(CdpPipeSession *session,
                            const char *selector,
                            const char *predicate_js,
                            uint32_t timeout_ms,
                            char *out_result,
                            size_t max_len);

/**
 * @brief Execute a batch of heterogeneous DOM actions in a SINGLE CDP round-trip.
 *
 * Aggregates multiple fills, clicks, extracts, and assertions into an atomic
 * JavaScript IIFE script, executes it in the isolated world, and returns structured
 * JSON results. Reduces 20+ discrete CDP calls down to exactly 1 (<14 ms).
 *
 * @param session Pointer to active CdpPipeSession.
 * @param actions Array of CdpDomAction specifications.
 * @param action_count Number of actions in array.
 * @param out_json_results Buffer to receive JSON results array.
 * @param json_max Capacity of out_json_results.
 * @return CDP_SUCCESS on success, negative error code on failure.
 */
int cdp_dom_execute_batch(CdpPipeSession *session,
                          const CdpDomAction *actions,
                          size_t action_count,
                          char *out_json_results,
                          size_t json_max);

/**
 * @brief Safely escape arbitrary text for JSON string literal embedding.
 *
 * @param src Input string.
 * @param dst Output buffer for escaped characters.
 * @param dst_max Maximum capacity of dst.
 * @return Length of output string.
 */
size_t cdp_dom_json_escape(const char *src, char *dst, size_t dst_max);

#ifdef __cplusplus
}
#endif

#endif /* CDP_DOM_INJECT_H */
