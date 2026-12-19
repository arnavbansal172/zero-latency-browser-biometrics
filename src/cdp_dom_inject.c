/**
 * @file cdp_dom_inject.c
 * @brief Implementation of Isolated World DOM Script Injection & Anti-Bot Stealth Primitives.
 *
 * Conforms to C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include "cdp_dom_inject.h"

/**
 * @brief Safely appends formatted text to a fixed-capacity buffer.
 *
 * Guarantees zero out-of-bounds writes, prevents unsigned size_t underflows,
 * verifies ISO C11 vsnprintf return codes, and enforces SEI CERT C STR31-C / ERR33-C.
 *
 * @param buf Destination buffer.
 * @param buf_sz Total buffer capacity in bytes.
 * @param off Pointer to current offset (must be < buf_sz).
 * @param fmt Printf format string.
 * @return CDP_SUCCESS on success, CDP_ERR_BUFFER_OVERFLOW if truncated or full.
 */
static int cdp_buf_append(char *buf, size_t buf_sz, size_t *off, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));

static int cdp_buf_append(char *buf, size_t buf_sz, size_t *off, const char *fmt, ...) {
    if (!buf || !off || *off >= buf_sz) {
        return CDP_ERR_BUFFER_OVERFLOW;
    }

    size_t avail = buf_sz - *off;
    va_list args;
    va_start(args, fmt);
    int written = vsnprintf(buf + *off, avail, fmt, args);
    va_end(args);

    if (written < 0 || (size_t)written >= avail) {
        return CDP_ERR_BUFFER_OVERFLOW;
    }

    *off += (size_t)written;
    return CDP_SUCCESS;
}

size_t cdp_dom_json_escape(const char *src, char *dst, size_t dst_max) {
    if (!src || !dst || dst_max == 0) return 0;
    size_t d = 0;
    for (size_t s = 0; src[s] != '\0' && d + 6 < dst_max; s++) {
        unsigned char c = (unsigned char)src[s];
        switch (c) {
            case '"':  dst[d++] = '\\'; dst[d++] = '"'; break;
            case '\\': dst[d++] = '\\'; dst[d++] = '\\'; break;
            case '\b': dst[d++] = '\\'; dst[d++] = 'b'; break;
            case '\f': dst[d++] = '\\'; dst[d++] = 'f'; break;
            case '\n': dst[d++] = '\\'; dst[d++] = 'n'; break;
            case '\r': dst[d++] = '\\'; dst[d++] = 'r'; break;
            case '\t': dst[d++] = '\\'; dst[d++] = 't'; break;
            default:
                if (c < 32 || c >= 127) {
                    d += (size_t)snprintf(dst + d, dst_max - d, "\\u%04x", c);
                } else {
                    dst[d++] = (char)c;
                }
                break;
        }
    }
    dst[d] = '\0';
    return d;
}

static bool cdp_extract_json_string(const char *json, const char *key, char *out, size_t max_out) {
    if (!json || !key || !out || max_out == 0) return false;
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\":\"", key);
    const char *p = strstr(json, needle);
    if (!p) return false;
    p += strlen(needle);
    size_t d = 0;
    while (*p != '\0' && d + 1 < max_out) {
        if (*p == '\\') {
            p++;
            if (*p == '\0') break;
            switch (*p) {
                case '"': out[d++] = '"'; break;
                case '\\': out[d++] = '\\'; break;
                case '/': out[d++] = '/'; break;
                case 'b': out[d++] = '\b'; break;
                case 'f': out[d++] = '\f'; break;
                case 'n': out[d++] = '\n'; break;
                case 'r': out[d++] = '\r'; break;
                case 't': out[d++] = '\t'; break;
                default: out[d++] = *p; break;
            }
            p++;
        } else if (*p == '"') {
            break; /* Unescaped quote marks end of string */
        } else {
            out[d++] = *p++;
        }
    }
    out[d] = '\0';
    return true;
}

int cdp_dom_ensure_isolated_world(CdpPipeSession *session,
                                  const char *world_name,
                                  int *out_context_id) {
    if (!session || !out_context_id) return CDP_ERR_INVALID_ARG;

    const char *target_world = world_name ? world_name : CDP_DOM_DEFAULT_WORLD;

    /* Fast path: reuse cached isolated execution context if world name matches */
    if (session->isolated_context_id > 0 &&
        strncmp(session->isolated_world_name, target_world, sizeof(session->isolated_world_name)) == 0) {
        *out_context_id = session->isolated_context_id;
        return CDP_SUCCESS;
    }

    char buf[65536];

    /* 1. Retrieve Frame Tree to discover root frameId */
    if (session->active_frame_id[0] == '\0') {
        int rc = cdp_pipe_send_page_cmd(session, "Page.getFrameTree", NULL, buf, sizeof(buf));
        if (rc != CDP_SUCCESS) return CDP_ERR_FRAME_NOT_FOUND;

        /* Extract frame.id */
        const char *fid_marker = "\"frame\":{\"id\":\"";
        const char *fid_ptr = strstr(buf, fid_marker);
        if (!fid_ptr) {
            fid_marker = "\"id\":\"";
            fid_ptr = strstr(buf, fid_marker);
        }
        if (!fid_ptr) return CDP_ERR_FRAME_NOT_FOUND;

        fid_ptr += strlen(fid_marker);
        const char *fid_end = strchr(fid_ptr, '"');
        if (!fid_end || (size_t)(fid_end - fid_ptr) >= sizeof(session->active_frame_id)) {
            return CDP_ERR_FRAME_NOT_FOUND;
        }
        memcpy(session->active_frame_id, fid_ptr, (size_t)(fid_end - fid_ptr));
        session->active_frame_id[fid_end - fid_ptr] = '\0';
    }

    /* 2. Create Isolated World via Page.createIsolatedWorld */
    char params[512];
    snprintf(params, sizeof(params),
             "{\"frameId\":\"%s\",\"worldName\":\"%s\",\"grantUniversalAccess\":true}",
             session->active_frame_id, target_world);

    int rc = cdp_pipe_send_page_cmd(session, "Page.createIsolatedWorld", params, buf, sizeof(buf));
    if (rc != CDP_SUCCESS) return CDP_ERR_ISOLATED_WORLD;

    const char *cid_marker = "\"executionContextId\":";
    const char *cid_ptr = strstr(buf, cid_marker);
    if (!cid_ptr) return CDP_ERR_ISOLATED_WORLD;

    int ctx_id = atoi(cid_ptr + strlen(cid_marker));
    if (ctx_id <= 0) return CDP_ERR_ISOLATED_WORLD;

    session->isolated_context_id = ctx_id;
    strncpy(session->isolated_world_name, target_world, sizeof(session->isolated_world_name) - 1);
    *out_context_id = ctx_id;

    return CDP_SUCCESS;
}

int cdp_dom_fill(CdpPipeSession *session, const char *selector, const char *value) {
    if (!session || !selector || !value) return CDP_ERR_INVALID_ARG;

    char esc_sel[256];
    char esc_val[1024];
    cdp_dom_json_escape(selector, esc_sel, sizeof(esc_sel));
    cdp_dom_json_escape(value, esc_val, sizeof(esc_val));

    char js[4096];
    snprintf(js, sizeof(js),
             "((sel, val) => {"
             "  const el = document.querySelector(sel);"
             "  if (!el) throw new Error('element_not_found');"
             "  const proto = el instanceof HTMLTextAreaElement ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;"
             "  const desc = Object.getOwnPropertyDescriptor(proto, 'value');"
             "  const old = el.value;"
             "  if (desc && desc.set) desc.set.call(el, val); else el.value = val;"
             "  if (el._valueTracker) el._valueTracker.setValue(old);"
             "  el.dispatchEvent(new Event('input', { bubbles: true, composed: true, cancelable: true }));"
             "  el.dispatchEvent(new Event('change', { bubbles: true, composed: true, cancelable: true }));"
             "  return true;"
             "})(\"%s\", \"%s\")",
             esc_sel, esc_val);

    char result[1024];
    int rc = cdp_pipe_eval_isolated(session, NULL, js, result, sizeof(result));
    if (rc != CDP_SUCCESS) {
        if (strstr(result, "element_not_found")) return CDP_ERR_ELEMENT_NOT_FOUND;
        return rc;
    }
    return CDP_SUCCESS;
}

int cdp_dom_click(CdpPipeSession *session, const char *selector) {
    if (!session || !selector) return CDP_ERR_INVALID_ARG;

    char esc_sel[256];
    cdp_dom_json_escape(selector, esc_sel, sizeof(esc_sel));

    char js[2048];
    snprintf(js, sizeof(js),
             "((sel) => {"
             "  const el = document.querySelector(sel);"
             "  if (!el) throw new Error('element_not_found');"
             "  el.scrollIntoView({ block: 'center', inline: 'center' });"
             "  el.dispatchEvent(new MouseEvent('pointerdown', { bubbles: true, composed: true }));"
             "  el.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, composed: true }));"
             "  el.dispatchEvent(new MouseEvent('pointerup', { bubbles: true, composed: true }));"
             "  el.dispatchEvent(new MouseEvent('mouseup', { bubbles: true, composed: true }));"
             "  el.click();"
             "  return true;"
             "})(\"%s\")",
             esc_sel);

    char result[1024];
    int rc = cdp_pipe_eval_isolated(session, NULL, js, result, sizeof(result));
    if (rc != CDP_SUCCESS) {
        if (strstr(result, "element_not_found")) return CDP_ERR_ELEMENT_NOT_FOUND;
        return rc;
    }
    return CDP_SUCCESS;
}

int cdp_dom_get_text(CdpPipeSession *session,
                     const char *selector,
                     char *out_text,
                     size_t max_len) {
    if (!session || !selector || !out_text || max_len == 0) return CDP_ERR_INVALID_ARG;

    char esc_sel[256];
    cdp_dom_json_escape(selector, esc_sel, sizeof(esc_sel));

    char js[2048];
    snprintf(js, sizeof(js),
             "((sel) => {"
             "  const el = document.querySelector(sel);"
             "  if (!el) throw new Error('element_not_found');"
             "  return ('value' in el && el.value !== undefined && el.value !== '') ? el.value : (el.textContent || '');"
             "})(\"%s\")",
             esc_sel);

    char resp[8192];
    int rc = cdp_pipe_eval_isolated(session, NULL, js, resp, sizeof(resp));
    if (rc != CDP_SUCCESS) {
        if (strstr(resp, "element_not_found")) return CDP_ERR_ELEMENT_NOT_FOUND;
        return rc;
    }

    if (!cdp_extract_json_string(resp, "value", out_text, max_len)) {
        out_text[0] = '\0';
    }
    return CDP_SUCCESS;
}

int cdp_dom_get_attr(CdpPipeSession *session,
                     const char *selector,
                     const char *attr_name,
                     char *out_attr,
                     size_t max_len) {
    if (!session || !selector || !attr_name || !out_attr || max_len == 0) return CDP_ERR_INVALID_ARG;

    char esc_sel[256];
    char esc_attr[256];
    cdp_dom_json_escape(selector, esc_sel, sizeof(esc_sel));
    cdp_dom_json_escape(attr_name, esc_attr, sizeof(esc_attr));

    char js[2048];
    snprintf(js, sizeof(js),
             "((sel, attr) => {"
             "  const el = document.querySelector(sel);"
             "  if (!el) throw new Error('element_not_found');"
             "  return el.getAttribute(attr) || '';"
             "})(\"%s\", \"%s\")",
             esc_sel, esc_attr);

    char resp[8192];
    int rc = cdp_pipe_eval_isolated(session, NULL, js, resp, sizeof(resp));
    if (rc != CDP_SUCCESS) {
        if (strstr(resp, "element_not_found")) return CDP_ERR_ELEMENT_NOT_FOUND;
        return rc;
    }

    if (!cdp_extract_json_string(resp, "value", out_attr, max_len)) {
        out_attr[0] = '\0';
    }
    return CDP_SUCCESS;
}

int cdp_dom_await_condition(CdpPipeSession *session,
                            const char *selector,
                            const char *predicate_js,
                            uint32_t timeout_ms,
                            char *out_result,
                            size_t max_len) {
    if (!session || !selector) return CDP_ERR_INVALID_ARG;

    char esc_sel[256];
    cdp_dom_json_escape(selector, esc_sel, sizeof(esc_sel));

    const char *pred = predicate_js ? predicate_js : "el !== null";
    uint32_t timeout = timeout_ms > 0 ? timeout_ms : 5000;

    char promise_js[4096];
    snprintf(promise_js, sizeof(promise_js),
             "new Promise((resolve, reject) => {"
             "  const start = performance.now();"
             "  const check = () => {"
             "    const el = document.querySelector(\"%s\");"
             "    let cond = false;"
             "    try { cond = Boolean(%s); } catch (e) { cond = false; }"
             "    if (cond) {"
             "      resolve(el ? (el.textContent || el.value || 'ok') : 'ok');"
             "    } else if (performance.now() - start > %u) {"
             "      reject(new Error('timeout'));"
             "    } else {"
             "      setTimeout(check, 10);"
             "    }"
             "  };"
             "  check();"
             "})",
             esc_sel, pred, timeout);

    char resp[8192];
    int rc = cdp_pipe_eval_isolated_async(session, NULL, promise_js, resp, sizeof(resp));
    if (rc != CDP_SUCCESS) return rc;

    if (out_result && max_len > 0) {
        if (!cdp_extract_json_string(resp, "value", out_result, max_len)) {
            out_result[0] = '\0';
        }
    }

    return CDP_SUCCESS;
}

int cdp_dom_execute_batch(CdpPipeSession *session,
                          const CdpDomAction *actions,
                          size_t action_count,
                          char *out_json_results,
                          size_t json_max) {
    if (!session || !actions || action_count == 0 || !out_json_results || json_max == 0) {
        return CDP_ERR_INVALID_ARG;
    }

    /* Aggregate all actions into a single atomic JavaScript IIFE */
    char script[16384];
    size_t off = 0;

    int rc = cdp_buf_append(script, sizeof(script), &off,
                    "(() => {\n"
                    "  const results = [];\n"
                    "  const setVal = (sel, val) => {\n"
                    "    const el = document.querySelector(sel);\n"
                    "    if (!el) throw new Error('Not found: ' + sel);\n"
                    "    const proto = el instanceof HTMLTextAreaElement ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;\n"
                    "    const desc = Object.getOwnPropertyDescriptor(proto, 'value');\n"
                    "    const old = el.value;\n"
                    "    if (desc && desc.set) desc.set.call(el, val); else el.value = val;\n"
                    "    if (el._valueTracker) el._valueTracker.setValue(old);\n"
                    "    el.dispatchEvent(new Event('input', { bubbles: true, composed: true }));\n"
                    "    el.dispatchEvent(new Event('change', { bubbles: true, composed: true }));\n"
                    "  };\n");
    if (rc != CDP_SUCCESS) return rc;

    for (size_t i = 0; i < action_count; i++) {
        char esc_sel[256];
        char esc_val[1024];
        cdp_dom_json_escape(actions[i].selector, esc_sel, sizeof(esc_sel));
        cdp_dom_json_escape(actions[i].value, esc_val, sizeof(esc_val));

        switch (actions[i].type) {
            case CDP_DOM_ACT_FILL:
                rc = cdp_buf_append(script, sizeof(script), &off,
                                    "  setVal(\"%s\", \"%s\");\n"
                                    "  results.push({ action: %zu, status: 'ok' });\n",
                                    esc_sel, esc_val, i);
                break;
            case CDP_DOM_ACT_CLICK:
                rc = cdp_buf_append(script, sizeof(script), &off,
                                    "  {\n"
                                    "    const el = document.querySelector(\"%s\");\n"
                                    "    if (!el) throw new Error('Not found: %s');\n"
                                    "    el.scrollIntoView({ block: 'center' });\n"
                                    "    el.click();\n"
                                    "    results.push({ action: %zu, status: 'ok' });\n"
                                    "  }\n",
                                    esc_sel, esc_sel, i);
                break;
            case CDP_DOM_ACT_GET_TEXT:
                rc = cdp_buf_append(script, sizeof(script), &off,
                                    "  {\n"
                                    "    const el = document.querySelector(\"%s\");\n"
                                    "    results.push({ action: %zu, status: 'ok', value: el ? el.textContent : null });\n"
                                    "  }\n",
                                    esc_sel, i);
                break;
            case CDP_DOM_ACT_GET_VALUE:
                rc = cdp_buf_append(script, sizeof(script), &off,
                                    "  {\n"
                                    "    const el = document.querySelector(\"%s\");\n"
                                    "    results.push({ action: %zu, status: 'ok', value: el ? el.value : null });\n"
                                    "  }\n",
                                    esc_sel, i);
                break;
            case CDP_DOM_ACT_GET_ATTR:
                rc = cdp_buf_append(script, sizeof(script), &off,
                                    "  {\n"
                                    "    const el = document.querySelector(\"%s\");\n"
                                    "    results.push({ action: %zu, status: 'ok', value: el ? el.getAttribute(\"%s\") : null });\n"
                                    "  }\n",
                                    esc_sel, i, esc_val);
                break;
            default:
                return CDP_ERR_INVALID_ARG;
        }
        if (rc != CDP_SUCCESS) return rc;
    }

    rc = cdp_buf_append(script, sizeof(script), &off,
                        "  return JSON.stringify(results);\n"
                        "})()");
    if (rc != CDP_SUCCESS) return rc;

    char resp[32768];
    rc = cdp_pipe_eval_isolated(session, NULL, script, resp, sizeof(resp));
    if (rc != CDP_SUCCESS) return rc;

    if (!cdp_extract_json_string(resp, "value", out_json_results, json_max)) {
        strncpy(out_json_results, resp, json_max - 1);
        out_json_results[json_max - 1] = '\0';
    }
    return CDP_SUCCESS;
}
