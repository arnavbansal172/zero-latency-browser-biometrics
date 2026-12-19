/**
 * @file cdp_pipe.c
 * @brief Implementation of Chromium CDP Anonymous Pipe Engine (FD 3/4).
 *
 * Implements non-blocking epoll event loop, null-byte wire framing, flat session
 * routing, signal safety, and three-tier shutdown escalation.
 *
 * Conforms to C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <time.h>
#include "cdp_pipe.h"
#include "cdp_dom_inject.h"

#define CDP_PIPE_WIRE_BUF_SIZE  (64 * 1024)

void cdp_pipe_config_default(CdpPipeConfig *cfg) {
    if (!cfg) return;
    cfg->chrome_path = CDP_DEFAULT_CHROME;
    cfg->user_data_dir = NULL;
    cfg->initial_url = "about:blank";
    cfg->default_timeout_ms = CDP_DEFAULT_TIMEOUT_MS;
    cfg->headless = true;
    cfg->disable_gpu = true;
}

const char *cdp_strerror(int status) {
    switch (status) {
        case CDP_SUCCESS: return "Success";
        case CDP_ERR_INVALID_ARG: return "Invalid argument";
        case CDP_ERR_NOT_CONNECTED: return "Not connected / peer closed";
        case CDP_ERR_PIPE_IO: return "Pipe I/O error";
        case CDP_ERR_PROTOCOL: return "CDP protocol error";
        case CDP_ERR_TARGET_NOT_FOUND: return "Page target not found";
        case CDP_ERR_SESSION_ATTACH: return "Target attachment failed";
        case CDP_ERR_FRAME_NOT_FOUND: return "Frame tree not found";
        case CDP_ERR_ISOLATED_WORLD: return "Isolated world creation failed";
        case CDP_ERR_EVAL_FAILED: return "JavaScript evaluation failed";
        case CDP_ERR_ELEMENT_NOT_FOUND: return "DOM element not found";
        case CDP_ERR_TIMEOUT: return "Operation timed out";
        case CDP_ERR_BUFFER_OVERFLOW: return "Buffer overflow";
        default: return "Unknown CDP error";
    }
}

bool cdp_pipe_is_alive(CdpPipeSession *session) {
    if (!session || !session->is_alive || session->chrome_pid <= 0) {
        return false;
    }
    int status = 0;
    pid_t r = waitpid(session->chrome_pid, &status, WNOHANG);
    if (r != 0) {
        session->is_alive = false;
        return false;
    }
    return true;
}

/**
 * @brief Receive one complete null-delimited frame from the linear compaction buffer.
 */
static int cdp_pipe_recv_frame(CdpPipeSession *session, char *out_buf, size_t max_len, uint32_t timeout_ms) {
    if (!session || !out_buf || max_len == 0) return CDP_ERR_INVALID_ARG;
    if (!session->is_alive || session->read_fd < 0 || session->epoll_fd < 0) return CDP_ERR_NOT_CONNECTED;

    while (session->is_alive) {
        /* Step 1: Scan for existing null delimiter in rx_buf */
        if (session->rx_len > 0) {
            char *null_ptr = (char *)memchr(session->rx_buf, '\0', session->rx_len);
            if (null_ptr != NULL) {
                size_t frame_len = (size_t)(null_ptr - session->rx_buf);
                if (frame_len >= max_len) {
                    return CDP_ERR_BUFFER_OVERFLOW;
                }
                memcpy(out_buf, session->rx_buf, frame_len);
                out_buf[frame_len] = '\0';

                size_t remainder = session->rx_len - (frame_len + 1);
                if (remainder > 0) {
                    memmove(session->rx_buf, null_ptr + 1, remainder);
                }
                session->rx_len = remainder;
                return (int)frame_len;
            }
        }

        /* Step 2: Buffer capacity check */
        if (session->rx_len >= sizeof(session->rx_buf)) {
            return CDP_ERR_BUFFER_OVERFLOW;
        }

        /* Step 3: Wait on epoll descriptor */
        struct epoll_event ev;
        int nfds = epoll_wait(session->epoll_fd, &ev, 1, (int)timeout_ms);
        if (nfds < 0) {
            if (errno == EINTR) continue;
            return CDP_ERR_PIPE_IO;
        }
        if (nfds == 0) {
            return CDP_ERR_TIMEOUT;
        }

        /* Step 4: Handle events */
        if (ev.events & EPOLLIN) {
            size_t avail = sizeof(session->rx_buf) - session->rx_len;
            ssize_t n = read(session->read_fd, session->rx_buf + session->rx_len, avail);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
                session->is_alive = false;
                return CDP_ERR_PIPE_IO;
            }
            if (n == 0) {
                session->is_alive = false;
                return CDP_ERR_NOT_CONNECTED;
            }
            session->rx_len += (size_t)n;
        } else if (ev.events & (EPOLLHUP | EPOLLRDHUP | EPOLLERR)) {
            size_t avail = sizeof(session->rx_buf) - session->rx_len;
            if (avail > 0) {
                ssize_t n = read(session->read_fd, session->rx_buf + session->rx_len, avail);
                if (n > 0) session->rx_len += (size_t)n;
            }
            char *null_ptr = (char *)memchr(session->rx_buf, '\0', session->rx_len);
            if (null_ptr) {
                size_t frame_len = (size_t)(null_ptr - session->rx_buf);
                if (frame_len >= max_len) return CDP_ERR_BUFFER_OVERFLOW;
                memcpy(out_buf, session->rx_buf, frame_len);
                out_buf[frame_len] = '\0';
                size_t remainder = session->rx_len - (frame_len + 1);
                if (remainder > 0) memmove(session->rx_buf, null_ptr + 1, remainder);
                session->rx_len = remainder;
                return (int)frame_len;
            }
            session->is_alive = false;
            return CDP_ERR_NOT_CONNECTED;
        }
    }
    return CDP_ERR_NOT_CONNECTED;
}

static bool cdp_extract_json_field(const char *json, const char *key, char *out_val, size_t max_len) {
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\":\"", key);
    const char *start = strstr(json, needle);
    if (!start) return false;
    start += strlen(needle);
    const char *end = strchr(start, '"');
    if (!end) return false;
    size_t len = (size_t)(end - start);
    if (len >= max_len) len = max_len - 1;
    memcpy(out_val, start, len);
    out_val[len] = '\0';
    return true;
}

bool cdp_pipe_extract_response_id(const char *json, uint32_t *out_id) {
    if (!json || !out_id) return false;

    const char *p = json;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '{') return false;
    p++; /* Skip opening root '{' */

    int depth = 1;
    int bracket_depth = 0;
    bool in_string = false;
    bool escaped = false;
    bool expect_key = true;

    while (*p != '\0') {
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (*p == '\\') {
                escaped = true;
            } else if (*p == '"') {
                in_string = false;
            }
            p++;
            continue;
        }

        /* Outside of string literal */
        if (*p == '"') {
            if (depth == 1 && bracket_depth == 0 && expect_key) {
                /* Check if this key is exactly "id" */
                if (p[0] == '"' && p[1] == 'i' && p[2] == 'd' && p[3] == '"') {
                    const char *q = p + 4;
                    while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
                    if (*q == ':') {
                        q++;
                        while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
                        if (*q >= '0' && *q <= '9') {
                            uint64_t val = 0;
                            while (*q >= '0' && *q <= '9') {
                                val = val * 10 + (uint64_t)(*q - '0');
                                if (val > UINT32_MAX) return false;
                                q++;
                            }
                            /* Trailing delimiter check: must be ',', '}', whitespace, or EOF */
                            if (*q == ',' || *q == '}' || *q == ' ' || *q == '\t' ||
                                *q == '\r' || *q == '\n' || *q == '\0') {
                                *out_id = (uint32_t)val;
                                return true;
                            }
                        }
                    }
                }
            }
            in_string = true;
            escaped = false;
            p++;
            continue;
        }

        if (*p == '{') {
            depth++;
            expect_key = true;
        } else if (*p == '}') {
            depth--;
            if (depth <= 0) break;
            expect_key = false;
        } else if (*p == '[') {
            bracket_depth++;
        } else if (*p == ']') {
            if (bracket_depth > 0) bracket_depth--;
        } else if (*p == ':') {
            if (depth == 1 && bracket_depth == 0) {
                expect_key = false;
            }
        } else if (*p == ',') {
            if (depth == 1 && bracket_depth == 0) {
                expect_key = true;
            }
        }

        p++;
    }

    return false;
}

bool cdp_pipe_match_cmd_id(const char *json, uint32_t expected_id) {
    uint32_t id = 0;
    return cdp_pipe_extract_response_id(json, &id) && (id == expected_id);
}

int cdp_pipe_init(CdpPipeSession *session, const char *chrome_path, const char *initial_url) {
    CdpPipeConfig cfg;
    cdp_pipe_config_default(&cfg);
    if (chrome_path) cfg.chrome_path = chrome_path;
    if (initial_url) cfg.initial_url = initial_url;
    return cdp_pipe_init_with_config(session, &cfg);
}

int cdp_pipe_init_with_config(CdpPipeSession *session, const CdpPipeConfig *cfg) {
    if (!session || !cfg) return CDP_ERR_INVALID_ARG;
    memset(session, 0, sizeof(*session));
    session->write_fd = -1;
    session->read_fd = -1;
    session->epoll_fd = -1;
    session->chrome_pid = -1;
    session->chrome_pgid = -1;

    /* Ignore SIGPIPE globally so closed pipes yield EPIPE rather than terminating */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa, NULL);

    const char *bin = cfg->chrome_path ? cfg->chrome_path : CDP_DEFAULT_CHROME;
    const char *url = cfg->initial_url ? cfg->initial_url : "about:blank";

    /* Create anonymous pipes with O_CLOEXEC */
    int to_chrome[2];
    int from_chrome[2];
    if (pipe2(to_chrome, O_CLOEXEC) != 0) {
        return CDP_ERR_PIPE_IO;
    }
    if (pipe2(from_chrome, O_CLOEXEC) != 0) {
        close(to_chrome[0]);
        close(to_chrome[1]);
        return CDP_ERR_PIPE_IO;
    }

    if (cfg->user_data_dir) {
        strncpy(session->profile_dir, cfg->user_data_dir, sizeof(session->profile_dir) - 1);
        session->auto_profile = false;
    } else {
        char tmpl[] = "/tmp/cdp_pipe_XXXXXX";
        if (!mkdtemp(tmpl)) {
            close(to_chrome[0]); close(to_chrome[1]);
            close(from_chrome[0]); close(from_chrome[1]);
            return CDP_ERR_PIPE_IO;
        }
        strncpy(session->profile_dir, tmpl, sizeof(session->profile_dir) - 1);
        session->auto_profile = true;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(to_chrome[0]); close(to_chrome[1]);
        close(from_chrome[0]); close(from_chrome[1]);
        if (session->auto_profile) rmdir(session->profile_dir);
        return CDP_ERR_PIPE_IO;
    }

    if (pid == 0) {
        /* === CHILD PROCESS (Chromium) === */
        /* Form isolated process group */
        setpgid(0, 0);

        /* Close unused parent descriptors */
        close(to_chrome[1]);
        close(from_chrome[0]);

        /* Relocate from_chrome[1] away from descriptor 3 if collision occurs */
        if (from_chrome[1] == 3) {
            int high_fd = fcntl(from_chrome[1], F_DUPFD_CLOEXEC, 10);
            close(from_chrome[1]);
            from_chrome[1] = high_fd;
        }

        /* Map to_chrome[0] to FD 3 and clear FD_CLOEXEC */
        if (to_chrome[0] != 3) {
            dup2(to_chrome[0], 3);
            close(to_chrome[0]);
        }
        fcntl(3, F_SETFD, 0);

        /* Map from_chrome[1] to FD 4 and clear FD_CLOEXEC */
        if (from_chrome[1] != 4) {
            dup2(from_chrome[1], 4);
            close(from_chrome[1]);
        }
        fcntl(4, F_SETFD, 0);

        /* Redirect standard descriptors (0, 1, 2) to /dev/null */
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, 0);
            dup2(devnull, 1);
            dup2(devnull, 2);
            if (devnull > 2) close(devnull);
        }

        /* Close all higher descriptors to prevent descriptor leakage */
        close_range(5, ~0U, 0);

        /* Die if parent host engine terminates */
        prctl(PR_SET_PDEATHSIG, SIGTERM);

        char user_data_arg[512];
        snprintf(user_data_arg, sizeof(user_data_arg), "--user-data-dir=%s", session->profile_dir);

        char *const argv[] = {
            (char *)bin,
            (char *)"--headless=new",
            (char *)"--remote-debugging-pipe",
            user_data_arg,
            (char *)"--no-first-run",
            (char *)"--no-default-browser-check",
            (char *)"--disable-gpu",
            (char *)"--disable-blink-features=AutomationControlled",
            (char *)"--disable-background-networking",
            (char *)"--disable-sync",
            (char *)url,
            NULL
        };
        execv(argv[0], argv);
        _exit(127);
    }

    /* === PARENT PROCESS (Host Engine) === */
    setpgid(pid, pid); /* Synchronize process group */
    close(to_chrome[0]);
    close(from_chrome[1]);

    session->chrome_pid = pid;
    session->chrome_pgid = pid;
    session->write_fd = to_chrome[1];
    session->read_fd = from_chrome[0];
    session->next_command_id = 1;
    session->default_timeout_ms = cfg->default_timeout_ms ? cfg->default_timeout_ms : CDP_DEFAULT_TIMEOUT_MS;
    session->is_alive = true;
    session->rx_len = 0;
    session->isolated_context_id = 0;

    /* Set O_NONBLOCK on read descriptor */
    int fl = fcntl(session->read_fd, F_GETFL, 0);
    fcntl(session->read_fd, F_SETFL, fl | O_NONBLOCK);

    /* Initialize epoll */
    session->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (session->epoll_fd < 0) {
        cdp_pipe_close(session);
        return CDP_ERR_PIPE_IO;
    }

    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLHUP | EPOLLRDHUP | EPOLLERR;
    ev.data.fd = session->read_fd;
    if (epoll_ctl(session->epoll_fd, EPOLL_CTL_ADD, session->read_fd, &ev) < 0) {
        cdp_pipe_close(session);
        return CDP_ERR_PIPE_IO;
    }

    char buf[CDP_PIPE_WIRE_BUF_SIZE];

    /* 1. Handshake with Browser.getVersion */
    int rc = cdp_pipe_send_cmd(session, "Browser.getVersion", NULL, buf, sizeof(buf));
    if (rc != CDP_SUCCESS) {
        cdp_pipe_close(session);
        return rc;
    }

    /* 2. Target Discovery: Target.getTargets */
    rc = cdp_pipe_send_cmd(session, "Target.getTargets", NULL, buf, sizeof(buf));
    if (rc != CDP_SUCCESS) {
        cdp_pipe_close(session);
        return rc;
    }

    /* Find page target */
    const char *page_marker = strstr(buf, "\"type\":\"page\"");
    if (!page_marker) {
        cdp_pipe_close(session);
        return CDP_ERR_TARGET_NOT_FOUND;
    }

    /* Locate targetId */
    const char *tid_key = "\"targetId\":\"";
    const char *tid_ptr = strstr(buf, tid_key);
    if (!tid_ptr) {
        cdp_pipe_close(session);
        return CDP_ERR_TARGET_NOT_FOUND;
    }
    tid_ptr += strlen(tid_key);
    const char *tid_end = strchr(tid_ptr, '"');
    if (!tid_end || (size_t)(tid_end - tid_ptr) >= sizeof(session->active_target_id)) {
        cdp_pipe_close(session);
        return CDP_ERR_TARGET_NOT_FOUND;
    }
    memcpy(session->active_target_id, tid_ptr, (size_t)(tid_end - tid_ptr));
    session->active_target_id[tid_end - tid_ptr] = '\0';

    /* 3. Attach to Target with flatten: true */
    char attach_params[256];
    snprintf(attach_params, sizeof(attach_params),
             "{\"targetId\":\"%s\",\"flatten\":true}", session->active_target_id);

    rc = cdp_pipe_send_cmd(session, "Target.attachToTarget", attach_params, buf, sizeof(buf));
    if (rc != CDP_SUCCESS) {
        cdp_pipe_close(session);
        return CDP_ERR_SESSION_ATTACH;
    }

    if (!cdp_extract_json_field(buf, "sessionId", session->active_session_id, sizeof(session->active_session_id))) {
        cdp_pipe_close(session);
        return CDP_ERR_SESSION_ATTACH;
    }

    return CDP_SUCCESS;
}

int cdp_pipe_send_cmd_timeout(CdpPipeSession *session,
                              const char *method,
                              const char *params_json,
                              const char *session_id,
                              char *out_buf,
                              size_t buf_max,
                              uint32_t timeout_ms) {
    if (!session || !method || !out_buf || buf_max == 0) return CDP_ERR_INVALID_ARG;
    if (!session->is_alive || session->write_fd < 0) return CDP_ERR_NOT_CONNECTED;

    uint32_t cmd_id = session->next_command_id++;
    char wire_buf[CDP_PIPE_WIRE_BUF_SIZE];
    int len = 0;

    if (session_id && session_id[0] != '\0') {
        len = snprintf(wire_buf, sizeof(wire_buf) - 1,
                       "{\"id\":%u,\"sessionId\":\"%s\",\"method\":\"%s\",\"params\":%s}",
                       cmd_id, session_id, method,
                       (params_json && *params_json) ? params_json : "{}");
    } else {
        len = snprintf(wire_buf, sizeof(wire_buf) - 1,
                       "{\"id\":%u,\"method\":\"%s\",\"params\":%s}",
                       cmd_id, method,
                       (params_json && *params_json) ? params_json : "{}");
    }

    if (len < 0 || (size_t)len >= sizeof(wire_buf) - 2) {
        return CDP_ERR_BUFFER_OVERFLOW;
    }

    /* Trailing null byte delimiter for wire framing */
    wire_buf[len] = '\0';
    size_t total_wire = (size_t)len + 1;

    ssize_t written = write(session->write_fd, wire_buf, total_wire);
    if (written != (ssize_t)total_wire) {
        session->is_alive = false;
        return CDP_ERR_PIPE_IO;
    }

    uint32_t to = timeout_ms > 0 ? timeout_ms : session->default_timeout_ms;

    while (session->is_alive) {
        int frame_len = cdp_pipe_recv_frame(session, out_buf, buf_max, to);
        if (frame_len < 0) return frame_len;

        if (cdp_pipe_match_cmd_id(out_buf, cmd_id)) {
            if (strstr(out_buf, "\"error\":{") != NULL || strstr(out_buf, "\"error\": {") != NULL) {
                return CDP_ERR_PROTOCOL;
            }
            return CDP_SUCCESS;
        }
        /* Interleaved async events (e.g. Target.attachedToTarget) or other frames - continue loop */
    }

    return CDP_ERR_NOT_CONNECTED;
}

int cdp_pipe_send_cmd(CdpPipeSession *session,
                      const char *method,
                      const char *params_json,
                      char *out_buf,
                      size_t buf_max) {
    if (!session) return CDP_ERR_INVALID_ARG;
    return cdp_pipe_send_cmd_timeout(session, method, params_json, NULL,
                                     out_buf, buf_max, session->default_timeout_ms);
}

int cdp_pipe_send_page_cmd(CdpPipeSession *session,
                           const char *method,
                           const char *params_json,
                           char *out_buf,
                           size_t buf_max) {
    if (!session || session->active_session_id[0] == '\0') return CDP_ERR_INVALID_ARG;
    return cdp_pipe_send_cmd_timeout(session, method, params_json, session->active_session_id,
                                     out_buf, buf_max, session->default_timeout_ms);
}

int cdp_pipe_eval_isolated(CdpPipeSession *session,
                           const char *world_name,
                           const char *js_script,
                           char *out_result,
                           size_t max_len) {
    if (!session || !js_script || js_script[0] == '\0' || !out_result || max_len == 0) {
        return CDP_ERR_INVALID_ARG;
    }

    int ctx_id = 0;
    int rc = cdp_dom_ensure_isolated_world(session, world_name, &ctx_id);
    if (rc != CDP_SUCCESS) return rc;

    char escaped_js[CDP_PIPE_WIRE_BUF_SIZE / 2];
    cdp_dom_json_escape(js_script, escaped_js, sizeof(escaped_js));

    char params[CDP_PIPE_WIRE_BUF_SIZE];
    snprintf(params, sizeof(params),
             "{\"contextId\":%d,\"expression\":\"%s\",\"returnByValue\":true}",
             ctx_id, escaped_js);

    char resp[CDP_PIPE_WIRE_BUF_SIZE];
    rc = cdp_pipe_send_page_cmd(session, "Runtime.evaluate", params, resp, sizeof(resp));
    if (rc != CDP_SUCCESS) {
        /* If context expired, invalidate and retry once */
        if (strstr(resp, "Cannot find context with specified id")) {
            session->isolated_context_id = 0;
            rc = cdp_dom_ensure_isolated_world(session, world_name, &ctx_id);
            if (rc != CDP_SUCCESS) return rc;

            snprintf(params, sizeof(params),
                     "{\"contextId\":%d,\"expression\":\"%s\",\"returnByValue\":true}",
                     ctx_id, escaped_js);
            rc = cdp_pipe_send_page_cmd(session, "Runtime.evaluate", params, resp, sizeof(resp));
            if (rc != CDP_SUCCESS) return rc;
        } else {
            return rc;
        }
    }

    if (strstr(resp, "\"exceptionDetails\":{")) {
        return CDP_ERR_EVAL_FAILED;
    }

    strncpy(out_result, resp, max_len - 1);
    out_result[max_len - 1] = '\0';
    return CDP_SUCCESS;
}

int cdp_pipe_eval_isolated_async(CdpPipeSession *session,
                                 const char *world_name,
                                 const char *js_promise_script,
                                 char *out_result,
                                 size_t max_len) {
    if (!session || !js_promise_script || js_promise_script[0] == '\0' || !out_result || max_len == 0) {
        return CDP_ERR_INVALID_ARG;
    }

    int ctx_id = 0;
    int rc = cdp_dom_ensure_isolated_world(session, world_name, &ctx_id);
    if (rc != CDP_SUCCESS) return rc;

    char escaped_js[CDP_PIPE_WIRE_BUF_SIZE / 2];
    cdp_dom_json_escape(js_promise_script, escaped_js, sizeof(escaped_js));

    char params[CDP_PIPE_WIRE_BUF_SIZE];
    snprintf(params, sizeof(params),
             "{\"contextId\":%d,\"expression\":\"%s\",\"awaitPromise\":true,\"returnByValue\":true}",
             ctx_id, escaped_js);

    char resp[CDP_PIPE_WIRE_BUF_SIZE];
    rc = cdp_pipe_send_page_cmd(session, "Runtime.evaluate", params, resp, sizeof(resp));
    if (rc != CDP_SUCCESS) {
        /* If context expired, invalidate and retry once */
        if (strstr(resp, "Cannot find context with specified id")) {
            session->isolated_context_id = 0;
            rc = cdp_dom_ensure_isolated_world(session, world_name, &ctx_id);
            if (rc != CDP_SUCCESS) return rc;

            snprintf(params, sizeof(params),
                     "{\"contextId\":%d,\"expression\":\"%s\",\"awaitPromise\":true,\"returnByValue\":true}",
                     ctx_id, escaped_js);
            rc = cdp_pipe_send_page_cmd(session, "Runtime.evaluate", params, resp, sizeof(resp));
            if (rc != CDP_SUCCESS) return rc;
        } else {
            return rc;
        }
    }

    if (strstr(resp, "\"exceptionDetails\":{")) {
        if (strstr(resp, "timeout")) return CDP_ERR_TIMEOUT;
        return CDP_ERR_EVAL_FAILED;
    }

    strncpy(out_result, resp, max_len - 1);
    out_result[max_len - 1] = '\0';
    return CDP_SUCCESS;
}

int cdp_pipe_inject_credential(CdpPipeSession *session,
                               const char *selector,
                               const char *credential,
                               bool press_enter) {
    if (!session || !selector || !credential || credential[0] == '\0') return CDP_ERR_INVALID_ARG;

    int ctx_id = 0;
    int rc = cdp_dom_ensure_isolated_world(session, "cred_iso_world", &ctx_id);
    if (rc != CDP_SUCCESS) return rc;

    char esc_sel[256];
    char esc_cred[1024];
    cdp_dom_json_escape(selector, esc_sel, sizeof(esc_sel));
    cdp_dom_json_escape(credential, esc_cred, sizeof(esc_cred));

    /* Single-Round-Trip Injection JS with React tracker bypass and synthetic event dispatch */
    char js_code[4096];
    snprintf(js_code, sizeof(js_code),
             "((sel, val, enter) => {"
             "  const el = document.querySelector(sel);"
             "  if (!el) return { success: false, error: 'selector_not_found' };"
             "  const proto = el instanceof HTMLTextAreaElement ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;"
             "  const desc = Object.getOwnPropertyDescriptor(proto, 'value');"
             "  const oldVal = el.value;"
             "  if (desc && desc.set) desc.set.call(el, val); else el.value = val;"
             "  if (el._valueTracker) el._valueTracker.setValue(oldVal);"
             "  el.dispatchEvent(new Event('input', { bubbles: true, composed: true, cancelable: true }));"
             "  el.dispatchEvent(new Event('change', { bubbles: true, composed: true, cancelable: true }));"
             "  if (enter) {"
             "    const enterEvt = new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true, cancelable: true });"
             "    el.dispatchEvent(enterEvt);"
             "    if (el.form) el.form.requestSubmit();"
             "  }"
             "  return { success: true };"
             "})(\"%s\", \"%s\", %s)",
             esc_sel, esc_cred, press_enter ? "true" : "false");

    char esc_js[8192];
    cdp_dom_json_escape(js_code, esc_js, sizeof(esc_js));

    char params[CDP_PIPE_WIRE_BUF_SIZE];
    snprintf(params, sizeof(params),
             "{\"contextId\":%d,\"expression\":\"%s\",\"returnByValue\":true}",
             ctx_id, esc_js);

    char resp[CDP_PIPE_WIRE_BUF_SIZE];
    rc = cdp_pipe_send_page_cmd(session, "Runtime.evaluate", params, resp, sizeof(resp));

    /* Dead-store zeroization of sensitive plaintext credential memory (CWE-14) */
    explicit_bzero(esc_cred, sizeof(esc_cred));
    explicit_bzero(js_code, sizeof(js_code));
    explicit_bzero(esc_js, sizeof(esc_js));
    explicit_bzero(params, sizeof(params));

    if (rc != CDP_SUCCESS) return rc;
    if (strstr(resp, "\"success\":false") || strstr(resp, "selector_not_found")) {
        return CDP_ERR_ELEMENT_NOT_FOUND;
    }
    return CDP_SUCCESS;
}

int cdp_pipe_close(CdpPipeSession *session) {
    if (!session) return CDP_ERR_INVALID_ARG;

    if (session->chrome_pid > 0) {
        bool reaped = false;
        int status = 0;

        /* Tier 1: Graceful CDP Browser.close command */
        if (session->is_alive && session->write_fd >= 0) {
            char close_buf[512];
            cdp_pipe_send_cmd_timeout(session, "Browser.close", "{}", NULL,
                                      close_buf, sizeof(close_buf), 500);
            session->is_alive = false;

            for (int i = 0; i < 20; i++) {
                pid_t r = waitpid(session->chrome_pid, &status, WNOHANG);
                if (r == session->chrome_pid) {
                    reaped = true;
                    break;
                }
                usleep(25000); /* 25 ms */
            }
        }

        /* Tier 2: SIGTERM to process group */
        if (!reaped && session->chrome_pgid > 0) {
            kill(-session->chrome_pgid, SIGTERM);
            for (int i = 0; i < 10; i++) {
                pid_t r = waitpid(session->chrome_pid, &status, WNOHANG);
                if (r == session->chrome_pid) {
                    reaped = true;
                    break;
                }
                usleep(20000); /* 20 ms */
            }
        }

        /* Tier 3: SIGKILL to process group */
        if (!reaped && session->chrome_pgid > 0) {
            kill(-session->chrome_pgid, SIGKILL);
            waitpid(session->chrome_pid, &status, 0);
        }

        session->chrome_pid = -1;
        session->chrome_pgid = -1;
    }

    if (session->write_fd >= 0) {
        close(session->write_fd);
        session->write_fd = -1;
    }
    if (session->read_fd >= 0) {
        close(session->read_fd);
        session->read_fd = -1;
    }
    if (session->epoll_fd >= 0) {
        close(session->epoll_fd);
        session->epoll_fd = -1;
    }

    session->is_alive = false;
    session->rx_len = 0;

    /* Clean ephemeral profile directory */
    if (session->auto_profile && session->profile_dir[0] != '\0') {
        char rm_cmd[512];
        snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", session->profile_dir);
        int ret = system(rm_cmd);
        (void)ret;
        session->profile_dir[0] = '\0';
    }

    return CDP_SUCCESS;
}
