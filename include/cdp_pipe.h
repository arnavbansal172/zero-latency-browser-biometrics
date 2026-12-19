/**
 * @file cdp_pipe.h
 * @brief Ultra-low latency Chromium CDP Anonymous Pipe Engine (FD 3/4).
 *
 * Implements direct asynchronous IPC communication with Google Chrome via
 * --remote-debugging-pipe, achieving sub-millisecond round-trip wire latency
 * with zero network stack overhead, zero port-scanning exposure, and automatic
 * process lifecycle synchronization.
 *
 * Conforms to C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#ifndef CDP_PIPE_H
#define CDP_PIPE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* CDP Engine Error Codes */
#define CDP_SUCCESS                0
#define CDP_ERR_INVALID_ARG       -1
#define CDP_ERR_NOT_CONNECTED     -2
#define CDP_ERR_PIPE_IO           -3
#define CDP_ERR_PROTOCOL          -4
#define CDP_ERR_TARGET_NOT_FOUND  -5
#define CDP_ERR_SESSION_ATTACH    -6
#define CDP_ERR_FRAME_NOT_FOUND   -7
#define CDP_ERR_ISOLATED_WORLD    -8
#define CDP_ERR_EVAL_FAILED       -9
#define CDP_ERR_ELEMENT_NOT_FOUND -10
#define CDP_ERR_TIMEOUT           -11
#define CDP_ERR_BUFFER_OVERFLOW   -12

#define CDP_RX_BUF_SIZE           (256 * 1024) /**< 256 KB contiguous stream buffer */
#define CDP_DEFAULT_TIMEOUT_MS    5000         /**< 5.0 second default epoll timeout */
#define CDP_DEFAULT_CHROME        "/home/randombro/.local/bin/google-chrome"

/**
 * @struct CdpPipeConfig
 * @brief Configuration parameters for launching Chromium.
 */
typedef struct {
    const char *chrome_path;           /**< Binary path (defaults to CDP_DEFAULT_CHROME) */
    const char *user_data_dir;         /**< User profile dir (NULL = auto-created temp dir) */
    const char *initial_url;           /**< Startup URL (defaults to "about:blank") */
    uint32_t    default_timeout_ms;    /**< Epoll wait timeout in milliseconds */
    bool        headless;              /**< Enable --headless=new (default true) */
    bool        disable_gpu;           /**< Enable --disable-gpu (default true) */
} CdpPipeConfig;

/**
 * @brief CDP Pipe Session State Structure.
 * Tracks process handles, anonymous pipe file descriptors, epoll instance,
 * profile path, target/session multiplexing tokens, and isolated world execution context cache.
 */
typedef struct {
    pid_t    chrome_pid;               /**< Child PID of Chromium root process */
    pid_t    chrome_pgid;              /**< Process group ID for group signaling */
    int      write_fd;                 /**< Host write end -> Chrome FD 3 (stdin) */
    int      read_fd;                  /**< Host read end <- Chrome FD 4 (stdout) */
    int      epoll_fd;                 /**< Linux epoll instance monitoring read_fd */
    char     profile_dir[256];         /**< Dedicated ephemeral profile directory */
    char     active_target_id[128];    /**< Main page target ID */
    char     active_session_id[128];   /**< Flattened page session ID */
    char     active_frame_id[128];     /**< Main frame ID for isolated world binding */
    int      isolated_context_id;       /**< Cached executionContextId for isolated world */
    char     isolated_world_name[64];  /**< Registered world identifier */
    uint32_t next_command_id;          /**< Monotonic JSON-RPC command identifier */
    uint32_t default_timeout_ms;       /**< Timeout in milliseconds */
    bool     is_alive;                 /**< Session liveness flag */
    bool     auto_profile;             /**< Ephemeral profile was automatically created */

    /* Zero-heap linear compaction streaming buffer */
    char     rx_buf[CDP_RX_BUF_SIZE];  /**< Linear stream buffer */
    size_t   rx_len;                   /**< Bytes currently stored in rx_buf */
} CdpPipeSession;

/**
 * @brief Populate default configuration parameters.
 */
void cdp_pipe_config_default(CdpPipeConfig *cfg);

/**
 * @brief Initialize Chrome with --remote-debugging-pipe, bind FD 3/4, attach to page.
 *
 * Launches Google Chrome with --headless=new, --remote-debugging-pipe,
 * --disable-blink-features=AutomationControlled, and a unique temporary profile dir.
 * Performs handshake, queries targets, attaches to the active page target with flatten: true,
 * and initializes the session.
 *
 * @param session Pointer to CdpPipeSession struct.
 * @param chrome_path Path to Chromium/Chrome binary (NULL for default).
 * @param initial_url Initial navigation URL (e.g. "about:blank" or data URI).
 * @return CDP_SUCCESS on success, negative error code on failure.
 */
int cdp_pipe_init(CdpPipeSession *session, const char *chrome_path, const char *initial_url);

/**
 * @brief Initialize Chrome with explicit configuration parameters.
 *
 * @param session Pointer to CdpPipeSession struct.
 * @param cfg Pointer to populated CdpPipeConfig.
 * @return CDP_SUCCESS on success, negative error code on failure.
 */
int cdp_pipe_init_with_config(CdpPipeSession *session, const CdpPipeConfig *cfg);

/**
 * @brief Send raw JSON-RPC command over FD 3 and await matching response on FD 4.
 *
 * Automatically filters interleaved asynchronous events (e.g. Target.attachedToTarget)
 * and matches the response by command ID. Uses epoll-driven non-blocking I/O.
 *
 * @param session Pointer to active CdpPipeSession.
 * @param method CDP method (e.g. "Target.getTargets", "Browser.getVersion").
 * @param params_json JSON object string of method parameters (or NULL).
 * @param out_buf Buffer to receive null-terminated JSON response.
 * @param buf_max Maximum capacity of out_buf.
 * @return CDP_SUCCESS on success, negative error code on failure.
 */
int cdp_pipe_send_cmd(CdpPipeSession *session,
                      const char *method,
                      const char *params_json,
                      char *out_buf,
                      size_t buf_max);

/**
 * @brief Send JSON-RPC command routed to active page sessionId.
 *
 * Inserts "sessionId" parameter into JSON envelope for page-level domains.
 *
 * @param session Pointer to active CdpPipeSession.
 * @param method Page-level CDP method (e.g. "Page.getFrameTree", "Runtime.evaluate").
 * @param params_json JSON object string of method parameters (or NULL).
 * @param out_buf Buffer to receive null-terminated JSON response.
 * @param buf_max Maximum capacity of out_buf.
 * @return CDP_SUCCESS on success, negative error code on failure.
 */
int cdp_pipe_send_page_cmd(CdpPipeSession *session,
                           const char *method,
                           const char *params_json,
                           char *out_buf,
                           size_t buf_max);

/**
 * @brief Send JSON-RPC command with explicit timeout.
 */
int cdp_pipe_send_cmd_timeout(CdpPipeSession *session,
                              const char *method,
                              const char *params_json,
                              const char *session_id,
                              char *out_buf,
                              size_t buf_max,
                              uint32_t timeout_ms);

/**
 * @brief Execute JavaScript IIFE script in an Isolated Execution World.
 *
 * Lazily creates or reuses an isolated execution context via Page.createIsolatedWorld.
 * Never calls Runtime.enable, completely evading console getter traps.
 *
 * @param session Pointer to active CdpPipeSession.
 * @param world_name Name for the isolated world (e.g. "sys_automation_world").
 * @param js_script JavaScript expression to evaluate.
 * @param out_result Buffer to receive stringified result value or error.
 * @param max_len Capacity of out_result.
 * @return CDP_SUCCESS on success, negative error code on failure.
 */
int cdp_pipe_eval_isolated(CdpPipeSession *session,
                           const char *world_name,
                           const char *js_script,
                           char *out_result,
                           size_t max_len);

/**
 * @brief Execute asynchronous JavaScript Promise in Isolated World with awaitPromise: true.
 *
 * Holds single CDP round trip until promise resolves, avoiding host-side polling loops.
 *
 * @param session Pointer to active CdpPipeSession.
 * @param world_name Name for the isolated world.
 * @param js_promise_script JavaScript expression returning a Promise.
 * @param out_result Buffer to receive resolved result.
 * @param max_len Capacity of out_result.
 * @return CDP_SUCCESS on success, negative error code on failure.
 */
int cdp_pipe_eval_isolated_async(CdpPipeSession *session,
                                 const char *world_name,
                                 const char *js_promise_script,
                                 char *out_result,
                                 size_t max_len);

/**
 * @brief Direct DOM Credential Injection Primitive.
 *
 * Injects plaintext credential directly into target input/textarea element using
 * native prototype value setter (bypassing React/Vue controlled state trackers),
 * dispatches synthetic 'input' and 'change' events, optionally presses Enter / submits form,
 * and guarantees zeroization of credential buffers immediately upon transmission.
 *
 * @param session Pointer to active CdpPipeSession.
 * @param selector CSS / DOM query selector for target input element.
 * @param credential Plaintext credential string.
 * @param press_enter If true, dispatches Enter keydown event and submits form.
 * @return CDP_SUCCESS on success, negative error code on failure.
 */
int cdp_pipe_inject_credential(CdpPipeSession *session,
                               const char *selector,
                               const char *credential,
                               bool press_enter);

/**
 * @brief Gracefully terminate Chrome session, reap PID, and remove temporary profile directory.
 *
 * Implements three-tier escalation:
 * 1. CDP "Browser.close" command (500ms timeout).
 * 2. Process group SIGTERM escalation via kill(-pgid, SIGTERM).
 * 3. Process group SIGKILL escalation via kill(-pgid, SIGKILL).
 * 4. Non-blocking waitpid(WNOHANG) zombie reaping.
 * 5. Ephemeral profile directory excision.
 *
 * @param session Pointer to active CdpPipeSession.
 * @return CDP_SUCCESS on success, negative error code on failure.
 */
int cdp_pipe_close(CdpPipeSession *session);

/**
 * @brief Query liveness status of the Chromium session.
 */
bool cdp_pipe_is_alive(CdpPipeSession *session);

/**
 * @brief Return human-readable error description for CdpStatus code.
 */
const char *cdp_strerror(int status);

/**
 * @brief Extract JSON-RPC response ID from wire frame buffer.
 */
bool cdp_pipe_extract_response_id(const char *json, uint32_t *out_id);

/**
 * @brief Verify JSON-RPC frame matches expected command ID.
 */
bool cdp_pipe_match_cmd_id(const char *json, uint32_t expected_id);

#ifdef __cplusplus
}
#endif

#endif /* CDP_PIPE_H */
