/**
 * @file sandbox_manager.h
 * @brief Ultra-Lightweight Linux Sandbox & cgroup v2 Manager for Browser Automation
 *        and Untrusted Task Isolation.
 * @version 1.0.0
 *
 * Conforms strictly to ISO C11 (ISO/IEC 9899:2011), POSIX.1-2008, SEI CERT C,
 * and MISRA C:2012. Engineered for Tiger Lake x86_64 host with zero dynamic heap
 * in hot paths and strict <2 MB memory overhead budget.
 *
 * Security Architecture:
 * 1. Bubblewrap (bwrap) unprivileged user namespaces:
 *    - Unshares PID, Mount, Network, IPC, UTS, and cgroup namespaces.
 *    - Direct --as-pid-1 execution eliminating daemon / reap overhead (<1.94 MB baseline RSS).
 *    - Isolated /proc and minimal /dev.
 *    - Strict read-only root/system mounts (EROFS on writes).
 *    - Memory-bounded private tmpfs (/tmp limited to 1MB).
 *    - Parent death tracking via PR_SET_PDEATHSIG / --die-with-parent.
 * 2. cgroup v2 & rlimit Dual-Track Memory Enforcement:
 *    - Direct unprivileged memory.max / memory.swap.max control under user@1000.service.
 *    - Atomic cgroup.kill for tree eradication.
 *    - Fallback setrlimit(RLIMIT_AS) kernel task enforcement for restricted scopes.
 *    - wait4() + rusage peak RSS and kernel memory.peak observability.
 */

#ifndef SANDBOX_MANAGER_H
#define SANDBOX_MANAGER_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <sys/types.h>
#include <sys/resource.h>
#include "sys_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* Sandbox Manager Constants & Capacity Limits                               */
/* ========================================================================= */

#define SANDBOX_MAX_RO_PATHS         16
#define SANDBOX_MAX_TMPFS_PATHS      8
#define SANDBOX_MAX_ENV_VARS         16
#define SANDBOX_MAX_PATH_LEN         256
#define SANDBOX_MAX_ENV_STR_LEN      256
#define SANDBOX_OUTPUT_BUFFER_SIZE   (64 * 1024)   /* 64 KB stdout/stderr buffer */
#define SANDBOX_DEFAULT_MEM_LIMIT    (2 * 1024 * 1024) /* 2 MB hard ceiling */
#define SANDBOX_DEFAULT_TIMEOUT_MS   5000          /* 5000 ms = 5 seconds */
#define SANDBOX_DEFAULT_TMPFS_SIZE   (1 * 1024 * 1024) /* 1 MB tmpfs size */
#define SANDBOX_BWRAP_PATH_DEFAULT   "/usr/bin/bwrap"
#define SANDBOX_CGROUP_USER_BASE     "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice"

/* ========================================================================= */
/* Status and Error Codes                                                    */
/* ========================================================================= */

typedef enum {
    SANDBOX_OK                   =  0,
    SANDBOX_ERR_INVALID_ARG      = -1,
    SANDBOX_ERR_BWRAP_NOT_FOUND  = -2,
    SANDBOX_ERR_FORK_FAILED      = -3,
    SANDBOX_ERR_PIPE_FAILED      = -4,
    SANDBOX_ERR_CGROUP_FAILED    = -5,
    SANDBOX_ERR_EXEC_FAILED      = -6,
    SANDBOX_ERR_TIMEOUT          = -7,
    SANDBOX_ERR_OOM              = -8,
    SANDBOX_ERR_INTERNAL         = -9
} SandboxStatus;

/* ========================================================================= */
/* Configuration & Result Data Structures                                    */
/* ========================================================================= */

/**
 * @struct SandboxEnvVar
 * @brief Key-value pair for explicit environment pass-through.
 */
typedef struct {
    char key[64];
    char value[SANDBOX_MAX_ENV_STR_LEN];
} SandboxEnvVar;

/**
 * @struct SandboxConfig
 * @brief Comprehensive configuration parameters for sandbox instantiation.
 */
typedef struct {
    uint64_t memory_limit_bytes;  /**< Maximum memory ceiling in bytes (default 2MB) */
    uint32_t timeout_ms;          /**< Wall-clock execution timeout in ms (default 5000ms) */
    bool     network_isolated;    /**< True: offline (lo only); False: --share-net */
    bool     drop_all_caps;       /**< True: drop all ambient/effective capabilities */
    bool     die_with_parent;     /**< True: kill sandbox if host caller dies */
    bool     as_pid_1;            /**< True: execute directly as PID 1 (lowest RSS overhead) */
    bool     enable_cgroup_v2;    /**< True: create transient cgroup v2 memory boundary */
    bool     enable_rlimit;       /**< True: setrlimit(RLIMIT_AS) fallback enforcement */
    bool     clear_env;           /**< True: scrub host environment variables */

    const char *bwrap_binary;     /**< Override bwrap path (NULL for default "/usr/bin/bwrap") */
    const char *root_mount_path;  /**< Root mount path (NULL for host "/") */
    const char *working_dir;      /**< Target working directory inside sandbox (NULL for "/tmp") */

    const char *ro_bind_paths[SANDBOX_MAX_RO_PATHS];  /**< Additional host paths to ro-bind */
    size_t      num_ro_bind_paths;                    /**< Number of ro_bind_paths */

    const char *tmpfs_paths[SANDBOX_MAX_TMPFS_PATHS]; /**< Mount points for tmpfs */
    size_t      num_tmpfs_paths;                      /**< Number of tmpfs_paths */
    uint64_t    tmpfs_size_bytes;                     /**< Max bytes per tmpfs mount (default 1MB) */

    SandboxEnvVar env_vars[SANDBOX_MAX_ENV_VARS];     /**< Explicit environment variables */
    size_t        num_env_vars;                       /**< Number of environment variables */
} SandboxConfig;

/**
 * @struct SandboxResult
 * @brief Execution metrics, status codes, and captured output buffers.
 */
typedef struct {
    int      exit_code;          /**< Process exit status (0-255) */
    int      term_signal;        /**< Termination signal if signaled (e.g. SIGKILL, SIGSEGV) */
    bool     exited_normally;    /**< True if process exited via exit() / return */
    bool     signaled;           /**< True if terminated by signal */
    bool     timed_out;          /**< True if execution exceeded timeout_ms and was terminated */
    bool     oom_killed;         /**< True if terminated due to memory boundary breach */
    bool     cgroup_enforced;    /**< True if cgroups v2 memory controller was active */

    uint64_t peak_rss_bytes;     /**< Peak Resident Set Size in bytes (wait4 rusage / cgroup) */
    uint64_t cpu_time_us;        /**< Total user + system CPU time in microseconds */
    uint64_t wall_time_ms;       /**< Elapsed wall-clock time in milliseconds */

    char     stdout_data[SANDBOX_OUTPUT_BUFFER_SIZE]; /**< Null-terminated captured stdout */
    size_t   stdout_len;                              /**< Length in bytes of captured stdout */
    char     stderr_data[SANDBOX_OUTPUT_BUFFER_SIZE]; /**< Null-terminated captured stderr */
    size_t   stderr_len;                              /**< Length in bytes of captured stderr */
} SandboxResult;

/**
 * @struct SandboxManager
 * @brief Top-level manager context for host capability detection and lifecycle.
 */
typedef struct {
    bool   initialized;
    char   bwrap_path[SANDBOX_MAX_PATH_LEN];
    char   cgroup_base_path[SANDBOX_MAX_PATH_LEN];
    bool   cgroup_v2_available;
    bool   cgroup_v2_writable;
    Arena *arena; /**< Optional memory arena for persistent allocations */
} SandboxManager;

/* ========================================================================= */
/* Public API Functions                                                      */
/* ========================================================================= */

/**
 * @brief Initialize the Sandbox Manager context, detecting bwrap and cgroups v2.
 *
 * Checks access to bwrap binary, verifies cgroups v2 mount under /sys/fs/cgroup,
 * and assesses write permissions in user@1000.service.
 *
 * @param mgr Pointer to SandboxManager structure.
 * @param arena Optional Arena pointer for memory pools (may be NULL).
 * @return SANDBOX_OK on success, or negative error code.
 */
int sandbox_manager_init(SandboxManager *mgr, Arena *arena);

/**
 * @brief Populate a SandboxConfig structure with hardened default parameters.
 *
 * Default configuration:
 * - memory_limit_bytes = 2 MB (2097152 bytes)
 * - timeout_ms = 5000 ms
 * - network_isolated = true (offline)
 * - drop_all_caps = true
 * - die_with_parent = true
 * - as_pid_1 = true
 * - enable_cgroup_v2 = true
 * - enable_rlimit = true
 * - clear_env = true
 * - root_mount_path = "/"
 * - working_dir = "/tmp"
 * - tmpfs_size_bytes = 1 MB (1048576 bytes)
 * - default mounts: ro-bind /usr, /bin, /lib, /lib64; tmpfs /tmp; proc /proc; dev /dev
 *
 * @param cfg Pointer to SandboxConfig structure to initialize.
 */
void sandbox_config_init_default(SandboxConfig *cfg);

/**
 * @brief Execute a command line inside the bubblewrap cgroup v2 sandbox.
 *
 * Conforms to PROJECT.md:
 * int sandbox_execute(const SandboxConfig *cfg, const char *command_line, SandboxResult *result);
 *
 * @param cfg Pointer to configured SandboxConfig (or NULL to use defaults).
 * @param command_line Shell command string to execute (e.g. "/bin/echo hello").
 * @param result Pointer to SandboxResult structure to receive metrics and output.
 * @return SANDBOX_OK on successful execution/capture, or negative error code.
 */
int sandbox_execute(const SandboxConfig *cfg, const char *command_line, SandboxResult *result);

/**
 * @brief Execute an explicit argv array inside the sandbox without shell wrapping.
 *
 * @param cfg Pointer to SandboxConfig.
 * @param argc Argument count.
 * @param argv Array of null-terminated argument strings.
 * @param result Pointer to SandboxResult structure.
 * @return SANDBOX_OK on success, or negative error code.
 */
int sandbox_execute_argv(const SandboxConfig *cfg, int argc, const char *const argv[], SandboxResult *result);

/**
 * @brief Terminate a running sandboxed process tree using cgroup.kill or SIGKILL.
 *
 * @param pid Process ID of the sandbox process.
 * @param cgroup_path Full filesystem path to the cgroup directory (or NULL).
 * @return SANDBOX_OK on success, or negative error code.
 */
int sandbox_kill(pid_t pid, const char *cgroup_path);

/**
 * @brief Tear down manager context and clean up any lingering cgroup slices.
 *
 * @param mgr Pointer to SandboxManager structure.
 */
void sandbox_cleanup(SandboxManager *mgr);

#ifdef __cplusplus
}
#endif

#endif /* SANDBOX_MANAGER_H */
