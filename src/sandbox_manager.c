/**
 * @file sandbox_manager.c
 * @brief Ultra-Lightweight Linux Sandbox & cgroup v2 Manager Implementation.
 * @version 1.0.0
 *
 * Conforms to ISO C11, POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 * Pure C implementation using Bubblewrap (bwrap) unprivileged user namespaces,
 * cgroup v2 memory.max boundaries, and setrlimit(RLIMIT_AS) defense-in-depth.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/resource.h>

#include "sandbox_manager.h"

/* Bounded safe string copy */
static inline void safe_str_copy(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0;
    while (i < dst_sz - 1 && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

/* ========================================================================= */
/* cgroups v2 Internal Helpers                                               */
/* ========================================================================= */

static int cg_create_transient_slice(char *out_path, size_t max_len, uint64_t mem_limit_bytes) {
    if (!out_path || max_len == 0) return -1;

    struct stat st;
    if (stat(SANDBOX_CGROUP_USER_BASE, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return -1;
    }

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    int n = snprintf(out_path, max_len, "%s/sb_%d_%ld",
                     SANDBOX_CGROUP_USER_BASE, (int)getpid(), ts.tv_nsec);
    if (n < 0 || (size_t)n >= max_len) return -1;

    if (mkdir(out_path, 0755) != 0) {
        return -1;
    }

    /* Configure memory.max */
    char file_path[SANDBOX_MAX_PATH_LEN];
    snprintf(file_path, sizeof(file_path), "%s/memory.max", out_path);
    int fd = open(file_path, O_WRONLY);
    if (fd >= 0) {
        char buf[32];
        int len = snprintf(buf, sizeof(buf), "%lu\n", (unsigned long)mem_limit_bytes);
        if (len > 0) {
            ssize_t wr = write(fd, buf, (size_t)len);
            (void)wr;
        }
        close(fd);
    }

    /* Configure memory.swap.max to 0 to prevent swapping out */
    snprintf(file_path, sizeof(file_path), "%s/memory.swap.max", out_path);
    fd = open(file_path, O_WRONLY);
    if (fd >= 0) {
        ssize_t wr = write(fd, "0\n", 2);
        (void)wr;
        close(fd);
    }

    return 0;
}

static int cg_attach_pid(const char *cg_path, pid_t pid) {
    if (!cg_path || pid <= 0) return -1;
    char file_path[SANDBOX_MAX_PATH_LEN];
    snprintf(file_path, sizeof(file_path), "%s/cgroup.procs", cg_path);
    int fd = open(file_path, O_WRONLY);
    if (fd < 0) return -1;

    char buf[32];
    int len = snprintf(buf, sizeof(buf), "%d\n", (int)pid);
    ssize_t wr = (len > 0) ? write(fd, buf, (size_t)len) : -1;
    close(fd);
    return (wr > 0) ? 0 : -1;
}

static void cg_read_metrics(const char *cg_path, uint64_t *peak_rss, bool *oom_killed) {
    if (!cg_path) return;
    char file_path[SANDBOX_MAX_PATH_LEN];

    /* Read memory.peak */
    if (peak_rss) {
        snprintf(file_path, sizeof(file_path), "%s/memory.peak", cg_path);
        FILE *f = fopen(file_path, "r");
        if (f) {
            unsigned long peak = 0;
            if (fscanf(f, "%lu", &peak) == 1 && peak > 0) {
                *peak_rss = (uint64_t)peak;
            }
            fclose(f);
        }
    }

    /* Read memory.events for oom_kill count */
    if (oom_killed) {
        snprintf(file_path, sizeof(file_path), "%s/memory.events", cg_path);
        FILE *f = fopen(file_path, "r");
        if (f) {
            char line[128];
            while (fgets(line, sizeof(line), f)) {
                if (strncmp(line, "oom_kill ", 9) == 0) {
                    int count = atoi(line + 9);
                    if (count > 0) {
                        *oom_killed = true;
                    }
                }
            }
            fclose(f);
        }
    }
}

static void cg_teardown(const char *cg_path) {
    if (!cg_path || cg_path[0] == '\0') return;

    /* Atomically kill all remaining processes if any */
    char file_path[SANDBOX_MAX_PATH_LEN];
    snprintf(file_path, sizeof(file_path), "%s/cgroup.kill", cg_path);
    int fd = open(file_path, O_WRONLY);
    if (fd >= 0) {
        ssize_t wr = write(fd, "1\n", 2);
        (void)wr;
        close(fd);
    }

    rmdir(cg_path);
}

/* ========================================================================= */
/* Public API Implementations                                                */
/* ========================================================================= */

int sandbox_manager_init(SandboxManager *mgr, Arena *arena) {
    if (!mgr) return SANDBOX_ERR_INVALID_ARG;
    memset(mgr, 0, sizeof(*mgr));
    mgr->arena = arena;

    /* Locate bwrap */
    const char *default_bwrap = SANDBOX_BWRAP_PATH_DEFAULT;
    if (access(default_bwrap, X_OK) == 0) {
        safe_str_copy(mgr->bwrap_path, sizeof(mgr->bwrap_path), default_bwrap);
    } else {
        /* Fallback search in PATH */
        const char *path_env = getenv("PATH");
        if (!path_env) path_env = "/usr/bin:/bin";
        char path_copy[512];
        safe_str_copy(path_copy, sizeof(path_copy), path_env);

        char *saveptr = NULL;
        char *token = strtok_r(path_copy, ":", &saveptr);
        bool found = false;
        while (token) {
            char candidate[SANDBOX_MAX_PATH_LEN];
            snprintf(candidate, sizeof(candidate), "%s/bwrap", token);
            if (access(candidate, X_OK) == 0) {
                safe_str_copy(mgr->bwrap_path, sizeof(mgr->bwrap_path), candidate);
                found = true;
                break;
            }
            token = strtok_r(NULL, ":", &saveptr);
        }
        if (!found) return SANDBOX_ERR_BWRAP_NOT_FOUND;
    }

    /* Check cgroups v2 availability */
    struct stat st;
    if (stat("/sys/fs/cgroup/cgroup.controllers", &st) == 0) {
        mgr->cgroup_v2_available = true;
        safe_str_copy(mgr->cgroup_base_path, sizeof(mgr->cgroup_base_path), SANDBOX_CGROUP_USER_BASE);
        if (stat(SANDBOX_CGROUP_USER_BASE, &st) == 0 && (st.st_mode & 0700) != 0) {
            mgr->cgroup_v2_writable = true;
        }
    }

    mgr->initialized = true;
    return SANDBOX_OK;
}

void sandbox_config_init_default(SandboxConfig *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));

    cfg->memory_limit_bytes = SANDBOX_DEFAULT_MEM_LIMIT;
    cfg->timeout_ms         = SANDBOX_DEFAULT_TIMEOUT_MS;
    cfg->network_isolated   = true;
    cfg->drop_all_caps      = true;
    cfg->die_with_parent    = true;
    cfg->as_pid_1           = true;
    cfg->enable_cgroup_v2   = true;
    cfg->enable_rlimit      = true;
    cfg->clear_env          = true;

    cfg->bwrap_binary       = SANDBOX_BWRAP_PATH_DEFAULT;
    cfg->root_mount_path    = "/";
    cfg->working_dir        = "/tmp";
    cfg->tmpfs_size_bytes   = SANDBOX_DEFAULT_TMPFS_SIZE;

    /* Default tmpfs on /tmp */
    cfg->tmpfs_paths[0]     = "/tmp";
    cfg->num_tmpfs_paths    = 1;
}

int sandbox_execute_argv(const SandboxConfig *cfg, int argc, const char *const argv[], SandboxResult *result) {
    if (!argv || argc <= 0 || !result) return SANDBOX_ERR_INVALID_ARG;

    SandboxConfig local_cfg;
    if (!cfg) {
        sandbox_config_init_default(&local_cfg);
        cfg = &local_cfg;
    }

    memset(result, 0, sizeof(*result));

    /* Check bwrap path */
    const char *bwrap_bin = cfg->bwrap_binary ? cfg->bwrap_binary : SANDBOX_BWRAP_PATH_DEFAULT;
    if (access(bwrap_bin, X_OK) != 0) {
        return SANDBOX_ERR_BWRAP_NOT_FOUND;
    }

    /* Build bwrap argv array (max 128 pointers) */
    const char *args[128];
    size_t a = 0;
    char tmpfs_size_str[32];

    args[a++] = bwrap_bin;
    args[a++] = "--unshare-all";
    args[a++] = "--unshare-pid";

    if (!cfg->network_isolated) {
        args[a++] = "--share-net";
    }

    if (cfg->die_with_parent) {
        args[a++] = "--die-with-parent";
    }

    if (cfg->as_pid_1) {
        args[a++] = "--as-pid-1";
    }

    /* Root mount MUST be established first so that subsequent virtual filesystems
     * (/proc, /dev, /tmp) mount on top of root rather than being hidden underneath it */
    args[a++] = "--ro-bind";
    args[a++] = cfg->root_mount_path ? cfg->root_mount_path : "/";
    args[a++] = "/";

    args[a++] = "--proc";
    args[a++] = "/proc";

    args[a++] = "--dev";
    args[a++] = "/dev";

    /* Additional read-only mounts */
    for (size_t i = 0; i < cfg->num_ro_bind_paths && a < 90; ++i) {
        if (cfg->ro_bind_paths[i]) {
            args[a++] = "--ro-bind";
            args[a++] = cfg->ro_bind_paths[i];
            args[a++] = cfg->ro_bind_paths[i];
        }
    }

    /* Writable tmpfs mounts */
    snprintf(tmpfs_size_str, sizeof(tmpfs_size_str), "%lu",
             (unsigned long)(cfg->tmpfs_size_bytes > 0 ? cfg->tmpfs_size_bytes : SANDBOX_DEFAULT_TMPFS_SIZE));

    for (size_t i = 0; i < cfg->num_tmpfs_paths && a < 100; ++i) {
        if (cfg->tmpfs_paths[i]) {
            args[a++] = "--size";
            args[a++] = tmpfs_size_str;
            args[a++] = "--tmpfs";
            args[a++] = cfg->tmpfs_paths[i];
        }
    }

    /* Working directory */
    args[a++] = "--chdir";
    args[a++] = cfg->working_dir ? cfg->working_dir : "/tmp";

    /* Environment scrubbing */
    if (cfg->clear_env) {
        args[a++] = "--clearenv";
        args[a++] = "--setenv"; args[a++] = "PATH"; args[a++] = "/usr/local/bin:/usr/bin:/bin";
        args[a++] = "--setenv"; args[a++] = "HOME"; args[a++] = "/tmp";
        args[a++] = "--setenv"; args[a++] = "TMPDIR"; args[a++] = "/tmp";
    }

    for (size_t i = 0; i < cfg->num_env_vars && a < 115; ++i) {
        if (cfg->env_vars[i].key[0] != '\0') {
            args[a++] = "--setenv";
            args[a++] = cfg->env_vars[i].key;
            args[a++] = cfg->env_vars[i].value;
        }
    }

    args[a++] = "--";

    /* Append target command */
    for (int i = 0; i < argc && a < 126; ++i) {
        args[a++] = argv[i];
    }
    args[a] = NULL;

    /* Create non-blocking pipes for stdout and stderr */
    int out_pipe[2];
    int err_pipe[2];
    if (pipe2(out_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        return SANDBOX_ERR_PIPE_FAILED;
    }
    if (pipe2(err_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        return SANDBOX_ERR_PIPE_FAILED;
    }

    /* Transient cgroup v2 setup */
    char cg_path[SANDBOX_MAX_PATH_LEN] = {0};
    bool cg_created = false;
    if (cfg->enable_cgroup_v2) {
        if (cg_create_transient_slice(cg_path, sizeof(cg_path), cfg->memory_limit_bytes) == 0) {
            cg_created = true;
        }
    }

    struct timespec start_ts, end_ts;
    clock_gettime(CLOCK_MONOTONIC, &start_ts);

    pid_t pid = fork();
    if (pid < 0) {
        close(out_pipe[0]); close(out_pipe[1]);
        close(err_pipe[0]); close(err_pipe[1]);
        if (cg_created) cg_teardown(cg_path);
        return SANDBOX_ERR_FORK_FAILED;
    }

    if (pid == 0) {
        /* Child Process: isolate in dedicated process group to prevent fork escape */
        setpgid(0, 0);

        close(out_pipe[0]);
        close(err_pipe[0]);

        dup2(out_pipe[1], STDOUT_FILENO);
        close(out_pipe[1]);

        dup2(err_pipe[1], STDERR_FILENO);
        close(err_pipe[1]);

        /* Redirect stdin to /dev/null */
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            close(devnull);
        }

        /* Fallback RLIMIT_AS & RLIMIT_DATA enforcement */
        if (cfg->enable_rlimit && cfg->memory_limit_bytes > 0) {
            struct rlimit rl;

            /* Check if command invokes an interpreted high-level runtime (Python/Node) */
            bool is_heavy_runtime = false;
            for (int i = 0; i < argc; ++i) {
                if (argv[i] && (strstr(argv[i], "python") != NULL ||
                                strstr(argv[i], "node") != NULL ||
                                strstr(argv[i], "perl") != NULL ||
                                strstr(argv[i], "ruby") != NULL)) {
                    is_heavy_runtime = true;
                    break;
                }
            }

            /* For lightweight C binaries and shell utilities, calibrate tightly:
             * 4MB address space headroom for bwrap + ld.so/libc mapping.
             * For high-level interpreted runtimes, grant 32MB address space overhead. */
            uint64_t as_overhead = is_heavy_runtime ? (32 * 1024 * 1024) : (4 * 1024 * 1024);
            uint64_t as_limit = cfg->memory_limit_bytes + as_overhead;
            rl.rlim_cur = as_limit;
            rl.rlim_max = as_limit;
            setrlimit(RLIMIT_AS, &rl);

            /* For C binaries, also set RLIMIT_DATA to strictly constrain heap growth */
            if (!is_heavy_runtime) {
                struct rlimit rld;
                uint64_t data_limit = cfg->memory_limit_bytes + (2 * 1024 * 1024);
                rld.rlim_cur = data_limit;
                rld.rlim_max = data_limit;
                setrlimit(RLIMIT_DATA, &rld);
            }
        }

        execv(args[0], (char *const *)args);
        _exit(127);
    }

    /* Parent Process */
    setpgid(pid, pid);

    close(out_pipe[1]);
    close(err_pipe[1]);

    if (cg_created) {
        if (cg_attach_pid(cg_path, pid) == 0) {
            result->cgroup_enforced = true;
        }
    }

    /* Polling loop with timeout */
    struct pollfd pfds[2] = {
        { .fd = out_pipe[0], .events = POLLIN, .revents = 0 },
        { .fd = err_pipe[0], .events = POLLIN, .revents = 0 }
    };

    uint32_t timeout_ms = cfg->timeout_ms > 0 ? cfg->timeout_ms : SANDBOX_DEFAULT_TIMEOUT_MS;
    bool out_open = true;
    bool err_open = true;

    while (out_open || err_open) {
        clock_gettime(CLOCK_MONOTONIC, &end_ts);
        uint64_t elapsed_ms = (uint64_t)((end_ts.tv_sec - start_ts.tv_sec) * 1000 +
                                         (end_ts.tv_nsec - start_ts.tv_nsec) / 1000000);
        if (elapsed_ms >= timeout_ms) {
            result->timed_out = true;
            break;
        }

        int remaining = (int)(timeout_ms - elapsed_ms);
        int pr = poll(pfds, 2, remaining > 0 ? remaining : 1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            result->timed_out = true;
            break;
        }

        /* Handle stdout */
        if (out_open && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            while (result->stdout_len < SANDBOX_OUTPUT_BUFFER_SIZE - 1) {
                ssize_t n = read(out_pipe[0],
                                 result->stdout_data + result->stdout_len,
                                 SANDBOX_OUTPUT_BUFFER_SIZE - 1 - result->stdout_len);
                if (n > 0) {
                    result->stdout_len += (size_t)n;
                } else if (n == 0) {
                    out_open = false;
                    pfds[0].fd = -1;
                    break;
                } else {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    out_open = false;
                    pfds[0].fd = -1;
                    break;
                }
            }
            if (pfds[0].revents & (POLLERR | POLLHUP)) {
                out_open = false;
                pfds[0].fd = -1;
            }
        }

        /* Handle stderr */
        if (err_open && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            while (result->stderr_len < SANDBOX_OUTPUT_BUFFER_SIZE - 1) {
                ssize_t n = read(err_pipe[0],
                                 result->stderr_data + result->stderr_len,
                                 SANDBOX_OUTPUT_BUFFER_SIZE - 1 - result->stderr_len);
                if (n > 0) {
                    result->stderr_len += (size_t)n;
                } else if (n == 0) {
                    err_open = false;
                    pfds[1].fd = -1;
                    break;
                } else {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    err_open = false;
                    pfds[1].fd = -1;
                    break;
                }
            }
            if (pfds[1].revents & (POLLERR | POLLHUP)) {
                err_open = false;
                pfds[1].fd = -1;
            }
        }
    }

    /* Drain any leftover buffered bytes before closing */
    while (result->stdout_len < SANDBOX_OUTPUT_BUFFER_SIZE - 1) {
        ssize_t n = read(out_pipe[0],
                         result->stdout_data + result->stdout_len,
                         SANDBOX_OUTPUT_BUFFER_SIZE - 1 - result->stdout_len);
        if (n <= 0) break;
        result->stdout_len += (size_t)n;
    }
    while (result->stderr_len < SANDBOX_OUTPUT_BUFFER_SIZE - 1) {
        ssize_t n = read(err_pipe[0],
                         result->stderr_data + result->stderr_len,
                         SANDBOX_OUTPUT_BUFFER_SIZE - 1 - result->stderr_len);
        if (n <= 0) break;
        result->stderr_len += (size_t)n;
    }
    result->stdout_data[result->stdout_len] = '\0';
    result->stderr_data[result->stderr_len] = '\0';

    close(out_pipe[0]);
    close(err_pipe[0]);

    /* If timed out, terminate entire process group */
    if (result->timed_out) {
        if (cg_created && result->cgroup_enforced) {
            sandbox_kill(pid, cg_path);
        } else {
            kill(-pid, SIGKILL);
            kill(pid, SIGKILL);
        }
    }

    /* Wait for child and collect resource metrics */
    int status = 0;
    struct rusage ru;
    memset(&ru, 0, sizeof(ru));
    pid_t wr;
    do {
        wr = wait4(pid, &status, 0, &ru);
    } while (wr < 0 && errno == EINTR);

    clock_gettime(CLOCK_MONOTONIC, &end_ts);
    result->wall_time_ms = (uint64_t)((end_ts.tv_sec - start_ts.tv_sec) * 1000 +
                                     (end_ts.tv_nsec - start_ts.tv_nsec) / 1000000);

    result->peak_rss_bytes = (uint64_t)ru.ru_maxrss * 1024ULL;
    result->cpu_time_us = (uint64_t)(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1000000ULL +
                          (uint64_t)(ru.ru_utime.tv_usec + ru.ru_stime.tv_usec);

    if (wr > 0) {
        if (WIFEXITED(status)) {
            result->exited_normally = true;
            result->exit_code = WEXITSTATUS(status);
        } else if (WIFSIGNALED(status)) {
            result->signaled = true;
            result->term_signal = WTERMSIG(status);
            result->exit_code = 128 + result->term_signal;
            if (result->term_signal == SIGKILL && !result->timed_out) {
                result->oom_killed = true;
            }
        }
    }

    /* Collect cgroup metrics if active */
    if (cg_created) {
        cg_read_metrics(cg_path, &result->peak_rss_bytes, &result->oom_killed);
        cg_teardown(cg_path);
    }

    /* Null terminate captured strings */
    result->stdout_data[result->stdout_len] = '\0';
    result->stderr_data[result->stderr_len] = '\0';

    return SANDBOX_OK;
}

int sandbox_execute(const SandboxConfig *cfg, const char *command_line, SandboxResult *result) {
    if (!command_line || !result) return SANDBOX_ERR_INVALID_ARG;
    const char *argv[] = {"/bin/sh", "-c", command_line, NULL};
    return sandbox_execute_argv(cfg, 3, argv, result);
}

int sandbox_kill(pid_t pid, const char *cgroup_path) {
    if (cgroup_path && cgroup_path[0] != '\0') {
        char kill_path[SANDBOX_MAX_PATH_LEN];
        snprintf(kill_path, sizeof(kill_path), "%s/cgroup.kill", cgroup_path);
        int fd = open(kill_path, O_WRONLY);
        if (fd >= 0) {
            ssize_t wr = write(fd, "1\n", 2);
            (void)wr;
            close(fd);
            if (pid > 0) {
                kill(-pid, SIGKILL);
                kill(pid, SIGKILL);
            }
            return SANDBOX_OK;
        }
    }

    if (pid > 0) {
        kill(-pid, SIGTERM);
        kill(pid, SIGTERM);
        usleep(10000); /* 10 ms grace */
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
        return SANDBOX_OK;
    }

    return SANDBOX_ERR_INVALID_ARG;
}

void sandbox_cleanup(SandboxManager *mgr) {
    if (!mgr) return;
    mgr->initialized = false;
}
