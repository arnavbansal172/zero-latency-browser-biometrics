#!/usr/bin/env bash
# ==============================================================================
# tools/run_sandbox.sh - Ultra-Lightweight Bubblewrap + cgroup v2 Sandbox Wrapper
# Part of Zero-Latency Browser Automation & Smartphone Biometric Security Platform
# ==============================================================================

set -euo pipefail

# Sane, hardened defaults (<2MB overhead, offline, 5s timeout)
MEM_LIMIT_BYTES=2097152       # 2 MB default memory ceiling
TIMEOUT_SECONDS=5             # 5 seconds default timeout
ALLOW_NETWORK=0               # 0 = Isolated (offline), 1 = Network enabled
WORKDIR="/tmp"
RO_MOUNTS=()
COMMAND=()

usage() {
    cat << 'EOF'
Usage: run_sandbox.sh [OPTIONS] -- COMMAND [ARGS...]

Options:
  -m, --memory <bytes>     Memory limit in bytes (default: 2097152 [2MB])
  -t, --timeout <seconds>  Wall-clock timeout in seconds (default: 5)
  -n, --net                Allow network access (default: isolated offline)
  -r, --ro-bind <path>     Additional read-only host bind mount (repeatable)
  -w, --workdir <dir>      Working directory inside sandbox (default: /tmp)
  -h, --help               Display this help message

Examples:
  ./run_sandbox.sh -- /bin/echo "Isolated Hello"
  ./run_sandbox.sh -m 4194304 -t 2 -- /bin/sh -c "ls -la /"
EOF
    exit 1
}

# Parse CLI options
while [[ $# -gt 0 ]]; do
    case "$1" in
        -m|--memory)
            MEM_LIMIT_BYTES="$2"
            shift 2
            ;;
        -t|--timeout)
            TIMEOUT_SECONDS="$2"
            shift 2
            ;;
        -n|--net)
            ALLOW_NETWORK=1
            shift
            ;;
        -r|--ro-bind)
            RO_MOUNTS+=("$2")
            shift 2
            ;;
        -w|--workdir)
            WORKDIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            ;;
        --)
            shift
            COMMAND=("$@")
            break
            ;;
        *)
            echo "Error: Unknown argument: $1" >&2
            usage
            ;;
    esac
done

if [[ ${#COMMAND[@]} -eq 0 ]]; then
    echo "Error: No command specified to execute." >&2
    usage
fi

# Verify bwrap availability
BWRAP_BIN="$(command -v bwrap || true)"
if [[ -z "$BWRAP_BIN" ]]; then
    echo "Error: bubblewrap ('bwrap') is not installed or not in PATH." >&2
    exit 2
fi

# Build bwrap argument array
BWRAP_ARGS=(
    "$BWRAP_BIN"
    "--unshare-all"
    "--unshare-pid"
    "--ro-bind" "/" "/"
    "--proc" "/proc"
    "--dev" "/dev"
    "--size" "1048576"
    "--tmpfs" "/tmp"
    "--chdir" "$WORKDIR"
    "--clearenv"
    "--setenv" "PATH" "/usr/local/bin:/usr/bin:/bin"
    "--setenv" "HOME" "/tmp"
    "--setenv" "TMPDIR" "/tmp"
    "--die-with-parent"
    "--as-pid-1"
)

# Network configuration
if [[ "$ALLOW_NETWORK" -eq 1 ]]; then
    BWRAP_ARGS+=("--share-net")
fi

# Additional read-only mounts
for ro in "${RO_MOUNTS[@]}"; do
    if [[ -e "$ro" ]]; then
        BWRAP_ARGS+=("--ro-bind" "$ro" "$ro")
    fi
done

# Pass target command
BWRAP_ARGS+=("--" "${COMMAND[@]}")

# cgroups v2 Transient Slice Setup (if supported and writable)
CGROUP_BASE="/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice"
CGROUP_DIR=""

cleanup() {
    if [[ -n "$CGROUP_DIR" && -d "$CGROUP_DIR" ]]; then
        # Atomically kill any stray processes if cgroup.kill exists
        if [[ -w "$CGROUP_DIR/cgroup.kill" ]]; then
            echo 1 > "$CGROUP_DIR/cgroup.kill" 2>/dev/null || true
        fi
        rmdir "$CGROUP_DIR" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

if [[ -d "$CGROUP_BASE" && -w "$CGROUP_BASE" ]]; then
    CGROUP_DIR="${CGROUP_BASE}/sandbox_sh_$$_${RANDOM}"
    if mkdir -p "$CGROUP_DIR" 2>/dev/null; then
        echo "$MEM_LIMIT_BYTES" > "$CGROUP_DIR/memory.max" 2>/dev/null || true
        echo 0 > "$CGROUP_DIR/memory.swap.max" 2>/dev/null || true
    else
        CGROUP_DIR=""
    fi
fi

# Execute with timeout wrapper
TIMEOUT_BIN="$(command -v timeout || true)"

if [[ -n "$CGROUP_DIR" && -w "$CGROUP_DIR/cgroup.procs" ]]; then
    # Launch in background, migrate PID to cgroup v2, wait
    if [[ -n "$TIMEOUT_BIN" ]]; then
        "$TIMEOUT_BIN" -k 1s "${TIMEOUT_SECONDS}s" "${BWRAP_ARGS[@]}" &
    else
        "${BWRAP_ARGS[@]}" &
    fi
    CHILD_PID=$!
    echo "$CHILD_PID" > "$CGROUP_DIR/cgroup.procs" 2>/dev/null || true
    wait "$CHILD_PID"
    EXIT_CODE=$?
else
    # Fallback direct execution
    if [[ -n "$TIMEOUT_BIN" ]]; then
        set +e
        "$TIMEOUT_BIN" -k 1s "${TIMEOUT_SECONDS}s" "${BWRAP_ARGS[@]}"
        EXIT_CODE=$?
        set -e
    else
        set +e
        "${BWRAP_ARGS[@]}"
        EXIT_CODE=$?
        set -e
    fi
fi

exit "$EXIT_CODE"
