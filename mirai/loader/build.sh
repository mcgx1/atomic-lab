#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$REPO_ROOT/build/loader}"
DEBUG=0
ZIG_TARGET="${ZIG_TARGET:-x86_64-linux-musl}"

usage() {
    cat <<EOF
Usage: $0 [--debug] [--target <zig-target>]
Environment:
  LOADER_CC                compiler executable (overrides auto-detection)
  ZIG                      path to zig (auto-detected if omitted)
  ZIG_TARGET               Zig target (default: x86_64-linux-musl)
  BUILD_DIR                output directory (default: <repo>/build/loader)
  MIRAI_LOADER_ADDR        wget host IPv4 literal (default: 127.0.0.1)
  MIRAI_LOADER_PORT        wget port (default: 8080)
  MIRAI_LOADER_TFTP_ADDR   tftp host IPv4 literal (default: ADDR)
  MIRAI_LOADER_BIND_ADDR   outgoing bind IPv4 literal (default: 127.0.0.1)
  MIRAI_LOADER_MAX_OPEN    max in-flight connections (default: 1024)
  MIRAI_LOADER_WORKERS     worker count, 0=auto (default: 0)
  MIRAI_LOADER_TIMEOUT     per-state timeout seconds (default: 10)
  MIRAI_LOADER_BINS_DIR    compile-time default bins directory (default: bins)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --debug) DEBUG=1; shift ;;
        --target) [[ $# -ge 2 ]] || { echo "--target requires a value" >&2; exit 2; }; ZIG_TARGET="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

find_zig() {
    if [[ -n "${ZIG:-}" ]]; then
        printf '%s\n' "$ZIG"
    elif command -v zig >/dev/null 2>&1; then
        command -v zig
    else
        local candidate
        for candidate in \
            "$REPO_ROOT/../../../.tools/zig/zig.exe" \
            "$REPO_ROOT/../../.tools/zig/zig.exe" \
            "$HOME/.local/bin/zig"
        do
            if [[ -x "$candidate" || -f "$candidate" ]]; then
                printf '%s\n' "$candidate"
                return 0
            fi
        done
        return 1
    fi
}

ADDR="${MIRAI_LOADER_ADDR:-127.0.0.1}"
PORT="${MIRAI_LOADER_PORT:-8080}"
TFTP_ADDR="${MIRAI_LOADER_TFTP_ADDR:-$ADDR}"
BIND_ADDR="${MIRAI_LOADER_BIND_ADDR:-127.0.0.1}"
MAX_OPEN="${MIRAI_LOADER_MAX_OPEN:-1024}"
WORKERS="${MIRAI_LOADER_WORKERS:-0}"
TIMEOUT="${MIRAI_LOADER_TIMEOUT:-10}"
BINS_DIR="${MIRAI_LOADER_BINS_DIR:-bins}"

for pair in "ADDR=$ADDR" "TFTP_ADDR=$TFTP_ADDR" "BIND_ADDR=$BIND_ADDR"; do
    name="${pair%%=*}"
    value="${pair#*=}"
    if [[ ! "$value" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        echo "$name must be a dotted-quad IPv4 literal (got: $value)" >&2
        exit 2
    fi
done
if [[ ! "$PORT" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
    echo "MIRAI_LOADER_PORT must be an integer in 1..65535" >&2
    exit 2
fi
if [[ ! "$MAX_OPEN" =~ ^[0-9]+$ ]] || (( MAX_OPEN < 1 || MAX_OPEN > 4096 )); then
    echo "MIRAI_LOADER_MAX_OPEN must be an integer in 1..4096" >&2
    exit 2
fi
if [[ ! "$WORKERS" =~ ^[0-9]+$ ]] || (( WORKERS < 0 || WORKERS > 32 )); then
    echo "MIRAI_LOADER_WORKERS must be an integer in 0..32" >&2
    exit 2
fi
if [[ ! "$TIMEOUT" =~ ^[0-9]+$ ]] || (( TIMEOUT < 1 || TIMEOUT > 600 )); then
    echo "MIRAI_LOADER_TIMEOUT must be an integer in 1..600" >&2
    exit 2
fi

CFLAGS=(-std=c11 -O2 -g -Wall -Wextra -Wpedantic -pthread)
if (( DEBUG )); then
    CFLAGS=(-std=c11 -O0 -g3 -Wall -Wextra -Wpedantic -pthread -DDEBUG)
fi
CONFIG_FLAGS=(
    "-DMIRAI_LOADER_ADDR=\"$ADDR\""
    "-DMIRAI_LOADER_PORT=$PORT"
    "-DMIRAI_LOADER_TFTP_ADDR=\"$TFTP_ADDR\""
    "-DMIRAI_LOADER_BIND_ADDR=\"$BIND_ADDR\""
    "-DMIRAI_LOADER_MAX_OPEN=$MAX_OPEN"
    "-DMIRAI_LOADER_WORKERS=$WORKERS"
    "-DMIRAI_LOADER_TIMEOUT=$TIMEOUT"
    "-DMIRAI_LOADER_BINS_DIR=\"$BINS_DIR\""
)
SOURCES=(src/main.c src/server.c src/connection.c src/binary.c src/telnet_info.c src/util.c)

cd -- "$SCRIPT_DIR"
mkdir -p "$BUILD_DIR"
OUTPUT="$BUILD_DIR/loader"
if (( DEBUG )); then OUTPUT="$BUILD_DIR/loader.debug"; fi

if [[ -n "${LOADER_CC:-}" ]]; then
    echo "Building loader with LOADER_CC=$LOADER_CC"
    "$LOADER_CC" "${CFLAGS[@]}" -I src "${CONFIG_FLAGS[@]}" "${SOURCES[@]}" -o "$OUTPUT"
else
    ZIG_BIN="$(find_zig || true)"
    if [[ -n "$ZIG_BIN" ]]; then
        export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-$REPO_ROOT/build/cache/zig-global}"
        export ZIG_LOCAL_CACHE_DIR="${ZIG_LOCAL_CACHE_DIR:-$REPO_ROOT/build/cache/zig-local}"
        mkdir -p "$ZIG_GLOBAL_CACHE_DIR" "$ZIG_LOCAL_CACHE_DIR"
        echo "Building loader with Zig ($ZIG_TARGET)"
        "$ZIG_BIN" cc -target "$ZIG_TARGET" "${CFLAGS[@]}" -I src "${CONFIG_FLAGS[@]}" "${SOURCES[@]}" -o "$OUTPUT"
    elif command -v gcc >/dev/null 2>&1 && [[ "$(uname -s)" == "Linux" ]]; then
        echo "Building loader with native gcc"
        gcc "${CFLAGS[@]}" -I src "${CONFIG_FLAGS[@]}" "${SOURCES[@]}" -o "$OUTPUT"
    else
        echo "No usable compiler: set LOADER_CC, install zig, or run on Linux with gcc" >&2
        exit 1
    fi
fi

echo "Built $OUTPUT"
