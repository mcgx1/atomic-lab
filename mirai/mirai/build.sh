#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
MIRAI_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$MIRAI_ROOT/build}"
BOT_TARGET="${BOT_TARGET:-x86_64-linux-musl}"
HOST_BOT_LABEL="${HOST_BOT_LABEL:-x86}"
HOST_BOT_MACRO="${HOST_BOT_MACRO:-x86_64}"
COMMAND=""
BUILD_TYPE="telnet"
DEBUG=0

usage() {
    cat <<EOF
Usage: $0 <command> [telnet|ssh] [--debug] [--target <zig-target>]
Commands:
  host       optimized host bot (mirai.\$HOST_BOT_LABEL) + CNC + tools
  host-bot   host bot only
  cnc        CNC only (Go)
  tools      scanListen + C helper tools
  matrix     legacy cross-bot matrix; only compilers present in PATH are used
  release    legacy alias: matrix + CNC + tools
  debug      legacy alias: debug host bot + CNC + tools
Environment:
  BUILD_DIR             output root (default: <mirai>/build)
  BOT_CC                compiler executable for the host bot
  BOT_CFLAGS            extra compiler flags for all bot builds
  BOT_STATIC            1/0 override static linking (default: auto)
  BOT_TARGET            Zig target for host bot (default: x86_64-linux-musl)
  HOST_BOT_LABEL        loader-facing label (default: x86)
  HOST_BOT_MACRO        MIRAI_BOT_ARCH value (default: x86_64)
  ZIG                   path to zig
  GO                    path to go
  BUILD_TYPE             telnet (default) or ssh
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        host|host-bot|cnc|tools|matrix|release|debug) COMMAND="$1"; shift ;;
        telnet|ssh) BUILD_TYPE="$1"; shift ;;
        --debug) DEBUG=1; shift ;;
        --target)
            [[ $# -ge 2 ]] || { echo "--target requires a value" >&2; exit 2; }
            BOT_TARGET="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ -z "$COMMAND" ]]; then
    usage >&2
    exit 2
fi
if [[ "$COMMAND" == "debug" ]]; then
    DEBUG=1
fi
if [[ "$BUILD_TYPE" != "telnet" && "$BUILD_TYPE" != "ssh" ]]; then
    echo "Build type must be telnet or ssh" >&2
    exit 2
fi

cd -- "$MIRAI_ROOT"
mkdir -p "$BUILD_DIR"
BUILD_DIR="$(cd -- "$BUILD_DIR" && pwd)"
mkdir -p "$BUILD_DIR/bot" "$BUILD_DIR/cnc" "$BUILD_DIR/tools"

find_zig() {
    if [[ -n "${ZIG:-}" ]]; then
        printf '%s\n' "$ZIG"
    elif command -v zig >/dev/null 2>&1; then
        command -v zig
    else
        local candidate
        for candidate in \
            "$MIRAI_ROOT/../../.tools/zig/zig.exe" \
            "$MIRAI_ROOT/../../../.tools/zig/zig.exe" \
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

find_go() {
    if [[ -n "${GO:-}" ]]; then
        printf '%s\n' "$GO"
    elif command -v go >/dev/null 2>&1; then
        command -v go
    else
        local candidate
        for candidate in \
            "$MIRAI_ROOT/../../../.tools/go/bin/go.exe" \
            "$MIRAI_ROOT/../../.tools/go/bin/go.exe" \
            "$HOME/.local/go/bin/go"
        do
            if [[ -x "$candidate" || -f "$candidate" ]]; then
                printf '%s\n' "$candidate"
                return 0
            fi
        done
        return 1
    fi
}

ZIG_BIN="$(find_zig || true)"
GO_BIN="$(find_go || true)"
export GOCACHE="${GOCACHE:-$BUILD_DIR/go-cache}"
export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-$MIRAI_ROOT/build/cache/zig-global}"
export ZIG_LOCAL_CACHE_DIR="${ZIG_LOCAL_CACHE_DIR:-$MIRAI_ROOT/build/cache/zig-local}"
mkdir -p "$GOCACHE" "$ZIG_GLOBAL_CACHE_DIR" "$ZIG_LOCAL_CACHE_DIR"

TYPE_FLAGS=(-DMIRAI_TELNET -DKILLER_REBIND_SSH)
if [[ "$BUILD_TYPE" == "ssh" ]]; then
    TYPE_FLAGS=(-DMIRAI_SSH)
fi

BOT_OPT_FLAGS=(-O3 -fomit-frame-pointer)
if (( DEBUG )); then
    BOT_OPT_FLAGS=(-O0 -g3 -DDEBUG)
fi
BOT_BASE_FLAGS=(-std=c99 -fdata-sections -ffunction-sections -Wl,--gc-sections)
if [[ -n "${BOT_CFLAGS:-}" ]]; then
    # Deliberately opt-in word splitting for user-supplied compiler flags.
    # shellcheck disable=SC2206
    EXTRA_BOT_FLAGS=($BOT_CFLAGS)
else
    EXTRA_BOT_FLAGS=()
fi

compile_bot() {
    local output_label="$1"
    local macro_arch="$2"
    local static_mode="$3" # 1=yes, 0=no
    shift 3
    local compiler=("$@")
    local output="$BUILD_DIR/bot/mirai.$output_label"
    local sources=("$SCRIPT_DIR"/bot/*.c)

    if [[ ${#sources[@]} -eq 0 || ! -f "${sources[0]}" ]]; then
        echo "No bot sources found under $SCRIPT_DIR/bot" >&2
        return 1
    fi
    if (( static_mode )); then
        "${compiler[@]}" "${BOT_BASE_FLAGS[@]}" "${BOT_OPT_FLAGS[@]}" -static \
            "${TYPE_FLAGS[@]}" "-DMIRAI_BOT_ARCH=\"$macro_arch\"" \
            "${EXTRA_BOT_FLAGS[@]}" "${sources[@]}" -o "$output"
    else
        "${compiler[@]}" "${BOT_BASE_FLAGS[@]}" "${BOT_OPT_FLAGS[@]}" \
            "${TYPE_FLAGS[@]}" "-DMIRAI_BOT_ARCH=\"$macro_arch\"" \
            "${EXTRA_BOT_FLAGS[@]}" "${sources[@]}" -o "$output"
    fi
    echo "Built $output (target=$output_label macro=$macro_arch type=$BUILD_TYPE)"
}

build_host_bot() {
    local static_mode="${BOT_STATIC:-auto}"
    local compiler=()

    if [[ -n "${BOT_CC:-}" ]]; then
        compiler=("$BOT_CC")
        if [[ "$static_mode" == "auto" ]]; then static_mode=0; fi
        echo "Building host bot with BOT_CC=$BOT_CC"
    elif [[ -n "$ZIG_BIN" ]]; then
        compiler=("$ZIG_BIN" cc -target "$BOT_TARGET")
        if [[ "$static_mode" == "auto" ]]; then static_mode=1; fi
        echo "Building host bot for Zig target $BOT_TARGET"
    elif command -v gcc >/dev/null 2>&1 && [[ "$(uname -s)" == "Linux" ]]; then
        compiler=(gcc)
        if [[ "$static_mode" == "auto" ]]; then static_mode=0; fi
        echo "Building host bot with native gcc"
    else
        echo "Cannot build host bot: set BOT_CC, install zig, or use Linux gcc" >&2
        return 1
    fi

    if [[ "$static_mode" != "0" && "$static_mode" != "1" ]]; then
        echo "BOT_STATIC must be 0, 1, or auto" >&2
        return 2
    fi
    compile_bot "$HOST_BOT_LABEL" "$HOST_BOT_MACRO" "$static_mode" "${compiler[@]}"
}

build_cross_bot() {
    local output_label="$1" macro_arch="$2" compiler_name="$3" static_mode="$4"

    if ! command -v "$compiler_name" >/dev/null 2>&1; then
        echo "SKIP bot $output_label: $compiler_name not found"
        return 0
    fi
    echo "Building bot $output_label with $compiler_name"
    compile_bot "$output_label" "$macro_arch" "$static_mode" "$compiler_name"
}

build_bot_matrix() {
    local count=0
    build_cross_bot x86 i586 i586-gcc 1 || return 1
    build_cross_bot mips mips mips-gcc 1 || return 1
    build_cross_bot mpsl mipsel mipsel-gcc 1 || return 1
    build_cross_bot arm armv4l armv4l-gcc 1 || return 1
    build_cross_bot arm5n armv5l armv5l-gcc 0 || return 1
    build_cross_bot arm7 armv6l armv6l-gcc 1 || return 1
    build_cross_bot ppc powerpc powerpc-gcc 1 || return 1
    build_cross_bot spc sparc sparc-gcc 1 || return 1
    build_cross_bot m68k m68k m68k-gcc 1 || return 1
    build_cross_bot sh4 sh4 sh4-gcc 1 || return 1
    for bin in "$BUILD_DIR"/bot/mirai.*; do
        if [[ -e "$bin" ]]; then
            count=$((count + 1))
        fi
    done
    echo "Bot matrix summary: $count artifact(s) in $BUILD_DIR/bot (missing compilers were skipped)"
}

build_cnc() {
    if [[ -z "$GO_BIN" ]]; then
        echo "SKIP CNC: go toolchain not available"
        return 2
    fi
    echo "Building CNC with $GO_BIN"
    if [[ -f "$SCRIPT_DIR/cnc/go.mod" ]]; then
        (cd "$SCRIPT_DIR/cnc" && "$GO_BIN" build -trimpath -o "$BUILD_DIR/cnc/cnc" .)
    else
        "$GO_BIN" build -trimpath -o "$BUILD_DIR/cnc/cnc" "$SCRIPT_DIR"/cnc/*.go
    fi
    echo "Built $BUILD_DIR/cnc/cnc"
}

build_tools() {
    local built=0
    local exe=""
    case "$(uname -s)" in
        MINGW*|MSYS*|CYGWIN*) exe=".exe" ;;
    esac

    if [[ -n "$GO_BIN" ]]; then
        echo "Building tools/scanListen with $GO_BIN"
        "$GO_BIN" build -trimpath -o "$BUILD_DIR/tools/scanListen$exe" "$SCRIPT_DIR/tools/scanListen.go"
        built=$((built + 1))
    else
        echo "SKIP tools/scanListen: go toolchain not available"
    fi

    local cc=()
    local target_args=()
    if [[ -n "${TOOLS_CC:-}" ]]; then
        cc=("$TOOLS_CC")
    elif [[ -n "$ZIG_BIN" ]]; then
        cc=("$ZIG_BIN" cc)
        target_args=(-target x86_64-linux-musl)
    elif command -v gcc >/dev/null 2>&1 && [[ "$(uname -s)" == "Linux" ]]; then
        cc=(gcc)
    fi
    if [[ ${#cc[@]} -eq 0 ]]; then
        echo "SKIP C tools: no host compiler (set TOOLS_CC or install zig/gcc)"
    else
        local tool
        for tool in enc nogdb badbot single_load wget; do
            local src="$SCRIPT_DIR/tools/$tool.c"
            [[ -f "$src" ]] || { echo "Missing $src" >&2; exit 1; }
            echo "Building tools/$tool with ${cc[*]}"
            "${cc[@]}" "${target_args[@]}" -std=gnu11 -O2 -Wall -Wextra \
                "$src" -o "$BUILD_DIR/tools/$tool$exe" -pthread
            built=$((built + 1))
        done
    fi
    echo "Tools summary: built=$built output=$BUILD_DIR/tools"
    if (( built == 0 )); then
        return 2
    fi
}

case "$COMMAND" in
    host)
        build_host_bot
        build_cnc || echo "CNC skipped or unavailable; bot build remains valid"
        build_tools || echo "Tools skipped or unavailable; host bot build remains valid"
        ;;
    host-bot)
        build_host_bot
        ;;
    cnc)
        build_cnc || { echo "CNC was not built" >&2; exit 1; }
        ;;
    tools)
        build_tools || { echo "No tools were built" >&2; exit 1; }
        ;;
    matrix)
        build_bot_matrix
        ;;
    release)
        build_bot_matrix
        build_cnc || echo "CNC skipped or unavailable"
        build_tools || echo "Tools skipped or unavailable"
        ;;
    debug)
        build_host_bot
        build_cnc || echo "CNC skipped or unavailable"
        build_tools || echo "Tools skipped or unavailable"
        ;;
esac
