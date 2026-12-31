#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$REPO_ROOT/build/dlr}"
ZIG_TARGET="${ZIG_TARGET:-x86_64-linux-musl}"
HOST_ONLY=0
BUILD_ALL=0
REQUESTED=()

usage() {
    cat <<EOF
Usage: $0 [host|all|<release-target> ...]
Release targets: arm arm7 x86 m68k mips mpsl ppc sh4 spc
With no arguments only the host compile-check artifact is built.
Cross targets are built only when their compiler exists in PATH.
Environment:
  DLR_CC, DLR_FLAGS        override host compiler / append flags
  ZIG, ZIG_TARGET           Zig executable and target for host artifact
  BUILD_DIR                 output directory (default: <repo>/build/dlr)
  MIRAI_LOADER_ADDR         download host IPv4 literal (default: 127.0.0.1)
  MIRAI_LOADER_PORT         download port (default: 8080)
EOF
}

if [[ $# -eq 0 ]]; then
    HOST_ONLY=1
fi
while [[ $# -gt 0 ]]; do
    case "$1" in
        host) HOST_ONLY=1; shift ;;
        all) BUILD_ALL=1; shift ;;
        -h|--help) usage; exit 0 ;;
        arm|arm7|x86|m68k|mips|mpsl|ppc|sh4|spc) REQUESTED+=("$1"); shift ;;
        *) echo "Unknown target: $1" >&2; usage >&2; exit 2 ;;
    esac
done

ADDR="${MIRAI_LOADER_ADDR:-127.0.0.1}"
PORT="${MIRAI_LOADER_PORT:-8080}"
if [[ ! "$ADDR" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    echo "MIRAI_LOADER_ADDR must be a dotted-quad IPv4 literal (got: $ADDR)" >&2
    exit 2
fi
if [[ ! "$PORT" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
    echo "MIRAI_LOADER_PORT must be an integer in 1..65535" >&2
    exit 2
fi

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

cd -- "$SCRIPT_DIR"
mkdir -p "$BUILD_DIR"

COMMON_FLAGS=(-std=gnu99 -Os -Wall -Wextra -fdata-sections -ffunction-sections -Wl,--gc-sections)
LINK_FLAGS=(-nostartfiles -static -e __start)
CONFIG_FLAGS=("-DMIRAI_LOADER_ADDR=\"$ADDR\"" "-DMIRAI_LOADER_PORT=$PORT")
if [[ -n "${DLR_FLAGS:-}" ]]; then
    # Deliberately opt-in word splitting for user-supplied compiler flags.
    # shellcheck disable=SC2206
    EXTRA_FLAGS=($DLR_FLAGS)
else
    EXTRA_FLAGS=()
fi
BUILT=0
SKIPPED=0

build_host() {
    local output="$BUILD_DIR/dlr.host-x86_64"
    local zig_bin=""

    if [[ -n "${DLR_CC:-}" ]]; then
        echo "Building host DLR with DLR_CC=$DLR_CC"
        "$DLR_CC" "${COMMON_FLAGS[@]}" "${LINK_FLAGS[@]}" '-DBOT_ARCH="x86"' \
            "${CONFIG_FLAGS[@]}" "${EXTRA_FLAGS[@]}" main.c -o "$output"
    else
        zig_bin="$(find_zig || true)"
        if [[ -n "$zig_bin" ]]; then
            export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-$REPO_ROOT/build/cache/zig-global}"
            export ZIG_LOCAL_CACHE_DIR="${ZIG_LOCAL_CACHE_DIR:-$REPO_ROOT/build/cache/zig-local}"
            mkdir -p "$ZIG_GLOBAL_CACHE_DIR" "$ZIG_LOCAL_CACHE_DIR"
            echo "Building host DLR with Zig ($ZIG_TARGET)"
            "$zig_bin" cc -target "$ZIG_TARGET" "${COMMON_FLAGS[@]}" "${LINK_FLAGS[@]}" \
                '-DBOT_ARCH="x86"' "${CONFIG_FLAGS[@]}" "${EXTRA_FLAGS[@]}" main.c -o "$output"
        elif command -v gcc >/dev/null 2>&1 && [[ "$(uname -s)" == "Linux" ]]; then
            echo "Building host DLR with native gcc"
            gcc "${COMMON_FLAGS[@]}" "${LINK_FLAGS[@]}" '-DBOT_ARCH="x86"' \
                "${CONFIG_FLAGS[@]}" "${EXTRA_FLAGS[@]}" main.c -o "$output"
        else
            echo "SKIP host: neither zig nor Linux gcc is available" >&2
            SKIPPED=$((SKIPPED + 1))
            return 0
        fi
    fi
    echo "Built $output"
    BUILT=$((BUILT + 1))
}

build_cross() {
    local arch="$1"
    local compiler="$2"
    local define="$3"
    local output="$BUILD_DIR/dlr.$arch"

    if ! command -v "$compiler" >/dev/null 2>&1; then
        echo "SKIP $arch: $compiler not found"
        SKIPPED=$((SKIPPED + 1))
        return 0
    fi
    echo "Building $arch with $compiler"
    "$compiler" "${COMMON_FLAGS[@]}" "${LINK_FLAGS[@]}" "-DBOT_ARCH=\"$arch\"" \
        "-D$define" "${CONFIG_FLAGS[@]}" "${EXTRA_FLAGS[@]}" main.c -o "$output"
    local strip_tool="${compiler%gcc}strip"
    if command -v "$strip_tool" >/dev/null 2>&1; then
        "$strip_tool" -S --strip-unneeded "$output" 2>/dev/null || true
    fi
    echo "Built $output"
    BUILT=$((BUILT + 1))
}

if (( HOST_ONLY )); then
    build_host
else
    for target in "${REQUESTED[@]}"; do
        case "$target" in
            arm) build_cross arm armv4l-gcc ARM ;;
            arm7) build_cross arm7 armv6l-gcc ARM ;;
            x86) build_cross x86 i686-gcc X32 ;;
            m68k) build_cross m68k m68k-gcc M68K ;;
            mips) build_cross mips mips-gcc MIPS ;;
            mpsl) build_cross mpsl mipsel-gcc MIPSEL ;;
            ppc) build_cross ppc powerpc-gcc PPC ;;
            sh4) build_cross sh4 sh4-gcc SH4 ;;
            spc) build_cross spc sparc-gcc SPARC ;;
        esac
    done
    if (( BUILD_ALL )); then
        build_host
        build_cross arm armv4l-gcc ARM
        build_cross arm7 armv6l-gcc ARM
        build_cross x86 i686-gcc X32
        build_cross m68k m68k-gcc M68K
        build_cross mips mips-gcc MIPS
        build_cross mpsl mipsel-gcc MIPSEL
        build_cross ppc powerpc-gcc PPC
        build_cross sh4 sh4-gcc SH4
        build_cross spc sparc-gcc SPARC
    fi
fi

echo "DLR build summary: built=$BUILT skipped=$SKIPPED output=$BUILD_DIR"
if (( BUILT == 0 )); then
    echo "No DLR artifact was built" >&2
    exit 1
fi
