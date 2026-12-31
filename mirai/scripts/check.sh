#!/bin/sh
# POSIX lint/build check for the loader, DLR, tools, and build scripts.
# All artifacts stay under build/check unless CHECK_BUILD_DIR is set.
set -u

ROOT=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
BUILD_DIR="${CHECK_BUILD_DIR:-$ROOT/build/check}"
PASS=0
FAIL=0
SKIP=0

pass() { PASS=$((PASS + 1)); printf 'PASS  %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL  %s\n' "$1" >&2; }
skip() { SKIP=$((SKIP + 1)); printf 'SKIP  %s\n' "$1"; }

mkdir -p "$BUILD_DIR"
BUILD_DIR=$(CDPATH= cd "$BUILD_DIR" && pwd)
mkdir -p "$BUILD_DIR/tools" "$BUILD_DIR/cache" "$BUILD_DIR/cnc"

find_tool() {
    for candidate in "$@"; do
        if [ -n "$candidate" ] && command -v "$candidate" >/dev/null 2>&1; then
            command -v "$candidate"
            return 0
        fi
    done
    return 1
}

find_file() {
    for candidate in "$@"; do
        if [ -n "$candidate" ] && [ -f "$candidate" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

BASH_BIN=$(find_tool bash || true)
GO_BIN="${GO:-}"
if [ -z "$GO_BIN" ]; then
    GO_BIN=$(find_tool go || true)
fi
if [ -z "$GO_BIN" ]; then
    GO_BIN=$(find_file \
        "$ROOT/../../../.tools/go/bin/go.exe" \
        "$ROOT/../../.tools/go/bin/go.exe" \
        "$HOME/.local/go/bin/go" || true)
fi
ZIG_BIN="${ZIG:-}"
if [ -z "$ZIG_BIN" ]; then
    ZIG_BIN=$(find_tool zig || true)
fi
if [ -z "$ZIG_BIN" ]; then
    ZIG_BIN=$(find_file \
        "$ROOT/../../../.tools/zig/zig.exe" \
        "$ROOT/../../.tools/zig/zig.exe" \
        "$HOME/.local/bin/zig" || true)
fi

export GOCACHE="${GOCACHE:-$BUILD_DIR/cache/go-build}"
export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-$BUILD_DIR/cache/zig-global}"
export ZIG_LOCAL_CACHE_DIR="${ZIG_LOCAL_CACHE_DIR:-$BUILD_DIR/cache/zig-local}"
mkdir -p "$GOCACHE" "$ZIG_GLOBAL_CACHE_DIR" "$ZIG_LOCAL_CACHE_DIR"

CC_EXE="${CHECK_CC:-}"
if [ -n "$CC_EXE" ]; then
    CC_KIND=explicit
elif [ -n "$ZIG_BIN" ]; then
    CC_KIND=zig
elif [ -n "$(find_tool gcc || true)" ]; then
    CC_KIND=gcc
else
    CC_KIND=none
fi

compile_c() {
    if [ "$CC_KIND" = explicit ]; then
        "$CC_EXE" "$@"
    elif [ "$CC_KIND" = zig ]; then
        "$ZIG_BIN" cc -target x86_64-linux-musl "$@"
    elif [ "$CC_KIND" = gcc ]; then
        gcc "$@"
    else
        return 127
    fi
}

echo "== toolchain =="
if [ -n "$BASH_BIN" ]; then echo "bash: $BASH_BIN"; else echo "bash: not found"; fi
if [ -n "$GO_BIN" ]; then "$GO_BIN" version || true; else echo "go: not found"; fi
if [ -n "$ZIG_BIN" ]; then "$ZIG_BIN" version || true; else echo "zig: not found"; fi
case "$CC_KIND" in
    explicit) echo "C compiler: $CC_EXE" ;;
    zig) echo "C compiler: zig cc -target x86_64-linux-musl" ;;
    gcc) echo "C compiler: native gcc" ;;
    none) echo "C compiler: not found" ;;
esac

echo "== shell syntax =="
for script in "$ROOT/loader/build.sh" "$ROOT/loader/build.debug.sh" "$ROOT/dlr/build.sh" \
              "$ROOT/mirai/build.sh" "$ROOT/scripts/check.sh" "$ROOT/scripts/cross-compile.sh"; do
    [ -f "$script" ] || continue
    if [ -n "$BASH_BIN" ]; then
        if "$BASH_BIN" -n "$script"; then pass "bash -n ${script#$ROOT/}"; else fail "bash -n ${script#$ROOT/}"; fi
    else
        skip "bash -n ${script#$ROOT/} (bash not found)"
    fi
done

echo "== Go tools =="
if [ -n "$GO_BIN" ]; then
    if "$GO_BIN" build -trimpath -o "$BUILD_DIR/tools/scanListen" "$ROOT/mirai/tools/scanListen.go"; then
        pass "go build scanListen.go"
    else
        fail "go build scanListen.go"
    fi
    if "$GO_BIN" vet "$ROOT/mirai/tools/scanListen.go"; then
        pass "go vet scanListen.go"
    else
        fail "go vet scanListen.go"
    fi
else
    skip "go build scanListen.go (go not found)"
fi

echo "== C tools =="
if [ "$CC_KIND" = none ]; then
    skip "C tools (no C compiler)"
else
    for tool in enc nogdb badbot single_load wget; do
        src="$ROOT/mirai/tools/$tool.c"
        if [ "$tool" = single_load ] || [ "$tool" = wget ]; then
            std=gnu11
        else
            std=c11
        fi
        if compile_c -std="$std" -O2 -Wall -Wextra -Wpedantic "$src" -o "$BUILD_DIR/tools/$tool" -pthread; then
            pass "compile tools/$tool.c"
        else
            fail "compile tools/$tool.c"
        fi
    done
fi

echo "== loader =="
if [ "$CC_KIND" = none ]; then
    skip "compile loader (no C compiler)"
else
    if compile_c -std=c11 -O2 -g -Wall -Wextra -Wpedantic -pthread \
        -I"$ROOT/loader/src" "$ROOT"/loader/src/*.c -o "$BUILD_DIR/loader"; then
        pass "compile loader/src/*.c"
    else
        fail "compile loader/src/*.c"
    fi
fi

echo "== dlr =="
if [ "$CC_KIND" = none ]; then
    skip "compile dlr/main.c (no C compiler)"
else
    if compile_c -std=gnu99 -Os -Wall -Wextra -nostartfiles -static \
        -fdata-sections -ffunction-sections -Wl,--gc-sections -e __start \
        -DBOT_ARCH='"x86"' -DMIRAI_LOADER_ADDR='"127.0.0.1"' -DMIRAI_LOADER_PORT=8080 \
        "$ROOT/dlr/main.c" -o "$BUILD_DIR/dlr.host-x86_64"; then
        pass "compile dlr/main.c (host x86_64)"
    else
        fail "compile dlr/main.c (host x86_64)"
    fi
fi

echo "== CNC =="
if [ "${CHECK_CNC:-0}" != "1" ]; then
    skip "CNC build (set CHECK_CNC=1 after concurrent CNC review)"
elif [ -z "$GO_BIN" ]; then
    skip "CNC build (go not found)"
else
    if [ -f "$ROOT/mirai/cnc/go.mod" ]; then
        if (cd "$ROOT/mirai/cnc" && "$GO_BIN" build -trimpath -o "$BUILD_DIR/cnc/cnc" .); then
            pass "go build CNC"
        else
            fail "go build CNC"
        fi
    else
        if "$GO_BIN" build -trimpath -o "$BUILD_DIR/cnc/cnc" "$ROOT"/mirai/cnc/*.go; then
            pass "go build CNC"
        else
            fail "go build CNC"
        fi
    fi
fi

echo "== summary =="
echo "pass=$PASS fail=$FAIL skip=$SKIP output=$BUILD_DIR"
[ "$FAIL" -eq 0 ]
