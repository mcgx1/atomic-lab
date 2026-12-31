#!/bin/sh
# Top-level POSIX wrapper for the optimized Mirai lab edition.
#
#   sh mirai/build.sh [command] [options]
#
# Thin orchestration over the component scripts:
#   mirai/mirai/build.sh   host bot, CNC, tools, legacy matrix
#   mirai/loader/build.sh  loader
#   mirai/dlr/build.sh     dropper
#   mirai/scripts/check.sh lint/build check
# Build outputs stay under BUILD_DIR (default: mirai/build).
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
INNER_BUILD="$SCRIPT_DIR/mirai/build.sh"
LOADER_BUILD="$SCRIPT_DIR/loader/build.sh"
DLR_BUILD="$SCRIPT_DIR/dlr/build.sh"
CHECK_SCRIPT="$SCRIPT_DIR/scripts/check.sh"

BUILD_DIR=${BUILD_DIR:-$SCRIPT_DIR/build}
ZIG_TARGET=${ZIG_TARGET:-${BOT_TARGET:-x86_64-linux-musl}}
BUILD_TYPE=telnet
DEBUG=0
COMMAND=all

usage() {
    cat <<EOF
Usage: sh $0 [command] [options]

Commands:
  all      host bot + CNC + tools, then loader and host DLR (default)
  host     host bot + CNC + tools (mirai/mirai/build.sh host)
  bot      host bot only (mirai/mirai/build.sh host-bot)
  cnc      CNC only (Go)
  tools    scanListen + C helper tools
  loader   loader only
  dlr      host DLR only
  matrix   legacy cross-bot matrix (only compilers present in PATH are used)
  check    run mirai/scripts/check.sh (CHECK_CNC=1 also builds the CNC)

Options:
  --target <zig-target>   Zig target for bot/loader/DLR (default: $ZIG_TARGET;
                          the inner tools build stays x86_64-linux-musl)
  --build-type telnet|ssh bot build type (default: telnet)
  --debug                 debug flags for the bot and loader builds
  -h, --help              this help

Environment:
  BUILD_DIR               output root (default: mirai/build)
  ZIG, GO                 toolchain paths forwarded to the component scripts
  ZIG_TARGET              Zig target; BOT_TARGET is accepted as a fallback
  BOT_CC, BOT_CFLAGS, BOT_STATIC, HOST_BOT_LABEL, HOST_BOT_MACRO
  LOADER_CC, DLR_CC, TOOLS_CC
  MIRAI_LOADER_ADDR/PORT/TFTP_ADDR/BIND_ADDR/MAX_OPEN/WORKERS/TIMEOUT/BINS_DIR
  CHECK_CNC=1             include the CNC build in 'check'
  CHECK_BUILD_DIR         output root for 'check' (default: \$BUILD_DIR/check)

Default outputs:
  \$BUILD_DIR/bot/mirai.x86          host bot (HOST_BOT_LABEL=x86)
  \$BUILD_DIR/cnc/cnc                CNC
  \$BUILD_DIR/tools/                 scanListen + helper tools
  \$BUILD_DIR/loader/loader          loader binary
  \$BUILD_DIR/dlr/dlr.host-x86_64    host DLR
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        all|host|bot|cnc|tools|loader|dlr|matrix|check) COMMAND=$1; shift ;;
        --target)
            [ $# -ge 2 ] || { echo "--target requires a value" >&2; exit 2; }
            ZIG_TARGET=$2
            shift 2
            ;;
        --build-type)
            [ $# -ge 2 ] || { echo "--build-type requires a value" >&2; exit 2; }
            BUILD_TYPE=$2
            shift 2
            ;;
        --debug) DEBUG=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

case "$BUILD_TYPE" in
    telnet|ssh) ;;
    *) echo "Build type must be telnet or ssh" >&2; exit 2 ;;
esac

for script in "$INNER_BUILD" "$LOADER_BUILD" "$DLR_BUILD" "$CHECK_SCRIPT"; do
    if [ ! -f "$script" ]; then
        echo "Missing component script: $script" >&2
        exit 1
    fi
done

# Normalize BUILD_DIR before any component changes directory, so every
# component writes below the same absolute output root.
mkdir -p "$BUILD_DIR"
BUILD_DIR=$(CDPATH= cd -- "$BUILD_DIR" && pwd)
export ZIG_TARGET

run_inner() {
    cmd=$1
    if [ "$DEBUG" -eq 1 ]; then
        BUILD_DIR="$BUILD_DIR" bash "$INNER_BUILD" "$cmd" "$BUILD_TYPE" \
            --debug --target "$ZIG_TARGET"
    else
        BUILD_DIR="$BUILD_DIR" bash "$INNER_BUILD" "$cmd" "$BUILD_TYPE" \
            --target "$ZIG_TARGET"
    fi
}

run_loader() {
    if [ "$DEBUG" -eq 1 ]; then
        BUILD_DIR="$BUILD_DIR/loader" bash "$LOADER_BUILD" \
            --debug --target "$ZIG_TARGET"
    else
        BUILD_DIR="$BUILD_DIR/loader" bash "$LOADER_BUILD" \
            --target "$ZIG_TARGET"
    fi
}

case "$COMMAND" in
    all)
        run_inner host
        run_loader
        BUILD_DIR="$BUILD_DIR/dlr" bash "$DLR_BUILD" host
        ;;
    host) run_inner host ;;
    bot) run_inner host-bot ;;
    cnc) run_inner cnc ;;
    tools) run_inner tools ;;
    loader) run_loader ;;
    dlr) BUILD_DIR="$BUILD_DIR/dlr" bash "$DLR_BUILD" host ;;
    matrix) run_inner matrix ;;
    check)
        CHECK_BUILD_DIR=${CHECK_BUILD_DIR:-$BUILD_DIR/check}
        export CHECK_BUILD_DIR
        exec sh "$CHECK_SCRIPT"
        ;;
esac

printf '\nMirai lab build finished; outputs are under %s\n' "$BUILD_DIR"
printf 'Look for bot/, cnc/, tools/, loader/loader and dlr/dlr.host-x86_64.\n'
