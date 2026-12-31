#!/usr/bin/env bash
# Non-destructive helper for unpacking the legacy Mirai cross toolchains.
# It never deletes archives or existing toolchain directories.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
SOURCE_DIR="${CROSS_COMPILE_SRC:-$REPO_ROOT/../cross-compile-bin}"
TOOLCHAIN_DIR="${TOOLCHAIN_DIR:-$HOME/.local/share/mirai-cross}"
INSTALL_DEPS=0

TOOLCHAINS=(
    armv4l armv5l armv6l i586 m68k mips mipsel powerpc sh4 sparc
)

usage() {
    cat <<EOF
Usage: $0 [--source-dir DIR] [--toolchain-dir DIR] [--install-deps]
Copies cross-compiler-<name>.tar.bz2 archives from SOURCE_DIR (default:
$SOURCE_DIR) into TOOLCHAIN_DIR (default: $TOOLCHAIN_DIR), then unpacks
missing toolchains without overwriting existing directories or deleting
archives. --install-deps explicitly runs apt-get for gcc/golang/electric-fence.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --source-dir) [[ $# -ge 2 ]] || { echo "--source-dir requires a value" >&2; exit 2; }; SOURCE_DIR="$2"; shift 2 ;;
        --toolchain-dir) [[ $# -ge 2 ]] || { echo "--toolchain-dir requires a value" >&2; exit 2; }; TOOLCHAIN_DIR="$2"; shift 2 ;;
        --install-deps) INSTALL_DEPS=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if (( INSTALL_DEPS )); then
    if [[ "$(id -u)" != "0" ]]; then
        echo "--install-deps requires root" >&2
        exit 1
    fi
    apt-get update
    apt-get install -y gcc golang electric-fence
fi

if [[ ! -d "$SOURCE_DIR" ]]; then
    echo "Source directory not found: $SOURCE_DIR" >&2
    echo "Pass --source-dir with the directory containing cross-compiler-*.tar.bz2"
    exit 1
fi

mkdir -p "$TOOLCHAIN_DIR"
INSTALLED=0
SKIPPED=0

for target in "${TOOLCHAINS[@]}"; do
    archive="$SOURCE_DIR/cross-compiler-$target.tar.bz2"
    destination="$TOOLCHAIN_DIR/$target"
    if [[ -e "$destination" ]]; then
        echo "SKIP $target: $destination already exists"
        SKIPPED=$((SKIPPED + 1))
        continue
    fi
    if [[ ! -f "$archive" ]]; then
        echo "SKIP $target: archive not found ($archive)"
        SKIPPED=$((SKIPPED + 1))
        continue
    fi

    tmp_dir="$(mktemp -d "$TOOLCHAIN_DIR/.unpack-$target.XXXXXX")"
    if ! tar -xjf "$archive" -C "$tmp_dir"; then
        rm -rf -- "$tmp_dir"
        echo "Failed to extract $archive" >&2
        exit 1
    fi
    extracted="$tmp_dir/cross-compiler-$target"
    if [[ ! -d "$extracted" && -d "$tmp_dir/$target" ]]; then
        extracted="$tmp_dir/$target"
    fi
    if [[ ! -d "$extracted" ]]; then
        rm -rf -- "$tmp_dir"
        echo "Archive $archive did not contain the expected $target directory" >&2
        exit 1
    fi
    mv -- "$extracted" "$destination"
    rm -rf -- "$tmp_dir"
    echo "Installed $target -> $destination"
    INSTALLED=$((INSTALLED + 1))
done

echo "Cross-toolchain summary: installed=$INSTALLED skipped=$SKIPPED dir=$TOOLCHAIN_DIR"
echo "Add each toolchain's bin directory to PATH, for example:"
echo "  export PATH=\"\$PATH:$TOOLCHAIN_DIR/armv4l/bin:$TOOLCHAIN_DIR/i586/bin\""
