#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
BUILD_DIR="$ROOT_DIR/build"

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    echo "Usage: bash build.sh"
    exit 0
fi
if (( $# != 0 )); then
    echo "Usage: bash build.sh" >&2
    exit 2
fi

if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]]; then
    echo "Build requires Linux x86_64." >&2
    exit 1
fi

JAVAC="${JAVA_HOME:+$JAVA_HOME/bin/}javac"
JAR="${JAVA_HOME:+$JAVA_HOME/bin/}jar"
CLANG=${CLANG:-clang}

for tool in "$JAVAC" "$JAR" "$CLANG"; do
    if ! command -v "$tool" >/dev/null; then
        echo "Required tool not found: $tool" >&2
        exit 1
    fi
done

mkdir -p "$BUILD_DIR"
stage_dir=$(mktemp -d "$BUILD_DIR/.tmp.XXXXXX")
trap 'rm -rf -- "$stage_dir"' EXIT
mkdir "$stage_dir/classes"

# The old single-file implementation is retained in legacy/.
mapfile -d '' sources < <(find "$ROOT_DIR/src" -type f -name '*.java' -print0)
"$JAVAC" --release 22 -encoding UTF-8 -d "$stage_dir/classes" "${sources[@]}"
"$JAR" --create --file "$stage_dir/monitoring-system.jar" \
    --main-class app.PacketLoggerApp -C "$stage_dir/classes" .

clang_options=(-O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Wextra -Werror)
if [[ -d /usr/include/x86_64-linux-gnu ]]; then
    clang_options+=(-I /usr/include/x86_64-linux-gnu)
fi
"$CLANG" "${clang_options[@]}" \
    -c "$ROOT_DIR/ebpf/xsk_logger.c" -o "$stage_dir/xsk_logger.o"

mv -- "$stage_dir/monitoring-system.jar" "$stage_dir/xsk_logger.o" "$BUILD_DIR/"
printf 'Build complete:\n  %s\n  %s\n' \
    "$BUILD_DIR/monitoring-system.jar" "$BUILD_DIR/xsk_logger.o"
