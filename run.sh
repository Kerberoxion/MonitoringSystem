#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
BUILD_DIR="$ROOT_DIR/build"

usage() {
    echo "Usage: sudo bash run.sh <interface> [xdp|xdpdrv|xdpgeneric]"
}

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    usage
    exit 0
fi
if (( $# < 1 || $# > 2 )); then
    usage >&2
    exit 2
fi

interface=$1
mode=${2:-xdp}
case "$mode" in
    xdp|xdpdrv|xdpgeneric) ;;
    *) usage >&2; exit 2 ;;
esac

if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]] ||
   [[ $(getconf PAGESIZE) != 4096 ]]; then
    echo "Run requires Linux x86_64 with 4096-byte pages." >&2
    exit 1
fi
if (( EUID != 0 )); then
    echo "Run as root: sudo bash run.sh $interface $mode" >&2
    exit 1
fi

JAVA="${JAVA_HOME:+$JAVA_HOME/bin/}java"
for tool in "$JAVA" bpftool ip jq findmnt; do
    if ! command -v "$tool" >/dev/null; then
        echo "Required tool not found: $tool" >&2
        exit 1
    fi
done
if [[ ! -f $BUILD_DIR/monitoring-system.jar || ! -f $BUILD_DIR/xsk_logger.o ]]; then
    echo "Build artifacts missing. Run bash build.sh first." >&2
    exit 1
fi
ip link show dev "$interface" >/dev/null
if [[ $(findmnt -rn -o FSTYPE --mountpoint /sys/fs/bpf) != bpf ]]; then
    echo "Mount bpffs first: sudo mount -t bpf bpf /sys/fs/bpf" >&2
    exit 1
fi
if ! bpftool -j net show dev "$interface" | jq -e '.[0].xdp | length == 0' >/dev/null; then
    echo "Cannot attach: $interface already has an XDP program or its state is unavailable." >&2
    exit 1
fi

pin_dir=$(mktemp -d /sys/fs/bpf/monitoring-system-XXXXXX)
program_id=
java_pid=
attach_attempted=false

cleanup() {
    local status=$?
    trap - EXIT
    trap '' INT TERM
    if [[ -n $java_pid ]]; then
        kill -TERM "$java_pid" 2>/dev/null || true
        wait "$java_pid" 2>/dev/null || true
    fi

    if [[ $attach_attempted == true ]]; then
        local attached_id
        if ! attached_id=$(bpftool -j net show dev "$interface" | \
            jq -r --argjson id "$program_id" '.[0].xdp[] | select(.id == $id) | .id'); then
            echo "Cannot check XDP attachment on $interface. Pins remain at $pin_dir." >&2
            exit 1
        fi
        if [[ $attached_id == "$program_id" ]] && ! bpftool net detach "$mode" dev "$interface"; then
            echo "Failed to detach program $program_id from $interface. Pins remain at $pin_dir." >&2
            exit 1
        fi
    fi

    rm -f -- "$pin_dir/program" "$pin_dir/maps/"*
    if [[ -d $pin_dir/maps ]]; then
        rmdir -- "$pin_dir/maps"
    fi
    rmdir -- "$pin_dir"
    exit "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir "$pin_dir/maps"
bpftool prog load "$BUILD_DIR/xsk_logger.o" "$pin_dir/program" type xdp pinmaps "$pin_dir/maps"
program_id=$(bpftool -j prog show pinned "$pin_dir/program" | jq -er '.id')

map_ids=()
for map in xsks_map cnt_total cnt_stack cnt_xsk cnt_drop cnt_xsk_miss events; do
    map_id=$(bpftool -j map show pinned "$pin_dir/maps/$map" | jq -er '.id')
    map_ids+=("$map_id")
done

# bpftool does not replace an attached program unless explicitly requested.
attach_attempted=true
bpftool net attach "$mode" pinned "$pin_dir/program" dev "$interface"

"$JAVA" --enable-native-access=ALL-UNNAMED -jar "$BUILD_DIR/monitoring-system.jar" \
    "$interface" "${map_ids[@]}" &
java_pid=$!
status=0
wait "$java_pid" || status=$?
java_pid=
exit "$status"
