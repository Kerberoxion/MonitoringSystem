#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
BUILD_DIR="$ROOT_DIR/build"

usage() {
    echo "Usage: sudo bash benchmark.sh [duration_seconds [pps|flood ...]]"
    echo "Defaults: 10 seconds at 1000, 10000, 100000 PPS and flood."
    echo "Example: sudo bash benchmark.sh 5 1000 10000 100000 flood"
}

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    usage
    exit 0
fi

duration=${1:-10}
if (( $# > 0 )); then
    shift
fi
rates=("$@")
if (( ${#rates[@]} == 0 )); then
    rates=(1000 10000 100000 flood)
fi

if ! [[ $duration =~ ^[1-9][0-9]{0,5}$ ]]; then
    echo "Duration must be a positive integer in seconds." >&2
    exit 2
fi
for rate in "${rates[@]}"; do
    if [[ $rate == flood ]]; then
        continue
    fi
    if ! [[ $rate =~ ^[1-9][0-9]{0,6}$ ]] || (( rate > 1000000 )); then
        echo "PPS must be an integer between 1 and 1000000, or flood: $rate" >&2
        exit 2
    fi
done

if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]] ||
   [[ $(getconf PAGESIZE) != 4096 ]]; then
    echo "Benchmark requires Linux x86_64 with 4096-byte pages." >&2
    exit 1
fi
if (( EUID != 0 )); then
    echo "Run as root: sudo bash benchmark.sh [duration_seconds [pps|flood ...]]" >&2
    exit 1
fi

JAVA="${JAVA_HOME:+$JAVA_HOME/bin/}java"
for tool in "$JAVA" hping3 ip bpftool jq findmnt mount timeout awk sysctl; do
    if ! command -v "$tool" >/dev/null; then
        echo "Required tool not found: $tool" >&2
        exit 1
    fi
done
if [[ ! -f $BUILD_DIR/monitoring-system.jar || ! -f $BUILD_DIR/xsk_logger.o ]]; then
    echo "Build artifacts missing. Run bash build.sh first." >&2
    exit 1
fi

export LC_ALL=C.UTF-8

# Both endpoints live in temporary network namespaces, isolated from the host.
rx_namespace="monitor-rx-$$"
tx_namespace="monitor-tx-$$"
rx_interface=rx0
tx_interface=tx0
rx_address=198.18.0.1
tx_address=198.18.0.2
payload_bytes=1000
# Ethernet (14) + IPv4 (20) + UDP (8), without a VLAN tag or FCS.
frame_bytes=$((14 + 20 + 8 + payload_bytes))

results_dir="$BUILD_DIR/benchmarks/$(date -u +%Y%m%dT%H%M%SZ)-$$"
mkdir -p "$results_dir"
report="$results_dir/results.csv"
printf '%s\n' 'target_pps,interval_us,duration_s,elapsed_s,sent_packets,received_packets,sent_pps,received_pps,received_mbps,delivery_percent,accepted_latency_samples,avg_total_latency_ns,hping3_reported_packets' > "$report"

rx_created=false
tx_created=false
monitor_pid=

stop_monitor() {
    local status=0
    if [[ -z $monitor_pid ]]; then
        return 0
    fi
    kill -TERM "$monitor_pid" 2>/dev/null || true
    wait "$monitor_pid" || status=$?
    monitor_pid=
    if (( status != 0 && status != 143 )); then
        echo "MonitoringSystem exited with status $status." >&2
        return 1
    fi
}

cleanup() {
    local status=$?
    trap - EXIT
    trap '' INT TERM
    stop_monitor || status=1
    if [[ $tx_created == true ]]; then
        ip netns del "$tx_namespace" || status=1
    fi
    if [[ $rx_created == true ]]; then
        ip netns del "$rx_namespace" || status=1
    fi
    echo "Results directory: $results_dir"
    exit "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

ip netns add "$rx_namespace"
rx_created=true
ip netns add "$tx_namespace"
tx_created=true

# Suppress unrelated IPv6 traffic in the test namespaces, if IPv6 is available.
for namespace in "$rx_namespace" "$tx_namespace"; do
    ip netns exec "$namespace" bash -c '
        if [[ -e /proc/sys/net/ipv6/conf/default/disable_ipv6 ]]; then
            sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
        fi
    '
done
ip -n "$rx_namespace" link add "$rx_interface" type veth peer name "$tx_interface" netns "$tx_namespace"
ip -n "$rx_namespace" addr add "$rx_address/30" dev "$rx_interface"
ip -n "$tx_namespace" addr add "$tx_address/30" dev "$tx_interface"
ip -n "$rx_namespace" link set "$rx_interface" up mtu 3000
ip -n "$tx_namespace" link set "$tx_interface" up mtu 3000
ip -n "$rx_namespace" link set lo up
ip -n "$tx_namespace" link set lo up

# Use a static neighbour entry to avoid ARP during the measurement.
rx_mac=$(ip -n "$rx_namespace" -j link show dev "$rx_interface" | jq -er '.[0].address')
ip -n "$tx_namespace" neigh replace "$rx_address" lladdr "$rx_mac" nud permanent dev "$tx_interface"

start_monitor() {
    local log=$1
    local attempt

    # ip netns exec creates a separate mount namespace. Mount bpffs there if needed.
    : > "$log"
    ip netns exec "$rx_namespace" bash -c '
        set -euo pipefail
        if [[ $(findmnt -rn -o FSTYPE --mountpoint /sys/fs/bpf) != bpf ]]; then
            mount -t bpf bpf /sys/fs/bpf
        fi
        exec bash "$@"
    ' bash "$ROOT_DIR/run.sh" "$rx_interface" xdpgeneric > "$log" 2>&1 &
    monitor_pid=$!

    for ((attempt = 0; attempt < 200; attempt++)); do
        if ! kill -0 "$monitor_pid" 2>/dev/null; then
            echo "MonitoringSystem failed to start. See $log" >&2
            cat "$log" >&2
            return 1
        fi
        if grep -Fq 'Running. Ctrl+C to stop.' "$log"; then
            return 0
        fi
        sleep 0.1
    done
    echo "MonitoringSystem did not start within 20 seconds. See $log" >&2
    return 1
}

read_tx_packets() {
    ip -n "$tx_namespace" -s -j link show dev "$tx_interface" | \
        jq -er '.[0].stats64.tx.packets // .[0].stats.tx.packets'
}

read_final_stats() {
    awk '
        /Итоговая статистика/ { final = 1; next }
        final && /^\[latency\]/ { received = $NF; accepted = 0; latency = "NA" }
        final && $1 == "Accepted" && $2 == "samples:" { accepted = $3 }
        final && $1 == "Total" && $2 == "latency:" { latency = $3 }
        END {
            if (!final || received !~ /^[0-9]+$/ || accepted !~ /^[0-9]+$/) exit 1;
            print received, accepted, latency;
        }
    ' "$1"
}

printf 'Benchmark: %s bytes per Ethernet frame, %s s per stage\n' "$frame_bytes" "$duration"

stage=0
for rate in "${rates[@]}"; do
    stage=$((stage + 1))
    if [[ $rate == flood ]]; then
        interval_us=NA
        hping_options=(--flood)
        stage_name=flood
        stage_description="flood"
    else
        interval_us=$(((1000000 + rate - 1) / rate))
        interval="u$interval_us"
        if (( rate == 1 )); then
            interval=1
        fi
        hping_options=(-i "$interval")
        stage_name="${rate}pps"
        stage_description="$rate PPS"
    fi

    monitor_log="$results_dir/stage-${stage}-${stage_name}-monitor.log"
    hping_log="$results_dir/stage-${stage}-${stage_name}-hping3.log"
    printf '\nStage %d/%d: %s\n' "$stage" "${#rates[@]}" "$stage_description"
    start_monitor "$monitor_log"

    tx_before=$(read_tx_packets)
    read -r started _ < /proc/uptime
    generator_status=0
    timeout --foreground --signal=INT --kill-after=3s "${duration}s" \
        ip netns exec "$tx_namespace" hping3 --udp -n -q -I "$tx_interface" \
        -p 12345 -d "$payload_bytes" "${hping_options[@]}" "$rx_address" \
        > "$hping_log" 2>&1 || generator_status=$?
    read -r finished _ < /proc/uptime
    tx_after=$(read_tx_packets)
    sent=$((tx_after - tx_before))

    # timeout returns 124 after interrupting hping3 at the end of the stage.
    if (( generator_status != 124 )); then
        echo "hping3 stopped unexpectedly (status $generator_status). See $hping_log" >&2
        cat "$hping_log" >&2
        exit 1
    fi
    if ! hping_sent=$(awk '/^[0-9]+ packets transmitted,/ { count = $1 } END { if (count == "") exit 1; print count }' "$hping_log") || (( sent <= 0 )); then
        echo "No completed hping3 statistics or transmitted Ethernet frames. See $hping_log" >&2
        exit 1
    fi

    # Let queued AF_XDP frames drain, then use the fresh stage's final statistics.
    sleep 1
    if ! kill -0 "$monitor_pid" 2>/dev/null; then
        echo "MonitoringSystem stopped before the end of the stage. See $monitor_log" >&2
        exit 1
    fi
    stop_monitor
    if ! stats=$(read_final_stats "$monitor_log"); then
        echo "MonitoringSystem did not print final statistics. See $monitor_log" >&2
        exit 1
    fi
    read -r received accepted avg_latency_ns <<< "$stats"

    if (( received > sent )); then
        echo "Received $received frames, but sender transmitted $sent. See $monitor_log and $hping_log" >&2
        exit 1
    fi

    row=$(awk -v target="$rate" -v interval="$interval_us" -v duration="$duration" \
        -v start="$started" -v end="$finished" -v sent="$sent" -v received="$received" \
        -v frame="$frame_bytes" -v accepted="$accepted" -v latency="$avg_latency_ns" \
        -v hping="$hping_sent" '
        BEGIN {
            elapsed = end - start;
            if (elapsed <= 0) exit 1;
            printf "%s,%s,%d,%.2f,%d,%d,%.2f,%.2f,%.3f,%.2f,%d,%s,%d\n",
                target, interval, duration, elapsed, sent, received, sent / elapsed,
                received / elapsed, received / elapsed * frame * 8 / 1000000,
                100 * received / sent, accepted, latency, hping;
        }
    ')
    printf '%s\n' "$row" >> "$report"
    awk -F, '{ printf "Sent: %s (%s PPS) | Received: %s (%s PPS) | Delivery: %s%% | Throughput: %s Mbit/s\n", $5, $7, $6, $8, $10, $9 }' <<< "$row"
done

echo "Benchmark complete: $report"
