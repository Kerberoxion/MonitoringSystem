// xsk_logger.c — с двумя временными метками в метаданных фрейма.
// Из корня проекта: bash build.sh
// Загрузка и запуск: sudo bash run.sh enp0s3

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

// ── XSKMAP ────────────────────────────────────────────────────────────────────
struct {
    __uint(type, BPF_MAP_TYPE_XSKMAP);
    __type(key,   __u32);
    __type(value, __u32);
    __uint(max_entries, 64);
} xsks_map SEC(".maps");

// ── Счётчики PERCPU_ARRAY ────────────────────────────────────
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __type(key, __u32); __type(value, __u64); __uint(max_entries, 1); } cnt_total    SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __type(key, __u32); __type(value, __u64); __uint(max_entries, 1); } cnt_stack    SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __type(key, __u32); __type(value, __u64); __uint(max_entries, 1); } cnt_xsk      SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __type(key, __u32); __type(value, __u64); __uint(max_entries, 1); } cnt_drop     SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __type(key, __u32); __type(value, __u64); __uint(max_entries, 1); } cnt_xsk_miss SEC(".maps");

// ── RingBuf для аномалий ─────────────────────────────────────
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct pkt_event {
    __u64 timestamp_ns;
    __u32 len;
    __u32 queue_id;
    __u8  reason;
    __u8  pad[7];
};

// ── Метаданные фрейма — лежат ПЕРЕД payload в UMEM ───────────────────────────
//
//  UMEM-фрейм (4096 байт):
//
//  [  16 байт метаданных  |  payload (Ethernet-фрейм)  ]
//   ↑ po - 16              ↑ po   (адрес в дескрипторе RX ring)
//
//  bpf_xdp_adjust_meta(ctx, -16) сдвигает ctx->data_meta на 16 байт назад,
//  освобождая место для нашей структуры. Ядро автоматически учтёт это
//  при размещении фрейма в UMEM — метаданные окажутся сразу перед payload.
//
struct xsk_meta {
    __u64 xdp_start_ns; // Время начала выполнения XDP-программы.
    __u64 xdp_exit_ns; // Время перед возвратом из XDP-программы.
};

static __always_inline void inc(void *map) {
    __u32 k = 0;
    __u64 *v = bpf_map_lookup_elem(map, &k);
    if (v) (*v)++;
}

static __always_inline void emit_event(__u32 len, __u32 queue_id, __u8 reason) {
    struct pkt_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return;
    e->timestamp_ns = bpf_ktime_get_ns();
    e->len          = len;
    e->queue_id     = queue_id;
    e->reason       = reason;
    __builtin_memset(e->pad, 0, sizeof(e->pad));
    bpf_ringbuf_submit(e, 0);
}

// ── XDP-программа ─────────────────────────────────────────────────────────────
SEC("xdp")
int xsk_logger_prog(struct xdp_md *ctx) {
    __u64 start_ns = bpf_ktime_get_ns();
    int   len = ctx->data_end - ctx->data;
    __u32 idx = ctx->rx_queue_index;

    inc(&cnt_total);

    if (len <= 512) {
        inc(&cnt_stack);
        return XDP_PASS;

    } else if (len <= 2048) {
        inc(&cnt_xsk);
        if (bpf_map_lookup_elem(&xsks_map, &idx)) {

            // ── записываем timestamp в метаданные ─────────────────
            //
            // Шаг 1: резервируем 16 байт перед payload.
            // Если NIC не поддерживает adjust_meta — возвращает < 0,
            // тогда просто делаем REDIRECT без метки (не фатально).
            if (bpf_xdp_adjust_meta(ctx, -(int)sizeof(struct xsk_meta)) == 0) {

                // Шаг 2: проверяем границы (верификатор требует явной проверки)
                struct xsk_meta *meta = (struct xsk_meta *)(long)ctx->data_meta;
                if ((void *)(meta + 1) <= (void *)(long)ctx->data) {

                    // Шаг 3: пишем метки начала и окончания выполнения XDP.
                    // bpf_ktime_get_ns() = CLOCK_MONOTONIC, наносекунды.
                    meta->xdp_start_ns = start_ns;
                    int action = bpf_redirect_map(&xsks_map, idx, XDP_PASS);
                    meta->xdp_exit_ns = bpf_ktime_get_ns();

                    return action;
                }
            }
            // ─────────────────────────────────────────────────────────────────

            return bpf_redirect_map(&xsks_map, idx, XDP_PASS);
        }

        inc(&cnt_xsk_miss);
        emit_event((__u32)len, idx, 1);
        return XDP_PASS;

    } else {
        inc(&cnt_drop);
        emit_event((__u32)len, idx, 0);
        return XDP_DROP;
    }
}

char _license[] SEC("license") = "GPL";
