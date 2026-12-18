#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define STACK_FRAME_BYTES 512
#ifndef MAX_FRAME_BYTES
#define MAX_FRAME_BYTES 1518
#endif

#define EVENT_RING_SIZE (256 * 1024)
#define XSK_MAX_QUEUES 64

/* Layout shared with src/xsk/PacketLoggerXsk.java (16 bytes). */
struct xsk_meta {
    __u64 xdp_start_ns;
    __u64 xdp_exit_ns;
} __attribute__((packed));

enum anomaly_reason {
    DROP_LARGE = 0,
    XSK_MISS = 1,
};

/* Layout shared with src/bpf/BpfRingBuffer.java (24 bytes). */
struct anomaly_event {
    __u64 timestamp_ns;
    __u32 packet_length;
    __u32 queue_id;
    __u8 reason;
    __u8 reserved[7];
};

struct {
    __uint(type, BPF_MAP_TYPE_XSKMAP);
    __uint(max_entries, XSK_MAX_QUEUES);
    __type(key, __u32);
    __type(value, __u32);
} xsks_map SEC(".maps");

#define COUNTER_MAP(name)                         \
    struct {                                      \
        __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);   \
        __uint(max_entries, 1);                   \
        __type(key, __u32);                       \
        __type(value, __u64);                     \
    } name SEC(".maps")

COUNTER_MAP(cnt_total);
COUNTER_MAP(cnt_stack);
COUNTER_MAP(cnt_xsk);
COUNTER_MAP(cnt_drop);
COUNTER_MAP(cnt_xsk_miss);

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, EVENT_RING_SIZE);
} events SEC(".maps");

static __always_inline void count(void *map)
{
    __u32 key = 0;
    __u64 *value = bpf_map_lookup_elem(map, &key);

    if (value)
        (*value)++;
}

static __always_inline void report_anomaly(__u32 length, __u32 queue,
                                           enum anomaly_reason reason)
{
    struct anomaly_event *event;

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event)
        return;

    event->timestamp_ns = bpf_ktime_get_ns();
    event->packet_length = length;
    event->queue_id = queue;
    event->reason = reason;
    __builtin_memset(event->reserved, 0, sizeof(event->reserved));
    bpf_ringbuf_submit(event, 0);
}

static __always_inline int xsk_miss(__u32 length, __u32 queue)
{
    count(&cnt_xsk_miss);
    report_anomaly(length, queue, XSK_MISS);
    return XDP_PASS;
}

SEC("xdp")
int xsk_logger(struct xdp_md *ctx)
{
    __u64 start_ns = bpf_ktime_get_ns();
    __u32 length = ctx->data_end - ctx->data;
    __u32 queue = ctx->rx_queue_index;
    struct xsk_meta *meta;
    void *data;
    int action;

    count(&cnt_total);

    if (length <= STACK_FRAME_BYTES) {
        count(&cnt_stack);
        return XDP_PASS;
    }

    if (length > MAX_FRAME_BYTES) {
        count(&cnt_drop);
        report_anomaly(length, queue, DROP_LARGE);
        return XDP_DROP;
    }

    if (bpf_xdp_adjust_meta(ctx, -(int)sizeof(*meta)))
        return xsk_miss(length, queue);

    /* Reload packet pointers after bpf_xdp_adjust_meta(). */
    data = (void *)(long)ctx->data;
    meta = (void *)(long)ctx->data_meta;
    if ((void *)(meta + 1) > data)
        return xsk_miss(length, queue);

    /* XDP_PASS fallback when this RX queue has no registered AF_XDP socket. */
    action = bpf_redirect_map(&xsks_map, queue, XDP_PASS);
    if (action != XDP_REDIRECT)
        return xsk_miss(length, queue);

    count(&cnt_xsk);
    meta->xdp_start_ns = start_ns;
    meta->xdp_exit_ns = bpf_ktime_get_ns();
    return action;
}

char LICENSE[] SEC("license") = "GPL";
