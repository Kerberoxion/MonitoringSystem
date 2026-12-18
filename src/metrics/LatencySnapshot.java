package metrics;

public record LatencySnapshot(
        long receivedPacketCount,
        long acceptedLatencyCount,
        long xdpDurationSumNs,
        long deliveryToObservationSumNs,
        long batchWaitingSumNs,
        long javaReadDurationSumNs,
        long totalLatencySumNs
) {}