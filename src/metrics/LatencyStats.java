package metrics;

public final class LatencyStats {

    private long receivedPacketCount;
    private long acceptedLatencyCount;

    private long xdpDurationSumNs;
    private long deliveryToObservationSumNs;
    private long batchWaitingSumNs;
    private long javaReadDurationSumNs;
    private long totalLatencySumNs;

    public void add(
            long xdpStartNs,
            long xdpExitNs,
            long rxObservedNs,
            long descriptorReadStartNs,
            long javaTimestampNs
    ) {
        receivedPacketCount++;

        // Проверяем корректность последовательности меток.
        if (xdpStartNs <= 0L
                || xdpExitNs < xdpStartNs
                || rxObservedNs < xdpExitNs
                || descriptorReadStartNs < rxObservedNs
                || javaTimestampNs < descriptorReadStartNs) {
            return;
        }

        long xdpDurationNs =
                xdpExitNs - xdpStartNs;

        long deliveryToObservationNs =
                rxObservedNs - xdpExitNs;

        long batchWaitingNs =
                descriptorReadStartNs - rxObservedNs;

        long javaReadDurationNs =
                javaTimestampNs - descriptorReadStartNs;

        long totalLatencyNs =
                javaTimestampNs - xdpStartNs;

        xdpDurationSumNs += xdpDurationNs;
        deliveryToObservationSumNs += deliveryToObservationNs;
        batchWaitingSumNs += batchWaitingNs;
        javaReadDurationSumNs += javaReadDurationNs;
        totalLatencySumNs += totalLatencyNs;

        acceptedLatencyCount++;
    }

    public LatencySnapshot snapshot() {
        return new LatencySnapshot(
                receivedPacketCount,
                acceptedLatencyCount,
                xdpDurationSumNs,
                deliveryToObservationSumNs,
                batchWaitingSumNs,
                javaReadDurationSumNs,
                totalLatencySumNs
        );
    }
}