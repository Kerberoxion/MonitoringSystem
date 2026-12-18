package metrics;

public final class LatencyReporter {

    public static void print(LatencySnapshot stats) {

        long count = stats.acceptedLatencyCount();

        if (count == 0) {
            System.out.printf(
                    "[latency] Нет корректных измерений. Получено: %d%n",
                    stats.receivedPacketCount()
            );
            return;
        }

        double avgXdp =
                (double) stats.xdpDurationSumNs() / count;

        double avgDelivery =
                (double) stats.deliveryToObservationSumNs() / count;

        double avgBatch =
                (double) stats.batchWaitingSumNs() / count;

        double avgJavaRead =
                (double) stats.javaReadDurationSumNs() / count;

        double avgTotal =
                (double) stats.totalLatencySumNs() / count;

        System.out.printf("""
            [latency] Получено пакетов: %d
              XDP execution:         %10.1f нс (%8.3f мкс)
              Delivery + observation:%10.1f нс (%8.3f мкс)
              Batch waiting:         %10.1f нс (%8.3f мкс)
              Java read:             %10.1f нс (%8.3f мкс)
              Total latency:         %10.1f нс (%8.3f мкс)
              Accepted samples:      %d
              Rejected samples:      %d
            %n""",
                stats.receivedPacketCount(),

                avgXdp, avgXdp / 1000.0,
                avgDelivery, avgDelivery / 1000.0,
                avgBatch, avgBatch / 1000.0,
                avgJavaRead, avgJavaRead / 1000.0,
                avgTotal, avgTotal / 1000.0,

                count,
                stats.receivedPacketCount() - count
        );
    }
}
