package app;

import bpf.BpfMaps;
import bpf.BpfRingBuffer;
import metrics.LatencyReporter;
import metrics.LatencySnapshot;
import metrics.LatencyStats;
import xsk.PacketLoggerXsk;

import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.Scanner;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.LongAdder;

public final class PacketLoggerApp {

    private static final int LATENCY_REPORT_INTERVAL_PACKETS = 1000;
    private static final int LATENCY_REPORT_INTERVAL_MS = 1000;
    private static final int BPF_STATS_INTERVAL_MS = 1000;

    private static final long RINGBUF_SIZE_BYTES = 256 * 1024L;
    private static final int QUEUE_ID = 0;
    private static final String[] MAP_NAMES = {
            "xsks_map", "cnt_total", "cnt_stack", "cnt_xsk",
            "cnt_drop", "cnt_xsk_miss", "events"
    };

    // ═══════════════════════════════════════════════
    // main
    // ═══════════════════════════════════════════════

    public static void main(String[] args) throws Throwable {
        if (args.length > 1 && args.length != MAP_NAMES.length + 1) {
            throw new IllegalArgumentException(
                    "Usage: PacketLoggerApp [interface [xsks_map cnt_total cnt_stack "
                            + "cnt_xsk cnt_drop cnt_xsk_miss events]]"
            );
        }
        System.out.println("NUM_CPUS=" +  BpfMaps.getNumCpus());

        // ── Определение сетевого интерфейса ─────────

        NetworkInterface networkInterface =
                resolveNetworkInterface(args);

        System.out.printf(
                "Interface: %s (index=%d)%n",
                networkInterface.getName(),
                networkInterface.getIndex()
        );

        // ── Получение BPF-карт ─────────────────────

        int[] mapFds = openMapFds(args);
        int xsksMapFd = mapFds[0];
        int totalCounterMapFd = mapFds[1];
        int stackCounterMapFd = mapFds[2];
        int xskCounterMapFd = mapFds[3];
        int dropCounterMapFd = mapFds[4];
        int xskMissCounterMapFd = mapFds[5];
        int eventsMapFd = mapFds[6];

        // ── Инициализация AF_XDP ───────────────────

        PacketLoggerXsk packetLogger = new PacketLoggerXsk(
                networkInterface.getIndex(),
                QUEUE_ID,
                xsksMapFd
        );

        // ── Инициализация статистики ───────────────

        LongAdder receivedPacketCount = new LongAdder();

        LatencyStats latencyStats = new LatencyStats();

        AtomicReference<LatencySnapshot> publishedStats =
                new AtomicReference<>(latencyStats.snapshot());

        // ── Запуск потоков ─────────────────────────

        Thread statsThread = startBpfStatsThread(
                totalCounterMapFd,
                stackCounterMapFd,
                xskCounterMapFd,
                dropCounterMapFd,
                xskMissCounterMapFd,
                receivedPacketCount
        );

        Thread ringbufReaderThread =
                startRingbufReaderThread(eventsMapFd);

        Thread rxThread = startRxThread(
                packetLogger,
                receivedPacketCount,
                latencyStats,
                publishedStats
        );

        Thread latencyStatsThread =
                startLatencyStatsThread(publishedStats);

        // ── Обработка завершения программы ─────────

        Thread mainThread = Thread.currentThread();

        Runtime.getRuntime().addShutdownHook(
                new Thread(() -> {

                    // Просим RX-поток завершить работу.
                    rxThread.interrupt();

                    // Ждём, пока main освободит ресурсы
                    // и выведет итоговую статистику.
                    joinUninterruptibly(mainThread);

                }, "shutdown-hook")
        );

        System.out.println("Running. Ctrl+C to stop.");

        try {
            rxThread.join();

        } finally {

            // Останавливаем все рабочие потоки.
            rxThread.interrupt();
            statsThread.interrupt();
            ringbufReaderThread.interrupt();
            latencyStatsThread.interrupt();

            // Дожидаемся их завершения.
            joinUninterruptibly(rxThread);
            joinUninterruptibly(statsThread);
            joinUninterruptibly(ringbufReaderThread);
            joinUninterruptibly(latencyStatsThread);

            // Освобождаем ресурсы AF_XDP.
            packetLogger.close();

            // Выводим итоговую статистику.
            System.out.println(
                    "\n════ Итоговая статистика ════"
            );

            LatencyReporter.print(publishedStats.get());
        }
    }

    // ═══════════════════════════════════════════════
    // Определение сетевого интерфейса
    // ═══════════════════════════════════════════════

    private static NetworkInterface resolveNetworkInterface(
            String[] args
    ) throws SocketException {

        String interfaceName = args.length > 0
                ? args[0]
                : null;

        NetworkInterface networkInterface =
                interfaceName != null
                        ? NetworkInterface.getByName(interfaceName)
                        : NetworkInterface.networkInterfaces()
                        .filter(candidate -> {
                            try {
                                return candidate.isUp()
                                        && !candidate.isLoopback();
                            } catch (SocketException e) {
                                return false;
                            }
                        })
                        .findFirst()
                        .orElse(null);

        if (networkInterface == null) {
            throw new IllegalStateException(
                    "Network interface not found"
            );
        }

        return networkInterface;
    }

    // ═══════════════════════════════════════════════
    // Получение файлового дескриптора BPF-карты
    // ═══════════════════════════════════════════════

    private static int[] openMapFds(String[] args) throws Throwable {
        int[] mapFds = new int[MAP_NAMES.length];

        if (args.length == MAP_NAMES.length + 1) {
            for (int i = 0; i < MAP_NAMES.length; i++) {
                mapFds[i] = BpfMaps.mapFdById(Integer.parseInt(args[i + 1]));
            }
            return mapFds;
        }

        System.out.println("Для автоматического запуска используйте sudo bash run.sh <interface>.");
        System.out.println("Для ручного запуска загрузите XDP-программу и введите ID карт из bpftool map show.");
        try (Scanner scanner = new Scanner(System.in)) {
            for (int i = 0; i < MAP_NAMES.length; i++) {
                System.out.printf("%-15s id: ", MAP_NAMES[i]);
                mapFds[i] = BpfMaps.mapFdById(scanner.nextInt());
            }
        }
        return mapFds;
    }

    // ═══════════════════════════════════════════════
    // Поток статистики BPF PERCPU_ARRAY
    // ═══════════════════════════════════════════════

    private static Thread startBpfStatsThread(
            int totalCounterMapFd,
            int stackCounterMapFd,
            int xskCounterMapFd,
            int dropCounterMapFd,
            int xskMissCounterMapFd,
            LongAdder receivedPacketCount
    ) {

        return Thread.ofPlatform()
                .name("stats")
                .start(() -> {

                    long previousTotalCount = 0;
                    long previousStackCount = 0;
                    long previousXskCount = 0;

                    while (!Thread.currentThread().isInterrupted()) {

                        try {
                            long totalCount =
                                    BpfMaps.readPercpuCounter(
                                            totalCounterMapFd
                                    );

                            long stackCount =
                                    BpfMaps.readPercpuCounter(
                                            stackCounterMapFd
                                    );

                            long xskCount =
                                    BpfMaps.readPercpuCounter(
                                            xskCounterMapFd
                                    );

                            long dropCount =
                                    BpfMaps.readPercpuCounter(
                                            dropCounterMapFd
                                    );

                            long xskMissCount =
                                    BpfMaps.readPercpuCounter(
                                            xskMissCounterMapFd
                                    );

                            System.out.printf(
                                    "total=%-8d Δ%-5d | " +
                                            "stack≤512=%-8d Δ%-5d | " +
                                            "→xsk=%-8d Δ%-5d | " +
                                            "drop=%-6d | miss=%-5d | " +
                                            "xsk_rx=%-8d%n",

                                    totalCount,
                                    totalCount - previousTotalCount,

                                    stackCount,
                                    stackCount - previousStackCount,

                                    xskCount,
                                    xskCount - previousXskCount,

                                    dropCount,
                                    xskMissCount,
                                    receivedPacketCount.sum()
                            );

                            previousTotalCount = totalCount;
                            previousStackCount = stackCount;
                            previousXskCount = xskCount;

                        } catch (Throwable t) {
                            System.err.println("stats: " + t);
                        }

                        try {
                            Thread.sleep(BPF_STATS_INTERVAL_MS);

                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            break;
                        }
                    }
                });
    }

    // ═══════════════════════════════════════════════
    // Поток чтения BPF RingBuf
    // ═══════════════════════════════════════════════

    private static Thread startRingbufReaderThread(
            int eventsMapFd
    ) {

        return Thread.ofPlatform()
                .name("ringbuf-reader")
                .start(() -> {

                    try {
                        BpfRingBuffer.ringbufReaderLoop(
                                eventsMapFd,
                                RINGBUF_SIZE_BYTES,
                                (
                                        timestampNs,
                                        packetLengthBytes,
                                        queueId,
                                        reason
                                ) -> {

                                    String reasonDescription =
                                            reason == 0
                                                    ? "DROP_LARGE"
                                                    : "XSK_MISS";

                                    System.out.printf(
                                            "[ANOMALY] %s ts=%d " +
                                                    "len=%d queue=%d%n",

                                            reasonDescription,
                                            timestampNs,
                                            packetLengthBytes,
                                            queueId
                                    );
                                }
                        );

                    } catch (Throwable t) {

                        if (!Thread.currentThread().isInterrupted()) {
                            System.err.println(
                                    "ringbuf-reader error: " + t
                            );

                            t.printStackTrace(System.err);
                        }
                    }
                });
    }

    // ═══════════════════════════════════════════════
    // Поток приёма пакетов и вычисления задержек
    // ═══════════════════════════════════════════════

    private static Thread startRxThread(
            PacketLoggerXsk packetLogger,
            LongAdder receivedPacketCount,
            LatencyStats latencyStats,
            AtomicReference<LatencySnapshot> publishedStats
    ) {

        return Thread.ofPlatform()
                .name("xdp-rx")
                .start(() -> {

                    try {
                        packetLogger.rxLoop((
                                packetData,
                                packetOffset,
                                packetLengthBytes,
                                xdpStartNs,
                                xdpExitNs,
                                rxObservedNs,
                                descriptorReadStartNs
                        ) -> {

                            // Конечная временная метка.
                            long javaTimestampNs = System.nanoTime();

                            receivedPacketCount.increment();

                            // Проверка меток, вычисление
                            // и накопление задержек.
                            latencyStats.add(
                                    xdpStartNs,
                                    xdpExitNs,
                                    rxObservedNs,
                                    descriptorReadStartNs,
                                    javaTimestampNs
                            );

                            // Публикуем согласованный снимок
                            // каждые 1000 полученных пакетов.
                            if (receivedPacketCount.sum()
                                    % LATENCY_REPORT_INTERVAL_PACKETS == 0) {

                                publishedStats.set(
                                        latencyStats.snapshot()
                                );
                            }
                        });

                    } finally {

                        // Сохраняем оставшиеся измерения.
                        publishedStats.set(
                                latencyStats.snapshot()
                        );
                    }
                });
    }

    // ═══════════════════════════════════════════════
    // Поток вывода статистики задержек
    // ═══════════════════════════════════════════════

    private static Thread startLatencyStatsThread(
            AtomicReference<LatencySnapshot> publishedStats
    ) {

        return Thread.ofPlatform()
                .name("latency-stats")
                .start(() -> {

                    long previousReceivedCount = 0;

                    while (!Thread.currentThread().isInterrupted()) {

                        try {
                            Thread.sleep(
                                    LATENCY_REPORT_INTERVAL_MS
                            );

                            LatencySnapshot snapshot =
                                    publishedStats.get();

                            // Не выводим повторно
                            // неизменившуюся статистику.
                            if (snapshot.receivedPacketCount()
                                    == previousReceivedCount) {
                                continue;
                            }

                            LatencyReporter.print(snapshot);

                            previousReceivedCount =
                                    snapshot.receivedPacketCount();

                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            break;
                        }
                    }
                });
    }

    // ═══════════════════════════════════════════════
    // Ожидание завершения потока
    // ═══════════════════════════════════════════════

    private static void joinUninterruptibly(Thread thread) {

        boolean interrupted = false;

        while (true) {
            try {
                thread.join();
                break;

            } catch (InterruptedException e) {
                interrupted = true;
            }
        }

        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }
}
