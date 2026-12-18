import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Scanner;
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.locks.LockSupport;

/**
 * Читает счётчики из BPF PERCPU_ARRAY карт (xsk_logger.c),
 * принимает пакеты через AF_XDP и читает аномалии из BPF RingBuf.
 * <p>
 * Порядок запуска:
 *   1. clang -O2 -target bpf -c xsk_logger.c -o xsk_logger.o
 *   2. sudo ip link set enp0s3 xdp obj xsk_logger.o sec xdp
 *   3. sudo bpftool map show   ← записать id карт
 *   4. sudo java PacketLoggerXsk [ifname]
 */
public class PacketLoggerXsk {

    // ── Количество CPU — читаем из /sys для точности ──────────────────────────
    private static final int NUM_CPUS = readNumCpus();

    private static int readNumCpus() {
        try {
            String onlineCpuRanges = Files.readString(
                    Path.of("/sys/devices/system/cpu/online")).trim();
            int cpuCount = 0;
            for (String range : onlineCpuRanges.split(",")) {
                String[] bounds = range.split("-");
                cpuCount += bounds.length == 1 ? 1
                        : Integer.parseInt(bounds[1]) - Integer.parseInt(bounds[0]) + 1;
            }
            return cpuCount;
        } catch (Exception e) {
            return Runtime.getRuntime().availableProcessors();
        }
    }

    // ── Константы AF_XDP ──────────────────────────────────────────────────────
    private static final int UMEM_FRAME_SIZE_BYTES = 4096;
    private static final int UMEM_FRAME_COUNT = 2048;
    private static final int RING_CAPACITY = 2048;
    // Маска переводит логический индекс в слот; RING_CAPACITY — степень двойки.
    private static final long RING_INDEX_MASK = RING_CAPACITY - 1L;
    // Должно совпадать с sizeof(struct xsk_meta) в загруженной XDP-программе.
    private static final int XDP_METADATA_SIZE_BYTES = 16;

    private static final int XDP_START_OFFSET_BYTES = 0;
    private static final int XDP_EXIT_OFFSET_BYTES = 8;
    // Linux UAPI <linux/if_xdp.h>: struct xdp_desc { u64 addr; u32 len; u32 options; }.
    private static final int XDP_DESCRIPTOR_SIZE_BYTES = 16;
    private static final int XDP_DESCRIPTOR_LENGTH_OFFSET_BYTES = 8;
    // Fill/Completion ring содержат u64-адреса в UMEM, а не структуры xdp_desc.
    private static final int UMEM_ADDRESS_SIZE_BYTES = 8;

    // Параметры опроса RX ring и сбора статистики.
    private static final int MAX_IDLE_POLLS_BEFORE_SLEEP = 10_000;
    private static final int LATENCY_REPORT_INTERVAL_PACKETS = 1000;

    private static final int SOL_SOCKET               = 1;
    private static final int SOL_XDP                  = 283;
    private static final int XDP_MMAP_OFFSETS         = 1;
    private static final int XDP_RX_RING              = 2;
    private static final int XDP_TX_RING              = 3;
    private static final int XDP_UMEM_REG             = 4;
    private static final int XDP_UMEM_FILL_RING       = 5;
    private static final int XDP_UMEM_COMPLETION_RING = 6;
    private static final int SO_PREFER_BUSY_POLL      = 69;
    private static final int SO_BUSY_POLL_BUDGET      = 70;

    private static final long XDP_PGOFF_RX_RING              = 0L;
    private static final long XDP_PGOFF_TX_RING              = 0x80000000L;
    private static final long XDP_UMEM_PGOFF_FILL_RING       = 0x100000000L;
    private static final long XDP_UMEM_PGOFF_COMPLETION_RING = 0x180000000L;

    private static final int PROT_READ     = 0x1;
    private static final int PROT_WRITE    = 0x2;
    private static final int MAP_SHARED    = 0x01;
    private static final int MAP_POPULATE  = 0x08000;
    private static final int MAP_ANONYMOUS = 0x20;
    private static final int MAP_PRIVATE   = 0x02;
    private static final int AF_XDP        = 44;
    private static final int SOCK_RAW      = 3;

    // ── BPF syscall константы ─────────────────────────────────────────────────
    private static final int  SYS_BPF             = 321;
    private static final int  BPF_MAP_LOOKUP_ELEM  = 1;
    private static final int  BPF_MAP_UPDATE_ELEM  = 2;
    private static final int  BPF_MAP_GET_FD_BY_ID = 14;
    private static final long BPF_ANY              = 0L;

    // ── RingBuf константы (из uapi/linux/bpf.h) ──────────────────────────────
    // Флаг в заголовке записи ringbuf — бит 31 означает что запись ещё не готова
    private static final long BPF_RINGBUF_BUSY_BIT    = 1L << 31;
    private static final long BPF_RINGBUF_DISCARD_BIT = 1L << 30;
    // Заголовок записи BPF RingBuf: u32 len + u32 pg_off.

    // ── Panama handles ────────────────────────────────────────────────────────
    private static final Linker       NATIVE_LINKER  = Linker.nativeLinker();
    private static final SymbolLookup NATIVE_SYMBOL_LOOKUP = NATIVE_LINKER.defaultLookup();

    private static final MethodHandle SOCKET     = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("socket").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
    private static final MethodHandle CLOSE      = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("close").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
    private static final MethodHandle SETSOCKOPT = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("setsockopt").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
    private static final MethodHandle GETSOCKOPT = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("getsockopt").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
    private static final MethodHandle MMAP       = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("mmap").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
    private static final MethodHandle MUNMAP     = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("munmap").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));
    private static final MethodHandle BIND       = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("bind").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
    private static final MethodHandle SYSCALL    = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("syscall").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
    private static final MethodHandle MLOCK      = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("mlock").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));
    private static final MethodHandle ERRNO_LOC  = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("__errno_location").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.ADDRESS));
    private static final MethodHandle STRERROR   = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("strerror").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_INT));

    // epoll для ringbuf чтения
    private static final MethodHandle EPOLL_CREATE1 = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("epoll_create1").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
    private static final MethodHandle EPOLL_CTL     = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("epoll_ctl").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
    private static final MethodHandle EPOLL_WAIT    = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("epoll_wait").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                    ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));

    private static final VarHandle INT_VAR_HANDLE  = ValueLayout.JAVA_INT.varHandle();
    private static final VarHandle LONG_VAR_HANDLE = ValueLayout.JAVA_LONG.varHandle();

    private static final ValueLayout.OfLong  LONG_UNALIGNED_LAYOUT =
            ValueLayout.JAVA_LONG.withByteAlignment(1);

    private static int errno() {
        try { return ((MemorySegment) ERRNO_LOC.invoke()).reinterpret(4).get(ValueLayout.JAVA_INT, 0); }
        catch (Throwable t) { return -1; }
    }
    private static String errorDescription(int errorNumber) {
        try { return ((MemorySegment) STRERROR.invoke(errorNumber)).reinterpret(256).getString(0); }
        catch (Throwable t) { return "?"; }
    }

    // ── MmapOffsets ───────────────────────────────────────────────────────────
    /** Байтовые смещения полей кольцевых очередей относительно начала mmap. */
    private static class MmapOffsets {
        long rxProducerOffset, rxConsumerOffset, rxDescriptorsOffset;
        long txDescriptorsOffset;
        long fillProducerOffset, fillDescriptorsOffset;
        long completionDescriptorsOffset;
    }

    // ── Поля XSK ──────────────────────────────────────────────────────────────
    private final Arena xskArena;
    private final MemorySegment umem;
    private final int xskFd;
    private final MemorySegment fillRing, rxRing, txRing, completionRing;
    // Локальные позиции очередей; не путать со смещениями полей в mmapOffsets.
    private long rxConsumerIndex = 0;
    private long fillProducerIndex = 0;
    private final MmapOffsets mmapOffsets;

    public PacketLoggerXsk(int interfaceIndex, int queueId, int xsksMapFd) throws Throwable {
        xskArena = Arena.ofShared();
        long umemSizeBytes = (long) UMEM_FRAME_COUNT * UMEM_FRAME_SIZE_BYTES;
        umem = allocateUmem(umemSizeBytes);

        xskFd = (int) SOCKET.invoke(AF_XDP, SOCK_RAW, 0);
        if (xskFd < 0) throw new RuntimeException("socket(AF_XDP) failed errno=" + errno());
        System.out.println("xskFd=" + xskFd);

        registerUmem(umemSizeBytes);
        configureRingCapacity(XDP_RX_RING);
        configureRingCapacity(XDP_TX_RING);
        configureRingCapacity(XDP_UMEM_FILL_RING);
        configureRingCapacity(XDP_UMEM_COMPLETION_RING);

        mmapOffsets = readMmapOffsets();
        rxRing    = mapRingMemory(mmapOffsets.rxDescriptorsOffset   + (long) RING_CAPACITY * XDP_DESCRIPTOR_SIZE_BYTES, XDP_PGOFF_RX_RING);
        txRing    = mapRingMemory(mmapOffsets.txDescriptorsOffset   + (long) RING_CAPACITY * XDP_DESCRIPTOR_SIZE_BYTES, XDP_PGOFF_TX_RING);
        fillRing  = mapRingMemory(mmapOffsets.fillDescriptorsOffset + (long) RING_CAPACITY * UMEM_ADDRESS_SIZE_BYTES,  XDP_UMEM_PGOFF_FILL_RING);
        completionRing = mapRingMemory(mmapOffsets.completionDescriptorsOffset+ (long) RING_CAPACITY * UMEM_ADDRESS_SIZE_BYTES,  XDP_UMEM_PGOFF_COMPLETION_RING);

        prefillUmemFrames();
        bindXskSocket(interfaceIndex, queueId);
        configureBusyPolling();
        updateXsksMap(xsksMapFd, queueId, xskFd);
        System.out.printf("XSK ready: ifIndex=%d queue=%d%n", interfaceIndex, queueId);
    }

    // ═════════════════════════════════════════════════════════════════════════
    // BPF PERCPU_ARRAY счётчики
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * Читает PERCPU_ARRAY счётчик — суммирует значения по всем CPU.
     * Размер буфера в исходной реализации: NUM_CPUS * perCpuValueSizeBytes.
     * Размер одного u64, выровненный на 8 байт, равен 8.
     */
    public static long readPercpuCounter(int mapFd) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment mapKey = arena.allocate(ValueLayout.JAVA_INT);
            mapKey.set(ValueLayout.JAVA_INT, 0, 0); // key = 0

            // u64 = 8 байт, уже выровнен до 8; формула оставлена для ясности
            long perCpuValueSizeBytes = ((Long.BYTES + 7) / 8) * 8; // = 8
            MemorySegment perCpuValues = arena.allocate(perCpuValueSizeBytes * NUM_CPUS, 8);

            MemorySegment bpfAttributes = arena.allocate(32, 8);
            bpfAttributes.fill((byte) 0);
            bpfAttributes.set(ValueLayout.JAVA_INT,  0,  mapFd);
            bpfAttributes.set(ValueLayout.JAVA_LONG, 8,  mapKey.address());
            bpfAttributes.set(ValueLayout.JAVA_LONG, 16, perCpuValues.address());

            long returnCode = (long) SYSCALL.invoke(
                    (long) SYS_BPF, BPF_MAP_LOOKUP_ELEM, bpfAttributes, 32);
            if (returnCode < 0) return -1;

            // Суммируем значения всех CPU
            long counterSum = 0;
            for (int cpuIndex = 0; cpuIndex < NUM_CPUS; cpuIndex++)
                counterSum += perCpuValues.get(ValueLayout.JAVA_LONG, cpuIndex * perCpuValueSizeBytes);
            return counterSum;
        }
    }

    public static int mapFdById(int mapId) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment bpfAttributes = arena.allocate(8, 8);
            bpfAttributes.fill((byte) 0);
            bpfAttributes.set(ValueLayout.JAVA_INT, 0, mapId);
            long mapFd = (long) SYSCALL.invoke((long) SYS_BPF, BPF_MAP_GET_FD_BY_ID, bpfAttributes, 4);
            if (mapFd < 0) throw new RuntimeException("BPF_MAP_GET_FD_BY_ID id=" + mapId
                    + " errno=" + errno() + " (" + errorDescription(errno()) + ")");
            return (int) mapFd;
        }
    }

    // ═════════════════════════════════════════════════════════════════════════
    // BPF RingBuf чтение через epoll
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * Маппирует BPF RingBuf в адресное пространство процесса и читает события.
     * <p>
     * Структура ringbuf в памяти (из kernel/bpf/ringbuf.c):
     *   - Страница 0: consumer_pos (u64) — userspace обновляет позицию.
     *   - Страница 1: producer_pos (u64) — ядро публикует позицию.
     *   - Страницы 2+: данные; ниже сохраняется исходная схема mmap.
     * <p>
     * Каждая запись: [u32 len | u32 pg_off] + данные (выровненные до 8 байт)
     */
    private static long readRingbufLong(MemorySegment segment, long offset) {
        return ((long)(segment.get(ValueLayout.JAVA_BYTE, offset    ) & 0xFF))
                | ((long)(segment.get(ValueLayout.JAVA_BYTE, offset + 1) & 0xFF) <<  8)
                | ((long)(segment.get(ValueLayout.JAVA_BYTE, offset + 2) & 0xFF) << 16)
                | ((long)(segment.get(ValueLayout.JAVA_BYTE, offset + 3) & 0xFF) << 24)
                | ((long)(segment.get(ValueLayout.JAVA_BYTE, offset + 4) & 0xFF) << 32)
                | ((long)(segment.get(ValueLayout.JAVA_BYTE, offset + 5) & 0xFF) << 40)
                | ((long)(segment.get(ValueLayout.JAVA_BYTE, offset + 6) & 0xFF) << 48)
                | ((long)(segment.get(ValueLayout.JAVA_BYTE, offset + 7) & 0xFF) << 56);
    }

    private static int readRingbufInt(MemorySegment segment, long offset) {
        return (segment.get(ValueLayout.JAVA_BYTE, offset    ) & 0xFF)
                | ((segment.get(ValueLayout.JAVA_BYTE, offset + 1) & 0xFF) <<  8)
                | ((segment.get(ValueLayout.JAVA_BYTE, offset + 2) & 0xFF) << 16)
                | ((segment.get(ValueLayout.JAVA_BYTE, offset + 3) & 0xFF) << 24);
    }

    private static void writeRingbufLong(MemorySegment segment, long value) {
        for (int byteIndex = 0; byteIndex < 8; byteIndex++)
            segment.set(ValueLayout.JAVA_BYTE, byteIndex, (byte)(value >>> (byteIndex * 8)));
    }

    public static void ringbufReaderLoop(int ringbufFd, long ringbufSizeBytes,
                                         EventHandler handler) throws Throwable {
        long pageSizeBytes = 4096L;

        try (Arena ringbufArena = Arena.ofConfined()) {

            // ── 1. consumer_pos (offset=0, RW) ──────────────────────────────────
            long consumerPositionAddress = ((MemorySegment) MMAP.invoke(
                    MemorySegment.NULL, pageSizeBytes,
                    PROT_READ | PROT_WRITE, MAP_SHARED,
                    ringbufFd, 0L)).address();
            if (consumerPositionAddress == -1L || consumerPositionAddress == 0L)
                throw new RuntimeException("mmap consumer_pos failed: errno="
                        + errno() + " (" + errorDescription(errno()) + ")");

            // ── 2. producer_pos (offset=pageSize, RO) ───────────────────────────
            long producerPositionAddress = ((MemorySegment) MMAP.invoke(
                    MemorySegment.NULL, pageSizeBytes,
                    PROT_READ, MAP_SHARED,
                    ringbufFd, pageSizeBytes)).address();
            if (producerPositionAddress == -1L || producerPositionAddress == 0L)
                throw new RuntimeException("mmap producer_pos failed: errno="
                        + errno() + " (" + errorDescription(errno()) + ")");

            // ── 3. Данные — двойной маппинг (offset=2*pageSize, RO) ─────────────
            long ringDataAddress = ((MemorySegment) MMAP.invoke(
                    MemorySegment.NULL, ringbufSizeBytes * 2,
                    PROT_READ, MAP_SHARED,
                    ringbufFd, pageSizeBytes * 2)).address();
            if (ringDataAddress == -1L || ringDataAddress == 0L)
                throw new RuntimeException("mmap data failed: errno="
                        + errno() + " (" + errorDescription(errno()) + ")");

            // Оборачиваем mmap-адреса в сегменты с временем жизни ringbufArena.
            MemorySegment consumerPositionSegment = MemorySegment.ofAddress(consumerPositionAddress)
                    .reinterpret(pageSizeBytes,      ringbufArena, _ -> {});
            MemorySegment producerPositionSegment = MemorySegment.ofAddress(producerPositionAddress)
                    .reinterpret(pageSizeBytes,      ringbufArena, _ -> {});
            MemorySegment ringDataSegment     = MemorySegment.ofAddress(ringDataAddress)
                    .reinterpret(ringbufSizeBytes * 2, ringbufArena, _ -> {});

            long ringbufIndexMask = ringbufSizeBytes - 1L;

            // ── epoll ────────────────────────────────────────────────────────────
            int epollFd = (int) EPOLL_CREATE1.invoke(0);
            if (epollFd < 0) throw new RuntimeException("epoll_create1 failed errno=" + errno());
            try (Arena registrationArena = Arena.ofConfined()) {
                MemorySegment epollEvent = registrationArena.allocate(12, 4);
                // epoll_event: { uint32_t events; union { int fd; uint64_t u64; ... } data; }
                // data начинается со смещения 4 — невыровнено по 8, используем LONG_UNALIGNED_LAYOUT
                epollEvent.set(ValueLayout.JAVA_INT,   0, 0x1);           // EPOLLIN
                epollEvent.set(LONG_UNALIGNED_LAYOUT,      4, ringbufFd); // Поле u64 по смещению 4 не выровнено на 8 байт.
                if ((int) EPOLL_CTL.invoke(epollFd, 1, ringbufFd, epollEvent) < 0)
                    throw new RuntimeException("epoll_ctl failed errno=" + errno());
            }

            try (Arena loopArena = Arena.ofConfined()) {
                MemorySegment epollEvents = loopArena.allocate(12L * 16, 4);

                while (!Thread.currentThread().isInterrupted()) {
                    int readyEventCount = (int) EPOLL_WAIT.invoke(epollFd, epollEvents, 16, 100);
                    if (readyEventCount < 0) { int errorNumber = errno(); if (errorNumber == 4) continue; break; }
                    if (readyEventCount == 0) continue;

                    drainRingbuf(producerPositionSegment, consumerPositionSegment, ringDataSegment, ringbufIndexMask, handler);
                }
            }

            // ── Cleanup ──────────────────────────────────────────────────────────
            // Arena.close() не освобождает mmap-память — делаем munmap явно
            MUNMAP.invoke(MemorySegment.ofAddress(consumerPositionAddress).reinterpret(pageSizeBytes),      pageSizeBytes);
            MUNMAP.invoke(MemorySegment.ofAddress(producerPositionAddress).reinterpret(pageSizeBytes),      pageSizeBytes);
            MUNMAP.invoke(MemorySegment.ofAddress(ringDataAddress).reinterpret(ringbufSizeBytes*2), ringbufSizeBytes * 2);
            CLOSE.invoke(epollFd);
        }
    }

    /**
     * Вычитывает все готовые записи из ringbuf за один вызов.
     * Вынесен отдельно для читаемости и чтобы избежать глубокой вложенности.
     * <p>
     * Позиции producer/consumer представлены u64. Исходная реализация
     * использует побайтовый доступ little-endian, чтобы избежать ограничений
     * выравнивания FFM. Такой доступ сам по себе не гарантирует атомарность
     * и acquire/release-семантику; это отдельный вопрос корректности.
     */
    private static void drainRingbuf(MemorySegment producerPositionSegment,
                                     MemorySegment consumerPositionSegment,
                                     MemorySegment ringDataSegment,
                                     long ringbufIndexMask,
                                     EventHandler handler) {
        while (true) {
            // Побайтовое чтение не требует выравнивания по 8 байтам.
            long producerPosition = readRingbufLong(producerPositionSegment, 0L);
            long consumerPosition = readRingbufLong(consumerPositionSegment, 0L);

            if (consumerPosition >= producerPosition) break; // нечего читать

            long recordOffset = consumerPosition & ringbufIndexMask;

            // Заголовок записи: u32 dataLen (биты 0-29) + флаги (биты 30-31)
            int  recordHeader     = readRingbufInt(ringDataSegment, recordOffset);
            long recordDataLengthBytes = recordHeader & 0x3FFF_FFFFL;

            // Запись ещё не готова — ядро не завершило bpf_ringbuf_submit
            if ((recordHeader & BPF_RINGBUF_BUSY_BIT) != 0) break;

            // Размер слота: 8-байтный заголовок + данные, выровненные вверх до 8
            long recordSizeBytes = 8L + ((recordDataLengthBytes + 7L) & ~7L);

            if ((recordHeader & BPF_RINGBUF_DISCARD_BIT) == 0 && recordDataLengthBytes >= 20) {
                long eventDataOffset    = recordOffset + 8L; // пропускаем заголовок
                long timestampNs    = readRingbufLong(ringDataSegment, eventDataOffset);
                int  packetLengthBytes  = readRingbufInt (ringDataSegment, eventDataOffset + 8);
                int  queueId = readRingbufInt (ringDataSegment, eventDataOffset + 12);
                byte reason  = ringDataSegment.get(ValueLayout.JAVA_BYTE, eventDataOffset + 16);
                handler.onEvent(timestampNs, packetLengthBytes, queueId, reason);
            }

            // Продвигаем consumer — строго побайтово, см. комментарий выше
            writeRingbufLong(consumerPositionSegment, consumerPosition + recordSizeBytes);
        }
    }

    @FunctionalInterface
    public interface EventHandler {
        void onEvent(long timestampNs, int packetLengthBytes, int queueId, byte reason);
    }

    // ── RX loop ───────────────────────────────────────────────────────────────

    /** Обработчик пакета; packetData — срез UMEM, доступный до возврата фрейма. */
    @FunctionalInterface
    public interface PacketHandler {
        void handle(MemorySegment packetData, long packetOffset,
                    int packetLengthBytes, long xdpStartNs, long xdpExitNs,
                    long rxObservedNs, long descriptorReadStartNs);
    }

    private static final int IDLE_SLEEP_MICROS = 50;

    public void rxLoop(PacketHandler packetHandler) {
        long idlePollCount = 0;
        boolean busyPolling = true;

        while (!Thread.currentThread().isInterrupted()) {
            long rxProducerIndex = Integer.toUnsignedLong(
                    (int) INT_VAR_HANDLE.getVolatile(rxRing, mmapOffsets.rxProducerOffset));

            if (rxProducerIndex == rxConsumerIndex) {
                idlePollCount++;
                if (busyPolling && idlePollCount > MAX_IDLE_POLLS_BEFORE_SLEEP) {
                    // трафик иссяк — переходим в экономный режим
                    busyPolling = false;
                }
                Thread.onSpinWait();
                if (!busyPolling) {
                    // После серии пустых опросов поток временно засыпает.
                    LockSupport.parkNanos(IDLE_SLEEP_MICROS * 1_000L);
                }
                continue;
            }

            long rxObservedNs = System.nanoTime();

            // пришли пакеты — возвращаемся в busy режим
            idlePollCount = 0;
            busyPolling = true;

            // обрабатываем весь burst за один проход
            while (rxConsumerIndex != rxProducerIndex) {
                long descriptorReadStartNs = System.nanoTime();

                // Определяем расположение дескриптора в RX ring.
                long rxSlotIndex = rxConsumerIndex & RING_INDEX_MASK;
                long descriptorOffset = mmapOffsets.rxDescriptorsOffset
                        + rxSlotIndex * XDP_DESCRIPTOR_SIZE_BYTES;

                long packetOffset = (long) LONG_VAR_HANDLE.get(rxRing, descriptorOffset);
                int packetLengthBytes = rxRing.get(ValueLayout.JAVA_INT,
                        descriptorOffset + XDP_DESCRIPTOR_LENGTH_OFFSET_BYTES);

                // Читаем временные метки из метаданных XDP.
                long xdpStartNs = 0L;
                long xdpExitNs = 0L;

                if (packetOffset >= XDP_METADATA_SIZE_BYTES) {
                    // Читаем одну u64-метку перед Ethernet-фреймом (native byte order).
                    // Проверка смещения не подтверждает наличие корректных метаданных.
                    long metadataOffset = packetOffset - XDP_METADATA_SIZE_BYTES;

                    xdpStartNs = umem.get(ValueLayout.JAVA_LONG, metadataOffset + XDP_START_OFFSET_BYTES);
                    xdpExitNs = umem.get(LONG_UNALIGNED_LAYOUT, metadataOffset + XDP_EXIT_OFFSET_BYTES);
                }

                packetHandler.handle(umem.asSlice(packetOffset, packetLengthBytes),
                        packetOffset, packetLengthBytes, xdpStartNs, xdpExitNs, rxObservedNs, descriptorReadStartNs);

                // Возвращаем адрес в Fill Ring; публикуем producer после всей партии.
                fillRing.set(ValueLayout.JAVA_LONG,
                        mmapOffsets.fillDescriptorsOffset + (fillProducerIndex & RING_INDEX_MASK) * UMEM_ADDRESS_SIZE_BYTES, packetOffset);

                fillProducerIndex++;
                rxConsumerIndex++;
            }

            // Публикуем позиции колец один раз после обработки партии
            INT_VAR_HANDLE.setVolatile(rxRing,   mmapOffsets.rxConsumerOffset,   (int) rxConsumerIndex);
            INT_VAR_HANDLE.setVolatile(fillRing, mmapOffsets.fillProducerOffset, (int) fillProducerIndex);
        }
    }

    public void close() {
        try {
            MUNMAP.invoke(umem,      (long) UMEM_FRAME_COUNT * UMEM_FRAME_SIZE_BYTES);
            MUNMAP.invoke(fillRing,  fillRing.byteSize());
            MUNMAP.invoke(rxRing,    rxRing.byteSize());
            MUNMAP.invoke(txRing,    txRing.byteSize());
            MUNMAP.invoke(completionRing, completionRing.byteSize());
            CLOSE.invoke(xskFd);
            xskArena.close();
        } catch (Throwable t) { System.err.println("close: " + t); }
    }

    // ── private helpers ───────────────────────────────────────────────────────

    private MemorySegment allocateUmem(long sizeBytes) throws Throwable {
        MemorySegment mappedUmem = (MemorySegment) MMAP.invoke(MemorySegment.NULL, sizeBytes,
                PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0L);
        if (mappedUmem.address() == -1L) throw new RuntimeException("mmap UMEM failed");
        if ((int) MLOCK.invoke(mappedUmem, sizeBytes) != 0) throw new RuntimeException("mlock failed");
        return mappedUmem.reinterpret(sizeBytes);
    }

    private void registerUmem(long umemSizeBytes) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment umemRegistration = arena.allocate(28, 8);
            umemRegistration.set(ValueLayout.JAVA_LONG,  0, umem.address());
            umemRegistration.set(ValueLayout.JAVA_LONG,  8, umemSizeBytes);
            umemRegistration.set(ValueLayout.JAVA_INT,  16, UMEM_FRAME_SIZE_BYTES);
            umemRegistration.set(ValueLayout.JAVA_INT,  20, 0);
            umemRegistration.set(ValueLayout.JAVA_INT,  24, 0);
            int returnCode = (int) SETSOCKOPT.invoke(xskFd, SOL_XDP, XDP_UMEM_REG, umemRegistration, 28);
            if (returnCode < 0) returnCode = (int) SETSOCKOPT.invoke(xskFd, SOL_XDP, XDP_UMEM_REG, umemRegistration, 24);
            if (returnCode < 0) throw new RuntimeException("XDP_UMEM_REG errno=" + errno());
        }
    }

    private void configureRingCapacity(int socketOption) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment ringCapacityValue = arena.allocate(4, 4);
            ringCapacityValue.set(ValueLayout.JAVA_INT, 0, PacketLoggerXsk.RING_CAPACITY);
            int returnCode = (int) SETSOCKOPT.invoke(xskFd, SOL_XDP, socketOption, ringCapacityValue, 4);
            if (returnCode < 0) throw new RuntimeException("ringSize opt=" + socketOption + " errno=" + errno());
        }
    }

    private MmapOffsets readMmapOffsets() throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment offsetsBuffer = arena.allocate(128, 8);
            MemorySegment offsetsLength = arena.allocate(ValueLayout.JAVA_INT);
            offsetsLength.set(ValueLayout.JAVA_INT, 0, 128);
            int returnCode = (int) GETSOCKOPT.invoke(xskFd, SOL_XDP, XDP_MMAP_OFFSETS, offsetsBuffer, offsetsLength);
            if (returnCode < 0) throw new RuntimeException("XDP_MMAP_OFFSETS errno=" + errno());
            int ringOffsetStructSizeBytes = offsetsLength.get(ValueLayout.JAVA_INT, 0) >= 128 ? 32 : 24;
            MmapOffsets offsets = new MmapOffsets();
            offsets.rxProducerOffset   = offsetsBuffer.get(ValueLayout.JAVA_LONG, 0);
            offsets.rxConsumerOffset   = offsetsBuffer.get(ValueLayout.JAVA_LONG, 8);
            offsets.rxDescriptorsOffset       = offsetsBuffer.get(ValueLayout.JAVA_LONG, 16);
            offsets.txDescriptorsOffset       = offsetsBuffer.get(ValueLayout.JAVA_LONG, (long) ringOffsetStructSizeBytes + 16);
            offsets.fillProducerOffset = offsetsBuffer.get(ValueLayout.JAVA_LONG, (long) ringOffsetStructSizeBytes * 2);
            offsets.fillDescriptorsOffset     = offsetsBuffer.get(ValueLayout.JAVA_LONG, (long) ringOffsetStructSizeBytes * 2 + 16);
            offsets.completionDescriptorsOffset    = offsetsBuffer.get(ValueLayout.JAVA_LONG, (long) ringOffsetStructSizeBytes * 3 + 16);
            System.out.printf("MmapOffsets: rx.prod=%d rx.cons=%d rx.desc=%d fill.desc=%d%n",
                    offsets.rxProducerOffset, offsets.rxConsumerOffset, offsets.rxDescriptorsOffset, offsets.fillDescriptorsOffset);
            return offsets;
        }
    }

    private MemorySegment mapRingMemory(long sizeBytes, long mmapOffset) throws Throwable {
        MemorySegment mappedRing = (MemorySegment) MMAP.invoke(MemorySegment.NULL, sizeBytes,
                PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, xskFd, mmapOffset);
        if (mappedRing.address() == -1L) throw new RuntimeException(
                "mmap ring 0x" + Long.toHexString(mmapOffset) + " errno=" + errno());
        return mappedRing.reinterpret(sizeBytes);
    }

    private void prefillUmemFrames() {
        for (int frameIndex = 0; frameIndex < RING_CAPACITY; frameIndex++) {
            fillRing.set(ValueLayout.JAVA_LONG,
                    mmapOffsets.fillDescriptorsOffset + (fillProducerIndex & RING_INDEX_MASK) * UMEM_ADDRESS_SIZE_BYTES, (long) frameIndex * UMEM_FRAME_SIZE_BYTES);
            fillProducerIndex++;
        }
        INT_VAR_HANDLE.setVolatile(fillRing, mmapOffsets.fillProducerOffset, (int) fillProducerIndex);
    }

    private void bindXskSocket(int interfaceIndex, int queueId) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment socketAddress = arena.allocate(16, 4);
            socketAddress.set(ValueLayout.JAVA_SHORT, 0, (short) AF_XDP);
            socketAddress.set(ValueLayout.JAVA_SHORT, 2, (short) 0);
            socketAddress.set(ValueLayout.JAVA_INT,   4, interfaceIndex);
            socketAddress.set(ValueLayout.JAVA_INT,   8, queueId);
            socketAddress.set(ValueLayout.JAVA_INT,  12, 0);
            int returnCode = (int) BIND.invoke(xskFd, socketAddress, 16);
            if (returnCode < 0) throw new RuntimeException(
                    "bind(AF_XDP) errno=" + errno() + " (" + errorDescription(errno()) + ")");
        }
    }

    private void configureBusyPolling() throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            SETSOCKOPT.invoke(xskFd, SOL_SOCKET, SO_PREFER_BUSY_POLL,
                    arena.allocate(ValueLayout.JAVA_INT, 1), 4);
            SETSOCKOPT.invoke(xskFd, SOL_SOCKET, SO_BUSY_POLL_BUDGET,
                    arena.allocate(ValueLayout.JAVA_INT, 64), 4);
        }
    }

    private static void updateXsksMap(int mapFd, int queueId, int xskFd) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment mapKey = arena.allocate(ValueLayout.JAVA_INT);
            mapKey.set(ValueLayout.JAVA_INT, 0, queueId);
            MemorySegment mapValue = arena.allocate(ValueLayout.JAVA_INT);
            mapValue.set(ValueLayout.JAVA_INT, 0, xskFd);
            MemorySegment bpfAttributes = arena.allocate(32, 8);
            bpfAttributes.fill((byte) 0);
            bpfAttributes.set(ValueLayout.JAVA_INT,  0,  mapFd);
            bpfAttributes.set(ValueLayout.JAVA_LONG, 8,  mapKey.address());
            bpfAttributes.set(ValueLayout.JAVA_LONG, 16, mapValue.address());
            bpfAttributes.set(ValueLayout.JAVA_LONG, 24, BPF_ANY);
            long returnCode = (long) SYSCALL.invoke((long) SYS_BPF, BPF_MAP_UPDATE_ELEM, bpfAttributes, 32);
            if (returnCode < 0) throw new RuntimeException(
                    "bpf_map_update_elem errno=" + errno() + " (" + errorDescription(errno()) + ")");
            System.out.println("XSKMAP: queue=" + queueId + " → xskFd=" + xskFd);
        }
    }

    // ── main ──────────────────────────────────────────────────────────────────

    public static void main(String[] args) throws Throwable {
        System.out.println("NUM_CPUS=" + NUM_CPUS);

        String interfaceName = args.length > 0 ? args[0] : null;
        NetworkInterface networkInterface = interfaceName != null
                ? NetworkInterface.getByName(interfaceName)
                : NetworkInterface.networkInterfaces()
                .filter(candidateInterface -> { try { return candidateInterface.isUp() && !candidateInterface.isLoopback(); }
                catch (SocketException e) { return false; } })
                .findFirst().orElse(null);
        if (networkInterface == null) throw new RuntimeException("Interface not found");

        System.out.println("Interface: " + networkInterface.getName() + " (index=" + networkInterface.getIndex() + ")");
        System.out.printf("""
                Убедитесь что XDP-программа загружена:
                  clang -O2 -target bpf -c xsk_logger.c -o xsk_logger.o
                  sudo ip link set %s xdp obj xsk_logger.o sec xdp
                Затем введите ID карт из: sudo bpftool map show
                %n""", networkInterface.getName());

        Scanner scanner = new Scanner(System.in);
        System.out.print("xsks_map     id: ");
        int xsksMapId  = scanner.nextInt();
        System.out.print("cnt_total    id: ");
        int totalCounterMapId  = scanner.nextInt();
        System.out.print("cnt_stack    id: ");
        int stackCounterMapId  = scanner.nextInt();
        System.out.print("cnt_xsk      id: ");
        int xskCounterMapId = scanner.nextInt();
        System.out.print("cnt_drop     id: ");
        int dropCounterMapId  = scanner.nextInt();
        System.out.print("cnt_xsk_miss id: ");
        int xskMissCounterMapId  = scanner.nextInt();
        System.out.print("events       id: ");
        int eventsMapId  = scanner.nextInt();
        scanner.close();

        int xsksMapFd  = mapFdById(xsksMapId);
        int totalCounterMapFd  = mapFdById(totalCounterMapId);
        int stackCounterMapFd  = mapFdById(stackCounterMapId);
        int xskCounterMapFd = mapFdById(xskCounterMapId);
        int dropCounterMapFd  = mapFdById(dropCounterMapId);
        int xskMissCounterMapFd  = mapFdById(xskMissCounterMapId);
        int eventsMapFd  = mapFdById(eventsMapId);

        PacketLoggerXsk packetLogger = new PacketLoggerXsk(networkInterface.getIndex(), 0, xsksMapFd);

        // Счётчик пакетов, общий для потоков приёма и статистики.
        LongAdder receivedPacketCount = new LongAdder();

        // ── Поток статистики из BPF PERCPU_ARRAY ──────────────────────────────
        Thread statsThread = Thread.ofPlatform().name("stats").start(() -> {
            long previousTotalCount = 0;
            long previousStackCount = 0;
            long previousXskCount = 0;
            while (!Thread.currentThread().isInterrupted()) {
                try {
                    long totalCount  = readPercpuCounter(totalCounterMapFd);
                    long stackCount  = readPercpuCounter(stackCounterMapFd);
                    long xskCount = readPercpuCounter(xskCounterMapFd);
                    long dropCount  = readPercpuCounter(dropCounterMapFd);
                    long xskMissCount  = readPercpuCounter(xskMissCounterMapFd);
                    System.out.printf(
                            "total=%-8d Δ%-5d | stack≤512=%-8d Δ%-5d | " +
                                    "→xsk=%-8d Δ%-5d | drop=%-6d | miss=%-5d | xsk_rx=%-8d%n",
                            totalCount,  totalCount  - previousTotalCount,
                            stackCount,  stackCount  - previousStackCount,
                            xskCount, xskCount - previousXskCount,
                            dropCount, xskMissCount, receivedPacketCount.sum());
                    previousTotalCount = totalCount;
                    previousStackCount = stackCount;
                    previousXskCount = xskCount;
                } catch (Throwable t) { System.err.println("stats: " + t); }
                try { Thread.sleep(1000); } catch (InterruptedException e) { break; }
            }
        });

        // ── Поток чтения RingBuf аномалий ─────────────────────────────────────
        // Отдельный поток читает BPF RingBuf, не обращаясь к RX ring AF_XDP.
        Thread ringbufReaderThread = Thread.ofPlatform().name("ringbuf-reader").start(() -> {
            try {
                long ringbufSizeBytes = 256 * 1024L; // должно совпадать с max_entries в C
                ringbufReaderLoop(eventsMapFd, ringbufSizeBytes, (timestampNs, packetLengthBytes, queueId, reason) -> {
                    String reasonDescription = reason == 0 ? "DROP_LARGE" : "XSK_MISS";
                    // Выводим монотонную метку в наносекундах без преобразования в календарное время.
                    System.out.printf("[ANOMALY] %s ts=%d len=%d queue=%d%n",
                            reasonDescription, timestampNs, packetLengthBytes, queueId);
                });
            } catch (Throwable t) {
                if (!Thread.currentThread().isInterrupted()) {
                    System.err.println("ringbuf-reader error: " + t);
                    t.printStackTrace(System.err);
                }
            }
        });

        // ── AF_XDP RX loop ────────────────────────────────────────────────────
        LongAdder acceptedLatencyCount = new LongAdder(); // количество измерений, прошедших фильтр

        LongAdder xdpDurationSumNs = new LongAdder();
        LongAdder deliveryLatencySumNs = new LongAdder();
        LongAdder totalLatencySumNs = new LongAdder(); // сумма задержек нс

        Thread rxThread = Thread.ofPlatform().name("xdp-rx").start(() ->
                packetLogger.rxLoop((_, _, _, xdpStartNs, xdpExitNs, rxObservedNs, descriptorReadStartNs) -> {
                    receivedPacketCount.increment();

                    if (xdpStartNs > 0L && xdpExitNs >= xdpStartNs) {
                        long javaTimestampNs = System.nanoTime();

                        // Время выполнения XDP-программы между метками.
                        long xdpDurationNs = xdpExitNs - xdpStartNs;

                        // Задержка от конечной метки XDP до Java-метки.
                        long deliveryLatencyNs = javaTimestampNs - xdpExitNs;

                        // Доставка и ожидание обнаружения пакетов
                        long deliveryToObservationNs =
                                rxObservedNs - xdpExitNs;

                        // Ожидание обработки внутри партии
                        long batchWaitingNs =
                                descriptorReadStartNs - rxObservedNs;

                        // Чтение дескриптора, метаданных и вызов обработчика
                        long javaReadDurationNs =
                                javaTimestampNs - descriptorReadStartNs;

                        // Задержка от начала XDP до Java-метки.
                        long totalLatencyNs = javaTimestampNs - xdpStartNs;

                        // Исходный фильтр измерений, не критерий достоверности метки.
                        if (deliveryLatencyNs >= 0L) {

                            xdpDurationSumNs.add(xdpDurationNs);
                            deliveryLatencySumNs.add(deliveryLatencyNs);
                            totalLatencySumNs.add(totalLatencyNs);

                            acceptedLatencyCount.increment();
                        }
                    }

                    // Каждый 1000-й пакет — печатаем статистику latency
                    if (receivedPacketCount.sum() % LATENCY_REPORT_INTERVAL_PACKETS == 0
                            && acceptedLatencyCount.sum() > 0) {

                        long sampleCount = acceptedLatencyCount.sum();

                        double averageXdpDurationNs = (double) xdpDurationSumNs.sum() / sampleCount;
                        double averageDeliveryLatencyNs = (double) deliveryLatencySumNs.sum() / sampleCount;
                        double averageTotalLatencyNs = (double) totalLatencySumNs.sum() / sampleCount;

                        System.out.printf(
                                "[xsk] #%-8d | " +
                                        "XDP execution: %.2f нс (%.3f мкс) | " +
                                        "Delivery latency: %.2f нс (%.3f мкс) | " +
                                        "Total latency: %.2f нс (%.3f мкс) | " +
                                        "Принято измерений: %d%n",
                                receivedPacketCount.sum(),
                                averageXdpDurationNs,
                                averageXdpDurationNs / 1000.0,
                                averageDeliveryLatencyNs,
                                averageDeliveryLatencyNs / 1000.0,
                                averageTotalLatencyNs,
                                averageTotalLatencyNs / 1000.0,
                                sampleCount
                        );
                    }
                })
        );

        System.out.println("Running. Ctrl+C to stop.");
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            rxThread.interrupt();
            statsThread.interrupt();
            ringbufReaderThread.interrupt();
            packetLogger.close();

            System.out.printf("%nИтого пакетов XSK: %d%n", receivedPacketCount.sum());

            // ── Итоговая статистика задержки ───────────────────────────
            long sampleCount = acceptedLatencyCount.sum();
            if (sampleCount > 0) {

                double averageXdpDurationNs =
                        (double) xdpDurationSumNs.sum() / sampleCount;

                double averageDeliveryLatencyNs =
                        (double) deliveryLatencySumNs.sum() / sampleCount;

                double averageTotalLatencyNs =
                        (double) totalLatencySumNs.sum() / sampleCount;

                System.out.printf("""
                        XDP execution: %.1f нс (%.3f мкс)
                        Delivery latency: %.1f нс (%.3f мкс)
                        Total latency: %.1f нс (%.3f мкс)
                        Samples: %d
                        %n""",
                        averageXdpDurationNs,
                        averageXdpDurationNs / 1000.0,
                        averageDeliveryLatencyNs,
                        averageDeliveryLatencyNs / 1000.0,
                        averageTotalLatencyNs,
                        averageTotalLatencyNs / 1000.0,
                        sampleCount
                );
                // Исходная подпись неточна: разность включает все отклонённые измерения.
                System.out.printf(
                        "Пакетов без метки (adjust_meta не сработал): %d%n",
                        receivedPacketCount.sum() - sampleCount);
            } else {
                System.out.println("Временны́е метки не получены — " +
                        "проверьте что NIC поддерживает XDP_UMEM_UNALIGNED_CHUNK_FLAG " +
                        "или пересоберите с xsk_logger_ts.o");
            }
        }));
        rxThread.join();
    }
}
