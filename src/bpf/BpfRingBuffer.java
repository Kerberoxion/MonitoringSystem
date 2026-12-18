package bpf;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import static linux.LinuxNative.*;
import static linux.LinuxConstants.*;

public final class BpfRingBuffer {

    private static final long BPF_RINGBUF_BUSY_BIT    = 1L << 31;
    private static final long BPF_RINGBUF_DISCARD_BIT = 1L << 30;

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

        void onEvent(
                long timestampNs,
                int packetLengthBytes,
                int queueId,
                byte reason
        );
    }
}
