package xsk;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.VarHandle;
import java.util.concurrent.locks.LockSupport;
import bpf.BpfMaps;

import static linux.LinuxConstants.LONG_UNALIGNED_LAYOUT;
import static linux.LinuxNative.*;

public class PacketLoggerXsk implements AutoCloseable {

    // Константы AF_XDP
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

    // ── MmapOffsets ───────────────────────────────────────────────────────────
    /** Байтовые смещения полей кольцевых очередей относительно начала mmap. */
    private static class MmapOffsets {
        long rxProducerOffset, rxConsumerOffset, rxDescriptorsOffset;
        long txDescriptorsOffset;
        long fillProducerOffset, fillDescriptorsOffset;
        long completionDescriptorsOffset;
    }

    private final Arena xskArena;
    private final MemorySegment umem;
    private final int xskFd;
    private final MemorySegment fillRing, rxRing, txRing, completionRing;
    // Локальные позиции очередей; не путать со смещениями полей в mmapOffsets.
    private long rxConsumerIndex = 0;
    private long fillProducerIndex = 0;
    private final MmapOffsets mmapOffsets;

    // Конструктор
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
        BpfMaps.updateXsksMap(xsksMapFd, queueId, xskFd);
        System.out.printf("XSK ready: ifIndex=%d queue=%d%n", interfaceIndex, queueId);
    }

    private static final int IDLE_SLEEP_MICROS = 50;
    private static final VarHandle INT_VAR_HANDLE  = ValueLayout.JAVA_INT.varHandle();
    private static final VarHandle LONG_VAR_HANDLE = ValueLayout.JAVA_LONG.varHandle();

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
                    // Две u64-метки перед Ethernet-фреймом (native byte order).
                    // Проверка смещения не подтверждает наличие корректных метаданных.
                    long metadataOffset = packetOffset - XDP_METADATA_SIZE_BYTES;

                    xdpStartNs = umem.get(LONG_UNALIGNED_LAYOUT, metadataOffset + XDP_START_OFFSET_BYTES);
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

    @Override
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
}
