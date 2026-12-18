package bpf;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.file.Files;
import java.nio.file.Path;

import static linux.LinuxNative.*;

public final class BpfMaps {

    private static final int SYS_BPF = 321;

    private static final int BPF_MAP_LOOKUP_ELEM = 1;
    private static final int BPF_MAP_UPDATE_ELEM = 2;
    private static final int BPF_MAP_GET_FD_BY_ID = 14;

    private static final long BPF_ANY = 0L;
    private static final int NUM_CPUS =
            readNumCpus();

    private static int readNumCpus() {
        try {
            String cpuRanges = Files.readString(
                    Path.of("/sys/devices/system/cpu/possible")
            ).trim();

            int cpuCount = 0;

            for (String range : cpuRanges.split(",")) {
                String[] bounds = range.split("-");

                cpuCount += bounds.length == 1
                        ? 1
                        : Integer.parseInt(bounds[1])
                        - Integer.parseInt(bounds[0]) + 1;
            }

            if (cpuCount <= 0) {
                throw new IllegalStateException(
                        "Invalid possible CPU count"
                );
            }

            return cpuCount;

        } catch (IOException | NumberFormatException e) {
            throw new IllegalStateException(
                    "Failed to determine possible CPU count", e
            );
        }
    }

    public static int getNumCpus() {
        return NUM_CPUS;
    }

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

    public static void updateXsksMap(int mapFd, int queueId, int xskFd) throws Throwable {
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
}
