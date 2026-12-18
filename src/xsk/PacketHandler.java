package xsk;

import java.lang.foreign.MemorySegment;

@FunctionalInterface
public interface PacketHandler {

    void handle(
            MemorySegment packetData,
            long packetOffset,
            int packetLengthBytes,
            long xdpStartNs,
            long xdpExitNs,
            long rxObservedNs,
            long descriptorReadStartNs
    );
}