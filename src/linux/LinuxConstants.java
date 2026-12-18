package linux;

import java.lang.foreign.ValueLayout;

public final class LinuxConstants {

    private LinuxConstants() {
    }

    // Memory protection
    public static final int PROT_READ = 0x01;
    public static final int PROT_WRITE = 0x02;

    // Memory mapping
    public static final int MAP_SHARED = 0x01;
    public static final int MAP_PRIVATE = 0x02;
    public static final int MAP_ANONYMOUS = 0x20;
    public static final int MAP_POPULATE = 0x08000;

    // epoll
    public static final int EPOLLIN = 0x01;
    public static final int EPOLL_CTL_ADD = 1;

    // Error codes
    public static final int EINTR = 4;

    // Memory layouts
    public static final ValueLayout.OfLong LONG_UNALIGNED_LAYOUT =
            ValueLayout.JAVA_LONG.withByteAlignment(1);
}