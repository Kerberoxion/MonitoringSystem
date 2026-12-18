package linux;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;

public final class LinuxNative {

    private static final Linker NATIVE_LINKER =
            Linker.nativeLinker();

    private static final SymbolLookup NATIVE_SYMBOL_LOOKUP =
            NATIVE_LINKER.defaultLookup();

    public static final MethodHandle SOCKET     = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("socket").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
    public static final MethodHandle CLOSE      = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("close").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
    public static final MethodHandle SETSOCKOPT = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("setsockopt").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
    public static final MethodHandle GETSOCKOPT = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("getsockopt").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
    public static final MethodHandle MMAP       = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("mmap").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
    public static final MethodHandle MUNMAP     = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("munmap").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));
    public static final MethodHandle BIND       = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("bind").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
    public static final MethodHandle SYSCALL    = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("syscall").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
    public static final MethodHandle MLOCK      = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("mlock").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));
    private static final MethodHandle ERRNO_LOC  = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("__errno_location").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.ADDRESS));
    private static final MethodHandle STRERROR   = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("strerror").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_INT));

    // epoll для ringbuf чтения
    public static final MethodHandle EPOLL_CREATE1 = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("epoll_create1").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
    public static final MethodHandle EPOLL_CTL     = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("epoll_ctl").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
    public static final MethodHandle EPOLL_WAIT    = NATIVE_LINKER.downcallHandle(NATIVE_SYMBOL_LOOKUP.find("epoll_wait").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                    ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));

    public static int errno() {
        try { return ((MemorySegment) ERRNO_LOC.invoke()).reinterpret(4).get(ValueLayout.JAVA_INT, 0); }
        catch (Throwable t) { return -1; }
    }
    public static String errorDescription(int errorNumber) {
        try { return ((MemorySegment) STRERROR.invoke(errorNumber)).reinterpret(256).getString(0); }
        catch (Throwable t) { return "?"; }
    }
}
