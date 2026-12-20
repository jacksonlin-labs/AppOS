package com.jacksonlin.labs.appos.adb;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/** Owns an already connected duplex transport. No Android or socket dependencies. */
public final class AdbConnection implements Closeable {
    public static final int VERSION = 0x01000001, MAX_DATA = 1024 * 1024;
    /**
     * How long an OPEN may go unanswered: the same deadline the callers give the CNXN handshake
     * (InstallJob.CNXN_MS, 20 s). adbd answers an OPEN as soon as the service exists, so a longer
     * silence means a stuck peer; the caller gets an IOException instead of waiting forever.
     */
    public static final long OPEN_MS = 20_000;
    static final byte[] EMPTY = new byte[0];
    private final InputStream input;
    private final OutputStream output;
    private final Object sendLock = new Object();
    private final Map<Integer, AdbStream> streams = new HashMap<Integer, AdbStream>();
    private IOException failure;
    private int nextId = 1;
    private final int peerMaxData;

    /** Performs CNXN synchronously, then starts the sole transport reader. */
    public static AdbConnection connect(InputStream input, OutputStream output) throws IOException {
        return new AdbConnection(input, output);
    }

    private AdbConnection(InputStream input, OutputStream output) throws IOException {
        this.input = input;
        this.output = output;
        int maximum;
        try {
            new AdbMessage(AdbMessage.CNXN, VERSION, MAX_DATA,
                    "host::features=shell_v2,cmd\0".getBytes(StandardCharsets.UTF_8)).write(output);
            AdbMessage reply = AdbMessage.read(input, MAX_DATA);
            rejectUnsupported(reply);
            if (reply.command != AdbMessage.CNXN || (reply.arg0 & 0xffffffffL) < VERSION
                    || reply.arg1 <= 0) throw new IOException("invalid adb CNXN response");
            maximum = reply.arg1;
        } catch (IOException error) {
            closeTransport();
            throw error;
        }
        peerMaxData = maximum;
        Thread reader = new Thread(new Runnable() {
            @Override public void run() { readLoop(); }
        }, "appos-adb-reader");
        reader.setDaemon(true);
        reader.start();
    }

    public int peerMaxData() { return peerMaxData; }
    public int maxData() { return Math.min(MAX_DATA, peerMaxData); }

    public AdbStream open(String service) throws IOException { return open(service, OPEN_MS); }

    /** Opens a service, waiting at most {@code timeoutMs} for adbd's answer. */
    public AdbStream open(String service, long timeoutMs) throws IOException {
        if (timeoutMs <= 0) throw new IllegalArgumentException("adb OPEN timeout must be positive");
        if (service.indexOf('\0') >= 0) throw new IllegalArgumentException("NUL in adb service");
        byte[] name = (service + "\0").getBytes(StandardCharsets.UTF_8);
        if (name.length > maxData()) throw new IOException("adb service exceeds maxdata");
        AdbStream stream;
        synchronized (this) {
            checkAlive();
            if (nextId == 0) throw new IOException("adb local ids exhausted");
            stream = new AdbStream(this, nextId++);
            streams.put(stream.localId, stream);
        }
        send(AdbMessage.OPEN, stream.localId, 0, name);
        try {
            stream.awaitOpen(timeoutMs);
            return stream;
        } catch (IOException error) {
            // A dead transport throws its one failure from both; Throwable refuses self-suppression.
            try { stream.close(); }
            catch (IOException closeError) { if (closeError != error) error.addSuppressed(closeError); }
            throw error;
        }
    }

    public ShellResult shell(String command) throws IOException {
        try (AdbStream stream = open("shell,v2,raw:" + command)) {
            return ShellResult.read(stream);
        }
    }

    public SyncClient sync() throws IOException { return new SyncClient(open("sync:")); }

    private synchronized void checkAlive() throws IOException {
        if (failure != null) throw failure;
    }

    void send(int command, int local, int remote, byte[] data) throws IOException {
        try {
            synchronized (sendLock) {
                checkAlive();
                new AdbMessage(command, local, remote, data).write(output);
            }
        } catch (IOException error) {
            fail(error);
            throw error;
        }
    }

    synchronized void forget(int id) { streams.remove(id); }

    private static void rejectUnsupported(AdbMessage message) throws IOException {
        if (message.command == AdbMessage.AUTH)
            throw new IOException("镜像要求认证，不是预期的镜像 (adb AUTH)");
        if (message.command == AdbMessage.STLS) throw new IOException("unexpected adb STLS; TLS is unsupported");
    }

    private void readLoop() {
        try {
            while (true) {
                AdbMessage message = AdbMessage.read(input, MAX_DATA);
                rejectUnsupported(message);
                if (message.command != AdbMessage.OKAY && message.command != AdbMessage.WRTE
                        && message.command != AdbMessage.CLSE) throw new IOException("unexpected adb command");
                AdbStream stream;
                synchronized (this) { stream = streams.get(message.arg1); }
                if (stream != null) stream.receive(message);
                else if (message.command != AdbMessage.CLSE)
                    send(AdbMessage.CLSE, 0, message.arg0, EMPTY);
            }
        } catch (IOException error) {
            fail(error);
        }
    }

    private void fail(IOException error) {
        AdbStream[] waiting;
        synchronized (this) {
            if (failure != null) return;
            failure = error;
            waiting = streams.values().toArray(new AdbStream[streams.size()]);
            streams.clear();
        }
        for (AdbStream stream : waiting) stream.fail(error);
        closeTransport();
    }

    private void closeTransport() {
        try { input.close(); } catch (IOException ignored) { }
        try { output.close(); } catch (IOException ignored) { }
    }

    @Override public void close() { fail(new IOException("adb connection closed")); }
}
