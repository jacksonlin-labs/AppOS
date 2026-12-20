package com.jacksonlin.labs.appos.adb;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/** Legacy sync protocol over one adb stream. Operations on a client are serialized. */
public final class SyncClient implements Closeable {
    private static final int STAT = AdbMessage.command("STAT"), SEND = AdbMessage.command("SEND"),
            DATA = AdbMessage.command("DATA"), DONE = AdbMessage.command("DONE"),
            OKAY = AdbMessage.command("OKAY"), FAIL = AdbMessage.command("FAIL"),
            QUIT = AdbMessage.command("QUIT");
    private final AdbStream stream;
    private boolean closed;

    SyncClient(AdbStream stream) { this.stream = stream; }

    public static final class Stat {
        public final long mode, size, mtime;
        private Stat(int mode, int size, int mtime) {
            this.mode = mode & 0xffffffffL;
            this.size = size & 0xffffffffL;
            this.mtime = mtime & 0xffffffffL;
        }
    }

    private void header(int id, int value) throws IOException {
        if (closed) throw new IOException("sync client closed");
        byte[] data = new byte[8];
        AdbMessage.putInt(data, 0, id);
        AdbMessage.putInt(data, 4, value);
        stream.write(data);
    }

    private void request(int id, byte[] data) throws IOException {
        header(id, data.length);
        stream.write(data);
    }

    private static byte[] path(String value) {
        if (value.indexOf('\0') >= 0) throw new IllegalArgumentException("NUL in sync path");
        return value.getBytes(StandardCharsets.UTF_8);
    }

    private byte[] replyHeader() throws IOException {
        byte[] data = new byte[8];
        AdbMessage.readFully(stream, data);
        if (AdbMessage.littleInt(data, 0) == FAIL) {
            int length = AdbMessage.littleInt(data, 4);
            if (length < 0 || length > AdbConnection.MAX_DATA) throw new IOException("invalid sync FAIL length");
            byte[] reason = new byte[length];
            AdbMessage.readFully(stream, reason);
            throw new IOException("sync FAIL: " + new String(reason, StandardCharsets.UTF_8));
        }
        return data;
    }

    public synchronized Stat stat(String remotePath) throws IOException {
        request(STAT, path(remotePath));
        byte[] reply = replyHeader();
        if (AdbMessage.littleInt(reply, 0) != STAT) throw new IOException("expected sync STAT");
        byte[] remaining = new byte[8];
        AdbMessage.readFully(stream, remaining);
        return new Stat(AdbMessage.littleInt(reply, 4), AdbMessage.littleInt(remaining, 0),
                AdbMessage.littleInt(remaining, 4));
    }

    /** Does not close the caller's input. DONE carries mtime's uint32 bit pattern. */
    public synchronized void push(InputStream data, String remotePath, int mode, int mtime) throws IOException {
        request(SEND, path(remotePath + "," + (mode & 0xffffffffL)));
        byte[] buffer = new byte[64 * 1024];
        int count;
        while ((count = data.read(buffer)) != -1) {
            if (count == 0) {
                int next = data.read();
                if (next < 0) break;
                buffer[0] = (byte) next;
                count = 1;
            }
            header(DATA, count);
            stream.write(buffer, 0, count);
        }
        header(DONE, mtime);
        byte[] reply = replyHeader();
        if (AdbMessage.littleInt(reply, 0) != OKAY || AdbMessage.littleInt(reply, 4) != 0)
            throw new IOException("expected sync OKAY with length zero");
    }

    @Override public synchronized void close() throws IOException {
        if (closed) return;
        try { header(QUIT, 0); }
        finally {
            closed = true;
            stream.close();
        }
    }
}
