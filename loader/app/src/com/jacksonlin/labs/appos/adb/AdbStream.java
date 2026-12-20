package com.jacksonlin.labs.appos.adb;

import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

/** Multiplexed byte stream. Each write waits for every fragment's transport OKAY. */
public final class AdbStream extends InputStream {
    final int localId;
    private final AdbConnection connection;
    private final Object writeLock = new Object();
    private final ArrayDeque<byte[]> incoming = new ArrayDeque<byte[]>();
    private int remoteId, offset;
    private boolean opened, closed, awaitingOkay;
    private IOException failure;

    AdbStream(AdbConnection connection, int localId) {
        this.connection = connection;
        this.localId = localId;
    }

    private void awaitChange() throws IOException { awaitChange(0); }

    /** Waits for a state change, at most {@code millis} (0 = no limit). */
    private void awaitChange(long millis) throws IOException {
        try { wait(millis); }
        catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("interrupted waiting for adb stream");
        }
    }

    private void checkFailure() throws IOException { if (failure != null) throw failure; }

    /**
     * Waits for the OPEN's OKAY. A refusal (CLSE), a dead transport or {@code timeoutMs} without an
     * answer all end in an IOException; nothing here waits unbounded.
     */
    synchronized void awaitOpen(long timeoutMs) throws IOException {
        if (timeoutMs <= 0) throw new IllegalArgumentException("adb OPEN timeout must be positive");
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        while (!opened && !closed && failure == null) {
            long left = deadline - System.nanoTime();
            if (left <= 0) throw new IOException("adb OPEN not answered in " + timeoutMs + " ms");
            awaitChange(Math.max(1, TimeUnit.NANOSECONDS.toMillis(left)));
        }
        checkFailure();
        if (!opened) throw new IOException("adb service rejected");
    }

    void receive(AdbMessage message) throws IOException {
        boolean acknowledge = false, closeReply = false, lateOpen = false;
        int remote;
        synchronized (this) {
            if (opened && message.arg0 != remoteId) throw new IOException("adb remote id mismatch");
            if (message.command == AdbMessage.OKAY) {
                if (!opened) {
                    if (message.arg0 == 0) throw new IOException("zero adb remote id");
                    remoteId = message.arg0;
                    opened = true;
                    // The opener gave up (timeout, interrupt) after the reader found this stream:
                    // close adbd's side, as the reader does for an OKAY to a stream it no longer has.
                    lateOpen = closed;
                } else {
                    if (!awaitingOkay) throw new IOException("unsolicited adb OKAY");
                    awaitingOkay = false;
                }
            } else if (message.command == AdbMessage.WRTE) {
                if (!opened) throw new IOException("adb WRTE before OPEN acknowledgement");
                if (!closed && message.data.length != 0) incoming.add(message.data);
                acknowledge = !closed;
            } else {
                closeReply = opened && !closed;
                closed = true;
            }
            remote = remoteId;
            notifyAll();
        }
        // Never hold a stream monitor during transport I/O or connection callbacks.
        if (acknowledge) connection.send(AdbMessage.OKAY, localId, remote, AdbConnection.EMPTY);
        if (lateOpen) connection.send(AdbMessage.CLSE, localId, remote, AdbConnection.EMPTY);
        if (message.command == AdbMessage.CLSE) {
            connection.forget(localId);
            if (closeReply) connection.send(AdbMessage.CLSE, localId, remote, AdbConnection.EMPTY);
        }
    }

    synchronized void fail(IOException error) {
        failure = error;
        notifyAll();
    }

    public void write(byte[] data) throws IOException { write(data, 0, data.length); }

    public void write(byte[] data, int start, int length) throws IOException {
        if (start < 0 || length < 0 || start > data.length - length) throw new IndexOutOfBoundsException();
        synchronized (writeLock) {
            int end = start + length;
            while (start < end) {
                int count = Math.min(end - start, connection.maxData()), remote;
                synchronized (this) {
                    // An interrupted previous writer may still have a WRTE in flight.
                    while (awaitingOkay && !closed && failure == null) awaitChange();
                    checkFailure();
                    if (closed || !opened) throw new IOException("adb stream closed");
                    awaitingOkay = true;
                    remote = remoteId;
                }
                connection.send(AdbMessage.WRTE, localId, remote, Arrays.copyOfRange(data, start, start + count));
                synchronized (this) {
                    while (awaitingOkay && !closed && failure == null) awaitChange();
                    checkFailure();
                    if (awaitingOkay) throw new IOException("adb stream closed before OKAY");
                }
                start += count;
            }
        }
    }

    @Override public int read() throws IOException {
        byte[] one = new byte[1];
        return read(one, 0, 1) == -1 ? -1 : one[0] & 255;
    }

    @Override public synchronized int read(byte[] data, int start, int length) throws IOException {
        if (start < 0 || length < 0 || start > data.length - length) throw new IndexOutOfBoundsException();
        if (length == 0) return 0;
        while (incoming.isEmpty() && !closed && failure == null) awaitChange();
        checkFailure();
        if (incoming.isEmpty()) return -1;
        byte[] chunk = incoming.peek();
        int count = Math.min(length, chunk.length - offset);
        System.arraycopy(chunk, offset, data, start, count);
        offset += count;
        if (offset == chunk.length) { incoming.remove(); offset = 0; }
        return count;
    }

    @Override public void close() throws IOException {
        int remote;
        synchronized (this) {
            if (closed) return;
            closed = true;
            remote = remoteId;
            incoming.clear();
            notifyAll();
        }
        connection.forget(localId);
        if (remote != 0) connection.send(AdbMessage.CLSE, localId, remote, AdbConnection.EMPTY);
    }
}
