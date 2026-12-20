package com.jacksonlin.labs.appos.adb;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/** A 24-byte little-endian adb transport header followed by its payload. */
public final class AdbMessage {
    public static final int CNXN = command("CNXN"), AUTH = command("AUTH"),
            STLS = command("STLS"), OPEN = command("OPEN"), OKAY = command("OKAY"),
            WRTE = command("WRTE"), CLSE = command("CLSE");
    public final int command, arg0, arg1;
    public final byte[] data;

    public AdbMessage(int command, int arg0, int arg1, byte[] data) {
        this.command = command;
        this.arg0 = arg0;
        this.arg1 = arg1;
        this.data = data.clone();
    }

    public static int command(String value) {
        if (value.length() != 4) throw new IllegalArgumentException("four-byte command required");
        return value.charAt(0) | value.charAt(1) << 8 | value.charAt(2) << 16 | value.charAt(3) << 24;
    }

    public static int littleInt(byte[] data, int offset) {
        return (data[offset] & 255) | (data[offset + 1] & 255) << 8
                | (data[offset + 2] & 255) << 16 | (data[offset + 3] & 255) << 24;
    }

    public static void putInt(byte[] data, int offset, int value) {
        for (int i = 0; i < 4; i++) data[offset + i] = (byte) (value >>> (i * 8));
    }

    public static void readFully(InputStream input, byte[] data) throws IOException {
        int offset = 0;
        while (offset < data.length) {
            int count = input.read(data, offset, data.length - offset);
            if (count < 0) throw new EOFException("adb peer disconnected");
            if (count == 0) {
                int next = input.read();
                if (next < 0) throw new EOFException("adb peer disconnected");
                data[offset++] = (byte) next;
            } else offset += count;
        }
    }

    public static AdbMessage read(InputStream input, int maxPayload) throws IOException {
        byte[] header = new byte[24];
        readFully(input, header);
        int command = littleInt(header, 0), length = littleInt(header, 12);
        if (littleInt(header, 20) != ~command) throw new IOException("invalid adb magic");
        if (length < 0 || length > maxPayload) throw new IOException("invalid adb payload length: " + (length & 0xffffffffL));
        byte[] data = new byte[length];
        readFully(input, data);
        // Version 0x01000001 deliberately skips checksum validation.
        return new AdbMessage(command, littleInt(header, 4), littleInt(header, 8), data);
    }

    public void write(OutputStream output) throws IOException {
        byte[] header = new byte[24];
        putInt(header, 0, command);
        putInt(header, 4, arg0);
        putInt(header, 8, arg1);
        putInt(header, 12, data.length);
        int checksum = 0;
        for (byte value : data) checksum += value & 255;
        putInt(header, 16, checksum);
        putInt(header, 20, ~command);
        output.write(header);
        output.write(data);
        output.flush();
    }
}
