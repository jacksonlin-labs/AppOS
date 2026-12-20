package com.jacksonlin.labs.appos.adb;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;

/** Buffered shell,v2,raw result; intended for bounded command output. */
public final class ShellResult {
    public final byte[] stdout, stderr;
    public final int exitCode;

    private ShellResult(byte[] stdout, byte[] stderr, int exitCode) {
        this.stdout = stdout;
        this.stderr = stderr;
        this.exitCode = exitCode;
    }

    public static ShellResult read(InputStream input) throws IOException {
        ByteArrayOutputStream stdout = new ByteArrayOutputStream(), stderr = new ByteArrayOutputStream();
        byte[] header = new byte[5], buffer = new byte[8192];
        while (true) {
            AdbMessage.readFully(input, header);
            int id = header[0] & 255, length = AdbMessage.littleInt(header, 1);
            if (length < 0) throw new IOException("shell v2 frame too large");
            if (id == 3) {
                if (length != 1) throw new IOException("invalid shell v2 exit frame");
                int exit = input.read();
                if (exit < 0) throw new IOException("missing shell v2 exit code");
                return new ShellResult(stdout.toByteArray(), stderr.toByteArray(), exit);
            }
            if (id != 1 && id != 2) throw new IOException("unexpected shell v2 channel: " + id);
            ByteArrayOutputStream target = id == 1 ? stdout : stderr;
            while (length > 0) {
                int count = input.read(buffer, 0, Math.min(length, buffer.length));
                if (count < 0) throw new IOException("truncated shell v2 frame");
                if (count == 0) continue;
                target.write(buffer, 0, count);
                length -= count;
            }
        }
    }
}
