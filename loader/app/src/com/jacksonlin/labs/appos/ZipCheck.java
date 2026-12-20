package com.jacksonlin.labs.appos;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.Locale;

/**
 * First pass of docs/12 §7.4's import: check size, sha1 and sha256 before unpack
 * reads the zip a second time. The zip is streamed and never copied.
 */
final class ZipCheck {
    /** Opens a fresh stream over the zip each call (the caller wraps ContentResolver.openInputStream). */
    interface Source { InputStream open() throws IOException; }
    /** Polled between reads; progress at most every PROGRESS_STEP bytes and once at the end. */
    interface Control { boolean cancelled(); void progress(long done, long total); }
    enum End { OK, TOO_SHORT, TOO_LONG, SIZE_DECLARED, SHA1, SHA256, CANCELLED, UNREADABLE }
    static final int BUFFER = 256 * 1024;
    static final long PROGRESS_STEP = 4L * 1024 * 1024;

    static final class Result {
        End end;
        long read;
        String sha1, sha256; // Lowercase hex, null unless the whole size was read.
        String detail; // Exception text for UNREADABLE, else null.
        boolean ok() { return end == End.OK; }
    }

    private final long size;
    private final String sha1, sha256;

    ZipCheck(long size, String sha1, String sha256) {
        if (size <= 0) throw new IllegalArgumentException("size must be positive");
        this.size = size;
        this.sha1 = digestText(sha1, 40);
        this.sha256 = sha256 == null ? null : digestText(sha256, 64);
    }

    long size() { return size; }

    /** declaredSize: what the provider says (OpenableColumns.SIZE), or -1 when unknown. */
    Result verify(Source source, long declaredSize, Control control) {
        Result result = new Result();
        if (declaredSize >= 0 && declaredSize != size) {
            result.end = End.SIZE_DECLARED;
            return result;
        }
        try (InputStream in = source.open()) {
            MessageDigest first = MessageDigest.getInstance("SHA-1");
            MessageDigest second = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[BUFFER];
            long reportedStep = 0;
            if (control != null) control.progress(0, size);
            while (true) {
                if (control != null && control.cancelled()) {
                    result.end = End.CANCELLED;
                    return result;
                }
                int n = in.read(buffer);
                if (n == -1) {
                    if (result.read < size) {
                        result.end = End.TOO_SHORT;
                    } else {
                        result.sha1 = hex(first.digest());
                        result.sha256 = hex(second.digest());
                        result.end = !result.sha1.equals(sha1) ? End.SHA1 :
                                (sha256 != null && !result.sha256.equals(sha256)) ? End.SHA256 : End.OK;
                    }
                    if (control != null) control.progress(result.read, size);
                    return result;
                }
                result.read += n;
                if (result.read > size) {
                    result.end = End.TOO_LONG;
                    return result;
                }
                first.update(buffer, 0, n);
                second.update(buffer, 0, n);
                long step = result.read / PROGRESS_STEP;
                if (step > reportedStep) {
                    reportedStep = step;
                    if (control != null) control.progress(result.read, size);
                }
            }
        } catch (Exception e) {
            result.end = End.UNREADABLE;
            result.detail = e.toString();
            return result;
        }
    }

    private static String digestText(String text, int length) {
        if (text == null || !text.matches("[0-9a-fA-F]{" + length + "}"))
            throw new IllegalArgumentException("digest must have " + length + " hex characters");
        return text.toLowerCase(Locale.ROOT);
    }

    private static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            text.append(Character.forDigit((b & 255) >>> 4, 16));
            text.append(Character.forDigit(b & 15, 16));
        }
        return text.toString();
    }
}
