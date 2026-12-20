package com.jacksonlin.labs.appos;

import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.RandomAccessFile;
import java.security.MessageDigest;

/**
 * M5-10 (docs/12 §7.3; docs/11 F-IMG-03, F-IMG-05): the resumable download of one file,
 * pure Java (no android.*) so the host JVM tests it (loader/app/jvmtest.sh). The App's
 * adapter over HttpsURLConnection is Https; the policy around it (which network, the
 * foreground service, pausing) is ImageJob's.
 *
 * Files, next to target (files/image/<id>.zip):
 *  - target + ".part": the bytes so far, from offset 0.
 *  - target + ".part.state": what of .part is trusted, two ASCII lines "<offset>\n<validator>\n",
 *    written to ".part.state.tmp" and renamed into place, only after .part has been synced
 *    (FileDescriptor.sync) up to offset. validator is the response's ETag exactly as sent
 *    (a strong one: a W/ ETag is not used), or without one its Last-Modified; a
 *    response with neither gives an empty line, and then nothing is resumed.
 *
 * run(), in order:
 *  1. Load the state. It is used only when it parses, 0 <= offset <= size,
 *     offset <= the .part's length and the validator is non-empty, at most 200 chars, each
 *     0x20..0x7e (it goes into a request header: no CR or LF). Otherwise offset 0. .part
 *     is truncated to offset (or created empty).
 *  2. offset == size: no request; go to 6.
 *  3. offset > 0: http.get(url, offset, validator) (Range: bytes=<offset>- and If-Range);
 *     offset 0: http.get(url, 0, null) (neither header).
 *  4. By status:
 *     - 206: Content-Range must read "bytes <offset>-<size-1>/<size>"; then the body is
 *       appended at offset. Anything else: .part and state deleted, restart at offset 0.
 *     - 200: the server did not take the validator, or nothing was asked: when a
 *       Content-Length header is present it must equal size (else FAILED, .part kept as
 *       it was); .part is truncated to 0 and the body written from 0; the validator is
 *       this response's.
 *     - 416: what is kept is not trusted: .part and state deleted, restart at offset 0.
 *     - 404, 410: GONE; .part and state deleted.
 *     - anything else: FAILED, .part and state kept.
 *     At most MAX_RESTARTS restarts per run(); past that, FAILED (.part and state deleted).
 *  5. Body: read into .part. Every CHECKPOINT bytes the .part is synced and the state
 *     rewritten (offset = bytes in .part, the validator), then control.progress(offset,
 *     size). control.poll() is asked before each read: PAUSE or CANCEL syncs, writes the
 *     state and ends PAUSED or CANCELLED. More than size - offset bytes: MISMATCH (.part
 *     and state deleted). The body ending (or an IOException) before size: the .part is
 *     synced, the state written at what is in it, FAILED, so the next run resumes there.
 *     The response is always closed.
 *  6. Complete: control.verifying(); sha1 and sha256 of the whole .part, streamed; both
 *     equal the expected (lowercase hex) → target deleted if present, .part renamed to
 *     target, state deleted, DONE. Either differs → .part and state deleted, MISMATCH.
 *
 * Nothing here retries a failed request: the caller decides when to run() again.
 */
final class Fetch {
    /** .part is synced and its offset recorded every this many bytes (docs/12 §7.3: 4 MB). */
    static final long CHECKPOINT = 4L << 20;
    /** Restarts from offset 0 (bad 206, 416, a 200 on resume) allowed within one run(). */
    static final int MAX_RESTARTS = 2;

    /** One HTTP GET of url. */
    interface Http {
        /** offset > 0: with Range: bytes=<offset>- and If-Range: <validator>. offset 0
         * (validator null): with neither. Throws when no response arrives. */
        Response get(String url, long offset, String validator) throws IOException;
    }

    interface Response extends Closeable {
        int code() throws IOException;
        /** A response header by case-insensitive name, null when absent. */
        String header(String name);
        InputStream body() throws IOException;
    }

    enum Stop { GO, PAUSE, CANCEL }

    /** The caller's side of a run: whether to go on, and what to show. */
    interface Control {
        /** Asked before each read of the body. */
        Stop poll();
        /** offset bytes of size are in .part and synced. */
        void progress(long offset, long size);
        /** The file is complete; hashing begins. */
        void verifying();
    }

    enum End {
        /** target is the whole file and both digests match. */
        DONE,
        /** control.poll() said PAUSE; .part and state kept. */
        PAUSED,
        /** control.poll() said CANCEL; .part and state kept. */
        CANCELLED,
        /** 404 or 410; .part and state deleted. */
        GONE,
        /** Complete but a digest differs, or more bytes than size; .part and state deleted. */
        MISMATCH,
        /** A network or file error, an unexpected status, or too many restarts. */
        FAILED
    }

    static final class Result {
        End end;
        /** The last response's status; -1 when no response arrived (or none was asked). */
        int http = -1;
        /** The offset the last request asked from (0 for a whole-file request); -1 when no request. */
        long resumedFrom = -1;
        /** Body bytes written to .part in this run. */
        long fetched;
        /** How many times this run started over at offset 0 (bad 206, 416, a 200 on resume). */
        int restarts;
        /** For the log and the page: why it ended so; null for DONE. */
        String detail;
    }

    final File target, part, state;
    private final Http http;
    private final String url, sha1, sha256;
    private final long size;

    Fetch(Http http, String url, long size, String sha1, String sha256, File target) {
        this.http = http;
        this.url = url;
        this.size = size;
        this.sha1 = sha1;
        this.sha256 = sha256;
        this.target = target;
        this.part = new File(target.getPath() + ".part");
        this.state = new File(target.getPath() + ".part.state");
    }

    /** One attempt, as the class comment says. Never throws: errors end FAILED. */
    Result run(Control control) {
        Result result = new Result();
        try {
            Saved saved = loadState();
            long offset = saved == null ? 0 : saved.offset;
            String validator = saved == null ? null : saved.validator;
            try (RandomAccessFile out = new RandomAccessFile(part, "rw")) {
                out.setLength(offset);
            }
            while (offset != size) {
                result.resumedFrom = offset;
                result.http = -1;
                try (Response response = http.get(url, offset, offset == 0 ? null : validator)) {
                    result.http = response.code();
                    if (result.http == 404 || result.http == 410) {
                        removePartial();
                        return end(result, End.GONE, "HTTP " + result.http);
                    }
                    if (result.http == 416 || (result.http == 206 &&
                            !("bytes " + offset + "-" + (size - 1) + "/" + size)
                                    .equals(response.header("Content-Range")))) {
                        removePartial();
                        if (result.restarts >= MAX_RESTARTS)
                            return end(result, End.FAILED, "Too many restarts");
                        result.restarts++;
                        offset = 0;
                        validator = null;
                        continue;
                    }
                    if (result.http != 200 && result.http != 206)
                        return end(result, End.FAILED, "HTTP " + result.http);
                    if (result.http == 200) {
                        String length = response.header("Content-Length");
                        if (length != null && Long.parseLong(length) != size)
                            return end(result, End.FAILED, "Content-Length differs");
                        if (offset > 0) {
                            if (result.restarts >= MAX_RESTARTS) {
                                removePartial();
                                return end(result, End.FAILED, "Too many restarts");
                            }
                            result.restarts++;
                        }
                        offset = 0;
                    }
                    validator = responseValidator(response);
                    End bodyEnd = copyBody(response, offset, validator, control, result);
                    if (bodyEnd != null) return end(result, bodyEnd, "Body ended: " + bodyEnd);
                    offset = size;
                }
            }
            control.verifying();
            MessageDigest first = MessageDigest.getInstance("SHA-1");
            MessageDigest second = sha256 != null ? MessageDigest.getInstance("SHA-256") : null;
            try (InputStream in = new FileInputStream(part)) {
                byte[] buffer = new byte[65536];
                int n;
                while ((n = in.read(buffer)) != -1) {
                    first.update(buffer, 0, n);
                    if (second != null) second.update(buffer, 0, n);
                }
            }
            if (!hex(first.digest()).equals(sha1)
                    || (second != null && !hex(second.digest()).equals(sha256))) {
                removePartial();
                return end(result, End.MISMATCH, "Digest differs");
            }
            delete(target);
            if (!part.renameTo(target)) throw new IOException("Cannot rename partial file");
            delete(state);
            delete(new File(state.getPath() + ".tmp"));
            return end(result, End.DONE, null);
        } catch (Exception e) {
            return end(result, End.FAILED, e.toString());
        }
    }

    /** The trusted offset of .part per its state file (step 1's rules), 0 when none. */
    long trustedOffset() {
        Saved saved = loadState();
        return saved == null ? 0 : saved.offset;
    }

    /** Deletes .part and its state (a user's delete, or cleanup). */
    void discard() {
        try { removePartial(); } catch (Exception ignored) { /* Best-effort user cleanup. */ }
    }

    private static final class Saved {
        long offset;
        String validator;
    }

    private Saved loadState() {
        try (InputStream in = new FileInputStream(state)) {
            // A long offset, two newlines and a validator fit in 222 ASCII bytes.
            byte[] bytes = new byte[223];
            int count = 0, n;
            while (count < bytes.length && (n = in.read(bytes, count, bytes.length - count)) != -1)
                count += n;
            if (count == bytes.length) return null;
            String text = new String(bytes, 0, count, "US-ASCII");
            String[] lines = text.split("\n", -1);
            if (lines.length != 3 || !lines[2].isEmpty() || !lines[0].matches("[0-9]+") ||
                    !validValidator(lines[1])) return null;
            Saved saved = new Saved();
            saved.offset = Long.parseLong(lines[0]);
            saved.validator = lines[1];
            if (saved.offset < 0 || saved.offset > size || saved.offset > part.length()) return null;
            return saved;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static boolean validValidator(String value) {
        if (value == null || value.isEmpty() || value.length() > 200) return false;
        for (int i = 0; i < value.length(); i++)
            if (value.charAt(i) < 0x20 || value.charAt(i) > 0x7e) return false;
        return true;
    }

    private static String responseValidator(Response response) {
        String value = response.header("ETag");
        if (!validValidator(value) || value.startsWith("W/")) value = response.header("Last-Modified");
        return validValidator(value) ? value : "";
    }

    private End copyBody(Response response, long offset, String validator,
                         Control control, Result result) throws IOException {
        try (RandomAccessFile out = new RandomAccessFile(part, "rw")) {
            out.setLength(offset);
            out.seek(offset);
            try (InputStream in = response.body()) {
                byte[] buffer = new byte[65536];
                while (true) {
                    Stop stop = control.poll();
                    if (stop == Stop.PAUSE || stop == Stop.CANCEL) {
                        checkpoint(out, offset, validator);
                        return stop == Stop.PAUSE ? End.PAUSED : End.CANCELLED;
                    }
                    // Stop exactly on checkpoint boundaries, even when resuming off-boundary.
                    int limit = (int) Math.min(buffer.length, CHECKPOINT - offset % CHECKPOINT);
                    int n = in.read(buffer, 0, limit);
                    if (n == -1) {
                        checkpoint(out, offset, validator);
                        return offset == size ? null : End.FAILED;
                    }
                    if (n > size - offset) {
                        // Close the file before deleting it (also works on Windows).
                        break;
                    }
                    out.write(buffer, 0, n);
                    offset += n;
                    result.fetched += n;
                    if (offset % CHECKPOINT == 0 && n > 0) {
                        checkpoint(out, offset, validator);
                        control.progress(offset, size);
                    }
                }
            } catch (IOException e) {
                checkpoint(out, offset, validator);
                throw e;
            }
        }
        removePartial();
        return End.MISMATCH;
    }

    private void checkpoint(RandomAccessFile out, long offset, String validator) throws IOException {
        out.getFD().sync();
        File temporary = new File(state.getPath() + ".tmp");
        try (FileOutputStream stream = new FileOutputStream(temporary)) {
            stream.write((offset + "\n" + validator + "\n").getBytes("US-ASCII"));
            stream.getFD().sync();
        }
        if (!temporary.renameTo(state)) throw new IOException("Cannot rename state file");
    }

    private void removePartial() throws IOException {
        delete(part);
        delete(state);
        delete(new File(state.getPath() + ".tmp"));
    }

    private static void delete(File file) throws IOException {
        if (file.exists() && !file.delete()) throw new IOException("Cannot delete " + file);
    }

    private static Result end(Result result, End end, String detail) {
        result.end = end;
        result.detail = detail;
        return result;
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
