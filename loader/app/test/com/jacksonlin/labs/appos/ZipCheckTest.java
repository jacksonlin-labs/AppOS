package com.jacksonlin.labs.appos;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Random;

import static com.jacksonlin.labs.appos.JvmTests.*;

final class ZipCheckTest {
    private static final byte[] DATA = new byte[2 * ZipCheck.BUFFER + 37];
    static { new Random(0x511).nextBytes(DATA); }

    private static String digest(String algorithm, byte[] data) throws Exception {
        StringBuilder text = new StringBuilder();
        for (byte b : MessageDigest.getInstance(algorithm).digest(data))
            text.append(String.format("%02x", b & 255));
        return text.toString();
    }

    private static ZipCheck checker(byte[] data) throws Exception {
        return new ZipCheck(data.length, digest("SHA-1", data), digest("SHA-256", data));
    }

    private static final class Stream extends InputStream {
        final byte[] data;
        int position, calls, closes, chunk = ZipCheck.BUFFER, zeroEvery;
        int failAt = Integer.MAX_VALUE;
        boolean endless, alwaysZero;
        IOException readFailure, closeFailure;
        RuntimeException readRuntime, closeRuntime;

        Stream(byte[] data) { this.data = data; }

        @Override public int read() throws IOException {
            throw new IOException("bulk reads required");
        }

        @Override public int read(byte[] b, int off, int len) throws IOException {
            check(len > 0 && len <= ZipCheck.BUFFER, "invalid read buffer size");
            calls++;
            if (position >= failAt) {
                if (readRuntime != null) throw readRuntime;
                throw readFailure;
            }
            if (alwaysZero || (zeroEvery > 0 && calls % zeroEvery == 0)) return 0;
            if (endless) {
                check(calls <= data.length / ZipCheck.BUFFER + 2, "endless stream read too far");
                Arrays.fill(b, off, off + len, (byte) 42);
                position += len;
                return len;
            }
            if (position == data.length) return -1;
            int n = Math.min(Math.min(len, chunk), Math.min(data.length - position, failAt - position));
            System.arraycopy(data, position, b, off, n);
            position += n;
            return n;
        }

        @Override public void close() throws IOException {
            closes++;
            if (closeFailure != null) throw closeFailure;
            if (closeRuntime != null) throw closeRuntime;
        }
    }

    private static class Control implements ZipCheck.Control {
        final List<Long> progress = new ArrayList<>();
        final long total;
        int polls;
        Control(long total) { this.total = total; }
        @Override public boolean cancelled() { polls++; return false; }
        @Override public void progress(long done, long size) {
            equal(total, size);
            if (!progress.isEmpty()) check(done >= progress.get(progress.size() - 1), "progress decreased");
            progress.add(done);
        }
        void finished(long done) {
            check(!progress.isEmpty(), "progress missing");
            equal(0L, progress.get(0));
            equal(done, progress.get(progress.size() - 1));
            check(progress.size() <= done / ZipCheck.PROGRESS_STEP + 2, "too many progress calls");
        }
    }

    private static void ended(ZipCheck.End end, long read, ZipCheck.Result result) {
        equal(end, result.end);
        equal(read, result.read);
        equal(end == ZipCheck.End.OK, result.ok());
        if (end != ZipCheck.End.UNREADABLE) equal(null, result.detail);
    }

    private static void incomplete(ZipCheck.Result result) {
        equal(null, result.sha1); equal(null, result.sha256);
    }

    private static void computed(byte[] data, ZipCheck.Result result) throws Exception {
        equal(digest("SHA-1", data), result.sha1);
        equal(digest("SHA-256", data), result.sha256);
    }

    static void run() {
        test("ZipCheck exact bytes and uppercase descriptor", () -> {
            ZipCheck check = new ZipCheck(DATA.length,
                    digest("SHA-1", DATA).toUpperCase(Locale.ROOT),
                    digest("SHA-256", DATA).toUpperCase(Locale.ROOT));
            equal((long) DATA.length, check.size());
            Stream stream = new Stream(DATA);
            int[] opens = {0};
            ZipCheck.Result result = check.verify(() -> { opens[0]++; return stream; }, DATA.length, null);
            ended(ZipCheck.End.OK, DATA.length, result); computed(DATA, result);
            equal(1, opens[0]); equal(1, stream.closes);
        });
        test("ZipCheck one-byte reads with occasional zero reads", () -> {
            byte[] data = Arrays.copyOf(DATA, 4097);
            Stream stream = new Stream(data); stream.chunk = 1; stream.zeroEvery = 3;
            Control control = new Control(data.length);
            ZipCheck.Result result = checker(data).verify(() -> stream, data.length, control);
            ended(ZipCheck.End.OK, data.length, result); computed(data, result);
            equal(stream.calls, control.polls); control.finished(data.length);
        });
        test("ZipCheck too short with final progress", () -> {
            byte[] shortData = Arrays.copyOf(DATA, DATA.length - 1);
            Stream stream = new Stream(shortData);
            Control control = new Control(DATA.length);
            ZipCheck.Result result = checker(DATA).verify(() -> stream, -1, control);
            ended(ZipCheck.End.TOO_SHORT, shortData.length, result); incomplete(result);
            control.finished(shortData.length); equal(1, stream.closes);
        });
        test("ZipCheck empty stream is too short", () -> {
            Stream stream = new Stream(new byte[0]);
            ZipCheck.Result result = checker(DATA).verify(() -> stream, -1, null);
            ended(ZipCheck.End.TOO_SHORT, 0, result); incomplete(result);
        });
        test("ZipCheck endless stream stops and closes on too long", () -> {
            Stream stream = new Stream(DATA); stream.endless = true;
            ZipCheck.Result result = checker(DATA).verify(() -> stream, -1, null);
            equal(ZipCheck.End.TOO_LONG, result.end);
            check(result.read > DATA.length && result.read <= (long) DATA.length + ZipCheck.BUFFER,
                    "too-long read is not bounded");
            equal((long) stream.position, result.read); incomplete(result);
            equal(null, result.detail); check(!result.ok(), "too long accepted"); equal(1, stream.closes);
        });
        test("ZipCheck extra byte after exact buffer boundary", () -> {
            byte[] expected = Arrays.copyOf(DATA, ZipCheck.BUFFER);
            Stream stream = new Stream(Arrays.copyOf(DATA, ZipCheck.BUFFER + 1));
            ZipCheck.Result result = checker(expected).verify(() -> stream, -1, null);
            ended(ZipCheck.End.TOO_LONG, ZipCheck.BUFFER + 1L, result); incomplete(result);
        });
        test("ZipCheck sha1 mismatch takes precedence after one byte flipped", () -> {
            byte[] changed = DATA.clone(); changed[changed.length / 2] ^= 1;
            Stream stream = new Stream(changed); Control control = new Control(DATA.length);
            ZipCheck.Result result = checker(DATA).verify(() -> stream, -1, control);
            ended(ZipCheck.End.SHA1, DATA.length, result); computed(changed, result);
            control.finished(DATA.length); equal(1, stream.closes);
        });
        test("ZipCheck sha256 mismatch with correct sha1", () -> {
            byte[] changed = DATA.clone(); changed[0] ^= 1;
            ZipCheck check = new ZipCheck(DATA.length, digest("SHA-1", DATA), digest("SHA-256", changed));
            Stream stream = new Stream(DATA); Control control = new Control(DATA.length);
            ZipCheck.Result result = check.verify(() -> stream, -1, control);
            ended(ZipCheck.End.SHA256, DATA.length, result); computed(DATA, result);
            control.finished(DATA.length);
        });
        test("ZipCheck declared size mismatch never opens", () -> {
            int[] opens = {0};
            ZipCheck check = checker(DATA);
            for (long declared : new long[] {0, DATA.length - 1L, DATA.length + 1L}) {
                ZipCheck.Result result = check.verify(() -> { opens[0]++; return new Stream(DATA); }, declared, null);
                ended(ZipCheck.End.SIZE_DECLARED, 0, result); incomplete(result);
            }
            equal(0, opens[0]);
        });
        test("ZipCheck unknown declared size works", () -> {
            Stream stream = new Stream(DATA);
            ZipCheck.Result result = checker(DATA).verify(() -> stream, -1, null);
            ended(ZipCheck.End.OK, DATA.length, result); computed(DATA, result);
        });
        test("ZipCheck open IOException is unreadable", () -> {
            IOException error = new IOException("open failure");
            ZipCheck.Result result = checker(DATA).verify(() -> { throw error; }, -1, null);
            ended(ZipCheck.End.UNREADABLE, 0, result); equal(error.toString(), result.detail); incomplete(result);
        });
        test("ZipCheck mid-read IOException is unreadable and closes", () -> {
            Stream stream = new Stream(DATA); stream.failAt = 12345;
            stream.readFailure = new IOException("read failure");
            ZipCheck.Result result = checker(DATA).verify(() -> stream, -1, null);
            ended(ZipCheck.End.UNREADABLE, stream.failAt, result);
            equal(stream.readFailure.toString(), result.detail); incomplete(result); equal(1, stream.closes);
        });
        test("ZipCheck open SecurityException is unreadable", () -> {
            SecurityException error = new SecurityException("permission revoked");
            ZipCheck.Result result = checker(DATA).verify(() -> { throw error; }, -1, null);
            ended(ZipCheck.End.UNREADABLE, 0, result); equal(error.toString(), result.detail); incomplete(result);
        });
        test("ZipCheck read RuntimeException is unreadable and closes", () -> {
            Stream stream = new Stream(DATA); stream.failAt = 17;
            stream.readRuntime = new IllegalStateException("provider failure");
            ZipCheck.Result result = checker(DATA).verify(() -> stream, -1, null);
            ended(ZipCheck.End.UNREADABLE, stream.failAt, result);
            equal(stream.readRuntime.toString(), result.detail); incomplete(result); equal(1, stream.closes);
        });
        test("ZipCheck close IOException overrides success", () -> {
            Stream stream = new Stream(DATA); stream.closeFailure = new IOException("close failure");
            ZipCheck.Result result = checker(DATA).verify(() -> stream, -1, null);
            ended(ZipCheck.End.UNREADABLE, DATA.length, result);
            equal(stream.closeFailure.toString(), result.detail); equal(1, stream.closes);
        });
        test("ZipCheck close RuntimeException is unreadable", () -> {
            Stream stream = new Stream(DATA); stream.closeRuntime = new SecurityException("close denied");
            ZipCheck.Result result = checker(DATA).verify(() -> stream, -1, null);
            ended(ZipCheck.End.UNREADABLE, DATA.length, result);
            equal(stream.closeRuntime.toString(), result.detail); equal(1, stream.closes);
        });
        test("ZipCheck cancellation after first progress closes before reading", () -> {
            Stream stream = new Stream(DATA);
            Control control = new Control(DATA.length) {
                @Override public boolean cancelled() { return !progress.isEmpty(); }
            };
            ZipCheck.Result result = checker(DATA).verify(() -> stream, -1, control);
            ended(ZipCheck.End.CANCELLED, 0, result); incomplete(result);
            check(result.read < DATA.length, "cancel read entire stream");
            equal(0, stream.calls); equal(1, stream.closes); equal(Arrays.asList(0L), control.progress);
        });
        test("ZipCheck cancellation between buffers", () -> {
            Stream stream = new Stream(DATA);
            Control control = new Control(DATA.length) {
                @Override public boolean cancelled() { return ++polls == 2; }
            };
            ZipCheck.Result result = checker(DATA).verify(() -> stream, -1, control);
            ended(ZipCheck.End.CANCELLED, ZipCheck.BUFFER, result); incomplete(result);
            equal(1, stream.calls); equal(1, stream.closes);
        });
        test("ZipCheck repeated zero reads still poll cancellation", () -> {
            Stream stream = new Stream(DATA); stream.alwaysZero = true;
            Control control = new Control(DATA.length) {
                @Override public boolean cancelled() { return ++polls == 5; }
            };
            ZipCheck.Result result = checker(DATA).verify(() -> stream, -1, control);
            ended(ZipCheck.End.CANCELLED, 0, result); incomplete(result);
            equal(4, stream.calls); equal(5, control.polls); equal(1, stream.closes);
        });
        test("ZipCheck progress step crossings are monotonic and bounded", () -> {
            byte[] data = new byte[(int) (2 * ZipCheck.PROGRESS_STEP) + 123];
            new Random(511).nextBytes(data);
            Stream stream = new Stream(data); stream.chunk = 9973;
            Control control = new Control(data.length);
            ZipCheck.Result result = checker(data).verify(() -> stream, data.length, control);
            ended(ZipCheck.End.OK, data.length, result); computed(data, result); control.finished(data.length);
            equal(4, control.progress.size());
            for (int i = 1; i <= 2; i++) {
                long done = control.progress.get(i);
                check(done >= i * ZipCheck.PROGRESS_STEP && done < i * ZipCheck.PROGRESS_STEP + stream.chunk,
                        "progress missed a step crossing");
            }
        });
        test("ZipCheck constructor rejects zero size", () -> {
            throwsType(IllegalArgumentException.class, () ->
                    new ZipCheck(0, digest("SHA-1", DATA), digest("SHA-256", DATA)));
        });
        test("ZipCheck constructor rejects negative size", () -> {
            throwsType(IllegalArgumentException.class, () ->
                    new ZipCheck(-1, digest("SHA-1", DATA), digest("SHA-256", DATA)));
        });
        test("ZipCheck constructor rejects 39-character sha1", () -> {
            throwsType(IllegalArgumentException.class, () ->
                    new ZipCheck(DATA.length, digest("SHA-1", DATA).substring(1), digest("SHA-256", DATA)));
        });
        test("ZipCheck constructor rejects non-hex sha256", () -> {
            throwsType(IllegalArgumentException.class, () ->
                    new ZipCheck(DATA.length, digest("SHA-1", DATA), "g" + digest("SHA-256", DATA).substring(1)));
        });
        test("ZipCheck constructor rejects wrong sha256 length and null sha1, accepts null sha256", () -> {
            throwsType(IllegalArgumentException.class, () ->
                    new ZipCheck(DATA.length, digest("SHA-1", DATA), digest("SHA-256", DATA).substring(1)));
            throwsType(IllegalArgumentException.class, () ->
                    new ZipCheck(DATA.length, null, digest("SHA-256", DATA)));
            ZipCheck sha1Only = new ZipCheck(DATA.length, digest("SHA-1", DATA), null);
            ZipCheck.Result ok = sha1Only.verify(() -> new Stream(DATA), DATA.length, null);
            check(ok.ok(), "null sha256 should pass on valid size+sha1");
            byte[] bad = DATA.clone(); bad[0] ^= 1;
            ZipCheck.Result badSha1 = sha1Only.verify(() -> new Stream(bad), bad.length, null);
            equal(ZipCheck.End.SHA1, badSha1.end);
        });
    }
}
