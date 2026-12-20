package com.jacksonlin.labs.appos;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import static com.jacksonlin.labs.appos.JvmTests.*;

/** M6-11: ClipboardSync's frames and this side's dedup (docs/12 §11.1). */
final class ClipboardSyncTest {
    private ClipboardSyncTest() {}

    private static byte[] header(int n) {
        return new byte[] {(byte) n, (byte) (n >>> 8), (byte) (n >>> 16), (byte) (n >>> 24)};
    }

    private static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        int at = 0;
        for (byte[] p : parts) { System.arraycopy(p, 0, out, at, p.length); at += p.length; }
        return out;
    }

    private static List<ClipboardSync.Piece> feed(ClipboardSync.Decoder d, byte[] data, int chunk) {
        List<ClipboardSync.Piece> out = new ArrayList<>();
        for (int at = 0; at < data.length; at += chunk) d.push(data, at, Math.min(chunk, data.length - at), out);
        return out;
    }

    static void run() {
        final String zh = "剪贴板测试 m6_11 ✓";
        final byte[] zhBytes = zh.getBytes(StandardCharsets.UTF_8);
        test("clipboard encode: little-endian length and UTF-8", () -> {
            byte[] f = ClipboardSync.encode(zh);
            bytes(concat(header(zhBytes.length), zhBytes), f);
            bytes(new byte[] {0, 0, 0, 0}, ClipboardSync.encode(""));
            byte[] big = new byte[300];
            java.util.Arrays.fill(big, (byte) 'a');
            byte[] g = ClipboardSync.encode(new String(big, StandardCharsets.US_ASCII));
            equal(300, (g[0] & 0xff) | (g[1] & 0xff) << 8);
        });
        test("clipboard decode: every chunking gives the same frames", () -> {
            byte[] stream = concat(ClipboardSync.encode(zh), ClipboardSync.encode(""), ClipboardSync.encode("h2g-1"));
            for (int chunk = 1; chunk <= stream.length; chunk++) {
                ClipboardSync.Decoder d = new ClipboardSync.Decoder(1024);
                List<ClipboardSync.Piece> got = feed(d, stream, chunk);
                equal(3, got.size());
                equal(zh, ClipboardSync.text(got.get(0).payload));
                equal(0, got.get(1).payload.length);
                equal("h2g-1", ClipboardSync.text(got.get(2).payload));
                equal(0L, d.partial());
            }
        });
        test("clipboard decode: partial counts the frame begun", () -> {
            ClipboardSync.Decoder d = new ClipboardSync.Decoder(1024);
            List<ClipboardSync.Piece> out = new ArrayList<>();
            byte[] f = ClipboardSync.encode("abcdef");
            d.push(f, 0, 2, out);
            equal(2L, d.partial());
            d.push(f, 2, 5, out);
            equal(7L, d.partial());
            check(out.isEmpty(), "no frame yet");
            d.push(f, 7, f.length - 7, out);
            equal(1, out.size());
            equal(0L, d.partial());
        });
        test("clipboard decode: a frame over keep is skipped, the next one kept", () -> {
            byte[] longer = new byte[17];
            byte[] stream = concat(header(16), new byte[16], header(17), longer, ClipboardSync.encode("ok"));
            for (int chunk : new int[] {1, 3, 64}) {
                ClipboardSync.Decoder d = new ClipboardSync.Decoder(16);
                List<ClipboardSync.Piece> got = feed(d, stream, chunk);
                equal(3, got.size());
                equal(ClipboardSync.Piece.Kind.FRAME, got.get(0).kind);
                equal(16, got.get(0).payload.length);
                equal(ClipboardSync.Piece.Kind.SKIPPED, got.get(1).kind);
                equal(17L, got.get(1).length);
                equal("ok", ClipboardSync.text(got.get(2).payload));
            }
        });
        test("clipboard decode: a negative or too large length poisons", () -> {
            for (int n : new int[] {-1, Integer.MIN_VALUE, ClipboardSync.GUEST_MAX + 1}) {
                ClipboardSync.Decoder d = new ClipboardSync.Decoder(16);
                List<ClipboardSync.Piece> got = feed(d, concat(header(n), ClipboardSync.encode("after")), 1);
                equal(1, got.size());
                equal(ClipboardSync.Piece.Kind.BAD, got.get(0).kind);
                equal((long) n, got.get(0).length);
                check(d.poisoned(), "poisoned");
                List<ClipboardSync.Piece> more = new ArrayList<>();
                d.push(ClipboardSync.encode("x"), 0, 5, more);
                check(more.isEmpty(), "nothing after a bad length");
            }
            ClipboardSync.Decoder exact = new ClipboardSync.Decoder(4);
            List<ClipboardSync.Piece> got = feed(exact, header(ClipboardSync.GUEST_MAX), 4);
            check(got.isEmpty() && !exact.poisoned(), "GUEST_MAX itself is a frame");
        });
        test("clipboard decode: malformed UTF-8 becomes replacement characters", () -> {
            String t = ClipboardSync.text(new byte[] {'a', (byte) 0xff, 'b'});
            equal("a�b", t);
        });
        test("clipboard encode: over TO_GUEST_MAX is not encoded", () -> {
            char[] big = new char[ClipboardSync.TO_GUEST_MAX + 1];
            java.util.Arrays.fill(big, 'x');
            check(ClipboardSync.encode(new String(big)) == null, "too long");
            check(ClipboardSync.encode(new String(big, 0, ClipboardSync.TO_GUEST_MAX)) != null, "at the cap");
        });
        test("clipboard dedup: no loop either way", () -> {
            ClipboardSync.State s = new ClipboardSync.State();
            byte[] a = ClipboardSync.digest("A"), b = ClipboardSync.digest("B");
            bytes(ClipboardSync.digest("A".getBytes(StandardCharsets.UTF_8)), a);
            // The guest's A: written to the phone; the listener's A then is not sent back.
            check(s.fromGuest(a), "new from the guest");
            s.wroteHost(a);
            check(!s.fromHost(a), "own write not sent back");
            check(!s.fromGuest(a), "the same again not written again");
            // The phone's B: sent; the guest's echo of B is not written to the phone.
            check(s.fromHost(b), "new on the phone");
            s.sentGuest(b);
            check(!s.fromGuest(b), "echo not written");
            check(!s.fromHost(b), "not sent twice");
            // The guest's A again: written.
            check(s.fromGuest(a), "A after B is new");
            s.reset();
            check(s.fromHost(a) && s.fromGuest(a), "nothing known after reset");
        });
    }
}
