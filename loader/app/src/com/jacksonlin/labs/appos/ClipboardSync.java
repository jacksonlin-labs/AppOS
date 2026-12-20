package com.jacksonlin.labs.appos;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.List;

/**
 * M6-11 (docs/12 §11.1, docs/10 T5): the pure part of the clipboard bridge, without Android.
 *
 * Frames on the stream {@code open-pipe clipboard} gives (and on the guest's pipe, which the
 * service relays as they are): a 4-byte little-endian signed length, then that many bytes of
 * UTF-8 text. {@link Decoder} splits them incrementally; {@link #encode} makes one.
 *
 * {@link State} is this side's dedup: the digest of the text both clipboards are believed to
 * hold. A frame from the guest that matches it is not written to the phone's clipboard again;
 * a change of the phone's clipboard that matches it (the listener firing for the App's own
 * write, docs/12 §11.1) is not sent back. The service keeps its own digests (clipboard.rs) and
 * drops the guest's echo of what it was given, so neither side alone can make a loop.
 *
 * Everything from the stream is untrusted: lengths are checked, bytes become text only through
 * the UTF-8 decoder with replacement, and nothing of the text is ever logged (only lengths).
 */
final class ClipboardSync {
    private ClipboardSync() {}

    /** The guest's own limit on one frame (EmulatorClipboardMonitor, {@code 128 << 20}). */
    static final int GUEST_MAX = 128 << 20;
    /** The service's limit for frames towards the guest (clipboard.rs TO_GUEST_MAX). */
    static final int TO_GUEST_MAX = (16 << 20) - 5;
    /** Frames from the guest larger than this are skipped: a ClipData crosses binder in one
     * transaction, whose buffer is about 1 MiB. */
    static final int TO_HOST_MAX = 512 << 10;

    /** One frame of text. Null when it is longer than TO_GUEST_MAX encoded. */
    static byte[] encode(String text) {
        byte[] body = text.getBytes(StandardCharsets.UTF_8);
        if (body.length > TO_GUEST_MAX) return null;
        byte[] frame = new byte[4 + body.length];
        int n = body.length;
        frame[0] = (byte) n;
        frame[1] = (byte) (n >>> 8);
        frame[2] = (byte) (n >>> 16);
        frame[3] = (byte) (n >>> 24);
        System.arraycopy(body, 0, frame, 4, n);
        return frame;
    }

    /** Text of a frame's payload: UTF-8, malformed bytes replaced. */
    static String text(byte[] payload) {
        return new String(payload, StandardCharsets.UTF_8);
    }

    /** SHA-256 of the text's UTF-8 bytes. Held in memory only, never logged. */
    static byte[] digest(byte[] utf8) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(utf8);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    static byte[] digest(String text) {
        return digest(text.getBytes(StandardCharsets.UTF_8));
    }

    /** What the decoder found, in stream order. */
    static final class Piece {
        enum Kind { FRAME, SKIPPED, BAD }
        final Kind kind;
        /** FRAME: the payload. */
        final byte[] payload;
        /** SKIPPED and BAD: the length the header gave. */
        final long length;
        private Piece(Kind kind, byte[] payload, long length) {
            this.kind = kind;
            this.payload = payload;
            this.length = length;
        }
        static Piece frame(byte[] payload) { return new Piece(Kind.FRAME, payload, payload.length); }
        static Piece skipped(long length) { return new Piece(Kind.SKIPPED, null, length); }
        static Piece bad(long length) { return new Piece(Kind.BAD, null, length); }
        @Override public String toString() { return kind + "(" + length + ")"; }
    }

    /**
     * Incremental splitter. A frame longer than {@code keep} is skipped as it streams by (never
     * buffered) and reported once it has passed; a length below 0 or above GUEST_MAX is BAD and
     * poisons the decoder: nothing after it is taken and the caller closes the stream.
     */
    static final class Decoder {
        private final int keep;
        private final byte[] header = new byte[4];
        private int headerHave;
        private long length = -1;
        private ByteArrayOutputStream body;
        private long left;
        private boolean skipping;
        private boolean poisoned;

        Decoder(int keep) {
            if (keep < 0 || keep > GUEST_MAX) throw new IllegalArgumentException("keep " + keep);
            this.keep = keep;
        }

        boolean poisoned() { return poisoned; }

        /** Bytes of the frame begun and not finished, header included: 0 at a boundary. */
        long partial() {
            if (length < 0) return headerHave;
            return 4 + (length - left);
        }

        void push(byte[] data, int off, int len, List<Piece> out) {
            int end = off + len;
            int at = off;
            while (at < end && !poisoned) {
                if (length < 0) {
                    while (headerHave < 4 && at < end) header[headerHave++] = data[at++];
                    if (headerHave < 4) return;
                    headerHave = 0;
                    int n = (header[0] & 0xff) | (header[1] & 0xff) << 8 | (header[2] & 0xff) << 16 | (header[3] & 0xff) << 24;
                    if (n < 0 || n > GUEST_MAX) {
                        poisoned = true;
                        out.add(Piece.bad(n));
                        return;
                    }
                    length = n;
                    left = n;
                    skipping = n > keep;
                    body = skipping ? null : new ByteArrayOutputStream(n);
                }
                int take = (int) Math.min(left, end - at);
                if (!skipping) body.write(data, at, take);
                at += take;
                left -= take;
                if (left == 0) {
                    out.add(skipping ? Piece.skipped(length) : Piece.frame(body.toByteArray()));
                    length = -1;
                    body = null;
                    skipping = false;
                }
            }
        }
    }

    /** This side's dedup (see the class comment). Callers synchronize. */
    static final class State {
        private byte[] synced;

        /** A frame from the guest: true when the phone's clipboard should take it. */
        boolean fromGuest(byte[] digest) {
            return synced == null || !Arrays.equals(synced, digest);
        }

        /** The phone's clipboard now holds the guest's text. */
        void wroteHost(byte[] digest) { synced = digest; }

        /** The phone's clipboard changed: true when its text should go to the guest. */
        boolean fromHost(byte[] digest) {
            return synced == null || !Arrays.equals(synced, digest);
        }

        /** The text went to the guest. */
        void sentGuest(byte[] digest) { synced = digest; }

        /** A new stream (a new instance, or the stream opened again): nothing is known. */
        void reset() { synced = null; }
    }
}
