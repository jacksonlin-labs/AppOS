package com.jacksonlin.labs.appos;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

import static com.jacksonlin.labs.appos.JvmTests.*;

final class FetchTest {
    private static final byte[] DATA = new byte[(10 << 20) + 123];
    private static final long N = 123457;
    private static final String ETAG = "\"e1\"";
    private static final String MODIFIED = "Wed, 11 Nov 2026 00:00:00 GMT";
    private static final String SHA1, SHA256;
    static {
        new Random(0x5a10).nextBytes(DATA);
        try {
            SHA1 = digest("SHA-1");
            SHA256 = digest("SHA-256");
        } catch (Exception e) { throw new ExceptionInInitializerError(e); }
    }

    private static String digest(String algorithm) throws Exception {
        byte[] digest = MessageDigest.getInstance(algorithm).digest(DATA);
        StringBuilder out = new StringBuilder();
        for (byte b : digest) out.append(String.format("%02x", b & 255));
        return out.toString();
    }

    private static final class Request {
        final long offset;
        final String validator;
        Request(long offset, String validator) { this.offset = offset; this.validator = validator; }
    }

    private static final class Reply {
        int code = 200;
        String range, length = Long.toString(DATA.length), etag = ETAG, modified;
        long end = Long.MAX_VALUE;
        boolean io, extra, corrupt, getThrows, bodyThrows, codeThrows;
        boolean closed, streamClosed;
        Reply(int code) { this.code = code; }
    }

    private static final class FakeHttp implements Fetch.Http {
        final List<Request> requests = new ArrayList<>();
        final List<Reply> replies = new ArrayList<>();
        final List<Reply> delivered = new ArrayList<>();
        @Override public Fetch.Response get(String url, final long offset, String validator) throws IOException {
            equal("https://example.invalid/image.zip", url);
            int index = requests.size();
            requests.add(new Request(offset, validator));
            final Reply reply = index < replies.size() ? replies.get(index) : new Reply(offset > 0 ? 206 : 200);
            if (reply.getThrows) throw new IOException("injected get failure");
            delivered.add(reply);
            final long start = reply.code == 206 ? offset : 0;
            return new Fetch.Response() {
                @Override public int code() throws IOException {
                    if (reply.codeThrows) throw new IOException("injected status failure");
                    return reply.code;
                }
                @Override public String header(String name) {
                    if ("Content-Range".equalsIgnoreCase(name)) return reply.range == null ?
                            "bytes " + offset + "-" + (DATA.length - 1) + "/" + DATA.length : reply.range;
                    if ("Content-Length".equalsIgnoreCase(name)) return reply.length;
                    if ("ETag".equalsIgnoreCase(name)) return reply.etag;
                    if ("Last-Modified".equalsIgnoreCase(name)) return reply.modified;
                    return null;
                }
                @Override public InputStream body() throws IOException {
                    if (reply.bodyThrows) throw new IOException("injected body failure");
                    return new InputStream() {
                        long position;
                        @Override public int read() throws IOException {
                            byte[] one = new byte[1];
                            return read(one, 0, 1) == -1 ? -1 : one[0] & 255;
                        }
                        @Override public int read(byte[] b, int off, int len) throws IOException {
                            if (position >= reply.end) {
                                if (reply.io) throw new IOException("injected read failure");
                                return -1;
                            }
                            long available = DATA.length - start + (reply.extra ? 1 : 0) - position;
                            if (available <= 0) return -1;
                            int n = (int) Math.min(Math.min(len, 9973), Math.min(available, reply.end - position));
                            for (int i = 0; i < n; i++) {
                                long at = start + position + i;
                                b[off + i] = at < DATA.length ? DATA[(int) at] : 42;
                                if (reply.corrupt && at == DATA.length / 2) b[off + i] ^= 1;
                            }
                            position += n;
                            return n;
                        }
                        @Override public void close() { reply.streamClosed = true; }
                    };
                }
                @Override public void close() { reply.closed = true; }
            };
        }
    }

    private static final class Fixture implements AutoCloseable {
        final File directory;
        final FakeHttp http = new FakeHttp();
        final Fetch fetch;
        Fixture() throws Exception {
            // The task permits writes only inside this worktree, including temporary data.
            directory = Files.createTempDirectory(Paths.get("loader/out/jvmtest"), "fetch-").toFile();
            fetch = new Fetch(http, "https://example.invalid/image.zip", DATA.length, SHA1, SHA256,
                    new File(directory, "image.zip"));
        }
        void preset(long length, String stateText) throws Exception {
            Files.write(fetch.part.toPath(), Arrays.copyOf(DATA, (int) length));
            Files.write(fetch.state.toPath(), stateText.getBytes(StandardCharsets.US_ASCII));
        }
        void preset(long length) throws Exception { preset(length, length + "\n" + ETAG + "\n"); }
        String state() throws Exception { return new String(read(fetch.state), StandardCharsets.US_ASCII); }
        void request(int index, long offset, String validator) {
            equal(offset, http.requests.get(index).offset);
            equal(validator, http.requests.get(index).validator);
        }
        void absent() {
            check(!fetch.part.exists() && !fetch.state.exists() &&
                    !new File(fetch.state + ".tmp").exists(), "partial files remain");
        }
        void done(Fetch.Result result) throws Exception {
            equal(Fetch.End.DONE, result.end);
            equal(null, result.detail);
            bytes(DATA, read(fetch.target));
            absent();
        }
        @Override public void close() throws Exception {
            try {
                for (Reply reply : http.delivered) check(reply.closed, "response was not closed");
            } finally { deleteTree(directory); }
        }
    }

    private static class Control implements Fetch.Control {
        int progress, verifies;
        @Override public Fetch.Stop poll() { return Fetch.Stop.GO; }
        @Override public void progress(long offset, long size) { progress++; }
        @Override public void verifying() { verifies++; }
    }

    private interface Scenario { void run(Fixture f) throws Exception; }
    private static void scenario(String name, Scenario body) {
        test("Fetch " + name, () -> { try (Fixture f = new Fixture()) { body.run(f); } });
    }

    static void run() {
        scenario("fresh 200 and durable checkpoints", f -> {
            Control control = new Control() {
                @Override public void progress(long offset, long size) {
                    super.progress(offset, size);
                    try {
                        equal((long) DATA.length, size);
                        equal(0L, offset % Fetch.CHECKPOINT);
                        equal(offset + "\n" + ETAG + "\n", f.state());
                        equal(offset, f.fetch.part.length());
                        equal(offset, f.fetch.trustedOffset());
                    } catch (Exception e) { throw new AssertionError(e); }
                }
            };
            Files.write(f.fetch.target.toPath(), new byte[] { 1 });
            Fetch.Result result = f.fetch.run(control);
            f.done(result);
            f.request(0, 0, null);
            equal(200, result.http);
            equal(0L, result.resumedFrom);
            equal((long) DATA.length, result.fetched);
            equal(0, result.restarts);
            equal(2, control.progress);
            equal(1, control.verifies);
            check(f.http.delivered.get(0).streamClosed, "stream not closed");
        });
        scenario("valid 206 resume", f -> {
            f.preset(N);
            Fetch.Result result = f.fetch.run(new Control());
            f.done(result);
            f.request(0, N, ETAG);
            equal(206, result.http);
            equal(N, result.resumedFrom);
            equal(DATA.length - N, result.fetched);
            equal(0, result.restarts);
        });
        for (String range : new String[] { "bytes 1-" + (DATA.length - 1) + "/" + DATA.length,
                "bytes " + N + "-" + (DATA.length - 1) + "/" + (DATA.length + 1),
                "bytes " + N + "-" + (DATA.length - 2) + "/" + DATA.length }) {
            scenario("bad Content-Range " + range, f -> {
                f.preset(N);
                Reply bad = new Reply(206); bad.range = range; f.http.replies.add(bad);
                Fetch.Result result = f.fetch.run(new Control());
                f.done(result);
                equal(1, result.restarts);
                equal(2, f.http.requests.size());
                f.request(0, N, ETAG); f.request(1, 0, null);
                equal((long) DATA.length, result.fetched);
            });
        }
        scenario("200 on resume truncates", f -> {
            f.preset(N);
            f.http.replies.add(new Reply(200));
            Fetch.Result result = f.fetch.run(new Control());
            f.done(result);
            equal(1, result.restarts);
            equal(1, f.http.requests.size());
            equal(N, result.resumedFrom);
            equal((long) DATA.length, result.fetched);
        });
        scenario("416 restarts", f -> {
            f.preset(N); f.http.replies.add(new Reply(416));
            Fetch.Result result = f.fetch.run(new Control());
            f.done(result); equal(1, result.restarts);
            f.request(0, N, ETAG); f.request(1, 0, null);
        });
        for (int code : new int[] {404, 410}) scenario("HTTP " + code + " gone", f -> {
            f.preset(N); f.http.replies.add(new Reply(code));
            Fetch.Result result = f.fetch.run(new Control());
            equal(Fetch.End.GONE, result.end); equal(code, result.http);
            check(result.detail != null, "missing detail"); f.absent();
        });
        scenario("500 preserves partial and state", f -> {
            f.preset(N); f.http.replies.add(new Reply(500));
            byte[] before = read(f.fetch.part); String state = f.state();
            Fetch.Result result = f.fetch.run(new Control());
            equal(Fetch.End.FAILED, result.end); equal(500, result.http);
            bytes(before, read(f.fetch.part)); equal(state, f.state());
            equal(0L, result.fetched);
        });
        scenario("corruption fails digests", f -> {
            Reply bad = new Reply(200); bad.corrupt = true; f.http.replies.add(bad);
            equal(Fetch.End.MISMATCH, f.fetch.run(new Control()).end);
            f.absent(); check(!f.fetch.target.exists(), "target exists");
        });
        for (boolean io : new boolean[] {false, true}) scenario("interruption io=" + io, f -> {
            long x = Fetch.CHECKPOINT + 76543;
            Reply broken = new Reply(200); broken.end = x; broken.io = io; f.http.replies.add(broken);
            Fetch.Result first = f.fetch.run(new Control());
            equal(Fetch.End.FAILED, first.end); equal(x, first.fetched);
            equal(x, f.fetch.part.length()); equal(x + "\n" + ETAG + "\n", f.state());
            Fetch.Result second = f.fetch.run(new Control()); f.done(second);
            f.request(1, x, ETAG); equal(x, second.resumedFrom); equal(DATA.length - x, second.fetched);
        });
        for (Fetch.Stop stop : new Fetch.Stop[] {Fetch.Stop.PAUSE, Fetch.Stop.CANCEL})
            scenario("control " + stop + " and resume", f -> {
                Fetch.Result first = f.fetch.run(new Control() {
                    int polls;
                    @Override public Fetch.Stop poll() { return ++polls > 13 ? stop : Fetch.Stop.GO; }
                });
                equal(stop == Fetch.Stop.PAUSE ? Fetch.End.PAUSED : Fetch.End.CANCELLED, first.end);
                long saved = f.fetch.trustedOffset();
                check(saved > 0 && saved <= f.fetch.part.length(), "invalid saved offset");
                equal(saved, first.fetched); equal(saved + "\n" + ETAG + "\n", f.state());
                f.done(f.fetch.run(new Control())); f.request(1, saved, ETAG);
            });
        scenario("state beyond file starts over", f -> {
            f.preset(N, (N + 1) + "\n" + ETAG + "\n");
            f.done(f.fetch.run(new Control())); f.request(0, 0, null);
        });
        for (String validator : new String[] {"", "bad\rvalue", "bad\nvalue", "bad\u001fvalue",
                "bad\u007fvalue", repeat('a', 201)}) scenario("unsafe state validator " + validator.length(), f -> {
            f.preset(N, N + "\n" + validator + "\n");
            f.done(f.fetch.run(new Control())); f.request(0, 0, null);
        });
        for (String offset : new String[] {"-1", "wat", "99999999999999999999999", Long.toString(DATA.length + 1L)})
            scenario("invalid state offset " + offset, f -> {
                f.preset(N, offset + "\n" + ETAG + "\n");
                f.done(f.fetch.run(new Control())); f.request(0, 0, null);
            });
        for (String length : new String[] {"123", "not-a-number"}) scenario("bad Content-Length " + length, f -> {
            f.preset(N); Reply bad = new Reply(200); bad.length = length; f.http.replies.add(bad);
            byte[] before = read(f.fetch.part); String state = f.state();
            equal(Fetch.End.FAILED, f.fetch.run(new Control()).end);
            bytes(before, read(f.fetch.part)); equal(state, f.state());
        });
        scenario("absent Content-Length", f -> {
            Reply reply = new Reply(200); reply.length = null; f.http.replies.add(reply);
            f.done(f.fetch.run(new Control()));
        });
        scenario("extra body byte", f -> {
            Reply reply = new Reply(200); reply.extra = true; f.http.replies.add(reply);
            equal(Fetch.End.MISMATCH, f.fetch.run(new Control()).end); f.absent();
            check(!f.fetch.target.exists(), "target exists");
        });
        scenario("complete partial verifies without request", f -> {
            f.preset(DATA.length); Control control = new Control();
            Fetch.Result result = f.fetch.run(control); f.done(result);
            equal(0, f.http.requests.size()); equal(-1, result.http);
            equal(-1L, result.resumedFrom); equal(0L, result.fetched); equal(1, control.verifies);
        });
        scenario("both hashes are required", f -> {
            f.preset(DATA.length);
            Fetch wrong = new Fetch(f.http, "unused", DATA.length, SHA1, repeat('0', 64), f.fetch.target);
            equal(Fetch.End.MISMATCH, wrong.run(new Control()).end); f.absent();
            f.preset(DATA.length);
            wrong = new Fetch(f.http, "unused", DATA.length, repeat('0', 40), SHA256, f.fetch.target);
            equal(Fetch.End.MISMATCH, wrong.run(new Control()).end); f.absent();
        });
        scenario("restart budget", f -> {
            f.preset(N);
            for (int i = 0; i < 10; i++) { Reply bad = new Reply(206); bad.range = "bad"; f.http.replies.add(bad); }
            Fetch.Result result = f.fetch.run(new Control());
            equal(Fetch.End.FAILED, result.end);
            equal(Fetch.MAX_RESTARTS + 1, f.http.requests.size()); equal(Fetch.MAX_RESTARTS, result.restarts);
            f.absent();
        });
        for (String modified : new String[] {MODIFIED, null}) scenario("weak ETag fallback " + modified, f -> {
            Reply reply = new Reply(200); reply.etag = "W/\"e1\""; reply.modified = modified;
            reply.end = N; f.http.replies.add(reply);
            equal(Fetch.End.FAILED, f.fetch.run(new Control()).end);
            equal(N + "\n" + (modified == null ? "" : modified) + "\n", f.state());
            equal(modified == null ? 0L : N, f.fetch.trustedOffset());
            f.done(f.fetch.run(new Control())); f.request(1, modified == null ? 0 : N, modified);
        });
        for (String etag : new String[] {null, "", "bad\r\nheader", repeat('a', 201)})
            scenario("response validator fallback " + etag, f -> {
                Reply reply = new Reply(200); reply.etag = etag; reply.modified = MODIFIED; reply.end = N;
                f.http.replies.add(reply);
                equal(Fetch.End.FAILED, f.fetch.run(new Control()).end);
                equal(N + "\n" + MODIFIED + "\n", f.state());
            });
        scenario("strong ETag preferred", f -> {
            Reply reply = new Reply(200); reply.modified = MODIFIED; reply.end = N; f.http.replies.add(reply);
            equal(Fetch.End.FAILED, f.fetch.run(new Control()).end); equal(N + "\n" + ETAG + "\n", f.state());
        });
        scenario("get IOException never escapes", f -> {
            Reply reply = new Reply(200); reply.getThrows = true; f.http.replies.add(reply);
            Fetch.Result result = f.fetch.run(new Control());
            equal(Fetch.End.FAILED, result.end); equal(-1, result.http); equal(0L, result.resumedFrom);
            check(result.detail != null, "missing error detail");
        });
        scenario("body open IOException saves zero", f -> {
            Reply reply = new Reply(200); reply.bodyThrows = true; f.http.replies.add(reply);
            equal(Fetch.End.FAILED, f.fetch.run(new Control()).end);
            equal("0\n" + ETAG + "\n", f.state());
        });
        scenario("trustedOffset read only and discard complete", f -> {
            f.preset(N); Files.write(new File(f.fetch.state + ".tmp").toPath(), new byte[] {1});
            byte[] before = read(f.fetch.part); String state = f.state();
            long partTime = f.fetch.part.lastModified(), stateTime = f.fetch.state.lastModified();
            equal(N, f.fetch.trustedOffset());
            bytes(before, read(f.fetch.part)); equal(state, f.state());
            equal(partTime, f.fetch.part.lastModified()); equal(stateTime, f.fetch.state.lastModified());
            f.preset(N, "invalid state"); before = read(f.fetch.state);
            equal(0L, f.fetch.trustedOffset()); bytes(before, read(f.fetch.state));
            equal(N, f.fetch.part.length()); f.fetch.discard(); f.absent(); f.fetch.discard();
        });
        scenario("status IOException closes response", f -> {
            Reply reply = new Reply(200); reply.codeThrows = true; f.http.replies.add(reply);
            Fetch.Result result = f.fetch.run(new Control());
            equal(Fetch.End.FAILED, result.end); equal(-1, result.http);
        });
        scenario("unsynced tail is truncated before requesting", f -> {
            f.preset(N + 123, N + "\n" + ETAG + "\n");
            f.http.replies.add(new Reply(500));
            equal(Fetch.End.FAILED, f.fetch.run(new Control()).end);
            equal(N, f.fetch.part.length()); f.request(0, N, ETAG);
            equal(N + "\n" + ETAG + "\n", f.state());
        });
        scenario("validator length 200 accepted", f -> {
            String validator = repeat('a', 200);
            f.preset(N, N + "\n" + validator + "\n");
            equal(N, f.fetch.trustedOffset());
            f.done(f.fetch.run(new Control())); f.request(0, N, validator);
        });
        scenario("missing state truncates stale partial", f -> {
            Files.write(f.fetch.part.toPath(), Arrays.copyOf(DATA, (int) N));
            equal(0L, f.fetch.trustedOffset()); f.done(f.fetch.run(new Control())); f.request(0, 0, null);
        });
    }

    private static byte[] read(File file) throws Exception {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        try (InputStream in = new java.io.FileInputStream(file)) {
            byte[] buffer = new byte[65536];
            int n;
            while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
        }
        return out.toByteArray();
    }

    private static String repeat(char c, int count) {
        char[] chars = new char[count]; Arrays.fill(chars, c); return new String(chars);
    }
}
