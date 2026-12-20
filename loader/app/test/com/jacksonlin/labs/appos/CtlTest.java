package com.jacksonlin.labs.appos;

import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import static com.jacksonlin.labs.appos.JvmTests.*;

final class CtlTest {
    private static byte[] utf(String s) { return s.getBytes(StandardCharsets.UTF_8); }
    private static byte[] hex(String s) {
        if (s.equals("-")) return new byte[0];
        check((s.length() & 1) == 0, "even hex length");
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return b;
    }
    private static void frameError(String word, Case body) throws Exception {
        try { body.run(); }
        catch (Ctl.FrameException e) { equal(word, e.cls.word()); return; }
        throw new AssertionError("expected frame error " + word);
    }
    private static void canonical(String expected, Ctl.Header h) {
        check(h != null, "complete header"); bytes(utf(expected), Ctl.Json.encode(h.fields));
    }
    private static byte[] wire(byte[] json) {
        byte[] frame = new byte[json.length + 5];
        int n = json.length + 1;
        for (int i = 0; i < 4; i++) frame[i] = (byte) (n >>> (8 * i));
        System.arraycopy(json, 0, frame, 4, json.length); frame[frame.length - 1] = '\n';
        return frame;
    }
    private static Object parse(String s) throws Exception { byte[] b = utf(s); return Ctl.Json.parse(b, 0, b.length); }
    private static void jsonError(String word, String s) throws Exception { frameError(word, () -> parse(s)); }

    private static void sample(String[] line) throws Exception {
        byte[] input = hex(line[2]);
        Ctl.Decoder decoder = new Ctl.Decoder();
        if (line[0].equals("frame")) {
            decoder.push(input, 0, input.length);
            Ctl.Header h = decoder.next(); canonical(line[3], h); equal(null, decoder.next());
            Ctl.Decoder partial = new Ctl.Decoder();
            for (int i = 0; i < input.length; i++) {
                partial.push(input, i, 1);
                Ctl.Header next = partial.next();
                if (i + 1 == input.length) canonical(line[3], next);
                else equal(null, next);
            }
            canonical(line[3], Ctl.read(new ByteArrayInputStream(input)));
            if (Arrays.equals(Arrays.copyOfRange(input, 4, input.length), utf(line[3] + "\n"))) bytes(input, Ctl.encode(h));
        } else {
            equal("bad", line[0]);
            decoder.push(input, 0, input.length);
            if (line[3].equals("short")) {
                equal(null, decoder.next());
                if (input.length == 0) throwsType(EOFException.class, () -> Ctl.read(new ByteArrayInputStream(input)));
                else frameError("short", () -> Ctl.read(new ByteArrayInputStream(input)));
            } else {
                frameError(line[3], () -> decoder.next());
                decoder.push(Ctl.encode(Ctl.Header.ok(1)), 0, Ctl.encode(Ctl.Header.ok(1)).length);
                frameError(line[3], () -> decoder.next());
                Ctl.Decoder partial = new Ctl.Decoder();
                frameError(line[3], () -> {
                    for (int i = 0; i < input.length; i++) { partial.push(input, i, 1); partial.next(); }
                });
                frameError(line[3], () -> Ctl.read(new ByteArrayInputStream(input)));
            }
        }
    }

    // A blocking duplex with explicit EOF and no PipedInputStream writer-thread lifetime rule.
    private static final class Pipe extends InputStream {
        private final ArrayDeque<byte[]> chunks = new ArrayDeque<byte[]>();
        private int at;
        private boolean ended;
        synchronized void write(byte[] b, int off, int len) throws IOException {
            if (ended) throw new IOException("pipe closed");
            if (len > 0) chunks.add(Arrays.copyOfRange(b, off, off + len));
            notifyAll();
        }
        @Override public synchronized int read(byte[] b, int off, int len) throws IOException {
            if (len == 0) return 0;
            while (chunks.isEmpty() && !ended) {
                try { wait(); }
                catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new IOException(e); }
            }
            if (chunks.isEmpty()) return -1;
            byte[] chunk = chunks.element();
            int n = Math.min(len, chunk.length - at);
            System.arraycopy(chunk, at, b, off, n); at += n;
            if (at == chunk.length) { chunks.remove(); at = 0; }
            return n;
        }
        @Override public int read() throws IOException {
            byte[] b = new byte[1]; return read(b, 0, 1) < 0 ? -1 : b[0] & 255;
        }
        @Override public synchronized void close() { ended = true; notifyAll(); }
    }
    private static final class FakeFds implements Ctl.Fds {
        final ArrayDeque<FileDescriptor[]> incoming = new ArrayDeque<FileDescriptor[]>();
        final List<FileDescriptor> sent = new ArrayList<FileDescriptor>();
        final Set<FileDescriptor> closed = Collections.newSetFromMap(new IdentityHashMap<FileDescriptor, Boolean>());
        int receives;
        FileDescriptor attached;
        @Override public synchronized void sendNext(FileDescriptor fd) { check(attached == null, "one fd per write"); attached = fd; sent.add(fd); }
        @Override public synchronized FileDescriptor[] received() { receives++; return incoming.poll(); }
        @Override public synchronized void close(FileDescriptor fd) { check(closed.add(fd), "fd closed exactly once"); notifyAll(); }
        synchronized void enqueue(FileDescriptor... fds) { incoming.add(fds); }
        synchronized void closed(FileDescriptor fd) throws Exception {
            long start = System.nanoTime();
            while (!closed.contains(fd)) {
                long left = TimeUnit.SECONDS.toNanos(2) - (System.nanoTime() - start);
                check(left > 0, "fd eventually closed"); TimeUnit.NANOSECONDS.timedWait(this, left);
            }
        }
    }
    private static final ExecutorService workers = Executors.newCachedThreadPool(body -> {
        Thread t = new Thread(body, "ctl-test"); t.setDaemon(true); return t;
    });
    private static <T> Future<T> async(Callable<T> body) { return workers.submit(body); }
    private static <T> T await(Future<T> task) throws Exception {
        try { return task.get(3, TimeUnit.SECONDS); }
        catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof Exception) throw (Exception) cause;
            if (cause instanceof Error) throw (Error) cause;
            throw new AssertionError(cause);
        }
    }
    private static void bounded(String name, Case body) {
        test("ctl session " + name, () -> {
            Future<Void> task = async(() -> { body.run(); return null; });
            try { await(task); } finally { task.cancel(true); }
        });
    }
    private static final class Rig implements AutoCloseable {
        final Pipe input = new Pipe(), peerInput = new Pipe();
        final FakeFds fds = new FakeFds();
        final List<byte[]> writes = Collections.synchronizedList(new ArrayList<byte[]>());
        final Ctl.Session session;
        int flushes;
        final Future<?> reader;
        Rig(Ctl.Handler handler) {
            session = new Ctl.Session(input, new OutputStream() {
                @Override public void write(int b) { throw new AssertionError("whole-frame write required"); }
                @Override public void write(byte[] b, int off, int len) throws IOException {
                    try {
                        Ctl.Header h = Ctl.read(new ByteArrayInputStream(b, off, len));
                        synchronized (fds) {
                            equal(h.fd, fds.attached != null); fds.attached = null;
                        }
                    } catch (IOException e) { throw new AssertionError("one complete frame per write", e); }
                    writes.add(Arrays.copyOfRange(b, off, off + len)); peerInput.write(b, off, len);
                }
                @Override public void flush() { flushes++; }
                @Override public void close() { peerInput.close(); }
            }, fds, handler);
            reader = async(() -> { session.run(); return null; });
        }
        Ctl.Header receive() throws Exception { return Ctl.read(peerInput); }
        synchronized void send(Ctl.Header h, FileDescriptor... descriptors) throws Exception {
            byte[] b = Ctl.encode(h); fds.enqueue(descriptors); input.write(b, 0, b.length);
        }
        Future<Ctl.Reply> call(String op) { return async(() -> session.call(op, new Object[0], null, 2000)); }
        void ended() throws Exception { await(reader); check(!session.isOpen(), "session closed"); equal(0, session.pending()); }
        @Override public void close() { session.close(); input.close(); peerInput.close(); reader.cancel(true); }
    }

    static void run(File fixtures) {
        final Map<String, byte[]> frames = new LinkedHashMap<String, byte[]>();
        test("ctl load shared samples", () -> {
            List<String> lines = Files.readAllLines(new File(fixtures, "ctl/samples.txt").toPath(), StandardCharsets.UTF_8);
            for (String line : lines) {
                if (line.trim().isEmpty() || line.startsWith("#")) continue;
                String[] parts = line.split(" ", 4); equal(4, parts.length);
                if (parts[0].equals("frame")) frames.put(parts[1], hex(parts[2]));
                test("ctl sample " + parts[1], () -> sample(parts));
            }
        });
        test("ctl builders reproduce shared samples", () -> {
            bytes(frames.get("reply-fd"), Ctl.encode(Ctl.Header.okFd(1)));
            bytes(frames.get("reply-err"), Ctl.encode(Ctl.Header.err(7, 111)));
            bytes(frames.get("hello"), Ctl.encode(Ctl.Header.event("hello", "version", 1, "pid", 4242)));
            bytes(frames.get("open-local"), Ctl.encode(Ctl.Header.request(1, "open-local", "proto", "tcp", "port", 5555)));
            Ctl.Header h = Ctl.Header.event("e", "s", "v", "n", (short) 3, "flag", true, "nil", null);
            equal(0L, h.id); equal(Ctl.Kind.EVENT, h.kind); equal("e", h.event()); equal(null, h.op()); check(!h.ok(), "event not ok");
            equal("v", h.str("s")); equal(null, h.str("n")); equal(3L, h.num("n", -1)); equal(9L, h.num("s", 9));
            check(h.flag("flag", false) && h.flag("s", true), "typed flags/defaults"); equal(Ctl.Json.NULL, h.fields.get("nil"));
            equal("EUNKNOWN", Ctl.errnoName(999));
            throwsType(IllegalArgumentException.class, () -> Ctl.Header.request(1, "x", "id", 2));
            throwsType(IllegalArgumentException.class, () -> Ctl.Header.event("x", "unpaired"));
            check(Ctl.isCleanShutdownEvent(Ctl.Header.event("shutdown", "kind", "power_off")), "power_off event");
            check(Ctl.isCleanShutdownEvent(Ctl.Header.event("shutdown", "kind", "halt")), "halt event");
            check(Ctl.isCleanShutdownEvent(Ctl.Header.event("shutdown", "kind", "restart")), "restart event");
            check(!Ctl.isCleanShutdownEvent(Ctl.Header.event("shutdown", "kind", "bootloader")), "fatal reboot rejected");
            check(!Ctl.isCleanShutdownEvent(Ctl.Header.event("shutdown")), "missing kind rejected");
            check(!Ctl.isCleanShutdownEvent(Ctl.Header.event("hello", "kind", "power_off")), "wrong event rejected");
            check(!Ctl.isCleanShutdownEvent(Ctl.Header.request(1, "shutdown", "kind", "power_off")), "request rejected");
        });
        test("ctl frame size boundaries and early length validation", () -> {
            char[] large = new char[Ctl.FRAME_MAX]; Arrays.fill(large, 'x');
            frameError("length", () -> Ctl.encode(Ctl.Header.event("e", "s", new String(large))));
            Ctl.Header small = Ctl.Header.event("e", "s", "");
            int overhead = Ctl.encode(small).length - 4;
            small.fields.put("s", new String(large, 0, Ctl.FRAME_MAX - overhead));
            byte[] max = Ctl.encode(small); equal(Ctl.FRAME_MAX + 4, max.length);
            equal(Ctl.FRAME_MAX - overhead, Ctl.read(new ByteArrayInputStream(max)).str("s").length());
            InputStream prefixOnly = new InputStream() {
                int at;
                public int read() { check(at < 4, "length rejected before body read"); return new int[] {1, 0, 1, 0}[at++]; }
            };
            frameError("length", () -> Ctl.read(prefixOnly));
        });
        test("ctl strict JSON numbers unicode duplicates and whitespace", () -> {
            equal(Long.MIN_VALUE, parse("-9223372036854775808")); equal(Long.MAX_VALUE, parse("9223372036854775807"));
            check(parse("9223372036854775808") instanceof Double, "overflow becomes finite double");
            equal(1.0, parse("1.0")); equal(-125.0, parse("-1.25e+2")); equal(0L, parse("-0"));
            equal(Ctl.Json.NULL, parse("null")); equal("é😀", parse("\"\\u00E9\\uD83D\\uDE00\""));
            for (String invalid : new String[] {"01", "-01", ".1", "1.", "1e", "1e+", "+1", "1e9999", "NaN", "true false",
                    "[1,]", "{\"x\":1,}", "{\"x\":{\"a\":null,\"\\u0061\":2}}", "\"\\uDC00\"", "\"\\uD800x\"", "\"\\uD800\\u0041\"",
                    "\"\\uZZZZ\"", "\"\\v\"", "\"raw\u0000\"", "\n{}", "{}\r", "\u00a0{}"}) jsonError("json", invalid);
            for (byte[] invalid : new byte[][] {{(byte) 0xc0, (byte) 0xaf}, {(byte) 0xed, (byte) 0xa0, (byte) 0x80},
                    {(byte) 0xe2, (byte) 0x82}, {(byte) 0xf4, (byte) 0x90, (byte) 0x80, (byte) 0x80}})
                frameError("utf8", () -> Ctl.Json.parse(invalid, 0, invalid.length));
            bytes(utf("[null,null,1.5,\"�/\\b\\f\\n\\r\\t\\u0000\"]"),
                    Ctl.Json.encode(Arrays.asList(Double.NaN, Double.POSITIVE_INFINITY, 1.5, "\ud800/\b\f\n\r\t\u0000")));
            byte[] offset = utf("xx \ttrue\t yy"); equal(true, Ctl.Json.parse(offset, 2, offset.length - 4));
        });
        test("ctl classification order and present null fields", () -> {
            for (String s : new String[] {"{\"op\":1,\"fd\":1}", "{\"id\":null}", "{\"id\":1e0,\"ok\":true}",
                    "{\"id\":9223372036854775808,\"ok\":true}"}) frameError("id", () -> Ctl.classify(parse(s)));
            for (String s : new String[] {"{\"id\":1,\"op\":\"x\",\"ok\":null,\"fd\":1}",
                    "{\"id\":0,\"event\":\"\"}", "{\"id\":1,\"ok\":true,\"event\":null}"})
                frameError("kind", () -> Ctl.classify(parse(s)));
            frameError("fd", () -> Ctl.classify(parse("{\"id\":1,\"ok\":true,\"fd\":null}")));
            frameError("object", () -> Ctl.classify(parse("null")));
            byte[] malformed = wire(new byte[] {(byte) 0xff, '\r'});
            frameError("newline", () -> Ctl.read(new ByteArrayInputStream(malformed)));
        });
        test("ctl decoder adjacent frames and partial stream reads", () -> {
            byte[] one = Ctl.encode(Ctl.Header.ok(1)), two = Ctl.encode(Ctl.Header.event("e"));
            byte[] both = new byte[one.length + two.length]; System.arraycopy(one, 0, both, 0, one.length); System.arraycopy(two, 0, both, one.length, two.length);
            Ctl.Decoder d = new Ctl.Decoder();
            byte[] big = Ctl.encode(Ctl.Header.request(3, "x", "s", new String(new char[400]).replace('\0', 'a')));
            d.push(both, 0, both.length); equal(1L, d.next().id); equal("e", d.next().event());
            d.push(big, 0, 200); equal(null, d.next()); d.push(big, 200, big.length - 200); equal(3L, d.next().id); equal(null, d.next());
            // Retain a partial next frame after a consumed prefix, then force compaction/growth.
            for (int prefix : new int[] {one.length, 20}) {
                Ctl.Decoder buffered = new Ctl.Decoder();
                buffered.push(one, 0, one.length); buffered.push(big, 0, prefix);
                equal(1L, buffered.next().id); equal(null, buffered.next());
                int middle = Math.min(200, big.length - prefix);
                buffered.push(big, prefix, middle); equal(null, buffered.next());
                buffered.push(big, prefix + middle, big.length - prefix - middle);
                equal(3L, buffered.next().id); equal(null, buffered.next());
            }
            InputStream fragmented = new ByteArrayInputStream(both) {
                boolean zero;
                @Override public synchronized int read(byte[] b, int off, int len) {
                    zero = !zero; return zero ? 0 : super.read(b, off, Math.min(2, len));
                }
            };
            equal(1L, Ctl.read(fragmented).id); equal("e", Ctl.read(fragmented).event()); throwsType(EOFException.class, () -> Ctl.read(fragmented));
        });
        sessions();
        workers.shutdownNow();
    }

    private static void sessions() {
        bounded("two calls answered out of order", () -> {
            try (Rig r = new Rig(null)) {
                Future<Ctl.Reply> a = r.call("a"), b = r.call("b");
                Ctl.Header first = r.receive(), second = r.receive();
                check(first.id != second.id, "distinct ids"); equal(2, r.session.pending());
                r.send(Ctl.Header.err(second.id, second.op().equals("a") ? 1 : 2));
                r.send(Ctl.Header.err(first.id, first.op().equals("a") ? 1 : 2));
                equal(1L, await(a).header.num("errno", -1)); equal(2L, await(b).header.num("errno", -1)); equal(0, r.session.pending());
                equal(2, r.writes.size());
            }
        });
        bounded("fd reply and outgoing fd use one frame write", () -> {
            try (Rig r = new Rig(null)) {
                FileDescriptor outgoing = new FileDescriptor(), incoming = new FileDescriptor();
                Future<Ctl.Reply> call = async(() -> r.session.call("open", new Object[] {"n", (byte) 1}, outgoing, 2000));
                Ctl.Header h = r.receive(); check(h.fd, "outgoing fd flag"); equal(1L, h.num("n", 0));
                equal(outgoing, r.fds.sent.get(0)); equal(1, r.writes.size()); bytes(Ctl.encode(h), r.writes.get(0));
                r.send(Ctl.Header.okFd(h.id), incoming);
                Ctl.Reply reply = await(call); equal(incoming, reply.fd); check(reply.header.ok(), "successful reply");
                check(!r.fds.closed.contains(incoming), "delivered fd retained"); equal(1, r.fds.receives); equal(1, r.flushes);
                r.input.close(); r.ended(); equal(1, r.fds.receives);
            }
        });
        bounded("events and peer requests reach handler", () -> {
            CompletableFuture<Ctl.Reply> event = new CompletableFuture<Ctl.Reply>();
            CompletableFuture<Ctl.Reply> request = new CompletableFuture<Ctl.Reply>();
            Ctl.Handler handler = new Ctl.Handler() {
                public void event(Ctl.Header h, FileDescriptor fd) { event.complete(new Ctl.Reply(h, fd)); }
                public void request(Ctl.Session s, Ctl.Header h, FileDescriptor fd) {
                    request.complete(new Ctl.Reply(h, fd));
                    try { s.reply(Ctl.Header.ok(h.id), null); } catch (IOException e) { throw new AssertionError(e); }
                }
            };
            try (Rig r = new Rig(handler)) {
                FileDescriptor eventFd = new FileDescriptor(), requestFd = new FileDescriptor();
                r.send(Ctl.Header.event("hello", "fd", true), eventFd);
                equal("hello", await(event).header.event()); equal(eventFd, await(event).fd);
                // The peer can use the same id as an outstanding request from this side.
                Future<Ctl.Reply> call = r.call("local"); Ctl.Header outgoing = r.receive();
                r.send(Ctl.Header.request(outgoing.id, "dns-query", "fd", true), requestFd);
                Ctl.Reply incoming = await(request); equal("dns-query", incoming.header.op()); equal(requestFd, incoming.fd);
                Ctl.Header answered = r.receive(); equal(Ctl.Kind.REPLY, answered.kind); check(answered.ok(), "handler answered");
                check(!call.isDone(), "peer request did not satisfy local call"); r.send(Ctl.Header.ok(outgoing.id)); await(call);
            }
        });
        bounded("null handler drops events and returns ENOSYS", () -> {
            try (Rig r = new Rig(null)) {
                FileDescriptor eventFd = new FileDescriptor(), requestFd = new FileDescriptor();
                r.send(Ctl.Header.event("e", "fd", true), eventFd); r.fds.closed(eventFd);
                r.send(Ctl.Header.request(77, "unknown", "fd", true), requestFd);
                Ctl.Header h = r.receive(); equal(77L, h.id); check(!h.ok(), "error reply"); equal(38L, h.num("errno", -1)); equal("ENOSYS", h.str("error"));
                r.fds.closed(requestFd); check(r.session.isOpen(), "unknown request is supported");
            }
        });
        bounded("timeout removes slot and late fd is closed", () -> {
            try (Rig r = new Rig(null)) {
                Future<Ctl.Reply> call = async(() -> r.session.call("wait", new Object[0], null, 40));
                Ctl.Header h = r.receive(); throwsType(SocketTimeoutException.class, () -> await(call)); equal(0, r.session.pending());
                FileDescriptor fd = new FileDescriptor(); r.send(Ctl.Header.okFd(h.id), fd); r.fds.closed(fd);
                Future<Ctl.Reply> next = r.call("next"); Ctl.Header n = r.receive(); r.send(Ctl.Header.ok(n.id)); await(next);
                check(r.session.isOpen(), "late reply ignored");
            }
        });
        for (int count : new int[] {0, 1, 2}) bounded("fd mismatch count " + count + " closes session", () -> {
            try (Rig r = new Rig(null)) {
                Future<Ctl.Reply> a = r.call("a"), b = r.call("b"); Ctl.Header first = r.receive(); r.receive();
                FileDescriptor[] fds = new FileDescriptor[count]; for (int i = 0; i < count; i++) fds[i] = new FileDescriptor();
                r.send(count == 1 ? Ctl.Header.ok(first.id) : Ctl.Header.okFd(first.id), fds);
                throwsType(IOException.class, () -> await(a)); throwsType(IOException.class, () -> await(b)); r.ended();
                for (FileDescriptor fd : fds) r.fds.closed(fd);
            }
        });
        bounded("EOF and explicit close fail pending calls", () -> {
            for (boolean eof : new boolean[] {true, false}) try (Rig r = new Rig(null)) {
                Future<Ctl.Reply> a = r.call("a"), b = r.call("b"); r.receive(); r.receive();
                if (eof) r.input.close(); else { r.session.close(); r.session.close(); }
                throwsType(IOException.class, () -> await(a)); throwsType(IOException.class, () -> await(b)); r.ended();
                throwsType(IOException.class, () -> r.session.call("closed", new Object[0], null, 20));
            }
        });
        bounded("id wraps and skips pending id", () -> {
            try (Rig r = new Rig(null)) {
                Future<Ctl.Reply> first = r.call("first"); Ctl.Header one = r.receive(); equal(1L, one.id);
                r.session.setNextIdForTest(Ctl.ID_MAX);
                Future<Ctl.Reply> last = r.call("last"); Ctl.Header max = r.receive(); equal(Ctl.ID_MAX, max.id);
                Future<Ctl.Reply> wrapped = r.call("wrapped"); Ctl.Header two = r.receive(); equal(2L, two.id);
                r.send(Ctl.Header.ok(two.id)); r.send(Ctl.Header.ok(max.id)); r.send(Ctl.Header.ok(one.id));
                equal(2L, await(wrapped).header.id); equal(Ctl.ID_MAX, await(last).header.id); equal(1L, await(first).header.id);
            }
        });
        bounded("interruption removes waiting slot and closes late fd", () -> {
            try (Rig r = new Rig(null)) {
                CompletableFuture<Thread> caller = new CompletableFuture<Thread>();
                Future<Ctl.Reply> call = async(() -> { caller.complete(Thread.currentThread()); return r.session.call("wait", new Object[0], null, 2000); });
                Ctl.Header h = r.receive(); await(caller).interrupt(); throwsType(InterruptedException.class, () -> await(call)); equal(0, r.session.pending());
                FileDescriptor fd = new FileDescriptor(); r.send(Ctl.Header.okFd(h.id), fd); r.fds.closed(fd);
            }
        });
        bounded("send and reply reject mismatched fds", () -> {
            try (Rig r = new Rig(null)) {
                throwsType(IllegalArgumentException.class, () -> r.session.reply(Ctl.Header.okFd(1), null));
                throwsType(IllegalArgumentException.class, () -> r.session.reply(Ctl.Header.ok(1), new FileDescriptor()));
                throwsType(IllegalArgumentException.class, () -> r.session.send(Ctl.Header.okFd(1), null));
                throwsType(IllegalArgumentException.class, () -> r.session.reply(Ctl.Header.request(1, "x"), null));
                equal(0, r.writes.size()); check(r.session.isOpen(), "argument errors leave session open");
            }
        });
        bounded("malformed frame closes ancillary fds and pending call", () -> {
            try (Rig r = new Rig(null)) {
                Future<Ctl.Reply> call = r.call("wait"); r.receive();
                FileDescriptor fd = new FileDescriptor();
                r.fds.enqueue(fd); byte[] malformed = wire(utf("{bad json}"));
                r.input.write(malformed, 0, malformed.length);
                throwsType(IOException.class, () -> await(call)); r.ended(); r.fds.closed(fd);
            }
        });
        bounded("transport write failure closes session and wakes callers", () -> {
            FakeFds fds = new FakeFds(); Pipe in = new Pipe();
            Ctl.Session s = new Ctl.Session(in, new OutputStream() { public void write(int b) throws IOException { throw new IOException("write failed"); } }, fds, null);
            throwsType(IOException.class, () -> s.call("x", new Object[0], null, 100));
            check(!s.isOpen(), "write failure closes"); equal(0, s.pending());
        });
    }
}
