package com.jacksonlin.labs.appos;

import com.jacksonlin.labs.appos.adb.AdbConnection;
import com.jacksonlin.labs.appos.adb.AdbMessage;
import com.jacksonlin.labs.appos.adb.AdbStream;
import com.jacksonlin.labs.appos.adb.ShellResult;
import com.jacksonlin.labs.appos.adb.SyncClient;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Random;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import static com.jacksonlin.labs.appos.JvmTests.*;

/** Fake adbd encodes its own wire bytes, independently of the production codec. */
final class AdbTest {
    interface Script { void run(Peer peer) throws Exception; }
    interface Body { void run() throws Exception; }

    private static final ExecutorService workers = Executors.newCachedThreadPool(body -> {
        Thread thread = new Thread(body, "adb-test-worker");
        thread.setDaemon(true);
        return thread;
    });

    private static <T> Future<T> async(Callable<T> body) {
        // Idle worker threads stay alive: PipedInputStream treats a dead last writer as EOF.
        return workers.submit(body);
    }

    private static <T> T await(Future<T> task) throws Exception {
        try { return task.get(4, TimeUnit.SECONDS); }
        catch (ExecutionException error) {
            Throwable cause = error.getCause();
            if (cause instanceof Exception) throw (Exception) cause;
            if (cause instanceof Error) throw (Error) cause;
            throw new AssertionError(cause);
        }
    }

    private static void bounded(String name, Body body) { bounded(name, 5, body); }

    /** Runs a case under a hang guard of {@code seconds}: a stuck case fails instead of hanging. */
    private static void bounded(String name, int seconds, Body body) {
        test("adb " + name, () -> {
            Future<Void> task = async(() -> { body.run(); return null; });
            try { task.get(seconds, TimeUnit.SECONDS); }
            catch (ExecutionException error) {
                Throwable cause = error.getCause();
                if (cause instanceof Exception) throw (Exception) cause;
                if (cause instanceof Error) throw (Error) cause;
                throw new AssertionError(cause);
            } finally { task.cancel(true); }
        });
    }

    private static byte[] utf(String text) { return text.getBytes(StandardCharsets.UTF_8); }
    private static int le(byte[] data, int at) {
        return (data[at] & 255) | (data[at + 1] & 255) << 8 | (data[at + 2] & 255) << 16 | data[at + 3] << 24;
    }
    private static void put(byte[] data, int at, int value) {
        for (int n = 0; n < 4; n++) data[at + n] = (byte) (value >>> (8 * n));
    }
    private static byte[] read(InputStream input, int length) throws IOException {
        byte[] data = new byte[length];
        int at = 0;
        while (at < length) {
            int count = input.read(data, at, length - at);
            if (count < 0) throw new EOFException();
            at += count;
        }
        return data;
    }
    private static byte[] concat(byte[]... values) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] value : values) out.write(value);
        return out.toByteArray();
    }
    private static byte[] shell(int id, byte[] data) throws IOException {
        byte[] header = new byte[5];
        header[0] = (byte) id;
        put(header, 1, data.length);
        return concat(header, data);
    }
    private static byte[] sync(String id, int value) {
        byte[] data = new byte[8];
        System.arraycopy(utf(id), 0, data, 0, 4);
        put(data, 4, value);
        return data;
    }
    private static final class Packet {
        final String command;
        final int local, remote;
        final byte[] data;
        Packet(String command, int local, int remote, byte[] data) {
            this.command = command; this.local = local; this.remote = remote; this.data = data;
        }
    }

    private static final class Peer {
        final PipedInputStream input;
        final PipedOutputStream output;
        /** Client packets read early (see data) and handed out by the next receive. */
        final java.util.ArrayDeque<Packet> early = new java.util.ArrayDeque<Packet>();
        Peer(PipedInputStream input, PipedOutputStream output) { this.input = input; this.output = output; }
        Packet receive() throws Exception {
            if (!early.isEmpty()) return early.poll();
            byte[] header = read(input, 24);
            int length = le(header, 12);
            check(length >= 0 && length <= 1024 * 1024, "client packet size");
            equal(~le(header, 0), le(header, 20));
            byte[] data = read(input, length);
            int checksum = 0;
            for (byte b : data) checksum += b & 255;
            equal(checksum, le(header, 16));
            return new Packet(new String(header, 0, 4, StandardCharsets.US_ASCII), le(header, 4), le(header, 8), data);
        }
        void send(String command, int local, int remote, byte[] data) throws Exception {
            byte[] header = new byte[24];
            System.arraycopy(utf(command), 0, header, 0, 4);
            put(header, 4, local); put(header, 8, remote); put(header, 12, data.length);
            int sum = 0;
            for (byte b : data) sum += b & 255;
            put(header, 16, sum); put(header, 20, ~le(header, 0));
            // Split the header to exercise partial underlying reads too.
            output.write(header, 0, 7); output.flush();
            output.write(header, 7, 17); output.write(data); output.flush();
        }
        void handshake(int max) throws Exception {
            Packet packet = receive();
            equal("CNXN", packet.command);
            equal(0x01000001, packet.local);
            equal(1024 * 1024, packet.remote);
            bytes(utf("host::features=shell_v2,cmd\0"), packet.data);
            send("CNXN", 0x01000001, max, utf("device::features=shell_v2,cmd\0"));
        }
        Packet open(String expected) throws Exception {
            Packet packet = receive();
            equal("OPEN", packet.command); equal(0, packet.remote);
            bytes(utf(expected + "\0"), packet.data);
            check(packet.local != 0, "nonzero local id");
            send("OKAY", packet.local + 100, packet.local, new byte[0]);
            return packet;
        }
        void okay(Packet open) throws Exception { send("OKAY", open.local + 100, open.local, new byte[0]); }
        void checkIds(Packet packet, Packet open) {
            equal(open.local, packet.local); equal(open.local + 100, packet.remote);
        }
        // Shell may close immediately after consuming exit, racing its final transport ACK.
        // M9-09: likewise the caller may answer this data (sync QUIT after the OKAY reply) before
        // the reader thread's ACK goes out; that WRTE waits for the next receive.
        void data(Packet open, byte[] data, boolean last) throws Exception {
            send("WRTE", open.local + 100, open.local, data);
            boolean ack = false, close = false;
            java.util.List<Packet> held = new java.util.ArrayList<Packet>();
            while (!ack || (last && !close)) {
                Packet packet = receive();
                checkIds(packet, open);
                if (packet.command.equals("OKAY")) { check(!ack, "duplicate ACK"); ack = true; }
                else if (packet.command.equals("WRTE") && !last && !ack) {
                    check(held.isEmpty(), "a second WRTE before the ACK");
                    held.add(packet);
                }
                else {
                    equal("CLSE", packet.command); check(last, "early stream close"); close = true;
                    send("CLSE", open.local + 100, open.local, new byte[0]);
                }
            }
            early.addAll(held);
        }
        void closed(Packet open) throws Exception {
            Packet packet = receive(); equal("CLSE", packet.command); checkIds(packet, open);
            send("CLSE", open.local + 100, open.local, new byte[0]);
        }
        void noPacket() throws Exception {
            long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(150);
            while (System.nanoTime() < end) {
                check(input.available() == 0, "second WRTE sent before OKAY");
                Thread.sleep(2);
            }
        }
    }

    private static final class Rig implements AutoCloseable {
        final PipedInputStream clientInput = new PipedInputStream(2 * 1024 * 1024);
        final PipedInputStream serverInput = new PipedInputStream(2 * 1024 * 1024);
        final PipedOutputStream clientOutput = new PipedOutputStream(serverInput);
        final PipedOutputStream serverOutput = new PipedOutputStream(clientInput);
        final CompletableFuture<Void> server = new CompletableFuture<Void>();
        final CountDownLatch stop = new CountDownLatch(1);
        AdbConnection connection;
        Rig(Script script) throws IOException {
            Thread thread = new Thread(() -> {
                try { script.run(new Peer(serverInput, serverOutput)); server.complete(null); }
                catch (Throwable error) { server.completeExceptionally(error); }
                // Piped streams require the last writer/reader thread to stay alive.
                try { stop.await(5, TimeUnit.SECONDS); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
            }, "fake-adbd");
            thread.setDaemon(true); thread.start();
        }
        AdbConnection connect() throws IOException {
            connection = AdbConnection.connect(clientInput, clientOutput); return connection;
        }
        void done() throws Exception { await(server); }
        @Override public void close() throws IOException {
            if (connection != null) connection.close();
            clientInput.close(); clientOutput.close(); serverInput.close(); serverOutput.close(); stop.countDown();
            if (server.isCompletedExceptionally()) server.join();
        }
    }

    /** Reads a sync request even when its header/body cross transport packets. */
    private static final class Service extends InputStream {
        final Peer peer;
        final Packet open;
        byte[] pending = new byte[0];
        int at;
        Service(Peer peer, Packet open) { this.peer = peer; this.open = open; }
        @Override public int read() throws IOException {
            byte[] one = new byte[1]; read(one, 0, 1); return one[0] & 255;
        }
        @Override public int read(byte[] data, int offset, int length) throws IOException {
            if (length == 0) return 0;
            try {
                while (at == pending.length) {
                    Packet packet = peer.receive();
                    equal("WRTE", packet.command); peer.checkIds(packet, open);
                    pending = packet.data; at = 0; peer.okay(open);
                }
                int count = Math.min(length, pending.length - at);
                System.arraycopy(pending, at, data, offset, count); at += count; return count;
            } catch (IOException error) { throw error; }
            catch (Exception error) { throw new IOException(error); }
        }
        byte[] header(String expected) throws Exception {
            byte[] header = AdbTest.read(this, 8);
            equal(expected, new String(header, 0, 4, StandardCharsets.US_ASCII));
            return header;
        }
        String request(String expected) throws Exception {
            return new String(AdbTest.read(this, le(header(expected), 4)), StandardCharsets.UTF_8);
        }
        void quit() throws Exception { equal(0, le(header("QUIT"), 4)); peer.closed(open); }
    }

    static void run() {
        bounded("CNXN wire fields and negotiated maxdata", () -> {
            try (Rig rig = new Rig(peer -> peer.handshake(256 * 1024))) {
                AdbConnection connection = rig.connect();
                equal(256 * 1024, connection.peerMaxData()); equal(256 * 1024, connection.maxData()); rig.done();
            }
        });
        bounded("AUTH identifies unexpected image", () -> {
            try (Rig rig = new Rig(peer -> { peer.receive(); peer.send("AUTH", 1, 0, new byte[] {1}); })) {
                try { rig.connect(); throw new AssertionError("AUTH accepted"); }
                catch (IOException error) { check(error.getMessage().contains("不是预期的镜像"), "readable AUTH error"); }
                rig.done();
            }
        });
        bounded("STLS is rejected", () -> {
            try (Rig rig = new Rig(peer -> { peer.receive(); peer.send("STLS", 0, 0, new byte[0]); })) {
                throwsType(IOException.class, () -> rig.connect()); rig.done();
            }
        });
        bounded("shell v2 stdout stderr and nonzero exit across frames", () -> {
            byte[] frames = concat(shell(1, utf("hello\n")), shell(2, utf("warning\n")), shell(3, new byte[] {3}));
            try (Rig rig = new Rig(peer -> {
                peer.handshake(4096); Packet open = peer.open("shell,v2,raw:example");
                peer.data(open, Arrays.copyOfRange(frames, 0, 2), false);
                peer.data(open, Arrays.copyOfRange(frames, 2, 13), false);
                peer.data(open, Arrays.copyOfRange(frames, 13, frames.length), true);
            })) {
                ShellResult result = rig.connect().shell("example");
                bytes(utf("hello\n"), result.stdout); bytes(utf("warning\n"), result.stderr); equal(3, result.exitCode); rig.done();
            }
        });
        bounded("two interleaved shell streams dispatch by local id", () -> {
            try (Rig rig = new Rig(peer -> {
                peer.handshake(4096);
                Packet first = peer.receive(), second;
                equal("OPEN", first.command);
                peer.okay(first);
                second = peer.receive(); equal("OPEN", second.command); peer.okay(second);
                check(first.local != second.local, "distinct local ids");
                Packet a = new String(first.data, StandardCharsets.UTF_8).equals("shell,v2,raw:a\0") ? first : second;
                Packet b = a == first ? second : first;
                bytes(utf("shell,v2,raw:a\0"), a.data); bytes(utf("shell,v2,raw:b\0"), b.data);
                peer.data(a, shell(1, utf("A")), false);
                peer.data(b, shell(2, utf("B-error")), false);
                peer.data(a, concat(shell(2, utf("A-error")), shell(3, new byte[] {3})), true);
                peer.data(b, concat(shell(1, utf("B")), shell(3, new byte[] {7})), true);
            })) {
                AdbConnection connection = rig.connect();
                Future<ShellResult> a = async(() -> connection.shell("a"));
                Future<ShellResult> b = async(() -> connection.shell("b"));
                ShellResult ar = await(a), br = await(b);
                bytes(utf("A"), ar.stdout); bytes(utf("A-error"), ar.stderr); equal(3, ar.exitCode);
                bytes(utf("B"), br.stdout); bytes(utf("B-error"), br.stderr); equal(7, br.exitCode); rig.done();
            }
        });
        bounded("WRTE waits for every OKAY and fragments at peer maxdata", () -> {
            byte[] source = new byte[100]; new Random(8).nextBytes(source);
            try (Rig rig = new Rig(peer -> {
                peer.handshake(32); Packet open = peer.open("test:");
                ByteArrayOutputStream actual = new ByteArrayOutputStream();
                for (int n = 0; n < 4; n++) {
                    Packet packet = peer.receive(); equal("WRTE", packet.command); peer.checkIds(packet, open);
                    equal(n == 3 ? 4 : 32, packet.data.length); actual.write(packet.data);
                    peer.noPacket(); peer.okay(open);
                }
                bytes(source, actual.toByteArray()); peer.closed(open);
            })) {
                AdbStream stream = rig.connect().open("test:"); stream.write(source); stream.close(); rig.done();
            }
        });
        bounded("interrupted writer preserves pending OKAY flow control", () -> {
            CountDownLatch firstReceived = new CountDownLatch(1), secondStarted = new CountDownLatch(1);
            CompletableFuture<Thread> writerThread = new CompletableFuture<Thread>();
            try (Rig rig = new Rig(peer -> {
                peer.handshake(4096); Packet open = peer.open("test:");
                Packet first = peer.receive(); equal("WRTE", first.command); bytes(new byte[] {1}, first.data);
                firstReceived.countDown();
                check(secondStarted.await(4, TimeUnit.SECONDS), "second writer started");
                peer.noPacket(); peer.okay(open);
                Packet second = peer.receive(); equal("WRTE", second.command); bytes(new byte[] {2}, second.data);
                peer.okay(open); peer.closed(open);
            })) {
                AdbStream stream = rig.connect().open("test:");
                Future<Void> first = async(() -> { writerThread.complete(Thread.currentThread()); stream.write(new byte[] {1}); return null; });
                check(firstReceived.await(4, TimeUnit.SECONDS), "first WRTE received");
                await(writerThread).interrupt();
                throwsType(java.io.InterruptedIOException.class, () -> await(first));
                Future<Void> second = async(() -> { secondStarted.countDown(); stream.write(new byte[] {2}); return null; });
                await(second); stream.close(); rig.done();
            }
        });
        bounded("OPEN rejection CLSE zero remote id", () -> {
            try (Rig rig = new Rig(peer -> {
                peer.handshake(4096); Packet open = peer.receive(); equal("OPEN", open.command);
                peer.send("CLSE", 0, open.local, new byte[0]);
            })) {
                AdbConnection connection = rig.connect(); throwsType(IOException.class, () -> connection.open("no:")); rig.done();
            }
        });
        bounded("remote CLSE replies and read returns EOF", () -> {
            try (Rig rig = new Rig(peer -> {
                peer.handshake(4096); Packet open = peer.open("test:");
                peer.send("CLSE", open.local + 100, open.local, new byte[0]);
                Packet reply = peer.receive(); equal("CLSE", reply.command); peer.checkIds(reply, open);
            })) {
                AdbStream stream = rig.connect().open("test:"); equal(-1, stream.read()); rig.done();
            }
        });
        // M9-09: about 260 thread hand-offs through the pipes; on a loaded machine (6 parallel JVMs,
        // load 27-29 on 10 cores) that took over 5 s in 9 of 48 runs. The guard is for hangs, not speed.
        bounded("sync push 1 MiB SHA256 DATA limit DONE mtime and QUIT", 30, () -> {
            byte[] source = new byte[1024 * 1024]; new Random(608).nextBytes(source);
            int mtime = 0x87654321;
            try (Rig rig = new Rig(peer -> {
                peer.handshake(8192); Packet open = peer.open("sync:"); Service service = new Service(peer, open);
                equal("/data/local/tmp/random,33206", service.request("SEND"));
                ByteArrayOutputStream actual = new ByteArrayOutputStream();
                int blocks = 0;
                while (actual.size() < source.length) {
                    int length = le(service.header("DATA"), 4);
                    check(length > 0 && length <= 65536, "sync DATA <= 64 KiB");
                    actual.write(AdbTest.read(service, length)); blocks++;
                }
                check(blocks >= 16, "multiple DATA blocks"); equal(mtime, le(service.header("DONE"), 4));
                bytes(MessageDigest.getInstance("SHA-256").digest(source), MessageDigest.getInstance("SHA-256").digest(actual.toByteArray()));
                peer.data(open, sync("OKAY", 0), false); service.quit();
            })) {
                try (SyncClient sync = rig.connect().sync()) { sync.push(new ByteArrayInputStream(source), "/data/local/tmp/random", 0100666, mtime); }
                rig.done();
            }
        });
        bounded("sync FAIL preserves peer reason", () -> {
            try (Rig rig = new Rig(peer -> {
                peer.handshake(4096); Packet open = peer.open("sync:"); Service service = new Service(peer, open);
                equal("/denied,420", service.request("SEND")); equal(123, le(service.header("DONE"), 4));
                peer.data(open, concat(sync("FAIL", 17), utf("permission denied")), false); service.quit();
            })) {
                try (SyncClient sync = rig.connect().sync()) {
                    try { sync.push(new ByteArrayInputStream(new byte[0]), "/denied", 0644, 123); throw new AssertionError("FAIL accepted"); }
                    catch (IOException error) { check(error.getMessage().contains("permission denied"), "peer FAIL reason"); }
                }
                rig.done();
            }
        });
        bounded("sync STAT parses unsigned mode size mtime", () -> {
            try (Rig rig = new Rig(peer -> {
                peer.handshake(4096); Packet open = peer.open("sync:"); Service service = new Service(peer, open);
                equal("/file", service.request("STAT"));
                byte[] stat = new byte[16]; System.arraycopy(utf("STAT"), 0, stat, 0, 4);
                put(stat, 4, 0100644); put(stat, 8, 0xfedcba98); put(stat, 12, 0x87654321);
                peer.data(open, Arrays.copyOfRange(stat, 0, 3), false);
                peer.data(open, Arrays.copyOfRange(stat, 3, stat.length), false); service.quit();
            })) {
                try (SyncClient sync = rig.connect().sync()) {
                    SyncClient.Stat stat = sync.stat("/file"); equal(0100644L, stat.mode); equal(0xfedcba98L, stat.size); equal(0x87654321L, stat.mtime);
                }
                rig.done();
            }
        });
        bounded("disconnect during push wakes push and waiting reader within 5 seconds", () -> {
            try (Rig rig = new Rig(peer -> {
                peer.handshake(4096); Packet push = peer.open("sync:"); peer.open("wait:");
                Service service = new Service(peer, push); service.request("SEND");
                equal(65536, le(service.header("DATA"), 4));
                // Close while the client still has DATA fragments awaiting acknowledgement.
                peer.receive(); peer.output.close(); peer.input.close();
            })) {
                AdbConnection connection = rig.connect(); SyncClient sync = connection.sync(); AdbStream reader = connection.open("wait:");
                Future<Void> push = async(() -> { sync.push(new ByteArrayInputStream(new byte[1024 * 1024]), "/file", 0644, 0); return null; });
                Future<Integer> reading = async(() -> reader.read());
                throwsType(IOException.class, () -> await(push)); throwsType(IOException.class, () -> await(reading)); rig.done();
            }
        });
        bounded("disconnect while OPEN is pending", () -> {
            try (Rig rig = new Rig(peer -> { peer.handshake(4096); equal("OPEN", peer.receive().command); peer.output.close(); })) {
                AdbConnection connection = rig.connect(); throwsType(IOException.class, () -> connection.open("wait:")); rig.done();
            }
        });
        // M9-09: the fake adbd itself must take the order a loaded machine produces.
        bounded("fake adbd holds a WRTE that overtakes the reader's ACK", () -> {
            PipedInputStream in = new PipedInputStream(65536), sink = new PipedInputStream(65536);
            PipedOutputStream feed = new PipedOutputStream(in), out = new PipedOutputStream(sink);
            Peer peer = new Peer(in, out), client = new Peer(sink, feed);
            Packet open = new Packet("OPEN", 1, 0, new byte[0]);
            client.send("WRTE", 1, 101, sync("QUIT", 0));
            client.send("OKAY", 1, 101, new byte[0]);
            peer.data(open, sync("OKAY", 0), false);
            Packet next = peer.receive();
            equal("WRTE", next.command); bytes(sync("QUIT", 0), next.data);
        });
        // M9-09: an OPEN adbd never answers ends in an IOException, not a wait without end.
        bounded("unanswered OPEN times out; a late OKAY is closed and the link stays usable", () -> {
            equal(20_000L, AdbConnection.OPEN_MS);
            CountDownLatch late = new CountDownLatch(1), answered = new CountDownLatch(1);
            try (Rig rig = new Rig(peer -> {
                peer.handshake(4096);
                Packet first = peer.receive(); equal("OPEN", first.command); bytes(utf("sync:\0"), first.data);
                check(late.await(4, TimeUnit.SECONDS), "the client gave up on the OPEN");
                peer.send("OKAY", first.local + 100, first.local, new byte[0]);
                Packet reply = peer.receive();
                equal("CLSE", reply.command); equal(0, reply.local); equal(first.local + 100, reply.remote);
                answered.countDown();
                peer.closed(peer.open("wait:"));
            })) {
                AdbConnection connection = rig.connect();
                throwsType(IllegalArgumentException.class, () -> connection.open("sync:", 0));
                long start = System.nanoTime();
                try { connection.open("sync:", 300); throw new AssertionError("an unanswered OPEN returned"); }
                catch (IOException error) { check(error.getMessage().contains("not answered"), error.getMessage()); }
                long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
                check(took >= 250 && took < 3000, "bounded OPEN wait took " + took + " ms");
                late.countDown();
                check(answered.await(4, TimeUnit.SECONDS), "the late OKAY got its CLSE");
                connection.open("wait:").close(); rig.done();
            }
        });
        bounded("codec rejects corrupt magic oversized and truncated payload", () -> {
            byte[] header = new byte[24]; System.arraycopy(utf("WRTE"), 0, header, 0, 4);
            throwsType(IOException.class, () -> AdbMessage.read(new ByteArrayInputStream(header), 4096));
            put(header, 20, ~le(header, 0)); put(header, 12, 4097);
            throwsType(IOException.class, () -> AdbMessage.read(new ByteArrayInputStream(header), 4096));
            put(header, 12, 1);
            throwsType(IOException.class, () -> AdbMessage.read(new ByteArrayInputStream(header), 4096));
        });
        bounded("shell missing exit is an IOException", () -> {
            throwsType(IOException.class, () -> ShellResult.read(new ByteArrayInputStream(shell(1, utf("partial")))));
        });
        workers.shutdownNow();
    }
}
