package com.jacksonlin.labs.appos;

import com.jacksonlin.labs.appos.adb.AdbConnection;
import com.jacksonlin.labs.appos.adb.ShellResult;
import com.jacksonlin.labs.appos.adb.SyncClient;
import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import static com.jacksonlin.labs.appos.JvmTests.*;

/**
 * M6-10: replays sessions recorded against a real guest adbd (fixtures/adb/real-adbd-*.txt,
 * research/m6/m6-10/AdbRecord.java). The peer sends adbd's packets as recorded and checks the
 * client's against the recording, byte for byte; a run of client packets between two adbd
 * packets may come in any order (the reader thread's OKAY and the caller's next packet race).
 */
final class AdbReplayTest {
    interface Client { void run(AdbConnection adb) throws Exception; }

    static final class Entry {
        final boolean client;
        final byte[] packet;
        Entry(boolean client, byte[] packet) { this.client = client; this.packet = packet; }
    }

    static List<Entry> load(File file) throws IOException {
        List<Entry> entries = new ArrayList<Entry>();
        for (String line : Files.readAllLines(file.toPath(), StandardCharsets.UTF_8)) {
            if (line.isEmpty() || line.startsWith("#")) continue;
            check(line.startsWith("C ") || line.startsWith("S "), "transcript line " + line.substring(0, Math.min(10, line.length())));
            String hex = line.substring(2);
            byte[] packet = new byte[hex.length() / 2];
            for (int n = 0; n < packet.length; n++)
                packet[n] = (byte) Integer.parseInt(hex.substring(2 * n, 2 * n + 2), 16);
            entries.add(new Entry(line.charAt(0) == 'C', packet));
        }
        return entries;
    }

    private static byte[] readPacket(InputStream in) throws IOException {
        byte[] header = readN(in, 24);
        int length = (header[12] & 255) | (header[13] & 255) << 8 | (header[14] & 255) << 16 | (header[15] & 255) << 24;
        check(length >= 0 && length <= 1024 * 1024, "client packet length");
        byte[] all = Arrays.copyOf(header, 24 + length);
        byte[] body = readN(in, length);
        System.arraycopy(body, 0, all, 24, length);
        return all;
    }

    private static byte[] readN(InputStream in, int length) throws IOException {
        byte[] data = new byte[length];
        int at = 0;
        while (at < length) {
            int count = in.read(data, at, length - at);
            if (count < 0) throw new EOFException("client closed after " + at + " of " + length);
            at += count;
        }
        return data;
    }

    private static String describe(byte[] packet) {
        String command = new String(packet, 0, 4, StandardCharsets.US_ASCII);
        StringBuilder hex = new StringBuilder();
        for (int n = 0; n < Math.min(packet.length, 48); n++) hex.append(String.format("%02x", packet[n] & 255));
        return command + "(" + (packet.length - 24) + " bytes) " + hex;
    }

    /** A replay that has not finished in this long is stuck: it fails instead of hanging. */
    static final long DEADLINE_S = 120;

    private static boolean take(List<byte[]> packets, byte[] packet) {
        for (int n = 0; n < packets.size(); n++) {
            if (Arrays.equals(packets.get(n), packet)) { packets.remove(n); return true; }
        }
        return false;
    }

    private static String command(Entry entry) { return new String(entry.packet, 0, 4, StandardCharsets.US_ASCII); }

    /**
     * Client packets after entry {@code at} that may overtake the current run: those of the later
     * client runs reached by crossing only adbd CLSE packets. A CLSE from adbd never lets the
     * caller do anything (it closes on the exit frame and opens the next service on its own), so
     * those packets need nothing from adbd still unsent; a packet behind an adbd OKAY or WRTE
     * does, and must wait for it.
     */
    static List<Integer> overtaking(List<Entry> script, int at) {
        List<Integer> reach = new ArrayList<Integer>();
        for (int i = at; i < script.size(); i++) {
            if (script.get(i).client) reach.add(i);
            else if (!command(script.get(i)).equals("CLSE")) break;
        }
        return reach;
    }

    private static void quietly(java.io.Closeable c) {
        try { c.close(); } catch (IOException ignored) { }
    }

    /** The peer's side of the transport. */
    interface Wire {
        void send(byte[] packet) throws IOException;
        byte[] receive() throws IOException;
    }

    /**
     * Plays adbd: sends its packets as recorded and checks the client's. Within a client run any
     * order goes; a packet of a later run may come before the current run is complete when only
     * adbd CLSE packets lie between (see overtaking and replay) and is counted in its own run.
     * Anything else fails. {@code position} tracks the entry.
     */
    static void serve(List<Entry> script, Wire wire, AtomicInteger position) throws IOException {
        List<byte[]> early = new ArrayList<byte[]>();
        int at = 0;
        while (at < script.size()) {
            position.set(at);
            if (!script.get(at).client) {
                wire.send(script.get(at++).packet);
                continue;
            }
            List<byte[]> expected = new ArrayList<byte[]>();
            while (at < script.size() && script.get(at).client) expected.add(script.get(at++).packet);
            // Packets that came early are counted in the run they belong to; the rest wait on.
            for (java.util.Iterator<byte[]> it = early.iterator(); it.hasNext(); ) {
                if (take(expected, it.next())) it.remove();
            }
            List<byte[]> ahead = new ArrayList<byte[]>();
            for (int index : overtaking(script, at)) ahead.add(script.get(index).packet);
            for (byte[] got : early) check(take(ahead, got), "an early packet is still within reach");
            while (!expected.isEmpty()) {
                byte[] got = wire.receive();
                if (take(expected, got)) continue;
                if (take(ahead, got)) { early.add(got); continue; }
                throw new AssertionError("client sent " + describe(got) + " before entry " + at
                        + "; expected one of " + expected.size() + ", first " + describe(expected.get(0)));
            }
        }
        check(early.isEmpty(), "client packets past the transcript's end");
        position.set(script.size());
    }

    /**
     * Runs the client against the recording; the peer must reach the transcript's end.
     *
     * <p>M9-09: two client threads write. The caller closes a shell stream as soon as it has read
     * the exit frame and opens the next service, while the reader thread is still to send that
     * frame's transport OKAY (AdbTest's Peer.data allows the same race). So the caller's CLSE and
     * OPEN may arrive before that OKAY, even when the recording has adbd's CLSE packets (one or
     * two) between them: such packets are set aside and counted in their own run. Anything else
     * out of order fails. A failing peer closes both pipes, so the client's reader
     * sees EOF and its writes fail instead of waiting forever for a packet that never comes; past
     * DEADLINE_S the replay is cut the same way.
     */
    static void replay(List<Entry> script, Client client) throws Exception {
        final PipedInputStream clientIn = new PipedInputStream(2 * 1024 * 1024);
        final PipedInputStream serverIn = new PipedInputStream(2 * 1024 * 1024);
        final PipedOutputStream clientOut = new PipedOutputStream(serverIn);
        final PipedOutputStream serverOut = new PipedOutputStream(clientIn);
        final CountDownLatch stop = new CountDownLatch(1), through = new CountDownLatch(1);
        final AtomicInteger position = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(1, body -> {
            Thread t = new Thread(body, "replay-adbd");
            t.setDaemon(true);
            return t;
        });
        Future<Void> peer = pool.submit(() -> {
            try {
                serve(script, new Wire() {
                    @Override public void send(byte[] packet) throws IOException {
                        serverOut.write(packet);
                        serverOut.flush();
                    }
                    @Override public byte[] receive() throws IOException { return readPacket(serverIn); }
                }, position);
                through.countDown();
                return null;
            } catch (Throwable error) {
                // Unblock the client: a stuck awaitOpen or read now ends in an IOException.
                quietly(serverOut);
                quietly(serverIn);
                throw error;
            } finally {
                // Piped streams need their last writer alive until the client is done.
                stop.await(10, TimeUnit.SECONDS);
            }
        });
        final java.util.concurrent.atomic.AtomicReference<AdbConnection> live =
                new java.util.concurrent.atomic.AtomicReference<AdbConnection>();
        final CountDownLatch finished = new CountDownLatch(1);
        final java.util.concurrent.atomic.AtomicBoolean cut = new java.util.concurrent.atomic.AtomicBoolean();
        Thread watchdog = new Thread(() -> {
            try {
                if (finished.await(DEADLINE_S, TimeUnit.SECONDS)) return;
            } catch (InterruptedException error) { return; }
            cut.set(true);
            AdbConnection adb = live.get();
            if (adb != null) adb.close();
            quietly(serverOut);
            quietly(serverIn);
            quietly(clientIn);
            quietly(clientOut);
        }, "replay-watchdog");
        watchdog.setDaemon(true);
        watchdog.start();
        Throwable failure = null;
        AdbConnection adb = null;
        try {
            adb = AdbConnection.connect(clientIn, clientOut);
            live.set(adb);
            client.run(adb);
            // The peer has the rest of the transcript (closing packets) to get through.
            if (!through.await(3, TimeUnit.SECONDS) && !peer.isDone())
                throw new AssertionError("the client stopped before the transcript's end");
        } catch (Throwable error) {
            failure = error;
        }
        finished.countDown();
        if (adb != null) adb.close();
        stop.countDown();
        try {
            peer.get(3, TimeUnit.SECONDS);
        } catch (ExecutionException error) {
            // The peer's mismatch is the root cause; the client's IOException only follows from it.
            Throwable cause = error.getCause();
            if (failure != null && failure != cause) cause.addSuppressed(failure);
            failure = cause;
        } catch (java.util.concurrent.TimeoutException error) {
            if (failure == null) failure = new AssertionError("the replay peer did not finish", error);
        } finally {
            pool.shutdownNow();
            clientIn.close();
            serverIn.close();
        }
        // A cut replay fails even when nothing else did (it finished just as the watchdog fired).
        if (failure == null && cut.get()) failure = new AssertionError("the replay watchdog fired");
        if (failure != null && cut.get())
            failure = new AssertionError("replay stuck past " + DEADLINE_S + " s at transcript entry "
                    + position.get() + " of " + script.size(), failure);
        if (failure instanceof Exception) throw (Exception) failure;
        if (failure instanceof Error) throw (Error) failure;
        if (failure != null) throw new AssertionError(failure);
    }

    static String utf(byte[] b) { return new String(b, StandardCharsets.UTF_8); }

    static byte[] fixture() {
        byte[] data = new byte[70000];
        int x = 0x6d0610;
        for (int n = 0; n < data.length; n++) {
            x = x * 1103515245 + 12345;
            data[n] = (byte) (x >>> 16);
        }
        return data;
    }

    static String sha256(byte[] data) throws Exception {
        StringBuilder s = new StringBuilder();
        for (byte b : MessageDigest.getInstance("SHA-256").digest(data)) s.append(String.format("%02x", b & 255));
        return s.toString();
    }

    /** AdbRecord's install mode, with its seed and mtime: the same commands, byte for byte. */
    static void installs(AdbConnection adb, File apks) throws Exception {
        java.util.Random random = new java.util.Random(0x6d0610L);
        String[][] sets = {{"p0-hello.apk"}, {"split-config.zh.apk", "split-base.apk", "split-config.arm64_v8a.apk"}};
        String[] steps = {"install", "install-commit"};
        String[] packages = {"dev.appos.p0.hello", "dev.appos.testsplit"};
        for (int s = 0; s < sets.length; s++) {
            List<File> files = new ArrayList<File>();
            for (String name : sets[s]) files.add(new File(apks, name));
            Install.Checked c = Install.check(files);
            check(c.ok(), "the fixtures pass the check");
            equal(packages[s], c.verdict.packageName);
            List<Install.Part> parts = new ArrayList<Install.Part>();
            for (File f : Install.ordered(files, c.order())) parts.add(Install.file(f));
            final List<Install.Step> seen = new ArrayList<Install.Step>();
            Install.Result r = Install.run(adb, packages[s], parts, random, 1700000000, new Install.Listener() {
                @Override public void step(Install.Step step, long pushed, long total) {
                    if (seen.isEmpty() || seen.get(seen.size() - 1) != step) seen.add(step);
                }
            });
            equal(Install.Result.Kind.OK, r.kind);
            equal(steps[s], r.step);
            check(r.cleaned, "the staging directory is gone");
            equal("安装成功。", r.message(true));
            equal(java.util.Arrays.asList(Install.Step.PUSH, Install.Step.INSTALL, Install.Step.CLEAN, Install.Step.DONE), seen);
        }
        // The ABI check would have refused it; pm refuses it too, and says why.
        Install.Result bad = Install.run(adb, "dev.appos.testnoarm64",
                java.util.Collections.singletonList(Install.file(new File(apks, "noarm64.apk"))), random, 1700000000,
                Install.QUIET);
        equal(Install.Result.Kind.PM, bad.kind);
        equal("install", bad.step);
        equal("INSTALL_FAILED_NO_MATCHING_ABIS", bad.outcome.code);
        check(bad.cleaned, "cleaned after a refusal too");
        check(bad.message(true).contains("arm64-v8a"), bad.message(true));
        Install.Opened opened = Install.open(adb, "dev.appos.p0.hello");
        equal("dev.appos.p0.hello/.Main", opened.component);
        check(opened.ok(), "am start: " + opened.text);
        for (String pkg : packages) equal(0, adb.shell("pm uninstall " + pkg).exitCode);
    }

    /** Feeds serve() the client packets in the given order of script indexes. */
    private static void serveInOrder(List<Entry> script, List<Integer> order) throws IOException {
        final java.util.ArrayDeque<byte[]> queue = new java.util.ArrayDeque<byte[]>();
        for (int index : order) queue.add(script.get(index).packet);
        serve(script, new Wire() {
            @Override public void send(byte[] packet) { }
            @Override public byte[] receive() throws IOException {
                if (queue.isEmpty()) throw new EOFException("no more client packets");
                return queue.poll();
            }
        }, new AtomicInteger());
    }

    /**
     * The reader's OKAY for each shell exit frame: adbd's WRTE whose last shell v2 frame is the
     * exit (id 3, length 1), then the first client OKAY for that stream after it.
     */
    private static List<Integer> exitOkays(List<Entry> script) {
        List<Integer> found = new ArrayList<Integer>();
        for (int i = 0; i < script.size(); i++) {
            Entry e = script.get(i);
            int n = e.packet.length;
            if (e.client || !command(e).equals("WRTE") || n < 24 + 6 || e.packet[n - 6] != 3
                    || e.packet[n - 5] != 1 || e.packet[n - 4] != 0 || e.packet[n - 3] != 0 || e.packet[n - 2] != 0) continue;
            for (int j = i + 1; j < script.size(); j++) {
                Entry c = script.get(j);
                // The ACK names the stream the other way round: its local is the WRTE's remote.
                if (c.client && command(c).equals("OKAY") && Arrays.equals(Arrays.copyOfRange(c.packet, 4, 12),
                        concat(Arrays.copyOfRange(e.packet, 8, 12), Arrays.copyOfRange(e.packet, 4, 8)))) {
                    found.add(j);
                    break;
                }
            }
        }
        return found;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] both = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, both, a.length, b.length);
        return both;
    }

    private static List<Integer> clientOrder(List<Entry> script) {
        List<Integer> order = new ArrayList<Integer>();
        for (int i = 0; i < script.size(); i++) if (script.get(i).client) order.add(i);
        return order;
    }

    /** The recorded client order with {@code moved} put right after {@code after}. */
    private static List<Integer> moved(List<Entry> script, int moved, int after) {
        List<Integer> order = clientOrder(script);
        order.remove(Integer.valueOf(moved));
        order.add(order.indexOf(after) + 1, moved);
        return order;
    }

    /** The first client packet behind an adbd packet other than CLSE, after entry {@code at}. */
    private static int behindServer(List<Entry> script, int at) {
        boolean gated = false;
        for (int i = at; i < script.size(); i++) {
            if (!script.get(i).client) gated |= !command(script.get(i)).equals("CLSE");
            else if (gated) return i;
        }
        return -1;
    }

    /** M9-09: the peer's ordering rule, and a mismatch ending the replay instead of hanging it. */
    static void ordering(final File basic, final File install) {
        for (final File file : new File[] {basic, install}) {
            test("adb replay peer " + file.getName() + ": the caller's CLSE and next OPEN may overtake each exit OKAY", () -> {
                List<Entry> script = load(file);
                serveInOrder(script, clientOrder(script));
                List<Integer> spots = exitOkays(script);
                check(!spots.isEmpty(), "the transcript has shell exits");
                int acrossTwo = 0;
                for (int okay : spots) {
                    // Independent of overtaking(): the caller's next OPEN, past adbd CLSEs only.
                    int open = -1, servers = 0;
                    for (int i = okay + 1; i < script.size() && open < 0; i++) {
                        if (!script.get(i).client) {
                            if (!command(script.get(i)).equals("CLSE")) break;
                            servers++;
                        } else if (command(script.get(i)).equals("OPEN")) open = i;
                    }
                    if (open < 0) continue;
                    if (servers >= 2) acrossTwo++;
                    serveInOrder(script, moved(script, okay, open));
                }
                // The install recording has the case the gate found: the next OPEN behind two adbd CLSEs.
                if (file == install) check(acrossTwo >= 2, "install exits with the next OPEN two runs ahead: " + acrossTwo);
            });
            test("adb replay peer " + file.getName() + ": a packet behind an adbd OKAY or WRTE is still a mismatch", () -> {
                List<Entry> script = load(file);
                int checked = 0;
                for (int okay : exitOkays(script)) {
                    int gated = behindServer(script, okay + 1);
                    if (gated < 0) continue;
                    List<Integer> order = clientOrder(script);
                    order.remove(Integer.valueOf(gated));
                    order.add(order.indexOf(okay), gated);
                    try { serveInOrder(script, order); throw new IllegalStateException("accepted entry " + gated + " early"); }
                    catch (AssertionError error) { check(error.getMessage().contains("client sent"), error.getMessage()); }
                    checked++;
                }
                check(checked > 0, "some exit has a gated packet after it");
            });
        }
        test("adb replay: a transcript mismatch fails within seconds instead of hanging", () -> {
            List<Entry> script = new ArrayList<Entry>(load(basic));
            int open = -1;
            for (int i = 0; i < script.size() && open < 0; i++) {
                if (script.get(i).client && command(script.get(i)).equals("OPEN")
                        && utf(script.get(i).packet).substring(24).startsWith("sync:")) open = i;
            }
            check(open > 0, "the transcript opens sync:");
            byte[] changed = script.get(open).packet.clone();
            changed[changed.length - 2] ^= 1;
            script.set(open, new Entry(true, changed));
            ExecutorService one = Executors.newSingleThreadExecutor(body -> {
                Thread t = new Thread(body, "replay-mismatch");
                t.setDaemon(true);
                return t;
            });
            try {
                Future<Throwable> outcome = one.submit(() -> {
                    try {
                        replay(script, adb -> {
                            adb.shell("echo appos-m6-10; echo to-stderr >&2; id -u; exit 3");
                            adb.sync().close();
                        });
                        return null;
                    } catch (Throwable error) { return error; }
                });
                Throwable error;
                // Well under AdbConnection.OPEN_MS: the failing peer closing the pipes is what ends it.
                try { error = outcome.get(15, TimeUnit.SECONDS); }
                catch (java.util.concurrent.TimeoutException timeout) { throw new AssertionError("the replay hung on a mismatch"); }
                check(error instanceof AssertionError, "the peer's mismatch is reported: " + error);
                check(error.getMessage().contains("client sent OPEN"), error.getMessage());
            } finally { one.shutdownNow(); }
        });
    }

    static void run(File fixtures) {
        File[] recorded = new File(fixtures, "adb").listFiles((dir, name) -> name.startsWith("real-install-") && name.endsWith(".txt"));
        test("install replay: a recorded real install session exists", () -> check(recorded != null && recorded.length > 0, "no fixtures/adb/real-install-*.txt"));
        if (recorded != null) {
            Arrays.sort(recorded);
            for (final File one : recorded) {
                test("install replay " + one.getName() + ": single APK, three-part split, pm's refusal, open", () ->
                        replay(load(one), adb -> installs(adb, new File(fixtures, "apkcheck"))));
            }
        }
        File[] basics = new File(fixtures, "adb").listFiles((dir, name) -> name.startsWith("real-adbd-") && name.endsWith(".txt"));
        test("adb replay: a recorded real adbd session exists", () -> check(basics != null && basics.length > 0, "no fixtures/adb/real-adbd-*.txt"));
        if (basics == null) return;
        Arrays.sort(basics);
        if (basics.length > 0 && recorded != null && recorded.length > 0) ordering(basics[0], recorded[0]);
        for (final File basic : basics) {
            test("adb replay " + basic.getName() + ": CNXN, shell v2 exit 3, sync STAT and SEND, sha256", () -> {
                replay(load(basic), adb -> {
                    equal(1024 * 1024, adb.peerMaxData());
                    ShellResult a = adb.shell("echo appos-m6-10; echo to-stderr >&2; id -u; exit 3");
                    equal("appos-m6-10\n2000\n", utf(a.stdout));
                    equal("to-stderr\n", utf(a.stderr));
                    equal(3, a.exitCode);
                    try (SyncClient sync = adb.sync()) {
                        SyncClient.Stat st = sync.stat("/system/bin/sh");
                        equal(0100755L, st.mode);
                        check(st.size > 0, "sh has a size");
                        sync.push(new ByteArrayInputStream(fixture()), "/data/local/tmp/appos-m6-10-fixture.bin", 0644, 1700000000);
                    }
                    ShellResult b = adb.shell("sha256sum /data/local/tmp/appos-m6-10-fixture.bin; rm -f /data/local/tmp/appos-m6-10-fixture.bin");
                    equal(0, b.exitCode);
                    equal(sha256(fixture()) + "  /data/local/tmp/appos-m6-10-fixture.bin\n", utf(b.stdout));
                });
            });
        }
    }
}
