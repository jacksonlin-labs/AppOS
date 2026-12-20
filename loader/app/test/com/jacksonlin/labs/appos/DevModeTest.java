package com.jacksonlin.labs.appos;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.atomic.AtomicInteger;
import static com.jacksonlin.labs.appos.JvmTests.*;

/** M6-09: DevMode.Bridge over loopback sockets; a fake adbd stands in for the guest. */
final class DevModeTest {
    /** The guest end: a loopback socket to the fake adbd. */
    static final class SocketGuest implements DevMode.Guest {
        final Socket s;
        SocketGuest(Socket s) { this.s = s; }
        @Override public InputStream in() throws IOException { return s.getInputStream(); }
        @Override public OutputStream out() throws IOException { return s.getOutputStream(); }
        @Override public void shutdownOutput() throws IOException { s.shutdownOutput(); }
        @Override public void close() throws IOException { s.close(); }
    }

    interface Behaviour { void serve(Socket s) throws Exception; }

    /** A fake adbd on loopback: each connection served on its own thread. */
    static final class Fake implements AutoCloseable {
        final ServerSocket server;
        final AtomicInteger connections = new AtomicInteger();
        final List<Socket> held = new ArrayList<Socket>();
        Fake(final Behaviour behaviour) throws IOException {
            server = new ServerSocket(0, 50, DevMode.loopback());
            Thread t = new Thread(() -> {
                while (true) {
                    final Socket s;
                    try { s = server.accept(); } catch (IOException e) { return; }
                    connections.incrementAndGet();
                    synchronized (held) { held.add(s); }
                    Thread c = new Thread(() -> {
                        try { behaviour.serve(s); } catch (Exception ignored) { }
                    });
                    c.setDaemon(true);
                    c.start();
                }
            });
            t.setDaemon(true);
            t.start();
        }
        DevMode.Opener opener() {
            return () -> new SocketGuest(new Socket(DevMode.loopback(), server.getLocalPort()));
        }
        @Override public void close() throws IOException {
            server.close();
            synchronized (held) { for (Socket s : held) s.close(); }
        }
    }

    static final Behaviour ECHO = s -> {
        DevMode.copy(s.getInputStream(), s.getOutputStream());
        s.shutdownOutput();
    };

    static Socket client(DevMode.Bridge b) throws IOException {
        Socket c = new Socket();
        c.connect(new InetSocketAddress(DevMode.loopback(), b.port()), 5000);
        c.setSoTimeout(10000);
        return c;
    }

    static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        return out.toByteArray();
    }

    /** -1 (EOF) or a reset; anything else is data, which it must not be. */
    static boolean ended(Socket c) {
        try { return c.getInputStream().read() == -1; }
        catch (IOException e) { return !(e instanceof java.net.SocketTimeoutException); }
    }

    static void waitFor(java.util.function.BooleanSupplier cond, String why) throws Exception {
        long until = System.currentTimeMillis() + 10000;
        while (!cond.getAsBoolean()) {
            check(System.currentTimeMillis() < until, why);
            Thread.sleep(20);
        }
    }

    static void run() {
        test("DevMode is off until turned on: no port, nothing kept", () -> {
            equal(-1, DevMode.port());
            check(!DevMode.on(), "on by default");
            check(!DevMode.starting(), "starting by default");
        });
        test("DevMode command names 127.0.0.1 and the port", () -> {
            equal("adb connect 127.0.0.1:40123", DevMode.connectCommand(40123));
        });
        test("DevMode guest port is adbd's 5555", () -> equal(5555, DevMode.GUEST_ADB_PORT));
        test("DevMode bridge listens on 127.0.0.1 only, on a system-chosen port", () -> {
            try (Fake fake = new Fake(ECHO)) {
                DevMode.Bridge b = new DevMode.Bridge(DevMode.loopback(), fake.opener());
                try {
                    equal("127.0.0.1", b.address().getHostAddress());
                    check(b.port() > 0, "no port");
                } finally { b.close(); }
            }
        });
        test("DevMode bridge refuses the wildcard and non-loopback addresses", () -> {
            DevMode.Opener none = () -> { throw new IOException("not used"); };
            throwsType(IOException.class, () -> new DevMode.Bridge(InetAddress.getByAddress(new byte[] {0, 0, 0, 0}), none));
            throwsType(IOException.class, () -> new DevMode.Bridge(InetAddress.getByAddress(new byte[16]), none));
            throwsType(IOException.class, () -> new DevMode.Bridge(InetAddress.getByAddress(new byte[] {10, 0, 2, 15}), none));
            throwsType(IOException.class, () -> new DevMode.Bridge(InetAddress.getByAddress(new byte[] {(byte) 192, (byte) 168, 31, 2}), none));
        });
        test("DevMode bridge copies both ways, one guest stream per connection", () -> {
            try (Fake fake = new Fake(ECHO)) {
                DevMode.Bridge b = new DevMode.Bridge(DevMode.loopback(), fake.opener()).start();
                try {
                    for (int i = 1; i <= 2; i++) {
                        try (Socket c = client(b)) {
                            byte[] msg = ("CNXN " + i).getBytes("UTF-8");
                            c.getOutputStream().write(msg);
                            c.shutdownOutput();
                            bytes(msg, readAll(c.getInputStream()));
                        }
                        equal(i, fake.connections.get());
                    }
                    waitFor(() -> b.connections() == 0, "connections not released");
                    equal(2, b.accepted());
                } finally { b.close(); }
            }
        });
        test("DevMode bridge carries 4 MiB each way intact", () -> {
            try (Fake fake = new Fake(ECHO)) {
                DevMode.Bridge b = new DevMode.Bridge(DevMode.loopback(), fake.opener()).start();
                try (Socket c = client(b)) {
                    final byte[] data = new byte[4 << 20];
                    new Random(9).nextBytes(data);
                    Thread w = new Thread(() -> {
                        try { c.getOutputStream().write(data); c.shutdownOutput(); } catch (IOException ignored) { }
                    });
                    w.start();
                    byte[] back = readAll(c.getInputStream());
                    w.join();
                    bytes(data, back);
                } finally { b.close(); }
            }
        });
        test("DevMode bridge passes a half close on and the answer after it", () -> {
            Behaviour late = s -> {
                byte[] got = readAll(s.getInputStream());      // EOF: the client's half close
                s.getOutputStream().write(("after " + got.length).getBytes("UTF-8"));
                s.close();
            };
            try (Fake fake = new Fake(late)) {
                DevMode.Bridge b = new DevMode.Bridge(DevMode.loopback(), fake.opener()).start();
                try (Socket c = client(b)) {
                    c.getOutputStream().write(new byte[7]);
                    c.shutdownOutput();
                    equal("after 7", new String(readAll(c.getInputStream()), "UTF-8"));
                } finally { b.close(); }
            }
        });
        test("DevMode bridge: the guest closing ends the connection", () -> {
            Behaviour hangup = s -> { s.getOutputStream().write('x'); s.close(); };
            try (Fake fake = new Fake(hangup)) {
                DevMode.Bridge b = new DevMode.Bridge(DevMode.loopback(), fake.opener()).start();
                try (Socket c = client(b)) {
                    equal((int) 'x', c.getInputStream().read());
                    check(ended(c), "no EOF after the guest closed");
                    c.close();
                    waitFor(() -> b.connections() == 0, "connection not released");
                } finally { b.close(); }
            }
        });
        test("DevMode bridge: no guest stream, the connection ends", () -> {
            DevMode.Opener refused = () -> { throw new ConnectException("ECONNREFUSED"); };
            DevMode.Bridge b = new DevMode.Bridge(DevMode.loopback(), refused).start();
            try (Socket c = client(b)) {
                check(ended(c), "connection kept without a guest stream");
                waitFor(() -> b.connections() == 0, "connection not released");
            } finally { b.close(); }
        });
        test("DevMode bridge close: the port is gone and open connections end", () -> {
            Behaviour hold = s -> readAll(s.getInputStream());
            try (Fake fake = new Fake(hold)) {
                DevMode.Bridge b = new DevMode.Bridge(DevMode.loopback(), fake.opener()).start();
                int port = b.port();
                Socket c = client(b);
                try {
                    waitFor(() -> fake.connections.get() == 1, "guest stream not opened");
                    b.close();
                    check(b.isClosed(), "not closed");
                    check(ended(c), "open connection survived close");
                    equal(0, b.connections());
                    throwsType(IOException.class, () -> {
                        try (Socket again = new Socket()) {
                            again.connect(new InetSocketAddress(DevMode.loopback(), port), 2000);
                        }
                    });
                    // The guest end was closed too: the fake adbd sees EOF.
                    synchronized (fake.held) {
                        Socket g = fake.held.get(0);
                        g.setSoTimeout(5000);
                        check(ended(g), "guest stream survived close");
                    }
                } finally { c.close(); }
            }
        });
        test("DevMode bridge holds at most CONNECTIONS_MAX connections", () -> {
            // As adbd: a connection whose client went away is closed.
            Behaviour hold = s -> { readAll(s.getInputStream()); s.close(); };
            try (Fake fake = new Fake(hold)) {
                DevMode.Bridge b = new DevMode.Bridge(DevMode.loopback(), fake.opener()).start();
                List<Socket> open = new ArrayList<Socket>();
                try {
                    for (int i = 0; i < DevMode.CONNECTIONS_MAX; i++) open.add(client(b));
                    waitFor(() -> fake.connections.get() == DevMode.CONNECTIONS_MAX, "connections not bridged");
                    try (Socket extra = client(b)) {
                        check(ended(extra), "connection past the limit kept");
                    }
                    equal(1, b.refused());
                    equal(DevMode.CONNECTIONS_MAX, fake.connections.get());
                    open.remove(0).close();
                    waitFor(() -> b.connections() == DevMode.CONNECTIONS_MAX - 1, "slot not freed");
                    open.add(client(b));
                    waitFor(() -> fake.connections.get() == DevMode.CONNECTIONS_MAX + 1, "freed slot not usable");
                } finally {
                    for (Socket s : open) s.close();
                    b.close();
                }
            }
        });
    }
}
