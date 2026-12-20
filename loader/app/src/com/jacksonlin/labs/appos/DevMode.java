package com.jacksonlin.labs.appos;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * M6-09: developer mode (docs/10 D5; docs/12 §12, §4.8; docs/11 F-DBG-01..03).
 *
 * <p>Off by default and held only in this process's memory: nothing is written, so a new
 * process (and, through Main, the end of each instance) starts with it off. While on, the App
 * listens on the host's loopback address only (127.0.0.1, port 0: the system picks), and
 * each accepted connection gets its own stream to the guest's adbd through the control
 * channel's {@code open-local tcp 5555} (§4.8); bytes are copied both ways, a half close is
 * passed on. There is no other address to choose: no LAN debugging (D5). The guest holds no
 * host socket for this: the listener and the accepted sockets are the App's.
 *
 * <p>Bridge, below, uses no Android class (the JVM tests run it over two loopback sockets);
 * the state and the notification after it do. What crosses the bridge is the guest's and the
 * connecting App's: copied, never parsed.
 */
final class DevMode {
    private DevMode() {}

    /** The guest's adbd (docs/12 §12). */
    static final int GUEST_ADB_PORT = 5555;
    /** Connections at once; past it a new one is closed at once. */
    static final int CONNECTIONS_MAX = 8;
    static final int BACKLOG = 8;

    /** The guest end of one connection. */
    interface Guest extends Closeable {
        InputStream in() throws IOException;
        OutputStream out() throws IOException;
        /** No more bytes toward the guest (the host side's EOF). */
        void shutdownOutput() throws IOException;
    }

    /** A new stream to the guest's adbd, for one accepted connection. */
    interface Opener {
        Guest open() throws IOException, InterruptedException;
    }

    /** The loopback address the listener binds: IPv4 127.0.0.1, as the command shows. */
    static InetAddress loopback() throws IOException {
        return InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1});
    }

    /** One listener and its connections. Closing it closes the listener and every connection. */
    static final class Bridge implements Closeable {
        private final ServerSocket server;
        private final Opener opener;
        /** Every open end, peers and guest streams, for close(). */
        private final Set<Closeable> live = new HashSet<Closeable>();
        private final Set<Socket> peers = new HashSet<Socket>();
        private boolean closed;
        private int accepted, refused;

        /** Binds address:0. Anything but a loopback address is refused. */
        Bridge(InetAddress address, Opener opener) throws IOException {
            if (!address.isLoopbackAddress()) throw new IOException("devmode: not a loopback address: " + address);
            this.opener = opener;
            server = new ServerSocket(0, BACKLOG, address);
            InetAddress bound = server.getInetAddress();
            if (bound == null || !bound.isLoopbackAddress()) {
                server.close();
                throw new IOException("devmode: bound to " + bound + ", not loopback");
            }
        }

        int port() { return server.getLocalPort(); }
        InetAddress address() { return server.getInetAddress(); }

        /** Accepted connections still open. */
        synchronized int connections() { return peers.size(); }
        synchronized int accepted() { return accepted; }
        synchronized int refused() { return refused; }
        synchronized boolean isClosed() { return closed; }

        /** The accept loop, on its own daemon thread. */
        Bridge start() {
            Thread t = new Thread(new Runnable() {
                @Override public void run() { acceptLoop(); }
            }, "appos-devmode-accept");
            t.setDaemon(true);
            t.start();
            return this;
        }

        private void acceptLoop() {
            while (true) {
                final Socket peer;
                try {
                    peer = server.accept();
                } catch (IOException error) {
                    return;     // closed
                }
                synchronized (this) {
                    if (closed || peers.size() >= CONNECTIONS_MAX) {
                        refused++;
                        quiet(peer);
                        continue;
                    }
                    live.add(peer);
                    peers.add(peer);
                    accepted++;
                }
                Thread t = new Thread(new Runnable() {
                    @Override public void run() { serve(peer); }
                }, "appos-devmode-conn");
                t.setDaemon(true);
                t.start();
            }
        }

        private void serve(final Socket peer) {
            Guest guest = null;
            try {
                peer.setTcpNoDelay(true);
                guest = opener.open();
                synchronized (this) {
                    if (closed) throw new IOException("devmode: closed");
                    live.add(guest);
                }
                final Guest g = guest;
                final InputStream fromGuest = g.in();
                final OutputStream toPeer = peer.getOutputStream();
                Thread back = new Thread(new Runnable() {
                    @Override public void run() {
                        try {
                            copy(fromGuest, toPeer);
                            peer.shutdownOutput();
                        } catch (IOException error) {
                            abort(peer, g);
                        }
                    }
                }, "appos-devmode-guest");
                back.setDaemon(true);
                back.start();
                try {
                    copy(peer.getInputStream(), g.out());
                    g.shutdownOutput();
                } catch (IOException error) {
                    abort(peer, g);
                }
                back.join();
            } catch (Exception error) {
                // No stream to the guest (not running, adbd not listening): the peer sees EOF.
            } finally {
                abort(peer, guest);
            }
        }

        private void abort(Socket peer, Guest guest) {
            synchronized (this) {
                live.remove(peer);
                peers.remove(peer);
                if (guest != null) live.remove(guest);
            }
            quiet(peer);
            quiet(guest);
        }

        @Override public void close() {
            List<Closeable> all;
            synchronized (this) {
                if (closed) return;
                closed = true;
                all = new ArrayList<Closeable>(live);
                live.clear();
                peers.clear();
            }
            quiet(server);
            for (Closeable c : all) quiet(c);
        }
    }

    static void copy(InputStream in, OutputStream out) throws IOException {
        byte[] buf = new byte[65536];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
            out.flush();
        }
    }

    static void quiet(Closeable c) {
        if (c == null) return;
        try { c.close(); } catch (IOException ignored) { }
    }

    /** The commands the page shows for a port. */
    static String connectCommand(int port) { return "adb connect 127.0.0.1:" + port; }

    // --- The App's state (Android) ----------------------------------------------------------

    /** Told on the main thread whenever developer mode turns on or off. */
    interface Listener { void changed(); }

    private static final String TAG = "M1";
    static final String CHANNEL = "devmode";
    static final int NOTIFICATION = 0x6d09;
    private static final Object LOCK = new Object();
    private static Bridge bridge;
    private static boolean starting;
    private static android.content.Context app;
    /** Counts the instances that ended (instanceEnded): an enable that started before an end
     * turns itself off again. */
    private static int ended;
    private static final List<Listener> LISTENERS = new ArrayList<Listener>();
    /** M6-12 (docs/12 §12): while the instance's foreground service shows its notification,
     * the notice is a line of that one (InstanceService) and this one is not posted. */
    private static boolean folded;
    private static Texts lastTexts;

    /** The listening port, or -1 while developer mode is off. */
    static int port() {
        synchronized (LOCK) { return bridge == null ? -1 : bridge.port(); }
    }

    static boolean on() { return port() > 0; }

    /** Between enable and its outcome. */
    static boolean starting() { synchronized (LOCK) { return starting; } }

    static void listen(Listener l) { synchronized (LOCK) { if (!LISTENERS.contains(l)) LISTENERS.add(l); } }
    static void unlisten(Listener l) { synchronized (LOCK) { LISTENERS.remove(l); } }

    private static void changed() {
        final List<Listener> all;
        synchronized (LOCK) { all = new ArrayList<Listener>(LISTENERS); }
        new android.os.Handler(android.os.Looper.getMainLooper()).post(new Runnable() {
            @Override public void run() { for (Listener l : all) l.changed(); }
        });
    }

    /** A stream to the guest's adbd over the control channel (docs/12 §4.8). */
    private static final Opener GUEST = new Opener() {
        @Override public Guest open() throws IOException, InterruptedException {
            final android.os.ParcelFileDescriptor pfd = Ctl.openLocal(GUEST_ADB_PORT, 10000);
            final java.io.FileDescriptor fd = pfd.getFileDescriptor();
            final InputStream in = new java.io.FileInputStream(fd);
            final OutputStream out = new java.io.FileOutputStream(fd);
            return new Guest() {
                @Override public InputStream in() { return in; }
                @Override public OutputStream out() { return out; }
                @Override public void shutdownOutput() throws IOException {
                    try { android.system.Os.shutdown(fd, android.system.OsConstants.SHUT_WR); }
                    catch (android.system.ErrnoException error) { throw new IOException(error); }
                }
                @Override public void close() throws IOException {
                    // A reader blocked on the fd wakes only from a shutdown, not from close.
                    try { android.system.Os.shutdown(fd, android.system.OsConstants.SHUT_RDWR); }
                    catch (android.system.ErrnoException ignored) { }
                    pfd.close();
                }
            };
        }
    };

    /** The notification's words, resolved by the caller (no R here: the JVM tests compile this
     * file); title and text are format strings with the port as %1$d. */
    static final class Texts {
        final String channel, title, text;
        Texts(String channel, String title, String text) {
            this.channel = channel;
            this.title = title;
            this.text = text;
        }
    }

    /** Turns developer mode on, off the main thread; listeners hear the outcome. failed, when
     * not null, gets the reason on the main thread. The caller turns it on only while the
     * resident instance runs (Main.residentRunning); Main ends it with the instance. */
    static void enable(android.content.Context context, final Texts texts, final Failure failed) {
        final android.content.Context appContext = context.getApplicationContext();
        final int generation;
        synchronized (LOCK) {
            if (bridge != null || starting) return;
            starting = true;
            app = appContext;
            lastTexts = texts;
            generation = ended;
        }
        new Thread(new Runnable() {
            @Override public void run() {
                String error = null;
                try {
                    Bridge b = new Bridge(loopback(), GUEST);
                    synchronized (LOCK) {
                        // The instance ended meanwhile: it stays off.
                        if (generation != ended) {
                            b.close();
                            throw new IOException("the guest is not running");
                        }
                        bridge = b.start();
                    }
                    android.util.Log.i(TAG, "devmode: on, " + b.address().getHostAddress() + ":" + b.port());
                    notifyOn(appContext, texts, b.port());
                    boolean stale;
                    synchronized (LOCK) { stale = bridge != b; }
                    if (stale) cancelNotification(appContext);     // turned off meanwhile
                } catch (Exception e) {
                    android.util.Log.e("M1-ERR", "devmode: enable", e);
                    error = e.getMessage() == null ? e.toString() : e.getMessage();
                } finally {
                    synchronized (LOCK) { starting = false; }
                }
                changed();
                if (error != null && failed != null) {
                    final String why = error;
                    new android.os.Handler(android.os.Looper.getMainLooper()).post(new Runnable() {
                        @Override public void run() { failed.failed(why); }
                    });
                }
            }
        }, "appos-devmode-start").start();
    }

    interface Failure { void failed(String why); }

    /** Main, when the resident instance has ended: off, and an enable under way stays off. */
    static void instanceEnded() {
        synchronized (LOCK) { ended++; }
        disable();
    }

    /** Off: the listener and every connection through it closed, the notification gone. */
    static void disable() {
        Bridge b;
        android.content.Context context;
        synchronized (LOCK) {
            b = bridge;
            bridge = null;
            context = app;
        }
        if (b == null) return;
        b.close();
        android.util.Log.i(TAG, "devmode: off");
        if (context != null) cancelNotification(context);
        changed();
    }

    private static void cancelNotification(android.content.Context context) {
        android.app.NotificationManager nm = context.getSystemService(android.app.NotificationManager.class);
        if (nm != null) nm.cancel(NOTIFICATION);
    }

    /** M6-12: true while the instance notification carries the notice (its own one is taken
     * down); false again (the service ended, 后台继续运行 off) puts its own one back while on. */
    static void fold(android.content.Context context, boolean on) {
        int port;
        Texts texts;
        synchronized (LOCK) {
            folded = on;
            port = bridge == null ? -1 : bridge.port();
            texts = lastTexts;
        }
        android.content.Context c = context.getApplicationContext();
        if (on) cancelNotification(c);
        else if (port > 0 && texts != null) notifyOn(c, texts, port);
    }

    /** Whether the App may post notifications (POST_NOTIFICATIONS; not asked for here). */
    static boolean notificationsAllowed(android.content.Context context) {
        android.app.NotificationManager nm = context.getSystemService(android.app.NotificationManager.class);
        return nm != null && nm.areNotificationsEnabled();
    }

    /** The ongoing notification while on; M6-12: folded into the instance's while that one
     * shows (fold). */
    private static void notifyOn(android.content.Context context, Texts texts, int port) {
        synchronized (LOCK) { if (folded) return; }
        try {
            android.app.NotificationManager nm = context.getSystemService(android.app.NotificationManager.class);
            if (nm == null || !nm.areNotificationsEnabled()) return;
            nm.createNotificationChannel(new android.app.NotificationChannel(CHANNEL,
                    texts.channel, android.app.NotificationManager.IMPORTANCE_LOW));
            String title = String.format(java.util.Locale.getDefault(), texts.title, port);
            String text = String.format(java.util.Locale.getDefault(), texts.text, port);
            android.app.Notification n = new android.app.Notification.Builder(context, CHANNEL)
                    .setSmallIcon(android.R.drawable.stat_sys_warning)
                    .setOngoing(true)
                    .setOnlyAlertOnce(true)
                    .setContentTitle(title)
                    .setContentText(text)
                    .setStyle(new android.app.Notification.BigTextStyle().bigText(text))
                    .build();
            nm.notify(NOTIFICATION, n);
        } catch (RuntimeException error) {
            android.util.Log.e("M1-ERR", "devmode: notification", error);
        }
    }
}
