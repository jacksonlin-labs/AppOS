package com.jacksonlin.labs.appos;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.DnsResolver;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Log;

import java.io.FileDescriptor;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * M7-05: the phone's network, as the guest sees it (docs/12 §5.4, §5.5; docs/11 F-NET-06).
 *
 * <ul>
 * <li><b>DNS.</b> The guest's DNS server is the virtual 10.0.2.3; the service sends each query
 * to it over the control channel as {@code dns-query} (ctl.rs, dns.rs) and this class answers it
 * with {@link DnsResolver#rawQuery} on the phone's default network, as {@code dns-answer}. The
 * guest then resolves as any App on the phone: Private DNS (strict too), a VPN that takes DNS
 * over, all followed; no DNS server address of the phone's is ever told to the guest. The query
 * is the guest's, so it is checked again here ({@link Ctl.Dns#queryOf}: one question, a length
 * cap), at most {@link #INFLIGHT_MAX} are asked at once, and each gets an answer or an error
 * within {@code Ctl.Dns.TIMEOUT_MS}. With the instance's outbound gate shut no query is asked at
 * all (the service sends none then; this side refuses too). Nothing of a query or an answer is
 * logged.
 * <li><b>Network changes.</b> While the resident instance runs, a default-network callback
 * follows the phone's network; each change sends the agent {@code net up} (metered as the
 * phone's network is) or {@code net down} through {@link Agent}. The state sent is always read
 * anew from ConnectivityManager, not taken from the callback, so callbacks delivered late after
 * the host froze the App (后台继续运行：关) send what is true now; and when the App comes back
 * to the front ({@link #resync}) the current state is sent once more whatever it was.
 * </ul>
 */
final class HostNet {
    private HostNet() {}

    private static final String TAG = "M1";
    /** Queries asked of the phone's resolver at once; the service caps its own side too. */
    static final int INFLIGHT_MAX = 32;
    static final int MTU = 1500;
    private static final int EACCES = 13, EBUSY = 16, EINVAL = 22, EIO = 5, EPROTO = 71, ETIMEDOUT = 110,
            ENOSYS = 38;

    private static final Object LOCK = new Object();
    private static final AtomicInteger INFLIGHT = new AtomicInteger();
    private static HandlerThread thread;
    private static Handler handler;
    /** The resident instance's outbound gate (Main.outboundGate). */
    private static volatile boolean gateOpen;
    private static Context context;
    private static ConnectivityManager.NetworkCallback callback;
    /** The state last seen: 0 none yet, 1 down, 2 up and not metered, 3 up and metered. */
    private static int last;

    private static Handler handler() {
        synchronized (LOCK) {
            if (handler == null) {
                thread = new HandlerThread("appos-hostnet");
                thread.start();
                handler = new Handler(thread.getLooper());
            }
            return handler;
        }
    }

    /** The resident instance's outbound gate, a launch parameter: DNS is answered only when open. */
    static void setGate(boolean open) {
        gateOpen = open;
    }

    // -- the phone's network -----------------------------------------------------------------

    /** 1 down, 2 up and not metered, 3 up and metered: what the phone's default network is now. */
    static int state(Context c) {
        try {
            ConnectivityManager cm = c == null ? null : c.getSystemService(ConnectivityManager.class);
            Network active = cm == null ? null : cm.getActiveNetwork();
            if (active == null) return 1;
            NetworkCapabilities caps = cm.getNetworkCapabilities(active);
            if (caps != null && !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return 1;
            return cm.isActiveNetworkMetered() ? 3 : 2;
        } catch (RuntimeException e) {
            return 2;
        }
    }

    /** The agent's message for a state. */
    static byte[] frame(int state) {
        return state == 1 ? AgentProto.encodeNetDown() : AgentProto.encodeNetUp(state == 3, MTU);
    }

    /** The agent's message for the phone's network now (Agent, on the agent's hello). */
    static byte[] frame(Context c) {
        int now = state(c);
        synchronized (LOCK) { last = now; }
        return frame(now);
    }

    private static String describe(int state) {
        return state == 1 ? "down" : state == 3 ? "up, metered" : "up, not metered";
    }

    /** The resident instance started: follow the phone's default network until it ends. */
    static void instanceStarted(Context c) {
        final Context app = c.getApplicationContext();
        ConnectivityManager cm = app.getSystemService(ConnectivityManager.class);
        if (cm == null) return;
        ConnectivityManager.NetworkCallback cb = new ConnectivityManager.NetworkCallback() {
            @Override public void onAvailable(Network network) { changed(false); }
            @Override public void onLost(Network network) { changed(false); }
            @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) { changed(false); }
            @Override public void onBlockedStatusChanged(Network network, boolean blocked) { changed(false); }
        };
        synchronized (LOCK) {
            unregisterLocked();
            context = app;
            last = 0;
            callback = cb;
        }
        try {
            cm.registerDefaultNetworkCallback(cb, handler());
        } catch (RuntimeException e) {
            Log.w(TAG, "hostnet: no network callback: " + e.getMessage());
            synchronized (LOCK) { if (callback == cb) callback = null; }
        }
    }

    /** The instance ended: stop following. */
    static void instanceEnded() {
        synchronized (LOCK) {
            unregisterLocked();
            context = null;
            last = 0;
        }
    }

    private static void unregisterLocked() {
        if (callback == null || context == null) { callback = null; return; }
        try {
            context.getSystemService(ConnectivityManager.class).unregisterNetworkCallback(callback);
        } catch (RuntimeException ignored) { }
        callback = null;
    }

    /** §5.5: back from a time the host may have frozen the App: send the state as it is now. */
    static void resync() {
        handler().post(new Runnable() {
            @Override public void run() { changed(true); }
        });
    }

    /** On the handler thread: the state now, to the agent when it changed (or always). */
    private static void changed(boolean always) {
        Context c;
        int before;
        synchronized (LOCK) { c = context; before = last; }
        if (c == null) return;
        int now = state(c);
        synchronized (LOCK) {
            if (context != c) return;
            last = now;
        }
        if (now == before && !always) return;
        Log.i(TAG, "hostnet: phone's network " + describe(now) + (now == before ? " (again)" : ""));
        Agent.hostNetChanged(frame(now));
    }

    // -- DNS -----------------------------------------------------------------------------------

    /** Ctl's handler: the resident instance's service asks one query. */
    static void dnsQuery(Ctl.Session s, Ctl.Header h) {
        answer(s, h, gateOpen);
    }

    /** Takes the control channel's dns-query (before the resident instance's service attaches). */
    static void serveCtl() {
        Ctl.serve(Ctl.Dns.OP, new Ctl.Handler() {
            @Override public void event(Ctl.Header h, FileDescriptor fd) { }
            @Override public void request(Ctl.Session s, Ctl.Header h, FileDescriptor fd) { dnsQuery(s, h); }
        });
    }

    private static void reply(Ctl.Session s, Ctl.Header h) {
        try {
            s.reply(h, null);
        } catch (IOException ignored) {
            // The service is gone; its side gives up on its own.
        }
    }

    /** Answers h on s: dns-answer, or an error reply. Never blocks the caller. */
    private static void answer(final Ctl.Session s, Ctl.Header h, boolean allowed) {
        final long id = h.id;
        byte[] q = Ctl.Dns.queryOf(h);
        if (q == null) { reply(s, Ctl.Header.err(id, EINVAL)); return; }
        if (!allowed) { reply(s, Ctl.Header.err(id, EACCES)); return; }
        if (INFLIGHT.incrementAndGet() > INFLIGHT_MAX) {
            INFLIGHT.decrementAndGet();
            reply(s, Ctl.Header.err(id, EBUSY));
            return;
        }
        final Handler on = handler();
        final AtomicBoolean done = new AtomicBoolean();
        final CancellationSignal cancel = new CancellationSignal();
        final Runnable timeout = new Runnable() {
            @Override public void run() {
                if (!done.compareAndSet(false, true)) return;
                INFLIGHT.decrementAndGet();
                cancel.cancel();
                reply(s, Ctl.Header.err(id, ETIMEDOUT));
            }
        };
        on.postDelayed(timeout, Ctl.Dns.TIMEOUT_MS);
        Executor executor = new Executor() {
            @Override public void execute(Runnable r) { on.post(r); }
        };
        try {
            // null: the phone's default network, as any App's own lookups.
            DnsResolver.getInstance().rawQuery(null, q, DnsResolver.FLAG_EMPTY, executor, cancel,
                    new DnsResolver.Callback<byte[]>() {
                        @Override public void onAnswer(byte[] answer, int rcode) {
                            if (!done.compareAndSet(false, true)) return;
                            on.removeCallbacks(timeout);
                            INFLIGHT.decrementAndGet();
                            Ctl.Header a = answer == null ? null : Ctl.Dns.answer(id, answer);
                            reply(s, a != null ? a : Ctl.Header.err(id, EPROTO));
                        }
                        @Override public void onError(DnsResolver.DnsException error) {
                            if (!done.compareAndSet(false, true)) return;
                            on.removeCallbacks(timeout);
                            INFLIGHT.decrementAndGet();
                            reply(s, Ctl.Header.err(id, EIO));
                        }
                    });
        } catch (RuntimeException e) {
            if (done.compareAndSet(false, true)) {
                on.removeCallbacks(timeout);
                INFLIGHT.decrementAndGet();
                reply(s, Ctl.Header.err(id, EIO));
            }
        }
    }

    // -- the test hook (debug builds; Main.runLoader) ------------------------------------------
    // m7_05's device case plays the App's part of the control channel for a service of its own,
    // and has no rawQuery: it hands the service's dns-query frames on to this hook verbatim and
    // gets this class's dns-answer back, and asks the hook directly for the same names to compare
    // what the guest got with what the phone answers at that moment. Same uid only; only made for
    // a test run whose outbound gate is open.

    private static String hook;

    /** The abstract name of the hook, made on first use; null when it cannot listen. */
    static String testHook() {
        synchronized (LOCK) {
            if (hook != null) return hook;
            byte[] random = new byte[6];
            new SecureRandom().nextBytes(random);
            StringBuilder name = new StringBuilder("com.jacksonlin.labs.appos.hostdns.");
            for (byte b : random) name.append(String.format(Locale.ROOT, "%02x", b & 0xff));
            final LocalServerSocket server;
            try {
                server = new LocalServerSocket(name.toString());
            } catch (IOException e) {
                Log.e("M1-ERR", "hostnet: hook", e);
                return null;
            }
            Thread accept = new Thread(new Runnable() {
                @Override public void run() { hookLoop(server); }
            }, "appos-hostdns");
            accept.setDaemon(true);
            accept.start();
            hook = name.toString();
            return hook;
        }
    }

    private static void hookLoop(LocalServerSocket server) {
        while (true) {
            final LocalSocket peer;
            try {
                peer = server.accept();
            } catch (IOException e) {
                return;
            }
            try {
                if (peer.getPeerCredentials().getUid() != android.os.Process.myUid()) {
                    peer.close();
                    continue;
                }
                Ctl.Fds fds = new Ctl.Fds() {
                    @Override public void sendNext(FileDescriptor fd) { }
                    @Override public FileDescriptor[] received() throws IOException {
                        return peer.getAncillaryFileDescriptors();
                    }
                    @Override public void close(FileDescriptor fd) { Ctl.closeFd(fd); }
                };
                final Ctl.Session session = new Ctl.Session(peer.getInputStream(), peer.getOutputStream(), fds,
                        new Ctl.Handler() {
                            @Override public void event(Ctl.Header h, FileDescriptor fd) {
                                if (fd != null) Ctl.closeFd(fd);
                            }
                            @Override public void request(Ctl.Session s, Ctl.Header h, FileDescriptor fd) {
                                if (fd != null) Ctl.closeFd(fd);
                                if (Ctl.Dns.OP.equals(h.op())) answer(s, h, true);
                                else reply(s, Ctl.Header.err(h.id, ENOSYS));
                            }
                        });
                Thread t = new Thread(new Runnable() {
                    @Override public void run() {
                        session.run();
                        try { peer.close(); } catch (IOException ignored) { }
                    }
                }, "appos-hostdns-session");
                t.setDaemon(true);
                t.start();
            } catch (IOException e) {
                try { peer.close(); } catch (IOException ignored) { }
            }
        }
    }
}
