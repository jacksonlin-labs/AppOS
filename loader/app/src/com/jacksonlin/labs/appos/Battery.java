package com.jacksonlin.labs.appos;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.BatteryManager;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Log;
import java.io.IOException;
import java.io.OutputStream;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;

/**
 * M7-09 (docs/12 §11.2, §6.2; docs/11 F-DEV-01): the guest's battery is the phone's.
 *
 * <p>The host's sticky {@code ACTION_BATTERY_CHANGED} (no permission) becomes the control
 * channel's small message {@code battery} ({@link Ctl.Battery}): sent once the resident
 * instance's service says hello, then at each change of the broadcast. The service turns it
 * into the guest's {@code /sys/class/power_supply} (battery.rs) and tells healthd.
 *
 * <p>As {@link HostNet}: while the host freezes the App (后台继续运行：关) no broadcast is
 * handled and the guest keeps the last reading it had; back in front ({@link #resync}) the
 * sticky broadcast as it is now is sent once more whatever it was.
 *
 * <p>The reading goes only to the service; the log says that one was sent, never its values.
 */
final class Battery {
    private static final String TAG = "M1";
    private static final Object LOCK = new Object();
    private static final IntentFilter FILTER = new IntentFilter(Intent.ACTION_BATTERY_CHANGED);
    private static Handler handler;
    private static Context context;
    private static BroadcastReceiver receiver;
    /** The last message sent to the service, encoded; null before one was. */
    private static byte[] sent;

    private Battery() {}

    private static Handler handler() {
        synchronized (LOCK) {
            if (handler == null) {
                HandlerThread t = new HandlerThread("appos-battery");
                t.start();
                handler = new Handler(t.getLooper());
            }
            return handler;
        }
    }

    /** The message for a sticky intent (or null when it has no level). */
    static Ctl.Header of(Intent i) {
        if (i == null) return null;
        return Ctl.Battery.of(i.getIntExtra(BatteryManager.EXTRA_LEVEL, -1),
                i.getIntExtra(BatteryManager.EXTRA_SCALE, -1),
                i.getIntExtra(BatteryManager.EXTRA_STATUS, BatteryManager.BATTERY_STATUS_UNKNOWN),
                i.getIntExtra(BatteryManager.EXTRA_HEALTH, BatteryManager.BATTERY_HEALTH_UNKNOWN),
                i.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0),
                i.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0),
                i.getIntExtra(BatteryManager.EXTRA_VOLTAGE, 0),
                i.getStringExtra(BatteryManager.EXTRA_TECHNOLOGY));
    }

    /** The phone's battery now (the sticky broadcast), as a message; null when unknown. */
    static Ctl.Header now(Context c) {
        try {
            return of(c.registerReceiver(null, FILTER));
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** The resident instance starts: follow the broadcast; its first message waits for the hello. */
    static void instanceStarted(Context app) {
        Ctl.onHello = new Runnable() {
            @Override public void run() { post(true); }
        };
        BroadcastReceiver r = new BroadcastReceiver() {
            @Override public void onReceive(Context c, Intent intent) { send(of(intent), false); }
        };
        synchronized (LOCK) {
            unregisterLocked();
            context = app;
            sent = null;
            receiver = r;
        }
        try {
            app.registerReceiver(r, FILTER, null, handler());
        } catch (RuntimeException e) {
            Log.w(TAG, "battery: no broadcast: " + e.getMessage());
            synchronized (LOCK) { if (receiver == r) receiver = null; }
        }
    }

    /** The instance ended: stop following. */
    static void instanceEnded() {
        Ctl.onHello = null;
        synchronized (LOCK) {
            unregisterLocked();
            context = null;
            sent = null;
        }
    }

    private static void unregisterLocked() {
        if (receiver != null && context != null) {
            try { context.unregisterReceiver(receiver); } catch (RuntimeException ignored) { }
        }
        receiver = null;
    }

    /** Back from a time the host may have frozen the App: the reading as it is now, once. */
    static void resync() { post(true); }

    private static void post(final boolean always) {
        handler().post(new Runnable() {
            @Override public void run() {
                Context c;
                synchronized (LOCK) { c = context; }
                if (c != null) send(now(c), always);
            }
        });
    }

    /** On the handler thread: h to the service when it differs from the last sent (or always). */
    private static void send(Ctl.Header h, boolean always) {
        if (h == null) return;
        byte[] bytes;
        try {
            bytes = Ctl.encode(h);
        } catch (Ctl.FrameException e) {
            return;
        }
        synchronized (LOCK) {
            if (context == null) return;
            if (!always && Arrays.equals(bytes, sent)) return;
        }
        if (!Ctl.sendEvent(h)) return;        // no service yet: the hello sends it
        boolean first;
        synchronized (LOCK) { first = sent == null; sent = bytes; }
        if (first) Log.i(TAG, "battery: the phone's reading sent to the service");
    }

    // -- the test hook (debug builds; Main.outboundGate) ----------------------------------------
    // m7_09's device case plays the App's part of the control channel for an instance of its own
    // and cannot read the phone's battery: each connection to this hook gets one frame, the
    // battery message of the sticky broadcast as it is then (the same code as above), and is
    // closed. Same uid only.

    private static String hook;

    /** The abstract name of the hook, made on first use; null when it cannot listen. */
    static String testHook(final Context app) {
        synchronized (LOCK) {
            if (hook != null) return hook;
            byte[] random = new byte[6];
            new SecureRandom().nextBytes(random);
            StringBuilder name = new StringBuilder("com.jacksonlin.labs.appos.battery.");
            for (byte b : random) name.append(String.format(Locale.ROOT, "%02x", b & 0xff));
            final LocalServerSocket server;
            try {
                server = new LocalServerSocket(name.toString());
            } catch (IOException e) {
                Log.e("M1-ERR", "battery: hook", e);
                return null;
            }
            Thread accept = new Thread(new Runnable() {
                @Override public void run() { hookLoop(server, app); }
            }, "appos-battery-hook");
            accept.setDaemon(true);
            accept.start();
            hook = name.toString();
            return hook;
        }
    }

    private static void hookLoop(LocalServerSocket server, Context app) {
        while (true) {
            LocalSocket peer;
            try {
                peer = server.accept();
            } catch (IOException e) {
                return;
            }
            try {
                if (peer.getPeerCredentials().getUid() == android.os.Process.myUid()) {
                    Ctl.Header h = now(app);
                    if (h != null) {
                        OutputStream out = peer.getOutputStream();
                        out.write(Ctl.encode(h));
                        out.flush();
                    }
                }
            } catch (IOException ignored) {
            } finally {
                try { peer.close(); } catch (IOException ignored) { }
            }
        }
    }
}
