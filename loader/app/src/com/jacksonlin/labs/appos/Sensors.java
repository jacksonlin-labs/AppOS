package com.jacksonlin.labs.appos;

import android.content.Context;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Log;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * M8-02 (docs/12 §11.4, §6.2; docs/11 F-IO-06; 10 T6): the phone's accelerometer, for the guest
 * to rotate itself.
 *
 * <p>The Activity stays portrait-locked and its display geometry never changes (Main.fullScreen,
 * not touched here): like a phone whose panel is fixed, the guest's SurfaceFlinger rotates the
 * picture and its InputReader the touches. The App only sends samples: once the resident
 * instance's service says hello, a {@code sensors} message says whether the phone has an
 * accelerometer (the guest's sensors HAL asks for its list once, at its start); the service's
 * {@code sensor-ctl} then says when the guest's HAL has it on and at what period, and while it
 * is on <em>and</em> the Activity is in front a listener sends each sample as a {@code sensor}
 * message ({@link Ctl.Sensor}), in the phone's natural axes (the guest's natural orientation is
 * portrait too). Leaving the front or {@code :0} unregisters it; the host gives a background App
 * no samples anyway.
 *
 * <p>The ranchu HAL turns the sensor on at its start whether anyone listens or not, and its
 * period is the active clients' smallest (1000 ms before the first client's activate): so the
 * App samples at {@link #periodMs} of what it is told, clamped to [{@link #PERIOD_MIN_MS},
 * {@link #PERIOD_MAX_MS}], which keeps rotation prompt and the rate bounded. The guest reposts
 * the last sample at its clients' own period.
 *
 * <p>Samples go only to the service; nothing of their values is logged.
 */
final class Sensors {
    private static final String TAG = "M1";
    static final int PERIOD_MIN_MS = 20, PERIOD_MAX_MS = 100;
    private static final Object LOCK = new Object();
    private static Handler handler;
    private static Context context;
    /** What the service said last: the guest's HAL has the accelerometer on, at this period. */
    private static boolean guestOn;
    private static int delayMs = Ctl.Sensor.DELAY_DEFAULT_MS;
    private static boolean front;
    /** The period the listener is registered at, 0 when none is. */
    private static int registeredMs;
    private static long lastSentNs;
    private static boolean firstSent;

    private Sensors() {}

    /** The App's sampling period for the guest's asked delay. */
    static int periodMs(int askedMs) {
        return Math.max(PERIOD_MIN_MS, Math.min(PERIOD_MAX_MS, askedMs));
    }

    private static Handler handler() {
        synchronized (LOCK) {
            if (handler == null) {
                HandlerThread t = new HandlerThread("appos-sensors");
                t.start();
                handler = new Handler(t.getLooper());
            }
            return handler;
        }
    }

    private static Sensor accelerometer(Context c) {
        SensorManager m = c.getSystemService(SensorManager.class);
        return m == null ? null : m.getDefaultSensor(Sensor.TYPE_ACCELEROMETER);
    }

    private static final Ctl.SensorHooks HOOKS = new Ctl.SensorHooks() {
        @Override public void hello() { Sensors.hello(); }
        @Override public void control(Ctl.Header h) { Sensors.control(h); }
        @Override public void detached() { Sensors.detached(); }
    };

    /** The resident instance starts (its service not yet attached). */
    static void instanceStarted(Context app) {
        Ctl.sensorHooks = HOOKS;
        synchronized (LOCK) {
            context = app;
            guestOn = false;
            delayMs = Ctl.Sensor.DELAY_DEFAULT_MS;
        }
        apply();
    }

    /** The instance ended: stop sampling. */
    static void instanceEnded() {
        Ctl.sensorHooks = null;
        synchronized (LOCK) {
            guestOn = false;
            context = null;
        }
        apply();
    }

    /** Ctl: the service said hello (on the session's reader; must not block). */
    static void hello() {
        handler().post(new Runnable() {
            @Override public void run() {
                Context c;
                synchronized (LOCK) { c = context; }
                if (c == null) return;
                boolean has = accelerometer(c) != null;
                if (Ctl.sendEvent(Ctl.Sensor.available(has)))
                    Log.i(TAG, "sensors: told the service " + (has ? "the phone has an accelerometer" : "no accelerometer"));
            }
        });
    }

    /** Ctl: a sensor-ctl event (on the session's reader; must not block). Malformed: ignored. */
    static void control(Ctl.Header h) {
        Ctl.Sensor.Control c = Ctl.Sensor.control(h);
        if (c == null) {
            Log.w(TAG, "sensors: a malformed sensor-ctl ignored");
            return;
        }
        boolean changed;
        synchronized (LOCK) {
            changed = guestOn != c.on || delayMs != c.delayMs;
            guestOn = c.on;
            delayMs = c.delayMs;
        }
        if (changed) Log.i(TAG, "sensors: the guest has the accelerometer " + (c.on ? "on, every " + c.delayMs + " ms" : "off"));
        apply();
    }

    /** Ctl: the service's connection ended. */
    static void detached() {
        synchronized (LOCK) { guestOn = false; }
        apply();
    }

    /** Main: the Activity is in front (resumed) or not. */
    static void front(boolean inFront) {
        synchronized (LOCK) { front = inFront; }
        apply();
    }

    private static final SensorEventListener LISTENER = new SensorEventListener() {
        @Override public void onSensorChanged(SensorEvent e) {
            if (e.values == null || e.values.length < 3) return;
            int ms;
            synchronized (LOCK) {
                ms = registeredMs;
                if (ms == 0) return;
                // The host may deliver faster than asked: at most one sample per period.
                if (e.timestamp - lastSentNs < ms * 800_000L) return;
                lastSentNs = e.timestamp;
            }
            if (!Ctl.sendEvent(Ctl.Sensor.of(e.values[0], e.values[1], e.values[2], e.timestamp))) return;
            boolean first;
            synchronized (LOCK) { first = !firstSent; firstSent = true; }
            if (first) Log.i(TAG, "sensors: the phone's first sample sent to the service");
        }
        @Override public void onAccuracyChanged(Sensor s, int accuracy) {}
    };

    /** Register or unregister the listener for the state now (on the sensors thread). */
    private static void apply() {
        handler().post(new Runnable() {
            @Override public void run() { applyNow(); }
        });
    }

    private static void applyNow() {
        Context c;
        int want, had;
        synchronized (LOCK) {
            c = context;
            want = c != null && guestOn && front ? periodMs(delayMs) : 0;
            had = registeredMs;
            if (want == had) return;
            registeredMs = 0;
        }
        // Only this thread registers: the manager it used is the one to unregister from.
        if (had != 0 && manager != null) manager.unregisterListener(LISTENER);
        if (want == 0) {
            Log.i(TAG, "sensors: listener off");
            return;
        }
        SensorManager m = c.getSystemService(SensorManager.class);
        Sensor s = m == null ? null : m.getDefaultSensor(Sensor.TYPE_ACCELEROMETER);
        if (s == null) return;
        manager = m;
        boolean ok = m.registerListener(LISTENER, s, want * 1000, handler());
        if (ok) synchronized (LOCK) { registeredMs = want; lastSentNs = 0; }
        Log.i(TAG, "sensors: listener " + (ok ? "on, every " + want + " ms" : "refused by the host"));
    }

    /** The manager the listener was registered with (the sensors thread's only). */
    private static SensorManager manager;

    // -- the test hook (debug builds; Main.runLoader) -------------------------------------------
    // m8_02_accel plays the App's part of the control channel for an instance of its own. Each
    // connection to this hook sends one byte and gets one line back, then is closed. Same uid only.
    //   'a'  the phone's accelerometer through this class's own encoding: one real sample (within
    //        2 s) as the sensor message's JSON, or {"none":true} when the phone has none;
    //   'g'  the Activity's geometry now: {"requested":R,"rotation":D,"surface":"WxH"} (Main.geometry).

    private static String hook;

    /** The abstract name of the hook, made on first use; null when it cannot listen. */
    static String testHook(final Context app) {
        synchronized (LOCK) {
            if (hook != null) return hook;
            byte[] random = new byte[6];
            new SecureRandom().nextBytes(random);
            StringBuilder name = new StringBuilder("com.jacksonlin.labs.appos.sensors.");
            for (byte b : random) name.append(String.format(Locale.ROOT, "%02x", b & 0xff));
            final LocalServerSocket server;
            try {
                server = new LocalServerSocket(name.toString());
            } catch (IOException e) {
                Log.e("M1-ERR", "sensors: hook", e);
                return null;
            }
            Thread accept = new Thread(new Runnable() {
                @Override public void run() { hookLoop(server, app); }
            }, "appos-sensors-hook");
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
                if (peer.getPeerCredentials().getUid() != android.os.Process.myUid()) continue;
                InputStream in = peer.getInputStream();
                int op = in.read();
                String answer;
                if (op == 'a') answer = oneSample(app);
                else if (op == 'g') answer = Main.geometry();
                else answer = "{\"error\":\"op\"}";
                OutputStream out = peer.getOutputStream();
                out.write((answer + "\n").getBytes(StandardCharsets.UTF_8));
                out.flush();
            } catch (IOException ignored) {
            } finally {
                try { peer.close(); } catch (IOException ignored) { }
            }
        }
    }

    /** One real sample, encoded as the resident code sends it. */
    private static String oneSample(Context app) {
        SensorManager m = app.getSystemService(SensorManager.class);
        Sensor s = m == null ? null : m.getDefaultSensor(Sensor.TYPE_ACCELEROMETER);
        if (s == null) return "{\"none\":true}";
        final CountDownLatch got = new CountDownLatch(1);
        final Ctl.Header[] sample = new Ctl.Header[1];
        SensorEventListener l = new SensorEventListener() {
            @Override public void onSensorChanged(SensorEvent e) {
                if (e.values == null || e.values.length < 3 || sample[0] != null) return;
                sample[0] = Ctl.Sensor.of(e.values[0], e.values[1], e.values[2], e.timestamp);
                got.countDown();
            }
            @Override public void onAccuracyChanged(Sensor x, int a) {}
        };
        HandlerThread t = new HandlerThread("appos-sensors-sample");
        t.start();
        try {
            m.registerListener(l, s, SensorManager.SENSOR_DELAY_GAME, new Handler(t.getLooper()));
            if (!got.await(2, TimeUnit.SECONDS)) return "{\"error\":\"no sample\"}";
            return new String(Ctl.Json.encode(sample[0].fields), StandardCharsets.UTF_8);
        } catch (InterruptedException e) {
            return "{\"error\":\"interrupted\"}";
        } finally {
            m.unregisterListener(l);
            t.quitSafely();
        }
    }
}
