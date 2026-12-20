package com.jacksonlin.labs.appos;

import android.content.Context;
import android.os.PowerManager;
import android.provider.Settings;
import android.util.Log;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

/**
 * M4-02: what the App does about the machine's power, beside the service's part
 * (ukernel/service/src/power.rs, instance.rs).
 *
 * The Phantom Process Killer (Android's limit on an App's child processes, 01 §9.6) is
 * the user's to turn off: the App only reads whether it is on, the way
 * FeatureFlagUtils.isEnabled decides it for ActivityManager's PhantomProcessList:
 * Settings.Global first, then the persist.sys.fflag.override property the developer
 * option writes, else the flag's default, on. An answer the App cannot read counts as
 * on, so the guide shows rather than a boot that gets killed.
 *
 * After an instance has ended, whatever is left of it is swept: every process of the
 * App's uid other than the App's own that started after the instance did (uid and
 * start time, 01 §9.5's fallback). The service's kills come first; this is for what
 * slipped past them.
 */
final class Power {
    private static final String TAG = "M1";
    static final String PPK_KEY = "settings_enable_monitor_phantom_procs";
    static final String PPK_PROP = "persist.sys.fflag.override." + PPK_KEY;
    /** The command the guide gives, for a computer with adb. */
    static final String PPK_ADB = "adb shell settings put global " + PPK_KEY + " false";

    private Power() {}

    /** {"on" or "off", where the answer came from}. */
    static String[] phantomMonitor(Context context) {
        try {
            String value = Settings.Global.getString(context.getContentResolver(), PPK_KEY);
            if (value != null && !value.isEmpty()) {
                return new String[] {Boolean.parseBoolean(value) ? "on" : "off", "global=" + value};
            }
        } catch (Exception error) {
            Log.w(TAG, "ppk: Settings.Global " + error);
        }
        String prop = property(PPK_PROP);
        if (prop != null && !prop.isEmpty()) {
            return new String[] {Boolean.parseBoolean(prop) ? "on" : "off", "fflag=" + prop};
        }
        return new String[] {"on", "default"};
    }

    /** A system property, or null when the App may not read it. M5-12: also the debug
     * build's self-check overrides (SelfCheckRun). */
    static String property(String name) {
        try {
            Class<?> c = Class.forName("android.os.SystemProperties");
            Object value = c.getMethod("get", String.class).invoke(null, name);
            if (value instanceof String && !((String) value).isEmpty()) return (String) value;
        } catch (Throwable error) {
            Log.w(TAG, "ppk: SystemProperties " + error);
        }
        try {
            Process process = new ProcessBuilder("/system/bin/getprop", name).redirectErrorStream(true).start();
            try (BufferedReader in = new BufferedReader(new InputStreamReader(
                    process.getInputStream(), StandardCharsets.UTF_8))) {
                String line = in.readLine();
                process.waitFor();
                return line == null ? null : line.trim();
            }
        } catch (Exception error) {
            Log.w(TAG, "ppk: getprop " + error);
            return null;
        }
    }

    /** Clock ticks since boot, as /proc/<pid>/stat's starttime counts them (USER_HZ 100). */
    static long uptimeTicks() {
        String text = read("/proc/uptime");
        if (text == null) return -1;
        try {
            return (long) (Double.parseDouble(text.trim().split("\\s+")[0]) * 100);
        } catch (NumberFormatException error) {
            return -1;
        }
    }

    /** starttime of a live process; -1 when it is gone or a zombie. */
    static long startTicks(int pid) {
        String stat = read("/proc/" + pid + "/stat");
        if (stat == null) return -1;
        int close = stat.lastIndexOf(')');
        if (close < 0) return -1;
        String[] f = stat.substring(close + 1).trim().split("\\s+");
        if (f.length < 20 || f[0].equals("Z") || f[0].equals("X")) return -1;
        try {
            return Long.parseLong(f[19]);
        } catch (NumberFormatException error) {
            return -1;
        }
    }

    private static int uidOf(int pid) {
        String status = read("/proc/" + pid + "/status");
        if (status == null) return -1;
        for (String line : status.split("\n")) {
            if (line.startsWith("Uid:")) {
                try {
                    return Integer.parseInt(line.substring(4).trim().split("\\s+")[0]);
                } catch (NumberFormatException error) {
                    return -1;
                }
            }
        }
        return -1;
    }

    /** Kills what is left of an instance that started at `since` ticks; how many. */
    static int sweep(long since) {
        if (since < 0) return 0;
        int me = android.os.Process.myPid(), uid = android.os.Process.myUid(), killed = 0;
        File[] entries = new File("/proc").listFiles();
        if (entries == null) return 0;
        for (File entry : entries) {
            int pid;
            try {
                pid = Integer.parseInt(entry.getName());
            } catch (NumberFormatException error) {
                continue;
            }
            if (pid == me || uidOf(pid) != uid) continue;
            long start = startTicks(pid);
            if (start < since) continue;
            Log.w(TAG, "shutdown: sweeping pid " + pid + " " + cmdline(pid));
            android.os.Process.killProcess(pid);
            killed++;
        }
        return killed;
    }

    /** Approximate RSS (bytes) of live guest processes started since `since` ticks, or -1 if unreadable. */
    static long guestRssBytes(long since) {
        if (since < 0) return -1;
        int me = android.os.Process.myPid(), uid = android.os.Process.myUid();
        File[] entries = new File("/proc").listFiles();
        if (entries == null) return -1;
        long totalKb = 0;
        boolean found = false;
        for (File entry : entries) {
            int pid;
            try {
                pid = Integer.parseInt(entry.getName());
            } catch (NumberFormatException error) {
                continue;
            }
            if (pid == me || uidOf(pid) != uid) continue;
            long start = startTicks(pid);
            if (start < since) continue;
            String status = read("/proc/" + pid + "/status");
            if (status == null) continue;
            for (String line : status.split("\n")) {
                if (line.startsWith("VmRSS:")) {
                    String[] parts = line.substring(6).trim().split("\\s+");
                    if (parts.length > 0) {
                        try {
                            totalKb += Long.parseLong(parts[0]);
                            found = true;
                        } catch (NumberFormatException ignored) {
                        }
                    }
                    break;
                }
            }
        }
        return found ? totalKb * 1024L : -1;
    }

    private static String cmdline(int pid) {
        String text = read("/proc/" + pid + "/cmdline");
        return text == null ? "?" : text.replace('\0', ' ').trim();
    }

    // --- M6-12 (docs/12 §9.2, §9.3): keys for the guest, and 关机 from the notification ---

    /** How long one key may take, connection included; past it the stream is cut. */
    static final long KEY_MS = 15000;
    /** One key after the other, in the order asked (a SLEEP, then a WAKEUP, stays in order). */
    private static final java.util.concurrent.ExecutorService KEYS =
            java.util.concurrent.Executors.newSingleThreadExecutor(new java.util.concurrent.ThreadFactory() {
                @Override public Thread newThread(Runnable r) {
                    Thread t = new Thread(r, "appos-guest-key");
                    t.setDaemon(true);
                    return t;
                }
            });

    /** `input keyevent <key>` in the guest, through the guest's own adbd: the control channel's
     * open-local tcp 5555 (docs/12 §4.8, no host port), then an adb shell. Asynchronous, in
     * order. With no instance, or with the guest's USB debugging off, nothing happens (logged):
     * docs/12 §9.3, the display then stays as it was. */
    static void guestKey(final String key, final String why) {
        if (!Main.residentRunning()) return;
        KEYS.execute(new Runnable() {
            @Override public void run() {
                if (!Main.residentRunning()) return;
                long start = android.os.SystemClock.elapsedRealtime();
                String outcome;
                try {
                    outcome = "exit " + guestShell("input keyevent " + key);
                } catch (Exception error) {
                    outcome = error.toString();
                }
                Log.i(TAG, "background: guest key " + key + " (" + why + "): " + outcome + ", "
                        + (android.os.SystemClock.elapsedRealtime() - start) + " ms");
            }
        });
    }

    /** One shell command in the guest; its exit status. The guest's answer is not read. */
    private static int guestShell(String command) throws Exception {
        android.os.ParcelFileDescriptor pfd = Ctl.openLocal(DevMode.GUEST_ADB_PORT, 10000);
        final java.io.FileDescriptor fd = pfd.getFileDescriptor();
        final java.util.concurrent.atomic.AtomicBoolean done = new java.util.concurrent.atomic.AtomicBoolean();
        // Neither CNXN nor the shell has a deadline of its own: a guest that accepts and never
        // answers (frozen meanwhile, or hung) is cut; a reader blocked on the fd wakes only
        // from a shutdown.
        Thread guard = new Thread(new Runnable() {
            @Override public void run() {
                android.os.SystemClock.sleep(KEY_MS);
                if (!done.get()) cut(fd);
            }
        }, "appos-guest-key-guard");
        guard.setDaemon(true);
        guard.start();
        try (android.os.ParcelFileDescriptor held = pfd) {
            com.jacksonlin.labs.appos.adb.AdbConnection adb = com.jacksonlin.labs.appos.adb.AdbConnection.connect(
                    new java.io.FileInputStream(fd), new java.io.FileOutputStream(fd));
            try {
                return adb.shell(command).exitCode;
            } finally {
                adb.close();
            }
        } finally {
            done.set(true);
            cut(fd);
        }
    }

    private static void cut(java.io.FileDescriptor fd) {
        try {
            android.system.Os.shutdown(fd, android.system.OsConstants.SHUT_RDWR);
        } catch (Exception ignored) {
            // Already closed.
        }
    }

    /** The instance notification's 关机: the panel's path (Main.powerOffResident: the machine's
     * power button, EV_PWR on the graphics connection's CONTROL, then init's shutdown). */
    static boolean shutDownFromNotification() {
        boolean started = Main.powerOffResident();
        Log.i(TAG, "shutdown: from the notification, " + (started ? "under way" : "no instance"));
        return started;
    }


    // --- M8-05 (docs/11 F-RUN-06; docs/10 T7): 息屏保持唤醒 ---

    /** SettingsActivity's switch under 后台继续运行, in SettingsActivity.PREFS; off when absent. */
    static final String KEEP_AWAKE = "keep_awake";
    private static PowerManager.WakeLock awake;

    static boolean keepAwake(Context context) {
        return context.getSharedPreferences(SettingsActivity.PREFS, Context.MODE_PRIVATE)
                .getBoolean(KEEP_AWAKE, false);
    }

    /**
     * A partial wake lock (the CPU, not the screen) while `want`: InstanceService holds it while
     * it runs with the switch on and lets it go when it stops or the switch goes off. Without it
     * the phone suspends its CPU once the screen is off, and the guest with it (its alarms and
     * timers wait until the screen comes back). The App keeps a foreground service, so Doze
     * does not set the lock aside (PowerManagerService disables wake locks in device idle only
     * for uids below the foreground-service process state). With the screen on it costs
     * nothing: the CPU is up anyway.
     */
    static synchronized void holdAwake(Context context, boolean want) {
        if (want) {
            if (awake == null) {
                PowerManager pm = context.getApplicationContext().getSystemService(PowerManager.class);
                if (pm == null) return;
                awake = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "AppOS:instance");
                awake.setReferenceCounted(false);
            }
            if (!awake.isHeld()) {
                awake.acquire();
                Log.i(TAG, "background: wake lock held (息屏保持唤醒 on)");
            }
        } else if (awake != null && awake.isHeld()) {
            awake.release();
            Log.i(TAG, "background: wake lock released");
        }
    }


    private static String read(String path) {
        try (FileInputStream in = new FileInputStream(path)) {
            byte[] buf = new byte[8192];
            int n = 0, r;
            while (n < buf.length && (r = in.read(buf, n, buf.length - n)) > 0) n += r;
            return new String(buf, 0, n, StandardCharsets.UTF_8);
        } catch (Exception error) {
            return null;
        }
    }
}
