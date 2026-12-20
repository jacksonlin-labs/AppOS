package com.jacksonlin.labs.appos;

import android.app.ActivityManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.StatFs;
import android.os.SystemClock;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * M5-12 (docs/12 §10.1, §10.2; docs/10 T8): the device check, measured here and judged by
 * SelfCheck. The result is files/selfcheck.json, keyed by Build.FINGERPRINT and the App's
 * versionCode: while neither changes, the check is not run again (storage and the child
 * process limit are read again where they matter, on the image page and before each boot).
 * "accepted" records that the user went on from the results (Wizard.State.checkAccepted).
 *
 * The mechanism self-test runs the loader exactly as a boot does, from nativeLibraryDir
 * through the exec wrapper, but with no guest arguments (loader/main.c selfcheck): no
 * service, no guest, an exit within milliseconds. Its whole stdout goes into the record.
 *
 * Debug builds only: debug.appos.selfcheck.pagesize / .totalmem / .device replace the
 * measured value (adb shell setprop), for the reject and memory pages (docs/11 F-ONB-04,
 * F-ONB-08). The release code path never reads them.
 */
final class SelfCheckRun {
    private static final String TAG = "M1";
    static final String FILE = "selfcheck.json";
    static final String SMOKE = "selfcheck";
    private static final int OUTPUT_CAP = 16 * 1024;
    private static final AtomicBoolean RUNNING = new AtomicBoolean();
    private static final List<Runnable> WAITING = new ArrayList<>();

    private SelfCheckRun() {}

    static boolean running() { return RUNNING.get(); }

    static int versionCode(Context context) {
        try {
            return (int) context.getPackageManager().getPackageInfo(context.getPackageName(), 0).getLongVersionCode();
        } catch (PackageManager.NameNotFoundException error) {
            return 0;
        }
    }

    static String key(Context context) {
        return SelfCheck.cacheKey(Build.FINGERPRINT, versionCode(context));
    }

    /** This fingerprint's and version's record, or null. */
    static JSONObject cached(Context context) {
        File file = new File(context.getFilesDir(), FILE);
        try (InputStream in = new FileInputStream(file)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0 && out.size() < 256 * 1024) out.write(buf, 0, n);
            JSONObject json = new JSONObject(new String(out.toByteArray(), StandardCharsets.UTF_8));
            return key(context).equals(json.optString("key")) ? json : null;
        } catch (Exception error) {
            return null;
        }
    }

    /** The verdict of a record, as the wizard sees it. */
    static Wizard.Check check(JSONObject json) {
        if (json == null) return running() ? Wizard.Check.RUNNING : Wizard.Check.NONE;
        try {
            return Wizard.check(SelfCheck.Tier.valueOf(json.optString("verdict")));
        } catch (IllegalArgumentException error) {
            return Wizard.Check.NONE;
        }
    }

    /** The user went on from the results (never for a REJECT: the page has no way on). */
    static void accept(Context context) {
        JSONObject json = cached(context);
        if (json == null || "REJECT".equals(json.optString("verdict"))) return;
        try {
            json.put("accepted", true);
        } catch (Exception ignored) {
            return;
        }
        write(context.getFilesDir(), json);
    }

    /** Runs the check on its own thread unless one runs; done runs on that thread after. */
    static void start(final Context context, final boolean storeInstalled, Runnable done) {
        synchronized (WAITING) {
            if (done != null) WAITING.add(done);
            if (!RUNNING.compareAndSet(false, true)) return;
        }
        final Context app = context.getApplicationContext();
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    SelfCheckRun.run(app, storeInstalled);
                } catch (Exception error) {
                    Log.e("M1-ERR", "selfcheck", error);
                } finally {
                    List<Runnable> callbacks;
                    synchronized (WAITING) {
                        RUNNING.set(false);
                        callbacks = new ArrayList<>(WAITING);
                        WAITING.clear();
                    }
                    for (Runnable callback : callbacks) callback.run();
                }
            }
        }, "appos-selfcheck").start();
    }

    /** The whole check; off the main thread. */
    static JSONObject run(Context context, boolean storeInstalled) throws Exception {
        SelfCheck.Input in = new SelfCheck.Input();
        in.abis64 = Build.SUPPORTED_64_BIT_ABIS;
        in.pageSize = Os.sysconf(OsConstants._SC_PAGESIZE);
        in.sdk = Build.VERSION.SDK_INT;
        try {
            in.kernel = Os.uname().release;
        } catch (Exception error) {
            in.kernel = null;
        }
        in.device = Build.DEVICE;
        ActivityManager.MemoryInfo memory = new ActivityManager.MemoryInfo();
        ((ActivityManager) context.getSystemService(Context.ACTIVITY_SERVICE)).getMemoryInfo(memory);
        in.totalMem = memory.totalMem;
        in.availableBytes = new StatFs(context.getFilesDir().getPath()).getAvailableBytes();
        in.requiredBytes = storeInstalled ? 0 : SelfCheck.STORAGE_FIRST_INSTALL;
        if (!Flavor.RELEASE) overrides(in);
        String output = mechanism(context, in);
        SelfCheck.Result result = SelfCheck.evaluate(in);
        String[] ppk = Power.phantomMonitor(context);

        JSONObject json = new JSONObject();
        json.put("key", key(context)).put("at_ms", System.currentTimeMillis())
                .put("verdict", result.verdict.name()).put("accepted", false)
                .put("memory", result.memory.name()).put("official", result.officialDevice)
                .put("download_allowed", result.downloadAllowed)
                .put("total_mem", in.totalMem).put("available_bytes", in.availableBytes)
                .put("required_bytes", in.requiredBytes)
                .put("mechanism_exit", in.mechanismExit).put("mechanism_ms", in.mechanismMs)
                .put("mechanism_timed_out", in.mechanismTimedOut)
                .put("mechanism_line", selfcheckLine(output)).put("mechanism_output", output)
                .put("ppk", ppk[0]).put("ppk_source", ppk[1])
                .put("sdk", in.sdk).put("device", in.device == null ? "" : in.device)
                .put("fingerprint", Build.FINGERPRINT);
        JSONObject items = new JSONObject();
        for (SelfCheck.Item item : result.items) {
            items.put(item.key.name(), new JSONObject().put("tier", item.tier.name())
                    .put("value", item.value).put("reason", item.reason));
        }
        json.put("items", items);
        write(context.getFilesDir(), json);
        Log.i(TAG, "selfcheck: " + result.verdict + ", memory " + result.memory + ", mechanism exit "
                + in.mechanismExit + " in " + in.mechanismMs + " ms");
        if (Flavor.RELEASE) {
            JSONObject smoke = Smoke.record(SMOKE, result.verdict == SelfCheck.Tier.REJECT ? "fail" : "pass",
                    Smoke.variant(context), Smoke.debuggable(context));
            for (java.util.Iterator<String> keys = json.keys(); keys.hasNext(); ) {
                String k = keys.next();
                if (!smoke.has(k)) smoke.put(k, json.get(k));
            }
            Smoke.write(context.getFilesDir(), SMOKE, smoke);
        }
        return json;
    }

    /** loader/main.c's selfcheck: exec wrapper, loader, nothing else (docs/12 §10.2). */
    private static String mechanism(Context context, SelfCheck.Input in) {
        String directory = context.getApplicationInfo().nativeLibraryDir;
        ProcessBuilder builder = new ProcessBuilder(directory + "/libapposexec.so", directory + "/libapposloader.so");
        builder.directory(context.getFilesDir());
        builder.redirectErrorStream(true);
        builder.environment().clear();
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        long start = SystemClock.elapsedRealtime();
        try {
            final Process process = builder.start();
            Thread reader = new Thread(new Runnable() {
                @Override public void run() {
                    try (InputStream stream = process.getInputStream()) {
                        byte[] buf = new byte[4096];
                        int n;
                        while ((n = stream.read(buf)) > 0) {
                            synchronized (out) {
                                if (out.size() < OUTPUT_CAP) out.write(buf, 0, Math.min(n, OUTPUT_CAP - out.size()));
                            }
                        }
                    } catch (Exception ignored) {
                        // The process ended or was destroyed.
                    }
                }
            }, "appos-selfcheck-out");
            reader.start();
            if (process.waitFor(SelfCheck.MECHANISM_TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                in.mechanismExit = process.exitValue();
            } else {
                in.mechanismTimedOut = true;
                process.destroyForcibly();
            }
            in.mechanismMs = SystemClock.elapsedRealtime() - start;
            reader.join(1000);
        } catch (Exception error) {
            Log.w(TAG, "selfcheck: mechanism " + error);
            in.mechanismExit = -1;
            in.mechanismMs = SystemClock.elapsedRealtime() - start;
            synchronized (out) {
                byte[] b = error.toString().getBytes(StandardCharsets.UTF_8);
                out.write(b, 0, Math.min(b.length, OUTPUT_CAP));
            }
        }
        String text;
        synchronized (out) {
            text = new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
        in.mechanismOutput = text;
        return text;
    }

    private static String selfcheckLine(String output) {
        if (output == null) return "";
        for (String line : output.split("\n")) {
            if (line.contains("\"case\":\"selfcheck\"")) return line.trim();
        }
        return "";
    }

    private static String prop(String name) {
        String v = Power.property(name);
        return v == null || v.isEmpty() ? null : v;
    }

    private static void overrides(SelfCheck.Input in) {
        String v = prop("debug.appos.selfcheck.pagesize");
        if (v != null) {
            try { in.pageSize = Long.parseLong(v); } catch (NumberFormatException ignored) { /* kept */ }
        }
        v = prop("debug.appos.selfcheck.totalmem");
        if (v != null) {
            try { in.totalMem = Long.parseLong(v); } catch (NumberFormatException ignored) { /* kept */ }
        }
        v = prop("debug.appos.selfcheck.device");
        if (v != null) in.device = v;
    }

    private static void write(File files, JSONObject json) {
        File part = new File(files, FILE + ".part");
        try {
            try (FileOutputStream out = new FileOutputStream(part)) {
                out.write((json.toString() + "\n").getBytes(StandardCharsets.UTF_8));
                out.getFD().sync();
            }
            if (!part.renameTo(new File(files, FILE))) throw new java.io.IOException("rename " + part);
        } catch (Exception error) {
            Log.e("M1-ERR", "selfcheck write", error);
        }
    }
}
