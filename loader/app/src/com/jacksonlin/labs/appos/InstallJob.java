package com.jacksonlin.labs.appos;

import android.content.ContentResolver;
import android.content.Context;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;
import com.jacksonlin.labs.appos.adb.AdbConnection;
import com.jacksonlin.labs.appos.adb.ShellResult;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * M6-10: one install at a time, on its own thread, outliving the page that started it
 * (docs/12 §6.3, §6.4). The App's side of {@link Install}: the files (a picked Uri is copied
 * into the App's cache first: the check and the push both read a plain file, and nothing of
 * the user's file but its bytes is used — no name, no path), the stream to the guest's adbd
 * over the control channel's {@code open-local tcp 5555} (docs/12 §4.8, no host port), a
 * watchdog that ends a job no byte or step has moved for {@link #IDLE_MS}, and the record
 * tools/release-smoke.sh reads (files/release-smoke/install.json, install-open.json).
 *
 * <p>The connection is made for the job and closed after it (§6.3's lifecycle: on demand
 * after the boot, never held idle).
 */
final class InstallJob {
    private static final String TAG = "M1";
    static final long IDLE_MS = 300_000, CONNECT_MS = 60_000, CNXN_MS = 20_000;
    /** The most a set may weigh (the cache holds a picked copy of it). */
    static final long TOTAL_MAX = 4L << 30;
    static final String SMOKE = "install", SMOKE_OPEN = "install-open";

    enum Source { FILE, HOST }

    interface Watcher { void changed(); }

    private static InstallJob current;
    private static int seqNext = 1;
    private static final List<Watcher> watchers = new ArrayList<Watcher>();
    private static final Handler MAIN = new Handler(Looper.getMainLooper());

    final Source source;
    final int seq;
    final boolean zh;
    private final File files;
    private final boolean debuggable;
    private final String variant;

    volatile Install.Step step = Install.Step.CHECK;
    volatile long pushed, total;
    volatile boolean finished;
    volatile String message;
    volatile String packageName;
    volatile Install.Result result;
    volatile boolean opening;
    volatile String openMessage;
    volatile boolean openOk;
    private volatile long moved = SystemClock.elapsedRealtime();

    private InstallJob(Context context, Source source, int seq) {
        this.source = source;
        this.seq = seq;
        this.zh = "zh".equals(context.getString(R.string.install_lang));
        this.files = context.getFilesDir();
        this.debuggable = Smoke.debuggable(context);
        this.variant = Smoke.variant(context);
    }

    static synchronized InstallJob current() { return current; }

    static synchronized boolean busy() {
        return current != null && (!current.finished || current.opening);
    }

    static void watch(Watcher w) { synchronized (watchers) { watchers.add(w); } }
    static void unwatch(Watcher w) { synchronized (watchers) { watchers.remove(w); } }

    private void changed() {
        moved = SystemClock.elapsedRealtime();
        MAIN.post(new Runnable() {
            @Override public void run() {
                List<Watcher> all;
                synchronized (watchers) { all = new ArrayList<Watcher>(watchers); }
                for (Watcher w : all) w.changed();
            }
        });
    }

    /** The picked documents: copied into the cache, checked, installed. Null when busy. */
    static InstallJob fromUris(Context context, final List<Uri> uris) {
        final InstallJob job = begin(context, Source.FILE);
        if (job == null) return null;
        final ContentResolver resolver = context.getContentResolver();
        final File cache = new File(context.getCacheDir(), "install");
        job.thread(new Body() {
            @Override public void run() throws Exception {
                deleteTree(cache);
                if (!cache.mkdirs()) throw new IOException("mkdir " + cache);
                try {
                    List<File> copies = new ArrayList<File>();
                    long sum = 0;
                    for (int n = 0; n < uris.size(); n++) {
                        File copy = new File(cache, n + ".apk");
                        try (InputStream in = resolver.openInputStream(uris.get(n));
                             OutputStream out = new FileOutputStream(copy)) {
                            if (in == null) throw new IOException("the picker's document could not be opened");
                            byte[] buffer = new byte[64 * 1024];
                            int count;
                            while ((count = in.read(buffer)) != -1) {
                                sum += count;
                                if (sum > TOTAL_MAX) {
                                    job.message = job.zh ? "选中的文件合计超过 4 GiB，不装。"
                                            : "The chosen files add up to more than 4 GiB; not installed.";
                                    return;
                                }
                                out.write(buffer, 0, count);
                            }
                        }
                        copies.add(copy);
                    }
                    job.install(copies);
                } finally {
                    deleteTree(cache);
                }
            }
        });
        return job;
    }

    /** A host app's own APKs (ApplicationInfo.sourceDir and splitSourceDirs), read in place. */
    static InstallJob fromHost(Context context, final List<File> apks) {
        final InstallJob job = begin(context, Source.HOST);
        if (job == null) return null;
        job.thread(new Body() {
            @Override public void run() throws Exception { job.install(apks); }
        });
        return job;
    }

    private static synchronized InstallJob begin(Context context, Source source) {
        if (busy()) return null;
        current = new InstallJob(context.getApplicationContext(), source, seqNext++);
        return current;
    }

    private interface Body { void run() throws Exception; }

    private void thread(final Body body) {
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    body.run();
                } catch (Throwable error) {
                    Log.e("M1-ERR", "install", error);
                    if (result == null && message == null)
                        message = (zh ? "安装没能进行：" : "The install could not run: ") + error.getMessage();
                } finally {
                    finished = true;
                    step = Install.Step.DONE;
                    record();
                    changed();
                }
            }
        }, "appos-install").start();
    }

    /** CHECK, then CONNECT and Install.run. Sets message and result. */
    private void install(List<File> apks) {
        step = Install.Step.CHECK;
        changed();
        Install.Checked checked = Install.check(apks);
        if (!checked.ok()) {
            message = checked.message(zh);
            result = new Install.Result(Install.Result.Kind.CHECK, null, checked.verdict, null,
                    checked.unreadable, null, true);
            return;
        }
        packageName = checked.verdict.packageName;
        List<Install.Part> parts = new ArrayList<Install.Part>();
        for (File file : Install.ordered(apks, checked.order())) parts.add(Install.file(file));
        step = Install.Step.CONNECT;
        changed();
        try (Link link = connect()) {
            final AdbConnection adb = link.adb;
            Watchdog dog = new Watchdog(link);
            try {
                result = Install.run(adb, packageName, parts, new SecureRandom(),
                        (int) (System.currentTimeMillis() / 1000), new Install.Listener() {
                    @Override public void step(Install.Step s, long done, long all) {
                        step = s;
                        pushed = done;
                        total = all;
                        changed();
                    }
                });
            } finally {
                dog.stop();
            }
            message = result.message(zh);
            if (result.ok() && debuggable) probes = probes(adb, packageName);
        } catch (IOException error) {
            String why = error.getMessage() == null ? error.toString() : error.getMessage();
            result = new Install.Result(Install.Result.Kind.ADB, packageName, null, null, why, null, true);
            message = result.message(zh);
        }
    }

    /** "打开": resolve-activity and am start, on a connection of its own. */
    void open() {
        synchronized (InstallJob.class) {
            if (opening || result == null || !result.ok()) return;
            opening = true;
        }
        openMessage = null;
        openOk = false;
        changed();
        new Thread(new Runnable() {
            @Override public void run() {
                JSONObject json = Smoke.record(SMOKE_OPEN, "fail", variant, debuggable);
                try (Link link = connect()) {
                    Install.Opened opened = Install.open(link.adb, packageName);
                    openMessage = opened.message(zh);
                    openOk = opened.ok();
                    json.put("component", opened.component == null ? JSONObject.NULL : opened.component)
                            .put("am_exit", opened.exit).put("am", opened.text)
                            .put("result", opened.ok() ? "pass" : "fail");
                    // release-smoke (debuggable builds only): is the app's .Main up in the guest?
                    // The activity manager's resumed activity and the app's live process; its
                    // own log line too, though the guest's logd shows shell only shell's lines
                    // today (research/m6/m6-10/notes.md).
                    if (debuggable && opened.ok()) {
                        SystemClock.sleep(5000);
                        ShellResult top = link.adb.shell("dumpsys activity activities | grep -E 'ResumedActivity'");
                        ShellResult pid = link.adb.shell("pidof " + packageName);
                        ShellResult log = link.adb.shell("logcat -d -v brief -s P0HELLO:I APPOSSPLIT:I");
                        json.put("guest_resumed", InstallText.parse(0, text(top.stdout), "").raw)
                                .put("guest_pid", InstallText.parse(0, text(pid.stdout), "").raw)
                                .put("guest_log", InstallText.parse(0, text(log.stdout), "").raw);
                    }
                } catch (Exception error) {
                    String why = error.getMessage() == null ? error.toString() : error.getMessage();
                    openMessage = Install.adbMessage(why, zh);
                    try { json.put("error", InstallText.parse(1, why, "").raw); } catch (Exception ignored) { }
                } finally {
                    try { json.put("seq", seq).put("package", packageName); } catch (Exception ignored) { }
                    Smoke.write(files, SMOKE_OPEN, json);
                    opening = false;
                    changed();
                }
            }
        }, "appos-install-open").start();
    }

    private volatile JSONObject probes;

    /** release-smoke (debuggable builds only): what the guest's pm says now. */
    private static JSONObject probes(AdbConnection adb, String pkg) {
        JSONObject json = new JSONObject();
        try {
            ShellResult list = adb.shell("pm list packages " + pkg);
            ShellResult path = adb.shell("pm path " + pkg);
            JSONArray paths = new JSONArray();
            for (String line : InstallText.parse(0, text(path.stdout), "").raw.split("\n"))
                if (line.startsWith("package:")) paths.put(line.substring(8));
            json.put("pm_list", InstallText.parse(0, text(list.stdout), "").raw)
                    .put("pm_path", paths)
                    .put("stage_left", adb.shell("ls " + Install.STAGE_ROOT).exitCode == 0);
        } catch (Exception error) {
            try { json.put("error", error.toString()); } catch (Exception ignored) { }
        }
        return json;
    }

    private void record() {
        JSONObject json = Smoke.record(SMOKE, result != null && result.ok() ? "pass" : "fail", variant, debuggable);
        try {
            json.put("seq", seq).put("source", source.name().toLowerCase(java.util.Locale.ROOT))
                    .put("package", packageName == null ? JSONObject.NULL : packageName)
                    .put("message", message == null ? JSONObject.NULL : message);
            if (result != null) {
                json.put("kind", result.kind.name()).put("cleaned", result.cleaned)
                        .put("pm_step", result.step == null ? JSONObject.NULL : result.step);
                if (result.verdict != null) json.put("problem", result.verdict.problem.name());
                if (result.outcome != null)
                    json.put("code", result.outcome.code == null ? JSONObject.NULL : result.outcome.code);
            }
            if (probes != null) json.put("guest", probes);
        } catch (Exception error) {
            Log.e("M1-ERR", "install record", error);
        }
        Smoke.write(files, SMOKE, json);
    }

    private static String text(byte[] b) { return new String(b, StandardCharsets.UTF_8); }

    /** A stream to the guest's adbd and the adb connection over it. */
    private static final class Link implements AutoCloseable {
        final ParcelFileDescriptor pfd;
        final AdbConnection adb;
        Link(ParcelFileDescriptor pfd, AdbConnection adb) { this.pfd = pfd; this.adb = adb; }
        /** A reader blocked on the fd wakes only from a shutdown (DevMode's note). */
        void cut() {
            try { Os.shutdown(pfd.getFileDescriptor(), OsConstants.SHUT_RDWR); } catch (ErrnoException ignored) { }
        }
        @Override public void close() {
            cut();
            adb.close();
            try { pfd.close(); } catch (IOException ignored) { }
        }
    }

    /** open-local tcp 5555 (retried while adbd is not listening yet), then CNXN. */
    private static Link connect() throws IOException {
        if (!Main.residentRunning()) throw new IOException("the guest is not running; start it first");
        long start = SystemClock.elapsedRealtime();
        ParcelFileDescriptor pfd;
        while (true) {
            try {
                pfd = Ctl.openLocal(DevMode.GUEST_ADB_PORT, 10000);
                break;
            } catch (Ctl.CtlException error) {
                if (!"ECONNREFUSED".equals(error.error) || SystemClock.elapsedRealtime() - start > CONNECT_MS)
                    throw error;
                SystemClock.sleep(1000);
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted");
            }
        }
        final FileDescriptor fd = pfd.getFileDescriptor();
        final ParcelFileDescriptor held = pfd;
        InputStream in = new FileInputStream(fd) {
            @Override public void close() throws IOException {
                try { Os.shutdown(fd, OsConstants.SHUT_RDWR); } catch (ErrnoException ignored) { }
                super.close();
            }
        };
        OutputStream out = new FileOutputStream(fd);
        // CNXN has no deadline of its own: a guest that accepts and never answers is cut.
        final java.util.concurrent.atomic.AtomicBoolean shook = new java.util.concurrent.atomic.AtomicBoolean();
        Thread guard = new Thread(new Runnable() {
            @Override public void run() {
                SystemClock.sleep(CNXN_MS);
                if (!shook.get()) {
                    try { Os.shutdown(fd, OsConstants.SHUT_RDWR); } catch (ErrnoException ignored) { }
                }
            }
        }, "appos-install-cnxn");
        guard.setDaemon(true);
        guard.start();
        try {
            AdbConnection adb = AdbConnection.connect(in, out);
            shook.set(true);
            return new Link(held, adb);
        } catch (IOException error) {
            shook.set(true);
            try { held.close(); } catch (IOException ignored) { }
            throw error;
        }
    }

    /** Cuts the link once nothing has moved for IDLE_MS (a hung pm, a stalled stream). */
    private final class Watchdog implements Runnable {
        private final Link link;
        private volatile boolean stopped;
        private final Thread thread;
        Watchdog(Link link) {
            this.link = link;
            thread = new Thread(this, "appos-install-watchdog");
            thread.setDaemon(true);
            thread.start();
        }
        @Override public void run() {
            while (!stopped) {
                SystemClock.sleep(2000);
                if (!stopped && SystemClock.elapsedRealtime() - moved > IDLE_MS) {
                    Log.w(TAG, "install: nothing moved for " + IDLE_MS / 1000 + " s; cutting the adb link");
                    link.cut();
                    return;
                }
            }
        }
        void stop() { stopped = true; thread.interrupt(); }
    }

    static void deleteTree(File file) {
        File[] children = file.listFiles();
        if (children != null) for (File child : children) deleteTree(child);
        if (file.exists() && !file.delete()) Log.w(TAG, "install: cannot remove " + file);
    }
}
