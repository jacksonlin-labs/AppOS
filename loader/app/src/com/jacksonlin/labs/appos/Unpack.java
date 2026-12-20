package com.jacksonlin.labs.appos;

import android.content.Context;
import android.os.StatFs;
import android.system.Os;
import android.text.format.Formatter;
import android.util.Log;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * M5-09 (docs/12 §7.4, §13.2; docs/11 F-IMG-07, F-IMG-08): the App's side of unpacking.
 * libapposunpack.so (ukernel/unpack, in nativeLibraryDir: only files there may be exec'd)
 * does every change to the store under its own lock; this class runs it as a child
 * process and reads its stdout: `progress <stage> <done> <total>` lines, then
 * `done <store-n>`. Layout and rules: ukernel/unpack/src/layout.rs, install.rs.
 *
 *  - install: the descriptor's members of a zip into image/tmp/, a new guest/store-<n>/,
 *    its index digests checked, then one rename of guest/store.current switches to it and
 *    the old store and tmp/ are deleted. Cancelled (the process killed), failed or killed
 *    with the App, it leaves the old store in use or none, and the next run starts over.
 *  - clean: once per process at start (cleanAtStartup), what no pointer names goes.
 *  - budget: before an operation, whether it fits in what is free now (§7.4's table); the
 *    download (M5-10) and import (M5-11) ask with their Op, a re-unpack with REUNPACK.
 *  - an imported zip (M5-11) is not copied: the binary reads the fd the App holds,
 *    given to it as its stdin (startOpen, `--zip-fd 0`).
 *
 * Every run of the binary goes through one thread, so they never race for the lock. A
 * running guest reads the current store: an install is refused while it runs, and no
 * resident guest boots while one is in flight (Exclusive, M5-10).
 */
final class Unpack {
    private static final String TAG = "M1";
    static final String BINARY = "libapposunpack.so";
    /** SettingsActivity.PREFS: keep the downloaded zip after unpacking (F-IMG-08), off. */
    static final String KEEP_ZIP = "keep_zip";
    /** The indexes of a store, in the order StoreVersion and the descriptor name them. */
    static final String[] INDEXES = {"index.jsonl", "apex.jsonl", "ramdisk.jsonl"};

    enum Op {
        DOWNLOAD("download"), IMPORT("import"), REUNPACK("reunpack");
        final String arg;
        Op(String arg) { this.arg = arg; }
    }

    /** How a job ended. REFUSED: it never started (a guest is running, or another job). */
    enum End { DONE, CANCELLED, FAILED, REFUSED }

    /** The stages of install's progress lines, and what the page calls them. */
    static final String MEMBERS = "members", EXTRACT = "extract", SYNC = "sync";

    interface Listener {
        /** On the job's thread. percent is the whole job's, 0..99, never going back. */
        void progress(String stage, long done, long total, int percent);
        /** On the job's thread, once. store: the new store (DONE); error: why (FAILED, REFUSED). */
        void finished(End end, String store, String error);
    }

    private static final ExecutorService RUNS = Executors.newSingleThreadExecutor();
    private static final AtomicReference<Job> JOB = new AtomicReference<>();
    /** M9-05 (01-方案 §4.1): arbitrates download/import (ImageJob) and standalone reunpack (Unpack.Job)
     * so at most one image operation runs at a time, while allowing an ImageJob to enter its own unpack. */
    static final Object WORK_LOCK = new Object();
    private static final AtomicBoolean CLEANED = new AtomicBoolean();

    private Unpack() {}

    /** Android resource entry point for the pure Java catalog. */
    static Catalog loadCatalog(Context context) throws Exception {
        try (InputStream in = context.getResources().openRawResource(R.raw.images)) {
            return Catalog.parse(readAll(in, Catalog.MAX_BYTES));
        }
    }

    /** The header line every index of a store unpacked from that entry starts with. */
    static String header(Catalog.Entry image) {
        if (image.buildId == null) throw new IllegalArgumentException("descriptor: buildId");
        return Systems.formatHeader(image.storeFormat, image.buildId);
    }

    /** files/image/<id>.zip: where a download ends and a kept zip stays. */
    static File zip(File files, Catalog.Entry image) {
        return Systems.zip(files, image.id);
    }

    /** The store systems/<id>/store.current names, or null when absent/invalid. */
    static String current(File files) {
        return Systems.currentStore(files, Systems.DEFAULT_ID);
    }

    static String current(File files, String id) {
        return Systems.currentStore(files, id);
    }

    /** The first line of each of INDEXES of the current store for id, or null with no current store. */
    static String[] storeHeaders(File files) {
        return Systems.storeHeaders(files, Systems.DEFAULT_ID);
    }

    static String[] storeHeaders(File files, String id) {
        return Systems.storeHeaders(files, id);
    }

    /** At most cap bytes of in (cap + 1 read, so a longer one is seen as longer). */
    private static byte[] readAll(InputStream in, int cap) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while (out.size() <= cap && (n = in.read(buf, 0, Math.min(buf.length, cap + 1 - out.size()))) > 0) {
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    /** The descriptor where the binary can read it: R.raw.images copied to cache/ (the
     * system may clear cache/, so each run writes it; a rename, so a reader sees it whole). */
    private static File descriptor(Context context) throws Exception {
        File file = new File(context.getCacheDir(), "images.json");
        File tmp = new File(context.getCacheDir(), "images.json." + Thread.currentThread().getId());
        try (InputStream in = context.getResources().openRawResource(R.raw.images);
             FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(readAll(in, 64 * 1024));
        }
        if (!tmp.renameTo(file)) throw new Exception("cannot write " + file);
        return file;
    }

    private static ProcessBuilder command(Context context, String... args) {
        List<String> argv = new ArrayList<>();
        argv.add(context.getApplicationInfo().nativeLibraryDir + "/" + BINARY);
        for (String arg : args) argv.add(arg);
        ProcessBuilder builder = new ProcessBuilder(argv);
        builder.environment().clear();
        return builder;
    }

    /** M9-03 / M9-07: unpacker exit code and stderr prefix when an image layout is unsupported. */
    static final int EXIT_UNSUPPORTED = 79;
    static final String UNSUPPORTED_MARKER = "appos-unpack: unsupported image layout (exit 79): ";

    /** A finished run: exit status, stdout, and stderr's last line. */
    static final class Run {
        int exit = -1;
        String out = "", error = "";
        boolean unsupportedMarker;
    }

    /** Runs to the end; stderr goes to the log, its last line kept. */
    private static Run run(ProcessBuilder builder) throws Exception {
        Run run = new Run();
        builder.redirectErrorStream(false);
        Process process = builder.start();
        Thread errors = drain(process, run);
        try (InputStream in = process.getInputStream()) {
            run.out = new String(readAll(in, 1 << 20), StandardCharsets.UTF_8);
        }
        run.exit = process.waitFor();
        errors.join();
        return run;
    }

    private static Thread drain(final Process process, final Run run) {
        Thread errors = new Thread(new Runnable() {
            @Override public void run() {
                try (BufferedReader in = new BufferedReader(new InputStreamReader(
                        process.getErrorStream(), StandardCharsets.UTF_8))) {
                    String text;
                    while ((text = in.readLine()) != null) {
                        Log.i(TAG, "unpack: " + text);
                        if (text.startsWith(UNSUPPORTED_MARKER)) run.unsupportedMarker = true;
                        if (!text.startsWith("partition ") && !text.startsWith("ramdisk ")) run.error = text;
                    }
                } catch (Exception error) { Log.e("M1-ERR", "unpack stderr", error); }
            }
        }, "appos-unpack-err");
        errors.start();
        return errors;
    }

    /** M9-03/M9-05: upgrades a moved verified format-2 store directory in place to format 3. */
    static boolean upgradeLayout(Context context, String id, File storeDir) {
        try {
            Systems.validateId(id);
            Run run = run(command(context, "upgrade-layout", "--id", id, "--store", storeDir.getPath()));
            if (run.exit != 0) {
                Log.w(TAG, "unpack upgrade-layout failed (exit " + run.exit + "): " + run.error);
                return false;
            }
            Log.i(TAG, "unpack upgrade-layout ok: " + storeDir.getName());
            return true;
        } catch (Exception error) {
            Log.w(TAG, "unpack upgrade-layout error: " + error);
            return false;
        }
    }

    /** clean on files/ for a specific system id: removes non-current stores only under systems/<id>/. */
    static String clean(Context context, File files) throws Exception {
        return clean(context, files, Systems.DEFAULT_ID);
    }

    static String clean(Context context, File files, String id) throws Exception {
        Systems.validateId(id);
        Run run = run(command(context, "clean", "--files", files.getPath(),
                "--id", id, "--root", Systems.relativeRoot(id)));
        if (run.exit != 0) throw new Exception("clean exit " + run.exit + ": " + run.error);
        String current = null;
        for (String line : run.out.split("\n")) {
            if (line.startsWith("removed ")) Log.i(TAG, "unpack clean (" + id + "): " + line);
            if (line.startsWith("current ")) current = line.substring(8).equals("none") ? null : line.substring(8);
        }
        return current;
    }

    /** §7.4 / M9-05: once per process (after migration), clean leftovers in each installed system root. */
    static void cleanAtStartup(final Context context) {
        if (!CLEANED.compareAndSet(false, true)) return;
        final Context app = context.getApplicationContext();
        RUNS.execute(new Runnable() {
            @Override public void run() {
                File files = app.getFilesDir();
                List<String> ids = Systems.diskIds(files);
                if (ids.isEmpty()) {
                    if (new File(files, "image/tmp").exists()) {
                        try {
                            Log.i(TAG, "unpack clean at start: current " + clean(app, files, Systems.DEFAULT_ID));
                        } catch (Exception error) {
                            Log.w(TAG, "unpack clean at start: " + error);
                        }
                    }
                    return;
                }
                for (String id : ids) {
                    try {
                        Log.i(TAG, "unpack clean at start (" + id + "): current " + clean(app, files, id));
                    } catch (Exception error) {
                        Log.w(TAG, "unpack clean at start (" + id + "): " + error);
                    }
                }
            }
        });
    }

    /** One kind of file the user could delete to make room, and its bytes. */
    static final class Item {
        final String kind;
        final long bytes;
        Item(String kind, long bytes) { this.kind = kind; this.bytes = bytes; }
    }

    /** The budget's answer (ukernel/unpack/src/budget.rs). */
    static final class Verdict {
        String op;
        boolean ok;
        long required, available, reclaimable, credit, shortfall;
        final List<Item> deletable = new ArrayList<>();
    }

    /** Whether op fits in what is free on files/'s filesystem now. Off the main thread. */
    static Verdict budget(Context context, File files, Op op) throws Exception {
        return budget(context, files, Systems.DEFAULT_ID, op);
    }

    static Verdict budget(Context context, File files, String id, Op op) throws Exception {
        return budget(context, files, id, op, new StatFs(files.getPath()).getAvailableBytes());
    }

    static Verdict budget(Context context, File files, Op op, long available) throws Exception {
        return budget(context, files, Systems.DEFAULT_ID, op, available);
    }

    static Verdict budget(Context context, File files, String id, Op op, long available) throws Exception {
        Systems.validateId(id);
        Run run = run(command(context, "budget", "--descriptor", descriptor(context).getPath(),
                "--files", files.getPath(), "--id", id, "--root", Systems.relativeRoot(id),
                "--op", op.arg, "--available", Long.toString(available)));
        if (run.exit != 0) throw new Exception("budget exit " + run.exit + ": " + run.error);
        JSONObject json = new JSONObject(run.out.trim());
        Verdict v = new Verdict();
        v.op = json.getString("op");
        v.ok = json.getBoolean("ok");
        v.required = json.getLong("required");
        v.available = json.getLong("available");
        v.reclaimable = json.getLong("reclaimable");
        v.credit = json.getLong("credit");
        v.shortfall = json.getLong("shortfall");
        JSONArray items = json.getJSONArray("deletable");
        for (int i = 0; i < items.length(); i++) {
            JSONObject item = items.getJSONObject(i);
            v.deletable.add(new Item(item.getString("kind"), item.getLong("bytes")));
        }
        return v;
    }

    /** What a verdict that does not fit says to the user: by how much, and what could go
     * first. Empty for one that fits. */
    static String describe(Context context, Verdict v) {
        if (v.ok) return "";
        StringBuilder s = new StringBuilder(context.getString(R.string.unpack_space_short,
                Formatter.formatShortFileSize(context, v.shortfall),
                Formatter.formatShortFileSize(context, v.required)));
        if (!v.deletable.isEmpty()) {
            StringBuilder items = new StringBuilder();
            for (Item item : v.deletable) {
                int name;
                switch (item.kind) {
                    case "zip": name = R.string.unpack_item_zip; break;
                    case "part": name = R.string.unpack_item_part; break;
                    case "store": name = R.string.unpack_item_store; break;
                    case "data": name = R.string.unpack_item_data; break;
                    default: continue;
                }
                items.append("\n• ").append(context.getString(name, Formatter.formatShortFileSize(context, item.bytes)));
            }
            s.append("\n\n").append(context.getString(R.string.unpack_space_deletable)).append(items);
        }
        return s.toString();
    }

    /** The whole job's percent for a progress line: members 0–40, extract 40–90, sync 90–99. */
    static int percent(String stage, long done, long total) {
        double f = total <= 0 ? 0 : Math.max(0, Math.min(1, (double) done / total));
        switch (stage) {
            case MEMBERS: return (int) (40 * f);
            case EXTRACT: return 40 + (int) (50 * f);
            case SYNC: return 90 + (int) (9 * f);
            default: return 0;
        }
    }

    /** The job in flight, if any. */
    static Job job() { return JOB.get(); }

    /** M5-14: work that changes the store (the data actions) runs on the thread every run
     * of the binary uses, so it never overlaps a clean or an install. */
    static java.util.concurrent.Future<?> serial(Runnable work) { return RUNS.submit(work); }

    /** One install. cancel() kills the process; the job then cleans up and ends CANCELLED. */
    static final class Job {
        final String imageId;
        final File files, zip;
        final boolean ownedZip;
        /** M5-11 (CR M5-11-1): an imported zip is the user's file behind the picker's grant;
         * no path to it opens for the App's uid, not even `/proc/self/fd/<n>` (EACCES on both
         * devices: a FUSE file of media_rw). So the fd the App holds is the child's fd 0
         * itself (startChild) and the binary reads `--zip-fd 0`; it seeks (the central
         * directory is at the end), sharing the offset with this process, which does not
         * touch the fd until the child has exited. null for a zip under files/. */
        final FileDescriptor zipFd;
        private final AtomicBoolean cancelled = new AtomicBoolean();
        private volatile Process process;
        private volatile Listener listener;
        volatile String stage = MEMBERS;
        volatile int percent;
        volatile End end;
        volatile String store, error;

        Job(String imageId, File files, File zip, boolean ownedZip, FileDescriptor zipFd, Listener listener) {
            this.imageId = Systems.validateId(imageId);
            this.files = files;
            this.zip = zip;
            this.ownedZip = ownedZip;
            this.zipFd = zipFd;
            this.listener = listener;
        }

        /** The page that shows this job, replaced when it is recreated. */
        void listen(Listener l) { listener = l; }

        void cancel() {
            if (!cancelled.compareAndSet(false, true)) return;
            Process p = process;
            if (p != null) p.destroyForcibly();
        }

        boolean cancelled() { return cancelled.get(); }

        private void report(String s, long done, long total) {
            int p = Math.max(percent, percent(s, done, total));
            stage = s;
            percent = p;
            Listener l = listener;
            if (l != null) l.progress(s, done, total, p);
        }

        private void finish(End e, String newStore, String why) {
            end = e;
            store = newStore;
            error = why;
            synchronized (WORK_LOCK) {
                JOB.compareAndSet(this, null);
            }
            Exclusive.APP.endJob();
            Listener l = listener;
            if (l != null) l.finished(e, newStore, why);
        }

        private void run(Context context) {
            Run result = new Run();
            String newStore = null;
            try {
                if (cancelled.get()) throw new InterruptedException();
                ProcessBuilder builder = zipFd != null
                        ? command(context, "install", "--descriptor", descriptor(context).getPath(),
                                "--files", files.getPath(), "--id", imageId, "--root", Systems.relativeRoot(imageId),
                                "--zip-fd", "0")
                        : command(context, "install", "--descriptor", descriptor(context).getPath(),
                                "--files", files.getPath(), "--id", imageId, "--root", Systems.relativeRoot(imageId),
                                "--zip", zip.getPath());
                Process p = zipFd != null ? startChild(builder, zipFd) : builder.start();
                process = p;
                if (cancelled.get()) p.destroyForcibly();
                Thread errors = drain(p, result);
                try (BufferedReader in = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = in.readLine()) != null) {
                        String[] f = line.split(" ");
                        if (f.length == 4 && f[0].equals("progress")) {
                            report(f[1], Long.parseLong(f[2]), Long.parseLong(f[3]));
                        } else if (f.length == 2 && f[0].equals("done")) {
                            newStore = f[1];
                        }
                    }
                }
                result.exit = p.waitFor();
                errors.join();
            } catch (InterruptedException ignored) {
                // Cancelled before the process started.
            } catch (Exception error) {
                result.error = error.toString();
                Log.e("M1-ERR", "unpack install", error);
            }
            process = null;
            if (result.exit == 0 && newStore != null) {
                RunRecord.deleteIfUnpackUnsupported(files, imageId);
                if (ownedZip && !keepZip(context, imageId)) {
                    Log.i(TAG, "unpack: zip deleted " + zip.delete());
                }
                Log.i(TAG, "unpack: done, " + newStore);
                finish(End.DONE, newStore, null);
                return;
            }
            // Killed or failed: what it left is a leftover; the store in use is untouched.
            try {
                clean(context, files, imageId);
            } catch (Exception error) {
                Log.w(TAG, "unpack clean after an unfinished install: " + error);
            }
            if (cancelled.get()) {
                Log.i(TAG, "unpack: cancelled");
                finish(End.CANCELLED, null, null);
            } else {
                String why = result.error.isEmpty() ? "exit " + result.exit : result.error;
                if (result.exit == EXIT_UNSUPPORTED || result.unsupportedMarker) {
                    int code = result.exit == EXIT_UNSUPPORTED ? EXIT_UNSUPPORTED : result.exit;
                    try {
                        RunRecord.write(files, RunRecord.forUnpackUnsupported(
                                imageId, code, System.currentTimeMillis(), Smoke.appVersion(context)));
                    } catch (Exception error) {
                        Log.w(TAG, "unpack: failed to write last-run.json (" + imageId + "): " + error);
                    }
                    Log.w(TAG, "unpack: unsupported image layout (" + imageId
                            + "), recorded unpack_unsupported: " + why);
                } else {
                    Log.w(TAG, "unpack: failed, " + why);
                }
                finish(End.FAILED, null, why);
            }
        }
    }

    static String keepZipKey(String imageId) {
        return KEEP_ZIP + "_" + (Systems.isValidId(imageId) ? imageId : Systems.DEFAULT_ID);
    }

    static boolean keepZip(Context context) {
        return keepZip(context, Systems.DEFAULT_ID);
    }

    /** Per-version keep-zip preference, falling back to the legacy global key for upgrades. */
    static boolean keepZip(Context context, String imageId) {
        android.content.SharedPreferences prefs = context.getSharedPreferences(SettingsActivity.PREFS, Context.MODE_PRIVATE);
        String key = keepZipKey(imageId);
        if (prefs.contains(key)) return prefs.getBoolean(key, false);
        return prefs.getBoolean(KEEP_ZIP, false);
    }

    static void setKeepZip(Context context, String imageId, boolean keep) {
        context.getSharedPreferences(SettingsActivity.PREFS, Context.MODE_PRIVATE)
                .edit().putBoolean(keepZipKey(imageId), keep).commit();
    }

    /**
     * Starts installing zip into files/ (the App's getFilesDir(); a test's own directory).
     * ownedZip: the zip is files/image/<id>.zip, ours to delete after it unless the user
     * keeps it; an imported zip is never deleted. Returns the job, or null after
     * listener.finished(REFUSED, …) when a guest is running or another job is.
     */
    static Job start(Context context, File files, File zip, boolean ownedZip, Listener listener) {
        return start(context, files, Systems.DEFAULT_ID, zip, ownedZip, null, null, listener);
    }

    static Job start(Context context, File files, String id, File zip, boolean ownedZip, Listener listener) {
        return start(context, files, id, zip, ownedZip, null, null, listener);
    }

    /**
     * M5-11: installs a zip the App holds open (an import). zip is the open file (the
     * caller's ParcelFileDescriptor's), which the caller keeps open and does not read or
     * seek until the job has finished. Never deleted. A guest cannot start meanwhile:
     * the job holds Exclusive.APP from here to its end.
     */
    static Job startOpen(Context context, File files, FileDescriptor zip, Listener listener) {
        return start(context, files, Systems.DEFAULT_ID, null, false, zip, null, listener);
    }

    static Job startOpen(Context context, File files, String id, FileDescriptor zip, Listener listener) {
        return start(context, files, id, null, false, zip, null, listener);
    }

    /** Called only by the currently active ImageJob when transitioning into its own unpack stage. */
    static Job startForImageJob(Context context, File files, String id, File zip, boolean ownedZip,
            FileDescriptor zipFd, ImageJob owner, Listener listener) {
        if (owner == null) throw new IllegalArgumentException("owner");
        return start(context, files, id, zip, ownedZip, zipFd, owner, listener);
    }

    /**
     * Starts builder with zip as the child's fd 0, the open file itself, never reopened:
     * fd 0 of this process is pointed at it (dup2) for the fork, the child inherits it, and
     * fd 0 is put back in finally. Only on RUNS (every unpack child starts there); no other
     * ProcessBuilder of the App inherits stdin, so the moment fd 0 is the zip reaches no
     * other child.
     */
    private static Process startChild(ProcessBuilder builder, FileDescriptor zip) throws Exception {
        FileDescriptor saved = Os.dup(FileDescriptor.in);
        try {
            Os.dup2(zip, 0);
            builder.redirectInput(ProcessBuilder.Redirect.INHERIT);
            return builder.start();
        } finally {
            Os.dup2(saved, 0);
            Os.close(saved);
        }
    }

    private static Job start(Context context, File files, String id, File zip, boolean ownedZip, FileDescriptor zipFd,
            ImageJob owner, Listener listener) {
        final Context app = context.getApplicationContext();
        final Job job = new Job(id, files, zip, ownedZip, zipFd, listener);
        // M5-10 / M9-05 (§4.1): one lock with the resident boot (Exclusive), and single-operation
        // arbitration across ImageJob (download/import) and standalone Unpack.Job (reunpack).
        if (!Exclusive.APP.tryJob()) {
            listener.finished(End.REFUSED, null, app.getString(R.string.unpack_refused_running));
            return null;
        }
        synchronized (WORK_LOCK) {
            ImageJob activeImage = ImageJob.current();
            boolean conflict = owner != null
                    ? (activeImage != owner || JOB.get() != null)
                    : (activeImage != null || JOB.get() != null);
            if (conflict || !JOB.compareAndSet(null, job)) {
                Exclusive.APP.endJob();
                listener.finished(End.REFUSED, null, app.getString(R.string.unpack_refused_busy));
                return null;
            }
        }
        RUNS.execute(new Runnable() {
            @Override public void run() { job.run(app); }
        });
        return job;
    }
}
