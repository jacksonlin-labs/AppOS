package com.jacksonlin.labs.appos;

import android.content.Context;
import android.os.SystemClock;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * M5-09, test runs only (Main.execute, case filter all or m5_09): Unpack's jobs on the
 * official zip, the way the App runs them, in a files/ of their own (files/m5_09-driver),
 * so the store the other cases use is never switched. tools/device-run.sh stages the zip
 * at ZIP. Each scenario is one result row, check m5_09_driver_<name>:
 *  - cancel_fresh: cancelled while extracting, with no store before: nothing is left.
 *  - cancel_keeps_old: cancelled while reading the zip, over an installed store: that
 *    store is still the one in use, unchanged, and nothing else is left.
 *  - install: to the end over that store: the new one is in use, its index headers are
 *    the descriptor's, the old one and tmp/ are gone, progress only went forward, and a
 *    second job meanwhile was refused.
 *  - budget: a re-unpack with 1 byte free does not fit, and says by how much.
 */
final class UnpackCheck {
    /** Where device-run stages the official zip (never files/image/: that is the App's). */
    static final String ZIP = "m5_09/arm64-v8a-34_r04.zip";
    static final String WORK = "m5_09-driver";

    private UnpackCheck() {}

    private static final class Watch implements Unpack.Listener {
        final CountDownLatch ended = new CountDownLatch(1);
        final List<String> stages = new ArrayList<>();
        volatile Unpack.End end;
        volatile String store, error;
        volatile int last = -1;
        volatile boolean backwards;
        /** Cancel at the first line of this stage with at least this fraction done. */
        final String cancelStage;
        final double cancelAt;
        volatile Unpack.Job job;
        volatile long cancelledAt = -1;
        final long started = SystemClock.elapsedRealtime();

        Watch(String cancelStage, double cancelAt) {
            this.cancelStage = cancelStage;
            this.cancelAt = cancelAt;
        }

        @Override public void progress(String stage, long done, long total, int percent) {
            if (percent < last) backwards = true;
            last = percent;
            if (stages.isEmpty() || !stages.get(stages.size() - 1).startsWith(stage + "@")) {
                stages.add(stage + "@" + (SystemClock.elapsedRealtime() - started));
            }
            Unpack.Job j = job;
            if (cancelStage != null && cancelledAt < 0 && j != null && stage.equals(cancelStage)
                    && total > 0 && done >= cancelAt * total) {
                cancelledAt = SystemClock.elapsedRealtime() - started;
                j.cancel();
            }
        }

        @Override public void finished(Unpack.End e, String s, String why) {
            end = e;
            store = s;
            error = why;
            ended.countDown();
        }
    }

    private static String row(String name, boolean pass, JSONObject detail) throws Exception {
        return new JSONObject().put("check", "m5_09_driver_" + name).put("case", "result")
                .put("result", pass ? "pass" : "fail").put("detail", detail).toString();
    }

    private static void remove(File f) {
        File[] children = f.isDirectory() && !isLink(f) ? f.listFiles() : null;
        if (children != null) for (File c : children) remove(c);
        f.delete();
    }

    /** The entry itself, not where it leads: files/ sits under /data/user/0, a symlink. */
    private static boolean isLink(File f) {
        return java.nio.file.Files.isSymbolicLink(f.toPath());
    }

    /** The work directory's state, for the detail and the checks. */
    private static JSONObject state(File work) throws Exception {
        JSONArray stores = new JSONArray();
        File root = Systems.root(work, Systems.DEFAULT_ID);
        File[] entries = root.listFiles();
        if (entries != null) for (File f : entries) if (f.getName().startsWith("store-")) stores.put(f.getName());
        return new JSONObject().put("current", String.valueOf(Unpack.current(work, Systems.DEFAULT_ID)))
                .put("stores", stores).put("tmp", new File(work, "image/tmp").exists())
                .put("pointer_tmp", new File(root, Systems.POINTER_TMP).exists())
                .put("legacy_guest", new File(work, "guest").exists());
    }

    private static Watch go(Context context, File work, File zip, String cancelStage, double at) throws Exception {
        Watch w = new Watch(cancelStage, at);
        w.job = Unpack.start(context, work, zip, false, w);
        if (!w.ended.await(280, TimeUnit.SECONDS)) {
            Unpack.Job j = w.job;
            if (j != null) j.cancel();
            w.ended.await(30, TimeUnit.SECONDS);
        }
        return w;
    }

    private static JSONObject detail(Watch w, File work) throws Exception {
        return new JSONObject().put("end", String.valueOf(w.end)).put("store", String.valueOf(w.store))
                .put("error", String.valueOf(w.error)).put("stages", new JSONArray(w.stages))
                .put("cancelled_at_ms", w.cancelledAt).put("last_percent", w.last)
                .put("elapsed_ms", SystemClock.elapsedRealtime() - w.started).put("state", state(work));
    }

    static List<String> run(Context context) {
        List<String> rows = new ArrayList<>();
        File files = context.getFilesDir();
        File work = new File(files, WORK);
        File zip = new File(files, ZIP);
        try {
            if (!zip.isFile()) {
                rows.add(row("zip", false, new JSONObject().put("reason", "no staged zip at files/" + ZIP)));
                return rows;
            }
            String header = Unpack.header(Unpack.loadCatalog(context).byDefault());
            remove(work);

            Watch w = go(context, work, zip, Unpack.EXTRACT, 0);
            JSONObject s = state(work);
            rows.add(row("cancel_fresh", w.end == Unpack.End.CANCELLED && w.cancelledAt >= 0
                    && s.getString("current").equals("null") && s.getJSONArray("stores").length() == 0
                    && !s.getBoolean("tmp") && !s.getBoolean("pointer_tmp")
                    && !s.getBoolean("legacy_guest"), detail(w, work)));

            File root = Systems.root(work, Systems.DEFAULT_ID);
            File old = new File(root, "store-1");
            old.mkdirs();
            try (FileOutputStream out = new FileOutputStream(new File(old, "index.jsonl"))) {
                out.write("old\n".getBytes(StandardCharsets.US_ASCII));
            }
            try (FileOutputStream out = new FileOutputStream(new File(root, Systems.POINTER))) {
                out.write("store-1\n".getBytes(StandardCharsets.US_ASCII));
            }
            w = go(context, work, zip, Unpack.MEMBERS, 0.05);
            s = state(work);
            rows.add(row("cancel_keeps_old", w.end == Unpack.End.CANCELLED && w.cancelledAt >= 0
                    && s.getString("current").equals("store-1") && s.getJSONArray("stores").length() == 1
                    && new File(old, "index.jsonl").length() == 4 && !s.getBoolean("tmp"), detail(w, work)));

            Watch busy = new Watch(null, 0);
            final Watch full = new Watch(null, 0);
            full.job = Unpack.start(context, work, zip, false, full);
            Unpack.Job second = Unpack.start(context, work, zip, false, busy);
            boolean refused = second == null && busy.end == Unpack.End.REFUSED;
            if (!full.ended.await(280, TimeUnit.SECONDS) && full.job != null) full.job.cancel();
            full.ended.await(30, TimeUnit.SECONDS);
            s = state(work);
            String[] heads = Unpack.storeHeaders(work);
            boolean headers = heads != null;
            if (heads != null) for (String h : heads) headers &= header.equals(h);
            JSONObject d = detail(full, work).put("refused_second", refused).put("headers_match", headers)
                    .put("progress_backwards", full.backwards).put("zip_kept", zip.isFile());
            rows.add(row("install", full.end == Unpack.End.DONE && "store-2".equals(full.store)
                    && s.getString("current").equals("store-2") && s.getJSONArray("stores").length() == 1
                    && !s.getBoolean("tmp") && !s.getBoolean("pointer_tmp") && !s.getBoolean("legacy_guest")
                    && headers && refused && !full.backwards && full.last >= 90 && zip.isFile(), d));

            Unpack.Verdict v = Unpack.budget(context, work, Unpack.Op.REUNPACK, 1);
            Unpack.Verdict real = Unpack.budget(context, work, Unpack.Op.REUNPACK);
            String said = Unpack.describe(context, v);
            rows.add(row("budget", !v.ok && v.shortfall > 0 && v.required == 5_000_000_000L && !said.isEmpty(),
                    new JSONObject().put("op", v.op).put("required", v.required).put("shortfall", v.shortfall)
                            .put("deletable", v.deletable.size()).put("said", said)
                            .put("real_ok", real.ok).put("real_available", real.available)));
        } catch (Exception error) {
            try {
                rows.add(row("error", false, new JSONObject().put("error", error.toString())));
            } catch (Exception ignored) {
                // A JSONObject with one string does not throw.
            }
        } finally {
            remove(work);
        }
        return rows;
    }
}
