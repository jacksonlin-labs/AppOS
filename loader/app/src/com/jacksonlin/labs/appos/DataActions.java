package com.jacksonlin.labs.appos;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Log;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * M5-14 (docs/12 §14.9, §7.5; docs/11 F-SET-02..04; docs/10 T11): the settings page's three
 * data actions, run off the main thread. What each deletes and in what order is DataWipe's
 * (pure Java, jvmtest); this class puts it between the App's other users of those files:
 *
 *  - a running resident instance is shut down first, the panel's 关机 path (Main.powerOffResident),
 *    and nothing is deleted until its processes are gone (Exclusive.guestRunning false);
 *  - with a download, an import, an unpack or the license fetch in flight (Exclusive jobs,
 *    ImageJob, Unpack.job), the device check or a test run, the actions are refused (busy):
 *    the user cancels the job on its page first;
 *  - while the files go the action holds an Exclusive job, so no guest boots meanwhile, and
 *    it runs on Unpack's one thread, so no clean or install of the store overlaps it.
 *
 * 全部清除 also deletes the settings and consent SharedPreferences and cache/ (CR M5-14-1),
 * and takes the in-process wizard state back to its start.
 *
 * The release code path records each run for tools/release-smoke.sh's data check:
 * files/release-smoke/data_<reset|image|all>.json (Smoke.write).
 */
final class DataActions {
    private static final String TAG = "M1";
    private static final AtomicBoolean RUNNING = new AtomicBoolean();
    /** The shutdown before a delete: init's own (Main.SHUTDOWN_WAIT_MS) and the sweep after. */
    private static final long SHUTDOWN_LIMIT_MS = Main.SHUTDOWN_WAIT_MS + 20000;

    enum Busy { NONE, JOB, CHECK, TEST }

    interface Listener {
        /** On the main thread: a string resource for what is happening now. */
        void progress(int text);
        /** On the main thread, once. */
        void finished(Outcome outcome);
    }

    static final class Outcome {
        final DataWipe.Action action;
        final String imageId;
        /** The instance was running and did not end in time: nothing was deleted. */
        boolean shutdownFailed;
        /** Refused when it came to it (a job or a guest started meanwhile). */
        Busy busy = Busy.NONE;
        DataWipe.Result result;
        /** 全部清除: the first SharedPreferences file that could not be deleted. */
        String prefsFailed;
        Outcome(DataWipe.Action action, String imageId) {
            this.action = action;
            this.imageId = imageId;
        }
        boolean ok() {
            return !shutdownFailed && busy == Busy.NONE && crash == null && result != null && result.ok() && prefsFailed == null;
        }
        String failedPath() {
            if (result != null && result.failed != null) return result.failed;
            return prefsFailed;
        }
        /** An exception the run ended with (null when none). */
        String crash;
        String error() {
            if (result != null && result.error != null) return result.error;
            return crash != null ? crash : "";
        }
    }

    private DataActions() {}

    /** Why the actions cannot run now, or NONE. */
    static Busy busy() {
        if (RUNNING.get()) return Busy.JOB;
        if (Exclusive.APP.jobs() > 0 || ImageJob.current() != null || Unpack.job() != null) return Busy.JOB;
        if (SelfCheckRun.running()) return Busy.CHECK;
        if (Main.harnessRunning()) return Busy.TEST;
        return Busy.NONE;
    }

    /** The resident instance is up (the confirmation says it is shut down first). */
    static boolean guestRunning() {
        return Exclusive.APP.guestRunning() || Main.residentRunning();
    }

    static String key(DataWipe.Action action) {
        switch (action) {
            case RESET_GUEST: return "reset";
            case DELETE_IMAGE: return "image";
            case CLEAR_ALL: return "all";
            default: throw new AssertionError(action);
        }
    }

    /** Starts the action; false (nothing started) when another one runs. */
    static boolean start(Context context, final DataWipe.Action action, final Listener listener) {
        return start(context, action, Systems.DEFAULT_ID, listener);
    }

    static boolean start(Context context, final DataWipe.Action action, final String imageId, final Listener listener) {
        final String id = Systems.isValidId(imageId) ? imageId : Systems.DEFAULT_ID;
        if (!RUNNING.compareAndSet(false, true)) return false;
        final Context app = context.getApplicationContext();
        final Handler main = new Handler(Looper.getMainLooper());
        new Thread(new Runnable() {
            @Override public void run() {
                final Outcome outcome = new Outcome(action, id);
                long shutdownMs = -1;
                boolean wasRunning = false;
                try {
                    wasRunning = guestRunning();
                    if (Main.harnessRunning()) {
                        outcome.busy = Busy.TEST;
                        return;
                    }
                    // M10-04 (D13): per-version reset/delete must never silently shut down another
                    // running version; only shut down when the target version itself runs (or CLEAR_ALL).
                    if (wasRunning && action != DataWipe.Action.CLEAR_ALL) {
                        String runningId = Main.runningId();
                        if (runningId != null && !runningId.equals(id)) {
                            outcome.busy = Busy.JOB;
                            return;
                        }
                    }
                    if (wasRunning) {
                        post(main, listener, R.string.data_shutting_down);
                        long start = SystemClock.elapsedRealtime();
                        Main.powerOffResident();
                        while (guestRunning() && SystemClock.elapsedRealtime() - start < SHUTDOWN_LIMIT_MS) {
                            SystemClock.sleep(200);
                        }
                        shutdownMs = SystemClock.elapsedRealtime() - start;
                        if (guestRunning()) {
                            Log.w(TAG, "data " + key(action) + ": the instance did not end in " + shutdownMs + " ms");
                            outcome.shutdownFailed = true;
                            return;
                        }
                        Log.i(TAG, "data " + key(action) + ": instance shut down in " + shutdownMs + " ms");
                    }
                    if (ImageJob.current() != null || Unpack.job() != null || Exclusive.APP.jobs() > 0) {
                        outcome.busy = Busy.JOB;
                        return;
                    }
                    if (!Exclusive.APP.tryJob()) {
                        // A guest booted between the shutdown and here.
                        outcome.shutdownFailed = true;
                        return;
                    }
                    try {
                        post(main, listener, R.string.data_deleting);
                        final File files = app.getFilesDir();
                        final DataWipe.Result[] result = new DataWipe.Result[1];
                        Unpack.serial(new Runnable() {
                            @Override public void run() { result[0] = DataWipe.run(files, action, id); }
                        }).get();
                        outcome.result = result[0];
                        if (outcome.result.ok() && action == DataWipe.Action.CLEAR_ALL) clearSettings(app, outcome);
                    } finally {
                        Exclusive.APP.endJob();
                    }
                    Log.i(TAG, "data " + key(action) + ": deleted " + outcome.result.deleted
                            + (outcome.ok() ? "" : ", failed at " + outcome.failedPath() + ": " + outcome.error()));
                } catch (Throwable error) {
                    Log.e("M1-ERR", "data " + key(action), error);
                    outcome.crash = String.valueOf(error);
                } finally {
                    record(app, outcome, wasRunning, shutdownMs);
                    RUNNING.set(false);
                    main.post(new Runnable() {
                        @Override public void run() { listener.finished(outcome); }
                    });
                }
            }
        }, "appos-data").start();
        return true;
    }

    /** 全部清除's rest: the App's settings, the consent record, cache/, the wizard's state. */
    private static void clearSettings(Context app, Outcome outcome) {
        for (String name : new String[] {SettingsActivity.PREFS, ConsentActivity.PREFS, Diagnostics.PENDING_PREFS}) {
            if (!app.deleteSharedPreferences(name)) {
                // false also when there was none: only one still there is a failure.
                File file = new File(new File(app.getDataDir(), "shared_prefs"), name + ".xml");
                if (file.exists() && outcome.prefsFailed == null) outcome.prefsFailed = "shared_prefs/" + name + ".xml";
            }
        }
        // The theme's record went with Settings' prefs: the App's own theme and language follow.
        try {
            Appearance.reset(app);
        } catch (RuntimeException error) {
            Log.w(TAG, "data all: appearance: " + error);
        }
        File[] cached = app.getCacheDir().listFiles();
        if (cached != null) {
            for (File child : cached) {
                try {
                    DataWipe.TREE.delete(child);
                } catch (Exception error) {
                    Log.w(TAG, "data all: cache " + child.getName() + ": " + error);
                }
            }
        }
        WizardActivity.forget();
        Main.ppkWaived = false;
    }

    private static void post(Handler main, final Listener listener, final int text) {
        main.post(new Runnable() {
            @Override public void run() { listener.progress(text); }
        });
    }

    private static void record(Context app, Outcome outcome, boolean wasRunning, long shutdownMs) {
        if (!Flavor.RELEASE) return;
        File files = app.getFilesDir();
        String check = "data_" + key(outcome.action);
        JSONObject json = Smoke.record(check, outcome.ok() ? "pass" : "fail", Smoke.variant(app), Smoke.debuggable(app));
        try {
            json.put("action", key(outcome.action)).put("image_id", outcome.imageId)
                    .put("guest_was_running", wasRunning)
                    .put("shutdown_ms", shutdownMs).put("shutdown_failed", outcome.shutdownFailed)
                    .put("busy", outcome.busy.name());
            JSONArray deleted = new JSONArray();
            if (outcome.result != null) for (String path : outcome.result.deleted) deleted.put(path);
            json.put("deleted", deleted);
            if (outcome.failedPath() != null) json.put("failed", outcome.failedPath()).put("error", outcome.error());
            // What the plan names that is still there now (nothing, when it went through).
            JSONArray remaining = new JSONArray();
            for (File path : DataWipe.plan(files, outcome.action, outcome.imageId)) {
                if (Files.exists(path.toPath(), LinkOption.NOFOLLOW_LINKS)) remaining.put(DataWipe.relative(files, path));
            }
            json.put("remaining", remaining);
            String current = Unpack.current(files, outcome.imageId);
            json.put("store_current", current == null ? JSONObject.NULL : current);
            json.put("guest_running_at_end", guestRunning());
            if (outcome.action == DataWipe.Action.CLEAR_ALL) {
                File prefs = new File(app.getDataDir(), "shared_prefs");
                json.put("prefs_settings", new File(prefs, SettingsActivity.PREFS + ".xml").exists())
                        .put("prefs_consent", new File(prefs, ConsentActivity.PREFS + ".xml").exists());
            }
        } catch (Exception error) {
            Log.e("M1-ERR", "smoke " + check, error);
        }
        Smoke.write(files, check, json);
    }
}
