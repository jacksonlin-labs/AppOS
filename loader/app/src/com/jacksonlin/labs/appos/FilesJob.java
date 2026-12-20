package com.jacksonlin.labs.appos;

import android.content.ContentResolver;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import android.util.Log;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/**
 * M7-08: one transfer at a time between the phone and the guest's shared volume (docs/12
 * §8.4, docs/11 F-FILE-02, F-FILE-03), on its own thread, outliving the page that started
 * it. Both directions go through the control channel ({@link Ctl#importFile},
 * {@link Ctl#exportFile}); file data rides on fds, never in a control frame.
 *
 * <p>Import: each picked document's fd goes to the service as it is, under its display name
 * made safe ({@link Ctl.Files#importName}); the service picks the final name (" (n)" when
 * taken) in the guest's Download and has the media scanner told. Export: the guest file's
 * read-only fd is copied into the document the user created with ACTION_CREATE_DOCUMENT.
 *
 * <p>The records tools/release-smoke.sh reads: files/release-smoke/files-import.json and
 * files-export.json (names, sizes, sha256 of the bytes that went through the App; never the
 * user's own file names but the ones this App wrote into the guest, and the picker's Uri
 * authority only).
 */
final class FilesJob {
    private static final String TAG = "M1";
    static final String SMOKE_IMPORT = "files-import", SMOKE_EXPORT = "files-export";
    /** One import's reply may wait for the whole copy. */
    static final long IMPORT_MS = 600_000, LIST_MS = 15_000;

    interface Watcher { void changed(); }

    enum Kind { IMPORT, EXPORT }

    private static FilesJob current;
    private static int seqNext = 1;
    private static final List<Watcher> watchers = new ArrayList<Watcher>();
    private static final Handler MAIN = new Handler(Looper.getMainLooper());

    final Kind kind;
    final int seq;
    private final Context app;
    volatile int done, total;
    volatile boolean finished, ok;
    volatile String message;

    private FilesJob(Context context, Kind kind, int seq) {
        this.app = context.getApplicationContext();
        this.kind = kind;
        this.seq = seq;
    }

    static synchronized FilesJob current() { return current; }
    static synchronized boolean busy() { return current != null && !current.finished; }

    static void watch(Watcher w) { synchronized (watchers) { watchers.add(w); } }
    static void unwatch(Watcher w) { synchronized (watchers) { watchers.remove(w); } }

    private void changed() {
        MAIN.post(new Runnable() {
            @Override public void run() {
                List<Watcher> all;
                synchronized (watchers) { all = new ArrayList<Watcher>(watchers); }
                for (Watcher w : all) w.changed();
            }
        });
    }

    private static synchronized FilesJob begin(Context context, Kind kind) {
        if (busy()) return null;
        current = new FilesJob(context, kind, seqNext++);
        return current;
    }

    private interface Body { void run() throws Exception; }

    private void thread(final Body body) {
        changed();
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    body.run();
                } catch (Exception error) {
                    Log.e("M1-ERR", "files " + kind, error);
                    ok = false;
                    if (message == null) message = describe(error);
                } finally {
                    finished = true;
                    changed();
                }
            }
        }, "appos-files").start();
    }

    private String describe(Exception error) {
        if (error instanceof Ctl.CtlException) {
            int errno = ((Ctl.CtlException) error).errno;
            switch (errno) {
                case 27: return app.getString(R.string.files_err_too_big);
                case 28: return app.getString(R.string.files_err_no_space);
                case 2: return app.getString(R.string.files_err_gone);
                case 40: return app.getString(R.string.files_err_link);
                case 1: case 13: return app.getString(R.string.files_err_denied);
                default: return app.getString(R.string.files_err_other, ((Ctl.CtlException) error).error);
            }
        }
        if (error instanceof java.net.SocketTimeoutException) return app.getString(R.string.files_err_timeout);
        return app.getString(R.string.files_err_other, error.getClass().getSimpleName());
    }

    /** The picked documents into the guest's Download. Null when busy. */
    static FilesJob importUris(Context context, final List<Uri> uris) {
        final FilesJob job = begin(context, Kind.IMPORT);
        if (job == null) return null;
        job.total = uris.size();
        job.thread(new Body() {
            @Override public void run() throws Exception {
                ContentResolver resolver = job.app.getContentResolver();
                JSONArray items = new JSONArray();
                List<String> written = new ArrayList<String>();
                String failure = null;
                for (Uri uri : uris) {
                    JSONObject item = new JSONObject();
                    item.put("authority", String.valueOf(uri.getAuthority()));
                    try (ParcelFileDescriptor pfd = resolver.openFileDescriptor(uri, "r")) {
                        if (pfd == null) throw new IOException("the picker's document could not be opened");
                        String name = Ctl.Files.importName(displayName(resolver, uri));
                        long size = pfd.getStatSize();
                        if (size > Ctl.Files.FILE_MAX) throw new Ctl.CtlException("import", 27, "EFBIG");
                        String got = Ctl.importFile(name, pfd.getFileDescriptor(), IMPORT_MS);
                        written.add(got);
                        item.put("name", got).put("ok", true);
                    } catch (Exception error) {
                        Log.e("M1-ERR", "files import", error);
                        if (failure == null) failure = job.describe(error);
                        item.put("ok", false).put("error", error.getClass().getSimpleName());
                    }
                    items.put(item);
                    job.done++;
                    job.changed();
                }
                job.ok = failure == null;
                StringBuilder text = new StringBuilder();
                if (!written.isEmpty()) {
                    text.append(job.app.getString(R.string.files_imported));
                    for (String w : written) text.append("\n").append(Ctl.Files.shown(w));
                }
                if (failure != null) text.append(text.length() > 0 ? "\n\n" : "").append(failure);
                job.message = text.toString();
                JSONObject json = Smoke.record(SMOKE_IMPORT, job.ok ? "pass" : "fail",
                        Smoke.variant(job.app), Smoke.debuggable(job.app));
                json.put("seq", job.seq).put("items", items);
                Smoke.write(job.app.getFilesDir(), SMOKE_IMPORT, json);
            }
        });
        return job;
    }

    /** The guest file at path (below /data/media/0) into the document the user created. */
    static FilesJob export(Context context, final String path, final Uri target) {
        final FilesJob job = begin(context, Kind.EXPORT);
        if (job == null) return null;
        job.total = 1;
        job.thread(new Body() {
            @Override public void run() throws Exception {
                JSONObject json = Smoke.record(SMOKE_EXPORT, "fail", Smoke.variant(job.app), Smoke.debuggable(job.app));
                json.put("seq", job.seq).put("authority", String.valueOf(target.getAuthority()));
                String name = path.substring(path.lastIndexOf('/') + 1);
                try {
                    Ctl.Export ex = Ctl.exportFile(path, LIST_MS);
                    MessageDigest sha = MessageDigest.getInstance("SHA-256");
                    long copied = 0;
                    try (ParcelFileDescriptor fd = ex.fd;
                         FileInputStream in = new FileInputStream(fd.getFileDescriptor());
                         OutputStream out = job.app.getContentResolver().openOutputStream(target, "wt")) {
                        if (out == null) throw new IOException("the created document could not be opened");
                        byte[] buffer = new byte[256 * 1024];
                        int n;
                        while ((n = in.read(buffer)) != -1) {
                            copied += n;
                            if (copied > Ctl.Files.FILE_MAX) throw new Ctl.CtlException("export", 27, "EFBIG");
                            out.write(buffer, 0, n);
                            sha.update(buffer, 0, n);
                        }
                    }
                    job.ok = true;
                    job.done = 1;
                    job.message = job.app.getString(R.string.files_exported, Ctl.Files.shown(name));
                    json.put("result", "pass").put("name", name).put("size", ex.size).put("copied", copied)
                            .put("sha256", hex(sha.digest()));
                } catch (Exception error) {
                    json.put("error", error.getClass().getSimpleName());
                    throw error;
                } finally {
                    Smoke.write(job.app.getFilesDir(), SMOKE_EXPORT, json);
                }
            }
        });
        return job;
    }

    /** The document's display name, or its last path segment; untrusted either way. */
    private static String displayName(ContentResolver resolver, Uri uri) {
        try (Cursor c = resolver.query(uri, new String[] {OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst() && !c.isNull(0)) return c.getString(0);
        } catch (Exception ignored) {
        }
        String last = uri.getLastPathSegment();
        if (last == null) return "file";
        return new File(last).getName();
    }

    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format(java.util.Locale.ROOT, "%02x", x & 0xff));
        return s.toString();
    }
}
