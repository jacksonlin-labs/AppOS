package com.jacksonlin.labs.appos;

import android.content.ContentResolver;
import android.content.Context;
import android.database.Cursor;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.provider.OpenableColumns;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import android.util.Log;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;

/**
 * M5-10 (docs/12 §7.3, §7.4; docs/11 F-IMG-03, F-IMG-04, F-IMG-05): getting the image,
 * from the official address to an installed store: free space, the network rule, the
 * resumable download (Fetch over Https), both digests, then M5-09's unpack. One job per
 * process; ImageService keeps the process in the foreground while it runs and is the
 * only one that starts it (ImageService.download), after startForeground.
 *
 * CR M5-06-2: the job holds Exclusive.APP for its whole run (download and unpack), so no
 * guest boots meanwhile, and it does not start while a guest runs. Debug builds' test
 * harness runs guests outside Exclusive (UnpackCheck unpacks inside it); there the job
 * also refuses while a harness run is in flight (Main.harnessRunning), not atomically.
 *
 * The network rule: only on a network that is not metered, unless the user allowed this
 * one download (allowMetered; the next job starts restricted again). Without a network, or
 * on a metered one, the job waits; a network that turns metered mid-download stops it at
 * the next read and it waits there. A failed request is tried again after a pause, the
 * .part kept; MAX_FAILS failures in a row without a byte of progress end it.
 *
 * Pause keeps the .part (the next job resumes from it); cancel deletes it.
 *
 * M5-11 (docs/12 §7.2, §7.4; docs/11 F-IMG-06): the same job imports the user's own zip,
 * chosen with the system picker past the license (ImageActivity): the IMPORT budget, then
 * two reads through ContentResolver and never a copy: ZipCheck reads it once for its size,
 * sha1 and sha256, then the unpack reads it again through the fd the App holds open,
 * handed to the child as its stdin (Unpack.startOpen, CR M5-11-1). The zip is the user's: it is never written or deleted, and its name
 * is never used (the members come from the descriptor, as for a download). Pause does not
 * apply (nothing is kept to resume from); the dataSync quota cancels it (QUOTA, PAUSED).
 */
final class ImageJob {
    private static final String TAG = "M1";

    enum Phase {
        SPACE, OFFLINE, METERED, DOWNLOAD, VERIFY, RETRY, CHECK, UNPACK,
        // Ends:
        DONE, PAUSED, CANCELLED, GONE, MISMATCH, NO_SPACE, REFUSED, FAILED;

        boolean ended() { return ordinal() >= DONE.ordinal(); }
    }

    /** Why a pause: the user's, or the dataSync quota ran out (ImageService.onTimeout). */
    enum Pause { USER, QUOTA }

    static final int MAX_FAILS = 6;
    private static final AtomicReference<ImageJob> JOB = new AtomicReference<>();
    private static volatile ImageJob last;
    /** Per-id gone status (404, 410, or manifest no longer lists this image): only import is offered. */
    private static final Set<String> GONE_IDS = Collections.newSetFromMap(new ConcurrentHashMap<String, Boolean>());

    static void markGone(String imageId) {
        if (Systems.isValidId(imageId)) GONE_IDS.add(imageId);
    }

    static boolean isGone(String imageId) {
        return Systems.isValidId(imageId) && GONE_IDS.contains(imageId);
    }

    final Context app;
    final File files;
    final String imageId;
    /** M5-11: the zip being imported, or null for a download. */
    final Uri source;
    final long createdAt = SystemClock.elapsedRealtime();
    volatile Phase phase = Phase.SPACE;
    /** Bytes of the file trusted so far, and its size. */
    volatile long offset, size;
    volatile String unpackStage = Unpack.MEMBERS;
    volatile int unpackPercent;
    /** For the page: the reason of an end (a sentence for the user, or an error). */
    volatile String detail;
    volatile String store;
    volatile Pause paused;
    private volatile boolean cancel, allowMetered;
    private volatile Pause pause;
    private volatile boolean online = true, metered;
    private volatile Unpack.Job unpack;
    // For the smoke record and the log.
    volatile long resumedFrom = -1, fetched, downloadMs = -1, unpackMs = -1;
    volatile int http = -1, restarts, requests;
    volatile boolean guestSeen, meteredSeen, startedMetered;
    // M5-11's record: what the provider said, how far the first read got, how it ended.
    volatile long declaredSize = -1, read = -1, checkMs = -1;
    volatile String checkEnd, authority;
    volatile boolean seekable;

    private ImageJob(Context app, String imageId, Uri source) {
        this.app = app;
        this.files = app.getFilesDir();
        this.imageId = Systems.validateId(imageId);
        this.source = source;
    }

    boolean importing() { return source != null; }

    static ImageJob current() { return JOB.get(); }

    /** The job in flight, else the last one that ended in this process (null: none). */
    static ImageJob latest() {
        ImageJob j = JOB.get();
        return j != null ? j : last;
    }

    /** The last ended job is no longer shown (a new attempt from the page). */
    static void forget() { last = null; }

    /** ImageService's: starts the download, or returns the job in flight; null when a guest runs. */
    static ImageJob start(Context context) {
        return start(context, Systems.DEFAULT_ID, null);
    }

    static ImageJob start(Context context, String imageId) {
        return start(context, imageId, null);
    }

    /** ImageService's: imports zip (a content:// Uri the picker granted), or returns the job
     * in flight (whichever it is); null when a guest runs. */
    static ImageJob start(Context context, Uri zip) {
        return start(context, Systems.DEFAULT_ID, zip);
    }

    static ImageJob start(Context context, String imageId, Uri zip) {
        Context app = context.getApplicationContext();
        if (Main.harnessRunning()) return null;
        final ImageJob started;
        synchronized (Unpack.WORK_LOCK) {
            ImageJob running = JOB.get();
            if (running != null) return running;
            // M9-05 (§4.1): refuse download/import while a standalone reunpack is in flight.
            if (Unpack.job() != null) return null;
            if (!Exclusive.APP.tryJob()) return null;
            started = new ImageJob(app, imageId, zip);
            JOB.set(started);
            last = null;
        }
        new Thread(new Runnable() {
            @Override public void run() { started.run(); }
        }, "appos-image").start();
        return started;
    }

    void cancel() {
        cancel = true;
        Unpack.Job u = unpack;
        if (u != null) u.cancel();
    }

    /** USER: the page's 暂停. QUOTA: the service's onTimeout; an unpack in flight cannot
     * pause (it is never resumed, docs/12 §7.4), so it is cancelled and done again later. */
    void pause(Pause why) {
        pause = why;
        Unpack.Job u = unpack;
        if (u != null && (why == Pause.QUOTA || importing())) u.cancel();
    }

    /** F-IMG-04: this one job may use a metered network. */
    void allowMetered() { allowMetered = true; }

    boolean meteredAllowed() { return allowMetered; }

    private boolean meteredBlocks() { return metered && !allowMetered; }

    private void run() {
        ConnectivityManager cm = app.getSystemService(ConnectivityManager.class);
        ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
            @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                online = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
                metered = !(caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                        || caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_TEMPORARILY_NOT_METERED));
                if (metered) meteredSeen = true;
            }
            @Override public void onLost(Network network) { online = false; }
        };
        boolean registered = false;
        try {
            NetworkCapabilities caps = cm.getNetworkCapabilities(cm.getActiveNetwork());
            if (caps == null) {
                online = false;
            } else {
                callback.onCapabilitiesChanged(cm.getActiveNetwork(), caps);
            }
            startedMetered = metered;
            if (importing()) {
                // No network in an import.
                end(importZip());
                return;
            }
            cm.registerDefaultNetworkCallback(callback);
            registered = true;
            end(work());
        } catch (Exception error) {
            Log.e("M1-ERR", "image job", error);
            detail = error.toString();
            end(Phase.FAILED);
        } finally {
            if (registered) {
                try { cm.unregisterNetworkCallback(callback); } catch (Exception ignored) { /* gone */ }
            }
        }
    }

    private void end(Phase p) {
        phase = p;
        Exclusive.APP.endJob();
        synchronized (Unpack.WORK_LOCK) {
            last = this;
            JOB.compareAndSet(this, null);
        }
        Log.i(TAG, "image: " + p + (detail != null ? " (" + detail + ")" : "") + ", resumed from " + resumedFrom
                + ", fetched " + fetched + ", http " + http + ", restarts " + restarts);
        if (importing()) Smoke.write(files, Smoke.IMPORT, Smoke.importZip(app, this));
        else Smoke.write(files, Smoke.DOWNLOAD, Smoke.download(app, this));
        ImageService.update(app);
    }

    /** Sleeps up to ms, waking for a cancel or a pause. */
    private boolean nap(long ms) {
        long until = SystemClock.elapsedRealtime() + ms;
        while (SystemClock.elapsedRealtime() < until) {
            if (cancel || pause != null) return false;
            try { Thread.sleep(250); } catch (InterruptedException e) { return false; }
        }
        return true;
    }

    private Phase work() throws Exception {
        Catalog.Entry image = Unpack.loadCatalog(app).get(imageId);
        String url = image.url;
        if (!Https.official(url)) throw new Exception("descriptor url is not the official address");
        size = image.size;
        File zip = Unpack.zip(files, image);
        File dir = zip.getParentFile();
        if (!dir.isDirectory() && !dir.mkdirs()) throw new Exception("cannot create " + dir);
        Fetch fetch = new Fetch(new Https(), url, size, image.sha1, image.sha256, zip);
        offset = fetch.trustedOffset();
        // A zip left from an earlier job (kept, or its unpack did not finish) passed both
        // digests when it was renamed into place: straight to the unpack.
        if (!zip.isFile()) {
            Phase p = download(fetch);
            if (p != null) return p;
        }
        offset = size;
        return unpack(zip);
    }

    /** null when the file is complete and verified, else how the job ends. */
    private Phase download(final Fetch fetch) throws Exception {
        phase = Phase.SPACE;
        Unpack.Verdict v = Unpack.budget(app, files, imageId, Unpack.Op.DOWNLOAD);
        if (!v.ok) {
            detail = Unpack.describe(app, v);
            return Phase.NO_SPACE;
        }
        long began = SystemClock.elapsedRealtime();
        int fails = 0;
        Fetch.Control control = new Fetch.Control() {
            @Override public Fetch.Stop poll() {
                if (Exclusive.APP.guestRunning()) guestSeen = true;
                if (cancel) return Fetch.Stop.CANCEL;
                if (pause != null || meteredBlocks() || !online) return Fetch.Stop.PAUSE;
                return Fetch.Stop.GO;
            }
            @Override public void progress(long at, long total) {
                offset = at;
                Log.i(TAG, "image: at " + at + " of " + total);
                ImageService.update(app);
            }
            @Override public void verifying() {
                offset = size;
                phase = Phase.VERIFY;
                ImageService.update(app);
            }
        };
        while (true) {
            if (cancel) {
                fetch.discard();
                return Phase.CANCELLED;
            }
            if (pause != null) {
                paused = pause;
                return Phase.PAUSED;
            }
            if (!online || meteredBlocks()) {
                phase = !online ? Phase.OFFLINE : Phase.METERED;
                ImageService.update(app);
                nap(1000);
                continue;
            }
            phase = Phase.DOWNLOAD;
            ImageService.update(app);
            long before = fetch.trustedOffset();
            Fetch.Result r = fetch.run(control);
            requests++;
            http = r.http;
            restarts += r.restarts;
            fetched += r.fetched;
            if (resumedFrom < 0) resumedFrom = r.resumedFrom;
            offset = fetch.trustedOffset();
            Log.i(TAG, "image: fetch " + r.end + " http " + r.http + " from " + r.resumedFrom + " +" + r.fetched
                    + (r.detail != null ? " (" + r.detail + ")" : ""));
            switch (r.end) {
                case DONE:
                    downloadMs = SystemClock.elapsedRealtime() - began;
                    return null;
                case GONE:
                    markGone(imageId);
                    return Phase.GONE;
                case MISMATCH:
                    detail = app.getString(R.string.image_mismatch);
                    return Phase.MISMATCH;
                case CANCELLED:
                    continue; // the top of the loop deletes and ends
                case PAUSED:
                    continue; // a pause ends at the top; the network waits there
                default:
                    break;
            }
            // FAILED: kept as of the last checkpoint; try again unless nothing moves.
            fails = r.fetched > 0 || fetch.trustedOffset() > before ? 1 : fails + 1;
            if (fails >= MAX_FAILS) {
                detail = r.detail != null ? r.detail : "http " + r.http;
                return Phase.FAILED;
            }
            phase = Phase.RETRY;
            detail = r.detail;
            ImageService.update(app);
            nap(Math.min(30000, 2000L << Math.min(fails, 4)));
        }
    }

    private Phase unpack(File zip) {
        return unpack(zip, null);
    }

    /** fd: the imported zip, held open by the caller until this returns; else null. */
    private Phase unpack(File zip, java.io.FileDescriptor fd) {
        if (cancel) return Phase.CANCELLED;
        phase = Phase.UNPACK;
        ImageService.update(app);
        long began = SystemClock.elapsedRealtime();
        final String[] refused = new String[1];
        Unpack.Listener listener = new Unpack.Listener() {
            @Override public void progress(String stage, long done, long total, int percent) {}
            @Override public void finished(Unpack.End end, String newStore, String error) {
                if (end == Unpack.End.REFUSED) refused[0] = error;
            }
        };
        Unpack.Job u = fd != null ? Unpack.startForImageJob(app, files, imageId, null, false, fd, this, listener)
                : Unpack.startForImageJob(app, files, imageId, zip, true, null, this, listener);
        if (u == null) {
            detail = refused[0];
            return Phase.FAILED;
        }
        unpack = u;
        if (cancel || pause == Pause.QUOTA) u.cancel();
        while (u.end == null) {
            unpackStage = u.stage;
            unpackPercent = u.percent;
            ImageService.update(app);
            try { Thread.sleep(500); } catch (InterruptedException ignored) { /* poll again */ }
        }
        unpack = null;
        unpackMs = SystemClock.elapsedRealtime() - began;
        switch (u.end) {
            case DONE:
                store = u.store;
                unpackPercent = 100;
                return Phase.DONE;
            case CANCELLED:
                if (pause == Pause.QUOTA) {
                    paused = Pause.QUOTA;
                    return Phase.PAUSED;
                }
                return Phase.CANCELLED;
            default:
                detail = u.error;
                return Phase.FAILED;
        }
    }

    /** M5-11: the provider's display size of the zip, or -1. Its name is not read. */
    private long declaredSize(ContentResolver resolver) {
        try (Cursor c = resolver.query(source, new String[] {OpenableColumns.SIZE}, null, null, null)) {
            if (c != null && c.moveToFirst() && !c.isNull(0)) return c.getLong(0);
        } catch (Exception error) {
            Log.w(TAG, "import: no size from the provider: " + error);
        }
        return -1;
    }

    private Phase importZip() throws Exception {
        Catalog.Entry image = Unpack.loadCatalog(app).get(imageId);
        size = image.size;
        authority = source.getAuthority();
        final ContentResolver resolver = app.getContentResolver();
        // §7.4: the space first (tmp and store; the zip is not copied).
        phase = Phase.SPACE;
        ImageService.update(app);
        Unpack.Verdict v = Unpack.budget(app, files, imageId, Unpack.Op.IMPORT);
        if (!v.ok) {
            detail = Unpack.describe(app, v);
            return Phase.NO_SPACE;
        }
        if (cancel || pause != null) return stopped();
        // First read: size, sha1, sha256 against the descriptor.
        phase = Phase.CHECK;
        offset = 0;
        ImageService.update(app);
        declaredSize = declaredSize(resolver);
        long began = SystemClock.elapsedRealtime();
        ZipCheck check = new ZipCheck(size, image.sha1, image.sha256);
        ZipCheck.Result r = check.verify(new ZipCheck.Source() {
            @Override public InputStream open() throws IOException {
                InputStream in = resolver.openInputStream(source);
                if (in == null) throw new IOException("the provider gave no stream");
                return in;
            }
        }, declaredSize, new ZipCheck.Control() {
            @Override public boolean cancelled() {
                if (Exclusive.APP.guestRunning()) guestSeen = true;
                return cancel || pause != null;
            }
            @Override public void progress(long done, long total) {
                offset = done;
                ImageService.update(app);
            }
        });
        checkMs = SystemClock.elapsedRealtime() - began;
        read = r.read;
        checkEnd = r.end.name().toLowerCase(java.util.Locale.ROOT);
        Log.i(TAG, "import: check " + r.end + ", read " + r.read + " of " + size + " in " + checkMs + " ms"
                + (r.detail != null ? " (" + r.detail + ")" : ""));
        switch (r.end) {
            case OK: break;
            case CANCELLED: return stopped();
            case UNREADABLE:
                detail = app.getString(R.string.import_unreadable);
                return Phase.FAILED;
            default:
                detail = app.getString(R.string.import_mismatch);
                return Phase.MISMATCH;
        }
        offset = size;
        // Second read: the unpack, through the fd held open here. It must be the same file
        // (a regular file, still the size just read); the store's own index digests catch a
        // file changed in between.
        ParcelFileDescriptor pfd;
        try {
            pfd = resolver.openFileDescriptor(source, "r");
        } catch (Exception error) {
            Log.w(TAG, "import: no fd: " + error);
            pfd = null;
        }
        if (pfd == null) {
            detail = app.getString(R.string.import_unreadable);
            return Phase.FAILED;
        }
        try {
            StructStat st = Os.fstat(pfd.getFileDescriptor());
            seekable = OsConstants.S_ISREG(st.st_mode);
            if (!seekable) {
                detail = app.getString(R.string.import_not_seekable);
                return Phase.FAILED;
            }
            if (st.st_size != size) {
                detail = app.getString(R.string.import_mismatch);
                return Phase.MISMATCH;
            }
            if (cancel || pause != null) return stopped();
            // The child reads this very fd (its offset shared with us): pfd is not read here,
            // and is closed only once the unpack has ended (unpack() waits for it).
            Phase p = unpack(null, pfd.getFileDescriptor());
            if (p == Phase.CANCELLED && pause == Pause.QUOTA) {
                paused = Pause.QUOTA;
                return Phase.PAUSED;
            }
            return p;
        } finally {
            try { pfd.close(); } catch (IOException ignored) { /* read only */ }
        }
    }

    /** An import stopped by the user or by the quota: nothing to keep. */
    private Phase stopped() {
        if (pause == Pause.QUOTA) {
            paused = Pause.QUOTA;
            return Phase.PAUSED;
        }
        return Phase.CANCELLED;
    }
}
