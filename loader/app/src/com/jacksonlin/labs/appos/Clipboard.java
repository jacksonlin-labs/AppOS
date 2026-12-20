package com.jacksonlin.labs.appos;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;

/**
 * M6-11 (docs/12 §11.1, docs/10 T5, docs/11 F-FILE-04..06): the clipboard between the phone
 * and the guest.
 *
 * While an instance runs and at least one direction is on, the App holds the stream
 * {@code open-pipe clipboard} gives over the control channel (Ctl); its frames are the
 * guest's own protocol (ClipboardSync). With both directions off the stream is closed and the
 * service goes back to draining the guest's writes (a Sink).
 *
 * - guest → phone ("客户机 → 手机", {@link #TO_HOST}): each frame becomes the phone's primary
 *   clip, unless it is the text both already hold. Off: frames are dropped.
 * - phone → guest ("手机 → 客户机", {@link #TO_GUEST}): only while .Main has window focus,
 *   because Android lets only the focused App read the clipboard: once when focus comes, then
 *   on each change while it stays. Off: nothing is written to the stream.
 *
 * The phone's clipboard is read only when its description's timestamp changed since the last
 * read, so returning to the App with the same clip neither reads it again nor brings back the
 * system's "pasted from your clipboard" notice (Android 12+).
 *
 * The text is never logged: lines carry its length and counters only.
 */
final class Clipboard {
    private Clipboard() {}

    /** Prefs keys in SettingsActivity.PREFS; both default to on (docs/11 §5.4). */
    static final String TO_GUEST = "clipboard_to_guest";
    static final String TO_HOST = "clipboard_to_host";
    static final String PIPE = "clipboard";
    private static final String TAG = "M1";
    private static final String LABEL = "AppOS";

    private static final Object LOCK = new Object();
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static Context context;
    private static boolean running;
    /** Bumped by every open and close: a thread of an older stream finds it changed. */
    private static int generation;
    private static boolean opening;
    private static ParcelFileDescriptor stream;
    private static FileOutputStream out;
    private static final ClipboardSync.State SYNC = new ClipboardSync.State();
    private static ExecutorService writer;

    /** Main thread only. */
    private static ClipboardManager focused;
    private static long lastStamp = Long.MIN_VALUE;

    /** Counters since the App started, for the log lines (P0-17's measurement). */
    private static long fromGuest, wroteHost, sameGuest, offGuest, skipped, hostReads, sent, sameHost, tooLong;

    static boolean toGuest(Context c) {
        return c.getSharedPreferences(SettingsActivity.PREFS, Context.MODE_PRIVATE).getBoolean(TO_GUEST, true);
    }

    static boolean toHost(Context c) {
        return c.getSharedPreferences(SettingsActivity.PREFS, Context.MODE_PRIVATE).getBoolean(TO_HOST, true);
    }

    /** The resident instance started (Main.startResident): its service attaches to Ctl soon. */
    static void instanceStarted(Context c) {
        synchronized (LOCK) {
            context = c.getApplicationContext();
            running = true;
            reconcileLocked();
        }
    }

    /** The instance ended: the stream is gone with it. */
    static void instanceEnded() {
        synchronized (LOCK) {
            running = false;
            closeLocked("instance ended");
        }
    }

    /** A switch changed in Settings. */
    static void settingsChanged(Context c) {
        synchronized (LOCK) {
            context = c.getApplicationContext();
            reconcileLocked();
        }
    }

    private static void reconcileLocked() {
        boolean want = running && context != null && (toGuest(context) || toHost(context));
        if (want && stream == null && !opening) {
            opening = true;
            final int gen = ++generation;
            Thread t = new Thread(new Runnable() {
                @Override public void run() { serve(gen); }
            }, "appos-clipboard");
            t.setDaemon(true);
            t.start();
        } else if (!want && (stream != null || opening)) {
            closeLocked("both directions off");
        }
    }

    private static void closeLocked(String why) {
        generation++;
        opening = false;
        if (stream != null) {
            // The reader blocks in read: shutting the socket down wakes it; it closes the fd.
            try { Os.shutdown(stream.getFileDescriptor(), OsConstants.SHUT_RDWR); }
            catch (Exception ignored) { }
            Log.i(TAG, "clipboard: stream closed (" + why + ")");
        }
        stream = null;
        out = null;
    }

    private static boolean current(int gen) {
        synchronized (LOCK) { return gen == generation; }
    }

    /** One stream's life, on its own thread: open it (retrying while the instance runs), then read. */
    private static void serve(final int gen) {
        ParcelFileDescriptor pfd = null;
        while (pfd == null) {
            if (!current(gen)) return;
            try {
                pfd = Ctl.openPipe(PIPE, 30000);
            } catch (Ctl.CtlException error) {
                Log.w(TAG, "clipboard: open-pipe: " + error.error);
                if (error.errno == 2) {                     // ENOENT: a service without it
                    synchronized (LOCK) { if (gen == generation) opening = false; }
                    return;
                }
                if (!pause(2000)) return;
            } catch (java.net.SocketTimeoutException waiting) {
                // The service has not attached yet: keep waiting while the instance runs.
            } catch (IOException error) {
                Log.w(TAG, "clipboard: open-pipe: " + error);
                if (!pause(2000)) return;
            } catch (InterruptedException stop) {
                return;
            }
        }
        synchronized (LOCK) {
            if (gen != generation) {
                try { pfd.close(); } catch (IOException ignored) { }
                return;
            }
            stream = pfd;
            out = new FileOutputStream(pfd.getFileDescriptor());
            opening = false;
            SYNC.reset();
        }
        Log.i(TAG, "clipboard: stream open");
        MAIN.post(new Runnable() {
            @Override public void run() {
                lastStamp = Long.MIN_VALUE;
                readHost();
            }
        });
        try (FileInputStream in = new FileInputStream(pfd.getFileDescriptor())) {
            ClipboardSync.Decoder decoder = new ClipboardSync.Decoder(ClipboardSync.TO_HOST_MAX);
            List<ClipboardSync.Piece> pieces = new ArrayList<>();
            byte[] buf = new byte[64 << 10];
            int n;
            while (!decoder.poisoned() && (n = in.read(buf)) > 0) {
                decoder.push(buf, 0, n, pieces);
                for (ClipboardSync.Piece p : pieces) guestPiece(gen, p);
                pieces.clear();
            }
        } catch (IOException ended) {
            // Shut down, or the service closed its end.
        } finally {
            try { pfd.close(); } catch (IOException ignored) { }
        }
        boolean again;
        synchronized (LOCK) {
            again = gen == generation;
            if (again) {
                // The service ended this stream itself: open a new one if still wanted.
                generation++;
                stream = null;
                out = null;
                Log.i(TAG, "clipboard: stream ended by the service");
            }
        }
        if (again) {
            MAIN.postDelayed(new Runnable() {
                @Override public void run() { synchronized (LOCK) { reconcileLocked(); } }
            }, 1000);
        }
    }

    private static boolean pause(long ms) {
        try { Thread.sleep(ms); return true; } catch (InterruptedException stop) { return false; }
    }

    private static void guestPiece(final int gen, ClipboardSync.Piece p) {
        switch (p.kind) {
            case SKIPPED:
                synchronized (LOCK) { skipped++; }
                Log.i(TAG, "clipboard: guest→phone len=" + p.length + " skipped (too long)");
                return;
            case BAD:
                Log.w(TAG, "clipboard: guest→phone bad length " + p.length + ", stream closed");
                return;
            default:
                break;
        }
        final byte[] payload = p.payload;
        Context c;
        synchronized (LOCK) {
            fromGuest++;
            c = context;
        }
        if (c == null || !toHost(c)) {
            synchronized (LOCK) { offGuest++; }
            Log.i(TAG, "clipboard: guest→phone len=" + payload.length + " dropped (off)" + counts());
            return;
        }
        MAIN.post(new Runnable() {
            @Override public void run() { writeHost(gen, payload); }
        });
    }

    /** Main thread: the guest's text becomes the phone's clip. */
    private static void writeHost(int gen, byte[] payload) {
        byte[] digest = ClipboardSync.digest(payload);
        Context c;
        synchronized (LOCK) {
            if (gen != generation || context == null) return;
            c = context;
            if (!SYNC.fromGuest(digest)) {
                sameGuest++;
                Log.i(TAG, "clipboard: guest→phone len=" + payload.length + " same as held" + countsLocked());
                return;
            }
        }
        ClipboardManager cm = c.getSystemService(ClipboardManager.class);
        if (cm == null) return;
        try {
            cm.setPrimaryClip(ClipData.newPlainText(LABEL, ClipboardSync.text(payload)));
        } catch (RuntimeException error) {
            Log.w(TAG, "clipboard: guest→phone len=" + payload.length + " not set: " + error.getClass().getSimpleName());
            return;
        }
        synchronized (LOCK) {
            SYNC.wroteHost(digest);
            wroteHost++;
            Log.i(TAG, "clipboard: guest→phone len=" + payload.length + " set" + countsLocked());
        }
    }

    /** Main thread: .Main gained or lost window focus (only the focused App reads the clipboard). */
    static void focus(Activity a, boolean on) {
        if (on) {
            if (focused == null) {
                focused = a.getSystemService(ClipboardManager.class);
                if (focused == null) return;
                focused.addPrimaryClipChangedListener(CHANGED);
            }
            readHost();
        } else if (focused != null) {
            focused.removePrimaryClipChangedListener(CHANGED);
            focused = null;
        }
    }

    private static final ClipboardManager.OnPrimaryClipChangedListener CHANGED =
            new ClipboardManager.OnPrimaryClipChangedListener() {
                @Override public void onPrimaryClipChanged() { readHost(); }
            };

    /** Main thread, while focused: the phone's text to the guest when it is new to it. */
    private static void readHost() {
        if (focused == null) return;
        final FileOutputStream o;
        synchronized (LOCK) {
            if (out == null || context == null || !toGuest(context)) return;
            o = out;
        }
        ClipDescription desc;
        try {
            desc = focused.getPrimaryClipDescription();
        } catch (RuntimeException error) {
            return;
        }
        if (desc == null) return;
        long stamp = desc.getTimestamp();
        if (stamp == lastStamp) return;
        lastStamp = stamp;
        if (!desc.hasMimeType("text/*")) return;
        ClipData clip;
        try {
            clip = focused.getPrimaryClip();
        } catch (RuntimeException error) {
            return;
        }
        if (clip == null || clip.getItemCount() == 0) return;
        // getText only: coerceToText would open a content Uri of whatever App made the clip.
        CharSequence chars = clip.getItemAt(0).getText();
        if (chars == null) return;
        String text = chars.toString();
        byte[] digest = ClipboardSync.digest(text);
        final byte[] frame;
        synchronized (LOCK) {
            hostReads++;
            if (o != out) return;
            if (!SYNC.fromHost(digest)) {
                sameHost++;
                Log.i(TAG, "clipboard: phone→guest same as held, not sent" + countsLocked());
                return;
            }
            frame = ClipboardSync.encode(text);
            if (frame == null) {
                tooLong++;
                Log.i(TAG, "clipboard: phone→guest too long, not sent" + countsLocked());
                return;
            }
            SYNC.sentGuest(digest);
            sent++;
            Log.i(TAG, "clipboard: phone→guest len=" + (frame.length - 4) + " sent" + countsLocked());
            if (writer == null) {
                writer = Executors.newSingleThreadExecutor(new ThreadFactory() {
                    @Override public Thread newThread(Runnable r) {
                        Thread t = new Thread(r, "appos-clipboard-out");
                        t.setDaemon(true);
                        return t;
                    }
                });
            }
        }
        writer.execute(new Runnable() {
            @Override public void run() {
                try {
                    o.write(frame);
                } catch (IOException error) {
                    Log.w(TAG, "clipboard: phone→guest write: " + error.getMessage());
                }
            }
        });
    }

    private static String counts() {
        synchronized (LOCK) { return countsLocked(); }
    }

    private static String countsLocked() {
        return " (in=" + fromGuest + " set=" + wroteHost + " same=" + sameGuest + " off=" + offGuest
                + " skipped=" + skipped + " reads=" + hostReads + " sent=" + sent + " held=" + sameHost
                + " long=" + tooLong + ")";
    }
}
