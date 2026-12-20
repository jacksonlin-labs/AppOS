package com.jacksonlin.labs.appos;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;
import org.json.JSONObject;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * M5-02: what the release code path records about itself, for tools/release-smoke.sh
 * (docs/12 §14.1, §15.3). Each check is one JSON object in files/release-smoke/<check>.json,
 * written whole and renamed into place, so a reader sees either nothing or all of it.
 *
 * Nothing here is a test entry: no intent, extra or file asks for it. The release APK
 * writes the same files; only the release-smoke variant (debuggable) lets run-as read
 * them. The variant's name comes from the installed package's own flags, so the two
 * builds' code is the same.
 *
 * "boot": the resident instance's console is init's kmsg (instance.log); init logs
 * COMPLETED when it runs the sys.boot_completed=1 actions, the line m4_04_boot waits for.
 */
final class Smoke {
    private static final String TAG = "M1";
    static final String BOOT = "boot";
    static final String INETGATE = "inetgate";
    static final String DOWNLOAD = "download";
    static final String IMPORT = "import";
    static final String COMPLETED = BootStages.MARKER_BOOT_COMPLETED;
    /** A console line longer than this is not one of init's: its start is dropped. */
    private static final int LINE_CAP = BootStages.LINE_CAP;

    private Smoke() {}

    static String variant(Context context) {
        if (!Flavor.RELEASE) return "debug";
        return debuggable(context) ? "release-debuggable" : "release";
    }

    static boolean debuggable(Context context) {
        return (context.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
    }

    /** Human-readable App version string recorded in {@code last-run.json}. */
    static String appVersion(Context context) {
        try {
            android.content.pm.PackageInfo info = context.getPackageManager()
                    .getPackageInfo(context.getPackageName(), 0);
            String name = info.versionName != null ? info.versionName : "?";
            return name + " (" + info.getLongVersionCode() + ")";
        } catch (Exception ignored) {
            return "unknown";
        }
    }

    /** The fields every check carries. */
    static JSONObject record(String check, String result, String variant, boolean debuggable) {
        JSONObject json = new JSONObject();
        try {
            json.put("check", check).put("result", result).put("variant", variant)
                    .put("flavor_release", Flavor.RELEASE).put("debuggable", debuggable)
                    .put("sdk", Build.VERSION.SDK_INT).put("device", Build.DEVICE)
                    .put("pid", android.os.Process.myPid())
                    .put("written_at_ms", System.currentTimeMillis());
        } catch (Exception error) {
            Log.e("M1-ERR", "smoke record", error);
        }
        return json;
    }

    /**
     * M5-06 "inetgate": the boot's record under its own name, with what the host gives the App
     * process itself for an AF_INET and an AF_INET6 socket ("ok" or the errno's name). The App
     * holds INTERNET from M5, so "ok" here and no guest listener on the host (release-smoke
     * compares netstat before and after the boot) is the gate at work, not a missing permission.
     *
     * M5-08: only the release-smoke variant (debuggable) opens those two probe sockets and
     * writes inetgate.json; the published APK (not debuggable) never does, so null here and
     * write() leaves the file out. boot.json is written by both.
     */
    static JSONObject inetgate(JSONObject boot, String variant, boolean debuggable) {
        if (!debuggable) return null;
        JSONObject json = record(INETGATE, boot.optString("result", "fail"), variant, debuggable);
        try {
            json.put("sys.boot_completed", boot.optInt("sys.boot_completed", 0))
                    .put("boot_ms", boot.optLong("boot_ms", -1))
                    .put("launch_to_boot_ms", boot.optLong("launch_to_boot_ms", -1))
                    .put("host_inet", hostSocket(OsConstants.AF_INET))
                    .put("host_inet6", hostSocket(OsConstants.AF_INET6));
            if (boot.has("reason")) json.put("reason", boot.optString("reason"));
        } catch (Exception error) {
            Log.e("M1-ERR", "smoke inetgate", error);
        }
        return json;
    }

    /**
     * M5-10 "download": how the image job (ImageJob) ended, written once at its end by both
     * release builds (it holds nothing the user has not seen on the page). "pass" only when
     * the file passed both digests and its unpack put a store in place; resumed_from is
     * the offset the job's first request asked from (tools/release-smoke.sh stages a
     * .part to make it a resume), guest_seen whether a guest ran at any read of the
     * download (CR M5-06-2: never).
     */
    static JSONObject download(Context context, ImageJob job) {
        boolean done = job.phase == ImageJob.Phase.DONE;
        JSONObject json = record(DOWNLOAD, done ? "pass" : "fail", variant(context), debuggable(context));
        try {
            json.put("image_id", job.imageId)
                    .put("phase", job.phase.name().toLowerCase(java.util.Locale.ROOT))
                    .put("size", job.size).put("offset", job.offset)
                    .put("resumed_from", job.resumedFrom).put("fetched", job.fetched)
                    .put("http", job.http).put("requests", job.requests).put("restarts", job.restarts)
                    .put("digests_ok", done).put("store", job.store == null ? JSONObject.NULL : job.store)
                    .put("store_current", nullable(Unpack.current(job.files, job.imageId)))
                    .put("download_ms", job.downloadMs).put("unpack_ms", job.unpackMs)
                    .put("job_ms", android.os.SystemClock.elapsedRealtime() - job.createdAt)
                    .put("guest_seen", job.guestSeen).put("guest_running_at_end", Exclusive.APP.guestRunning())
                    .put("started_metered", job.startedMetered).put("metered_seen", job.meteredSeen)
                    .put("metered_allowed", job.meteredAllowed());
            if (job.detail != null) json.put("detail", job.detail);
        } catch (Exception error) {
            Log.e("M1-ERR", "smoke download", error);
        }
        return json;
    }

    /**
     * M5-11 "import": how an import (ImageJob with a source) ended, written once at its end
     * by both release builds. "pass" only when the zip passed size, sha1 and sha256 on the
     * first read and its unpack (the second read, through the fd) put a store in place. No
     * name or path of the user's file is recorded: only the provider's authority.
     */
    static JSONObject importZip(Context context, ImageJob job) {
        boolean done = job.phase == ImageJob.Phase.DONE;
        JSONObject json = record(IMPORT, done ? "pass" : "fail", variant(context), debuggable(context));
        try {
            json.put("image_id", job.imageId)
                    .put("phase", job.phase.name().toLowerCase(java.util.Locale.ROOT))
                    .put("authority", nullable(job.authority))
                    .put("size", job.size).put("declared_size", job.declaredSize).put("read", job.read)
                    .put("check_end", nullable(job.checkEnd)).put("digests_ok", "ok".equals(job.checkEnd))
                    .put("seekable", job.seekable)
                    .put("store", nullable(job.store))
                    .put("store_current", nullable(Unpack.current(job.files, job.imageId)))
                    .put("zip_in_files", Unpack.zip(job.files, Unpack.loadCatalog(context).get(job.imageId)).exists())
                    .put("check_ms", job.checkMs).put("unpack_ms", job.unpackMs)
                    .put("job_ms", android.os.SystemClock.elapsedRealtime() - job.createdAt)
                    .put("guest_seen", job.guestSeen).put("guest_running_at_end", Exclusive.APP.guestRunning());
            if (job.detail != null) json.put("detail", job.detail);
        } catch (Exception error) {
            Log.e("M1-ERR", "smoke import", error);
        }
        return json;
    }

    private static Object nullable(String s) { return s == null ? JSONObject.NULL : s; }

    private static String hostSocket(int family) {
        try {
            FileDescriptor fd = Os.socket(family, OsConstants.SOCK_DGRAM, 0);
            Os.close(fd);
            return "ok";
        } catch (ErrnoException error) {
            String name = OsConstants.errnoName(error.errno);
            return name != null ? name : "errno " + error.errno;
        }
    }

    /** files/release-smoke/<check>.json, replaced whole; nothing for a null record. */
    static void write(File files, String check, JSONObject json) {
        if (files == null || json == null) return;
        File dir = new File(files, "release-smoke");
        File part = new File(dir, check + ".json.part");
        File done = new File(dir, check + ".json");
        try {
            if (!dir.isDirectory() && !dir.mkdirs()) throw new java.io.IOException("mkdir " + dir);
            try (FileOutputStream out = new FileOutputStream(part)) {
                out.write((json.toString() + "\n").getBytes(StandardCharsets.UTF_8));
                out.getFD().sync();
            }
            if (!part.renameTo(done)) throw new java.io.IOException("rename " + part);
            Log.i(TAG, "smoke: " + check + " " + json.optString("result"));
        } catch (Exception error) {
            Log.e("M1-ERR", "smoke write " + check, error);
        }
    }

    /** Finds COMPLETED in the console as it streams, across read boundaries. */
    static final class Watch {
        private final StringBuilder line = new StringBuilder();
        private boolean seen;
        /** The guest's uptime on that line ("[   29.557245] init: ..."), or -1. */
        long guestUptimeMs = -1;

        boolean seen() { return seen; }

        /** True the first time COMPLETED has been seen. */
        boolean feed(byte[] buf, int n) {
            if (seen) return false;
            // ISO-8859-1 maps each byte to one char: the ASCII marker survives any split.
            String chunk = new String(buf, 0, n, StandardCharsets.ISO_8859_1);
            int from = 0;
            while (true) {
                int end = chunk.indexOf('\n', from);
                if (end < 0) break;
                line.append(chunk, from, end);
                if (check()) return true;
                line.setLength(0);
                from = end + 1;
            }
            line.append(chunk, from, chunk.length());
            if (line.length() > LINE_CAP) line.delete(0, line.length() - LINE_CAP);
            return false;
        }

        private boolean check() {
            int at = line.indexOf(COMPLETED);
            if (at < 0) return false;
            seen = true;
            int open = line.lastIndexOf("[", at), close = line.indexOf("]", Math.max(open, 0));
            if (open >= 0 && close > open && close < at) {
                try {
                    guestUptimeMs = Math.round(Double.parseDouble(line.substring(open + 1, close).trim()) * 1000);
                } catch (NumberFormatException ignored) {
                    guestUptimeMs = -1;
                }
            }
            return true;
        }
    }
}
