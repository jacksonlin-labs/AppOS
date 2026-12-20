package com.jacksonlin.labs.appos;

import android.app.Activity;
import android.app.ActivityManager;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.DocumentsContract;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructUtsname;
import android.util.Log;
import android.widget.Toast;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * M5-15 「导出诊断」(docs/11 F-ABT-04; docs/12 §14.7), shared by the About page and the
 * wizard's check page. Only ever after the user's tap, and never over the network: the
 * zip (DiagBundle: console log, device information, the device check's result, the list of
 * the guest's tombstones) goes where the user chooses. First a dialog lists what the zip
 * will hold; then either
 *  - 保存: ACTION_CREATE_DOCUMENT, the zip written straight into the document the user
 *    picked (nothing kept in files/), or
 *  - 分享: the zip written to files/diag/ and offered with ACTION_SEND through the system's
 *    chooser, read by the receiver through DiagProvider's read grant. It stays until the next
 *    export, or the App's next start an hour or more later (DiagProvider), or 全部清除.
 */
final class Diagnostics {
    private static final String TAG = "M1";
    static final String MIME = "application/zip";
    static final String SMOKE = "diag";
    /** What Diagnostics writes into files/diag/, and all DiagProvider serves. */
    static final Pattern NAME = Pattern.compile("appos-diag-[0-9]{8}-[0-9]{6}\\.zip");

    private Diagnostics() {}

    /** Persistent store for an in-flight save picker request, surviving process death. */
    static final String PENDING_PREFS = "diag_pending";
    private static final String KEY_NAME = "name", KEY_IMAGE_ID = "image_id";
    /** The name and target image id proposed to the picker for the export in flight. */
    private static volatile String pending;
    private static volatile String pendingImageId;

    static File dir(File files) { return new File(files, "diag"); }

    /** Removes files/diag/'s entries last changed at least olderThanMs ago (0: all of them). */
    static void clean(File files, long olderThanMs) {
        File dir = dir(files);
        try {
            if (Files.isSymbolicLink(dir.toPath())) {
                Files.deleteIfExists(dir.toPath());
                return;
            }
            File[] children = dir.listFiles();
            if (children == null) return;
            long now = System.currentTimeMillis();
            for (File child : children) {
                long changed = Files.getLastModifiedTime(child.toPath(), LinkOption.NOFOLLOW_LINKS).toMillis();
                if (olderThanMs == 0 || now - changed >= olderThanMs) DataWipe.TREE.delete(child);
            }
        } catch (IOException error) {
            Log.w(TAG, "diag: clean " + error);
        }
    }

    /** Device information for device.txt: no identifiers beyond the model and the build. */
    static Map<String, String> device(Context context) {
        Map<String, String> m = new TreeMap<>();
        try {
            PackageInfo info = context.getPackageManager().getPackageInfo(context.getPackageName(), 0);
            m.put("app.version_name", String.valueOf(info.versionName));
            m.put("app.version_code", String.valueOf(info.getLongVersionCode()));
        } catch (Exception error) {
            m.put("app.version_name", "?");
        }
        m.put("app.variant", Smoke.variant(context));
        m.put("build.manufacturer", Build.MANUFACTURER);
        m.put("build.brand", Build.BRAND);
        m.put("build.model", Build.MODEL);
        m.put("build.device", Build.DEVICE);
        m.put("build.product", Build.PRODUCT);
        m.put("build.hardware", Build.HARDWARE);
        m.put("build.fingerprint", Build.FINGERPRINT);
        m.put("build.version.release", Build.VERSION.RELEASE);
        m.put("build.version.sdk_int", String.valueOf(Build.VERSION.SDK_INT));
        m.put("build.version.security_patch", Build.VERSION.SECURITY_PATCH);
        m.put("build.supported_abis", String.join(",", Build.SUPPORTED_ABIS));
        StructUtsname u = Os.uname();
        m.put("uname.sysname", u.sysname);
        m.put("uname.release", u.release);
        m.put("uname.version", u.version);
        m.put("uname.machine", u.machine);
        m.put("page_size", String.valueOf(Os.sysconf(OsConstants._SC_PAGESIZE)));
        ActivityManager am = (ActivityManager) context.getSystemService(Context.ACTIVITY_SERVICE);
        if (am != null) {
            ActivityManager.MemoryInfo mem = new ActivityManager.MemoryInfo();
            am.getMemoryInfo(mem);
            m.put("mem.total_bytes", String.valueOf(mem.totalMem));
            m.put("mem.available_bytes", String.valueOf(mem.availMem));
        }
        m.put("storage.files_usable_bytes", String.valueOf(context.getFilesDir().getUsableSpace()));
        return m;
    }

    private static int describe(String entry) {
        switch (entry) {
            case DiagBundle.MANIFEST: return R.string.diag_entry_manifest;
            case DiagBundle.DEVICE: return R.string.diag_entry_device;
            case DiagBundle.SYSTEMS: return R.string.diag_entry_systems;
            case DiagBundle.LOG: return R.string.diag_entry_log;
            case DiagBundle.LAST_RUN: return R.string.diag_entry_last_run;
            case DiagBundle.SELFCHECK: return R.string.diag_entry_selfcheck;
            default: return R.string.diag_entry_tombstones;
        }
    }

    /** The user's tap on 导出诊断: what the zip will hold, then 保存 / 分享 / 取消. */
    static void offer(final Activity activity, final int requestCode) {
        offer(activity, requestCode, Main.activeImageId());
    }

    static void offer(final Activity activity, final int requestCode, final String imageId) {
        final String targetId = Systems.isValidId(imageId) ? imageId : Systems.DEFAULT_ID;
        final File files = activity.getFilesDir();
        clean(files, 0);
        StringBuilder list = new StringBuilder();
        for (String entry : DiagBundle.plan(files, targetId)) {
            list.append("• ").append(entry).append(" — ").append(activity.getString(describe(entry))).append('\n');
        }
        new AlertDialog.Builder(activity)
                .setTitle(R.string.diag_title)
                .setMessage(activity.getString(R.string.diag_message, list.toString().trim()))
                .setPositiveButton(R.string.diag_save, new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) { save(activity, requestCode, targetId); }
                })
                .setNeutralButton(R.string.diag_share, new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) { share(activity, targetId); }
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private static String name() {
        return "appos-diag-" + new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.ROOT).format(new Date()) + ".zip";
    }

    private static void save(Activity activity, int requestCode, String targetId) {
        String name = name();
        pending = name;
        pendingImageId = targetId;
        activity.getApplicationContext().getSharedPreferences(PENDING_PREFS, Context.MODE_PRIVATE).edit()
                .putString(KEY_NAME, name)
                .putString(KEY_IMAGE_ID, targetId)
                .commit();
        Intent save = new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType(MIME).putExtra(Intent.EXTRA_TITLE, name)
                .putExtra(DocumentsContract.EXTRA_INITIAL_URI, DocumentsContract.buildDocumentUri(
                        "com.android.externalstorage.documents", "primary:Download"));
        try {
            activity.startActivityForResult(save, requestCode);
        } catch (ActivityNotFoundException error) {
            clearPending(activity.getApplicationContext());
            Log.w(TAG, "diag: no document picker");
            toast(activity, R.string.diag_failed);
        }
    }

    private static void clearPending(Context app) {
        pending = null;
        pendingImageId = null;
        app.getSharedPreferences(PENDING_PREFS, Context.MODE_PRIVATE).edit().clear().commit();
    }

    /** The picker's answer for requestCode; true when it was this export's. */
    static boolean onResult(Activity activity, int requestCode, int code, int result, Intent data) {
        if (code != requestCode) return false;
        final Context app = activity.getApplicationContext();
        android.content.SharedPreferences prefs = app.getSharedPreferences(PENDING_PREFS, Context.MODE_PRIVATE);
        final String name = pending != null ? pending : prefs.getString(KEY_NAME, null);
        final String restoredId = pendingImageId != null ? pendingImageId : prefs.getString(KEY_IMAGE_ID, null);
        clearPending(app);
        if (result != Activity.RESULT_OK || data == null || data.getData() == null) return true;
        if (!Systems.isValidId(restoredId)) {
            Log.w(TAG, "diag: save aborted, target image id could not be restored");
            toast(app, R.string.diag_failed);
            return true;
        }
        final String targetId = restoredId;
        final Uri uri = data.getData();
        new Thread(new Runnable() {
            @Override public void run() {
                long started = SystemClock.elapsedRealtime();
                Written w = null;
                Exception failure = null;
                try (OutputStream out = app.getContentResolver().openOutputStream(uri, "w")) {
                    if (out == null) throw new IOException("no output stream");
                    w = write(app, targetId, out);
                } catch (Exception error) {
                    failure = error;
                    Log.e("M1-ERR", "diag: save", error);
                }
                record(app, "save", name, uri.getAuthority(), w, failure, started);
                toast(app, failure == null ? R.string.diag_saved : R.string.diag_failed);
            }
        }, "appos-diag-save").start();
        return true;
    }

    private static void share(final Activity activity, final String targetId) {
        final Context app = activity.getApplicationContext();
        final String name = name();
        new Thread(new Runnable() {
            @Override public void run() {
                long started = SystemClock.elapsedRealtime();
                File dir = dir(app.getFilesDir());
                File part = new File(dir, name + ".part");
                Written w = null;
                Exception failure = null;
                try {
                    if (!dir.isDirectory() && !dir.mkdirs()) throw new IOException("mkdir " + dir);
                    try (FileOutputStream out = new FileOutputStream(part)) {
                        w = write(app, targetId, out);
                        out.getFD().sync();
                    }
                    if (!part.renameTo(new File(dir, name))) throw new IOException("rename " + part);
                } catch (Exception error) {
                    failure = error;
                    part.delete();
                    Log.e("M1-ERR", "diag: share", error);
                }
                record(app, "share", name, DiagProvider.AUTHORITY, w, failure, started);
                if (failure != null) {
                    toast(app, R.string.diag_failed);
                    return;
                }
                activity.runOnUiThread(new Runnable() {
                    @Override public void run() {
                        Uri uri = DiagProvider.uri(name);
                        Intent send = new Intent(Intent.ACTION_SEND).setType(MIME)
                                .putExtra(Intent.EXTRA_STREAM, uri)
                                .putExtra(Intent.EXTRA_SUBJECT, name)
                                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                        send.setClipData(ClipData.newRawUri(name, uri));
                        Intent chooser = Intent.createChooser(send, activity.getString(R.string.diag_share_title));
                        chooser.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                        try {
                            activity.startActivity(chooser);
                        } catch (RuntimeException error) {
                            Log.w(TAG, "diag: share " + error);
                            toast(app, R.string.diag_failed);
                        }
                    }
                });
            }
        }, "appos-diag-share").start();
    }

    /** What one export wrote: the zip's entries, its size and its sha256. */
    static final class Written {
        List<String> entries;
        long bytes;
        String sha256;
    }

    private static Written write(Context context, String targetId, OutputStream sink) throws Exception {
        final MessageDigest sha = MessageDigest.getInstance("SHA-256");
        final long[] count = {0};
        OutputStream out = new FilterOutputStream(sink) {
            @Override public void write(int b) throws IOException {
                super.out.write(b);
                sha.update((byte) b);
                count[0]++;
            }
            @Override public void write(byte[] b, int off, int len) throws IOException {
                super.out.write(b, off, len);
                sha.update(b, off, len);
                count[0] += len;
            }
        };
        Written w = new Written();
        Catalog catalog = null;
        try {
            catalog = Unpack.loadCatalog(context);
        } catch (Exception error) {
            Log.w(TAG, "diag: catalog " + error);
        }
        w.entries = DiagBundle.write(context.getFilesDir(), device(context), catalog, targetId,
                System.currentTimeMillis(), out, DiagBundle.MAX_LOG_BYTES);
        out.flush();
        w.bytes = count[0];
        StringBuilder hex = new StringBuilder();
        for (byte b : sha.digest()) hex.append(String.format(Locale.ROOT, "%02x", b & 0xff));
        w.sha256 = hex.toString();
        Log.i(TAG, "diag: " + w.entries + ", " + w.bytes + " bytes");
        return w;
    }

    /** files/release-smoke/diag.json (tools/release-smoke.sh diag): what was written, no content. */
    private static void record(Context context, String route, String name, String authority, Written w,
            Exception failure, long started) {
        JSONObject json = Smoke.record(SMOKE, failure == null && w != null ? "pass" : "fail",
                Smoke.variant(context), Smoke.debuggable(context));
        try {
            File[] left = dir(context.getFilesDir()).listFiles();
            json.put("route", route).put("name", name == null ? JSONObject.NULL : name)
                    .put("authority", authority == null ? JSONObject.NULL : authority)
                    .put("entries", w == null ? new JSONArray() : new JSONArray(w.entries))
                    .put("bytes", w == null ? -1 : w.bytes)
                    .put("sha256", w == null ? JSONObject.NULL : w.sha256)
                    .put("diag_dir_entries", left == null ? 0 : left.length)
                    .put("export_ms", SystemClock.elapsedRealtime() - started);
            if (failure != null) json.put("detail", String.valueOf(failure));
        } catch (Exception error) {
            Log.e("M1-ERR", "diag record", error);
        }
        Smoke.write(context.getFilesDir(), SMOKE, json);
    }

    private static void toast(final Context context, final int text) {
        new Handler(Looper.getMainLooper()).post(new Runnable() {
            @Override public void run() {
                Toast.makeText(context.getApplicationContext(), text, Toast.LENGTH_LONG).show();
            }
        });
    }
}
