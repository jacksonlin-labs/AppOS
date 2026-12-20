package com.jacksonlin.labs.appos;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.Uri;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.SystemClock;
import android.text.format.Formatter;
import android.util.Log;

/**
 * M5-10 (docs/12 §7.3, §13.1): the dataSync foreground service that the download and the
 * unpack after it (ImageJob), or an unpack on its own (UnpackActivity's, M5-09), run
 * under, so the user may leave the App meanwhile. Started only from a page the user is on
 * (startForegroundService from a visible Activity); it goes foreground first and only then
 * starts the work. The notification shows the progress with 暂停 (a download) and 取消.
 * M5-11: an import (ImageJob with a source) runs here the same way, without 暂停.
 *
 * Android 15+ caps dataSync's time (onTimeout): the download pauses there, keeping its
 * .part, an unpack in flight is cancelled (it is never resumed, §7.4), and a notification
 * asks the user to come back to the App to go on. Without POST_NOTIFICATIONS the service
 * still runs; only the notification is not shown (§13.3).
 */
public final class ImageService extends Service {
    private static final String TAG = "M1";
    static final String CHANNEL = "image";
    static final int ONGOING = 1, PAUSED = 2;
    static final String ACTION_DOWNLOAD = "com.jacksonlin.labs.appos.image.DOWNLOAD";
    static final String ACTION_IMPORT = "com.jacksonlin.labs.appos.image.IMPORT";
    static final String ACTION_HOLD = "com.jacksonlin.labs.appos.image.HOLD";
    static final String ACTION_CANCEL = "com.jacksonlin.labs.appos.image.CANCEL";
    static final String ACTION_PAUSE = "com.jacksonlin.labs.appos.image.PAUSE";
    static final String EXTRA_IMAGE = "image";
    private static volatile ImageService running;
    private static volatile long lastPost;

    private final Handler main = new Handler(Looper.getMainLooper());
    private boolean foreground;

    /** The page's 下载 (or 继续): the service, then the job. */
    static void download(Context context) {
        download(context, Systems.DEFAULT_ID);
    }

    static void download(Context context, String imageId) {
        context.startForegroundService(new Intent(context, ImageService.class).setAction(ACTION_DOWNLOAD)
                .putExtra(EXTRA_IMAGE, Systems.validateId(imageId)));
    }

    /** M5-11, the page's 导入 after the picker: zip is the Uri it returned (read permission
     * granted to this process; the Intent carries the grant on to the service). */
    static void importZip(Context context, Uri zip) {
        importZip(context, Systems.DEFAULT_ID, zip);
    }

    static void importZip(Context context, String imageId, Uri zip) {
        context.startForegroundService(new Intent(context, ImageService.class).setAction(ACTION_IMPORT)
                .putExtra(EXTRA_IMAGE, Systems.validateId(imageId))
                .setData(zip).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION));
    }

    /** UnpackActivity's: an unpack Unpack.start has begun runs under the service too. */
    static void hold(Context context) {
        context.startForegroundService(new Intent(context, ImageService.class).setAction(ACTION_HOLD));
    }

    /** Called by the job as it moves: the notification follows (at most every 500 ms, and
     * at once for an end), and the service stops once nothing runs. */
    static void update(Context context) {
        final ImageService s = running;
        if (s == null) return;
        s.main.post(new Runnable() {
            @Override public void run() { s.refresh(false); }
        });
    }

    @Override public IBinder onBind(Intent intent) { return null; }

    @Override public void onCreate() {
        super.onCreate();
        NotificationManager nm = getSystemService(NotificationManager.class);
        NotificationChannel channel = new NotificationChannel(CHANNEL, getString(R.string.image_channel),
                NotificationManager.IMPORTANCE_LOW);
        nm.createNotificationChannel(channel);
        running = this;
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;
        if (!foreground) {
            try {
                startForeground(ONGOING, build(), ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
                foreground = true;
            } catch (Exception error) {
                // ForegroundServiceStartNotAllowedException, or the quota already spent.
                Log.w(TAG, "image service: no foreground: " + error);
                stopSelf();
                return START_NOT_STICKY;
            }
        }
        String extraId = intent != null ? intent.getStringExtra(EXTRA_IMAGE) : null;
        String imageId = Systems.isValidId(extraId) ? extraId : Systems.DEFAULT_ID;
        if (ACTION_DOWNLOAD.equals(action)) {
            if (ImageJob.start(this, imageId) == null) Log.w(TAG, "image service: job refused (a guest runs)");
        } else if (ACTION_IMPORT.equals(action)) {
            Uri zip = intent.getData();
            if (zip == null || !ContentResolver.SCHEME_CONTENT.equals(zip.getScheme())) {
                Log.w(TAG, "image service: import without a content Uri");
            } else if (ImageJob.start(this, imageId, zip) == null) {
                Log.w(TAG, "image service: import refused (a guest runs)");
            }
        } else if (ACTION_CANCEL.equals(action)) {
            ImageJob j = ImageJob.current();
            if (j != null) j.cancel();
            Unpack.Job u = Unpack.job();
            if (j == null && u != null) u.cancel();
        } else if (ACTION_PAUSE.equals(action)) {
            ImageJob j = ImageJob.current();
            if (j != null) j.pause(ImageJob.Pause.USER);
        }
        refresh(true);
        tick();
        // Not restarted by the system: a job is only ever started by the user.
        return START_NOT_STICKY;
    }

    /** The unpack's progress has no callback to the service: a 1 s look while one runs. */
    private void tick() {
        main.postDelayed(new Runnable() {
            @Override public void run() {
                if (running != ImageService.this) return;
                refresh(false);
                if (busy()) main.postDelayed(this, 1000);
            }
        }, 1000);
    }

    private static boolean busy() {
        return ImageJob.current() != null || Unpack.job() != null;
    }

    private void refresh(boolean now) {
        if (!busy()) {
            stopForeground(STOP_FOREGROUND_REMOVE);
            foreground = false;
            stopSelf();
            return;
        }
        long t = SystemClock.elapsedRealtime();
        if (!now && t - lastPost < 500) return;
        lastPost = t;
        getSystemService(NotificationManager.class).notify(ONGOING, build());
    }

    private PendingIntent page() {
        ImageJob j = ImageJob.current();
        Unpack.Job u = Unpack.job();
        // M10-02: the progress is on the home screen's card.
        String id = j != null ? j.imageId : u != null ? u.imageId : Systems.DEFAULT_ID;
        return PendingIntent.getActivity(this, 0, new Intent(this, HomeActivity.class)
                .putExtra(EXTRA_IMAGE, id)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    private PendingIntent action(String action, int code) {
        return PendingIntent.getService(this, code, new Intent(this, ImageService.class).setAction(action),
                PendingIntent.FLAG_IMMUTABLE);
    }

    private Notification build() {
        Notification.Builder b = new Notification.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_download)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setContentIntent(page())
                .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE);
        ImageJob j = ImageJob.current();
        Unpack.Job u = Unpack.job();
        if (j != null && j.importing() && j.phase != ImageJob.Phase.UNPACK && j.phase != ImageJob.Phase.DONE) {
            b.setContentTitle(getString(R.string.import_notify));
            b.setContentText(ImageActivity.status(this, j));
            int max = 1000;
            int at = j.size > 0 ? (int) (max * Math.min(1.0, (double) j.offset / j.size)) : 0;
            b.setProgress(max, at, j.phase == ImageJob.Phase.SPACE);
        } else if (j != null && j.phase != ImageJob.Phase.UNPACK && j.phase != ImageJob.Phase.DONE) {
            b.setContentTitle(getString(R.string.image_notify_download));
            b.setContentText(ImageActivity.status(this, j));
            int max = 1000;
            int at = j.size > 0 ? (int) (max * Math.min(1.0, (double) j.offset / j.size)) : 0;
            b.setProgress(max, at, j.phase == ImageJob.Phase.SPACE || j.phase == ImageJob.Phase.VERIFY);
            b.addAction(new Notification.Action.Builder(null, getString(R.string.image_pause), action(ACTION_PAUSE, 1)).build());
        } else {
            int percent = j != null ? j.unpackPercent : u != null ? u.percent : 0;
            b.setContentTitle(getString(R.string.unpack_title));
            b.setContentText(percent + "%");
            b.setProgress(100, percent, false);
        }
        b.addAction(new Notification.Action.Builder(null, getString(R.string.image_cancel), action(ACTION_CANCEL, 2)).build());
        return b.build();
    }

    /** Android 15+: the dataSync time is spent. Pause, say so, and stop within seconds. */
    @Override public void onTimeout(int startId, int fgsType) {
        Log.w(TAG, "image service: dataSync time is spent; pausing");
        ImageJob j = ImageJob.current();
        if (j != null) j.pause(ImageJob.Pause.QUOTA);
        Unpack.Job u = Unpack.job();
        if (j == null && u != null) u.cancel();
        boolean imp = j != null && j.importing();
        String text = getString(imp ? R.string.import_quota : R.string.image_quota);
        String targetId = j != null ? j.imageId : u != null ? u.imageId : Systems.DEFAULT_ID;
        Notification n = new Notification.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setContentTitle(getString(imp ? R.string.import_quota_title : R.string.image_quota_title))
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text))
                .setAutoCancel(true)
                .setContentIntent(PendingIntent.getActivity(this, 3, new Intent(this, HomeActivity.class)
                        .putExtra(EXTRA_IMAGE, targetId)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP
                                | Intent.FLAG_ACTIVITY_SINGLE_TOP),
                        PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT))
                .build();
        stopForeground(STOP_FOREGROUND_REMOVE);
        foreground = false;
        getSystemService(NotificationManager.class).notify(PAUSED, n);
        stopSelf();
    }

    @Override public void onDestroy() {
        if (running == this) running = null;
        main.removeCallbacksAndMessages(null);
        super.onDestroy();
    }

    static String bytes(Context context, long n) {
        return Formatter.formatShortFileSize(context, n);
    }
}
