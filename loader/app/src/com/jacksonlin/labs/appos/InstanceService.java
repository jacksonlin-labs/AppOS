package com.jacksonlin.labs.appos;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.os.IBinder;
import android.util.Log;

/**
 * M6-12 (docs/12 §9.2; docs/11 F-RUN-04, F-RUN-05; docs/10 T7): the running instance's
 * specialUse foreground service. With 后台继续运行 on (the default) it runs from the moment
 * the instance has started until it ends, so the host does not freeze the App's processes
 * (P0-08: without it Android 14 freezes a cached App within seconds, Android 17 about 90 s
 * after Home). Its notification, 「AppOS 正在运行客户机」, opens the display (回到客户机) and
 * shuts the guest down (关机, the panel's path: Power.shutDownFromNotification). While
 * developer mode is on its notice is a line of this notification (DevMode.fold, docs/12 §12).
 *
 * Without POST_NOTIFICATIONS the service is foreground all the same (the system lists it in
 * its task manager); only the notification is not shown (§9.2, §13.3). The permission is
 * asked for before an image download or import (M5-10, M5-11), not again here.
 *
 * M8-05 (docs/11 F-RUN-06): with 息屏保持唤醒 on as well, the service holds a partial wake lock
 * while it runs (Power.holdAwake), so the phone does not suspend the guest with the screen off.
 *
 * With 后台继续运行 off nothing is started: when the host pauses the guest is the host's
 * call (§9.2), and the App never stops the guest's processes itself.
 */
public final class InstanceService extends Service {
    private static final String TAG = "M1";
    static final String CHANNEL = "instance";
    static final int NOTIFICATION = 0x6d0c;
    static final int ERROR_NOTIFICATION = 0x6d0d;
    /** SettingsActivity's switch, in SettingsActivity.PREFS; on when absent. */
    static final String KEEP_RUNNING = "run_in_background";
    static final String ACTION_RUN = "com.jacksonlin.labs.appos.instance.RUN";
    static final String ACTION_SHUTDOWN = "com.jacksonlin.labs.appos.instance.SHUTDOWN";
    /** The intent 回到客户机 sends .Main: not a LAUNCHER one, so it boots nothing (Main.start). */
    static final String ACTION_SHOW = "com.jacksonlin.labs.appos.instance.SHOW";
    /** M10-06: error notification opens .Main to show the pending run-error dialog. */
    static final String ACTION_SHOW_ERROR = "com.jacksonlin.labs.appos.instance.SHOW_ERROR";
    private static volatile InstanceService running;

    private final DevMode.Listener devChanged = new DevMode.Listener() {
        @Override public void changed() { post(); }
    };

    static boolean keepRunning(Context context) {
        return context.getSharedPreferences(SettingsActivity.PREFS, Context.MODE_PRIVATE)
                .getBoolean(KEEP_RUNNING, true);
    }

    /** M10-06 (01-方案 §4.2): posts an error notification when a guest fails while App is not in foreground. */
    static void notifyError(Context context, String imageId) {
        if (!Systems.isValidId(imageId)) return;
        Context app = context.getApplicationContext();
        NotificationManager nm = app.getSystemService(NotificationManager.class);
        if (nm == null || !nm.areNotificationsEnabled()) return;
        nm.createNotificationChannel(new NotificationChannel(CHANNEL,
                app.getString(R.string.instance_channel), NotificationManager.IMPORTANCE_LOW));
        String versionTitle = imageId;
        try {
            Catalog.Entry e = Unpack.loadCatalog(app).get(imageId);
            if (e != null) versionTitle = app.getString(R.string.home_android, e.release);
        } catch (Exception ignored) {
        }
        Intent open = new Intent(app, Main.class).setAction(ACTION_SHOW_ERROR)
                .putExtra(Main.EXTRA_IMAGE, imageId)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent pi = PendingIntent.getActivity(app, 2, open,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n = new Notification.Builder(app, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setAutoCancel(true)
                .setContentTitle(app.getString(R.string.instance_error_title, versionTitle))
                .setContentText(app.getString(R.string.instance_error_text))
                .setContentIntent(pi)
                .build();
        try {
            nm.notify(ERROR_NOTIFICATION, n);
        } catch (RuntimeException error) {
            Log.e("M1-ERR", "error notification", error);
        }
    }

    static void clearErrorNotification(Context context) {
        NotificationManager nm = context.getApplicationContext().getSystemService(NotificationManager.class);
        if (nm != null) nm.cancel(ERROR_NOTIFICATION);
    }

    /** Whether the service is up now (release-smoke's evidence reads dumpsys instead). */
    static boolean active() { return running != null; }

    /**
     * The service as things stand: running while the resident instance runs and 后台继续运行
     * is on, stopped otherwise. Main calls it once the instance has started and once it has
     * ended; the settings switch calls it on a change. A start the system refuses (the App
     * already in the background, Android 12+) is logged; Main tries again when the App comes
     * back to the foreground.
     */
    static void apply(Context context) {
        Context app = context.getApplicationContext();
        boolean want = Main.residentRunning() && keepRunning(app);
        if (want) {
            try {
                app.startForegroundService(new Intent(app, InstanceService.class).setAction(ACTION_RUN));
            } catch (RuntimeException error) {
                // ForegroundServiceStartNotAllowedException and the like.
                Log.w(TAG, "background: foreground service not started: " + error);
            }
        } else {
            app.stopService(new Intent(app, InstanceService.class));
        }
    }

    @Override public IBinder onBind(Intent intent) { return null; }

    @Override public void onCreate() {
        super.onCreate();
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null) {
            nm.createNotificationChannel(new NotificationChannel(CHANNEL,
                    getString(R.string.instance_channel), NotificationManager.IMPORTANCE_LOW));
        }
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        // Foreground first, whatever the request: a startForegroundService must reach it.
        try {
            startForeground(NOTIFICATION, build(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } catch (RuntimeException error) {
            Log.e("M1-ERR", "background: startForeground", error);
            stopSelf();
            return START_NOT_STICKY;
        }
        if (running == null) {
            running = this;
            DevMode.listen(devChanged);
            DevMode.fold(this, true);
            post();
            Log.i(TAG, "background: foreground service on (specialUse)");
        }
        String action = intent == null ? null : intent.getAction();
        if (ACTION_SHUTDOWN.equals(action)) {
            Power.shutDownFromNotification();
        } else if (!Main.residentRunning() || !keepRunning(this)) {
            // The instance ended, or the switch went off, before this start arrived.
            stopSelf();
        } else {
            // M8-05: 息屏保持唤醒, again on each start (the switch's change arrives as one, apply).
            Power.holdAwake(this, Power.keepAwake(this));
        }
        // An instance does not survive the App's process: nothing to restart.
        return START_NOT_STICKY;
    }

    @Override public void onDestroy() {
        if (running == this) running = null;
        Power.holdAwake(this, false);
        DevMode.unlisten(devChanged);
        DevMode.fold(this, false);
        stopForeground(STOP_FOREGROUND_REMOVE);
        Log.i(TAG, "background: foreground service off");
        super.onDestroy();
    }

    /** The notification again (developer mode turned on or off). */
    private void post() {
        if (running != this) return;
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm == null || !nm.areNotificationsEnabled()) return;
        try {
            nm.notify(NOTIFICATION, build());
        } catch (RuntimeException error) {
            Log.e("M1-ERR", "background: notification", error);
        }
    }

    private Notification build() {
        PendingIntent show = PendingIntent.getActivity(this, 0,
                new Intent(this, Main.class).setAction(ACTION_SHOW)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        PendingIntent shutdown = PendingIntent.getService(this, 1,
                new Intent(this, InstanceService.class).setAction(ACTION_SHUTDOWN),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        int port = DevMode.port();
        String text = port > 0 ? getString(R.string.instance_devmode, port) : getString(R.string.instance_text);
        String title = getString(R.string.instance_title);
        String runningId = Main.runningId();
        if (runningId != null) {
            try {
                Catalog.Entry e = Unpack.loadCatalog(this).get(runningId);
                if (e != null) {
                    title = getString(R.string.instance_title_version, getString(R.string.home_android, e.release));
                }
            } catch (Exception ignored) {
            }
        }
        Notification.Builder b = new Notification.Builder(this, CHANNEL)
                .setSmallIcon(port > 0 ? android.R.drawable.stat_sys_warning : android.R.drawable.ic_media_play)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
                .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
                .setContentTitle(title)
                .setContentText(text)
                .setContentIntent(show)
                .addAction(new Notification.Action.Builder(null, getString(R.string.instance_show), show).build())
                .addAction(new Notification.Action.Builder(null, getString(R.string.power_shutdown), shutdown).build());
        if (port > 0) b.setStyle(new Notification.BigTextStyle().bigText(text));
        return b.build();
    }
}
