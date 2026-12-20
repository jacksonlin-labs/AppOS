package com.jacksonlin.labs.appos;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ComponentName;
import android.content.DialogInterface;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.util.Log;
import android.content.pm.ActivityInfo;
import android.os.SystemClock;
import android.view.Gravity;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.PixelCopy;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import org.json.JSONObject;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Runs the test-flavor loader and writes its JSONL to files/results.jsonl. The
 * first line carries run_id so a poller can reject a previous run's file. "done"
 * is held back until the loader has exited, so it is always the final line.
 *
 * A run needs a run_id. Android 17 kills a foreground package on install and
 * relaunches its top Activity without extras; that launch must not run anything,
 * and the real intent may then arrive through onNewIntent.
 *
 * M3-06: the Activity is also the guests' display. Behind the status text a SurfaceView
 * of gfxW x gfxH buffer pixels goes to the graphics backend (libgfxstream_backend.so
 * through libapposgfx.so), which listens on the abstract socket GFX_NAME; the loader is
 * told the name in APPOS_GFX_HOST. readback() is the backend's PixelCopy of that Surface.
 *
 * M4-01: launched from the home screen (MAIN + LAUNCHER, no run_id) the App boots one
 * instance of its own and keeps it: the resident mode. Its display is the reference
 * AVD's, 1080 x 2400 at 420 dpi, and fills the screen; test runs keep 480 x 800 at
 * 240 dpi, which the cases' pixel coordinates are in. The guest's touchscreen and
 * keyboard (/dev/input/event1, event12) are fed from this window: each MotionEvent
 * becomes multi-touch protocol B on virtio_input_multi_touch_1 (positions scaled to
 * its 0..32767 axes), and keys go to qwerty2 as the guest's qwerty.kl names them. A
 * GESTURE connection plays touches and keys through the same handlers (gesture()).
 * The host's Home key never reaches an App: the guest's own navigation does Home.
 * Neither APPOS_HOST_ROOT nor APPOS_TRACE is set for the resident instance.
 *
 * M4-02: the resident instance boots only once the Phantom Process Killer is off
 * (Power.phantomMonitor); while it is on, a guide says how to turn it off, and checks
 * again when the App comes back. A small power button over the display asks for 关机:
 * the machine's power button (an INPUT record for device MACHINE, gfxhost.rs), and the
 * service sets sys.powerctl=shutdown as `adb shell` would; init shuts the guest down and
 * the instance ends. Past SHUTDOWN_WAIT_MS the App ends it itself. However it ended,
 * the App then sweeps what is left (Power.sweep) and offers to boot again. GESTURE op 4
 * presses the same button for a test's instance.
 *
 * M6-12 (docs/12 §9.2-§9.4): see "background" below: the foreground service while the
 * instance runs (InstanceService), what happens when the App comes back, and the child
 * process limit checked again while the guest runs.
 */
public final class Main extends Activity implements SurfaceHolder.Callback {
    private static final String TAG = "M1";
    private static final String DONE = "{\"check\":\"done\"}";
    private static final AtomicBoolean RUNNING = new AtomicBoolean();
    static final String GFX_NAME = "com.jacksonlin.labs.appos.gfx";
    /** Test runs' display, which the cases' pixel coordinates are in. */
    static final int TEST_W = 480, TEST_H = 800, TEST_DENSITY = 240;
    /** The resident instance's: the reference AVD's (dumpsys-display, hw.lcd.*). */
    static final int AVD_W = 1080, AVD_H = 2400, AVD_DENSITY = 420;
    /** Fixed by the first Activity of the process: one backend, one display. */
    private static volatile int gfxW = TEST_W, gfxH = TEST_H, gfxDensity = TEST_DENSITY;
    private static final AtomicBoolean GEOMETRY = new AtomicBoolean();
    private static final AtomicBoolean RESIDENT = new AtomicBoolean();
    private static volatile boolean residentMode;
    private static volatile Main current;
    /** M6-04: a debug build's test intent asked for the outbound gate open (extra outbound_open). */
    private static volatile boolean testOutboundOpen;
    /** The guest's /dev/input/eventN: evdev.rs. */
    static final int EVENT_TOUCH = 1, EVENT_KEYBOARD = 12;
    static final int EV_SYN = 0, EV_KEY = 1, EV_ABS = 3, SYN_REPORT = 0;
    static final int ABS_MT_SLOT = 0x2f, ABS_MT_POSITION_X = 0x35, ABS_MT_POSITION_Y = 0x36,
            ABS_MT_TRACKING_ID = 0x39, ABS_MT_PRESSURE = 0x3a;
    static final int ABS_MAX = 32767, PRESSURE_MAX = 1024, SLOTS = 10;
    private static final CountDownLatch GFX_READY = new CountDownLatch(1);
    private static final AtomicInteger GFX_START = new AtomicInteger(Integer.MIN_VALUE);
    /** M4-02: the machine's power button: an INPUT record of device MACHINE (gfxhost.rs). */
    static final int MACHINE = -1, EV_PWR = 0x16, KEY_POWER = 116, GESTURE_POWER = 4;
    /** init's shutdown gets this long before the App ends the instance itself; the
     * service's own grace (power.rs SHUTDOWN_GRACE, 30 s) runs out first. */
    static final long SHUTDOWN_WAIT_MS = 40000;
    private static volatile Process residentProcess;
    private static final AtomicBoolean POWERING_OFF = new AtomicBoolean();
    private static final AtomicBoolean BOOT_CANCELLED = new AtomicBoolean();
    private static volatile AtomicBoolean residentUserShutdown;
    private static volatile BootStages activeBootStages;
    /** The user chose to boot with the Phantom Process Killer on, for this process
     * (M5-12: set by the wizard's 仍然继续, docs/12 §10.3 ④). */
    static volatile boolean ppkWaived;
    /** The guide or setup page, over the display. */
    private LinearLayout panel;
    private TextView panelText;
    /** M10-05 (docs/design/screens/guest-panel.html): floating panel button & expanded guest panel. */
    private ImageView panelToggle;
    private FrameLayout menu;
    private LinearLayout guestPanelBox;
    private Ui.CardHead guestPanelHead;
    private int guestMenuGen;
    private int guestTopInsetPx;
    /** M10-05 (docs/design/screens/boot-progress.html): 4-stage boot overlay & 300s stalled dialog. */
    private LinearLayout bootOverlay;
    private Ui.Label bootElapsedView;
    private ProgressBar bootProgressBar;
    private Ui.BootStages bootStagesView;
    private LinearLayout bootLogGroup;
    private Ui.Label bootLogView;
    private Ui.Label bootLogToggle;
    private boolean bootLogOpen;
    private Ui.Overlay stalledDialog;
    private Ui.Overlay runErrorDialog;
    private long stalledDialogSeq = -1;
    private static volatile String pendingErrorImageId;
    private static volatile BootStages.Snapshot pendingErrorSnapshot;
    private static volatile String pendingErrorAppVersion;
    private String bootOverlayImageId;
    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private Runnable bootTick;
    private boolean designPreview;
    private boolean resumed;
    private boolean pendingHomeOnResume;
    private OnBackInvokedCallback back;
    /** M5-07: the last instance ended because the service refused the store (StoreVersion);
     * M5-12/M9-05: which image id and store that was, so a new one or another version is not
     * taken for it. */
    private static volatile boolean offStoreMismatch;
    private static volatile String offStoreId;
    private static volatile String offStoreName;
    /** M9-05: target image id for resident boot (intent extra "image", default aosp34-arm64-r04). */
    static final String EXTRA_IMAGE = "image";
    private static final int DIAG_EXPORT = 101;
    private static volatile String selectedImageId = Systems.DEFAULT_ID;
    private static volatile String runningImageId;
    /** M10-05 (D8): next image id to boot right after the currently running instance shuts down. */
    private static volatile String pendingSwitchImageId;
    /** M10-02: elapsedRealtime when the resident instance started (the home screen's 已运行). */
    private static volatile long residentSince;
    /** M10-05: uptime ticks at resident start, for Power.guestRssBytes in guest-panel. */
    private static volatile long residentStartTicks = -1;
    /** M9-05: one-time startup migration from legacy files/guest/ into files/systems/<id>/. */
    private static final AtomicBoolean MIGRATION_STARTED = new AtomicBoolean();
    private static final AtomicBoolean MIGRATION_DONE = new AtomicBoolean();
    private static volatile Migrate.Result migrationResult;
    private static volatile SurfaceView gfxView;
    private static volatile File filesDir;
    /** M5-02: the first Activity's creation, where a launch from the icon starts counting. */
    private static volatile long launchAt;
    private TextView status;

    private static native int gfxStart(Object surface, int width, int height, int density, String name);
    private static native String gfxStatus();
    private static native int gfxSetWindow(Object surface);
    private static native int gfxInput(int[] quads, int n);

    /** M5-09: a resident guest reads the current store, so no install may switch it. */
    static boolean residentRunning() { return RESIDENT.get(); }

    /** M5-10: a debug build's test run is in flight (its guests are outside Exclusive). */
    static boolean harnessRunning() { return RUNNING.get(); }

    /** M5-10: the image page's 开机: boot when this Activity is next resumed. */
    private static volatile boolean bootRequested;
    /** M5-12: a setup page (Wizard.next is not BOOT) or the busy page (a download or an unpack
     * holds Exclusive) is up; the wizard was opened once by itself since the last launch from
     * the icon; the quiet check (a store and no check for this host build) ran once here. */
    private boolean setupShown, setupOpened, busyShown, quietChecked;
    /** M7-06: the first-networking notice is up (Wizard.Screen.NET_NOTICE). */
    private boolean netNoticeShown;
    /** M9-05: this Activity showed the migration panel and is waiting for it to finish. */
    private boolean migratePending;
    /** M10-02 (01-方案 D7): this launch asked for a boot (an intent with EXTRA_IMAGE: the test
     * harness, release-smoke, the home screen's 启动), not a plain launch from the icon, which
     * opens the home screen. The home screen is open over this Activity. */
    private boolean bootWanted, homeShown;
    /** M10-02: this Activity was paused since it opened the home screen (so a resume is a return). */
    private boolean pausedSinceHome;

    /** M10-02: the id of the resident instance, or null when none runs. */
    static String runningId() {
        String id = runningImageId;
        return RESIDENT.get() && Systems.isValidId(id) ? id : null;
    }

    /** M10-02: milliseconds the resident instance has run (0 when none). */
    static long runningForMs() {
        return runningId() == null ? 0 : SystemClock.elapsedRealtime() - residentSince;
    }

    static String activeImageId() {
        String id = runningImageId;
        if (Systems.isValidId(id)) return id;
        id = selectedImageId;
        return Systems.isValidId(id) ? id : Systems.DEFAULT_ID;
    }

    /** M10-02: the home screen's back left the App; this Activity, resumed under it, goes too. */
    private static volatile boolean leaving;

    static void leaveApp() { leaving = true; }

    static void requestBoot() { requestBoot(selectedImageId); }

    static void requestBoot(String imageId) {
        if (Systems.isValidId(imageId)) selectedImageId = imageId;
        pendingSwitchImageId = null;
        bootRequested = true;
    }

    /** M10-05 (01-方案 D8): shut down the running guest, then boot {@code nextImageId}. */
    static void requestSwitchBoot(String nextImageId) {
        if (!Systems.isValidId(nextImageId)) return;
        selectedImageId = nextImageId;
        if (RESIDENT.get()) {
            pendingSwitchImageId = nextImageId;
            bootRequested = false;
            powerOffResident();
        } else {
            pendingSwitchImageId = null;
            bootRequested = true;
        }
    }

    /** M5-14: the image went (删除镜像, 全部清除): on its next resume .Main routes again and
     * opens the wizard by itself, as after a launch from the icon. */
    private static volatile boolean setupRequested;
    /** 设置's data actions (全部清除, 删除镜像): the route again, never a boot (D7): the wizard
     * when the setup is gone, else the home screen. */
    static void requestSetup() {
        setupRequested = true;
    }

    /** M10-02: the home screen gives way to .Main, which routes again (Settings' data actions). */
    static boolean setupPending() { return setupRequested; }

    /** M10-02: a launch intent that asks for a boot of its EXTRA_IMAGE. */
    private static boolean wantsBoot(Intent intent) {
        return bootRequested || (intent != null && intent.hasExtra(EXTRA_IMAGE));
    }

    /** M5-07/M5-12/M9-05: the service refused this store when the last instance ended. */
    static boolean storeRefused(String store) {
        return storeRefused(Systems.DEFAULT_ID, store);
    }

    static boolean storeRefused(String imageId, String store) {
        return offStoreMismatch && store != null && store.equals(offStoreName)
                && (offStoreId == null || offStoreId.equals(imageId));
    }

    static String refusedStoreFor(String imageId) {
        return (offStoreMismatch && offStoreName != null && (offStoreId == null || offStoreId.equals(imageId)))
                ? offStoreName : null;
    }

    /** A store is installed: systems/<id>/store.current names one (CR M5-09-1). */
    static boolean storeInstalled(File files) {
        return storeInstalled(files, Systems.DEFAULT_ID);
    }

    static boolean storeInstalled(File files, String imageId) {
        return Unpack.current(files, imageId) != null;
    }

    /** The home screen's launch: no run_id, so nothing a test asked for. */
    private static boolean fromLauncher(Intent intent) {
        return intent != null && Intent.ACTION_MAIN.equals(intent.getAction())
                && intent.hasCategory(Intent.CATEGORY_LAUNCHER) && (Flavor.RELEASE || intent.getStringExtra("run_id") == null);
    }

    /** M10-06: tap on the background run-error notification (survives App process death). */
    private static boolean isShowError(Intent intent) {
        return intent != null && InstanceService.ACTION_SHOW_ERROR.equals(intent.getAction())
                && (Flavor.RELEASE || intent.getStringExtra("run_id") == null);
    }

    /** M10-06 (PRD F-LIB-07): the three reasons that show the run-error dialog. */
    private static boolean isRunErrorReason(BootStages.Reason reason) {
        return reason == BootStages.Reason.EXITED_EARLY
                || reason == BootStages.Reason.STALLED
                || reason == BootStages.Reason.CRASHED;
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        // Settings 外观: the platform drops an App's own night mode when the App is updated; the
        // choice kept in Settings' prefs is put back each start (.Main handles uiMode itself).
        Appearance.applyTheme(this);
        if (!Flavor.RELEASE && getIntent() != null && getIntent().hasExtra(DesignPreviewActivity.EXTRA_PAGE)) {
            designPreview = true;
            showDesignPreview(getIntent());
            return;
        }
        leaving = false;
        if (launchAt == 0) launchAt = SystemClock.elapsedRealtime();
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        if (GEOMETRY.compareAndSet(false, true) && (fromLauncher(getIntent()) || isShowError(getIntent()))) {
            residentMode = true;
            gfxW = AVD_W;
            gfxH = AVD_H;
            gfxDensity = AVD_DENSITY;
        }
        buildContent();
        filesDir = getFilesDir();
        current = this;
        if (residentMode) fullScreen();
        if (state != null && residentMode && MIGRATION_DONE.get()
                && migrationResult != null && !migrationResult.ok()) {
            showMigrationFailed(migrationResult);
            return;
        }
        start(getIntent());
    }

    /** The display, and over it the test status (test runs) or the resident controls. */
    private void buildContent() {
        FrameLayout root = new FrameLayout(this);
        SurfaceView view = new SurfaceView(this);
        view.getHolder().setFixedSize(gfxW, gfxH);
        view.getHolder().addCallback(this);
        view.setOnTouchListener(new View.OnTouchListener() {
            @Override public boolean onTouch(View v, MotionEvent event) { return touch(v, event); }
        });
        root.addView(view);
        status = new TextView(this);
        status.setPadding(32, 48, 32, 32);
        status.setBackgroundColor(Color.WHITE);
        status.setText("M1 idle: waiting for run_id.");
        if (!residentMode) {
            root.addView(status, new FrameLayout.LayoutParams(
                    FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT));
        } else {
            addResidentControls(root);
            addDevBanner(root);
        }
        setContentView(root);
        gfxView = view;
    }

    /** The resident display fills the screen: no system bars, portrait as the AVD's. */
    private void fullScreen() {
        setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_PORTRAIT);
        getWindow().getAttributes().layoutInDisplayCutoutMode =
                WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS;
        getWindow().setDecorFitsSystemWindows(false);
        WindowInsetsController insets = getWindow().getInsetsController();
        if (insets != null) {
            insets.hide(WindowInsets.Type.systemBars());
            insets.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
        }
        // Back is the guest's: the host's back gesture or key becomes KEY_BACK on qwerty2;
        // with the panel open it closes the panel.
        if (back != null) return;
        back = new OnBackInvokedCallback() {
            @Override public void onBackInvoked() {
                handleResidentBack();
            }
        };
        getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                OnBackInvokedDispatcher.PRIORITY_DEFAULT, back);
    }

    private void handleResidentBack() {
        if (menu != null && menu.getVisibility() == View.VISIBLE) hideMenu();
        else if (bootOverlay != null && bootOverlay.getVisibility() == View.VISIBLE) {
            // During boot, Back does not leak to an unready guest; cancel via boot_cancel.
        } else keyPress(158);
    }

    @SuppressWarnings("deprecation")
    @Override public void onBackPressed() {
        if (designPreview || !residentMode) {
            super.onBackPressed();
            return;
        }
        handleResidentBack();
    }

    @Override public void onWindowFocusChanged(boolean focus) {
        super.onWindowFocusChanged(focus);
        if (designPreview) return;
        if (focus && residentMode) fullScreen();
        // M6-11 (docs/12 §11.1): phone → guest only while the display has focus.
        Clipboard.focus(this, focus && residentMode);
    }

    @Override protected void onDestroy() {
        stopBootTicker();
        dismissStalledDialog();
        dismissRunErrorDialog();
        if (designPreview) {
            super.onDestroy();
            return;
        }
        if (current == this) current = null;
        DevMode.unlisten(devChanged);
        Clipboard.focus(this, false);
        super.onDestroy();
    }

    // --- M6-09: developer mode's notice over the display (docs/12 §12) ---------------------

    private TextView devBanner;
    private final DevMode.Listener devChanged = new DevMode.Listener() {
        @Override public void changed() { showDevBanner(); }
    };

    /** Top left, small, not touchable (touches go on to the guest), while developer mode is on. */
    private void addDevBanner(FrameLayout root) {
        devBanner = new TextView(this);
        devBanner.setId(R.id.devmode_banner);
        devBanner.setTextSize(12);
        devBanner.setTextColor(Color.WHITE);
        GradientDrawable face = new GradientDrawable();
        face.setColor(0xccb00020);
        face.setCornerRadius(Ui.dp(this, 12));
        devBanner.setBackground(face);
        int pad = Ui.dp(this, 8);
        devBanner.setPadding(pad + pad / 2, pad / 2, pad + pad / 2, pad / 2);
        FrameLayout.LayoutParams at = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.TOP | Gravity.START);
        int edge = Ui.dp(this, 12);
        at.setMargins(edge, edge + Ui.dp(this, 8), edge, 0);
        root.addView(devBanner, at);
        DevMode.listen(devChanged);
        showDevBanner();
    }

    private void showDevBanner() {
        if (devBanner == null) return;
        int port = DevMode.port();
        if (port > 0) devBanner.setText(getString(R.string.devmode_banner, port));
        devBanner.setVisibility(port > 0 ? View.VISIBLE : View.GONE);
    }

    /** M5-12: back from the wizard or the image pages, or their 开机: the route is taken
     * again (Wizard.next), so the boot goes on once nothing stands before it. */
    @Override protected void onResume() {
        super.onResume();
        if (designPreview) return;
        resumed = true;
        // M8-02 (docs/12 §11.4): the guest gets the phone's accelerometer only while in front.
        if (residentMode) Sensors.front(true);
        if (leaving && !bootRequested && pendingSwitchImageId == null) {
            leaving = false;
            finish();
            return;
        }
        leaving = false;
        boolean requested = bootRequested;
        bootRequested = false;
        if (residentMode && RESIDENT.get()) {
            if (consumePendingRunError()) return;
            if (runErrorDialog != null && runErrorDialog.dialog.isShowing()) return;
            phantomWhileRunning();
            syncRunningUi();
            return;
        }
        if (!residentMode) return;
        if (!MIGRATION_DONE.get()) return;
        if (migrationResult != null && !migrationResult.ok()) {
            migratePending = false;
            showMigrationFailed(migrationResult);
            return;
        }
        if (migratePending) {
            migratePending = false;
            afterMigration();
            return;
        }
        if (pendingSwitchImageId != null) {
            selectedImageId = pendingSwitchImageId;
            pendingSwitchImageId = null;
            bootWanted = true;
            bootResident();
            return;
        }
        if (consumePendingRunError()) return;
        if (runErrorDialog != null && runErrorDialog.dialog.isShowing()) return;
        if (requested) bootWanted = true;
        boolean setup = setupRequested;
        if (setup) bootWanted = false;
        boolean goHome = pendingHomeOnResume;
        pendingHomeOnResume = false;
        // The first resume after opening the home screen is this Activity's own, under it: no new route.
        if (homeShown && !pausedSinceHome && !requested && !setup && !goHome) return;
        if (setupShown || busyShown || netNoticeShown || homeShown || requested || setup || goHome) {
            if (bootWanted) bootResident(); else routeHome();
        }
    }

    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        if (!designPreview) Diagnostics.onResult(this, DIAG_EXPORT, code, result, data);
    }

    @Override protected void onPause() {
        stopBootTicker();
        if (designPreview) {
            super.onPause();
            return;
        }
        resumed = false;
        pausedSinceHome = true;
        if (residentMode) Sensors.front(false);
        super.onPause();
    }

    /** M8-02: the Activity's geometry for m8_02_accel (Sensors.testHook): what it asked for, the
     * display's rotation, and the display Surface's size — the guest's rotation changes none. */
    static String geometry() {
        Main m = current;
        SurfaceView view = gfxView;
        if (m == null || view == null) return "{\"error\":\"no activity\"}";
        android.graphics.Rect frame = view.getHolder().getSurfaceFrame();
        android.view.Display d = m.getDisplay();
        return "{\"requested\":" + m.getRequestedOrientation() + ",\"rotation\":" + (d == null ? -1 : d.getRotation())
                + ",\"surface\":\"" + frame.width() + "x" + frame.height() + "\",\"view\":\""
                + view.getWidth() + "x" + view.getHeight() + "\"}";
    }

    // -- M4-02: power ----------------------------------------------------------------------

    private void addResidentControls(FrameLayout root) {
        guestTopInsetPx = Ui.dp(this, Tokens.SIZE_BAR_STATUS);

        // M10-05 (docs/design/screens/guest-panel.html): scrim + top-anchored guest panel.
        menu = new FrameLayout(this);
        menu.setBackgroundColor(getColor(R.color.color_scrim));
        menu.setClickable(true);
        menu.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { hideMenu(); }
        });
        guestPanelBox = Ui.guestPanel(this);
        guestPanelBox.setId(R.id.guest_panel);
        guestPanelBox.setClickable(true);
        FrameLayout.LayoutParams cardAt = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.TOP);
        int edge = Ui.dp(this, Tokens.SPACE_3);
        cardAt.setMargins(edge, guestTopInsetPx + edge + Ui.dp(this, Tokens.SIZE_TOUCH + Tokens.SPACE_2), edge, 0);
        menu.addView(guestPanelBox, cardAt);
        root.addView(menu, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        menu.setVisibility(View.GONE);

        // Floating 48dp round panel toggle, stays above the scrim so tapping again closes the panel.
        panelToggle = Ui.panelButton(root, getString(R.string.panel_button), new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (menu != null && menu.getVisibility() == View.VISIBLE) hideMenu();
                else showMenu();
            }
        });
        panelToggle.setId(R.id.guest_panel_toggle);
        FrameLayout.LayoutParams at = new FrameLayout.LayoutParams(
                Ui.dp(this, Tokens.SIZE_TOUCH), Ui.dp(this, Tokens.SIZE_TOUCH), Gravity.TOP | Gravity.END);
        at.setMargins(0, guestTopInsetPx + edge, edge, 0);
        panelToggle.setLayoutParams(at);
        panelToggle.setVisibility(View.GONE);

        // M10-05 (docs/design/screens/boot-progress.html): 4-stage boot overlay over the SurfaceView.
        bootOverlay = new LinearLayout(this);
        bootOverlay.setOrientation(LinearLayout.VERTICAL);
        bootOverlay.setBackgroundColor(getColor(R.color.color_bg));
        bootOverlay.setClickable(true);
        bootOverlay.setPadding(0, guestTopInsetPx, 0, Ui.dp(this, Tokens.SIZE_BAR_NAV));
        root.addView(bootOverlay, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        bootOverlay.setVisibility(View.GONE);

        root.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
            @Override public WindowInsets onApplyWindowInsets(View v, WindowInsets insets) {
                android.graphics.Insets bars = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                int top = Math.max(bars.top, Ui.dp(Main.this, Tokens.SIZE_BAR_STATUS));
                int bottom = Math.max(bars.bottom, Ui.dp(Main.this, Tokens.SIZE_BAR_NAV));
                guestTopInsetPx = top;
                updateGuestPanelInsets(top, bottom);
                return insets;
            }
        });

        panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setBackgroundColor(getColor(R.color.color_bg));
        int pSide = Ui.dp(this, Tokens.SPACE_4);
        int pTop = Ui.dp(this, Tokens.SPACE_8);
        panel.setPadding(pSide, pTop, pSide, pSide);
        panelText = new TextView(this);
        panelText.setTextSize(Tokens.FONT_SIZE_MD);
        panelText.setTextIsSelectable(true);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(panelText);
        panel.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        root.addView(panel, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        panel.setVisibility(View.GONE);
    }

    private void updateGuestPanelInsets(int topPx, int bottomPx) {
        int edge = Ui.dp(this, Tokens.SPACE_3);
        if (panelToggle != null && panelToggle.getLayoutParams() instanceof FrameLayout.LayoutParams) {
            FrameLayout.LayoutParams bp = (FrameLayout.LayoutParams) panelToggle.getLayoutParams();
            bp.setMargins(0, topPx + edge, edge, 0);
            panelToggle.setLayoutParams(bp);
        }
        if (guestPanelBox != null && guestPanelBox.getLayoutParams() instanceof FrameLayout.LayoutParams) {
            FrameLayout.LayoutParams pp = (FrameLayout.LayoutParams) guestPanelBox.getLayoutParams();
            pp.setMargins(edge, topPx + edge + Ui.dp(this, Tokens.SIZE_TOUCH + Tokens.SPACE_2), edge, 0);
            guestPanelBox.setLayoutParams(pp);
        }
        if (bootOverlay != null) {
            bootOverlay.setPadding(0, topPx, 0, bottomPx);
        }
    }

    private Catalog.Entry entryFor(String id) {
        try {
            Catalog c = Unpack.loadCatalog(this);
            Catalog.Entry e = c.get(id);
            return e != null ? e : c.byDefault();
        } catch (Exception ignored) {
            return null;
        }
    }

    private static int tierOf(Catalog.Entry e) {
        if (e == null || e.status == Catalog.Status.UNTESTED) return Ui.UNTESTED;
        return e.status == Catalog.Status.VERIFIED ? Ui.VERIFIED : Ui.WIP;
    }

    private String tierLabel(Catalog.Entry e) {
        if (e == null || e.status == Catalog.Status.UNTESTED) return getString(R.string.home_tier_untested);
        return getString(e.status == Catalog.Status.VERIFIED ? R.string.home_tier_verified : R.string.home_tier_wip);
    }

    private String formatUptime(long ms) {
        long min = ms / 60000L;
        if (min < 1) return getString(R.string.home_uptime_new);
        return min < 60 ? getString(R.string.home_uptime_minutes, min)
                : getString(R.string.home_uptime_hours, min / 60, min % 60);
    }

    private String formatElapsed(long ms) {
        long totalSec = Math.max(0L, ms / 1000L);
        if (totalSec < 60L) return getString(R.string.boot_elapsed_sec, totalSec);
        return getString(R.string.boot_elapsed_min, totalSec / 60L, totalSec % 60L);
    }

    private String formatShortTime(long ms) {
        long totalSec = Math.max(0L, ms / 1000L);
        if (totalSec < 60L) return getString(R.string.boot_time_sec, totalSec);
        return getString(R.string.boot_time_min, totalSec / 60L, totalSec % 60L);
    }

    private void populateGuestPanel(Catalog.Entry e, String statusLine, final boolean preview) {
        guestPanelBox.removeAllViews();
        String release = e != null ? e.release : "14";
        int tier = tierOf(e);
        String versionTitle = getString(R.string.home_android, release);
        guestPanelHead = Ui.cardHead(guestPanelBox, Ui.tile(this, null, tier, release, Ui.TILE_MD),
                getString(R.string.guest_panel_title, versionTitle), -1, null, statusLine);

        LinearLayout row = Ui.buttonRow(guestPanelBox);
        Ui.Label homeBtn = Ui.large(Ui.withIcon(Ui.rowButton(row, Ui.BTN_TONAL, getString(R.string.panel_home),
                new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (preview) return;
                        hideMenu();
                        openPage(HomeActivity.class);
                    }
                }), R.drawable.ic_home), Ui.BTN_TONAL);
        homeBtn.setId(R.id.guest_home);
        Ui.Label shutBtn = Ui.large(Ui.withIcon(Ui.rowButton(row, Ui.BTN_DANGER_TONAL, getString(R.string.power_shutdown),
                new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (preview) return;
                        hideMenu();
                        confirmPowerOff();
                    }
                }), R.drawable.ic_power), Ui.BTN_DANGER_TONAL);
        shutBtn.setId(R.id.guest_shutdown);

        Ui.footnote(guestPanelBox, getString(R.string.guest_panel_note, versionTitle));

        Ui.ToolRow tools = Ui.toolRow(guestPanelBox);
        tools.addTool(R.drawable.ic_install, getString(R.string.guest_tool_install), new View.OnClickListener() {
            @Override public void onClick(View v) { if (!preview) { hideMenu(); openPage(InstallActivity.class); } }
        }).setId(R.id.guest_tool_install);
        tools.addTool(R.drawable.ic_import, getString(R.string.guest_tool_import), new View.OnClickListener() {
            @Override public void onClick(View v) { if (!preview) { hideMenu(); openPage(FilesActivity.class); } }
        }).setId(R.id.guest_tool_import);
        tools.addTool(R.drawable.ic_clipboard, getString(R.string.guest_tool_clipboard), new View.OnClickListener() {
            @Override public void onClick(View v) { if (!preview) { hideMenu(); openPage(SettingsActivity.class); } }
        }).setId(R.id.guest_tool_clipboard);
        tools.addTool(R.drawable.ic_tune, getString(R.string.guest_tool_settings), new View.OnClickListener() {
            @Override public void onClick(View v) { if (!preview) { hideMenu(); openPage(SettingsActivity.class); } }
        }).setId(R.id.guest_tool_settings);
    }

    private void showMenu() {
        if (POWERING_OFF.get() || menu == null) return;
        Catalog.Entry e = entryFor(activeImageId());
        final String uptimeText = getString(R.string.guest_panel_uptime, formatUptime(runningForMs()));
        populateGuestPanel(e, uptimeText, false);
        menu.setVisibility(View.VISIBLE);
        if (panelToggle != null) panelToggle.bringToFront();
        final int gen = ++guestMenuGen;
        final long ticks = residentStartTicks;
        new Thread(new Runnable() {
            @Override public void run() {
                final long rss = Power.guestRssBytes(ticks);
                if (rss <= 0) return;
                uiHandler.post(new Runnable() {
                    @Override public void run() {
                        if (gen != guestMenuGen || menu == null || menu.getVisibility() != View.VISIBLE
                                || guestPanelHead == null || isDestroyed()) return;
                        guestPanelHead.setStatus(getString(R.string.guest_panel_status_mem,
                                uptimeText, HomeActivity.size(rss)));
                    }
                });
            }
        }, "appos-panel-rss").start();
    }

    private void hideMenu() {
        guestMenuGen++;
        if (menu != null) menu.setVisibility(View.GONE);
    }

    // ---------- M10-05: 4-stage boot overlay & stalled dialog (boot-progress.html) ----------

    private void buildBootOverlay(Catalog.Entry e, final boolean preview, String sampleElapsed,
            int initialStageIdx, boolean stalledSample, String sampleStalledNote, List<String> sampleLogLines) {
        bootOverlay.removeAllViews();
        bootOverlayImageId = e != null ? e.id : Systems.DEFAULT_ID;
        String release = e != null ? e.release : "14";
        int tier = tierOf(e);
        String versionTitle = getString(R.string.home_android, release);

        LinearLayout head = Ui.hbox(this, Tokens.SPACE_4);
        head.setPadding(Ui.dp(this, Tokens.SPACE_4), Ui.dp(this, Tokens.SPACE_6),
                Ui.dp(this, Tokens.SPACE_4), Ui.dp(this, Tokens.SPACE_2));
        Ui.tile(this, head, tier, release, Ui.TILE_LG);
        LinearLayout titles = Ui.vbox(this, Tokens.SPACE_1);
        titles.addView(Ui.label(this, getString(R.string.boot_title, versionTitle),
                Ui.XL, Ui.W700, R.color.color_text), Ui.wide());
        LinearLayout meta = Ui.hbox(this, Tokens.SPACE_2);
        Ui.tag(meta, tier, tierLabel(e));
        bootElapsedView = Ui.label(this, sampleElapsed != null ? sampleElapsed : formatElapsed(0),
                Ui.SM, Ui.W400, R.color.color_text_muted).num();
        meta.addView(bootElapsedView, Ui.wrap());
        titles.addView(meta, Ui.wide());
        head.addView(titles, Ui.fill());
        bootOverlay.addView(head, Ui.wide());

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        LinearLayout content = Ui.vbox(this, Tokens.SPACE_6);
        content.setPadding(Ui.dp(this, Tokens.SPACE_4), Ui.dp(this, Tokens.SPACE_2),
                Ui.dp(this, Tokens.SPACE_4), Ui.dp(this, Tokens.SPACE_6));
        LinearLayout stageCard = Ui.card(content);
        bootProgressBar = Ui.progress(stageCard);
        Ui.setProgress(bootProgressBar, bootStageFraction(initialStageIdx));
        Ui.setProgressState(bootProgressBar, stalledSample ? Ui.PROGRESS_PAUSED : Ui.PROGRESS_ACTIVE);
        bootStagesView = Ui.bootStages(stageCard, new CharSequence[] {
            getString(R.string.boot_stage_1_title),
            getString(R.string.boot_stage_2_title),
            getString(R.string.boot_stage_3_title),
            getString(R.string.boot_stage_4_title)
        }, new CharSequence[] {
            getString(R.string.boot_stage_1_note),
            getString(R.string.boot_stage_2_note),
            getString(R.string.boot_stage_3_note),
            getString(R.string.boot_stage_4_note)
        });
        bootStagesView.view.setId(R.id.boot_stages);
        if (stalledSample) {
            bootStagesView.setStalled(initialStageIdx, sampleStalledNote);
        } else {
            bootStagesView.setStage(initialStageIdx);
        }

        bootLogGroup = Ui.group(content, getString(R.string.boot_log_title), getString(R.string.boot_log_meta));
        bootLogView = Ui.bootLog(bootLogGroup, BootStages.RECENT_LINES);
        bootLogView.setId(R.id.boot_log);
        bootLogGroup.setVisibility(bootLogOpen ? View.VISIBLE : View.GONE);
        if (sampleLogLines != null) {
            bootLogView.setText(joinLines(sampleLogLines));
        } else {
            bootLogView.setText(getString(R.string.boot_log_empty));
        }
        scroll.addView(content, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        bootOverlay.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        LinearLayout foot = Ui.vbox(this, Tokens.SPACE_3);
        foot.setPadding(Ui.dp(this, Tokens.SPACE_4), 0,
                Ui.dp(this, Tokens.SPACE_4), Ui.dp(this, Tokens.SPACE_4));
        LinearLayout btnRow = Ui.buttonRow(foot);
        bootLogToggle = Ui.withIcon(Ui.rowButton(btnRow, Ui.BTN_SECONDARY,
                getString(bootLogOpen ? R.string.boot_log_hide : R.string.boot_log_show),
                new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (preview) return;
                        bootLogOpen = !bootLogOpen;
                        bootLogGroup.setVisibility(bootLogOpen ? View.VISIBLE : View.GONE);
                        bootLogToggle.setText(getString(bootLogOpen ? R.string.boot_log_hide : R.string.boot_log_show));
                        Ui.withIcon(bootLogToggle, R.drawable.ic_terminal);
                        if (bootLogOpen) refreshBootOverlay();
                    }
                }), R.drawable.ic_terminal);
        bootLogToggle.setId(R.id.boot_log_toggle);
        Ui.rowButton(btnRow, Ui.BTN_DANGER, getString(R.string.boot_cancel), new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (preview) return;
                powerOff();
            }
        }).setId(R.id.boot_cancel);
        Ui.footnote(foot, getString(R.string.boot_footnote));
        bootOverlay.addView(foot, Ui.wide());
    }

    private static double bootStageFraction(int idx) {
        if (idx <= 0) return 0.15;
        if (idx == 1) return 0.38;
        if (idx == 2) return 0.62;
        return 1.0;
    }

    private static int stageIndex(BootStages.Stage stage) {
        if (stage == null) return 0;
        switch (stage) {
            case STARTING_INIT: return 1;
            case STARTING_SERVICES: return 2;
            case BOOT_COMPLETED: return 3;
            default: return 0;
        }
    }

    private String stageTitle(int idx) {
        switch (idx) {
            case 1: return getString(R.string.boot_stage_2_title);
            case 2: return getString(R.string.boot_stage_3_title);
            case 3: return getString(R.string.boot_stage_4_title);
            default: return getString(R.string.boot_stage_1_title);
        }
    }

    private static String joinLines(List<String> lines) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < lines.size(); i++) {
            if (i > 0) sb.append('\n');
            sb.append(lines.get(i));
        }
        return sb.toString();
    }

    private void showBootOverlay(String imageId) {
        if (bootOverlay == null) return;
        Catalog.Entry e = entryFor(imageId);
        bootLogOpen = false;
        stalledDialogSeq = -1;
        dismissStalledDialog();
        buildBootOverlay(e, false, formatElapsed(0), 0, false, null, null);
        bootOverlay.setVisibility(View.VISIBLE);
        if (panelToggle != null) panelToggle.setVisibility(View.GONE);
        hideMenu();
        startBootTicker();
    }

    private void hideBootOverlay() {
        stopBootTicker();
        dismissStalledDialog();
        if (bootOverlay != null) bootOverlay.setVisibility(View.GONE);
    }

    private void startBootTicker() {
        stopBootTicker();
        bootTick = new Runnable() {
            @Override public void run() {
                if (isFinishing() || isDestroyed()) return;
                refreshBootOverlay();
                if (bootOverlay != null && bootOverlay.getVisibility() == View.VISIBLE) {
                    uiHandler.postDelayed(this, 1000L);
                }
            }
        };
        uiHandler.postDelayed(bootTick, 1000L);
    }

    private void stopBootTicker() {
        if (bootTick != null) {
            uiHandler.removeCallbacks(bootTick);
            bootTick = null;
        }
    }

    private void syncRunningUi() {
        if (isFinishing() || isDestroyed() || !RESIDENT.get()) return;
        BootStages s = activeBootStages;
        if (s == null) return;
        BootStages.Snapshot snap = s.snapshot();
        if (snap.reason == BootStages.Reason.CRASHED) {
            hideBootOverlay();
            hideMenu();
            if (panelToggle != null) panelToggle.setVisibility(View.GONE);
            return;
        }
        if (snap.bootCompleted) {
            hideBootOverlay();
            if (panelToggle != null && !POWERING_OFF.get()) panelToggle.setVisibility(View.VISIBLE);
            return;
        }
        if (bootOverlay != null) {
            String curId = activeImageId();
            if (bootOverlay.getVisibility() != View.VISIBLE || !curId.equals(bootOverlayImageId)) {
                showBootOverlay(curId);
            } else if (bootTick == null) {
                startBootTicker();
            }
            refreshBootOverlay();
        }
    }

    private void refreshBootOverlay() {
        if (bootOverlay == null || bootOverlay.getVisibility() != View.VISIBLE) return;
        BootStages s = activeBootStages;
        if (s == null) return;
        BootStages.Snapshot snap = s.snapshot();
        if (snap.bootCompleted) {
            hideBootOverlay();
            if (panelToggle != null && !POWERING_OFF.get()) panelToggle.setVisibility(View.VISIBLE);
            return;
        }
        long elapsedMs = snap.started ? Math.max(0L, SystemClock.elapsedRealtime() - snap.startedAtMs) : snap.elapsedMs;
        if (bootElapsedView != null) bootElapsedView.setText(formatElapsed(elapsedMs));
        int idx = stageIndex(snap.stage);
        if (bootProgressBar != null) {
            Ui.setProgress(bootProgressBar, bootStageFraction(idx));
            Ui.setProgressState(bootProgressBar, snap.stalled ? Ui.PROGRESS_PAUSED : Ui.PROGRESS_ACTIVE);
        }
        if (bootStagesView != null) {
            if (snap.stalled) {
                long stalledAtMs = Math.max(0L, snap.stageChangedAtMs - snap.startedAtMs);
                bootStagesView.setStalled(idx, getString(R.string.boot_stage_stalled_note, formatShortTime(stalledAtMs)));
            } else {
                bootStagesView.setStage(idx);
            }
        }
        if (bootLogOpen && bootLogView != null) {
            List<String> lines = s.recentLines();
            bootLogView.setText(lines.isEmpty() ? getString(R.string.boot_log_empty) : joinLines(lines));
        }
        if (!snap.stalled) {
            dismissStalledDialog();
        } else if (stalledDialogSeq != snap.sequence && !POWERING_OFF.get()) {
            stalledDialogSeq = snap.sequence;
            showStalledDialog(entryFor(activeImageId()), idx, false);
        }
    }

    private Ui.Overlay showStalledDialog(Catalog.Entry e, int stageIdx, final boolean preview) {
        dismissStalledDialog();
        String release = e != null ? e.release : "15";
        String versionTitle = getString(R.string.home_android, release);
        boolean verified = e != null && e.status == Catalog.Status.VERIFIED;
        Ui.DialogBox dlg = Ui.dialog(this, Ui.WIP, R.drawable.ic_clock, getString(R.string.boot_stalled_title));
        dlg.view.setId(R.id.boot_stalled);
        dlg.addBody(getString(verified ? R.string.boot_stalled_body_verified : R.string.boot_stalled_body_unverified,
                versionTitle, stageTitle(stageIdx)));
        dlg.addBody(getString(verified ? R.string.boot_stalled_body_verified_2 : R.string.boot_stalled_body_unverified_2));
        Ui.Label[] acts = dlg.stackActions(
                Ui.BTN_SECONDARY, getString(R.string.boot_keep_waiting), new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (preview) return;
                        dismissStalledDialog();
                        BootStages s = activeBootStages;
                        if (s != null) s.keepWaiting(SystemClock.elapsedRealtime());
                        refreshBootOverlay();
                    }
                },
                Ui.BTN_SECONDARY, getString(R.string.boot_stop_and_explain), new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (preview) return;
                        dismissStalledDialog();
                        BootStages s = activeBootStages;
                        if (s != null && !s.confirmStalledShutdown(SystemClock.elapsedRealtime())) {
                            // Progress resumed before tap took effect; do not shut down a recovering boot.
                            refreshBootOverlay();
                            return;
                        }
                        powerOff();
                    }
                },
                null, null, null, null);
        acts[0].setId(R.id.boot_keep_waiting);
        acts[1].setId(R.id.boot_stop_and_explain);
        stalledDialog = dlg.show(this);
        if (!preview) {
            stalledDialog.dialog.setCancelable(false);
            stalledDialog.dialog.setCanceledOnTouchOutside(false);
            stalledDialog.root.setOnClickListener(null);
        }
        return stalledDialog;
    }

    private void dismissStalledDialog() {
        if (stalledDialog != null && stalledDialog.dialog.isShowing()) stalledDialog.dialog.dismiss();
        stalledDialog = null;
    }

    private void dismissRunErrorDialog() {
        if (runErrorDialog != null && runErrorDialog.dialog.isShowing()) runErrorDialog.dialog.dismiss();
        runErrorDialog = null;
    }

    private boolean consumePendingRunError() {
        String errId = pendingErrorImageId;
        BootStages.Snapshot errSnap = pendingErrorSnapshot;
        String errAppVer = pendingErrorAppVersion;
        if (errId == null || errSnap == null) return false;
        pendingErrorImageId = null;
        pendingErrorSnapshot = null;
        pendingErrorAppVersion = null;
        showPendingRunError(errId, errSnap, errAppVer);
        return true;
    }

    private void showPendingRunError(final String imageId, final BootStages.Snapshot snap, String appVersion) {
        InstanceService.clearErrorNotification(this);
        dismissRunErrorDialog();
        hideBootOverlay();
        hideMenu();
        dismissStalledDialog();
        if (panelToggle != null) panelToggle.setVisibility(View.GONE);
        Catalog.Entry e = entryFor(imageId);
        runErrorDialog = showRunErrorDialog(this, e, snap, appVersion, false, false,
                new Runnable() {
                    @Override public void run() {
                        startActivity(ContributeActivity.open(Main.this, imageId));
                    }
                },
                new Runnable() {
                    @Override public void run() {
                        Diagnostics.offer(Main.this, DIAG_EXPORT, imageId);
                    }
                },
                new Runnable() {
                    @Override public void run() {
                        dismissRunErrorDialog();
                        if (RESIDENT.get()) {
                            // Crashed instance is still winding down: queue immediate restart once it exits.
                            pendingSwitchImageId = imageId;
                            powerOff();
                            return;
                        }
                        selectedImageId = imageId;
                        bootWanted = true;
                        bootResident();
                    }
                },
                new Runnable() {
                    @Override public void run() {
                        dismissRunErrorDialog();
                        bootWanted = false;
                        openHome();
                    }
                });
        if (runErrorDialog != null) {
            runErrorDialog.dialog.setOnCancelListener(new DialogInterface.OnCancelListener() {
                @Override public void onCancel(DialogInterface dialog) {
                    runErrorDialog = null;
                    bootWanted = false;
                    if (resumed) openHome();
                }
            });
        }
    }

    /** M10-06 (docs/design/screens/run-error.html): shared run-error dialog builder for .Main & debug preview. */
    static Ui.Overlay showRunErrorDialog(Activity host, Catalog.Entry entry, BootStages.Snapshot snap,
            boolean openDetails, final boolean preview,
            final Runnable onContribute, final Runnable onExport,
            final Runnable onRetry, final Runnable onHome) {
        return showRunErrorDialog(host, entry, snap, null, openDetails, preview,
                onContribute, onExport, onRetry, onHome);
    }

    static Ui.Overlay showRunErrorDialog(Activity host, Catalog.Entry entry, BootStages.Snapshot snap,
            String recordedAppVersion, boolean openDetails, final boolean preview,
            final Runnable onContribute, final Runnable onExport,
            final Runnable onRetry, final Runnable onHome) {
        String release = entry != null ? entry.release : "14";
        String imageId = entry != null ? entry.id : Systems.DEFAULT_ID;
        boolean verified = entry != null && entry.status == Catalog.Status.VERIFIED;
        int tier = tierOf(entry);
        String tierLabel = host.getString(tier == Ui.VERIFIED ? R.string.home_tier_verified
                : tier == Ui.WIP ? R.string.home_tier_wip : R.string.home_tier_untested);
        String versionTitle = host.getString(R.string.home_android, release);

        Ui.DialogBox dlg = Ui.dialog(host, Ui.WIP, verified ? R.drawable.ic_error : R.drawable.ic_wrench,
                host.getString(verified ? R.string.run_error_title_verified : R.string.run_error_title_unverified))
                .scrollable();
        dlg.view.setId(R.id.run_error_dialog);
        dlg.setHeadTag(tier, host.getString(R.string.run_error_tag, versionTitle, tierLabel));

        BootStages.Reason reason = snap != null && snap.reason != null ? snap.reason : BootStages.Reason.EXITED_EARLY;
        boolean bootCompleted = snap != null && snap.bootCompleted;
        int stageIdx = stageIndex(snap != null ? snap.stage : BootStages.Stage.NONE);
        String stageName = stageTitleOf(host, stageIdx);
        String uptimeStr = formatUptimeOf(host, snap != null ? snap.elapsedMs : 0L);
        dlg.addBody(errorBodyOf(host, verified, reason, bootCompleted, versionTitle, stageName, uptimeStr));

        Ui.Details details = Ui.details(dlg.view, host.getString(R.string.run_error_details_summary));
        details.view.setId(R.id.run_error_details);
        Ui.InfoTable facts = Ui.infoTable(details.body, true).small();
        String stageDetail = (bootCompleted && reason == BootStages.Reason.CRASHED)
                ? host.getString(R.string.run_error_stage_running, uptimeStr)
                : host.getString(R.string.run_error_stage_step, stageIdx + 1, stageDetailNameOf(host, stageIdx));
        facts.addRow(host.getString(R.string.run_error_fact_stage), stageDetail);
        facts.addRow(host.getString(R.string.run_error_fact_reason), reasonTextOf(host, reason, bootCompleted));
        facts.addRow(host.getString(R.string.run_error_fact_code), reason.code, true);
        String appVer = preview ? "[版本号]"
                : (recordedAppVersion != null && !recordedAppVersion.isEmpty() && !"unknown".equals(recordedAppVersion)
                        ? recordedAppVersion : Smoke.appVersion(host));
        facts.addRow(host.getString(R.string.run_error_fact_image),
                host.getString(R.string.run_error_image_value, imageId, appVer));
        if (openDetails) details.setOpen(true);

        if (!verified) {
            Ui.callout(dlg.view, host.getString(R.string.run_error_invite_title, versionTitle),
                    host.getString(R.string.run_error_invite_body)).setId(R.id.run_error_invite);
        }

        Ui.Label[] actions = dlg.stackActions(
                Ui.BTN_PRIMARY,
                host.getString(verified ? R.string.run_error_report : R.string.run_error_contribute),
                new View.OnClickListener() {
                    @Override public void onClick(View v) { if (!preview && onContribute != null) onContribute.run(); }
                },
                Ui.BTN_SECONDARY,
                host.getString(R.string.run_error_export),
                new View.OnClickListener() {
                    @Override public void onClick(View v) { if (!preview && onExport != null) onExport.run(); }
                },
                host.getString(R.string.run_error_retry),
                new View.OnClickListener() {
                    @Override public void onClick(View v) { if (!preview && onRetry != null) onRetry.run(); }
                },
                host.getString(R.string.run_error_home),
                new View.OnClickListener() {
                    @Override public void onClick(View v) { if (!preview && onHome != null) onHome.run(); }
                });
        actions[0].setId(verified ? R.id.run_error_report : R.id.run_error_contribute);
        Ui.withIcon(actions[1], R.drawable.ic_export).setId(R.id.run_error_export);
        actions[2].setId(R.id.run_error_retry);
        actions[3].setId(R.id.run_error_home);
        return dlg.show(host);
    }

    private static String stageTitleOf(Activity host, int idx) {
        switch (idx) {
            case 1: return host.getString(R.string.boot_stage_2_title);
            case 2: return host.getString(R.string.boot_stage_3_title);
            case 3: return host.getString(R.string.boot_stage_4_title);
            default: return host.getString(R.string.boot_stage_1_title);
        }
    }

    private static String stageDetailNameOf(Activity host, int idx) {
        String title = stageTitleOf(host, idx);
        return idx == 2 ? title + "（system_server）" : title;
    }

    private static String formatUptimeOf(Activity host, long ms) {
        long min = ms / 60000L;
        if (min < 1) return host.getString(R.string.home_uptime_new);
        return min < 60 ? host.getString(R.string.home_uptime_minutes, min)
                : host.getString(R.string.home_uptime_hours, min / 60, min % 60);
    }

    private static String errorBodyOf(Activity host, boolean verified, BootStages.Reason reason,
            boolean bootCompleted, String versionTitle, String stageName, String uptimeStr) {
        switch (reason) {
            case STALLED:
                return host.getString(verified ? R.string.run_error_body_verified_stalled
                        : R.string.run_error_body_unverified_stalled, versionTitle, stageName);
            case CRASHED:
                if (!bootCompleted) {
                    return host.getString(verified ? R.string.run_error_body_verified_boot_crashed
                            : R.string.run_error_body_unverified_boot_crashed, versionTitle, stageName);
                }
                return host.getString(verified ? R.string.run_error_body_verified_crashed
                        : R.string.run_error_body_unverified_crashed, versionTitle, uptimeStr);
            case STORE_MISMATCH:
                return host.getString(verified ? R.string.run_error_body_verified_mismatch
                        : R.string.run_error_body_unverified_mismatch, versionTitle);
            default:
                return host.getString(verified ? R.string.run_error_body_verified_exited
                        : R.string.run_error_body_unverified_exited, versionTitle, stageName);
        }
    }

    private static String reasonTextOf(Activity host, BootStages.Reason reason, boolean bootCompleted) {
        switch (reason) {
            case STALLED: return host.getString(R.string.run_error_reason_stalled);
            case CRASHED: return host.getString(bootCompleted
                    ? R.string.run_error_reason_crashed : R.string.run_error_reason_boot_crashed);
            case STORE_MISMATCH: return host.getString(R.string.run_error_reason_store_mismatch);
            case UNPACK_UNSUPPORTED: return host.getString(R.string.run_error_reason_unpack_unsupported);
            default: return host.getString(R.string.run_error_reason_exited_early);
        }
    }

    /** M10-05: debug-only preview for boot-progress (default/log/stalled) and guest-panel. */
    private void showDesignPreview(Intent intent) {
        String theme = intent.getStringExtra(DesignPreviewActivity.EXTRA_THEME);
        if (theme != null) DesignPreviewActivity.applyTheme(this, theme);
        String page = intent.getStringExtra(DesignPreviewActivity.EXTRA_PAGE);
        String state = intent.getStringExtra(DesignPreviewActivity.EXTRA_STATE);
        final String dump = intent.getStringExtra(DesignPreviewActivity.EXTRA_DUMP);
        if ("guest-panel".equals(page)) {
            FrameLayout root = new FrameLayout(this);
            root.setBackgroundColor(getColor(R.color.color_code_bg));
            menu = new FrameLayout(this);
            menu.setBackgroundColor(getColor(R.color.color_scrim));
            guestPanelBox = Ui.guestPanel(this);
            guestPanelBox.setId(R.id.guest_panel);
            Catalog.Entry a14 = entryFor(Systems.DEFAULT_ID);
            populateGuestPanel(a14, getString(R.string.guest_panel_status_mem,
                    getString(R.string.guest_panel_uptime, getString(R.string.home_uptime_minutes, 12L)), "1.4 GB"), true);
            int edge = Ui.dp(this, Tokens.SPACE_3);
            int top = Ui.dp(this, Tokens.SIZE_BAR_STATUS);
            FrameLayout.LayoutParams pp = new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.TOP);
            pp.setMargins(edge, top + edge + Ui.dp(this, Tokens.SIZE_TOUCH + Tokens.SPACE_2), edge, 0);
            menu.addView(guestPanelBox, pp);
            root.addView(menu, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
            panelToggle = Ui.panelButton(root, getString(R.string.panel_button), new View.OnClickListener() {
                @Override public void onClick(View v) {}
            });
            panelToggle.setId(R.id.guest_panel_toggle);
            FrameLayout.LayoutParams bp = new FrameLayout.LayoutParams(
                    Ui.dp(this, Tokens.SIZE_TOUCH), Ui.dp(this, Tokens.SIZE_TOUCH), Gravity.TOP | Gravity.END);
            bp.setMargins(0, top + edge, edge, 0);
            panelToggle.setLayoutParams(bp);
            root.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
                @Override public WindowInsets onApplyWindowInsets(View v, WindowInsets insets) {
                    android.graphics.Insets bars = insets.getInsets(
                            WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                    updateGuestPanelInsets(bars.top, bars.bottom);
                    return WindowInsets.CONSUMED;
                }
            });
            setContentView(root);
            Ui.styleWindow(getWindow(), this);
            if (dump != null) {
                final View decor = getWindow().getDecorView();
                decor.postDelayed(new Runnable() {
                    @Override public void run() { UiTreeDump.dump(Main.this, dump, decor); }
                }, Tokens.DURATION_BASE * 4);
            }
            return;
        }
        // boot-progress preview: default / log / stalled.
        boolean logState = "log".equals(state);
        final boolean stalledState = "stalled".equals(state);
        bootLogOpen = logState;
        bootOverlay = new LinearLayout(this);
        bootOverlay.setOrientation(LinearLayout.VERTICAL);
        bootOverlay.setBackgroundColor(getColor(R.color.color_bg));
        Catalog.Entry sampleEntry = entryFor(Systems.DEFAULT_ID);
        if (stalledState) {
            try {
                for (Catalog.Entry ce : Unpack.loadCatalog(this).all()) {
                    if ("15".equals(ce.release)) { sampleEntry = ce; break; }
                }
            } catch (Exception ignored) {
            }
        }
        List<String> sampleLogs = logState ? Arrays.asList(
                "[ 9.84] init: init second stage started!",
                "[10.12] appos-kernel: seccomp trap active",
                "[10.91] init: starting service 'vold'...",
                "[11.40] init: starting service 'logd'...",
                "[12.05] init: starting service 'zygote'...",
                "[13.77] appos-kernel: binder ctx mgr ready",
                "[15.20] zygote64: preloading classes",
                "[17.63] system_server: entered system server"
        ) : null;
        buildBootOverlay(sampleEntry, true,
                stalledState ? getString(R.string.boot_elapsed_min, 6L, 12L) : getString(R.string.boot_elapsed_sec, 18L),
                2, stalledState,
                stalledState ? getString(R.string.boot_stage_stalled_note, getString(R.string.boot_time_min, 1L, 5L)) : null,
                sampleLogs);
        bootOverlay.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
            @Override public WindowInsets onApplyWindowInsets(View v, WindowInsets insets) {
                android.graphics.Insets bars = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
                return WindowInsets.CONSUMED;
            }
        });
        setContentView(bootOverlay);
        Ui.styleWindow(getWindow(), this);
        final Catalog.Entry finalEntry = sampleEntry;
        if (stalledState) {
            uiHandler.post(new Runnable() {
                @Override public void run() {
                    if (isFinishing() || isDestroyed()) return;
                    Ui.Overlay ov = showStalledDialog(finalEntry, 2, true);
                    if (dump != null && ov != null) {
                        final View d1 = getWindow().getDecorView();
                        final View d2 = ov.dialog.getWindow().getDecorView();
                        d2.postDelayed(new Runnable() {
                            @Override public void run() { UiTreeDump.dump(Main.this, dump, d1, d2); }
                        }, Tokens.DURATION_BASE * 4);
                    }
                }
            });
        } else if (dump != null) {
            final View decor = getWindow().getDecorView();
            decor.postDelayed(new Runnable() {
                @Override public void run() { UiTreeDump.dump(Main.this, dump, decor); }
            }, Tokens.DURATION_BASE * 4);
        }
    }

    /** Settings or About: explicit intents into this task; neither starts .Main. */
    private void openPage(Class<? extends Activity> page) {
        startActivity(new Intent(this, page));
    }

    private void openWizard(boolean reunpack) {
        startActivity(new Intent(this, WizardActivity.class).putExtra(WizardActivity.EXTRA_IMAGE, selectedImageId)
                .putExtra(WizardActivity.EXTRA_REUNPACK, reunpack));
    }

    /** Parses EXTRA_IMAGE on a new launch request: omitted or unknown resets to DEFAULT_ID. */
    private void selectImageFromIntent(Intent intent) {
        if (RESIDENT.get()) return;
        String extra = intent != null ? intent.getStringExtra(EXTRA_IMAGE) : null;
        if (extra == null) {
            selectedImageId = Systems.DEFAULT_ID;
            return;
        }
        if (!Systems.isValidId(extra)) {
            Log.w(TAG, "route: ignoring invalid image extra " + extra);
            selectedImageId = Systems.DEFAULT_ID;
            return;
        }
        try {
            Unpack.loadCatalog(this).get(extra);
            selectedImageId = extra;
        } catch (Exception error) {
            Log.w(TAG, "route: ignoring unknown image extra " + extra + ": " + error);
            selectedImageId = Systems.DEFAULT_ID;
        }
    }

    /** M9-05 (01-方案 §3.1): migrate legacy files/guest/ once before cleanAtStartup and boot.
     * allowRetry: true on a fresh launcher intent so the user can retry after freeing space. */
    private void ensureMigratedThenBoot(boolean allowRetry) {
        if (RESIDENT.get()) return;
        if (allowRetry && MIGRATION_DONE.get() && migrationResult != null && !migrationResult.ok()) {
            migrationResult = null;
            MIGRATION_DONE.set(false);
            MIGRATION_STARTED.set(false);
        }
        if (MIGRATION_DONE.get()) {
            if (migrationResult != null && !migrationResult.ok()) {
                showMigrationFailed(migrationResult);
            } else {
                afterMigration();
            }
            return;
        }
        final File files = getFilesDir();
        if (!Migrate.needsMigration(files)) {
            migrationResult = null;
            MIGRATION_DONE.set(true);
            Unpack.cleanAtStartup(this);
            afterMigration();
            return;
        }
        migratePending = true;
        showPanel(getString(R.string.migrate_running));
        if (!MIGRATION_STARTED.compareAndSet(false, true)) return;
        final android.content.Context app = getApplicationContext();
        Unpack.serial(new Runnable() {
            @Override public void run() {
                if (!Exclusive.APP.tryJob()) {
                    Log.w(TAG, "migrate: refused while guest is running");
                    MIGRATION_STARTED.set(false);
                    return;
                }
                Migrate.Result result;
                try {
                    result = Migrate.run(files, new Migrate.Upgrader() {
                        @Override public boolean upgrade(String id, File storeDir) {
                            return Unpack.upgradeLayout(app, id, storeDir);
                        }
                    });
                } finally {
                    Exclusive.APP.endJob();
                }
                Log.i(TAG, "migrate: status=" + result.status
                        + (result.failedStep != null ? " step=" + result.failedStep + " error=" + result.error : ""));
                migrationResult = result;
                MIGRATION_DONE.set(true);
                if (result.ok()) {
                    Unpack.cleanAtStartup(app);
                }
                final Main main = current;
                if (main != null) {
                    main.runOnUiThread(new Runnable() {
                        @Override public void run() { main.onMigrationFinished(); }
                    });
                }
            }
        });
    }

    private void onMigrationFinished() {
        migratePending = false;
        if (isFinishing() || isDestroyed()) return;
        if (migrationResult != null && !migrationResult.ok()) {
            showMigrationFailed(migrationResult);
            return;
        }
        afterMigration();
    }

    /** M10-02 (01-方案 D7): a boot intent boots; pending run-error shows first; plain icon routes home. */
    private void afterMigration() {
        if (pendingErrorImageId != null && pendingErrorSnapshot != null) {
            if (resumed) consumePendingRunError();
            return;
        }
        if (bootWanted) bootResident(); else routeHome();
    }

    /** M10-02 (01-方案 D7): no instance runs and none was asked for: the wizard's three screens
     * if they are not done, else the home screen over this Activity. */
    private void routeHome() {
        if (RESIDENT.get()) return;
        Wizard.State s = WizardActivity.state(this, selectedImageId);
        Wizard.Screen screen = Wizard.next(s);
        Log.i(TAG, "route: home " + screen + " (store " + s.store + ", check " + s.check
                + (s.checkAccepted ? " accepted" : "") + ", ppk " + (s.ppkOn ? "on" : "off") + ")");
        if (screen != Wizard.Screen.HOME) {
            showSetup(screen);
            return;
        }
        openHome();
    }

    private void openHome() {
        setupShown = false;
        busyShown = false;
        netNoticeShown = false;
        homeShown = true;
        pausedSinceHome = false;
        setupRequested = false;
        panel.setVisibility(View.GONE);
        startActivity(new Intent(this, HomeActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP));
    }

    private void showMigrationFailed(Migrate.Result r) {
        setupShown = false;
        busyShown = false;
        netNoticeShown = false;
        String detail = (r.failedStep != null ? r.failedStep + ": " : "")
                + (r.error != null ? r.error : "unknown");
        showPanel(getString(R.string.migrate_failed, detail));
        panelButton(getString(R.string.wizard_export_diagnostics), new View.OnClickListener() {
            @Override public void onClick(View v) { Diagnostics.offer(Main.this, DIAG_EXPORT, Systems.DEFAULT_ID); }
        });
    }

    private Button panelButton(String text, View.OnClickListener click) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setOnClickListener(click);
        panel.addView(b, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        return b;
    }

    private void showPanel(String text) {
        hideBootOverlay();
        while (panel.getChildCount() > 1) panel.removeViewAt(1);
        panelText.setText(text);
        panel.setVisibility(View.VISIBLE);
        if (panelToggle != null) panelToggle.setVisibility(View.GONE);
        hideMenu();
    }

    /** The resident boot, once nothing stands before it (M5-12, docs/12 §10; docs/10 T8):
     * Wizard.next over what the App sees. With no store that is the first-run wizard; with
     * one, a store this build cannot use (需要重新解包), a check this host build or App
     * version has not had (run here, quietly, unless it rejects), or the child process
     * limit (§10.3: every boot checks it again) may come first. */
    private void bootResident() {
        if (RESIDENT.get()) return;
        final String imageId = selectedImageId;
        Wizard.State s = WizardActivity.state(this, imageId);
        // M7-06: 客户机联网 and its notice, which only this page shows.
        s.guestNet = NetConsent.on(this);
        s.netNoticeSeen = NetConsent.seen(this);
        Wizard.Screen screen = Wizard.boot(s);
        Log.i(TAG, "route: " + screen + " (id " + imageId + ", store " + s.store + ", job " + s.job + ", check " + s.check
                + (s.checkAccepted ? " accepted" : "") + ", ppk " + (s.ppkOn ? "on" : "off") + ")");
        if (screen == Wizard.Screen.PPK || screen == Wizard.Screen.PPK_BRANCH) ppkBlocked();
        if (screen == Wizard.Screen.CHECK && s.store == Wizard.Store.OK
                && s.check != Wizard.Check.REJECT && !quietChecked) {
            quietCheck();
            return;
        }
        if (screen == Wizard.Screen.NET_NOTICE && Exclusive.APP.jobs() == 0) {
            showNetNotice();
            return;
        }
        if (screen == Wizard.Screen.HOME) {
            // M10-02: nothing to boot for this id (no store): the home screen offers it.
            bootWanted = false;
            openHome();
            return;
        }
        if (screen == Wizard.Screen.BUSY || (screen == Wizard.Screen.BOOT && Exclusive.APP.jobs() > 0)) {
            showBusy();
            return;
        }
        if (screen != Wizard.Screen.BOOT && screen != Wizard.Screen.NET_NOTICE) {
            showSetup(screen);
            return;
        }
        setupShown = false;
        homeShown = false;
        busyShown = false;
        netNoticeShown = false;
        pendingHomeOnResume = false;
        pendingErrorImageId = null;
        pendingErrorSnapshot = null;
        pendingErrorAppVersion = null;
        dismissRunErrorDialog();
        InstanceService.clearErrorNotification(this);
        panel.setVisibility(View.GONE);
        showBootOverlay(imageId);
        startResident();
    }

    /** A store, and no check for this host build or App version (§10.1's cache): the check
     * runs here and, unless it rejects, is taken as seen and the boot goes on. A reject (or
     * a check that left no record) opens the wizard's check page. */
    private void quietCheck() {
        quietChecked = true;
        setupShown = false;
        showPanel(getString(R.string.main_checking));
        SelfCheckRun.start(this, true, new Runnable() {
            @Override public void run() {
                runOnUiThread(new Runnable() {
                    @Override public void run() {
                        SelfCheckRun.accept(Main.this);
                        if (current == Main.this && !RESIDENT.get()) bootResident();
                    }
                });
            }
        });
    }

    /** M5-02: a smoke run waiting for the boot learns at once why there is none. */
    private void ppkBlocked() {
        String why = Power.phantomMonitor(this)[1];
        Log.i(TAG, "ppk: monitor on (" + why + ")");
        if (!Flavor.RELEASE) return;
        JSONObject json = Smoke.record(Smoke.BOOT, "blocked", Smoke.variant(this), Smoke.debuggable(this));
        try {
            json.put("sys.boot_completed", 0).put("reason", "phantom process killer on").put("ppk", why);
        } catch (Exception ignored) {
            // record() already holds the essentials.
        }
        Smoke.write(getFilesDir(), Smoke.BOOT, json);
    }

    /** M5-12: something comes before the boot. The wizard opens once by itself after a launch
     * from the icon; this page stays under it as the way back. */
    private void showSetup(Wizard.Screen screen) {
        setupShown = true;
        busyShown = false;
        int text, button;
        homeShown = false;
        switch (screen) {
            case REUNPACK: text = R.string.store_mismatch; button = R.string.main_continue; break;
            case PPK: case PPK_BRANCH: text = R.string.main_need_ppk; button = R.string.main_continue; break;
            default: text = R.string.main_need_setup; button = R.string.main_continue; break;
        }
        showPanel(getString(text));
        final boolean reunpack = screen == Wizard.Screen.REUNPACK;
        panelButton(getString(button), new View.OnClickListener() {
            @Override public void onClick(View v) { openWizard(reunpack); }
        });
        // M5-14: settings (数据) stay within reach with no image.
        panelButton(getString(R.string.off_settings), new View.OnClickListener() {
            @Override public void onClick(View v) { openPage(SettingsActivity.class); }
        }).setId(R.id.setup_settings);
        panelButton(getString(R.string.off_about), new View.OnClickListener() {
            @Override public void onClick(View v) { openPage(AboutActivity.class); }
        });
        if (!setupOpened || setupRequested) {
            setupOpened = true;
            setupRequested = false;
            openWizard(reunpack);
        }
    }

    /** M7-06 (docs/12 §5.6, docs/11 F-NET-07): before the first boot whose guest would reach the
     * network, one page: the guest's apps will use this phone's network, its VPN included.
     * 知道了 records it and boots; 不联网 turns 客户机联网 off and boots without the network. The
     * page never boots by itself, and nothing on it is the guest's. */
    private void showNetNotice() {
        netNoticeShown = true;
        setupShown = false;
        busyShown = false;
        showPanel(getString(R.string.net_notice_title) + "\n\n" + getString(R.string.net_notice_text));
        panelButton(getString(R.string.net_notice_confirm), new View.OnClickListener() {
            @Override public void onClick(View v) { netNoticeAnswered(true); }
        }).setId(R.id.net_notice_confirm);
        panelButton(getString(R.string.net_notice_off), new View.OnClickListener() {
            @Override public void onClick(View v) { netNoticeAnswered(false); }
        }).setId(R.id.net_notice_off);
        Log.i(TAG, "net notice: shown");
    }

    private void netNoticeAnswered(boolean confirmed) {
        if (!netNoticeShown || RESIDENT.get()) return;
        NetConsent.answer(this, confirmed);
        Log.i(TAG, "net notice: " + (confirmed ? "confirmed" : "network off"));
        netNoticeShown = false;
        bootResident();
    }

    /** M5-10 (CR M5-06-2): a download or an unpack is in flight: no boot until it ends. */
    private void showBusy() {
        busyShown = true;
        setupShown = false;
        homeShown = false;
        showPanel(getString(R.string.main_busy));
        panelButton(getString(R.string.main_show_progress), new View.OnClickListener() {
            // M10-02: the progress is on the home screen's card.
            @Override public void onClick(View v) { openHome(); }
        });
    }

    /** M10-06: unified foreground/background dispatch for run-error failures (exited_early, stalled, crashed). */
    private void handleRunFailure(String imageId, BootStages.Snapshot snap, String appVersion) {
        hideBootOverlay();
        hideMenu();
        dismissStalledDialog();
        if (panelToggle != null) panelToggle.setVisibility(View.GONE);
        bootWanted = false;
        if (resumed) {
            pendingErrorImageId = null;
            pendingErrorSnapshot = null;
            pendingErrorAppVersion = null;
            showPendingRunError(imageId, snap, appVersion);
        } else {
            pendingErrorImageId = imageId;
            pendingErrorSnapshot = snap;
            pendingErrorAppVersion = appVersion;
            InstanceService.notifyError(this, imageId);
        }
    }

    private static void dispatchRunFailure(final android.content.Context app, final String imageId,
            final BootStages.Snapshot snap, final String appVersion) {
        final Main main = current;
        if (main != null) {
            main.runOnUiThread(new Runnable() {
                @Override public void run() { main.handleRunFailure(imageId, snap, appVersion); }
            });
        } else {
            pendingErrorImageId = imageId;
            pendingErrorSnapshot = snap;
            pendingErrorAppVersion = appVersion;
            InstanceService.notifyError(app, imageId);
        }
    }

    /** M10-05/M10-06 (01-方案 D7, D8, D10, D11; PRD F-LIB-07): route store_mismatch, switch, run-error, or home. */
    private void onResidentEnded(String imageId, boolean storeMismatch, BootStages.Snapshot endSnap,
            String appVersion, boolean alreadyDispatched) {
        hideBootOverlay();
        hideMenu();
        dismissStalledDialog();
        if (panelToggle != null) panelToggle.setVisibility(View.GONE);
        if (storeMismatch || storeRefused(imageId, Unpack.current(getFilesDir(), imageId))) {
            pendingSwitchImageId = null;
            setupOpened = false;
            bootResident();
            return;
        }
        String nextId = pendingSwitchImageId;
        pendingSwitchImageId = null;
        if (nextId != null && Systems.isValidId(nextId)) {
            selectedImageId = nextId;
            bootWanted = true;
            bootResident();
            return;
        }
        if (alreadyDispatched) return;
        boolean failed = endSnap != null && endSnap.outcome == BootStages.Outcome.FAILED
                && isRunErrorReason(endSnap.reason);
        if (failed) {
            handleRunFailure(imageId, endSnap, appVersion);
            return;
        }
        bootWanted = false;
        if (resumed) openHome();
        else pendingHomeOnResume = true;
    }

    private void confirmPowerOff() {
        new AlertDialog.Builder(this)
                .setTitle(R.string.panel_confirm_shut_down)
                .setMessage(R.string.poweroff_confirm)
                .setPositiveButton(R.string.power_shutdown, new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) { powerOff(); }
                })
                .setNegativeButton(R.string.power_cancel, null)
                .show();
    }

    /** The machine's power button: for whichever instance is attached to the backend. */
    static int pressPower() {
        if (GFX_START.get() != 0) return -19;   // ENODEV: no backend, no instance on it
        try {
            return gfxInput(new int[] {MACHINE, EV_PWR, KEY_POWER, 1}, 1);
        } catch (Throwable error) {
            Log.e("M1-ERR", "power button", error);
            return -2002;
        }
    }

    /** 关机 for the resident instance: the button, then the App's own end of it if init
     * has not ended the instance in SHUTDOWN_WAIT_MS. */
    private void powerOff() {
        if (!RESIDENT.get()) return;
        if (panelToggle != null) panelToggle.setVisibility(View.GONE);
        hideMenu();
        dismissStalledDialog();
        BOOT_CANCELLED.set(true);
        if (residentProcess == null || POWERING_OFF.get()) return;
        shutDown();
    }

    /** M5-14: the data actions (DataActions) shut the resident instance down the same way
     * as the panel's 关机; the instance's own thread then ends it (Exclusive.endGuest).
     * False when there is no resident instance, true when shutdown is under way. */
    static boolean powerOffResident() {
        final Main main = current;
        if (!RESIDENT.get()) return false;
        BOOT_CANCELLED.set(true);
        if (main != null) {
            main.runOnUiThread(new Runnable() {
                @Override public void run() { main.powerOff(); }
            });
        } else if (residentProcess != null) {
            shutDown();
        }
        return true;
    }

    /** M9-07: latest boot-stage snapshot for the active resident instance, or null. */
    static BootStages.Snapshot activeBootSnapshot() {
        BootStages s = activeBootStages;
        return s == null ? null : s.snapshot();
    }

    private static void shutDown() {
        final Process process = residentProcess;
        if (process == null || !POWERING_OFF.compareAndSet(false, true)) return;
        AtomicBoolean flag = residentUserShutdown;
        if (flag != null) flag.set(true);
        BootStages s = activeBootStages;
        if (s != null) s.markUserShutdown();
        final int rc = pressPower();
        Log.i(TAG, "shutdown: power button " + rc);
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    if (!process.waitFor(rc >= 0 ? SHUTDOWN_WAIT_MS : 0, TimeUnit.MILLISECONDS)) {
                        Log.w(TAG, "shutdown: the instance is still up, ending it");
                        process.destroyForcibly();
                    }
                } catch (InterruptedException error) {
                    process.destroyForcibly();
                }
            }
        }, "appos-poweroff").start();
    }

    /** Ends an unrecoverable crashed instance (e.g. repeated zygote restart loop) without waiting 40 s for init. */
    private static void abortCrashed() {
        final Process process = residentProcess;
        if (process == null || !POWERING_OFF.compareAndSet(false, true)) return;
        AtomicBoolean flag = residentUserShutdown;
        if (flag != null) flag.set(true);
        BootStages s = activeBootStages;
        if (s != null) s.markUserShutdown();
        Log.w(TAG, "shutdown: terminating crashed instance");
        new Thread(new Runnable() {
            @Override public void run() {
                process.destroyForcibly();
            }
        }, "appos-crash-abort").start();
    }

    // -- input: this window's touches and keys to the guest's evdev devices -----------------

    private static final int[] TRACKING = new int[SLOTS];
    private static final int[] LAST_X = new int[SLOTS], LAST_Y = new int[SLOTS];
    private static int nextTracking;
    static { java.util.Arrays.fill(TRACKING, -1); }

    private static final class Events {
        int[] q = new int[64];
        int n;
        void add(int device, int type, int code, int value) {
            if (4 * n + 4 > q.length) q = java.util.Arrays.copyOf(q, q.length * 2);
            q[4 * n] = device; q[4 * n + 1] = type; q[4 * n + 2] = code; q[4 * n + 3] = value;
            n++;
        }
        void abs(int code, int value) { add(EVENT_TOUCH, EV_ABS, code, value); }
        void send() {
            if (n == 0) return;
            try {
                int rc = gfxInput(q, n);
                if (rc < 0) Log.w(TAG, "input " + rc);
            } catch (Throwable error) {
                Log.e("M1-ERR", "input", error);
            }
            n = 0;
        }
    }

    private static int scale(float v, int size) {
        int r = Math.round(v * ABS_MAX / Math.max(1, size - 1));
        return Math.max(0, Math.min(ABS_MAX, r));
    }

    private static int pressure(MotionEvent e, int i) {
        // MultiTouchInputMapper takes a pressure of 0 for a hover: never send one.
        return Math.max(1, Math.min(PRESSURE_MAX, Math.round(e.getPressure(i) * PRESSURE_MAX)));
    }

    /** One MotionEvent as protocol B on the guest's touchscreen, ended by SYN_REPORT. */
    static synchronized boolean touch(View v, MotionEvent e) {
        if (GFX_START.get() != 0) return true;
        Events out = new Events();
        int w = v.getWidth(), h = v.getHeight();
        int action = e.getActionMasked();
        switch (action) {
            case MotionEvent.ACTION_DOWN:
            case MotionEvent.ACTION_POINTER_DOWN: {
                int i = e.getActionIndex(), id = e.getPointerId(i);
                if (id >= SLOTS) break;
                int x = scale(e.getX(i), w), y = scale(e.getY(i), h);
                TRACKING[id] = nextTracking;
                nextTracking = (nextTracking + 1) & 0xffff;
                out.abs(ABS_MT_SLOT, id);
                out.abs(ABS_MT_TRACKING_ID, TRACKING[id]);
                out.abs(ABS_MT_POSITION_X, x);
                out.abs(ABS_MT_POSITION_Y, y);
                out.abs(ABS_MT_PRESSURE, pressure(e, i));
                LAST_X[id] = x;
                LAST_Y[id] = y;
                break;
            }
            case MotionEvent.ACTION_MOVE:
                for (int i = 0; i < e.getPointerCount(); i++) {
                    int id = e.getPointerId(i);
                    if (id >= SLOTS || TRACKING[id] < 0) continue;
                    int x = scale(e.getX(i), w), y = scale(e.getY(i), h);
                    if (x == LAST_X[id] && y == LAST_Y[id]) continue;
                    out.abs(ABS_MT_SLOT, id);
                    if (x != LAST_X[id]) out.abs(ABS_MT_POSITION_X, x);
                    if (y != LAST_Y[id]) out.abs(ABS_MT_POSITION_Y, y);
                    out.abs(ABS_MT_PRESSURE, pressure(e, i));
                    LAST_X[id] = x;
                    LAST_Y[id] = y;
                }
                break;
            case MotionEvent.ACTION_UP:
            case MotionEvent.ACTION_POINTER_UP: {
                int id = e.getPointerId(e.getActionIndex());
                if (id >= SLOTS || TRACKING[id] < 0) break;
                out.abs(ABS_MT_SLOT, id);
                out.abs(ABS_MT_TRACKING_ID, -1);
                TRACKING[id] = -1;
                break;
            }
            case MotionEvent.ACTION_CANCEL:
                for (int id = 0; id < SLOTS; id++) {
                    if (TRACKING[id] < 0) continue;
                    out.abs(ABS_MT_SLOT, id);
                    out.abs(ABS_MT_TRACKING_ID, -1);
                    TRACKING[id] = -1;
                }
                break;
            default:
                break;
        }
        if (out.n == 0) return true;
        out.add(EVENT_TOUCH, EV_SYN, SYN_REPORT, 0);
        out.send();
        return true;
    }

    /** Android keycode to the guest's: Linux codes that its qwerty.kl names the same. */
    private static int linuxKey(KeyEvent e) {
        switch (e.getKeyCode()) {
            case KeyEvent.KEYCODE_BACK: return 158;
            case KeyEvent.KEYCODE_HOME: return 102;
            case KeyEvent.KEYCODE_MENU: return 139;
            case KeyEvent.KEYCODE_APP_SWITCH: return 580;
            case KeyEvent.KEYCODE_ESCAPE: return 1;
            case KeyEvent.KEYCODE_DPAD_UP: return 103;
            case KeyEvent.KEYCODE_DPAD_DOWN: return 108;
            case KeyEvent.KEYCODE_DPAD_LEFT: return 105;
            case KeyEvent.KEYCODE_DPAD_RIGHT: return 106;
            case KeyEvent.KEYCODE_ENTER: return 28;
            case KeyEvent.KEYCODE_DEL: return 14;
            case KeyEvent.KEYCODE_TAB: return 15;
            case KeyEvent.KEYCODE_SPACE: return 57;
            case KeyEvent.KEYCODE_SEARCH: return 217;
            // The host keeps its own volume and power.
            case KeyEvent.KEYCODE_VOLUME_UP:
            case KeyEvent.KEYCODE_VOLUME_DOWN:
            case KeyEvent.KEYCODE_VOLUME_MUTE:
            case KeyEvent.KEYCODE_POWER:
                return 0;
            default:
                // A hardware keyboard's own scan code is already the Linux code.
                int scan = e.getScanCode();
                if (scan > 0 && scan < 0x300) return scan;
                // M7-06: a key with no scan code (the virtual keyboard: adb's input text and
                // input keyevent) by its key code, letters, digits, shift and the punctuation
                // of a US layout, so that the guest's own key layout reads them.
                return virtualKey(e.getKeyCode());
        }
    }

    /** The Linux KEY_ code of a virtual keyboard's key code, 0 for one with none here. */
    private static int virtualKey(int k) {
        if (k >= KeyEvent.KEYCODE_A && k <= KeyEvent.KEYCODE_Z) return LETTERS[k - KeyEvent.KEYCODE_A];
        if (k >= KeyEvent.KEYCODE_1 && k <= KeyEvent.KEYCODE_9) return 2 + (k - KeyEvent.KEYCODE_1);
        switch (k) {
            case KeyEvent.KEYCODE_0: return 11;
            case KeyEvent.KEYCODE_MINUS: return 12;
            case KeyEvent.KEYCODE_EQUALS: return 13;
            case KeyEvent.KEYCODE_LEFT_BRACKET: return 26;
            case KeyEvent.KEYCODE_RIGHT_BRACKET: return 27;
            case KeyEvent.KEYCODE_SEMICOLON: return 39;
            case KeyEvent.KEYCODE_APOSTROPHE: return 40;
            case KeyEvent.KEYCODE_GRAVE: return 41;
            case KeyEvent.KEYCODE_SHIFT_LEFT: return 42;
            case KeyEvent.KEYCODE_BACKSLASH: return 43;
            case KeyEvent.KEYCODE_COMMA: return 51;
            case KeyEvent.KEYCODE_PERIOD: return 52;
            case KeyEvent.KEYCODE_SLASH: return 53;
            case KeyEvent.KEYCODE_SHIFT_RIGHT: return 54;
            case KeyEvent.KEYCODE_CTRL_LEFT: return 29;
            case KeyEvent.KEYCODE_ALT_LEFT: return 56;
            case KeyEvent.KEYCODE_FORWARD_DEL: return 111;
            default: return 0;
        }
    }

    /** KEY_A..KEY_Z, in key code order (A, B, …, Z). */
    private static final int[] LETTERS = {30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49,
            24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44};

    private static void key(int code, int value) {
        Events out = new Events();
        out.add(EVENT_KEYBOARD, EV_KEY, code, value);
        out.add(EVENT_KEYBOARD, EV_SYN, SYN_REPORT, 0);
        out.send();
    }

    static void keyPress(int code) {
        if (GFX_START.get() != 0) return;
        key(code, 1);
        key(code, 0);
    }

    @Override public boolean dispatchKeyEvent(KeyEvent e) {
        int code = linuxKey(e);
        if (code == 0 || GFX_START.get() != 0) return super.dispatchKeyEvent(e);
        int action = e.getAction();
        if (action == KeyEvent.ACTION_DOWN) key(code, e.getRepeatCount() > 0 ? 2 : 1);
        else if (action == KeyEvent.ACTION_UP) key(code, 0);
        return true;
    }

    /** For the backend's GESTURE: steps {op, a, b, ms} on this window, through the same
     * handlers as a finger's touches and a key's presses. Steps played, or -errno. */
    static int gesture(int[] steps) {
        final Main main = current;
        final SurfaceView view = gfxView;
        if (main == null || view == null) return -19;   // ENODEV
        final long down = SystemClock.uptimeMillis();
        int played = 0;
        for (int i = 0; i + 3 < steps.length; i += 4) {
            final int op = steps[i], a = steps[i + 1], b = steps[i + 2], ms = steps[i + 3];
            final CountDownLatch done = new CountDownLatch(1);
            main.runOnUiThread(new Runnable() {
                @Override public void run() {
                    try {
                        if (op == GESTURE_POWER) {
                            Log.i(TAG, "gesture: power button " + pressPower());
                        } else if (op == 3) {
                            long t = SystemClock.uptimeMillis();
                            main.dispatchKeyEvent(new KeyEvent(t, t, KeyEvent.ACTION_DOWN, a, 0));
                            main.dispatchKeyEvent(new KeyEvent(t, t, KeyEvent.ACTION_UP, a, 0));
                        } else {
                            int action = op == 0 ? MotionEvent.ACTION_DOWN
                                    : op == 1 ? MotionEvent.ACTION_MOVE : MotionEvent.ACTION_UP;
                            float x = a * (float) view.getWidth() / gfxW;
                            float y = b * (float) view.getHeight() / gfxH;
                            MotionEvent e = MotionEvent.obtain(down, SystemClock.uptimeMillis(), action, x, y, 0);
                            e.setSource(InputDevice.SOURCE_TOUCHSCREEN);
                            view.dispatchTouchEvent(e);
                            e.recycle();
                        }
                    } finally {
                        done.countDown();
                    }
                }
            });
            try {
                if (!done.await(5, TimeUnit.SECONDS)) return -110;   // ETIMEDOUT
                if (ms > 0) Thread.sleep(Math.min(ms, 5000));
            } catch (InterruptedException error) {
                return -4;   // EINTR
            }
            played++;
        }
        return played;
    }

    /** One backend per process: the first Surface it gets is the guests' display. */
    @Override public void surfaceCreated(SurfaceHolder holder) {
        if (GFX_READY.getCount() == 0) {
            // M3-07: the Activity was recreated (Android 17 relaunches it after an install):
            // the backend moves its display to this Surface.
            if (GFX_START.get() == 0) {
                int rc;
                try {
                    rc = gfxSetWindow(holder.getSurface());
                } catch (Throwable error) {
                    Log.e("M1-ERR", "gfx set window", error);
                    rc = -2001;
                }
                // M6-12: also the redraw when the App is back in front (the backend reposts).
                Log.i(TAG, "gfx window " + rc);
            }
            return;
        }
        int rc;
        try {
            System.loadLibrary("apposgfx");
            rc = gfxStart(holder.getSurface(), gfxW, gfxH, gfxDensity, GFX_NAME);
        } catch (Throwable error) {
            Log.e("M1-ERR", "gfx start", error);
            rc = -2000;
        }
        GFX_START.set(rc);
        GFX_READY.countDown();
        Log.i(TAG, "gfx start " + rc);
    }
    @Override public void surfaceChanged(SurfaceHolder h, int f, int w, int ht) {}
    @Override public void surfaceDestroyed(SurfaceHolder h) {}

    /** For the backend: {PixelCopy result, argb of each (x, y) in xy}. */
    static int[] readback(int[] xy) {
        int n = xy.length / 2;
        int[] out = new int[n + 1];
        out[0] = -1;
        SurfaceView view = gfxView;
        if (view == null) return out;
        try {
            final Bitmap bitmap = Bitmap.createBitmap(gfxW, gfxH, Bitmap.Config.ARGB_8888);
            HandlerThread thread = new HandlerThread("m1-copy");
            thread.start();
            final CountDownLatch done = new CountDownLatch(1);
            final AtomicInteger result = new AtomicInteger(-1);
            PixelCopy.request(view, bitmap, new PixelCopy.OnPixelCopyFinishedListener() {
                @Override public void onPixelCopyFinished(int copy) {
                    result.set(copy);
                    done.countDown();
                }
            }, new Handler(thread.getLooper()));
            boolean finished = done.await(5, TimeUnit.SECONDS);
            thread.quitSafely();
            out[0] = finished ? result.get() : -2;
            for (int i = 0; i < n; i++) {
                if (xy[2 * i] == -1) { out[i + 1] = lit(bitmap, xy[2 * i + 1]); continue; }
                if (xy[2 * i] == -2) { out[i + 1] = save(bitmap); continue; }
                if (xy[2 * i] == -3) { out[i + 1] = snapshot(bitmap, xy[2 * i + 1]); continue; }
                if (xy[2 * i] == -4) { out[i + 1] = changed(bitmap, xy[2 * i + 1]); continue; }
                int x = Math.max(0, Math.min(gfxW - 1, xy[2 * i]));
                int y = Math.max(0, Math.min(gfxH - 1, xy[2 * i + 1]));
                out[i + 1] = bitmap.getPixel(x, y);
            }
        } catch (Exception error) {
            Log.e("M1-ERR", "readback", error);
        }
        return out;
    }

    /** M3-07, point (-1, t): how many pixels of the whole frame have a channel above t. */
    private static int lit(Bitmap bitmap, int threshold) {
        int[] row = new int[gfxW];
        int count = 0;
        for (int y = 0; y < gfxH; y++) {
            bitmap.getPixels(row, 0, gfxW, 0, y, gfxW, 1);
            for (int p : row) {
                if (((p >> 16) & 255) > threshold || ((p >> 8) & 255) > threshold || (p & 255) > threshold) count++;
            }
        }
        return count;
    }

    private static final Bitmap[] SNAPSHOTS = new Bitmap[4];

    /** M4-01, point (-3, k): keep this frame as snapshot k (0..3); 1 if kept. */
    private static int snapshot(Bitmap bitmap, int k) {
        if (k < 0 || k >= SNAPSHOTS.length) return 0;
        SNAPSHOTS[k] = bitmap.copy(Bitmap.Config.ARGB_8888, false);
        return SNAPSHOTS[k] != null ? 1 : 0;
    }

    /** M4-01, point (-4, k): pixels with a channel more than 48 off snapshot k's; -1 without one. */
    private static int changed(Bitmap bitmap, int k) {
        if (k < 0 || k >= SNAPSHOTS.length || SNAPSHOTS[k] == null) return -1;
        Bitmap before = SNAPSHOTS[k];
        int[] a = new int[gfxW], b = new int[gfxW];
        int count = 0;
        for (int y = 0; y < gfxH; y++) {
            bitmap.getPixels(a, 0, gfxW, 0, y, gfxW, 1);
            before.getPixels(b, 0, gfxW, 0, y, gfxW, 1);
            for (int x = 0; x < gfxW; x++) {
                int p = a[x], q = b[x];
                if (Math.abs(((p >> 16) & 255) - ((q >> 16) & 255)) > 48
                        || Math.abs(((p >> 8) & 255) - ((q >> 8) & 255)) > 48
                        || Math.abs((p & 255) - (q & 255)) > 48) count++;
            }
        }
        return count;
    }

    /** M3-07, point (-2, _): the frame as files/gfx-frame.png (evidence); 1 if written. */
    private static int save(Bitmap bitmap) {
        File dir = filesDir;
        if (dir == null) return 0;
        try (FileOutputStream out = new FileOutputStream(new File(dir, "gfx-frame.png"))) {
            return bitmap.compress(Bitmap.CompressFormat.PNG, 100, out) ? 1 : 0;
        } catch (Exception error) {
            Log.e("M1-ERR", "save frame", error);
            return 0;
        }
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        if (designPreview) return;
        setIntent(intent);
        if (!residentMode && (fromLauncher(intent) || isShowError(intent)) && !RUNNING.get()) {
            enterResident(intent);
            return;
        }
        start(intent);
    }

    /**
     * M5-08: a launch from the icon that finds this Activity not resident becomes the resident
     * one, as the first launch from the icon would. Android 17 rebuilds an old task's Activity
     * from that task's base intent (one device-run left) and hands the icon's intent over only
     * as onNewIntent; a process a test run has finished in gets the same. One backend and one
     * display per process: while the backend has not started (its Surface is created after
     * onResume, on this thread) the geometry and the controls are switched here; once it runs
     * at the test geometry, the process starts afresh from the icon's intent.
     */
    private void enterResident(Intent intent) {
        if (GFX_START.get() == Integer.MIN_VALUE && GFX_READY.getCount() == 1) {
            Log.i(TAG, "resident: from a launch over a test-geometry Activity");
            residentMode = true;
            gfxW = AVD_W;
            gfxH = AVD_H;
            gfxDensity = AVD_DENSITY;
            buildContent();
            fullScreen();
            if (isShowError(intent)) {
                handleShowErrorIntent(intent);
                return;
            }
            selectImageFromIntent(intent);
            bootWanted = wantsBoot(intent);
            ensureMigratedThenBoot(true);
            return;
        }
        Log.i(TAG, "resident: the backend runs at the test geometry, restarting the process");
        Intent restart = Intent.makeRestartActivityTask(new ComponentName(this, Main.class));
        if (isShowError(intent)) restart.setAction(InstanceService.ACTION_SHOW_ERROR);
        String extra = intent != null ? intent.getStringExtra(EXTRA_IMAGE) : null;
        if (Systems.isValidId(extra)) restart.putExtra(EXTRA_IMAGE, extra);
        startActivity(restart);
        // The new Activity's launch is queued behind this call on this thread: the process
        // ends first, and the system starts that Activity in a fresh one.
        android.os.Process.killProcess(android.os.Process.myPid());
    }

    /** M10-06: restores pending run-error state from memory or persisted last-run.json on notification tap. */
    private void handleShowErrorIntent(Intent intent) {
        InstanceService.clearErrorNotification(this);
        bootWanted = false;
        String errId = intent != null ? intent.getStringExtra(EXTRA_IMAGE) : null;
        if (errId != null && Systems.isValidId(errId) && entryFor(errId) != null) {
            if (!errId.equals(pendingErrorImageId) || pendingErrorSnapshot == null) {
                RunRecord rec = RunRecord.read(getFilesDir(), errId);
                if (rec != null && rec.outcome == BootStages.Outcome.FAILED && isRunErrorReason(rec.reason)) {
                    pendingErrorImageId = errId;
                    pendingErrorSnapshot = rec.toSnapshot();
                    pendingErrorAppVersion = rec.appVersion;
                }
            }
        }
        if (RESIDENT.get()) return;
        ensureMigratedThenBoot(false);
    }

    private void start(Intent intent) {
        if (residentMode && isShowError(intent)) {
            handleShowErrorIntent(intent);
            return;
        }
        if (Flavor.RELEASE) {
            if (residentMode && fromLauncher(intent) && !RESIDENT.get()) {
                selectImageFromIntent(intent);
                setupOpened = false;
                bootWanted = wantsBoot(intent);
                ensureMigratedThenBoot(true);
            }
            return;
        }
        final String token = intent.getStringExtra("run_id");
        if (!Flavor.RELEASE) {
            // M6-04: device-run passes it for APPOS_OUTBOUND_OPEN=1; the release path has none.
            testOutboundOpen = intent.getBooleanExtra("outbound_open", false);
        }
        if (token == null && residentMode && fromLauncher(intent)) {
            if (RESIDENT.get()) return;
            selectImageFromIntent(intent);
            setupOpened = false;
            bootWanted = wantsBoot(intent);
            ensureMigratedThenBoot(true);
            return;
        }
        // One instance per App: a test never starts beside the resident one.
        if (token == null || RESIDENT.get() || !RUNNING.compareAndSet(false, true)) return;
        final String filter = intent.getStringExtra("case");
        status.setText("M1 running. Keep this Activity visible.");
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    execute(token, filter == null ? "all" : filter);
                } finally {
                    RUNNING.set(false);
                }
            }
        }, "m1-harness").start();
    }

    /** M6-04 (docs/12 §4.0): the outbound gate is the instance's launch parameter. Forced open
     * only in the --outbound-open test build, or (testRun) the debug test run whose intent asked
     * for it; a resident boot never takes a test run's extra. Both of those branches are
     * compile-time: a release build carries neither the variable's name nor the extra.
     * M7-06 (docs/12 §5.6): otherwise a resident boot's gate is 客户机联网's (guestNet, read once
     * as the boot starts: Wizard.netGate), handed to the loader as NetConsent.ENV; a test run's
     * stays shut unless asked. The loader hands either to the service (service.c). */
    private static boolean outboundGate(ProcessBuilder builder, boolean testRun, boolean guestNet) {
        boolean open = false;
        if (Flavor.OUTBOUND_OPEN) {
            builder.environment().put("APPOS_OUTBOUND_OPEN", "1");
            open = true;
        } else if (!Flavor.RELEASE) {
            if (testRun && testOutboundOpen) builder.environment().put("APPOS_OUTBOUND_OPEN", "1");
        }
        if (!testRun && !open && guestNet) {
            builder.environment().put(NetConsent.ENV, "1");
            open = true;
        }
        // M7-05: the resident instance's gate decides whether its DNS queries are answered.
        if (!testRun) HostNet.setGate(open);
        // M7-05: a debug test run with the gate open gets HostNet's hook, for m7_05's device
        // case to compare the guest's answers with the phone's (HostNet.testHook).
        if (!Flavor.RELEASE && testRun && testOutboundOpen) {
            String hook = HostNet.testHook();
            if (hook != null) builder.environment().put("APPOS_TEST_HOSTDNS", hook);
        }
        return open;
    }

    /** The cap of files/instance.log: past it the console is read and dropped. */
    private static final long INSTANCE_LOG_CAP = 16L << 20;

    /** M4-01: the resident instance, once per process: the image's init, the App's display,
     * the guest's /data kept from the last boot. Its console goes to files/instance.log. */
    private void startResident() {
        if (!RESIDENT.compareAndSet(false, true)) return;
        // M5-10 (CR M5-06-2): no guest while the App's download or an unpack runs; the
        // same lock keeps those from starting while this guest runs (released below,
        // once its processes are gone).
        if (!Exclusive.APP.tryGuest()) {
            RESIDENT.set(false);
            Log.i(TAG, "resident: not booting, a download or an unpack is in flight");
            showBusy();
            return;
        }
        final String imageId = selectedImageId;
        BOOT_CANCELLED.set(false);
        Catalog.Entry catalogEntry = null;
        try {
            catalogEntry = Unpack.loadCatalog(this).get(imageId);
        } catch (Exception error) {
            Log.e("M1-ERR", "resident: catalog " + imageId, error);
        }
        final Catalog.Entry entry = catalogEntry;
        final int guestApi = entry != null ? entry.api : 34;
        runningImageId = imageId;
        residentSince = SystemClock.elapsedRealtime();
        final String directory = getApplicationInfo().nativeLibraryDir;
        final File dir = getFilesDir();
        // M5-02: the release code path records its boot for tools/release-smoke.sh.
        final Smoke.Watch watch = Flavor.RELEASE ? new Smoke.Watch() : null;
        // M5-07: both flavors tell a store the service refused from any other end.
        final Smoke.Watch booted = watch != null ? watch : new Smoke.Watch();
        final StoreVersion.Scan storeScan = new StoreVersion.Scan();
        final BootStages stages = new BootStages();
        final AtomicBoolean userShutdown = new AtomicBoolean(false);
        final String variant = Smoke.variant(this);
        final boolean debuggable = Smoke.debuggable(this);
        final String appVersion = Smoke.appVersion(this);
        final String ppk = Power.phantomMonitor(this)[1];
        final android.content.Context app = getApplicationContext();
        // M7-06: this boot's 客户机联网, read once: a change takes effect at the next boot.
        final boolean guestNet = Wizard.netGate(NetConsent.on(this), NetConsent.seen(this));
        new Thread(new Runnable() {
            final Object recordLock = new Object();
            final AtomicBoolean failureDispatched = new AtomicBoolean(false);
            long lastPersistedSeq = -1;
            boolean gateOpen;
            long since = -1;
            int exit = -1;
            long started = -1;
            java.util.concurrent.ScheduledExecutorService bootTicker;
            void persistRunRecord(BootStages.Snapshot snap) {
                synchronized (recordLock) {
                    if (snap.sequence < lastPersistedSeq) return;
                    lastPersistedSeq = snap.sequence;
                    try {
                        RunRecord.write(dir, snap.toRunRecord(imageId, System.currentTimeMillis(), appVersion));
                    } catch (Exception error) {
                        Log.w(TAG, "boot: failed to write last-run.json (" + imageId + "): " + error);
                    }
                }
            }
            void handleStageUpdate(BootStages.Update upd) {
                BootStages.Snapshot s = upd.snapshot;
                if (upd.stageAdvanced) {
                    Log.i(TAG, "boot: stage " + s.stage.number + "/4 " + s.stage.id
                            + " (id=" + imageId + ", ctl=" + s.ctlAttached + ", elapsed=" + s.elapsedMs + "ms)");
                }
                if (upd.stalledNow) {
                    Log.w(TAG, "boot: stalled at stage " + s.stage.number + "/4 " + s.stage.id
                            + " after " + (BootStages.STALL_TIMEOUT_MS / 1000) + "s (id=" + imageId + ")");
                }
                if (upd.crashedNow) {
                    Log.w(TAG, "boot: crashed (zygote restarts=" + s.zygoteRestarts + " in 10m) at stage "
                            + s.stage.number + "/4 " + s.stage.id + " (id=" + imageId + ")");
                }
                if (upd.shouldWriteRecord()) {
                    persistRunRecord(s);
                }
                if (upd.crashedNow && s.reason == BootStages.Reason.CRASHED
                        && failureDispatched.compareAndSet(false, true)) {
                    abortCrashed();
                    dispatchRunFailure(app, imageId, s, appVersion);
                    return;
                }
                if (upd.stageAdvanced || upd.bootCompletedNow || upd.stalledNow) {
                    final Main main = current;
                    if (main != null) {
                        main.runOnUiThread(new Runnable() {
                            @Override public void run() { main.syncRunningUi(); }
                        });
                    }
                }
            }
            void bootRecord(boolean completed, String reason) {
                JSONObject json = Smoke.record(Smoke.BOOT, completed ? "pass" : "fail", variant, debuggable);
                try {
                    long now = SystemClock.elapsedRealtime();
                    json.put("image_id", imageId)
                            .put("sys.boot_completed", completed ? 1 : 0)
                            .put("boot_ms", completed && started > 0 ? now - started : -1)
                            .put("launch_to_boot_ms", completed && launchAt > 0 ? now - launchAt : -1)
                            .put("guest_uptime_ms", watch.guestUptimeMs)
                            .put("gfx_start", GFX_START.get()).put("ppk", ppk)
                            .put("ppk_waived", ppkWaived)
                            .put("guest_net", guestNet).put("outbound_gate", gateOpen ? "open" : "shut");
                    if (!completed) json.put("reason", reason).put("instance_exit", exit);
                } catch (Exception error) {
                    Log.e("M1-ERR", "smoke boot", error);
                }
                Smoke.write(dir, Smoke.BOOT, json);
                // M5-06: the same boot, for the inet gate check, with the App's own inet answer.
                Smoke.write(dir, Smoke.INETGATE, Smoke.inetgate(json, variant, debuggable));
                // M6-07: the control channel, through to the guest's adbd (release-smoke ctl).
                if (completed && debuggable) ctlSmokeLater(dir, variant, debuggable);
            }
            @Override public void run() {
                try {
                    // The guest's EGL does not retry: the backend listens before init starts.
                    GFX_READY.await(10, TimeUnit.SECONDS);
                    ProcessBuilder builder = new ProcessBuilder(directory + "/libapposexec.so",
                            directory + "/libapposloader.so", "@boot", "/system/bin/init", "selinux_setup");
                    builder.directory(dir);
                    builder.redirectErrorStream(true);
                    builder.environment().clear();
                    builder.environment().put("PATH", "/product/bin:/apex/com.android.runtime/bin:"
                            + "/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:"
                            + "/odm/bin:/vendor/bin:/vendor/xbin");
                    builder.environment().put("APPOS_GUEST_DIR", Systems.relativeRoot(imageId));
                    if (entry != null && entry.status == Catalog.Status.VERIFIED) {
                        if (entry.buildId != null) {
                            builder.environment().put("APPOS_EXPECT_BUILD", entry.buildId);
                        }
                        String kernelSha = entry.indexes != null ? entry.indexes.get("kernel.jsonl") : null;
                        if (kernelSha != null) {
                            builder.environment().put("APPOS_EXPECT_KERNEL_SHA256", kernelSha);
                        }
                    }
                    if (GFX_START.get() == 0) builder.environment().put("APPOS_GFX_HOST", GFX_NAME);
                    gateOpen = outboundGate(builder, false, guestNet);
                    Log.i(TAG, "resident: outbound gate " + (gateOpen ? "open" : "shut")
                            + " (客户机联网 " + (guestNet ? "on" : "off or unconfirmed") + ")");
                    // M6-07 (docs/12 §6.2): the control channel; the service connects to it
                    // before the guest runs, and the machine ends when it closes.
                    // M7-05: the service's dns-query, answered by the phone's resolver.
                    HostNet.serveCtl();
                    Ctl.setOnShutdown(new Runnable() {
                        @Override public void run() {
                            userShutdown.set(true);
                            stages.markUserShutdown();
                        }
                    });
                    String ctl = Ctl.listen();
                    if (ctl != null) builder.environment().put(Ctl.ENV, ctl);
                    // M7-09 (docs/12 §11.2): the phone's battery, sent once the service says hello.
                    Battery.instanceStarted(getApplicationContext());
                    // M8-02 (docs/12 §11.4): the phone's accelerometer, as the guest asks for it.
                    Sensors.instanceStarted(getApplicationContext());
                    since = Power.uptimeTicks() - 10;
                    residentStartTicks = since;
                    started = SystemClock.elapsedRealtime();
                    if (BOOT_CANCELLED.get()) {
                        userShutdown.set(true);
                        stages.markUserShutdown();
                        Log.i(TAG, "resident: boot cancelled before process start");
                        return;
                    }
                    Process process = builder.start();
                    residentProcess = process;
                    residentUserShutdown = userShutdown;
                    activeBootStages = stages;
                    handleStageUpdate(stages.start(started));
                    if (BOOT_CANCELLED.get()) {
                        shutDown();
                    }
                    bootTicker = java.util.concurrent.Executors.newSingleThreadScheduledExecutor(
                            new java.util.concurrent.ThreadFactory() {
                                @Override public Thread newThread(Runnable r) {
                                    Thread t = new Thread(r, "appos-boot-watch");
                                    t.setDaemon(true);
                                    return t;
                                }
                            });
                    bootTicker.scheduleAtFixedRate(new Runnable() {
                        @Override public void run() {
                            try {
                                handleStageUpdate(stages.tick(SystemClock.elapsedRealtime()));
                            } catch (Throwable error) {
                                Log.w(TAG, "boot: ticker error: " + error);
                            }
                        }
                    }, 1000L, 1000L, TimeUnit.MILLISECONDS);
                    // M6-11: the clipboard stream, once the service attaches to Ctl.
                    Clipboard.instanceStarted(getApplicationContext());
                    // M8-01 (docs/12 §11.3): the guest's sound, stream after stream.
                    Audio.instanceStarted(getApplicationContext());
                    // M7-04 (docs/12 §5.2): the guest agent's stream, and at boot its install.
                    Agent.instanceStarted(getApplicationContext());
                    // M7-05 (docs/12 §5.5): follow the phone's network for the agent.
                    HostNet.instanceStarted(getApplicationContext());
                    // M6-12: the foreground service, with 后台继续运行 on.
                    InstanceService.apply(app);
                    Log.i(TAG, "resident instance started, gfx " + GFX_START.get());
                    File logFile = Systems.instanceLog(dir, imageId);
                    File logDir = logFile.getParentFile();
                    if (logDir != null) logDir.mkdirs();
                    try (java.io.InputStream in = process.getInputStream();
                         FileOutputStream log = new FileOutputStream(logFile)) {
                        byte[] buf = new byte[65536];
                        long kept = 0;
                        int n;
                        while ((n = in.read(buf)) > 0) {
                            if (kept < INSTANCE_LOG_CAP) { log.write(buf, 0, n); kept += n; }
                            storeScan.feed(buf, n);
                            BootStages.Update stageUpd = stages.feedBytes(buf, n, SystemClock.elapsedRealtime());
                            handleStageUpdate(stageUpd);
                            if (stageUpd.bootCompletedNow && bootTicker != null) {
                                bootTicker.shutdown();
                            }
                            if (watch == null) booted.feed(buf, n);
                            if (watch != null && watch.feed(buf, n)) {
                                Log.i(TAG, "resident instance: sys.boot_completed");
                                bootRecord(true, null);
                            }
                            // M7-04 / M9-05 D12: once per boot, only for API >= 34 (agent minSdkVersion=34).
                            if (booted.seen() && guestApi >= 34) Agent.booted(app);
                        }
                    }
                    exit = process.waitFor();
                    Log.i(TAG, "resident instance exit " + exit);
                } catch (Exception error) {
                    Log.e("M1-ERR", "resident instance", error);
                } finally {
                    if (bootTicker != null) {
                        bootTicker.shutdownNow();
                        try {
                            bootTicker.awaitTermination(2, TimeUnit.SECONDS);
                        } catch (InterruptedException ignored) {
                            Thread.currentThread().interrupt();
                        }
                    }
                    final boolean storeMismatch = StoreVersion.mismatch(storeScan, exit, booted.seen());
                    boolean wasUserShutdown = userShutdown.get() || POWERING_OFF.get();
                    if (!wasUserShutdown && !storeMismatch && Ctl.awaitCleanShutdown(500)) {
                        wasUserShutdown = true;
                        stages.markUserShutdown();
                    }
                    Ctl.setOnShutdown(null);
                    BootStages.Update endUpd = stages.onExit(exit, wasUserShutdown, storeMismatch,
                            SystemClock.elapsedRealtime());
                    handleStageUpdate(endUpd);
                    BootStages.Snapshot endSnap = endUpd.snapshot;
                    Log.i(TAG, "boot: final id=" + imageId
                            + " outcome=" + (endSnap.outcome != null ? endSnap.outcome.id : "none")
                            + " stage=" + endSnap.stage.id
                            + " reason=" + (endSnap.reason != null ? endSnap.reason.code : "none")
                            + " exit=" + exit
                            + " user_shutdown=" + wasUserShutdown
                            + " zygote_restarts=" + endSnap.zygoteRestarts);
                    if (storeMismatch) {
                        Log.w(TAG, "store version mismatch: the store needs unpacking again (instance exit "
                                + exit + "): " + storeScan.detail());
                    }
                    if (watch != null && !watch.seen()) {
                        bootRecord(false, started < 0 ? "instance did not start"
                                : storeMismatch ? "store version mismatch"
                                : "instance ended before sys.boot_completed");
                    }
                    // The service has killed the rest by now; what slipped past it goes here.
                    final int swept = Power.sweep(since);
                    Log.i(TAG, "shutdown: instance ended (exit " + exit + "), swept " + swept);
                    residentProcess = null;
                    residentUserShutdown = null;
                    activeBootStages = null;
                    // M6-09: developer mode ends with the instance (docs/12 §12).
                    DevMode.instanceEnded();
                    // M6-11: and the clipboard stream.
                    Clipboard.instanceEnded();
                    Audio.instanceEnded();
                    // M7-04: and the agent's stream.
                    Agent.instanceEnded();
                    HostNet.instanceEnded();
                    Battery.instanceEnded();
                    Sensors.instanceEnded();
                    POWERING_OFF.set(false);
                    BOOT_CANCELLED.set(false);
                    runningImageId = null;
                    residentStartTicks = -1;
                    Exclusive.APP.endGuest();
                    RESIDENT.set(false);
                    // M6-12: and the foreground service.
                    InstanceService.apply(app);
                    offStoreId = imageId;
                    offStoreName = Unpack.current(dir, imageId);
                    offStoreMismatch = storeMismatch;
                    final BootStages.Snapshot finalSnap = endSnap;
                    final boolean alreadyDispatched = failureDispatched.get();
                    final Main main = current;
                    if (main != null) {
                        main.runOnUiThread(new Runnable() {
                            @Override public void run() {
                                main.onResidentEnded(imageId, storeMismatch, finalSnap, appVersion, alreadyDispatched);
                            }
                        });
                    } else if (!alreadyDispatched && !storeMismatch && finalSnap != null
                            && finalSnap.outcome == BootStages.Outcome.FAILED
                            && isRunErrorReason(finalSnap.reason)) {
                        dispatchRunFailure(app, imageId, finalSnap, appVersion);
                    }
                }
            }
        }, "appos-resident").start();
    }

    // --- M6-12: background (docs/12 §9.2-§9.4; docs/11 F-RUN-04, F-RUN-05) ---------------
    //
    // While the instance runs and 后台继续运行 is on, InstanceService holds a specialUse
    // foreground service (started and stopped with the instance, above, and by the setting).
    // Off, nothing is done to the guest when the App leaves: the host pauses it when it does.
    // Back in front: the redraw is the graphics channel's own, surfaceCreated's gfxSetWindow on
    // the new Surface (the backend reposts its last frame, appos_gfx_set_window); after more
    // than AWAY_WAKE_MS away the guest also gets `input keyevent WAKEUP` through its adbd
    // (Power.guestKey), so it refreshes the clock and the network state as on a screen-on.

    /** Away longer than this, the guest gets a WAKEUP on the App's return (§9.2: 60 s). */
    static final long AWAY_WAKE_MS = 60000;
    /** docs/12 §9.3's optional part: KEYCODE_SLEEP for the guest when the App leaves, and
     * KEYCODE_WAKEUP when it is back (M6-12 report: off, see there why). */
    static final boolean SLEEP_WHEN_AWAY = false;
    private static long leftAt, composesAtLeave = -1;
    private AlertDialog ppkDialog;

    /** The backend's count of the guest's compositions (its status JSON), or -1. */
    private static long composes() {
        if (GFX_START.get() != 0) return -1;
        try {
            return new JSONObject(gfxStatus()).optLong("composes", -1);
        } catch (Throwable error) {
            return -1;
        }
    }

    @Override protected void onStart() {
        super.onStart();
        if (designPreview) return;
        if (!residentMode || !RESIDENT.get()) {
            leftAt = 0;
            return;
        }
        // A start the system refused while the App was leaving gets another go in front.
        InstanceService.apply(this);
        // M7-05 (docs/12 §5.5): the host may have frozen the App meanwhile (后台继续运行：关),
        // with the phone's network callbacks unhandled: the state as it is now, once.
        HostNet.resync();
        // M7-09: and the battery reading, which the guest kept from before (§11.2).
        Battery.resync();
        if (leftAt == 0) return;
        long away = SystemClock.elapsedRealtime() - leftAt;
        leftAt = 0;
        long now = composes();
        // How many frames the guest composed for the backend while the App was away (§9.3).
        Log.i(TAG, "background: back after " + away / 1000 + " s (" + (InstanceService.keepRunning(this)
                ? "kept running" : "host may have paused it") + "), composes while away "
                + (now >= 0 && composesAtLeave >= 0 ? now - composesAtLeave : -1));
        if (SLEEP_WHEN_AWAY || away > AWAY_WAKE_MS) {
            Power.guestKey("KEYCODE_WAKEUP", "back after " + away / 1000 + " s");
        }
    }

    @Override protected void onStop() {
        if (!designPreview && residentMode && RESIDENT.get() && !isChangingConfigurations()) {
            leftAt = SystemClock.elapsedRealtime();
            composesAtLeave = composes();
            Log.i(TAG, "background: left (" + (InstanceService.keepRunning(this)
                    ? "foreground service" : "no foreground service") + ")");
            if (SLEEP_WHEN_AWAY) Power.guestKey("KEYCODE_SLEEP", "left");
        }
        super.onStop();
    }

    /** §9.4: the child process limit read again on each return while the guest runs; on (and
     * not waived for this boot, ppkWaived), a dialog says so and offers 关机. */
    private void phantomWhileRunning() {
        String[] ppk = Power.phantomMonitor(this);
        if (!"on".equals(ppk[0]) || ppkWaived) return;
        Log.w(TAG, "ppk: monitor on while the guest runs (" + ppk[1] + ")");
        if (ppkDialog != null && ppkDialog.isShowing()) return;
        ppkDialog = new AlertDialog.Builder(this)
                .setTitle(R.string.ppk_running_title)
                .setMessage(getString(R.string.ppk_running_message, ppk[1]))
                .setPositiveButton(R.string.ppk_running_ok, null)
                .setNegativeButton(R.string.power_shutdown, new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) { confirmPowerOff(); }
                })
                .show();
    }

    // --- M6-07: release-smoke "ctl" (tools/release-smoke.sh), over the control channel ---

    static void ctlSmokeLater(final java.io.File dir, final String variant, final boolean debuggable) {
        new Thread(new Runnable() {
            @Override public void run() { Smoke.write(dir, "ctl", ctlSmoke(variant, debuggable)); }
        }, "appos-ctl-smoke").start();
    }

    private static String ctlError(Ctl.Session s, String op, Object[] kv) {
        try {
            Ctl.Reply r = s.call(op, kv, null, 10000);
            if (r.fd != null) Ctl.closeFd(r.fd);
            return r.header.ok() ? "ok" : r.header.str("error");
        } catch (Exception error) {
            return error.toString();
        }
    }

    /** The release-smoke variant's walk over the channel, after the boot. */
    static org.json.JSONObject ctlSmoke(String variant, boolean debuggable) {
        org.json.JSONObject json = Smoke.record("ctl", "fail", variant, debuggable);
        try {
            json.put("ctl_name", Ctl.listening());
            Ctl.Session s = Ctl.await(30000);
            Ctl.Header h = Ctl.hello();
            json.put("hello_pid", h == null ? -1 : h.num("pid", -1)).put("peer_uid_ok", Ctl.peerUidOk());
            json.put("refused_port", ctlError(s, "open-local", new Object[] {"proto", "tcp", "port", 1}));
            json.put("bad_proto", ctlError(s, "open-local", new Object[] {"proto", "udp", "port", 5555}));
            json.put("unknown_pipe", ctlError(s, "open-pipe", new Object[] {"name", "appos.smoke-none"}));
            // adbd listens some time around the boot's end: try for a minute.
            long start = android.os.SystemClock.elapsedRealtime();
            String local = "none";
            int attempts = 0;
            android.os.ParcelFileDescriptor pfd = null;
            while (android.os.SystemClock.elapsedRealtime() - start < 60000) {
                attempts++;
                try {
                    pfd = Ctl.openLocal(5555, 10000);
                    local = "ok";
                    break;
                } catch (Ctl.CtlException error) {
                    local = error.error;
                    Thread.sleep(1000);
                }
            }
            json.put("local_tcp_5555", local).put("attempts", attempts)
                    .put("local_ms", android.os.SystemClock.elapsedRealtime() - start);
            if (pfd != null) {
                try (android.os.ParcelFileDescriptor held = pfd;
                     java.io.FileInputStream in = new java.io.FileInputStream(held.getFileDescriptor());
                     java.io.FileOutputStream out = new java.io.FileOutputStream(held.getFileDescriptor());
                     com.jacksonlin.labs.appos.adb.AdbConnection adb = com.jacksonlin.labs.appos.adb.AdbConnection.connect(in, out)) {
                    com.jacksonlin.labs.appos.adb.ShellResult id = adb.shell("id");
                    json.put("adb_id", new String(id.stdout, java.nio.charset.StandardCharsets.UTF_8).trim())
                            .put("adb_exit", id.exitCode);
                }
            }
            boolean pass = "ok".equals(local) && json.optInt("adb_exit", -1) == 0
                    && json.optString("adb_id").contains("uid=2000(shell)")
                    && "ECONNREFUSED".equals(json.optString("refused_port"))
                    && "EPROTONOSUPPORT".equals(json.optString("bad_proto"))
                    && "ENOENT".equals(json.optString("unknown_pipe"))
                    && Ctl.peerUidOk() && json.optLong("hello_pid", -1) > 0;
            json.put("result", pass ? "pass" : "fail");
        } catch (Exception error) {
            Log.e("M1-ERR", "ctl smoke", error);
            try { json.put("error", error.toString()); } catch (Exception ignored) { }
        }
        return json;
    }

    private static void line(OutputStreamWriter out, String text) throws Exception {
        out.write(text);
        out.write('\n');
        out.flush();
        Log.i(TAG, text);
    }

    private static String record(String check, String name, String result, JSONObject detail) throws Exception {
        return new JSONObject().put("check", check).put("case", name)
                .put("result", result).put("detail", detail).toString();
    }

    private static String readContext() {
        try (BufferedReader in = new BufferedReader(new InputStreamReader(
                new FileInputStream("/proc/self/attr/current"), StandardCharsets.UTF_8))) {
            String text = in.readLine();
            return text == null ? "empty" : text.replace("\0", "");
        } catch (Exception error) {
            return "unreadable: " + error;
        }
    }

    /** M9-06: validates the one-time run-as token staged by tools/device-run.sh (high-entropy
     * token bound to target image id and case filter) and returns its target image id, or null
     * if absent/mismatched (prevents unprivileged apps from invoking debug harness reset). */
    private String consumeDeviceRunToken(String token, String filter) {
        if (Flavor.RELEASE || token == null || token.isEmpty() || filter == null || filter.isEmpty()) return null;
        File tokFile = new File(getFilesDir(), "device_run_token");
        try {
            java.nio.file.Path p = tokFile.toPath();
            if (!Systems.isRealRegularFile(p)) return null;
            byte[] raw = java.nio.file.Files.readAllBytes(p);
            if (raw.length == 0 || raw.length > 256) return null;
            String[] parts = new String(raw, StandardCharsets.UTF_8).trim().split(" ");
            if (parts.length != 3) return null;
            String expected = parts[0], img = parts[1], expectedFilter = parts[2];
            if (!token.equals(expected) || !filter.equals(expectedFilter) || !Systems.isValidId(img)) return null;
            tokFile.delete();
            return img;
        } catch (Exception error) {
            Log.w(TAG, "harness: token check failed: " + error);
            return null;
        }
    }

    private int runLoader(OutputStreamWriter out, String filter, String testImageId) throws Exception {
        String directory = getApplicationInfo().nativeLibraryDir;
        ProcessBuilder builder = new ProcessBuilder(
                directory + "/libapposexec.so", directory + "/libapposloader-test.so", filter);
        builder.directory(getFilesDir());
        builder.environment().put("APPOS_GUEST_DIR", Systems.relativeRoot(testImageId));
        if (GFX_START.get() == 0) builder.environment().put("APPOS_GFX_HOST", GFX_NAME);
        outboundGate(builder, true, false);
        // M7-09: a debug test run gets Battery's hook, for m7_09's device case to hand its
        // instance the phone's reading and compare the guest's with it (Battery.testHook).
        if (!Flavor.RELEASE) {
            String battery = Battery.testHook(getApplicationContext());
            if (battery != null) builder.environment().put("APPOS_TEST_BATTERY", battery);
            // M8-01: and Audio's hook, for m8_01_audio to play its instance's appos.pcm with the
            // resident code and to fetch the guest's tone tool (Audio.testHook).
            String audio = Audio.testHook(getApplicationContext());
            if (audio != null) builder.environment().put("APPOS_TEST_AUDIO", audio);
            // M8-02: and Sensors' hook, for m8_02_accel's real sample and the Activity's geometry.
            String sensors = Sensors.testHook(getApplicationContext());
            if (sensors != null) builder.environment().put("APPOS_TEST_SENSORS", sensors);
        }
        Process process = builder.start();
        // stderr never contaminates the JSON stream or fills an unread pipe.
        Thread errors = new Thread(new Runnable() {
            @Override public void run() {
                try (BufferedReader in = new BufferedReader(new InputStreamReader(
                        process.getErrorStream(), StandardCharsets.UTF_8))) {
                    String text;
                    while ((text = in.readLine()) != null) Log.e("M1-ERR", text);
                } catch (Exception error) { Log.e("M1-ERR", "stderr reader", error); }
            }
        }, "m1-stderr");
        errors.start();
        try (BufferedReader in = new BufferedReader(new InputStreamReader(
                process.getInputStream(), StandardCharsets.UTF_8))) {
            String text;
            while ((text = in.readLine()) != null) {
                new JSONObject(text);
                if (!DONE.equals(text)) line(out, text);
            }
        }
        int exit = process.waitFor();
        errors.join();
        return exit;
    }

    /** M4-01/M9-06: the resident instance keeps the guest's /data; a test run starts without it,
     * as the cases expect. Only /data and its encryption marker under systems/<id>/rw:
     * device-run stages the cases' probes in rw/metadata before the run. */
    private int resetGuestData(String testImageId) {
        try {
            ProcessBuilder builder = new ProcessBuilder("/system/bin/sh", "-c",
                    "chmod -R u+rwX \"$1/rw/data\" 2>/dev/null;"
                    + " rm -rf \"$1/rw/data\" \"$1/rw/vdc-encrypted\"",
                    "appos-reset", Systems.relativeRoot(testImageId));
            builder.directory(getFilesDir());
            builder.redirectErrorStream(true);
            Process process = builder.start();
            process.getInputStream().close();
            return process.waitFor();
        } catch (Exception error) {
            Log.e("M1-ERR", "guest data reset", error);
            return -1;
        }
    }

    private void execute(String token, String filter) {
        String testImageId = consumeDeviceRunToken(token, filter);
        if (testImageId == null) {
            Log.w(TAG, "harness: refused unauthorized run_id");
            return;
        }
        String message = "M1 finished. Results: files/results.jsonl";
        try (OutputStreamWriter out = new OutputStreamWriter(
                new FileOutputStream(new File(getFilesDir(), "results.jsonl")), StandardCharsets.UTF_8)) {
            line(out, record("harness", "run", "info", new JSONObject().put("run_id", token)
                    .put("case_filter", filter).put("image_id", testImageId)
                    .put("selinux_context", readContext())
                    .put("sdk", Build.VERSION.SDK_INT).put("device", Build.DEVICE)));
            // The display comes with the Activity; give it a moment before the loader starts.
            GFX_READY.await(5, TimeUnit.SECONDS);
            String gfx;
            try { gfx = GFX_START.get() == Integer.MIN_VALUE ? "no surface" : gfxStatus(); }
            catch (Throwable error) { gfx = error.toString(); }
            line(out, record("harness", "gfx", "info", new JSONObject()
                    .put("start", GFX_START.get()).put("status", gfx)));
            line(out, record("harness", "guest-data", "info", new JSONObject()
                    .put("reset_exit", resetGuestData(testImageId))));
            // M5-09: the App's unpack driver on the real zip, in a directory of its own.
            if (filter.equals("all") || filter.startsWith("m5_09") || "m5_09".startsWith(filter)) {
                for (String row : UnpackCheck.run(this)) line(out, row);
            }
            try {
                int exit = runLoader(out, filter, testImageId);
                line(out, record("harness", "loader-exit", exit == 0 ? "pass" : "fail",
                        new JSONObject().put("exit", exit)));
                if (exit != 0) message = "M1 loader exit=" + exit;
            } catch (Exception error) {
                message = "M1 harness failed: " + error;
                line(out, record("harness", "loader-exit", "fail",
                        new JSONObject().put("error", error.toString())));
            }
            line(out, DONE);
        } catch (Exception error) {
            message = "M1 result writer failed: " + error;
            Log.e("M1-ERR", message, error);
        }
        final String finalMessage = message;
        runOnUiThread(new Runnable() {
            @Override public void run() { status.setText(finalMessage); }
        });
    }
}
