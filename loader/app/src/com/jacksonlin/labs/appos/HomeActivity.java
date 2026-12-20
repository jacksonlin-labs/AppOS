package com.jacksonlin.labs.appos;

import android.Manifest;
import android.app.Activity;
import android.app.ActivityManager;
import android.content.ContentResolver;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.StatFs;
import android.os.SystemClock;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.text.format.DateFormat;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.Toast;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * M10-02 (01-方案 D7, D8, §4.1; docs/design/screens/home.html): the home screen, the image
 * library. 我的系统 lists the versions on this phone (installed, running, or being prepared:
 * download → verify → unpack, the card's three steps in step with the notification); 可下载的官方镜像
 * lists the catalog, each with 下载, and 导入 zip. .Main opens it when no instance runs; 启动
 * hands back to .Main (Main.requestBoot), which boots. Back leaves the App; a guest that runs
 * keeps running behind it.
 *
 * One job at a time (Exclusive.APP): while a download, import or unpack runs, or a guest runs,
 * the other 下载 and 导入 zip are greyed out with a note at the top of the list saying why.
 *
 * Debug builds: {@code --es state empty|installed|downloading|running|dark} draws the design's
 * five states from a fixed sample (no disk, no jobs), {@code --es dump <name>} writes the view tree
 * (UiTreeDump), the way DesignPreviewActivity's {@code --es page home} forwards here.
 */
public final class HomeActivity extends Activity {
    private static final String TAG = "M1";
    static final String EXTRA_IMAGE = "image";
    /** ConsentActivity, once agreed: what the user had asked for before the license. */
    static final String EXTRA_ACTION = "action";
    static final String ACTION_DOWNLOAD = "download", ACTION_IMPORT = "import";
    private static final int ASK_NOTIFY = 1, ASK_NOTIFY_IMPORT = 2, PICK_ZIP = 3;
    /** Rows below this API level fold under 更早的版本. */
    private static final int OLDER_API = 30;
    private static final long TICK_MS = 500;
    private static final double MIB = 1024.0 * 1024.0, GIB = MIB * 1024.0;
    /** Where the picker opens: the host's Download folder (docs/11 F-IMG-06). */
    private static final Uri DOWNLOADS = DocumentsContract.buildDocumentUri(
            "com.android.externalstorage.documents", "primary:Download");

    private final Handler handler = new Handler(Looper.getMainLooper());
    private Catalog catalog;
    private LinearLayout content;
    private boolean visible, sample, olderOpen;
    private String sampleState;
    /** What was read from disk (reload): systems, device, storage. */
    private Disk disk;
    private int generation;
    private String drawnKey, liveKey;
    private String pendingDownload, note;
    // Updated in place between rebuilds.
    private Ui.ProgressBlock progress;
    private Ui.Steps3 steps;
    private Ui.CardHead runningHead;
    private String runningTitle;
    private long speedAt, speedBytes;
    private double speed;
    private Ui.Overlay activeDialog;
    private static final String PREF_UNVERIFIED_MUTE_PREFIX = "unverified_mute_";

    // ---------- What the page shows ----------

    /** One version on this phone. */
    static final class Sys {
        final Catalog.Entry entry;
        final Systems.StoreState store;
        /** Last boot, or 0: never booted. */
        final long lastUsedMs;
        final long storeBytes, rwBytes;
        final int apps;
        /** The zip is still on the phone (keep-zip): a store that needs unpacking again can be. */
        boolean zipKept;

        Sys(Catalog.Entry entry, Systems.StoreState store, long lastUsedMs, long storeBytes, long rwBytes, int apps) {
            this.entry = entry;
            this.store = store;
            this.lastUsedMs = lastUsedMs;
            this.storeBytes = storeBytes;
            this.rwBytes = rwBytes;
            this.apps = apps;
        }
    }

    /** The disk's side of the page, read off the UI thread. */
    static final class Disk {
        final Map<String, Sys> systems = new LinkedHashMap<>();
        /** Versions refused by the unpacker as unsupported layout (last-run.json unpack_unsupported). */
        final Map<String, RunRecord> unsupported = new LinkedHashMap<>();
        /** Downloads left part-way (files/image/<id>.zip.part.state): the bytes trusted so far. */
        final Map<String, Long> partial = new LinkedHashMap<>();
        String model, release;
        boolean supported;
        long memBytes, freeBytes;
        Wizard.Check check = Wizard.Check.NONE;
    }

    /** The job's side: a download, an import or an unpack in flight, or a download paused. */
    static final class Prep {
        String id;
        boolean importing, paused, unpackOnly, metered;
        /** 0 download, 1 verify, 2 unpack. */
        int step;
        /** 0..1, or < 0: no figure (a spinner's worth of waiting). */
        double fraction = -1;
        String phase = "", detail = "";
        long done, total;
        boolean counting;
    }

    // ---------- Lifecycle ----------

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        try {
            catalog = Unpack.loadCatalog(this);
        } catch (Exception error) {
            throw new IllegalStateException("descriptor", error);
        }
        Intent intent = getIntent();
        sampleState = Flavor.RELEASE ? null : intent.getStringExtra(DesignPreviewActivity.EXTRA_STATE);
        sample = sampleState != null;
        if (sample) {
            String theme = intent.getStringExtra(DesignPreviewActivity.EXTRA_THEME);
            DesignPreviewActivity.applyTheme(this, "dark".equals(sampleState) ? "dark" : theme != null ? theme : "light");
            final boolean warnPreview = "unverified-warning".equals(sampleState);
            final boolean errPreview = sampleState.startsWith("run-error");
            disk = sampleDisk((warnPreview || errPreview) ? "installed" : sampleState);
            render();
            final String dump = intent.getStringExtra(DesignPreviewActivity.EXTRA_DUMP);
            if (warnPreview || errPreview) {
                handler.post(new Runnable() {
                    @Override public void run() {
                        if (isFinishing() || isDestroyed()) return;
                        Ui.Overlay ov;
                        if (warnPreview) {
                            Catalog.Entry sample15 = catalog.byDefault();
                            for (Catalog.Entry e : catalog.all()) {
                                if ("15".equals(e.release)) { sample15 = e; break; }
                            }
                            ov = showUnverifiedWarning(sample15, null);
                        } else {
                            ov = showRunErrorPreview(sampleState);
                        }
                        if (dump != null && ov != null) {
                            final View decor = ov.dialog.getWindow().getDecorView();
                            decor.postDelayed(new Runnable() {
                                @Override public void run() { UiTreeDump.dump(HomeActivity.this, dump, decor); }
                            }, Tokens.DURATION_BASE * 4);
                        }
                    }
                });
            } else if (dump != null) {
                final View root = getWindow().getDecorView();
                root.postDelayed(new Runnable() {
                    @Override public void run() { UiTreeDump.dump(HomeActivity.this, dump, root); }
                }, Tokens.DURATION_BASE * 4);
            }
            return;
        }
        // The window's features now (Ui.screen); the page is drawn once the disk is read (reload),
        // not as an empty library first.
        content = Ui.screen(this);
        leaveOnBack();
        act(intent);
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (!sample) act(intent);
    }

    /** ConsentActivity's way back: the download or import asked for before the license. */
    private void act(Intent intent) {
        String action = intent.getStringExtra(EXTRA_ACTION);
        String id = intent.getStringExtra(EXTRA_IMAGE);
        intent.removeExtra(EXTRA_ACTION);
        if (ACTION_DOWNLOAD.equals(action) && Systems.isValidId(id)) download(id);
        else if (ACTION_IMPORT.equals(action)) importZip();
    }

    @Override protected void onResume() {
        super.onResume();
        visible = true;
        if (sample) return;
        if (Main.setupPending()) {
            // 设置's 全部清除 (or 删除镜像 on the last one) asked for the setup again: .Main routes it
            // (welcome, check, PPK), then comes back here.
            startActivity(new Intent(this, Main.class).setAction(Intent.ACTION_MAIN)
                    .addCategory(Intent.CATEGORY_LAUNCHER).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP));
            finish();
            return;
        }
        reload();
        tick();
    }

    @Override protected void onPause() {
        visible = false;
        handler.removeCallbacksAndMessages(null);
        super.onPause();
    }

    @Override protected void onDestroy() {
        dismissDialog();
        super.onDestroy();
    }

    private void dismissDialog() {
        if (activeDialog != null && activeDialog.dialog.isShowing()) activeDialog.dialog.dismiss();
        activeDialog = null;
    }

    /** A page this screen opened (settings, the license, the picker): it comes back here. */
    private boolean openedOwnPage;

    @Override public void startActivityForResult(Intent intent, int requestCode, Bundle options) {
        openedOwnPage = true;
        super.startActivityForResult(intent, requestCode, options);
    }

    /** With a guest running, the icon and the notification go back to the guest (D7): this
     * screen leaves the task when the user leaves it for another App or the launcher. */
    @Override protected void onStop() {
        super.onStop();
        boolean own = openedOwnPage;
        openedOwnPage = false;
        if (!sample && !own && !isChangingConfigurations() && Main.runningId() != null) finish();
    }

    /** Back leaves the App (D7); a guest that runs keeps running, and the icon goes back to it.
     * Wired to both OnBackInvokedCallback (Android 16+/targetSdk 36) and onBackPressed (Android 14/15
     * where enableOnBackInvokedCallback defaults to false). */
    private void leaveOnBack() {
        getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                new OnBackInvokedCallback() {
                    @Override public void onBackInvoked() {
                        performLeaveBack();
                    }
                });
    }

    @SuppressWarnings("deprecation")
    @Override public void onBackPressed() {
        if (sample) {
            super.onBackPressed();
            return;
        }
        performLeaveBack();
    }

    private void performLeaveBack() {
        if (Main.runningId() != null) {
            moveTaskToBack(true);
            finish();
        } else {
            Main.leaveApp();
            finishAffinity();
        }
    }

    // ---------- Reading the state ----------

    /** The disk, on a thread of its own; the page is drawn again with what it finds. */
    private void reload() {
        final int gen = ++generation;
        final File files = getFilesDir();
        new Thread(new Runnable() {
            @Override public void run() {
                final Disk d = readDisk(files);
                handler.post(new Runnable() {
                    @Override public void run() {
                        if (gen != generation || isFinishing()) return;
                        disk = d;
                        render();
                    }
                });
            }
        }, "home-reload").start();
    }

    private Disk readDisk(File files) {
        Disk d = new Disk();
        for (Catalog.Entry e : catalog.all()) {
            try {
                long part = partialBytes(files, e.id);
                if (part > 0) d.partial.put(e.id, part);
                Systems.Info info = Systems.inspect(files, e, Main.refusedStoreFor(e.id));
                RunRecord run = RunRecord.read(files, e.id);
                if (info.storeState == Systems.StoreState.NONE) {
                    if (run != null && run.reason == BootStages.Reason.UNPACK_UNSUPPORTED) {
                        d.unsupported.put(e.id, run);
                    }
                    continue;
                }
                Sys sys = new Sys(e, info.storeState, run != null ? run.timestampMs : 0,
                        info.usage.storeBytes, info.usage.rwBytes, Systems.installedApps(files, e.id));
                sys.zipKept = Unpack.zip(files, e).isFile();
                d.systems.put(e.id, sys);
            } catch (RuntimeException error) {
                Log.w(TAG, "home: " + e.id + ": " + error);
            }
        }
        d.model = Build.MODEL;
        d.release = Build.VERSION.RELEASE;
        d.supported = "panther".equals(Build.DEVICE) || "redfin".equals(Build.DEVICE);
        ActivityManager.MemoryInfo mem = new ActivityManager.MemoryInfo();
        getSystemService(ActivityManager.class).getMemoryInfo(mem);
        d.memBytes = mem.totalMem;
        d.freeBytes = available(files);
        d.check = SelfCheckRun.check(SelfCheckRun.cached(this));
        return d;
    }

    /** The first line of <id>.zip.part.state (Fetch): the offset trusted so far; 0 for none. */
    private static long partialBytes(File files, String id) {
        File state = Systems.zipPartState(files, id);
        if (!state.isFile()) return 0;
        try (BufferedReader in = new BufferedReader(new InputStreamReader(new FileInputStream(state),
                StandardCharsets.US_ASCII))) {
            String line = in.readLine();
            return line == null ? 0 : Math.max(0, Long.parseLong(line.trim()));
        } catch (IOException | NumberFormatException error) {
            return 0;
        }
    }

    private static long available(File files) {
        try {
            return new StatFs(files.getPath()).getAvailableBytes();
        } catch (IllegalArgumentException error) {
            return -1;
        }
    }

    /** What decides the page's layout from the jobs and the guest; a change reads the disk again. */
    private String liveKey() {
        ImageJob j = ImageJob.latest();
        Unpack.Job u = Unpack.job();
        return (j == null ? "-" : j.imageId + j.phase + j.importing() + j.meteredAllowed() + (j.offset > 0))
                + "|" + (u == null ? "-" : u.imageId) + "|" + Main.runningId() + "|" + ImageJob.current();
    }

    private void tick() {
        if (!visible || sample) return;
        String key = liveKey();
        if (!key.equals(liveKey)) {
            liveKey = key;
            reload();
        } else {
            update();
        }
        handler.postDelayed(new Runnable() {
            @Override public void run() { tick(); }
        }, TICK_MS);
    }

    /** The job in flight (a download, an import or an unpack), as its card shows it; null when
     * none. It alone holds the App's one job: it locks the other downloads and the boots. */
    private Prep active() {
        if (sample) return "downloading".equals(sampleState) ? samplePrep() : null;
        ImageJob j = ImageJob.latest();
        if (j != null && !j.phase.ended()) return fromJob(j);
        Unpack.Job u = Unpack.job();
        if (u != null) {
            Prep p = new Prep();
            p.id = u.imageId;
            p.unpackOnly = true;
            p.step = 2;
            p.phase = getString(R.string.home_phase_unpack);
            p.fraction = u.percent / 100.0;
            return p;
        }
        return null;
    }

    /** Downloads paused or left part-way, newest first: this run's paused job, then what the disk
     * kept (a paused download outlives the process: 继续下载 goes on from its offset). */
    private List<Prep> paused(Prep active) {
        List<Prep> out = new ArrayList<>();
        if (sample || disk == null) return out;
        ImageJob j = ImageJob.latest();
        // A pause with no byte yet leaves nothing to go on from (no .part.state): it reads as not
        // downloaded, before a restart as after (§4.1: from the disk).
        if (j != null && j.phase == ImageJob.Phase.PAUSED && !j.importing() && j.offset > 0
                && disk.partial.containsKey(j.imageId)
                && (active == null || !j.imageId.equals(active.id))) {
            out.add(fromJob(j));
        }
        for (Map.Entry<String, Long> part : disk.partial.entrySet()) {
            String id = part.getKey();
            Sys sys = disk.systems.get(id);
            // A store that needs unpacking again may be getting its image again (重新获取镜像).
            if (active != null && id.equals(active.id)
                    || sys != null && sys.store != Systems.StoreState.MISMATCH) continue;
            boolean listed = false;
            for (Prep p : out) listed |= p.id.equals(id);
            if (listed) continue;
            Catalog.Entry e = catalog.get(id);
            Prep p = new Prep();
            p.id = id;
            p.paused = true;
            p.done = part.getValue();
            p.total = e.size;
            p.fraction = fraction(p.done, p.total);
            p.phase = getString(R.string.home_phase_paused);
            p.detail = bytesOf(p.done, p.total);
            out.add(p);
        }
        return out;
    }

    private static Prep find(List<Prep> list, String id) {
        for (Prep p : list) if (p.id.equals(id)) return p;
        return null;
    }

    private Prep fromJob(ImageJob j) {
        Prep p = new Prep();
        p.id = j.imageId;
        p.importing = j.importing();
        p.paused = j.phase == ImageJob.Phase.PAUSED;
        p.metered = j.phase == ImageJob.Phase.METERED && !j.meteredAllowed();
        p.done = j.offset;
        p.total = j.size;
        switch (j.phase) {
            case VERIFY:
                p.step = 1;
                p.phase = getString(R.string.home_phase_verify);
                break;
            case CHECK:
                p.step = 1;
                p.phase = getString(R.string.home_phase_verify);
                p.fraction = fraction(j.offset, j.size);
                p.detail = bytesOf(j.offset, j.size);
                break;
            case UNPACK:
                p.step = 2;
                p.phase = getString(R.string.home_phase_unpack);
                p.fraction = j.unpackPercent / 100.0;
                break;
            case SPACE:
                p.phase = getString(R.string.home_phase_space);
                break;
            default:
                p.step = p.importing ? 1 : 0;
                p.fraction = fraction(j.offset, j.size);
                p.counting = j.phase == ImageJob.Phase.DOWNLOAD;
                p.phase = getString(p.paused ? R.string.home_phase_paused
                        : j.phase == ImageJob.Phase.DOWNLOAD ? R.string.home_phase_download
                        : j.phase == ImageJob.Phase.RETRY ? R.string.home_phase_retry
                        : j.phase == ImageJob.Phase.METERED ? R.string.home_phase_metered
                        : R.string.home_phase_offline);
                p.detail = j.phase == ImageJob.Phase.METERED ? getString(R.string.image_phase_metered)
                        : bytesOf(j.offset, j.size);
                break;
        }
        return p;
    }

    /** Why the last job ended, when it did not finish (shown above the list). */
    private String ended() {
        if (sample) return null;
        ImageJob j = ImageJob.latest();
        if (j == null || !j.phase.ended()) return null;
        switch (j.phase) {
            case DONE: case PAUSED: case CANCELLED: return null;
            default: return ImageActivity.status(this, j);
        }
    }

    /** The design's 已运行 12 分钟 in the sample. */
    private long runningForMs() {
        return sample ? 12 * 60_000L : Main.runningForMs();
    }

    private String runningId() {
        if (sample) return "running".equals(sampleState) ? Systems.DEFAULT_ID : null;
        return Main.runningId();
    }

    // ---------- Drawing ----------

    private void render() {
        if (disk == null) return;
        Prep prep = active();
        List<Prep> paused = paused(prep);
        String running = runningId();
        String fail = ended();
        StringBuilder pausedKey = new StringBuilder();
        for (Prep p : paused) pausedKey.append(p.id).append(p.done).append(',');
        String key = disk.systems.keySet() + "|" + disk.systems.size() + storesKey() + "|" + disk.unsupported.keySet()
                + "|" + running + "|"
                + (prep == null ? "-" : prep.id + prep.step + prep.paused + prep.metered + prep.importing + prep.unpackOnly + (prep.done > 0))
                + "|" + pausedKey + "|" + fail + "|" + note + "|" + olderOpen + "|" + disk.model + disk.check;
        if (key.equals(drawnKey)) {
            update();
            return;
        }
        drawnKey = key;
        progress = null;
        steps = null;
        runningHead = null;
        // Ui.screen once (it asks for the window's features); a rebuild empties the same page,
        // so the scroll position stays where the user left it.
        if (content == null) {
            content = Ui.screen(this);
        } else {
            content.removeAllViews();
            LinearLayout page = Ui.pageOf(content);
            for (int i = page.getChildCount() - 1; i >= 0; i--) {
                if (page.getChildAt(i) != content) page.removeViewAt(i);
            }
        }
        boolean empty = disk.systems.isEmpty() && disk.unsupported.isEmpty() && prep == null && paused.isEmpty();
        LinearLayout bar = Ui.topBar(Ui.pageOf(content), getString(R.string.home_title),
                empty ? getString(R.string.home_subtitle_empty)
                        : getString(R.string.home_subtitle, disk.model, gb(disk.freeBytes)));
        bar.setId(R.id.home_topbar);
        Ui.iconButton(bar, R.drawable.ic_users, getString(R.string.home_contribute), new View.OnClickListener() {
            @Override public void onClick(View v) { contribute(); }
        }).setId(R.id.home_contribute);
        Ui.iconButton(bar, R.drawable.ic_settings, getString(R.string.home_settings), new View.OnClickListener() {
            @Override public void onClick(View v) { startActivity(new Intent(HomeActivity.this, SettingsActivity.class)); }
        }).setId(R.id.home_settings);

        if (empty) deviceCard(content);
        LinearLayout mine = Ui.group(content, getString(R.string.home_systems), null);
        if (empty) {
            Ui.emptyState(mine, R.drawable.ic_phone, getString(R.string.home_empty_title),
                    getString(R.string.home_empty_body)).setId(R.id.home_systems_empty);
        } else {
            LinearLayout stack = Ui.vbox(this, Tokens.SPACE_3);
            Ui.testTag(stack, "stack");
            mine.addView(stack, Ui.wide());
            for (Catalog.Entry e : ordered()) {
                Prep left = find(paused, e.id);
                if (prep != null && e.id.equals(prep.id)) {
                    prepCard(stack, e, prep, true);
                    Ui.footnote(stack, getString(prep.importing ? R.string.home_import_note : R.string.home_download_note));
                } else if (left != null) {
                    prepCard(stack, e, left, false);
                } else if (disk.systems.containsKey(e.id)) {
                    systemCard(stack, disk.systems.get(e.id), running, prep != null);
                } else if (disk.unsupported.containsKey(e.id)) {
                    unsupportedCard(stack, e);
                }
            }
        }
        library(content, prep, paused, running, fail);
        LinearLayout tinted = Ui.tintedCard(content, new View.OnClickListener() {
            @Override public void onClick(View v) { contribute(); }
        });
        tinted.setId(R.id.home_contribute_card);
        Ui.ListRow entry = Ui.listRow(tinted, Ui.ROW_IMAGE, Ui.icon(this, R.drawable.ic_github, Tokens.SIZE_ICON,
                R.color.color_accent), getString(R.string.home_contribute_title), -1, null,
                getString(R.string.home_contribute_body), null);
        entry.view.setBackground(null);
        entry.summary.color(R.color.color_text);
        entry.setChevron(R.drawable.ic_chevron_right).setImageTintList(
                android.content.res.ColorStateList.valueOf(getColor(R.color.color_accent)));
        Ui.footnote(content, getString(R.string.home_attribution)).setId(R.id.home_attribution);
        update();
    }

    private String storesKey() {
        StringBuilder b = new StringBuilder();
        for (Sys s : disk.systems.values()) b.append(s.store).append(s.lastUsedMs).append(s.apps).append(s.zipKept);
        return b.toString();
    }

    /** Verified first, then in adaptation, then untested; newest first within each. */
    private List<Catalog.Entry> ordered() {
        List<Catalog.Entry> list = new ArrayList<>(catalog.all());
        Collections.sort(list, new Comparator<Catalog.Entry>() {
            @Override public int compare(Catalog.Entry a, Catalog.Entry b) {
                int t = a.status.ordinal() - b.status.ordinal();
                return t != 0 ? t : b.api - a.api;
            }
        });
        return list;
    }

    private static int tier(Catalog.Entry e) {
        switch (e.status) {
            case VERIFIED: return Ui.VERIFIED;
            case ADAPTING: return Ui.WIP;
            default: return Ui.UNTESTED;
        }
    }

    private String tierLabel(Catalog.Entry e) {
        switch (e.status) {
            case VERIFIED: return getString(R.string.home_tier_verified);
            case ADAPTING: return getString(R.string.home_tier_wip);
            default: return getString(R.string.home_tier_untested);
        }
    }

    private String title(Catalog.Entry e) {
        return getString(R.string.home_android, e.release);
    }

    private void deviceCard(LinearLayout content) {
        LinearLayout card = Ui.card(content);
        card.setId(R.id.home_device_card);
        Ui.testTag(card, "card card--device");
        Ui.CardHead head = Ui.cardHead(card, Ui.icon(this, disk.supported ? R.drawable.ic_check : R.drawable.ic_info,
                Tokens.SIZE_ICON, disk.supported ? R.color.color_verified : R.color.color_text_muted),
                getString(R.string.home_device_title, disk.model, disk.release), -1, null, null);
        head.title.size(Ui.MD);
        Ui.Flow trail = new Ui.Flow(this, 0, 0);
        Ui.tag(trail, disk.supported ? Ui.VERIFIED : Ui.UNTESTED,
                getString(disk.supported ? R.string.home_device_supported : R.string.home_device_untested));
        head.addTrail(trail);
        Ui.metrics(card, new String[] {getString(R.string.home_metric_memory), getString(R.string.home_metric_storage),
            getString(R.string.home_metric_check)}, new String[] {gb(disk.memBytes), gb(disk.freeBytes), checkLabel()});
    }

    private String checkLabel() {
        switch (disk.check) {
            case PASS: return getString(R.string.home_check_pass);
            case TRY: return getString(R.string.home_check_try);
            case REJECT: return getString(R.string.home_check_reject);
            case RUNNING: return getString(R.string.home_check_running);
            default: return getString(R.string.home_check_none);
        }
    }

    private LinearLayout systemHead(LinearLayout stack, Catalog.Entry e) {
        LinearLayout card = Ui.card(stack);
        card.setId(R.id.system_card);
        card.setTag(e.id);
        return card;
    }

    private void systemCard(LinearLayout stack, final Sys s, String running, boolean busy) {
        final Catalog.Entry e = s.entry;
        LinearLayout card = systemHead(stack, e);
        boolean here = e.id.equals(running);
        String status;
        if (here) status = getString(R.string.home_status_running, uptime(runningForMs()));
        else if (s.store == Systems.StoreState.MISMATCH) status = getString(R.string.home_status_reunpack);
        else if (s.lastUsedMs > 0) status = getString(R.string.home_status_off, when(s.lastUsedMs));
        else status = getString(R.string.home_status_never, size(s.storeBytes));
        Ui.CardHead head = Ui.cardHead(card, Ui.tile(this, null, tier(e), e.release, Ui.TILE_MD), title(e),
                tier(e), tierLabel(e), status);
        if (here) {
            head.setRunning(true);
            runningHead = head;
            runningTitle = e.id;
        }
        View.OnClickListener openDetail = new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (!sample) startActivity(SystemDetailActivity.open(HomeActivity.this, e.id));
            }
        };
        Ui.pressableCard(card, openDetail);
        head.addMore(getString(R.string.home_more, title(e)), openDetail).setId(R.id.system_card_more);
        if (s.lastUsedMs > 0) {
            Ui.metrics(card, new String[] {getString(R.string.home_metric_system), getString(R.string.home_metric_data),
                getString(R.string.home_metric_apps)}, new String[] {size(s.storeBytes), size(s.rwBytes),
                getString(R.string.home_apps_count, s.apps)});
        }
        Ui.Label button;
        if (here) {
            button = Ui.withIcon(Ui.button(card, Ui.BTN_PRIMARY, getString(R.string.home_resume), new View.OnClickListener() {
                @Override public void onClick(View v) { backToGuest(); }
            }), R.drawable.ic_open_external);
            button.setId(R.id.system_resume);
        } else if (s.store == Systems.StoreState.MISMATCH && s.zipKept) {
            // F-IMG-09: unpacked again from the zip kept on the phone; the guest's data stays.
            button = Ui.button(card, Ui.BTN_SECONDARY, getString(R.string.wizard_reunpack_start), new View.OnClickListener() {
                @Override public void onClick(View v) { startActivity(UnpackActivity.reunpack(HomeActivity.this, e.id)); }
            });
            button.setId(R.id.image_boot);
            Ui.setEnabled(button, running == null && !busy);
        } else if (s.store == Systems.StoreState.MISMATCH) {
            // No zip kept: the image again, downloaded (or imported from the library's 导入 zip),
            // as the wizard's 重新获取镜像 did; the guest's data stays.
            button = Ui.button(card, Ui.BTN_PRIMARY, getString(R.string.wizard_reunpack_get), new View.OnClickListener() {
                @Override public void onClick(View v) { download(e.id); }
            });
            button.setId(R.id.image_download);
            Ui.setEnabled(button, running == null && !busy && !ImageJob.isGone(e.id));
        } else {
            boolean verified = e.status == Catalog.Status.VERIFIED;
            button = Ui.withIcon(Ui.button(card, verified ? Ui.BTN_PRIMARY : Ui.BTN_SECONDARY,
                    getString(verified ? R.string.home_boot : R.string.home_boot_try), new View.OnClickListener() {
                @Override public void onClick(View v) { boot(e); }
            }), R.drawable.ic_play);
            button.setId(R.id.image_boot);
            Ui.setEnabled(button, !busy);
        }
        button.setTag(e.id);
        Ui.block(button);
    }

    /** M10-06 (01-方案 §4.1, flows.md): unpack_unsupported stays on the home card with 参与适配. */
    private void unsupportedCard(LinearLayout stack, final Catalog.Entry e) {
        LinearLayout card = systemHead(stack, e);
        View.OnClickListener openDetail = new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (!sample) startActivity(SystemDetailActivity.open(HomeActivity.this, e.id));
            }
        };
        Ui.pressableCard(card, openDetail);
        Ui.CardHead head = Ui.cardHead(card, Ui.tile(this, null, tier(e), e.release, Ui.TILE_MD),
                title(e), tier(e), tierLabel(e), getString(R.string.home_status_unpack_unsupported));
        head.addMore(getString(R.string.home_more, title(e)), openDetail).setId(R.id.system_card_more);
        Ui.block(Ui.button(card, Ui.BTN_SECONDARY, getString(R.string.home_contribute_btn),
                new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (!sample) startActivity(ContributeActivity.open(HomeActivity.this, e.id));
                    }
                }));
    }

    /** A download, import or unpack: live (the job in flight, kept up to date by update()) or a
     * download paused. */
    private void prepCard(LinearLayout stack, final Catalog.Entry e, Prep p, boolean live) {
        LinearLayout card = systemHead(stack, e);
        Ui.cardHead(card, Ui.tile(this, null, tier(e), e.release, Ui.TILE_MD), title(e), tier(e), tierLabel(e),
                e.buildId != null ? getString(R.string.home_status_build, e.api, e.buildId)
                        : getString(R.string.home_status_api, e.api));
        Ui.Steps3 st = Ui.steps3(card, new CharSequence[] {
            getString(p.importing ? R.string.home_step_import : R.string.home_step_download),
            getString(R.string.home_step_verify), getString(R.string.home_step_unpack)});
        st.view.setId(R.id.download_steps);
        Ui.ProgressBlock pb = Ui.progressBlock(card);
        pb.bar.setId(R.id.download_progress);
        if (live) {
            steps = st;
            progress = pb;
        } else {
            fill(st, pb, p, false);
        }
        if (p.metered) {
            Ui.block(Ui.button(card, Ui.BTN_PRIMARY, getString(R.string.image_allow_metered), new View.OnClickListener() {
                @Override public void onClick(View v) {
                    ImageJob j = ImageJob.current();
                    if (j != null && e.id.equals(j.imageId)) j.allowMetered();
                    tickSoon();
                }
            })).setId(R.id.image_allow_metered);
        }
        if (p.paused) {
            // 继续下载 goes on from the offset kept on disk; 取消 drops it. One job at a time: while
            // another runs, or a guest does, only 取消.
            LinearLayout row = Ui.buttonRow(card);
            Ui.Label resume = Ui.withIcon(Ui.rowButton(row, Ui.BTN_PRIMARY, getString(R.string.image_resume),
                    new View.OnClickListener() {
                @Override public void onClick(View v) { download(e.id); }
            }), R.drawable.ic_play);
            resume.setId(R.id.image_download);
            Ui.setEnabled(resume, !live && active() == null && runningId() == null);
            Ui.rowButton(row, Ui.BTN_DANGER, getString(R.string.image_cancel), new View.OnClickListener() {
                @Override public void onClick(View v) { discard(e.id); }
            }).setId(R.id.image_cancel);
        } else if (!p.importing && !p.unpackOnly && p.step == 0 && p.done > 0) {
            // 暂停 keeps the bytes so far; before the first (waiting for a network) only 取消.
            LinearLayout row = Ui.buttonRow(card);
            Ui.withIcon(Ui.rowButton(row, Ui.BTN_SECONDARY, getString(R.string.image_pause), new View.OnClickListener() {
                @Override public void onClick(View v) {
                    ImageJob j = ImageJob.current();
                    if (j != null && e.id.equals(j.imageId)) j.pause(ImageJob.Pause.USER);
                    tickSoon();
                }
            }), R.drawable.ic_pause).setId(R.id.image_pause);
            Ui.rowButton(row, Ui.BTN_DANGER, getString(R.string.image_cancel), cancel(e.id)).setId(R.id.image_cancel);
        } else {
            Ui.block(Ui.button(card, Ui.BTN_DANGER, getString(R.string.image_cancel), cancel(e.id))).setId(R.id.image_cancel);
        }
    }

    /** A paused download's 取消: its part file and state go (Fetch's names); nothing else runs. */
    private void discard(final String id) {
        ImageJob last = ImageJob.latest();
        if (last != null && id.equals(last.imageId) && last.phase == ImageJob.Phase.PAUSED) ImageJob.forget();
        final File files = getFilesDir();
        new Thread(new Runnable() {
            @Override public void run() {
                for (File f : new File[] {Systems.zipPart(files, id), Systems.zipPartState(files, id),
                        Systems.zipPartStateTmp(files, id)}) {
                    if (f.exists() && !f.delete()) Log.w(TAG, "home: cannot delete " + f.getName());
                }
                handler.post(new Runnable() {
                    @Override public void run() { tickSoon(); }
                });
            }
        }, "home-discard").start();
    }

    private View.OnClickListener cancel(final String id) {
        return new View.OnClickListener() {
            @Override public void onClick(View v) {
                ImageJob j = ImageJob.current();
                if (j != null && id.equals(j.imageId)) j.cancel();
                Unpack.Job u = Unpack.job();
                if (j == null && u != null && id.equals(u.imageId)) u.cancel();
                tickSoon();
            }
        };
    }

    private void library(LinearLayout content, Prep prep, List<Prep> paused, String running, String fail) {
        LinearLayout group = Ui.group(content, null, null);
        LinearLayout head = Ui.groupHead(group, getString(R.string.home_library), null);
        boolean locked = prep != null || running != null;
        Ui.Label imp = Ui.compactButton(head, Ui.BTN_TEXT, getString(R.string.home_import), new View.OnClickListener() {
            @Override public void onClick(View v) { importZip(); }
        });
        imp.setId(R.id.image_import);
        Ui.setEnabled(imp, !locked);
        Ui.footnote(group, getString(R.string.home_library_source));
        Ui.legend(group, getString(R.string.home_legend_verified), getString(R.string.home_legend_wip),
                getString(R.string.home_legend_untested));
        LinearLayout list = Ui.flushCard(group);
        list.setId(R.id.image_list);
        if (prep != null) {
            Catalog.Entry e = catalog.get(prep.id);
            Ui.listNote(list, getString(R.string.home_note_busy, title(e)));
        } else if (running != null) {
            Ui.listNote(list, getString(R.string.home_note_running, title(catalog.get(running))));
        }
        if (fail != null) Ui.listNote(list, fail);
        if (note != null) Ui.listNote(list, note);
        int older = 0, olderLow = Integer.MAX_VALUE, olderHigh = 0;
        String olderFrom = null, olderTo = null;
        List<Catalog.Entry> olderRows = new ArrayList<Catalog.Entry>();
        for (Catalog.Entry e : ordered()) {
            if (e.api < OLDER_API) {
                older++;
                if (e.api < olderLow) { olderLow = e.api; olderFrom = e.release; }
                if (e.api > olderHigh) { olderHigh = e.api; olderTo = e.release; }
                olderRows.add(e);
                continue;
            }
            row(list, e, prep, paused, locked);
        }
        // The fold opens downward, as a disclosure does: its row stays where it was tapped.
        if (older > 0) {
            Ui.ListRow fold = Ui.listRow(list, Ui.ROW_ACTION, null, getString(olderOpen ? R.string.home_older_close
                    : R.string.home_older, olderFrom, olderTo, olderLow, olderHigh), -1, null, null,
                    new View.OnClickListener() {
                        @Override public void onClick(View v) {
                            olderOpen = !olderOpen;
                            drawnKey = null;
                            render();
                        }
                    });
            fold.setChevron(R.drawable.ic_chevron_down).setRotation(olderOpen ? 180f : 0f);
            fold.view.setId(R.id.image_older);
            if (olderOpen) for (Catalog.Entry e : olderRows) row(list, e, prep, paused, locked);
        }
    }

    private void row(LinearLayout list, final Catalog.Entry e, Prep prep, List<Prep> paused, boolean locked) {
        String summary = e.id.equals(Systems.DEFAULT_ID)
                ? getString(R.string.home_row_recommended, e.api, mb(e.size))
                : getString(R.string.home_row_summary, e.api, mb(e.size));
        Ui.ListRow r = Ui.listRow(list, Ui.ROW_IMAGE, Ui.tile(this, null, tier(e), e.release, Ui.TILE_SM), title(e),
                tier(e), tierLabel(e), summary, new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (!sample) startActivity(SystemDetailActivity.open(HomeActivity.this, e.id));
                    }
                });
        r.view.setId(R.id.image_row);
        r.view.setTag(e.id);
        Sys sys = disk.systems.get(e.id);
        if (prep != null && e.id.equals(prep.id)) {
            r.setState(getString(R.string.home_row_preparing));
        } else if (find(paused, e.id) != null) {
            r.setState(getString(R.string.home_row_paused));
        } else if (sys != null && (sys.store != Systems.StoreState.MISMATCH || sys.zipKept)) {
            // A store that needs unpacking again and has no zip kept can be downloaded again.
            r.setState(getString(R.string.home_row_installed));
        } else {
            Ui.Label b = Ui.compactButton(r.trail, e.status == Catalog.Status.VERIFIED ? Ui.BTN_PRIMARY : Ui.BTN_SECONDARY,
                    getString(R.string.home_row_download), new View.OnClickListener() {
                        @Override public void onClick(View v) { download(e.id); }
                    });
            b.setId(R.id.image_download);
            b.setTag(e.id);
            b.setContentDescription(getString(R.string.home_download_desc, title(e)));
            Ui.setEnabled(b, !locked && !ImageJob.isGone(e.id));
        }
    }

    /** Between rebuilds: the live card's progress and the running card's uptime. */
    private void update() {
        Prep p = active();
        if (p != null && progress != null && steps != null) fill(steps, progress, p, true);
        if (runningHead != null && !sample) {
            runningHead.setStatus(getString(R.string.home_status_running, uptime(Main.runningForMs())));
        }
    }

    /** The card's steps and progress block from p; live: the speed and time left too. */
    private void fill(Ui.Steps3 st, Ui.ProgressBlock pb, Prep p, boolean live) {
        st.setStep(p.step);
        Ui.setProgressState(pb.bar, p.paused ? Ui.PROGRESS_PAUSED : Ui.PROGRESS_ACTIVE);
        pb.bar.setIndeterminate(p.fraction < 0 && !p.paused);
        if (p.fraction >= 0) Ui.setProgress(pb.bar, p.fraction);
        setText(pb.percent, p.fraction >= 0 ? Math.round(p.fraction * 100) + "%" : "");
        setText(pb.phase, p.phase);
        String detail = p.detail;
        if (live && p.counting && !sample) {
            double rate = rate(p.done);
            if (rate > 0 && p.total > p.done) {
                detail = getString(R.string.home_detail_rate, detail, mb(Math.round(rate)) + "/s",
                        eta((p.total - p.done) / rate));
            }
        } else if (live) {
            speedAt = 0;
        }
        setText(pb.detail, detail);
        pb.detail.setVisibility(detail.isEmpty() ? View.GONE : View.VISIBLE);
    }

    /** Bytes a second, smoothed over the ticks. */
    private double rate(long done) {
        long now = SystemClock.elapsedRealtime();
        if (speedAt == 0 || done < speedBytes) {
            speedAt = now;
            speedBytes = done;
            speed = 0;
            return 0;
        }
        long dt = now - speedAt;
        if (dt >= TICK_MS * 2) {
            double r = (done - speedBytes) * 1000.0 / dt;
            speed = speed == 0 ? r : speed * 0.7 + r * 0.3;
            speedAt = now;
            speedBytes = done;
        }
        return speed;
    }

    private static void setText(Ui.Label view, CharSequence text) {
        if (!text.toString().contentEquals(view.getText())) view.setText(text);
    }

    private void tickSoon() {
        handler.postDelayed(new Runnable() {
            @Override public void run() {
                liveKey = null;
                if (visible) reload();
            }
        }, Tokens.DURATION_BASE);
    }

    // ---------- Actions ----------

    private boolean consented(Catalog.Entry e) {
        return ConsentActivity.accepted(this, e.license);
    }

    /** 下载 (or 继续下载): the license first, then the notification permission, then the job. */
    private void download(String id) {
        Catalog.Entry e = catalog.get(id);
        if (Exclusive.APP.guestRunning()) {
            say(getString(R.string.image_refused_running));
            return;
        }
        if (ImageJob.isGone(id)) {
            say(getString(R.string.consent_check_gone));
            return;
        }
        if (!consented(e)) {
            startActivity(new Intent(this, ConsentActivity.class).putExtra(ConsentActivity.EXTRA_IMAGE, id)
                    .putExtra(EXTRA_ACTION, ACTION_DOWNLOAD));
            return;
        }
        ImageJob last = ImageJob.latest();
        boolean resuming = last != null && id.equals(last.imageId) && last.phase == ImageJob.Phase.PAUSED
                || Systems.zipPartState(getFilesDir(), id).isFile();
        // M5-12 (docs/11 F-ONB-09): a first install's download needs about 6 GB free.
        long free = available(getFilesDir());
        if (!resuming && free >= 0 && free < SelfCheck.STORAGE_FIRST_INSTALL) {
            say(getString(R.string.image_no_room, String.format(Locale.ROOT, "%.1f", free / 1e9)));
            return;
        }
        pendingDownload = id;
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, ASK_NOTIFY);
            return;
        }
        startDownload();
    }

    private void startDownload() {
        String id = pendingDownload;
        pendingDownload = null;
        if (id == null) return;
        note = null;
        ImageJob.forget();
        ImageService.download(this, id);
        tickSoon();
    }

    /** 导入 zip: the license, the notification permission, then the system picker. */
    private void importZip() {
        if (Exclusive.APP.guestRunning()) {
            say(getString(R.string.import_refused_running));
            return;
        }
        if (!consented(catalog.byDefault())) {
            startActivity(new Intent(this, ConsentActivity.class).putExtra(ConsentActivity.EXTRA_IMAGE, Systems.DEFAULT_ID)
                    .putExtra(EXTRA_ACTION, ACTION_IMPORT));
            return;
        }
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, ASK_NOTIFY_IMPORT);
            return;
        }
        pick();
    }

    @Override public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(code, permissions, results);
        // Either answer: the job runs; without the permission there is no notification.
        if (code == ASK_NOTIFY) startDownload();
        if (code == ASK_NOTIFY_IMPORT) pick();
    }

    private void pick() {
        Intent pick = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*")
                .putExtra(Intent.EXTRA_MIME_TYPES, new String[] {"application/zip",
                    "application/x-zip-compressed", "application/x-zip", "application/octet-stream"})
                .putExtra(DocumentsContract.EXTRA_INITIAL_URI, DOWNLOADS);
        try {
            startActivityForResult(pick, PICK_ZIP);
        } catch (android.content.ActivityNotFoundException error) {
            say(getString(R.string.import_no_picker));
        }
    }

    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        if (code != PICK_ZIP || result != RESULT_OK || data == null || data.getData() == null) return;
        if (Exclusive.APP.guestRunning()) {
            say(getString(R.string.import_refused_running));
            return;
        }
        // §4.1: the file's size names the catalog entry (sha1 and sha256 are checked by the job).
        Uri zip = data.getData();
        long size = declaredSize(getContentResolver(), zip);
        String id = Systems.DEFAULT_ID;
        if (size > 0) {
            id = null;
            for (Catalog.Entry e : catalog.all()) if (e.size == size) id = e.id;
            if (id == null) {
                say(getString(R.string.home_import_unknown));
                return;
            }
        }
        if (!consented(catalog.get(id))) {
            startActivity(new Intent(this, ConsentActivity.class).putExtra(ConsentActivity.EXTRA_IMAGE, id)
                    .putExtra(EXTRA_ACTION, ACTION_IMPORT));
            return;
        }
        note = null;
        ImageJob.forget();
        ImageService.importZip(this, id, zip);
        tickSoon();
    }

    private static long declaredSize(ContentResolver resolver, Uri uri) {
        try (Cursor c = resolver.query(uri, new String[] {OpenableColumns.SIZE}, null, null, null)) {
            if (c != null && c.moveToFirst() && !c.isNull(0)) return c.getLong(0);
        } catch (Exception error) {
            Log.w(TAG, "home: no size from the provider: " + error);
        }
        return -1;
    }

    /** 启动: unverified warning (F-LIB-05), D8 switch confirmation, then .Main boots it (D7). */
    private void boot(final Catalog.Entry e) {
        if (e.status != Catalog.Status.VERIFIED && !isUnverifiedMuted(e.id)) {
            showUnverifiedWarning(e, new Runnable() {
                @Override public void run() { bootAfterWarning(e); }
            });
            return;
        }
        bootAfterWarning(e);
    }

    private void bootAfterWarning(final Catalog.Entry e) {
        final String running = Main.runningId();
        if (running != null && !running.equals(e.id)) {
            showSwitchConfirm(running, e);
            return;
        }
        launchBoot(e.id, false);
    }

    private void launchBoot(String imageId, boolean switchRunning) {
        if (switchRunning) {
            Main.requestSwitchBoot(imageId);
        } else {
            Main.requestBoot(imageId);
        }
        startActivity(new Intent(this, Main.class).setAction(Intent.ACTION_MAIN)
                .addCategory(Intent.CATEGORY_LAUNCHER).putExtra(Main.EXTRA_IMAGE, imageId)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP));
        finish();
    }

    private boolean isUnverifiedMuted(String id) {
        return getSharedPreferences(SettingsActivity.PREFS, MODE_PRIVATE)
                .getBoolean(PREF_UNVERIFIED_MUTE_PREFIX + id, false);
    }

    private void setUnverifiedMuted(String id) {
        getSharedPreferences(SettingsActivity.PREFS, MODE_PRIVATE).edit()
                .putBoolean(PREF_UNVERIFIED_MUTE_PREFIX + id, true).apply();
    }

    /** F-LIB-05 (docs/design/screens/unverified-warning.html): warning before booting an unverified version. */
    private Ui.Overlay showUnverifiedWarning(final Catalog.Entry e, final Runnable proceed) {
        dismissDialog();
        String versionTitle = title(e);
        Ui.DialogBox dlg = Ui.dialog(this, Ui.WIP, R.drawable.ic_warning,
                getString(R.string.unverified_title, versionTitle));
        dlg.view.setId(R.id.unverified_dialog);
        dlg.addBody(getString(R.string.unverified_body));
        addBullets(dlg.text, new CharSequence[] {
            getString(R.string.unverified_bullet_1),
            getString(R.string.unverified_bullet_2),
            getString(R.string.unverified_bullet_3)
        });
        final CheckBox mute = Ui.checkRow(dlg.view, getString(R.string.unverified_mute, versionTitle));
        mute.setId(R.id.unverified_mute);
        LinearLayout actions = dlg.actions();
        Ui.Label cancel = Ui.button(actions, Ui.BTN_TEXT, getString(R.string.power_cancel), new View.OnClickListener() {
            @Override public void onClick(View v) { if (!sample) dismissDialog(); }
        });
        cancel.setId(R.id.unverified_cancel);
        Ui.Label go = Ui.button(actions, Ui.BTN_PRIMARY, getString(R.string.unverified_boot), new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (sample) return;
                if (mute.isChecked()) setUnverifiedMuted(e.id);
                dismissDialog();
                if (proceed != null) proceed.run();
            }
        });
        go.setId(R.id.unverified_boot);
        activeDialog = dlg.show(this);
        return activeDialog;
    }

    /** .bullets: vertical list of muted sm items with 4dp circular bullets (components.css). */
    private void addBullets(LinearLayout parent, CharSequence[] items) {
        LinearLayout list = Ui.vbox(this, Tokens.SPACE_1);
        int dotSize = Ui.dp(this, Tokens.SPACE_1);
        int dotTop = Ui.dp(this, (Tokens.LINE_HEIGHT_SM - Tokens.SPACE_1) / 2);
        for (CharSequence item : items) {
            LinearLayout row = Ui.hbox(this, Tokens.SPACE_2);
            row.setGravity(Gravity.TOP);
            View dot = new View(this);
            dot.setBackground(Ui.shape(this, R.color.color_text_muted, 0, Tokens.SPACE_1 / 2));
            LinearLayout.LayoutParams dp = new LinearLayout.LayoutParams(dotSize, dotSize);
            dp.topMargin = dotTop;
            row.addView(dot, dp);
            row.addView(Ui.label(this, item, Ui.SM, Ui.W400, R.color.color_text_muted), Ui.fill());
            list.addView(row, Ui.wide());
        }
        parent.addView(list, Ui.wide());
    }

    /** D8: confirm shutting down the running system before booting another version. */
    private void showSwitchConfirm(String runningId, final Catalog.Entry target) {
        dismissDialog();
        Catalog.Entry cur = catalog.get(runningId);
        String curName = cur != null ? title(cur) : runningId;
        String nextName = title(target);
        Ui.DialogBox dlg = Ui.dialog(this, Ui.WIP, R.drawable.ic_warning,
                getString(R.string.switch_title, curName));
        dlg.view.setId(R.id.switch_dialog);
        dlg.addBody(getString(R.string.switch_body, curName, nextName));
        LinearLayout actions = dlg.actions();
        Ui.Label cancel = Ui.button(actions, Ui.BTN_TEXT, getString(R.string.power_cancel), new View.OnClickListener() {
            @Override public void onClick(View v) { dismissDialog(); }
        });
        cancel.setId(R.id.switch_cancel);
        Ui.Label confirm = Ui.button(actions, Ui.BTN_PRIMARY, getString(R.string.switch_confirm), new View.OnClickListener() {
            @Override public void onClick(View v) {
                dismissDialog();
                launchBoot(target.id, true);
            }
        });
        confirm.setId(R.id.switch_confirm);
        activeDialog = dlg.show(this);
    }

    private void backToGuest() {
        startActivity(new Intent(this, Main.class).setAction(Intent.ACTION_MAIN)
                .addCategory(Intent.CATEGORY_LAUNCHER).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP));
        finish();
    }

    private void contribute() {
        if (!sample) startActivity(ContributeActivity.open(this, null));
    }

    /** M10-06: debug preview of run-error dialog over home--installed (default / details / verified). */
    private Ui.Overlay showRunErrorPreview(String state) {
        dismissDialog();
        boolean verified = "run-error-verified".equals(state);
        boolean openDetails = "run-error-details".equals(state);
        Catalog.Entry target = catalog.byDefault();
        if (!verified) {
            for (Catalog.Entry e : catalog.all()) {
                if ("15".equals(e.release)) { target = e; break; }
            }
        }
        BootStages.Snapshot snap = verified
                ? new BootStages.Snapshot(1L, BootStages.Stage.BOOT_COMPLETED, true, true, true,
                        false, true, BootStages.Outcome.FAILED, BootStages.Reason.CRASHED, 139,
                        0L, 0L, 12L * 60_000L, 0)
                : new BootStages.Snapshot(1L, BootStages.Stage.STARTING_SERVICES, true, true, false,
                        true, true, BootStages.Outcome.FAILED, BootStages.Reason.STALLED, 137,
                        0L, 65_000L, 365_000L, 0);
        activeDialog = Main.showRunErrorDialog(this, target, snap, openDetails, true, null, null, null, null);
        return activeDialog;
    }

    private void say(String text) {
        Toast.makeText(this, text, Toast.LENGTH_LONG).show();
    }

    // ---------- Formats ----------

    private static double fraction(long done, long total) {
        return total > 0 ? Math.min(1.0, (double) done / total) : -1;
    }

    /** Catalog sizes as the design writes them: whole MB under 1000 MB, else GB with one decimal. */
    static String size(long bytes) {
        return bytes < 1000 * MIB ? mb(bytes) : gb(bytes);
    }

    static String mb(long bytes) {
        return String.format(Locale.ROOT, "%d MB", Math.round(bytes / MIB));
    }

    static String gb(long bytes) {
        return bytes < 0 ? "?" : String.format(Locale.ROOT, "%.1f GB", bytes / GIB);
    }

    private String bytesOf(long done, long total) {
        return getString(R.string.home_detail_bytes, Math.round(done / MIB), mb(total));
    }

    private String eta(double seconds) {
        long s = Math.max(1, Math.round(seconds));
        return s < 60 ? getString(R.string.home_eta_seconds, s)
                : getString(R.string.home_eta_minutes, (s + 59) / 60);
    }

    private String uptime(long ms) {
        long min = ms / 60000;
        if (min < 1) return getString(R.string.home_uptime_new);
        return min < 60 ? getString(R.string.home_uptime_minutes, min)
                : getString(R.string.home_uptime_hours, min / 60, min % 60);
    }

    private String when(long ms) {
        Calendar then = Calendar.getInstance();
        then.setTimeInMillis(ms);
        Calendar now = Calendar.getInstance();
        String time = DateFormat.getTimeFormat(this).format(new Date(ms));
        if (then.get(Calendar.YEAR) == now.get(Calendar.YEAR)) {
            int days = now.get(Calendar.DAY_OF_YEAR) - then.get(Calendar.DAY_OF_YEAR);
            if (days == 0) return getString(R.string.home_today, time);
            if (days == 1) return getString(R.string.home_yesterday, time);
        }
        String pattern = DateFormat.getBestDateTimePattern(Locale.getDefault(), "MMMd");
        return new java.text.SimpleDateFormat(pattern, Locale.getDefault()).format(new Date(ms));
    }

    // ---------- The design's sample (debug) ----------

    /** The design's numbers (home.html), so the debug states line up with its screenshots. */
    private Disk sampleDisk(String state) {
        Disk d = new Disk();
        d.model = "Pixel 7";
        d.release = "17";
        d.supported = true;
        d.memBytes = Math.round(7.3 * GIB);
        d.check = Wizard.Check.PASS;
        boolean installed = !"empty".equals(state) && !"downloading".equals(state);
        d.freeBytes = Math.round((installed ? 36.4 : 41.2) * GIB);
        if (installed) {
            Calendar today = Calendar.getInstance();
            today.set(Calendar.HOUR_OF_DAY, 9);
            today.set(Calendar.MINUTE, 12);
            Catalog.Entry a14 = catalog.get(Systems.DEFAULT_ID);
            d.systems.put(a14.id, new Sys(a14, Systems.StoreState.OK, today.getTimeInMillis(),
                    Math.round(2.2 * GIB), Math.round(1.4 * GIB), 6));
            for (Catalog.Entry e : catalog.all()) {
                if ("15".equals(e.release)) {
                    d.systems.put(e.id, new Sys(e, Systems.StoreState.OK, 0, Math.round(2.4 * GIB), 0, 0));
                }
            }
        }
        return d;
    }

    private Prep samplePrep() {
        Prep p = new Prep();
        p.id = Systems.DEFAULT_ID;
        p.step = 0;
        p.fraction = 0.42;
        p.total = catalog.get(Systems.DEFAULT_ID).size;
        p.done = 283L << 20;
        p.phase = getString(R.string.home_phase_download);
        p.detail = getString(R.string.home_detail_rate, getString(R.string.home_detail_bytes, 283L,
                mb(catalog.get(Systems.DEFAULT_ID).size)), "6.8 MB/s", getString(R.string.home_eta_seconds, 57L));
        return p;
    }
}
