package com.jacksonlin.labs.appos;

import android.Manifest;
import android.app.ActionBar;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.provider.DocumentsContract;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.TypedValue;
import android.view.MenuItem;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import java.text.NumberFormat;

/**
 * M5-10 (docs/11 screen 5, F-IMG-03, F-IMG-04, F-IMG-05; docs/12 §7.2, §7.3): 获取镜像,
 * reached only past the license (a page opened without the consent record goes to
 * ConsentActivity instead). Two choices side by side: 从官方地址下载 and 导入已有的 zip
 * (M5-11: the system picker, ACTION_OPEN_DOCUMENT, opening in the host's Download folder;
 * the job is the same ImageJob under ImageService, see there). While a job runs (ImageJob, under ImageService) the page
 * shows its phase, the bytes so far, and 本次仍然下载 / 暂停 / 取消 as they apply; the
 * job outlives the page, and a recreated page shows the one in flight. After the store
 * is in place, 开机.
 *
 * POST_NOTIFICATIONS is asked for when 下载 is tapped, before the service starts; a "no"
 * only loses the notification (docs/12 §13.3).
 */
public final class ImageActivity extends Activity {
    static final String EXTRA_IMAGE = "image";
    private static final int ASK_NOTIFY = 1, ASK_NOTIFY_IMPORT = 2, PICK_ZIP = 3;
    /** Where the picker opens: the host's Download folder (docs/11 F-IMG-06). */
    private static final Uri DOWNLOADS = DocumentsContract.buildDocumentUri(
            "com.android.externalstorage.documents", "primary:Download");
    private final Handler handler = new Handler(Looper.getMainLooper());
    private String imageId = Systems.DEFAULT_ID;
    private TextView downloadNote, status;
    private Button download, importZip, allowMetered, pause, cancel, boot;
    private ProgressBar bar;
    private LinearLayout downloadCard;
    private TextView goneNote, noRoom;
    private boolean visible;

    /** One line for the job's phase, for this page and the notification. */
    static String status(Context c, ImageJob j) {
        String done = ImageService.bytes(c, j.offset), total = ImageService.bytes(c, j.size);
        if (j.importing()) {
            switch (j.phase) {
                case CHECK: return c.getString(R.string.import_phase_check, done, total);
                case DONE: return c.getString(R.string.image_done);
                case PAUSED: return c.getString(R.string.import_quota);
                case CANCELLED: return c.getString(R.string.import_cancelled);
                case MISMATCH: return c.getString(R.string.import_mismatch);
                case FAILED: return c.getString(R.string.import_failed, j.detail == null ? "" : j.detail);
                default: break; // SPACE, UNPACK, NO_SPACE, REFUSED as for a download
            }
        }
        switch (j.phase) {
            case SPACE: return c.getString(R.string.image_phase_space);
            case OFFLINE: return c.getString(R.string.image_phase_offline);
            case METERED: return c.getString(R.string.image_phase_metered);
            case DOWNLOAD: return c.getString(R.string.image_phase_download, done, total);
            case RETRY: return c.getString(R.string.image_phase_retry, done, total);
            case VERIFY: return c.getString(R.string.image_phase_verify);
            case UNPACK: return c.getString(R.string.image_phase_unpack, j.unpackPercent);
            case DONE: return c.getString(R.string.image_done);
            case PAUSED:
                return j.paused == ImageJob.Pause.QUOTA ? c.getString(R.string.image_paused_quota)
                        : c.getString(R.string.image_paused, done, total);
            case CANCELLED: return c.getString(R.string.image_cancelled);
            case GONE: return c.getString(R.string.image_gone);
            case MISMATCH: return c.getString(R.string.image_mismatch);
            case NO_SPACE: return j.detail != null ? j.detail : "";
            case REFUSED: return c.getString(R.string.image_refused_running);
            default: return c.getString(R.string.image_failed, j.detail == null ? "" : j.detail);
        }
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        String extra = getIntent() != null ? getIntent().getStringExtra(EXTRA_IMAGE) : null;
        imageId = Systems.isValidId(extra) ? extra : Systems.DEFAULT_ID;
        Catalog.Entry image;
        try {
            Catalog catalog = Unpack.loadCatalog(this);
            try {
                image = catalog.get(imageId);
            } catch (IllegalArgumentException unknown) {
                image = catalog.byDefault();
                imageId = image.id;
            }
        } catch (Exception error) {
            throw new IllegalStateException("descriptor", error);
        }
        if (!ConsentActivity.accepted(this, image.license)) {
            // No way to the image past the license.
            startActivity(new Intent(this, ConsentActivity.class).putExtra(ConsentActivity.EXTRA_IMAGE, imageId));
            finish();
            return;
        }
        setTitle(R.string.image_title);
        ActionBar actionBar = getActionBar();
        if (actionBar != null) actionBar.setDisplayHomeAsUpEnabled(true);
        String url = image.url;
        String file = url.substring(url.lastIndexOf('/') + 1);
        LinearLayout list = Ui.page(this);
        TextView title = Ui.text(list, getString(R.string.image_title));
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        Ui.text(list, getString(R.string.image_intro));

        downloadCard = card(list);
        heading(downloadCard, getString(R.string.image_download_title));
        downloadNote = Ui.text(downloadCard, getString(R.string.image_download_source, Https.HOST, file,
                NumberFormat.getIntegerInstance().format(image.size)));
        // M5-12: a VPN often makes the host's network metered (the Pixel 7's does).
        Ui.text(downloadCard, getString(R.string.image_metered_note));
        noRoom = Ui.text(downloadCard, "");
        noRoom.setVisibility(View.GONE);
        download = button(downloadCard, R.string.image_download, R.id.image_download);
        download.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { askThenDownload(); }
        });
        goneNote = Ui.text(list, getString(R.string.image_gone));
        goneNote.setVisibility(View.GONE);

        LinearLayout importCard = card(list);
        heading(importCard, getString(R.string.image_import_title, file));
        Ui.text(importCard, getString(R.string.image_import_note));
        importZip = button(importCard, R.string.image_import, R.id.image_import);
        importZip.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { askThenPick(); }
        });

        status = Ui.text(list, "");
        bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        bar.setMax(1000);
        list.addView(bar, Ui.wide());
        allowMetered = button(list, R.string.image_allow_metered, R.id.image_allow_metered);
        allowMetered.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                ImageJob j = ImageJob.current();
                if (j != null && imageId.equals(j.imageId)) j.allowMetered();
                show();
            }
        });
        pause = button(list, R.string.image_pause, R.id.image_pause);
        pause.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                ImageJob j = ImageJob.current();
                if (j != null && imageId.equals(j.imageId)) j.pause(ImageJob.Pause.USER);
            }
        });
        cancel = button(list, R.string.image_cancel, R.id.image_cancel);
        cancel.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                ImageJob j = ImageJob.current();
                if (j != null && imageId.equals(j.imageId)) j.cancel();
            }
        });
        boot = button(list, R.string.image_boot, R.id.image_boot);
        boot.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { bootNow(); }
        });
        show();
    }

    private LinearLayout card(LinearLayout list) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(0, Ui.dp(this, 12), 0, Ui.dp(this, 4));
        list.addView(card, Ui.wide());
        return card;
    }

    private void heading(LinearLayout card, String text) {
        TextView t = Ui.text(card, text);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
    }

    private Button button(LinearLayout list, int text, int id) {
        Button b = new Button(this);
        b.setId(id);
        b.setText(text);
        b.setAllCaps(false);
        list.addView(b, Ui.wide());
        return b;
    }

    private void askThenDownload() {
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, ASK_NOTIFY);
            return;
        }
        startDownload();
    }

    @Override public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(code, permissions, results);
        // Either answer: the download runs; without the permission there is no notification.
        if (code == ASK_NOTIFY) startDownload();
        if (code == ASK_NOTIFY_IMPORT) pick();
    }

    /** M5-11: as for a download, the notification permission first (a "no" only loses it). */
    private void askThenPick() {
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, ASK_NOTIFY_IMPORT);
            return;
        }
        pick();
    }

    /** The system picker, opening in Download; only a zip to choose. Nothing but the Uri
     * it returns is used (no path, no name). */
    private void pick() {
        Intent pick = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*")
                .putExtra(Intent.EXTRA_MIME_TYPES, new String[] {"application/zip",
                        "application/x-zip-compressed", "application/x-zip", "application/octet-stream"})
                .putExtra(DocumentsContract.EXTRA_INITIAL_URI, DOWNLOADS);
        try {
            startActivityForResult(pick, PICK_ZIP);
        } catch (android.content.ActivityNotFoundException error) {
            status.setVisibility(View.VISIBLE);
            status.setText(R.string.import_no_picker);
        }
    }

    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        if (code != PICK_ZIP || result != RESULT_OK || data == null || data.getData() == null) return;
        if (Exclusive.APP.guestRunning()) {
            status.setVisibility(View.VISIBLE);
            status.setText(R.string.import_refused_running);
            return;
        }
        ImageJob.forget();
        ImageService.importZip(this, imageId, data.getData());
        download.setEnabled(false);
        importZip.setEnabled(false);
        handler.postDelayed(new Runnable() {
            @Override public void run() { show(); }
        }, 300);
    }

    private void startDownload() {
        if (Exclusive.APP.guestRunning()) {
            status.setText(R.string.image_refused_running);
            return;
        }
        ImageJob.forget();
        ImageService.download(this, imageId);
        download.setEnabled(false);
        handler.postDelayed(new Runnable() {
            @Override public void run() { show(); }
        }, 300);
    }

    /** 开机: back to the resident display, which boots now that a store is in place. */
    private void bootNow() {
        Main.requestBoot(imageId);
        startActivity(new Intent(this, Main.class).setAction(Intent.ACTION_MAIN)
                .addCategory(Intent.CATEGORY_LAUNCHER).putExtra(Main.EXTRA_IMAGE, imageId)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP));
        finish();
    }

    private void show() {
        ImageJob active = ImageJob.current();
        Unpack.Job activeUnpack = Unpack.job();
        boolean otherBusy = (active != null && !imageId.equals(active.imageId))
                || (active == null && activeUnpack != null);
        ImageJob j = otherBusy ? null : ImageJob.latest();
        if (j != null && !imageId.equals(j.imageId)) j = null;
        boolean running = j != null && !j.phase.ended();
        boolean gone = ImageJob.isGone(imageId);
        downloadCard.setVisibility(gone && !running ? View.GONE : View.VISIBLE);
        goneNote.setVisibility(gone && !running ? View.VISIBLE : View.GONE);
        boolean resumable = j != null && !j.importing() && j.phase == ImageJob.Phase.PAUSED;
        // M5-12 (docs/11 F-ONB-09, docs/10 T8): a first install's download needs about 6 GB
        // free; short of that only the import is offered (the budget check still runs).
        long available = running || otherBusy || resumable || Main.storeInstalled(getFilesDir(), imageId) ? -1 : available();
        boolean room = available < 0 || available >= SelfCheck.STORAGE_FIRST_INSTALL;
        setText(noRoom, room ? "" : getString(R.string.image_no_room,
                String.format(java.util.Locale.ROOT, "%.1f", available / 1e9)));
        noRoom.setVisibility(room ? View.GONE : View.VISIBLE);
        download.setEnabled(!running && !otherBusy && !gone && room);
        importZip.setEnabled(!running && !otherBusy);
        setText(download, getString(resumable ? R.string.image_resume : R.string.image_download));
        if (otherBusy) {
            status.setVisibility(View.VISIBLE);
            setText(status, getString(R.string.unpack_refused_busy));
            bar.setVisibility(View.GONE);
        } else if (j == null) {
            status.setVisibility(View.GONE);
            bar.setVisibility(View.GONE);
        } else {
            status.setVisibility(View.VISIBLE);
            setText(status, status(this, j));
            bar.setVisibility(running ? View.VISIBLE : View.GONE);
            boolean indeterminate = j.phase == ImageJob.Phase.SPACE || j.phase == ImageJob.Phase.VERIFY;
            // An import's CHECK shows the bytes read, as a download's DOWNLOAD does.
            bar.setIndeterminate(indeterminate);
            if (j.phase == ImageJob.Phase.UNPACK) bar.setProgress(10 * j.unpackPercent);
            else if (j.size > 0) bar.setProgress((int) (1000 * Math.min(1.0, (double) j.offset / j.size)));
        }
        allowMetered.setVisibility(running && j.phase == ImageJob.Phase.METERED && !j.meteredAllowed() ? View.VISIBLE : View.GONE);
        boolean downloading = running && !j.importing() && j.phase != ImageJob.Phase.UNPACK
                && j.phase != ImageJob.Phase.VERIFY;
        pause.setVisibility(downloading ? View.VISIBLE : View.GONE);
        cancel.setVisibility(running ? View.VISIBLE : View.GONE);
        boot.setVisibility(j != null && j.phase == ImageJob.Phase.DONE ? View.VISIBLE : View.GONE);
        if (visible) {
            handler.removeCallbacksAndMessages(null);
            handler.postDelayed(new Runnable() {
                @Override public void run() { show(); }
            }, 500);
        }
    }

    private long available() {
        try {
            return new android.os.StatFs(getFilesDir().getPath()).getAvailableBytes();
        } catch (IllegalArgumentException error) {
            return -1;
        }
    }

    /** Only a change is set: a page that re-lays itself out twice a second is never idle
     * for accessibility tools (uiautomator). */
    private static void setText(TextView view, CharSequence text) {
        if (!text.toString().contentEquals(view.getText())) view.setText(text);
    }

    @Override protected void onResume() {
        super.onResume();
        visible = true;
        if (status != null) show();
    }

    @Override protected void onPause() {
        visible = false;
        handler.removeCallbacksAndMessages(null);
        super.onPause();
    }

    @Override public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }
}
