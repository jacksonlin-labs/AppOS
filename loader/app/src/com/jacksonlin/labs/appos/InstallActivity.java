package com.jacksonlin.labs.appos;

import android.app.ActionBar;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;
import android.os.Bundle;
import android.provider.DocumentsContract;
import android.view.MenuItem;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.File;
import java.text.Collator;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * M6-10: the panel's 装应用 page (docs/11 F-APP-01..04; docs/12 §6.4). Two ways in: the
 * system picker (one APK, or the splits of one app chosen together) and the apps installed
 * on this phone that have a launcher icon (the manifest's {@code <queries>} for MAIN /
 * LAUNCHER, not QUERY_ALL_PACKAGES), each with its sourceDir and splitSourceDirs. The job
 * runs in {@link InstallJob}; this page shows its steps and its end, and after a success
 * 打开, which starts the app in the guest and returns to the guest's display.
 */
public final class InstallActivity extends Activity {
    private static final int PICK = 1;
    private static final Uri DOWNLOADS =
            Uri.parse("content://com.android.externalstorage.documents/document/primary%3ADownload");

    private TextView status, message;
    private Button open;
    private View pick, host;
    private boolean openedHere;

    private final InstallJob.Watcher watcher = new InstallJob.Watcher() {
        @Override public void changed() { show(); }
    };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        setTitle(R.string.install_title);
        ActionBar bar = getActionBar();
        if (bar != null) bar.setDisplayHomeAsUpEnabled(true);
        LinearLayout list = Ui.page(this);
        Ui.text(list, getString(R.string.install_intro));
        pick = Ui.row(list, R.string.install_pick, getString(R.string.install_pick_summary), new View.OnClickListener() {
            @Override public void onClick(View v) { pick(); }
        });
        pick.setId(R.id.install_pick);
        host = Ui.row(list, R.string.install_host, getString(R.string.install_host_summary), new View.OnClickListener() {
            @Override public void onClick(View v) { chooseHostApp(); }
        });
        host.setId(R.id.install_host);
        Ui.section(list, R.string.install_section_result);
        status = Ui.text(list, "");
        status.setId(R.id.install_status);
        message = Ui.text(list, "");
        message.setId(R.id.install_message);
        open = new Button(this);
        open.setText(R.string.install_open);
        open.setAllCaps(false);
        open.setId(R.id.install_open);
        open.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                InstallJob job = InstallJob.current();
                if (job == null) return;
                openedHere = true;
                job.open();
            }
        });
        list.addView(open, Ui.wide());
        InstallJob.watch(watcher);
        show();
    }

    @Override protected void onDestroy() {
        InstallJob.unwatch(watcher);
        super.onDestroy();
    }

    @Override protected void onResume() {
        super.onResume();
        show();
    }

    @Override public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    private void show() {
        InstallJob job = InstallJob.current();
        boolean running = Main.residentRunning();
        boolean busy = InstallJob.busy();
        pick.setEnabled(running && !busy);
        host.setEnabled(running && !busy);
        open.setVisibility(View.GONE);
        if (job == null) {
            status.setText(running ? "" : getString(R.string.install_not_running));
            message.setText("");
            return;
        }
        if (!job.finished) {
            status.setText(stepText(job));
            message.setText("");
            return;
        }
        status.setText(running ? "" : getString(R.string.install_not_running));
        String text = job.message == null ? "" : job.message;
        if (job.opening) text += "\n\n" + getString(R.string.install_opening);
        else if (job.openMessage != null) text += "\n\n" + job.openMessage;
        message.setText(text);
        if (job.result != null && job.result.ok() && running) {
            open.setVisibility(View.VISIBLE);
            open.setEnabled(!job.opening);
        }
        // 打开 worked: back to the guest's display (Main, under this page in the task).
        if (openedHere && !job.opening && job.openOk) {
            openedHere = false;
            finish();
        }
    }

    private String stepText(InstallJob job) {
        switch (job.step) {
            case CHECK: return getString(R.string.install_step_check);
            case CONNECT: return getString(R.string.install_step_connect);
            case PUSH: return getString(R.string.install_step_push,
                    (int) (job.pushed >> 20), (int) Math.max(1, (job.total + (1 << 20) - 1) >> 20));
            case INSTALL: return getString(R.string.install_step_install);
            default: return getString(R.string.install_step_clean);
        }
    }

    /** The system picker, opening in Download: APKs, several at once for a split set. */
    private void pick() {
        if (!ready()) return;
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*")
                .putExtra(Intent.EXTRA_MIME_TYPES, new String[] {
                        "application/vnd.android.package-archive", "application/octet-stream"})
                .putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
                .putExtra(DocumentsContract.EXTRA_INITIAL_URI, DOWNLOADS);
        try {
            startActivityForResult(intent, PICK);
        } catch (android.content.ActivityNotFoundException error) {
            status.setText(R.string.install_no_picker);
        }
    }

    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        if (code != PICK || result != RESULT_OK || data == null) return;
        List<Uri> uris = new ArrayList<Uri>();
        ClipData clip = data.getClipData();
        if (clip != null) {
            for (int n = 0; n < clip.getItemCount(); n++)
                if (clip.getItemAt(n).getUri() != null) uris.add(clip.getItemAt(n).getUri());
        } else if (data.getData() != null) {
            uris.add(data.getData());
        }
        if (uris.isEmpty() || !ready()) return;
        if (InstallJob.fromUris(this, uris) == null) status.setText(R.string.install_busy);
        show();
    }

    private boolean ready() {
        if (!Main.residentRunning()) {
            status.setText(R.string.install_not_running);
            return false;
        }
        if (InstallJob.busy()) {
            status.setText(R.string.install_busy);
            return false;
        }
        return true;
    }

    /** The apps with a launcher icon, by label; this App left out. */
    private void chooseHostApp() {
        if (!ready()) return;
        final PackageManager pm = getPackageManager();
        Intent launcher = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        Map<String, String> apps = new LinkedHashMap<String, String>();
        for (ResolveInfo info : pm.queryIntentActivities(launcher, 0)) {
            String pkg = info.activityInfo.packageName;
            if (pkg.equals(getPackageName()) || apps.containsKey(pkg)) continue;
            CharSequence label = info.loadLabel(pm);
            apps.put(pkg, label == null ? pkg : label.toString());
        }
        if (apps.isEmpty()) {
            status.setText(R.string.install_host_none);
            return;
        }
        final List<String> packages = new ArrayList<String>(apps.keySet());
        final Map<String, String> labels = apps;
        final Collator collator = Collator.getInstance();
        Collections.sort(packages, new Comparator<String>() {
            @Override public int compare(String a, String b) { return collator.compare(labels.get(a), labels.get(b)); }
        });
        String[] items = new String[packages.size()];
        for (int n = 0; n < items.length; n++) items[n] = labels.get(packages.get(n)) + "\n" + packages.get(n);
        new AlertDialog.Builder(this)
                .setTitle(R.string.install_host)
                .setItems(items, new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) { importHost(packages.get(which)); }
                })
                .setNegativeButton(R.string.power_cancel, null)
                .show();
    }

    private void importHost(String pkg) {
        if (!ready()) return;
        ApplicationInfo info;
        try {
            info = getPackageManager().getApplicationInfo(pkg, 0);
        } catch (PackageManager.NameNotFoundException error) {
            status.setText(R.string.install_host_none);
            return;
        }
        List<File> apks = new ArrayList<File>();
        apks.add(new File(info.sourceDir));
        if (info.splitSourceDirs != null) for (String split : info.splitSourceDirs) apks.add(new File(split));
        if (InstallJob.fromHost(this, apks) == null) status.setText(R.string.install_busy);
        show();
    }
}
