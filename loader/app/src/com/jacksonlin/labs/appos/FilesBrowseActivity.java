package com.jacksonlin.labs.appos;

import android.app.ActionBar;
import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.DocumentsContract;
import android.text.format.Formatter;
import android.view.MenuItem;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * M7-08: 导出文件's minimal browser (docs/12 §8.4): the guest's shared storage below
 * /data/media/0, listed read-only through the control channel's {@code list-dir}. A folder
 * opens; a file is saved to the phone through ACTION_CREATE_DOCUMENT (the system's own save
 * dialog, opening in Download) and copied by {@link FilesJob#export}. Links and other kinds
 * are listed but neither opened nor exported. Every name shown is the guest's: shown with
 * control and bidi characters replaced ({@link Ctl.Files#shown}), and a reply with a name
 * the App would not ask about is refused whole ({@link Ctl.Files#parseList}).
 */
public final class FilesBrowseActivity extends Activity {
    private static final int SAVE = 1;
    private static final String STATE_PATH = "path", STATE_PENDING = "pending";

    private LinearLayout list;
    private TextView where, status;
    private LinearLayout rows;
    private String path = "";
    /** The file waiting for the save dialog's answer. */
    private String pending;
    private final Handler main = new Handler(Looper.getMainLooper());
    private int generation;

    private final FilesJob.Watcher watcher = new FilesJob.Watcher() {
        @Override public void changed() { showJob(); }
    };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        setTitle(R.string.files_browse_title);
        ActionBar bar = getActionBar();
        if (bar != null) bar.setDisplayHomeAsUpEnabled(true);
        if (state != null) {
            path = state.getString(STATE_PATH, "");
            pending = state.getString(STATE_PENDING);
        }
        list = Ui.page(this);
        where = Ui.text(list, "");
        where.setId(R.id.files_where);
        status = Ui.text(list, "");
        status.setId(R.id.files_browse_status);
        rows = new LinearLayout(this);
        rows.setOrientation(LinearLayout.VERTICAL);
        list.addView(rows, Ui.wide());
        FilesJob.watch(watcher);
        load();
    }

    @Override protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putString(STATE_PATH, path);
        if (pending != null) out.putString(STATE_PENDING, pending);
    }

    @Override protected void onDestroy() {
        FilesJob.unwatch(watcher);
        super.onDestroy();
    }

    @Override public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    @Override public void onBackPressed() {
        if (!path.isEmpty()) {
            path = Ctl.Files.parent(path);
            load();
            return;
        }
        super.onBackPressed();
    }

    /** The current folder, read on a thread; a later load supersedes it. */
    private void load() {
        final String at = path;
        final int mine = ++generation;
        where.setText(getString(R.string.files_where, "/sdcard" + (at.isEmpty() ? "" : "/" + Ctl.Files.shown(at))));
        status.setText(R.string.files_loading);
        rows.removeAllViews();
        new Thread(new Runnable() {
            @Override public void run() {
                Ctl.Files.Listing got = null;
                String error = null;
                try {
                    got = Ctl.listDir(at, FilesJob.LIST_MS);
                } catch (Exception e) {
                    error = e instanceof Ctl.CtlException ? ((Ctl.CtlException) e).error : e.getClass().getSimpleName();
                }
                final Ctl.Files.Listing listing = got;
                final String failure = error;
                main.post(new Runnable() {
                    @Override public void run() {
                        if (mine != generation || isFinishing()) return;
                        if (listing == null) status.setText(getString(R.string.files_list_failed, failure));
                        else fill(listing);
                    }
                });
            }
        }, "appos-files-list").start();
    }

    private void fill(Ctl.Files.Listing listing) {
        rows.removeAllViews();
        String note = "";
        if (listing.entries.isEmpty()) note = getString(R.string.files_empty);
        if (listing.more) note += (note.isEmpty() ? "" : "\n") + getString(R.string.files_more);
        if (listing.skipped > 0) note += (note.isEmpty() ? "" : "\n") + getString(R.string.files_skipped, listing.skipped);
        status.setText(note);
        showJob();
        if (!path.isEmpty()) {
            Ui.row(rows, R.string.files_up, null, new View.OnClickListener() {
                @Override public void onClick(View v) { path = Ctl.Files.parent(path); load(); }
            });
        }
        for (final Ctl.Files.Entry e : listing.entries) {
            String summary;
            switch (e.type) {
                case 'd': summary = getString(R.string.files_kind_dir); break;
                case 'f': summary = Formatter.formatShortFileSize(this, e.size); break;
                case 'l': summary = getString(R.string.files_kind_link); break;
                default: summary = getString(R.string.files_kind_other); break;
            }
            View row = Ui.row(rows, R.string.files_entry, summary, new View.OnClickListener() {
                @Override public void onClick(View v) { open(e); }
            });
            // The row's title is the entry's name (shown safely), not the placeholder.
            ((TextView) ((LinearLayout) row).getChildAt(0)).setText(Ctl.Files.shown(e.name));
            boolean usable = e.type == 'd' || e.type == 'f';
            row.setEnabled(usable);
            if (!usable) row.setAlpha(0.5f);
        }
    }

    private void open(Ctl.Files.Entry e) {
        if (e.type == 'd') {
            path = Ctl.Files.child(path, e.name);
            load();
        } else if (e.type == 'f') {
            if (FilesJob.busy()) {
                status.setText(R.string.files_busy);
                return;
            }
            pending = Ctl.Files.child(path, e.name);
            Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                    .setType("application/octet-stream")
                    .putExtra(Intent.EXTRA_TITLE, Ctl.Files.importName(e.name))
                    .putExtra(DocumentsContract.EXTRA_INITIAL_URI, FilesActivity.DOWNLOADS);
            try {
                startActivityForResult(intent, SAVE);
            } catch (android.content.ActivityNotFoundException error) {
                pending = null;
                status.setText(R.string.files_no_picker);
            }
        }
    }

    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        if (code != SAVE) return;
        String file = pending;
        pending = null;
        Uri target = data == null ? null : data.getData();
        if (result != RESULT_OK || target == null || file == null) return;
        if (FilesJob.export(this, file, target) == null) status.setText(R.string.files_busy);
        showJob();
    }

    private void showJob() {
        FilesJob job = FilesJob.current();
        if (job == null || job.kind != FilesJob.Kind.EXPORT) return;
        TextView line = (TextView) findViewById(R.id.files_message);
        if (line == null) {
            line = Ui.text(list, "");
            line.setId(R.id.files_message);
        }
        line.setText(job.finished ? (job.message == null ? "" : job.message) : getString(R.string.files_exporting));
    }
}
