package com.jacksonlin.labs.appos;

import android.app.ActionBar;
import android.app.Activity;
import android.content.ClipData;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.provider.DocumentsContract;
import android.view.MenuItem;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.util.ArrayList;
import java.util.List;

/**
 * M7-08: the panel's 文件 page (docs/12 §8.4, docs/11 F-FILE-02, F-FILE-03). 导入文件: the
 * system picker (several at once), each file written into the guest's Download through the
 * control channel's {@code import}; 导出文件: {@link FilesBrowseActivity}, a read-only listing
 * of the guest's shared storage, a file there saved to the phone with ACTION_CREATE_DOCUMENT.
 * The work is {@link FilesJob}'s; this page shows its progress and its end.
 */
public final class FilesActivity extends Activity {
    private static final int PICK = 1;
    static final Uri DOWNLOADS =
            Uri.parse("content://com.android.externalstorage.documents/document/primary%3ADownload");

    private TextView status, message;
    private View importRow, exportRow;

    private final FilesJob.Watcher watcher = new FilesJob.Watcher() {
        @Override public void changed() { show(); }
    };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        setTitle(R.string.files_title);
        ActionBar bar = getActionBar();
        if (bar != null) bar.setDisplayHomeAsUpEnabled(true);
        LinearLayout list = Ui.page(this);
        Ui.text(list, getString(R.string.files_intro));
        importRow = Ui.row(list, R.string.files_import, getString(R.string.files_import_summary), new View.OnClickListener() {
            @Override public void onClick(View v) { pick(); }
        });
        importRow.setId(R.id.files_import);
        exportRow = Ui.row(list, R.string.files_export, getString(R.string.files_export_summary), new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (ready()) startActivity(new Intent(FilesActivity.this, FilesBrowseActivity.class));
            }
        });
        exportRow.setId(R.id.files_export);
        Ui.section(list, R.string.files_section_result);
        status = Ui.text(list, "");
        status.setId(R.id.files_status);
        message = Ui.text(list, "");
        message.setId(R.id.files_message);
        FilesJob.watch(watcher);
        show();
    }

    @Override protected void onDestroy() {
        FilesJob.unwatch(watcher);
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
        boolean running = Main.residentRunning();
        boolean busy = FilesJob.busy();
        importRow.setEnabled(running && !busy);
        exportRow.setEnabled(running && !busy);
        FilesJob job = FilesJob.current();
        if (job == null) {
            status.setText(running ? "" : getString(R.string.files_not_running));
            message.setText("");
            return;
        }
        if (!job.finished) {
            status.setText(job.kind == FilesJob.Kind.IMPORT
                    ? getString(R.string.files_importing, job.done + 1, job.total)
                    : getString(R.string.files_exporting));
            message.setText("");
            return;
        }
        status.setText(running ? "" : getString(R.string.files_not_running));
        message.setText(job.message == null ? "" : job.message);
    }

    private boolean ready() {
        if (!Main.residentRunning()) {
            status.setText(R.string.files_not_running);
            return false;
        }
        if (FilesJob.busy()) {
            status.setText(R.string.files_busy);
            return false;
        }
        return true;
    }

    /** The system picker, opening in Download: any file, several at once. */
    private void pick() {
        if (!ready()) return;
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*")
                .putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
                .putExtra(DocumentsContract.EXTRA_INITIAL_URI, DOWNLOADS);
        try {
            startActivityForResult(intent, PICK);
        } catch (android.content.ActivityNotFoundException error) {
            status.setText(R.string.files_no_picker);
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
        if (FilesJob.importUris(this, uris) == null) status.setText(R.string.files_busy);
        show();
    }
}
