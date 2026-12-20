package com.jacksonlin.labs.appos;

import android.app.ActionBar;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.view.MenuItem;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import java.io.File;

/**
 * M5-09: docs/11 screen 6, 正在准备系统: one install (Unpack.Job) with its progress, the
 * stage in words, and 取消. The job belongs to the process, not to this page: a recreated
 * page shows the one in flight. Started with EXTRA_ZIP (and EXTRA_OWNED when the zip is
 * files/image/<id>.zip, which the setting then deletes after), or with EXTRA_REUNPACK for
 * the kept zip after a REUNPACK budget check. The wizard (M5-12) and the download and
 * import (M5-10, M5-11) open it the same way.
 *
 * M5-10: the job runs under ImageService (dataSync), started here once the job is, so the
 * user may leave the App (docs/11 screen 6) and the notification shows it with 取消.
 */
public final class UnpackActivity extends Activity implements Unpack.Listener {
    static final String EXTRA_ZIP = "zip", EXTRA_OWNED = "owned", EXTRA_REUNPACK = "reunpack", EXTRA_IMAGE = "image";

    private TextView title, stage, note;
    private ProgressBar bar;
    private Button action;
    private Unpack.Job job;

    static Intent reunpack(Context context) {
        return reunpack(context, Systems.DEFAULT_ID);
    }

    static Intent reunpack(Context context, String imageId) {
        String id = Systems.isValidId(imageId) ? imageId : Systems.DEFAULT_ID;
        return new Intent(context, UnpackActivity.class).putExtra(EXTRA_REUNPACK, true).putExtra(EXTRA_IMAGE, id);
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        setTitle(R.string.unpack_title);
        ActionBar actionBar = getActionBar();
        if (actionBar != null) actionBar.setDisplayHomeAsUpEnabled(true);
        LinearLayout list = Ui.page(this);
        title = Ui.text(list, getString(R.string.unpack_title));
        title.setTextSize(22);
        stage = Ui.text(list, "");
        bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        bar.setMax(100);
        list.addView(bar, Ui.wide());
        note = Ui.text(list, getString(R.string.unpack_note));
        action = new Button(this);
        list.addView(action, Ui.wide());
        Intent intent = getIntent();
        String extraId = intent != null ? intent.getStringExtra(EXTRA_IMAGE) : null;
        boolean explicitStart = intent != null
                && (intent.getBooleanExtra(EXTRA_REUNPACK, false) || intent.getStringExtra(EXTRA_ZIP) != null);
        String reqId = Systems.isValidId(extraId) ? extraId : (explicitStart ? Systems.DEFAULT_ID : null);
        Unpack.Job active = Unpack.job();
        if (active != null) {
            if (reqId != null && !reqId.equals(active.imageId)) {
                // Another image is unpacking: do not hijack its job or let this page cancel it.
                ended(getString(R.string.unpack_failed_title), getString(R.string.unpack_refused_busy), false);
            } else {
                job = active;
                job.listen(this);
                show(job.stage, job.percent);
                cancellable();
            }
        } else if (ImageJob.current() != null) {
            ended(getString(R.string.unpack_failed_title), getString(R.string.unpack_refused_busy), false);
        } else if (state == null) {
            begin();
        } else {
            ended(getString(R.string.unpack_title), "", false);
        }
    }

    /** What the intent asked for: the kept zip after a budget check, or a given zip. */
    private void begin() {
        final Intent intent = getIntent();
        stage.setText(R.string.unpack_checking_space);
        action.setVisibility(View.GONE);
        new Thread(new Runnable() {
            @Override public void run() {
                final File files = getFilesDir();
                String extraId = intent != null ? intent.getStringExtra(EXTRA_IMAGE) : null;
                final String imageId = Systems.isValidId(extraId) ? extraId : Systems.DEFAULT_ID;
                String problem = null;
                File zip = null;
                boolean owned = intent != null && intent.getBooleanExtra(EXTRA_OWNED, false);
                try {
                    if (intent != null && intent.getBooleanExtra(EXTRA_REUNPACK, false)) {
                        zip = Unpack.zip(files, Unpack.loadCatalog(UnpackActivity.this).get(imageId));
                        owned = true;
                        if (!zip.isFile()) problem = getString(R.string.unpack_no_kept_zip);
                        else {
                            Unpack.Verdict v = Unpack.budget(UnpackActivity.this, files, imageId, Unpack.Op.REUNPACK);
                            if (!v.ok) problem = Unpack.describe(UnpackActivity.this, v);
                        }
                    } else {
                        String path = intent != null ? intent.getStringExtra(EXTRA_ZIP) : null;
                        if (path == null) problem = getString(R.string.unpack_no_kept_zip);
                        else zip = new File(path);
                    }
                } catch (Exception error) {
                    problem = error.toString();
                }
                final String why = problem;
                final File chosen = zip;
                final boolean ownedZip = owned;
                runOnUiThread(new Runnable() {
                    @Override public void run() {
                        if (why != null) {
                            ended(getString(R.string.unpack_failed_title), why, true);
                            return;
                        }
                        job = Unpack.start(UnpackActivity.this, files, imageId, chosen, ownedZip, UnpackActivity.this);
                        if (job != null) {
                            ImageService.hold(UnpackActivity.this);
                            show(Unpack.MEMBERS, 0);
                            cancellable();
                        }
                    }
                });
            }
        }, "appos-unpack-start").start();
    }

    private void cancellable() {
        action.setVisibility(View.VISIBLE);
        action.setText(R.string.unpack_cancel);
        action.setEnabled(true);
        action.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                Unpack.Job j = job;
                if (j == null) return;
                action.setEnabled(false);
                stage.setText(R.string.unpack_cancelling);
                j.cancel();
            }
        });
    }

    private void show(String s, int percent) {
        int words;
        switch (s) {
            case Unpack.EXTRACT: words = R.string.unpack_stage_extract; break;
            case Unpack.SYNC: words = R.string.unpack_stage_finish; break;
            default: words = R.string.unpack_stage_read; break;
        }
        stage.setText(getString(words) + "  " + percent + "%");
        bar.setProgress(percent);
    }

    /** A job's end, or a start that did not happen: the reason, and a way on. */
    private void ended(String heading, String body, final boolean retry) {
        title.setText(heading);
        stage.setText(body);
        note.setVisibility(View.GONE);
        action.setVisibility(View.VISIBLE);
        action.setEnabled(true);
        action.setText(retry ? R.string.unpack_retry : R.string.unpack_close);
        action.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (retry) {
                    recreateFresh();
                } else {
                    finish();
                }
            }
        });
    }

    /** A new attempt from the beginning (§7.4: never resumed). */
    private void recreateFresh() {
        finish();
        startActivity(new Intent(getIntent()));
    }

    @Override public void progress(final String s, long done, long total, final int percent) {
        runOnUiThread(new Runnable() {
            @Override public void run() { show(s, percent); }
        });
    }

    @Override public void finished(final Unpack.End end, final String store, final String error) {
        runOnUiThread(new Runnable() {
            @Override public void run() {
                job = null;
                switch (end) {
                    case DONE:
                        bar.setProgress(100);
                        ended(getString(R.string.unpack_done_title), getString(R.string.unpack_done), false);
                        break;
                    case CANCELLED:
                        ended(getString(R.string.unpack_cancelled_title), getString(R.string.unpack_cancelled), true);
                        break;
                    default:
                        ended(getString(R.string.unpack_failed_title), error == null ? "" : error, true);
                        break;
                }
            }
        });
    }

    @Override protected void onDestroy() {
        Unpack.Job j = job;
        if (j != null) j.listen(null);
        super.onDestroy();
    }

    @Override public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }
}
