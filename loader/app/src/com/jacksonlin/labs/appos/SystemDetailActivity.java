package com.jacksonlin.labs.appos;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.CompoundButton;
import android.widget.LinearLayout;
import android.widget.Toast;
import org.json.JSONObject;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

/**
 * M10-04 (01-方案 D13, §3.1; docs/design/screens/system-detail.html):
 * per-version details and data management. Shows adaptation tier, build / digest / storage facts,
 * and per-version Reset, Export diagnostics, Keep downloaded zip, Unpack again (only when zip is
 * kept on disk), and Delete this system with a confirmation dialog.
 *
 * <p>Debug builds: {@code --es state default|untested|delete-confirm} draws the design's three
 * states from a fixed sample and {@code --es dump <name>} writes the view tree ({@link UiTreeDump}),
 * forwarded from {@link DesignPreviewActivity} with {@code --es page system-detail}.
 */
public final class SystemDetailActivity extends Activity {
    static final String EXTRA_IMAGE = "image";
    private static final int EXPORT_DIAG = 1;
    private static final double GIB = 1024.0 * 1024.0 * 1024.0;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private Catalog catalog;
    private Catalog.Entry entry;
    private LinearLayout content;
    private boolean sample;
    private String sampleState;
    private Info info;
    private int generation;
    private Ui.Overlay activeDialog;
    private Ui.Overlay workingDialog;
    private Ui.Label workingMessage;

    static final class Info {
        String buildId;
        long storeBytes;
        long rwBytes;
        long zipBytes;
        long partBytes;
        int apps;
        boolean zipKept;
        boolean hasAnyData;
        boolean keepZipOn;
        boolean consented;
    }

    static Intent open(Context context, String imageId) {
        String id = Systems.isValidId(imageId) ? imageId : Systems.DEFAULT_ID;
        return new Intent(context, SystemDetailActivity.class).putExtra(EXTRA_IMAGE, id);
    }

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
            if (theme != null) DesignPreviewActivity.applyTheme(this, theme);
            entry = sampleEntry(sampleState);
            info = sampleInfo(sampleState);
            content = Ui.screen(this);
            Ui.setGap(content, Tokens.SPACE_3);
            render();
            final String dump = intent.getStringExtra(DesignPreviewActivity.EXTRA_DUMP);
            if ("delete-confirm".equals(sampleState)) {
                handler.post(new Runnable() {
                    @Override public void run() {
                        if (isFinishing() || isDestroyed()) return;
                        Ui.Overlay ov = showDeleteConfirm();
                        if (dump != null && ov != null) {
                            final View decor = ov.dialog.getWindow().getDecorView();
                            decor.postDelayed(new Runnable() {
                                @Override public void run() {
                                    UiTreeDump.dump(SystemDetailActivity.this, dump, decor);
                                }
                            }, Tokens.DURATION_BASE * 4);
                        }
                    }
                });
            } else if (dump != null) {
                final View decor = getWindow().getDecorView();
                decor.postDelayed(new Runnable() {
                    @Override public void run() { UiTreeDump.dump(SystemDetailActivity.this, dump, decor); }
                }, Tokens.DURATION_BASE * 4);
            }
            return;
        }
        String id = intent.getStringExtra(EXTRA_IMAGE);
        if (!Systems.isValidId(id)) id = Systems.DEFAULT_ID;
        entry = catalog.get(id);
        if (entry == null) {
            finish();
            return;
        }
        content = Ui.screen(this);
        Ui.setGap(content, Tokens.SPACE_3);
    }

    @Override protected void onResume() {
        super.onResume();
        if (!sample) reload();
    }

    @Override protected void onDestroy() {
        dismissOverlay(activeDialog);
        activeDialog = null;
        dismissOverlay(workingDialog);
        workingDialog = null;
        super.onDestroy();
    }

    private void dismissOverlay(Ui.Overlay ov) {
        if (ov != null && ov.dialog.isShowing()) ov.dialog.dismiss();
    }

    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        Diagnostics.onResult(this, EXPORT_DIAG, code, result, data);
    }

    // ---------- Disk reading ----------

    private void reload() {
        final int gen = ++generation;
        final File files = getFilesDir();
        final Catalog.Entry target = entry;
        new Thread(new Runnable() {
            @Override public void run() {
                final Info loaded = readInfo(files, target);
                handler.post(new Runnable() {
                    @Override public void run() {
                        if (gen != generation || isFinishing() || isDestroyed()) return;
                        info = loaded;
                        render();
                    }
                });
            }
        }, "appos-detail-read").start();
    }

    private Info readInfo(File files, Catalog.Entry e) {
        Info d = new Info();
        d.buildId = e.buildId != null && !e.buildId.isEmpty() ? e.buildId : readStoreBuildId(files, e.id);
        Systems.Info sys = Systems.inspect(files, e, Main.refusedStoreFor(e.id));
        d.storeBytes = sys.usage.storeBytes;
        d.rwBytes = sys.usage.rwBytes;
        File zip = Systems.zip(files, e.id);
        d.zipKept = zip.isFile();
        d.zipBytes = d.zipKept ? zip.length() : 0;
        File part = Systems.zipPart(files, e.id);
        File partState = Systems.zipPartState(files, e.id);
        d.partBytes = (part.isFile() ? part.length() : 0) + (partState.isFile() ? partState.length() : 0);
        d.hasAnyData = d.storeBytes > 0 || d.rwBytes > 0 || d.zipBytes > 0 || d.partBytes > 0
                || Systems.root(files, e.id).exists();
        d.apps = Systems.installedApps(files, e.id);
        d.keepZipOn = Unpack.keepZip(this, e.id);
        d.consented = ConsentActivity.accepted(this, e.license);
        return d;
    }

    private static String readStoreBuildId(File files, String id) {
        String cur = Unpack.current(files, id);
        if (cur == null) return null;
        File index = new File(new File(Systems.root(files, id), cur), "index.jsonl");
        if (!index.isFile()) return null;
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(new FileInputStream(index), StandardCharsets.UTF_8))) {
            String first = r.readLine();
            if (first != null && first.startsWith("{")) {
                String build = new JSONObject(first).optString("build", "");
                if (!build.isEmpty()) return build;
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    // ---------- Drawing ----------

    private void render() {
        if (info == null || entry == null) return;
        content.removeAllViews();
        LinearLayout page = Ui.pageOf(content);
        for (int i = page.getChildCount() - 1; i >= 0; i--) {
            if (page.getChildAt(i) != content) page.removeViewAt(i);
        }

        final String versionTitle = getString(R.string.home_android, entry.release);
        LinearLayout topbar = Ui.subTopBar(page, versionTitle, new View.OnClickListener() {
            @Override public void onClick(View v) { if (!sample) finish(); }
        }, getString(R.string.detail_back));
        topbar.setId(R.id.detail_topbar);

        renderStatusCard(versionTitle);
        renderFactsCard();
        renderManageCard(versionTitle);

        Ui.Label note = Ui.footnote(content, getString(R.string.detail_note));
        note.setId(R.id.detail_note);
        LinearLayout.LayoutParams np = (LinearLayout.LayoutParams) note.getLayoutParams();
        np.topMargin = Ui.dp(this, Tokens.SPACE_1);
        note.setLayoutParams(np);
    }

    private void renderStatusCard(String versionTitle) {
        int tier = tierOf(entry);
        String tagLabel = tierLabel(entry);
        String sub;
        String body;
        String linkText;
        if (entry.status == Catalog.Status.VERIFIED) {
            sub = getString(R.string.detail_status_verified_sub);
            body = getString(R.string.detail_status_verified_body);
            linkText = getString(R.string.detail_status_verified_link);
        } else if (entry.status == Catalog.Status.ADAPTING) {
            sub = getString(R.string.detail_status_adapting_sub);
            body = getString(R.string.detail_status_adapting_body);
            linkText = getString(R.string.detail_status_adapting_link);
        } else {
            sub = getString(R.string.detail_status_untested_sub);
            body = getString(R.string.detail_status_untested_body);
            linkText = getString(R.string.detail_status_untested_link, versionTitle);
        }
        LinearLayout card = Ui.statusCard(content);
        card.setId(R.id.detail_status);
        Ui.cardHead(card, Ui.tile(this, null, tier, entry.release, Ui.TILE_MD),
                getString(R.string.detail_status_title), tier, tagLabel, sub);
        LinearLayout cardBody = Ui.cardBody(card);
        Ui.label(cardBody, body, Ui.SM, Ui.W400, R.color.color_text);
        LinearLayout link = Ui.moreLink(cardBody, linkText, new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (!sample) startActivity(ContributeActivity.open(SystemDetailActivity.this, entry.id));
            }
        });
        link.setId(R.id.detail_status_link);
    }

    private void renderFactsCard() {
        Ui.InfoTable facts = Ui.infoTable(Ui.tableCard(content), false);
        facts.view.setId(R.id.detail_facts);
        facts.addRow(getString(R.string.detail_fact_version),
                getString(R.string.detail_fact_version_value, entry.api, revisionOf(entry.id), entry.abi));
        String buildText = info.buildId != null && !info.buildId.isEmpty() ? info.buildId : "\u2014";
        facts.addRow(getString(R.string.detail_fact_build), buildText);
        if (entry.sha256 != null && !entry.sha256.isEmpty()) {
            facts.addRow(getString(R.string.detail_fact_sha256), entry.sha256, true);
        } else {
            String sha1 = sample && "untested".equals(sampleState)
                    ? "[\u5b98\u65b9\u6e05\u5355\u91cc\u7684 sha1\uff0c40 \u4f4d\u5341\u516d\u8fdb\u5236]"
                    : entry.sha1;
            facts.addRow(getString(R.string.detail_fact_sha1), sha1, true);
        }
        String usage;
        if (info.storeBytes > 0) {
            usage = info.rwBytes > 0
                    ? getString(R.string.detail_fact_usage_both, HomeActivity.size(info.storeBytes), HomeActivity.size(info.rwBytes))
                    : getString(R.string.detail_fact_usage_nodata, HomeActivity.size(info.storeBytes));
        } else if (info.zipBytes + info.partBytes > 0) {
            usage = getString(R.string.detail_fact_usage_zip_only, HomeActivity.size(info.zipBytes + info.partBytes));
        } else {
            usage = getString(R.string.detail_fact_usage_none);
        }
        facts.addRow(getString(R.string.detail_fact_usage), usage);
        Ui.Label lic = facts.addRow(getString(R.string.detail_fact_license),
                getString(info.consented ? R.string.detail_fact_license_agreed : R.string.detail_fact_license_plain));
        lic.color(R.color.color_accent).weight(Ui.W500);
        lic.setClickable(true);
        lic.setFocusable(true);
        lic.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (!sample) startActivity(LicenseTextActivity.open(SystemDetailActivity.this,
                        LicenseTextActivity.Doc.SDK_LICENSE));
            }
        });
    }

    private void renderManageCard(final String versionTitle) {
        LinearLayout manage = Ui.flushCard(content);
        manage.setId(R.id.detail_manage);

        Ui.ListRow resetRow = Ui.listRow(manage, Ui.ROW_PLAIN,
                Ui.icon(this, R.drawable.ic_reset, Tokens.SIZE_ICON, R.color.color_text_muted),
                getString(R.string.detail_reset_title), -1, null,
                getString(R.string.detail_reset_summary), new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (!sample) confirmReset(versionTitle);
                    }
                });
        resetRow.view.setId(R.id.detail_reset);
        if (!sample && info.storeBytes == 0 && info.rwBytes == 0) {
            Ui.setEnabled(resetRow.view, false);
        }

        Ui.listRow(manage, Ui.ROW_PLAIN,
                Ui.icon(this, R.drawable.ic_export, Tokens.SIZE_ICON, R.color.color_text_muted),
                getString(R.string.detail_export_title), -1, null,
                getString(R.string.detail_export_summary), new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (!sample) Diagnostics.offer(SystemDetailActivity.this, EXPORT_DIAG, entry.id);
                    }
                }).view.setId(R.id.detail_export);

        Ui.ListRow keepRow = Ui.switchRow(manage,
                Ui.icon(this, R.drawable.ic_archive, Tokens.SIZE_ICON, R.color.color_text_muted),
                getString(R.string.detail_keep_zip_title),
                getString(R.string.detail_keep_zip_summary, HomeActivity.size(entry.size)),
                info.keepZipOn, new CompoundButton.OnCheckedChangeListener() {
                    @Override public void onCheckedChanged(CompoundButton button, boolean checked) {
                        if (sample) return;
                        info.keepZipOn = checked;
                        Unpack.setKeepZip(SystemDetailActivity.this, entry.id, checked);
                    }
                });
        keepRow.view.setId(R.id.detail_keep_zip);

        if (!sample && info.zipKept) {
            Ui.listRow(manage, Ui.ROW_PLAIN,
                    Ui.icon(this, R.drawable.ic_reset, Tokens.SIZE_ICON, R.color.color_text_muted),
                    getString(R.string.detail_reunpack_title), -1, null,
                    getString(R.string.detail_reunpack_summary), new View.OnClickListener() {
                        @Override public void onClick(View v) {
                            if (checkOtherRunningOrBusy()) return;
                            if (DataActions.guestRunning() && entry.id.equals(Main.runningId())) {
                                showNotice(getString(R.string.detail_reunpack_running));
                                return;
                            }
                            startActivity(UnpackActivity.reunpack(SystemDetailActivity.this, entry.id));
                        }
                    }).view.setId(R.id.detail_reunpack);
        }

        long zipAndPart = info.zipBytes + info.partBytes;
        long totalFree = info.storeBytes + info.rwBytes + zipAndPart;
        String deleteSummary;
        if (!sample && !info.hasAnyData) {
            deleteSummary = getString(R.string.detail_delete_summary_none);
        } else if (info.storeBytes == 0 && info.rwBytes == 0) {
            deleteSummary = getString(R.string.detail_delete_summary_zip, HomeActivity.size(totalFree));
        } else if (info.rwBytes > 0) {
            deleteSummary = getString(R.string.detail_delete_summary_both, HomeActivity.size(totalFree));
        } else {
            deleteSummary = getString(R.string.detail_delete_summary_image, HomeActivity.size(totalFree));
        }
        Ui.ListRow deleteRow = Ui.listRow(manage, Ui.ROW_DANGER,
                Ui.icon(this, R.drawable.ic_delete, Tokens.SIZE_ICON, R.color.color_danger),
                getString(R.string.detail_delete_title), -1, null,
                deleteSummary, new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (!sample) showDeleteConfirm();
                    }
                });
        deleteRow.view.setId(R.id.detail_delete);
        if (!sample && !info.hasAnyData) {
            Ui.setEnabled(deleteRow.view, false);
        }
    }

    // ---------- Actions & confirmations ----------

    private boolean checkOtherRunningOrBusy() {
        DataActions.Busy busy = DataActions.busy();
        if (busy != DataActions.Busy.NONE) {
            showNotice(getString(busyText(busy)));
            return true;
        }
        String running = Main.runningId();
        if (DataActions.guestRunning() && running != null && !running.equals(entry.id)) {
            Catalog.Entry other = catalog.get(running);
            String otherName = other != null ? getString(R.string.home_android, other.release) : running;
            showNotice(getString(R.string.detail_other_running, otherName));
            return true;
        }
        return false;
    }

    private void confirmReset(String versionTitle) {
        if (checkOtherRunningOrBusy()) return;
        dismissOverlay(activeDialog);
        Ui.DialogBox dlg = Ui.dialog(this, Ui.DANGER, R.drawable.ic_reset,
                getString(R.string.detail_reset_confirm_title, versionTitle));
        dlg.view.setId(R.id.detail_reset_dialog);
        String body = getString(R.string.detail_reset_confirm_body, versionTitle);
        if (DataActions.guestRunning() && entry.id.equals(Main.runningId())) {
            body = body + "\n\n" + getString(R.string.data_running_first);
        }
        dlg.addBody(body);
        LinearLayout actions = dlg.actions();
        Ui.Label cancel = Ui.button(actions, Ui.BTN_TEXT, getString(R.string.power_cancel), new View.OnClickListener() {
            @Override public void onClick(View v) { dismissOverlay(activeDialog); }
        });
        cancel.setId(R.id.detail_reset_cancel);
        Ui.Label confirm = Ui.button(actions, Ui.BTN_TEXT_DANGER, getString(R.string.detail_reset_confirm_btn),
                new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        dismissOverlay(activeDialog);
                        runDataAction(DataWipe.Action.RESET_GUEST);
                    }
                });
        confirm.setId(R.id.detail_reset_confirm);
        activeDialog = dlg.show(this);
    }

    private Ui.Overlay showDeleteConfirm() {
        if (!sample && checkOtherRunningOrBusy()) return null;
        dismissOverlay(activeDialog);
        String versionTitle = getString(R.string.home_android, entry.release);
        Ui.DialogBox dlg = Ui.dialog(this, Ui.DANGER, R.drawable.ic_delete,
                getString(R.string.detail_delete_confirm_title, versionTitle));
        dlg.view.setId(R.id.detail_delete_dialog);

        String body;
        if (info.apps > 0) {
            body = getString(R.string.detail_delete_confirm_apps, versionTitle, info.apps);
        } else if (info.rwBytes > 0) {
            body = getString(R.string.detail_delete_confirm_data, versionTitle);
        } else if (info.storeBytes > 0) {
            body = getString(R.string.detail_delete_confirm_image, versionTitle);
        } else {
            body = getString(R.string.detail_delete_confirm_zip, versionTitle);
        }
        if (!sample && DataActions.guestRunning() && entry.id.equals(Main.runningId())) {
            body = body + "\n\n" + getString(R.string.data_running_first);
        }
        dlg.addBody(body);

        Ui.InfoTable table = Ui.infoTable(dlg.view, true);
        if (info.storeBytes > 0) {
            table.addRow(getString(R.string.detail_delete_row_image), HomeActivity.size(info.storeBytes));
        }
        if (info.rwBytes > 0) {
            table.addRow(getString(R.string.detail_delete_row_data), HomeActivity.size(info.rwBytes));
        }
        long zipAndPart = info.zipBytes + info.partBytes;
        if (zipAndPart > 0) {
            table.addRow(getString(R.string.detail_delete_row_zip), HomeActivity.size(zipAndPart));
        }
        long total = info.storeBytes + info.rwBytes + zipAndPart;
        Ui.Label totalDd = table.addRow(getString(R.string.detail_delete_row_total), HomeActivity.size(total));
        totalDd.weight(Ui.W500);
        View totalDt = ((LinearLayout) totalDd.getParent()).getChildAt(0);
        if (totalDt instanceof Ui.Label) ((Ui.Label) totalDt).weight(Ui.W500);

        LinearLayout actions = dlg.actions();
        Ui.Label cancel = Ui.button(actions, Ui.BTN_TEXT, getString(R.string.power_cancel), new View.OnClickListener() {
            @Override public void onClick(View v) { if (!sample) dismissOverlay(activeDialog); }
        });
        cancel.setId(R.id.detail_delete_cancel);
        Ui.Label confirm = Ui.button(actions, Ui.BTN_TEXT_DANGER, getString(R.string.detail_delete_confirm_btn),
                new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (sample) return;
                        dismissOverlay(activeDialog);
                        runDataAction(DataWipe.Action.DELETE_IMAGE);
                    }
                });
        confirm.setId(R.id.detail_delete_confirm);
        activeDialog = dlg.show(this);
        return activeDialog;
    }

    private void runDataAction(final DataWipe.Action action) {
        if (workingDialog != null && workingDialog.dialog.isShowing()) return;
        Ui.DialogBox box = Ui.dialog(this, Ui.INFO, R.drawable.ic_info,
                getString(action == DataWipe.Action.RESET_GUEST ? R.string.detail_reset_title : R.string.detail_delete_title));
        workingMessage = box.addBody(getString(R.string.data_deleting));
        workingDialog = box.show(this);
        workingDialog.dialog.setCancelable(false);
        workingDialog.dialog.setCanceledOnTouchOutside(false);
        workingDialog.root.setOnClickListener(null);

        boolean started = DataActions.start(this, action, entry.id, new DataActions.Listener() {
            @Override public void progress(int text) {
                if (!isDestroyed() && workingMessage != null) workingMessage.setText(text);
            }

            @Override public void finished(DataActions.Outcome outcome) {
                dismissOverlay(workingDialog);
                workingDialog = null;
                workingMessage = null;
                if (isDestroyed()) return;
                if (outcome.shutdownFailed) {
                    showNotice(getString(R.string.data_shutdown_failed));
                    reload();
                    return;
                }
                if (outcome.busy != DataActions.Busy.NONE) {
                    showNotice(getString(busyText(outcome.busy)));
                    reload();
                    return;
                }
                if (!outcome.ok()) {
                    showNotice(getString(R.string.data_failed, outcome.failedPath(), outcome.error()));
                    reload();
                    return;
                }
                if (action == DataWipe.Action.RESET_GUEST) {
                    Toast.makeText(SystemDetailActivity.this, R.string.data_reset_done, Toast.LENGTH_SHORT).show();
                    reload();
                } else {
                    Toast.makeText(SystemDetailActivity.this, R.string.data_delete_image_done, Toast.LENGTH_SHORT).show();
                    finish();
                }
            }
        });
        if (!started) {
            dismissOverlay(workingDialog);
            workingDialog = null;
            workingMessage = null;
            showNotice(getString(R.string.data_busy_job));
        }
    }

    private void showNotice(String text) {
        dismissOverlay(activeDialog);
        Ui.DialogBox dlg = Ui.dialog(this, Ui.INFO, R.drawable.ic_info, getString(R.string.app_name));
        dlg.addBody(text);
        LinearLayout act = dlg.actions();
        Ui.button(act, Ui.BTN_PRIMARY, getString(android.R.string.ok), new View.OnClickListener() {
            @Override public void onClick(View v) { dismissOverlay(activeDialog); }
        });
        activeDialog = dlg.show(this);
    }

    private int busyText(DataActions.Busy busy) {
        switch (busy) {
            case CHECK: return R.string.data_busy_check;
            case TEST: return R.string.data_busy_test;
            default: return R.string.data_busy_job;
        }
    }

    private int tierOf(Catalog.Entry e) {
        if (e.status == Catalog.Status.VERIFIED) return Ui.VERIFIED;
        if (e.status == Catalog.Status.ADAPTING) return Ui.WIP;
        return Ui.UNTESTED;
    }

    private String tierLabel(Catalog.Entry e) {
        if (e.status == Catalog.Status.VERIFIED) return getString(R.string.home_tier_verified);
        if (e.status == Catalog.Status.ADAPTING) return getString(R.string.home_tier_wip);
        return getString(R.string.home_tier_untested);
    }

    private static String revisionOf(String id) {
        int dash = id.lastIndexOf('-');
        return dash >= 0 && dash + 1 < id.length() ? id.substring(dash + 1) : id;
    }

    // ---------- Sample states (debug) ----------

    private Catalog.Entry sampleEntry(String state) {
        if ("untested".equals(state)) {
            for (Catalog.Entry e : catalog.all()) {
                if ("15".equals(e.release)) return e;
            }
        }
        return catalog.byDefault();
    }

    private Info sampleInfo(String state) {
        Info d = new Info();
        d.consented = true;
        d.keepZipOn = false;
        d.zipKept = false;
        if ("untested".equals(state)) {
            d.buildId = "[Build \u53f7\uff0c\u53d6\u81ea\u955c\u50cf build.prop]";
            d.storeBytes = Math.round(2.4 * GIB);
            d.rwBytes = 0;
            d.apps = 0;
        } else {
            d.buildId = catalog.byDefault().buildId;
            d.storeBytes = Math.round(2.2 * GIB);
            d.rwBytes = Math.round(1.4 * GIB);
            d.apps = 6;
        }
        return d;
    }
}
