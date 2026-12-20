package com.jacksonlin.labs.appos;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.Toast;
import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/**
 * M10-06 (01-方案 D11, §4.4; docs/design/screens/contribute.html): adaptation progress,
 * contribution ways, and the mandatory 5-field confirmation sheet before opening GitHub.
 *
 * <p>Debug builds: {@code --es state default|confirm} renders the design states with fixed
 * samples and supports {@code --es dump <name>} via {@link UiTreeDump}.
 */
public final class ContributeActivity extends Activity {
    static final String EXTRA_IMAGE = "image";

    private final Handler handler = new Handler(Looper.getMainLooper());
    private Catalog catalog;
    private LinearLayout content;
    private boolean sample;
    private String sampleState;
    private String preferredImageId;
    private Ui.Overlay confirmSheet;

    static Intent open(Context context, String imageId) {
        Intent intent = new Intent(context, ContributeActivity.class);
        if (Systems.isValidId(imageId)) intent.putExtra(EXTRA_IMAGE, imageId);
        return intent;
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
        String extraId = intent.getStringExtra(EXTRA_IMAGE);
        preferredImageId = Systems.isValidId(extraId) ? extraId : null;
        if (sample) {
            String theme = intent.getStringExtra(DesignPreviewActivity.EXTRA_THEME);
            if (theme != null) DesignPreviewActivity.applyTheme(this, theme);
        }
        content = Ui.screen(this);
        render();

        if (sample) {
            final String dump = intent.getStringExtra(DesignPreviewActivity.EXTRA_DUMP);
            if ("confirm".equals(sampleState)) {
                handler.post(new Runnable() {
                    @Override public void run() {
                        if (isFinishing() || isDestroyed()) return;
                        Ui.Overlay ov = showIssueConfirm(sampleIssueResult());
                        if (dump != null && ov != null) {
                            final View d1 = getWindow().getDecorView();
                            final View d2 = ov.dialog.getWindow().getDecorView();
                            d2.postDelayed(new Runnable() {
                                @Override public void run() { UiTreeDump.dump(ContributeActivity.this, dump, d1, d2); }
                            }, Tokens.DURATION_BASE * 4);
                        }
                    }
                });
            } else if (dump != null) {
                final View decor = getWindow().getDecorView();
                decor.postDelayed(new Runnable() {
                    @Override public void run() { UiTreeDump.dump(ContributeActivity.this, dump, decor); }
                }, Tokens.DURATION_BASE * 4);
            }
        }
    }

    @Override protected void onDestroy() {
        dismissConfirm();
        super.onDestroy();
    }

    private void dismissConfirm() {
        if (confirmSheet != null && confirmSheet.dialog.isShowing()) confirmSheet.dialog.dismiss();
        confirmSheet = null;
    }

    private void render() {
        content.removeAllViews();
        LinearLayout page = Ui.pageOf(content);
        for (int i = page.getChildCount() - 1; i >= 0; i--) {
            if (page.getChildAt(i) != content) page.removeViewAt(i);
        }
        Ui.subTopBar(page, getString(R.string.contribute_title), new View.OnClickListener() {
            @Override public void onClick(View v) { if (!sample) finish(); }
        }, getString(R.string.detail_back));

        renderVersionsGroup();
        renderWaysGroup();

        Ui.footnote(content, getString(R.string.contribute_privacy)).setId(R.id.contribute_privacy);
    }

    private void renderVersionsGroup() {
        LinearLayout group = Ui.group(content, getString(R.string.contribute_versions_title),
                getString(R.string.contribute_versions_meta));
        LinearLayout card = Ui.flushCard(group);
        card.setId(R.id.contribute_versions);

        List<Catalog.Entry> shown = selectFeaturedVersions();
        boolean hasAdapting = false;
        for (final Catalog.Entry e : shown) {
            if (e.status == Catalog.Status.ADAPTING) hasAdapting = true;
            int tier = tierOf(e);
            String title = getString(R.string.home_android, e.release);
            String summary;
            View.OnClickListener click = null;
            if (e.status == Catalog.Status.VERIFIED) {
                summary = getString(R.string.contribute_verified_summary);
            } else if (e.status == Catalog.Status.ADAPTING) {
                final String issueRef = e.issue != null ? e.issue.trim() : "";
                String num = RepoLinks.issueNumber(issueRef);
                summary = num != null
                        ? getString(R.string.contribute_adapting_summary, num)
                        : getString(R.string.contribute_adapting_summary_plain);
                click = new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (!sample) openBrowser(RepoLinks.issue(issueRef));
                    }
                };
            } else {
                summary = getString(R.string.contribute_untested_summary);
            }
            Ui.listRow(card, Ui.ROW_IMAGE, Ui.tile(this, null, tier, e.release, Ui.TILE_SM),
                    title, tier, tierLabel(e), summary, click);
        }

        if (!hasAdapting) {
            addNoAdaptingNote(card);
        }

        Ui.ListRow board = Ui.listRow(card, Ui.ROW_ACTION, null, getString(R.string.contribute_board),
                -1, null, null, new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (!sample) openBrowser(RepoLinks.adaptationBoard());
                    }
                });
        board.setChevron(R.drawable.ic_open_external);
        board.view.setId(R.id.contribute_board);
    }

    /** .list-note with a 「适配中」 tag pill matching docs/design/screens/contribute.html:59. */
    private void addNoAdaptingNote(LinearLayout list) {
        LinearLayout note = Ui.hbox(this, Tokens.SPACE_3);
        note.setPadding(Ui.dp(this, Tokens.SPACE_4), Ui.dp(this, Tokens.SPACE_3),
                Ui.dp(this, Tokens.SPACE_4), Ui.dp(this, Tokens.SPACE_3));
        note.setBackgroundColor(getColor(R.color.color_surface_muted));
        Ui.tag(note, Ui.WIP, getString(R.string.home_tier_wip));
        note.addView(Ui.label(this, getString(R.string.contribute_no_adapting),
                Ui.XS, Ui.W400, R.color.color_text), Ui.fill());
        Ui.testTag(note, "list-note");
        list.addView(note, Ui.wide());
    }

    private void renderWaysGroup() {
        LinearLayout group = Ui.group(content, getString(R.string.contribute_ways_title), null);
        LinearLayout card = Ui.flushCard(group);
        card.setId(R.id.contribute_ways);

        Ui.ListRow report = Ui.listRow(card, Ui.ROW_IMAGE,
                Ui.icon(this, R.drawable.ic_report, Tokens.SIZE_ICON, R.color.color_text_muted),
                getString(R.string.contribute_report_title), -1, null,
                getString(R.string.contribute_report_summary), new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (!sample) prepareAndShowIssueConfirm();
                    }
                });
        report.addCta(getString(R.string.contribute_report_cta));
        report.setChevron(R.drawable.ic_chevron_right);
        report.view.setId(R.id.contribute_report);

        Ui.ListRow claim = Ui.listRow(card, Ui.ROW_IMAGE,
                Ui.icon(this, R.drawable.ic_branch, Tokens.SIZE_ICON, R.color.color_text_muted),
                getString(R.string.contribute_claim_title), -1, null,
                getString(R.string.contribute_claim_summary), new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (!sample) openBrowser(RepoLinks.adaptationGuide());
                    }
                });
        claim.addCta(getString(R.string.contribute_claim_cta));
        claim.setChevron(R.drawable.ic_open_external);
        claim.view.setId(R.id.contribute_claim);

        Ui.ListRow discuss = Ui.listRow(card, Ui.ROW_IMAGE,
                Ui.icon(this, R.drawable.ic_chat, Tokens.SIZE_ICON, R.color.color_text_muted),
                getString(R.string.contribute_discuss_title), -1, null,
                getString(R.string.contribute_discuss_summary), new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (!sample) openBrowser(RepoLinks.discussions());
                    }
                });
        discuss.addCta(getString(R.string.contribute_discuss_cta));
        discuss.setChevron(R.drawable.ic_open_external);
        discuss.view.setId(R.id.contribute_discuss);
    }

    private List<Catalog.Entry> selectFeaturedVersions() {
        List<Catalog.Entry> verified = new ArrayList<>();
        List<Catalog.Entry> adapting = new ArrayList<>();
        List<Catalog.Entry> newerUntested = new ArrayList<>();
        for (Catalog.Entry e : catalog.all()) {
            if (e.status == Catalog.Status.VERIFIED) verified.add(e);
            else if (e.status == Catalog.Status.ADAPTING) adapting.add(e);
            else if (e.api >= 35) newerUntested.add(e);
        }
        Comparator<Catalog.Entry> byApiDesc = new Comparator<Catalog.Entry>() {
            @Override public int compare(Catalog.Entry a, Catalog.Entry b) {
                return Integer.compare(b.api, a.api);
            }
        };
        Collections.sort(verified, byApiDesc);
        Collections.sort(adapting, byApiDesc);
        Collections.sort(newerUntested, byApiDesc);
        List<Catalog.Entry> out = new ArrayList<>();
        out.addAll(verified);
        out.addAll(adapting);
        out.addAll(newerUntested);
        return out;
    }

    private void prepareAndShowIssueConfirm() {
        final File files = getFilesDir();
        final String prefId = preferredImageId;
        new Thread(new Runnable() {
            @Override public void run() {
                final IssueLink.Result result = buildLiveIssueResult(files, prefId);
                handler.post(new Runnable() {
                    @Override public void run() {
                        if (isFinishing() || isDestroyed()) return;
                        showIssueConfirm(result);
                    }
                });
            }
        }, "appos-issue-prepare").start();
    }

    private IssueLink.Result buildLiveIssueResult(File files, String prefId) {
        Catalog.Entry target = null;
        RunRecord record = null;
        if (prefId != null) {
            target = catalog.get(prefId);
            record = RunRecord.read(files, prefId);
        }
        if (target == null) {
            // Find most recent failed run record across catalog; fall back to default entry.
            RunRecord latestFail = null;
            Catalog.Entry latestEntry = null;
            for (Catalog.Entry e : catalog.all()) {
                RunRecord r = RunRecord.read(files, e.id);
                if (r != null && r.outcome == BootStages.Outcome.FAILED
                        && (latestFail == null || r.timestampMs > latestFail.timestampMs)) {
                    latestFail = r;
                    latestEntry = e;
                }
            }
            if (latestEntry != null) {
                target = latestEntry;
                record = latestFail;
            } else {
                target = catalog.byDefault();
                record = RunRecord.read(files, target.id);
            }
        }
        String stageName = stageNameFor(record);
        String reasonCode = (record != null && record.reason != null) ? record.reason.code : "";
        String appVersion = (record != null && record.appVersion != null
                && !record.appVersion.isEmpty() && !"unknown".equals(record.appVersion))
                ? record.appVersion : Smoke.appVersion(this);
        IssueLink.Input input = new IssueLink.Input(
                appVersion,
                target.id,
                target.api,
                target.release,
                target.status == Catalog.Status.VERIFIED,
                stageName,
                reasonCode,
                Build.MODEL,
                getString(R.string.home_android, Build.VERSION.RELEASE));
        return IssueLink.build(input);
    }

    private String stageNameFor(RunRecord record) {
        if (record == null) return getString(R.string.issue_stage_general);
        if (record.reason == BootStages.Reason.UNPACK_UNSUPPORTED) {
            return getString(R.string.issue_stage_unpack);
        }
        switch (record.stage) {
            case LOADING_IMAGE: return getString(R.string.boot_stage_1_title);
            case STARTING_INIT: return getString(R.string.boot_stage_2_title);
            case STARTING_SERVICES: return getString(R.string.boot_stage_3_title);
            case BOOT_COMPLETED:
                return record.reason == BootStages.Reason.CRASHED
                        ? getString(R.string.issue_stage_running)
                        : getString(R.string.boot_stage_4_title);
            default:
                return getString(R.string.issue_stage_general);
        }
    }

    private IssueLink.Result sampleIssueResult() {
        Catalog.Entry a15 = catalog.byDefault();
        for (Catalog.Entry e : catalog.all()) {
            if ("15".equals(e.release)) { a15 = e; break; }
        }
        return IssueLink.build(new IssueLink.Input(
                "0.8.0", a15.id, a15.api, a15.release, false,
                getString(R.string.boot_stage_3_title), BootStages.Reason.STALLED.code,
                "Pixel 7", "Android 17"));
    }

    /** Mandatory 5-field confirmation sheet before opening GitHub (01-方案 D11, §4.4). */
    private Ui.Overlay showIssueConfirm(final IssueLink.Result result) {
        dismissConfirm();
        Ui.Sheet sheet = Ui.sheet(this);
        sheet.view.setId(R.id.issue_confirm);
        sheet.addTitle(getString(R.string.issue_confirm_title), getString(R.string.issue_confirm_lead));
        Ui.InfoTable table = Ui.infoTable(sheet.view, true);
        table.view.setId(R.id.issue_fields);
        for (int i = 0; i < result.fields.size(); i++) {
            IssueLink.Field f = result.fields.get(i);
            table.addRow(issueFieldLabel(i, f.key), f.value, f.mono);
        }
        Ui.footnote(sheet.view, getString(R.string.issue_confirm_diag_note), R.drawable.ic_info);
        LinearLayout actions = Ui.buttonRow(sheet.view);
        Ui.rowButton(actions, Ui.BTN_SECONDARY, getString(R.string.power_cancel), new View.OnClickListener() {
            @Override public void onClick(View v) { if (!sample) dismissConfirm(); }
        }).setId(R.id.issue_cancel);
        Ui.rowButton(actions, Ui.BTN_PRIMARY, getString(R.string.issue_confirm_open), new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (sample) return;
                dismissConfirm();
                if (result.bodyTruncated) {
                    ClipboardManager cm = getSystemService(ClipboardManager.class);
                    if (cm != null) {
                        cm.setPrimaryClip(ClipData.newPlainText("AppOS issue report", result.clipboardBody));
                    }
                    Toast.makeText(ContributeActivity.this, R.string.issue_confirm_copied, Toast.LENGTH_LONG).show();
                }
                openBrowser(result.url);
            }
        }).setId(R.id.issue_open);
        confirmSheet = sheet.show(this);
        return confirmSheet;
    }

    private String issueFieldLabel(int index, String fallback) {
        switch (index) {
            case 0: return getString(R.string.issue_field_app);
            case 1: return getString(R.string.issue_field_image);
            case 2: return getString(R.string.issue_field_stage);
            case 3: return getString(R.string.issue_field_model);
            case 4: return getString(R.string.issue_field_os);
            default: return fallback;
        }
    }

    private void openBrowser(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (ActivityNotFoundException error) {
            Toast.makeText(this, R.string.issue_confirm_no_browser, Toast.LENGTH_SHORT).show();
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
}
