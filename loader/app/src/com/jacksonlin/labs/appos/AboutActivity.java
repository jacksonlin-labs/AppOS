package com.jacksonlin.labs.appos;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.drawable.Drawable;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.Toast;

/**
 * M5-08: the About page (docs/11 §5.5; docs/12 §14.6). The facts are fixed sentences: the
 * version, AppOS's own licence, the image's attribution as a statement of fact (never
 * "subject to ..."), and docs/10 D1's known limitations.
 *
 * M5-15 (docs/11 F-ABT-02..04): each license text opens in full (LicenseTextActivity: LICENSE,
 * NOTICE and the third-party list from the APK's assets/, the Android SDK License from the
 * consent page's built-in copy), and 导出诊断 (Diagnostics) only on the user's tap.
 * M8-06: the Releases row opens the browser; the App does not download updates.
 *
 * Drawn with the design system's parts (as Settings and system-detail): a sub top bar, an
 * identity card (the launcher icon, name, version, what it is), then groups of flush cards of
 * rows; each group's fixed sentence is the footnote under its card. Row ids stay (release-smoke
 * finds about_export by id).
 */
public final class AboutActivity extends Activity {
    private static final int EXPORT = 1;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        setTitle(R.string.about_title);
        LinearLayout content = Ui.screen(this);
        Ui.subTopBar(Ui.pageOf(content), getString(R.string.about_title), new View.OnClickListener() {
            @Override public void onClick(View v) { finish(); }
        }, getString(R.string.detail_back));

        // Who: the icon, the name, the version, one line on what it is.
        LinearLayout identity = Ui.card(content);
        ImageView icon = new ImageView(this);
        Drawable launcher = getApplicationInfo().loadIcon(getPackageManager());
        icon.setImageDrawable(launcher);
        icon.setLayoutParams(new LinearLayout.LayoutParams(Ui.dp(this, Tokens.SIZE_TILE_MD), Ui.dp(this, Tokens.SIZE_TILE_MD)));
        Ui.cardHead(identity, icon, getString(R.string.about_app_name), -1, null, getString(R.string.about_version, version()));
        Ui.cardBody(identity).addView(Ui.label(this, getString(R.string.home_subtitle_empty),
                Ui.SM, Ui.W400, R.color.color_text_muted), Ui.wide());

        LinearLayout releases = card(content, R.string.about_group_version);
        Ui.ListRow rel = Ui.listRow(releases, Ui.ROW_PLAIN, null, getString(R.string.about_releases), -1, null,
                getString(R.string.about_releases_summary), new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        try {
                            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(RepoLinks.releases())));
                        } catch (ActivityNotFoundException error) {
                            Toast.makeText(AboutActivity.this, R.string.about_releases_unavailable, Toast.LENGTH_SHORT).show();
                        }
                    }
                });
        rel.setChevron(R.drawable.ic_open_external);
        rel.view.setId(R.id.about_releases);

        LinearLayout license = card(content, R.string.about_group_license);
        open(license, LicenseTextActivity.Doc.LICENSE, R.id.about_license);
        open(license, LicenseTextActivity.Doc.NOTICE, R.id.about_notice);
        open(license, LicenseTextActivity.Doc.THIRD_PARTY, R.id.about_third_party);
        Ui.footnote((LinearLayout) license.getParent(), getString(R.string.about_license));

        LinearLayout image = card(content, R.string.about_group_image);
        open(image, LicenseTextActivity.Doc.SDK_LICENSE, R.id.about_sdk_license);
        Ui.footnote((LinearLayout) image.getParent(), getString(R.string.about_image_attribution));

        LinearLayout diag = card(content, R.string.about_group_diag);
        Ui.ListRow export = Ui.listRow(diag, Ui.ROW_PLAIN, null, getString(R.string.about_export), -1, null,
                getString(R.string.about_export_summary), new View.OnClickListener() {
                    @Override public void onClick(View v) { Diagnostics.offer(AboutActivity.this, EXPORT); }
                });
        export.setChevron(R.drawable.ic_chevron_right);
        export.view.setId(R.id.about_export);

        LinearLayout limits = Ui.group(content, getString(R.string.about_group_limits), null);
        LinearLayout box = Ui.card(limits);
        box.addView(Ui.label(this, getString(R.string.about_limits), Ui.SM, Ui.W400, R.color.color_text), Ui.wide());
    }

    /** A group: its title, then a flush card the rows go in. */
    private LinearLayout card(LinearLayout content, int title) {
        return Ui.flushCard(Ui.group(content, getString(title), null));
    }

    private void open(LinearLayout card, final LicenseTextActivity.Doc doc, int id) {
        Ui.ListRow row = Ui.listRow(card, Ui.ROW_PLAIN, null, getString(doc.title), -1, null, null, new View.OnClickListener() {
            @Override public void onClick(View v) {
                startActivity(LicenseTextActivity.open(AboutActivity.this, doc));
            }
        });
        row.setChevron(R.drawable.ic_chevron_right);
        row.view.setId(id);
    }

    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        Diagnostics.onResult(this, EXPORT, code, result, data);
    }

    private String version() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (PackageManager.NameNotFoundException error) {
            return "?";
        }
    }
}
