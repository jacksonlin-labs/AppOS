package com.jacksonlin.labs.appos;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.drawable.ColorDrawable;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.Bundle;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.method.LinkMovementMethod;
import android.text.style.URLSpan;
import android.util.Log;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowInsets;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.text.NumberFormat;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import javax.net.ssl.HttpsURLConnection;

/**
 * M5-10 / M10-03 (01-方案 D6; docs/11 F-IMG-02; docs/design/screens/license-sheet.html):
 * bottom sheet shown before the first download or import of any image under a license version.
 *
 * <p>Records consent locally by {@code license_id + license_date}. {@code 不同意} and {@code 同意}
 * (or {@code 同意并导入}) are identical secondary buttons at equal width and height. Switching
 * between download mode and import mode never records consent or starts an action. After
 * {@code 不同意}, only {@code 回到主界面} and {@code 返回许可页} are offered, with no download
 * or import entry.
 *
 * <p>Debug builds: {@code --es state default|import|declined|dark} draws the design's states
 * from a fixed sample and {@code --es dump <name>} writes the view tree ({@link UiTreeDump}),
 * forwarded from {@link DesignPreviewActivity} with {@code --es page license-sheet}.
 */
public final class ConsentActivity extends Activity {
    private static final String TAG = "M1";
    /** The consent record in shared_prefs/. */
    static final String PREFS = "consent";
    static final String AT = "accepted_at_ms", LICENSE = "license_date", LICENSE_ID = "license_id",
            IMAGE = "descriptor_id";
    static final String EXTRA_IMAGE = "image";
    private static final String STATE_DECLINED = "declined";
    private static final String STATE_IMPORT = "import_mode";

    private FrameLayout root;
    private ScrollView sheetWrap;
    private LinearLayout activeSheet;
    private Ui.Label checkNotice;
    private boolean declined;
    private boolean importMode;
    private boolean sample;
    private String sampleState;
    private String licenseRaw;
    private String licenseRawDate;
    private Catalog.Entry image;
    private int topInset;
    private int bottomInset;
    private String comparedId;
    private CharSequence checkChangedAlert;
    private CharSequence checkGoneAlert;
    private boolean manifestGone;

    /** The built-in license text. */
    static String licenseText(Context context) throws Exception {
        try (InputStream in = context.getResources().openRawResource(R.raw.android_sdk_license)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    /** The license's version date: the text's last non-empty line ("January 16, 2019"). */
    static String licenseDate(String text) {
        String[] lines = text.split("\n");
        for (int i = lines.length - 1; i >= 0; i--) {
            if (!lines[i].trim().isEmpty()) return lines[i].trim();
        }
        return "";
    }

    /** Formats "January 16, 2019" as "2019-01-16" for display; falls back to raw text. */
    static String displayLicenseDate(String rawDate) {
        if (rawDate == null || rawDate.isEmpty()) return "";
        try {
            SimpleDateFormat in = new SimpleDateFormat("MMMM d, yyyy", Locale.US);
            in.setLenient(false);
            Date parsed = in.parse(rawDate.trim());
            if (parsed != null) {
                return new SimpleDateFormat("yyyy-MM-dd", Locale.ROOT).format(parsed);
            }
        } catch (Exception ignored) {
        }
        return rawDate.trim();
    }

    /** Whether this user agreed to this license (M9-05 D6: keyed by license_id + date,
     * auto-migrating legacy descriptor_id records without deleting other keys). */
    static boolean accepted(Context context) {
        try {
            return accepted(context, Unpack.loadCatalog(context).byDefault().license);
        } catch (Exception error) {
            return false;
        }
    }

    static boolean accepted(Context context, String licenseId) {
        if (licenseId == null || licenseId.isEmpty()) return false;
        try {
            SharedPreferences p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            long at = p.getLong(AT, 0);
            String recordedId = p.getString(LICENSE_ID, null);
            if (recordedId == null) {
                String migrated = Migrate.resolveConsentLicenseId(null, p.getString(IMAGE, null), at);
                if (migrated != null) {
                    p.edit().putString(LICENSE_ID, migrated).apply();
                    recordedId = migrated;
                }
            }
            return at > 0
                    && licenseDate(licenseText(context)).equals(p.getString(LICENSE, null))
                    && licenseId.equals(recordedId);
        } catch (Exception error) {
            return false;
        }
    }

    /** The page that comes next for a user who wants the image: the license, or past it. */
    static Intent next(Context context) {
        return next(context, Systems.DEFAULT_ID);
    }

    static Intent next(Context context, String imageId) {
        String id = Systems.isValidId(imageId) ? imageId : Systems.DEFAULT_ID;
        boolean ok;
        try {
            ok = accepted(context, Unpack.loadCatalog(context).get(id).license);
        } catch (Exception error) {
            ok = accepted(context);
        }
        return new Intent(context, ok ? ImageActivity.class : ConsentActivity.class).putExtra(EXTRA_IMAGE, id);
    }

    private String targetImageId() {
        String extra = getIntent() != null ? getIntent().getStringExtra(EXTRA_IMAGE) : null;
        return Systems.isValidId(extra) ? extra : Systems.DEFAULT_ID;
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        try {
            licenseRaw = licenseText(this);
            licenseRawDate = licenseDate(licenseRaw);
            image = Unpack.loadCatalog(this).get(targetImageId());
        } catch (Exception error) {
            throw new IllegalStateException("built-in license or descriptor", error);
        }
        Intent intent = getIntent();
        sampleState = Flavor.RELEASE ? null : intent.getStringExtra(DesignPreviewActivity.EXTRA_STATE);
        sample = sampleState != null;
        if (sample) {
            String theme = intent.getStringExtra(DesignPreviewActivity.EXTRA_THEME);
            DesignPreviewActivity.applyTheme(this, "dark".equals(sampleState) ? "dark" : theme != null ? theme : "light");
            if ("declined".equals(sampleState)) {
                declined = true;
                importMode = false;
            } else if ("import".equals(sampleState)) {
                declined = false;
                importMode = true;
            } else {
                declined = false;
                importMode = false;
            }
            try {
                image = Unpack.loadCatalog(this).byDefault();
            } catch (Exception ignored) {
            }
        } else if (state != null) {
            declined = state.getBoolean(STATE_DECLINED);
            importMode = state.getBoolean(STATE_IMPORT);
        } else {
            declined = false;
            String action = intent != null ? intent.getStringExtra(HomeActivity.EXTRA_ACTION) : null;
            importMode = HomeActivity.ACTION_IMPORT.equals(action);
        }

        setupWindow();
        render();

        if (sample) {
            final String dump = intent.getStringExtra(DesignPreviewActivity.EXTRA_DUMP);
            if (dump != null) {
                final View decor = getWindow().getDecorView();
                decor.postDelayed(new Runnable() {
                    @Override public void run() { UiTreeDump.dump(ConsentActivity.this, dump, decor); }
                }, Tokens.DURATION_BASE * 4);
            }
        } else {
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                    OnBackInvokedDispatcher.PRIORITY_DEFAULT, new OnBackInvokedCallback() {
                        @Override public void onBackInvoked() { finish(); }
                    });
        }
    }

    @Override protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putBoolean(STATE_DECLINED, declined);
        out.putBoolean(STATE_IMPORT, importMode);
    }

    private void setupWindow() {
        Window w = getWindow();
        w.setDecorFitsSystemWindows(false);
        root = new FrameLayout(this);
        root.setBackgroundColor(Ui.color(this, R.color.color_scrim));
        root.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (!sample) finish();
            }
        });
        sheetWrap = new ScrollView(this);
        sheetWrap.setOverScrollMode(View.OVER_SCROLL_NEVER);
        sheetWrap.setVerticalScrollBarEnabled(false);
        FrameLayout.LayoutParams wp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM);
        root.addView(sheetWrap, wp);
        root.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
            @Override public WindowInsets onApplyWindowInsets(View v, WindowInsets insets) {
                android.graphics.Insets bars = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                topInset = bars.top;
                bottomInset = bars.bottom;
                v.setPadding(bars.left, 0, bars.right, 0);
                applyInsets();
                return WindowInsets.CONSUMED;
            }
        });
        setContentView(root);
        Ui.styleWindow(w, this);
        w.setBackgroundDrawable(new ColorDrawable(0));
    }

    private void applyInsets() {
        if (sheetWrap != null) {
            FrameLayout.LayoutParams wp = (FrameLayout.LayoutParams) sheetWrap.getLayoutParams();
            wp.topMargin = topInset + Ui.dp(this, Tokens.SPACE_6);
            sheetWrap.setLayoutParams(wp);
        }
        if (activeSheet != null) {
            int padBottom = Ui.dp(this, Tokens.SPACE_4)
                    + (bottomInset > 0 ? bottomInset : Ui.dp(this, Tokens.SIZE_BAR_NAV));
            activeSheet.setPadding(activeSheet.getPaddingLeft(), activeSheet.getPaddingTop(),
                    activeSheet.getPaddingRight(), padBottom);
        }
    }

    private void render() {
        sheetWrap.removeAllViews();
        checkNotice = null;
        if (declined) {
            activeSheet = buildDeclined();
        } else {
            activeSheet = buildLicense();
        }
        activeSheet.setClickable(true);
        sheetWrap.addView(activeSheet, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        applyInsets();
        if (!sample && !declined && !image.id.equals(comparedId)) {
            comparedId = image.id;
            compare(image);
        }
    }

    private LinearLayout buildLicense() {
        Ui.Sheet sheet = Ui.sheet(this);
        sheet.view.setId(R.id.license_sheet);
        String imageTitle = getString(R.string.home_android, image.release);
        String sheetTitle = importMode
                ? getString(R.string.consent_sheet_title_import)
                : getString(R.string.consent_sheet_title_download, imageTitle);
        sheet.addTitle(sheetTitle, getString(R.string.consent_facts));

        if (importMode) {
            Ui.footnote(sheet.view, getString(R.string.consent_import_note), R.drawable.ic_info);
        } else {
            Ui.InfoTable facts = Ui.infoTable(sheet.view, true);
            facts.view.setId(R.id.license_facts);
            facts.addRow(getString(R.string.consent_fact_source), shortSource(image.url));
            facts.addRow(getString(R.string.consent_fact_size), getString(R.string.consent_fact_size_value,
                    HomeActivity.size(image.size), NumberFormat.getIntegerInstance(Locale.US).format(image.size)));
            facts.addRow(getString(R.string.consent_fact_installed), getString(R.string.consent_fact_installed_value));
            facts.addRow(getString(R.string.consent_fact_network),
                    sample ? getString(R.string.consent_net_wifi_unmetered) : networkSummary());
        }

        // .sheet__section wrapping .sheet__subhead and .scroll-box (gap SPACE_2).
        LinearLayout licenseSection = Ui.vbox(this, Tokens.SPACE_2);
        Ui.testTag(licenseSection, "sheet__section");
        LinearLayout subhead = Ui.hbox(this, Tokens.SPACE_2);
        subhead.setGravity(Gravity.BOTTOM);
        subhead.setBaselineAligned(true);
        subhead.addView(Ui.label(this, getString(R.string.consent_license_subhead), Ui.SM, Ui.W700,
                R.color.color_text), Ui.fill());
        subhead.addView(Ui.label(this, getString(R.string.consent_license_date, displayLicenseDate(licenseRawDate)),
                Ui.XS, Ui.W400, R.color.color_text_muted), Ui.wrap());
        Ui.testTag(subhead, "sheet__subhead");
        licenseSection.addView(subhead, Ui.wide());

        ScrollView scroll = Ui.scrollBox(licenseSection, licenseRaw);
        scroll.setId(R.id.license_text);
        scroll.setNestedScrollingEnabled(true);
        scroll.setOnTouchListener(new View.OnTouchListener() {
            @Override public boolean onTouch(View v, MotionEvent event) {
                v.getParent().requestDisallowInterceptTouchEvent(true);
                return false;
            }
        });

        checkNotice = Ui.footnote(licenseSection, "");
        applyCheckNotice();
        sheet.view.addView(licenseSection, Ui.wide());

        Ui.footnote(sheet.view, getString(R.string.consent_once_note));

        // The two choices: identical secondary style and equal width/height side by side.
        LinearLayout row = Ui.buttonRow(sheet.view);
        Ui.Label disagree = Ui.rowButton(row, Ui.BTN_SECONDARY, getString(R.string.consent_disagree),
                new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (sample) return;
                        declined = true;
                        Log.i(TAG, "consent: declined");
                        render();
                    }
                });
        disagree.setId(R.id.consent_disagree);
        Ui.Label agree = Ui.rowButton(row, Ui.BTN_SECONDARY,
                getString(importMode ? R.string.consent_agree_import : R.string.consent_agree),
                new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (!sample) agree();
                    }
                });
        agree.setId(R.id.consent_agree);
        if (!importMode && manifestGone) Ui.setEnabled(agree, false);

        // Switching between download and import never records consent or starts an action.
        Ui.Label alt = sheet.addAltAction(
                getString(importMode ? R.string.consent_alt_import_note : R.string.consent_alt_download_note),
                getString(importMode ? R.string.consent_alt_to_download : R.string.consent_alt_to_import),
                new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (sample) return;
                        importMode = !importMode;
                        render();
                    }
                });
        alt.setId(R.id.image_import);
        return sheet.view;
    }

    private LinearLayout buildDeclined() {
        Ui.Sheet sheet = Ui.sheet(this);
        sheet.view.setId(R.id.license_declined);

        FrameLayout circle = new FrameLayout(this);
        circle.setBackground(Ui.shape(this, R.color.color_accent_container, 0, Tokens.SIZE_TILE_MD / 2));
        ImageView icon = Ui.icon(this, R.drawable.ic_info, Tokens.SIZE_ICON, R.color.color_accent_strong);
        circle.addView(icon, new FrameLayout.LayoutParams(
                Ui.dp(this, Tokens.SIZE_ICON), Ui.dp(this, Tokens.SIZE_ICON), Gravity.CENTER));
        Ui.testTag(circle, "dialog__icon dialog__icon--info");
        sheet.view.addView(circle, new LinearLayout.LayoutParams(
                Ui.dp(this, Tokens.SIZE_TILE_MD), Ui.dp(this, Tokens.SIZE_TILE_MD)));

        String imageTitle = getString(R.string.home_android, image.release);
        String declinedTitle = importMode
                ? getString(R.string.declined_title_import)
                : getString(R.string.declined_title, imageTitle);
        Ui.Label titleView = sheet.addTitle(declinedTitle, getString(R.string.declined_text));
        LinearLayout section = (LinearLayout) titleView.getParent();
        section.addView(Ui.testTag(
                Ui.label(this, getString(R.string.declined_text_2), Ui.SM, Ui.W400, R.color.color_text_muted),
                "sheet__lead"), Ui.wide());

        // Declined offers only Back to home and Back to license: no exit, no download or import.
        LinearLayout row = Ui.buttonRow(sheet.view);
        Ui.Label home = Ui.rowButton(row, Ui.BTN_SECONDARY, getString(R.string.declined_home),
                new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (!sample) finish();
                    }
                });
        home.setId(R.id.declined_home);
        Ui.Label back = Ui.rowButton(row, Ui.BTN_PRIMARY, getString(R.string.declined_back),
                new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (sample) return;
                        declined = false;
                        render();
                    }
                });
        back.setId(R.id.declined_back);
        return sheet.view;
    }

    private void agree() {
        String id = image.id;
        try {
            getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                    .putLong(AT, System.currentTimeMillis())
                    .putString(LICENSE, licenseRawDate)
                    .putString(LICENSE_ID, image.license)
                    .commit();
        } catch (Exception error) {
            Log.e("M1-ERR", "consent record", error);
            return;
        }
        Log.i(TAG, "consent: accepted (" + image.license + ", import=" + importMode + ")");
        String action = importMode ? HomeActivity.ACTION_IMPORT : HomeActivity.ACTION_DOWNLOAD;
        startActivity(new Intent(this, HomeActivity.class)
                .putExtra(HomeActivity.EXTRA_IMAGE, id)
                .putExtra(HomeActivity.EXTRA_ACTION, action)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP));
        finish();
    }

    private String shortSource(String url) {
        String file = url.substring(url.lastIndexOf('/') + 1);
        return Https.HOST + "/\u2026/" + file;
    }

    private String networkSummary() {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm == null) return getString(R.string.consent_net_offline);
        Network active = cm.getActiveNetwork();
        NetworkCapabilities caps = active != null ? cm.getNetworkCapabilities(active) : null;
        if (caps == null || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
            return getString(R.string.consent_net_offline);
        }
        boolean unmetered = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED);
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
            return getString(unmetered ? R.string.consent_net_wifi_unmetered : R.string.consent_net_wifi_metered);
        }
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
            return getString(R.string.consent_net_cellular);
        }
        return getString(unmetered ? R.string.consent_net_unmetered : R.string.consent_net_metered);
    }

    private void applyCheckNotice() {
        if (checkNotice == null) return;
        CharSequence alert = checkChangedAlert != null ? checkChangedAlert : (!importMode ? checkGoneAlert : null);
        if (alert != null) {
            checkNotice.setText(alert);
            checkNotice.setMovementMethod(LinkMovementMethod.getInstance());
            checkNotice.setVisibility(View.VISIBLE);
        } else {
            checkNotice.setVisibility(View.GONE);
        }
    }

    /** Online: what Google's manifest names for our file (docs/12 §7.2; CR M5-06-2). */
    private void compare(final Catalog.Entry entry) {
        new Thread(new Runnable() {
            @Override public void run() {
                final CharSequence[] alerts = fetchAndCompare(entry);
                final boolean gone = ImageJob.isGone(entry.id);
                runOnUiThread(new Runnable() {
                    @Override public void run() {
                        if (isFinishing() || isDestroyed()) return;
                        checkChangedAlert = alerts[0];
                        checkGoneAlert = alerts[1];
                        manifestGone = gone;
                        if (declined || checkNotice == null) return;
                        applyCheckNotice();
                        if (!importMode && gone) {
                            View agreeView = findViewById(R.id.consent_agree);
                            if (agreeView != null) Ui.setEnabled(agreeView, false);
                        }
                    }
                });
            }
        }, "appos-license-check").start();
    }

    /** Returns {changedAlert, goneAlert}; either may be null. */
    private CharSequence[] fetchAndCompare(Catalog.Entry entry) {
        String manifest = entry.manifest;
        if (!Exclusive.APP.tryJob()) return new CharSequence[] {null, null};
        LicenseCheck.Result r;
        try {
            HttpsURLConnection c = Https.open(manifest);
            try {
                int code = c.getResponseCode();
                if (code != 200) throw new Exception("http " + code);
                try (InputStream in = c.getInputStream()) {
                    r = LicenseCheck.parse(in, LicenseCheck.fileName(entry.url));
                }
            } finally {
                c.disconnect();
            }
        } catch (Exception error) {
            Log.w(TAG, "license check: " + error);
            return new CharSequence[] {null, null};
        } finally {
            Exclusive.APP.endJob();
        }
        String license = entry.license;
        boolean same = r.found && license.equals(r.license);
        boolean file = r.found && r.size == entry.size && entry.sha1.equals(r.sha1);
        Log.i(TAG, "license check: found " + r.found + ", license " + r.license + ", size " + r.size
                + ", sha1 " + r.sha1 + " (same license " + same + ", same file " + file + ")");
        if (!r.found || !file) {
            ImageJob.markGone(entry.id);
            CharSequence changed = (r.found && !same) ? changedNotice(manifest, r.license) : null;
            return new CharSequence[] {changed, getString(R.string.consent_check_gone)};
        }
        if (same) return new CharSequence[] {null, null};
        return new CharSequence[] {changedNotice(manifest, r.license), null};
    }

    private CharSequence changedNotice(String manifest, String remoteLicense) {
        SpannableStringBuilder s = new SpannableStringBuilder(getString(R.string.consent_check_changed,
                remoteLicense == null ? "?" : remoteLicense));
        s.append(' ');
        int from = s.length();
        s.append(manifest);
        s.setSpan(new URLSpan(Uri.parse(manifest).toString()), from, s.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        return s;
    }
}
