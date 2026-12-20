package com.jacksonlin.labs.appos;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.os.Bundle;
import android.view.View;
import android.widget.CompoundButton;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

/**
 * M5-08: the settings page's skeleton (docs/11 §5.4, F-SET-01; docs/12 §13.1). Each group of
 * §5.4 arrives with the card that makes it work, its default as docs/10 says; until then the
 * page holds what exists: the way to About. Values live in SharedPreferences (docs/12 §13.2),
 * under PREFS.
 *
 * M5-14: the 数据 group (dataGroup): 全部清除 (DataActions), asking once more, saying what goes
 * and that it cannot be undone; a running instance is shut down first. The page is drawn on each
 * resume, so what it shows is what is there now.
 *
 * M6-09: the 开发者 group (devGroup): developer mode, off by default and never kept (DevMode).
 * Turning it on asks first, in a dialog whose two buttons are the platform's same plain text
 * buttons (开启 no more prominent than 取消, docs/11 F-DBG-01); while on, the command and a
 * copy row. There is no other address and no LAN option (docs/10 D5).
 *
 * M6-11: 互通 (linkGroup): the clipboard's two directions, each on by default, each with its
 * privacy sentence (docs/11 §5.4, F-FILE-06; docs/12 §11.1). A change takes effect at once
 * (Clipboard.settingsChanged): both off closes the clipboard stream.
 *
 * M6-12: 运行 (runGroup): 后台继续运行, on by default (docs/11 §5.4, F-RUN-05; docs/12 §9.2), the
 * sentence under it saying what on and off mean. A change takes effect at once for a running
 * instance (InstanceService.apply). M8-05: 息屏保持唤醒 under it, only while it is on.
 *
 * M7-06: 网络 starts with 客户机联网 (NetConsent), on by default, taking effect at the next boot.
 *
 * The page is drawn with the design system's own parts (DESIGN.md; the same as system-detail):
 * a sub top bar, groups of flush cards of list rows, switches at row ends, footnotes. Every
 * control keeps its resource-id (tools/release-smoke.sh, tools/ui-flow-check.sh find them by id);
 * a switch row's id is on the Switch itself, which carries checked / enabled. 外观 (Appearance)
 * comes first: this App's own theme and language.
 *
 * Opened from the panel or the home screen with an explicit intent; it never starts .Main, whose
 * first LAUNCHER creation fixes the display's geometry (docs/12 §13.1).
 */
public final class SettingsActivity extends Activity {
    /** The settings file in shared_prefs/. */
    static final String PREFS = Appearance.PREFS;

    /** The data action's progress, while one runs from this page. */
    private AlertDialog working;
    private TextView workingText;

    private LinearLayout content;
    /** The theme / language / probe chooser, while open. */
    private Ui.Overlay chooser;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        setTitle(R.string.settings_title);
        content = Ui.screen(this);
    }

    @Override protected void onResume() {
        super.onResume();
        DevMode.listen(devChanged);
        draw();
    }

    @Override protected void onPause() {
        DevMode.unlisten(devChanged);
        super.onPause();
    }

    @Override protected void onDestroy() {
        if (working != null) working.dismiss();
        working = null;
        if (devConfirm != null) devConfirm.dismiss();
        devConfirm = null;
        dismissChooser();
        if (ppkDialog != null && ppkDialog.dialog.isShowing()) ppkDialog.dialog.dismiss();
        ppkDialog = null;
        super.onDestroy();
    }

    /** Developer mode turned on or off (here, from the notification's end or the instance's). */
    private final DevMode.Listener devChanged = new DevMode.Listener() {
        @Override public void changed() {
            if (!isDestroyed() && working == null) draw();
        }
    };

    private void draw() {
        content.removeAllViews();
        LinearLayout page = Ui.pageOf(content);
        for (int i = page.getChildCount() - 1; i >= 0; i--) {
            if (page.getChildAt(i) != content) page.removeViewAt(i);
        }
        Ui.subTopBar(page, getString(R.string.settings_title), new View.OnClickListener() {
            @Override public void onClick(View v) { finish(); }
        }, getString(R.string.detail_back)).setId(R.id.settings_topbar);
        permissionGroup();
        appearanceGroup();
        runGroup();
        netGroup();
        linkGroup();
        devGroup();
        // M10-04 (01-方案 D13): per-version image / reset / delete live in SystemDetailActivity;
        // Settings keeps only 全部清除 under 数据.
        dataGroup();
        LinearLayout app = card(R.string.settings_group_app);
        linkRow(app, getString(R.string.about_title), null, new View.OnClickListener() {
            @Override public void onClick(View v) {
                startActivity(new Intent(SettingsActivity.this, AboutActivity.class));
            }
        }).view.setId(R.id.settings_about);
    }

    // ---------- Page parts ----------

    /** A group: its title, then a flush card the rows go in. */
    private LinearLayout card(int title) {
        return Ui.flushCard(Ui.group(content, getString(title), null));
    }

    /** The group a card sits in, for a footnote under the card. */
    private static LinearLayout groupOf(LinearLayout card) {
        return (LinearLayout) card.getParent();
    }

    private Ui.ListRow linkRow(LinearLayout card, CharSequence title, CharSequence summary, View.OnClickListener click) {
        Ui.ListRow row = Ui.listRow(card, Ui.ROW_PLAIN, null, title, -1, null, summary, click);
        row.setChevron(R.drawable.ic_chevron_right);
        return row;
    }

    private static Switch switchOf(Ui.ListRow row) {
        return (Switch) row.trail.getChildAt(0);
    }

    /** Off and not tappable: the whole row at 0.38, and the Switch itself disabled. */
    private static void setRowEnabled(Ui.ListRow row, boolean enabled) {
        Ui.setEnabled(row.view, enabled);
        switchOf(row).setEnabled(enabled);
    }

    private SharedPreferences prefs() {
        return getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    // ---------- 权限与系统设置 ----------

    private static final int ASK_NOTIFY = 1;
    /** Settings' prefs: POST_NOTIFICATIONS was asked for from here once already. */
    private static final String NOTIFY_ASKED = "notify_asked";
    private Ui.Overlay ppkDialog;

    /**
     * What the App needs from the user, each with its state and the way to it: the host's child
     * process limit (docs/12 §10.3; the boot is held until it is off, Main / WizardActivity) and
     * POST_NOTIFICATIONS (asked for at 下载 / 导入; optional). The rest of the manifest's
     * permissions are install-time ones. Drawn on each resume, so a change made in the system's
     * settings shows on return.
     */
    private void permissionGroup() {
        LinearLayout card = card(R.string.settings_group_permissions);
        String[] ppk = Power.phantomMonitor(this);
        boolean ppkOff = "off".equals(ppk[0]);
        Ui.ListRow ppkRow = Ui.listRow(card, Ui.ROW_PLAIN, null, getString(R.string.wizard_ppk_title),
                ppkOff ? Ui.VERIFIED : Ui.DANGER, getString(ppkOff ? R.string.perm_ready : R.string.perm_needed),
                getString(ppkOff ? R.string.perm_ppk_ok : R.string.perm_ppk_needed), new View.OnClickListener() {
                    @Override public void onClick(View v) { showPpkGuide(); }
                });
        ppkRow.setChevron(R.drawable.ic_chevron_right);
        ppkRow.view.setId(R.id.settings_ppk);

        final boolean notify = checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
                && DevMode.notificationsAllowed(this);
        Ui.ListRow notifyRow = Ui.listRow(card, Ui.ROW_PLAIN, null, getString(R.string.perm_notify_title),
                notify ? Ui.VERIFIED : Ui.UNTESTED, getString(notify ? R.string.perm_allowed : R.string.perm_not_allowed),
                getString(notify ? R.string.perm_notify_ok : R.string.perm_notify_off), new View.OnClickListener() {
                    @Override public void onClick(View v) { askNotifications(notify); }
                });
        notifyRow.setChevron(R.drawable.ic_chevron_right);
        notifyRow.view.setId(R.id.settings_notify);
        Ui.footnote(groupOf(card), getString(R.string.perm_note));
    }

    /** The child process limit: the wizard's steps, what was read, and the way to the switch. */
    private void showPpkGuide() {
        if (ppkDialog != null && ppkDialog.dialog.isShowing()) ppkDialog.dialog.dismiss();
        String reading = Power.phantomMonitor(this)[1];
        Ui.DialogBox dlg = Ui.dialog(this, Ui.INFO, R.drawable.ic_info, getString(R.string.wizard_ppk_title));
        dlg.view.setId(R.id.settings_ppk_dialog);
        dlg.addBody(getString(R.string.wizard_ppk_body));
        dlg.addBody(getString(R.string.wizard_ppk_reading, reading));
        // Set once with adb, the value outranks the switch (docs/12 §10.3): the command undoes it.
        boolean adbSet = reading.startsWith("global=");
        if (adbSet) {
            dlg.addBody(getString(R.string.wizard_ppk_branch_body));
            dlg.text.addView(Ui.label(this, Power.PPK_ADB, Ui.SM, Ui.W400, R.color.color_text).mono(), Ui.wide());
        }
        dlg.scrollable();
        dlg.stackActions(Ui.BTN_PRIMARY, getString(R.string.guide_open_developer_options), new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (ppkDialog != null) ppkDialog.dialog.dismiss();
                        openDeveloperOptions();
                    }
                },
                Ui.BTN_SECONDARY, adbSet ? getString(R.string.wizard_ppk_copy) : null, new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        android.content.ClipboardManager clip = getSystemService(android.content.ClipboardManager.class);
                        if (clip != null) clip.setPrimaryClip(android.content.ClipData.newPlainText("adb", Power.PPK_ADB));
                        Toast.makeText(SettingsActivity.this, R.string.devmode_copied, Toast.LENGTH_SHORT).show();
                    }
                },
                null, null, getString(R.string.power_cancel), new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        if (ppkDialog != null) ppkDialog.dialog.dismiss();
                    }
                });
        ppkDialog = dlg.show(this);
    }

    /** Developer options, or About phone when they are not turned on yet (tap the build number). */
    private void openDeveloperOptions() {
        boolean on = android.provider.Settings.Global.getInt(getContentResolver(),
                android.provider.Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) != 0;
        String[] actions = on
                ? new String[] {android.provider.Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS,
                        android.provider.Settings.ACTION_DEVICE_INFO_SETTINGS}
                : new String[] {android.provider.Settings.ACTION_DEVICE_INFO_SETTINGS,
                        android.provider.Settings.ACTION_SETTINGS};
        for (String action : actions) {
            try {
                startActivity(new Intent(action));
                return;
            } catch (android.content.ActivityNotFoundException error) {
                // the next one
            }
        }
    }

    /** Granted: the App's notification settings to manage it. Not yet: the system's question
     * the first time; after a no, the question does not come back, so the settings page. */
    private void askNotifications(boolean granted) {
        SharedPreferences prefs = prefs();
        if (!granted && (!prefs.getBoolean(NOTIFY_ASKED, false)
                || shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS))) {
            prefs.edit().putBoolean(NOTIFY_ASKED, true).commit();
            requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, ASK_NOTIFY);
            return;
        }
        try {
            startActivity(new Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, getPackageName()));
        } catch (android.content.ActivityNotFoundException error) {
            startActivity(new Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    android.net.Uri.fromParts("package", getPackageName(), null)));
        }
    }

    @Override public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(code, permissions, results);
        if (code == ASK_NOTIFY && !isDestroyed()) draw();
    }

    // ---------- 外观 ----------

    private static final int[] THEME_LABELS = {R.string.settings_theme_system, R.string.settings_theme_light,
            R.string.settings_theme_dark};
    private static final int[] LANGUAGE_LABELS = {R.string.settings_language_system, R.string.settings_language_zh,
            R.string.settings_language_en};

    /** This App's theme and language (Appearance): each a row that opens a chooser. */
    private void appearanceGroup() {
        LinearLayout card = card(R.string.settings_group_appearance);
        final String theme = Appearance.theme(this);
        linkRow(card, getString(R.string.settings_theme), getString(labelOf(Appearance.THEMES, THEME_LABELS, theme)),
                new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        choose(R.string.settings_theme, Appearance.THEMES, THEME_LABELS, Appearance.theme(SettingsActivity.this),
                                new Chosen() {
                                    @Override public void chosen(String value) {
                                        // The platform recreates this page in the new theme.
                                        if (!value.equals(Appearance.theme(SettingsActivity.this))) {
                                            Appearance.setTheme(SettingsActivity.this, value);
                                        }
                                    }
                                });
                    }
                }).view.setId(R.id.settings_theme);
        final String language = Appearance.language(this);
        linkRow(card, getString(R.string.settings_language),
                getString(labelOf(Appearance.LANGUAGES, LANGUAGE_LABELS, language)), new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        choose(R.string.settings_language, Appearance.LANGUAGES, LANGUAGE_LABELS,
                                Appearance.language(SettingsActivity.this), new Chosen() {
                                    @Override public void chosen(String value) {
                                        if (!value.equals(Appearance.language(SettingsActivity.this))) {
                                            Appearance.setLanguage(SettingsActivity.this, value);
                                        }
                                    }
                                });
                    }
                }).view.setId(R.id.settings_language);
        Ui.footnote(groupOf(card), getString(R.string.settings_appearance_note));
    }

    private static int labelOf(String[] values, int[] labels, String value) {
        for (int i = 0; i < values.length; i++) if (values[i].equals(value)) return labels[i];
        return labels[0];
    }

    private interface Chosen { void chosen(String value); }

    /** A dialog listing the choices as rows, the current one checked; a tap chooses and closes. */
    private void choose(int title, final String[] values, int[] labels, String current, final Chosen then) {
        dismissChooser();
        Ui.DialogBox dlg = Ui.dialog(this, Ui.INFO, 0, getString(title));
        dlg.view.setId(R.id.settings_chooser);
        LinearLayout options = Ui.vbox(this, 0);
        for (int i = 0; i < values.length; i++) {
            final String value = values[i];
            Ui.ListRow row = Ui.listRow(options, Ui.ROW_PLAIN, null, getString(labels[i]), -1, null, null,
                    new View.OnClickListener() {
                        @Override public void onClick(View v) {
                            dismissChooser();
                            then.chosen(value);
                        }
                    });
            row.view.setTag("choice:" + value);
            if (value.equals(current)) {
                row.setChevron(R.drawable.ic_check).setImageTintList(
                        ColorStateList.valueOf(Ui.color(this, R.color.color_accent)));
                row.view.setSelected(true);
            }
        }
        // The rows' own 16 padding lines their text up with the title's 24.
        LinearLayout.LayoutParams p = Ui.wide();
        p.leftMargin = -Ui.dp(this, Tokens.SPACE_4);
        p.rightMargin = -Ui.dp(this, Tokens.SPACE_4);
        dlg.view.addView(options, p);
        Ui.button(dlg.actions(), Ui.BTN_TEXT, getString(R.string.power_cancel), new View.OnClickListener() {
            @Override public void onClick(View v) { dismissChooser(); }
        });
        chooser = dlg.show(this);
    }

    private void dismissChooser() {
        if (chooser != null && chooser.dialog.isShowing()) chooser.dialog.dismiss();
        chooser = null;
    }

    // ---------- 运行 ----------

    /** M6-12 (docs/11 §5.4, F-RUN-05): 运行, 后台继续运行 and what it means, on or off.
     * M8-05 (F-RUN-06): 息屏保持唤醒 under it, usable only while it is on; off by default. */
    private void runGroup() {
        LinearLayout card = card(R.string.settings_group_run);
        final SharedPreferences prefs = prefs();
        boolean on = prefs.getBoolean(InstanceService.KEEP_RUNNING, true);
        final Ui.ListRow run = Ui.switchRow(card, null, getString(R.string.run_in_background),
                getString(on ? R.string.run_in_background_on : R.string.run_in_background_off), on, null);
        switchOf(run).setId(R.id.run_in_background);
        run.summary.setId(R.id.run_in_background_summary);
        final Ui.ListRow awake = Ui.switchRow(card, null, getString(R.string.keep_awake),
                getString(R.string.keep_awake_summary), prefs.getBoolean(Power.KEEP_AWAKE, false),
                new CompoundButton.OnCheckedChangeListener() {
                    @Override public void onCheckedChanged(CompoundButton button, boolean now) {
                        prefs.edit().putBoolean(Power.KEEP_AWAKE, now).commit();
                        InstanceService.apply(SettingsActivity.this);
                    }
                });
        switchOf(awake).setId(R.id.keep_awake);
        awake.summary.setId(R.id.keep_awake_summary);
        setRowEnabled(awake, on);
        switchOf(run).setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(CompoundButton button, boolean now) {
                prefs.edit().putBoolean(InstanceService.KEEP_RUNNING, now).commit();
                run.summary.setText(now ? R.string.run_in_background_on : R.string.run_in_background_off);
                setRowEnabled(awake, now);
                InstanceService.apply(SettingsActivity.this);
            }
        });
    }

    // ---------- 网络 ----------

    /** M7-04 (docs/11 F-NET-08, docs/12 §5.4): 网络, the connectivity check address the guest's
     * NetworkMonitor probes to mark its network validated. Three choices: the image's default
     * (Google's, unreachable from mainland China), Google's generate_204 on www.google.cn, or a
     * custom http / https pair (checked by AgentProto.probeUrlOk). A connected agent gets it at
     * once and registers its network again so that the new URLs are probed. */
    private void netGroup() {
        LinearLayout card = card(R.string.settings_group_net);
        final SharedPreferences prefs = prefs();
        // M7-06 (docs/12 §4.0, §5.6; docs/11 F-NET-09): 客户机联网, on by default. The gate is the
        // instance's launch parameter: the change is kept here and read by the next boot.
        boolean netOn = prefs.getBoolean(NetConsent.GUEST_NET, true);
        final Ui.ListRow net = Ui.switchRow(card, null, getString(R.string.guest_net),
                getString(netOn ? R.string.guest_net_on : R.string.guest_net_off), netOn, null);
        switchOf(net).setId(R.id.guest_net);
        net.summary.setId(R.id.guest_net_summary);
        switchOf(net).setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(CompoundButton button, boolean now) {
                prefs.edit().putBoolean(NetConsent.GUEST_NET, now).commit();
                net.summary.setText(now ? R.string.guest_net_on : R.string.guest_net_off);
            }
        });
        String mode = prefs.getString(AgentPlan.PROBE_MODE, AgentPlan.MODE_DEFAULT);
        String[] urls = Agent.probe(this);
        String summary = AgentPlan.MODE_CN.equals(mode) ? getString(R.string.probe_cn)
                : AgentPlan.MODE_CUSTOM.equals(mode) && !urls[1].isEmpty() ? urls[1]
                : getString(R.string.probe_default);
        linkRow(card, getString(R.string.probe_title), getString(R.string.probe_summary, summary), new View.OnClickListener() {
            @Override public void onClick(View v) { probeChoose(); }
        }).view.setId(R.id.probe_address);
    }

    private static final String[] PROBE_MODES = {AgentPlan.MODE_DEFAULT, AgentPlan.MODE_CN, AgentPlan.MODE_CUSTOM};
    private static final int[] PROBE_LABELS = {R.string.probe_default, R.string.probe_cn, R.string.probe_custom};

    private void probeChoose() {
        final SharedPreferences prefs = prefs();
        choose(R.string.probe_title, PROBE_MODES, PROBE_LABELS, prefs.getString(AgentPlan.PROBE_MODE, AgentPlan.MODE_DEFAULT),
                new Chosen() {
                    @Override public void chosen(String mode) {
                        if (AgentPlan.MODE_CUSTOM.equals(mode)) { probeCustom(); return; }
                        prefs.edit().putString(AgentPlan.PROBE_MODE, mode).commit();
                        Agent.probeChanged(SettingsActivity.this);
                        draw();
                    }
                });
    }

    private void probeCustom() {
        final SharedPreferences prefs = prefs();
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int pad = Ui.dp(this, Tokens.SPACE_5);
        box.setPadding(pad, Ui.dp(this, Tokens.SPACE_2), pad, 0);
        final android.widget.EditText http = new android.widget.EditText(this);
        http.setId(R.id.probe_http);
        http.setHint("http://…/generate_204");
        http.setSingleLine(true);
        http.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        http.setText(prefs.getString(AgentPlan.PROBE_HTTP, AgentPlan.CN_HTTP));
        final android.widget.EditText https = new android.widget.EditText(this);
        https.setId(R.id.probe_https);
        https.setHint("https://…/generate_204");
        https.setSingleLine(true);
        https.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        https.setText(prefs.getString(AgentPlan.PROBE_HTTPS, AgentPlan.CN_HTTPS));
        box.addView(http, Ui.wide());
        box.addView(https, Ui.wide());
        final TextView hint = new TextView(this);
        hint.setText(R.string.probe_custom_hint);
        hint.setAlpha(0.7f);
        box.addView(hint, Ui.wide());
        final AlertDialog d = new AlertDialog.Builder(this).setTitle(R.string.probe_custom).setView(box)
                .setPositiveButton(android.R.string.ok, null).setNegativeButton(android.R.string.cancel, null).create();
        d.setOnShowListener(new DialogInterface.OnShowListener() {
            @Override public void onShow(DialogInterface dialog) {
                d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        String h = http.getText().toString().trim();
                        String s = https.getText().toString().trim();
                        if (h.isEmpty() || s.isEmpty() || !AgentProto.probeUrlOk(false, h) || !AgentProto.probeUrlOk(true, s)) {
                            hint.setText(R.string.probe_custom_bad);
                            hint.setAlpha(1f);
                            return;
                        }
                        prefs.edit().putString(AgentPlan.PROBE_MODE, AgentPlan.MODE_CUSTOM)
                                .putString(AgentPlan.PROBE_HTTP, h).putString(AgentPlan.PROBE_HTTPS, s).commit();
                        Agent.probeChanged(SettingsActivity.this);
                        d.dismiss();
                        draw();
                    }
                });
            }
        });
        d.show();
    }

    // ---------- 互通 ----------

    /** M6-11 (docs/11 §5.4, F-FILE-06): 互通, the clipboard's two switches. */
    private void linkGroup() {
        LinearLayout card = card(R.string.settings_group_link);
        clipSwitch(card, Clipboard.TO_GUEST, R.id.clipboard_to_guest, R.string.clipboard_to_guest,
                R.string.clipboard_to_guest_summary);
        clipSwitch(card, Clipboard.TO_HOST, R.id.clipboard_to_host, R.string.clipboard_to_host,
                R.string.clipboard_to_host_summary);
    }

    private void clipSwitch(LinearLayout card, final String key, int id, int text, int summary) {
        final SharedPreferences prefs = prefs();
        Ui.ListRow row = Ui.switchRow(card, null, getString(text), getString(summary), prefs.getBoolean(key, true),
                new CompoundButton.OnCheckedChangeListener() {
                    @Override public void onCheckedChanged(CompoundButton button, boolean on) {
                        prefs.edit().putBoolean(key, on).commit();
                        Clipboard.settingsChanged(SettingsActivity.this);
                    }
                });
        switchOf(row).setId(id);
    }

    // ---------- 开发者 ----------

    private AlertDialog devConfirm;

    /** M6-09 (docs/11 F-DBG-01..03, docs/12 §12): 开发者模式. */
    private void devGroup() {
        LinearLayout card = card(R.string.settings_group_dev);
        LinearLayout group = groupOf(card);
        final int port = DevMode.port();
        final boolean running = Main.residentRunning();
        final boolean devStarting = DevMode.starting();
        String summary = devStarting ? getString(R.string.devmode_starting)
                : port > 0 ? getString(R.string.devmode_on_summary, port)
                : getString(running ? R.string.devmode_summary_off : R.string.devmode_needs_guest);
        Ui.ListRow row = Ui.switchRow(card, null, getString(R.string.devmode_switch), summary, port > 0,
                new CompoundButton.OnCheckedChangeListener() {
                    @Override public void onCheckedChanged(CompoundButton button, boolean on) {
                        if (on) {
                            // Not on until the dialog's 开启: the switch shows off meanwhile.
                            button.setOnCheckedChangeListener(null);
                            button.setChecked(false);
                            button.setOnCheckedChangeListener(this);
                            confirmDev();
                        } else {
                            DevMode.disable();
                        }
                    }
                });
        switchOf(row).setId(R.id.devmode_switch);
        setRowEnabled(row, !devStarting && (port > 0 || running));
        if (devStarting || port <= 0) return;
        final String command = DevMode.connectCommand(port);
        Ui.ListRow line = Ui.listRow(card, Ui.ROW_PLAIN, null, command, -1, null, null, null);
        line.title.mono();
        line.title.setTextIsSelectable(true);
        line.title.setId(R.id.devmode_command);
        Ui.listRow(card, Ui.ROW_ACTION, null, getString(R.string.devmode_copy), -1, null, null, new View.OnClickListener() {
            @Override public void onClick(View v) {
                android.content.ClipboardManager clip = getSystemService(android.content.ClipboardManager.class);
                if (clip != null) clip.setPrimaryClip(android.content.ClipData.newPlainText("adb", command));
                Toast.makeText(SettingsActivity.this, R.string.devmode_copied, Toast.LENGTH_SHORT).show();
            }
        }).view.setId(R.id.devmode_copy);
        Ui.footnote(group, getString(R.string.devmode_usb, port));
        if (!DevMode.notificationsAllowed(this)) {
            Ui.footnote(group, getString(R.string.devmode_notifications_off));
        }
    }

    /** docs/12 §12's four points; 开启 and 取消 are the dialog's two plain buttons alike. */
    private void confirmDev() {
        if (devConfirm != null && devConfirm.isShowing()) return;
        devConfirm = new AlertDialog.Builder(this)
                .setTitle(R.string.devmode_confirm_title)
                .setMessage(R.string.devmode_confirm_message)
                .setPositiveButton(R.string.devmode_enable, new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) { enableDev(); }
                })
                .setNegativeButton(R.string.power_cancel, null)
                .show();
    }

    private void enableDev() {
        if (!Main.residentRunning()) {
            draw();
            return;
        }
        DevMode.enable(this, new DevMode.Texts(getString(R.string.devmode_channel),
                getString(R.string.devmode_notify_title), getString(R.string.devmode_notify_text)),
                new DevMode.Failure() {
                    @Override public void failed(String why) {
                        if (isDestroyed()) return;
                        new AlertDialog.Builder(SettingsActivity.this)
                                .setMessage(getString(R.string.devmode_failed, why))
                                .setPositiveButton(android.R.string.ok, null).show();
                    }
                });
        draw();
    }

    /** M5-14 / M10-04 (01-方案 D13): only 全部清除 stays in Settings; per-version reset/delete live in SystemDetailActivity. */
    private void dataGroup() {
        LinearLayout card = card(R.string.settings_group_data);
        Ui.listRow(card, Ui.ROW_DANGER, null, getString(R.string.data_clear_all), -1, null,
                getString(R.string.data_clear_all_summary), confirm(DataWipe.Action.CLEAR_ALL))
                .view.setId(R.id.data_clear_all);
    }

    private View.OnClickListener confirm(final DataWipe.Action action) {
        return new View.OnClickListener() {
            @Override public void onClick(View v) { confirmData(action); }
        };
    }

    private void confirmData(final DataWipe.Action action) {
        DataActions.Busy busy = DataActions.busy();
        if (busy != DataActions.Busy.NONE) {
            notice(busyText(busy));
            return;
        }
        final String targetId = Main.activeImageId();
        int title, message, button;
        switch (action) {
            case RESET_GUEST: title = R.string.data_reset; message = R.string.data_reset_confirm; button = R.string.data_reset_button; break;
            case DELETE_IMAGE: title = R.string.data_delete_image; message = R.string.data_delete_image_confirm; button = R.string.data_delete_image_button; break;
            default: title = R.string.data_clear_all; message = R.string.data_clear_all_confirm; button = R.string.data_clear_all_button; break;
        }
        String text = getString(message);
        if (DataActions.guestRunning()) text = text + "\n\n" + getString(R.string.data_running_first);
        new AlertDialog.Builder(this)
                .setTitle(title)
                .setMessage(text)
                .setPositiveButton(button, new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) { runData(action, targetId); }
                })
                .setNegativeButton(R.string.power_cancel, null)
                .show();
    }

    private int busyText(DataActions.Busy busy) {
        switch (busy) {
            case CHECK: return R.string.data_busy_check;
            case TEST: return R.string.data_busy_test;
            default: return R.string.data_busy_job;
        }
    }

    private void notice(int text) {
        new AlertDialog.Builder(this).setMessage(text).setPositiveButton(android.R.string.ok, null).show();
    }

    private void runData(final DataWipe.Action action, final String targetId) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.HORIZONTAL);
        int pad = Ui.dp(this, Tokens.SPACE_6);
        box.setPadding(pad, pad, pad, pad);
        box.addView(new ProgressBar(this));
        workingText = Ui.label(this, "", Ui.MD, Ui.W400, R.color.color_text);
        workingText.setPadding(pad, 0, 0, 0);
        box.addView(workingText);
        working = new AlertDialog.Builder(this).setView(box).setCancelable(false).show();
        workingText.setText(DataActions.guestRunning() ? R.string.data_shutting_down : R.string.data_deleting);
        boolean started = DataActions.start(this, action, targetId, new DataActions.Listener() {
            @Override public void progress(int text) {
                if (workingText != null) workingText.setText(text);
            }
            @Override public void finished(DataActions.Outcome outcome) { dataFinished(outcome); }
        });
        if (!started) {
            working.dismiss();
            working = null;
            notice(R.string.data_busy_job);
        }
    }

    private void dataFinished(DataActions.Outcome outcome) {
        if (working != null) working.dismiss();
        working = null;
        workingText = null;
        if (outcome.action != DataWipe.Action.RESET_GUEST && outcome.result != null && !outcome.result.deleted.isEmpty()) {
            // The store may be gone even when the run stopped part way: .Main routes again.
            Main.requestSetup();
        }
        if (isDestroyed()) return;
        if (!outcome.ok()) {
            if (outcome.shutdownFailed) notice(R.string.data_shutdown_failed);
            else if (outcome.busy != DataActions.Busy.NONE) notice(busyText(outcome.busy));
            else {
                new AlertDialog.Builder(this)
                        .setMessage(getString(R.string.data_failed, String.valueOf(outcome.failedPath()), outcome.error()))
                        .setPositiveButton(android.R.string.ok, null).show();
            }
            draw();
            return;
        }
        switch (outcome.action) {
            case RESET_GUEST:
                Toast.makeText(this, R.string.data_reset_done, Toast.LENGTH_LONG).show();
                draw();
                break;
            default:
                // No image now: back to .Main, which opens the wizard (download or import;
                // after 全部清除 from its start).
                Toast.makeText(this, outcome.action == DataWipe.Action.DELETE_IMAGE
                        ? R.string.data_delete_image_done : R.string.data_clear_all_done, Toast.LENGTH_LONG).show();
                finish();
                break;
        }
    }
}
