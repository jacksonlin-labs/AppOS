package com.jacksonlin.labs.appos;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.provider.Settings;
import android.util.Log;
import android.util.TypedValue;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import org.json.JSONObject;
import java.io.File;
import java.util.Locale;

/**
 * M5-12 (docs/12 §10, §13.1; docs/11 §5.1 screens 1–3; docs/10 T8): the first-run wizard's
 * own screens, 欢迎, 设备检查, 停用子进程限制, and 需要重新解包 (F-IMG-09), each drawn from
 * Wizard.next over what the App can see now (state). M10-02 (01-方案 D7): past the three
 * screens the wizard ends at the home screen (HomeActivity), where downloads, imports and the
 * license start; 需要重新解包 shows only when .Main's boot asked for it (EXTRA_REUNPACK).
 *
 * Opened by .Main with an explicit intent, never as a LAUNCHER (docs/12 §13.1).
 */
public final class WizardActivity extends Activity {
    private static final String TAG = "M1";
    private static final int EXPORT = 1;
    static final String EXTRA_IMAGE = "image";
    /** M10-02: Main's boot found a store this build cannot use: past the three screens, 需要重新解包. */
    static final String EXTRA_REUNPACK = "reunpack";
    /** 开始检查 was tapped in this process. */
    private static volatile boolean welcomeSeen;
    /** Rechecks that still read the limit on since the guide showed (§10.3). */
    private static volatile int ppkRechecks;

    /** M5-14: 全部清除 takes the wizard back to its start, 欢迎 included. */
    static void forget() {
        welcomeSeen = false;
        ppkRechecks = 0;
    }

    private LinearLayout list;
    private Wizard.Screen shown;
    private Wizard.Check shownCheck;
    /** The developer options were opened from the guide: coming back is a recheck. */
    private boolean leftForSettings;
    /** The 开关不起作用？ link opened the branch before any recheck. */
    private boolean branchOpened;
    /** A check this page started ended without a record (it could not be written). */
    private boolean checkStarted, checkLost;

    /** What the wizard decides on, as the App sees it now. */
    static Wizard.State state(Context context) {
        return state(context, Systems.DEFAULT_ID);
    }

    static Wizard.State state(Context context, String imageId) {
        String id = Systems.isValidId(imageId) ? imageId : Systems.DEFAULT_ID;
        File files = context.getFilesDir();
        Wizard.State s = new Wizard.State();
        s.store = store(context, files, id);
        if (ImageJob.current() != null) s.job = Wizard.Job.IMAGE;
        else if (Unpack.job() != null) s.job = Wizard.Job.UNPACK;
        JSONObject check = SelfCheckRun.cached(context);
        s.check = SelfCheckRun.running() ? Wizard.Check.RUNNING : SelfCheckRun.check(check);
        s.checkAccepted = check != null && check.optBoolean("accepted");
        s.welcomeSeen = welcomeSeen;
        s.ppkOn = "on".equals(Power.phantomMonitor(context)[0]);
        if (!s.ppkOn) ppkRechecks = 0;
        s.ppkWaived = Main.ppkWaived;
        s.ppkRechecks = ppkRechecks;
        try {
            s.consented = ConsentActivity.accepted(context, Unpack.loadCatalog(context).get(id).license);
        } catch (Exception error) {
            s.consented = ConsentActivity.accepted(context);
        }
        return s;
    }

    /** CR M5-07-1 (b) / M9-05: the current store's layout.json and three index headers under
     * systems/<id>/ against R.raw.images, before any boot; the service's own refusal of that
     * same store (StoreVersion) counts too. No pointer, no store (CR M5-09-1). */
    static Wizard.Store store(Context context, File files) {
        return store(context, files, Systems.DEFAULT_ID);
    }

    static Wizard.Store store(Context context, File files, String imageId) {
        String id = Systems.isValidId(imageId) ? imageId : Systems.DEFAULT_ID;
        Catalog.Entry entry;
        try {
            entry = Unpack.loadCatalog(context).get(id);
        } catch (Exception error) {
            Log.e("M1-ERR", "wizard: descriptor", error);
            return Unpack.current(files, id) == null ? Wizard.Store.NONE : Wizard.Store.MISMATCH;
        }
        Systems.StoreState st = Systems.storeState(files, entry, Main.refusedStoreFor(id));
        if (st == Systems.StoreState.NONE) return Wizard.Store.NONE;
        if (st == Systems.StoreState.OK) return Wizard.Store.OK;
        Log.w(TAG, "wizard: store mismatch for " + id + " (current " + Unpack.current(files, id) + ")");
        return Wizard.Store.MISMATCH;
    }

    private String targetImageId() {
        String extra = getIntent() != null ? getIntent().getStringExtra(EXTRA_IMAGE) : null;
        return Systems.isValidId(extra) ? extra : Systems.DEFAULT_ID;
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        setTitle(R.string.wizard_title);
        list = Ui.page(this);
    }

    @Override protected void onResume() {
        super.onResume();
        if (leftForSettings) {
            leftForSettings = false;
            recheck();
            return;
        }
        route();
    }

    /** Draws the screen that comes next, or leaves for the page or the boot that does. */
    private void route() {
        String id = targetImageId();
        Wizard.State s = state(this, id);
        Wizard.Screen screen = Wizard.next(s);
        Log.i(TAG, "wizard: " + screen + " (id " + id + ", store " + s.store + ", job " + s.job + ", check " + s.check
                + (s.checkAccepted ? " accepted" : "") + ", ppk " + (s.ppkOn ? "on" : "off")
                + (s.consented ? ", consented" : "") + ")");
        if (screen == Wizard.Screen.HOME && s.store == Wizard.Store.MISMATCH
                && getIntent() != null && getIntent().getBooleanExtra(EXTRA_REUNPACK, false)) {
            screen = Wizard.Screen.REUNPACK;
        }
        if (screen == Wizard.Screen.HOME) {
            // M10-02 (01-方案 D7): the wizard ends at the home screen.
            leave(new Intent(this, HomeActivity.class)
                    .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP));
            return;
        }
        if (screen == shown && s.check == shownCheck) return;
        shown = screen;
        shownCheck = s.check;
        list.removeAllViews();
        switch (screen) {
            case WELCOME: welcome(); break;
            case CHECK: check(s); break;
            case PPK: guide(false); break;
            case PPK_BRANCH: guide(true); break;
            case REUNPACK: reunpack(); break;
            default: break;
        }
    }

    private void leave(Intent next) {
        startActivity(next);
        finish();
    }

    // -- Screen 1: 欢迎 (F-ONB-01, 02) ------------------------------------------------------

    private void welcome() {
        title(R.string.wizard_welcome_title);
        Ui.text(list, getString(R.string.wizard_welcome_body));
        button(R.string.wizard_welcome_start, new View.OnClickListener() {
            @Override public void onClick(View v) {
                welcomeSeen = true;
                route();
            }
        }).setId(R.id.wizard_welcome_start);
    }

    // -- Screen 2: 设备检查 (F-ONB-03..09) -----------------------------------------------------

    private void check(Wizard.State s) {
        title(R.string.wizard_check_title);
        JSONObject json = SelfCheckRun.cached(this);
        if (checkLost && json == null && s.check != Wizard.Check.RUNNING) {
            Ui.text(list, getString(R.string.wizard_check_lost));
            button(R.string.wizard_check_retry, new View.OnClickListener() {
                @Override public void onClick(View v) {
                    checkLost = false;
                    checkStarted = false;
                    shown = null;
                    route();
                }
            });
            return;
        }
        if (s.check == Wizard.Check.NONE || s.check == Wizard.Check.RUNNING || json == null) {
            if (checkStarted && s.check == Wizard.Check.NONE) {
                checkLost = true;
                shown = null;
                route();
                return;
            }
            checkStarted = true;
            Ui.text(list, getString(R.string.wizard_check_running));
            ProgressBar bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
            bar.setIndeterminate(true);
            list.addView(bar, Ui.wide());
            SelfCheckRun.start(this, s.store == Wizard.Store.OK, new Runnable() {
                @Override public void run() {
                    runOnUiThread(new Runnable() {
                        @Override public void run() {
                            if (!isFinishing() && !isDestroyed()) {
                                shown = null;
                                route();
                            }
                        }
                    });
                }
            });
            return;
        }
        boolean rejected = "REJECT".equals(json.optString("verdict"));
        Ui.text(list, getString(rejected ? R.string.wizard_check_summary_reject
                : json.optBoolean("official") ? R.string.wizard_check_summary_official
                : R.string.wizard_check_summary_untested));
        JSONObject items = json.optJSONObject("items");
        for (SelfCheck.Key key : SelfCheck.Key.values()) {
            if (key == SelfCheck.Key.HOST_SDK) continue;   // recorded only (§10.1)
            JSONObject row = items == null ? null : items.optJSONObject(key.name());
            if (row != null) row(key, row, json);
        }
        if (!rejected) {
            button(R.string.wizard_continue, new View.OnClickListener() {
                @Override public void onClick(View v) {
                    SelfCheckRun.accept(WizardActivity.this);
                    route();
                }
            }).setId(R.id.wizard_continue);
            return;
        }
        button(R.string.wizard_export_diagnostics, new View.OnClickListener() {
            @Override public void onClick(View v) { exportDiagnostics(); }
        });
        button(R.string.wizard_exit, new View.OnClickListener() {
            @Override public void onClick(View v) { finishAffinity(); }
        });
    }

    private void row(SelfCheck.Key key, JSONObject row, JSONObject json) {
        String tier = row.optString("tier");
        String value = row.optString("value");
        String reason = row.optString("reason");
        int word = "PASS".equals(tier) ? R.string.wizard_tier_pass
                : "TRY".equals(tier) ? R.string.wizard_tier_try : R.string.wizard_tier_reject;
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, Ui.dp(this, 8), 0, Ui.dp(this, 4));
        list.addView(box, Ui.wide());
        TextView head = new TextView(this);
        head.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        head.setText(getString(R.string.wizard_row, getString(label(key)), getString(word)));
        box.addView(head, Ui.wide());
        TextView detail = new TextView(this);
        detail.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        detail.setAlpha(0.75f);
        detail.setTextIsSelectable(true);
        String text = shownValue(key, value, json);
        String why = explain(reason, value, json);
        detail.setText(why == null ? text : text + "\n" + why);
        box.addView(detail, Ui.wide());
    }

    private static int label(SelfCheck.Key key) {
        switch (key) {
            case ABI: return R.string.wizard_row_abi;
            case PAGE_SIZE: return R.string.wizard_row_page_size;
            case KERNEL: return R.string.wizard_row_kernel;
            case MECHANISM: return R.string.wizard_row_mechanism;
            case DEVICE: return R.string.wizard_row_device;
            case MEMORY: return R.string.wizard_row_memory;
            case STORAGE: return R.string.wizard_row_storage;
            default: return R.string.wizard_row_sdk;
        }
    }

    private String shownValue(SelfCheck.Key key, String value, JSONObject json) {
        switch (key) {
            case PAGE_SIZE: return getString(R.string.wizard_value_bytes, value);
            case MECHANISM: return getString(R.string.wizard_value_ms, value);
            case DEVICE: return getString(R.string.wizard_value_device, json.optString("device"), json.optInt("sdk"));
            case MEMORY: return getString(R.string.wizard_value_gib, gib(parse(value)));
            case STORAGE: return getString(R.string.wizard_value_available, gb(parse(value)));
            default: return value;
        }
    }

    private String explain(String reason, String value, JSONObject json) {
        switch (reason) {
            case "no_arm64": return getString(R.string.wizard_why_abi);
            case "page_size": return getString(R.string.wizard_why_page_size, value);
            case "kernel_old": return getString(R.string.wizard_why_kernel_old);
            case "kernel_unparsed": return getString(R.string.wizard_why_kernel_unparsed);
            case "mechanism_timeout": return getString(R.string.wizard_why_mechanism_timeout);
            case "untested_device": return getString(R.string.wizard_why_device);
            case "memory_untested": return getString(R.string.wizard_why_memory_untested);
            case "memory_low": return getString(R.string.wizard_why_memory_low);
            case "storage_low": return getString(R.string.wizard_why_storage);
            default:
                if (reason.startsWith("mechanism_")) {
                    return getString(R.string.wizard_why_mechanism, json.optInt("mechanism_exit"));
                }
                return null;
        }
    }

    private static long parse(String value) {
        try {
            return Long.parseLong(value);
        } catch (NumberFormatException error) {
            return 0;
        }
    }

    private static String gib(long bytes) {
        return String.format(Locale.ROOT, "%.1f", bytes / (double) SelfCheck.GIB);
    }

    private static String gb(long bytes) {
        return String.format(Locale.ROOT, "%.1f", bytes / 1e9);
    }

    /** M5-15: the full diagnostics, shared with the About page (Diagnostics). */
    private void exportDiagnostics() {
        Diagnostics.offer(this, EXPORT, targetImageId());
    }

    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        Diagnostics.onResult(this, EXPORT, code, result, data);
    }

    // -- Screen 3: 停用子进程限制 (F-ONB-10, 11; docs/12 §10.3) --------------------------------

    private void guide(boolean branch) {
        branch |= branchOpened;
        title(R.string.wizard_ppk_title);
        Ui.text(list, getString(R.string.wizard_ppk_body));
        Ui.text(list, getString(R.string.wizard_ppk_reading, Power.phantomMonitor(this)[1]));
        if (ppkRechecks > 0) Ui.text(list, getString(R.string.wizard_ppk_still_on));
        button(R.string.guide_open_developer_options, new View.OnClickListener() {
            @Override public void onClick(View v) { openDeveloperOptions(); }
        });
        button(R.string.wizard_ppk_recheck, new View.OnClickListener() {
            @Override public void onClick(View v) { recheck(); }
        });
        if (!branch) {
            TextView link = Ui.text(list, getString(R.string.wizard_ppk_not_working));
            link.setTextIsSelectable(false);
            link.setPaintFlags(link.getPaintFlags() | android.graphics.Paint.UNDERLINE_TEXT_FLAG);
            link.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    branchOpened = true;
                    shown = null;
                    route();
                }
            });
        } else {
            Ui.section(list, R.string.wizard_ppk_branch_title);
            Ui.text(list, getString(R.string.wizard_ppk_branch_body));
            TextView command = Ui.text(list, Power.PPK_ADB);
            command.setTypeface(android.graphics.Typeface.MONOSPACE);
            button(R.string.wizard_ppk_copy, new View.OnClickListener() {
                @Override public void onClick(View v) {
                    ClipboardManager clip = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    if (clip != null) clip.setPrimaryClip(ClipData.newPlainText("adb", Power.PPK_ADB));
                }
            });
            button(R.string.wizard_ppk_ran, new View.OnClickListener() {
                @Override public void onClick(View v) { recheck(); }
            });
        }
        button(R.string.wizard_ppk_anyway, new View.OnClickListener() {
            @Override public void onClick(View v) {
                Main.ppkWaived = true;
                route();
            }
        });
    }

    /** §10.3 复查: off → on to what comes next; still on → the guide with the branch. */
    private void recheck() {
        String[] ppk = Power.phantomMonitor(this);
        Log.i(TAG, "wizard: ppk recheck " + ppk[0] + " (" + ppk[1] + ")");
        if ("on".equals(ppk[0]) && shown != null
                && (shown == Wizard.Screen.PPK || shown == Wizard.Screen.PPK_BRANCH)) {
            ppkRechecks++;
        }
        shown = null;
        route();
    }

    private void openDeveloperOptions() {
        leftForSettings = true;
        try {
            startActivity(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS));
        } catch (ActivityNotFoundException error) {
            try {
                startActivity(new Intent(Settings.ACTION_DEVICE_INFO_SETTINGS));
            } catch (ActivityNotFoundException again) {
                leftForSettings = false;
            }
        }
    }

    // -- 需要重新解包 (F-IMG-09) -------------------------------------------------------------

    private void reunpack() {
        final String id = targetImageId();
        title(R.string.wizard_reunpack_title);
        Ui.text(list, getString(R.string.store_mismatch));
        boolean kept = false;
        try {
            kept = Unpack.zip(getFilesDir(), Unpack.loadCatalog(this).get(id)).isFile();
        } catch (Exception error) {
            Log.w(TAG, "wizard: kept zip " + error);
        }
        Ui.text(list, getString(kept ? R.string.wizard_reunpack_kept : R.string.wizard_reunpack_again));
        if (kept) {
            button(R.string.wizard_reunpack_start, new View.OnClickListener() {
                @Override public void onClick(View v) {
                    startActivity(UnpackActivity.reunpack(WizardActivity.this, id));
                    finish();
                }
            });
        }
        button(R.string.wizard_reunpack_get, new View.OnClickListener() {
            @Override public void onClick(View v) {
                // M10-02: downloads and imports start from the home screen's cards.
                startActivity(new Intent(WizardActivity.this, HomeActivity.class));
                finish();
            }
        });
    }

    // -- views ---------------------------------------------------------------------------------

    private void title(int text) {
        TextView t = Ui.text(list, getString(text));
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
    }

    private Button button(int text, View.OnClickListener click) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setOnClickListener(click);
        list.addView(b, Ui.wide());
        return b;
    }
}
