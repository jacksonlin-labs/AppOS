package com.jacksonlin.labs.appos;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.BaseAdapter;
import android.widget.LinearLayout;
import android.widget.ListView;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * M5-15 (docs/11 F-ABT-02, F-ABT-03; docs/12 §14.6): one license text in full, read from the
 * APK: LICENSE, NOTICE and THIRD_PARTY_LICENSES.txt from assets/ (loader/app/build.sh puts
 * the repository's own files there), the Android SDK License from res/raw (the consent page's
 * copy, M5-10). The caller names a Doc, never a path.
 *
 * The third-party list is over half a megabyte: one TextView would lay all of it out at once,
 * so the text is cut into blocks of lines and shown in a ListView, which lays out only what
 * is on screen. Monospace keeps the license texts' own alignment.
 */
public final class LicenseTextActivity extends Activity {
    private static final String TAG = "M1";
    static final String EXTRA_DOC = "doc";
    private static final int BLOCK_LINES = 40;

    enum Doc {
        LICENSE(R.string.about_open_license, "LICENSE"),
        NOTICE(R.string.about_open_notice, "NOTICE"),
        THIRD_PARTY(R.string.about_open_third_party, "THIRD_PARTY_LICENSES.txt"),
        SDK_LICENSE(R.string.about_open_sdk_license, null);

        final int title;
        final String asset;

        Doc(int title, String asset) {
            this.title = title;
            this.asset = asset;
        }
    }

    static Intent open(Context context, Doc doc) {
        return new Intent(context, LicenseTextActivity.class).putExtra(EXTRA_DOC, doc.name());
    }

    /** The whole text of doc, as the APK carries it. */
    static String read(Context context, Doc doc) throws Exception {
        try (InputStream in = doc.asset != null ? context.getAssets().open(doc.asset)
                : context.getResources().openRawResource(R.raw.android_sdk_license)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    static List<String> blocks(String text) {
        String[] lines = text.replace("\r\n", "\n").split("\n", -1);
        List<String> out = new ArrayList<>();
        StringBuilder block = new StringBuilder();
        for (int i = 0; i < lines.length; i++) {
            if (block.length() > 0) block.append('\n');
            block.append(lines[i]);
            if ((i + 1) % BLOCK_LINES == 0) {
                out.add(block.toString());
                block.setLength(0);
            }
        }
        if (block.length() > 0) out.add(block.toString());
        return out;
    }

    private List<String> blocks = Collections.emptyList();
    private BaseAdapter adapter;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        Doc doc;
        try {
            doc = Doc.valueOf(getIntent().getStringExtra(EXTRA_DOC));
        } catch (RuntimeException error) {
            finish();
            return;
        }
        setTitle(doc.title);
        // The design system's sub page: its own top bar over the text, the window in color_bg.
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        LinearLayout root = Ui.vbox(this, 0);
        root.setFitsSystemWindows(true);
        Ui.subTopBar(root, getString(doc.title), new View.OnClickListener() {
            @Override public void onClick(View v) { finish(); }
        }, getString(R.string.detail_back));
        ListView view = new ListView(this);
        view.setId(R.id.license_text);
        view.setDivider(null);
        view.setClipToPadding(false);
        int pad = Ui.dp(this, Tokens.SPACE_4);
        view.setPadding(pad, Ui.dp(this, Tokens.SPACE_2), pad, Ui.dp(this, Tokens.SPACE_6));
        root.addView(view, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        adapter = new BaseAdapter() {
            @Override public int getCount() { return blocks.size(); }
            @Override public Object getItem(int i) { return blocks.get(i); }
            @Override public long getItemId(int i) { return i; }
            @Override public View getView(int i, View old, ViewGroup parent) {
                Ui.Label text = old instanceof Ui.Label ? (Ui.Label) old
                        : Ui.label(LicenseTextActivity.this, "", Ui.XS, Ui.W400, R.color.color_text).mono();
                text.setText(blocks.get(i));
                return text;
            }
        };
        view.setAdapter(adapter);
        setContentView(root);
        Ui.styleWindow(getWindow(), this);
        final Doc which = doc;
        final Context app = getApplicationContext();
        new Thread(new Runnable() {
            @Override public void run() {
                List<String> read;
                try {
                    read = blocks(LicenseTextActivity.read(app, which));
                } catch (Exception error) {
                    Log.e("M1-ERR", "license text " + which, error);
                    read = Collections.singletonList(getString(R.string.about_open_failed));
                }
                final List<String> done = read;
                runOnUiThread(new Runnable() {
                    @Override public void run() {
                        if (isDestroyed()) return;
                        blocks = done;
                        adapter.notifyDataSetChanged();
                        Log.i(TAG, "license text " + which + ": " + done.size() + " blocks");
                    }
                });
            }
        }, "appos-license-text").start();
    }
}
