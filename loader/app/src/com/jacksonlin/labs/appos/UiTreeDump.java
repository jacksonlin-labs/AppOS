package com.jacksonlin.labs.appos;

import android.content.Context;
import android.graphics.Rect;
import android.graphics.Typeface;
import android.text.Layout;
import android.util.DisplayMetrics;
import android.util.Log;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * M10-01: debug builds only. Writes the visible view tree as the app.json of
 * ~/.claude/skills/project-dev/scripts/design-measure.py (docs/design's structural comparison):
 * a text node per visible TextView (its text's own box, size, line height, weight, colour) and
 * an element node per test tag (Ui.testTag: the css class names), in dp from the screen's top
 * left, boxes clipped to what is visible. Read back with
 * {@code adb shell run-as com.jacksonlin.labs.appos cat files/design/<name>.json}.
 */
final class UiTreeDump {
    private static final String TAG = "UiTreeDump";

    private UiTreeDump() {}

    /** Dumps every root (an Activity's decor view, a sheet's or dialog's) into one file. */
    static File dump(Context context, String name, View... roots) {
        if (Flavor.RELEASE) return null;
        try {
            DisplayMetrics m = context.getResources().getDisplayMetrics();
            JSONArray nodes = new JSONArray();
            for (View root : roots) {
                if (root != null) walk(root, m, nodes);
            }
            JSONObject out = new JSONObject();
            out.put("density", m.density);
            out.put("widthDp", Math.round(m.widthPixels / m.density));
            out.put("heightDp", Math.round(m.heightPixels / m.density));
            out.put("nodes", nodes);
            File dir = new File(context.getFilesDir(), "design");
            if (!dir.isDirectory() && !dir.mkdirs()) throw new IOException("mkdir " + dir);
            File file = new File(dir, name.replaceAll("[^A-Za-z0-9._-]", "_") + ".json");
            try (FileOutputStream os = new FileOutputStream(file)) {
                os.write(out.toString(1).getBytes(StandardCharsets.UTF_8));
            }
            Log.i(TAG, "wrote " + file + " (" + nodes.length() + " nodes)");
            return file;
        } catch (IOException | JSONException e) {
            Log.w(TAG, "dump failed", e);
            return null;
        }
    }

    private static void walk(View view, DisplayMetrics m, JSONArray nodes) throws JSONException {
        if (!view.isShown() || view.getAlpha() == 0f) return;
        Rect visible = new Rect();
        if (!view.getGlobalVisibleRect(visible)) return;
        int[] screen = new int[2];
        int[] window = new int[2];
        view.getLocationOnScreen(screen);
        view.getLocationInWindow(window);
        visible.offset(screen[0] - window[0], screen[1] - window[1]);
        String tag = Ui.testTagOf(view);
        if (tag != null) {
            for (String one : tag.trim().split("\\s+")) {
                JSONObject node = box(visible, m);
                node.put("tag", one);
                nodes.put(node);
            }
        }
        if (view instanceof TextView) text((TextView) view, screen, visible, m, nodes);
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) view;
            for (int i = 0; i < group.getChildCount(); i++) walk(group.getChildAt(i), m, nodes);
        }
    }

    private static void text(TextView view, int[] screen, Rect visible, DisplayMetrics m, JSONArray nodes)
            throws JSONException {
        CharSequence raw = view.getText();
        Layout layout = view.getLayout();
        if (raw == null || layout == null) return;
        String all = raw.toString();
        int icons = 0;
        while (all.startsWith(Ui.ICON_MARK, icons)) icons++;
        String text = all.substring(icons).replaceAll("\\s+", " ").trim();
        if (text.isEmpty()) return;
        int lines = layout.getLineCount();
        float left = Float.MAX_VALUE;
        float right = 0;
        for (int i = 0; i < lines; i++) {
            left = Math.min(left, layout.getLineLeft(i));
            right = Math.max(right, layout.getLineRight(i));
        }
        // An inline icon (Ui.withIcon) is not part of the text: measure from where the text starts.
        float iconW = icons > 0 ? layout.getPrimaryHorizontal(icons) - layout.getLineLeft(0) : 0;
        left += iconW;
        int x0 = screen[0] + view.getTotalPaddingLeft();
        int y0 = screen[1] + view.getTotalPaddingTop();
        Rect box = new Rect(Math.round(x0 + left), y0 + layout.getLineTop(0), Math.round(x0 + right),
                y0 + layout.getLineBottom(lines - 1));
        if (!box.intersect(visible)) return;
        JSONObject node = box(box, m);
        node.put("text", text);
        node.put("inkW", round((layout.getLineWidth(0) - iconW) / m.density));
        node.put("lines", lines);
        float scaled = m.scaledDensity;
        if (view instanceof Ui.Label) {
            Ui.Label label = (Ui.Label) view;
            node.put("fontSize", label.fontSizeSp());
            node.put("lineHeight", label.lineHeightSp());
            node.put("fontWeight", label.weight);
        } else {
            node.put("fontSize", round(view.getTextSize() / scaled));
            node.put("lineHeight", round(view.getLineHeight() / scaled));
            Typeface face = view.getTypeface();
            node.put("fontWeight", face == null ? Tokens.FONT_WEIGHT_REGULAR : face.getWeight());
        }
        node.put("color", String.format(Locale.ROOT, "#%06X", view.getCurrentTextColor() & 0xFFFFFF));
        nodes.put(node);
    }

    private static JSONObject box(Rect r, DisplayMetrics m) throws JSONException {
        JSONObject node = new JSONObject();
        node.put("x", round(r.left / m.density));
        node.put("y", round(r.top / m.density));
        node.put("w", round(r.width() / m.density));
        node.put("h", round(r.height() / m.density));
        return node;
    }

    private static double round(float v) {
        return Math.round(v * 10) / 10.0;
    }
}
