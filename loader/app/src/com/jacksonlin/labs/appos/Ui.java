package com.jacksonlin.labs.appos;

import android.app.Activity;
import android.app.Dialog;
import android.content.Context;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.content.res.TypedArray;
import android.graphics.Paint;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.graphics.drawable.LayerDrawable;
import android.graphics.drawable.ScaleDrawable;
import android.graphics.drawable.StateListDrawable;
import android.text.Spannable;
import android.text.SpannableString;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ImageSpan;
import android.text.style.LineHeightSpan;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.widget.CheckBox;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import java.util.ArrayList;
import java.util.List;

/**
 * M5-08: the few view builders the host screens share (docs/11 §5.2–§5.5). No layout XML
 * and no AndroidX (docs/10 T11): a page is a ScrollView over one vertical list of sections,
 * text and tappable rows, coloured by the Activity's own platform theme.
 *
 * <p>M10-01: the design system's components (docs/design/DESIGN.md §5, §7), one builder per
 * class of components.css, values only from {@link Tokens} and res/values{,-night}/colors.xml.
 * Every text goes through {@link Label} (exact line boxes, the three weights, tabular figures);
 * every component carries the css class name as its test tag ({@link #testTag}), which
 * {@link UiTreeDump} exports for docs/design's structural comparison. The pre-M10 builders
 * ({@link #page}, {@link #section}, {@link #text}, {@link #row}) stay for the pages this round
 * does not restyle.
 */
final class Ui {
    private Ui() {}

    static int dp(Context context, float value) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value,
                context.getResources().getDisplayMetrics()));
    }

    /** The Activity's content: a scrolling vertical list, returned for the page to fill. */
    static LinearLayout page(Activity activity) {
        ScrollView scroll = new ScrollView(activity);
        scroll.setFillViewport(true);
        LinearLayout list = new LinearLayout(activity);
        list.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(activity, 16);
        list.setPadding(pad, dp(activity, 8), pad, pad);
        scroll.addView(list, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        // Target SDK 35+ draws edge to edge: the page keeps clear of the bars and the cutout.
        scroll.setFitsSystemWindows(true);
        scroll.setClipToPadding(false);
        activity.setContentView(scroll);
        return list;
    }

    /** A group's heading, in the theme's accent colour. */
    static TextView section(LinearLayout list, int title) {
        Context context = list.getContext();
        TextView view = new TextView(context);
        view.setText(title);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        view.setTypeface(Typeface.DEFAULT_BOLD);
        view.setTextColor(themeColor(context, android.R.attr.colorAccent));
        view.setPadding(0, dp(context, 20), 0, dp(context, 6));
        list.addView(view, wide());
        return view;
    }

    /** Body text, selectable so a fact or a command can be copied. */
    static TextView text(LinearLayout list, CharSequence text) {
        Context context = list.getContext();
        TextView view = new TextView(context);
        view.setText(text);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        view.setTextIsSelectable(true);
        view.setPadding(0, dp(context, 4), 0, dp(context, 4));
        list.addView(view, wide());
        return view;
    }

    /** A tappable row: a title and, when not null, a line under it. */
    static View row(LinearLayout list, int title, CharSequence summary, View.OnClickListener click) {
        Context context = list.getContext();
        LinearLayout row = new LinearLayout(context);
        row.setOrientation(LinearLayout.VERTICAL);
        row.setMinimumHeight(dp(context, 48));
        row.setPadding(0, dp(context, 10), 0, dp(context, 10));
        row.setBackgroundResource(themeResource(context, android.R.attr.selectableItemBackground));
        row.setClickable(true);
        row.setFocusable(true);
        row.setOnClickListener(click);
        TextView name = new TextView(context);
        name.setText(title);
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        row.addView(name, wide());
        if (summary != null) {
            TextView line = new TextView(context);
            line.setText(summary);
            line.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
            line.setAlpha(0.7f);
            row.addView(line, wide());
        }
        list.addView(row, wide());
        return row;
    }

    static LinearLayout.LayoutParams wide() {
        return new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
    }

    private static int themeColor(Context context, int attr) {
        TypedArray a = context.obtainStyledAttributes(new int[] {attr});
        try {
            return a.getColor(0, 0xff3f51b5);
        } finally {
            a.recycle();
        }
    }

    private static int themeResource(Context context, int attr) {
        TypedArray a = context.obtainStyledAttributes(new int[] {attr});
        try {
            return a.getResourceId(0, 0);
        } finally {
            a.recycle();
        }
    }

    // ------------------------------------------------------------------------------------------
    // M10-01: design system. Constants first.

    /** Text sizes: the five steps of DESIGN.md §3. */
    static final int XS = 0, SM = 1, MD = 2, LG = 3, XL = 4;
    /** Font weights: the only three DESIGN.md §3 allows. */
    static final int W400 = Tokens.FONT_WEIGHT_REGULAR, W500 = Tokens.FONT_WEIGHT_MEDIUM,
            W700 = Tokens.FONT_WEIGHT_BOLD;
    /** Adaptation tiers (DESIGN.md §2): the tag, the tile and dialog icons take their colours. */
    static final int VERIFIED = 0, WIP = 1, UNTESTED = 2, DANGER = 3, INFO = 4;
    /** Button kinds (components.css .btn--*). */
    static final int BTN_PRIMARY = 0, BTN_SECONDARY = 1, BTN_DANGER = 2, BTN_TEXT = 3,
            BTN_TEXT_DANGER = 4, BTN_TONAL = 5, BTN_DANGER_TONAL = 6;
    /** Version tile sizes: 40 lists, 48 cards, 72 the boot page. */
    static final int TILE_SM = 0, TILE_MD = 1, TILE_LG = 2;
    /** List row variants (.list-row, --plain, --danger, --action). */
    static final int ROW_IMAGE = 0, ROW_PLAIN = 1, ROW_DANGER = 2, ROW_ACTION = 3;
    /** Progress bar looks (.progress, --paused, --done). */
    static final int PROGRESS_ACTIVE = 0, PROGRESS_PAUSED = 1, PROGRESS_DONE = 2;

    private static final int[] FONT_SIZE = {Tokens.FONT_SIZE_XS, Tokens.FONT_SIZE_SM,
        Tokens.FONT_SIZE_MD, Tokens.FONT_SIZE_LG, Tokens.FONT_SIZE_XL};
    private static final int[] LINE_HEIGHT = {Tokens.LINE_HEIGHT_XS, Tokens.LINE_HEIGHT_SM,
        Tokens.LINE_HEIGHT_MD, Tokens.LINE_HEIGHT_LG, Tokens.LINE_HEIGHT_XL};
    private static final int[] PRESSED = {android.R.attr.state_pressed};
    private static final int[] DEFAULT = {};

    static int color(Context context, int res) {
        return context.getColor(res);
    }

    static boolean night(Context context) {
        return (context.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
                == Configuration.UI_MODE_NIGHT_YES;
    }

    /** The css class (or other stable name) a component is measured and found by. */
    static <T extends View> T testTag(T view, String tag) {
        view.setTag(R.id.ui_test_tag, tag);
        return view;
    }

    static String testTagOf(View view) {
        Object tag = view.getTag(R.id.ui_test_tag);
        return tag instanceof String ? (String) tag : null;
    }

    /** Disabled is the whole control at 0.38 (DESIGN.md §2), never a colour of its own. */
    static void setEnabled(View view, boolean enabled) {
        view.setEnabled(enabled);
        view.setAlpha(enabled ? 1f : Tokens.DISABLED_ALPHA);
    }

    private static ColorStateList pressedList(int pressed, int normal) {
        return new ColorStateList(new int[][] {PRESSED, DEFAULT}, new int[] {pressed, normal});
    }

    /** A rounded fill with an optional 1 dp outline; radius {@link Tokens#RADIUS_FULL} = a pill. */
    static GradientDrawable shape(Context context, int fillRes, int strokeRes, int radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fillRes == 0 ? 0 : color(context, fillRes));
        if (strokeRes != 0) d.setStroke(dp(context, Tokens.STROKE_HAIRLINE), color(context, strokeRes));
        d.setCornerRadius(dp(context, radiusDp));
        return d;
    }

    private static Drawable pressable(Drawable normal, Drawable pressed) {
        StateListDrawable s = new StateListDrawable();
        s.addState(PRESSED, pressed);
        s.addState(DEFAULT, normal);
        s.setExitFadeDuration(Tokens.DURATION_FAST);
        return s;
    }

    /** An invisible spacer drawable: LinearLayout's middle dividers make the css gaps. */
    private static Drawable gap(Context context, int dpSize) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(0);
        int px = dp(context, dpSize);
        d.setSize(px, px);
        return d;
    }

    /** A 1 dp line in color_border: dividers between list rows and lined table rows. */
    private static Drawable hairline(Context context) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color(context, R.color.color_border));
        int px = dp(context, Tokens.STROKE_HAIRLINE);
        d.setSize(px, px);
        return d;
    }

    /** A flex column with a gap between visible children. */
    static LinearLayout vbox(Context context, int gapDp) {
        LinearLayout box = new LinearLayout(context);
        box.setOrientation(LinearLayout.VERTICAL);
        setGap(box, gapDp);
        return box;
    }

    /** A flex row (items centred vertically) with a gap between visible children. */
    static LinearLayout hbox(Context context, int gapDp) {
        LinearLayout box = new LinearLayout(context);
        box.setOrientation(LinearLayout.HORIZONTAL);
        box.setGravity(Gravity.CENTER_VERTICAL);
        setGap(box, gapDp);
        return box;
    }

    static void setGap(LinearLayout box, int gapDp) {
        if (gapDp <= 0) {
            box.setShowDividers(LinearLayout.SHOW_DIVIDER_NONE);
            return;
        }
        box.setDividerDrawable(gap(box.getContext(), gapDp));
        box.setShowDividers(LinearLayout.SHOW_DIVIDER_MIDDLE);
    }

    static LinearLayout.LayoutParams wrap() {
        return new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
    }

    static LinearLayout.LayoutParams fill() {
        return new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
    }

    private static LinearLayout.LayoutParams sized(Context context, int wDp, int hDp) {
        return new LinearLayout.LayoutParams(wDp < 0 ? wDp : dp(context, wDp), hDp < 0 ? hDp : dp(context, hDp));
    }

    private static void add(ViewGroup parent, View view) {
        if (parent == null) return;
        if (parent instanceof LinearLayout) {
            LinearLayout box = (LinearLayout) parent;
            parent.addView(view, box.getOrientation() == LinearLayout.VERTICAL ? wide() : wrap());
        } else {
            parent.addView(view);
        }
    }

    // ---------- Text ----------

    /**
     * The one text component (DESIGN.md §3). It fixes what the platform gets wrong against the
     * design: every line box is exactly the token's line height with the leading split above and
     * below as css does (Android's own setLineHeight leaves the first line at the font's height,
     * and CJK fallback fonts make every line taller unless fallback spacing is off); the weight
     * is one of 400 / 500 / 700 by Typeface weight; numbers can be tabular.
     */
    static final class Label extends TextView {
        int size = SM;
        int weight = W400;
        boolean mono;
        int lineHeightPx;
        private int lineHeightSp;

        Label(Context context) {
            super(context);
            setIncludeFontPadding(false);
            setFallbackLineSpacing(false);
        }

        Label size(int size) {
            this.size = size;
            setTextSize(TypedValue.COMPLEX_UNIT_SP, FONT_SIZE[size]);
            return lineHeight(LINE_HEIGHT[size]);
        }

        /** A line height other than the size's own: the tag's 20, a mono value's 22 in an sm table. */
        Label lineHeight(int sp) {
            lineHeightSp = sp;
            lineHeightPx = Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, sp,
                    getResources().getDisplayMetrics()));
            setText(getText());
            return this;
        }

        Label weight(int weight) {
            this.weight = weight;
            setTypeface(Typeface.create(mono ? Typeface.MONOSPACE : Typeface.DEFAULT, weight, false));
            return this;
        }

        Label mono() {
            mono = true;
            return weight(weight);
        }

        /** Tabular figures: progress, sizes, speeds and timers do not jitter. */
        Label num() {
            setFontFeatureSettings("tnum");
            return this;
        }

        Label color(int res) {
            setTextColor(getContext().getColor(res));
            return this;
        }

        Label colors(ColorStateList list) {
            setTextColor(list);
            return this;
        }

        int fontSizeSp() {
            return FONT_SIZE[size];
        }

        int lineHeightSp() {
            return lineHeightSp;
        }

        @Override
        public void setText(CharSequence text, BufferType type) {
            if (lineHeightPx <= 0 || text == null) {
                super.setText(text, type);
                return;
            }
            SpannableString s = new SpannableString(text);
            for (ExactLine old : s.getSpans(0, s.length(), ExactLine.class)) s.removeSpan(old);
            s.setSpan(new ExactLine(lineHeightPx), 0, s.length(), Spannable.SPAN_INCLUSIVE_INCLUSIVE);
            super.setText(s, BufferType.SPANNABLE);
        }
    }

    /** css line-height: the half-leading goes above and below the font's ascent and descent. */
    static final class ExactLine implements LineHeightSpan {
        private final int height;

        ExactLine(int height) {
            this.height = height;
        }

        @Override
        public void chooseHeight(CharSequence text, int start, int end, int spanstartv, int lineHeight,
                Paint.FontMetricsInt fm) {
            int extra = height - (fm.descent - fm.ascent);
            int above = extra / 2;
            fm.ascent -= above;
            fm.descent += extra - above;
            fm.top = fm.ascent;
            fm.bottom = fm.descent;
        }
    }

    static Label label(Context context, CharSequence text, int size, int weight, int colorRes) {
        Label view = new Label(context);
        view.size(size).weight(weight).color(colorRes);
        view.setText(text);
        return view;
    }

    /** A label added to a parent. */
    static Label label(ViewGroup parent, CharSequence text, int size, int weight, int colorRes) {
        Label view = label(parent.getContext(), text, size, weight, colorRes);
        add(parent, view);
        return view;
    }

    // ---------- Icons ----------

    static ImageView icon(Context context, int drawableRes, int sizeDp, int colorRes) {
        ImageView view = new ImageView(context);
        view.setImageResource(drawableRes);
        view.setImageTintList(ColorStateList.valueOf(color(context, colorRes)));
        view.setScaleType(ImageView.ScaleType.FIT_CENTER);
        view.setLayoutParams(sized(context, sizeDp, sizeDp));
        return view;
    }

    static ImageView icon(ViewGroup parent, int drawableRes, int sizeDp, int colorRes) {
        ImageView view = icon(parent.getContext(), drawableRes, sizeDp, colorRes);
        parent.addView(view, sized(parent.getContext(), sizeDp, sizeDp));
        return view;
    }

    // ---------- Screen, top bar, groups ----------

    /**
     * A new-style page (DESIGN.md §6): the window and the system bars in color_bg, edge to edge
     * with the bars kept clear, one ScrollView over {@code .content} (8 / 16 / 24 padding, 24
     * between groups). Returns the content column.
     */
    static LinearLayout screen(Activity activity) {
        // The new pages draw their own top bar (.topbar): no platform action bar.
        activity.requestWindowFeature(Window.FEATURE_NO_TITLE);
        ScrollView scroll = new ScrollView(activity);
        scroll.setFillViewport(true);
        scroll.setFitsSystemWindows(true);
        scroll.setClipToPadding(false);
        LinearLayout page = vbox(activity, 0);
        LinearLayout content = vbox(activity, Tokens.SPACE_6);
        content.setPadding(dp(activity, Tokens.SPACE_4), dp(activity, Tokens.SPACE_2),
                dp(activity, Tokens.SPACE_4), dp(activity, Tokens.SPACE_6));
        page.addView(content, wide());
        scroll.addView(page, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        activity.setContentView(scroll);
        styleWindow(activity.getWindow(), activity);
        return content;
    }

    /** The page column a top bar sits in: the parent of {@link #screen}'s content. */
    static LinearLayout pageOf(LinearLayout content) {
        return (LinearLayout) content.getParent();
    }

    static void styleWindow(Window window, Context context) {
        window.setBackgroundDrawable(new ColorDrawable(color(context, R.color.color_bg)));
        WindowInsetsController bars = window.getInsetsController();
        if (bars != null) {
            int light = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                    | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
            bars.setSystemBarsAppearance(night(context) ? 0 : light, light);
        }
    }

    /** The home top bar: title xl/700, subtitle sm muted, icon buttons added after it. */
    static LinearLayout topBar(ViewGroup parent, CharSequence title, CharSequence subtitle) {
        Context c = parent.getContext();
        LinearLayout bar = hbox(c, Tokens.SPACE_1);
        bar.setMinimumHeight(dp(c, Tokens.SIZE_TOUCH + Tokens.SPACE_4));
        bar.setPadding(dp(c, Tokens.SPACE_4), dp(c, Tokens.SPACE_3), dp(c, Tokens.SPACE_1), dp(c, Tokens.SPACE_2));
        LinearLayout titles = vbox(c, 0);
        Label t = label(c, title, XL, W700, R.color.color_text);
        testTag(t, "topbar__title");
        titles.addView(t, wide());
        if (subtitle != null) {
            Label s = label(c, subtitle, SM, W400, R.color.color_text_muted);
            testTag(s, "topbar__subtitle");
            titles.addView(s, wide());
        }
        bar.addView(titles, fill());
        testTag(bar, "topbar");
        addFirst(parent, bar);
        return bar;
    }

    /** A sub page's top bar: back, then the title lg/500. */
    static LinearLayout subTopBar(ViewGroup parent, CharSequence title, View.OnClickListener onBack,
            CharSequence backDescription) {
        Context c = parent.getContext();
        LinearLayout bar = hbox(c, Tokens.SPACE_1);
        bar.setMinimumHeight(dp(c, Tokens.SIZE_TOUCH + Tokens.SPACE_4));
        bar.setPadding(dp(c, Tokens.SPACE_1), dp(c, Tokens.SPACE_2), dp(c, Tokens.SPACE_1), dp(c, Tokens.SPACE_2));
        iconButton(bar, R.drawable.ic_arrow_back, backDescription, onBack);
        Label t = label(c, title, LG, W500, R.color.color_text);
        testTag(t, "topbar__title");
        bar.addView(t, fill());
        testTag(bar, "topbar topbar--sub");
        addFirst(parent, bar);
        return bar;
    }

    /** The bar goes above what the page already holds (Ui.screen's content). */
    private static void addFirst(ViewGroup parent, View view) {
        if (parent instanceof LinearLayout && ((LinearLayout) parent).getOrientation() == LinearLayout.VERTICAL) {
            parent.addView(view, 0, wide());
        } else {
            parent.addView(view, 0);
        }
    }

    /** 48 × 48, icon 24 in text-muted; pressed = surface-muted circle and text colour. */
    static ImageView iconButton(ViewGroup parent, int drawableRes, CharSequence description,
            View.OnClickListener click) {
        Context c = parent.getContext();
        ImageView b = new ImageView(c);
        b.setImageResource(drawableRes);
        int pad = dp(c, (Tokens.SIZE_TOUCH - Tokens.SIZE_ICON) / 2f);
        b.setPadding(pad, pad, pad, pad);
        b.setImageTintList(pressedList(color(c, R.color.color_text), color(c, R.color.color_text_muted)));
        b.setBackground(pressable(new ColorDrawable(0),
                shape(c, R.color.color_surface_muted, 0, Tokens.SIZE_TOUCH / 2)));
        b.setContentDescription(description);
        b.setClickable(true);
        b.setFocusable(true);
        b.setOnClickListener(click);
        testTag(b, "icon-btn");
        parent.addView(b, sized(c, Tokens.SIZE_TOUCH, Tokens.SIZE_TOUCH));
        return b;
    }

    /** .group: a head (title md/700 + meta xs muted, baselines aligned) and 8 to its content. */
    static LinearLayout group(ViewGroup parent, CharSequence title, CharSequence meta) {
        Context c = parent.getContext();
        LinearLayout g = vbox(c, Tokens.SPACE_2);
        testTag(g, "group");
        if (title != null) groupHead(g, title, meta);
        add(parent, g);
        return g;
    }

    static LinearLayout groupHead(ViewGroup parent, CharSequence title, CharSequence meta) {
        Context c = parent.getContext();
        LinearLayout head = hbox(c, Tokens.SPACE_2);
        head.setGravity(Gravity.BOTTOM);
        head.setBaselineAligned(true);
        Label t = label(c, title, MD, W700, R.color.color_text);
        testTag(t, "group__title");
        head.addView(t, fill());
        if (meta != null) {
            Label m = label(c, meta, XS, W400, R.color.color_text_muted);
            testTag(m, "group__meta");
            head.addView(m, wrap());
        }
        testTag(head, "group__head");
        add(parent, head);
        return head;
    }

    static Label footnote(ViewGroup parent, CharSequence text) {
        Label f = label(parent, text, XS, W400, R.color.color_text_muted);
        return testTag(f, "footnote");
    }

    /** .footnote--icon: a 20 icon centred on the first line, then the xs text. */
    static LinearLayout footnote(ViewGroup parent, CharSequence text, int iconRes) {
        Context c = parent.getContext();
        LinearLayout row = new LinearLayout(c);
        row.setOrientation(LinearLayout.HORIZONTAL);
        setGap(row, Tokens.SPACE_2);
        ImageView i = icon(c, iconRes, Tokens.SIZE_ICON_SM, R.color.color_text_muted);
        LinearLayout.LayoutParams ip = sized(c, Tokens.SIZE_ICON_SM, Tokens.SIZE_ICON_SM);
        ip.topMargin = dp(c, (Tokens.LINE_HEIGHT_XS - Tokens.SIZE_ICON_SM) / 2f);
        row.addView(i, ip);
        row.addView(label(c, text, XS, W400, R.color.color_text_muted), fill());
        testTag(row, "footnote--icon");
        add(parent, row);
        return row;
    }

    /** .legend: the three tier tags with their one-line meaning, wrapping. */
    static Flow legend(ViewGroup parent, CharSequence verified, CharSequence wip, CharSequence untested) {
        Flow f = new Flow(parent.getContext(), Tokens.SPACE_2, Tokens.SPACE_2);
        tag(f, VERIFIED, verified);
        tag(f, WIP, wip);
        tag(f, UNTESTED, untested);
        testTag(f, "legend");
        add(parent, f);
        return f;
    }

    /** css flex-wrap: children left to right, wrapping, rows centred vertically. */
    static final class Flow extends ViewGroup {
        private final int hGap;
        private final int vGap;

        Flow(Context context, int hGapDp, int vGapDp) {
            super(context);
            hGap = dp(context, hGapDp);
            vGap = dp(context, vGapDp);
        }

        @Override
        protected void onMeasure(int widthSpec, int heightSpec) {
            int max = MeasureSpec.getSize(widthSpec) - getPaddingLeft() - getPaddingRight();
            boolean bounded = MeasureSpec.getMode(widthSpec) != MeasureSpec.UNSPECIFIED;
            int x = 0, y = 0, rowH = 0, used = 0;
            for (int i = 0; i < getChildCount(); i++) {
                View child = getChildAt(i);
                if (child.getVisibility() == GONE) continue;
                ViewGroup.LayoutParams lp = child.getLayoutParams();
                int ws = lp != null && lp.width > 0 ? MeasureSpec.makeMeasureSpec(lp.width, MeasureSpec.EXACTLY)
                        : MeasureSpec.makeMeasureSpec(bounded ? max : 0, bounded ? MeasureSpec.AT_MOST : MeasureSpec.UNSPECIFIED);
                int hs = lp != null && lp.height > 0 ? MeasureSpec.makeMeasureSpec(lp.height, MeasureSpec.EXACTLY)
                        : MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED);
                child.measure(ws, hs);
                int w = child.getMeasuredWidth();
                if (x > 0 && bounded && x + w > max) {
                    y += rowH + vGap;
                    x = 0;
                    rowH = 0;
                }
                x += w + hGap;
                used = Math.max(used, x - hGap);
                rowH = Math.max(rowH, child.getMeasuredHeight());
            }
            int width = bounded && MeasureSpec.getMode(widthSpec) == MeasureSpec.EXACTLY
                    ? MeasureSpec.getSize(widthSpec) : used + getPaddingLeft() + getPaddingRight();
            setMeasuredDimension(width, y + rowH + getPaddingTop() + getPaddingBottom());
        }

        @Override
        protected void onLayout(boolean changed, int l, int t, int r, int b) {
            int max = r - l - getPaddingLeft() - getPaddingRight();
            List<View> line = new ArrayList<>();
            int x = 0, y = getPaddingTop(), rowH = 0;
            for (int i = 0; i < getChildCount(); i++) {
                View child = getChildAt(i);
                if (child.getVisibility() == GONE) continue;
                int w = child.getMeasuredWidth();
                if (x > 0 && x + w > max) {
                    place(line, y, rowH);
                    y += rowH + vGap;
                    x = 0;
                    rowH = 0;
                    line.clear();
                }
                line.add(child);
                x += w + hGap;
                rowH = Math.max(rowH, child.getMeasuredHeight());
            }
            place(line, y, rowH);
        }

        private void place(List<View> line, int y, int rowH) {
            int x = getPaddingLeft();
            for (View child : line) {
                int top = y + (rowH - child.getMeasuredHeight()) / 2;
                child.layout(x, top, x + child.getMeasuredWidth(), top + child.getMeasuredHeight());
                x += child.getMeasuredWidth() + hGap;
            }
        }
    }

    // ---------- Cards ----------

    /** .card: surface, 1 dp border, radius 16, padding 16, 16 between blocks. */
    static LinearLayout card(ViewGroup parent) {
        Context c = parent.getContext();
        LinearLayout card = vbox(c, Tokens.SPACE_4);
        int pad = dp(c, Tokens.SPACE_4 + Tokens.STROKE_HAIRLINE); // css: the 1 dp border sits outside the padding
        card.setPadding(pad, pad, pad, pad);
        card.setBackground(shape(c, R.color.color_surface, R.color.color_border, Tokens.RADIUS_LG));
        testTag(card, "card");
        add(parent, card);
        return card;
    }

    /** A whole card that is tappable: pressed = surface-muted. */
    static void pressableCard(LinearLayout card, View.OnClickListener click) {
        Context c = card.getContext();
        card.setBackground(pressable(shape(c, R.color.color_surface, R.color.color_border, Tokens.RADIUS_LG),
                shape(c, R.color.color_surface_muted, R.color.color_border, Tokens.RADIUS_LG)));
        card.setClickable(true);
        card.setFocusable(true);
        card.setOnClickListener(click);
    }

    /** .card--flush: no padding, rows separated by 1 dp lines, clipped to the corners. */
    static LinearLayout flushCard(ViewGroup parent) {
        Context c = parent.getContext();
        LinearLayout card = new LinearLayout(c);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setDividerDrawable(hairline(c));
        card.setShowDividers(LinearLayout.SHOW_DIVIDER_MIDDLE);
        card.setBackground(shape(c, R.color.color_surface, R.color.color_border, Tokens.RADIUS_LG));
        int px = dp(c, Tokens.STROKE_HAIRLINE);
        card.setPadding(px, px, px, px);
        card.setClipToOutline(true);
        testTag(card, "card card--flush");
        add(parent, card);
        return card;
    }

    /** .card--tinted.card--flush: the 参与适配 entry card only; pressed = accent outline. */
    static LinearLayout tintedCard(ViewGroup parent, View.OnClickListener click) {
        LinearLayout card = flushCard(parent);
        Context c = card.getContext();
        card.setBackground(pressable(
                shape(c, R.color.color_accent_container, R.color.color_accent_container, Tokens.RADIUS_LG),
                shape(c, R.color.color_accent_container, R.color.color_accent, Tokens.RADIUS_LG)));
        card.setClickable(click != null);
        card.setFocusable(click != null);
        card.setOnClickListener(click);
        testTag(card, "card card--tinted card--flush");
        return card;
    }

    /** .card--status: the system-detail status block, 12 between head and body. */
    static LinearLayout statusCard(ViewGroup parent) {
        LinearLayout card = card(parent);
        setGap(card, Tokens.SPACE_3);
        return testTag(card, "card card--status");
    }

    /** .card--table: holds a lined info table, no vertical padding (rows bring 12). */
    static LinearLayout tableCard(ViewGroup parent) {
        LinearLayout card = card(parent);
        Context c = card.getContext();
        int side = dp(c, Tokens.SPACE_4 + Tokens.STROKE_HAIRLINE);
        int edge = dp(c, Tokens.STROKE_HAIRLINE);
        card.setPadding(side, edge, side, edge);
        return testTag(card, "card card--table");
    }

    /** .card__body: body text and a trailing more-link, 8 apart. */
    static LinearLayout cardBody(ViewGroup card) {
        LinearLayout body = vbox(card.getContext(), Tokens.SPACE_2);
        testTag(body, "card__body");
        add(card, body);
        return body;
    }

    /** .card__head: lead (tile or icon), title + tag on one wrapping line, status line, trail. */
    static final class CardHead {
        final LinearLayout view;
        final Label title;
        final Label status;
        final Flow titleLine;
        TextView tag;
        ImageView more;
        private final LinearLayout statusLine;
        private final View dot;

        private CardHead(LinearLayout view, Label title, Label status, Flow titleLine,
                LinearLayout statusLine, View dot) {
            this.view = view;
            this.title = title;
            this.status = status;
            this.titleLine = titleLine;
            this.statusLine = statusLine;
            this.dot = dot;
        }

        /** 运行中: the status line in accent 500 with a dot before it. */
        CardHead setRunning(boolean running) {
            status.weight(running ? W500 : W400).color(running ? R.color.color_accent : R.color.color_text_muted);
            dot.setVisibility(running ? View.VISIBLE : View.GONE);
            return this;
        }

        CardHead setStatus(CharSequence text) {
            status.setText(text);
            statusLine.setVisibility(text == null ? View.GONE : View.VISIBLE);
            return this;
        }

        /** The trailing 「⋮」, pulled 12 into the card's padding as css does. */
        ImageView addMore(CharSequence description, View.OnClickListener click) {
            more = iconButton(view, R.drawable.ic_more_vert, description, click);
            view.setClipChildren(false);
            if (view.getParent() instanceof ViewGroup) {
                ViewGroup card = (ViewGroup) view.getParent();
                card.setClipChildren(false);
                card.setClipToPadding(false); // the button reaches into the card's padding
            }
            LinearLayout.LayoutParams p = (LinearLayout.LayoutParams) more.getLayoutParams();
            p.rightMargin = -dp(view.getContext(), Tokens.SPACE_3);
            more.setLayoutParams(p);
            return more;
        }

        /** A trailing view (the device card's tag), after the titles. */
        CardHead addTrail(View trail) {
            view.addView(trail, wrap());
            return this;
        }
    }

    static CardHead cardHead(ViewGroup card, View lead, CharSequence title, int tier, CharSequence tagLabel,
            CharSequence status) {
        Context c = card.getContext();
        LinearLayout head = hbox(c, Tokens.SPACE_3);
        if (lead != null) head.addView(lead, lead.getLayoutParams() != null
                ? new LinearLayout.LayoutParams(lead.getLayoutParams()) : wrap());
        LinearLayout titles = vbox(c, Tokens.SPACE_1);
        Flow line = new Flow(c, Tokens.SPACE_2, Tokens.SPACE_1);
        Label t = label(c, title, LG, W500, R.color.color_text);
        testTag(t, "card__title");
        line.addView(t);
        titles.addView(line, wide());
        TextView tag = null;
        if (tagLabel != null) tag = tag(line, tier, tagLabel);
        LinearLayout statusLine = hbox(c, Tokens.SPACE_2);
        View dot = new View(c);
        GradientDrawable dotShape = new GradientDrawable();
        dotShape.setShape(GradientDrawable.OVAL);
        dotShape.setColor(color(c, R.color.color_accent));
        dot.setBackground(dotShape);
        dot.setVisibility(View.GONE);
        statusLine.addView(dot, sized(c, Tokens.SPACE_2, Tokens.SPACE_2));
        // DESIGN.md §3: numbers are tabular (运行中 · 已运行 12 分钟 ticks)
        Label s = label(c, status == null ? "" : status, XS, W400, R.color.color_text_muted).num();
        testTag(s, "card__status");
        statusLine.addView(s, fill());
        statusLine.setVisibility(status == null ? View.GONE : View.VISIBLE);
        titles.addView(statusLine, wide());
        head.addView(titles, fill());
        testTag(head, "card__head");
        if (card instanceof LinearLayout) card.addView(head, wide()); else card.addView(head);
        CardHead h = new CardHead(head, t, s, line, statusLine, dot);
        h.tag = tag;
        return h;
    }

    /** .callout: the in-card 参与适配 invitation (accent container, radius 16, 12 / 16). */
    static LinearLayout callout(ViewGroup parent, CharSequence title, CharSequence body) {
        Context c = parent.getContext();
        LinearLayout box = vbox(c, Tokens.SPACE_1);
        box.setPadding(dp(c, Tokens.SPACE_4), dp(c, Tokens.SPACE_3), dp(c, Tokens.SPACE_4), dp(c, Tokens.SPACE_3));
        box.setBackground(shape(c, R.color.color_accent_container, R.color.color_accent_container, Tokens.RADIUS_LG));
        box.addView(testTag(label(c, title, SM, W700, R.color.color_accent_strong), "callout__title"), wide());
        box.addView(label(c, body, SM, W400, R.color.color_text), wide());
        testTag(box, "callout");
        add(parent, box);
        return box;
    }

    /** .link--more: accent sm/500 text + a 20 chevron; a 48 tap target that does not grow the card. */
    static LinearLayout moreLink(ViewGroup parent, CharSequence text, View.OnClickListener click) {
        Context c = parent.getContext();
        LinearLayout link = hbox(c, Tokens.SPACE_1);
        link.setMinimumHeight(dp(c, Tokens.SIZE_TOUCH));
        Label t = label(c, text, SM, W500, R.color.color_accent);
        link.addView(t, wrap());
        link.addView(icon(c, R.drawable.ic_chevron_right, Tokens.SIZE_ICON_SM, R.color.color_accent),
                sized(c, Tokens.SIZE_ICON_SM, Tokens.SIZE_ICON_SM));
        link.setClickable(true);
        link.setFocusable(true);
        link.setOnClickListener(click);
        testTag(link, "link--more");
        LinearLayout.LayoutParams p = wrap();
        int pull = -dp(c, Tokens.SPACE_3);
        p.topMargin = pull;
        p.bottomMargin = pull;
        parent.addView(link, p);
        return link;
    }

    // ---------- Buttons ----------

    private static int buttonText(int kind) {
        switch (kind) {
            case BTN_PRIMARY: return R.color.color_text_on_accent;
            case BTN_DANGER: case BTN_TEXT_DANGER: case BTN_DANGER_TONAL: return R.color.color_danger;
            case BTN_TONAL: return R.color.color_accent_strong;
            default: return R.color.color_accent;
        }
    }

    /** The pill (or 16-radius tonal) background of a button kind, with its pressed state. */
    private static Drawable buttonBackground(Context c, int kind, int heightDp) {
        int r = kind == BTN_TONAL || kind == BTN_DANGER_TONAL ? Tokens.RADIUS_LG : heightDp / 2;
        switch (kind) {
            case BTN_PRIMARY:
                return pressable(shape(c, R.color.color_accent, R.color.color_accent, r),
                        shape(c, R.color.color_accent_strong, R.color.color_accent_strong, r));
            case BTN_SECONDARY:
                return pressable(shape(c, R.color.color_surface, R.color.color_border_strong, r),
                        shape(c, R.color.color_accent_container, R.color.color_border_strong, r));
            case BTN_DANGER:
                return pressable(shape(c, R.color.color_surface, R.color.color_border_strong, r),
                        shape(c, R.color.color_danger_container, R.color.color_border_strong, r));
            case BTN_TEXT:
                return pressable(new ColorDrawable(0), shape(c, R.color.color_accent_container, 0, r));
            case BTN_TEXT_DANGER:
                return pressable(new ColorDrawable(0), shape(c, R.color.color_danger_container, 0, r));
            case BTN_TONAL:
                return pressable(shape(c, R.color.color_accent_container, R.color.color_accent_container, r),
                        shape(c, R.color.color_accent_container, R.color.color_accent, r));
            case BTN_DANGER_TONAL:
                return pressable(shape(c, R.color.color_danger_container, R.color.color_danger_container, r),
                        shape(c, R.color.color_danger_container, R.color.color_danger, r));
            default:
                throw new IllegalArgumentException("button kind " + kind);
        }
    }

    private static final String[] BUTTON_CLASS = {"btn--primary", "btn--secondary", "btn--danger",
        "btn--text", "btn--text-danger", "btn--tonal", "btn--danger-tonal"};

    /** .btn: 48 high, md/500, padding 20 (text kinds 12); one primary per screen. */
    static Label button(ViewGroup parent, int kind, CharSequence text, View.OnClickListener click) {
        Context c = parent.getContext();
        Label b = label(c, text, MD, W500, buttonText(kind));
        b.setGravity(Gravity.CENTER);
        b.setMaxLines(1); // not setSingleLine: that scrolls horizontally and moves the layout off the view
        b.setEllipsize(android.text.TextUtils.TruncateAt.END);
        b.setMinHeight(dp(c, Tokens.SIZE_TOUCH));
        b.setMinWidth(dp(c, Tokens.SIZE_TOUCH));
        int pad = dp(c, (kind == BTN_TEXT || kind == BTN_TEXT_DANGER ? Tokens.SPACE_3 : Tokens.SPACE_5)
                + Tokens.STROKE_HAIRLINE); // css: padding plus the 1 dp border
        b.setPadding(pad, 0, pad, 0);
        b.setBackground(buttonBackground(c, kind, Tokens.SIZE_TOUCH));
        b.setClickable(true);
        b.setFocusable(true);
        b.setOnClickListener(click);
        testTag(b, BUTTON_CLASS[kind]);
        if (parent != null) {
            LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT, dp(c, Tokens.SIZE_TOUCH));
            parent.addView(b, p);
        }
        return b;
    }

    /**
     * A 20 icon before the label, 8 apart (.btn > .icon--sm); icon and label are centred together,
     * as one inline run (a compound drawable would sit at the button's edge instead). Call it again
     * after changing the label's text.
     */
    static Label withIcon(Label button, int iconRes) {
        Context c = button.getContext();
        Drawable d = c.getDrawable(iconRes).mutate();
        d.setTint(button.getCurrentTextColor());
        int s = dp(c, Tokens.SIZE_ICON_SM);
        int gap = dp(c, Tokens.SPACE_2);
        InsetDrawable spaced = new InsetDrawable(d, 0, 0, gap, 0);
        spaced.setBounds(0, 0, s + gap, s);
        String text = button.getText().toString();
        while (text.startsWith(ICON_MARK)) text = text.substring(1);
        SpannableStringBuilder run = new SpannableStringBuilder(ICON_MARK).append(text);
        run.setSpan(new ImageSpan(spaced, ImageSpan.ALIGN_CENTER), 0, 1, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        button.setText(run);
        return button;
    }

    /** The placeholder character an inline icon (withIcon) stands on; UiTreeDump skips it. */
    static final String ICON_MARK = "\uFFFC";

    /** .btn--block: full width. */
    static Label block(Label button) {
        ViewGroup.LayoutParams p = button.getLayoutParams();
        if (p != null) {
            p.width = ViewGroup.LayoutParams.MATCH_PARENT;
            button.setLayoutParams(p);
        }
        return testTag(button, button.getTag(R.id.ui_test_tag) + " btn--block");
    }

    /** .btn--lg: 56 high, tonal kinds only (the guest panel). */
    static Label large(Label button, int kind) {
        Context c = button.getContext();
        button.setMinHeight(dp(c, Tokens.SIZE_CONTROL_LG));
        button.setBackground(buttonBackground(c, kind, Tokens.SIZE_CONTROL_LG));
        ViewGroup.LayoutParams p = button.getLayoutParams();
        if (p != null) {
            p.height = dp(c, Tokens.SIZE_CONTROL_LG);
            button.setLayoutParams(p);
        }
        return testTag(button, BUTTON_CLASS[kind] + " btn--lg");
    }

    /** .btn--compact: list-row trail buttons, 36 visible inside a 48 tap target, sm/500. */
    static Label compactButton(ViewGroup parent, int kind, CharSequence text, View.OnClickListener click) {
        Context c = parent.getContext();
        Label b = label(c, text, SM, W500, buttonText(kind));
        b.setGravity(Gravity.CENTER);
        b.setMaxLines(1); // not setSingleLine: that scrolls horizontally and moves the layout off the view
        b.setEllipsize(android.text.TextUtils.TruncateAt.END);
        b.setMinHeight(dp(c, Tokens.SIZE_TOUCH));
        b.setMinWidth(dp(c, Tokens.SIZE_TOUCH + Tokens.SPACE_6));
        int inset = dp(c, (Tokens.SIZE_TOUCH - Tokens.SIZE_CONTROL_COMPACT) / 2f);
        b.setBackground(new InsetDrawable(buttonBackground(c, kind, Tokens.SIZE_CONTROL_COMPACT), 0, inset, 0, inset));
        // After the background: an InsetDrawable's insets replace the view's padding when it is set.
        int pad = dp(c, Tokens.SPACE_4 + Tokens.STROKE_HAIRLINE);
        b.setPadding(pad, 0, pad, 0);
        b.setClickable(true);
        b.setFocusable(true);
        b.setOnClickListener(click);
        testTag(b, BUTTON_CLASS[kind] + " btn--compact");
        parent.addView(b, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, dp(c, Tokens.SIZE_TOUCH)));
        return b;
    }

    /** .btn-row: two equal-width buttons, 12 apart, padding 12 inside each. */
    static LinearLayout buttonRow(ViewGroup parent) {
        Context c = parent.getContext();
        LinearLayout row = hbox(c, Tokens.SPACE_3);
        // Keep gap even in physical pixels so two weight=1 buttons split even widths identically
        // across densities (e.g. 1080 px at 440 dpi on Pixel 5: 33 -> 32 px gives 469 == 469).
        int gapPx = dp(c, Tokens.SPACE_3);
        if ((gapPx & 1) != 0) {
            GradientDrawable d = new GradientDrawable();
            d.setColor(0);
            d.setSize(gapPx - 1, gapPx - 1);
            row.setDividerDrawable(d);
        }
        testTag(row, "btn-row");
        add(parent, row);
        return row;
    }

    /** Adds a button to a {@link #buttonRow}, taking an equal share of the width. */
    static Label rowButton(LinearLayout row, int kind, CharSequence text, View.OnClickListener click) {
        Label b = button(row, kind, text, click);
        Context c = row.getContext();
        int pad = dp(c, Tokens.SPACE_3 + Tokens.STROKE_HAIRLINE);
        b.setPadding(pad, 0, pad, 0);
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0, dp(c, Tokens.SIZE_TOUCH), 1f);
        b.setLayoutParams(p);
        return b;
    }

    // ---------- Tag, tile ----------

    private static int tierText(int tier) {
        switch (tier) {
            case VERIFIED: return R.color.color_verified;
            case WIP: return R.color.color_wip;
            case DANGER: return R.color.color_danger;
            case INFO: return R.color.color_accent_strong;
            default: return R.color.color_untested;
        }
    }

    private static int tierContainer(int tier) {
        switch (tier) {
            case VERIFIED: return R.color.color_verified_container;
            case WIP: return R.color.color_wip_container;
            case DANGER: return R.color.color_danger_container;
            case INFO: return R.color.color_accent_container;
            default: return R.color.color_untested_container;
        }
    }

    private static final String[] TIER_CLASS = {"verified", "wip", "untested", "danger", "info"};

    /** .tag: always text (状态从不只靠颜色), xs/500, 20 high, radius 8. */
    static Label tag(ViewGroup parent, int tier, CharSequence text) {
        Context c = parent.getContext();
        Label t = label(c, text, XS, W500, tierText(tier)).lineHeight(Tokens.SIZE_TAG);
        t.setGravity(Gravity.CENTER_VERTICAL);
        t.setMaxLines(1); // not setSingleLine: that scrolls horizontally and moves the layout off the view
        t.setEllipsize(android.text.TextUtils.TruncateAt.END);
        int pad = dp(c, Tokens.SPACE_2);
        t.setPadding(pad, 0, pad, 0);
        t.setBackground(shape(c, tierContainer(tier), 0, Tokens.RADIUS_SM));
        testTag(t, "tag tag--" + TIER_CLASS[tier]);
        ViewGroup.LayoutParams p = parent instanceof LinearLayout
                ? new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, dp(c, Tokens.SIZE_TAG))
                : new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(c, Tokens.SIZE_TAG));
        t.setHeight(dp(c, Tokens.SIZE_TAG));
        parent.addView(t, p);
        return t;
    }

    /** .tile: the version's short name (14, 12L) in the tier's colours; 40 / 48 / 72. */
    static Label tile(ViewGroup parent, int tier, CharSequence shortName, int size) {
        Context c = parent == null ? null : parent.getContext();
        return tile(c, parent, tier, shortName, size);
    }

    static Label tile(Context c, ViewGroup parent, int tier, CharSequence shortName, int size) {
        int side = size == TILE_SM ? Tokens.SIZE_TILE_SM : size == TILE_LG ? Tokens.SIZE_TILE_LG : Tokens.SIZE_TILE_MD;
        int text = size == TILE_SM ? MD : size == TILE_LG ? XL : LG;
        int radius = size == TILE_LG ? Tokens.RADIUS_LG : Tokens.RADIUS_MD;
        Label t = label(c, shortName, text, W700, tierText(tier));
        t.setGravity(Gravity.CENTER);
        t.setMaxLines(1); // not setSingleLine: that scrolls horizontally and moves the layout off the view
        t.setEllipsize(android.text.TextUtils.TruncateAt.END);
        t.setBackground(shape(c, tierContainer(tier), 0, radius));
        t.setLayoutParams(sized(c, side, side));
        testTag(t, "tile tile--" + (size == TILE_SM ? "sm" : size == TILE_LG ? "lg" : "md"));
        if (parent != null) parent.addView(t, sized(c, side, side));
        return t;
    }

    // ---------- Progress ----------

    /** .progress: 8 high, pill track in accent-container, the bar keeps its round ends. */
    static ProgressBar progress(ViewGroup parent) {
        Context c = parent.getContext();
        ProgressBar bar = new ProgressBar(c, null, android.R.attr.progressBarStyleHorizontal);
        bar.setIndeterminate(false);
        bar.setMax(1000);
        int r = Tokens.SIZE_PROGRESS / 2;
        GradientDrawable track = shape(c, R.color.color_surface, 0, r);
        GradientDrawable fill = shape(c, R.color.color_surface, 0, r);
        ScaleDrawable scaled = new ScaleDrawable(fill, Gravity.START, 1f, -1f);
        LayerDrawable layers = new LayerDrawable(new Drawable[] {track, scaled});
        layers.setId(0, android.R.id.background);
        layers.setId(1, android.R.id.progress);
        bar.setProgressDrawable(layers);
        bar.setProgressBackgroundTintList(ColorStateList.valueOf(color(c, R.color.color_accent_container)));
        setProgressState(bar, PROGRESS_ACTIVE);
        testTag(bar, "progress");
        parent.addView(bar, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,
                dp(c, Tokens.SIZE_PROGRESS)));
        return bar;
    }

    /** Running = accent, paused = text-muted, done = verified. */
    static void setProgressState(ProgressBar bar, int state) {
        int res = state == PROGRESS_PAUSED ? R.color.color_text_muted
                : state == PROGRESS_DONE ? R.color.color_verified : R.color.color_accent;
        bar.setProgressTintList(ColorStateList.valueOf(color(bar.getContext(), res)));
    }

    /** 0..1 as the bar's level; widths change without animation (DESIGN.md §4). */
    static void setProgress(ProgressBar bar, double fraction) {
        bar.setProgress((int) Math.round(Math.max(0, Math.min(1, fraction)) * bar.getMax()), false);
    }

    /** .progress-block: percent xl/500 + phase sm muted, the bar, then the detail line. */
    static final class ProgressBlock {
        final LinearLayout view;
        final Label percent;
        final Label phase;
        final ProgressBar bar;
        final Label detail;

        ProgressBlock(LinearLayout view, Label percent, Label phase, ProgressBar bar, Label detail) {
            this.view = view;
            this.percent = percent;
            this.phase = phase;
            this.bar = bar;
            this.detail = detail;
        }
    }

    static ProgressBlock progressBlock(ViewGroup parent) {
        Context c = parent.getContext();
        LinearLayout block = vbox(c, Tokens.SPACE_2);
        LinearLayout head = hbox(c, Tokens.SPACE_2);
        head.setGravity(Gravity.BOTTOM);
        head.setBaselineAligned(true);
        Label pct = label(c, "", XL, W500, R.color.color_text).num();
        testTag(pct, "progress-block__pct");
        head.addView(pct, wrap());
        Label phase = label(c, "", SM, W400, R.color.color_text_muted);
        testTag(phase, "progress-block__phase");
        head.addView(phase, fill());
        block.addView(head, wide());
        ProgressBar bar = progress(block);
        Label detail = label(c, "", XS, W400, R.color.color_text_muted).num();
        testTag(detail, "progress-block__detail");
        block.addView(detail, wide());
        testTag(block, "progress-block");
        add(parent, block);
        return new ProgressBlock(block, pct, phase, bar, detail);
    }

    /** .steps3: download / verify / unpack; done = accent bar + tick, current = accent bar + bold. */
    static final class Steps3 {
        final LinearLayout view;
        private final View[] bars;
        private final Label[] labels;
        private final ImageView[] ticks;

        Steps3(LinearLayout view, View[] bars, Label[] labels, ImageView[] ticks) {
            this.view = view;
            this.bars = bars;
            this.labels = labels;
            this.ticks = ticks;
        }

        /** {@code current} is the running step; {@code labels.length} = all done. */
        void setStep(int current) {
            Context c = view.getContext();
            for (int i = 0; i < bars.length; i++) {
                boolean done = i < current;
                boolean now = i == current;
                bars[i].setBackground(shape(c, done || now ? R.color.color_accent : R.color.color_border, 0,
                        Tokens.SIZE_STEP_BAR / 2));
                labels[i].weight(now ? W700 : W400).color(now ? R.color.color_text : R.color.color_text_muted);
                ticks[i].setVisibility(done ? View.VISIBLE : View.GONE);
            }
        }
    }

    static Steps3 steps3(ViewGroup parent, CharSequence[] labels) {
        Context c = parent.getContext();
        LinearLayout row = hbox(c, Tokens.SPACE_2);
        row.setGravity(Gravity.TOP);
        View[] bars = new View[labels.length];
        Label[] texts = new Label[labels.length];
        ImageView[] ticks = new ImageView[labels.length];
        for (int i = 0; i < labels.length; i++) {
            LinearLayout item = vbox(c, Tokens.SPACE_2);
            bars[i] = new View(c);
            item.addView(bars[i], new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,
                    dp(c, Tokens.SIZE_STEP_BAR)));
            LinearLayout line = hbox(c, Tokens.SPACE_1);
            texts[i] = label(c, labels[i], XS, W400, R.color.color_text_muted);
            testTag(texts[i], "steps3__label");
            line.addView(texts[i], wrap());
            ticks[i] = icon(c, R.drawable.ic_check_strong, Tokens.SPACE_4, R.color.color_text_muted);
            line.addView(ticks[i], sized(c, Tokens.SPACE_4, Tokens.SPACE_4));
            item.addView(line, wide());
            testTag(item, "steps3__item");
            row.addView(item, fill());
        }
        testTag(row, "steps3");
        add(parent, row);
        Steps3 s = new Steps3(row, bars, texts, ticks);
        s.setStep(0);
        return s;
    }

    /** .stages: the boot page's four steps; done / current / stalled (amber) / not yet. */
    static final class BootStages {
        final LinearLayout view;
        private final FrameLayout[] dots;
        private final Label[] labels;
        private final Label[] notes;
        private final CharSequence[] defaultNotes;
        private int current;
        private int stalled = -1;

        BootStages(LinearLayout view, FrameLayout[] dots, Label[] labels, Label[] notes, CharSequence[] defaultNotes) {
            this.view = view;
            this.dots = dots;
            this.labels = labels;
            this.notes = notes;
            this.defaultNotes = defaultNotes;
        }

        void setStage(int current) {
            this.current = current;
            this.stalled = -1;
            render();
        }

        /** The current stage made no progress in time: amber ring, dot and note (500). */
        void setStalled(int index, CharSequence note) {
            this.current = index;
            this.stalled = index;
            notes[index].setText(note);
            render();
        }

        private void render() {
            Context c = view.getContext();
            for (int i = 0; i < dots.length; i++) {
                boolean done = i < current;
                boolean now = i == current && stalled != i;
                boolean stuck = i == stalled;
                GradientDrawable ring = new GradientDrawable();
                ring.setShape(GradientDrawable.OVAL);
                ring.setColor(color(c, done ? R.color.color_accent : R.color.color_surface));
                ring.setStroke(dp(c, Tokens.STROKE_STRONG), color(c, done || now ? R.color.color_accent
                        : stuck ? R.color.color_wip : R.color.color_border_strong));
                dots[i].setBackground(ring);
                dots[i].getChildAt(0).setVisibility(done ? View.VISIBLE : View.GONE);
                View centre = dots[i].getChildAt(1);
                centre.setVisibility(now || stuck ? View.VISIBLE : View.GONE);
                ((GradientDrawable) centre.getBackground()).setColor(color(c, stuck ? R.color.color_wip : R.color.color_accent));
                labels[i].weight(now || stuck ? W700 : W400)
                        .color(done || now || stuck ? R.color.color_text : R.color.color_text_muted);
                if (!stuck) notes[i].setText(defaultNotes[i]);
                notes[i].weight(stuck ? W500 : W400).color(stuck ? R.color.color_wip : R.color.color_text_muted);
            }
        }
    }

    static BootStages bootStages(ViewGroup parent, CharSequence[] labels, CharSequence[] notes) {
        Context c = parent.getContext();
        LinearLayout list = vbox(c, 0);
        FrameLayout[] dots = new FrameLayout[labels.length];
        Label[] texts = new Label[labels.length];
        Label[] lines = new Label[labels.length];
        for (int i = 0; i < labels.length; i++) {
            LinearLayout stage = hbox(c, Tokens.SPACE_3);
            stage.setMinimumHeight(dp(c, Tokens.SIZE_TOUCH));
            stage.setPadding(0, dp(c, Tokens.SPACE_1), 0, dp(c, Tokens.SPACE_1));
            dots[i] = new FrameLayout(c);
            ImageView tick = icon(c, R.drawable.ic_check_strong, Tokens.SPACE_4, R.color.color_text_on_accent);
            dots[i].addView(tick, new FrameLayout.LayoutParams(dp(c, Tokens.SPACE_4), dp(c, Tokens.SPACE_4), Gravity.CENTER));
            View centre = new View(c);
            GradientDrawable dot = new GradientDrawable();
            dot.setShape(GradientDrawable.OVAL);
            centre.setBackground(dot);
            dots[i].addView(centre, new FrameLayout.LayoutParams(dp(c, Tokens.SPACE_2), dp(c, Tokens.SPACE_2), Gravity.CENTER));
            stage.addView(dots[i], sized(c, Tokens.SIZE_STAGE_DOT, Tokens.SIZE_STAGE_DOT));
            LinearLayout body = vbox(c, 0);
            texts[i] = label(c, labels[i], MD, W400, R.color.color_text_muted);
            testTag(texts[i], "stage__label");
            body.addView(texts[i], wide());
            lines[i] = label(c, notes[i], XS, W400, R.color.color_text_muted).num();
            testTag(lines[i], "stage__note");
            body.addView(lines[i], wide());
            stage.addView(body, fill());
            testTag(stage, "stage");
            list.addView(stage, wide());
        }
        testTag(list, "stages");
        add(parent, list);
        BootStages s = new BootStages(list, dots, texts, lines, notes.clone());
        s.setStage(0);
        return s;
    }

    /** .log / .log--boot: mono xs on the code background; {@code lines} > 0 fixes the height. */
    static Label bootLog(ViewGroup parent, int lines) {
        Context c = parent.getContext();
        Label log = label(c, "", XS, W400, R.color.color_code_text).mono();
        int pad = dp(c, Tokens.SPACE_3);
        log.setPadding(pad, pad, pad, pad);
        log.setBackground(shape(c, R.color.color_code_bg, 0, Tokens.RADIUS_SM));
        if (lines > 0) {
            log.setGravity(Gravity.BOTTOM);
            log.setHeight(Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP,
                    Tokens.LINE_HEIGHT_XS * lines, c.getResources().getDisplayMetrics())) + 2 * pad);
        }
        testTag(log, lines > 0 ? "log log--boot" : "log");
        add(parent, log);
        return log;
    }

    // ---------- Lists ----------

    /** One .list-row: lead, a body (title line with tag, summary, optional cta), trail. */
    static final class ListRow {
        final LinearLayout view;
        final LinearLayout lead;
        final Label title;
        final Label summary;
        final LinearLayout trail;
        TextView tag;
        Label cta;

        ListRow(LinearLayout view, LinearLayout lead, Label title, Label summary, LinearLayout trail) {
            this.view = view;
            this.lead = lead;
            this.title = title;
            this.summary = summary;
            this.trail = trail;
        }

        /** .list-row__cta: an xs/500 accent line right under the summary. */
        Label addCta(CharSequence text) {
            Context c = view.getContext();
            LinearLayout body = (LinearLayout) title.getParent().getParent();
            cta = label(c, text, XS, W500, R.color.color_accent);
            LinearLayout.LayoutParams p = wide();
            p.topMargin = -dp(c, Tokens.SPACE_1);
            body.addView(cta, p);
            return testTag(cta, "list-row__cta");
        }

        /** .list-row__state: 「已下载」「下载中」 as the trail, sm muted, 16 each side. */
        Label setState(CharSequence text) {
            Context c = view.getContext();
            trail.removeAllViews();
            Label s = label(c, text, SM, W400, R.color.color_text_muted);
            int pad = dp(c, Tokens.SPACE_4);
            s.setPadding(pad, 0, pad, 0);
            trail.addView(s, wrap());
            return testTag(s, "list-row__state");
        }

        /** A chevron trail (action rows, links), 20 and 16 from the edge. */
        ImageView setChevron(int iconRes) {
            Context c = view.getContext();
            trail.removeAllViews();
            return icon(trail, iconRes, Tokens.SIZE_ICON_SM, R.color.color_text_muted);
        }
    }

    /**
     * A row in a flush card. {@code lead} may be a tile or an icon (null = none); {@code tagTier}
     * &lt; 0 = no tag; {@code click} null = not tappable. The trail is left empty for the caller
     * (a compact button, a state, a switch, a chevron).
     */
    static ListRow listRow(ViewGroup list, int variant, View lead, CharSequence title, int tagTier,
            CharSequence tagLabel, CharSequence summary, View.OnClickListener click) {
        Context c = list.getContext();
        LinearLayout row = hbox(c, Tokens.SPACE_3);
        boolean action = variant == ROW_ACTION;
        row.setMinimumHeight(dp(c, action ? Tokens.SIZE_TOUCH : Tokens.SIZE_TOUCH + Tokens.SPACE_4));
        row.setPadding(dp(c, Tokens.SPACE_4), dp(c, Tokens.SPACE_2),
                dp(c, action ? Tokens.SPACE_4 : Tokens.SPACE_2), dp(c, Tokens.SPACE_2));
        int muted = variant == ROW_DANGER ? R.color.color_danger : R.color.color_text_muted;
        LinearLayout leadBox = hbox(c, 0);
        if (lead != null) {
            if (lead instanceof ImageView) ((ImageView) lead).setImageTintList(ColorStateList.valueOf(color(c, muted)));
            leadBox.addView(lead, lead.getLayoutParams() != null ? new LinearLayout.LayoutParams(lead.getLayoutParams()) : wrap());
            row.addView(leadBox, wrap());
        }
        LinearLayout body = vbox(c, Tokens.SPACE_1);
        Flow line = new Flow(c, Tokens.SPACE_2, Tokens.SPACE_1);
        int titleColor = variant == ROW_DANGER ? R.color.color_danger : action ? R.color.color_accent : R.color.color_text;
        Label t = label(c, title, action ? SM : MD, variant == ROW_PLAIN || variant == ROW_DANGER ? W400 : W500, titleColor);
        testTag(t, "list-row__title");
        line.addView(t);
        body.addView(line, wide());
        TextView tag = tagTier >= 0 && tagLabel != null ? tag(line, tagTier, tagLabel) : null;
        Label s = label(c, summary == null ? "" : summary, XS, W400, muted).num(); // sizes: tabular (DESIGN.md §3)
        testTag(s, "list-row__summary");
        s.setVisibility(summary == null ? View.GONE : View.VISIBLE);
        body.addView(s, wide());
        row.addView(body, fill());
        LinearLayout trail = hbox(c, 0);
        row.addView(trail, wrap());
        Drawable normal = new ColorDrawable(0);
        row.setBackground(pressable(normal, new ColorDrawable(color(c, R.color.color_surface_muted))));
        if (click != null) {
            row.setClickable(true);
            row.setFocusable(true);
            row.setOnClickListener(click);
        }
        testTag(row, variant == ROW_PLAIN ? "list-row list-row--plain" : variant == ROW_DANGER
                ? "list-row list-row--danger" : action ? "list-row list-row--action" : "list-row");
        list.addView(row, wide());
        ListRow r = new ListRow(row, leadBox, t, s, trail);
        r.tag = tag;
        return r;
    }

    /** .list-note: a note row at the top of a list (why 下载 is greyed out). */
    static LinearLayout listNote(ViewGroup list, CharSequence text) {
        Context c = list.getContext();
        LinearLayout note = new LinearLayout(c);
        note.setOrientation(LinearLayout.HORIZONTAL);
        setGap(note, Tokens.SPACE_3);
        note.setPadding(dp(c, Tokens.SPACE_4), dp(c, Tokens.SPACE_3), dp(c, Tokens.SPACE_4), dp(c, Tokens.SPACE_3));
        note.setBackgroundColor(color(c, R.color.color_surface_muted));
        ImageView i = icon(c, R.drawable.ic_info, Tokens.SPACE_4, R.color.color_text_muted);
        LinearLayout.LayoutParams ip = sized(c, Tokens.SPACE_4, Tokens.SPACE_4);
        ip.topMargin = dp(c, Tokens.SPACE_1);
        note.addView(i, ip);
        note.addView(label(c, text, XS, W400, R.color.color_text), fill());
        testTag(note, "list-note");
        list.addView(note, wide());
        return note;
    }

    /**
     * .switch on its own (components.css): the platform Switch drawn with the tokens; switchRow puts
     * one at a row's end. Track 52 × 32 with a 2 dp outline: off = surface-muted with a text-muted
     * outline and a 16 text-muted dot 16 from the left; on = accent with a 24 on-accent dot 16 from
     * the right. The platform's own tinted track was surface-muted on a surface card: next to
     * invisible.
     */
    static Switch switchView(Context c, boolean checked) {
        Switch sw = new Switch(c);
        sw.setThumbDrawable(new SwitchPart(c, true));
        sw.setTrackDrawable(new SwitchPart(c, false));
        sw.setThumbTintList(null);
        sw.setTrackTintList(null);
        sw.setShowText(false);
        sw.setSwitchMinWidth(dp(c, SwitchPart.TRACK_W));
        sw.setChecked(checked);
        testTag(sw, "switch");
        return sw;
    }

    /** The switch's track (thumb false) or its dot (thumb true), by the checked state. */
    static final class SwitchPart extends Drawable {
        static final int TRACK_W = Tokens.SIZE_TOUCH + Tokens.SPACE_1;   // 52
        static final int TRACK_H = Tokens.SPACE_8;                        // 32
        /** The dot's centre sits 16 from the track's end; the thumb slot is half the track. */
        private static final int DOT_OFF = Tokens.SPACE_4, DOT_ON = Tokens.SPACE_6;

        private final boolean thumb;
        private final Context c;
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final android.graphics.RectF rect = new android.graphics.RectF();
        private boolean checked;

        SwitchPart(Context c, boolean thumb) {
            this.c = c;
            this.thumb = thumb;
        }

        @Override public int getIntrinsicWidth() {
            return dp(c, thumb ? TRACK_W / 2f : TRACK_W);
        }

        @Override public int getIntrinsicHeight() {
            return dp(c, TRACK_H);
        }

        @Override public boolean isStateful() {
            return true;
        }

        @Override protected boolean onStateChange(int[] state) {
            boolean now = false;
            for (int s : state) if (s == android.R.attr.state_checked) now = true;
            if (now == checked) return false;
            checked = now;
            invalidateSelf();
            return true;
        }

        @Override public void draw(android.graphics.Canvas canvas) {
            android.graphics.Rect b = getBounds();
            if (thumb) {
                // The slot is TRACK_W / 2 wide: its centre is 13 from the end, the dot's 16.
                float shift = dp(c, Tokens.SPACE_8 / 2f - TRACK_W / 4f);
                float cx = b.exactCenterX() + (checked ? -shift : shift);
                float r = dp(c, (checked ? DOT_ON : DOT_OFF) / 2f);
                paint.setStyle(Paint.Style.FILL);
                paint.setColor(color(c, checked ? R.color.color_text_on_accent : R.color.color_text_muted));
                canvas.drawCircle(cx, b.exactCenterY(), r, paint);
                return;
            }
            float stroke = dp(c, Tokens.STROKE_STRONG);
            float h = dp(c, TRACK_H);
            float top = b.exactCenterY() - h / 2f;
            rect.set(b.left + stroke / 2f, top + stroke / 2f, b.right - stroke / 2f, top + h - stroke / 2f);
            float radius = rect.height() / 2f;
            paint.setStyle(Paint.Style.FILL);
            paint.setColor(color(c, checked ? R.color.color_accent : R.color.color_surface_muted));
            canvas.drawRoundRect(rect, radius, radius, paint);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(stroke);
            paint.setColor(color(c, checked ? R.color.color_accent : R.color.color_text_muted));
            canvas.drawRoundRect(rect, radius, radius, paint);
        }

        @Override public void setAlpha(int alpha) {
            paint.setAlpha(alpha);
        }

        @Override public void setColorFilter(android.graphics.ColorFilter filter) {
            paint.setColorFilter(filter);
        }

        @Override public int getOpacity() {
            return android.graphics.PixelFormat.TRANSLUCENT;
        }
    }

    static ListRow switchRow(ViewGroup list, View lead, CharSequence title, CharSequence summary, boolean checked,
            android.widget.CompoundButton.OnCheckedChangeListener onChange) {
        Context c = list.getContext();
        final Switch sw = switchView(c, checked);
        ListRow row = listRow(list, ROW_PLAIN, lead, title, -1, null, summary, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                sw.toggle();
            }
        });
        sw.setOnCheckedChangeListener(onChange);
        sw.setTag("switch");
        LinearLayout.LayoutParams p = wrap();
        p.leftMargin = dp(c, Tokens.SPACE_2);
        p.rightMargin = dp(c, Tokens.SPACE_2);
        row.trail.addView(sw, p);
        return row;
    }

    // ---------- Tables, metrics ----------

    /** .info-table: dt 96 muted, dd text; --inset (sheets, details) or --lined (in a table card). */
    static final class InfoTable {
        final LinearLayout view;
        private final boolean inset;
        private boolean plain;
        private int size = SM;

        InfoTable(LinearLayout view, boolean inset) {
            this.view = view;
            this.inset = inset;
        }

        /** xs rows with 4 between (inside .details). */
        InfoTable small() {
            size = XS;
            plain = true;
            view.setBackground(null);
            view.setPadding(0, 0, 0, 0);
            view.setShowDividers(LinearLayout.SHOW_DIVIDER_MIDDLE);
            setGap(view, Tokens.SPACE_1);
            testTag(view, "info-table");
            return this;
        }

        Label addRow(CharSequence dt, CharSequence dd) {
            return addRow(dt, dd, false);
        }

        Label addRow(CharSequence dt, CharSequence dd, boolean mono) {
            Context c = view.getContext();
            LinearLayout row = new LinearLayout(c);
            row.setOrientation(LinearLayout.HORIZONTAL);
            setGap(row, Tokens.SPACE_3);
            if (!inset && !plain) row.setPadding(0, dp(c, Tokens.SPACE_3), 0, dp(c, Tokens.SPACE_3));
            Label t = label(c, dt, size, W400, R.color.color_text_muted);
            testTag(t, "info-table__dt");
            row.addView(t, sized(c, Tokens.SIZE_LABEL_COL, LinearLayout.LayoutParams.WRAP_CONTENT));
            Label d = label(c, dd, mono ? XS : size, W400, R.color.color_text);
            if (mono) d.mono().lineHeight(LINE_HEIGHT[size]); // css: .t-mono only shrinks the font
            d.setBreakStrategy(android.graphics.text.LineBreaker.BREAK_STRATEGY_SIMPLE);
            testTag(d, "info-table__dd");
            row.addView(d, fill());
            view.addView(row, wide());
            return d;
        }
    }

    static InfoTable infoTable(ViewGroup parent, boolean inset) {
        Context c = parent.getContext();
        LinearLayout table = new LinearLayout(c);
        table.setOrientation(LinearLayout.VERTICAL);
        if (inset) {
            setGap(table, Tokens.SPACE_2);
            table.setPadding(dp(c, Tokens.SPACE_4), dp(c, Tokens.SPACE_3), dp(c, Tokens.SPACE_4), dp(c, Tokens.SPACE_3));
            table.setBackground(shape(c, R.color.color_surface_muted, 0, Tokens.RADIUS_SM));
        } else {
            table.setDividerDrawable(hairline(c));
            table.setShowDividers(LinearLayout.SHOW_DIVIDER_MIDDLE);
        }
        testTag(table, inset ? "info-table info-table--inset" : "info-table info-table--lined");
        add(parent, table);
        return new InfoTable(table, inset);
    }

    /** .metrics: three equal cells, name xs muted over value sm/500 tabular. */
    static LinearLayout metrics(ViewGroup parent, CharSequence[] labels, CharSequence[] values) {
        Context c = parent.getContext();
        LinearLayout row = hbox(c, Tokens.SPACE_2);
        row.setGravity(Gravity.TOP);
        int pad = dp(c, Tokens.SPACE_3);
        row.setPadding(pad, pad, pad, pad);
        row.setBackground(shape(c, R.color.color_surface_muted, 0, Tokens.RADIUS_SM));
        for (int i = 0; i < labels.length; i++) {
            LinearLayout cell = vbox(c, 0);
            cell.addView(testTag(label(c, labels[i], XS, W400, R.color.color_text_muted), "metric__label"), wide());
            cell.addView(testTag(label(c, values[i], SM, W500, R.color.color_text).num(), "metric__value"), wide());
            row.addView(cell, fill());
        }
        testTag(row, "metrics");
        add(parent, row);
        return row;
    }

    // ---------- Check row, details, empty, scroll box ----------

    /** .check-row: a platform CheckBox in accent and its sm label; the whole 48 row toggles. */
    static CheckBox checkRow(ViewGroup parent, CharSequence text) {
        Context c = parent.getContext();
        CheckBox box = new CheckBox(c);
        box.setText(text);
        box.setTextSize(TypedValue.COMPLEX_UNIT_SP, Tokens.FONT_SIZE_SM);
        box.setFallbackLineSpacing(false);
        box.setLineHeight(Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, Tokens.LINE_HEIGHT_SM,
                c.getResources().getDisplayMetrics())));
        box.setTextColor(color(c, R.color.color_text));
        box.setButtonTintList(new ColorStateList(new int[][] {{android.R.attr.state_checked}, {}},
                new int[] {color(c, R.color.color_accent), color(c, R.color.color_text_muted)}));
        box.setMinHeight(dp(c, Tokens.SIZE_TOUCH));
        box.setPadding(dp(c, Tokens.SPACE_2), 0, 0, 0);
        testTag(box, "check-row");
        add(parent, box);
        return box;
    }

    /** .details: a 48 summary row (sm/500 muted + chevron) that shows / hides its body. */
    static final class Details {
        final LinearLayout view;
        final LinearLayout body;
        private final ImageView chevron;

        Details(LinearLayout view, LinearLayout body, ImageView chevron) {
            this.view = view;
            this.body = body;
            this.chevron = chevron;
        }

        void setOpen(boolean open) {
            body.setVisibility(open ? View.VISIBLE : View.GONE);
            chevron.animate().rotation(open ? 180f : 0f).setDuration(Tokens.DURATION_BASE).start();
        }

        boolean isOpen() {
            return body.getVisibility() == View.VISIBLE;
        }
    }

    static Details details(ViewGroup parent, CharSequence summary) {
        Context c = parent.getContext();
        LinearLayout box = vbox(c, 0);
        box.setBackground(shape(c, R.color.color_surface_muted, 0, Tokens.RADIUS_SM));
        LinearLayout head = hbox(c, Tokens.SPACE_2);
        head.setMinimumHeight(dp(c, Tokens.SIZE_TOUCH));
        head.setPadding(dp(c, Tokens.SPACE_4), 0, dp(c, Tokens.SPACE_3), 0);
        Label s = label(c, summary, SM, W500, R.color.color_text_muted);
        testTag(s, "details__summary");
        head.addView(s, fill());
        ImageView chevron = icon(c, R.drawable.ic_chevron_down, Tokens.SIZE_ICON_SM, R.color.color_text_muted);
        head.addView(chevron, sized(c, Tokens.SIZE_ICON_SM, Tokens.SIZE_ICON_SM));
        box.addView(head, wide());
        LinearLayout body = vbox(c, 0);
        body.setPadding(dp(c, Tokens.SPACE_4), 0, dp(c, Tokens.SPACE_4), dp(c, Tokens.SPACE_3));
        body.setVisibility(View.GONE);
        box.addView(body, wide());
        final Details d = new Details(box, body, chevron);
        head.setClickable(true);
        head.setFocusable(true);
        head.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                d.setOpen(!d.isOpen());
            }
        });
        testTag(box, "details");
        add(parent, box);
        return d;
    }

    /** .empty: a 1 dp dashed frame, a 40 icon, title md/500, one line of guidance. */
    static LinearLayout emptyState(ViewGroup parent, int iconRes, CharSequence title, CharSequence body) {
        Context c = parent.getContext();
        LinearLayout box = vbox(c, Tokens.SPACE_2);
        box.setGravity(Gravity.CENTER_HORIZONTAL);
        int side = dp(c, Tokens.SPACE_5 + Tokens.STROKE_HAIRLINE);
        int end = dp(c, Tokens.SPACE_6 + Tokens.STROKE_HAIRLINE); // css: inside the 1 dp dashed border
        box.setPadding(side, end, side, end);
        GradientDrawable frame = shape(c, 0, 0, Tokens.RADIUS_LG);
        frame.setStroke(dp(c, Tokens.STROKE_HAIRLINE), color(c, R.color.color_border_strong),
                dp(c, Tokens.SPACE_1), dp(c, Tokens.SPACE_1));
        box.setBackground(frame);
        ImageView i = icon(c, iconRes, Tokens.SIZE_ICON_LG, R.color.color_text_muted);
        LinearLayout.LayoutParams ip = sized(c, Tokens.SIZE_ICON_LG, Tokens.SIZE_ICON_LG);
        ip.bottomMargin = dp(c, Tokens.SPACE_1);
        box.addView(i, ip);
        Label t = label(c, title, MD, W500, R.color.color_text);
        t.setGravity(Gravity.CENTER_HORIZONTAL);
        box.addView(testTag(t, "empty__title"), wide());
        Label b = label(c, body, SM, W400, R.color.color_text_muted);
        b.setGravity(Gravity.CENTER_HORIZONTAL);
        box.addView(testTag(b, "empty__body"), wide());
        testTag(box, "empty");
        add(parent, box);
        return box;
    }

    /** .scroll-box: the license text, 160 high, scrolling inside its 1 dp frame. */
    static ScrollView scrollBox(ViewGroup parent, CharSequence text) {
        Context c = parent.getContext();
        ScrollView scroll = new ScrollView(c);
        scroll.setBackground(shape(c, 0, R.color.color_border, Tokens.RADIUS_SM));
        Label t = label(c, text, XS, W400, R.color.color_text);
        t.setPadding(dp(c, Tokens.SPACE_4), dp(c, Tokens.SPACE_3), dp(c, Tokens.SPACE_4), dp(c, Tokens.SPACE_3));
        t.setTextIsSelectable(true);
        scroll.addView(t, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        testTag(scroll, "scroll-box");
        parent.addView(scroll, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,
                dp(c, Tokens.SPACE_8 * 5)));
        return scroll;
    }

    // ---------- Sheet, dialog ----------

    /** Shared by sheets and dialogs: a full-screen window over the scrim, edge to edge. */
    static final class Overlay {
        final Dialog dialog;
        final FrameLayout root;

        Overlay(Dialog dialog, FrameLayout root) {
            this.dialog = dialog;
            this.root = root;
        }
    }

    static Overlay overlay(Activity activity, final View panel, final int gravity) {
        final Dialog dialog = new Dialog(activity, android.R.style.Theme_DeviceDefault_DayNight);
        // The theme has an action bar: Dialog.show() would draw an empty one in color_bg across
        // the top, over the scrim and the page's top bar.
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        Window w = dialog.getWindow();
        w.setBackgroundDrawable(new ColorDrawable(0));
        w.setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT);
        w.setDecorFitsSystemWindows(false);
        w.setWindowAnimations(android.R.style.Animation_Dialog);
        FrameLayout root = new FrameLayout(activity);
        root.setBackgroundColor(color(activity, R.color.color_scrim));
        root.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                dialog.cancel();
            }
        });
        panel.setClickable(true);
        FrameLayout.LayoutParams p = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT, gravity);
        root.addView(panel, p);
        root.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
            @Override
            public WindowInsets onApplyWindowInsets(View v, WindowInsets insets) {
                android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                v.setPadding(bars.left, bars.top, bars.right, gravity == Gravity.BOTTOM ? 0 : bars.bottom);
                if (gravity == Gravity.BOTTOM) {
                    panel.setPadding(panel.getPaddingLeft(), panel.getPaddingTop(), panel.getPaddingRight(),
                            dp(v.getContext(), Tokens.SPACE_4) + bars.bottom);
                }
                return WindowInsets.CONSUMED;
            }
        });
        dialog.setContentView(root);
        styleWindow(w, activity);
        w.setBackgroundDrawable(new ColorDrawable(0));
        return new Overlay(dialog, root);
    }

    /** .sheet: handle, title + lead, content, a button row; radius 28 at the top, elevation 8. */
    static final class Sheet {
        final LinearLayout view;

        Sheet(LinearLayout view) {
            this.view = view;
        }

        Label addTitle(CharSequence title, CharSequence lead) {
            Context c = view.getContext();
            LinearLayout section = vbox(c, Tokens.SPACE_2);
            Label t = label(c, title, LG, W700, R.color.color_text);
            section.addView(testTag(t, "sheet__title"), wide());
            if (lead != null) section.addView(testTag(label(c, lead, SM, W400, R.color.color_text_muted), "sheet__lead"), wide());
            testTag(section, "sheet__section");
            view.addView(section, wide());
            return t;
        }

        /** .sheet__subhead: a small bold title and its meta, baselines aligned. */
        LinearLayout addSubhead(CharSequence title, CharSequence meta) {
            Context c = view.getContext();
            LinearLayout row = hbox(c, Tokens.SPACE_2);
            row.setGravity(Gravity.BOTTOM);
            row.setBaselineAligned(true);
            row.addView(label(c, title, SM, W700, R.color.color_text), fill());
            if (meta != null) row.addView(label(c, meta, XS, W400, R.color.color_text_muted), wrap());
            testTag(row, "sheet__subhead");
            view.addView(row, wide());
            return row;
        }

        /** .sheet__alt: a footnote and a text button, centred, 12 nearer the button row above. */
        Label addAltAction(CharSequence text, CharSequence button, View.OnClickListener click) {
            Context c = view.getContext();
            Flow row = new Flow(c, 0, 0);
            Label note = label(c, text, XS, W400, R.color.color_text_muted);
            row.addView(note);
            Label b = compactButton(hbox(c, 0), BTN_TEXT, button, click);
            ((ViewGroup) b.getParent()).removeView(b);
            row.addView(b);
            LinearLayout center = hbox(c, 0);
            center.setGravity(Gravity.CENTER);
            center.addView(row, wrap());
            testTag(center, "sheet__alt");
            LinearLayout.LayoutParams p = wide();
            p.topMargin = -dp(c, Tokens.SPACE_3);
            view.addView(center, p);
            return b;
        }

        Overlay show(Activity activity) {
            Overlay o = overlay(activity, view, Gravity.BOTTOM);
            o.dialog.show();
            return o;
        }
    }

    static Sheet sheet(Context c) {
        LinearLayout panel = vbox(c, Tokens.SPACE_4);
        panel.setPadding(dp(c, Tokens.SPACE_5), dp(c, Tokens.SPACE_2), dp(c, Tokens.SPACE_5),
                dp(c, Tokens.SPACE_4 + Tokens.SIZE_BAR_NAV));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(color(c, R.color.color_surface));
        float r = dp(c, Tokens.RADIUS_XL);
        bg.setCornerRadii(new float[] {r, r, r, r, 0, 0, 0, 0});
        panel.setBackground(bg);
        panel.setElevation(dp(c, Tokens.SHADOW_1_ELEVATION));
        View handle = new View(c);
        handle.setBackground(shape(c, R.color.color_border_strong, 0, Tokens.SPACE_1 / 2));
        LinearLayout.LayoutParams hp = sized(c, Tokens.SPACE_8, Tokens.SPACE_1);
        hp.gravity = Gravity.CENTER_HORIZONTAL;
        panel.addView(testTag(handle, "sheet__handle"), hp);
        testTag(panel, "sheet");
        return new Sheet(panel);
    }

    /** .dialog: radius 28, padding 24, 16 between blocks; optional tier icon and head tag. */
    static final class DialogBox {
        final LinearLayout view;
        final LinearLayout head;
        final Label title;
        final LinearLayout text;

        /** What goes on screen: {@link #view} itself, or the ScrollView {@link #scrollable()} put it in. */
        View root;

        DialogBox(LinearLayout view, LinearLayout head, Label title, LinearLayout text) {
            this.view = view;
            this.head = head;
            this.title = title;
            this.text = text;
            this.root = view;
        }

        /**
         * .dialog--scroll: content that can grow past the screen (run-error with its details open)
         * scrolls inside the dialog. The rounded surface and the shadow move to the ScrollView, so the
         * dialog keeps its shape and its 16 from the system bars while the padded content scrolls.
         */
        DialogBox scrollable() {
            if (root != view) return this;
            ScrollView scroll = new ScrollView(view.getContext());
            scroll.setBackground(view.getBackground());
            scroll.setElevation(view.getElevation());
            scroll.setClipToOutline(true);
            // inside another scroller (the component preview) the drag goes to the dialog first
            scroll.setNestedScrollingEnabled(true);
            view.setBackground(null);
            view.setElevation(0);
            scroll.addView(view, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT));
            testTag(view, "dialog__content");
            testTag(scroll, "dialog dialog--scroll");
            root = scroll;
            return this;
        }

        /** .dialog__head: the version's tag on the icon's line. */
        TextView setHeadTag(int tier, CharSequence label) {
            return tag(head, tier, label);
        }

        Label addBody(CharSequence body) {
            Label b = label(view.getContext(), body, SM, W400, R.color.color_text_muted);
            text.addView(testTag(b, "dialog__body"), wide());
            return b;
        }

        /** .dialog__actions: right aligned, the primary last; pass text buttons and the primary. */
        LinearLayout actions() {
            Context c = view.getContext();
            LinearLayout row = hbox(c, Tokens.SPACE_2);
            row.setGravity(Gravity.END | Gravity.CENTER_VERTICAL);
            LinearLayout.LayoutParams p = wide();
            p.rightMargin = -dp(c, Tokens.SPACE_2);
            testTag(row, "dialog__actions");
            view.addView(row, p);
            return row;
        }

        /**
         * .dialog__actions--stack: full-width buttons from the most important down, then (when
         * {@code leftText} / {@code rightText} are given) a split row of two text buttons at the
         * two ends. Returns {primary, secondary, left, right}, null where not asked for.
         */
        Label[] stackActions(int primaryKind, CharSequence primary, View.OnClickListener primaryClick,
                int secondaryKind, CharSequence secondary, View.OnClickListener secondaryClick,
                CharSequence leftText, View.OnClickListener leftClick,
                CharSequence rightText, View.OnClickListener rightClick) {
            Context c = view.getContext();
            LinearLayout stack = vbox(c, Tokens.SPACE_2);
            Label[] out = new Label[4];
            if (primary != null) out[0] = block(button(stack, primaryKind, primary, primaryClick));
            if (secondary != null) out[1] = block(button(stack, secondaryKind, secondary, secondaryClick));
            if (leftText != null || rightText != null) {
                LinearLayout split = new LinearLayout(c);
                split.setOrientation(LinearLayout.HORIZONTAL);
                if (leftText != null) out[2] = button(split, BTN_TEXT, leftText, leftClick);
                View space = new View(c);
                split.addView(space, new LinearLayout.LayoutParams(0, 1, 1f));
                if (rightText != null) out[3] = button(split, BTN_TEXT, rightText, rightClick);
                LinearLayout.LayoutParams sp = wide();
                sp.leftMargin = -dp(c, Tokens.SPACE_2);
                sp.rightMargin = -dp(c, Tokens.SPACE_2);
                testTag(split, "dialog__actions--split");
                stack.addView(split, sp);
            }
            testTag(stack, "dialog__actions--stack");
            view.addView(stack, wide());
            return out;
        }

        Overlay show(Activity activity) {
            Context c = view.getContext();
            FrameLayout wrap = new FrameLayout(c);
            int side = dp(c, Tokens.SPACE_6);
            int vertical = dp(c, Tokens.SPACE_4);
            wrap.setPadding(side, vertical, side, vertical);
            wrap.addView(root, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.CENTER));
            Overlay o = overlay(activity, wrap, Gravity.CENTER);
            o.dialog.show();
            return o;
        }
    }

    /** {@code iconTier} WIP / DANGER / INFO with {@code iconRes}, or iconRes 0 for none. */
    static DialogBox dialog(Context c, int iconTier, int iconRes, CharSequence title) {
        LinearLayout box = vbox(c, Tokens.SPACE_4);
        int pad = dp(c, Tokens.SPACE_6);
        box.setPadding(pad, pad, pad, pad);
        box.setBackground(shape(c, R.color.color_surface, 0, Tokens.RADIUS_XL));
        box.setElevation(dp(c, Tokens.SHADOW_1_ELEVATION));
        // .dialog__actions pulls its row 8 into the right padding (margin-right: -8): don't clip it there
        box.setClipToPadding(false);
        LinearLayout head = hbox(c, Tokens.SPACE_3);
        if (iconRes != 0) {
            FrameLayout circle = new FrameLayout(c);
            circle.setBackground(shape(c, tierContainer(iconTier), 0, Tokens.SIZE_TILE_MD / 2));
            ImageView i = icon(c, iconRes, Tokens.SIZE_ICON, tierText(iconTier));
            circle.addView(i, new FrameLayout.LayoutParams(dp(c, Tokens.SIZE_ICON), dp(c, Tokens.SIZE_ICON), Gravity.CENTER));
            testTag(circle, "dialog__icon dialog__icon--" + TIER_CLASS[iconTier]);
            head.addView(circle, sized(c, Tokens.SIZE_TILE_MD, Tokens.SIZE_TILE_MD));
            testTag(head, "dialog__head");
            box.addView(head, wide());
        }
        LinearLayout text = vbox(c, Tokens.SPACE_2);
        Label t = label(c, title, LG, W700, R.color.color_text);
        text.addView(testTag(t, "dialog__title"), wide());
        testTag(text, "dialog__text");
        box.addView(text, wide());
        testTag(box, "dialog");
        return new DialogBox(box, head, t, text);
    }

    // ---------- Guest panel ----------

    /** .panel-btn: a 48 circle on surface with a 1 dp border, floating over the guest. */
    static ImageView panelButton(ViewGroup parent, CharSequence description, View.OnClickListener click) {
        Context c = parent.getContext();
        ImageView b = new ImageView(c);
        b.setImageResource(R.drawable.ic_menu);
        int pad = dp(c, (Tokens.SIZE_TOUCH - Tokens.SIZE_ICON) / 2f);
        b.setPadding(pad, pad, pad, pad);
        b.setImageTintList(ColorStateList.valueOf(color(c, R.color.color_text)));
        b.setBackground(pressable(shape(c, R.color.color_surface, R.color.color_border, Tokens.SIZE_TOUCH / 2),
                shape(c, R.color.color_surface_muted, R.color.color_border, Tokens.SIZE_TOUCH / 2)));
        b.setContentDescription(description);
        b.setClickable(true);
        b.setFocusable(true);
        b.setOnClickListener(click);
        testTag(b, "icon-btn panel-btn");
        if (parent instanceof LinearLayout) parent.addView(b, sized(c, Tokens.SIZE_TOUCH, Tokens.SIZE_TOUCH));
        else parent.addView(b, new ViewGroup.LayoutParams(dp(c, Tokens.SIZE_TOUCH), dp(c, Tokens.SIZE_TOUCH)));
        return b;
    }

    /** .dialog--panel: the guest panel's body (padding 20); the caller fills and places it. */
    static LinearLayout guestPanel(Context c) {
        LinearLayout box = vbox(c, Tokens.SPACE_4);
        int pad = dp(c, Tokens.SPACE_5);
        box.setPadding(pad, pad, pad, pad);
        box.setBackground(shape(c, R.color.color_surface, 0, Tokens.RADIUS_XL));
        box.setElevation(dp(c, Tokens.SHADOW_1_ELEVATION));
        testTag(box, "dialog dialog--panel");
        return box;
    }

    /** .tools: four equal tool cells (40 icon circle + xs name) under a 1 dp line. */
    static final class ToolRow {
        final LinearLayout view;

        ToolRow(LinearLayout view) {
            this.view = view;
        }

        LinearLayout addTool(int iconRes, CharSequence label, View.OnClickListener click) {
            Context c = view.getContext();
            LinearLayout tool = vbox(c, Tokens.SPACE_2);
            tool.setGravity(Gravity.CENTER_HORIZONTAL);
            tool.setMinimumHeight(dp(c, Tokens.SIZE_TOUCH));
            tool.setPadding(0, dp(c, Tokens.SPACE_2), 0, dp(c, Tokens.SPACE_2));
            tool.setBackground(pressable(new ColorDrawable(0), shape(c, R.color.color_surface_muted, 0, Tokens.RADIUS_SM)));
            FrameLayout circle = new FrameLayout(c);
            // pressed: the circle turns border-coloured and the icon text-coloured (.tool.is-pressed .tool__icon)
            circle.setBackground(pressable(shape(c, R.color.color_surface_muted, 0, Tokens.SIZE_TILE_SM / 2),
                    shape(c, R.color.color_border, 0, Tokens.SIZE_TILE_SM / 2)));
            circle.setDuplicateParentStateEnabled(true);
            ImageView i = icon(c, iconRes, Tokens.SIZE_ICON, R.color.color_text_muted);
            i.setImageTintList(new ColorStateList(new int[][] {PRESSED, DEFAULT},
                    new int[] {color(c, R.color.color_text), color(c, R.color.color_text_muted)}));
            i.setDuplicateParentStateEnabled(true);
            circle.addView(i, new FrameLayout.LayoutParams(dp(c, Tokens.SIZE_ICON), dp(c, Tokens.SIZE_ICON), Gravity.CENTER));
            tool.addView(testTag(circle, "tool__icon"), sized(c, Tokens.SIZE_TILE_SM, Tokens.SIZE_TILE_SM));
            Label t = label(c, label, XS, W400, R.color.color_text);
            t.setGravity(Gravity.CENTER_HORIZONTAL);
            tool.addView(t, wrap());
            tool.setClickable(true);
            tool.setFocusable(true);
            tool.setOnClickListener(click);
            testTag(tool, "tool");
            view.addView(tool, fill());
            return tool;
        }
    }

    static ToolRow toolRow(ViewGroup parent) {
        Context c = parent.getContext();
        LinearLayout wrap = vbox(c, 0);
        View line = new View(c);
        line.setBackgroundColor(color(c, R.color.color_border));
        wrap.addView(line, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,
                dp(c, Tokens.STROKE_HAIRLINE)));
        LinearLayout row = hbox(c, Tokens.SPACE_1);
        row.setGravity(Gravity.TOP);
        row.setPadding(0, dp(c, Tokens.SPACE_3), 0, 0);
        wrap.addView(row, wide());
        testTag(wrap, "tools");
        add(parent, wrap);
        return new ToolRow(row);
    }
}
