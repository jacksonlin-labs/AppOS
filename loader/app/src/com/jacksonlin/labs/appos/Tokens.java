package com.jacksonlin.labs.appos;

/**
 * M10-01: docs/design/tokens.css as Java constants (DESIGN.md §7). Names are the token names
 * mechanically ({@code --space-4} → {@code SPACE_4}); sizes are dp, font sizes and line heights
 * sp, durations ms. Colours are not here: they are res/values{,-night}/colors.xml
 * ({@code --color-text-muted} → {@code R.color.color_text_muted}). Change tokens.css first, then
 * this file; {@code bash tools/design-tokens.sh --check} fails on any drift.
 */
final class Tokens {
    private Tokens() {}

    // Spacing: multiples of 4.
    static final int SPACE_1 = 4;
    static final int SPACE_2 = 8;
    static final int SPACE_3 = 12;
    static final int SPACE_4 = 16;
    static final int SPACE_5 = 20;
    static final int SPACE_6 = 24;
    static final int SPACE_8 = 32;

    // Sizes.
    static final int SIZE_TOUCH = 48;
    static final int SIZE_CONTROL_COMPACT = 36;
    static final int SIZE_CONTROL_LG = 56;
    static final int SIZE_ICON = 24;
    static final int SIZE_ICON_SM = 20;
    static final int SIZE_ICON_LG = 40;
    static final int SIZE_TAG = 20;
    static final int SIZE_LABEL_COL = 96;
    static final int SIZE_TILE_SM = 40;
    static final int SIZE_TILE_MD = 48;
    static final int SIZE_TILE_LG = 72;
    static final int SIZE_BAR_STATUS = 24;
    static final int SIZE_BAR_NAV = 24;
    static final int SIZE_PROGRESS = 8;
    static final int SIZE_STEP_BAR = 4;
    static final int SIZE_STAGE_DOT = 28;

    // Strokes: dp; the icon stroke is in the 24-unit viewport of res/drawable/ic_*.xml.
    static final int STROKE_HAIRLINE = 1;
    static final int STROKE_STRONG = 2;
    static final float STROKE_ICON = 1.8f;

    // Corner radii. RADIUS_FULL is the token's 999: a pill takes half its height (Ui does).
    static final int RADIUS_SM = 8;
    static final int RADIUS_MD = 12;
    static final int RADIUS_LG = 16;
    static final int RADIUS_XL = 28;
    static final int RADIUS_FULL = 999;

    // Type: five sizes, each with its line height (sp).
    static final int FONT_SIZE_XS = 12;
    static final int LINE_HEIGHT_XS = 18;
    static final int FONT_SIZE_SM = 14;
    static final int LINE_HEIGHT_SM = 22;
    static final int FONT_SIZE_MD = 16;
    static final int LINE_HEIGHT_MD = 24;
    static final int FONT_SIZE_LG = 20;
    static final int LINE_HEIGHT_LG = 28;
    static final int FONT_SIZE_XL = 24;
    static final int LINE_HEIGHT_XL = 32;

    static final int FONT_WEIGHT_REGULAR = 400;
    static final int FONT_WEIGHT_MEDIUM = 500;
    static final int FONT_WEIGHT_BOLD = 700;

    // --shadow-1 on Android: elevation, sheets and dialogs only.
    static final int SHADOW_1_ELEVATION = 8;

    // Motion (ms).
    static final int DURATION_FAST = 120;
    static final int DURATION_BASE = 220;

    /** Disabled controls: the whole control at this opacity (DESIGN.md §2). */
    static final float DISABLED_ALPHA = 0.38f;
}
