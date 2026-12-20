package com.jacksonlin.labs.appos;

import android.app.LocaleManager;
import android.app.UiModeManager;
import android.content.Context;
import android.os.LocaleList;

/**
 * This App's own theme and language, chosen in Settings (外观). Both are the platform's per-app
 * settings, so every page, notification and dialog follows at once and the choice outlives the
 * process: the theme is UiModeManager.setApplicationNightMode (API 31), the language
 * LocaleManager.setApplicationLocales (API 33; also listed in the system's App languages through
 * res/xml/locales_config.xml). The guest is not touched: .Main handles uiMode and locale changes
 * itself, so the display is never recreated under a running guest.
 *
 * The theme choice is also kept in Settings' prefs, since the platform has no getter for an App's
 * own night mode; 全部清除 deletes those prefs and calls {@link #reset}, so both go back to the
 * system's.
 */
final class Appearance {
    private Appearance() {}

    static final String SYSTEM = "system";
    static final String LIGHT = "light", DARK = "dark";
    static final String ZH = "zh", EN = "en";

    /** Settings' prefs file (SettingsActivity.PREFS, which 全部清除 deletes) and its key: system / light / dark. */
    static final String PREFS = "settings";
    static final String THEME = "theme";

    static final String[] THEMES = {SYSTEM, LIGHT, DARK};
    static final String[] LANGUAGES = {SYSTEM, ZH, EN};

    static String theme(Context context) {
        String t = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(THEME, SYSTEM);
        return LIGHT.equals(t) || DARK.equals(t) ? t : SYSTEM;
    }

    static void setTheme(Context context, String theme) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(THEME, theme).commit();
        UiModeManager modes = context.getSystemService(UiModeManager.class);
        if (modes != null) modes.setApplicationNightMode(nightMode(theme));
    }

    /** Puts the kept theme back (the platform forgets an App's night mode when it is updated). */
    static void applyTheme(Context context) {
        UiModeManager modes = context.getSystemService(UiModeManager.class);
        if (modes != null) modes.setApplicationNightMode(nightMode(theme(context)));
    }

    static int nightMode(String theme) {
        return DARK.equals(theme) ? UiModeManager.MODE_NIGHT_YES
                : LIGHT.equals(theme) ? UiModeManager.MODE_NIGHT_NO : UiModeManager.MODE_NIGHT_AUTO;
    }

    /** system when the App has no language of its own, else zh or en (the two it has strings for). */
    static String language(Context context) {
        LocaleManager locales = context.getSystemService(LocaleManager.class);
        if (locales == null) return SYSTEM;
        return languageOf(locales.getApplicationLocales().toLanguageTags());
    }

    /** The App's locale list as language tags ("" = none, follow the system) → system / zh / en. */
    static String languageOf(String tags) {
        if (tags == null || tags.isEmpty()) return SYSTEM;
        String first = tags.split(",")[0].trim();
        return first.equals(ZH) || first.startsWith(ZH + "-") ? ZH : EN;
    }

    static void setLanguage(Context context, String language) {
        LocaleManager locales = context.getSystemService(LocaleManager.class);
        if (locales != null) locales.setApplicationLocales(LocaleList.forLanguageTags(tagsOf(language)));
    }

    /** system → "" (an empty list: follow the system); zh → zh-CN; en → en. */
    static String tagsOf(String language) {
        return ZH.equals(language) ? "zh-CN" : EN.equals(language) ? EN : "";
    }

    /** 全部清除: back to the system's theme and language. */
    static void reset(Context context) {
        UiModeManager modes = context.getSystemService(UiModeManager.class);
        if (modes != null) modes.setApplicationNightMode(UiModeManager.MODE_NIGHT_AUTO);
        setLanguage(context, SYSTEM);
    }
}
