package com.jacksonlin.labs.appos;

import static com.jacksonlin.labs.appos.JvmTests.equal;

/** Settings 外观: the theme and language choices map to the platform's per-app values. */
final class AppearanceTest {
    private AppearanceTest() {}

    static void run() {
        JvmTests.test("appearance: theme maps to UiModeManager's App night mode", () -> {
            equal(2, Appearance.nightMode(Appearance.DARK));      // MODE_NIGHT_YES
            equal(1, Appearance.nightMode(Appearance.LIGHT));     // MODE_NIGHT_NO
            equal(0, Appearance.nightMode(Appearance.SYSTEM));    // MODE_NIGHT_AUTO: follow the system
            equal(0, Appearance.nightMode("bogus"));
        });
        JvmTests.test("appearance: language choice ↔ App locale tags", () -> {
            equal("", Appearance.tagsOf(Appearance.SYSTEM));
            equal("zh-CN", Appearance.tagsOf(Appearance.ZH));
            equal("en", Appearance.tagsOf(Appearance.EN));
            equal(Appearance.SYSTEM, Appearance.languageOf(""));
            equal(Appearance.SYSTEM, Appearance.languageOf(null));
            equal(Appearance.ZH, Appearance.languageOf("zh-CN"));
            equal(Appearance.ZH, Appearance.languageOf("zh-Hans-CN,en"));
            equal(Appearance.ZH, Appearance.languageOf("zh"));
            equal(Appearance.EN, Appearance.languageOf("en"));
            equal(Appearance.EN, Appearance.languageOf("en-US,zh-CN"));
            for (String l : Appearance.LANGUAGES) equal(l, Appearance.languageOf(Appearance.tagsOf(l)));
        });
    }
}
