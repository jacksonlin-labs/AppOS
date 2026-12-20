package com.jacksonlin.labs.appos;

/**
 * M7-06 (docs/12 §4.0, §5.6; docs/11 F-NET-07, F-NET-09): the outbound gate in the user's hands.
 *
 * 客户机联网 (GUEST_NET, in SettingsActivity.PREFS) is on by default. The gate is the instance's
 * launch parameter (docs/12 §4.0): a boot reads the setting once, so a change takes effect at the
 * next boot. Before the first boot whose guest would reach the network, Main shows one page saying
 * that the guest's apps will use this phone's network, its VPN included (Wizard.Screen.NET_NOTICE);
 * 知道了 records it (NOTICE_SEEN) and it is not shown again, 不联网 turns the setting off and boots
 * without it. With the setting on and the notice not confirmed the gate stays shut
 * (Wizard.netGate): no boot opens it unseen.
 *
 * The loader's environment carries the setting's gate as ENV=1 (loader/shim/service.c turns it into
 * the service's --outbound-open). It is not the forced switch of the --outbound-open test build or
 * a debug test run's extra, whose names release-check refuses in a release dex.
 */
final class NetConsent {
    /** 客户机联网: on unless the user turned it off. */
    static final String GUEST_NET = "guest_net";
    /** The first-networking notice was confirmed. Cleared with the App's settings (全部清除). */
    static final String NOTICE_SEEN = "guest_net_notice_seen";
    /** The loader's environment for a boot whose gate the setting opened (service.c). */
    static final String ENV = "APPOS_GUEST_NET";

    private NetConsent() {}

    static boolean on(android.content.Context c) {
        return c.getSharedPreferences(SettingsActivity.PREFS, android.content.Context.MODE_PRIVATE)
                .getBoolean(GUEST_NET, true);
    }

    static boolean seen(android.content.Context c) {
        return c.getSharedPreferences(SettingsActivity.PREFS, android.content.Context.MODE_PRIVATE)
                .getBoolean(NOTICE_SEEN, false);
    }

    /** 知道了 (seen) or 不联网 (the setting off, the notice still due if it is turned on again). */
    static void answer(android.content.Context c, boolean confirmed) {
        android.content.SharedPreferences.Editor e = c.getSharedPreferences(SettingsActivity.PREFS,
                android.content.Context.MODE_PRIVATE).edit();
        if (confirmed) e.putBoolean(NOTICE_SEEN, true);
        else e.putBoolean(GUEST_NET, false);
        e.commit();
    }
}
