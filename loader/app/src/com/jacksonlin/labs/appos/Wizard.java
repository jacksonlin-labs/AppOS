package com.jacksonlin.labs.appos;

/**
 * Pure routing for docs/12 §10.3 and docs/11 §5.1. M10-02 (01-方案 D7): the wizard keeps its
 * first three screens (欢迎 / 自检 / 子进程限制) and ends at the home screen (HomeActivity);
 * downloads, imports and the license start from the home screen's cards. A boot asked for from
 * the home screen goes through {@link #boot}: the same three screens first, then what stands
 * between a store and its boot.
 */
final class Wizard {
    enum Screen { WELCOME, CHECK, PPK, PPK_BRANCH, HOME, BUSY, REUNPACK, NET_NOTICE, BOOT }
    enum Store { NONE, OK, MISMATCH }
    enum Job { NONE, IMAGE, UNPACK }
    enum Check { NONE, RUNNING, PASS, TRY, REJECT }

    static final class State {
        public Store store = Store.NONE;
        public Job job = Job.NONE;
        public Check check = Check.NONE;
        public boolean checkAccepted;
        public boolean welcomeSeen;
        public boolean ppkOn;
        public boolean ppkWaived;
        public int ppkRechecks;
        /** The license of the target image is on record (for the log; the home screen asks). */
        public boolean consented;
        /** M7-06: 客户机联网 is on (Main fills it; WizardActivity leaves it off: the notice is Main's). */
        public boolean guestNet;
        /** M7-06: the first-networking notice was confirmed. */
        public boolean netNoticeSeen;
    }

    /** The setup route: the wizard's three screens, then the home screen. */
    static Screen next(State s) {
        if (s.check == Check.NONE || s.check == Check.RUNNING ||
                s.check == Check.REJECT || !s.checkAccepted) {
            if (s.store == Store.NONE && s.check == Check.NONE && !s.welcomeSeen)
                return Screen.WELCOME;
            return Screen.CHECK;
        }
        if (s.ppkOn && !s.ppkWaived) return s.ppkRechecks > 0 ? Screen.PPK_BRANCH : Screen.PPK;
        return Screen.HOME;
    }

    /** A boot of the State's image: the setup route first; a download or an unpack in flight
     * (BUSY), a store this build cannot use (REUNPACK) and no store (HOME: nothing to boot)
     * stop it; M7-06's notice comes before the first boot on the network. */
    static Screen boot(State s) {
        Screen setup = next(s);
        if (setup != Screen.HOME) return setup;
        if (s.job != Job.NONE) return Screen.BUSY;
        if (s.store == Store.MISMATCH) return Screen.REUNPACK;
        if (s.store == Store.NONE) return Screen.HOME;
        return s.guestNet && !s.netNoticeSeen ? Screen.NET_NOTICE : Screen.BOOT;
    }

    /** M7-06 (docs/12 §4.0): a boot's outbound gate by 客户机联网: open only with the setting on
     * and its notice confirmed. */
    static boolean netGate(boolean guestNet, boolean noticeSeen) {
        return guestNet && noticeSeen;
    }

    /** No usable store yet. */
    static boolean firstRun(State s) { return s.store != Store.OK; }

    static Check check(SelfCheck.Tier verdict) {
        if (verdict == null) return Check.NONE;
        switch (verdict) {
            case PASS: return Check.PASS;
            case TRY: return Check.TRY;
            case REJECT: return Check.REJECT;
            default: throw new AssertionError(verdict);
        }
    }
}
