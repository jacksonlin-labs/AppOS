package com.jacksonlin.labs.appos;

import static com.jacksonlin.labs.appos.JvmTests.*;

final class WizardTest {
    private static Wizard.State accepted() {
        Wizard.State s = new Wizard.State();
        s.check = Wizard.Check.PASS;
        s.checkAccepted = true;
        return s;
    }

    static void run() {
        test("Wizard defaults show welcome", () -> {
            Wizard.State s = new Wizard.State();
            equal(Wizard.Store.NONE, s.store); equal(Wizard.Job.NONE, s.job);
            equal(Wizard.Check.NONE, s.check);
            check(!s.checkAccepted && !s.welcomeSeen && !s.ppkOn && !s.ppkWaived && !s.consented,
                    "unexpected default flag");
            equal(0, s.ppkRechecks); equal(Wizard.Screen.WELCOME, Wizard.next(s));
        });
        test("Wizard rejected result cannot be accepted", () -> {
            Wizard.State s = accepted(); s.check = Wizard.Check.REJECT; s.ppkOn = true;
            equal(Wizard.Screen.CHECK, Wizard.next(s));
            s.store = Wizard.Store.OK;
            equal(Wizard.Screen.CHECK, Wizard.next(s));
        });
        test("Wizard running check stays at check", () -> {
            Wizard.State s = accepted(); s.check = Wizard.Check.RUNNING; s.ppkOn = true;
            equal(Wizard.Screen.CHECK, Wizard.next(s));
        });
        test("Wizard welcome seen starts check", () -> {
            Wizard.State s = new Wizard.State(); s.welcomeSeen = true;
            equal(Wizard.Screen.CHECK, Wizard.next(s));
        });
        test("Wizard absent check ignores stale acceptance", () -> {
            Wizard.State s = accepted(); s.check = Wizard.Check.NONE; s.ppkOn = true;
            equal(Wizard.Screen.WELCOME, Wizard.next(s));
            s.welcomeSeen = true;
            equal(Wizard.Screen.CHECK, Wizard.next(s));
        });
        test("Wizard results require acceptance before PPK", () -> {
            for (Wizard.Check result : new Wizard.Check[] { Wizard.Check.PASS, Wizard.Check.TRY }) {
                Wizard.State s = new Wizard.State(); s.check = result; s.ppkOn = true;
                equal(Wizard.Screen.CHECK, Wizard.next(s));
            }
        });
        test("Wizard existing store skips welcome but requires check", () -> {
            Wizard.State s = new Wizard.State(); s.store = Wizard.Store.OK;
            equal(Wizard.Screen.CHECK, Wizard.next(s));
            s.store = Wizard.Store.MISMATCH;
            equal(Wizard.Screen.CHECK, Wizard.next(s));
        });
        test("Wizard accepted check reaches home", () -> {
            Wizard.State s = accepted();
            equal(Wizard.Screen.HOME, Wizard.next(s));
            check(!s.consented && !s.welcomeSeen, "routing changed flags");
        });
        test("Wizard PPK opens guide after accepted check", () -> {
            Wizard.State s = accepted(); s.ppkOn = true;
            equal(Wizard.Screen.PPK, Wizard.next(s));
        });
        test("Wizard PPK recheck opens branch", () -> {
            Wizard.State s = accepted(); s.ppkOn = true; s.ppkRechecks = 1;
            equal(Wizard.Screen.PPK_BRANCH, Wizard.next(s));
            s.ppkRechecks = 2;
            equal(Wizard.Screen.PPK_BRANCH, Wizard.next(s));
        });
        test("Wizard waiver skips guide and branch", () -> {
            Wizard.State s = accepted(); s.ppkOn = true; s.ppkWaived = true;
            equal(Wizard.Screen.HOME, Wizard.next(s));
            s.ppkRechecks = 1;
            equal(Wizard.Screen.HOME, Wizard.next(s));
        });
        test("Wizard disabled PPK skips stale branch", () -> {
            Wizard.State s = accepted(); s.ppkRechecks = 1;
            equal(Wizard.Screen.HOME, Wizard.next(s));
        });
        test("Wizard accepted TRY continues to home", () -> {
            Wizard.State s = accepted(); s.check = Wizard.Check.TRY;
            equal(Wizard.Screen.HOME, Wizard.next(s));
        });
        test("Wizard setup ends at home with either job in flight", () -> {
            Wizard.State s = accepted(); s.job = Wizard.Job.IMAGE;
            equal(Wizard.Screen.HOME, Wizard.next(s));
            s.job = Wizard.Job.UNPACK;
            equal(Wizard.Screen.HOME, Wizard.next(s));
        });
        test("Wizard setup ends at home with either existing store", () -> {
            Wizard.State s = accepted(); s.store = Wizard.Store.OK;
            equal(Wizard.Screen.HOME, Wizard.next(s));
            s.store = Wizard.Store.MISMATCH;
            equal(Wizard.Screen.HOME, Wizard.next(s));
        });
        test("Wizard setup ends at home with consent on record", () -> {
            Wizard.State s = accepted(); s.consented = true;
            equal(Wizard.Screen.HOME, Wizard.next(s));
        });
        test("Wizard setup ends at home with guest networking enabled", () -> {
            Wizard.State s = accepted(); s.guestNet = true; s.store = Wizard.Store.OK;
            equal(Wizard.Screen.HOME, Wizard.next(s));
            s.netNoticeSeen = true;
            equal(Wizard.Screen.HOME, Wizard.next(s));
        });
        test("Wizard full first run walk ends at home", () -> {
            Wizard.State s = new Wizard.State(); s.ppkOn = true;
            equal(Wizard.Screen.WELCOME, Wizard.next(s));
            s.welcomeSeen = true; equal(Wizard.Screen.CHECK, Wizard.next(s));
            s.check = Wizard.Check.RUNNING; equal(Wizard.Screen.CHECK, Wizard.next(s));
            s.check = Wizard.Check.PASS; equal(Wizard.Screen.CHECK, Wizard.next(s));
            s.checkAccepted = true; equal(Wizard.Screen.PPK, Wizard.next(s));
            s.ppkRechecks++; equal(Wizard.Screen.PPK_BRANCH, Wizard.next(s));
            s.ppkOn = false; equal(Wizard.Screen.HOME, Wizard.next(s));
        });
        test("Wizard boot requires welcome before a job", () -> {
            Wizard.State s = new Wizard.State(); s.job = Wizard.Job.IMAGE;
            equal(Wizard.Screen.WELCOME, Wizard.boot(s));
        });
        test("Wizard boot requires check before a job and mismatched store", () -> {
            Wizard.State s = new Wizard.State();
            s.store = Wizard.Store.MISMATCH; s.job = Wizard.Job.UNPACK;
            equal(Wizard.Screen.CHECK, Wizard.boot(s));
        });
        test("Wizard boot requires PPK before a job and mismatched store", () -> {
            Wizard.State s = accepted(); s.ppkOn = true;
            s.store = Wizard.Store.MISMATCH; s.job = Wizard.Job.IMAGE;
            equal(Wizard.Screen.PPK, Wizard.boot(s));
        });
        test("Wizard boot requires PPK branch before the network notice", () -> {
            Wizard.State s = accepted(); s.ppkOn = true; s.ppkRechecks = 1;
            s.store = Wizard.Store.OK; s.guestNet = true;
            equal(Wizard.Screen.PPK_BRANCH, Wizard.boot(s));
        });
        test("Wizard boot is busy during an image job regardless of store", () -> {
            Wizard.State s = accepted(); s.job = Wizard.Job.IMAGE; s.guestNet = true;
            equal(Wizard.Screen.BUSY, Wizard.boot(s));
            s.store = Wizard.Store.MISMATCH;
            equal(Wizard.Screen.BUSY, Wizard.boot(s));
            s.store = Wizard.Store.OK;
            equal(Wizard.Screen.BUSY, Wizard.boot(s));
        });
        test("Wizard boot is busy during an unpack job regardless of store", () -> {
            Wizard.State s = accepted(); s.job = Wizard.Job.UNPACK; s.guestNet = true;
            equal(Wizard.Screen.BUSY, Wizard.boot(s));
            s.store = Wizard.Store.MISMATCH;
            equal(Wizard.Screen.BUSY, Wizard.boot(s));
            s.store = Wizard.Store.OK;
            equal(Wizard.Screen.BUSY, Wizard.boot(s));
        });
        test("Wizard boot requires reunpack before the network notice", () -> {
            Wizard.State s = accepted(); s.store = Wizard.Store.MISMATCH; s.guestNet = true;
            equal(Wizard.Screen.REUNPACK, Wizard.boot(s));
        });
        test("Wizard boot returns home without a store before the network notice", () -> {
            Wizard.State s = accepted(); s.guestNet = true;
            equal(Wizard.Screen.HOME, Wizard.boot(s));
        });
        test("Wizard firstRun depends only on usable store", () -> {
            Wizard.State s = accepted();
            check(Wizard.firstRun(s), "no store is first run");
            s.store = Wizard.Store.MISMATCH;
            check(Wizard.firstRun(s), "mismatched store is first run");
            s.store = Wizard.Store.OK;
            check(!Wizard.firstRun(s), "usable store is not first run");
        });
        test("Wizard maps every selfcheck verdict", () -> {
            equal(Wizard.Check.NONE, Wizard.check(null));
            equal(Wizard.Check.PASS, Wizard.check(SelfCheck.Tier.PASS));
            equal(Wizard.Check.TRY, Wizard.check(SelfCheck.Tier.TRY));
            equal(Wizard.Check.REJECT, Wizard.check(SelfCheck.Tier.REJECT));
        });
        // M7-06 (docs/12 §5.6, docs/11 F-NET-07, F-NET-09).
        test("Wizard shows the network notice once, before the first networked boot", () -> {
            Wizard.State s = accepted();
            s.store = Wizard.Store.OK;
            equal(Wizard.Screen.BOOT, Wizard.boot(s));
            s.guestNet = true;
            equal(Wizard.Screen.NET_NOTICE, Wizard.boot(s));
            s.netNoticeSeen = true;
            equal(Wizard.Screen.BOOT, Wizard.boot(s));
            s.guestNet = false;
            equal(Wizard.Screen.BOOT, Wizard.boot(s));
            s.netNoticeSeen = false;
            equal(Wizard.Screen.BOOT, Wizard.boot(s));
        });
        test("Wizard gate opens only with the setting on and the notice seen", () -> {
            check(Wizard.netGate(true, true), "on and seen opens");
            check(!Wizard.netGate(true, false), "unseen stays shut");
            check(!Wizard.netGate(false, true), "off stays shut");
            check(!Wizard.netGate(false, false), "off and unseen stays shut");
        });
    }
}
