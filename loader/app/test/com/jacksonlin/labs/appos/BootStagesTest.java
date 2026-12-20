package com.jacksonlin.labs.appos;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import static com.jacksonlin.labs.appos.JvmTests.*;

final class BootStagesTest {
    private static final String ID34 = Systems.DEFAULT_ID;
    private static final String ID35 = "aosp35-arm64-r02";

    static void run(final File fixtures) {
        test("BootStages replays real Android 14 boot log in order", () -> {
            byte[] raw = Files.readAllBytes(new File(fixtures, "bootstages/android14-boot.txt").toPath());
            String text = new String(raw, StandardCharsets.UTF_8);
            BootStages tracker = new BootStages();
            BootStages.Update started = tracker.start(1000L);
            equal(BootStages.Stage.LOADING_IMAGE, started.snapshot.stage);
            check(started.stageAdvanced, "start should mark stageAdvanced");

            List<String> transitions = new ArrayList<>();
            int bootCompletions = 0;
            long now = 1000L;
            for (String line : text.split("\n", -1)) {
                now = parseKernelTimeMs(line, now);
                BootStages.Update u = tracker.feedLine(line, now);
                if (u.stageAdvanced) {
                    transitions.add(u.snapshot.stage.id + ":" + u.snapshot.ctlAttached);
                }
                if (u.bootCompletedNow) bootCompletions++;
                check(!u.stalledNow, "normal boot must not stall");
                check(!u.crashedNow, "normal boot must not crash");
            }
            equal(Arrays.asList(
                    "loading_image:true",
                    "starting_init:true",
                    "starting_services:true",
                    "boot_completed:true"), transitions);
            equal(1, bootCompletions);

            BootStages.Snapshot snap = tracker.snapshot();
            equal(BootStages.Stage.BOOT_COMPLETED, snap.stage);
            check(snap.bootCompleted && snap.ctlAttached && !snap.stalled && !snap.exited, "expected running completed state");
            equal(BootStages.Outcome.COMPLETED, snap.outcome);
            equal(null, snap.reason);
            equal(0, snap.zygoteRestarts);

            // Tick long after boot completed must never report stall.
            BootStages.Update afterLongRun = tracker.tick(now + BootStages.STALL_TIMEOUT_MS * 3);
            check(!afterLongRun.stalledNow && !afterLongRun.snapshot.stalled, "completed boot must never stall");

            // User shutdown from panel/notification is recorded as normal user_shutdown, not crashed.
            BootStages.Update ended = tracker.onExit(0, true, false, now + 5000L);
            check(ended.exitedNow && ended.shouldWriteRecord(), "exit must trigger record write");
            equal(BootStages.Outcome.USER_SHUTDOWN, ended.snapshot.outcome);
            equal(BootStages.Stage.BOOT_COMPLETED, ended.snapshot.stage);
            equal(null, ended.snapshot.reason);
            equal(Integer.valueOf(0), ended.snapshot.exitCode);
        });

        test("BootStages feedBytes handles arbitrary chunk splits across real Android 14 log", () -> {
            byte[] raw = Files.readAllBytes(new File(fixtures, "bootstages/android14-boot.txt").toPath());
            BootStages tracker = new BootStages();
            tracker.start(0L);
            int step = 17;
            int bootNowCount = 0;
            long t = 0L;
            for (int off = 0; off < raw.length; off += step) {
                int len = Math.min(step, raw.length - off);
                byte[] slice = Arrays.copyOfRange(raw, off, off + len);
                t += 5L;
                BootStages.Update u = tracker.feedBytes(slice, len, t);
                if (u.bootCompletedNow) bootNowCount++;
            }
            equal(1, bootNowCount);
            BootStages.Snapshot snap = tracker.snapshot();
            equal(BootStages.Stage.BOOT_COMPLETED, snap.stage);
            check(snap.ctlAttached && snap.bootCompleted, "byte replay should see ctl and boot_completed");
            equal(BootStages.Outcome.COMPLETED, snap.outcome);
            equal(null, snap.reason);
        });

        test("BootStages replays real Android 15 excerpt with graceful degradation and stall", () -> {
            byte[] raw = Files.readAllBytes(new File(fixtures, "bootstages/android15-excerpt.txt").toPath());
            String text = new String(raw, StandardCharsets.UTF_8);
            BootStages tracker = new BootStages();
            tracker.start(0L);
            long now = 0L;
            for (String line : text.split("\n", -1)) {
                now = parseKernelTimeMs(line, now);
                tracker.feedLine(line, now);
            }
            BootStages.Snapshot snap = tracker.snapshot();
            // ctl host line is absent in the spike excerpt, yet stage 2 and 3 advance cleanly.
            check(!snap.ctlAttached, "api35 test-harness excerpt has no ctl host line");
            equal(BootStages.Stage.STARTING_SERVICES, snap.stage);
            check(!snap.bootCompleted && !snap.stalled, "should wait in stage 3 before 300s");

            // 299.999 s after entering stage 3 is not stalled yet.
            long stage3At = snap.stageChangedAtMs;
            BootStages.Update justBefore = tracker.tick(stage3At + BootStages.STALL_TIMEOUT_MS - 1L);
            check(!justBefore.stalledNow && !justBefore.snapshot.stalled, "must not stall before 300s");

            // Exactly 300 s after entering stage 3 triggers STALLED once.
            BootStages.Update at300 = tracker.tick(stage3At + BootStages.STALL_TIMEOUT_MS);
            check(at300.stalledNow && at300.shouldWriteRecord(), "must trigger stall at 300s");
            equal(BootStages.Reason.STALLED, at300.snapshot.reason);
            equal(BootStages.Outcome.FAILED, at300.snapshot.outcome);
            equal(BootStages.Stage.STARTING_SERVICES, at300.snapshot.stage);

            // Subsequent ticks do not re-trigger stalledNow.
            BootStages.Update repeatTick = tracker.tick(stage3At + BootStages.STALL_TIMEOUT_MS + 1000L);
            check(!repeatTick.stalledNow && repeatTick.snapshot.stalled, "stall is edge-triggered");

            // Stopping a stalled instance preserves STALLED reason and adds exit code.
            BootStages.Update stopped = tracker.onExit(137, true, false, stage3At + BootStages.STALL_TIMEOUT_MS + 5000L);
            equal(BootStages.Outcome.FAILED, stopped.snapshot.outcome);
            equal(BootStages.Reason.STALLED, stopped.snapshot.reason);
            equal(Integer.valueOf(137), stopped.snapshot.exitCode);
        });

        test("BootStages detects zygote restart loop (>= 3 restarts in 10 min) as crashed", () -> {
            BootStages tracker = new BootStages();
            tracker.start(0L);
            tracker.feedLine("[    0.355178] init: init second stage started!", 355L);
            // Initial zygote start advances to stage 3 and does NOT count as a restart.
            BootStages.Update firstZygote = tracker.feedLine("[    5.341585] init: starting service 'zygote'...", 5341L);
            equal(BootStages.Stage.STARTING_SERVICES, firstZygote.snapshot.stage);
            equal(0, firstZygote.snapshot.zygoteRestarts);
            check(!firstZygote.crashedNow, "initial zygote start is not a crash");

            // Restarts #1 and #2 within 10 minutes do not trigger crash, and must NOT reset stageChangedAtMs.
            BootStages.Update r1 = tracker.feedLine("[   10.000000] init: starting service 'zygote'...", 10_000L);
            check(!r1.crashedNow && !r1.stageAdvanced, "1st restart should not trigger crash or advance");
            equal(1, r1.snapshot.zygoteRestarts);
            equal(5341L, r1.snapshot.stageChangedAtMs);

            BootStages.Update r2 = tracker.feedLine("[   15.000000] init: starting service 'zygote'...", 15_000L);
            check(!r2.crashedNow, "2nd restart should not trigger crash yet");
            equal(2, r2.snapshot.zygoteRestarts);
            equal(5341L, r2.snapshot.stageChangedAtMs);

            // Restart #3 within 10 minutes triggers CRASHED.
            BootStages.Update r3 = tracker.feedLine("[   20.000000] init: starting service 'zygote'...", 20_000L);
            check(r3.crashedNow && r3.shouldWriteRecord(), "3rd restart in 10m must trigger crashed");
            equal(BootStages.Reason.CRASHED, r3.snapshot.reason);
            equal(BootStages.Outcome.FAILED, r3.snapshot.outcome);
            equal(BootStages.Stage.STARTING_SERVICES, r3.snapshot.stage);
            equal(3, r3.snapshot.zygoteRestarts);

            // Simulate Android 15's 50 additional restarts: edge trigger stays quiet, count keeps advancing.
            for (int i = 4; i <= 53; i++) {
                BootStages.Update ri = tracker.feedLine("[  100.000000] init: starting service 'zygote'...", 20_000L + i * 4000L);
                check(!ri.crashedNow, "subsequent restarts must not re-fire crashedNow");
            }
            equal(53, tracker.snapshot().zygoteRestarts);

            // Even if user shuts down the looping instance, CRASHED is preserved.
            BootStages.Update ended = tracker.onExit(9, true, false, 270_000L);
            equal(BootStages.Outcome.FAILED, ended.snapshot.outcome);
            equal(BootStages.Reason.CRASHED, ended.snapshot.reason);
            equal(Integer.valueOf(9), ended.snapshot.exitCode);
        });

        test("BootStages zygote sliding window expires restarts older than 10 minutes", () -> {
            BootStages tracker = new BootStages();
            tracker.start(0L);
            tracker.feedLine("[    5.0] init: starting service 'zygote'...", 5_000L);
            tracker.feedLine("[   10.0] init: starting service 'zygote'...", 10_000L);   // restart 1
            tracker.feedLine("[   20.0] init: starting service 'zygote'...", 20_000L);   // restart 2
            // At 615 s, restart 1 (10 s) is > 600 s old and evicted; only {20 s, 615 s} remain.
            BootStages.Update r3 = tracker.feedLine("[  615.0] init: starting service 'zygote'...", 615_000L);
            check(!r3.crashedNow, "expired restart must not trigger crash");
            equal(null, r3.snapshot.reason);
            // At 619 s, {20 s, 615 s, 619 s} are all within 600 s -> triggers CRASHED.
            BootStages.Update r4 = tracker.feedLine("[  619.0] init: starting service 'zygote'...", 619_000L);
            check(r4.crashedNow, "3 restarts within 600s window must trigger crashed");
            equal(BootStages.Reason.CRASHED, r4.snapshot.reason);
        });

        test("BootStages missing markers degrade and stall clears upon later progress", () -> {
            BootStages tracker = new BootStages();
            tracker.start(100L);
            // Stall in stage 1 after 300 s.
            BootStages.Update stalled1 = tracker.tick(300_100L);
            check(stalled1.stalledNow, "should stall in stage 1");
            equal(BootStages.Reason.STALLED, stalled1.snapshot.reason);

            // Missing stages 1 & 2 markers: stage 3 marker directly advances and clears stall.
            BootStages.Update jump3 = tracker.feedLine("[  305.0] init: starting service 'zygote'...", 305_100L);
            check(jump3.stageAdvanced, "jumping directly to stage 3 must advance");
            equal(BootStages.Stage.STARTING_SERVICES, jump3.snapshot.stage);
            check(!jump3.snapshot.stalled, "advancing stage must clear stall");
            equal(null, jump3.snapshot.reason);

            // Older marker after stage 3 must never regress stage.
            BootStages.Update stale2 = tracker.feedLine("[  306.0] init: init second stage started!", 306_100L);
            check(!stale2.stageAdvanced, "earlier marker must not regress stage");
            equal(BootStages.Stage.STARTING_SERVICES, stale2.snapshot.stage);

            // Stall again in stage 3, then recover to stage 4.
            check(tracker.tick(605_100L).stalledNow, "should stall again in stage 3");
            BootStages.Update done = tracker.feedLine(
                    "[  610.0] init: processing action (sys.boot_completed=1)", 610_100L);
            check(done.bootCompletedNow && done.shouldWriteRecord(), "boot_completed should recover from stall");
            check(!done.snapshot.stalled && done.snapshot.bootCompleted, "stall cleared on completion");
            equal(BootStages.Outcome.COMPLETED, done.snapshot.outcome);
            equal(null, done.snapshot.reason);
        });

        test("BootStages distinguishes store_mismatch, exited_early, crashed, and user_shutdown", () -> {
            // 1. store_mismatch (StoreVersion.LOADER_SERVICE_LOST = 126)
            BootStages s1 = new BootStages();
            s1.start(0L);
            BootStages.Update u1 = s1.onExit(126, false, true, 50L);
            equal(BootStages.Outcome.FAILED, u1.snapshot.outcome);
            equal(BootStages.Reason.STORE_MISMATCH, u1.snapshot.reason);
            equal(Integer.valueOf(126), u1.snapshot.exitCode);

            // 2. exited_early (before stage 4, not user shutdown)
            BootStages s2 = new BootStages();
            s2.start(0L);
            s2.feedLine("init: init second stage started!", 200L);
            BootStages.Update u2 = s2.onExit(1, false, false, 500L);
            equal(BootStages.Outcome.FAILED, u2.snapshot.outcome);
            equal(BootStages.Reason.EXITED_EARLY, u2.snapshot.reason);
            equal(BootStages.Stage.STARTING_INIT, u2.snapshot.stage);

            // 3. cancelled before stage 4 by user (not an anomaly)
            BootStages s3 = new BootStages();
            s3.start(0L);
            s3.feedLine("init: init second stage started!", 200L);
            BootStages.Update u3 = s3.onExit(137, true, false, 600L);
            equal(BootStages.Outcome.USER_SHUTDOWN, u3.snapshot.outcome);
            equal(null, u3.snapshot.reason);

            // 4. crashed after stage 4 (unexpected exit, not user shutdown)
            BootStages s4 = new BootStages();
            s4.start(0L);
            s4.feedLine("init: processing action (sys.boot_completed=1)", 10_000L);
            BootStages.Update u4 = s4.onExit(139, false, false, 60_000L);
            equal(BootStages.Outcome.FAILED, u4.snapshot.outcome);
            equal(BootStages.Reason.CRASHED, u4.snapshot.reason);
            equal(BootStages.Stage.BOOT_COMPLETED, u4.snapshot.stage);
            equal(Integer.valueOf(139), u4.snapshot.exitCode);

            // 5. never started (process spawn threw)
            BootStages s5 = new BootStages();
            BootStages.Update u5 = s5.onExit(-1, false, false, 100L);
            equal(BootStages.Outcome.FAILED, u5.snapshot.outcome);
            equal(BootStages.Reason.EXITED_EARLY, u5.snapshot.reason);
            equal(BootStages.Stage.NONE, u5.snapshot.stage);
        });

        test("BootStages bounds untrusted overlong lines and flushes trailing line on exit", () -> {
            BootStages tracker = new BootStages();
            tracker.start(0L);
            // A 100 KiB hostile line with a marker placed after LINE_CAP must be truncated safely.
            StringBuilder huge = new StringBuilder(BootStages.LINE_CAP + 1024);
            for (int i = 0; i < BootStages.LINE_CAP + 64; i++) huge.append('A');
            huge.append(BootStages.MARKER_BOOT_COMPLETED).append('\n');
            byte[] hugeBytes = huge.toString().getBytes(StandardCharsets.ISO_8859_1);
            BootStages.Update uHuge = tracker.feedBytes(hugeBytes, hugeBytes.length, 100L);
            check(!uHuge.bootCompletedNow && !uHuge.snapshot.bootCompleted,
                    "marker past LINE_CAP must not match");
            equal(BootStages.Stage.LOADING_IMAGE, uHuge.snapshot.stage);

            // A normal marker on the next line still works, even without a trailing newline before exit.
            byte[] tail = ("init: init second stage started!").getBytes(StandardCharsets.ISO_8859_1);
            tracker.feedBytes(tail, tail.length, 200L);
            BootStages.Update exit = tracker.onExit(1, false, false, 300L);
            equal(BootStages.Stage.STARTING_INIT, exit.snapshot.stage);
            equal(BootStages.Reason.EXITED_EARLY, exit.snapshot.reason);

            // Non-monotonic clock never produces negative elapsedMs.
            BootStages mono = new BootStages();
            mono.start(5000L);
            BootStages.Update back = mono.feedLine("init: init second stage started!", 1000L);
            equal(0L, back.snapshot.elapsedMs);
            equal(BootStages.Stage.STARTING_INIT, back.snapshot.stage);
        });

        test("BootStages replays Android 15 excerpt with repeated zygote restarts as crashed", () -> {
            byte[] raw = Files.readAllBytes(new File(fixtures, "bootstages/android15-excerpt.txt").toPath());
            String text = new String(raw, StandardCharsets.UTF_8);
            BootStages tracker = new BootStages();
            tracker.start(0L);
            long now = 0L;
            for (String line : text.split("\n", -1)) {
                now = parseKernelTimeMs(line, now);
                tracker.feedLine(line, now);
            }
            equal(BootStages.Stage.STARTING_SERVICES, tracker.snapshot().stage);
            equal(0, tracker.snapshot().zygoteRestarts);

            // Real Android 15 spike observed 54 zygote starts in 270 s (~5 s apart) due to netd SIGABRT.
            int crashedTriggers = 0;
            for (int i = 1; i <= 53; i++) {
                now += 5000L;
                String restartLine = String.format(java.util.Locale.ROOT,
                        "[%9.6f] init: starting service 'zygote'...", now / 1000.0);
                BootStages.Update u = tracker.feedLine(restartLine, now);
                if (u.crashedNow) crashedTriggers++;
            }
            equal(1, crashedTriggers);
            equal(53, tracker.snapshot().zygoteRestarts);
            equal(BootStages.Reason.CRASHED, tracker.snapshot().reason);
            equal(BootStages.Stage.STARTING_SERVICES, tracker.snapshot().stage);
        });

        test("BootStages keepWaiting resets stall clock and recentLines bounds/sanitizes untrusted output", () -> {
            BootStages tracker = new BootStages();
            tracker.start(0L);
            tracker.feedLine("init: starting service 'zygote'", 10_000L);
            BootStages.Update u1 = tracker.tick(310_000L);
            check(u1.stalledNow && u1.snapshot.stalled, "stalled at 310s");
            equal(BootStages.Reason.STALLED, u1.snapshot.reason);

            BootStages.Update w = tracker.keepWaiting(320_000L);
            check(!w.snapshot.stalled, "keepWaiting clears stalled flag");
            equal(null, w.snapshot.reason);
            equal(320_000L, w.snapshot.stageChangedAtMs);

            // Not stalled before +300s, stalled again at 620s.
            check(!tracker.tick(619_999L).stalledNow, "not stalled before new 300s window");
            BootStages.Update u2 = tracker.tick(620_000L);
            check(u2.stalledNow && u2.snapshot.stalled, "stalled again after second 300s");

            // Confirming stalled shutdown preserves STALLED even if late console lines arrive during grace.
            check(tracker.confirmStalledShutdown(621_000L), "confirmStalledShutdown succeeds while stalled");
            tracker.markUserShutdown();
            tracker.feedLine("init: processing action (sys.boot_completed=1)", 622_000L);
            BootStages.Update uEnd = tracker.onExit(137, true, false, 623_000L);
            equal(BootStages.Outcome.FAILED, uEnd.snapshot.outcome);
            equal(BootStages.Reason.STALLED, uEnd.snapshot.reason);

            // If progress already resumed before confirmation, confirmStalledShutdown returns false.
            BootStages resumed = new BootStages();
            resumed.start(0L);
            resumed.tick(300_000L);
            resumed.feedLine("init: init second stage started!", 301_000L);
            check(!resumed.confirmStalledShutdown(302_000L), "cannot confirm after stall cleared");

            // Recent lines: keep at most 8, strip control/bidi, cap length.
            BootStages log = new BootStages();
            log.start(0L);
            for (int i = 1; i <= 12; i++) {
                log.feedLine("line-" + i + "\u001B[31m\u202E\ttext", i * 100L);
            }
            StringBuilder longLine = new StringBuilder();
            for (int i = 0; i < 300; i++) longLine.append('x');
            log.feedLine(longLine.toString(), 2000L);
            java.util.List<String> recent = log.recentLines();
            equal(BootStages.RECENT_LINES, recent.size());
            equal("line-6[31m text", recent.get(0));
            equal(BootStages.DISPLAY_LINE_CAP, recent.get(BootStages.RECENT_LINES - 1).length());
        });

        test("BootStages markUserShutdown handles guest clean shutdown and suppresses late stall", () -> {
            // 1. Guest-initiated clean shutdown after boot (e.g. reboot -p / Ctl shutdown event).
            BootStages guestPowerOff = new BootStages();
            guestPowerOff.start(0L);
            guestPowerOff.feedLine("init: processing action (sys.boot_completed=1)", 15_000L);
            guestPowerOff.markUserShutdown();
            BootStages.Update ended = guestPowerOff.onExit(137, false, false, 20_000L);
            equal(BootStages.Outcome.USER_SHUTDOWN, ended.snapshot.outcome);
            equal(BootStages.Stage.BOOT_COMPLETED, ended.snapshot.stage);
            equal(null, ended.snapshot.reason);

            // 2. User cancels boot just before 300 s threshold: grace period must not trigger new stall.
            BootStages cancelling = new BootStages();
            cancelling.start(0L);
            cancelling.feedLine("init: starting service 'zygote'...", 5_000L);
            cancelling.markUserShutdown();
            BootStages.Update duringGrace = cancelling.tick(5_000L + BootStages.STALL_TIMEOUT_MS + 10_000L);
            check(!duringGrace.stalledNow && !duringGrace.snapshot.stalled,
                    "shutdown grace must not trigger a new stall");
            BootStages.Update cancelled = cancelling.onExit(137, true, false, 320_000L);
            equal(BootStages.Outcome.USER_SHUTDOWN, cancelled.snapshot.outcome);
            equal(null, cancelled.snapshot.reason);

            // 3. Stall already confirmed BEFORE shutdown is preserved on exit.
            BootStages alreadyStalled = new BootStages();
            alreadyStalled.start(0L);
            alreadyStalled.feedLine("init: starting service 'zygote'...", 5_000L);
            check(alreadyStalled.tick(5_000L + BootStages.STALL_TIMEOUT_MS).stalledNow, "pre-shutdown stall");
            alreadyStalled.markUserShutdown();
            BootStages.Update stopped = alreadyStalled.onExit(137, true, false, 315_000L);
            equal(BootStages.Outcome.FAILED, stopped.snapshot.outcome);
            equal(BootStages.Reason.STALLED, stopped.snapshot.reason);
        });

        test("BootStages snapshot sequence strictly increases across state transitions", () -> {
            BootStages tracker = new BootStages();
            long s0 = tracker.start(0L).snapshot.sequence;
            long s1 = tracker.feedLine("appos-kernel: ctl host @test: attached", 50L).snapshot.sequence;
            long s2 = tracker.feedLine("init: init second stage started!", 200L).snapshot.sequence;
            long s3 = tracker.feedLine("init: starting service 'zygote'...", 5_000L).snapshot.sequence;
            long s4 = tracker.tick(5_000L + BootStages.STALL_TIMEOUT_MS).snapshot.sequence;
            long s5 = tracker.feedLine("init: processing action (sys.boot_completed=1)", 310_000L).snapshot.sequence;
            long s6 = tracker.onExit(0, true, false, 320_000L).snapshot.sequence;
            check(s0 < s1 && s1 < s2 && s2 < s3 && s3 < s4 && s4 < s5 && s5 < s6,
                    "sequence must strictly increase on every transition");
        });

        test("BootStages toRunRecord produces expected fields", () -> {
            BootStages tracker = new BootStages();
            tracker.start(1000L);
            tracker.feedLine("appos-kernel: ctl host @test: attached", 1050L);
            tracker.feedLine("init: processing action (sys.boot_completed=1)", 25_000L);
            RunRecord rec = tracker.snapshot().toRunRecord(ID34, 1735689600000L, "0.2.0 (2)");
            equal(ID34, rec.imageId);
            equal(BootStages.Outcome.COMPLETED, rec.outcome);
            equal(BootStages.Stage.BOOT_COMPLETED, rec.stage);
            equal(null, rec.reason);
            equal(null, rec.exitCode);
            equal(24_000L, rec.elapsedMs);
            equal(0, rec.zygoteRestarts);
            equal("0.2.0 (2)", rec.appVersion);
        });
    }

    /** Extracts Android kmsg timestamp like "[   24.017237] ..." into milliseconds, or keeps fallback. */
    private static long parseKernelTimeMs(String line, long fallbackMs) {
        if (line == null || line.length() < 4 || line.charAt(0) != '[') return fallbackMs;
        int close = line.indexOf(']');
        if (close <= 1 || close > 24) return fallbackMs;
        String num = line.substring(1, close).trim();
        try {
            double seconds = Double.parseDouble(num);
            long ms = Math.round(seconds * 1000.0);
            return Math.max(fallbackMs, ms);
        } catch (NumberFormatException ignored) {
            return fallbackMs;
        }
    }
}
