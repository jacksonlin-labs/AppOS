package com.jacksonlin.labs.appos;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * M9-07 (01-方案 D9, D10, §4.2): pure-Java boot stage and anomaly tracker fed from the
 * resident guest's console byte stream and a 1 s periodic tick.
 *
 * <p>All four stage markers live in {@link #MARKERS}. Missing earlier markers degrade
 * gracefully: seeing a later stage's marker advances directly to that stage without a false
 * stall. Console bytes come from an untrusted guest, so lines are capped at {@link #LINE_CAP}
 * characters and matched solely by fixed ASCII prefix/substring checks.
 */
final class BootStages {
    /** Unified stall threshold across all boot stages (01-方案 D10: 300 s = 5 min). */
    static final long STALL_TIMEOUT_MS = 300_000L;
    /** Sliding window for detecting repeated zygote restarts (01-方案 D10: 10 min). */
    static final long ZYGOTE_WINDOW_MS = 600_000L;
    /** Number of zygote restarts within {@link #ZYGOTE_WINDOW_MS} that triggers {@code crashed}. */
    static final int ZYGOTE_RESTART_THRESHOLD = 3;
    /** Maximum console line length kept in memory (same bound as {@link Smoke}). */
    static final int LINE_CAP = 8192;
    /** Number of recent sanitized console lines kept for boot-progress's log viewer (DESIGN.md §5). */
    static final int RECENT_LINES = 8;
    /** Maximum length of one sanitized console line displayed in the UI. */
    static final int DISPLAY_LINE_CAP = 160;

    // Centralized marker table strings (01-方案 D9; verified across API 30-37 in M9-01).
    static final String MARKER_CTL_PREFIX = "appos-kernel: ctl host ";
    static final String MARKER_CTL_SUFFIX = ": attached";
    static final String MARKER_INIT_SECOND_STAGE = "init: init second stage started!";
    static final String MARKER_ZYGOTE_START = "init: starting service 'zygote'";
    static final String MARKER_BOOT_COMPLETED = "init: processing action (sys.boot_completed=1)";

    enum Stage {
        NONE(0, "none"),
        LOADING_IMAGE(1, "loading_image"),
        STARTING_INIT(2, "starting_init"),
        STARTING_SERVICES(3, "starting_services"),
        BOOT_COMPLETED(4, "boot_completed");

        final int number;
        final String id;

        Stage(int number, String id) {
            this.number = number;
            this.id = id;
        }

        static Stage fromId(String id) {
            if (id == null) return null;
            for (Stage s : values()) {
                if (s.id.equals(id)) return s;
            }
            return null;
        }
    }

    /** The five structured anomaly reason codes (01-方案 D10). */
    enum Reason {
        UNPACK_UNSUPPORTED("unpack_unsupported"),
        STORE_MISMATCH("store_mismatch"),
        EXITED_EARLY("exited_early"),
        STALLED("stalled"),
        CRASHED("crashed");

        final String code;

        Reason(String code) {
            this.code = code;
        }

        static Reason fromCode(String code) {
            if (code == null) return null;
            for (Reason r : values()) {
                if (r.code.equals(code)) return r;
            }
            return null;
        }
    }

    /** High-level run outcome stored in {@code last-run.json}. */
    enum Outcome {
        COMPLETED("completed"),
        USER_SHUTDOWN("user_shutdown"),
        FAILED("failed");

        final String id;

        Outcome(String id) {
            this.id = id;
        }

        static Outcome fromId(String id) {
            if (id == null) return null;
            for (Outcome o : values()) {
                if (o.id.equals(id)) return o;
            }
            return null;
        }
    }

    /** One entry in the centralized boot-stage marker table. */
    static final class Marker {
        final Stage stage;
        final String prefix;
        final String contains;

        Marker(Stage stage, String prefix, String contains) {
            this.stage = stage;
            this.prefix = prefix;
            this.contains = contains;
        }

        boolean matches(String line) {
            if (line == null || line.isEmpty()) return false;
            int from = 0;
            if (prefix != null) {
                if (!line.startsWith(prefix)) return false;
                from = prefix.length();
            }
            return contains == null || line.indexOf(contains, from) >= 0;
        }
    }

    /** Single source of truth for the four boot-stage console markers (01-方案 D9). */
    static final List<Marker> MARKERS = Collections.unmodifiableList(Arrays.asList(
            new Marker(Stage.LOADING_IMAGE, MARKER_CTL_PREFIX, MARKER_CTL_SUFFIX),
            new Marker(Stage.STARTING_INIT, null, MARKER_INIT_SECOND_STAGE),
            new Marker(Stage.STARTING_SERVICES, null, MARKER_ZYGOTE_START),
            new Marker(Stage.BOOT_COMPLETED, null, MARKER_BOOT_COMPLETED)
    ));

    /** Immutable point-in-time view of a boot/run session. */
    static final class Snapshot {
        final long sequence;
        final Stage stage;
        final boolean started;
        final boolean ctlAttached;
        final boolean bootCompleted;
        final boolean stalled;
        final boolean exited;
        final Outcome outcome;
        final Reason reason;
        final Integer exitCode;
        final long startedAtMs;
        final long stageChangedAtMs;
        final long elapsedMs;
        final int zygoteRestarts;

        Snapshot(long sequence, Stage stage, boolean started, boolean ctlAttached, boolean bootCompleted,
                boolean stalled, boolean exited, Outcome outcome, Reason reason, Integer exitCode,
                long startedAtMs, long stageChangedAtMs, long elapsedMs, int zygoteRestarts) {
            this.sequence = sequence;
            this.stage = stage;
            this.started = started;
            this.ctlAttached = ctlAttached;
            this.bootCompleted = bootCompleted;
            this.stalled = stalled;
            this.exited = exited;
            this.outcome = outcome;
            this.reason = reason;
            this.exitCode = exitCode;
            this.startedAtMs = startedAtMs;
            this.stageChangedAtMs = stageChangedAtMs;
            this.elapsedMs = elapsedMs;
            this.zygoteRestarts = zygoteRestarts;
        }

        RunRecord toRunRecord(String imageId, long wallTimeMs, String appVersion) {
            Outcome recOutcome = outcome != null ? outcome : (bootCompleted ? Outcome.COMPLETED : Outcome.FAILED);
            return new RunRecord(RunRecord.SCHEMA_VERSION, imageId, recOutcome, stage, reason,
                    exitCode, wallTimeMs, elapsedMs, zygoteRestarts, appVersion);
        }
    }

    /** Edge-triggered notifications returned by mutating methods so callers can log/persist outside locks. */
    static final class Update {
        final Snapshot snapshot;
        final boolean stageAdvanced;
        final boolean bootCompletedNow;
        final boolean stalledNow;
        final boolean crashedNow;
        final boolean exitedNow;

        Update(Snapshot snapshot, boolean stageAdvanced, boolean bootCompletedNow,
                boolean stalledNow, boolean crashedNow, boolean exitedNow) {
            this.snapshot = snapshot;
            this.stageAdvanced = stageAdvanced;
            this.bootCompletedNow = bootCompletedNow;
            this.stalledNow = stalledNow;
            this.crashedNow = crashedNow;
            this.exitedNow = exitedNow;
        }

        boolean shouldWriteRecord() {
            return bootCompletedNow || stalledNow || crashedNow || exitedNow;
        }
    }

    private final StringBuilder lineBuf = new StringBuilder();
    private final ArrayDeque<Long> zygoteRestartWindow = new ArrayDeque<>();
    private final ArrayDeque<String> recentLines = new ArrayDeque<>(RECENT_LINES);
    private long sequence;
    private Stage stage = Stage.NONE;
    private boolean started;
    private boolean ctlAttached;
    private boolean zygoteSeen;
    private boolean bootCompleted;
    private boolean stalled;
    private boolean stalledConfirmed;
    private boolean zygoteCrashed;
    private boolean userShutdownRequested;
    private boolean exited;
    private Outcome outcome;
    private Reason reason;
    private Integer exitCode;
    private long startedAtMs;
    private long stageChangedAtMs;
    private long lastNowMs;
    private int totalZygoteRestarts;

    private long clampNow(long nowMs) {
        if (!started) {
            lastNowMs = nowMs;
            return nowMs;
        }
        if (nowMs < lastNowMs) return lastNowMs;
        lastNowMs = nowMs;
        return nowMs;
    }

    private Snapshot captureLocked(long nowMs) {
        long elapsed = started ? Math.max(0L, nowMs - startedAtMs) : 0L;
        return new Snapshot(sequence, stage, started, ctlAttached, bootCompleted, stalled, exited,
                outcome, reason, exitCode, startedAtMs, stageChangedAtMs, elapsed, totalZygoteRestarts);
    }

    /** Marks the resident process as started at stage 1 ({@link Stage#LOADING_IMAGE}). */
    synchronized Update start(long nowMs) {
        sequence++;
        started = true;
        startedAtMs = nowMs;
        stageChangedAtMs = nowMs;
        lastNowMs = nowMs;
        stage = Stage.LOADING_IMAGE;
        return new Update(captureLocked(nowMs), true, false, false, false, false);
    }

    /** Records an intentional shutdown (panel, notification, data action, or guest clean reboot(2)).
     * Suppresses new stall detections during the shutdown grace period while preserving any
     * anomaly already confirmed before shutdown began. */
    synchronized void markUserShutdown() {
        userShutdownRequested = true;
    }

    /** Returns the latest state snapshot without advancing time. */
    synchronized Snapshot snapshot() {
        return captureLocked(lastNowMs);
    }

    /** Returns up to {@link #RECENT_LINES} sanitized recent console lines (untrusted guest input). */
    synchronized List<String> recentLines() {
        return Collections.unmodifiableList(new ArrayList<>(recentLines));
    }

    /** Locks an active stall as the final failure when the user picks 「关机并查看原因」.
     * Returns true if the boot was still stalled (false if progress already resumed). */
    synchronized boolean confirmStalledShutdown(long nowMs) {
        clampNow(nowMs);
        if (!stalled || exited || bootCompleted) return false;
        stalledConfirmed = true;
        reason = Reason.STALLED;
        outcome = Outcome.FAILED;
        return true;
    }

    /** Resets the 300 s stall timer when the user picks 「继续等待」 (01-方案 D10). */
    synchronized Update keepWaiting(long nowMs) {
        long t = clampNow(nowMs);
        if (!started || exited || bootCompleted || zygoteCrashed || stalledConfirmed) {
            return new Update(captureLocked(t), false, false, false, false, false);
        }
        sequence++;
        stageChangedAtMs = t;
        clearStallLocked();
        return new Update(captureLocked(t), false, false, false, false, false);
    }

    /** Feeds raw console bytes across arbitrary read boundaries. */
    synchronized Update feedBytes(byte[] buf, int len, long nowMs) {
        if (buf == null || len <= 0 || exited) {
            long t = clampNow(nowMs);
            return new Update(captureLocked(t), false, false, false, false, false);
        }
        long t = clampNow(nowMs);
        int take = Math.min(len, buf.length);
        // ISO-8859-1 maps each byte 1:1 so fixed ASCII markers survive arbitrary byte splits.
        String chunk = new String(buf, 0, take, StandardCharsets.ISO_8859_1);
        boolean stageAdv = false;
        boolean bootNow = false;
        boolean crashNow = false;
        int from = 0;
        while (from < chunk.length()) {
            int nl = chunk.indexOf('\n', from);
            if (nl < 0) {
                appendBounded(chunk, from, chunk.length());
                break;
            }
            appendBounded(chunk, from, nl);
            int flags = processLineLocked(consumeLineLocked(), t);
            stageAdv |= (flags & FLAG_STAGE) != 0;
            bootNow |= (flags & FLAG_BOOT) != 0;
            crashNow |= (flags & FLAG_CRASH) != 0;
            from = nl + 1;
        }
        if (stageAdv || bootNow || crashNow) sequence++;
        return new Update(captureLocked(t), stageAdv, bootNow, false, crashNow, false);
    }

    /** Feeds one complete console line (without requiring a trailing newline). */
    synchronized Update feedLine(String line, long nowMs) {
        long t = clampNow(nowMs);
        if (exited || line == null) {
            return new Update(captureLocked(t), false, false, false, false, false);
        }
        String bounded = line.length() > LINE_CAP ? line.substring(0, LINE_CAP) : line;
        if (bounded.endsWith("\r")) bounded = bounded.substring(0, bounded.length() - 1);
        int flags = processLineLocked(bounded, t);
        if (flags != 0) sequence++;
        return new Update(captureLocked(t),
                (flags & FLAG_STAGE) != 0,
                (flags & FLAG_BOOT) != 0,
                false,
                (flags & FLAG_CRASH) != 0,
                false);
    }

    /** Evaluates the 300 s stall timeout at {@code nowMs} (called every 1 s while booting). */
    synchronized Update tick(long nowMs) {
        long t = clampNow(nowMs);
        if (!started || exited || bootCompleted || stalled || zygoteCrashed || userShutdownRequested) {
            return new Update(captureLocked(t), false, false, false, false, false);
        }
        if (t - stageChangedAtMs >= STALL_TIMEOUT_MS) {
            sequence++;
            stalled = true;
            reason = Reason.STALLED;
            outcome = Outcome.FAILED;
            return new Update(captureLocked(t), false, false, true, false, false);
        }
        return new Update(captureLocked(t), false, false, false, false, false);
    }

    /** Finalizes the run when the resident process exits. */
    synchronized Update onExit(int code, boolean userShutdown, boolean storeMismatch, long nowMs) {
        long t = clampNow(nowMs);
        if (exited) {
            return new Update(captureLocked(t), false, false, false, false, false);
        }
        boolean stageAdv = false;
        boolean bootNow = false;
        boolean crashNow = false;
        if (lineBuf.length() > 0) {
            int flags = processLineLocked(consumeLineLocked(), t);
            stageAdv = (flags & FLAG_STAGE) != 0;
            bootNow = (flags & FLAG_BOOT) != 0;
            crashNow = (flags & FLAG_CRASH) != 0;
        }
        sequence++;
        exited = true;
        exitCode = Integer.valueOf(code);
        boolean cleanShutdown = userShutdown || userShutdownRequested;
        if (storeMismatch) {
            outcome = Outcome.FAILED;
            reason = Reason.STORE_MISMATCH;
        } else if (zygoteCrashed) {
            outcome = Outcome.FAILED;
            reason = Reason.CRASHED;
        } else if (stalled || stalledConfirmed) {
            outcome = Outcome.FAILED;
            reason = Reason.STALLED;
        } else if (cleanShutdown) {
            outcome = Outcome.USER_SHUTDOWN;
            reason = null;
        } else if (bootCompleted) {
            outcome = Outcome.FAILED;
            reason = Reason.CRASHED;
        } else {
            outcome = Outcome.FAILED;
            reason = Reason.EXITED_EARLY;
        }
        return new Update(captureLocked(t), stageAdv, bootNow, false, crashNow, true);
    }

    private void appendBounded(String chunk, int start, int end) {
        int remaining = LINE_CAP - lineBuf.length();
        if (remaining <= 0) return;
        int len = Math.min(remaining, end - start);
        if (len > 0) lineBuf.append(chunk, start, start + len);
    }

    private String consumeLineLocked() {
        int len = lineBuf.length();
        if (len > 0 && lineBuf.charAt(len - 1) == '\r') len--;
        String line = lineBuf.substring(0, len);
        lineBuf.setLength(0);
        return line;
    }

    private static final int FLAG_STAGE = 1;
    private static final int FLAG_BOOT = 2;
    private static final int FLAG_CRASH = 4;

    private int processLineLocked(String line, long nowMs) {
        if (line.isEmpty()) return 0;
        String safe = sanitizeForDisplay(line);
        if (!safe.isEmpty()) {
            if (recentLines.size() >= RECENT_LINES) recentLines.removeFirst();
            recentLines.addLast(safe);
        }
        int flags = 0;
        for (Marker marker : MARKERS) {
            if (!marker.matches(line)) continue;
            switch (marker.stage) {
                case LOADING_IMAGE:
                    if (!ctlAttached) {
                        ctlAttached = true;
                        if (stage.number < Stage.LOADING_IMAGE.number) {
                            stage = Stage.LOADING_IMAGE;
                        }
                        if (stage == Stage.LOADING_IMAGE) {
                            stageChangedAtMs = nowMs;
                            clearStallLocked();
                        }
                        flags |= FLAG_STAGE;
                    }
                    break;
                case STARTING_INIT:
                    if (stage.number < Stage.STARTING_INIT.number) {
                        stage = Stage.STARTING_INIT;
                        stageChangedAtMs = nowMs;
                        clearStallLocked();
                        flags |= FLAG_STAGE;
                    }
                    break;
                case STARTING_SERVICES:
                    if (!zygoteSeen) {
                        zygoteSeen = true;
                        if (stage.number < Stage.STARTING_SERVICES.number) {
                            stage = Stage.STARTING_SERVICES;
                            stageChangedAtMs = nowMs;
                            clearStallLocked();
                            flags |= FLAG_STAGE;
                        }
                    } else {
                        // Subsequent zygote starts do not advance stage or reset the stall clock.
                        totalZygoteRestarts++;
                        while (!zygoteRestartWindow.isEmpty()
                                && nowMs - zygoteRestartWindow.peekFirst() > ZYGOTE_WINDOW_MS) {
                            zygoteRestartWindow.removeFirst();
                        }
                        if (zygoteRestartWindow.size() >= ZYGOTE_RESTART_THRESHOLD) {
                            zygoteRestartWindow.removeFirst();
                        }
                        zygoteRestartWindow.addLast(nowMs);
                        if (!zygoteCrashed && zygoteRestartWindow.size() >= ZYGOTE_RESTART_THRESHOLD) {
                            zygoteCrashed = true;
                            stalled = false;
                            reason = Reason.CRASHED;
                            outcome = Outcome.FAILED;
                            flags |= FLAG_CRASH;
                        }
                    }
                    break;
                case BOOT_COMPLETED:
                    if (!bootCompleted) {
                        bootCompleted = true;
                        if (stage.number < Stage.BOOT_COMPLETED.number) {
                            stage = Stage.BOOT_COMPLETED;
                        }
                        stageChangedAtMs = nowMs;
                        clearStallLocked();
                        if (!zygoteCrashed) {
                            outcome = Outcome.COMPLETED;
                            reason = null;
                        }
                        flags |= FLAG_STAGE | FLAG_BOOT;
                    }
                    break;
                default:
                    break;
            }
        }
        return flags;
    }

    private void clearStallLocked() {
        if (stalled && !stalledConfirmed) {
            stalled = false;
            if (!zygoteCrashed) {
                reason = null;
                outcome = bootCompleted ? Outcome.COMPLETED : null;
            }
        }
    }

    /** Strips control/bidi characters and caps length before displaying untrusted guest console text. */
    static String sanitizeForDisplay(String raw) {
        if (raw == null || raw.isEmpty()) return "";
        StringBuilder out = new StringBuilder(Math.min(raw.length(), DISPLAY_LINE_CAP));
        for (int i = 0; i < raw.length() && out.length() < DISPLAY_LINE_CAP; i++) {
            char c = raw.charAt(i);
            if (c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F)
                    || (c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069)
                    || c == 0x200E || c == 0x200F || c == 0x061C) {
                if (c == '\t') out.append(' ');
                continue;
            }
            out.append(c);
        }
        return out.toString().trim();
    }
}
