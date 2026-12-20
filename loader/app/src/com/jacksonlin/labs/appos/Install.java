package com.jacksonlin.labs.appos;

import com.jacksonlin.labs.appos.adb.AdbConnection;
import com.jacksonlin.labs.appos.adb.ShellResult;
import com.jacksonlin.labs.appos.adb.SyncClient;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * M6-10: an APK set into the guest through its adbd (docs/12 §6.4; docs/10 T3; docs/11
 * F-APP-01..04). The steps: the host-side check ({@link ApkCheck}), {@code sync:} into
 * {@code /data/local/tmp/appos-install/<random>/}, {@code pm install -r} for one APK or
 * {@code pm install-create -r} / {@code install-write} / {@code install-commit} for a set,
 * {@code pm}'s answer put into words ({@link InstallText}), the directory removed. Then
 * {@link #open}: {@code cmd package resolve-activity --brief} for the entry and {@code am start}.
 *
 * <p>Nothing here uses an Android class: the JVM tests run it over a scripted adbd, and the
 * research tool over a real one. What the guest answers is untrusted: only the names this
 * class makes (hex directory, numbered files, a session number it parsed as an int, a package
 * name that passed {@link #PACKAGE}) ever reach a shell command; pm's text is cleaned and
 * bounded by InstallText before anyone sees it.
 */
final class Install {
    private Install() {}

    static final String STAGE_ROOT = "/data/local/tmp/appos-install";
    static final Pattern PACKAGE = Pattern.compile("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+");
    /** A launcher component as resolve-activity --brief prints it. */
    static final Pattern COMPONENT = Pattern.compile(
            "([A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)+)/([A-Za-z0-9_.$]{1,255})");
    private static final Pattern STAGE_DIR = Pattern.compile(Pattern.quote(STAGE_ROOT) + "/[0-9a-f]{16}");

    /** One file of the set. */
    interface Part {
        long size();
        InputStream open() throws IOException;
    }

    static Part file(final File file) {
        return new Part() {
            @Override public long size() { return file.length(); }
            @Override public InputStream open() throws IOException { return new FileInputStream(file); }
        };
    }

    enum Step { CHECK, CONNECT, PUSH, INSTALL, CLEAN, DONE }

    /** Called on the installing thread. pushed / total are bytes during PUSH, else 0. */
    interface Listener { void step(Step step, long pushed, long total); }

    static final Listener QUIET = new Listener() {
        @Override public void step(Step step, long pushed, long total) { }
    };

    /** How a job ended, for the page and for release-smoke's record. */
    static final class Result {
        /** CHECK: the host-side check refused it; ADB: the guest's adbd failed us; PM: pm answered. */
        enum Kind { OK, CHECK, ADB, PM }
        final Kind kind;
        final String packageName;
        final ApkCheck.Verdict verdict;     // CHECK
        final InstallText.Outcome outcome;  // PM or OK
        final String error;                 // ADB: the IOException's text (ours or the codec's)
        final String step;                  // the pm step that answered (install, install-create, ...)
        final boolean cleaned;              // the staging directory is gone (or was never made)

        Result(Kind kind, String packageName, ApkCheck.Verdict verdict, InstallText.Outcome outcome,
               String error, String step, boolean cleaned) {
            this.kind = kind;
            this.packageName = packageName;
            this.verdict = verdict;
            this.outcome = outcome;
            this.error = error;
            this.step = step;
            this.cleaned = cleaned;
        }

        boolean ok() { return kind == Kind.OK; }

        String message(boolean zh) {
            switch (kind) {
                case OK: case PM: return outcome.message(zh);
                case CHECK: return verdict.message(zh);
                default: return adbMessage(error, zh);
            }
        }
    }

    /** adbd unreachable or the stream failed: what to do about it (docs/12 §6.3, the lifecycle). */
    static String adbMessage(String error, boolean zh) {
        String why = InstallText.parse(1, error == null ? "" : error, "").raw;
        return zh ? "连不上客户机里的 adbd：" + why + "\n等客户机开机完成后再试；如果在客户机里关掉了 USB 调试，"
                + "请在客户机的「设置 → 系统 → 开发者选项」里重新打开。"
                : "Could not reach the guest's adbd: " + why + "\nTry again once the guest has finished booting;"
                + " if USB debugging was turned off in the guest, turn it on again in the guest's"
                + " Settings > System > Developer options.";
    }

    /** The check of a set (ApkCheck.read on each file); a file it cannot read is a CHECK result. */
    static Checked check(List<File> files) {
        List<ApkCheck.Apk> apks = new ArrayList<ApkCheck.Apk>();
        for (File file : files) {
            try {
                apks.add(ApkCheck.read(file));
            } catch (IOException error) {
                return new Checked(null, null, error.getMessage() == null ? error.toString() : error.getMessage());
            }
        }
        return new Checked(apks, ApkCheck.judge(apks), null);
    }

    /** ApkCheck's view of the set: the base first, then the splits in the order given. */
    static final class Checked {
        final List<ApkCheck.Apk> apks;
        final ApkCheck.Verdict verdict;
        /** A file that is not an APK at all (ApkCheck.BadApk's text), else null. */
        final String unreadable;
        Checked(List<ApkCheck.Apk> apks, ApkCheck.Verdict verdict, String unreadable) {
            this.apks = apks;
            this.verdict = verdict;
            this.unreadable = unreadable;
        }
        boolean ok() { return unreadable == null && verdict.ok(); }

        String message(boolean zh) {
            if (unreadable != null) {
                String why = InstallText.parse(1, unreadable, "").raw;
                return zh ? "选中的文件不是可用的 APK：" + why : "A chosen file is not a usable APK: " + why;
            }
            return verdict.message(zh);
        }

        /** The indexes of the files, base first. */
        List<Integer> order() {
            List<Integer> order = new ArrayList<Integer>();
            for (int n = 0; n < apks.size(); n++) if (apks.get(n).split == null) order.add(n);
            for (int n = 0; n < apks.size(); n++) if (apks.get(n).split != null) order.add(n);
            return order;
        }
    }

    /** A fresh staging directory: 64 random bits as 16 hex digits. */
    static String stageDir(Random random) {
        return String.format(java.util.Locale.ROOT, "%s/%016x", STAGE_ROOT, random.nextLong());
    }

    private static String text(byte[] b) { return new String(b, StandardCharsets.UTF_8); }

    private static final class PmFailed extends Exception {
        final InstallText.Outcome outcome;
        final String step;
        PmFailed(InstallText.Outcome outcome, String step) { this.outcome = outcome; this.step = step; }
    }

    private static InstallText.Outcome pm(AdbConnection adb, String step, String command) throws IOException, PmFailed {
        ShellResult r = adb.shell(command);
        InstallText.Outcome outcome = InstallText.parse(r.exitCode, text(r.stdout), text(r.stderr));
        if (!outcome.success) throw new PmFailed(outcome, step);
        return outcome;
    }

    /**
     * Pushes parts (base first; the caller checked them) and installs them as packageName. The
     * connection is the caller's: closing it from another thread (a timeout) ends this with
     * an ADB result. The staging directory is removed in every case where the stream lives.
     * mtime (seconds) goes into each sync DONE; random names the directory.
     */
    static Result run(AdbConnection adb, String packageName, List<? extends Part> parts, Random random,
                      int mtime, Listener listener) {
        if (packageName == null || !PACKAGE.matcher(packageName).matches() || parts.isEmpty())
            throw new IllegalArgumentException("install: no checked set");
        String dir = stageDir(random);
        long total = 0;
        for (Part part : parts) total += part.size();
        List<String> paths = new ArrayList<String>();
        for (int n = 0; n < parts.size(); n++) paths.add(dir + "/" + (n == 0 ? "base" : "split" + n) + ".apk");
        Result result;
        boolean made = false;
        try {
            listener.step(Step.PUSH, 0, total);
            // The directories first, one level at a time: adbd's own secure_mkdirs (a SEND into
            // a missing directory) and mkdir -p both stop at /data/local today, whose mkdir the
            // guest kernel answers EACCES rather than EEXIST (research/m6/m6-10/notes.md).
            made = true;
            ShellResult mkdir = adb.shell("mkdir -m 700 " + STAGE_ROOT + " 2>/dev/null; mkdir -m 700 " + dir);
            if (mkdir.exitCode != 0)
                throw new IOException("mkdir " + dir + ": " + InstallText.parse(1, text(mkdir.stdout), text(mkdir.stderr)).raw);
            long pushed = 0;
            try (SyncClient sync = adb.sync()) {
                for (int n = 0; n < parts.size(); n++) {
                    try (InputStream in = new Counting(parts.get(n).open(), pushed, total, listener)) {
                        sync.push(in, paths.get(n), 0644, mtime);
                    }
                    pushed += parts.get(n).size();
                }
            }
            listener.step(Step.INSTALL, 0, 0);
            InstallText.Outcome outcome;
            String step;
            if (parts.size() == 1) {
                step = "install";
                outcome = pm(adb, step, "pm install -r " + paths.get(0));
            } else {
                step = "install-create";
                InstallText.Outcome created = pm(adb, step, "pm install-create -r");
                int session = InstallText.sessionId(created.raw);
                if (session < 0) throw new PmFailed(created, step);
                try {
                    for (int n = 0; n < parts.size(); n++) {
                        step = "install-write";
                        pm(adb, step, "pm install-write " + session + " " + (n == 0 ? "base" : "split" + n)
                                + " " + paths.get(n));
                    }
                    step = "install-commit";
                    outcome = pm(adb, step, "pm install-commit " + session);
                } catch (PmFailed | IOException error) {
                    try { adb.shell("pm install-abandon " + session); } catch (IOException ignored) { }
                    throw error;
                }
            }
            result = new Result(Result.Kind.OK, packageName, null, outcome, null, step, false);
        } catch (PmFailed failed) {
            result = new Result(Result.Kind.PM, packageName, null, failed.outcome, null, failed.step, false);
        } catch (IOException error) {
            result = new Result(Result.Kind.ADB, packageName, null, null,
                    error.getMessage() == null ? error.toString() : error.getMessage(), null, false);
        }
        listener.step(Step.CLEAN, 0, 0);
        boolean cleaned = !made || clean(adb, dir);
        listener.step(Step.DONE, 0, 0);
        return new Result(result.kind, result.packageName, null, result.outcome, result.error, result.step, cleaned);
    }

    /** rm -rf of this job's directory (and, once empty, the root); true when it is gone. */
    static boolean clean(AdbConnection adb, String dir) {
        if (!STAGE_DIR.matcher(dir).matches()) throw new IllegalArgumentException("not a staging directory");
        try {
            ShellResult r = adb.shell("rm -rf " + dir + "; rmdir " + STAGE_ROOT + " 2>/dev/null; test ! -e " + dir);
            return r.exitCode == 0;
        } catch (IOException error) {
            return false;
        }
    }

    /** The launcher entry of packageName, or null (none, or an answer that is not one). */
    static String resolve(AdbConnection adb, String packageName) throws IOException {
        if (!PACKAGE.matcher(packageName).matches()) throw new IllegalArgumentException("bad package name");
        ShellResult r = adb.shell("cmd package resolve-activity --brief -a android.intent.action.MAIN"
                + " -c android.intent.category.LAUNCHER " + packageName);
        if (r.exitCode != 0) return null;
        List<String> lines = new ArrayList<String>();
        for (String line : InstallText.parse(0, text(r.stdout), "").raw.split("\n")) {
            if (!line.trim().isEmpty()) lines.add(line.trim());
        }
        if (lines.isEmpty()) return null;
        Matcher m = COMPONENT.matcher(lines.get(lines.size() - 1));
        if (!m.matches() || !m.group(1).equals(packageName)) return null;
        return m.group();
    }

    /** "打开": what happened, for the page. */
    static final class Opened {
        final String component;   // null: no launcher entry
        final int exit;           // am start's exit, -1 when not run
        final String text;        // am's cleaned output
        Opened(String component, int exit, String text) {
            this.component = component;
            this.exit = exit;
            this.text = text;
        }
        boolean ok() { return component != null && exit == 0 && !text.contains("Error"); }

        String message(boolean zh) {
            if (component == null)
                return zh ? "没找到这个应用的启动入口：它装上了，但没有桌面图标。请在客户机的桌面或设置里找它。"
                        : "This app has no launcher entry: it is installed but has no icon. Look for it in the guest.";
            if (ok()) return zh ? "已在客户机里打开。" : "Opened in the guest.";
            return (zh ? "没能打开：" : "Could not open it: ") + text;
        }
    }

    static Opened open(AdbConnection adb, String packageName) throws IOException {
        String component = resolve(adb, packageName);
        if (component == null) return new Opened(null, -1, "");
        ShellResult r = adb.shell("am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER"
                + " -f 0x10200000 -n " + component);
        InstallText.Outcome cleaned = InstallText.parse(r.exitCode, text(r.stdout), text(r.stderr));
        return new Opened(component, r.exitCode, cleaned.raw);
    }

    /** Reports PUSH progress as the bytes go by, at most every 256 KiB. */
    private static final class Counting extends InputStream {
        private final InputStream in;
        private final long total;
        private final Listener listener;
        private long done, reported;
        Counting(InputStream in, long done, long total, Listener listener) {
            this.in = in;
            this.done = done;
            this.reported = done;
            this.total = total;
            this.listener = listener;
        }
        private void moved(int count) {
            if (count <= 0) return;
            done += count;
            if (done - reported >= 256 * 1024 || done == total) {
                reported = done;
                listener.step(Step.PUSH, done, total);
            }
        }
        @Override public int read() throws IOException {
            int b = in.read();
            if (b >= 0) moved(1);
            return b;
        }
        @Override public int read(byte[] b, int off, int len) throws IOException {
            int count = in.read(b, off, len);
            moved(count);
            return count;
        }
        @Override public void close() throws IOException { in.close(); }
    }

    /** Lists the order of indexes into a new list (base first). */
    static <T> List<T> ordered(List<T> items, List<Integer> order) {
        List<T> out = new ArrayList<T>();
        for (int n : order) out.add(items.get(n));
        return Collections.unmodifiableList(out);
    }
}
